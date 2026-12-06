use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_APP};

use crate::acl;
use crate::config::{
    AppConfig, BlockAction, BlockLogEntry, DetectedItem, FileCategory, GuardEvent, ItemStatus,
    QuarantineRecord, WhitelistEntry, append_block_log_to, block_log_path, clear_block_logs_at,
    config_path, ensure_app_dirs, is_path_under_dir, normalize_path_display, normalize_path_key,
    quarantine_dir, quarantine_manifest_path, read_block_logs_from,
};
use crate::discovery::{self, DiscoveryResult};
use crate::etw_guard::{self, EtwGuard, GuardPolicy, SharedFingerprints, TrackedFileSig};
use crate::quarantine;
use crate::scanner;
use crate::watcher::{DirWatcher, FsWatchEvent};

/// Default custom Win32 message posted to the attached UI `HWND` whenever new `GuardEvent`s arrive.
pub const WM_APP_GUARD_EVENT: u32 = WM_APP + 201;

const MAX_EVENT_QUEUE: usize = 512;
const SELF_ACL_COOLDOWN: Duration = Duration::from_millis(300);
const ACL_PATROL_INTERVAL: Duration = Duration::from_millis(500);

#[derive(Debug, Clone)]
pub struct StoragePaths {
    pub config_file: PathBuf,
    pub block_log_file: PathBuf,
    pub quarantine_dir: PathBuf,
    pub quarantine_manifest: PathBuf,
}

impl Default for StoragePaths {
    fn default() -> Self {
        Self {
            config_file: config_path(),
            block_log_file: block_log_path(),
            quarantine_dir: quarantine_dir(),
            quarantine_manifest: quarantine_manifest_path(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct EngineStatus {
    pub protection_active: bool,
    pub dir_inherit_acl: bool,
    pub etw_active: bool,
    pub watcher_active: bool,
    pub watched_dirs_count: usize,
    pub total_items: usize,
    pub blocked_count: usize,
    pub allowed_count: usize,
}

struct FallbackPoller {
    stop_flag: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl FallbackPoller {
    fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for FallbackPoller {
    fn drop(&mut self) {
        self.stop();
    }
}

struct NotifyTarget {
    hwnd_raw: usize,
    msg_id: u32,
}

#[derive(Default)]
struct AclSuppressState {
    global_depth: usize,
    global_cooldown_until: Option<Instant>,
    active_paths: HashMap<String, usize>,
    cooldown_paths: HashMap<String, Instant>,
    active_prefixes: HashMap<String, usize>,
    cooldown_prefixes: HashMap<String, Instant>,
    active_disposals: HashMap<String, usize>,
    cooldown_disposals: HashMap<String, Instant>,
}

impl AclSuppressState {
    fn is_suppressed(&mut self, key: &str, now: Instant) -> bool {
        if self.global_depth > 0 {
            return true;
        }
        if let Some(until) = self.global_cooldown_until {
            if now < until {
                return true;
            }
            self.global_cooldown_until = None;
        }
        self.cooldown_paths.retain(|_, until| now < *until);
        self.cooldown_prefixes.retain(|_, until| now < *until);
        self.cooldown_disposals.retain(|_, until| now < *until);

        if self.active_paths.get(key).copied().unwrap_or(0) > 0
            || self.cooldown_paths.contains_key(key)
            || self.active_disposals.get(key).copied().unwrap_or(0) > 0
            || self.cooldown_disposals.contains_key(key)
        {
            return true;
        }
        let target_path = Path::new(key);
        for (prefix, count) in &self.active_prefixes {
            if *count > 0 && is_path_key_or_under(key, target_path, prefix) {
                return true;
            }
        }
        for prefix in self.cooldown_prefixes.keys() {
            if is_path_key_or_under(key, target_path, prefix) {
                return true;
            }
        }
        false
    }

    fn is_disposal_suppressed(&mut self, key: &str, now: Instant) -> bool {
        self.cooldown_disposals.retain(|_, until| now < *until);
        self.active_disposals.get(key).copied().unwrap_or(0) > 0
            || self.cooldown_disposals.contains_key(key)
    }
}

fn is_path_key_or_under(key: &str, key_path: &Path, prefix_key: &str) -> bool {
    key == prefix_key || is_path_under_dir(key_path, Path::new(prefix_key))
}

fn decrement_active_key(map: &mut HashMap<String, usize>, key: &str) {
    if let Some(c) = map.get_mut(key) {
        *c = c.saturating_sub(1);
        if *c == 0 {
            map.remove(key);
        }
    }
}

fn set_cooldown_key(map: &mut HashMap<String, Instant>, key: &str, until: Instant) {
    let entry = map.entry(key.to_string()).or_insert(until);
    if until > *entry {
        *entry = until;
    }
}

enum AclSuppressScope {
    Global,
    Path(String),
    Prefix(String),
    Disposal(String),
}

struct SelfAclGuard {
    inner: Weak<EngineInner>,
    scope: AclSuppressScope,
    cooldown: Duration,
}

impl SelfAclGuard {
    fn global(inner: &Arc<EngineInner>, cooldown: Duration) -> Self {
        if let Ok(mut s) = inner.acl_suppress.lock() {
            s.global_depth = s.global_depth.saturating_add(1);
        }
        Self {
            inner: Arc::downgrade(inner),
            scope: AclSuppressScope::Global,
            cooldown,
        }
    }

    fn for_path(inner: &Arc<EngineInner>, path: &Path, cooldown: Duration) -> Self {
        let key = normalize_path_key(path);
        if let Ok(mut s) = inner.acl_suppress.lock() {
            *s.active_paths.entry(key.clone()).or_insert(0) += 1;
        }
        Self {
            inner: Arc::downgrade(inner),
            scope: AclSuppressScope::Path(key),
            cooldown,
        }
    }

    fn for_prefix(inner: &Arc<EngineInner>, dir: &Path, cooldown: Duration) -> Self {
        let key = normalize_path_key(dir);
        if let Ok(mut s) = inner.acl_suppress.lock() {
            *s.active_prefixes.entry(key.clone()).or_insert(0) += 1;
        }
        Self {
            inner: Arc::downgrade(inner),
            scope: AclSuppressScope::Prefix(key),
            cooldown,
        }
    }

    fn for_disposal(inner: &Arc<EngineInner>, path: &Path, cooldown: Duration) -> Self {
        let key = normalize_path_key(path);
        if let Ok(mut s) = inner.acl_suppress.lock() {
            *s.active_disposals.entry(key.clone()).or_insert(0) += 1;
        }
        Self {
            inner: Arc::downgrade(inner),
            scope: AclSuppressScope::Disposal(key),
            cooldown,
        }
    }
}

impl Drop for SelfAclGuard {
    fn drop(&mut self) {
        let Some(inner) = self.inner.upgrade() else {
            return;
        };
        let Ok(mut s) = inner.acl_suppress.lock() else {
            return;
        };
        let until = (!self.cooldown.is_zero()).then(|| Instant::now() + self.cooldown);
        match &self.scope {
            AclSuppressScope::Global => {
                s.global_depth = s.global_depth.saturating_sub(1);
                if let Some(u) = until {
                    let prev = s.global_cooldown_until;
                    s.global_cooldown_until = Some(match prev {
                        Some(t) if t > u => t,
                        _ => u,
                    });
                }
            }
            AclSuppressScope::Path(key) => {
                decrement_active_key(&mut s.active_paths, key);
                if let Some(u) = until {
                    set_cooldown_key(&mut s.cooldown_paths, key, u);
                }
            }
            AclSuppressScope::Prefix(key) => {
                decrement_active_key(&mut s.active_prefixes, key);
                if let Some(u) = until {
                    set_cooldown_key(&mut s.cooldown_prefixes, key, u);
                }
            }
            AclSuppressScope::Disposal(key) => {
                decrement_active_key(&mut s.active_disposals, key);
                if let Some(u) = until {
                    set_cooldown_key(&mut s.cooldown_disposals, key, u);
                }
            }
        }
    }
}

type EventListener = Arc<dyn Fn(&GuardEvent) + Send + Sync>;

struct EngineInner {
    storage: StoragePaths,
    config: RwLock<AppConfig>,
    items: RwLock<Vec<DetectedItem>>,
    fingerprints: SharedFingerprints,
    watcher: Mutex<Option<DirWatcher>>,
    etw: Mutex<Option<EtwGuard>>,
    fallback_poller: Mutex<Option<FallbackPoller>>,
    acl_patrol: Mutex<Option<FallbackPoller>>,
    acl_suppress: Mutex<AclSuppressState>,
    acl_heal_lock: Mutex<()>,
    events: Mutex<VecDeque<GuardEvent>>,
    listeners: Mutex<Vec<EventListener>>,
    notify_target: Mutex<Option<NotifyTarget>>,
    protection_running: AtomicBool,
    etw_running: AtomicBool,
}

/// Thread-safe coordinator for Wallpaper Engine executable discovery, scanning, NTFS ACL
/// execution blocking, `ReadDirectoryChangesW` monitoring, ETW Kernel-Process blocking,
/// quarantine/disposal, and Win32 UI notifications.
#[derive(Clone)]
pub struct GuardEngine {
    inner: Arc<EngineInner>,
}

impl GuardEngine {
    /// Initializes `GuardEngine` from `%ProgramData%\WEExecGuard\config.json` (or default config).
    pub fn load_default() -> Self {
        let _ = ensure_app_dirs();
        let storage = StoragePaths::default();
        let config = AppConfig::load_from(&storage.config_file).unwrap_or_default();
        Self::from_parts(storage, config)
    }

    /// Initializes `GuardEngine` with custom storage paths (useful for isolated tests).
    pub fn with_storage(storage: StoragePaths) -> Self {
        if let Some(parent) = storage.config_file.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::create_dir_all(&storage.quarantine_dir);
        let config = AppConfig::load_from(&storage.config_file).unwrap_or_default();
        Self::from_parts(storage, config)
    }

    fn from_parts(storage: StoragePaths, config: AppConfig) -> Self {
        Self {
            inner: Arc::new(EngineInner {
                storage,
                config: RwLock::new(config),
                items: RwLock::new(Vec::new()),
                fingerprints: etw_guard::new_shared_fingerprints(),
                watcher: Mutex::new(None),
                etw: Mutex::new(None),
                fallback_poller: Mutex::new(None),
                acl_patrol: Mutex::new(None),
                acl_suppress: Mutex::new(AclSuppressState::default()),
                acl_heal_lock: Mutex::new(()),
                events: Mutex::new(VecDeque::with_capacity(64)),
                listeners: Mutex::new(Vec::new()),
                notify_target: Mutex::new(None),
                protection_running: AtomicBool::new(false),
                etw_running: AtomicBool::new(false),
            }),
        }
    }

    /// Registers a Win32 window `HWND` to receive `PostMessageW(hwnd, msg_id, 0, 0)`
    /// whenever new `GuardEvent` items are queued. Pass `None` to detach.
    pub fn set_notify_window(&self, hwnd: Option<HWND>, msg_id: u32) {
        if let Ok(mut guard) = self.inner.notify_target.lock() {
            *guard = hwnd.map(|h| NotifyTarget {
                hwnd_raw: h.0 as usize,
                msg_id,
            });
        }
    }

    /// Registers an additional Rust callback invoked synchronously whenever a `GuardEvent` is emitted.
    pub fn subscribe_events<F>(&self, listener: F)
    where
        F: Fn(&GuardEvent) + Send + Sync + 'static,
    {
        if let Ok(mut guard) = self.inner.listeners.lock() {
            guard.push(Arc::new(listener));
        }
    }

    /// Drains all queued `GuardEvent` items for UI processing.
    pub fn drain_events(&self) -> Vec<GuardEvent> {
        let Ok(mut guard) = self.inner.events.lock() else {
            return Vec::new();
        };
        guard.drain(..).collect()
    }

    /// Returns a snapshot of the current configuration.
    pub fn get_config(&self) -> AppConfig {
        self.inner
            .config
            .read()
            .map(|c| c.clone())
            .unwrap_or_default()
    }

    /// Returns a snapshot of currently detected items.
    pub fn get_items(&self) -> Vec<DetectedItem> {
        self.inner
            .items
            .read()
            .map(|list| list.clone())
            .unwrap_or_default()
    }

    /// Returns live engine status metrics.
    pub fn status(&self) -> EngineStatus {
        let cfg = self.get_config();
        let items = self.get_items();
        let blocked_count = items
            .iter()
            .filter(|i| i.acl_blocked || matches!(i.status, ItemStatus::Blocked | ItemStatus::Tampered))
            .count();
        let allowed_count = items
            .iter()
            .filter(|i| i.status == ItemStatus::Allowed)
            .count();
        let watcher_active = self
            .inner
            .watcher
            .lock()
            .map(|w| w.is_some())
            .unwrap_or(false);

        EngineStatus {
            protection_active: self.inner.protection_running.load(Ordering::SeqCst),
            dir_inherit_acl: cfg.dir_inherit_acl,
            etw_active: self.inner.etw_running.load(Ordering::SeqCst),
            watcher_active,
            watched_dirs_count: cfg.watched_dirs.len(),
            total_items: items.len(),
            blocked_count,
            allowed_count,
        }
    }

    pub fn is_protection_active(&self) -> bool {
        self.inner.protection_running.load(Ordering::SeqCst)
    }

    pub fn is_etw_active(&self) -> bool {
        self.inner.etw_running.load(Ordering::SeqCst)
    }

    /// Returns `true` when `SeDebugPrivilege` is enabled in the current process token.
    pub fn is_se_debug_enabled(&self) -> bool {
        etw_guard::is_se_debug_enabled()
    }

    /// Returns `true` when `SeBackupPrivilege` was enabled on the current process token.
    pub fn is_backup_privilege_enabled(&self) -> bool {
        acl::is_backup_privilege_enabled()
    }

    /// Returns `true` when real-time Process Hollowing protection is currently active.
    pub fn is_hollowing_guard_active(&self) -> bool {
        if !self.inner.protection_running.load(Ordering::SeqCst) {
            return false;
        }
        let cfg = self.get_config();
        if !cfg.realtime_protection || !cfg.hollowing_guard_enabled {
            return false;
        }
        let etw_active = self
            .inner
            .etw
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|e| e.is_hollowing_guard_active()))
            .unwrap_or(false);
        let fallback_active = self
            .inner
            .fallback_poller
            .lock()
            .map(|f| f.is_some())
            .unwrap_or(false);
        let patrol_active = self
            .inner
            .acl_patrol
            .lock()
            .map(|p| p.is_some())
            .unwrap_or(false);
        etw_active || fallback_active || patrol_active
    }

    /// Toggles file-level `Everyone Deny (FILE_EXECUTE | FILE_READ_DATA)` anti-exfil read locking
    /// on detected non-whitelisted executables/scripts.
    pub fn set_deny_read_on_executables(&self, enabled: bool) -> Result<(), String> {
        {
            let mut cfg = self
                .inner
                .config
                .write()
                .map_err(|_| "配置锁损坏".to_string())?;
            cfg.deny_read_on_executables = enabled;
            cfg.save_to(&self.inner.storage.config_file)
                .map_err(|e| format!("保存配置失败: {}", e))?;
        }

        if self.inner.protection_running.load(Ordering::SeqCst) {
            if enabled {
                let _ = acl::enable_backup_restore_privileges();
            }
            let cfg = self.get_config();
            for item in self.get_items() {
                if item.status == ItemStatus::Allowed
                    || cfg.find_whitelist_entry(&item.path).is_some()
                    || !item.path.is_file()
                    || !cfg
                        .watched_dirs
                        .iter()
                        .any(|w| is_path_under_dir(&item.path, Path::new(w)))
                {
                    continue;
                }
                if enabled {
                    self.ensure_fingerprint_cached(&item.path);
                }
                let _guard = SelfAclGuard::for_path(&self.inner, &item.path, SELF_ACL_COOLDOWN);
                let _ = acl::ensure_file_blocked_with_read(&item.path, cfg.dir_inherit_acl, enabled);
            }
        }
        Ok(())
    }

    /// Toggles external escaped-copy SHA-256 / PE section-hash chasing.
    pub fn set_hash_chase_enabled(&self, enabled: bool) -> Result<(), String> {
        {
            let mut cfg = self
                .inner
                .config
                .write()
                .map_err(|_| "配置锁损坏".to_string())?;
            cfg.hash_chase_enabled = enabled;
            cfg.save_to(&self.inner.storage.config_file)
                .map_err(|e| format!("保存配置失败: {}", e))?;
        }
        self.sync_etw_policy();
        Ok(())
    }

    /// Toggles real-time Process Hollowing inspection (`Kernel-Audit-API-Calls` + `MEM_PRIVATE` check).
    pub fn set_hollowing_guard_enabled(&self, enabled: bool) -> Result<(), String> {
        {
            let mut cfg = self
                .inner
                .config
                .write()
                .map_err(|_| "配置锁损坏".to_string())?;
            cfg.hollowing_guard_enabled = enabled;
            cfg.save_to(&self.inner.storage.config_file)
                .map_err(|e| format!("保存配置失败: {}", e))?;
        }
        let need_refresh = enabled
            && self.inner.protection_running.load(Ordering::SeqCst)
            && self.get_config().etw_enabled
            && !self
                .inner
                .etw
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(|e| e.is_audit_provider_active()))
                .unwrap_or(false);
        if need_refresh {
            self.refresh_runtime_monitors()?;
        } else {
            self.sync_etw_policy();
        }
        Ok(())
    }

    fn is_path_acl_suppressed(&self, path: &Path) -> bool {
        let key = normalize_path_key(path);
        let now = Instant::now();
        self.inner
            .acl_suppress
            .lock()
            .map(|mut s| s.is_suppressed(&key, now))
            .unwrap_or(false)
    }

    fn is_disposal_suppressed(&self, path: &Path) -> bool {
        let key = normalize_path_key(path);
        let now = Instant::now();
        self.inner
            .acl_suppress
            .lock()
            .map(|mut s| s.is_disposal_suppressed(&key, now))
            .unwrap_or(false)
    }

    fn clear_disposal_suppression(&self, path: &Path) {
        let key = normalize_path_key(path);
        if let Ok(mut s) = self.inner.acl_suppress.lock() {
            s.active_disposals.remove(&key);
            s.cooldown_disposals.remove(&key);
        }
    }

    fn is_global_acl_active(&self) -> bool {
        self.inner
            .acl_suppress
            .lock()
            .map(|s| s.global_depth > 0)
            .unwrap_or(false)
    }

    /// Discovers Steam / Wallpaper Engine `431960` directories and merges newly discovered paths
    /// into `config.watched_dirs` if `auto_discover_steam` is enabled (or `force_merge` is true).
    pub fn discover_workshop_dirs(&self, force_merge: bool) -> DiscoveryResult {
        let res = discovery::discover_workshop_dirs();
        let mut changed = false;
        let mut should_refresh = false;

        if let Ok(mut cfg) = self.inner.config.write() {
            if cfg.auto_discover_steam || force_merge {
                for dir in &res.workshop_431960_dirs {
                    if cfg.add_watched_dir(&dir.to_string_lossy()) {
                        changed = true;
                    }
                }
            }
            if changed {
                let _ = cfg.save_to(&self.inner.storage.config_file);
                should_refresh = self.inner.protection_running.load(Ordering::SeqCst);
            }
        }

        if should_refresh {
            let _ = self.refresh_runtime_monitors();
        }
        res
    }

    /// Adds a monitored directory, persists config, and applies protection if active.
    pub fn add_watched_dir(&self, dir: &Path) -> Result<bool, String> {
        if !dir.is_dir() {
            return Err(format!("目录不存在或不可访问: {}", dir.display()));
        }
        let disp = normalize_path_display(dir);
        let added = {
            let mut cfg = self
                .inner
                .config
                .write()
                .map_err(|_| "配置锁损坏".to_string())?;
            let added = cfg.add_watched_dir(&disp);
            if added {
                cfg.save_to(&self.inner.storage.config_file)
                    .map_err(|e| format!("保存配置失败: {}", e))?;
            }
            added
        };

        if added && self.inner.protection_running.load(Ordering::SeqCst) {
            self.refresh_runtime_monitors()?;
        }
        Ok(added)
    }

    /// Removes a monitored directory, optionally restores ACLs on it, and refreshes monitors.
    pub fn remove_watched_dir(&self, dir: &Path, restore_acl: bool) -> Result<bool, String> {
        let disp = normalize_path_display(dir);
        let removed = {
            let mut cfg = self
                .inner
                .config
                .write()
                .map_err(|_| "配置锁损坏".to_string())?;
            let removed = cfg.remove_watched_dir(&disp);
            if removed {
                cfg.save_to(&self.inner.storage.config_file)
                    .map_err(|e| format!("保存配置失败: {}", e))?;
            }
            removed
        };

        if removed {
            if restore_acl {
                let target = Path::new(&disp);
                let _guard = SelfAclGuard::for_prefix(&self.inner, target, SELF_ACL_COOLDOWN);
                let _ = acl::restore_dir_and_children_acl(target);
            }
            if let Ok(mut items) = self.inner.items.write() {
                items.retain(|i| !is_path_under_dir(&i.path, Path::new(&disp)));
            }
            if let Ok(mut fp) = self.inner.fingerprints.write() {
                fp.by_path
                    .retain(|_, sig| !is_path_under_dir(Path::new(&sig.original_path), Path::new(&disp)));
                fp.rebuild_indexes();
            }
            if self.inner.protection_running.load(Ordering::SeqCst) {
                self.refresh_runtime_monitors()?;
            }
        }
        Ok(removed)
    }

    /// Replaces the entire `watched_dirs` list, restoring ACLs on removed directories if requested.
    pub fn set_watched_dirs(&self, dirs: Vec<String>, restore_removed_acls: bool) -> Result<(), String> {
        let old_dirs = self.get_config().watched_dirs;
        {
            let mut cfg = self
                .inner
                .config
                .write()
                .map_err(|_| "配置锁损坏".to_string())?;
            cfg.watched_dirs = dirs;
            cfg.dedup_watched_dirs();
            cfg.save_to(&self.inner.storage.config_file)
                .map_err(|e| format!("保存配置失败: {}", e))?;
        }

        let new_dirs = self.get_config().watched_dirs;
        if restore_removed_acls {
            for old in &old_dirs {
                let still_watched = new_dirs
                    .iter()
                    .any(|n| normalize_path_key(n) == normalize_path_key(old));
                if !still_watched {
                    let target = Path::new(old);
                    let _guard = SelfAclGuard::for_prefix(&self.inner, target, SELF_ACL_COOLDOWN);
                    let _ = acl::restore_dir_and_children_acl(target);
                }
            }
        }

        if self.inner.protection_running.load(Ordering::SeqCst) {
            self.refresh_runtime_monitors()?;
        }
        Ok(())
    }

    /// Spawns a background thread running `scan_all()` (UI receives `ScanStarted`/`ScanCompleted`
    /// via `WM_APP_GUARD_EVENT` / `drain_events`).
    pub fn spawn_scan(&self) {
        let eng = self.clone();
        let _ = thread::Builder::new()
            .name("we-guard-scan".to_string())
            .spawn(move || {
                let _ = eng.scan_all();
            });
    }

    /// Runs a full recursive scan across all configured `watched_dirs`, enforces ACLs when
    /// protection is active, detects any whitelist tampering, and emits `ScanStarted`/`ScanCompleted`.
    pub fn scan_all(&self) -> Vec<DetectedItem> {
        let cfg = self.get_config();
        let watched = cfg.watched_dirs.clone();
        self.emit_event(GuardEvent::ScanStarted {
            dirs: watched.clone(),
        });

        let protect_active =
            self.inner.protection_running.load(Ordering::SeqCst) || cfg.realtime_protection;
        if protect_active && cfg.deny_read_on_executables {
            let _ = acl::enable_backup_restore_privileges();
        }

        let prev_items_map: HashMap<String, DetectedItem> = self
            .get_items()
            .into_iter()
            .map(|i| (normalize_path_key(&i.path), i))
            .collect();
        let prev_fps_map: HashMap<String, TrackedFileSig> = self
            .inner
            .fingerprints
            .read()
            .map(|fp| fp.by_path.clone())
            .unwrap_or_default();

        let raw_items = scanner::scan_all_dirs(&watched, &cfg);
        // Hold global active depth (with 0 global cooldown) until `fingerprints` and `items` are
        // committed, preventing DirWatcher SECURITY echoes from racing ahead of `items.write()`.
        let _scan_active_guard = protect_active.then(|| SelfAclGuard::global(&self.inner, Duration::ZERO));
        let mut processed = Vec::with_capacity(raw_items.len() + prev_items_map.len());
        let mut seen_keys = HashSet::with_capacity(raw_items.len());
        let mut tampered_paths: Vec<(PathBuf, String, String)> = Vec::new();
        let mut tracked_sigs: Vec<TrackedFileSig> = Vec::new();

        for mut item in raw_items {
            let item_key = normalize_path_key(&item.path);
            seen_keys.insert(item_key.clone());

            if let Some(prev) = prev_items_map.get(&item_key) {
                preserve_read_locked_item_metadata(&mut item, prev, &cfg);
            }

            if !cfg.include_dlls && item.category.is_dll_like() && item.status != ItemStatus::Tampered {
                continue;
            }

            match item.status {
                ItemStatus::Tampered => {
                    let expected = cfg
                        .find_whitelist_entry(&item.path)
                        .map(|e| e.sha256.clone())
                        .unwrap_or_default();
                    if let Some(sig) = build_or_preserve_sig(&item, prev_fps_map.get(&item_key)) {
                        tracked_sigs.push(sig);
                    }
                    let _guard =
                        SelfAclGuard::for_path(&self.inner, &item.path, SELF_ACL_COOLDOWN);
                    let _ = acl::ensure_file_blocked_with_read(
                        &item.path,
                        false,
                        cfg.deny_read_on_executables,
                    );
                    item.acl_blocked = acl::is_file_execute_blocked(&item.path).unwrap_or(true);
                    tampered_paths.push((item.path.clone(), expected, item.sha256.clone()));
                }
                ItemStatus::Allowed => {
                    if acl::is_file_execute_blocked(&item.path).unwrap_or(true)
                        || acl::is_file_read_blocked(&item.path).unwrap_or(false)
                    {
                        let _guard =
                            SelfAclGuard::for_path(&self.inner, &item.path, SELF_ACL_COOLDOWN);
                        if let Err(e) = acl::apply_file_allow(&item.path) {
                            self.emit_event(GuardEvent::Warning {
                                message: format!(
                                    "同步白名单放行 ACL 失败 ({}): {}",
                                    item.path.display(),
                                    e
                                ),
                            });
                        }
                    }
                    item.acl_blocked = acl::is_file_execute_blocked(&item.path).unwrap_or(false);
                }
                _ => {
                    if let Some(sig) = build_or_preserve_sig(&item, prev_fps_map.get(&item_key)) {
                        tracked_sigs.push(sig);
                    }
                    if protect_active {
                        let had_read_lock = cfg.deny_read_on_executables
                            && acl::is_file_read_blocked(&item.path).unwrap_or(false);
                        let _guard =
                            SelfAclGuard::for_path(&self.inner, &item.path, SELF_ACL_COOLDOWN);
                        if let Err(e) = acl::ensure_file_blocked_with_read(
                            &item.path,
                            cfg.dir_inherit_acl,
                            cfg.deny_read_on_executables,
                        ) {
                            self.emit_event(GuardEvent::Warning {
                                message: format!(
                                    "施加阻断 ACL 失败 ({}): {}",
                                    item.path.display(),
                                    e
                                ),
                            });
                        } else if cfg.deny_read_on_executables
                            && !had_read_lock
                            && acl::is_file_read_blocked(&item.path).unwrap_or(false)
                        {
                            self.append_log(BlockLogEntry::new(
                                "Scan",
                                BlockAction::ReadLockApplied.label(),
                                normalize_path_display(&item.path),
                                "",
                                0,
                                "",
                                format!(
                                    "已对未放行目标叠加 FILE_READ_DATA 防拷贝锁 (SHA-256: {})",
                                    item.sha256
                                ),
                            ));
                        }
                    }
                    item.acl_blocked = acl::is_file_execute_blocked(&item.path).unwrap_or(false);
                    if item.acl_blocked {
                        item.status = ItemStatus::Blocked;
                    }
                }
            }
            processed.push(item);
        }

        // Preserve read-locked DisguisedPe items that scanner::scan_all_dirs could not inspect
        // when SeBackupPrivilege is unavailable (R6.1d).
        for (prev_key, mut retained) in prev_items_map {
            if seen_keys.contains(&prev_key) {
                continue;
            }
            if retained.category != FileCategory::DisguisedPe
                || !retained.path.is_file()
                || !cfg
                    .watched_dirs
                    .iter()
                    .any(|w| is_path_under_dir(&retained.path, Path::new(w)))
                || cfg.find_whitelist_entry(&retained.path).is_some()
                || !acl::is_file_read_blocked(&retained.path).unwrap_or(false)
            {
                continue;
            }
            if let Ok(meta) = std::fs::metadata(&retained.path)
                && meta.len() != retained.size_bytes
            {
                continue;
            }
            if protect_active {
                let _guard =
                    SelfAclGuard::for_path(&self.inner, &retained.path, SELF_ACL_COOLDOWN);
                let _ = acl::ensure_file_blocked_with_read(
                    &retained.path,
                    cfg.dir_inherit_acl,
                    cfg.deny_read_on_executables,
                );
            }
            retained.acl_blocked = acl::is_file_execute_blocked(&retained.path).unwrap_or(true);
            if retained.acl_blocked && retained.status != ItemStatus::Tampered {
                retained.status = ItemStatus::Blocked;
            }
            if let Some(sig) = build_or_preserve_sig(&retained, prev_fps_map.get(&prev_key)) {
                tracked_sigs.push(sig);
            }
            processed.push(retained);
        }

        processed.sort_by(|a, b| {
            a.wallpaper_id
                .cmp(&b.wallpaper_id)
                .then_with(|| a.file_name.to_lowercase().cmp(&b.file_name.to_lowercase()))
                .then_with(|| normalize_path_key(&a.path).cmp(&normalize_path_key(&b.path)))
        });

        if let Ok(mut fp) = self.inner.fingerprints.write() {
            fp.replace_all(tracked_sigs);
        }

        for (t_path, old_sha, new_sha) in tampered_paths {
            self.handle_tampered_whitelist_record("Scan", &t_path, &old_sha, &new_sha);
        }

        let total_items = processed.len();
        let blocked_count = processed
            .iter()
            .filter(|i| i.acl_blocked || matches!(i.status, ItemStatus::Blocked | ItemStatus::Tampered))
            .count();

        if let Ok(mut guard) = self.inner.items.write() {
            *guard = processed.clone();
        }
        drop(_scan_active_guard);

        self.emit_event(GuardEvent::ScanCompleted {
            total_items,
            blocked_count,
        });
        processed
    }

    /// Starts real-time protection (directory-inherit / file ACLs, `ReadDirectoryChangesW` watcher,
    /// startup process snapshot check, and ETW `Microsoft-Windows-Kernel-Process` guard).
    pub fn start_protection(&self) -> Result<(), String> {
        {
            let mut cfg = self
                .inner
                .config
                .write()
                .map_err(|_| "配置锁损坏".to_string())?;
            cfg.realtime_protection = true;
            cfg.save_to(&self.inner.storage.config_file)
                .map_err(|e| format!("保存配置失败: {}", e))?;
        }

        self.inner.protection_running.store(true, Ordering::SeqCst);
        self.refresh_runtime_monitors()?;

        let cfg = self.get_config();
        self.emit_event(GuardEvent::ProtectionStateChanged {
            active: true,
            dir_inherit_acl: cfg.dir_inherit_acl,
        });
        Ok(())
    }

    /// Pauses real-time protection and persists `realtime_protection = false`.
    /// When `restore_acls` is `true`, removes directory-inherit and explicit block ACLs.
    pub fn pause_protection(&self, restore_acls: bool) -> Result<(), String> {
        {
            let mut cfg = self
                .inner
                .config
                .write()
                .map_err(|_| "配置锁损坏".to_string())?;
            cfg.realtime_protection = false;
            cfg.save_to(&self.inner.storage.config_file)
                .map_err(|e| format!("保存配置失败: {}", e))?;
        }

        let _guard = SelfAclGuard::global(&self.inner, SELF_ACL_COOLDOWN);
        self.stop_runtime_monitors();
        self.inner.protection_running.store(false, Ordering::SeqCst);

        if restore_acls {
            let _ = self.restore_all_acls();
        }

        let cfg = self.get_config();
        self.emit_event(GuardEvent::ProtectionStateChanged {
            active: false,
            dir_inherit_acl: cfg.dir_inherit_acl,
        });
        Ok(())
    }

    /// Cleanly stops background watcher/ETW/poller threads during application shutdown WITHOUT
    /// overwriting the persisted `realtime_protection` preference in `config.json`.
    pub fn shutdown(&self) {
        self.stop_runtime_monitors();
        self.inner.protection_running.store(false, Ordering::SeqCst);
    }

    /// Toggles directory-inherit ACL mode (`OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE`) vs single-file mode.
    pub fn set_dir_inherit_acl(&self, enabled: bool) -> Result<(), String> {
        {
            let mut cfg = self
                .inner
                .config
                .write()
                .map_err(|_| "配置锁损坏".to_string())?;
            cfg.dir_inherit_acl = enabled;
            cfg.save_to(&self.inner.storage.config_file)
                .map_err(|e| format!("保存配置失败: {}", e))?;
        }

        let cfg = self.get_config();
        if self.inner.protection_running.load(Ordering::SeqCst) {
            let _guard = SelfAclGuard::global(&self.inner, SELF_ACL_COOLDOWN);
            for dir_str in &cfg.watched_dirs {
                let p = Path::new(dir_str);
                if !p.is_dir() {
                    continue;
                }
                if enabled {
                    if let Err(e) = acl::apply_dir_inherit_block(p) {
                        self.emit_event(GuardEvent::Warning {
                            message: format!("开启目录继承拦截失败 ({}): {}", dir_str, e),
                        });
                    }
                } else {
                    let _ = acl::remove_dir_inherit_block(p);
                }
            }

            // Re-sync existing detected items & whitelist explicit Allow overrides
            let _ = self.scan_all();
        }

        self.emit_event(GuardEvent::ProtectionStateChanged {
            active: self.inner.protection_running.load(Ordering::SeqCst),
            dir_inherit_acl: enabled,
        });
        Ok(())
    }

    /// Updates optional feature flags (`include_dlls`, `etw_enabled`, `auto_discover_steam`,
    /// `show_notifications`, `minimize_to_tray_on_close`) and applies runtime changes.
    pub fn update_preferences(
        &self,
        include_dlls: Option<bool>,
        etw_enabled: Option<bool>,
        auto_discover_steam: Option<bool>,
        show_notifications: Option<bool>,
        minimize_to_tray_on_close: Option<bool>,
    ) -> Result<(), String> {
        let mut need_monitor_refresh = false;
        let mut need_rescan = false;

        {
            let mut cfg = self
                .inner
                .config
                .write()
                .map_err(|_| "配置锁损坏".to_string())?;
            if let Some(v) = include_dlls && cfg.include_dlls != v {
                cfg.include_dlls = v;
                need_rescan = true;
            }
            if let Some(v) = etw_enabled && cfg.etw_enabled != v {
                cfg.etw_enabled = v;
                need_monitor_refresh = true;
            }
            if let Some(v) = auto_discover_steam {
                cfg.auto_discover_steam = v;
            }
            if let Some(v) = show_notifications {
                cfg.show_notifications = v;
            }
            if let Some(v) = minimize_to_tray_on_close {
                cfg.minimize_to_tray_on_close = v;
            }
            cfg.save_to(&self.inner.storage.config_file)
                .map_err(|e| format!("保存配置失败: {}", e))?;
        }

        if need_monitor_refresh && self.inner.protection_running.load(Ordering::SeqCst) {
            self.refresh_runtime_monitors()?;
        }
        if need_rescan {
            let _ = self.scan_all();
        }
        Ok(())
    }

    /// Restores all directory-level and child-level guard ACLs across all configured `watched_dirs`.
    pub fn restore_all_acls(&self) -> Result<usize, String> {
        let _guard = SelfAclGuard::global(&self.inner, SELF_ACL_COOLDOWN);
        let cfg = self.get_config();
        let mut total_cleared = 0usize;
        for dir_str in &cfg.watched_dirs {
            let p = Path::new(dir_str);
            if p.exists() {
                total_cleared += acl::restore_dir_and_children_acl(p)?;
            }
        }
        if let Ok(mut items) = self.inner.items.write() {
            for item in items.iter_mut() {
                item.acl_blocked = acl::is_file_execute_blocked(&item.path).unwrap_or(false);
                if !item.acl_blocked && item.status == ItemStatus::Blocked {
                    item.status = ItemStatus::Detected;
                }
            }
        }
        if let Ok(mut fp) = self.inner.fingerprints.write() {
            fp.replace_all(std::iter::empty());
        }
        Ok(total_cleared)
    }

    fn compute_sha256_allowing_temporary_read_unlock(&self, path: &Path) -> Result<String, String> {
        match scanner::compute_sha256(path) {
            Ok(sha) => Ok(sha),
            Err(orig_err) => {
                if acl::is_file_read_blocked(path).unwrap_or(false) {
                    let _guard = SelfAclGuard::for_path(&self.inner, path, SELF_ACL_COOLDOWN);
                    let _ = acl::remove_file_deny(path);
                    match scanner::compute_sha256(path) {
                        Ok(sha) => Ok(sha),
                        Err(e) => {
                            self.reblock_if_disposal_failed(path);
                            Err(format!("计算文件 SHA-256 失败: {}", e))
                        }
                    }
                } else {
                    Err(format!("计算文件 SHA-256 失败: {}", orig_err))
                }
            }
        }
    }

    fn ensure_fingerprint_cached(&self, path: &Path) {
        let key = normalize_path_key(path);
        if key.is_empty() {
            return;
        }
        let already = self
            .inner
            .fingerprints
            .read()
            .map(|fp| fp.by_path.contains_key(&key))
            .unwrap_or(false);
        if already {
            return;
        }
        if let Some(sig) = etw_guard::build_sig_for_file(path)
            && let Ok(mut fp) = self.inner.fingerprints.write()
        {
            fp.upsert(sig);
        }
    }

    fn refresh_fingerprint_for_path(&self, path: &Path) {
        if let Some(sig) = etw_guard::build_sig_for_file(path)
            && let Ok(mut fp) = self.inner.fingerprints.write()
        {
            fp.upsert(sig);
        }
    }

    fn remove_fingerprint_for_path(&self, path: &Path) {
        if let Ok(mut fp) = self.inner.fingerprints.write() {
            fp.remove_path(path);
        }
    }

    fn reblock_if_disposal_failed(&self, path: &Path) {
        if !path.is_file() {
            return;
        }
        let cfg = self.get_config();
        let protect_active =
            self.inner.protection_running.load(Ordering::SeqCst) || cfg.realtime_protection;
        if protect_active && cfg.find_whitelist_entry(path).is_none() {
            self.ensure_fingerprint_cached(path);
            let _guard = SelfAclGuard::for_path(&self.inner, path, SELF_ACL_COOLDOWN);
            let _ = acl::ensure_file_blocked_with_read(
                path,
                cfg.dir_inherit_acl,
                cfg.deny_read_on_executables,
            );
        }
    }

    /// Moves the target file to the Windows Recycle Bin after clearing protective ACLs/ReadOnly.
    pub fn recycle_item(&self, path: &Path) -> Result<(), String> {
        let _guard = SelfAclGuard::for_disposal(&self.inner, path, SELF_ACL_COOLDOWN);
        if let Err(e) =
            quarantine::move_to_recycle_bin_with_cleanup(path, Some(acl::clear_file_block_acl))
        {
            self.reblock_if_disposal_failed(path);
            return Err(e);
        }
        self.remove_item_and_whitelist(path, "移至回收站");
        Ok(())
    }

    /// Permanently deletes the target file after clearing protective ACLs/ReadOnly.
    pub fn delete_item_permanently(&self, path: &Path) -> Result<(), String> {
        let _guard = SelfAclGuard::for_disposal(&self.inner, path, SELF_ACL_COOLDOWN);
        if let Err(e) =
            quarantine::permanent_delete_with_cleanup(path, Some(acl::clear_file_block_acl))
        {
            self.reblock_if_disposal_failed(path);
            return Err(e);
        }
        self.remove_item_and_whitelist(path, "彻底删除");
        Ok(())
    }

    /// Quarantines the target file to `%ProgramData%\WEExecGuard\Quarantine` (with `.quar` suffix
    /// and Deny EXECUTE ACL), updating `manifest.json`.
    pub fn quarantine_item(&self, path: &Path, reason: &str) -> Result<QuarantineRecord, String> {
        let cfg = self.get_config();
        let existing = self
            .get_items()
            .into_iter()
            .find(|i| normalize_path_key(&i.path) == normalize_path_key(path));

        let (wp_id, wp_title, sha) = if let Some(item) = existing {
            (item.wallpaper_id, item.wallpaper_title, item.sha256)
        } else {
            let wp = discovery::resolve_wallpaper_for_file(path, &cfg.watched_dirs);
            let sha = scanner::compute_sha256(path).unwrap_or_default();
            (wp.id, wp.title, sha)
        };

        let _guard = SelfAclGuard::for_disposal(&self.inner, path, SELF_ACL_COOLDOWN);
        let record = match quarantine::quarantine_file_in_dir(
            path,
            &self.inner.storage.quarantine_dir,
            &self.inner.storage.quarantine_manifest,
            &wp_id,
            &wp_title,
            &sha,
            reason,
            Some(acl::clear_file_block_acl),
        ) {
            Ok(rec) => rec,
            Err(e) => {
                self.reblock_if_disposal_failed(path);
                return Err(e);
            }
        };

        self.remove_item_and_whitelist(path, "隔离文件");
        Ok(record)
    }

    /// Restores a quarantined file back to its original location, verifies SHA-256 integrity,
    /// and re-applies blocking if protection is active and the file is not whitelisted.
    pub fn restore_quarantined_item(&self, id: &str) -> Result<QuarantineRecord, String> {
        let record =
            quarantine::restore_quarantined_file_in(id, &self.inner.storage.quarantine_manifest)?;
        let restored_path = PathBuf::from(&record.original_path);

        self.append_log(BlockLogEntry::new(
            "User",
            "从隔离区恢复",
            &record.original_path,
            "",
            0,
            "",
            format!("已恢复隔离文件 (SHA-256: {})", record.sha256),
        ));

        self.clear_disposal_suppression(&restored_path);
        self.handle_watcher_file_event(&restored_path, false);
        Ok(record)
    }

    pub fn delete_quarantined_item(&self, id: &str) -> Result<(), String> {
        quarantine::delete_quarantined_record_in(id, &self.inner.storage.quarantine_manifest)
    }

    pub fn list_quarantine(&self) -> Result<Vec<QuarantineRecord>, String> {
        quarantine::list_quarantine_records_from(&self.inner.storage.quarantine_manifest)
            .map_err(|e| format!("读取隔离清单失败: {}", e))
    }

    /// Adds `path` (with its current SHA-256 hash) to the whitelist and writes an explicit
    /// `Everyone Allow FILE_EXECUTE` ACE overriding any directory-inherited Deny ACE.
    pub fn allow_item(&self, path: &Path, note: &str) -> Result<WhitelistEntry, String> {
        if !path.is_file() {
            return Err(format!("文件不存在: {}", path.display()));
        }
        let sha256 = self.compute_sha256_allowing_temporary_read_unlock(path)?;
        let cfg_snapshot = self.get_config();
        let wp = discovery::resolve_wallpaper_for_file(path, &cfg_snapshot.watched_dirs);
        let entry = WhitelistEntry::new(path, &sha256, wp.id, wp.title, note);

        {
            let mut cfg = self
                .inner
                .config
                .write()
                .map_err(|_| "配置锁损坏".to_string())?;
            cfg.add_whitelist(entry.clone());
            cfg.save_to(&self.inner.storage.config_file)
                .map_err(|e| format!("保存配置失败: {}", e))?;
        }

        {
            let _guard = SelfAclGuard::for_path(&self.inner, path, SELF_ACL_COOLDOWN);
            acl::apply_file_allow(path)?;
        }
        self.remove_fingerprint_for_path(path);
        self.sync_etw_policy();

        let key = normalize_path_key(path);
        let mut updated_item = None;
        if let Ok(mut items) = self.inner.items.write() {
            for item in items.iter_mut() {
                if normalize_path_key(&item.path) == key {
                    item.status = ItemStatus::Allowed;
                    item.acl_blocked = false;
                    item.sha256 = sha256.clone();
                    updated_item = Some(item.clone());
                }
            }
        }
        if let Some(item) = updated_item {
            self.emit_event(GuardEvent::ItemDetected {
                item,
                newly_blocked: false,
            });
        }

        self.append_log(BlockLogEntry::new(
            "User",
            "加入白名单放行",
            &entry.path,
            "",
            0,
            "",
            format!("SHA-256: {}", entry.sha256),
        ));
        Ok(entry)
    }

    /// Removes `path` from the whitelist and restores execution blocking (via inherited Deny
    /// or explicit `Deny FILE_EXECUTE`).
    pub fn revoke_allow(&self, path: &Path) -> Result<(), String> {
        let removed = {
            let mut cfg = self
                .inner
                .config
                .write()
                .map_err(|_| "配置锁损坏".to_string())?;
            let removed = cfg.remove_whitelist(path);
            if removed {
                cfg.save_to(&self.inner.storage.config_file)
                    .map_err(|e| format!("保存配置失败: {}", e))?;
            }
            removed
        };

        self.sync_etw_policy();

        let cfg = self.get_config();
        let protect_active =
            self.inner.protection_running.load(Ordering::SeqCst) || cfg.realtime_protection;
        if path.exists() {
            self.ensure_fingerprint_cached(path);
            let _guard = SelfAclGuard::for_path(&self.inner, path, SELF_ACL_COOLDOWN);
            acl::revoke_file_allow(path, protect_active)?;
            if protect_active && cfg.deny_read_on_executables {
                acl::ensure_file_blocked_with_read(path, cfg.dir_inherit_acl, true)?;
            }
        }

        let blocked = if path.exists() {
            acl::is_file_execute_blocked(path).unwrap_or(false)
        } else {
            false
        };

        let key = normalize_path_key(path);
        let mut updated_item = None;
        if let Ok(mut items) = self.inner.items.write() {
            for item in items.iter_mut() {
                if normalize_path_key(&item.path) == key {
                    item.acl_blocked = blocked;
                    item.status = if blocked {
                        ItemStatus::Blocked
                    } else {
                        ItemStatus::Detected
                    };
                    updated_item = Some(item.clone());
                }
            }
        }
        if let Some(item) = updated_item {
            self.emit_event(GuardEvent::ItemDetected {
                item,
                newly_blocked: blocked,
            });
        }

        if removed {
            self.append_log(BlockLogEntry::new(
                "User",
                "撤销白名单放行",
                normalize_path_display(path),
                "",
                0,
                "",
                if blocked { "已恢复阻断" } else { "已移除放行" },
            ));
        }
        Ok(())
    }

    pub fn get_block_logs(&self) -> Vec<BlockLogEntry> {
        read_block_logs_from(&self.inner.storage.block_log_file).unwrap_or_default()
    }

    pub fn clear_block_logs(&self) -> Result<(), String> {
        clear_block_logs_at(&self.inner.storage.block_log_file)
            .map_err(|e| format!("清空拦截日志失败: {}", e))
    }

    fn refresh_runtime_monitors(&self) -> Result<(), String> {
        self.stop_runtime_monitors();

        // Attempt to enable SeDebugPrivilege and SeBackupPrivilege/SeRestorePrivilege when running
        // elevated; non-admin invocations degrade cleanly (`Ok(false)` / `false`).
        let _ = etw_guard::try_enable_se_debug_privilege();
        let _ = acl::enable_backup_restore_privileges();

        let cfg = self.get_config();
        let watched_paths: Vec<PathBuf> = cfg
            .watched_dirs
            .iter()
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .collect();

        // 1. Apply directory-level or single-file ACLs while suppression guard is held
        {
            let _guard = SelfAclGuard::global(&self.inner, Duration::ZERO);
            for dir in &watched_paths {
                if cfg.dir_inherit_acl {
                    if let Err(e) = acl::apply_dir_inherit_block(dir) {
                        self.emit_event(GuardEvent::Warning {
                            message: format!(
                                "应用目录继承拦截 ACL 失败 ({}): {}",
                                dir.display(),
                                e
                            ),
                        });
                    }
                } else {
                    let _ = acl::remove_dir_inherit_block(dir);
                }
            }

            // Re-ensure whitelisted files keep explicit Allow override when dir_inherit_acl is active
            for wl in &cfg.whitelist {
                let p = PathBuf::from(&wl.path);
                if p.is_file() {
                    if let Ok(actual) = self.compute_sha256_allowing_temporary_read_unlock(&p)
                        && actual.eq_ignore_ascii_case(&wl.sha256)
                        && (acl::is_file_execute_blocked(&p).unwrap_or(true)
                            || acl::is_file_read_blocked(&p).unwrap_or(false))
                    {
                        let _ = acl::apply_file_allow(&p);
                    }
                }
            }
        }

        // 2. Start recursive ReadDirectoryChangesW watcher
        let weak_for_watcher: Weak<EngineInner> = Arc::downgrade(&self.inner);
        let watcher = DirWatcher::start(&watched_paths, move |ev| {
            let Some(inner) = weak_for_watcher.upgrade() else {
                return;
            };
            let engine = GuardEngine { inner };
            match ev {
                FsWatchEvent::AddedOrModified {
                    path,
                    is_rename_new,
                } => {
                    engine.handle_watcher_file_event(&path, is_rename_new);
                }
                FsWatchEvent::Removed { path } => {
                    engine.handle_watcher_removed(&path);
                }
                FsWatchEvent::DirAddedOrRenamed { dir } => {
                    engine.handle_watcher_dir_rescan(&dir);
                }
                FsWatchEvent::DirModified { dir } => {
                    engine.handle_watcher_dir_modified(&dir);
                }
                FsWatchEvent::Overflow { dir } => {
                    engine.emit_event(GuardEvent::WatcherOverflow {
                        dir: normalize_path_display(&dir),
                    });
                    engine.handle_watcher_dir_rescan(&dir);
                }
                FsWatchEvent::Error { dir, message } => {
                    engine.emit_event(GuardEvent::Warning {
                        message: format!("目录监控异常 ({}): {}", dir.display(), message),
                    });
                }
            }
        })?;

        if let Ok(mut w_guard) = self.inner.watcher.lock() {
            *w_guard = Some(watcher);
        }

        // 3. Start ETW Kernel-Process guard + startup snapshot scan
        if cfg.etw_enabled {
            let policy = GuardPolicy::from_config(&cfg);
            let weak_for_etw: Weak<EngineInner> = Arc::downgrade(&self.inner);
            let cb: etw_guard::EventCallback = Arc::new(move |ev| {
                let Some(inner) = weak_for_etw.upgrade() else {
                    return;
                };
                let engine = GuardEngine { inner };
                engine.handle_etw_event(ev);
            });

            let fp_snap = self.inner.fingerprints.read().ok().map(|g| g.clone());
            let _ = etw_guard::scan_running_processes_with_fingerprints(
                &policy,
                fp_snap.as_ref(),
                &cb,
            );
            if policy.hollowing_guard_enabled {
                let _ = etw_guard::scan_running_hollowing(&policy, fp_snap.as_ref(), &cb);
            }

            match EtwGuard::start_with_fingerprints(
                policy.clone(),
                Arc::clone(&self.inner.fingerprints),
                Arc::clone(&cb),
            ) {
                Ok(guard) => {
                    if let Ok(mut e_guard) = self.inner.etw.lock() {
                        *e_guard = Some(guard);
                    }
                    self.inner.etw_running.store(true, Ordering::SeqCst);
                }
                Err(err) => {
                    self.inner.etw_running.store(false, Ordering::SeqCst);
                    self.emit_event(GuardEvent::Warning {
                        message: format!(
                            "ETW 实时进程监控启动失败（已降级为进程快照轮询兜底）: {}",
                            err
                        ),
                    });
                    self.start_fallback_poller(cb);
                }
            }
        } else {
            self.inner.etw_running.store(false, Ordering::SeqCst);
        }

        // 4. Start periodic ACL anti-tamper patrol (fallback for watched root DACLs and tracked items)
        self.start_acl_patrol();

        Ok(())
    }

    fn start_acl_patrol(&self) {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);
        let weak = Arc::downgrade(&self.inner);
        let thread = thread::Builder::new()
            .name("we-acl-patrol".to_string())
            .spawn(move || {
                let slice = Duration::from_millis(100);
                while !stop_clone.load(Ordering::SeqCst) {
                    let mut slept = Duration::ZERO;
                    while slept < ACL_PATROL_INTERVAL {
                        if stop_clone.load(Ordering::SeqCst) {
                            return;
                        }
                        thread::sleep(slice);
                        slept += slice;
                    }
                    if stop_clone.load(Ordering::SeqCst) {
                        break;
                    }
                    let Some(inner) = weak.upgrade() else {
                        break;
                    };
                    let engine = GuardEngine { inner };
                    engine.run_acl_patrol_tick(&stop_clone);
                }
            })
            .ok();

        if let Ok(mut ap) = self.inner.acl_patrol.lock() {
            *ap = Some(FallbackPoller { stop_flag, thread });
        }
    }

    fn run_acl_patrol_tick(&self, stop_flag: &AtomicBool) {
        if stop_flag.load(Ordering::SeqCst) || !self.inner.protection_running.load(Ordering::SeqCst) {
            return;
        }
        let cfg = self.get_config();
        if !cfg.realtime_protection {
            return;
        }

        if cfg.dir_inherit_acl {
            for dir_str in &cfg.watched_dirs {
                if stop_flag.load(Ordering::SeqCst) {
                    return;
                }
                let dir = Path::new(dir_str);
                if !dir.is_dir() || self.is_path_acl_suppressed(dir) {
                    continue;
                }
                if matches!(acl::has_dir_inherit_block(dir), Ok(false)) {
                    self.heal_dir_acl(dir, "AclPatrol", true);
                }
            }
        }

        for mut item in self.get_items() {
            if stop_flag.load(Ordering::SeqCst) {
                return;
            }
            if !item.acl_blocked
                || item.status == ItemStatus::Allowed
                || cfg.find_whitelist_entry(&item.path).is_some()
                || !cfg
                    .watched_dirs
                    .iter()
                    .any(|w| is_path_under_dir(&item.path, Path::new(w)))
                || !item.path.is_file()
                || self.is_path_acl_suppressed(&item.path)
            {
                continue;
            }
            if matches!(acl::is_file_execute_blocked(&item.path), Ok(false))
                || (cfg.deny_read_on_executables
                    && matches!(acl::is_file_read_blocked(&item.path), Ok(false)))
            {
                self.heal_file_acl(&mut item, "AclPatrol");
            }
        }

        if cfg.etw_enabled && cfg.hollowing_guard_enabled && !stop_flag.load(Ordering::SeqCst) {
            let policy = GuardPolicy::from_config(&cfg);
            let fp_snap = self.inner.fingerprints.read().ok().map(|g| g.clone());
            let weak_for_cb = Arc::downgrade(&self.inner);
            let cb: etw_guard::EventCallback = Arc::new(move |ev| {
                if let Some(inner) = weak_for_cb.upgrade() {
                    let engine = GuardEngine { inner };
                    engine.handle_etw_event(ev);
                }
            });
            let _ = etw_guard::scan_running_hollowing(&policy, fp_snap.as_ref(), &cb);
        }
    }

    fn start_fallback_poller(&self, cb: etw_guard::EventCallback) {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);
        let weak = Arc::downgrade(&self.inner);
        let thread = thread::Builder::new()
            .name("we-proc-fallback".to_string())
            .spawn(move || {
                while !stop_clone.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(250));
                    if stop_clone.load(Ordering::SeqCst) {
                        break;
                    }
                    let Some(inner) = weak.upgrade() else {
                        break;
                    };
                    let cfg = inner
                        .config
                        .read()
                        .map(|c| c.clone())
                        .unwrap_or_default();
                    let policy = GuardPolicy::from_config(&cfg);
                    let fp_snap = inner.fingerprints.read().ok().map(|g| g.clone());
                    let _ = etw_guard::scan_running_processes_with_fingerprints(
                        &policy,
                        fp_snap.as_ref(),
                        &cb,
                    );
                    if policy.hollowing_guard_enabled {
                        let _ = etw_guard::scan_running_hollowing(&policy, fp_snap.as_ref(), &cb);
                    }
                }
            })
            .ok();

        if let Ok(mut fp) = self.inner.fallback_poller.lock() {
            *fp = Some(FallbackPoller { stop_flag, thread });
        }
    }

    fn stop_runtime_monitors(&self) {
        if let Ok(mut ap) = self.inner.acl_patrol.lock()
            && let Some(mut patrol) = ap.take()
        {
            patrol.stop();
        }
        if let Ok(mut fp) = self.inner.fallback_poller.lock()
            && let Some(mut poller) = fp.take()
        {
            poller.stop();
        }
        if let Ok(mut etw) = self.inner.etw.lock()
            && let Some(mut guard) = etw.take()
        {
            guard.stop();
        }
        self.inner.etw_running.store(false, Ordering::SeqCst);

        if let Ok(mut w) = self.inner.watcher.lock()
            && let Some(mut watcher) = w.take()
        {
            watcher.stop();
        }
    }

    fn sync_etw_policy(&self) {
        let cfg = self.get_config();
        let policy = GuardPolicy::from_config(&cfg);
        if let Ok(e_guard) = self.inner.etw.lock()
            && let Some(ref guard) = *e_guard
        {
            guard.update_policy(policy);
        }
    }

    fn handle_etw_event(&self, ev: GuardEvent) {
        match &ev {
            GuardEvent::ProcessBlocked { entry } => {
                self.append_log(entry.clone());
                let target_key = normalize_path_key(&entry.target_path);
                if let Ok(mut items) = self.inner.items.write() {
                    for item in items.iter_mut() {
                        if normalize_path_key(&item.path) == target_key {
                            item.status = ItemStatus::Intercepted;
                        }
                    }
                }
            }
            GuardEvent::WhitelistTampered {
                path,
                old_sha256,
                new_sha256,
            } => {
                let target_p = Path::new(path);
                let cfg = self.get_config();
                self.refresh_fingerprint_for_path(target_p);
                {
                    let _guard = SelfAclGuard::for_path(&self.inner, target_p, SELF_ACL_COOLDOWN);
                    let _ = acl::ensure_file_blocked_with_read(
                        target_p,
                        false,
                        cfg.deny_read_on_executables,
                    );
                }
                self.handle_tampered_whitelist_record("ETW", target_p, old_sha256, new_sha256);
                return;
            }
            _ => {}
        }
        self.emit_event(ev);
    }

    fn handle_watcher_file_event(&self, path: &Path, is_rename_new: bool) {
        if !path.is_file() {
            return;
        }
        let cfg = self.get_config();

        // 1. Check whitelist anti-tamper first (even if file extension was changed or bytes corrupted)
        if let Some(wl) = cfg.find_whitelist_entry(path) {
            if let Ok(new_sha) = scanner::compute_sha256(path)
                && !new_sha.is_empty()
                && !wl.sha256.eq_ignore_ascii_case(&new_sha)
            {
                self.refresh_fingerprint_for_path(path);
                {
                    let _guard = SelfAclGuard::for_path(&self.inner, path, SELF_ACL_COOLDOWN);
                    let _ = acl::ensure_file_blocked_with_read(
                        path,
                        false,
                        cfg.deny_read_on_executables,
                    );
                }
                let old_sha = wl.sha256.clone();
                self.handle_tampered_whitelist_record("Watcher", path, &old_sha, &new_sha);

                let mut item = scanner::scan_single_file(path, &cfg.watched_dirs, &cfg)
                    .unwrap_or_else(|| {
                        let wp = discovery::resolve_wallpaper_for_file(path, &cfg.watched_dirs);
                        DetectedItem {
                            id: normalize_path_key(path),
                            path: PathBuf::from(normalize_path_display(path)),
                            file_name: path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default(),
                            extension: path
                                .extension()
                                .map(|e| e.to_string_lossy().to_ascii_lowercase())
                                .unwrap_or_default(),
                            wallpaper_id: wp.id,
                            wallpaper_title: wp.title,
                            wallpaper_type: wp.wallpaper_type,
                            category: crate::config::FileCategory::DisguisedPe,
                            status: ItemStatus::Tampered,
                            sha256: new_sha,
                            signature: crate::config::SignatureStatus::Unknown,
                            size_bytes: std::fs::metadata(path).map(|m| m.len()).unwrap_or(0),
                            modified_at: crate::config::now_timestamp_string(),
                            modified_epoch_secs: 0,
                            is_hidden_or_system: false,
                            acl_blocked: true,
                            detected_at: crate::config::now_timestamp_string(),
                        }
                    });
                item.status = ItemStatus::Tampered;
                item.acl_blocked = acl::is_file_execute_blocked(path).unwrap_or(true);
                self.upsert_item(item.clone());
                self.emit_event(GuardEvent::ItemDetected {
                    item,
                    newly_blocked: true,
                });
                return;
            }
        }

        // 2. Normal executable / disguised PE / script scan
        let path_key = normalize_path_key(path);
        let existing_by_path = self
            .get_items()
            .into_iter()
            .find(|old| normalize_path_key(&old.path) == path_key);

        if !is_rename_new && existing_by_path.is_none() && self.is_global_acl_active() {
            return;
        }

        let Some(mut item) = scanner::scan_single_file(path, &cfg.watched_dirs, &cfg) else {
            // Non-admin processes cannot read DisguisedPe MZ/PE headers once FILE_READ_DATA is denied;
            // keep existing tracked item/fingerprint and run self-heal checks instead of removing it.
            let read_locked_on_disk = path.is_file()
                && (acl::is_file_read_blocked(path).unwrap_or(false)
                    || matches!(
                        scanner::open_file_for_read(path),
                        Err(ref e) if e.kind() == std::io::ErrorKind::PermissionDenied
                    ));
            if read_locked_on_disk && let Some(mut tracked) = existing_by_path {
                if cfg.find_whitelist_entry(path).is_none() {
                    self.ensure_fingerprint_cached(path);
                    let protect_active = self.inner.protection_running.load(Ordering::SeqCst)
                        || cfg.realtime_protection;
                    if protect_active
                        && !self.is_path_acl_suppressed(path)
                        && (matches!(acl::is_file_execute_blocked(path), Ok(false))
                            || (cfg.deny_read_on_executables
                                && matches!(acl::is_file_read_blocked(path), Ok(false))))
                    {
                        self.heal_file_acl(&mut tracked, "Watcher");
                    }
                }
                return;
            }
            // If file used to be in detected list and was overwritten with non-PE harmless content, remove.
            self.handle_watcher_removed(path);
            return;
        };

        if !cfg.include_dlls && item.category.is_dll_like() {
            return;
        }

        if let Some(ref old) = existing_by_path {
            preserve_read_locked_item_metadata(&mut item, old, &cfg);
        }

        let protect_active = self.inner.protection_running.load(Ordering::SeqCst) || cfg.realtime_protection;
        let suppressed = self.is_path_acl_suppressed(&item.path);
        let existing_same = existing_by_path.filter(|old| {
            old.size_bytes == item.size_bytes
                && (old.sha256 == item.sha256
                    || ((old.sha256.is_empty() || item.sha256.is_empty())
                        && old.modified_epoch_secs == item.modified_epoch_secs))
        });

        if item.status == ItemStatus::Allowed {
            if !suppressed
                && (acl::is_file_execute_blocked(&item.path).unwrap_or(true)
                    || acl::is_file_read_blocked(&item.path).unwrap_or(false))
            {
                let _guard = SelfAclGuard::for_path(&self.inner, &item.path, SELF_ACL_COOLDOWN);
                let _ = acl::apply_file_allow(&item.path);
            }
            self.remove_fingerprint_for_path(&item.path);
            item.acl_blocked = false;
            self.upsert_item(item.clone());
            if existing_same.is_none() || is_rename_new {
                self.emit_event(GuardEvent::ItemDetected {
                    item,
                    newly_blocked: false,
                });
            }
            return;
        }

        if self.is_disposal_suppressed(&item.path) {
            return;
        }

        // Only suppress ACL self-healing / redundant re-locking on already-tracked unchanged files;
        // newly landed or renamed files MUST still be blocked immediately even during cooldown.
        if suppressed && existing_same.is_some() && !is_rename_new {
            return;
        }

        let was_previously_blocked = existing_same.as_ref().is_some_and(|old| old.acl_blocked);
        let exec_missing = matches!(acl::is_file_execute_blocked(&item.path), Ok(false));
        let read_missing = cfg.deny_read_on_executables
            && matches!(acl::is_file_read_blocked(&item.path), Ok(false));
        if !suppressed
            && protect_active
            && !is_rename_new
            && was_previously_blocked
            && cfg.find_whitelist_entry(&item.path).is_none()
            && (exec_missing || read_missing)
        {
            self.heal_file_acl(&mut item, "Watcher");
            return;
        }

        if existing_same.is_none() || is_rename_new {
            self.refresh_fingerprint_for_path(&item.path);
        } else {
            self.ensure_fingerprint_cached(&item.path);
        }

        let mut newly_blocked = false;
        let mut read_locked_now = false;
        if protect_active {
            let had_read_lock = cfg.deny_read_on_executables
                && acl::is_file_read_blocked(&item.path).unwrap_or(false);
            let _guard = SelfAclGuard::for_path(&self.inner, &item.path, SELF_ACL_COOLDOWN);
            if let Ok(outcome) = acl::ensure_file_blocked_with_read(
                &item.path,
                cfg.dir_inherit_acl,
                cfg.deny_read_on_executables,
            ) {
                newly_blocked = existing_same.is_none()
                    || is_rename_new
                    || matches!(outcome, acl::AclBlockOutcome::AppliedExplicitBlock);
                read_locked_now = cfg.deny_read_on_executables
                    && !had_read_lock
                    && acl::is_file_read_blocked(&item.path).unwrap_or(false);
            }
        }

        item.acl_blocked = acl::is_file_execute_blocked(&item.path).unwrap_or(protect_active);
        if item.acl_blocked {
            item.status = ItemStatus::Blocked;
        }

        self.upsert_item(item.clone());

        if existing_same.is_none() || is_rename_new {
            if item.acl_blocked {
                self.append_log(BlockLogEntry::new(
                    "Watcher",
                    if is_rename_new {
                        "重命名/移入拦截"
                    } else {
                        "新增落地拦截"
                    },
                    normalize_path_display(&item.path),
                    "",
                    0,
                    "",
                    format!("类别: {} | SHA-256: {}", item.category.label(), item.sha256),
                ));
            }
            if read_locked_now {
                self.append_log(BlockLogEntry::new(
                    "Watcher",
                    BlockAction::ReadLockApplied.label(),
                    normalize_path_display(&item.path),
                    "",
                    0,
                    "",
                    "已对新增未放行目标施加 FILE_READ_DATA 防拷贝锁",
                ));
            }
            self.emit_event(GuardEvent::ItemDetected {
                item,
                newly_blocked,
            });
        }
    }

    fn handle_watcher_removed(&self, path: &Path) {
        self.remove_fingerprint_for_path(path);
        let key = normalize_path_key(path);
        let removed = if let Ok(mut items) = self.inner.items.write() {
            let before = items.len();
            items.retain(|i| normalize_path_key(&i.path) != key);
            items.len() != before
        } else {
            false
        };
        if removed {
            self.emit_event(GuardEvent::ItemRemoved {
                path: normalize_path_display(path),
            });
        }
    }

    fn handle_watcher_dir_rescan(&self, dir: &Path) {
        if !dir.is_dir() {
            return;
        }
        let cfg = self.get_config();
        let prev_items_map: HashMap<String, DetectedItem> = self
            .get_items()
            .into_iter()
            .map(|i| (normalize_path_key(&i.path), i))
            .collect();
        let scanned = scan_subtree_with_watched_dirs(dir, &cfg);
        let protect_active = self.inner.protection_running.load(Ordering::SeqCst) || cfg.realtime_protection;

        for mut item in scanned {
            let item_key = normalize_path_key(&item.path);
            let prev = prev_items_map.get(&item_key);
            if let Some(old) = prev {
                preserve_read_locked_item_metadata(&mut item, old, &cfg);
            }
            if !cfg.include_dlls && item.category.is_dll_like() && item.status != ItemStatus::Tampered {
                continue;
            }
            let already_tracked = prev.is_some_and(|old| {
                old.size_bytes == item.size_bytes
                    && (old.sha256 == item.sha256
                        || ((old.sha256.is_empty() || item.sha256.is_empty())
                            && old.modified_epoch_secs == item.modified_epoch_secs))
            });
            if item.status == ItemStatus::Allowed {
                if acl::is_file_execute_blocked(&item.path).unwrap_or(true)
                    || acl::is_file_read_blocked(&item.path).unwrap_or(false)
                {
                    let _guard =
                        SelfAclGuard::for_path(&self.inner, &item.path, SELF_ACL_COOLDOWN);
                    let _ = acl::apply_file_allow(&item.path);
                }
                self.remove_fingerprint_for_path(&item.path);
                item.acl_blocked = false;
            } else if item.status == ItemStatus::Tampered {
                let expected = cfg
                    .find_whitelist_entry(&item.path)
                    .map(|e| e.sha256.clone())
                    .unwrap_or_default();
                self.refresh_fingerprint_for_path(&item.path);
                {
                    let _guard =
                        SelfAclGuard::for_path(&self.inner, &item.path, SELF_ACL_COOLDOWN);
                    let _ = acl::ensure_file_blocked_with_read(
                        &item.path,
                        false,
                        cfg.deny_read_on_executables,
                    );
                }
                item.acl_blocked = true;
                self.handle_tampered_whitelist_record("Watcher", &item.path, &expected, &item.sha256);
            } else if protect_active {
                if !already_tracked {
                    self.refresh_fingerprint_for_path(&item.path);
                } else {
                    self.ensure_fingerprint_cached(&item.path);
                }
                {
                    let _guard =
                        SelfAclGuard::for_path(&self.inner, &item.path, SELF_ACL_COOLDOWN);
                    let _ = acl::ensure_file_blocked_with_read(
                        &item.path,
                        cfg.dir_inherit_acl,
                        cfg.deny_read_on_executables,
                    );
                }
                item.acl_blocked = acl::is_file_execute_blocked(&item.path).unwrap_or(true);
                if item.acl_blocked {
                    item.status = ItemStatus::Blocked;
                }
            }
            self.upsert_item(item.clone());
            if !already_tracked {
                self.emit_event(GuardEvent::ItemDetected {
                    item: item.clone(),
                    newly_blocked: item.acl_blocked,
                });
            }
        }
    }

    fn handle_watcher_dir_modified(&self, dir: &Path) {
        if !dir.is_dir() || self.is_path_acl_suppressed(dir) {
            return;
        }
        let cfg = self.get_config();
        let protect_active =
            self.inner.protection_running.load(Ordering::SeqCst) || cfg.realtime_protection;
        if !protect_active || !cfg.dir_inherit_acl {
            return;
        }
        let is_watched_root = cfg
            .watched_dirs
            .iter()
            .any(|w| normalize_path_key(dir) == normalize_path_key(Path::new(w)));
        let in_watched_scope = is_watched_root
            || cfg
                .watched_dirs
                .iter()
                .any(|w| is_path_under_dir(dir, Path::new(w)));
        if !in_watched_scope {
            return;
        }
        let missing = if is_watched_root {
            matches!(acl::has_dir_inherit_block(dir), Ok(false))
        } else {
            matches!(acl::has_effective_dir_inherit_block(dir), Ok(false))
        };
        if missing {
            self.heal_dir_acl(dir, "Watcher", is_watched_root);
        }
    }

    fn heal_dir_acl(&self, dir: &Path, source: &str, require_explicit_root: bool) {
        let heal_result: Option<(bool, String)> = {
            let Ok(_heal_lock) = self.inner.acl_heal_lock.lock() else {
                return;
            };
            if self.is_path_acl_suppressed(dir) || !dir.is_dir() {
                return;
            }
            if !self.inner.protection_running.load(Ordering::SeqCst) {
                return;
            }
            let cfg = self.get_config();
            if !cfg.realtime_protection || !cfg.dir_inherit_acl {
                return;
            }
            let still_missing = if require_explicit_root {
                matches!(acl::has_dir_inherit_block(dir), Ok(false))
            } else {
                matches!(acl::has_effective_dir_inherit_block(dir), Ok(false))
            };
            if !still_missing {
                return;
            }

            let _guard = SelfAclGuard::for_prefix(&self.inner, dir, SELF_ACL_COOLDOWN);
            match acl::apply_dir_inherit_block(dir) {
                Ok(()) => {
                    let verified = if require_explicit_root {
                        acl::has_dir_inherit_block(dir).unwrap_or(false)
                    } else {
                        acl::has_effective_dir_inherit_block(dir).unwrap_or(false)
                    };
                    for mut item in self.get_items() {
                        if is_path_under_dir(&item.path, dir)
                            && item.status != ItemStatus::Allowed
                            && cfg.find_whitelist_entry(&item.path).is_none()
                            && item.path.is_file()
                            && (matches!(acl::is_file_execute_blocked(&item.path), Ok(false))
                                || (cfg.deny_read_on_executables
                                    && matches!(acl::is_file_read_blocked(&item.path), Ok(false))))
                        {
                            self.ensure_fingerprint_cached(&item.path);
                            if acl::ensure_file_blocked_with_read(
                                &item.path,
                                true,
                                cfg.deny_read_on_executables,
                            )
                            .is_ok()
                            {
                                item.acl_blocked =
                                    acl::is_file_execute_blocked(&item.path).unwrap_or(true);
                                if item.acl_blocked && item.status != ItemStatus::Tampered {
                                    item.status = ItemStatus::Blocked;
                                }
                                self.upsert_item(item);
                            }
                        }
                    }
                    let details = if verified {
                        "检测到目录继承拒绝执行 ACE 被移除，已自动自愈重加 Everyone Deny FILE_EXECUTE (OI|IO)".to_string()
                    } else {
                        "检测到目录 ACL 被篡改，尝试重加后校验仍未生效".to_string()
                    };
                    Some((verified, details))
                }
                Err(err) => Some((
                    false,
                    format!("检测到目录 ACL 被篡改，自动重加 Deny FILE_EXECUTE 失败: {}", err),
                )),
            }
        };

        if let Some((restored, details)) = heal_result {
            let disp = normalize_path_display(dir);
            self.append_log(BlockLogEntry::new(
                source,
                "ACL防篡改修复",
                &disp,
                "",
                0,
                "",
                details.clone(),
            ));
            self.emit_event(GuardEvent::AclTampered {
                path: PathBuf::from(disp),
                restored,
                details,
            });
        }
    }

    fn heal_file_acl(&self, item: &mut DetectedItem, source: &str) {
        let path = item.path.clone();
        let heal_result: Option<(&'static str, bool, String)> = {
            let Ok(_heal_lock) = self.inner.acl_heal_lock.lock() else {
                return;
            };
            if self.is_path_acl_suppressed(&path) || !path.is_file() {
                return;
            }
            if !self.inner.protection_running.load(Ordering::SeqCst) {
                return;
            }
            let cfg = self.get_config();
            if !cfg.realtime_protection || cfg.find_whitelist_entry(&path).is_some() {
                return;
            }
            let exec_missing = matches!(acl::is_file_execute_blocked(&path), Ok(false));
            let read_missing = cfg.deny_read_on_executables
                && matches!(acl::is_file_read_blocked(&path), Ok(false));
            if !exec_missing && !read_missing {
                return;
            }

            let action_label = if !exec_missing && read_missing {
                BlockAction::ReadLockHealed.label()
            } else {
                BlockAction::AclTamperedHealed.label()
            };

            self.ensure_fingerprint_cached(&path);
            let _guard = SelfAclGuard::for_path(&self.inner, &path, SELF_ACL_COOLDOWN);
            match acl::ensure_file_blocked_with_read(
                &path,
                cfg.dir_inherit_acl,
                cfg.deny_read_on_executables,
            ) {
                Ok(_) => {
                    let exec_ok = acl::is_file_execute_blocked(&path).unwrap_or(false);
                    let read_ok = !cfg.deny_read_on_executables
                        || acl::is_file_read_blocked(&path).unwrap_or(false);
                    let restored = exec_ok && read_ok;
                    let details = match (restored, !exec_missing && read_missing) {
                        (true, true) => {
                            "检测到保护文件 Deny FILE_READ_DATA 锁读 ACL 被剥离，已自动自愈重锁"
                                .to_string()
                        }
                        (true, false) => {
                            "检测到保护文件 Deny FILE_EXECUTE ACL 被剥离，已自动自愈重锁"
                                .to_string()
                        }
                        (false, _) => "检测到保护文件 ACL 被篡改，尝试重锁后校验仍未生效".to_string(),
                    };
                    Some((action_label, restored, details))
                }
                Err(err) => Some((
                    action_label,
                    false,
                    format!("检测到保护文件 ACL 被篡改，自动重锁失败: {}", err),
                )),
            }
        };

        if let Some((action_label, restored, details)) = heal_result {
            let exec_blocked = acl::is_file_execute_blocked(&path).unwrap_or(restored);
            item.acl_blocked = exec_blocked;
            if exec_blocked && item.status != ItemStatus::Tampered {
                item.status = ItemStatus::Blocked;
            } else if !exec_blocked && item.status == ItemStatus::Blocked {
                item.status = ItemStatus::Detected;
            }
            self.upsert_item(item.clone());

            let disp = normalize_path_display(&path);
            self.append_log(BlockLogEntry::new(
                source,
                action_label,
                &disp,
                "",
                0,
                "",
                details.clone(),
            ));
            self.emit_event(GuardEvent::AclTampered {
                path: PathBuf::from(disp),
                restored,
                details,
            });
        }
    }

    fn handle_tampered_whitelist_record(
        &self,
        source: &str,
        path: &Path,
        old_sha256: &str,
        new_sha256: &str,
    ) {
        let removed = {
            if let Ok(mut cfg) = self.inner.config.write() {
                let removed = cfg.remove_whitelist(path);
                if removed {
                    let _ = cfg.save_to(&self.inner.storage.config_file);
                }
                removed
            } else {
                false
            }
        };
        if removed {
            self.sync_etw_policy();
        }

        let disp = normalize_path_display(path);
        self.append_log(BlockLogEntry::new(
            source,
            "白名单篡改自动重锁",
            &disp,
            "",
            0,
            "",
            format!("原哈希 {} -> 新哈希 {}", old_sha256, new_sha256),
        ));
        self.emit_event(GuardEvent::WhitelistTampered {
            path: disp,
            old_sha256: old_sha256.to_string(),
            new_sha256: new_sha256.to_string(),
        });
    }

    fn remove_item_and_whitelist(&self, path: &Path, action_label: &str) {
        self.remove_fingerprint_for_path(path);
        let key = normalize_path_key(path);
        if let Ok(mut items) = self.inner.items.write() {
            items.retain(|i| normalize_path_key(&i.path) != key);
        }
        if let Ok(mut cfg) = self.inner.config.write()
            && cfg.remove_whitelist(path)
        {
            let _ = cfg.save_to(&self.inner.storage.config_file);
        }
        self.sync_etw_policy();

        let disp = normalize_path_display(path);
        self.append_log(BlockLogEntry::new("User", action_label, &disp, "", 0, "", ""));
        self.emit_event(GuardEvent::ItemRemoved { path: disp });
    }

    fn upsert_item(&self, item: DetectedItem) {
        let key = normalize_path_key(&item.path);
        if let Ok(mut items) = self.inner.items.write() {
            if let Some(pos) = items.iter().position(|x| normalize_path_key(&x.path) == key) {
                items[pos] = item;
            } else {
                items.push(item);
                items.sort_by(|a, b| {
                    a.wallpaper_id
                        .cmp(&b.wallpaper_id)
                        .then_with(|| a.file_name.to_lowercase().cmp(&b.file_name.to_lowercase()))
                });
            }
        }
    }

    fn append_log(&self, entry: BlockLogEntry) {
        let max_entries = self.get_config().max_log_entries;
        let _ = append_block_log_to(&self.inner.storage.block_log_file, &entry, max_entries);
    }

    fn emit_event(&self, ev: GuardEvent) {
        if let Ok(mut queue) = self.inner.events.lock() {
            if queue.len() >= MAX_EVENT_QUEUE {
                queue.pop_front();
            }
            queue.push_back(ev.clone());
        }

        if let Ok(listeners) = self.inner.listeners.lock() {
            for listener in listeners.iter() {
                listener(&ev);
            }
        }

        if let Ok(target) = self.inner.notify_target.lock()
            && let Some(ref t) = *target
            && t.hwnd_raw != 0
        {
            unsafe {
                let _ = PostMessageW(
                    Some(HWND(t.hwnd_raw as *mut c_void)),
                    t.msg_id,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        }
    }
}

fn scan_subtree_with_watched_dirs(dir: &Path, cfg: &AppConfig) -> Vec<DetectedItem> {
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let index = discovery::build_wallpaper_index(&cfg.watched_dirs);
    let mut items = Vec::new();
    let mut stack = vec![dir.to_path_buf()];

    while let Some(current) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(smeta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            let is_reparse = (smeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                || smeta.file_type().is_symlink();
            if smeta.is_dir() {
                if !is_reparse {
                    stack.push(path);
                }
                continue;
            }
            // Also scan file symlinks/hardlinks via std::fs::metadata, while avoiding dir loops.
            let is_target_file = if smeta.is_file() {
                true
            } else {
                std::fs::metadata(&path).map(|m| m.is_file()).unwrap_or(false)
            };
            if is_target_file {
                if let Some(item) =
                    scanner::scan_single_file_with_index(&path, &cfg.watched_dirs, cfg, Some(&index))
                {
                    items.push(item);
                }
            }
        }
    }
    items
}

fn preserve_read_locked_item_metadata(
    item: &mut DetectedItem,
    prev: &DetectedItem,
    cfg: &AppConfig,
) {
    if item.sha256.is_empty()
        && item.size_bytes == prev.size_bytes
        && item.modified_epoch_secs == prev.modified_epoch_secs
        && acl::is_file_read_blocked(&item.path).unwrap_or(false)
    {
        item.sha256 = prev.sha256.clone();
        if matches!(item.signature, crate::config::SignatureStatus::Unknown) {
            item.signature = prev.signature.clone();
        }
        if let Some(wl) = cfg.find_whitelist_entry(&item.path)
            && !item.sha256.is_empty()
            && wl.sha256.eq_ignore_ascii_case(&item.sha256)
        {
            item.status = ItemStatus::Allowed;
        }
    }
}

fn build_or_preserve_sig(
    item: &DetectedItem,
    prev_fp: Option<&TrackedFileSig>,
) -> Option<TrackedFileSig> {
    if let Some(sig) = etw_guard::build_sig_for_file(&item.path) {
        return Some(sig);
    }
    if acl::is_file_read_blocked(&item.path).unwrap_or(false)
        && let Some(sig) = prev_fp
        && sig.file_size == item.size_bytes
    {
        return Some(sig.clone());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_engine_scan_block_allow_tamper_quarantine_and_restore() {
        let base = std::env::temp_dir().join(format!(
            "we_exec_guard_engine_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let watched = base.join("431960");
        let wp = watched.join("1551961057");
        fs::create_dir_all(&wp).unwrap();
        fs::write(
            wp.join("project.json"),
            r#"{"title":"Test Engine","type":"application"}"#,
        )
        .unwrap();

        let test_exe = wp.join("tool.exe");
        let sys_exe = Path::new(r"C:\Windows\System32\whoami.exe");
        if sys_exe.exists() {
            fs::copy(sys_exe, &test_exe).unwrap();
        } else {
            let mut pe = vec![0u8; 0x90];
            pe[0] = b'M';
            pe[1] = b'Z';
            pe[60..64].copy_from_slice(&0x80u32.to_le_bytes());
            pe[0x80..0x84].copy_from_slice(b"PE\0\0");
            fs::write(&test_exe, pe).unwrap();
        }

        let storage = StoragePaths {
            config_file: base.join("data").join("config.json"),
            block_log_file: base.join("data").join("block_log.json"),
            quarantine_dir: base.join("data").join("Quarantine"),
            quarantine_manifest: base.join("data").join("Quarantine").join("manifest.json"),
        };

        let engine = GuardEngine::with_storage(storage);
        engine
            .update_preferences(Some(true), Some(false), Some(false), Some(false), Some(true))
            .unwrap();
        // Exercise exec-only mode here so direct fs::read/compute_sha256 works without SeBackupPrivilege;
        // deny_read_on_executables = true is dedicatedly covered in test_engine_deny_read_lock_and_self_heal_and_fingerprints.
        engine.set_deny_read_on_executables(false).unwrap();
        engine.add_watched_dir(&watched).unwrap();
        engine.start_protection().unwrap();

        let items = engine.scan_all();
        assert_eq!(items.len(), 1);
        assert!(items[0].acl_blocked);
        assert_eq!(items[0].status, ItemStatus::Blocked);

        // Allow -> unblocked
        let wl = engine.allow_item(&test_exe, "trusted").unwrap();
        assert!(!acl::is_file_execute_blocked(&test_exe).unwrap());
        assert!(engine.get_config().is_whitelisted(&test_exe, &wl.sha256));

        // Tamper file -> watcher/scan must auto-invalidate whitelist & re-block
        let mut modified = fs::read(&test_exe).unwrap();
        modified.extend_from_slice(b"TAMPER");
        fs::write(&test_exe, modified).unwrap();
        thread::sleep(Duration::from_millis(250));

        let after_tamper = engine.scan_all();
        assert_eq!(after_tamper.len(), 1);
        assert!(acl::is_file_execute_blocked(&test_exe).unwrap());
        assert!(engine.get_config().find_whitelist_entry(&test_exe).is_none());

        // Quarantine & restore
        let orig_sha = scanner::compute_sha256(&test_exe).unwrap();
        let qrec = engine.quarantine_item(&test_exe, "test").unwrap();
        assert!(!test_exe.exists());
        assert_eq!(engine.list_quarantine().unwrap().len(), 1);

        engine.restore_quarantined_item(&qrec.id).unwrap();
        assert!(test_exe.exists());
        assert_eq!(scanner::compute_sha256(&test_exe).unwrap(), orig_sha);
        assert!(acl::is_file_execute_blocked(&test_exe).unwrap());

        engine.pause_protection(true).unwrap();
        assert!(!acl::is_file_execute_blocked(&test_exe).unwrap());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_engine_acl_tamper_self_heal_and_no_false_loop() {
        let base = std::env::temp_dir().join(format!(
            "we_exec_guard_acl_heal_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let watched = base.join("431960");
        let wp = watched.join("200001");
        fs::create_dir_all(&wp).unwrap();
        fs::write(
            wp.join("project.json"),
            r#"{"title":"Test Heal","type":"application"}"#,
        )
        .unwrap();

        let test_exe = wp.join("payload.exe");
        let mut pe = vec![0u8; 0x90];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        fs::write(&test_exe, &pe).unwrap();

        let storage = StoragePaths {
            config_file: base.join("data").join("config.json"),
            block_log_file: base.join("data").join("block_log.json"),
            quarantine_dir: base.join("data").join("Quarantine"),
            quarantine_manifest: base.join("data").join("Quarantine").join("manifest.json"),
        };

        let engine = GuardEngine::with_storage(storage);
        // Querying SeDebugPrivilege status must never panic in non-elevated environments
        let _ = engine.is_se_debug_enabled();

        engine
            .update_preferences(Some(true), Some(false), Some(false), Some(false), Some(true))
            .unwrap();
        engine.add_watched_dir(&watched).unwrap();
        engine.start_protection().unwrap();

        let items = engine.scan_all();
        assert_eq!(items.len(), 1);
        assert!(acl::has_dir_inherit_block(&watched).unwrap());
        assert!(acl::is_file_execute_blocked(&test_exe).unwrap());

        // Drain startup events
        thread::sleep(Duration::from_millis(100));
        let _ = engine.drain_events();

        // 1. Simulate real ACL strip on tracked executable (disable inheritance + remove Everyone Deny)
        // -> Watcher (`FILE_NOTIFY_CHANGE_SECURITY`) / AclPatrol must self-heal + emit AclTampered
        let inh_status = std::process::Command::new("icacls")
            .arg(&test_exe)
            .arg("/inheritance:d")
            .status()
            .expect("invoke icacls /inheritance:d");
        assert!(inh_status.success());
        let rem_status = std::process::Command::new("icacls")
            .arg(&test_exe)
            .args(["/remove:d", "*S-1-1-0"])
            .status()
            .expect("invoke icacls /remove:d *S-1-1-0");
        assert!(rem_status.success());
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut saw_file_tamper = false;
        while Instant::now() < deadline {
            for ev in engine.drain_events() {
                if let GuardEvent::AclTampered { path, restored, .. } = ev {
                    if normalize_path_key(&path) == normalize_path_key(&test_exe) && restored {
                        saw_file_tamper = true;
                    }
                }
            }
            if saw_file_tamper && acl::is_file_execute_blocked(&test_exe).unwrap_or(false) {
                break;
            }
            thread::sleep(Duration::from_millis(80));
        }
        assert!(
            saw_file_tamper,
            "expected GuardEvent::AclTampered when file block ACL was stripped"
        );
        assert!(acl::is_file_execute_blocked(&test_exe).unwrap());
        assert!(
            engine
                .get_block_logs()
                .iter()
                .any(|l| l.action == "ACL防篡改修复"),
            "expected ACL tamper heal log entry"
        );

        // 1b. R5.3c attack on fresh inherited file: grant explicit non-Everyone Allow (leaving inherited
        // Everyone Deny untouched) -> switch to inherit-only mode so file carries inherited Deny only,
        // then confirm explicit non-Everyone Allow triggers self-heal by inserting explicit index-0 Deny.
        engine.set_deny_read_on_executables(false).unwrap();
        let fresh_inherited = wp.join("fresh_inherited.exe");
        fs::write(&fresh_inherited, &pe).unwrap();
        thread::sleep(Duration::from_millis(200));
        assert!(acl::is_file_execute_blocked(&fresh_inherited).unwrap());
        let _ = engine.drain_events();

        let grant_arg = match std::env::var("USERNAME") {
            Ok(u) if !u.trim().is_empty() => format!("{}:RX", u.trim()),
            _ => "*S-1-5-32-545:RX".to_string(),
        };
        let grant_status = std::process::Command::new("icacls")
            .arg(&fresh_inherited)
            .args(["/grant", &grant_arg])
            .status()
            .expect("invoke icacls /grant");
        assert!(grant_status.success());

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut saw_non_everyone_tamper = false;
        while Instant::now() < deadline {
            for ev in engine.drain_events() {
                if let GuardEvent::AclTampered { path, restored, .. } = ev
                    && normalize_path_key(&path) == normalize_path_key(&fresh_inherited)
                    && restored
                {
                    saw_non_everyone_tamper = true;
                }
            }
            if saw_non_everyone_tamper
                && acl::is_file_execute_blocked(&fresh_inherited).unwrap_or(false)
            {
                break;
            }
            thread::sleep(Duration::from_millis(80));
        }
        assert!(
            saw_non_everyone_tamper,
            "R5.3c explicit non-Everyone Allow must trigger self-heal and GuardEvent::AclTampered"
        );
        assert!(acl::is_file_execute_blocked(&fresh_inherited).unwrap());

        // 2. Strip ACL on watched root directory -> AclPatrol fallback must restore root inherit ACE
        acl::remove_dir_inherit_block(&watched).unwrap();
        assert!(!acl::has_dir_inherit_block(&watched).unwrap());
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut saw_root_tamper = false;
        while Instant::now() < deadline {
            for ev in engine.drain_events() {
                if let GuardEvent::AclTampered { path, restored, .. } = ev {
                    if normalize_path_key(&path) == normalize_path_key(&watched) && restored {
                        saw_root_tamper = true;
                    }
                }
            }
            if saw_root_tamper && acl::has_dir_inherit_block(&watched).unwrap_or(false) {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        assert!(
            saw_root_tamper,
            "expected GuardEvent::AclTampered when watched root inherit ACL was stripped"
        );
        assert!(acl::has_dir_inherit_block(&watched).unwrap());

        // Drain any trailing events before checking zero false positives on legitimate self mutations
        thread::sleep(Duration::from_millis(350));
        let _ = engine.drain_events();

        // 3. Legitimate allow_item -> revoke_allow -> delete_item_permanently -> pause_protection
        // must NOT trigger AclTampered alerts or re-lock loops.
        engine.allow_item(&test_exe, "allow self test").unwrap();
        assert!(!acl::is_file_execute_blocked(&test_exe).unwrap());
        thread::sleep(Duration::from_millis(700));
        assert!(!acl::is_file_execute_blocked(&test_exe).unwrap());

        engine.revoke_allow(&test_exe).unwrap();
        assert!(acl::is_file_execute_blocked(&test_exe).unwrap());
        thread::sleep(Duration::from_millis(300));

        engine.delete_item_permanently(&test_exe).unwrap();
        assert!(!test_exe.exists());
        thread::sleep(Duration::from_millis(300));

        engine.pause_protection(true).unwrap();
        let trailing = engine.drain_events();
        let spurious_tampers: Vec<_> = trailing
            .into_iter()
            .filter(|ev| matches!(ev, GuardEvent::AclTampered { .. }))
            .collect();
        assert!(
            spurious_tampers.is_empty(),
            "legitimate self ACL operations must not emit GuardEvent::AclTampered: {:?}",
            spurious_tampers
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_engine_set_dir_inherit_acl_false_immediate_single_file_block() {
        let base = std::env::temp_dir().join(format!(
            "we_exec_guard_single_mode_r24c_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let watched = base.join("431960");
        let wp = watched.join("300001");
        fs::create_dir_all(&wp).unwrap();
        fs::write(
            wp.join("project.json"),
            r#"{"title":"Single Mode R2.4c","type":"application"}"#,
        )
        .unwrap();

        let storage = StoragePaths {
            config_file: base.join("data").join("config.json"),
            block_log_file: base.join("data").join("block_log.json"),
            quarantine_dir: base.join("data").join("Quarantine"),
            quarantine_manifest: base.join("data").join("Quarantine").join("manifest.json"),
        };

        let engine = GuardEngine::with_storage(storage);
        engine
            .update_preferences(Some(true), Some(false), Some(false), Some(false), Some(true))
            .unwrap();
        engine.add_watched_dir(&watched).unwrap();
        engine.start_protection().unwrap();

        // R2.4c regression scenario: toggle set_dir_inherit_acl(false) and write brand-new exe at 0ms
        engine.set_dir_inherit_acl(false).unwrap();
        let _ = engine.drain_events();

        let single_exe = wp.join("single_mode.exe");
        let sys_exe = Path::new(r"C:\Windows\System32\whoami.exe");
        if sys_exe.exists() {
            fs::copy(sys_exe, &single_exe).unwrap();
        } else {
            let mut pe = vec![0u8; 0x90];
            pe[0] = b'M';
            pe[1] = b'Z';
            pe[60..64].copy_from_slice(&0x80u32.to_le_bytes());
            pe[0x80..0x84].copy_from_slice(b"PE\0\0");
            fs::write(&single_exe, &pe).unwrap();
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut saw_detected_blocked = false;
        while Instant::now() < deadline {
            for ev in engine.drain_events() {
                if let GuardEvent::ItemDetected {
                    item,
                    newly_blocked,
                } = ev
                    && normalize_path_key(&item.path) == normalize_path_key(&single_exe)
                    && item.acl_blocked
                    && newly_blocked
                {
                    saw_detected_blocked = true;
                }
            }
            if saw_detected_blocked && acl::is_file_execute_blocked(&single_exe).unwrap_or(false) {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }

        assert!(
            saw_detected_blocked,
            "new exe dropped at 0ms after set_dir_inherit_acl(false) must be detected and blocked immediately"
        );
        assert!(acl::is_file_execute_blocked(&single_exe).unwrap());
        if sys_exe.exists() {
            assert!(
                std::process::Command::new(&single_exe).output().is_err(),
                "new exe in single-file mode must fail kernel execution check"
            );
        }

        engine.pause_protection(true).unwrap();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_engine_deny_read_lock_and_self_heal_and_fingerprints() {
        let base = std::env::temp_dir().join(format!(
            "we_exec_guard_v11_readlock_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let watched = base.join("431960");
        let wp = watched.join("400001");
        fs::create_dir_all(&wp).unwrap();
        let proj = wp.join("project.json");
        fs::write(&proj, r#"{"title":"v1.1 ReadLock","type":"application"}"#).unwrap();

        let payload_exe = wp.join("locked_payload.exe");
        let mut pe = vec![0u8; 0x400];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x80 + 20..0x80 + 22].copy_from_slice(&0xF0u16.to_le_bytes());
        pe[0x80 + 24..0x80 + 26].copy_from_slice(&0x020Bu16.to_le_bytes());
        fs::write(&payload_exe, &pe).unwrap();

        let storage = StoragePaths {
            config_file: base.join("data").join("config.json"),
            block_log_file: base.join("data").join("block_log.json"),
            quarantine_dir: base.join("data").join("Quarantine"),
            quarantine_manifest: base.join("data").join("Quarantine").join("manifest.json"),
        };

        let engine = GuardEngine::with_storage(storage);
        let _ = engine.is_backup_privilege_enabled();
        engine
            .update_preferences(Some(true), Some(false), Some(false), Some(false), Some(true))
            .unwrap();
        engine.set_hash_chase_enabled(true).unwrap();
        engine.set_hollowing_guard_enabled(true).unwrap();
        engine.add_watched_dir(&watched).unwrap();
        engine.start_protection().unwrap();
        assert!(engine.is_hollowing_guard_active());

        let items = engine.scan_all();
        assert_eq!(items.len(), 1);
        assert!(acl::is_file_execute_blocked(&payload_exe).unwrap());
        assert!(acl::is_file_read_blocked(&payload_exe).unwrap());
        // Media/config assets and directories must NEVER be read-locked!
        assert!(!acl::is_file_read_blocked(&proj).unwrap());
        assert!(!acl::is_file_read_blocked(&watched).unwrap());
        assert!(fs::read_to_string(&proj).is_ok());

        // Plain user read (copy attempt) must fail with PermissionDenied while read lock holds
        let read_err = fs::read(&payload_exe).expect_err("fs::read on locked exe must be denied");
        assert_eq!(read_err.kind(), std::io::ErrorKind::PermissionDenied);

        // Fingerprint was captured BEFORE read lock took effect
        let fp_count = engine
            .inner
            .fingerprints
            .read()
            .unwrap()
            .by_path
            .len();
        assert_eq!(fp_count, 1);

        thread::sleep(Duration::from_millis(120));
        let _ = engine.drain_events();

        // Simulate stripping Everyone Deny via icacls -> Watcher/AclPatrol heals both exec & read
        let _ = std::process::Command::new("icacls")
            .arg(&payload_exe)
            .args(["/remove:d", "*S-1-1-0"])
            .status()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if acl::is_file_read_blocked(&payload_exe).unwrap_or(false) {
                break;
            }
            thread::sleep(Duration::from_millis(80));
        }
        assert!(
            acl::is_file_read_blocked(&payload_exe).unwrap(),
            "stripped FILE_READ_DATA lock must self-heal"
        );
        assert!(
            engine
                .get_block_logs()
                .iter()
                .any(|l| l.action == BlockAction::ReadLockHealed.label()),
            "expected ReadLockHealed log entry after stripping explicit lock under dir_inherit_acl"
        );

        // Whitelist allow must strip FILE_READ_DATA deny & fingerprint even without SeBackupPrivilege
        engine.allow_item(&payload_exe, "trusted v1.1").unwrap();
        assert!(!acl::is_file_execute_blocked(&payload_exe).unwrap());
        assert!(!acl::is_file_read_blocked(&payload_exe).unwrap());
        assert!(fs::read(&payload_exe).is_ok());
        assert!(engine.inner.fingerprints.read().unwrap().is_empty());

        // Revoke allow must restore FILE_READ_DATA deny & fingerprint
        engine.revoke_allow(&payload_exe).unwrap();
        assert!(acl::is_file_execute_blocked(&payload_exe).unwrap());
        assert!(acl::is_file_read_blocked(&payload_exe).unwrap());
        assert_eq!(engine.inner.fingerprints.read().unwrap().by_path.len(), 1);

        // Quarantine must clear FILE_READ_DATA cleanly and succeed even non-admin
        let qrec = engine.quarantine_item(&payload_exe, "v1.1 quarantine").unwrap();
        assert!(!payload_exe.exists());
        assert!(engine.inner.fingerprints.read().unwrap().is_empty());

        engine.restore_quarantined_item(&qrec.id).unwrap();
        assert!(payload_exe.exists());
        assert!(acl::is_file_read_blocked(&payload_exe).unwrap());

        engine.pause_protection(true).unwrap();
        assert!(!acl::is_file_execute_blocked(&payload_exe).unwrap());
        assert!(!acl::is_file_read_blocked(&payload_exe).unwrap());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_engine_rescan_preserves_read_locked_disguised_pe_and_fingerprints() {
        let base = std::env::temp_dir().join(format!(
            "we_exec_guard_r61d_rescan_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let watched = base.join("431960");
        let wp = watched.join("500001");
        let staging = base.join("staging");
        fs::create_dir_all(&wp).unwrap();
        fs::create_dir_all(&staging).unwrap();
        fs::write(
            wp.join("project.json"),
            r#"{"title":"R6.1d Rescan","type":"application"}"#,
        )
        .unwrap();
        let normal_jpg = wp.join("cover.jpg");
        fs::write(&normal_jpg, b"\xFF\xD8\xFF\xE0NOT_A_PE_IMAGE").unwrap();

        let mut pe = vec![0u8; 0x400];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        let off = 0x80usize;
        pe[off..off + 4].copy_from_slice(b"PE\0\0");
        pe[off + 4..off + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[off + 6..off + 8].copy_from_slice(&1u16.to_le_bytes());
        pe[off + 8..off + 12].copy_from_slice(&0x6500_2026u32.to_le_bytes());
        pe[off + 20..off + 22].copy_from_slice(&0xF0u16.to_le_bytes());
        let opt = off + 24;
        pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
        pe[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[opt + 56..opt + 60].copy_from_slice(&0x10000u32.to_le_bytes());
        let sec = opt + 0xF0;
        pe[sec..sec + 8].copy_from_slice(b".text\0\0\0");
        pe[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes());
        pe[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[sec + 16..sec + 20].copy_from_slice(&0x100u32.to_le_bytes());
        pe[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        pe[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        pe[0x200..0x300].fill(0xAA);

        let locked_exe = wp.join("locked_sample.exe");
        fs::write(&locked_exe, &pe).unwrap();

        let mut pe_disguised = pe.clone();
        pe_disguised[0x200..0x300].fill(0xBB);
        let disguised_jpg = wp.join("disguised_pe.jpg");
        fs::write(&disguised_jpg, &pe_disguised).unwrap();

        let escaped_exe = staging.join("escaped_sample.exe");
        fs::write(&escaped_exe, &pe).unwrap();

        let storage = StoragePaths {
            config_file: base.join("data").join("config.json"),
            block_log_file: base.join("data").join("block_log.json"),
            quarantine_dir: base.join("data").join("Quarantine"),
            quarantine_manifest: base.join("data").join("Quarantine").join("manifest.json"),
        };

        let engine = GuardEngine::with_storage(storage);
        engine
            .update_preferences(Some(true), Some(false), Some(false), Some(false), Some(true))
            .unwrap();
        engine.set_deny_read_on_executables(true).unwrap();
        engine.set_hash_chase_enabled(true).unwrap();
        engine.add_watched_dir(&watched).unwrap();
        engine.start_protection().unwrap();

        // 1st scan_all: captures both locked_sample.exe and disguised_pe.jpg and locks them.
        let items1 = engine.scan_all();
        assert_eq!(items1.len(), 2);
        assert!(acl::is_file_read_blocked(&locked_exe).unwrap());
        assert!(acl::is_file_read_blocked(&disguised_jpg).unwrap());
        assert!(!acl::is_file_read_blocked(&normal_jpg).unwrap());
        let expected_exe_sha = items1
            .iter()
            .find(|i| normalize_path_key(&i.path) == normalize_path_key(&locked_exe))
            .unwrap()
            .sha256
            .clone();
        let expected_disguised_sha = items1
            .iter()
            .find(|i| normalize_path_key(&i.path) == normalize_path_key(&disguised_jpg))
            .unwrap()
            .sha256
            .clone();
        assert!(!expected_exe_sha.is_empty());
        assert!(!expected_disguised_sha.is_empty());
        assert_eq!(engine.inner.fingerprints.read().unwrap().by_path.len(), 2);

        // 2nd scan_all while files are already read-locked (even without SeBackupPrivilege):
        // must preserve DisguisedPe item, sha256 metadata, AND TrackedFingerprints.
        let items2 = engine.scan_all();
        assert_eq!(
            items2.len(),
            2,
            "second scan_all must not drop read-locked disguised PE"
        );
        let exe2 = items2
            .iter()
            .find(|i| normalize_path_key(&i.path) == normalize_path_key(&locked_exe))
            .expect("locked_sample.exe must remain in items");
        assert_eq!(exe2.sha256, expected_exe_sha);
        let disj2 = items2
            .iter()
            .find(|i| normalize_path_key(&i.path) == normalize_path_key(&disguised_jpg))
            .expect("disguised_pe.jpg must remain in items");
        assert_eq!(disj2.category, FileCategory::DisguisedPe);
        assert_eq!(disj2.sha256, expected_disguised_sha);
        assert_eq!(engine.inner.fingerprints.read().unwrap().by_path.len(), 2);

        // Watcher security/modified echo on read-locked DisguisedPe must NOT delete tracked item/fingerprint.
        engine.handle_watcher_file_event(&disguised_jpg, false);
        assert_eq!(engine.get_items().len(), 2);
        assert_eq!(engine.inner.fingerprints.read().unwrap().by_path.len(), 2);

        // Hash chase on escaped copy outside watched dir must STILL work after 2nd scan_all.
        let fps_snap = engine.inner.fingerprints.read().unwrap().clone();
        let chased = etw_guard::evaluate_escaped_copy_decision(
            7777,
            &escaped_exe.to_string_lossy(),
            None,
            &engine.get_config().watched_dirs,
            &fps_snap,
        );
        assert!(chased.is_some(), "escaped-copy hash chase must remain active after rescan");

        engine.pause_protection(true).unwrap();
        let _ = fs::remove_dir_all(&base);
    }
}
