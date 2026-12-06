use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use chrono::Local;
use serde::{Deserialize, Serialize};

/// Application data directory under `%ProgramData%\WEExecGuard`.
pub const APP_DATA_FOLDER_NAME: &str = "WEExecGuard";
pub const CONFIG_FILE_NAME: &str = "config.json";
pub const BLOCK_LOG_FILE_NAME: &str = "block_log.json";
pub const QUARANTINE_DIR_NAME: &str = "Quarantine";
pub const QUARANTINE_MANIFEST_NAME: &str = "manifest.json";

/// Returns `%ProgramData%\WEExecGuard`.
pub fn app_data_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .or_else(|| std::env::var_os("PROGRAMDATA"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join(APP_DATA_FOLDER_NAME)
}

pub fn config_path() -> PathBuf {
    app_data_dir().join(CONFIG_FILE_NAME)
}

pub fn block_log_path() -> PathBuf {
    app_data_dir().join(BLOCK_LOG_FILE_NAME)
}

pub fn quarantine_dir() -> PathBuf {
    app_data_dir().join(QUARANTINE_DIR_NAME)
}

pub fn quarantine_manifest_path() -> PathBuf {
    quarantine_dir().join(QUARANTINE_MANIFEST_NAME)
}

/// Ensures `%ProgramData%\WEExecGuard` and `Quarantine` directories exist.
pub fn ensure_app_dirs() -> io::Result<()> {
    fs::create_dir_all(app_data_dir())?;
    fs::create_dir_all(quarantine_dir())?;
    Ok(())
}

/// Returns a local timestamp formatted as `YYYY-MM-DD HH:MM:SS`.
pub fn now_timestamp_string() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

/// Lexical path normalization suitable for Windows path comparison keys.
/// - Strips `\\?\` or `\??\` verbatim prefixes (preserving UNC `\\?\UNC\...` as `\\...`).
/// - Replaces `/` with `\`.
/// - Resolves `.` and `..` components lexically.
/// - Trims trailing `\` except for drive roots like `c:\`.
/// - Lowercases ASCII/Unicode for case-insensitive matching on Windows.
pub fn normalize_path_key<P: AsRef<Path>>(path: P) -> String {
    let raw = normalize_path_display(path);
    raw.to_lowercase()
}

/// Normalizes slashes, prefixes, and dot segments while preserving original letter casing.
pub fn normalize_path_display<P: AsRef<Path>>(path: P) -> String {
    let mut s = path.as_ref().to_string_lossy().replace('/', "\\");

    for (unc_prefix, dev_prefix) in [
        (r"\\?\unc\", r"\\?\"),
        (r"\??\unc\", r"\??\"),
        (r"\\.\unc\", r"\\.\"),
    ] {
        if s.get(..unc_prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(unc_prefix))
        {
            s = format!(r"\\{}", &s[unc_prefix.len()..]);
            break;
        }
        if s.get(..dev_prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(dev_prefix))
        {
            s = s[dev_prefix.len()..].to_string();
            break;
        }
    }

    let p = Path::new(&s);
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                // Only pop normal segments; keep prefix/root intact.
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }

    let mut result = out.to_string_lossy().into_owned();
    // Trim trailing backslash unless it's a drive root like "C:\".
    while result.len() > 3 && result.ends_with('\\') {
        result.pop();
    }
    if result.len() == 2 && result.as_bytes()[1] == b':' {
        result.push('\\');
    }
    result
}

/// Checks if `candidate` is located inside (or equal to) `dir` using normalized Windows path boundaries.
pub fn is_path_under_dir<P: AsRef<Path>, Q: AsRef<Path>>(candidate: P, dir: Q) -> bool {
    let cand = normalize_path_key(candidate);
    let root = normalize_path_key(dir);
    if root.is_empty() || cand.is_empty() {
        return false;
    }
    if cand == root {
        return true;
    }
    let prefix = if root.ends_with('\\') {
        root
    } else {
        format!("{}\\", root)
    };
    cand.starts_with(&prefix)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileCategory {
    /// Standard PE executables and installers (.exe, .com, .scr, .pif, .msi, .msp)
    PeExecutable,
    /// PE libraries and drivers (.dll, .sys, .ocx, .cpl)
    PeLibrary,
    /// Windows scripts and HTML applications (.bat, .cmd, .ps1, .psm1, .psd1, .vbs, .vbe, .wsf, .wsh, .hta, .jse, .vb)
    Script,
    /// Dangerous Windows entry points (.lnk, .reg, .jar)
    ShortcutOrPackage,
    /// Non-PE extension whose binary header starts with MZ + valid PE\0\0 signature
    DisguisedPe,
}

impl FileCategory {
    pub fn label(&self) -> &'static str {
        match self {
            FileCategory::PeExecutable => "PE 可执行文件",
            FileCategory::PeLibrary => "DLL/驱动模块",
            FileCategory::Script => "Windows 脚本",
            FileCategory::ShortcutOrPackage => "危险入口/包",
            FileCategory::DisguisedPe => "伪装后缀 PE",
        }
    }

    pub fn is_pe(&self) -> bool {
        matches!(
            self,
            FileCategory::PeExecutable | FileCategory::PeLibrary | FileCategory::DisguisedPe
        )
    }

    pub fn is_dll_like(&self) -> bool {
        matches!(self, FileCategory::PeLibrary)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureStatus {
    SignedValid { signer: Option<String> },
    Unsigned,
    Invalid { reason: String },
    Unknown,
}

impl SignatureStatus {
    pub fn label(&self) -> String {
        match self {
            SignatureStatus::SignedValid { signer: Some(s) } if !s.is_empty() => {
                format!("已签名 ({})", s)
            }
            SignatureStatus::SignedValid { .. } => "已签名 (有效)".to_string(),
            SignatureStatus::Unsigned => "未签名".to_string(),
            SignatureStatus::Invalid { reason } if !reason.is_empty() => {
                format!("签名无效 ({})", reason)
            }
            SignatureStatus::Invalid { .. } => "签名无效".to_string(),
            SignatureStatus::Unknown => "不适用/未知".to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ItemStatus {
    /// Blocked by NTFS ACL / guard
    Blocked,
    /// Explicitly whitelisted (path + SHA-256 verified)
    Allowed,
    /// Detected in scan while protection/ACL not applied
    Detected,
    /// Runtime execution attempt was intercepted
    Intercepted,
    /// Previously whitelisted, but SHA-256 changed (tamper detected)
    Tampered,
    /// Moved into Quarantine
    Quarantined,
}

impl ItemStatus {
    pub fn label(&self) -> &'static str {
        match self {
            ItemStatus::Blocked => "已阻断",
            ItemStatus::Allowed => "已放行",
            ItemStatus::Detected => "已探测",
            ItemStatus::Intercepted => "已拦截",
            ItemStatus::Tampered => "白名单失效",
            ItemStatus::Quarantined => "已隔离",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedItem {
    pub id: String,
    pub path: PathBuf,
    pub file_name: String,
    pub extension: String,
    pub wallpaper_id: String,
    pub wallpaper_title: String,
    #[serde(default)]
    pub wallpaper_type: String,
    pub category: FileCategory,
    pub status: ItemStatus,
    pub sha256: String,
    pub signature: SignatureStatus,
    pub size_bytes: u64,
    pub modified_at: String,
    #[serde(default)]
    pub modified_epoch_secs: i64,
    #[serde(default)]
    pub is_hidden_or_system: bool,
    #[serde(default)]
    pub acl_blocked: bool,
    pub detected_at: String,
}

impl DetectedItem {
    pub fn wallpaper_display(&self) -> String {
        if self.wallpaper_title.is_empty() || self.wallpaper_title == self.wallpaper_id {
            self.wallpaper_id.clone()
        } else {
            format!("{} ({})", self.wallpaper_title, self.wallpaper_id)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhitelistEntry {
    pub path: String,
    #[serde(default)]
    pub normalized_path: String,
    pub sha256: String,
    #[serde(default)]
    pub file_name: String,
    #[serde(default)]
    pub wallpaper_id: String,
    #[serde(default)]
    pub wallpaper_title: String,
    pub added_at: String,
    #[serde(default)]
    pub note: String,
}

impl WhitelistEntry {
    pub fn new(
        path: impl AsRef<Path>,
        sha256: impl Into<String>,
        wallpaper_id: impl Into<String>,
        wallpaper_title: impl Into<String>,
        note: impl Into<String>,
    ) -> Self {
        let p = path.as_ref();
        let display = normalize_path_display(p);
        let normalized_path = display.to_lowercase();
        let file_name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        Self {
            path: display,
            normalized_path,
            sha256: sha256.into().to_lowercase(),
            file_name,
            wallpaper_id: wallpaper_id.into(),
            wallpaper_title: wallpaper_title.into(),
            added_at: now_timestamp_string(),
            note: note.into(),
        }
    }

    pub fn effective_normalized_path(&self) -> String {
        if self.normalized_path.is_empty() {
            normalize_path_key(&self.path)
        } else {
            self.normalized_path.clone()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: String,
    pub original_path: String,
    pub quarantine_path: String,
    pub file_name: String,
    #[serde(default)]
    pub wallpaper_id: String,
    #[serde(default)]
    pub wallpaper_title: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub quarantined_at: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockAction {
    /// Terminated a process whose image resides in a monitored directory
    ProcessTerminated,
    /// Terminated a script/proxy host referencing a monitored target
    ScriptHostTerminated,
    /// Terminated an ACL tamper tool/command targeting a monitored path
    AclTamperCommandBlocked,
    /// Applied NTFS Deny FILE_EXECUTE to a detected file
    FileAclBlocked,
    /// Applied file-level Deny FILE_READ_DATA + FILE_EXECUTE lock
    ReadLockApplied,
    /// Healed tampered file-level read lock (Deny FILE_READ_DATA)
    ReadLockHealed,
    /// Healed tampered directory/file execution Deny ACL
    AclTamperedHealed,
    /// Invalidated whitelist and re-locked due to SHA-256 mismatch
    WhitelistTamperedRelocked,
    /// Terminated an escaped/copied binary outside monitored directories matching tracked fingerprint
    EscapedCopyBlocked,
    /// Terminated a Process Hollowing / memory-injected host process
    ProcessHollowingBlocked,
    /// Moved file to Quarantine
    Quarantined,
    /// Deleted file via Recycle Bin or permanent delete
    Deleted,
}

impl BlockAction {
    /// Short Chinese action label suitable for `BlockLogEntry.action` and UI display.
    pub fn label(&self) -> &'static str {
        match self {
            BlockAction::ProcessTerminated => "已终止违规进程",
            BlockAction::ScriptHostTerminated => "已拦截脚本宿主",
            BlockAction::AclTamperCommandBlocked => "已拦截拆锁命令",
            BlockAction::FileAclBlocked => "已施加拒绝执行 ACL",
            BlockAction::ReadLockApplied => "已施加文件级锁读防拷贝",
            BlockAction::ReadLockHealed => "文件级锁读自愈",
            BlockAction::AclTamperedHealed => "ACL防篡改修复",
            BlockAction::WhitelistTamperedRelocked => "白名单失效重锁",
            BlockAction::EscapedCopyBlocked => "脱管副本拦截",
            BlockAction::ProcessHollowingBlocked => "内存注入/进程镂空拦截",
            BlockAction::Quarantined => "已隔离",
            BlockAction::Deleted => "已删除",
        }
    }

    /// Detailed Chinese description explaining the enforcement action.
    pub fn description(&self) -> &'static str {
        match self {
            BlockAction::ProcessTerminated => "直接启动监控目录内未放行可执行文件，已强制终结进程",
            BlockAction::ScriptHostTerminated => "脚本或代理宿主试图解析执行监控目录内目标，已强制终结进程",
            BlockAction::AclTamperCommandBlocked => "检测到针对监控目录的权限拆锁命令，已强制终结进程",
            BlockAction::FileAclBlocked => "已对未放行目标施加 NTFS Deny FILE_EXECUTE 内核阻断",
            BlockAction::ReadLockApplied => "已对未放行可执行文件叠加 Deny FILE_READ_DATA 防止外拷与读取注入",
            BlockAction::ReadLockHealed => "检测到文件级 Deny FILE_READ_DATA 锁读权限被移除，已自动自愈补回",
            BlockAction::AclTamperedHealed => "检测到目录或文件 Deny FILE_EXECUTE 权限被移除或绕过，已自动重锁",
            BlockAction::WhitelistTamperedRelocked => "已放行文件的 SHA-256 发生变化，已自动撤销白名单并重新上锁",
            BlockAction::EscapedCopyBlocked => "监控目录外启动进程命中已追踪可执行文件指纹（含尾部追加字节变体），已强制终结",
            BlockAction::ProcessHollowingBlocked => "检测到跨进程镂空注入（PEB 镜像基址被替换为 MEM_PRIVATE），已强制终结",
            BlockAction::Quarantined => "已移动目标文件至隔离区并锁定执行权限",
            BlockAction::Deleted => "已将目标文件移至回收站或彻底删除",
        }
    }
}

impl std::fmt::Display for BlockAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockLogEntry {
    pub id: String,
    pub timestamp: String,
    pub source: String,
    pub action: String,
    pub target_path: String,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub command_line: String,
    #[serde(default)]
    pub details: String,
}

impl BlockLogEntry {
    pub fn new(
        source: impl Into<String>,
        action: impl Into<String>,
        target_path: impl Into<String>,
        process_name: impl Into<String>,
        pid: u32,
        command_line: impl Into<String>,
        details: impl Into<String>,
    ) -> Self {
        let now = Local::now();
        let id = format!("{}-{}", now.timestamp_nanos_opt().unwrap_or(0), pid);
        Self {
            id,
            timestamp: now.format("%Y-%m-%d %H:%M:%S").to_string(),
            source: source.into(),
            action: action.into(),
            target_path: target_path.into(),
            process_name: process_name.into(),
            pid,
            command_line: command_line.into(),
            details: details.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum GuardEvent {
    ScanStarted {
        dirs: Vec<String>,
    },
    ScanCompleted {
        total_items: usize,
        blocked_count: usize,
    },
    ItemDetected {
        item: DetectedItem,
        newly_blocked: bool,
    },
    ItemRemoved {
        path: String,
    },
    WhitelistTampered {
        path: String,
        old_sha256: String,
        new_sha256: String,
    },
    ProcessBlocked {
        entry: BlockLogEntry,
    },
    AclTampered {
        path: PathBuf,
        restored: bool,
        details: String,
    },
    ProtectionStateChanged {
        active: bool,
        dir_inherit_acl: bool,
    },
    WatcherOverflow {
        dir: String,
    },
    Warning {
        message: String,
    },
    Error {
        message: String,
    },
}

fn default_true() -> bool {
    true
}

fn default_max_log_entries() -> usize {
    1000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub watched_dirs: Vec<String>,
    pub realtime_protection: bool,
    pub dir_inherit_acl: bool,
    pub include_dlls: bool,
    pub etw_enabled: bool,
    pub auto_discover_steam: bool,
    pub show_notifications: bool,
    pub minimize_to_tray_on_close: bool,
    #[serde(default = "default_true")]
    pub deny_read_on_executables: bool,
    #[serde(default = "default_true")]
    pub hash_chase_enabled: bool,
    #[serde(default = "default_true")]
    pub hollowing_guard_enabled: bool,
    pub whitelist: Vec<WhitelistEntry>,
    #[serde(default = "default_max_log_entries")]
    pub max_log_entries: usize,
}

/// Alias kept for callers referencing `config::Config`.
#[allow(dead_code)]
pub type Config = AppConfig;

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            watched_dirs: Vec::new(),
            realtime_protection: default_true(),
            dir_inherit_acl: default_true(),
            include_dlls: default_true(),
            etw_enabled: default_true(),
            auto_discover_steam: default_true(),
            show_notifications: default_true(),
            minimize_to_tray_on_close: default_true(),
            deny_read_on_executables: default_true(),
            hash_chase_enabled: default_true(),
            hollowing_guard_enabled: default_true(),
            whitelist: Vec::new(),
            max_log_entries: default_max_log_entries(),
        }
    }
}

impl AppConfig {
    /// Loads configuration from `%ProgramData%\WEExecGuard\config.json`,
    /// returning default configuration if the file does not exist yet.
    pub fn load() -> io::Result<Self> {
        Self::load_from(&config_path())
    }

    /// Loads configuration or falls back to `Default::default()` on missing/invalid file.
    pub fn load_or_default() -> Self {
        Self::load().unwrap_or_default()
    }

    pub fn load_from(path: &Path) -> io::Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(path)?;
        let mut cfg: AppConfig = serde_json::from_str(&text)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        cfg.dedup_watched_dirs();
        for entry in &mut cfg.whitelist {
            if entry.normalized_path.is_empty() {
                entry.normalized_path = normalize_path_key(&entry.path);
            }
            entry.sha256 = entry.sha256.to_lowercase();
        }
        Ok(cfg)
    }

    /// Atomically persists configuration to `%ProgramData%\WEExecGuard\config.json`.
    pub fn save(&self) -> io::Result<()> {
        ensure_app_dirs()?;
        self.save_to(&config_path())
    }

    pub fn save_to(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        write_atomic(path, json.as_bytes())
    }

    pub fn dedup_watched_dirs(&mut self) {
        let mut seen = Vec::with_capacity(self.watched_dirs.len());
        let mut deduped = Vec::with_capacity(self.watched_dirs.len());
        for dir in &self.watched_dirs {
            let trimmed = dir.trim();
            if trimmed.is_empty() {
                continue;
            }
            let display = normalize_path_display(trimmed);
            let key = display.to_lowercase();
            if !seen.contains(&key) {
                seen.push(key);
                deduped.push(display);
            }
        }
        self.watched_dirs = deduped;
    }

    pub fn add_watched_dir(&mut self, dir: &str) -> bool {
        let trimmed = dir.trim();
        if trimmed.is_empty() {
            return false;
        }
        let display = normalize_path_display(trimmed);
        let key = display.to_lowercase();
        if self
            .watched_dirs
            .iter()
            .any(|d| normalize_path_key(d) == key)
        {
            return false;
        }
        self.watched_dirs.push(display);
        true
    }

    pub fn remove_watched_dir(&mut self, dir: &str) -> bool {
        let key = normalize_path_key(dir);
        let before = self.watched_dirs.len();
        self.watched_dirs
            .retain(|d| normalize_path_key(d) != key);
        self.watched_dirs.len() != before
    }

    /// Returns `true` iff `path` is in whitelist and `sha256` matches (case-insensitive).
    pub fn is_whitelisted(&self, path: &Path, sha256: &str) -> bool {
        let key = normalize_path_key(path);
        self.whitelist.iter().any(|entry| {
            entry.effective_normalized_path() == key
                && !sha256.is_empty()
                && entry.sha256.eq_ignore_ascii_case(sha256)
        })
    }

    /// Finds whitelist entry by normalized path regardless of hash (useful to detect tampering).
    pub fn find_whitelist_entry(&self, path: &Path) -> Option<&WhitelistEntry> {
        let key = normalize_path_key(path);
        self.whitelist
            .iter()
            .find(|entry| entry.effective_normalized_path() == key)
    }

    pub fn add_whitelist(&mut self, entry: WhitelistEntry) {
        let key = entry.effective_normalized_path();
        self.whitelist
            .retain(|e| e.effective_normalized_path() != key);
        self.whitelist.push(entry);
    }

    pub fn remove_whitelist(&mut self, path: &Path) -> bool {
        let key = normalize_path_key(path);
        let before = self.whitelist.len();
        self.whitelist
            .retain(|e| e.effective_normalized_path() != key);
        self.whitelist.len() != before
    }
}

/// Reads block log entries from `%ProgramData%\WEExecGuard\block_log.json`.
pub fn read_block_logs() -> io::Result<Vec<BlockLogEntry>> {
    read_block_logs_from(&block_log_path())
}

pub fn read_block_logs_from(path: &Path) -> io::Result<Vec<BlockLogEntry>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path)?;
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    if let Ok(entries) = serde_json::from_str::<Vec<BlockLogEntry>>(&text) {
        return Ok(entries);
    }
    // Fallback: tolerate newline-delimited JSON records if present.
    let mut list = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<BlockLogEntry>(trimmed) {
            list.push(entry);
        }
    }
    Ok(list)
}

/// Appends a single block log entry, keeping at most `max_entries` newest records.
pub fn append_block_log(entry: &BlockLogEntry, max_entries: usize) -> io::Result<()> {
    ensure_app_dirs()?;
    append_block_log_to(&block_log_path(), entry, max_entries)
}

pub fn append_block_log_to(
    path: &Path,
    entry: &BlockLogEntry,
    max_entries: usize,
) -> io::Result<()> {
    let mut entries = read_block_logs_from(path).unwrap_or_default();
    entries.push(entry.clone());
    let cap = max_entries.max(50);
    if entries.len() > cap {
        let excess = entries.len() - cap;
        entries.drain(0..excess);
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(&entries)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_atomic(path, json.as_bytes())
}

/// Clears all entries in `%ProgramData%\WEExecGuard\block_log.json`.
pub fn clear_block_logs() -> io::Result<()> {
    clear_block_logs_at(&block_log_path())
}

pub fn clear_block_logs_at(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    write_atomic(path, b"[]")
}

/// Writes bytes via a temporary sibling file and atomic replace/rename.
pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "data".to_string()),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, data)?;
    if path.exists() {
        // On Windows, fs::rename overwrites in modern std, but remove+rename fallback is safer if read-only/locked briefly.
        if fs::rename(&tmp_path, path).is_err() {
            let _ = fs::remove_file(path);
            fs::rename(&tmp_path, path)?;
        }
    } else {
        fs::rename(&tmp_path, path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_path_and_under_dir() {
        assert_eq!(
            normalize_path_key(r"\\?\F:/Program Files (x86)\Steam\steamapps\..\steamapps\workshop\"),
            r"f:\program files (x86)\steam\steamapps\workshop"
        );
        assert_eq!(
            normalize_path_key(r"\\.\C:\Temp\evil.exe"),
            r"c:\temp\evil.exe"
        );
        assert_eq!(
            normalize_path_key(r"\\?\unc\server\share\dir\"),
            r"\\server\share\dir"
        );
        assert_eq!(
            normalize_path_key(r"\??\UNC\Server\Share\file.bat"),
            r"\\server\share\file.bat"
        );
        assert!(is_path_under_dir(
            r"F:\Steam\steamapps\workshop\content\431960\123\evil.exe",
            r"f:/steam/steamapps/workshop/content/431960/"
        ));
        assert!(!is_path_under_dir(
            r"F:\Steam\steamapps\workshop\content\4319600\evil.exe",
            r"F:\Steam\steamapps\workshop\content\431960"
        ));
    }

    #[test]
    fn test_config_roundtrip_and_whitelist() {
        let tmp = std::env::temp_dir().join(format!("we_guard_cfg_test_{}.json", std::process::id()));
        let mut cfg = AppConfig::default();
        cfg.add_watched_dir(r"F:/Steam/431960/");
        cfg.add_watched_dir(r"F:\Steam\431960");
        assert_eq!(cfg.watched_dirs.len(), 1);

        let entry = WhitelistEntry::new(
            r"F:\Steam\431960\155\bgm.exe",
            "ABCDEF0123",
            "155",
            "Test",
            "ok",
        );
        cfg.add_whitelist(entry);
        assert!(cfg.is_whitelisted(Path::new(r"f:/steam/431960/155/BGM.exe"), "abcdef0123"));
        assert!(!cfg.is_whitelisted(Path::new(r"f:/steam/431960/155/BGM.exe"), "000000"));

        cfg.save_to(&tmp).unwrap();
        let loaded = AppConfig::load_from(&tmp).unwrap();
        assert_eq!(loaded.watched_dirs.len(), 1);
        assert!(loaded.is_whitelisted(Path::new(r"F:\Steam\431960\155\bgm.exe"), "abcdef0123"));
        let _ = fs::remove_file(&tmp);

        let ev = GuardEvent::AclTampered {
            path: PathBuf::from(r"F:\Steam\431960"),
            restored: true,
            details: "Deny FILE_EXECUTE restored".to_string(),
        };
        let ev_json = serde_json::to_string(&ev).unwrap();
        assert!(ev_json.contains("AclTampered"));

        // Verify v1.0.0 legacy config.json without v1.1.0 fields deserializes with true defaults
        let legacy_json = r#"{
            "watched_dirs": ["F:\\Steam\\431960"],
            "realtime_protection": true,
            "dir_inherit_acl": true,
            "include_dlls": true,
            "etw_enabled": true,
            "auto_discover_steam": true,
            "show_notifications": true,
            "minimize_to_tray_on_close": true,
            "whitelist": []
        }"#;
        let legacy_cfg: AppConfig = serde_json::from_str(legacy_json).unwrap();
        assert!(legacy_cfg.deny_read_on_executables);
        assert!(legacy_cfg.hash_chase_enabled);
        assert!(legacy_cfg.hollowing_guard_enabled);

        for action in [
            BlockAction::EscapedCopyBlocked,
            BlockAction::ProcessHollowingBlocked,
            BlockAction::ReadLockHealed,
        ] {
            let s = serde_json::to_string(&action).unwrap();
            let decoded: BlockAction = serde_json::from_str(&s).unwrap();
            assert_eq!(decoded, action);
            assert!(!action.label().is_empty());
            assert!(!action.description().is_empty());
        }
    }
}
