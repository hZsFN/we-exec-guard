use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    CloseHandle, ERROR_NOT_ALL_ASSIGNED, ERROR_SUCCESS, GetLastError, HANDLE, HMODULE, LUID,
    NTSTATUS, STILL_ACTIVE, UNICODE_STRING, WIN32_ERROR,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_DEBUG_NAME,
    SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{GetLongPathNameW, QueryDosDeviceW};
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD,
    EVENT_TRACE_CONTROL_FLUSH, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW,
    EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    EnableTraceEx2, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    PROCESSTRACE_HANDLE, ProcessTrace, PROPERTY_DATA_DESCRIPTOR, StartTraceW,
    TRACE_LEVEL_INFORMATION, TdhGetProperty, WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_WARNING_TYPE, REPORT_EVENT_TYPE,
    RegisterEventSourceW, ReportEventW,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_PRIVATE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, VirtualQueryEx,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, OpenProcess, OpenProcessToken,
    PROCESS_BASIC_INFORMATION, PROCESS_CREATE_THREAD, PROCESS_NAME_FORMAT,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, PROCESS_VM_OPERATION, PROCESS_VM_READ,
    PROCESS_VM_WRITE, QueryFullProcessImageNameW, TerminateProcess,
};
use windows::core::{GUID, PCSTR, PCWSTR, PWSTR};

use crate::config::{
    AppConfig, BlockAction, BlockLogEntry, GuardEvent, WhitelistEntry, is_path_under_dir,
    normalize_path_display, normalize_path_key,
};
use crate::scanner::{
    compute_pe_fingerprint, compute_pe_section_hash, compute_sha256, is_pe_magic,
    read_pe_header_key,
};

/// NTSTATUS `STATUS_ACCESS_DENIED` exit code used for non-silent guarded process termination (F-04).
pub const BLOCKED_EXIT_CODE: u32 = 0xC000_0022;

const EVENT_SOURCE_NAME: &str = "WEExecGuard";

/// ETW session name used by `WEExecGuard`.
pub const ETW_SESSION_NAME: &str = "WEExecGuard_KernelProcess_Session";

/// `Microsoft-Windows-Kernel-Process` provider GUID: `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`.
const KERNEL_PROCESS_PROVIDER_GUID: GUID = GUID::from_values(
    0x22FB_2CD6,
    0x0E7B,
    0x422B,
    [0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16],
);

/// `Microsoft-Windows-Kernel-Audit-API-Calls` provider GUID: `{E02A841C-75A3-4FA7-AFC8-AE09CF9B7F23}`.
const KERNEL_AUDIT_API_CALLS_PROVIDER_GUID: GUID = GUID::from_values(
    0xE02A_841C,
    0x75A3,
    0x4FA7,
    [0xAF, 0xC8, 0xAE, 0x09, 0xCF, 0x9B, 0x7F, 0x23],
);

const WINEVENT_KEYWORD_PROCESS: u64 = 0x10;
const KERNEL_PROCESS_START_EVENT_ID: u16 = 1;
const AUDIT_EVENT_OPEN_PROCESS: u16 = 5;
const AUDIT_EVENT_OPEN_THREAD: u16 = 6;
const THREAD_SET_CONTEXT_MASK: u32 = 0x0010;
const INVALID_PROCESSTRACE_VALUE: u64 = u64::MAX;
const ERROR_WMI_INSTANCE_NOT_FOUND_CODE: u32 = 4201;

const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;
const PROCESS_WOW64_INFORMATION_CLASS: u32 = 26;
const PROCESS_COMMAND_LINE_INFORMATION_CLASS: u32 = 60;

const PROXY_HOST_EXES: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "powershell_ise.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "msiexec.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "forfiles.exe",
    "certutil.exe",
    "python.exe",
    "pythonw.exe",
    "py.exe",
    "java.exe",
    "javaw.exe",
    "control.exe",
    "pcalua.exe",
    "installutil.exe",
    "msbuild.exe",
    "wmic.exe",
    "icacls.exe",
    "takeown.exe",
    "cacls.exe",
    "xcacls.exe",
    "subinacl.exe",
    "xcopy.exe",
    "robocopy.exe",
];

const COPY_TOOL_EXES: &[&str] = &["xcopy.exe", "robocopy.exe"];

const COPY_EXFIL_COMMANDS: &[&str] = &[
    "copy-item",
    "cpi",
    "move-item",
    "mi",
    "copy",
    "xcopy",
    "robocopy",
];

const COPY_EXFIL_APIS: &[&str] = &[
    "io.file]::copy",
    "file]::copy",
    "io.file]::readallbytes",
    "file]::readallbytes",
    "io.file]::openread",
    "file]::openread",
    "io.file]::move",
    "file]::move",
    "readallbytes",
];

const ACL_TOOL_EXES: &[&str] = &[
    "icacls.exe",
    "takeown.exe",
    "cacls.exe",
    "xcacls.exe",
    "subinacl.exe",
];

const ACL_MOD_COMMANDS: &[&str] = &[
    "icacls",
    "takeown",
    "cacls",
    "xcacls",
    "subinacl",
    "set-acl",
];

const ACL_MOD_APIS: &[&str] = &[
    "setaccesscontrol",
    "removeaccessrule",
    "purgeaccessrules",
    "setaccessruleprotection",
    "addaccessrule",
    "setaccessrule",
    "resetaccessrule",
];

/// Script hosts where passing ANY file (even `.txt`/`.jpg`) inside a watched directory as an
/// execution target should be blocked.
const STRICT_INTERPRETER_EXES: &[&str] = &[
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "msiexec.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "python.exe",
    "pythonw.exe",
    "py.exe",
    "java.exe",
    "javaw.exe",
    "control.exe",
    "pcalua.exe",
    "installutil.exe",
    "msbuild.exe",
];

const BLOCKED_TARGET_EXTS: &[&str] = &[
    "exe", "dll", "com", "scr", "msi", "msp", "sys", "ocx", "cpl", "pif", "bat", "cmd", "ps1",
    "psm1", "psd1", "vbs", "vbe", "wsf", "wsh", "hta", "js", "jse", "vb", "py", "pyw", "jar",
    "lnk", "reg", "chm",
];

const PATHEXT_CANDIDATES: &[&str] = &[
    "exe", "com", "bat", "cmd", "ps1", "vbs", "vbe", "wsf", "wsh", "hta", "js", "jse", "py",
];

type NtQueryInformationProcessFn =
    unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> NTSTATUS;

fn get_nt_query_information_process() -> Option<NtQueryInformationProcessFn> {
    static FN_PTR: OnceLock<Option<usize>> = OnceLock::new();
    let addr = *FN_PTR.get_or_init(|| unsafe {
        let mod_name: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let hmod: HMODULE = GetModuleHandleW(PCWSTR(mod_name.as_ptr())).ok()?;
        let proc = GetProcAddress(hmod, PCSTR(c"NtQueryInformationProcess".as_ptr().cast()))?;
        Some(proc as usize)
    });
    addr.map(|p| unsafe { std::mem::transmute::<usize, NtQueryInformationProcessFn>(p) })
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

static SE_DEBUG_ENABLED: AtomicBool = AtomicBool::new(false);

/// Attempts to enable `SeDebugPrivilege` on the current process token (`OpenProcessToken` +
/// `LookupPrivilegeValueW(SE_DEBUG_NAME)` + `AdjustTokenPrivileges`).
///
/// Returns `Ok(true)` if enabled, `Ok(false)` when running non-elevated without the privilege
/// (`ERROR_NOT_ALL_ASSIGNED` / access denied, graceful downgrade), or `Err` on unexpected API failure.
pub fn try_enable_se_debug_privilege() -> Result<bool, String> {
    let mut token = HANDLE::default();
    if let Err(e) = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    } {
        SE_DEBUG_ENABLED.store(false, Ordering::SeqCst);
        return Err(format!("OpenProcessToken failed: {}", e));
    }
    let _token_guard = HandleGuard(token);

    let mut luid = LUID::default();
    unsafe { LookupPrivilegeValueW(PCWSTR::null(), SE_DEBUG_NAME, &mut luid) }
        .map_err(|e| format!("LookupPrivilegeValueW(SeDebugPrivilege) failed: {}", e))?;

    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };

    if let Err(e) = unsafe { AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None) } {
        SE_DEBUG_ENABLED.store(false, Ordering::SeqCst);
        let code = e.code().0 as u32;
        if code == ERROR_NOT_ALL_ASSIGNED.0 || code == (0x8007_0000 | ERROR_NOT_ALL_ASSIGNED.0) {
            return Ok(false);
        }
        return Err(format!("AdjustTokenPrivileges failed: {}", e));
    }

    let last_err = unsafe { GetLastError() };
    if last_err == ERROR_NOT_ALL_ASSIGNED {
        SE_DEBUG_ENABLED.store(false, Ordering::SeqCst);
        return Ok(false);
    }
    if last_err != ERROR_SUCCESS {
        SE_DEBUG_ENABLED.store(false, Ordering::SeqCst);
        return Err(format!(
            "AdjustTokenPrivileges GetLastError={}",
            last_err.0
        ));
    }

    SE_DEBUG_ENABLED.store(true, Ordering::SeqCst);
    Ok(true)
}

/// Returns whether `SeDebugPrivilege` was successfully enabled in this process.
pub fn is_se_debug_enabled() -> bool {
    SE_DEBUG_ENABLED.load(Ordering::SeqCst)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockReason {
    ProcessImageInWatchedDir,
    ProxyHostTargetingWatchedFile { target: String },
    AclTamperCommand { target: String },
    CopyExfilCommand { target: String },
    WhitelistTampered { target: String, expected_sha256: String, actual_sha256: String },
    EscapedCopy {
        original_path: String,
        match_kind: String,
        matched_hash: String,
    },
}

#[derive(Debug, Clone)]
pub struct ProcessBlockDecision {
    pub action: &'static str,
    pub target_path: String,
    pub process_name: String,
    pub command_line: String,
    pub details: String,
    pub reason: BlockReason,
}

/// Fingerprint of a non-whitelisted executable/script inside a monitored directory used to chase
/// escaped copies (exact SHA-256 or PE header + `.text` section hash) and match hollowed images.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedFileSig {
    pub path_key: String,
    pub original_path: String,
    pub file_size: u64,
    pub sha256: String,
    pub time_date_stamp: Option<u32>,
    pub size_of_image: Option<u32>,
    pub entry_point_rva: Option<u32>,
    pub section_hash: Option<String>,
}

impl TrackedFileSig {
    pub fn pe_header_key(&self) -> Option<(u32, u32, u32)> {
        Some((
            self.time_date_stamp?,
            self.size_of_image?,
            self.entry_point_rva?,
        ))
    }
}

/// Indexed collection of tracked non-whitelisted file fingerprints.
#[derive(Debug, Clone, Default)]
pub struct TrackedFingerprints {
    pub by_path: HashMap<String, TrackedFileSig>,
    pub sizes: HashSet<u64>,
    pub by_sha256: HashMap<String, TrackedFileSig>,
    pub by_pe_header: HashMap<(u32, u32, u32), Vec<TrackedFileSig>>,
}

impl TrackedFingerprints {
    pub fn is_empty(&self) -> bool {
        self.by_path.is_empty()
    }

    pub fn upsert(&mut self, mut sig: TrackedFileSig) {
        if sig.path_key.is_empty() {
            sig.path_key = normalize_path_key(&sig.original_path);
        }
        if sig.path_key.is_empty() {
            return;
        }
        sig.sha256 = sig.sha256.to_ascii_lowercase();
        sig.section_hash = sig.section_hash.map(|s| s.to_ascii_lowercase());
        self.by_path.insert(sig.path_key.clone(), sig);
        self.rebuild_indexes();
    }

    pub fn remove_path(&mut self, path: &Path) -> bool {
        let key = normalize_path_key(path);
        if self.by_path.remove(&key).is_some() {
            self.rebuild_indexes();
            true
        } else {
            false
        }
    }

    pub fn replace_all<I: IntoIterator<Item = TrackedFileSig>>(&mut self, items: I) {
        self.by_path.clear();
        for mut sig in items {
            if sig.path_key.is_empty() {
                sig.path_key = normalize_path_key(&sig.original_path);
            }
            if sig.path_key.is_empty() {
                continue;
            }
            sig.sha256 = sig.sha256.to_ascii_lowercase();
            sig.section_hash = sig.section_hash.map(|s| s.to_ascii_lowercase());
            self.by_path.insert(sig.path_key.clone(), sig);
        }
        self.rebuild_indexes();
    }

    pub fn rebuild_indexes(&mut self) {
        self.sizes.clear();
        self.by_sha256.clear();
        self.by_pe_header.clear();
        for sig in self.by_path.values() {
            if sig.file_size > 0 {
                self.sizes.insert(sig.file_size);
            }
            if !sig.sha256.is_empty() {
                self.by_sha256.insert(sig.sha256.clone(), sig.clone());
            }
            if let Some(hk) = sig.pe_header_key()
                && sig
                    .section_hash
                    .as_deref()
                    .is_some_and(|h| !h.is_empty())
            {
                self.by_pe_header.entry(hk).or_default().push(sig.clone());
            }
        }
    }

    pub fn match_sha256(&self, sha256: &str) -> Option<&TrackedFileSig> {
        let key = sha256.trim().to_ascii_lowercase();
        if key.is_empty() {
            None
        } else {
            self.by_sha256.get(&key)
        }
    }

    pub fn match_pe_section(
        &self,
        header_key: (u32, u32, u32),
        section_hash: &str,
    ) -> Option<&TrackedFileSig> {
        let sec_low = section_hash.trim().to_ascii_lowercase();
        if sec_low.is_empty() {
            return None;
        }
        self.by_pe_header
            .get(&header_key)?
            .iter()
            .find(|sig| sig.section_hash.as_deref() == Some(sec_low.as_str()))
    }
}

pub type SharedFingerprints = Arc<RwLock<TrackedFingerprints>>;

/// Creates an empty thread-safe fingerprint store.
pub fn new_shared_fingerprints() -> SharedFingerprints {
    Arc::new(RwLock::new(TrackedFingerprints::default()))
}

/// Computes a `TrackedFileSig` (size, SHA-256, and PE header + executable section hash if PE)
/// using `open_file_for_read` so `SeBackupPrivilege` bypasses `Deny FILE_READ_DATA` when elevated.
pub fn build_sig_for_file(path: &Path) -> Option<TrackedFileSig> {
    let disp = normalize_path_display(path);
    let path_key = normalize_path_key(&disp);
    if path_key.is_empty() {
        return None;
    }
    if let Some(pe) = compute_pe_fingerprint(path) {
        return Some(TrackedFileSig {
            path_key,
            original_path: disp,
            file_size: pe.file_size,
            sha256: pe.sha256.to_ascii_lowercase(),
            time_date_stamp: Some(pe.time_date_stamp),
            size_of_image: Some(pe.size_of_image),
            entry_point_rva: Some(pe.entry_point_rva),
            section_hash: Some(pe.section_hash.to_ascii_lowercase()),
        });
    }
    let file = crate::scanner::open_file_for_read(path).ok()?;
    let file_size = file.metadata().ok()?.len();
    drop(file);
    let sha256 = compute_sha256(path).ok()?.to_ascii_lowercase();
    Some(TrackedFileSig {
        path_key,
        original_path: disp,
        file_size,
        sha256,
        time_date_stamp: None,
        size_of_image: None,
        entry_point_rva: None,
        section_hash: None,
    })
}

/// Finding emitted by Process Hollowing inspection (`PEB.ImageBaseAddress` mapped as `MEM_PRIVATE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HollowingFinding {
    pub pid: u32,
    pub process_name: String,
    pub image_path: String,
    pub image_base: usize,
    pub matched_original_path: Option<String>,
    pub pe_header_key: Option<(u32, u32, u32)>,
    pub allocation_protect: u32,
}

#[derive(Debug, Clone)]
pub struct GuardPolicy {
    pub watched_dirs: Vec<String>,
    pub whitelist: Vec<WhitelistEntry>,
    pub enabled: bool,
    pub hash_chase_enabled: bool,
    pub hollowing_guard_enabled: bool,
}

impl GuardPolicy {
    pub fn from_config(config: &AppConfig) -> Self {
        let mut expanded = Vec::with_capacity(config.watched_dirs.len() * 2);
        for d in &config.watched_dirs {
            let norm = normalize_path_display(d);
            if !norm.is_empty() && !expanded.iter().any(|x: &String| x.eq_ignore_ascii_case(&norm)) {
                expanded.push(norm.clone());
            }
            let long = expand_long_path_with_ancestors(&norm);
            if !long.is_empty() && !expanded.iter().any(|x| x.eq_ignore_ascii_case(&long)) {
                expanded.push(long);
            }
        }
        Self {
            watched_dirs: expanded,
            whitelist: config.whitelist.clone(),
            enabled: config.realtime_protection && config.etw_enabled,
            hash_chase_enabled: config.hash_chase_enabled,
            hollowing_guard_enabled: config.hollowing_guard_enabled,
        }
    }
}

pub type EventCallback = Arc<dyn Fn(GuardEvent) + Send + Sync>;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct HollowTask {
    due: Instant,
    pid: u32,
}

impl Ord for HollowTask {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Reverse order for min-heap by earliest deadline.
        other.due.cmp(&self.due).then_with(|| self.pid.cmp(&other.pid))
    }
}

impl PartialOrd for HollowTask {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Default)]
struct HollowQueueInner {
    stopped: bool,
    heap: std::collections::BinaryHeap<HollowTask>,
}

struct HollowQueue {
    inner: Mutex<HollowQueueInner>,
    cv: std::sync::Condvar,
}

impl HollowQueue {
    fn new() -> Self {
        Self {
            inner: Mutex::new(HollowQueueInner::default()),
            cv: std::sync::Condvar::new(),
        }
    }

    fn schedule_delays_ms(&self, pid: u32, delays_ms: &[u64]) {
        if pid == 0 || pid == 4 || pid == std::process::id() {
            return;
        }
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        if guard.stopped {
            return;
        }
        let now = Instant::now();
        for &ms in delays_ms {
            if guard.heap.len() >= 1024 {
                break;
            }
            guard.heap.push(HollowTask {
                due: now + Duration::from_millis(ms),
                pid,
            });
        }
        self.cv.notify_one();
    }

    fn stop(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.stopped = true;
            guard.heap.clear();
            self.cv.notify_all();
        }
    }
}

struct EtwSharedState {
    policy: RwLock<GuardPolicy>,
    fingerprints: SharedFingerprints,
    recent_blocked: Mutex<HashMap<(u32, String), Instant>>,
    audit_provider_active: AtomicBool,
    hollow_queue: HollowQueue,
    callback: EventCallback,
}

impl EtwSharedState {
    fn record_if_not_recent(&self, pid: u32, target: &str) -> bool {
        let Ok(mut map) = self.recent_blocked.lock() else {
            return true;
        };
        let now = Instant::now();
        map.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(10));
        let key = (pid, normalize_path_key(target));
        if map.contains_key(&key) {
            return false;
        }
        map.insert(key, now);
        true
    }
}

/// Manages a real-time ETW trace session (`Microsoft-Windows-Kernel-Process` and optional
/// `Microsoft-Windows-Kernel-Audit-API-Calls`) plus bounded Process Hollowing re-check queue.
pub struct EtwGuard {
    stop_flag: Arc<AtomicBool>,
    session_handle: Arc<AtomicU64>,
    trace_handle: Arc<AtomicU64>,
    shared: Arc<EtwSharedState>,
    trace_thread: Option<JoinHandle<()>>,
    flush_thread: Option<JoinHandle<()>>,
    hollow_thread: Option<JoinHandle<()>>,
}

impl EtwGuard {
    /// Starts a real-time ETW session with an empty isolated fingerprint store.
    pub fn start(policy: GuardPolicy, callback: EventCallback) -> Result<Self, String> {
        Self::start_with_fingerprints(policy, new_shared_fingerprints(), callback)
    }

    /// Starts a real-time ETW session listening to `Microsoft-Windows-Kernel-Process` `ProcessStart`
    /// and (best-effort) `Microsoft-Windows-Kernel-Audit-API-Calls`, sharing `fingerprints` with
    /// `GuardEngine`. Any stale session with the same name is stopped first.
    pub fn start_with_fingerprints(
        policy: GuardPolicy,
        fingerprints: SharedFingerprints,
        callback: EventCallback,
    ) -> Result<Self, String> {
        let _ = try_enable_se_debug_privilege();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let session_handle = Arc::new(AtomicU64::new(0));
        let trace_handle = Arc::new(AtomicU64::new(INVALID_PROCESSTRACE_VALUE));
        let shared = Arc::new(EtwSharedState {
            policy: RwLock::new(policy.clone()),
            fingerprints,
            recent_blocked: Mutex::new(HashMap::new()),
            audit_provider_active: AtomicBool::new(false),
            hollow_queue: HollowQueue::new(),
            callback,
        });

        // Clean up any leftover session from a previous crash.
        let _ = stop_named_etw_session(ETW_SESSION_NAME);

        let started_handle = start_realtime_etw_session(ETW_SESSION_NAME)?;
        session_handle.store(started_handle, Ordering::SeqCst);

        // Enable Microsoft-Windows-Kernel-Process (keyword 0x10 = WINEVENT_KEYWORD_PROCESS)
        let enable_err = unsafe {
            EnableTraceEx2(
                windows::Win32::System::Diagnostics::Etw::CONTROLTRACE_HANDLE {
                    Value: started_handle,
                },
                &KERNEL_PROCESS_PROVIDER_GUID,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                TRACE_LEVEL_INFORMATION as u8,
                WINEVENT_KEYWORD_PROCESS,
                0,
                0,
                None,
            )
        };
        if enable_err != ERROR_SUCCESS {
            let _ = stop_named_etw_session(ETW_SESSION_NAME);
            return Err(format!(
                "EnableTraceEx2(Kernel-Process) failed with Win32 error {}",
                enable_err.0
            ));
        }

        // Best-effort enable Microsoft-Windows-Kernel-Audit-API-Calls (OpenProcess / OpenThread)
        if policy.hollowing_guard_enabled {
            let audit_err = unsafe {
                EnableTraceEx2(
                    windows::Win32::System::Diagnostics::Etw::CONTROLTRACE_HANDLE {
                        Value: started_handle,
                    },
                    &KERNEL_AUDIT_API_CALLS_PROVIDER_GUID,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                    TRACE_LEVEL_INFORMATION as u8,
                    0,
                    0,
                    0,
                    None,
                )
            };
            if audit_err == ERROR_SUCCESS {
                shared.audit_provider_active.store(true, Ordering::SeqCst);
            } else {
                shared.audit_provider_active.store(false, Ordering::SeqCst);
                (shared.callback)(GuardEvent::Warning {
                    message: format!(
                        "Kernel-Audit-API-Calls 提供程序启用失败 (code={})，已降级为 ProcessStart 错峰内存核查模式",
                        audit_err.0
                    ),
                });
            }
        }

        // Open consumer handle before spawning thread so errors surface synchronously.
        let opened_trace = open_realtime_trace(ETW_SESSION_NAME, Arc::as_ptr(&shared) as *mut c_void)?;
        trace_handle.store(opened_trace, Ordering::SeqCst);

        let shared_for_trace = Arc::clone(&shared);
        let stop_for_trace = Arc::clone(&stop_flag);
        let trace_handle_ref = Arc::clone(&trace_handle);
        let trace_thread = thread::Builder::new()
            .name("we-etw-consumer".to_string())
            .spawn(move || {
                // Hold an extra Arc keepalive while ProcessTrace is running.
                let _keepalive = Arc::clone(&shared_for_trace);
                let h = PROCESSTRACE_HANDLE {
                    Value: trace_handle_ref.load(Ordering::SeqCst),
                };
                if h.Value != INVALID_PROCESSTRACE_VALUE {
                    let err = unsafe { ProcessTrace(&[h], None, None) };
                    if err != ERROR_SUCCESS && !stop_for_trace.load(Ordering::SeqCst) {
                        (shared_for_trace.callback)(GuardEvent::Warning {
                            message: format!("ETW ProcessTrace 退出 (code={})", err.0),
                        });
                    }
                }
            })
            .map_err(|e| {
                unsafe {
                    let _ = CloseTrace(PROCESSTRACE_HANDLE { Value: opened_trace });
                }
                let _ = stop_named_etw_session(ETW_SESSION_NAME);
                format!("Failed to spawn ETW consumer thread: {}", e)
            })?;

        // Flush partial real-time buffers periodically (~25ms) so short-lived script hosts
        // are caught promptly instead of waiting for ETW's minimum 1-second FlushTimer.
        let stop_for_flush = Arc::clone(&stop_flag);
        let session_for_flush = Arc::clone(&session_handle);
        let flush_thread = thread::Builder::new()
            .name("we-etw-flusher".to_string())
            .spawn(move || {
                while !stop_for_flush.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(25));
                    if stop_for_flush.load(Ordering::SeqCst) {
                        break;
                    }
                    let sh = session_for_flush.load(Ordering::SeqCst);
                    if sh != 0 {
                        let _ = flush_etw_session(sh);
                    }
                }
            })
            .ok();

        // Single bounded Condvar worker for staggered Process Hollowing re-checks (15/50/150/400ms
        // on ProcessStart, 25/100ms on Kernel-Audit-API-Calls).
        let shared_for_hollow = Arc::clone(&shared);
        let stop_for_hollow = Arc::clone(&stop_flag);
        let hollow_thread = thread::Builder::new()
            .name("we-hollow-recheck".to_string())
            .spawn(move || {
                run_hollow_recheck_loop(&shared_for_hollow, &stop_for_hollow);
            })
            .ok();

        Ok(Self {
            stop_flag,
            session_handle,
            trace_handle,
            shared,
            trace_thread: Some(trace_thread),
            flush_thread,
            hollow_thread,
        })
    }

    pub fn update_policy(&self, policy: GuardPolicy) {
        if let Ok(mut guard) = self.shared.policy.write() {
            *guard = policy;
        }
    }

    /// Returns whether `Microsoft-Windows-Kernel-Audit-API-Calls` was successfully enabled.
    pub fn is_audit_provider_active(&self) -> bool {
        self.shared.audit_provider_active.load(Ordering::SeqCst)
    }

    /// Returns whether Process Hollowing memory inspection is active in this ETW session.
    pub fn is_hollowing_guard_active(&self) -> bool {
        let policy_on = self
            .shared
            .policy
            .read()
            .map(|p| p.enabled && p.hollowing_guard_enabled)
            .unwrap_or(false);
        policy_on && (self.is_audit_provider_active() || self.hollow_thread.is_some())
    }

    pub fn stop(&mut self) {
        if self.stop_flag.swap(true, Ordering::SeqCst) {
            return;
        }
        self.shared.hollow_queue.stop();

        let sh = self.session_handle.swap(0, Ordering::SeqCst);
        if sh != 0 {
            let _ = stop_etw_session_by_handle(sh, ETW_SESSION_NAME);
        } else {
            let _ = stop_named_etw_session(ETW_SESSION_NAME);
        }

        let th = self
            .trace_handle
            .swap(INVALID_PROCESSTRACE_VALUE, Ordering::SeqCst);
        if th != INVALID_PROCESSTRACE_VALUE {
            unsafe {
                let _ = CloseTrace(PROCESSTRACE_HANDLE { Value: th });
            }
        }

        if let Some(h) = self.hollow_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.flush_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.trace_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for EtwGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn build_etw_properties_buffer(session_name: &str) -> (Vec<u32>, usize) {
    let name_wide: Vec<u16> = session_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let name_bytes = name_wide.len() * 2;
    let total_bytes = props_size + name_bytes + 1024;
    let words = total_bytes.div_ceil(4);
    let mut buf = vec![0u32; words];

    unsafe {
        let props = &mut *(buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES);
        props.Wnode.BufferSize = (words * 4) as u32;
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.Wnode.ClientContext = 1; // QPC
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING;
        props.BufferSize = 4; // 4 KiB buffers for low-latency flush
        props.MinimumBuffers = 2;
        props.MaximumBuffers = 32;
        props.FlushTimer = 1;
        props.LoggerNameOffset = props_size as u32;
        let dst = (buf.as_mut_ptr() as *mut u8).add(props_size) as *mut u16;
        std::ptr::copy_nonoverlapping(name_wide.as_ptr(), dst, name_wide.len());
    }

    (buf, words * 4)
}

fn start_realtime_etw_session(session_name: &str) -> Result<u64, String> {
    let (mut buf, _) = build_etw_properties_buffer(session_name);
    let props_ptr = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    let name_wide: Vec<u16> = session_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut handle = windows::Win32::System::Diagnostics::Etw::CONTROLTRACE_HANDLE::default();

    let err = unsafe {
        StartTraceW(
            &mut handle,
            PCWSTR(name_wide.as_ptr()),
            props_ptr,
        )
    };
    if err != ERROR_SUCCESS {
        return Err(format!(
            "StartTraceW({}) failed with Win32 error {}",
            session_name, err.0
        ));
    }
    Ok(handle.Value)
}

fn stop_named_etw_session(session_name: &str) -> Result<(), String> {
    let (mut buf, _) = build_etw_properties_buffer(session_name);
    let props_ptr = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    let name_wide: Vec<u16> = session_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let err = unsafe {
        ControlTraceW(
            windows::Win32::System::Diagnostics::Etw::CONTROLTRACE_HANDLE::default(),
            PCWSTR(name_wide.as_ptr()),
            props_ptr,
            EVENT_TRACE_CONTROL_STOP,
        )
    };
    if err == ERROR_SUCCESS || err == WIN32_ERROR(ERROR_WMI_INSTANCE_NOT_FOUND_CODE) {
        Ok(())
    } else {
        Err(format!("ControlTraceW(STOP) failed: {}", err.0))
    }
}

fn stop_etw_session_by_handle(session_handle: u64, session_name: &str) -> Result<(), String> {
    let (mut buf, _) = build_etw_properties_buffer(session_name);
    let props_ptr = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    let err = unsafe {
        ControlTraceW(
            windows::Win32::System::Diagnostics::Etw::CONTROLTRACE_HANDLE {
                Value: session_handle,
            },
            PCWSTR::null(),
            props_ptr,
            EVENT_TRACE_CONTROL_STOP,
        )
    };
    if err == ERROR_SUCCESS || err == WIN32_ERROR(ERROR_WMI_INSTANCE_NOT_FOUND_CODE) {
        Ok(())
    } else {
        stop_named_etw_session(session_name)
    }
}

fn flush_etw_session(session_handle: u64) -> Result<(), String> {
    let (mut buf, _) = build_etw_properties_buffer(ETW_SESSION_NAME);
    let props_ptr = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    let err = unsafe {
        ControlTraceW(
            windows::Win32::System::Diagnostics::Etw::CONTROLTRACE_HANDLE {
                Value: session_handle,
            },
            PCWSTR::null(),
            props_ptr,
            EVENT_TRACE_CONTROL_FLUSH,
        )
    };
    if err == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!("ControlTraceW(FLUSH) error {}", err.0))
    }
}

fn open_realtime_trace(session_name: &str, context: *mut c_void) -> Result<u64, String> {
    let mut name_wide: Vec<u16> = session_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut logfile = EVENT_TRACE_LOGFILEW::default();
    logfile.LoggerName = PWSTR(name_wide.as_mut_ptr());
    logfile.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(etw_event_record_callback);
    logfile.Context = context;

    let handle = unsafe { OpenTraceW(&mut logfile) };
    if handle.Value == INVALID_PROCESSTRACE_VALUE {
        return Err(format!(
            "OpenTraceW({}) failed: {}",
            session_name,
            std::io::Error::last_os_error()
        ));
    }
    Ok(handle.Value)
}

unsafe extern "system" fn etw_event_record_callback(event_record: *mut EVENT_RECORD) {
    if event_record.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let record = unsafe { &*event_record };
        if record.UserContext.is_null() {
            return;
        }
        let shared = unsafe { &*(record.UserContext as *const EtwSharedState) };
        let provider = record.EventHeader.ProviderId;
        let event_id = record.EventHeader.EventDescriptor.Id;
        if provider == KERNEL_PROCESS_PROVIDER_GUID && event_id == KERNEL_PROCESS_START_EVENT_ID {
            handle_kernel_process_start(record, shared);
        } else if provider == KERNEL_AUDIT_API_CALLS_PROVIDER_GUID
            && (event_id == AUDIT_EVENT_OPEN_PROCESS || event_id == AUDIT_EVENT_OPEN_THREAD)
        {
            handle_kernel_audit_api_call(record, event_id, shared);
        }
    }));
}

fn extract_etw_child_pid_and_image(record: &EVENT_RECORD) -> (Option<u32>, Option<String>) {
    let mut pid = extract_u32_property(record, "ProcessID");
    if pid.is_none() && !record.UserData.is_null() && record.UserDataLength >= 4 {
        let bytes = unsafe { std::slice::from_raw_parts(record.UserData as *const u8, 4) };
        let candidate = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if candidate != 0 {
            pid = Some(candidate);
        }
    }
    let image = extract_wstring_property(record, "ImageName");
    (pid, image)
}

fn extract_u32_property(record: &EVENT_RECORD, name: &str) -> Option<u32> {
    let name_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let desc = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: name_w.as_ptr() as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    };
    let mut val = [0u8; 4];
    let err = unsafe { TdhGetProperty(record, None, &[desc], &mut val) };
    if err == 0 {
        Some(u32::from_le_bytes(val))
    } else {
        None
    }
}

fn extract_wstring_property(record: &EVENT_RECORD, name: &str) -> Option<String> {
    let name_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let desc = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: name_w.as_ptr() as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    };
    let mut buf = vec![0u8; 1024];
    let err = unsafe { TdhGetProperty(record, None, &[desc], &mut buf) };
    if err != 0 {
        return None;
    }
    let mut wide = Vec::new();
    for pair in buf.chunks_exact(2) {
        let code = u16::from_le_bytes([pair[0], pair[1]]);
        if code == 0 {
            break;
        }
        wide.push(code);
    }
    let s = String::from_utf16_lossy(&wide).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn handle_kernel_process_start(record: &EVENT_RECORD, shared: &EtwSharedState) {
    let (Some(child_pid), etw_image) = extract_etw_child_pid_and_image(record) else {
        return;
    };
    if child_pid == 0 || child_pid == 4 || child_pid == std::process::id() {
        return;
    }

    let policy = match shared.policy.read() {
        Ok(g) => g.clone(),
        Err(_) => return,
    };
    if !policy.enabled {
        return;
    }

    let fp_snapshot = if policy.hash_chase_enabled {
        shared.fingerprints.read().ok().map(|g| g.clone())
    } else {
        None
    };

    if !policy.watched_dirs.is_empty() || fp_snapshot.as_ref().is_some_and(|fp| !fp.is_empty()) {
        inspect_and_maybe_terminate_pid(
            child_pid,
            etw_image.as_deref(),
            &policy,
            fp_snapshot.as_ref(),
            "ETW",
            Some(shared),
            &*shared.callback,
        );
    }

    if policy.hollowing_guard_enabled {
        // Staggered post-creation checks catch CREATE_SUSPENDED -> NtUnmapViewOfSection -> VirtualAllocEx
        // injectors even when OpenProcess/OpenThread is never invoked.
        shared
            .hollow_queue
            .schedule_delays_ms(child_pid, &[15, 50, 150, 400]);
    }
}

fn handle_kernel_audit_api_call(record: &EVENT_RECORD, event_id: u16, shared: &EtwSharedState) {
    let policy = match shared.policy.read() {
        Ok(g) => g.clone(),
        Err(_) => return,
    };
    if !policy.enabled || !policy.hollowing_guard_enabled {
        return;
    }

    if let Some(rc) = extract_u32_property(record, "ReturnCode")
        && rc != 0
    {
        return;
    }
    let Some(target_pid) = extract_u32_property(record, "TargetProcessId") else {
        return;
    };
    if target_pid == 0 || target_pid == 4 || target_pid == std::process::id() {
        return;
    }

    if let Some(desired_access) = extract_u32_property(record, "DesiredAccess") {
        let interesting = match event_id {
            AUDIT_EVENT_OPEN_PROCESS => {
                (desired_access
                    & (PROCESS_VM_WRITE.0 | PROCESS_VM_OPERATION.0 | PROCESS_CREATE_THREAD.0))
                    != 0
            }
            AUDIT_EVENT_OPEN_THREAD => (desired_access & THREAD_SET_CONTEXT_MASK) != 0,
            _ => false,
        };
        if !interesting {
            return;
        }
    }

    let _ = inspect_and_maybe_terminate_hollowed_pid(target_pid, shared, "ETW-AuditAPI");
    shared
        .hollow_queue
        .schedule_delays_ms(target_pid, &[25, 100]);
}

fn run_hollow_recheck_loop(shared: &EtwSharedState, stop_flag: &AtomicBool) {
    loop {
        let mut guard = match shared.hollow_queue.inner.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if guard.stopped || stop_flag.load(Ordering::SeqCst) {
            return;
        }
        let Some(top) = guard.heap.peek().copied() else {
            let Ok(next_guard) = shared.hollow_queue.cv.wait(guard) else {
                return;
            };
            drop(next_guard);
            continue;
        };
        let now = Instant::now();
        if top.due > now {
            let wait_dur = top.due.saturating_duration_since(now);
            let Ok((next_guard, _)) = shared.hollow_queue.cv.wait_timeout(guard, wait_dur) else {
                return;
            };
            drop(next_guard);
            continue;
        }
        guard.heap.pop();
        // Coalesce duplicate immediately-due tasks for the same PID.
        while let Some(next_top) = guard.heap.peek().copied() {
            if next_top.pid == top.pid && next_top.due <= now {
                guard.heap.pop();
            } else {
                break;
            }
        }
        drop(guard);

        let policy_on = shared
            .policy
            .read()
            .map(|p| p.enabled && p.hollowing_guard_enabled)
            .unwrap_or(false);
        if policy_on {
            let _ = inspect_and_maybe_terminate_hollowed_pid(top.pid, shared, "ETW-HollowGuard");
        }
    }
}

/// Scans all currently running processes via Toolhelp snapshot and terminates any process
/// executing from a watched directory (or proxy/script host targeting a watched file).
pub fn scan_running_processes(
    policy: &GuardPolicy,
    callback: &EventCallback,
) -> Vec<BlockLogEntry> {
    scan_running_processes_with_fingerprints(policy, None, callback)
}

/// Scans all currently running processes via Toolhelp snapshot, optionally also matching escaped
/// copies against `fingerprints` when `policy.hash_chase_enabled` is enabled.
pub fn scan_running_processes_with_fingerprints(
    policy: &GuardPolicy,
    fingerprints: Option<&TrackedFingerprints>,
    callback: &EventCallback,
) -> Vec<BlockLogEntry> {
    let mut blocked = Vec::new();
    let fp_non_empty = policy.hash_chase_enabled && fingerprints.is_some_and(|fp| !fp.is_empty());
    if !policy.enabled || (policy.watched_dirs.is_empty() && !fp_non_empty) {
        return blocked;
    }

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    let Ok(snap_handle) = snap else {
        return blocked;
    };
    let _snap_guard = HandleGuard(snap_handle);

    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    if unsafe { Process32FirstW(snap_handle, &mut entry) }.is_err() {
        return blocked;
    }

    loop {
        let pid = entry.th32ProcessID;
        if pid != 0 && pid != 4 && pid != std::process::id() {
            if let Some(log) = inspect_and_maybe_terminate_pid(
                pid,
                None,
                policy,
                if fp_non_empty { fingerprints } else { None },
                "Snapshot",
                None,
                &**callback,
            ) {
                blocked.push(log);
            }
        }
        if unsafe { Process32NextW(snap_handle, &mut entry) }.is_err() {
            break;
        }
    }

    blocked
}

/// Sweeps running processes for Process Hollowing (`PEB.ImageBaseAddress` mapped as `MEM_PRIVATE`)
/// and terminates any detected hollowed process with `STATUS_ACCESS_DENIED` (`0xC0000022`).
pub fn scan_running_hollowing(
    policy: &GuardPolicy,
    fingerprints: Option<&TrackedFingerprints>,
    callback: &EventCallback,
) -> Vec<BlockLogEntry> {
    let mut blocked = Vec::new();
    if !policy.enabled || !policy.hollowing_guard_enabled {
        return blocked;
    }

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    let Ok(snap_handle) = snap else {
        return blocked;
    };
    let _snap_guard = HandleGuard(snap_handle);

    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(snap_handle, &mut entry) }.is_err() {
        return blocked;
    }

    let empty_fp = TrackedFingerprints::default();
    let fp = fingerprints.unwrap_or(&empty_fp);
    loop {
        let pid = entry.th32ProcessID;
        if pid != 0 && pid != 4 && pid != std::process::id() {
            if let Some(finding) = inspect_process_hollowing(pid, fp) {
                let target_disp = if finding.image_path.is_empty() {
                    format!("PID:{}", pid)
                } else {
                    finding.image_path.clone()
                };
                let (_term_ok, term_note) = terminate_process_handle_access_denied(None, pid);
                let orig_note = finding
                    .matched_original_path
                    .as_deref()
                    .map(|p| format!(", 匹配追踪样本: {}", p))
                    .unwrap_or_default();
                let details = format!(
                    "检测到进程镂空注入 (PID {}, 宿主页 ImageBase=0x{:X} 为 MEM_PRIVATE/Protect=0x{:X}{}){}",
                    pid, finding.image_base, finding.allocation_protect, orig_note, term_note
                );
                log_windows_event(1003, true, &details);
                let log_entry = BlockLogEntry::new(
                    "Snapshot-HollowGuard",
                    BlockAction::ProcessHollowingBlocked.label(),
                    &target_disp,
                    &finding.process_name,
                    pid,
                    "",
                    details,
                );
                callback(GuardEvent::ProcessBlocked {
                    entry: log_entry.clone(),
                });
                blocked.push(log_entry);
            }
        }
        if unsafe { Process32NextW(snap_handle, &mut entry) }.is_err() {
            break;
        }
    }

    blocked
}

fn inspect_and_maybe_terminate_hollowed_pid(
    pid: u32,
    shared: &EtwSharedState,
    source: &str,
) -> Option<BlockLogEntry> {
    if pid == 0 || pid == 4 || pid == std::process::id() {
        return None;
    }
    let fp = shared.fingerprints.read().ok()?;
    let finding = inspect_process_hollowing(pid, &fp)?;
    drop(fp);

    let target_disp = if finding.image_path.is_empty() {
        format!("PID:{}", pid)
    } else {
        finding.image_path.clone()
    };
    if !shared.record_if_not_recent(pid, &format!("hollow:{}", target_disp)) {
        return None;
    }

    let (terminated, term_note) = terminate_process_handle_access_denied(None, pid);
    let action = if terminated {
        BlockAction::ProcessHollowingBlocked.label()
    } else {
        "内存注入拦截(进程已退出或受限)"
    };
    let orig_note = finding
        .matched_original_path
        .as_deref()
        .map(|p| format!(", 匹配追踪样本: {}", p))
        .unwrap_or_default();
    let details = format!(
        "检测到进程镂空注入 (PID {}, 宿主 {} ImageBase=0x{:X} 为 MEM_PRIVATE/Protect=0x{:X}{}){}",
        pid,
        finding.process_name,
        finding.image_base,
        finding.allocation_protect,
        orig_note,
        term_note
    );
    log_windows_event(1003, true, &details);

    let log_entry = BlockLogEntry::new(
        source,
        action,
        &target_disp,
        &finding.process_name,
        pid,
        "",
        details,
    );
    (shared.callback)(GuardEvent::ProcessBlocked {
        entry: log_entry.clone(),
    });
    Some(log_entry)
}

/// Inspects a running process for Process Hollowing by reading `PEB.ImageBaseAddress` (both
/// x64 `PEB+0x10` and WoW64 `PEB32+0x08`) and verifying `VirtualQueryEx`:
/// if `State == MEM_COMMIT && Type == MEM_PRIVATE` (with an `MZ` header or executable protection)
/// while the process remains `STILL_ACTIVE`, returns a `HollowingFinding` enriched with any
/// matching tracked sample from `fingerprints`.
pub fn inspect_process_hollowing(
    pid: u32,
    fingerprints: &TrackedFingerprints,
) -> Option<HollowingFinding> {
    if pid == 0 || pid == 4 || pid == std::process::id() {
        return None;
    }
    let h_proc = unsafe {
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, false, pid)
    }
    .ok()?;
    let _guard = HandleGuard(h_proc);

    if !is_process_still_active(h_proc) {
        return None;
    }

    let image_bases = query_peb_image_bases(h_proc);
    if image_bases.is_empty() {
        return None;
    }

    let image_path = query_process_image_path(h_proc).unwrap_or_default();
    let resolved_path = if image_path.is_empty() {
        String::new()
    } else {
        resolve_and_normalize_path(&image_path, None)
    };
    let process_name = if resolved_path.is_empty() {
        format!("pid-{}", pid)
    } else {
        Path::new(&resolved_path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| resolved_path.clone())
    };

    for base in image_bases {
        if base == 0 {
            continue;
        }
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        let ret = unsafe {
            VirtualQueryEx(
                h_proc,
                Some(base as *const c_void),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if ret == 0 || !is_process_still_active(h_proc) {
            continue;
        }

        if mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE {
            let mut hdr_buf = [0u8; 4096];
            let mut bytes_read = 0usize;
            let read_ok = unsafe {
                ReadProcessMemory(
                    h_proc,
                    base as *const c_void,
                    hdr_buf.as_mut_ptr().cast(),
                    hdr_buf.len(),
                    Some(&mut bytes_read),
                )
            }
            .is_ok();

            let hdr_slice = if read_ok { &hdr_buf[..bytes_read] } else { &[] };
            let pe_header_key = parse_pe_header_bytes(hdr_slice);
            let has_mz = hdr_slice.len() >= 2 && hdr_slice[0] == b'M' && hdr_slice[1] == b'Z';
            let is_exec = is_executable_page_protect(mbi.Protect.0);
            if !has_mz && pe_header_key.is_none() && !is_exec {
                continue;
            }

            let matched_original_path = pe_header_key.and_then(|hk| {
                fingerprints
                    .by_pe_header
                    .get(&hk)
                    .and_then(|list| list.first())
                    .map(|sig| sig.original_path.clone())
            });

            return Some(HollowingFinding {
                pid,
                process_name,
                image_path: resolved_path,
                image_base: base,
                matched_original_path,
                pe_header_key,
                allocation_protect: mbi.Protect.0,
            });
        }
    }

    None
}

fn is_process_still_active(h_proc: HANDLE) -> bool {
    let mut exit_code = 0u32;
    unsafe { GetExitCodeProcess(h_proc, &mut exit_code) }.is_ok()
        && exit_code == STILL_ACTIVE.0 as u32
}

fn is_executable_page_protect(protect: u32) -> bool {
    (protect
        & (PAGE_EXECUTE.0
            | PAGE_EXECUTE_READ.0
            | PAGE_EXECUTE_READWRITE.0
            | PAGE_EXECUTE_WRITECOPY.0))
        != 0
}

fn query_peb_image_bases(handle: HANDLE) -> Vec<usize> {
    let mut bases = Vec::with_capacity(2);
    if let Some(nt_query) = get_nt_query_information_process() {
        // 1. Check 32-bit WoW64 PEB.ImageBaseAddress (offset 0x08) if applicable.
        let mut peb32_addr: usize = 0;
        let mut ret_len = 0u32;
        let status32 = unsafe {
            nt_query(
                handle,
                PROCESS_WOW64_INFORMATION_CLASS,
                (&raw mut peb32_addr).cast(),
                std::mem::size_of::<usize>() as u32,
                &mut ret_len,
            )
        };
        if status32.0 >= 0 && peb32_addr != 0 {
            let mut base32: u32 = 0;
            let mut bytes_read = 0usize;
            if unsafe {
                ReadProcessMemory(
                    handle,
                    (peb32_addr + 0x08) as *const c_void,
                    (&raw mut base32).cast(),
                    4,
                    Some(&mut bytes_read),
                )
            }
            .is_ok()
                && base32 != 0
            {
                bases.push(base32 as usize);
            }
        }

        // 2. Check native 64-bit PEB.ImageBaseAddress (offset 0x10).
        let mut pbi = PROCESS_BASIC_INFORMATION::default();
        let status64 = unsafe {
            nt_query(
                handle,
                PROCESS_BASIC_INFORMATION_CLASS,
                (&raw mut pbi).cast(),
                std::mem::size_of::<PROCESS_BASIC_INFORMATION>() as u32,
                &mut ret_len,
            )
        };
        if status64.0 >= 0 && !pbi.PebBaseAddress.is_null() {
            let mut base64: usize = 0;
            let mut bytes_read = 0usize;
            if unsafe {
                ReadProcessMemory(
                    handle,
                    ((pbi.PebBaseAddress as usize) + 0x10) as *const c_void,
                    (&raw mut base64).cast(),
                    std::mem::size_of::<usize>(),
                    Some(&mut bytes_read),
                )
            }
            .is_ok()
                && base64 != 0
                && !bases.contains(&base64)
            {
                bases.push(base64);
            }
        }
    }
    bases
}

/// Parses `(TimeDateStamp, SizeOfImage, AddressOfEntryPoint)` from an in-memory PE header buffer.
pub fn parse_pe_header_bytes(buf: &[u8]) -> Option<(u32, u32, u32)> {
    if buf.len() < 64 || buf[0] != b'M' || buf[1] != b'Z' {
        return None;
    }
    let e_lfanew = u32::from_le_bytes([buf[60], buf[61], buf[62], buf[63]]) as usize;
    if e_lfanew < 4 || e_lfanew.checked_add(24 + 60)? > buf.len() {
        return None;
    }
    let pe_hdr = &buf[e_lfanew..e_lfanew + 24];
    if &pe_hdr[0..4] != b"PE\0\0" {
        return None;
    }
    let time_date_stamp = u32::from_le_bytes([pe_hdr[8], pe_hdr[9], pe_hdr[10], pe_hdr[11]]);
    let size_of_opt = u16::from_le_bytes([pe_hdr[20], pe_hdr[21]]) as usize;
    if size_of_opt < 60 || e_lfanew.checked_add(24 + size_of_opt)? > buf.len() {
        return None;
    }
    let opt = &buf[e_lfanew + 24..e_lfanew + 24 + 60];
    let magic = u16::from_le_bytes([opt[0], opt[1]]);
    if magic != 0x010B && magic != 0x020B {
        return None;
    }
    let entry_point_rva = u32::from_le_bytes([opt[16], opt[17], opt[18], opt[19]]);
    let size_of_image = u32::from_le_bytes([opt[56], opt[57], opt[58], opt[59]]);
    Some((time_date_stamp, size_of_image, entry_point_rva))
}

/// Best-effort writes an entry to Windows Event Log under source `WEExecGuard`.
/// Never panics and ignores errors cleanly when running non-elevated.
pub fn log_windows_event(event_id: u32, is_error: bool, message: &str) {
    let source_w: Vec<u16> = EVENT_SOURCE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let msg_w: Vec<u16> = message
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let h_event_log = match unsafe { RegisterEventSourceW(PCWSTR::null(), PCWSTR(source_w.as_ptr())) } {
        Ok(h) if !h.is_invalid() => h,
        _ => return,
    };
    let evt_type: REPORT_EVENT_TYPE = if is_error {
        EVENTLOG_ERROR_TYPE
    } else {
        EVENTLOG_WARNING_TYPE
    };
    let strings = [PCWSTR(msg_w.as_ptr())];
    unsafe {
        let _ = ReportEventW(
            h_event_log,
            evt_type,
            0,
            event_id,
            None,
            0,
            Some(&strings),
            None,
        );
        let _ = DeregisterEventSource(h_event_log);
    }
}

fn terminate_process_handle_access_denied(h_proc: Option<HANDLE>, pid: u32) -> (bool, String) {
    if let Some(h) = h_proc {
        match unsafe { TerminateProcess(h, BLOCKED_EXIT_CODE) } {
            Ok(()) => return (true, String::new()),
            Err(e) => {
                if let Ok(h_term) = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) } {
                    let ok = unsafe { TerminateProcess(h_term, BLOCKED_EXIT_CODE) }.is_ok();
                    unsafe {
                        let _ = CloseHandle(h_term);
                    }
                    if ok {
                        return (true, String::new());
                    }
                    return (false, format!(" (TerminateProcess failed: {})", e));
                }
                return (false, format!(" (Process exited or Terminate denied: {})", e));
            }
        }
    }

    match unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) } {
        Ok(h_term) => {
            let res = unsafe { TerminateProcess(h_term, BLOCKED_EXIT_CODE) };
            unsafe {
                let _ = CloseHandle(h_term);
            }
            match res {
                Ok(()) => (true, String::new()),
                Err(e) => (false, format!(" (TerminateProcess failed: {})", e)),
            }
        }
        Err(e) => (false, format!(" (Process exited or Terminate denied: {})", e)),
    }
}

fn inspect_and_maybe_terminate_pid(
    pid: u32,
    fallback_image: Option<&str>,
    policy: &GuardPolicy,
    fingerprints: Option<&TrackedFingerprints>,
    source: &str,
    shared: Option<&EtwSharedState>,
    callback: &(dyn Fn(GuardEvent) + Send + Sync),
) -> Option<BlockLogEntry> {
    // Open with query + vm_read + terminate; fall back without vm_read if restricted.
    let h_proc = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ | PROCESS_TERMINATE,
            false,
            pid,
        )
        .or_else(|_| OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, false, pid))
        .or_else(|_| OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid))
    }
    .ok();

    let chase_active = policy.hash_chase_enabled && fingerprints.is_some_and(|fp| !fp.is_empty());

    let (image_raw, cmd_line, cwd) = if let Some(ref handle) = h_proc {
        let img = query_process_image_path(*handle)
            .or_else(|| fallback_image.map(|s| s.to_string()))
            .unwrap_or_default();
        if img.is_empty() {
            (img, None, None)
        } else {
            let resolved_img = resolve_and_normalize_path(&img, None);
            let proc_low = Path::new(&resolved_img)
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            let need_peb = PROXY_HOST_EXES.contains(&proc_low.as_str())
                || is_under_any_watched_dir(&resolved_img, &policy.watched_dirs);
            if need_peb {
                let cmd = query_process_command_line(*handle);
                let cur_dir = query_process_current_directory(*handle);
                (img, cmd, cur_dir)
            } else if chase_active {
                (img, None, None)
            } else {
                unsafe {
                    let _ = CloseHandle(*handle);
                }
                return None;
            }
        }
    } else {
        (
            fallback_image.unwrap_or_default().to_string(),
            None,
            None,
        )
    };

    if image_raw.is_empty() {
        if let Some(h) = h_proc {
            unsafe {
                let _ = CloseHandle(h);
            }
        }
        return None;
    }

    let mut decision = evaluate_process_decision(
        pid,
        &image_raw,
        cmd_line.as_deref(),
        cwd.as_deref(),
        &policy.watched_dirs,
        &policy.whitelist,
    );

    if decision.is_none()
        && chase_active
        && let Some(fp) = fingerprints
    {
        decision = evaluate_escaped_copy_decision(
            pid,
            &image_raw,
            cmd_line.as_deref(),
            &policy.watched_dirs,
            fp,
        );
    }

    let Some(decision) = decision else {
        if let Some(h) = h_proc {
            unsafe {
                let _ = CloseHandle(h);
            }
        }
        return None;
    };

    if let Some(s) = shared {
        if !s.record_if_not_recent(pid, &decision.target_path) {
            if let Some(h) = h_proc {
                unsafe {
                    let _ = CloseHandle(h);
                }
            }
            return None;
        }
    }

    let (terminated, term_note) = terminate_process_handle_access_denied(h_proc, pid);
    if let Some(h) = h_proc {
        unsafe {
            let _ = CloseHandle(h);
        }
    }

    let action = if terminated {
        decision.action
    } else {
        "进程拦截(进程已退出或受限)"
    };

    let details = if term_note.is_empty() {
        decision.details.clone()
    } else {
        format!("{}{}", decision.details, term_note)
    };

    let event_id = match &decision.reason {
        BlockReason::EscapedCopy { .. } => 1002,
        _ => 1001,
    };
    log_windows_event(event_id, true, &format!("[{}] {}", action, details));

    if let BlockReason::WhitelistTampered {
        ref target,
        ref expected_sha256,
        ref actual_sha256,
    } = decision.reason
    {
        callback(GuardEvent::WhitelistTampered {
            path: target.clone(),
            old_sha256: expected_sha256.clone(),
            new_sha256: actual_sha256.clone(),
        });
    }

    let log_entry = BlockLogEntry::new(
        source,
        action,
        &decision.target_path,
        &decision.process_name,
        pid,
        &decision.command_line,
        details,
    );
    callback(GuardEvent::ProcessBlocked {
        entry: log_entry.clone(),
    });
    Some(log_entry)
}

fn query_process_image_path(handle: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_FORMAT(0), PWSTR(buf.as_mut_ptr()), &mut len)
    };
    if ok.is_ok() && len > 0 {
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    } else {
        None
    }
}

fn query_process_command_line(handle: HANDLE) -> Option<String> {
    if let Some(nt_query) = get_nt_query_information_process() {
        let mut cap = 2048usize;
        for _ in 0..2 {
            let mut buf = vec![0u8; cap];
            let mut ret_len: u32 = 0;
            let status = unsafe {
                nt_query(
                    handle,
                    PROCESS_COMMAND_LINE_INFORMATION_CLASS,
                    buf.as_mut_ptr().cast(),
                    buf.len() as u32,
                    &mut ret_len,
                )
            };
            if status.0 >= 0 {
                if buf.len() >= std::mem::size_of::<UNICODE_STRING>() {
                    let us = unsafe { &*(buf.as_ptr() as *const UNICODE_STRING) };
                    let byte_len = us.Length as usize;
                    if byte_len > 0 && !us.Buffer.is_null() {
                        let base_addr = buf.as_ptr() as usize;
                        let ptr_addr = us.Buffer.0 as usize;
                        if ptr_addr >= base_addr
                            && ptr_addr.saturating_add(byte_len) <= base_addr + buf.len()
                        {
                            let offset = ptr_addr - base_addr;
                            let slice = &buf[offset..offset + byte_len];
                            return Some(decode_utf16le_bytes(slice));
                        }
                    }
                }
                break;
            }
            if ret_len as usize > cap && (ret_len as usize) <= 131_072 {
                cap = ret_len as usize + 64;
            } else {
                break;
            }
        }
    }

    // Fallback via PEB64 -> ProcessParameters -> CommandLine (offset 0x70)
    query_peb_unicode_string(handle, 0x70)
}

fn query_process_current_directory(handle: HANDLE) -> Option<String> {
    // Check 64-bit PEB ProcessParameters->CurrentDirectory.DosPath (offset 0x38)
    if let Some(cwd) = query_peb_unicode_string(handle, 0x38) {
        if !cwd.is_empty() {
            return Some(cwd);
        }
    }
    // Check 32-bit WOW64 PEB if applicable
    query_wow64_current_directory(handle)
}

fn query_peb_unicode_string(handle: HANDLE, params_field_offset: usize) -> Option<String> {
    let nt_query = get_nt_query_information_process()?;
    let mut pbi = PROCESS_BASIC_INFORMATION::default();
    let mut ret_len = 0u32;
    let status = unsafe {
        nt_query(
            handle,
            PROCESS_BASIC_INFORMATION_CLASS,
            (&raw mut pbi).cast(),
            std::mem::size_of::<PROCESS_BASIC_INFORMATION>() as u32,
            &mut ret_len,
        )
    };
    if status.0 < 0 || pbi.PebBaseAddress.is_null() {
        return None;
    }

    // Read PEB.ProcessParameters pointer at offset 0x20 on x64
    let mut proc_params_ptr: usize = 0;
    let mut bytes_read = 0usize;
    let peb_params_addr = (pbi.PebBaseAddress as usize).checked_add(0x20)?;
    unsafe {
        ReadProcessMemory(
            handle,
            peb_params_addr as *const c_void,
            (&raw mut proc_params_ptr).cast(),
            std::mem::size_of::<usize>(),
            Some(&mut bytes_read),
        )
        .ok()?;
    }
    if proc_params_ptr == 0 {
        return None;
    }

    let mut us = UNICODE_STRING::default();
    let field_addr = proc_params_ptr.checked_add(params_field_offset)?;
    unsafe {
        ReadProcessMemory(
            handle,
            field_addr as *const c_void,
            (&raw mut us).cast(),
            std::mem::size_of::<UNICODE_STRING>(),
            Some(&mut bytes_read),
        )
        .ok()?;
    }

    read_remote_utf16(handle, us.Buffer.0 as usize, us.Length as usize)
}

fn query_wow64_current_directory(handle: HANDLE) -> Option<String> {
    let nt_query = get_nt_query_information_process()?;
    let mut peb32_addr: usize = 0;
    let mut ret_len = 0u32;
    let status = unsafe {
        nt_query(
            handle,
            PROCESS_WOW64_INFORMATION_CLASS,
            (&raw mut peb32_addr).cast(),
            std::mem::size_of::<usize>() as u32,
            &mut ret_len,
        )
    };
    if status.0 < 0 || peb32_addr == 0 {
        return None;
    }

    let mut params32: u32 = 0;
    let mut bytes_read = 0usize;
    unsafe {
        ReadProcessMemory(
            handle,
            (peb32_addr + 0x10) as *const c_void,
            (&raw mut params32).cast(),
            4,
            Some(&mut bytes_read),
        )
        .ok()?;
    }
    if params32 == 0 {
        return None;
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct UnicodeString32 {
        length: u16,
        maximum_length: u16,
        buffer: u32,
    }

    let mut us32 = UnicodeString32::default();
    unsafe {
        ReadProcessMemory(
            handle,
            (params32 as usize + 0x24) as *const c_void,
            (&raw mut us32).cast(),
            std::mem::size_of::<UnicodeString32>(),
            Some(&mut bytes_read),
        )
        .ok()?;
    }

    read_remote_utf16(handle, us32.buffer as usize, us32.length as usize)
}

fn read_remote_utf16(handle: HANDLE, remote_addr: usize, byte_len: usize) -> Option<String> {
    if remote_addr == 0 || byte_len == 0 || byte_len > 65536 {
        return None;
    }
    let mut buf = vec![0u8; byte_len];
    let mut bytes_read = 0usize;
    unsafe {
        ReadProcessMemory(
            handle,
            remote_addr as *const c_void,
            buf.as_mut_ptr().cast(),
            byte_len,
            Some(&mut bytes_read),
        )
        .ok()?;
    }
    buf.truncate(bytes_read);
    let decoded = decode_utf16le_bytes(&buf);
    if decoded.is_empty() {
        None
    } else {
        Some(decoded)
    }
}

fn decode_utf16le_bytes(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let code = u16::from_le_bytes([pair[0], pair[1]]);
        if code == 0 {
            break;
        }
        units.push(code);
    }
    String::from_utf16_lossy(&units)
}

fn query_dos_device_mappings() -> Vec<(String, String)> {
    let mut mappings = Vec::new();
    let mut target_buf = vec![0u16; 512];
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let drive_w: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
        let len = unsafe {
            QueryDosDeviceW(
                PCWSTR(drive_w.as_ptr()),
                Some(&mut target_buf),
            )
        };
        if len > 0 {
            let s = String::from_utf16_lossy(&target_buf[..len as usize]);
            if let Some(first) = s.split('\0').find(|part| !part.is_empty()) {
                mappings.push((first.to_ascii_lowercase(), drive));
            }
        }
    }
    // Sort longest NT prefix first to avoid partial prefix matches.
    mappings.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    mappings
}

/// Converts `\Device\HarddiskVolume...` NT device paths to Win32 `X:\...` paths when possible.
pub fn map_nt_device_path_to_win32(raw: &str) -> String {
    let replaced = raw.trim().replace('/', "\\");
    let lower = replaced.to_ascii_lowercase();
    if !lower.starts_with(r"\device\") {
        return replaced;
    }
    static DOS_MAP: OnceLock<Mutex<Vec<(String, String)>>> = OnceLock::new();
    let lock = DOS_MAP.get_or_init(|| Mutex::new(query_dos_device_mappings()));
    if let Ok(mut guard) = lock.lock() {
        for (dev, drive) in guard.iter() {
            if lower == *dev {
                return format!("{}\\", drive);
            }
            if lower.starts_with(dev) && replaced.as_bytes().get(dev.len()) == Some(&b'\\') {
                return format!("{}{}", drive, &replaced[dev.len()..]);
            }
        }
        // Refresh once in case a volume was mounted dynamically.
        *guard = query_dos_device_mappings();
        for (dev, drive) in guard.iter() {
            if lower.starts_with(dev) && replaced.as_bytes().get(dev.len()) == Some(&b'\\') {
                return format!("{}{}", drive, &replaced[dev.len()..]);
            }
        }
    }
    replaced
}

/// Expands 8.3 short path segments (such as `PROGRA~2`) via `GetLongPathNameW`,
/// falling back to the longest existing ancestor if the leaf does not exist on disk.
pub fn expand_long_path_with_ancestors(raw: &str) -> String {
    let cleaned = normalize_path_display(raw);
    if cleaned.is_empty() || !cleaned.contains('~') {
        return cleaned;
    }

    if let Some(long) = try_get_long_path_name(&cleaned) {
        return normalize_path_display(&long);
    }

    let p = Path::new(&cleaned);
    let mut suffix_parts: Vec<String> = Vec::new();
    let mut cur = Some(p);
    while let Some(node) = cur {
        if node.exists() {
            if let Some(long_base) = try_get_long_path_name(&node.to_string_lossy()) {
                let mut rebuilt = PathBuf::from(long_base);
                for part in suffix_parts.iter().rev() {
                    rebuilt.push(part);
                }
                return normalize_path_display(&rebuilt);
            }
            break;
        }
        if let Some(name) = node.file_name() {
            suffix_parts.push(name.to_string_lossy().into_owned());
        } else {
            break;
        }
        cur = node.parent();
    }

    cleaned
}

fn try_get_long_path_name(path_str: &str) -> Option<String> {
    let wide: Vec<u16> = path_str.encode_utf16().chain(std::iter::once(0)).collect();
    let mut out = vec![0u16; 1024];
    let len = unsafe {
        GetLongPathNameW(
            PCWSTR(wide.as_ptr()),
            Some(&mut out),
        )
    };
    if len == 0 {
        return None;
    }
    if len as usize >= out.len() {
        out.resize(len as usize + 1, 0);
        let len2 = unsafe {
            GetLongPathNameW(
                PCWSTR(wide.as_ptr()),
                Some(&mut out),
            )
        };
        if len2 == 0 || len2 as usize >= out.len() {
            return None;
        }
        return Some(String::from_utf16_lossy(&out[..len2 as usize]));
    }
    Some(String::from_utf16_lossy(&out[..len as usize]))
}

fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() < prefix.len() || !s.is_char_boundary(prefix.len()) {
        return None;
    }
    if s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn strip_leaf_ads_and_dots(leaf: &str) -> &str {
    let base = if leaf.len() >= 2
        && leaf.as_bytes()[0].is_ascii_alphabetic()
        && leaf.as_bytes()[1] == b':'
    {
        if let Some(second_colon) = leaf[2..].find(':') {
            &leaf[..2 + second_colon]
        } else {
            leaf
        }
    } else if let Some(colon) = leaf.find(':') {
        if colon > 0 { &leaf[..colon] } else { leaf }
    } else {
        leaf
    };
    if base == "." || base == ".." {
        base
    } else {
        base.trim_end_matches(|c: char| c == '.' || c.is_ascii_whitespace())
    }
}

/// Strips NTFS Alternate Data Stream suffixes (`:stream`, `::$DATA`) and trailing dots/spaces
/// from the final path component while preserving drive letters (`C:`) and URL schemes.
pub fn strip_ntfs_ads_and_trailing_dots(path_str: &str) -> String {
    let s = path_str.trim().to_string();
    if s.contains("://") {
        return s;
    }
    if let Some(sep_idx) = s.rfind('\\') {
        let (prefix, leaf) = s.split_at(sep_idx + 1);
        let clean_leaf = strip_leaf_ads_and_dots(leaf);
        if clean_leaf != leaf {
            return format!("{}{}", prefix, clean_leaf);
        }
    } else {
        let clean_leaf = strip_leaf_ads_and_dots(&s);
        if clean_leaf != s {
            return clean_leaf.to_string();
        }
    }
    s
}

/// Resolves a raw path (possibly relative to `cwd`, using `/`, `..`, `\\?\`, `\??\`, `\\.\`,
/// `file:///`, NTFS ADS `::$DATA`, `\Device\HarddiskVolume...`, or 8.3 short names) into a
/// canonicalized display path.
pub fn resolve_and_normalize_path(raw: &str, cwd: Option<&str>) -> String {
    let mut s = raw.trim().trim_matches('"').trim_matches('\'').trim().to_string();
    if let Some(rest) = strip_prefix_ascii_ci(&s, "file:///") {
        s = rest.to_string();
    } else if let Some(rest) = strip_prefix_ascii_ci(&s, "file://") {
        s = format!(r"\\{}", rest);
    }
    if s.is_empty() {
        return String::new();
    }

    s = map_nt_device_path_to_win32(&s);
    s = s.replace('/', "\\");

    if let Some(rest) = strip_prefix_ascii_ci(&s, r"\\?\UNC\") {
        s = format!(r"\\{}", rest);
    } else if let Some(rest) = strip_prefix_ascii_ci(&s, r"\\?\") {
        s = rest.to_string();
    } else if let Some(rest) = strip_prefix_ascii_ci(&s, r"\??\UNC\") {
        s = format!(r"\\{}", rest);
    } else if let Some(rest) = strip_prefix_ascii_ci(&s, r"\??\") {
        s = rest.to_string();
    } else if let Some(rest) = strip_prefix_ascii_ci(&s, r"\\.\UNC\") {
        s = format!(r"\\{}", rest);
    } else if let Some(rest) = strip_prefix_ascii_ci(&s, r"\\.\") {
        s = rest.to_string();
    }

    s = strip_ntfs_ads_and_trailing_dots(&s);

    let is_absolute = (s.len() >= 3
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.as_bytes()[1] == b':'
        && s.as_bytes()[2] == b'\\')
        || s.starts_with(r"\\");

    let combined = if is_absolute {
        PathBuf::from(&s)
    } else if let Some(base) = cwd.map(str::trim).filter(|b| !b.is_empty()) {
        let norm_base = map_nt_device_path_to_win32(base);
        // Handle root-relative `\sub\file` against CWD drive root
        if s.starts_with('\\') && norm_base.len() >= 2 && norm_base.as_bytes()[1] == b':' {
            PathBuf::from(format!("{}{}", &norm_base[..2], s))
        } else {
            PathBuf::from(norm_base).join(&s)
        }
    } else {
        PathBuf::from(&s)
    };

    let expanded = expand_long_path_with_ancestors(&combined.to_string_lossy());
    strip_ntfs_ads_and_trailing_dots(&expanded)
}

/// Evaluates whether a process running OUTSIDE `watched_dirs` is an escaped copy of a tracked
/// non-whitelisted executable/script (`sha256` exact match or PE header + `.text` section hash
/// match defeating trailing-byte overlay tampering).
pub fn evaluate_escaped_copy_decision(
    pid: u32,
    image_path: &str,
    command_line: Option<&str>,
    watched_dirs: &[String],
    fingerprints: &TrackedFingerprints,
) -> Option<ProcessBlockDecision> {
    evaluate_escaped_copy_decision_with(
        pid,
        image_path,
        command_line,
        watched_dirs,
        fingerprints,
        &|p| {
            crate::scanner::open_file_for_read(p)
                .ok()
                .and_then(|f| f.metadata().ok())
                .map(|m| m.len())
        },
        &|p| compute_sha256(p).ok(),
        &|p| read_pe_header_key(p),
        &|p| compute_pe_section_hash(p),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_escaped_copy_decision_with<FMeta, FHash, FPeHdr, FPeSec>(
    pid: u32,
    image_path: &str,
    command_line: Option<&str>,
    watched_dirs: &[String],
    fingerprints: &TrackedFingerprints,
    meta_size_fn: &FMeta,
    hash_fn: &FHash,
    pe_header_fn: &FPeHdr,
    pe_section_hash_fn: &FPeSec,
) -> Option<ProcessBlockDecision>
where
    FMeta: Fn(&Path) -> Option<u64>,
    FHash: Fn(&Path) -> Option<String>,
    FPeHdr: Fn(&Path) -> Option<(u32, u32, u32)>,
    FPeSec: Fn(&Path) -> Option<String>,
{
    if pid == 0 || pid == 4 || fingerprints.is_empty() {
        return None;
    }
    let resolved_image = resolve_and_normalize_path(image_path, None);
    if resolved_image.is_empty() || is_under_any_watched_dir(&resolved_image, watched_dirs) {
        return None;
    }
    if !is_eligible_for_hash_chase(&resolved_image) {
        return None;
    }

    let img_path = Path::new(&resolved_image);
    let process_name = img_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| resolved_image.clone());
    let cmd_display = command_line.unwrap_or("").trim().to_string();

    let file_size = meta_size_fn(img_path).unwrap_or(0);
    if file_size > 0
        && fingerprints.sizes.contains(&file_size)
        && let Some(actual_sha) = hash_fn(img_path)
        && let Some(sig) = fingerprints.match_sha256(&actual_sha)
    {
        return Some(ProcessBlockDecision {
            action: BlockAction::EscapedCopyBlocked.label(),
            target_path: resolved_image.clone(),
            process_name,
            command_line: cmd_display,
            details: format!(
                "监控目录外进程命中已追踪样本 SHA-256 ({}), 原路径: {}, 脱管路径: {} (PID {})",
                short_hash(&sig.sha256),
                sig.original_path,
                resolved_image,
                pid
            ),
            reason: BlockReason::EscapedCopy {
                original_path: sig.original_path.clone(),
                match_kind: "sha256".to_string(),
                matched_hash: sig.sha256.clone(),
            },
        });
    }

    if file_size > 0
        && !fingerprints.by_pe_header.is_empty()
        && let Some(hdr_key) = pe_header_fn(img_path)
        && fingerprints.by_pe_header.contains_key(&hdr_key)
        && let Some(sec_hash) = pe_section_hash_fn(img_path)
        && let Some(sig) = fingerprints.match_pe_section(hdr_key, &sec_hash)
    {
        return Some(ProcessBlockDecision {
            action: BlockAction::EscapedCopyBlocked.label(),
            target_path: resolved_image.clone(),
            process_name,
            command_line: cmd_display,
            details: format!(
                "监控目录外进程命中已追踪 PE 代码节指纹 (节哈希 {}, 原路径: {}), 脱管路径: {} (PID {})",
                short_hash(&sec_hash),
                sig.original_path,
                resolved_image,
                pid
            ),
            reason: BlockReason::EscapedCopy {
                original_path: sig.original_path.clone(),
                match_kind: "pe_section".to_string(),
                matched_hash: sec_hash,
            },
        });
    }

    None
}

fn is_eligible_for_hash_chase(norm_path: &str) -> bool {
    let key = normalize_path_key(norm_path);
    if key.len() < 4 || key.as_bytes()[1] != b':' || key.as_bytes()[2] != b'\\' {
        return false;
    }
    let after_drive = &key[2..]; // starts with '\'
    if after_drive.starts_with(r"\windows\") {
        return after_drive.starts_with(r"\windows\temp\")
            || after_drive.starts_with(r"\windows\tasks\");
    }
    if after_drive.starts_with(r"\program files\")
        || after_drive.starts_with(r"\program files (x86)\")
    {
        return false;
    }
    true
}

/// Core pure evaluation routine (used by ETW, process snapshot, and unit tests).
pub fn evaluate_process_decision(
    pid: u32,
    image_path: &str,
    command_line: Option<&str>,
    current_dir: Option<&str>,
    watched_dirs: &[String],
    whitelist: &[WhitelistEntry],
) -> Option<ProcessBlockDecision> {
    evaluate_process_decision_with(
        pid,
        image_path,
        command_line,
        current_dir,
        watched_dirs,
        whitelist,
        &|p| compute_sha256(p).ok(),
        &|p| p.is_file(),
        &|p| is_pe_magic(p),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_process_decision_with<FHash, FExists, FPe>(
    pid: u32,
    image_path: &str,
    command_line: Option<&str>,
    current_dir: Option<&str>,
    watched_dirs: &[String],
    whitelist: &[WhitelistEntry],
    hash_fn: &FHash,
    exists_fn: &FExists,
    is_pe_fn: &FPe,
) -> Option<ProcessBlockDecision>
where
    FHash: Fn(&Path) -> Option<String>,
    FExists: Fn(&Path) -> bool,
    FPe: Fn(&Path) -> bool,
{
    if pid == 0 || pid == 4 || watched_dirs.is_empty() {
        return None;
    }

    let resolved_image = resolve_and_normalize_path(image_path, None);
    if resolved_image.is_empty() {
        return None;
    }
    let process_name = Path::new(&resolved_image)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| resolved_image.clone());
    let proc_lower = process_name.to_ascii_lowercase();
    let cmd_display = command_line.unwrap_or("").trim().to_string();

    // 1. Direct execution of an image located inside any watched directory
    if is_under_any_watched_dir(&resolved_image, watched_dirs) {
        if let Some(reason) =
            check_target_against_whitelist(&resolved_image, whitelist, hash_fn, true)
        {
            let details = match &reason {
                BlockReason::WhitelistTampered {
                    expected_sha256,
                    actual_sha256,
                    ..
                } => format!(
                    "白名单进程文件已被篡改 (预期 {}, 实际 {}), 已终结 PID {}",
                    short_hash(expected_sha256),
                    short_hash(actual_sha256),
                    pid
                ),
                _ => format!(
                    "拦截来自监控目录的直接进程启动: {} (PID {})",
                    resolved_image, pid
                ),
            };
            return Some(ProcessBlockDecision {
                action: "终结违规进程",
                target_path: resolved_image,
                process_name,
                command_line: cmd_display,
                details,
                reason,
            });
        }
        return None;
    }

    // 2. Proxy/Script/ACL/Copy host inspection (CommandLine + PEB CurrentDirectory)
    if !PROXY_HOST_EXES.contains(&proc_lower.as_str()) {
        return None;
    }

    let raw_cmd = command_line.unwrap_or("").trim();
    if raw_cmd.is_empty() {
        return None;
    }

    let norm_cwd = current_dir
        .map(|c| resolve_and_normalize_path(c, None))
        .filter(|c| !c.is_empty());
    let strict_interpreter = STRICT_INTERPRETER_EXES.contains(&proc_lower.as_str());

    let is_acl_tool = ACL_TOOL_EXES.contains(&proc_lower.as_str());
    let has_acl_mod_cmd = command_has_acl_modification_intent_for_host(raw_cmd, &proc_lower);
    let is_copy_tool = COPY_TOOL_EXES.contains(&proc_lower.as_str());
    let has_copy_exfil_cmd = command_has_copy_exfil_intent_for_host(raw_cmd, &proc_lower);
    let candidates = extract_command_candidates_for_host(raw_cmd, &proc_lower, has_acl_mod_cmd);

    // Build effective CWDs: PEB CurrentDirectory plus any watched directories entered inline
    // via cd/cd /d/chdir/pushd/Set-Location/sl/Push-Location or referenced as an existing directory
    // (or source directory of robocopy/xcopy/copy commands).
    let mut effective_cwds: Vec<String> = Vec::new();
    if let Some(ref cwd) = norm_cwd {
        effective_cwds.push(cwd.clone());
    }
    let is_robocopy_proc = proc_lower == "robocopy.exe"
        || raw_cmd.to_ascii_lowercase().contains("robocopy");
    for cand in &candidates {
        let mut bases: Vec<Option<String>> = vec![norm_cwd.clone()];
        for eff in &effective_cwds {
            bases.push(Some(eff.clone()));
        }
        for base in &bases {
            let dir_resolved = resolve_and_normalize_path(&cand.text, base.as_deref());
            let dir_p = Path::new(&dir_resolved);
            let copy_src_dir_hint = (is_copy_tool || has_copy_exfil_cmd)
                && dir_p.extension().is_none()
                && !cand.text.contains('*')
                && !cand.text.contains('?')
                && (!exists_fn(dir_p) || (is_robocopy_proc && !is_pe_fn(dir_p)));
            if !dir_resolved.is_empty()
                && is_equal_or_under_any_watched_dir(&dir_resolved, watched_dirs)
                && (cand.after_cd_flag || dir_p.is_dir() || copy_src_dir_hint)
                && !effective_cwds
                    .iter()
                    .any(|x| x.eq_ignore_ascii_case(&dir_resolved))
            {
                effective_cwds.push(dir_resolved);
            }
        }
    }
    let cwd_in_watched = effective_cwds
        .iter()
        .any(|cwd| is_equal_or_under_any_watched_dir(cwd, watched_dirs));

    // Pass 1: Intercept ACL-removal tools (`icacls`, `takeown`, `cacls`, `xcacls`, `subinacl`) or
    // `cmd`/`powershell` running `Set-Acl`/`icacls`/`takeown`/`SetAccessControl` against any
    // watched root directory, subdirectory, or file inside `watched_dirs`.
    if is_acl_tool || has_acl_mod_cmd {
        for cand in &candidates {
            if cand.is_acl_non_target {
                continue;
            }
            let trimmed_cand = cand.text.trim();
            let is_switch = trimmed_cand.starts_with('-')
                || (trimmed_cand.starts_with('/') && !trimmed_cand.starts_with("//"));
            if trimmed_cand.is_empty() || is_switch || is_acl_non_path_token(trimmed_cand) {
                continue;
            }
            for base in std::iter::once(norm_cwd.as_deref())
                .chain(effective_cwds.iter().map(|s| Some(s.as_str())))
            {
                let acl_target = normalize_acl_target_candidate(trimmed_cand, base);
                if !acl_target.is_empty()
                    && is_equal_or_under_any_watched_dir(&acl_target, watched_dirs)
                {
                    return Some(ProcessBlockDecision {
                        action: "拦截ACL篡改命令",
                        target_path: acl_target.clone(),
                        process_name: process_name.clone(),
                        command_line: cmd_display,
                        details: format!(
                            "拦截 {} 针对监控目录执行权限修改命令: {} (CWD: {}, PID {})",
                            process_name,
                            acl_target,
                            norm_cwd.as_deref().unwrap_or("-"),
                            pid
                        ),
                        reason: BlockReason::AclTamperCommand { target: acl_target },
                    });
                }
            }
        }
    }

    // ACL management tools (`icacls`, `takeown`, `cacls`, `xcacls`, `subinacl`) only modify
    // permissions and are not script/binary execution hosts; if Pass 1 did not match any watched
    // target, do not probe PATHEXT on principal names such as `Everyone:F`.
    if is_acl_tool {
        return None;
    }

    // Pass 1.5: Intercept copy/move/bulk-read commands (`Copy-Item`, `cpi`, `copy`, `xcopy`,
    // `robocopy`, `Move-Item`, `[IO.File]::Copy`, `[IO.File]::ReadAllBytes`) targeting watched
    // executables/scripts or executable wildcards, while preserving 0-FP on media/text assets.
    if is_copy_tool || has_copy_exfil_cmd {
        if let Some(copy_decision) = evaluate_copy_exfil_candidates(
            pid,
            &proc_lower,
            &process_name,
            &cmd_display,
            norm_cwd.as_deref(),
            &effective_cwds,
            &candidates,
            watched_dirs,
            whitelist,
            hash_fn,
            exists_fn,
            is_pe_fn,
        ) {
            return Some(copy_decision);
        }
        if is_copy_tool {
            return None;
        }
    }

    // Pass 2: General script/proxy host execution target inspection
    for cand in candidates {
        if cand.is_acl_non_target {
            continue;
        }
        // Never treat shell syntax expressions (e.g. `[System.IO.Directory]::...`, `$acl`) as file paths
        let trimmed_cand = cand.text.trim();
        if trimmed_cand.starts_with('$')
            || trimmed_cand.starts_with('[')
            || trimmed_cand.contains("]::")
        {
            continue;
        }

        // Explicit `forfiles /p <watched_dir>` handling
        if proc_lower == "forfiles.exe" && cand.is_dir_flag {
            for base in std::iter::once(norm_cwd.as_deref())
                .chain(effective_cwds.iter().map(|s| Some(s.as_str())))
            {
                let dir_resolved = resolve_and_normalize_path(&cand.text, base);
                if is_equal_or_under_any_watched_dir(&dir_resolved, watched_dirs) {
                    return Some(ProcessBlockDecision {
                        action: "终结脚本代理进程",
                        target_path: dir_resolved.clone(),
                        process_name,
                        command_line: cmd_display,
                        details: format!(
                            "拦截 forfiles 指向监控目录: {} (PID {})",
                            dir_resolved, pid
                        ),
                        reason: BlockReason::ProxyHostTargetingWatchedFile {
                            target: dir_resolved,
                        },
                    });
                }
            }
        }

        let mut probe_paths: Vec<String> = Vec::new();
        let mut push_probe = |p: String| {
            if !p.is_empty() && !probe_paths.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                probe_paths.push(p);
            }
        };

        let mut resolve_bases: Vec<Option<&str>> = vec![norm_cwd.as_deref()];
        for eff in &effective_cwds {
            if !resolve_bases.contains(&Some(eff.as_str())) {
                resolve_bases.push(Some(eff.as_str()));
            }
        }

        for base in resolve_bases {
            let resolved = resolve_and_normalize_path(&cand.text, base);
            if resolved.is_empty() {
                continue;
            }
            push_probe(resolved.clone());

            // Probe PATHEXT whenever an extensionless argument resolves inside a watched directory
            // (whether CWD is inside or outside watched_dirs, e.g. `cmd /c F:\...\431960\sub\test`).
            // Skip PATHEXT probing for explicit directory targets (`cd`/`pushd`/`forfiles /p`).
            let cand_path_obj = Path::new(&resolved);
            let trimmed_raw = cand.text.trim();
            if !cand.after_cd_flag
                && !cand.is_dir_flag
                && !trimmed_raw.starts_with('-')
                && !(trimmed_raw.starts_with('/') && !trimmed_raw.starts_with("//"))
                && !trimmed_raw.contains('$')
                && !trimmed_raw.contains('\'')
                && !trimmed_raw.contains('"')
                && trimmed_raw.chars().any(|c| c.is_ascii_alphanumeric())
                && is_under_any_watched_dir(&resolved, watched_dirs)
                && cand_path_obj.extension().is_none()
                && !is_common_shell_keyword(trimmed_raw)
            {
                for ext in PATHEXT_CANDIDATES {
                    let with_ext = format!("{}.{}", resolved, ext);
                    if exists_fn(Path::new(&with_ext)) {
                        push_probe(with_ext);
                    }
                }
            }
        }

        for target in probe_paths {
            if !is_under_any_watched_dir(&target, watched_dirs) {
                continue;
            }
            let target_path = Path::new(&target);
            let ext = target_path
                .extension()
                .map(|e| e.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();

            let is_dangerous_ext = BLOCKED_TARGET_EXTS.contains(&ext.as_str());
            let is_file = exists_fn(target_path);
            let is_disguised_pe = is_file && is_pe_fn(target_path);
            let is_interpreter_file = (strict_interpreter || cand.after_exec_flag) && is_file;
            let is_cwd_relative_exec = cwd_in_watched
                && cand.looks_relative_or_script
                && (is_dangerous_ext || is_disguised_pe);

            if !(is_dangerous_ext || is_disguised_pe || is_interpreter_file || is_cwd_relative_exec)
            {
                continue;
            }

            // Do not falsely kill non-file directory references unless `forfiles`
            if !is_file && !is_dangerous_ext {
                continue;
            }

            if let Some(reason) = check_target_against_whitelist(&target, whitelist, hash_fn, false)
            {
                let details = match &reason {
                    BlockReason::WhitelistTampered {
                        expected_sha256,
                        actual_sha256,
                        ..
                    } => format!(
                        "代理进程 {} 尝试运行已篡改的白名单文件 {} (预期 {}, 实际 {}), 已终结 PID {}",
                        process_name,
                        target,
                        short_hash(expected_sha256),
                        short_hash(actual_sha256),
                        pid
                    ),
                    _ => format!(
                        "拦截 {} 执行监控目录目标: {} (CWD: {}, PID {})",
                        process_name,
                        target,
                        norm_cwd.as_deref().unwrap_or("-"),
                        pid
                    ),
                };
                return Some(ProcessBlockDecision {
                    action: "终结脚本代理进程",
                    target_path: target,
                    process_name,
                    command_line: cmd_display,
                    details,
                    reason,
                });
            }
        }
    }

    None
}

fn check_target_against_whitelist<FHash>(
    target: &str,
    whitelist: &[WhitelistEntry],
    hash_fn: &FHash,
    is_direct_image: bool,
) -> Option<BlockReason>
where
    FHash: Fn(&Path) -> Option<String>,
{
    let target_key = normalize_path_key(target);
    let entry = whitelist
        .iter()
        .find(|e| e.effective_normalized_path() == target_key);

    if let Some(wl) = entry {
        let actual_hash = hash_fn(Path::new(target)).unwrap_or_default();
        if !actual_hash.is_empty() && wl.sha256.eq_ignore_ascii_case(&actual_hash) {
            return None;
        }
        return Some(BlockReason::WhitelistTampered {
            target: target.to_string(),
            expected_sha256: wl.sha256.clone(),
            actual_sha256: actual_hash,
        });
    }

    if is_direct_image {
        Some(BlockReason::ProcessImageInWatchedDir)
    } else {
        Some(BlockReason::ProxyHostTargetingWatchedFile {
            target: target.to_string(),
        })
    }
}

fn is_under_any_watched_dir(candidate: &str, watched_dirs: &[String]) -> bool {
    let cand_key = normalize_path_key(candidate);
    if cand_key.is_empty() {
        return false;
    }
    watched_dirs.iter().any(|dir| {
        let dir_norm = normalize_path_key(dir);
        !dir_norm.is_empty()
            && cand_key != dir_norm
            && is_path_under_dir(Path::new(&cand_key), Path::new(&dir_norm))
    })
}

fn is_equal_or_under_any_watched_dir(candidate: &str, watched_dirs: &[String]) -> bool {
    let cand_key = normalize_path_key(candidate);
    if cand_key.is_empty() {
        return false;
    }
    watched_dirs.iter().any(|dir| {
        let dir_norm = normalize_path_key(dir);
        !dir_norm.is_empty() && is_path_under_dir(Path::new(&cand_key), Path::new(&dir_norm))
    })
}

fn normalize_acl_target_candidate(raw: &str, cwd: Option<&str>) -> String {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed == "*" || trimmed == "*.*" {
        return cwd
            .map(|c| resolve_and_normalize_path(c, None))
            .unwrap_or_default();
    }
    let stripped = if let Some(s) = trimmed
        .strip_suffix(r"\*.*")
        .or_else(|| trimmed.strip_suffix("/*.*"))
        .or_else(|| trimmed.strip_suffix(r"\*"))
        .or_else(|| trimmed.strip_suffix("/*"))
    {
        s
    } else {
        trimmed
    };
    resolve_and_normalize_path(stripped, cwd)
}

fn text_has_acl_mod_intent(text: &str) -> bool {
    for raw_tok in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '&' | '|' | ';' | '(' | ')' | '"' | '\'' | ',' | '\r' | '\n')
    }) {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        let low = tok.to_ascii_lowercase();
        if ACL_MOD_APIS.iter().any(|api| low.contains(api)) {
            return true;
        }
        let cmd_leaf = low.rsplit(['\\', '/']).next().unwrap_or(&low);
        let cmd_base = cmd_leaf.strip_suffix(".exe").unwrap_or(cmd_leaf);
        if ACL_MOD_COMMANDS.contains(&cmd_base) {
            return true;
        }
    }
    false
}

fn command_has_intent_for_host<F>(raw_cmd: &str, proc_lower: &str, matcher: &F) -> bool
where
    F: Fn(&str) -> bool,
{
    if matcher(raw_cmd) {
        return true;
    }
    if proc_lower == "cmd.exe" && raw_cmd.contains('^') {
        let de_careted = raw_cmd.replace('^', "");
        if matcher(&de_careted) {
            return true;
        }
    }
    if matches!(
        proc_lower,
        "powershell.exe" | "pwsh.exe" | "powershell_ise.exe"
    ) {
        if raw_cmd.contains('`') {
            let de_ticked = raw_cmd.replace('`', "");
            if matcher(&de_ticked) {
                return true;
            }
        }
        let args = split_win32_args(raw_cmd);
        let mut expect_enc = false;
        for arg in args.iter().skip(1) {
            let low = arg.trim().to_ascii_lowercase();
            if expect_enc {
                expect_enc = false;
                if let Some(decoded) = decode_powershell_encoded_command(arg) {
                    if matcher(&decoded)
                        || (decoded.contains('`') && matcher(&decoded.replace('`', "")))
                    {
                        return true;
                    }
                }
                continue;
            }
            if matches!(
                low.as_str(),
                "-e" | "-ec" | "-enc" | "-encodedcommand" | "/e" | "/enc" | "/encodedcommand"
            ) {
                expect_enc = true;
            }
        }
    }
    false
}

fn command_has_acl_modification_intent_for_host(raw_cmd: &str, proc_lower: &str) -> bool {
    command_has_intent_for_host(raw_cmd, proc_lower, &text_has_acl_mod_intent)
}

fn text_has_copy_exfil_intent(text: &str) -> bool {
    let low_full = text.to_ascii_lowercase();
    if COPY_EXFIL_APIS.iter().any(|api| low_full.contains(api)) {
        return true;
    }

    let check_script_chunks = |script: &str| -> bool {
        for chunk in split_compound_chunks_quote_aware(script) {
            let words = split_quote_aware_words(chunk);
            for word in &words {
                let cleaned = word.trim().trim_matches('"').trim_matches('\'').trim();
                if cleaned.is_empty() {
                    continue;
                }
                let low = cleaned.to_ascii_lowercase();
                if low.starts_with('-') || (low.starts_with('/') && !low.starts_with("//")) {
                    continue;
                }
                let cmd_leaf = low.rsplit(['\\', '/']).next().unwrap_or(&low);
                let cmd_base = cmd_leaf.strip_suffix(".exe").unwrap_or(cmd_leaf);
                if matches!(cmd_base, "&" | "." | "call") {
                    continue;
                }
                if COPY_EXFIL_COMMANDS.contains(&cmd_base) || matches!(cmd_base, "cp" | "mv") {
                    return true;
                }
                break;
            }
        }
        false
    };

    let args = split_win32_args(text);
    if !args.is_empty() {
        let host_low = args[0]
            .trim()
            .trim_matches('"')
            .to_ascii_lowercase();
        let host_leaf = host_low.rsplit(['\\', '/']).next().unwrap_or(&host_low);
        if matches!(
            host_leaf,
            "cmd" | "cmd.exe" | "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe" | "powershell_ise" | "powershell_ise.exe"
        ) {
            let mut idx = 1usize;
            while idx < args.len() {
                let low = args[idx].trim().to_ascii_lowercase();
                if host_leaf.starts_with("cmd") {
                    if matches!(low.as_str(), "/c" | "/k" | "/r") {
                        let tail = args[idx + 1..].join(" ");
                        return check_script_chunks(&tail);
                    }
                    for prefix in ["/c", "/k", "/r"] {
                        if low.starts_with(prefix) && args[idx].len() > prefix.len() {
                            let first = args[idx][prefix.len()..].trim();
                            let tail = if args.len() > idx + 1 {
                                format!("{} {}", first, args[idx + 1..].join(" "))
                            } else {
                                first.to_string()
                            };
                            return check_script_chunks(&tail);
                        }
                    }
                } else {
                    if matches!(low.as_str(), "-command" | "-c" | "/c") {
                        let tail = args[idx + 1..].join(" ");
                        return check_script_chunks(&tail);
                    }
                    if matches!(
                        low.as_str(),
                        "-executionpolicy" | "-ep" | "-windowstyle" | "-w" | "-inputformat" | "-outputformat"
                    ) {
                        idx += 2;
                        continue;
                    }
                    if matches!(low.as_str(), "-file" | "-f" | "/file" | "/f") {
                        return false;
                    }
                    if !low.starts_with('-') && !low.starts_with('/') {
                        let tail = args[idx..].join(" ");
                        return check_script_chunks(&tail);
                    }
                }
                idx += 1;
            }
            return false;
        }
    }

    check_script_chunks(text)
}

fn command_has_copy_exfil_intent_for_host(raw_cmd: &str, proc_lower: &str) -> bool {
    command_has_intent_for_host(raw_cmd, proc_lower, &text_has_copy_exfil_intent)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_copy_exfil_candidates<FHash, FExists, FPe>(
    pid: u32,
    proc_lower: &str,
    process_name: &str,
    cmd_display: &str,
    norm_cwd: Option<&str>,
    effective_cwds: &[String],
    candidates: &[CandidateArg],
    watched_dirs: &[String],
    whitelist: &[WhitelistEntry],
    hash_fn: &FHash,
    exists_fn: &FExists,
    is_pe_fn: &FPe,
) -> Option<ProcessBlockDecision>
where
    FHash: Fn(&Path) -> Option<String>,
    FExists: Fn(&Path) -> bool,
    FPe: Fn(&Path) -> bool,
{
    let mut resolve_bases: Vec<Option<&str>> = vec![norm_cwd];
    for eff in effective_cwds {
        if !resolve_bases.contains(&Some(eff.as_str())) {
            resolve_bases.push(Some(eff.as_str()));
        }
    }

    let is_robocopy = proc_lower == "robocopy.exe"
        || cmd_display.to_ascii_lowercase().contains("robocopy");
    let mut has_explicit_safe_filter = false;
    let mut first_watched_source_dir: Option<String> = None;

    for cand in candidates {
        if cand.is_acl_non_target || cand.after_cd_flag {
            continue;
        }
        let trimmed = cand.text.trim();
        let is_switch =
            trimmed.starts_with('-') || (trimmed.starts_with('/') && !trimmed.starts_with("//"));
        if trimmed.is_empty()
            || is_switch
            || trimmed.starts_with('$')
            || trimmed.starts_with('[')
            || trimmed.contains("]::")
        {
            continue;
        }

        let clean_low = trimmed.to_ascii_lowercase();
        let leaf_raw = clean_low.rsplit(['\\', '/']).next().unwrap_or(&clean_low);
        let leaf_base = leaf_raw.strip_suffix(".exe").unwrap_or(leaf_raw);
        if COPY_EXFIL_COMMANDS.contains(&leaf_base)
            || matches!(leaf_base, "cp" | "mv" | "copy" | "cmd" | "powershell" | "pwsh")
            || is_common_shell_keyword(&clean_low)
        {
            continue;
        }

        // Track wildcard copy targets (`*`, `*.*`, `*.exe`, `*.ps1`, `...\431960\*.bat`, etc.)
        if trimmed.contains('*') || trimmed.contains('?') {
            let ext = Path::new(leaf_raw)
                .extension()
                .map(|e| e.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            let wildcard_is_all = leaf_raw == "*" || leaf_raw == "*.*" || ext == "*";
            let wildcard_is_exec = wildcard_is_all || BLOCKED_TARGET_EXTS.contains(&ext.as_str());

            for &base in &resolve_bases {
                let target_base = normalize_acl_target_candidate(trimmed, base);
                let resolved_wild = resolve_and_normalize_path(trimmed, base);
                let in_watched = (!resolved_wild.is_empty()
                    && is_under_any_watched_dir(&resolved_wild, watched_dirs))
                    || (!target_base.is_empty()
                        && is_equal_or_under_any_watched_dir(&target_base, watched_dirs));
                if !in_watched {
                    continue;
                }
                if wildcard_is_exec {
                    let hit = if !resolved_wild.is_empty() {
                        resolved_wild
                    } else {
                        target_base
                    };
                    return Some(ProcessBlockDecision {
                        action: "拦截外拷监控目标命令",
                        target_path: hit.clone(),
                        process_name: process_name.to_string(),
                        command_line: cmd_display.to_string(),
                        details: format!(
                            "拦截 {} 对监控目录执行含可执行通配符的外拷/移动命令: {} (PID {})",
                            process_name, hit, pid
                        ),
                        reason: BlockReason::CopyExfilCommand { target: hit },
                    });
                } else {
                    has_explicit_safe_filter = true;
                }
            }
            continue;
        }

        for &base in &resolve_bases {
            let resolved = resolve_and_normalize_path(trimmed, base);
            if resolved.is_empty() || !is_equal_or_under_any_watched_dir(&resolved, watched_dirs) {
                continue;
            }
            let target_path = Path::new(&resolved);
            let looks_like_dir = target_path.is_dir()
                || (target_path.extension().is_none()
                    && (!exists_fn(target_path) || (is_robocopy && !is_pe_fn(target_path))));
            if !is_under_any_watched_dir(&resolved, watched_dirs) || looks_like_dir {
                if first_watched_source_dir.is_none() {
                    first_watched_source_dir = Some(resolved);
                }
                continue;
            }

            let ext = target_path
                .extension()
                .map(|e| e.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            let is_dangerous_ext = BLOCKED_TARGET_EXTS.contains(&ext.as_str());
            let is_file = exists_fn(target_path);
            let is_disguised_pe = is_file && is_pe_fn(target_path);

            if is_dangerous_ext || is_disguised_pe {
                if let Some(reason) =
                    check_target_against_whitelist(&resolved, whitelist, hash_fn, false)
                {
                    let (final_reason, details) = match reason {
                        wt @ BlockReason::WhitelistTampered { .. } => (
                            wt,
                            format!(
                                "拦截 {} 针对已篡改白名单文件的外拷/读取命令: {} (PID {})",
                                process_name, resolved, pid
                            ),
                        ),
                        _ => (
                            BlockReason::CopyExfilCommand {
                                target: resolved.clone(),
                            },
                            format!(
                                "拦截 {} 试图外拷/读取监控目录可执行目标: {} (CWD: {}, PID {})",
                                process_name,
                                resolved,
                                norm_cwd.unwrap_or("-"),
                                pid
                            ),
                        ),
                    };
                    return Some(ProcessBlockDecision {
                        action: "拦截外拷监控目标命令",
                        target_path: resolved,
                        process_name: process_name.to_string(),
                        command_line: cmd_display.to_string(),
                        details,
                        reason: final_reason,
                    });
                } else {
                    has_explicit_safe_filter = true;
                }
            } else if !ext.is_empty() {
                has_explicit_safe_filter = true;
            }
        }
    }

    // Whole-directory `robocopy <watched_dir> <dest>` without a safe explicit file filter defaults
    // to `*.*` (copies executables too); block unless an explicit safe filter (`bg.jpg`/`*.jpg`)
    // was provided.
    if is_robocopy
        && !has_explicit_safe_filter
        && let Some(src_dir) = first_watched_source_dir
    {
        return Some(ProcessBlockDecision {
            action: "拦截外拷监控目标命令",
            target_path: src_dir.clone(),
            process_name: process_name.to_string(),
            command_line: cmd_display.to_string(),
            details: format!(
                "拦截 robocopy 未限定安全过滤地批量复制监控目录: {} (PID {})",
                src_dir, pid
            ),
            reason: BlockReason::CopyExfilCommand { target: src_dir },
        });
    }

    None
}

fn short_hash(h: &str) -> &str {
    if h.len() > 12 { &h[..12] } else if h.is_empty() { "<none>" } else { h }
}

fn is_common_shell_keyword(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "echo"
            | "dir"
            | "cd"
            | "pushd"
            | "popd"
            | "set"
            | "if"
            | "else"
            | "for"
            | "exit"
            | "cls"
            | "rem"
            | "get-childitem"
            | "get-content"
            | "get-acl"
            | "set-acl"
            | "icacls"
            | "takeown"
            | "cacls"
            | "xcacls"
            | "subinacl"
            | "write-host"
            | "write-output"
            | "set-location"
            | "bypass"
            | "hidden"
            | "noprofile"
    )
}

fn is_acl_principal_flag(flag_lower: &str) -> bool {
    matches!(
        flag_lower,
        "/grant"
            | "/grant:r"
            | "/deny"
            | "/remove"
            | "/remove:g"
            | "/remove:d"
            | "/setowner"
            | "/setintegritylevel"
            | "/substitute"
            | "/g"
            | "/r"
            | "/d"
            | "/p"
            | "/u"
            | "/l"
            | "-aclobject"
            | "-securitydescriptor"
            | "-audit"
            | "-access"
            | "-owner"
            | "-group"
    ) || flag_lower.starts_with("/grant:")
        || flag_lower.starts_with("/deny:")
        || flag_lower.starts_with("/remove:")
        || flag_lower.starts_with("/setintegritylevel:")
}

fn is_acl_perm_spec(rhs: &str) -> bool {
    let trimmed = rhs.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with('(') {
        return true;
    }
    // Accept standard icacls/cacls rights and inheritance flags like `(OI)(CI)F`, `RX`, `F`, `M`
    let mut work = trimmed.to_ascii_lowercase();
    for flag in ["(oi)", "(ci)", "(io)", "(np)", "(i)"] {
        work = work.replace(flag, "");
    }
    let rest = work.trim().trim_matches(|c| c == '(' || c == ')');
    if rest.is_empty() {
        return false;
    }
    rest.split(',').all(|part| {
        matches!(
            part.trim(),
            "f" | "m"
                | "rx"
                | "r"
                | "w"
                | "d"
                | "n"
                | "c"
                | "ga"
                | "gr"
                | "gw"
                | "ge"
                | "rd"
                | "wd"
                | "ad"
                | "rea"
                | "wea"
                | "x"
                | "dc"
                | "ra"
                | "wa"
                | "rc"
                | "wdac"
                | "wo"
                | "s"
                | "as"
        )
    })
}

fn is_acl_non_path_token(raw: &str) -> bool {
    let cleaned = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if cleaned.is_empty() {
        return true;
    }
    if cleaned == "." || cleaned == ".." || cleaned == "*" || cleaned == "*.*" {
        return false;
    }
    if cleaned.starts_with('$') || cleaned.starts_with('[') || cleaned.contains("::") {
        return true;
    }
    // Multi-word shell expressions/pipelines containing flags, quotes, vars, or separators are not paths
    if cleaned.contains(" /")
        || cleaned.contains(" -")
        || cleaned.contains(';')
        || cleaned.contains('&')
        || cleaned.contains('|')
        || cleaned.contains('=')
        || cleaned.contains('$')
        || cleaned.contains('\'')
        || cleaned.contains('"')
    {
        return true;
    }

    let low = cleaned.to_ascii_lowercase();
    if low.starts_with("*s-1-")
        || low.starts_with("builtin\\")
        || low.starts_with("builtin/")
        || low.starts_with("nt authority\\")
        || low.starts_with("nt authority/")
        || low.starts_with("nt service\\")
        || low.starts_with("nt service/")
    {
        return true;
    }
    if matches!(
        low.as_str(),
        "everyone"
            | "users"
            | "administrators"
            | "system"
            | "authenticated users"
            | "creator owner"
            | "trustedinstaller"
            | "get-acl"
            | "set-acl"
            | "y"
            | "n"
    ) || ACL_MOD_COMMANDS.contains(&low.strip_suffix(".exe").unwrap_or(&low))
        || is_common_shell_keyword(&low)
        || is_cd_command(&low)
        || is_exec_verb(&low)
    {
        return true;
    }

    // Filter `Sid:Perm` permission specs (`Everyone:F`, `Users:(OI)(CI)RX`, `*S-1-1-0:F`)
    // without misclassifying drive letters (`C:\...`) or `path\file.exe:stream` NTFS ADS.
    if !cleaned.starts_with(r"\\?\")
        && !cleaned.starts_with(r"\??\")
        && !cleaned.starts_with(r"\\.\")
    {
        if let Some(colon_idx) = cleaned.find(':')
            && colon_idx != 1
        {
            let lhs = &cleaned[..colon_idx];
            let rhs = &cleaned[colon_idx + 1..];
            let lhs_has_dot_ext = lhs
                .rsplit(['\\', '/'])
                .next()
                .is_some_and(|leaf| leaf.contains('.'));
            if !lhs_has_dot_ext && is_acl_perm_spec(rhs) {
                return true;
            }
        }
    }

    false
}

#[derive(Debug, Clone)]
struct CandidateArg {
    text: String,
    after_exec_flag: bool,
    is_dir_flag: bool,
    after_cd_flag: bool,
    looks_relative_or_script: bool,
    is_acl_non_target: bool,
}

fn split_win32_args(cmd: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_double_quotes = false;
    let mut chars = cmd.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_double_quotes && chars.peek() == Some(&'"') {
                    // Escaped "" inside quotes
                    current.push('"');
                    let _ = chars.next();
                } else {
                    in_double_quotes = !in_double_quotes;
                }
            }
            c if c.is_whitespace() && !in_double_quotes => {
                if !current.is_empty() {
                    args.push(std::mem::take(&mut current));
                }
            }
            other => current.push(other),
        }
    }
    if !current.is_empty() {
        args.push(current);
    }
    args
}

fn extract_command_candidates_for_host(
    raw_cmd: &str,
    proc_lower: &str,
    preserve_get_acl_targets: bool,
) -> Vec<CandidateArg> {
    let mut out = extract_command_candidates(raw_cmd, preserve_get_acl_targets);
    if proc_lower == "cmd.exe" && raw_cmd.contains('^') {
        let de_careted = raw_cmd.replace('^', "");
        out.extend(extract_command_candidates(
            &de_careted,
            preserve_get_acl_targets,
        ));
    } else if matches!(
        proc_lower,
        "powershell.exe" | "pwsh.exe" | "powershell_ise.exe"
    ) && raw_cmd.contains('`')
    {
        let de_ticked = raw_cmd.replace('`', "");
        out.extend(extract_command_candidates(
            &de_ticked,
            preserve_get_acl_targets,
        ));
    }
    out
}

fn extract_command_candidates(
    raw_cmd: &str,
    preserve_get_acl_targets: bool,
) -> Vec<CandidateArg> {
    let mut out = Vec::new();
    let args = split_win32_args(raw_cmd);
    if args.len() <= 1 {
        return out;
    }

    let mut expect_exec_target = false;
    let mut expect_dir_target = false;
    let mut expect_encoded_cmd = false;
    let mut acl_principal_section = false;

    for raw_arg in args.iter().skip(1) {
        let trimmed = raw_arg.trim();
        if trimmed.is_empty() {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();

        if expect_encoded_cmd {
            expect_encoded_cmd = false;
            acl_principal_section = false;
            if let Some(decoded) = decode_powershell_encoded_command(trimmed) {
                push_sub_tokens(&decoded, true, false, false, preserve_get_acl_targets, &mut out);
                for chunk in split_compound_chunks_quote_aware(&decoded) {
                    let c_low = chunk.to_ascii_lowercase();
                    let chunk_is_read_only_acl = !preserve_get_acl_targets
                        && !text_has_acl_mod_intent(chunk)
                        && c_low.contains("get-acl");
                    extract_embedded_path_candidates(chunk, chunk_is_read_only_acl, &mut out);
                }
                if decoded.contains('`') {
                    let de_ticked = decoded.replace('`', "");
                    push_sub_tokens(
                        &de_ticked,
                        true,
                        false,
                        false,
                        preserve_get_acl_targets,
                        &mut out,
                    );
                    for chunk in split_compound_chunks_quote_aware(&de_ticked) {
                        let c_low = chunk.to_ascii_lowercase();
                        let chunk_is_read_only_acl = !preserve_get_acl_targets
                            && !text_has_acl_mod_intent(chunk)
                            && c_low.contains("get-acl");
                        extract_embedded_path_candidates(chunk, chunk_is_read_only_acl, &mut out);
                    }
                }
            }
            continue;
        }

        if matches!(
            low.as_str(),
            "-e" | "-ec" | "-enc" | "-encodedcommand" | "/e" | "/enc" | "/encodedcommand"
        ) {
            expect_encoded_cmd = true;
            acl_principal_section = false;
            continue;
        }

        if matches!(
            low.as_str(),
            "-file" | "-f" | "/file" | "/f" | "/i" | "/x" | "/a"
        ) {
            expect_exec_target = true;
            acl_principal_section = false;
            continue;
        }

        if matches!(low.as_str(), "-command" | "-c" | "/c" | "/k" | "/r") {
            expect_exec_target = false;
            acl_principal_section = false;
            continue;
        }

        if matches!(low.as_str(), "/p" | "-p" | "/path") {
            expect_dir_flag_reset(&mut expect_dir_target);
            acl_principal_section = false;
            continue;
        }

        if is_acl_principal_flag(&low) {
            acl_principal_section = true;
            expect_exec_target = false;
            expect_dir_target = false;
            continue;
        }

        if (low.starts_with('/') && !low.starts_with("//")) || low.starts_with('-') {
            acl_principal_section = false;
        }

        let current_exec = expect_exec_target;
        let current_dir = expect_dir_target;
        let current_acl_non_target = acl_principal_section;
        expect_exec_target = false;
        expect_dir_target = false;

        // Handle attached switch prefixes without whitespace, e.g. `cmd /c.\test.bat`, `cmd /rtest.bat`, or `msiexec /i"evil.msi"`
        for prefix in ["/c", "/k", "/r", "/i", "/x", "/f", "/p", "-f"] {
            if low.starts_with(prefix) && trimmed.len() > prefix.len() {
                let mut tail = trimmed[prefix.len()..].trim();
                if let Some(after_colon) = tail.strip_prefix(':') {
                    tail = after_colon.trim();
                }
                let is_p = prefix == "/p";
                let is_file_exec = matches!(prefix, "/i" | "/x" | "/f" | "-f");
                push_sub_tokens(
                    tail,
                    is_file_exec,
                    is_p,
                    false,
                    preserve_get_acl_targets,
                    &mut out,
                );
            }
        }

        push_sub_tokens(
            trimmed,
            current_exec,
            current_dir,
            current_acl_non_target,
            preserve_get_acl_targets,
            &mut out,
        );
    }

    if preserve_get_acl_targets || !raw_cmd.to_ascii_lowercase().contains("get-acl") {
        extract_embedded_path_candidates(raw_cmd, false, &mut out);
    }
    out
}

fn extract_embedded_path_candidates(
    raw_cmd: &str,
    acl_non_target: bool,
    out: &mut Vec<CandidateArg>,
) {
    let bytes = raw_cmd.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        if !raw_cmd.is_char_boundary(i) {
            i += 1;
            continue;
        }
        let starts_drive = i + 2 < len
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/');
        let starts_rel = (i + 1 < len && bytes[i] == b'.' && (bytes[i + 1] == b'\\' || bytes[i + 1] == b'/'))
            || (i + 2 < len
                && bytes[i] == b'.'
                && bytes[i + 1] == b'.'
                && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/'));
        let starts_unc_or_nt = raw_cmd[i..].starts_with(r"\\?\")
            || raw_cmd[i..].starts_with(r"\??\")
            || raw_cmd[i..].starts_with(r"\\.\");

        if starts_drive || starts_rel || starts_unc_or_nt {
            // Do not start inside an alphanumeric identifier (e.g. `http://...`)
            if i == 0 || !bytes[i - 1].is_ascii_alphanumeric() {
                let mut end = i;
                let mut open_parens = 0usize;
                while end < len {
                    let ch = bytes[end];
                    if ch == b'(' {
                        open_parens += 1;
                    } else if ch == b')' {
                        if open_parens == 0 {
                            break;
                        }
                        open_parens -= 1;
                    } else if matches!(
                        ch,
                        b'"' | b'\'' | b',' | b';' | b'|' | b'&' | b'>' | b'<' | b'\r' | b'\n'
                    ) {
                        break;
                    }
                    end += 1;
                }
                let span = raw_cmd[i..end].trim();
                if !span.is_empty() {
                    let looks_rel = starts_rel;
                    out.push(CandidateArg {
                        text: span.to_string(),
                        after_exec_flag: false,
                        is_dir_flag: false,
                        after_cd_flag: false,
                        looks_relative_or_script: looks_rel,
                        is_acl_non_target: acl_non_target,
                    });
                    // Also record prefixes at space boundaries in case trailing args follow inside the same quote
                    for (idx, ch) in span.char_indices() {
                        if ch.is_whitespace() && idx > 0 {
                            let prefix = span[..idx].trim();
                            if !prefix.is_empty() {
                                out.push(CandidateArg {
                                    text: prefix.to_string(),
                                    after_exec_flag: false,
                                    is_dir_flag: false,
                                    after_cd_flag: false,
                                    looks_relative_or_script: looks_rel,
                                    is_acl_non_target: acl_non_target,
                                });
                            }
                        }
                    }
                }
                i = end.max(i + 1);
                continue;
            }
        }
        i += 1;
    }
}

fn expect_dir_flag_reset(flag: &mut bool) {
    *flag = true;
}

fn split_compound_chunks_quote_aware(segment: &str) -> Vec<&str> {
    let mut chunks = Vec::new();
    let mut start = 0usize;
    let mut quote: Option<char> = None;
    let mut prev_backslash = false;

    for (idx, ch) in segment.char_indices() {
        match (quote, ch) {
            (None, '\'' | '"') => {
                quote = Some(ch);
            }
            (Some(q), c) if c == q && !prev_backslash => {
                quote = None;
            }
            (None, '&' | '|' | ';' | '>' | '<' | '\r' | '\n') => {
                let piece = segment[start..idx].trim();
                if !piece.is_empty() {
                    chunks.push(piece);
                }
                start = idx + ch.len_utf8();
            }
            _ => {}
        }
        prev_backslash = ch == '\\' && !prev_backslash;
    }
    let tail = segment[start..].trim();
    if !tail.is_empty() {
        chunks.push(tail);
    }
    chunks
}

fn is_cd_command(word_lower: &str) -> bool {
    matches!(
        word_lower,
        "cd" | "chdir" | "pushd" | "set-location" | "sl" | "push-location" | "cd/d" | "chdir/d"
    )
}

fn is_exec_verb(word_lower: &str) -> bool {
    matches!(
        word_lower,
        "&" | "."
            | "call"
            | "start"
            | "start-process"
            | "saps"
            | "iex"
            | "invoke-expression"
            | "invoke-item"
            | "ii"
            | "invoke-command"
            | "icm"
    )
}

fn push_sub_tokens(
    segment: &str,
    after_exec_flag: bool,
    is_dir_flag: bool,
    acl_non_target: bool,
    preserve_get_acl_targets: bool,
    out: &mut Vec<CandidateArg>,
) {
    let push_one = |s: &str,
                    exec_flag: bool,
                    dir_flag: bool,
                    cd_flag: bool,
                    acl_skip: bool,
                    dst: &mut Vec<CandidateArg>| {
        let cleaned = s.trim().trim_matches('"').trim_matches('\'').trim();
        if cleaned.is_empty() {
            return;
        }
        let looks_rel = cleaned.starts_with(".\\")
            || cleaned.starts_with("./")
            || cleaned.starts_with("..\\")
            || cleaned.starts_with("../")
            || (!cleaned.contains(':') && !cleaned.starts_with('\\') && !cleaned.starts_with('/'));

        dst.push(CandidateArg {
            text: cleaned.to_string(),
            after_exec_flag: exec_flag,
            is_dir_flag: dir_flag,
            after_cd_flag: cd_flag,
            looks_relative_or_script: looks_rel,
            is_acl_non_target: acl_skip,
        });

        // Strip rundll32 entrypoint suffix (`path.dll,EntryPoint`)
        if let Some((left, _right)) = cleaned.split_once(',') {
            let left_trim = left.trim().trim_matches('"').trim_matches('\'').trim();
            if !left_trim.is_empty() && left_trim != cleaned {
                dst.push(CandidateArg {
                    text: left_trim.to_string(),
                    after_exec_flag: exec_flag,
                    is_dir_flag: dir_flag,
                    after_cd_flag: cd_flag,
                    looks_relative_or_script: looks_rel,
                    is_acl_non_target: acl_skip,
                });
            }
        }

        // Handle `key=value` style args (`script=.\evil.vbs`)
        if let Some((_k, val)) = cleaned.split_once('=') {
            let v_trim = val.trim().trim_matches('"').trim_matches('\'').trim();
            if !v_trim.is_empty() && v_trim != cleaned {
                dst.push(CandidateArg {
                    text: v_trim.to_string(),
                    after_exec_flag: exec_flag,
                    is_dir_flag: dir_flag,
                    after_cd_flag: cd_flag,
                    looks_relative_or_script: looks_rel,
                    is_acl_non_target: acl_skip,
                });
            }
        }
    };

    push_one(segment, after_exec_flag, is_dir_flag, false, acl_non_target, out);

    // Split compound shell commands quote-aware (preserving e.g. `Program Files (x86)`!)
    for c_trim in split_compound_chunks_quote_aware(segment) {
        let c_low = c_trim.to_ascii_lowercase();
        let chunk_is_read_only_acl = !preserve_get_acl_targets
            && !text_has_acl_mod_intent(c_trim)
            && c_low.contains("get-acl");
        let chunk_acl_skip = acl_non_target || chunk_is_read_only_acl;

        push_one(c_trim, after_exec_flag, is_dir_flag, false, chunk_acl_skip, out);
        extract_embedded_path_candidates(c_trim, chunk_acl_skip, out);

        let words = split_quote_aware_words(c_trim);
        let first_low = words
            .first()
            .map(|w| w.trim_matches('"').trim_matches('\'').to_ascii_lowercase())
            .unwrap_or_default();
        let chunk_is_cd = is_cd_command(&first_low);
        let chunk_exec = after_exec_flag || is_exec_verb(&first_low);

        // Handle `[Environment]::CurrentDirectory = '...'`
        if c_low.contains("currentdirectory")
            && let Some((_, rhs)) = c_trim.split_once('=')
        {
            push_one(rhs, false, false, true, true, out);
        }

        let mut in_acl_principal = false;
        for (idx, word) in words.iter().enumerate() {
            let w_clean = word.trim_matches('"').trim_matches('\'').trim();
            if w_clean.is_empty() {
                continue;
            }
            let w_low = w_clean.to_ascii_lowercase();
            let is_cd_target = chunk_is_cd
                && idx > 0
                && !matches!(
                    w_low.as_str(),
                    "/d" | "-d" | "-path" | "-literalpath" | "-lp" | "-stackname" | "\\" | "/" | "="
                );
            let word_exec = chunk_exec && !w_low.starts_with('-') && !w_low.starts_with('/');

            if is_acl_principal_flag(&w_low) {
                in_acl_principal = true;
            } else if (w_low.starts_with('/') && !w_low.starts_with("//")) || w_low.starts_with('-') {
                in_acl_principal = false;
            }

            let word_acl_skip = chunk_acl_skip || in_acl_principal;
            if word != c_trim || is_cd_target {
                push_one(word, word_exec, is_dir_flag, is_cd_target, word_acl_skip, out);
            }
        }
    }
}

fn split_quote_aware_words(s: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in s.chars() {
        match (quote, ch) {
            (None, '\'' | '"') => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
                quote = Some(ch);
            }
            (Some(q), c) if c == q => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
                quote = None;
            }
            (None, c) if c.is_whitespace() => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            (_, c) => cur.push(c),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn decode_powershell_encoded_command(b64: &str) -> Option<String> {
    let bytes = decode_base64_simple(b64.trim())?;
    if bytes.is_empty() {
        return None;
    }
    if bytes.len() >= 2 && bytes.len() % 2 == 0 {
        let utf16 = decode_utf16le_bytes(&bytes);
        if !utf16.trim().is_empty() {
            return Some(utf16);
        }
    }
    String::from_utf8(bytes).ok()
}

fn decode_base64_simple(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        if b == b'=' || b.is_ascii_whitespace() {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn mock_watched() -> Vec<String> {
        vec![r"F:\Program Files (x86)\Steam\steamapps\workshop\content\431960".to_string()]
    }

    #[test]
    fn test_resolve_path_slashes_traversal_and_short_names() {
        let tmp = std::env::temp_dir().join(format!(
            "we_guard_etw_longpath_dir_{}",
            std::process::id()
        ));
        let sub = tmp.join("VeryLongDirectoryNameForShortPathTest");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&sub).unwrap();
        let file = sub.join("test_payload.bat");
        fs::write(&file, b"@echo off").unwrap();

        let resolved = resolve_and_normalize_path(
            r"\\?\F:/Program Files (x86)/Steam/steamapps/workshop/content/431960/2992975191/..\2992975191/test.bat",
            None,
        );
        assert_eq!(
            resolved.to_ascii_lowercase(),
            r"f:\program files (x86)\steam\steamapps\workshop\content\431960\2992975191\test.bat"
        );

        let rel_resolved = resolve_and_normalize_path(
            r".\sub\..\test_payload.bat",
            Some(&sub.to_string_lossy()),
        );
        assert_eq!(
            normalize_path_key(&rel_resolved),
            normalize_path_key(&file)
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_direct_execution_and_whitelist_tamper() {
        let watched = mock_watched();
        let wl = vec![WhitelistEntry::new(
            r"F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057\bgm.exe",
            "deadbeef01",
            "1551961057",
            "BGM",
            "trusted",
        )];

        // Non-whitelisted exe in watched dir -> block
        let res1 = evaluate_process_decision_with(
            1234,
            r"F:/Program Files (x86)/Steam/steamapps/workshop/content/431960/1551961057/evil.exe",
            None,
            None,
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| true,
        );
        assert!(res1.is_some());
        assert_eq!(
            res1.unwrap().reason,
            BlockReason::ProcessImageInWatchedDir
        );

        // Whitelisted exe with matching hash -> allow
        let res2 = evaluate_process_decision_with(
            1235,
            r"F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057\bgm.exe",
            None,
            None,
            &watched,
            &wl,
            &|_| Some("deadbeef01".to_string()),
            &|_| true,
            &|_| true,
        );
        assert!(res2.is_none());

        // Whitelisted path with tampered hash -> block with WhitelistTampered
        let res3 = evaluate_process_decision_with(
            1236,
            r"F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057\bgm.exe",
            None,
            None,
            &watched,
            &wl,
            &|_| Some("cafebabe99".to_string()),
            &|_| true,
            &|_| true,
        );
        assert!(matches!(
            res3.unwrap().reason,
            BlockReason::WhitelistTampered { .. }
        ));
    }

    #[test]
    fn test_proxy_hosts_cwd_relative_encoded_and_harmless() {
        let watched = mock_watched();
        let wl = Vec::new();
        let cwd = r"F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\2992975191";

        // 1. Relative path with CWD inside watched dir: `cmd /c test.bat`
        let r1 = evaluate_process_decision_with(
            2001,
            r"C:\Windows\System32\cmd.exe",
            Some("cmd.exe /c test.bat"),
            Some(cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(r1.is_some());

        // 2. Attached /c without space: `cmd /c.\test.bat`
        let r2 = evaluate_process_decision_with(
            2002,
            r"C:\Windows\System32\cmd.exe",
            Some(r"cmd.exe /c.\test.bat"),
            Some(cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(r2.is_some());

        // 3. rundll32 with ,EntryPoint suffix and forward slashes + traversal
        let r3 = evaluate_process_decision_with(
            2003,
            r"C:\Windows\System32\rundll32.exe",
            Some(r"rundll32.exe F:/Program Files (x86)/Steam/steamapps/workshop/content/431960/1551961057/../1551961057/evil.dll,Test"),
            Some(r"C:\Users\13941"),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| true,
        );
        assert!(r3.is_some());

        // 4. PowerShell -EncodedCommand running `.\evil.ps1` in watched CWD
        let script = r"& '.\evil.ps1'";
        let utf16_bytes: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let b64 = encode_base64_for_test(&utf16_bytes);
        let r4 = evaluate_process_decision_with(
            2004,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some(&format!("powershell.exe -NoProfile -EncodedCommand {}", b64)),
            Some(cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(r4.is_some());

        // 5. Harmless explorer.exe opening folder / selecting file must NOT be blocked
        let harmless1 = evaluate_process_decision_with(
            2005,
            r"C:\Windows\explorer.exe",
            Some(r#"explorer.exe /select,"F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\2992975191\test.bat""#),
            Some(r"C:\Windows"),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(harmless1.is_none());

        // 6. Harmless PowerShell reading a wallpaper image from outside watched dir must NOT be blocked
        let harmless2 = evaluate_process_decision_with(
            2006,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some(r#"powershell.exe -Command "Get-Content 'F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\2992975191\preview.jpg'""#),
            Some(r"C:\Users\13941"),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(harmless2.is_none());

        // 7. Double-double-quoted path with spaces in `cmd /c ""...""`
        let r5 = evaluate_process_decision_with(
            2007,
            r"C:\Windows\System32\cmd.exe",
            Some(r#"cmd.exe /c ""F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\2992975191\test.bat" arg1""#),
            Some(r"C:\Users\13941"),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(r5.is_some());

        // 8. CWD exactly equal to watched root directory + `forfiles /p <watched_root>`
        let root_cwd = r"F:\Program Files (x86)\Steam\steamapps\workshop\content\431960";
        let r6 = evaluate_process_decision_with(
            2008,
            r"C:\Windows\System32\cmd.exe",
            Some(r"cmd.exe /c 2992975191\test.bat"),
            Some(root_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(r6.is_some());

        let r7 = evaluate_process_decision_with(
            2009,
            r"C:\Windows\System32\forfiles.exe",
            Some(r#"forfiles.exe /p "F:\Program Files (x86)\Steam\steamapps\workshop\content\431960" /c "cmd /c @path""#),
            Some(r"C:\Users\13941"),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(r7.is_some());

        // 9. PATHEXT omission from OUTSIDE watched dir (`cmd /c <watched>\test` -> `test.bat`)
        let r8 = evaluate_process_decision_with(
            2010,
            r"C:\Windows\System32\cmd.exe",
            Some(r#"cmd.exe /c "F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\2992975191\test""#),
            Some(r"C:\Users\13941"),
            &watched,
            &wl,
            &|_| None,
            &|p| normalize_path_key(p).ends_with(r"\2992975191\test.bat"),
            &|_| false,
        );
        assert!(r8.is_some());

        // 10. cmd caret (^) escape and PowerShell backtick (`) escape + \\.\ / file:/// prefixes
        let r9 = evaluate_process_decision_with(
            2011,
            r"C:\Windows\System32\cmd.exe",
            Some(r"cmd.exe /c test.b^a^t"),
            Some(cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(r9.is_some());

        let r10 = evaluate_process_decision_with(
            2012,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some(r#"powershell.exe -F`ile "\\.\F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\2992975191\test.p`s1""#),
            Some(r"C:\Users\13941"),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(r10.is_some());

        assert_eq!(
            resolve_and_normalize_path(r"FILE:///F:/Program Files (x86)/Steam/steamapps/workshop/content/431960/2992975191/test.bat", None)
                .to_ascii_lowercase(),
            r"f:\program files (x86)\steam\steamapps\workshop\content\431960\2992975191\test.bat"
        );
        assert_eq!(
            resolve_and_normalize_path(r"\\?\unc\server\share\file.exe", None)
                .to_ascii_lowercase(),
            r"\\server\share\file.exe"
        );
    }

    #[test]
    fn test_inline_cd_pushd_set_location_slash_r_and_ads() {
        let watched = mock_watched();
        let wl = Vec::new();
        let outside_cwd = r"C:\Windows";
        let inside_cwd = r"F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\8880001";

        // ADV1: cmd.exe /c "cd /d \"<watched>\8880001\" && test.bat"
        let adv1 = evaluate_process_decision_with(
            3001,
            r"C:\Windows\System32\cmd.exe",
            Some(r#"cmd.exe /c "cd /d \"F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\8880001\" && test.bat""#),
            Some(outside_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(adv1.is_some(), "ADV1 inline cd /d + relative test.bat must be blocked");

        // ADV2: cmd.exe /c "pushd \"<watched>\8880001\" & test.bat"
        let adv2 = evaluate_process_decision_with(
            3002,
            r"C:\Windows\System32\cmd.exe",
            Some(r#"cmd.exe /c "pushd \"F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\8880001\" & test.bat""#),
            Some(outside_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(adv2.is_some(), "ADV2 inline pushd + relative test.bat must be blocked");

        // ADV3: powershell.exe -Command "Set-Location '<watched>\8880001'; .\test.ps1"
        let adv3 = evaluate_process_decision_with(
            3003,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some(r#"powershell.exe -Command "Set-Location 'F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\8880001'; .\test.ps1""#),
            Some(outside_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(adv3.is_some(), "ADV3 Set-Location + .\\test.ps1 must be blocked");

        // ADV4: powershell.exe -Command "cd '<watched>\8880001'; & .\test.ps1"
        let adv4 = evaluate_process_decision_with(
            3004,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some(r#"powershell.exe -Command "cd 'F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\8880001'; & .\test.ps1""#),
            Some(outside_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(adv4.is_some(), "ADV4 cd + & .\\test.ps1 must be blocked");

        // ADV5: cmd.exe /rtest.bat (attached /r alias for /c)
        let adv5 = evaluate_process_decision_with(
            3005,
            r"C:\Windows\System32\cmd.exe",
            Some(r"cmd.exe /rtest.bat"),
            Some(inside_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(adv5.is_some(), "ADV5 attached /rtest.bat must be blocked");

        // ADS ::$DATA & trailing dot bypass hardening
        let ads = evaluate_process_decision_with(
            3006,
            r"C:\Windows\System32\cmd.exe",
            Some(r#"cmd.exe /c "F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\8880001\test.bat.::$DATA""#),
            Some(outside_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(ads.is_some(), "NTFS ADS ::$DATA + trailing dot must be blocked");

        // Harmless: Set-Location + Get-Content on a normal wallpaper image must NOT be falsely flagged
        let harmless_read = evaluate_process_decision_with(
            3007,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some(r#"powershell.exe -Command "Set-Location 'F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\8880001'; Get-Content .\preview.jpg""#),
            Some(outside_cwd),
            &watched,
            &wl,
            &|_| None,
            &|p| normalize_path_key(p).ends_with(r"\8880001\preview.jpg"),
            &|_| false,
        );
        assert!(harmless_read.is_none(), "Harmless Get-Content after Set-Location must NOT be blocked");
    }

    #[test]
    fn test_se_debug_privilege_graceful() {
        // Must succeed gracefully whether running elevated (Ok(true)) or standard user (Ok(false)).
        let res = try_enable_se_debug_privilege();
        assert!(res.is_ok(), "SeDebugPrivilege helper should downgrade cleanly: {:?}", res);
        assert_eq!(is_se_debug_enabled(), res.unwrap());
    }

    #[test]
    fn test_acl_tamper_command_interception_and_outside_zero_fp() {
        let watched = mock_watched();
        let wl = Vec::new();
        let outside_cwd = r"C:\Temp";
        let root_cwd = r"F:\Program Files (x86)\Steam\steamapps\workshop\content\431960";
        let sub_cwd = r"F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057";

        // 1. Direct icacls targeting watched root
        let t1 = evaluate_process_decision_with(
            4001,
            r"C:\Windows\System32\icacls.exe",
            Some(r#"icacls.exe "F:\Program Files (x86)\Steam\steamapps\workshop\content\431960" /remove:d Everyone /T"#),
            Some(outside_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(matches!(t1.unwrap().reason, BlockReason::AclTamperCommand { .. }));

        // 2. Direct icacls using `.` when CWD is watched root
        let t2 = evaluate_process_decision_with(
            4002,
            r"C:\Windows\System32\icacls.exe",
            Some("icacls.exe . /grant Everyone:F"),
            Some(root_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(matches!(t2.unwrap().reason, BlockReason::AclTamperCommand { .. }));

        // 3. Direct takeown targeting file inside watched dir
        let t3 = evaluate_process_decision_with(
            4003,
            r"C:\Windows\System32\takeown.exe",
            Some(r#"takeown.exe /f "F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057\evil.exe""#),
            Some(outside_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(matches!(t3.unwrap().reason, BlockReason::AclTamperCommand { .. }));

        // 4. cmd.exe running icacls after inline cd
        let t4 = evaluate_process_decision_with(
            4004,
            r"C:\Windows\System32\cmd.exe",
            Some(r#"cmd.exe /c "cd /d \"F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057\" && icacls evil.exe /remove:d Everyone""#),
            Some(outside_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(matches!(t4.unwrap().reason, BlockReason::AclTamperCommand { .. }));

        // 5. PowerShell Set-Acl after inline Set-Location
        let t5 = evaluate_process_decision_with(
            4005,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some(r#"powershell.exe -Command "Set-Location 'F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057'; $a = Get-Acl .\evil.exe; Set-Acl .\evil.exe $a""#),
            Some(outside_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(matches!(t5.unwrap().reason, BlockReason::AclTamperCommand { .. }));

        // 6. PowerShell SetAccessControl targeting watched dir via EncodedCommand
        let enc_script = r"[System.IO.Directory]::SetAccessControl('F:\Program Files (x86)\Steam\steamapps\workshop\content\431960', $acl)";
        let utf16_bytes: Vec<u8> = enc_script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let b64 = encode_base64_for_test(&utf16_bytes);
        let t6 = evaluate_process_decision_with(
            4006,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some(&format!("powershell.exe -EncodedCommand {}", b64)),
            Some(outside_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(
            matches!(
                t6.as_ref().map(|d| &d.reason),
                Some(BlockReason::AclTamperCommand { .. })
            ),
            "expected AclTamperCommand for t6, got: {:?}",
            t6
        );

        // 7. Zero false positive: icacls / Set-Acl targeting OUTSIDE watched_dirs must NOT be blocked
        let ok1 = evaluate_process_decision_with(
            4007,
            r"C:\Windows\System32\icacls.exe",
            Some(r#"icacls.exe "C:\Temp\other_app\app.exe" /grant Everyone:F"#),
            Some(sub_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(
            ok1.is_none(),
            "icacls outside watched_dirs must NOT be blocked, got: {:?}",
            ok1
        );

        let ok2 = evaluate_process_decision_with(
            4008,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some(r#"powershell.exe -Command "Set-Acl -Path 'C:\Temp\other.txt' -AclObject $acl""#),
            Some(sub_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(ok2.is_none(), "PowerShell Set-Acl outside watched_dirs must NOT be blocked even with watched CWD");

        // 8. Zero false positive: pure read-only Get-Acl on watched dir / file must NOT be blocked
        let ok3 = evaluate_process_decision_with(
            4009,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some(r#"powershell.exe -Command "Get-Acl 'F:\Program Files (x86)\Steam\steamapps\workshop\content\431960'""#),
            Some(outside_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(
            ok3.is_none(),
            "Read-only Get-Acl on watched dir must NOT be blocked, got: {:?}",
            ok3
        );

        let ok4 = evaluate_process_decision_with(
            4010,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some(r#"powershell.exe -Command "Get-Acl 'F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057\evil.exe' | Format-List""#),
            Some(outside_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(
            ok4.is_none(),
            "Read-only Get-Acl | Format-List on watched file must NOT be blocked, got: {:?}",
            ok4
        );

        // 9. R5.2.16: PowerShell Get-Acl <watched> | ... | Set-Acl pipeline tamper MUST be blocked
        let t7 = evaluate_process_decision_with(
            4011,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some(r#"powershell.exe -Command "$a = Get-Acl 'F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057\evil.exe'; $a.SetAccessRuleProtection($true,$false); $a | Set-Acl""#),
            Some(outside_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(
            matches!(
                t7.as_ref().map(|d| &d.reason),
                Some(BlockReason::AclTamperCommand { .. })
            ),
            "R5.2.16 PowerShell Get-Acl | Set-Acl pipeline tamper must be blocked, got: {:?}",
            t7
        );

        // 10. R5.2.16 with inline Set-Location + relative Get-Acl | Set-Acl
        let t8 = evaluate_process_decision_with(
            4012,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some(r#"powershell.exe -Command "Set-Location 'F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057'; $a = Get-Acl .\evil.exe; $a.SetAccessRuleProtection($true,$false); $a | Set-Acl""#),
            Some(outside_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(
            matches!(
                t8.as_ref().map(|d| &d.reason),
                Some(BlockReason::AclTamperCommand { .. })
            ),
            "R5.2.16 relative Get-Acl | Set-Acl after Set-Location must be blocked, got: {:?}",
            t8
        );

        // 11. R5.2.16 via -EncodedCommand
        let pipe_enc = r"$a = Get-Acl 'F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057\evil.exe'; $a.SetAccessRuleProtection($true,$false); $a | Set-Acl";
        let pipe_utf16: Vec<u8> = pipe_enc.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let pipe_b64 = encode_base64_for_test(&pipe_utf16);
        let t9 = evaluate_process_decision_with(
            4013,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some(&format!("powershell.exe -EncodedCommand {}", pipe_b64)),
            Some(outside_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(
            matches!(
                t9.as_ref().map(|d| &d.reason),
                Some(BlockReason::AclTamperCommand { .. })
            ),
            "R5.2.16 EncodedCommand Get-Acl | Set-Acl must be blocked, got: {:?}",
            t9
        );
    }

    fn encode_base64_for_test(data: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                TABLE[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    #[test]
    fn test_blocked_exit_code_and_event_log_non_panic() {
        assert_eq!(BLOCKED_EXIT_CODE, 0xC000_0022);
        // Must gracefully tolerate non-elevated execution without panicking.
        log_windows_event(1001, false, "WEExecGuard unit test verification");
    }

    #[test]
    fn test_copy_exfil_command_interception_and_zero_false_positives() {
        let watched = mock_watched();
        let wl = Vec::new();
        let outside_cwd = r"C:\Users\alice\Desktop";
        let inside_cwd = r"F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057";

        let malicious_cmds = [
            (
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                r#"powershell.exe -Command "Copy-Item 'F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057\evil.exe' 'C:\Temp\evil.exe'""#,
                outside_cwd,
            ),
            (
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                r#"powershell.exe -Command "cpi 'F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057\evil.exe' 'C:\Temp\evil.exe'""#,
                outside_cwd,
            ),
            (
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                r#"powershell.exe -Command "Move-Item 'F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057\evil.bat' 'C:\Temp\evil.bat'""#,
                outside_cwd,
            ),
            (
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                r#"powershell.exe -Command "[System.IO.File]::Copy('F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057\evil.exe','C:\Temp\evil.exe')""#,
                outside_cwd,
            ),
            (
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                r#"powershell.exe -Command "$b=[IO.File]::ReadAllBytes('F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057\evil.exe')""#,
                outside_cwd,
            ),
            (
                r"C:\Windows\System32\cmd.exe",
                r"cmd.exe /c copy evil.exe C:\Temp\evil.exe",
                inside_cwd,
            ),
            (
                r"C:\Windows\System32\xcopy.exe",
                r#"xcopy.exe /Y "F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057\evil.exe" C:\Temp\"#,
                outside_cwd,
            ),
            (
                r"C:\Windows\System32\robocopy.exe",
                r#"robocopy.exe "F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057" C:\Temp evil.exe"#,
                outside_cwd,
            ),
            (
                r"C:\Windows\System32\robocopy.exe",
                r#"robocopy.exe "F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057" C:\Temp *.*"#,
                outside_cwd,
            ),
            (
                r"C:\Windows\System32\robocopy.exe",
                r#"robocopy.exe "F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057" C:\Temp"#,
                outside_cwd,
            ),
        ];

        for (exe, cmd, cwd) in malicious_cmds {
            let dec = evaluate_process_decision_with(
                5001,
                exe,
                Some(cmd),
                Some(cwd),
                &watched,
                &wl,
                &|_| None,
                &|_| true,
                &|_| false,
            );
            assert!(
                matches!(
                    dec.as_ref().map(|d| &d.reason),
                    Some(BlockReason::CopyExfilCommand { .. })
                ),
                "Expected CopyExfilCommand for `{}`, got: {:?}",
                cmd,
                dec
            );
        }

        // EncodedCommand exfiltration must also be intercepted.
        let enc_script =
            "[IO.File]::ReadAllBytes('F:\\Program Files (x86)\\Steam\\steamapps\\workshop\\content\\431960\\1551961057\\evil.exe')";
        let enc_utf16: Vec<u8> = enc_script
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let enc_b64 = encode_base64_for_test(&enc_utf16);
        let dec_enc = evaluate_process_decision_with(
            5002,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some(&format!("powershell.exe -EncodedCommand {}", enc_b64)),
            Some(outside_cwd),
            &watched,
            &wl,
            &|_| None,
            &|_| true,
            &|_| false,
        );
        assert!(
            matches!(
                dec_enc.as_ref().map(|d| &d.reason),
                Some(BlockReason::CopyExfilCommand { .. })
            ),
            "EncodedCommand CopyExfilCommand must be blocked, got: {:?}",
            dec_enc
        );

        // Benign / non-executable copies & external copies must produce ZERO false positives.
        let safe_cmds = [
            (
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                r#"powershell.exe -Command "Copy-Item 'F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057\bg.jpg' 'C:\Temp\bg.jpg'""#,
                outside_cwd,
            ),
            (
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                r#"powershell.exe -Command "$j=[IO.File]::ReadAllBytes('F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057\project.json')""#,
                outside_cwd,
            ),
            (
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                r#"powershell.exe -Command "Copy-Item 'C:\Tools\good.exe' 'C:\Temp\good.exe'""#,
                outside_cwd,
            ),
            (
                r"C:\Windows\System32\robocopy.exe",
                r#"robocopy.exe "F:\Program Files (x86)\Steam\steamapps\workshop\content\431960\1551961057" C:\Temp *.jpg"#,
                outside_cwd,
            ),
            (
                r"C:\Windows\System32\robocopy.exe",
                r"robocopy.exe C:\SrcTools C:\Temp *.*",
                outside_cwd,
            ),
        ];

        for (exe, cmd, cwd) in safe_cmds {
            let dec = evaluate_process_decision_with(
                5003,
                exe,
                Some(cmd),
                Some(cwd),
                &watched,
                &wl,
                &|_| None,
                &|_| true,
                &|_| false,
            );
            assert!(
                dec.is_none(),
                "Harmless copy command `{}` must NOT be blocked, got: {:?}",
                cmd,
                dec
            );
        }
    }

    fn build_synthetic_pe(timestamp: u32, code_fill: u8) -> Vec<u8> {
        let mut pe = vec![0u8; 0x400];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        let off = 0x80usize;
        pe[off..off + 4].copy_from_slice(b"PE\0\0");
        pe[off + 4..off + 6].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        pe[off + 6..off + 8].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        pe[off + 8..off + 12].copy_from_slice(&timestamp.to_le_bytes());
        pe[off + 20..off + 22].copy_from_slice(&0xF0u16.to_le_bytes()); // OptionalHeader size
        let opt = off + 24;
        pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        pe[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
        pe[opt + 56..opt + 60].copy_from_slice(&0x10000u32.to_le_bytes()); // SizeOfImage
        // Section header immediately after 0xF0 optional header: at 0x80 + 24 + 0xF0 = 0x188
        let sec = opt + 0xF0;
        pe[sec..sec + 8].copy_from_slice(b".text\0\0\0");
        pe[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes()); // VirtualSize
        pe[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
        pe[sec + 16..sec + 20].copy_from_slice(&0x100u32.to_le_bytes()); // SizeOfRawData
        pe[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
        pe[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE|EXECUTE|READ
        pe[0x200..0x300].fill(code_fill);
        pe
    }

    #[test]
    fn test_escaped_copy_hash_chase_and_overlay_pe_section_defeat() {
        let base = std::env::temp_dir().join(format!(
            "we_exec_guard_chase_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let watched_dir = base.join("431960");
        let item_dir = watched_dir.join("777777");
        let stage_dir = base.join("staging");
        fs::create_dir_all(&item_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();

        let watched = vec![normalize_path_display(&watched_dir)];
        let orig_exe = item_dir.join("payload.exe");
        let exact_copy = stage_dir.join("renamed_exact.exe");
        let overlay_copy = stage_dir.join("renamed_overlay.exe");
        let unrelated_exe = stage_dir.join("unrelated_good.exe");

        let pe_bytes = build_synthetic_pe(0x6500_1234, 0xCC);
        fs::write(&orig_exe, &pe_bytes).unwrap();
        fs::write(&exact_copy, &pe_bytes).unwrap();

        let mut overlay_bytes = pe_bytes.clone();
        overlay_bytes.extend_from_slice(b"APPENDED_TRAILING_OVERLAY_BYTES_BYPASS_ATTEMPT");
        fs::write(&overlay_copy, &overlay_bytes).unwrap();

        let unrelated_bytes = build_synthetic_pe(0x1122_3344, 0x90);
        fs::write(&unrelated_exe, &unrelated_bytes).unwrap();

        let sig = build_sig_for_file(&orig_exe).expect("fingerprint build for PE");
        assert!(sig.section_hash.is_some());
        let mut fps = TrackedFingerprints::default();
        fps.upsert(sig);

        // 1. Exact copied binary outside watched_dirs must be blocked via sha256.
        let dec_exact = evaluate_escaped_copy_decision(
            6001,
            &exact_copy.to_string_lossy(),
            None,
            &watched,
            &fps,
        )
        .expect("exact escaped copy must be detected");
        assert!(matches!(
            dec_exact.reason,
            BlockReason::EscapedCopy {
                ref match_kind,
                ..
            } if match_kind == "sha256"
        ));

        // 2. Overlay-modified binary (changed size + changed full SHA-256) MUST still be caught via pe_section!
        let dec_overlay = evaluate_escaped_copy_decision(
            6002,
            &overlay_copy.to_string_lossy(),
            None,
            &watched,
            &fps,
        )
        .expect("overlay escaped copy must still be detected by PE section hash");
        assert!(matches!(
            dec_overlay.reason,
            BlockReason::EscapedCopy {
                ref match_kind,
                ..
            } if match_kind == "pe_section"
        ));

        // 3. Unrelated external binary must produce 0 false positives.
        assert!(
            evaluate_escaped_copy_decision(
                6003,
                &unrelated_exe.to_string_lossy(),
                None,
                &watched,
                &fps,
            )
            .is_none()
        );

        // 4. Paths inside System32 must not be chased.
        assert!(!is_eligible_for_hash_chase(r"C:\Windows\System32\notepad.exe"));
        assert!(is_eligible_for_hash_chase(r"C:\Windows\Temp\evil.exe"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_inspect_process_hollowing_suspended_child_and_live_zero_fp() {
        use windows::Win32::System::Diagnostics::Debug::WriteProcessMemory;
        use windows::Win32::System::Memory::{MEM_RESERVE, VirtualAllocEx};
        use windows::Win32::System::Threading::{
            CREATE_SUSPENDED, CreateProcessW, PROCESS_INFORMATION, STARTUPINFOW,
        };

        // 1. Live clean-desktop sweep must have zero Process Hollowing false positives.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.unwrap();
        let _snap_guard = HandleGuard(snap);
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let empty_fps = TrackedFingerprints::default();
        if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                if pid != 0
                    && pid != 4
                    && pid != std::process::id()
                    && let Some(finding) = inspect_process_hollowing(pid, &empty_fps)
                {
                    panic!(
                        "Unexpected Process Hollowing false positive on live desktop PID {}: {:?}",
                        pid, finding
                    );
                }
                if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                    break;
                }
            }
        }

        // 2. Real CREATE_SUSPENDED child process hollowing simulation:
        // VirtualAllocEx(MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE) -> write PE header ->
        // patch PEB.ImageBaseAddress -> verify inspect_process_hollowing catches it and matches
        // tracked fingerprint, then terminate with BLOCKED_EXIT_CODE (0xC0000022).
        struct ChildGuard(PROCESS_INFORMATION);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                if !self.0.hProcess.is_invalid() {
                    unsafe {
                        let _ = TerminateProcess(self.0.hProcess, 1);
                        let _ = CloseHandle(self.0.hThread);
                        let _ = CloseHandle(self.0.hProcess);
                    }
                }
            }
        }

        let app_w: Vec<u16> = r"C:\Windows\System32\cmd.exe"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut cmd_w: Vec<u16> = "cmd.exe /c exit 0"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        unsafe {
            CreateProcessW(
                PCWSTR(app_w.as_ptr()),
                Some(PWSTR(cmd_w.as_mut_ptr())),
                None,
                None,
                false,
                CREATE_SUSPENDED,
                None,
                PCWSTR::null(),
                &si,
                &mut pi,
            )
        }
        .expect("CreateProcessW(CREATE_SUSPENDED) for hollowing test");
        let child_guard = ChildGuard(pi);
        let child_pid = child_guard.0.dwProcessId;

        let remote_base = unsafe {
            VirtualAllocEx(
                child_guard.0.hProcess,
                None,
                4096,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        };
        assert!(!remote_base.is_null(), "VirtualAllocEx must succeed");

        let pe_hdr = build_synthetic_pe(0x5A5A_5A5A, 0xCC);
        let mut written = 0usize;
        unsafe {
            WriteProcessMemory(
                child_guard.0.hProcess,
                remote_base,
                pe_hdr.as_ptr().cast(),
                pe_hdr.len(),
                Some(&mut written),
            )
        }
        .expect("WriteProcessMemory PE header");

        let nt_query = get_nt_query_information_process().unwrap();
        let mut pbi = PROCESS_BASIC_INFORMATION::default();
        let mut ret_len = 0u32;
        let status = unsafe {
            nt_query(
                child_guard.0.hProcess,
                PROCESS_BASIC_INFORMATION_CLASS,
                (&raw mut pbi).cast(),
                std::mem::size_of::<PROCESS_BASIC_INFORMATION>() as u32,
                &mut ret_len,
            )
        };
        assert!(status.0 >= 0 && !pbi.PebBaseAddress.is_null());

        let new_base = remote_base as usize;
        unsafe {
            WriteProcessMemory(
                child_guard.0.hProcess,
                ((pbi.PebBaseAddress as usize) + 0x10) as *const c_void,
                (&raw const new_base).cast(),
                std::mem::size_of::<usize>(),
                Some(&mut written),
            )
        }
        .expect("WriteProcessMemory PEB.ImageBaseAddress");

        let mut fps = TrackedFingerprints::default();
        fps.upsert(TrackedFileSig {
            path_key: "f:\\431960\\hollow_src.exe".to_string(),
            original_path: r"F:\431960\hollow_src.exe".to_string(),
            file_size: 4096,
            sha256: "deadbeef".to_string(),
            time_date_stamp: Some(0x5A5A_5A5A),
            size_of_image: Some(0x10000),
            entry_point_rva: Some(0x1000),
            section_hash: Some("cafebabe".to_string()),
        });

        let finding = inspect_process_hollowing(child_pid, &fps)
            .expect("inspect_process_hollowing must catch MEM_PRIVATE ImageBaseAddress");
        assert_eq!(finding.pid, child_pid);
        assert_eq!(finding.image_base, new_base);
        assert_eq!(finding.pe_header_key, Some((0x5A5A_5A5A, 0x10000, 0x1000)));
        assert_eq!(
            finding.matched_original_path.as_deref(),
            Some(r"F:\431960\hollow_src.exe")
        );

        let (term_ok, term_note) =
            terminate_process_handle_access_denied(Some(child_guard.0.hProcess), child_pid);
        assert!(term_ok, "terminate failed: {}", term_note);
        let mut exit_code = 0u32;
        unsafe { GetExitCodeProcess(child_guard.0.hProcess, &mut exit_code) }.unwrap();
        assert_eq!(exit_code, BLOCKED_EXIT_CODE);
    }
}
