use std::collections::HashMap;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    CloseHandle, ERROR_NOT_ALL_ASSIGNED, ERROR_SUCCESS, GetLastError, HANDLE, HMODULE, LUID,
    NTSTATUS, UNICODE_STRING, WIN32_ERROR,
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
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_BASIC_INFORMATION,
    PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, PROCESS_VM_READ,
    QueryFullProcessImageNameW, TerminateProcess,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::core::{GUID, PCSTR, PCWSTR, PWSTR};

use crate::config::{
    AppConfig, BlockLogEntry, GuardEvent, WhitelistEntry, is_path_under_dir,
    normalize_path_display, normalize_path_key,
};
use crate::scanner::{compute_sha256, is_pe_magic};

/// ETW session name used by `WEExecGuard`.
pub const ETW_SESSION_NAME: &str = "WEExecGuard_KernelProcess_Session";

/// `Microsoft-Windows-Kernel-Process` provider GUID: `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`.
const KERNEL_PROCESS_PROVIDER_GUID: GUID = GUID::from_values(
    0x22FB_2CD6,
    0x0E7B,
    0x422B,
    [0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16],
);

const WINEVENT_KEYWORD_PROCESS: u64 = 0x10;
const KERNEL_PROCESS_START_EVENT_ID: u16 = 1;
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
    WhitelistTampered { target: String, expected_sha256: String, actual_sha256: String },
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

#[derive(Debug, Clone)]
pub struct GuardPolicy {
    pub watched_dirs: Vec<String>,
    pub whitelist: Vec<WhitelistEntry>,
    pub enabled: bool,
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
        }
    }
}

pub type EventCallback = Arc<dyn Fn(GuardEvent) + Send + Sync>;

struct EtwSharedState {
    policy: RwLock<GuardPolicy>,
    recent_blocked: Mutex<HashMap<(u32, String), Instant>>,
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

/// Manages a real-time ETW `Microsoft-Windows-Kernel-Process` trace session and consumer thread.
pub struct EtwGuard {
    stop_flag: Arc<AtomicBool>,
    session_handle: Arc<AtomicU64>,
    trace_handle: Arc<AtomicU64>,
    shared: Arc<EtwSharedState>,
    trace_thread: Option<JoinHandle<()>>,
    flush_thread: Option<JoinHandle<()>>,
}

impl EtwGuard {
    /// Starts a real-time ETW session listening to `Microsoft-Windows-Kernel-Process` `ProcessStart`
    /// events. Any stale session with the same name is stopped first.
    pub fn start(policy: GuardPolicy, callback: EventCallback) -> Result<Self, String> {
        let _ = try_enable_se_debug_privilege();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let session_handle = Arc::new(AtomicU64::new(0));
        let trace_handle = Arc::new(AtomicU64::new(INVALID_PROCESSTRACE_VALUE));
        let shared = Arc::new(EtwSharedState {
            policy: RwLock::new(policy),
            recent_blocked: Mutex::new(HashMap::new()),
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

        Ok(Self {
            stop_flag,
            session_handle,
            trace_handle,
            shared,
            trace_thread: Some(trace_thread),
            flush_thread,
        })
    }

    pub fn update_policy(&self, policy: GuardPolicy) {
        if let Ok(mut guard) = self.shared.policy.write() {
            *guard = policy;
        }
    }

    pub fn stop(&mut self) {
        if self.stop_flag.swap(true, Ordering::SeqCst) {
            return;
        }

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
        if record.EventHeader.ProviderId != KERNEL_PROCESS_PROVIDER_GUID {
            return;
        }
        if record.EventHeader.EventDescriptor.Id != KERNEL_PROCESS_START_EVENT_ID {
            return;
        }
        let shared = unsafe { &*(record.UserContext as *const EtwSharedState) };
        handle_kernel_process_start(record, shared);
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
    if !policy.enabled || policy.watched_dirs.is_empty() {
        return;
    }

    inspect_and_maybe_terminate_pid(
        child_pid,
        etw_image.as_deref(),
        &policy,
        "ETW",
        Some(shared),
        &*shared.callback,
    );
}

/// Scans all currently running processes via Toolhelp snapshot and terminates any process
/// executing from a watched directory (or proxy/script host targeting a watched file).
pub fn scan_running_processes(
    policy: &GuardPolicy,
    callback: &EventCallback,
) -> Vec<BlockLogEntry> {
    let mut blocked = Vec::new();
    if !policy.enabled || policy.watched_dirs.is_empty() {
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
            if let Some(log) =
                inspect_and_maybe_terminate_pid(pid, None, policy, "Snapshot", None, &**callback)
            {
                blocked.push(log);
            }
        }
        if unsafe { Process32NextW(snap_handle, &mut entry) }.is_err() {
            break;
        }
    }

    blocked
}

fn inspect_and_maybe_terminate_pid(
    pid: u32,
    fallback_image: Option<&str>,
    policy: &GuardPolicy,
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

    let decision = evaluate_process_decision(
        pid,
        &image_raw,
        cmd_line.as_deref(),
        cwd.as_deref(),
        &policy.watched_dirs,
        &policy.whitelist,
    );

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

    let mut terminated = false;
    let mut term_note = String::new();
    if let Some(h) = h_proc {
        match unsafe { TerminateProcess(h, 1) } {
            Ok(()) => {
                terminated = true;
            }
            Err(e) => {
                // Retry opening strictly with PROCESS_TERMINATE in case original handle lacked it.
                if let Ok(h_term) = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) } {
                    if unsafe { TerminateProcess(h_term, 1) }.is_ok() {
                        terminated = true;
                    } else {
                        term_note = format!(" (TerminateProcess failed: {})", e);
                    }
                    unsafe {
                        let _ = CloseHandle(h_term);
                    }
                } else {
                    term_note = format!(" (Process exited or Terminate denied: {})", e);
                }
            }
        }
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

    // 2. Proxy/Script host inspection (CommandLine + PEB CurrentDirectory)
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
    let candidates = extract_command_candidates_for_host(raw_cmd, &proc_lower, has_acl_mod_cmd);

    // Build effective CWDs: PEB CurrentDirectory plus any watched directories entered inline
    // via cd/cd /d/chdir/pushd/Set-Location/sl/Push-Location or referenced as an existing directory.
    let mut effective_cwds: Vec<String> = Vec::new();
    if let Some(ref cwd) = norm_cwd {
        effective_cwds.push(cwd.clone());
    }
    for cand in &candidates {
        let mut bases: Vec<Option<String>> = vec![norm_cwd.clone()];
        for eff in &effective_cwds {
            bases.push(Some(eff.clone()));
        }
        for base in &bases {
            let dir_resolved = resolve_and_normalize_path(&cand.text, base.as_deref());
            if !dir_resolved.is_empty()
                && is_equal_or_under_any_watched_dir(&dir_resolved, watched_dirs)
                && (cand.after_cd_flag || Path::new(&dir_resolved).is_dir())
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

fn command_has_acl_modification_intent_for_host(raw_cmd: &str, proc_lower: &str) -> bool {
    if text_has_acl_mod_intent(raw_cmd) {
        return true;
    }
    if proc_lower == "cmd.exe" && raw_cmd.contains('^') {
        let de_careted = raw_cmd.replace('^', "");
        if text_has_acl_mod_intent(&de_careted) {
            return true;
        }
    }
    if matches!(
        proc_lower,
        "powershell.exe" | "pwsh.exe" | "powershell_ise.exe"
    ) {
        if raw_cmd.contains('`') {
            let de_ticked = raw_cmd.replace('`', "");
            if text_has_acl_mod_intent(&de_ticked) {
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
                    if text_has_acl_mod_intent(&decoded)
                        || (decoded.contains('`') && text_has_acl_mod_intent(&decoded.replace('`', "")))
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
                while end < len {
                    let ch = bytes[end];
                    if matches!(ch, b'"' | b'\'' | b',' | b';' | b'|' | b'&' | b'>' | b'<' | b'\r' | b'\n') {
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
}
