use std::collections::{HashSet, VecDeque};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;

use windows::Win32::Foundation::{
    COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows::Win32::Graphics::Gdi::{
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, COLOR_BTNFACE, CreateFontW, DEFAULT_CHARSET,
    DEFAULT_PITCH, DeleteObject, FF_DONTCARE, FW_NORMAL, FW_SEMIBOLD, GetSysColorBrush, HFONT,
    HGDIOBJ, InvalidateRect, OUT_DEFAULT_PRECIS, SetBkMode, SetTextColor, TRANSPARENT,
};
use windows::Win32::System::Com::{CLSCTX_ALL, CoTaskMemFree, CoCreateInstance};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows::Win32::UI::Controls::{
    BST_CHECKED, BST_UNCHECKED, CDDS_ITEMPREPAINT, CDDS_PREPAINT, CDRF_DODEFAULT, CDRF_NEWFONT,
    CDRF_NOTIFYITEMDRAW, INITCOMMONCONTROLSEX, ICC_BAR_CLASSES, ICC_LISTVIEW_CLASSES,
    ICC_STANDARD_CLASSES, InitCommonControlsEx, LVCFMT_LEFT, LVCFMT_RIGHT, LVCF_FMT, LVCF_SUBITEM,
    LVCF_TEXT, LVCF_WIDTH, LVCOLUMNW, LVIF_PARAM, LVIF_TEXT, LVIS_STATEIMAGEMASK, LVITEMW,
    LVM_DELETEALLITEMS, LVM_GETITEMCOUNT, LVM_GETITEMSTATE, LVM_GETITEMW, LVM_GETNEXTITEM,
    LVM_INSERTCOLUMNW, LVM_INSERTITEMW, LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMSTATE,
    LVM_SETITEMTEXTW, LVNI_SELECTED, LVN_COLUMNCLICK, LVS_EX_CHECKBOXES, LVS_EX_DOUBLEBUFFER,
    LVS_EX_FULLROWSELECT, LVS_EX_GRIDLINES, LVS_REPORT, LVS_SHOWSELALWAYS, NMHDR, NMITEMACTIVATE,
    NMLISTVIEW, NMLVCUSTOMDRAW, NM_CUSTOMDRAW, NM_DBLCLK, NM_RCLICK, SBARS_SIZEGRIP, SB_SETPARTS,
    SB_SETTEXTW, STATUSCLASSNAMEW, WC_LISTVIEWW,
};
use windows::Win32::UI::HiDpi::{GetDpiForSystem, GetDpiForWindow};
use windows::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows::Win32::UI::Shell::{
    FOS_FORCEFILESYSTEM, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, FileOpenDialog, IFileOpenDialog,
    SIGDN_FILESYSPATH, ShellExecuteW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, BM_GETCHECK, BM_SETCHECK, BS_AUTOCHECKBOX, BS_DEFPUSHBUTTON, BS_PUSHBUTTON,
    CREATESTRUCTW, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, CreatePopupMenu, CreateWindowExW,
    DefWindowProcW, DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, ES_AUTOHSCROLL,
    ES_READONLY, FindWindowW, GWLP_USERDATA, GetClientRect, GetCursorPos, GetMessageW,
    GetSystemMetrics, GetWindowLongPtrW, GetWindowRect, HICON, HWND_TOP, IDC_ARROW, IDCANCEL,
    IDI_APPLICATION, IDNO, IDYES, IMAGE_ICON, IsDialogMessageW, IsIconic, IsWindow,
    IsWindowVisible, KillTimer, LR_DEFAULTCOLOR, LoadCursorW, LoadIconW, LoadImageW, MB_ICONERROR,
    MB_ICONINFORMATION, MB_ICONQUESTION, MB_ICONWARNING, MB_OK, MB_YESNO, MB_YESNOCANCEL,
    MF_SEPARATOR, MF_STRING, MINMAXINFO, MSG, MessageBoxW, MoveWindow, PostMessageW,
    PostQuitMessage, RegisterClassExW, SM_CXICON, SM_CXSCREEN, SM_CYICON, SM_CYSCREEN,
    SWP_NOACTIVATE, SWP_NOZORDER, SW_HIDE, SW_RESTORE, SW_SHOW, SW_SHOWNORMAL, SendMessageW,
    SetForegroundWindow, SetTimer, SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow,
    TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage,
    WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_CTLCOLORSTATIC,
    WM_DESTROY, WM_DPICHANGED, WM_ENDSESSION, WM_GETMINMAXINFO, WM_NOTIFY, WM_QUERYENDSESSION,
    WM_SETFONT, WM_SIZE, WM_TIMER, WNDCLASSEXW, WS_BORDER, WS_CAPTION, WS_CHILD, WS_CLIPCHILDREN,
    WS_MAXIMIZEBOX, WS_MINIMIZEBOX, WS_OVERLAPPEDWINDOW, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
};
use windows::core::{HSTRING, IUnknown, PCWSTR, PWSTR, w};

use crate::config::{
    AppConfig, BlockAction, BlockLogEntry, DetectedItem, FileCategory, GuardEvent, ItemStatus,
    QuarantineRecord, normalize_path_key,
};
use crate::tray::{IDI_APP_ICON_RES, TrayCommand, TrayIcon, WM_APP_TRAY};

pub const APP_TITLE: &str = "Wallpaper Engine 可执行文件探测";
pub const MAIN_WND_CLASS: &str = "WEExecGuard_MainWindow";
const QUARANTINE_WND_CLASS: &str = "WEExecGuard_QuarantineWindow";
const LOG_WND_CLASS: &str = "WEExecGuard_LogWindow";
const DIRMGR_WND_CLASS: &str = "WEExecGuard_DirMgrWindow";

pub const WM_APP_ENGINE_EVENT: u32 = WM_APP + 102;
pub const WM_APP_WAKEUP: u32 = WM_APP + 103;
pub const WM_APP_SCAN_DONE: u32 = WM_APP + 104;

const CF_UNICODETEXT_FMT: u32 = 13;
const SS_CENTERIMAGE_STYLE: u32 = 0x0200;
const SS_ENDELLIPSIS_STYLE: u32 = 0x4000;

// Main window control IDs
const IDC_LBL_PATHS: usize = 1001;
const IDC_EDIT_PATHS: usize = 1002;
const IDC_BTN_ADD_DIR: usize = 1003;
const IDC_BTN_MANAGE_DIRS: usize = 1004;
const IDC_BTN_AUTO_DETECT: usize = 1005;

const IDC_LBL_STATUS: usize = 1010;
const IDC_CHK_REALTIME: usize = 1011;
const IDC_CHK_DIR_INHERIT: usize = 1012;
const IDC_CHK_INCLUDE_DLL: usize = 1013;
const IDC_CHK_AUTOSTART: usize = 1014;
const IDC_BTN_SCAN: usize = 1015;
const IDC_LBL_V11_HEADER: usize = 1016;
const IDC_CHK_DENY_READ: usize = 1017;
const IDC_CHK_HASH_CHASE: usize = 1018;
const IDC_CHK_HOLLOWING: usize = 1019;

const IDC_LIST_ITEMS: usize = 1020;
const IDC_LBL_V11_STATUS: usize = 1021;

const IDC_BTN_RECYCLE: usize = 1030;
const IDC_BTN_DELETE: usize = 1031;
const IDC_BTN_QUARANTINE: usize = 1032;
const IDC_BTN_ALLOW: usize = 1033;
const IDC_BTN_REVOKE: usize = 1034;
const IDC_BTN_QUARANTINE_MGR: usize = 1035;
const IDC_BTN_LOG_VIEW: usize = 1036;
const IDC_STATUS_BAR: usize = 1040;

// ListView context menu command IDs
const IDM_CTX_OPEN_DIR: u32 = 41001;
const IDM_CTX_COPY_PATH: u32 = 41002;
const IDM_CTX_COPY_SHA256: u32 = 41003;
const IDM_CTX_ALLOW: u32 = 41004;
const IDM_CTX_REVOKE: u32 = 41005;
const IDM_CTX_QUARANTINE: u32 = 41006;
const IDM_CTX_RECYCLE: u32 = 41007;
const IDM_CTX_DELETE: u32 = 41008;
const IDM_CTX_SELECT_ALL: u32 = 41009;
const IDM_CTX_UNSELECT_ALL: u32 = 41010;

// Quarantine window controls
const IDC_QUAR_LIST: usize = 2001;
const IDC_QUAR_RESTORE: usize = 2002;
const IDC_QUAR_DELETE: usize = 2003;
const IDC_QUAR_REFRESH: usize = 2004;
const IDC_QUAR_CLOSE: usize = 2005;

// Log window controls
const IDC_LOG_LIST: usize = 3001;
const IDC_LOG_REFRESH: usize = 3002;
const IDC_LOG_CLEAR: usize = 3003;
const IDC_LOG_COPY: usize = 3004;
const IDC_LOG_CLOSE: usize = 3005;

// Directory manager window controls
const IDC_DIR_LIST: usize = 3501;
const IDC_DIR_ADD: usize = 3502;
const IDC_DIR_AUTO: usize = 3503;
const IDC_DIR_REMOVE: usize = 3504;
const IDC_DIR_OPEN: usize = 3505;
const IDC_DIR_CLOSE: usize = 3506;

/// Backend abstraction bridging the Win32 UI to `GuardEngine`.
pub trait GuardUiBackend: Send + Sync + 'static {
    fn snapshot_config(&self) -> AppConfig;
    fn snapshot_items(&self) -> Vec<DetectedItem>;
    fn snapshot_block_logs(&self) -> Vec<BlockLogEntry>;
    fn list_quarantine(&self) -> std::result::Result<Vec<QuarantineRecord>, String>;
    fn is_protection_active(&self) -> bool;
    fn is_etw_active(&self) -> bool;
    fn is_se_debug_enabled(&self) -> bool;
    fn is_backup_privilege_enabled(&self) -> bool;
    fn is_hollowing_guard_active(&self) -> bool;
    fn is_autostart_enabled(&self) -> std::result::Result<bool, String>;

    fn add_watched_dir(&self, dir: &str) -> std::result::Result<bool, String>;
    fn remove_watched_dir(&self, dir: &str) -> std::result::Result<bool, String>;
    fn auto_discover_dirs(&self) -> std::result::Result<Vec<String>, String>;

    fn scan_all(&self) -> std::result::Result<Vec<DetectedItem>, String>;
    fn set_realtime_protection(&self, enabled: bool) -> std::result::Result<(), String>;
    fn set_dir_inherit_acl(&self, enabled: bool) -> std::result::Result<(), String>;
    fn set_include_dlls(&self, include_dlls: bool) -> std::result::Result<(), String>;
    fn set_deny_read_on_executables(&self, enabled: bool) -> std::result::Result<(), String>;
    fn set_hash_chase_enabled(&self, enabled: bool) -> std::result::Result<(), String>;
    fn set_hollowing_guard_enabled(&self, enabled: bool) -> std::result::Result<(), String>;
    fn set_autostart(&self, enabled: bool) -> std::result::Result<(), String>;

    fn recycle_items(&self, paths: &[PathBuf]) -> std::result::Result<usize, String>;
    fn delete_items_permanently(&self, paths: &[PathBuf]) -> std::result::Result<usize, String>;
    fn quarantine_items(&self, paths: &[PathBuf]) -> std::result::Result<usize, String>;
    fn restore_quarantine(&self, ids: &[String]) -> std::result::Result<usize, String>;
    fn delete_quarantine(&self, ids: &[String]) -> std::result::Result<usize, String>;
    fn whitelist_items(&self, paths: &[PathBuf]) -> std::result::Result<usize, String>;
    fn unwhitelist_items(&self, paths: &[PathBuf]) -> std::result::Result<usize, String>;
    fn clear_block_logs(&self) -> std::result::Result<(), String>;

    fn shutdown(&self, restore_dir_acl: bool);
}

/// Thread-safe queue used by background engine threads to deliver events to the Win32 UI thread.
pub struct UiEventBridge {
    target_hwnd: Mutex<isize>,
    queue: Mutex<VecDeque<GuardEvent>>,
}

impl UiEventBridge {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            target_hwnd: Mutex::new(0),
            queue: Mutex::new(VecDeque::new()),
        })
    }

    pub fn bind_hwnd(&self, hwnd: HWND) {
        if let Ok(mut guard) = self.target_hwnd.lock() {
            *guard = hwnd.0 as isize;
        }
    }

    pub fn push_event(&self, event: GuardEvent) {
        if let Ok(mut q) = self.queue.lock() {
            if q.len() >= 512 {
                q.pop_front();
            }
            q.push_back(event);
        }
        let raw = self.target_hwnd.lock().map(|g| *g).unwrap_or(0);
        if raw != 0 {
            let hwnd = HWND(raw as *mut c_void);
            unsafe {
                if IsWindow(Some(hwnd)).as_bool() {
                    let _ = PostMessageW(Some(hwnd), WM_APP_ENGINE_EVENT, WPARAM(0), LPARAM(0));
                }
            }
        }
    }

    pub fn drain_events(&self) -> Vec<GuardEvent> {
        if let Ok(mut q) = self.queue.lock() {
            q.drain(..).collect()
        } else {
            Vec::new()
        }
    }
}

struct MainControls {
    lbl_paths: HWND,
    edit_paths: HWND,
    btn_add_dir: HWND,
    btn_manage_dirs: HWND,
    btn_auto_detect: HWND,
    lbl_status: HWND,
    chk_realtime: HWND,
    chk_dir_inherit: HWND,
    chk_include_dll: HWND,
    chk_autostart: HWND,
    btn_scan: HWND,
    lbl_v11_header: HWND,
    chk_deny_read: HWND,
    chk_hash_chase: HWND,
    chk_hollowing: HWND,
    lbl_v11_status: HWND,
    list_items: HWND,
    btn_recycle: HWND,
    btn_delete: HWND,
    btn_quarantine: HWND,
    btn_allow: HWND,
    btn_revoke: HWND,
    btn_quarantine_mgr: HWND,
    btn_log_view: HWND,
    status_bar: HWND,
}

impl MainControls {
    fn all_hwnds(&self) -> [HWND; 25] {
        [
            self.lbl_paths,
            self.edit_paths,
            self.btn_add_dir,
            self.btn_manage_dirs,
            self.btn_auto_detect,
            self.lbl_status,
            self.chk_realtime,
            self.chk_dir_inherit,
            self.chk_include_dll,
            self.chk_autostart,
            self.btn_scan,
            self.lbl_v11_header,
            self.chk_deny_read,
            self.chk_hash_chase,
            self.chk_hollowing,
            self.lbl_v11_status,
            self.list_items,
            self.btn_recycle,
            self.btn_delete,
            self.btn_quarantine,
            self.btn_allow,
            self.btn_revoke,
            self.btn_quarantine_mgr,
            self.btn_log_view,
            self.status_bar,
        ]
    }
}

struct QuarantineWindowState {
    hwnd: HWND,
    list: HWND,
    btn_restore: HWND,
    btn_delete: HWND,
    btn_refresh: HWND,
    btn_close: HWND,
    dpi: u32,
    font: HFONT,
    records: Vec<QuarantineRecord>,
    main_state: *mut MainWindowState,
}

struct LogWindowState {
    hwnd: HWND,
    list: HWND,
    btn_refresh: HWND,
    btn_clear: HWND,
    btn_copy: HWND,
    btn_close: HWND,
    dpi: u32,
    font: HFONT,
    entries: Vec<BlockLogEntry>,
    main_state: *mut MainWindowState,
}

struct DirMgrWindowState {
    hwnd: HWND,
    list: HWND,
    btn_add: HWND,
    btn_auto: HWND,
    btn_remove: HWND,
    btn_open: HWND,
    btn_close: HWND,
    dpi: u32,
    font: HFONT,
    dirs: Vec<String>,
    main_state: *mut MainWindowState,
}

type ScanResultSlot = Arc<Mutex<Option<std::result::Result<Vec<DetectedItem>, String>>>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum V11StatusTone {
    Healthy,
    Standby,
    Degraded,
}

struct MainWindowState {
    hwnd: HWND,
    hinstance: HINSTANCE,
    dpi: u32,
    font_regular: HFONT,
    font_bold: HFONT,
    large_icon: HICON,
    owns_large_icon: bool,
    controls: Option<MainControls>,
    tray: Option<TrayIcon>,
    backend: Arc<dyn GuardUiBackend>,
    event_bridge: Arc<UiEventBridge>,
    all_items: Vec<DetectedItem>,
    displayed_indices: Vec<usize>,
    log_count: usize,
    sort_col: usize,
    sort_asc: bool,
    scanning: bool,
    realtime_active: bool,
    v11_status_tone: V11StatusTone,
    autostart_enabled: bool,
    quarantine_hwnd: Option<HWND>,
    log_hwnd: Option<HWND>,
    dirmgr_hwnd: Option<HWND>,
    scan_result_slot: ScanResultSlot,
}

impl MainWindowState {
    fn destroy_fonts(&mut self) {
        if !self.font_regular.is_invalid() {
            let _ = unsafe { DeleteObject(HGDIOBJ(self.font_regular.0)) };
            self.font_regular = HFONT::default();
        }
        if !self.font_bold.is_invalid() {
            let _ = unsafe { DeleteObject(HGDIOBJ(self.font_bold.0)) };
            self.font_bold = HFONT::default();
        }
    }

    fn recreate_fonts(&mut self) {
        self.destroy_fonts();
        self.font_regular = create_ui_font(self.dpi, 9, false);
        self.font_bold = create_ui_font(self.dpi, 9, true);
        if let Some(ref ctrls) = self.controls {
            for h in ctrls.all_hwnds() {
                let font = if h == ctrls.lbl_status
                    || h == ctrls.btn_scan
                    || h == ctrls.lbl_v11_header
                {
                    self.font_bold
                } else {
                    self.font_regular
                };
                unsafe {
                    SendMessageW(
                        h,
                        WM_SETFONT,
                        Some(WPARAM(font.0 as usize)),
                        Some(LPARAM(1)),
                    );
                }
            }
        }
    }
}

/// Initializes Common Controls v6 and launches the native Win32 window + tray message loop.
pub fn run_gui(
    backend: Arc<dyn GuardUiBackend>,
    event_bridge: Arc<UiEventBridge>,
    start_minimized: bool,
) -> std::result::Result<(), String> {
    run_gui_with_options(backend, event_bridge, start_minimized, None)
}

/// Same as `run_gui`, with an optional `auto_close_ms` timer for automated smoke tests / previews.
pub fn run_gui_with_options(
    backend: Arc<dyn GuardUiBackend>,
    event_bridge: Arc<UiEventBridge>,
    start_minimized: bool,
    auto_close_ms: Option<u32>,
) -> std::result::Result<(), String> {
    unsafe {
        let icc = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES | ICC_STANDARD_CLASSES,
        };
        if !InitCommonControlsEx(&icc).as_bool() {
            return Err("InitCommonControlsEx 初始化失败".to_string());
        }

        let hmodule =
            GetModuleHandleW(None).map_err(|e| format!("GetModuleHandleW 失败: {}", e))?;
        let hinstance = HINSTANCE(hmodule.0);

        register_window_classes(hinstance)?;

        let system_dpi = GetDpiForSystem().max(96);
        let init_w = scale_dpi(1180, system_dpi);
        let init_h = scale_dpi(740, system_dpi);
        let screen_w = GetSystemMetrics(SM_CXSCREEN).max(init_w);
        let screen_h = GetSystemMetrics(SM_CYSCREEN).max(init_h);
        let pos_x = ((screen_w - init_w) / 2).max(0);
        let pos_y = ((screen_h - init_h) / 2).max(0);

        let (large_icon, owns_large_icon) = load_app_icon_large(hinstance);

        let state = Box::new(MainWindowState {
            hwnd: HWND::default(),
            hinstance,
            dpi: system_dpi,
            font_regular: HFONT::default(),
            font_bold: HFONT::default(),
            large_icon,
            owns_large_icon,
            controls: None,
            tray: None,
            backend,
            event_bridge: Arc::clone(&event_bridge),
            all_items: Vec::new(),
            displayed_indices: Vec::new(),
            log_count: 0,
            sort_col: 0,
            sort_asc: true,
            scanning: false,
            realtime_active: false,
            v11_status_tone: V11StatusTone::Standby,
            autostart_enabled: false,
            quarantine_hwnd: None,
            log_hwnd: None,
            dirmgr_hwnd: None,
            scan_result_slot: Arc::new(Mutex::new(None)),
        });
        let raw_state = Box::into_raw(state);

        let class_name = HSTRING::from(MAIN_WND_CLASS);
        let window_title = HSTRING::from(APP_TITLE);

        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            &class_name,
            &window_title,
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            pos_x,
            pos_y,
            init_w,
            init_h,
            None,
            None,
            Some(hinstance),
            Some(raw_state as *const c_void),
        )
        .map_err(|e| {
            let _ = Box::from_raw(raw_state);
            format!("CreateWindowExW 创建主窗口失败: {}", e)
        })?;

        event_bridge.bind_hwnd(hwnd);

        // Initial synchronization from backend state & optional background scan.
        {
            let st = &mut *raw_state;
            sync_from_backend(st);
            if st.all_items.is_empty() && !st.backend.snapshot_config().watched_dirs.is_empty() {
                start_async_scan(st);
            }
        }

        if let Some(ms) = auto_close_ms {
            let _ = SetTimer(Some(hwnd), 1, ms.max(50), None);
        }

        if start_minimized {
            let _ = ShowWindow(hwnd, SW_HIDE);
        } else {
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = SetForegroundWindow(hwnd);
        }

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            // Support keyboard tab navigation in sub-windows and main window.
            let mut handled = false;
            if IsWindow(Some(hwnd)).as_bool() {
                let st = &*raw_state;
                for sub in [st.quarantine_hwnd, st.log_hwnd, st.dirmgr_hwnd]
                    .into_iter()
                    .flatten()
                {
                    if IsWindow(Some(sub)).as_bool() && IsDialogMessageW(sub, &msg).as_bool() {
                        handled = true;
                        break;
                    }
                }
                if !handled && IsDialogMessageW(hwnd, &msg).as_bool() {
                    handled = true;
                }
            }
            if !handled {
                let _ = TranslateMessage(&msg);
                let _ = DispatchMessageW(&msg);
            }
        }

        Ok(())
    }
}

/// Brings an already-running instance's main window to the foreground if present.
pub fn wakeup_existing_instance() -> bool {
    unsafe {
        let class_name = HSTRING::from(MAIN_WND_CLASS);
        if let Ok(hwnd) = FindWindowW(&class_name, PCWSTR::null())
            && !hwnd.is_invalid()
        {
            let _ = PostMessageW(Some(hwnd), WM_APP_WAKEUP, WPARAM(0), LPARAM(0));
            return true;
        }
        false
    }
}

unsafe fn register_window_classes(hinstance: HINSTANCE) -> std::result::Result<(), String> {
    let cursor = unsafe { LoadCursorW(None, IDC_ARROW).unwrap_or_default() };
    let (large_icon, _) = load_app_icon_large(hinstance);
    let (small_icon, _) = crate::tray::load_tray_icon(hinstance);
    let bg = unsafe { GetSysColorBrush(COLOR_BTNFACE) };

    let main_cls = HSTRING::from(MAIN_WND_CLASS);
    let wc_main = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(main_wnd_proc),
        hInstance: hinstance,
        hIcon: large_icon,
        hIconSm: small_icon,
        hCursor: cursor,
        hbrBackground: bg,
        lpszClassName: PCWSTR(main_cls.as_ptr()),
        ..Default::default()
    };
    if unsafe { RegisterClassExW(&wc_main) } == 0 {
        return Err("RegisterClassExW 主窗口类注册失败".to_string());
    }

    for (cls_name, proc_fn) in [
        (QUARANTINE_WND_CLASS, quarantine_wnd_proc as unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT),
        (LOG_WND_CLASS, log_wnd_proc as unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT),
        (DIRMGR_WND_CLASS, dirmgr_wnd_proc as unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT),
    ] {
        let cls = HSTRING::from(cls_name);
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(proc_fn),
            hInstance: hinstance,
            hIcon: large_icon,
            hIconSm: small_icon,
            hCursor: cursor,
            hbrBackground: bg,
            lpszClassName: PCWSTR(cls.as_ptr()),
            ..Default::default()
        };
        if unsafe { RegisterClassExW(&wc) } == 0 {
            return Err(format!("RegisterClassExW {} 注册失败", cls_name));
        }
    }
    Ok(())
}

unsafe extern "system" fn main_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_CREATE {
        let cs = unsafe { &*(lparam.0 as *const CREATESTRUCTW) };
        let state_ptr = cs.lpCreateParams as *mut MainWindowState;
        unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize) };
        if !state_ptr.is_null() {
            let st = unsafe { &mut *state_ptr };
            st.hwnd = hwnd;
            let win_dpi = unsafe { GetDpiForWindow(hwnd) };
            if win_dpi >= 96 {
                st.dpi = win_dpi;
            }
            if let Err(err) = unsafe { create_main_controls(st) } {
                show_error_box(hwnd, "界面初始化失败", &err);
            }
            if let Ok(tray) = TrayIcon::new(hwnd, st.hinstance) {
                st.tray = Some(tray);
            }
            unsafe { layout_main_controls(st) };
        }
        return LRESULT(0);
    }

    let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if raw == 0 {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let st = unsafe { &mut *(raw as *mut MainWindowState) };

    if let Some(ref mut tray) = st.tray
        && msg == tray.taskbar_created_msg()
        && msg != 0
    {
        tray.handle_taskbar_created();
        tray.update_tooltip(
            st.realtime_active,
            st.backend.snapshot_config().watched_dirs.len(),
            st.displayed_indices.len(),
        );
        return LRESULT(0);
    }

    match msg {
        WM_SIZE => {
            unsafe { layout_main_controls(st) };
            LRESULT(0)
        }
        WM_GETMINMAXINFO => {
            let mmi = unsafe { &mut *(lparam.0 as *mut MINMAXINFO) };
            mmi.ptMinTrackSize.x = scale_dpi(880, st.dpi);
            mmi.ptMinTrackSize.y = scale_dpi(570, st.dpi);
            LRESULT(0)
        }
        WM_DPICHANGED => {
            let new_dpi = hiword(wparam.0) as u32;
            if new_dpi >= 96 {
                st.dpi = new_dpi;
                st.recreate_fonts();
                let suggested = unsafe { &*(lparam.0 as *const RECT) };
                unsafe {
                    let _ = SetWindowPos(
                        hwnd,
                        Some(HWND_TOP),
                        suggested.left,
                        suggested.top,
                        suggested.right - suggested.left,
                        suggested.bottom - suggested.top,
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                    layout_main_controls(st);
                }
            }
            LRESULT(0)
        }
        WM_CTLCOLORSTATIC => {
            if let Some(ref ctrls) = st.controls {
                let target = HWND(lparam.0 as *mut c_void);
                let hdc = windows::Win32::Graphics::Gdi::HDC(wparam.0 as *mut c_void);
                unsafe {
                    SetBkMode(hdc, TRANSPARENT);
                    if target == ctrls.lbl_status {
                        let color = if st.realtime_active {
                            COLORREF(0x001D_7A1D) // Dark green (BGR)
                        } else {
                            COLORREF(0x001B_4EC8) // Deep amber/red (BGR)
                        };
                        SetTextColor(hdc, color);
                    } else if target == ctrls.lbl_v11_status {
                        let color = match st.v11_status_tone {
                            V11StatusTone::Healthy => COLORREF(0x001D_7A1D),
                            V11StatusTone::Standby => COLORREF(0x006E_4A15),
                            V11StatusTone::Degraded => COLORREF(0x001B_4EC8),
                        };
                        SetTextColor(hdc, color);
                    } else if target == ctrls.lbl_v11_header {
                        SetTextColor(hdc, COLORREF(0x007A_4816));
                    }
                    let brush = GetSysColorBrush(COLOR_BTNFACE);
                    return LRESULT(brush.0 as isize);
                }
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_COMMAND => {
            if hiword(wparam.0) <= 1 {
                let id = loword(wparam.0) as usize;
                handle_main_command(st, id);
            }
            LRESULT(0)
        }
        WM_NOTIFY => handle_main_notify(st, lparam),
        WM_APP_TRAY => {
            let event = (lparam.0 as u32) & 0xFFFF;
            match event {
                x if x == windows::Win32::UI::WindowsAndMessaging::WM_LBUTTONDBLCLK => {
                    restore_and_focus_main_window(hwnd);
                }
                x if x == windows::Win32::UI::WindowsAndMessaging::WM_RBUTTONUP
                    || x == windows::Win32::UI::WindowsAndMessaging::WM_CONTEXTMENU =>
                {
                    if let Some(ref tray) = st.tray {
                        match tray.show_context_menu(st.realtime_active, st.autostart_enabled) {
                            TrayCommand::OpenWindow => restore_and_focus_main_window(hwnd),
                            TrayCommand::ScanNow => start_async_scan(st),
                            TrayCommand::ToggleGuard => toggle_realtime_protection(st, !st.realtime_active),
                            TrayCommand::ToggleAutostart => toggle_autostart(st, !st.autostart_enabled),
                            TrayCommand::ExitApp => request_app_exit(st),
                            TrayCommand::None => {}
                        }
                    }
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_APP_WAKEUP => {
            restore_and_focus_main_window(hwnd);
            LRESULT(0)
        }
        WM_APP_SCAN_DONE => {
            st.scanning = false;
            if let Some(ref ctrls) = st.controls {
                unsafe {
                    let _ = EnableWindow(ctrls.btn_scan, true);
                    set_window_text(ctrls.btn_scan, "立即扫描");
                }
            }
            let result = st
                .scan_result_slot
                .lock()
                .ok()
                .and_then(|mut slot| slot.take());
            match result {
                Some(Ok(_)) => {
                    sync_from_backend(st);
                }
                Some(Err(err)) => {
                    show_error_box(hwnd, "全量扫描失败", &err);
                }
                None => {
                    sync_from_backend(st);
                }
            }
            LRESULT(0)
        }
        WM_APP_ENGINE_EVENT => {
            handle_engine_events(st);
            LRESULT(0)
        }
        WM_TIMER => {
            if wparam.0 == 1 {
                unsafe {
                    let _ = KillTimer(Some(hwnd), 1);
                }
                st.backend.shutdown(false);
                if let Some(ref mut tray) = st.tray {
                    tray.remove();
                }
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            // Close button hides to tray rather than terminating protection.
            unsafe {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
            LRESULT(0)
        }
        WM_QUERYENDSESSION => LRESULT(1),
        WM_ENDSESSION => {
            if wparam.0 != 0 {
                st.backend.shutdown(false);
                if let Some(ref mut tray) = st.tray {
                    tray.remove();
                }
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            close_subwindows(st);
            if let Some(ref mut tray) = st.tray {
                tray.remove();
            }
            st.tray = None;
            st.destroy_fonts();
            if st.owns_large_icon && !st.large_icon.is_invalid() {
                let _ = unsafe { DestroyIcon(st.large_icon) };
                st.large_icon = HICON::default();
            }
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let _ = Box::from_raw(st as *mut MainWindowState);
                PostQuitMessage(0);
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

unsafe fn create_main_controls(st: &mut MainWindowState) -> std::result::Result<(), String> {
    let hwnd = st.hwnd;
    let hi = st.hinstance;
    st.font_regular = create_ui_font(st.dpi, 9, false);
    st.font_bold = create_ui_font(st.dpi, 9, true);

    let lbl_paths = create_child(
        hwnd,
        hi,
        "STATIC",
        "监控目录:",
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | SS_CENTERIMAGE_STYLE),
        WINDOW_EX_STYLE(0),
        IDC_LBL_PATHS,
    )?;
    let edit_paths = create_child(
        hwnd,
        hi,
        "EDIT",
        "",
        WINDOW_STYLE(
            WS_CHILD.0
                | WS_VISIBLE.0
                | WS_BORDER.0
                | WS_TABSTOP.0
                | ES_READONLY as u32
                | ES_AUTOHSCROLL as u32,
        ),
        WINDOW_EX_STYLE(0),
        IDC_EDIT_PATHS,
    )?;
    let btn_add_dir = create_child(
        hwnd,
        hi,
        "BUTTON",
        "添加目录",
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
        WINDOW_EX_STYLE(0),
        IDC_BTN_ADD_DIR,
    )?;
    let btn_manage_dirs = create_child(
        hwnd,
        hi,
        "BUTTON",
        "管理目录",
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
        WINDOW_EX_STYLE(0),
        IDC_BTN_MANAGE_DIRS,
    )?;
    let btn_auto_detect = create_child(
        hwnd,
        hi,
        "BUTTON",
        "自动探测",
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
        WINDOW_EX_STYLE(0),
        IDC_BTN_AUTO_DETECT,
    )?;

    let lbl_status = create_child(
        hwnd,
        hi,
        "STATIC",
        "● 实时防护: 初始化中...",
        WINDOW_STYLE(
            WS_CHILD.0 | WS_VISIBLE.0 | SS_CENTERIMAGE_STYLE | SS_ENDELLIPSIS_STYLE,
        ),
        WINDOW_EX_STYLE(0),
        IDC_LBL_STATUS,
    )?;
    let chk_realtime = create_child(
        hwnd,
        hi,
        "BUTTON",
        "实时防护",
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32),
        WINDOW_EX_STYLE(0),
        IDC_CHK_REALTIME,
    )?;
    let chk_dir_inherit = create_child(
        hwnd,
        hi,
        "BUTTON",
        "目录继承拦截",
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32),
        WINDOW_EX_STYLE(0),
        IDC_CHK_DIR_INHERIT,
    )?;
    let chk_include_dll = create_child(
        hwnd,
        hi,
        "BUTTON",
        "包含 DLL",
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32),
        WINDOW_EX_STYLE(0),
        IDC_CHK_INCLUDE_DLL,
    )?;
    let chk_autostart = create_child(
        hwnd,
        hi,
        "BUTTON",
        "开机自启(计划任务)",
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32),
        WINDOW_EX_STYLE(0),
        IDC_CHK_AUTOSTART,
    )?;
    let btn_scan = create_child(
        hwnd,
        hi,
        "BUTTON",
        "立即扫描",
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_DEFPUSHBUTTON as u32),
        WINDOW_EX_STYLE(0),
        IDC_BTN_SCAN,
    )?;

    let lbl_v11_header = create_child(
        hwnd,
        hi,
        "STATIC",
        &format!("v{} 加固:", env!("CARGO_PKG_VERSION")),
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | SS_CENTERIMAGE_STYLE),
        WINDOW_EX_STYLE(0),
        IDC_LBL_V11_HEADER,
    )?;
    let chk_deny_read = create_child(
        hwnd,
        hi,
        "BUTTON",
        "锁读防外拷",
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32),
        WINDOW_EX_STYLE(0),
        IDC_CHK_DENY_READ,
    )?;
    let chk_hash_chase = create_child(
        hwnd,
        hi,
        "BUTTON",
        "脱管指纹追杀",
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32),
        WINDOW_EX_STYLE(0),
        IDC_CHK_HASH_CHASE,
    )?;
    let chk_hollowing = create_child(
        hwnd,
        hi,
        "BUTTON",
        "内存注入防护",
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32),
        WINDOW_EX_STYLE(0),
        IDC_CHK_HOLLOWING,
    )?;
    let lbl_v11_status = create_child(
        hwnd,
        hi,
        "STATIC",
        &format!("WE-Guard v{} | 初始化中...", env!("CARGO_PKG_VERSION")),
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | SS_CENTERIMAGE_STYLE | SS_ENDELLIPSIS_STYLE),
        WINDOW_EX_STYLE(0),
        IDC_LBL_V11_STATUS,
    )?;

    let list_items = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            WC_LISTVIEWW,
            PCWSTR::null(),
            WINDOW_STYLE(
                WS_CHILD.0
                    | WS_VISIBLE.0
                    | WS_BORDER.0
                    | WS_TABSTOP.0
                    | LVS_REPORT
                    | LVS_SHOWSELALWAYS,
            ),
            0,
            0,
            100,
            100,
            Some(hwnd),
            Some(HMENU_FROM_ID(IDC_LIST_ITEMS)),
            Some(hi),
            None,
        )
        .map_err(|e| format!("创建 SysListView32 失败: {}", e))?
    };

    unsafe {
        let ex_style =
            LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER;
        SendMessageW(
            list_items,
            LVM_SETEXTENDEDLISTVIEWSTYLE,
            Some(WPARAM(ex_style as usize)),
            Some(LPARAM(ex_style as isize)),
        );
    }

    let col_specs = [
        ("状态", scale_dpi(80, st.dpi), false),
        ("壁纸名称(ID)", scale_dpi(175, st.dpi), false),
        ("文件名", scale_dpi(135, st.dpi), false),
        ("类型", scale_dpi(100, st.dpi), false),
        ("数字签名", scale_dpi(115, st.dpi), false),
        ("大小", scale_dpi(75, st.dpi), true),
        ("修改时间", scale_dpi(135, st.dpi), false),
        ("完整路径", scale_dpi(325, st.dpi), false),
    ];
    for (idx, (title, width, right_align)) in col_specs.iter().enumerate() {
        lv_add_column(list_items, idx as i32, title, *width, *right_align);
    }

    let btn_recycle = create_child(
        hwnd,
        hi,
        "BUTTON",
        "移至回收站",
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
        WINDOW_EX_STYLE(0),
        IDC_BTN_RECYCLE,
    )?;
    let btn_delete = create_child(
        hwnd,
        hi,
        "BUTTON",
        "彻底删除",
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
        WINDOW_EX_STYLE(0),
        IDC_BTN_DELETE,
    )?;
    let btn_quarantine = create_child(
        hwnd,
        hi,
        "BUTTON",
        "隔离选中",
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
        WINDOW_EX_STYLE(0),
        IDC_BTN_QUARANTINE,
    )?;
    let btn_allow = create_child(
        hwnd,
        hi,
        "BUTTON",
        "放行/信任",
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
        WINDOW_EX_STYLE(0),
        IDC_BTN_ALLOW,
    )?;
    let btn_revoke = create_child(
        hwnd,
        hi,
        "BUTTON",
        "撤销放行",
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
        WINDOW_EX_STYLE(0),
        IDC_BTN_REVOKE,
    )?;
    let btn_quarantine_mgr = create_child(
        hwnd,
        hi,
        "BUTTON",
        "隔离区管理",
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
        WINDOW_EX_STYLE(0),
        IDC_BTN_QUARANTINE_MGR,
    )?;
    let btn_log_view = create_child(
        hwnd,
        hi,
        "BUTTON",
        "拦截日志",
        WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
        WINDOW_EX_STYLE(0),
        IDC_BTN_LOG_VIEW,
    )?;

    let status_bar = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            STATUSCLASSNAMEW,
            PCWSTR::null(),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | SBARS_SIZEGRIP),
            0,
            0,
            0,
            0,
            Some(hwnd),
            Some(HMENU_FROM_ID(IDC_STATUS_BAR)),
            Some(hi),
            None,
        )
        .map_err(|e| format!("创建状态栏失败: {}", e))?
    };

    let ctrls = MainControls {
        lbl_paths,
        edit_paths,
        btn_add_dir,
        btn_manage_dirs,
        btn_auto_detect,
        lbl_status,
        chk_realtime,
        chk_dir_inherit,
        chk_include_dll,
        chk_autostart,
        btn_scan,
        lbl_v11_header,
        chk_deny_read,
        chk_hash_chase,
        chk_hollowing,
        lbl_v11_status,
        list_items,
        btn_recycle,
        btn_delete,
        btn_quarantine,
        btn_allow,
        btn_revoke,
        btn_quarantine_mgr,
        btn_log_view,
        status_bar,
    };

    for h in ctrls.all_hwnds() {
        let font = if h == ctrls.lbl_status
            || h == ctrls.btn_scan
            || h == ctrls.lbl_v11_header
        {
            st.font_bold
        } else {
            st.font_regular
        };
        unsafe {
            SendMessageW(h, WM_SETFONT, Some(WPARAM(font.0 as usize)), Some(LPARAM(1)));
        }
    }

    st.controls = Some(ctrls);
    Ok(())
}

unsafe fn layout_main_controls(st: &MainWindowState) {
    let Some(ref ctrls) = st.controls else {
        return;
    };
    let mut rc = RECT::default();
    if unsafe { GetClientRect(st.hwnd, &mut rc) }.is_err() {
        return;
    }
    let w = (rc.right - rc.left).max(320);
    let h = (rc.bottom - rc.top).max(240);
    let dpi = st.dpi;

    unsafe {
        SendMessageW(ctrls.status_bar, WM_SIZE, Some(WPARAM(0)), Some(LPARAM(0)));
    }
    let mut sb_rc = RECT::default();
    let sb_h = if unsafe { GetWindowRect(ctrls.status_bar, &mut sb_rc) }.is_ok() {
        (sb_rc.bottom - sb_rc.top).max(scale_dpi(22, dpi))
    } else {
        scale_dpi(24, dpi)
    };

    let m = scale_dpi(10, dpi);
    let g = scale_dpi(6, dpi);
    let row1_h = scale_dpi(26, dpi);
    let row2_h = scale_dpi(28, dpi);
    let row3_h = scale_dpi(24, dpi);
    let btn_bot_h = scale_dpi(30, dpi);

    // Row 1: Monitored dirs label + edit + 3 buttons
    let lbl_w = scale_dpi(66, dpi);
    let btn_dir_w = scale_dpi(86, dpi);
    let btn_auto_x = w - m - btn_dir_w;
    let btn_mgr_x = btn_auto_x - g - btn_dir_w;
    let btn_add_x = btn_mgr_x - g - btn_dir_w;
    let edit_x = m + lbl_w + g;
    let edit_w = (btn_add_x - g - edit_x).max(scale_dpi(140, dpi));

    move_ctrl(ctrls.lbl_paths, m, m, lbl_w, row1_h);
    move_ctrl(ctrls.edit_paths, edit_x, m + scale_dpi(1, dpi), edit_w, row1_h - scale_dpi(2, dpi));
    move_ctrl(ctrls.btn_add_dir, btn_add_x, m, btn_dir_w, row1_h);
    move_ctrl(ctrls.btn_manage_dirs, btn_mgr_x, m, btn_dir_w, row1_h);
    move_ctrl(ctrls.btn_auto_detect, btn_auto_x, m, btn_dir_w, row1_h);

    // Row 2: Status label + checkboxes + Scan button
    let y2 = m + row1_h + g;
    let scan_w = scale_dpi(96, dpi);
    let scan_x = w - m - scan_w;

    let chk_rt_w = scale_dpi(82, dpi);
    let chk_inh_w = scale_dpi(110, dpi);
    let chk_dll_w = scale_dpi(82, dpi);
    let chk_auto_w = scale_dpi(148, dpi);
    let total_chks = chk_rt_w + chk_inh_w + chk_dll_w + chk_auto_w + g * 4;
    let status_w = (scan_x - m - total_chks - g).max(scale_dpi(160, dpi));

    move_ctrl(ctrls.lbl_status, m, y2, status_w, row2_h);
    let mut cx = m + status_w + g;
    move_ctrl(ctrls.chk_realtime, cx, y2 + scale_dpi(2, dpi), chk_rt_w, row2_h - scale_dpi(4, dpi));
    cx += chk_rt_w + g;
    move_ctrl(ctrls.chk_dir_inherit, cx, y2 + scale_dpi(2, dpi), chk_inh_w, row2_h - scale_dpi(4, dpi));
    cx += chk_inh_w + g;
    move_ctrl(ctrls.chk_include_dll, cx, y2 + scale_dpi(2, dpi), chk_dll_w, row2_h - scale_dpi(4, dpi));
    cx += chk_dll_w + g;
    move_ctrl(ctrls.chk_autostart, cx, y2 + scale_dpi(2, dpi), chk_auto_w, row2_h - scale_dpi(4, dpi));
    move_ctrl(ctrls.btn_scan, scan_x, y2, scan_w, row2_h);

    // Row 3: v1.1.0 hardening toggles + runtime guard/privilege indicator
    let y3 = y2 + row2_h + g;
    let lbl_v11_w = scale_dpi(78, dpi);
    let chk_read_w = scale_dpi(96, dpi);
    let chk_chase_w = scale_dpi(112, dpi);
    let chk_hol_w = scale_dpi(112, dpi);
    let mut vx = m;
    move_ctrl(ctrls.lbl_v11_header, vx, y3, lbl_v11_w, row3_h);
    vx += lbl_v11_w + g;
    move_ctrl(
        ctrls.chk_deny_read,
        vx,
        y3 + scale_dpi(1, dpi),
        chk_read_w,
        row3_h - scale_dpi(2, dpi),
    );
    vx += chk_read_w + g;
    move_ctrl(
        ctrls.chk_hash_chase,
        vx,
        y3 + scale_dpi(1, dpi),
        chk_chase_w,
        row3_h - scale_dpi(2, dpi),
    );
    vx += chk_chase_w + g;
    move_ctrl(
        ctrls.chk_hollowing,
        vx,
        y3 + scale_dpi(1, dpi),
        chk_hol_w,
        row3_h - scale_dpi(2, dpi),
    );
    vx += chk_hol_w + scale_dpi(12, dpi);
    let v11_stat_w = (w - m - vx).max(scale_dpi(140, dpi));
    move_ctrl(ctrls.lbl_v11_status, vx, y3, v11_stat_w, row3_h);

    // Bottom action row
    let bot_y = (h - sb_h - m - btn_bot_h).max(y3 + row3_h + g + scale_dpi(120, dpi));
    let bw_recycle = scale_dpi(94, dpi);
    let bw_delete = scale_dpi(84, dpi);
    let bw_quar = scale_dpi(84, dpi);
    let bw_allow = scale_dpi(88, dpi);
    let bw_revoke = scale_dpi(84, dpi);
    let bw_qmgr = scale_dpi(94, dpi);
    let bw_log = scale_dpi(84, dpi);

    let mut bx = m;
    move_ctrl(ctrls.btn_recycle, bx, bot_y, bw_recycle, btn_bot_h);
    bx += bw_recycle + g;
    move_ctrl(ctrls.btn_delete, bx, bot_y, bw_delete, btn_bot_h);
    bx += bw_delete + g;
    move_ctrl(ctrls.btn_quarantine, bx, bot_y, bw_quar, btn_bot_h);
    bx += bw_quar + g;
    move_ctrl(ctrls.btn_allow, bx, bot_y, bw_allow, btn_bot_h);
    bx += bw_allow + g;
    move_ctrl(ctrls.btn_revoke, bx, bot_y, bw_revoke, btn_bot_h);

    let log_x = w - m - bw_log;
    let qmgr_x = log_x - g - bw_qmgr;
    move_ctrl(ctrls.btn_quarantine_mgr, qmgr_x, bot_y, bw_qmgr, btn_bot_h);
    move_ctrl(ctrls.btn_log_view, log_x, bot_y, bw_log, btn_bot_h);

    // Center ListView
    let lv_y = y3 + row3_h + g;
    let lv_h = (bot_y - g - lv_y).max(scale_dpi(100, dpi));
    move_ctrl(ctrls.list_items, m, lv_y, w - m * 2, lv_h);

    // Status bar parts
    let parts: [i32; 4] = [
        (w as f32 * 0.14) as i32,
        (w as f32 * 0.39) as i32,
        (w as f32 * 0.54) as i32,
        -1,
    ];
    unsafe {
        SendMessageW(
            ctrls.status_bar,
            SB_SETPARTS,
            Some(WPARAM(parts.len())),
            Some(LPARAM(parts.as_ptr() as isize)),
        );
    }
}

fn handle_main_command(st: &mut MainWindowState, id: usize) {
    match id {
        IDC_BTN_ADD_DIR => {
            if let Some(folder) = pick_folder_dialog(st.hwnd, "选择要监控的壁纸或创意工坊目录") {
                let dir_str = folder.to_string_lossy().into_owned();
                match st.backend.add_watched_dir(&dir_str) {
                    Ok(added) => {
                        if added {
                            start_async_scan(st);
                        } else {
                            sync_from_backend(st);
                        }
                        refresh_dirmgr_if_open(st);
                    }
                    Err(e) => show_error_box(st.hwnd, "添加监控目录失败", &e),
                }
            }
        }
        IDC_BTN_MANAGE_DIRS => open_dirmgr_window(st),
        IDC_BTN_AUTO_DETECT => {
            match st.backend.auto_discover_dirs() {
                Ok(found) => {
                    sync_from_backend(st);
                    refresh_dirmgr_if_open(st);
                    if found.is_empty() {
                        show_info_box(
                            st.hwnd,
                            "自动探测完成",
                            "未检测到新的 Wallpaper Engine 创意工坊目录 (431960)。\n您可以通过「添加目录」手动指定监控文件夹。",
                        );
                    } else {
                        start_async_scan(st);
                    }
                }
                Err(e) => show_error_box(st.hwnd, "自动探测失败", &e),
            }
        }
        IDC_CHK_REALTIME => {
            if let Some(ref ctrls) = st.controls {
                let checked = is_checkbox_checked(ctrls.chk_realtime);
                toggle_realtime_protection(st, checked);
            }
        }
        IDC_CHK_DIR_INHERIT => {
            if let Some(ref ctrls) = st.controls {
                let checked = is_checkbox_checked(ctrls.chk_dir_inherit);
                toggle_backend_setting(st, "切换目录继承拦截失败", |b| {
                    b.set_dir_inherit_acl(checked)
                });
            }
        }
        IDC_CHK_INCLUDE_DLL => {
            if let Some(ref ctrls) = st.controls {
                let checked = is_checkbox_checked(ctrls.chk_include_dll);
                toggle_backend_setting(st, "切换 DLL 过滤失败", |b| b.set_include_dlls(checked));
            }
        }
        IDC_CHK_DENY_READ => {
            if let Some(ref ctrls) = st.controls {
                let checked = is_checkbox_checked(ctrls.chk_deny_read);
                toggle_backend_setting(st, "切换锁读防外拷失败", |b| {
                    b.set_deny_read_on_executables(checked)
                });
            }
        }
        IDC_CHK_HASH_CHASE => {
            if let Some(ref ctrls) = st.controls {
                let checked = is_checkbox_checked(ctrls.chk_hash_chase);
                toggle_backend_setting(st, "切换脱管指纹追杀失败", |b| {
                    b.set_hash_chase_enabled(checked)
                });
            }
        }
        IDC_CHK_HOLLOWING => {
            if let Some(ref ctrls) = st.controls {
                let checked = is_checkbox_checked(ctrls.chk_hollowing);
                toggle_backend_setting(st, "切换内存注入防护失败", |b| {
                    b.set_hollowing_guard_enabled(checked)
                });
            }
        }
        IDC_CHK_AUTOSTART => {
            if let Some(ref ctrls) = st.controls {
                let checked = is_checkbox_checked(ctrls.chk_autostart);
                toggle_autostart(st, checked);
            }
        }
        IDC_BTN_SCAN => start_async_scan(st),
        IDC_BTN_RECYCLE => perform_item_action(st, ItemAction::Recycle),
        IDC_BTN_DELETE => perform_item_action(st, ItemAction::DeletePermanent),
        IDC_BTN_QUARANTINE => perform_item_action(st, ItemAction::Quarantine),
        IDC_BTN_ALLOW => perform_item_action(st, ItemAction::Allow),
        IDC_BTN_REVOKE => perform_item_action(st, ItemAction::Revoke),
        IDC_BTN_QUARANTINE_MGR => open_quarantine_window(st),
        IDC_BTN_LOG_VIEW => open_log_window(st),
        _ => {}
    }
}

#[derive(Clone, Copy)]
enum ItemAction {
    Recycle,
    DeletePermanent,
    Quarantine,
    Allow,
    Revoke,
}

fn selected_item_paths(st: &MainWindowState) -> Vec<PathBuf> {
    let Some(ref ctrls) = st.controls else {
        return Vec::new();
    };
    let item_indices = lv_checked_or_selected_lparams(ctrls.list_items);
    item_indices
        .into_iter()
        .filter_map(|idx| st.all_items.get(idx).map(|it| it.path.clone()))
        .collect()
}

fn perform_item_action(st: &mut MainWindowState, action: ItemAction) {
    let paths = selected_item_paths(st);
    if paths.is_empty() {
        show_info_box(st.hwnd, "未选择项目", "请先在列表中勾选或选中至少一个文件。");
        return;
    }

    let result = match action {
        ItemAction::Recycle => {
            if !confirm_box(
                st.hwnd,
                "移至回收站",
                &format!("确定要将选中的 {} 个文件移至系统回收站吗？", paths.len()),
            ) {
                return;
            }
            st.backend.recycle_items(&paths)
        }
        ItemAction::DeletePermanent => {
            if !confirm_box(
                st.hwnd,
                "彻底删除确认",
                &format!(
                    "确定要彻底永久删除选中的 {} 个文件吗？此操作无法撤销！",
                    paths.len()
                ),
            ) {
                return;
            }
            st.backend.delete_items_permanently(&paths)
        }
        ItemAction::Quarantine => st.backend.quarantine_items(&paths),
        ItemAction::Allow => st.backend.whitelist_items(&paths),
        ItemAction::Revoke => st.backend.unwhitelist_items(&paths),
    };

    match result {
        Ok(_) => {
            sync_from_backend(st);
            refresh_quarantine_if_open(st);
            refresh_logs_if_open(st);
        }
        Err(e) => {
            sync_from_backend(st);
            refresh_quarantine_if_open(st);
            refresh_logs_if_open(st);
            show_error_box(st.hwnd, "操作失败", &e);
        }
    }
}

fn handle_main_notify(st: &mut MainWindowState, lparam: LPARAM) -> LRESULT {
    let hdr = unsafe { &*(lparam.0 as *const NMHDR) };
    let Some(ref ctrls) = st.controls else {
        return LRESULT(0);
    };
    if hdr.hwndFrom != ctrls.list_items {
        return LRESULT(0);
    }

    match hdr.code {
        NM_CUSTOMDRAW => {
            let cd = unsafe { &mut *(lparam.0 as *mut NMLVCUSTOMDRAW) };
            match cd.nmcd.dwDrawStage {
                CDDS_PREPAINT => LRESULT(CDRF_NOTIFYITEMDRAW as isize),
                CDDS_ITEMPREPAINT => {
                    let item_idx = cd.nmcd.lItemlParam.0 as usize;
                    if let Some(item) = st.all_items.get(item_idx) {
                        match item.status {
                            ItemStatus::Intercepted | ItemStatus::Tampered => {
                                cd.clrText = COLORREF(0x001B_1BB9); // Crimson (BGR)
                                cd.clrTextBk = COLORREF(0x00F2_F2FE);
                            }
                            ItemStatus::Allowed => {
                                cd.clrText = COLORREF(0x002B_7A15); // Green (BGR)
                                cd.clrTextBk = COLORREF(0x00F4_FDF0);
                            }
                            ItemStatus::Blocked => {
                                cd.clrText = COLORREF(0x00AF_401E); // Steel blue (BGR)
                                cd.clrTextBk = COLORREF(0x00FF_F8F2);
                            }
                            ItemStatus::Detected => {
                                cd.clrText = COLORREF(0x0009_53B4); // Amber (BGR)
                            }
                            ItemStatus::Quarantined => {
                                cd.clrText = COLORREF(0x0066_6666);
                            }
                        }
                    }
                    LRESULT(CDRF_NEWFONT as isize)
                }
                _ => LRESULT(CDRF_DODEFAULT as isize),
            }
        }
        LVN_COLUMNCLICK => {
            let nmlv = unsafe { &*(lparam.0 as *const NMLISTVIEW) };
            let col = nmlv.iSubItem.max(0) as usize;
            if st.sort_col == col {
                st.sort_asc = !st.sort_asc;
            } else {
                st.sort_col = col;
                st.sort_asc = true;
            }
            refresh_main_listview(st);
            LRESULT(0)
        }
        NM_DBLCLK => {
            let act = unsafe { &*(lparam.0 as *const NMITEMACTIVATE) };
            if act.iItem >= 0 {
                let idx = lv_get_row_lparam(ctrls.list_items, act.iItem) as usize;
                if let Some(item) = st.all_items.get(idx) {
                    reveal_in_explorer(&item.path);
                }
            }
            LRESULT(0)
        }
        NM_RCLICK => {
            let act = unsafe { &*(lparam.0 as *const NMITEMACTIVATE) };
            let clicked_item = if act.iItem >= 0 {
                let idx = lv_get_row_lparam(ctrls.list_items, act.iItem) as usize;
                st.all_items.get(idx).cloned()
            } else {
                None
            };
            show_list_context_menu(st, clicked_item.as_ref());
            LRESULT(0)
        }
        _ => LRESULT(0),
    }
}

fn show_list_context_menu(st: &mut MainWindowState, clicked: Option<&DetectedItem>) {
    unsafe {
        let Ok(hmenu) = CreatePopupMenu() else {
            return;
        };
        let has_target = clicked.is_some() || !selected_item_paths(st).is_empty();
        if clicked.is_some() {
            let _ = AppendMenuW(hmenu, MF_STRING, IDM_CTX_OPEN_DIR as usize, &HSTRING::from("打开所在目录"));
            let _ = AppendMenuW(hmenu, MF_STRING, IDM_CTX_COPY_PATH as usize, &HSTRING::from("复制完整路径"));
            let _ = AppendMenuW(hmenu, MF_STRING, IDM_CTX_COPY_SHA256 as usize, &HSTRING::from("复制 SHA-256"));
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
        }
        if has_target {
            let _ = AppendMenuW(hmenu, MF_STRING, IDM_CTX_ALLOW as usize, &HSTRING::from("放行 / 信任"));
            let _ = AppendMenuW(hmenu, MF_STRING, IDM_CTX_REVOKE as usize, &HSTRING::from("撤销放行"));
            let _ = AppendMenuW(hmenu, MF_STRING, IDM_CTX_QUARANTINE as usize, &HSTRING::from("隔离选中"));
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
            let _ = AppendMenuW(hmenu, MF_STRING, IDM_CTX_RECYCLE as usize, &HSTRING::from("移至回收站"));
            let _ = AppendMenuW(hmenu, MF_STRING, IDM_CTX_DELETE as usize, &HSTRING::from("彻底删除"));
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
        }
        let _ = AppendMenuW(hmenu, MF_STRING, IDM_CTX_SELECT_ALL as usize, &HSTRING::from("全选勾选"));
        let _ = AppendMenuW(hmenu, MF_STRING, IDM_CTX_UNSELECT_ALL as usize, &HSTRING::from("取消全选"));

        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        let cmd = TrackPopupMenu(
            hmenu,
            TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
            pt.x,
            pt.y,
            Some(0),
            st.hwnd,
            None,
        );
        let _ = DestroyMenu(hmenu);

        match cmd.0 as u32 {
            IDM_CTX_OPEN_DIR => {
                if let Some(it) = clicked {
                    reveal_in_explorer(&it.path);
                }
            }
            IDM_CTX_COPY_PATH => {
                if let Some(it) = clicked {
                    copy_to_clipboard(st.hwnd, &it.path.to_string_lossy());
                }
            }
            IDM_CTX_COPY_SHA256 => {
                if let Some(it) = clicked {
                    copy_to_clipboard(st.hwnd, &it.sha256);
                }
            }
            IDM_CTX_ALLOW => perform_item_action(st, ItemAction::Allow),
            IDM_CTX_REVOKE => perform_item_action(st, ItemAction::Revoke),
            IDM_CTX_QUARANTINE => perform_item_action(st, ItemAction::Quarantine),
            IDM_CTX_RECYCLE => perform_item_action(st, ItemAction::Recycle),
            IDM_CTX_DELETE => perform_item_action(st, ItemAction::DeletePermanent),
            IDM_CTX_SELECT_ALL => {
                if let Some(ref ctrls) = st.controls {
                    lv_set_all_checks(ctrls.list_items, true);
                }
            }
            IDM_CTX_UNSELECT_ALL => {
                if let Some(ref ctrls) = st.controls {
                    lv_set_all_checks(ctrls.list_items, false);
                }
            }
            _ => {}
        }
    }
}

fn toggle_backend_setting<F>(st: &mut MainWindowState, err_title: &str, f: F)
where
    F: FnOnce(&dyn GuardUiBackend) -> std::result::Result<(), String>,
{
    if let Err(e) = f(st.backend.as_ref()) {
        show_error_box(st.hwnd, err_title, &e);
    }
    sync_from_backend(st);
}

fn toggle_realtime_protection(st: &mut MainWindowState, enable: bool) {
    if let Err(e) = st.backend.set_realtime_protection(enable) {
        show_error_box(st.hwnd, "切换实时防护失败", &e);
    }
    sync_from_backend(st);
}

fn toggle_autostart(st: &mut MainWindowState, enable: bool) {
    if let Err(e) = st.backend.set_autostart(enable) {
        show_error_box(st.hwnd, "设置开机自启失败", &e);
    }
    sync_from_backend(st);
}

fn start_async_scan(st: &mut MainWindowState) {
    if st.scanning {
        return;
    }
    st.scanning = true;
    if let Some(ref ctrls) = st.controls {
        unsafe {
            let _ = EnableWindow(ctrls.btn_scan, false);
            set_window_text(ctrls.btn_scan, "扫描中...");
        }
    }
    let backend = Arc::clone(&st.backend);
    let result_slot = Arc::clone(&st.scan_result_slot);
    let raw_hwnd = st.hwnd.0 as isize;
    thread::spawn(move || {
        let res = backend.scan_all();
        if let Ok(mut guard) = result_slot.lock() {
            *guard = Some(res);
        }
        let hwnd = HWND(raw_hwnd as *mut c_void);
        unsafe {
            if IsWindow(Some(hwnd)).as_bool() {
                let _ = PostMessageW(Some(hwnd), WM_APP_SCAN_DONE, WPARAM(0), LPARAM(0));
            }
        }
    });
}

fn handle_engine_events(st: &mut MainWindowState) {
    let events = st.event_bridge.drain_events();
    if events.is_empty() {
        return;
    }
    let cfg = st.backend.snapshot_config();
    let mut need_refresh_items = false;
    let mut need_refresh_logs = false;

    for ev in events {
        match ev {
            GuardEvent::ScanCompleted { .. }
            | GuardEvent::ItemRemoved { .. }
            | GuardEvent::ProtectionStateChanged { .. } => {
                need_refresh_items = true;
            }
            GuardEvent::ItemDetected { item, newly_blocked } => {
                need_refresh_items = true;
                if newly_blocked
                    && cfg.show_notifications
                    && let Some(ref mut tray) = st.tray
                {
                    tray.show_balloon(
                        "发现新可执行文件并已阻断",
                        &format!("{} [{}]", item.file_name, item.wallpaper_display()),
                        true,
                    );
                }
            }
            GuardEvent::WhitelistTampered { path, .. } => {
                need_refresh_items = true;
                need_refresh_logs = true;
                if cfg.show_notifications
                    && let Some(ref mut tray) = st.tray
                {
                    tray.show_balloon(
                        "白名单文件被篡改",
                        &format!("SHA-256 发生变化，已重新锁定执行权限: {}", path),
                        true,
                    );
                }
            }
            GuardEvent::ProcessBlocked { entry } => {
                need_refresh_items = true;
                need_refresh_logs = true;
                if cfg.show_notifications
                    && let Some(ref mut tray) = st.tray
                {
                    let (title, body) = format_process_blocked_alert(&entry);
                    tray.show_balloon(&title, &body, true);
                }
            }
            GuardEvent::AclTampered {
                path,
                restored,
                details,
            } => {
                need_refresh_items = true;
                need_refresh_logs = true;
                if cfg.show_notifications
                    && let Some(ref mut tray) = st.tray
                {
                    let (title, body) = format_acl_tampered_alert(&path, restored, &details);
                    tray.show_balloon(&title, &body, true);
                }
            }
            GuardEvent::WatcherOverflow { dir } => {
                need_refresh_items = true;
                if let Some(ref mut tray) = st.tray {
                    tray.show_balloon(
                        "目录监听缓冲区溢出",
                        &format!("已对目录触发补扫: {}", dir),
                        false,
                    );
                }
            }
            GuardEvent::Warning { message } | GuardEvent::Error { message } => {
                if cfg.show_notifications
                    && let Some(ref mut tray) = st.tray
                {
                    tray.show_balloon("实时防护提示", &message, true);
                }
            }
            GuardEvent::ScanStarted { .. } => {}
        }
    }

    if need_refresh_items {
        sync_from_backend(st);
    }
    if need_refresh_logs {
        refresh_logs_if_open(st);
    }
}

fn sync_from_backend(st: &mut MainWindowState) {
    let cfg = st.backend.snapshot_config();
    st.all_items = st.backend.snapshot_items();
    st.log_count = st.backend.snapshot_block_logs().len();
    st.realtime_active = st.backend.is_protection_active();
    st.autostart_enabled = st.backend.is_autostart_enabled().unwrap_or(false);
    let hollowing_active = st.backend.is_hollowing_guard_active();
    let backup_priv = st.backend.is_backup_privilege_enabled();
    st.v11_status_tone = if !st.realtime_active {
        V11StatusTone::Standby
    } else if cfg.hollowing_guard_enabled && !hollowing_active {
        V11StatusTone::Degraded
    } else {
        V11StatusTone::Healthy
    };

    if let Some(ref ctrls) = st.controls {
        let dir_display = if cfg.watched_dirs.is_empty() {
            "（暂无监控目录，请点击「自动探测」或「添加目录」）".to_string()
        } else {
            cfg.watched_dirs.join(" ; ")
        };
        set_window_text(ctrls.edit_paths, &dir_display);

        let etw_active = st.backend.is_etw_active();
        let se_debug = st.backend.is_se_debug_enabled();
        let status_text = format_protection_status_label(
            st.realtime_active,
            cfg.dir_inherit_acl,
            etw_active,
            se_debug,
        );
        set_window_text(ctrls.lbl_status, &status_text);

        let v11_status_text = format_v11_status_label(
            st.realtime_active,
            cfg.hollowing_guard_enabled,
            hollowing_active,
            backup_priv,
        );
        set_window_text(ctrls.lbl_v11_status, &v11_status_text);
        unsafe {
            let _ = InvalidateRect(Some(ctrls.lbl_status), None, true);
            let _ = InvalidateRect(Some(ctrls.lbl_v11_status), None, true);
        }

        set_checkbox_checked(ctrls.chk_realtime, st.realtime_active);
        set_checkbox_checked(ctrls.chk_dir_inherit, cfg.dir_inherit_acl);
        set_checkbox_checked(ctrls.chk_include_dll, cfg.include_dlls);
        set_checkbox_checked(ctrls.chk_autostart, st.autostart_enabled);
        set_checkbox_checked(ctrls.chk_deny_read, cfg.deny_read_on_executables);
        set_checkbox_checked(ctrls.chk_hash_chase, cfg.hash_chase_enabled);
        set_checkbox_checked(ctrls.chk_hollowing, cfg.hollowing_guard_enabled);
    }

    refresh_main_listview(st);
}

fn refresh_main_listview(st: &mut MainWindowState) {
    let cfg = st.backend.snapshot_config();
    let Some(ref ctrls) = st.controls else {
        return;
    };

    // Preserve currently checked file paths across refreshes.
    let mut checked_paths = HashSet::new();
    for idx in lv_checked_lparams(ctrls.list_items) {
        if let Some(it) = st.all_items.get(idx) {
            checked_paths.insert(normalize_path_key(&it.path));
        }
    }

    let mut indices: Vec<usize> = st
        .all_items
        .iter()
        .enumerate()
        .filter(|(_, item)| cfg.include_dlls || item.category != FileCategory::PeLibrary)
        .map(|(i, _)| i)
        .collect();

    sort_item_indices(&st.all_items, &mut indices, st.sort_col, st.sort_asc);
    st.displayed_indices = indices;

    unsafe {
        SendMessageW(ctrls.list_items, LVM_DELETEALLITEMS, Some(WPARAM(0)), Some(LPARAM(0)));
    }

    let mut blocked_cnt = 0usize;
    let mut allowed_cnt = 0usize;
    for (row_idx, &item_idx) in st.displayed_indices.iter().enumerate() {
        let item = &st.all_items[item_idx];
        if matches!(item.status, ItemStatus::Blocked | ItemStatus::Intercepted | ItemStatus::Tampered) {
            blocked_cnt += 1;
        } else if item.status == ItemStatus::Allowed {
            allowed_cnt += 1;
        }
        let cols = [
            item.status.label().to_string(),
            item.wallpaper_display(),
            item.file_name.clone(),
            item.category.label().to_string(),
            item.signature.label(),
            format_bytes(item.size_bytes),
            item.modified_at.clone(),
            item.path.to_string_lossy().into_owned(),
        ];
        lv_insert_row(ctrls.list_items, row_idx as i32, item_idx as isize, &cols);
        if checked_paths.contains(&normalize_path_key(&item.path)) {
            lv_set_row_checked(ctrls.list_items, row_idx as i32, true);
        }
    }

    // Update 4-part status bar
    let part0 = format!("监控目录: {} 个", cfg.watched_dirs.len());
    let part1 = format!(
        "检出: {} 项 (阻断 {} / 放行 {})",
        st.displayed_indices.len(),
        blocked_cnt,
        allowed_cnt
    );
    let part2 = format!("拦截记录: {} 条", st.log_count);
    let part3 = format_status_bar_state(
        st.realtime_active,
        st.backend.is_etw_active(),
        st.backend.is_se_debug_enabled(),
        st.backend.is_backup_privilege_enabled(),
        cfg.hollowing_guard_enabled,
        st.backend.is_hollowing_guard_active(),
    );

    for (idx, txt) in [part0, part1, part2, part3].iter().enumerate() {
        let wide = HSTRING::from(txt.as_str());
        unsafe {
            SendMessageW(
                ctrls.status_bar,
                SB_SETTEXTW,
                Some(WPARAM(idx)),
                Some(LPARAM(wide.as_ptr() as isize)),
            );
        }
    }

    if let Some(ref mut tray) = st.tray {
        tray.update_tooltip(
            st.realtime_active,
            cfg.watched_dirs.len(),
            st.displayed_indices.len(),
        );
    }
}

fn request_app_exit(st: &mut MainWindowState) {
    let cfg = st.backend.snapshot_config();
    let restore_acl = if st.realtime_active && cfg.dir_inherit_acl && !cfg.watched_dirs.is_empty() {
        let choice = unsafe {
            MessageBoxW(
                Some(st.hwnd),
                &HSTRING::from(
                    "即将退出「Wallpaper Engine 可执行文件探测」。\n\n是否保留监控目录的 NTFS 拒绝执行权限（可在重启或程序未运行时继续阻止可执行文件启动）？\n\n• 是(Y)：保留目录防执行权限并退出\n• 否(N)：还原目录 ACL 权限后退出\n• 取消：继续在托盘后台运行",
                ),
                &HSTRING::from("退出确认"),
                MB_YESNOCANCEL | MB_ICONQUESTION,
            )
        };
        if choice.0 == IDCANCEL.0 {
            return;
        }
        choice.0 == IDNO.0
    } else {
        false
    };

    st.backend.shutdown(restore_acl);
    if let Some(ref mut tray) = st.tray {
        tray.remove();
    }
    unsafe {
        let _ = DestroyWindow(st.hwnd);
    }
}

fn close_subwindows(st: &mut MainWindowState) {
    for opt in [&mut st.quarantine_hwnd, &mut st.log_hwnd, &mut st.dirmgr_hwnd] {
        if let Some(sub) = opt.take() {
            unsafe {
                if IsWindow(Some(sub)).as_bool() {
                    let _ = DestroyWindow(sub);
                }
            }
        }
    }
}

fn restore_and_focus_main_window(hwnd: HWND) {
    unsafe {
        if !IsWindowVisible(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_SHOW);
        }
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }
        let _ = SetForegroundWindow(hwnd);
    }
}

// ============================================================================
// Subwindow 1: Quarantine Manager
// ============================================================================

fn open_quarantine_window(st: &mut MainWindowState) {
    if let Some(existing) = st.quarantine_hwnd {
        unsafe {
            if IsWindow(Some(existing)).as_bool() {
                let _ = ShowWindow(existing, SW_SHOW);
                let _ = SetForegroundWindow(existing);
                refresh_quarantine_if_open(st);
                return;
            }
        }
        st.quarantine_hwnd = None;
    }

    let w = scale_dpi(840, st.dpi);
    let h = scale_dpi(480, st.dpi);
    let (x, y) = centered_pos_over(st.hwnd, w, h);

    let sub_state = Box::new(QuarantineWindowState {
        hwnd: HWND::default(),
        list: HWND::default(),
        btn_restore: HWND::default(),
        btn_delete: HWND::default(),
        btn_refresh: HWND::default(),
        btn_close: HWND::default(),
        dpi: st.dpi,
        font: create_ui_font(st.dpi, 9, false),
        records: Vec::new(),
        main_state: st as *mut MainWindowState,
    });
    let raw = Box::into_raw(sub_state);

    let res = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            &HSTRING::from(QUARANTINE_WND_CLASS),
            &HSTRING::from("隔离区管理"),
            WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_CLIPCHILDREN | windows::Win32::UI::WindowsAndMessaging::WS_THICKFRAME,
            x,
            y,
            w,
            h,
            Some(st.hwnd),
            None,
            Some(st.hinstance),
            Some(raw as *const c_void),
        )
    };
    match res {
        Ok(hwnd) => {
            st.quarantine_hwnd = Some(hwnd);
            unsafe {
                let _ = ShowWindow(hwnd, SW_SHOW);
            }
        }
        Err(e) => {
            unsafe {
                let boxed = Box::from_raw(raw);
                if !boxed.font.is_invalid() {
                    let _ = DeleteObject(HGDIOBJ(boxed.font.0));
                }
            }
            show_error_box(st.hwnd, "打开隔离区窗口失败", &e.to_string());
        }
    }
}

fn refresh_quarantine_if_open(st: &MainWindowState) {
    if let Some(sub) = st.quarantine_hwnd {
        unsafe {
            if IsWindow(Some(sub)).as_bool() {
                let raw = GetWindowLongPtrW(sub, GWLP_USERDATA);
                if raw != 0 {
                    populate_quarantine_list(&mut *(raw as *mut QuarantineWindowState));
                }
            }
        }
    }
}

fn populate_quarantine_list(qs: &mut QuarantineWindowState) {
    let main_st = unsafe { &*qs.main_state };
    qs.records = main_st.backend.list_quarantine().unwrap_or_default();
    unsafe {
        SendMessageW(qs.list, LVM_DELETEALLITEMS, Some(WPARAM(0)), Some(LPARAM(0)));
    }
    for (idx, rec) in qs.records.iter().enumerate() {
        let wp = if rec.wallpaper_title.is_empty() {
            rec.wallpaper_id.clone()
        } else {
            format!("{} ({})", rec.wallpaper_title, rec.wallpaper_id)
        };
        let cols = [
            rec.quarantined_at.clone(),
            rec.file_name.clone(),
            wp,
            format_bytes(rec.size_bytes),
            rec.original_path.clone(),
            rec.sha256.clone(),
        ];
        lv_insert_row(qs.list, idx as i32, idx as isize, &cols);
    }
}

unsafe extern "system" fn quarantine_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_CREATE {
        let cs = unsafe { &*(lparam.0 as *const CREATESTRUCTW) };
        let ptr = cs.lpCreateParams as *mut QuarantineWindowState;
        unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, ptr as isize) };
        if !ptr.is_null() {
            let qs = unsafe { &mut *ptr };
            qs.hwnd = hwnd;
            let main_st = unsafe { &*qs.main_state };
            let hi = main_st.hinstance;
            if let Ok(lv) = unsafe {
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    WC_LISTVIEWW,
                    PCWSTR::null(),
                    WINDOW_STYLE(
                        WS_CHILD.0
                            | WS_VISIBLE.0
                            | WS_BORDER.0
                            | WS_TABSTOP.0
                            | LVS_REPORT
                            | LVS_SHOWSELALWAYS,
                    ),
                    0,
                    0,
                    100,
                    100,
                    Some(hwnd),
                    Some(HMENU_FROM_ID(IDC_QUAR_LIST)),
                    Some(hi),
                    None,
                )
            } {
                qs.list = lv;
                unsafe {
                    let ex = LVS_EX_CHECKBOXES
                        | LVS_EX_FULLROWSELECT
                        | LVS_EX_GRIDLINES
                        | LVS_EX_DOUBLEBUFFER;
                    SendMessageW(
                        lv,
                        LVM_SETEXTENDEDLISTVIEWSTYLE,
                        Some(WPARAM(ex as usize)),
                        Some(LPARAM(ex as isize)),
                    );
                }
                for (i, (title, w, right)) in [
                    ("隔离时间", scale_dpi(135, qs.dpi), false),
                    ("文件名", scale_dpi(130, qs.dpi), false),
                    ("所属壁纸", scale_dpi(145, qs.dpi), false),
                    ("大小", scale_dpi(80, qs.dpi), true),
                    ("原路径", scale_dpi(260, qs.dpi), false),
                    ("SHA-256", scale_dpi(220, qs.dpi), false),
                ]
                .iter()
                .enumerate()
                {
                    lv_add_column(lv, i as i32, title, *w, *right);
                }
            }
            qs.btn_restore = create_child(
                hwnd,
                hi,
                "BUTTON",
                "一键还原",
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_DEFPUSHBUTTON as u32),
                WINDOW_EX_STYLE(0),
                IDC_QUAR_RESTORE,
            )
            .unwrap_or_default();
            qs.btn_delete = create_child(
                hwnd,
                hi,
                "BUTTON",
                "永久删除",
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
                WINDOW_EX_STYLE(0),
                IDC_QUAR_DELETE,
            )
            .unwrap_or_default();
            qs.btn_refresh = create_child(
                hwnd,
                hi,
                "BUTTON",
                "刷新",
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
                WINDOW_EX_STYLE(0),
                IDC_QUAR_REFRESH,
            )
            .unwrap_or_default();
            qs.btn_close = create_child(
                hwnd,
                hi,
                "BUTTON",
                "关闭",
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
                WINDOW_EX_STYLE(0),
                IDC_QUAR_CLOSE,
            )
            .unwrap_or_default();

            for h in [
                qs.list,
                qs.btn_restore,
                qs.btn_delete,
                qs.btn_refresh,
                qs.btn_close,
            ] {
                unsafe {
                    SendMessageW(h, WM_SETFONT, Some(WPARAM(qs.font.0 as usize)), Some(LPARAM(1)));
                }
            }
            layout_subwindow_list_and_buttons(
                hwnd,
                qs.dpi,
                qs.list,
                &[qs.btn_restore, qs.btn_delete, qs.btn_refresh],
                Some(qs.btn_close),
            );
            populate_quarantine_list(qs);
        }
        return LRESULT(0);
    }

    let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if raw == 0 {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let qs = unsafe { &mut *(raw as *mut QuarantineWindowState) };

    match msg {
        WM_SIZE => {
            layout_subwindow_list_and_buttons(
                hwnd,
                qs.dpi,
                qs.list,
                &[qs.btn_restore, qs.btn_delete, qs.btn_refresh],
                Some(qs.btn_close),
            );
            LRESULT(0)
        }
        WM_COMMAND => {
            match loword(wparam.0) as usize {
                IDC_QUAR_RESTORE => {
                    let ids: Vec<String> = lv_checked_or_selected_lparams(qs.list)
                        .into_iter()
                        .filter_map(|i| qs.records.get(i).map(|r| r.id.clone()))
                        .collect();
                    if ids.is_empty() {
                        show_info_box(hwnd, "提示", "请勾选或选中要还原的隔离文件。");
                    } else {
                        let main_st = unsafe { &mut *qs.main_state };
                        match main_st.backend.restore_quarantine(&ids) {
                            Ok(_) => {
                                populate_quarantine_list(qs);
                                sync_from_backend(main_st);
                            }
                            Err(e) => {
                                populate_quarantine_list(qs);
                                sync_from_backend(main_st);
                                show_error_box(hwnd, "还原失败", &e);
                            }
                        }
                    }
                }
                IDC_QUAR_DELETE => {
                    let ids: Vec<String> = lv_checked_or_selected_lparams(qs.list)
                        .into_iter()
                        .filter_map(|i| qs.records.get(i).map(|r| r.id.clone()))
                        .collect();
                    if ids.is_empty() {
                        show_info_box(hwnd, "提示", "请勾选或选中要永久删除的隔离文件。");
                    } else if confirm_box(
                        hwnd,
                        "永久删除隔离文件",
                        &format!("确定要永久销毁选中的 {} 个隔离文件吗？", ids.len()),
                    ) {
                        let main_st = unsafe { &mut *qs.main_state };
                        match main_st.backend.delete_quarantine(&ids) {
                            Ok(_) => populate_quarantine_list(qs),
                            Err(e) => show_error_box(hwnd, "删除失败", &e),
                        }
                    }
                }
                IDC_QUAR_REFRESH => populate_quarantine_list(qs),
                IDC_QUAR_CLOSE | 2 => {
                    let _ = unsafe { DestroyWindow(hwnd) };
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            let _ = unsafe { DestroyWindow(hwnd) };
            LRESULT(0)
        }
        WM_DESTROY => {
            if !qs.main_state.is_null() {
                unsafe {
                    (*qs.main_state).quarantine_hwnd = None;
                }
            }
            if !qs.font.is_invalid() {
                let _ = unsafe { DeleteObject(HGDIOBJ(qs.font.0)) };
            }
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let _ = Box::from_raw(qs as *mut QuarantineWindowState);
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

// ============================================================================
// Subwindow 2: Block Log Viewer
// ============================================================================

fn open_log_window(st: &mut MainWindowState) {
    if let Some(existing) = st.log_hwnd {
        unsafe {
            if IsWindow(Some(existing)).as_bool() {
                let _ = ShowWindow(existing, SW_SHOW);
                let _ = SetForegroundWindow(existing);
                refresh_logs_if_open(st);
                return;
            }
        }
        st.log_hwnd = None;
    }

    let w = scale_dpi(980, st.dpi);
    let h = scale_dpi(500, st.dpi);
    let (x, y) = centered_pos_over(st.hwnd, w, h);

    let sub_state = Box::new(LogWindowState {
        hwnd: HWND::default(),
        list: HWND::default(),
        btn_refresh: HWND::default(),
        btn_clear: HWND::default(),
        btn_copy: HWND::default(),
        btn_close: HWND::default(),
        dpi: st.dpi,
        font: create_ui_font(st.dpi, 9, false),
        entries: Vec::new(),
        main_state: st as *mut MainWindowState,
    });
    let raw = Box::into_raw(sub_state);

    let res = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            &HSTRING::from(LOG_WND_CLASS),
            &HSTRING::from("拦截日志"),
            WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_CLIPCHILDREN | windows::Win32::UI::WindowsAndMessaging::WS_THICKFRAME,
            x,
            y,
            w,
            h,
            Some(st.hwnd),
            None,
            Some(st.hinstance),
            Some(raw as *const c_void),
        )
    };
    match res {
        Ok(hwnd) => {
            st.log_hwnd = Some(hwnd);
            unsafe {
                let _ = ShowWindow(hwnd, SW_SHOW);
            }
        }
        Err(e) => {
            unsafe {
                let boxed = Box::from_raw(raw);
                if !boxed.font.is_invalid() {
                    let _ = DeleteObject(HGDIOBJ(boxed.font.0));
                }
            }
            show_error_box(st.hwnd, "打开拦截日志窗口失败", &e.to_string());
        }
    }
}

fn refresh_logs_if_open(st: &MainWindowState) {
    if let Some(sub) = st.log_hwnd {
        unsafe {
            if IsWindow(Some(sub)).as_bool() {
                let raw = GetWindowLongPtrW(sub, GWLP_USERDATA);
                if raw != 0 {
                    populate_log_list(&mut *(raw as *mut LogWindowState));
                }
            }
        }
    }
}

fn populate_log_list(ls: &mut LogWindowState) {
    let main_st = unsafe { &*ls.main_state };
    let mut logs = main_st.backend.snapshot_block_logs();
    logs.reverse(); // Newest entries at the top
    ls.entries = logs;
    unsafe {
        SendMessageW(ls.list, LVM_DELETEALLITEMS, Some(WPARAM(0)), Some(LPARAM(0)));
    }
    for (idx, e) in ls.entries.iter().enumerate() {
        let proc_str = if e.pid > 0 {
            format!("{} ({})", e.process_name, e.pid)
        } else {
            e.process_name.clone()
        };
        let detail_str = if e.command_line.is_empty() {
            e.details.clone()
        } else if e.details.is_empty() {
            e.command_line.clone()
        } else {
            format!("{} | {}", e.command_line, e.details)
        };
        let cols = [
            e.timestamp.clone(),
            e.source.clone(),
            e.action.clone(),
            proc_str,
            e.target_path.clone(),
            detail_str,
        ];
        lv_insert_row(ls.list, idx as i32, idx as isize, &cols);
    }
}

unsafe extern "system" fn log_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_CREATE {
        let cs = unsafe { &*(lparam.0 as *const CREATESTRUCTW) };
        let ptr = cs.lpCreateParams as *mut LogWindowState;
        unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, ptr as isize) };
        if !ptr.is_null() {
            let ls = unsafe { &mut *ptr };
            ls.hwnd = hwnd;
            let main_st = unsafe { &*ls.main_state };
            let hi = main_st.hinstance;
            if let Ok(lv) = unsafe {
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    WC_LISTVIEWW,
                    PCWSTR::null(),
                    WINDOW_STYLE(
                        WS_CHILD.0
                            | WS_VISIBLE.0
                            | WS_BORDER.0
                            | WS_TABSTOP.0
                            | LVS_REPORT
                            | LVS_SHOWSELALWAYS,
                    ),
                    0,
                    0,
                    100,
                    100,
                    Some(hwnd),
                    Some(HMENU_FROM_ID(IDC_LOG_LIST)),
                    Some(hi),
                    None,
                )
            } {
                ls.list = lv;
                unsafe {
                    let ex = LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER;
                    SendMessageW(
                        lv,
                        LVM_SETEXTENDEDLISTVIEWSTYLE,
                        Some(WPARAM(ex as usize)),
                        Some(LPARAM(ex as isize)),
                    );
                }
                for (i, (title, w)) in [
                    ("时间", scale_dpi(135, ls.dpi)),
                    ("来源", scale_dpi(90, ls.dpi)),
                    ("动作", scale_dpi(155, ls.dpi)),
                    ("进程 (PID)", scale_dpi(135, ls.dpi)),
                    ("目标路径", scale_dpi(240, ls.dpi)),
                    ("命令行 / 详情", scale_dpi(280, ls.dpi)),
                ]
                .iter()
                .enumerate()
                {
                    lv_add_column(lv, i as i32, title, *w, false);
                }
            }
            ls.btn_refresh = create_child(
                hwnd,
                hi,
                "BUTTON",
                "刷新",
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_DEFPUSHBUTTON as u32),
                WINDOW_EX_STYLE(0),
                IDC_LOG_REFRESH,
            )
            .unwrap_or_default();
            ls.btn_clear = create_child(
                hwnd,
                hi,
                "BUTTON",
                "清空日志",
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
                WINDOW_EX_STYLE(0),
                IDC_LOG_CLEAR,
            )
            .unwrap_or_default();
            ls.btn_copy = create_child(
                hwnd,
                hi,
                "BUTTON",
                "复制选中",
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
                WINDOW_EX_STYLE(0),
                IDC_LOG_COPY,
            )
            .unwrap_or_default();
            ls.btn_close = create_child(
                hwnd,
                hi,
                "BUTTON",
                "关闭",
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
                WINDOW_EX_STYLE(0),
                IDC_LOG_CLOSE,
            )
            .unwrap_or_default();

            for h in [ls.list, ls.btn_refresh, ls.btn_clear, ls.btn_copy, ls.btn_close] {
                unsafe {
                    SendMessageW(h, WM_SETFONT, Some(WPARAM(ls.font.0 as usize)), Some(LPARAM(1)));
                }
            }
            layout_subwindow_list_and_buttons(
                hwnd,
                ls.dpi,
                ls.list,
                &[ls.btn_refresh, ls.btn_clear, ls.btn_copy],
                Some(ls.btn_close),
            );
            populate_log_list(ls);
        }
        return LRESULT(0);
    }

    let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if raw == 0 {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let ls = unsafe { &mut *(raw as *mut LogWindowState) };

    match msg {
        WM_SIZE => {
            layout_subwindow_list_and_buttons(
                hwnd,
                ls.dpi,
                ls.list,
                &[ls.btn_refresh, ls.btn_clear, ls.btn_copy],
                Some(ls.btn_close),
            );
            LRESULT(0)
        }
        WM_COMMAND => {
            match loword(wparam.0) as usize {
                IDC_LOG_REFRESH => populate_log_list(ls),
                IDC_LOG_CLEAR => {
                    if confirm_box(hwnd, "清空日志", "确定要清空所有历史拦截日志吗？") {
                        let main_st = unsafe { &mut *ls.main_state };
                        match main_st.backend.clear_block_logs() {
                            Ok(()) => {
                                populate_log_list(ls);
                                sync_from_backend(main_st);
                            }
                            Err(e) => show_error_box(hwnd, "清空日志失败", &e),
                        }
                    }
                }
                IDC_LOG_COPY => {
                    let sel = lv_selected_lparams(ls.list);
                    if let Some(&idx) = sel.first()
                        && let Some(entry) = ls.entries.get(idx)
                    {
                        let text = format!(
                            "[{}] {} | {} | {} (PID {}) | {} | {} | {}",
                            entry.timestamp,
                            entry.source,
                            entry.action,
                            entry.process_name,
                            entry.pid,
                            entry.target_path,
                            entry.command_line,
                            entry.details
                        );
                        copy_to_clipboard(hwnd, &text);
                    }
                }
                IDC_LOG_CLOSE | 2 => {
                    let _ = unsafe { DestroyWindow(hwnd) };
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_NOTIFY => {
            let hdr = unsafe { &*(lparam.0 as *const NMHDR) };
            if hdr.hwndFrom == ls.list {
                match hdr.code {
                    NM_CUSTOMDRAW => {
                        let cd = unsafe { &mut *(lparam.0 as *mut NMLVCUSTOMDRAW) };
                        return match cd.nmcd.dwDrawStage {
                            CDDS_PREPAINT => LRESULT(CDRF_NOTIFYITEMDRAW as isize),
                            CDDS_ITEMPREPAINT => {
                                let idx = cd.nmcd.lItemlParam.0 as usize;
                                if let Some(entry) = ls.entries.get(idx) {
                                    match classify_log_row_tone(&entry.action) {
                                        LogRowTone::CriticalBlock => {
                                            cd.clrText = COLORREF(0x001B_1BB9);
                                            cd.clrTextBk = COLORREF(0x00F2_F2FE);
                                        }
                                        LogRowTone::SelfHeal => {
                                            cd.clrText = COLORREF(0x0000_5A9E);
                                            cd.clrTextBk = COLORREF(0x00EC_F6FF);
                                        }
                                        LogRowTone::LockApplied => {
                                            cd.clrText = COLORREF(0x002B_7A15);
                                            cd.clrTextBk = COLORREF(0x00F4_FDF0);
                                        }
                                        LogRowTone::Normal => {}
                                    }
                                }
                                LRESULT(CDRF_NEWFONT as isize)
                            }
                            _ => LRESULT(CDRF_DODEFAULT as isize),
                        };
                    }
                    NM_DBLCLK => {
                        let act = unsafe { &*(lparam.0 as *const NMITEMACTIVATE) };
                        if act.iItem >= 0 {
                            let idx = lv_get_row_lparam(ls.list, act.iItem) as usize;
                            if let Some(entry) = ls.entries.get(idx) {
                                let action_desc = describe_block_action_label(&entry.action);
                                let detail = format!(
                                    "时间: {}\n来源: {}\n动作: {}\n说明: {}\n进程: {} (PID {})\n目标: {}\n命令行: {}\n详情: {}",
                                    entry.timestamp,
                                    entry.source,
                                    entry.action,
                                    action_desc,
                                    entry.process_name,
                                    entry.pid,
                                    entry.target_path,
                                    entry.command_line,
                                    entry.details
                                );
                                show_info_box(hwnd, "拦截日志详情", &detail);
                            }
                        }
                    }
                    _ => {}
                }
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            let _ = unsafe { DestroyWindow(hwnd) };
            LRESULT(0)
        }
        WM_DESTROY => {
            if !ls.main_state.is_null() {
                unsafe {
                    (*ls.main_state).log_hwnd = None;
                }
            }
            if !ls.font.is_invalid() {
                let _ = unsafe { DeleteObject(HGDIOBJ(ls.font.0)) };
            }
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let _ = Box::from_raw(ls as *mut LogWindowState);
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

// ============================================================================
// Subwindow 3: Watched Directories Manager
// ============================================================================

fn open_dirmgr_window(st: &mut MainWindowState) {
    if let Some(existing) = st.dirmgr_hwnd {
        unsafe {
            if IsWindow(Some(existing)).as_bool() {
                let _ = ShowWindow(existing, SW_SHOW);
                let _ = SetForegroundWindow(existing);
                refresh_dirmgr_if_open(st);
                return;
            }
        }
        st.dirmgr_hwnd = None;
    }

    let w = scale_dpi(700, st.dpi);
    let h = scale_dpi(380, st.dpi);
    let (x, y) = centered_pos_over(st.hwnd, w, h);

    let sub_state = Box::new(DirMgrWindowState {
        hwnd: HWND::default(),
        list: HWND::default(),
        btn_add: HWND::default(),
        btn_auto: HWND::default(),
        btn_remove: HWND::default(),
        btn_open: HWND::default(),
        btn_close: HWND::default(),
        dpi: st.dpi,
        font: create_ui_font(st.dpi, 9, false),
        dirs: Vec::new(),
        main_state: st as *mut MainWindowState,
    });
    let raw = Box::into_raw(sub_state);

    let res = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            &HSTRING::from(DIRMGR_WND_CLASS),
            &HSTRING::from("监控目录管理"),
            WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_CLIPCHILDREN | windows::Win32::UI::WindowsAndMessaging::WS_THICKFRAME,
            x,
            y,
            w,
            h,
            Some(st.hwnd),
            None,
            Some(st.hinstance),
            Some(raw as *const c_void),
        )
    };
    match res {
        Ok(hwnd) => {
            st.dirmgr_hwnd = Some(hwnd);
            unsafe {
                let _ = ShowWindow(hwnd, SW_SHOW);
            }
        }
        Err(e) => {
            unsafe {
                let boxed = Box::from_raw(raw);
                if !boxed.font.is_invalid() {
                    let _ = DeleteObject(HGDIOBJ(boxed.font.0));
                }
            }
            show_error_box(st.hwnd, "打开目录管理窗口失败", &e.to_string());
        }
    }
}

fn refresh_dirmgr_if_open(st: &MainWindowState) {
    if let Some(sub) = st.dirmgr_hwnd {
        unsafe {
            if IsWindow(Some(sub)).as_bool() {
                let raw = GetWindowLongPtrW(sub, GWLP_USERDATA);
                if raw != 0 {
                    populate_dirmgr_list(&mut *(raw as *mut DirMgrWindowState));
                }
            }
        }
    }
}

fn populate_dirmgr_list(ds: &mut DirMgrWindowState) {
    let main_st = unsafe { &*ds.main_state };
    ds.dirs = main_st.backend.snapshot_config().watched_dirs;
    unsafe {
        SendMessageW(ds.list, LVM_DELETEALLITEMS, Some(WPARAM(0)), Some(LPARAM(0)));
    }
    for (idx, dir) in ds.dirs.iter().enumerate() {
        let status = if Path::new(dir).is_dir() {
            "正常"
        } else {
            "目录不存在"
        };
        lv_insert_row(ds.list, idx as i32, idx as isize, &[dir.clone(), status.to_string()]);
    }
}

unsafe extern "system" fn dirmgr_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_CREATE {
        let cs = unsafe { &*(lparam.0 as *const CREATESTRUCTW) };
        let ptr = cs.lpCreateParams as *mut DirMgrWindowState;
        unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, ptr as isize) };
        if !ptr.is_null() {
            let ds = unsafe { &mut *ptr };
            ds.hwnd = hwnd;
            let main_st = unsafe { &*ds.main_state };
            let hi = main_st.hinstance;
            if let Ok(lv) = unsafe {
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    WC_LISTVIEWW,
                    PCWSTR::null(),
                    WINDOW_STYLE(
                        WS_CHILD.0
                            | WS_VISIBLE.0
                            | WS_BORDER.0
                            | WS_TABSTOP.0
                            | LVS_REPORT
                            | LVS_SHOWSELALWAYS,
                    ),
                    0,
                    0,
                    100,
                    100,
                    Some(hwnd),
                    Some(HMENU_FROM_ID(IDC_DIR_LIST)),
                    Some(hi),
                    None,
                )
            } {
                ds.list = lv;
                unsafe {
                    let ex = LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER;
                    SendMessageW(
                        lv,
                        LVM_SETEXTENDEDLISTVIEWSTYLE,
                        Some(WPARAM(ex as usize)),
                        Some(LPARAM(ex as isize)),
                    );
                }
                lv_add_column(lv, 0, "监控目录路径", scale_dpi(540, ds.dpi), false);
                lv_add_column(lv, 1, "状态", scale_dpi(100, ds.dpi), false);
            }
            ds.btn_add = create_child(
                hwnd,
                hi,
                "BUTTON",
                "添加目录...",
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
                WINDOW_EX_STYLE(0),
                IDC_DIR_ADD,
            )
            .unwrap_or_default();
            ds.btn_auto = create_child(
                hwnd,
                hi,
                "BUTTON",
                "自动探测",
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
                WINDOW_EX_STYLE(0),
                IDC_DIR_AUTO,
            )
            .unwrap_or_default();
            ds.btn_remove = create_child(
                hwnd,
                hi,
                "BUTTON",
                "移除选中",
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
                WINDOW_EX_STYLE(0),
                IDC_DIR_REMOVE,
            )
            .unwrap_or_default();
            ds.btn_open = create_child(
                hwnd,
                hi,
                "BUTTON",
                "打开目录",
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
                WINDOW_EX_STYLE(0),
                IDC_DIR_OPEN,
            )
            .unwrap_or_default();
            ds.btn_close = create_child(
                hwnd,
                hi,
                "BUTTON",
                "关闭",
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
                WINDOW_EX_STYLE(0),
                IDC_DIR_CLOSE,
            )
            .unwrap_or_default();

            for h in [ds.list, ds.btn_add, ds.btn_auto, ds.btn_remove, ds.btn_open, ds.btn_close] {
                unsafe {
                    SendMessageW(h, WM_SETFONT, Some(WPARAM(ds.font.0 as usize)), Some(LPARAM(1)));
                }
            }
            layout_subwindow_list_and_buttons(
                hwnd,
                ds.dpi,
                ds.list,
                &[ds.btn_add, ds.btn_auto, ds.btn_remove, ds.btn_open],
                Some(ds.btn_close),
            );
            populate_dirmgr_list(ds);
        }
        return LRESULT(0);
    }

    let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if raw == 0 {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let ds = unsafe { &mut *(raw as *mut DirMgrWindowState) };

    match msg {
        WM_SIZE => {
            layout_subwindow_list_and_buttons(
                hwnd,
                ds.dpi,
                ds.list,
                &[ds.btn_add, ds.btn_auto, ds.btn_remove, ds.btn_open],
                Some(ds.btn_close),
            );
            LRESULT(0)
        }
        WM_COMMAND => {
            let main_st = unsafe { &mut *ds.main_state };
            match loword(wparam.0) as usize {
                IDC_DIR_ADD => {
                    if let Some(folder) = pick_folder_dialog(hwnd, "选择要监控的目录") {
                        let dir_str = folder.to_string_lossy().into_owned();
                        match main_st.backend.add_watched_dir(&dir_str) {
                            Ok(added) => {
                                populate_dirmgr_list(ds);
                                if added {
                                    start_async_scan(main_st);
                                } else {
                                    sync_from_backend(main_st);
                                }
                            }
                            Err(e) => show_error_box(hwnd, "添加失败", &e),
                        }
                    }
                }
                IDC_DIR_AUTO => match main_st.backend.auto_discover_dirs() {
                    Ok(found) => {
                        populate_dirmgr_list(ds);
                        sync_from_backend(main_st);
                        if !found.is_empty() {
                            start_async_scan(main_st);
                        }
                    }
                    Err(e) => show_error_box(hwnd, "自动探测失败", &e),
                },
                IDC_DIR_REMOVE => {
                    let sel = lv_selected_lparams(ds.list);
                    if let Some(&idx) = sel.first()
                        && let Some(dir) = ds.dirs.get(idx).cloned()
                        && confirm_box(
                            hwnd,
                            "移除监控目录",
                            &format!("确定停止监控并移除目录吗？\n{}\n（若存在目录继承拒绝执行 ACL，将自动还原该目录权限）", dir),
                        )
                    {
                        match main_st.backend.remove_watched_dir(&dir) {
                            Ok(_) => {
                                populate_dirmgr_list(ds);
                                sync_from_backend(main_st);
                            }
                            Err(e) => show_error_box(hwnd, "移除失败", &e),
                        }
                    }
                }
                IDC_DIR_OPEN => {
                    let sel = lv_selected_lparams(ds.list);
                    if let Some(&idx) = sel.first()
                        && let Some(dir) = ds.dirs.get(idx)
                    {
                        open_directory_in_explorer(Path::new(dir));
                    }
                }
                IDC_DIR_CLOSE | 2 => {
                    let _ = unsafe { DestroyWindow(hwnd) };
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_NOTIFY => {
            let hdr = unsafe { &*(lparam.0 as *const NMHDR) };
            if hdr.hwndFrom == ds.list && hdr.code == NM_DBLCLK {
                let act = unsafe { &*(lparam.0 as *const NMITEMACTIVATE) };
                if act.iItem >= 0 {
                    let idx = lv_get_row_lparam(ds.list, act.iItem) as usize;
                    if let Some(dir) = ds.dirs.get(idx) {
                        open_directory_in_explorer(Path::new(dir));
                    }
                }
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            let _ = unsafe { DestroyWindow(hwnd) };
            LRESULT(0)
        }
        WM_DESTROY => {
            if !ds.main_state.is_null() {
                unsafe {
                    (*ds.main_state).dirmgr_hwnd = None;
                }
            }
            if !ds.font.is_invalid() {
                let _ = unsafe { DeleteObject(HGDIOBJ(ds.font.0)) };
            }
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let _ = Box::from_raw(ds as *mut DirMgrWindowState);
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

// ============================================================================
// Win32 UI Helpers
// ============================================================================

#[allow(non_snake_case)]
fn HMENU_FROM_ID(id: usize) -> windows::Win32::UI::WindowsAndMessaging::HMENU {
    windows::Win32::UI::WindowsAndMessaging::HMENU(id as isize as *mut c_void)
}

fn create_child(
    parent: HWND,
    hinstance: HINSTANCE,
    class_name: &str,
    text: &str,
    style: WINDOW_STYLE,
    ex_style: WINDOW_EX_STYLE,
    id: usize,
) -> std::result::Result<HWND, String> {
    unsafe {
        CreateWindowExW(
            ex_style,
            &HSTRING::from(class_name),
            &HSTRING::from(text),
            style,
            0,
            0,
            100,
            24,
            Some(parent),
            Some(HMENU_FROM_ID(id)),
            Some(hinstance),
            None,
        )
        .map_err(|e| format!("创建控件 {} ({}) 失败: {}", class_name, text, e))
    }
}

fn move_ctrl(hwnd: HWND, x: i32, y: i32, w: i32, h: i32) {
    unsafe {
        let _ = MoveWindow(hwnd, x, y, w.max(1), h.max(1), true);
    }
}

fn layout_subwindow_list_and_buttons(
    hwnd: HWND,
    dpi: u32,
    list: HWND,
    left_buttons: &[HWND],
    right_button: Option<HWND>,
) {
    let mut rc = RECT::default();
    if unsafe { GetClientRect(hwnd, &mut rc) }.is_err() {
        return;
    }
    let w = (rc.right - rc.left).max(200);
    let h = (rc.bottom - rc.top).max(160);
    let m = scale_dpi(10, dpi);
    let g = scale_dpi(8, dpi);
    let btn_w = scale_dpi(96, dpi);
    let btn_h = scale_dpi(30, dpi);

    let btn_y = h - m - btn_h;
    let list_h = (btn_y - g - m).max(scale_dpi(80, dpi));
    move_ctrl(list, m, m, w - m * 2, list_h);

    let mut x = m;
    for &b in left_buttons {
        if !b.is_invalid() {
            move_ctrl(b, x, btn_y, btn_w, btn_h);
            x += btn_w + g;
        }
    }
    if let Some(rb) = right_button
        && !rb.is_invalid()
    {
        move_ctrl(rb, w - m - btn_w, btn_y, btn_w, btn_h);
    }
}

fn centered_pos_over(owner: HWND, w: i32, h: i32) -> (i32, i32) {
    let mut rc = RECT::default();
    if unsafe { GetWindowRect(owner, &mut rc) }.is_ok() {
        let ox = rc.left + ((rc.right - rc.left) - w) / 2;
        let oy = rc.top + ((rc.bottom - rc.top) - h) / 2;
        (ox.max(0), oy.max(0))
    } else {
        (CW_USEDEFAULT, CW_USEDEFAULT)
    }
}

pub fn scale_dpi(px: i32, dpi: u32) -> i32 {
    let d = dpi.max(96) as i32;
    (px * d + 48) / 96
}

fn create_ui_font(dpi: u32, pt: i32, bold: bool) -> HFONT {
    let d = dpi.max(96) as i32;
    let height = -((pt * d + 36) / 72);
    let weight = if bold { FW_SEMIBOLD.0 } else { FW_NORMAL.0 } as i32;
    unsafe {
        CreateFontW(
            height,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            (DEFAULT_PITCH.0 | FF_DONTCARE.0) as u32,
            w!("Segoe UI"),
        )
    }
}

fn load_app_icon_large(hinstance: HINSTANCE) -> (HICON, bool) {
    unsafe {
        let cx = GetSystemMetrics(SM_CXICON).max(32);
        let cy = GetSystemMetrics(SM_CYICON).max(32);
        if let Ok(handle) = LoadImageW(
            Some(hinstance),
            PCWSTR(IDI_APP_ICON_RES as *const u16),
            IMAGE_ICON,
            cx,
            cy,
            LR_DEFAULTCOLOR,
        ) && !handle.is_invalid()
        {
            return (HICON(handle.0), true);
        }
        if let Ok(icon) = LoadIconW(Some(hinstance), PCWSTR(IDI_APP_ICON_RES as *const u16))
            && !icon.is_invalid()
        {
            return (icon, false);
        }
        let fallback = LoadIconW(None, IDI_APPLICATION).unwrap_or_default();
        (fallback, false)
    }
}

fn set_window_text(hwnd: HWND, text: &str) {
    let wide = HSTRING::from(text);
    let _ = unsafe { SetWindowTextW(hwnd, &wide) };
}

fn is_checkbox_checked(hwnd: HWND) -> bool {
    let res = unsafe { SendMessageW(hwnd, BM_GETCHECK, Some(WPARAM(0)), Some(LPARAM(0))) };
    res.0 as u32 == BST_CHECKED.0
}

fn set_checkbox_checked(hwnd: HWND, checked: bool) {
    let state = if checked {
        BST_CHECKED.0
    } else {
        BST_UNCHECKED.0
    };
    unsafe {
        SendMessageW(hwnd, BM_SETCHECK, Some(WPARAM(state as usize)), Some(LPARAM(0)));
    }
}

fn lv_add_column(lv: HWND, col_idx: i32, title: &str, width: i32, right_align: bool) {
    let mut wide: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let col = LVCOLUMNW {
        mask: LVCF_FMT | LVCF_WIDTH | LVCF_TEXT | LVCF_SUBITEM,
        fmt: if right_align { LVCFMT_RIGHT } else { LVCFMT_LEFT },
        cx: width,
        pszText: PWSTR(wide.as_mut_ptr()),
        cchTextMax: wide.len() as i32,
        iSubItem: col_idx,
        ..Default::default()
    };
    unsafe {
        SendMessageW(
            lv,
            LVM_INSERTCOLUMNW,
            Some(WPARAM(col_idx as usize)),
            Some(LPARAM(&col as *const _ as isize)),
        );
    }
}

fn lv_insert_row(lv: HWND, row_idx: i32, lparam: isize, cols: &[String]) {
    if cols.is_empty() {
        return;
    }
    let mut first: Vec<u16> = cols[0].encode_utf16().chain(std::iter::once(0)).collect();
    let item = LVITEMW {
        mask: LVIF_TEXT | LVIF_PARAM,
        iItem: row_idx,
        iSubItem: 0,
        pszText: PWSTR(first.as_mut_ptr()),
        cchTextMax: first.len() as i32,
        lParam: LPARAM(lparam),
        ..Default::default()
    };
    let inserted = unsafe {
        SendMessageW(
            lv,
            LVM_INSERTITEMW,
            Some(WPARAM(0)),
            Some(LPARAM(&item as *const _ as isize)),
        )
        .0 as i32
    };
    if inserted < 0 {
        return;
    }
    for (sub_idx, text) in cols.iter().enumerate().skip(1) {
        let mut wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let sub = LVITEMW {
            mask: LVIF_TEXT,
            iItem: inserted,
            iSubItem: sub_idx as i32,
            pszText: PWSTR(wide.as_mut_ptr()),
            cchTextMax: wide.len() as i32,
            ..Default::default()
        };
        unsafe {
            SendMessageW(
                lv,
                LVM_SETITEMTEXTW,
                Some(WPARAM(inserted as usize)),
                Some(LPARAM(&sub as *const _ as isize)),
            );
        }
    }
}

fn lv_get_row_lparam(lv: HWND, row_idx: i32) -> isize {
    let mut item = LVITEMW {
        mask: LVIF_PARAM,
        iItem: row_idx,
        ..Default::default()
    };
    unsafe {
        SendMessageW(
            lv,
            LVM_GETITEMW,
            Some(WPARAM(0)),
            Some(LPARAM(&mut item as *mut _ as isize)),
        );
    }
    item.lParam.0
}

fn lv_is_row_checked(lv: HWND, row_idx: i32) -> bool {
    let state = unsafe {
        SendMessageW(
            lv,
            LVM_GETITEMSTATE,
            Some(WPARAM(row_idx as usize)),
            Some(LPARAM(LVIS_STATEIMAGEMASK.0 as isize)),
        )
        .0 as u32
    };
    ((state & LVIS_STATEIMAGEMASK.0) >> 12) == 2
}

fn lv_set_row_checked(lv: HWND, row_idx: i32, checked: bool) {
    let item = LVITEMW {
        stateMask: LVIS_STATEIMAGEMASK,
        state: windows::Win32::UI::Controls::LIST_VIEW_ITEM_STATE_FLAGS(if checked {
            2 << 12
        } else {
            1 << 12
        }),
        ..Default::default()
    };
    unsafe {
        SendMessageW(
            lv,
            LVM_SETITEMSTATE,
            Some(WPARAM(row_idx as usize)),
            Some(LPARAM(&item as *const _ as isize)),
        );
    }
}

fn lv_set_all_checks(lv: HWND, checked: bool) {
    let count = unsafe { SendMessageW(lv, LVM_GETITEMCOUNT, Some(WPARAM(0)), Some(LPARAM(0))).0 as i32 };
    for r in 0..count {
        lv_set_row_checked(lv, r, checked);
    }
}

fn lv_checked_lparams(lv: HWND) -> Vec<usize> {
    let count = unsafe { SendMessageW(lv, LVM_GETITEMCOUNT, Some(WPARAM(0)), Some(LPARAM(0))).0 as i32 };
    let mut out = Vec::new();
    for r in 0..count {
        if lv_is_row_checked(lv, r) {
            out.push(lv_get_row_lparam(lv, r) as usize);
        }
    }
    out
}

fn lv_selected_lparams(lv: HWND) -> Vec<usize> {
    let mut out = Vec::new();
    let mut cur: i32 = -1;
    loop {
        let next = unsafe {
            SendMessageW(
                lv,
                LVM_GETNEXTITEM,
                Some(WPARAM(cur as isize as usize)),
                Some(LPARAM(LVNI_SELECTED as isize)),
            )
            .0 as i32
        };
        if next < 0 {
            break;
        }
        out.push(lv_get_row_lparam(lv, next) as usize);
        cur = next;
    }
    out
}

fn lv_checked_or_selected_lparams(lv: HWND) -> Vec<usize> {
    let checked = lv_checked_lparams(lv);
    if !checked.is_empty() {
        checked
    } else {
        lv_selected_lparams(lv)
    }
}

fn pick_folder_dialog(owner: HWND, title: &str) -> Option<PathBuf> {
    unsafe {
        let dialog: IFileOpenDialog =
            CoCreateInstance(&FileOpenDialog, None::<&IUnknown>, CLSCTX_ALL).ok()?;
        let opts = dialog.GetOptions().ok()?;
        dialog
            .SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST)
            .ok()?;
        let _ = dialog.SetTitle(&HSTRING::from(title));
        if dialog.Show(Some(owner)).is_ok() {
            let item = dialog.GetResult().ok()?;
            let pwstr = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
            let text = pwstr.to_string().unwrap_or_default();
            CoTaskMemFree(Some(pwstr.0 as *const c_void));
            if !text.trim().is_empty() {
                return Some(PathBuf::from(text));
            }
        }
        None
    }
}

fn reveal_in_explorer(path: &Path) {
    let args = if path.is_dir() {
        format!("\"{}\"", path.to_string_lossy())
    } else {
        format!("/select,\"{}\"", path.to_string_lossy())
    };
    unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            w!("explorer.exe"),
            &HSTRING::from(args),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
    }
}

fn open_directory_in_explorer(dir: &Path) {
    unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            &HSTRING::from(dir.to_string_lossy().as_ref()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
    }
}

fn copy_to_clipboard(owner: HWND, text: &str) -> bool {
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = wide.len() * std::mem::size_of::<u16>();
    unsafe {
        let Ok(hmem) = GlobalAlloc(GMEM_MOVEABLE, byte_len) else {
            return false;
        };
        let ptr = GlobalLock(hmem) as *mut u16;
        if ptr.is_null() {
            return false;
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
        let _ = GlobalUnlock(hmem);

        if OpenClipboard(Some(owner)).is_err() {
            return false;
        }
        let _ = EmptyClipboard();
        let ok = SetClipboardData(
            CF_UNICODETEXT_FMT,
            Some(windows::Win32::Foundation::HANDLE(hmem.0)),
        )
        .is_ok();
        let _ = CloseClipboard();
        ok
    }
}

fn show_info_box(owner: HWND, title: &str, message: &str) {
    unsafe {
        MessageBoxW(
            Some(owner),
            &HSTRING::from(message),
            &HSTRING::from(title),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

fn show_error_box(owner: HWND, title: &str, message: &str) {
    unsafe {
        MessageBoxW(
            Some(owner),
            &HSTRING::from(message),
            &HSTRING::from(title),
            MB_OK | MB_ICONERROR,
        );
    }
}

fn confirm_box(owner: HWND, title: &str, message: &str) -> bool {
    let res = unsafe {
        MessageBoxW(
            Some(owner),
            &HSTRING::from(message),
            &HSTRING::from(title),
            MB_YESNO | MB_ICONWARNING,
        )
    };
    res.0 == IDYES.0
}

fn loword(val: usize) -> u16 {
    (val & 0xFFFF) as u16
}

fn hiword(val: usize) -> u16 {
    ((val >> 16) & 0xFFFF) as u16
}

pub fn format_protection_status_label(
    realtime_active: bool,
    dir_inherit_acl: bool,
    etw_active: bool,
    se_debug_enabled: bool,
) -> String {
    if !realtime_active {
        return "○ 实时防护: 已暂停".to_string();
    }
    let acl_mode = if dir_inherit_acl { "目录ACL" } else { "单文件ACL" };
    let proc_mode = if etw_active { "ETW" } else { "轮询兜底" };
    if se_debug_enabled {
        format!("● 实时防护: 运行中 ({} + {} + SeDebug)", acl_mode, proc_mode)
    } else {
        format!("● 实时防护: 运行中 ({} + {})", acl_mode, proc_mode)
    }
}

const ALL_BLOCK_ACTIONS: [BlockAction; 12] = [
    BlockAction::ProcessTerminated,
    BlockAction::ScriptHostTerminated,
    BlockAction::AclTamperCommandBlocked,
    BlockAction::FileAclBlocked,
    BlockAction::ReadLockApplied,
    BlockAction::ReadLockHealed,
    BlockAction::AclTamperedHealed,
    BlockAction::WhitelistTamperedRelocked,
    BlockAction::EscapedCopyBlocked,
    BlockAction::ProcessHollowingBlocked,
    BlockAction::Quarantined,
    BlockAction::Deleted,
];

fn match_block_action(action: &str) -> Option<BlockAction> {
    ALL_BLOCK_ACTIONS.iter().copied().find(|a| a.label() == action)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogRowTone {
    CriticalBlock,
    SelfHeal,
    LockApplied,
    Normal,
}

pub fn classify_log_row_tone(action: &str) -> LogRowTone {
    match match_block_action(action) {
        Some(
            BlockAction::ProcessTerminated
            | BlockAction::ScriptHostTerminated
            | BlockAction::AclTamperCommandBlocked
            | BlockAction::EscapedCopyBlocked
            | BlockAction::ProcessHollowingBlocked,
        ) => LogRowTone::CriticalBlock,
        Some(
            BlockAction::ReadLockHealed
            | BlockAction::AclTamperedHealed
            | BlockAction::WhitelistTamperedRelocked,
        ) => LogRowTone::SelfHeal,
        Some(
            BlockAction::FileAclBlocked
            | BlockAction::ReadLockApplied
            | BlockAction::Quarantined
            | BlockAction::Deleted,
        ) => LogRowTone::LockApplied,
        None => {
            if action.contains("内存注入") || action.contains("拦截") || action.contains("终止") {
                LogRowTone::CriticalBlock
            } else if action.contains("自愈") || action.contains("重锁") || action.contains("修复") {
                LogRowTone::SelfHeal
            } else {
                LogRowTone::Normal
            }
        }
    }
}

pub fn describe_block_action_label(action: &str) -> &'static str {
    if let Some(variant) = match_block_action(action) {
        return variant.description();
    }
    if action.contains("内存注入") {
        return BlockAction::ProcessHollowingBlocked.description();
    }
    "安全策略触发并记录拦截事件"
}

pub fn format_v11_status_label(
    realtime_active: bool,
    hollowing_enabled: bool,
    hollowing_active: bool,
    backup_privilege_enabled: bool,
) -> String {
    let hol_state = if !hollowing_enabled {
        "已关闭"
    } else if !realtime_active {
        "待启用"
    } else if hollowing_active {
        "运行中"
    } else {
        "受限(待ETW)"
    };
    let bak_state = if backup_privilege_enabled {
        "已启用"
    } else {
        "未提权"
    };
    format!(
        "WE-Guard v{} | 内存注入监控: {} | SeBackupPrivilege: {}",
        env!("CARGO_PKG_VERSION"),
        hol_state,
        bak_state
    )
}

pub fn format_status_bar_state(
    realtime_active: bool,
    etw_active: bool,
    se_debug_enabled: bool,
    backup_privilege_enabled: bool,
    hollowing_enabled: bool,
    hollowing_active: bool,
) -> String {
    let ver = env!("CARGO_PKG_VERSION");
    let bak_state = if backup_privilege_enabled { "已提权" } else { "未提权" };
    if realtime_active {
        let etw_tag = if etw_active { "ETW" } else { "轮询兜底" };
        let dbg_tag = if se_debug_enabled { "+SeDebug" } else { "" };
        let bak_tag = if backup_privilege_enabled { "+SeBackup" } else { "" };
        let hol_tag = if hollowing_active {
            "+内存防护"
        } else if hollowing_enabled {
            "+内存待ETW"
        } else {
            ""
        };
        format!(
            "v{} | 实时防护运行中 (ACL+{}{}{}{})",
            ver, etw_tag, dbg_tag, bak_tag, hol_tag
        )
    } else {
        let hol_state = if hollowing_enabled { "待启用" } else { "关闭" };
        format!(
            "v{} | 实时防护已暂停 (SeBackup:{} | 内存防护:{})",
            ver, bak_state, hol_state
        )
    }
}

pub fn format_process_blocked_alert(entry: &BlockLogEntry) -> (String, String) {
    let title = match match_block_action(&entry.action) {
        Some(BlockAction::EscapedCopyBlocked) => "【高危】已阻断脱管复制执行企图",
        Some(BlockAction::ProcessHollowingBlocked) => "【高危】已阻断内存注入 / 进程镂空攻击",
        Some(BlockAction::AclTamperCommandBlocked) => "已阻断 ACL 提权/拆锁命令",
        Some(BlockAction::WhitelistTamperedRelocked) => "白名单文件哈希变更已重锁",
        Some(BlockAction::ReadLockHealed) => "文件级锁读被篡改 — 已自动自愈",
        _ if entry.action.contains("内存注入") => "【高危】已阻断内存注入 / 进程镂空攻击",
        _ => "已拦截违规执行企图",
    };
    let body = if entry.details.trim().is_empty() {
        format!("{} ({})\n{}", entry.process_name, entry.action, entry.target_path)
    } else {
        format!(
            "{} ({})\n{}\n{}",
            entry.process_name, entry.action, entry.target_path, entry.details
        )
    };
    (title.to_string(), body)
}

pub fn format_acl_tampered_alert(path: &Path, restored: bool, details: &str) -> (String, String) {
    let is_read_lock = details.contains("FILE_READ_DATA") || details.contains("锁读");
    let title = if is_read_lock {
        if restored {
            "高危告警：文件级锁读 ACL 被篡改（已自动自愈重锁）".to_string()
        } else {
            "高危告警：文件级锁读 ACL 被篡改且自愈失败".to_string()
        }
    } else if restored {
        "高危告警：ACL 被外部篡改（已自动自愈重锁）".to_string()
    } else {
        "高危告警：防执行 ACL 遭到篡改且自愈失败".to_string()
    };
    let detail_part = details.trim();
    let body = if detail_part.is_empty() {
        path.display().to_string()
    } else {
        format!("{}\n{}", path.display(), detail_part)
    };
    (title, body)
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if b < MB {
        format!("{:.1} KB", b / KB)
    } else if b < GB {
        format!("{:.2} MB", b / MB)
    } else {
        format!("{:.2} GB", b / GB)
    }
}

pub fn sort_item_indices(items: &[DetectedItem], indices: &mut [usize], col: usize, asc: bool) {
    indices.sort_by(|&a_idx, &b_idx| {
        let a = &items[a_idx];
        let b = &items[b_idx];
        let ord = match col {
            0 => a.status.label().cmp(b.status.label()),
            1 => a
                .wallpaper_display()
                .to_lowercase()
                .cmp(&b.wallpaper_display().to_lowercase()),
            2 => a
                .file_name
                .to_lowercase()
                .cmp(&b.file_name.to_lowercase()),
            3 => a.category.label().cmp(b.category.label()),
            4 => a.signature.label().cmp(&b.signature.label()),
            5 => a.size_bytes.cmp(&b.size_bytes),
            6 => a.modified_epoch_secs.cmp(&b.modified_epoch_secs),
            _ => normalize_path_key(&a.path).cmp(&normalize_path_key(&b.path)),
        };
        if asc {
            ord
        } else {
            ord.reverse()
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SignatureStatus;

    fn make_item(name: &str, size: u64, epoch: i64, status: ItemStatus) -> DetectedItem {
        DetectedItem {
            id: name.to_string(),
            path: PathBuf::from(format!(r"C:\Test\{}", name)),
            file_name: name.to_string(),
            extension: "exe".to_string(),
            wallpaper_id: "123".to_string(),
            wallpaper_title: "Demo".to_string(),
            wallpaper_type: "scene".to_string(),
            category: FileCategory::PeExecutable,
            status,
            sha256: "00".to_string(),
            signature: SignatureStatus::Unsigned,
            size_bytes: size,
            modified_at: "2026-12-02 10:00:00".to_string(),
            modified_epoch_secs: epoch,
            is_hidden_or_system: false,
            acl_blocked: true,
            detected_at: "2026-12-02 10:00:00".to_string(),
        }
    }

    #[test]
    fn test_dpi_scaling_and_byte_formatting() {
        assert_eq!(scale_dpi(100, 96), 100);
        assert_eq!(scale_dpi(100, 144), 150);
        assert_eq!(scale_dpi(100, 192), 200);
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(1_572_864), "1.50 MB");
    }

    #[test]
    fn test_sort_item_indices() {
        let items = vec![
            make_item("b.exe", 300, 10, ItemStatus::Blocked),
            make_item("a.exe", 100, 20, ItemStatus::Allowed),
        ];
        let mut idx = vec![0, 1];
        sort_item_indices(&items, &mut idx, 5, true); // size asc
        assert_eq!(idx, vec![1, 0]);
        sort_item_indices(&items, &mut idx, 2, false); // filename desc
        assert_eq!(idx, vec![0, 1]);
    }

    #[test]
    fn test_format_acl_tampered_alert() {
        let p = Path::new(r"C:\Test\431960\evil.exe");
        let (t1, b1) = format_acl_tampered_alert(p, true, "已补回 Deny FILE_EXECUTE");
        assert!(t1.contains("已自动自愈重锁"));
        assert!(b1.contains("evil.exe"));
        assert!(b1.contains("已补回 Deny FILE_EXECUTE"));

        let (t2, b2) = format_acl_tampered_alert(p, false, "");
        assert!(t2.contains("自愈失败"));
        assert_eq!(b2, r"C:\Test\431960\evil.exe");

        let (t3, _) = format_acl_tampered_alert(p, true, "FILE_READ_DATA 锁读 ACL 被清空");
        assert!(t3.contains("锁读"));
        assert!(t3.contains("已自动自愈重锁"));
    }

    #[test]
    fn test_v11_status_and_alerts() {
        let s1 = format_v11_status_label(true, true, true, true);
        assert!(s1.contains("1.1.0"));
        assert!(s1.contains("运行中"));
        assert!(s1.contains("已启用"));

        let s2 = format_v11_status_label(true, true, false, false);
        assert!(s2.contains("受限"));
        assert!(s2.contains("未提权"));

        let bar = format_status_bar_state(true, true, true, true, true, true);
        assert!(bar.contains("v1.1.0"));
        assert!(bar.contains("ETW"));
        assert!(bar.contains("SeDebug"));
        assert!(bar.contains("SeBackup"));
        assert!(bar.contains("内存防护"));

        let entry_copy = BlockLogEntry {
            id: "1".to_string(),
            timestamp: "2026-12-06 12:00:00".to_string(),
            source: "ETW".to_string(),
            action: BlockAction::EscapedCopyBlocked.label().to_string(),
            process_name: "copy.exe".to_string(),
            pid: 42,
            target_path: r"C:\Temp\evil_copy.exe".to_string(),
            command_line: "evil_copy.exe".to_string(),
            details: "SHA256 命中".to_string(),
        };
        let (tc, bc) = format_process_blocked_alert(&entry_copy);
        assert!(tc.contains("脱管"));
        assert!(bc.contains("copy.exe"));

        let entry_hol = BlockLogEntry {
            action: BlockAction::ProcessHollowingBlocked.label().to_string(),
            ..entry_copy.clone()
        };
        let (th, _) = format_process_blocked_alert(&entry_hol);
        assert!(th.contains("内存注入"));

        assert_eq!(
            classify_log_row_tone(BlockAction::EscapedCopyBlocked.label()),
            LogRowTone::CriticalBlock
        );
        assert_eq!(
            classify_log_row_tone(BlockAction::ReadLockHealed.label()),
            LogRowTone::SelfHeal
        );
        assert_eq!(
            classify_log_row_tone(BlockAction::ReadLockApplied.label()),
            LogRowTone::LockApplied
        );
        assert_eq!(
            describe_block_action_label(BlockAction::ReadLockHealed.label()),
            BlockAction::ReadLockHealed.description()
        );
        assert_eq!(
            describe_block_action_label("内存注入拦截(进程已退出或受限)"),
            BlockAction::ProcessHollowingBlocked.description()
        );
    }
}
