use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, POINT, WPARAM};
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIIF_WARNING, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, DestroyIcon, DestroyMenu, GetCursorPos, GetSystemMetrics, HICON,
    IDI_APPLICATION, IMAGE_ICON, LR_DEFAULTCOLOR, LR_SHARED, LoadIconW, LoadImageW, MF_CHECKED,
    MF_SEPARATOR, MF_STRING, MF_UNCHECKED, PostMessageW, RegisterWindowMessageW,
    SM_CXSMICON, SM_CYSMICON, SetForegroundWindow, SetMenuDefaultItem, TPM_NONOTIFY,
    TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu, WM_APP, WM_NULL,
};
use windows::core::{HSTRING, PCWSTR, Result, w};

pub const WM_APP_TRAY: u32 = WM_APP + 101;
pub const TRAY_ICON_UID: u32 = 1;
pub const IDI_APP_ICON_RES: usize = 1;

pub const IDM_TRAY_OPEN: u32 = 40001;
pub const IDM_TRAY_SCAN: u32 = 40002;
pub const IDM_TRAY_TOGGLE_GUARD: u32 = 40003;
pub const IDM_TRAY_TOGGLE_AUTOSTART: u32 = 40004;
pub const IDM_TRAY_EXIT: u32 = 40005;

pub const TRAY_APP_TITLE: &str = "Wallpaper Engine 可执行文件探测";
pub const TRAY_APP_VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn format_tray_tooltip(
    realtime_active: bool,
    watched_dirs: usize,
    detected_count: usize,
) -> String {
    let state = if realtime_active {
        "防护运行中"
    } else {
        "防护已暂停"
    };
    format!(
        "{} v{}\n状态: {} | 目录: {} | 检出: {}",
        TRAY_APP_TITLE, TRAY_APP_VERSION, state, watched_dirs, detected_count
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    OpenWindow,
    ScanNow,
    ToggleGuard,
    ToggleAutostart,
    ExitApp,
    None,
}

/// Manages the Windows notification area (system tray) icon, balloon tips, and context menu.
pub struct TrayIcon {
    hwnd: HWND,
    hicon: HICON,
    owns_icon: bool,
    added: bool,
    taskbar_created_msg: u32,
}

impl TrayIcon {
    /// Creates and registers the tray icon for `hwnd`.
    pub fn new(hwnd: HWND, hinstance: HINSTANCE) -> Result<Self> {
        let (hicon, owns_icon) = load_tray_icon(hinstance);
        let taskbar_created_msg = unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) };

        let mut tray = Self {
            hwnd,
            hicon,
            owns_icon,
            added: false,
            taskbar_created_msg,
        };
        tray.ensure_added();
        Ok(tray)
    }

    pub fn taskbar_created_msg(&self) -> u32 {
        self.taskbar_created_msg
    }

    /// Adds (or re-adds after Explorer restart) the tray icon.
    pub fn ensure_added(&mut self) {
        let mut nid = self.base_nid();
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_APP_TRAY;
        nid.hIcon = self.hicon;
        copy_utf16_fixed(&mut nid.szTip, &format!("{} v{}", TRAY_APP_TITLE, TRAY_APP_VERSION));

        let ok = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };
        self.added = ok.as_bool();
    }

    /// Re-registers the tray icon when `TaskbarCreated` is received.
    pub fn handle_taskbar_created(&mut self) {
        self.added = false;
        self.ensure_added();
    }

    /// Updates the hover tooltip with live protection state.
    pub fn update_tooltip(
        &mut self,
        realtime_active: bool,
        watched_dirs: usize,
        detected_count: usize,
    ) {
        if !self.added {
            self.ensure_added();
        }
        let tip = format_tray_tooltip(realtime_active, watched_dirs, detected_count);
        let mut nid = self.base_nid();
        nid.uFlags = NIF_TIP;
        copy_utf16_fixed(&mut nid.szTip, &tip);
        let _ = unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
    }

    /// Shows a Windows system tray balloon notification.
    pub fn show_balloon(&mut self, title: &str, message: &str, is_warning: bool) {
        if !self.added {
            self.ensure_added();
        }
        let mut nid = self.base_nid();
        nid.uFlags = NIF_INFO;
        nid.dwInfoFlags = if is_warning { NIIF_WARNING } else { NIIF_INFO };
        copy_utf16_fixed(&mut nid.szInfoTitle, title);
        copy_utf16_fixed(&mut nid.szInfo, message);
        let _ = unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
    }

    /// Displays the tray context menu at the cursor position and returns the chosen action.
    pub fn show_context_menu(&self, realtime_active: bool, autostart_enabled: bool) -> TrayCommand {
        unsafe {
            let Ok(hmenu) = CreatePopupMenu() else {
                return TrayCommand::None;
            };

            let open_text = HSTRING::from("打开主窗口");
            let scan_text = HSTRING::from("立即全量扫描");
            let guard_text = HSTRING::from("实时防护");
            let autostart_text = HSTRING::from("开机自启 (任务计划)");
            let exit_text = HSTRING::from("退出程序");

            let _ = AppendMenuW(hmenu, MF_STRING, IDM_TRAY_OPEN as usize, &open_text);
            let _ = AppendMenuW(hmenu, MF_STRING, IDM_TRAY_SCAN as usize, &scan_text);
            let guard_flags = MF_STRING
                | if realtime_active {
                    MF_CHECKED
                } else {
                    MF_UNCHECKED
                };
            let _ = AppendMenuW(
                hmenu,
                guard_flags,
                IDM_TRAY_TOGGLE_GUARD as usize,
                &guard_text,
            );
            let auto_flags = MF_STRING
                | if autostart_enabled {
                    MF_CHECKED
                } else {
                    MF_UNCHECKED
                };
            let _ = AppendMenuW(
                hmenu,
                auto_flags,
                IDM_TRAY_TOGGLE_AUTOSTART as usize,
                &autostart_text,
            );
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
            let _ = AppendMenuW(hmenu, MF_STRING, IDM_TRAY_EXIT as usize, &exit_text);
            let _ = SetMenuDefaultItem(hmenu, IDM_TRAY_OPEN, 0);

            let mut pt = POINT::default();
            let _ = GetCursorPos(&mut pt);
            let _ = SetForegroundWindow(self.hwnd);

            let cmd = TrackPopupMenu(
                hmenu,
                TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                pt.x,
                pt.y,
                Some(0),
                self.hwnd,
                None,
            );
            // Required per MSDN so subsequent tray clicks do not fail to dismiss the menu.
            let _ = PostMessageW(Some(self.hwnd), WM_NULL, WPARAM(0), LPARAM(0));
            let _ = DestroyMenu(hmenu);

            match cmd.0 as u32 {
                IDM_TRAY_OPEN => TrayCommand::OpenWindow,
                IDM_TRAY_SCAN => TrayCommand::ScanNow,
                IDM_TRAY_TOGGLE_GUARD => TrayCommand::ToggleGuard,
                IDM_TRAY_TOGGLE_AUTOSTART => TrayCommand::ToggleAutostart,
                IDM_TRAY_EXIT => TrayCommand::ExitApp,
                _ => TrayCommand::None,
            }
        }
    }

    /// Removes the icon from the system tray.
    pub fn remove(&mut self) {
        if self.added {
            let nid = self.base_nid();
            let _ = unsafe { Shell_NotifyIconW(NIM_DELETE, &nid) };
            self.added = false;
        }
    }

    fn base_nid(&self) -> NOTIFYICONDATAW {
        let mut nid = NOTIFYICONDATAW::default();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = TRAY_ICON_UID;
        nid
    }
}

impl Drop for TrayIcon {
    fn drop(&mut self) {
        self.remove();
        if self.owns_icon && !self.hicon.is_invalid() {
            let _ = unsafe { DestroyIcon(self.hicon) };
        }
    }
}

/// Loads the embedded shield icon scaled for small system tray dimensions,
/// falling back to `IDI_APPLICATION` if the resource is unavailable.
pub fn load_tray_icon(hinstance: HINSTANCE) -> (HICON, bool) {
    unsafe {
        let cx = GetSystemMetrics(SM_CXSMICON).max(16);
        let cy = GetSystemMetrics(SM_CYSMICON).max(16);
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
        if let Ok(handle) = LoadImageW(None, IDI_APPLICATION, IMAGE_ICON, cx, cy, LR_SHARED)
            && !handle.is_invalid()
        {
            return (HICON(handle.0), false);
        }
        let fallback = LoadIconW(None, IDI_APPLICATION).unwrap_or_default();
        (fallback, false)
    }
}

/// Copies a Rust UTF-8 string into a fixed-size UTF-16 Win32 buffer,
/// preserving valid UTF-16 surrogate pairs and guaranteeing a NUL terminator.
pub fn copy_utf16_fixed<const N: usize>(dest: &mut [u16; N], text: &str) {
    dest.fill(0);
    if N <= 1 {
        return;
    }
    let max_units = N - 1;
    let mut len = 0usize;
    for unit in text.encode_utf16() {
        if len >= max_units {
            break;
        }
        dest[len] = unit;
        len += 1;
    }
    // Avoid leaving a dangling high surrogate if truncation cut inside a surrogate pair.
    if len == max_units && len > 0 && (0xD800..=0xDBFF).contains(&dest[len - 1]) {
        dest[len - 1] = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::{TRAY_APP_VERSION, copy_utf16_fixed, format_tray_tooltip};

    #[test]
    fn test_format_tray_tooltip_v11_fits_sz_tip() {
        let tip = format_tray_tooltip(true, 2, 19);
        assert!(tip.contains(&format!("v{}", TRAY_APP_VERSION)));
        assert!(tip.contains("防护运行中"));
        assert!(tip.encode_utf16().count() < 128);
    }

    #[test]
    fn test_copy_utf16_fixed_truncation_and_surrogate_safety() {
        let mut buf = [0u16; 6];
        copy_utf16_fixed(&mut buf, "防护ABC");
        assert_eq!(buf[5], 0);
        assert_eq!(String::from_utf16_lossy(&buf[..5]), "防护ABC");

        // Surrogate pair '🛡' takes 2 UTF-16 code units.
        let mut small = [0u16; 4]; // max 3 units
        copy_utf16_fixed(&mut small, "AB🛡");
        assert_eq!(small[3], 0);
        // Must drop the partial high surrogate at index 2.
        assert_eq!(small[2], 0);
        assert_eq!(String::from_utf16_lossy(&small[..2]), "AB");
    }
}
