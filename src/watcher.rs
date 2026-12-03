use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use windows::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, ERROR_NOTIFY_ENUM_DIR, ERROR_OPERATION_ABORTED, HANDLE,
    WAIT_OBJECT_0,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED,
    FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_ATTRIBUTES,
    FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
    FILE_NOTIFY_CHANGE_SECURITY, FILE_NOTIFY_CHANGE_SIZE, FILE_NOTIFY_INFORMATION,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, ReadDirectoryChangesW,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Threading::{
    CreateEventW, INFINITE, ResetEvent, SetEvent, WaitForMultipleObjects,
};
use windows::core::PCWSTR;

const WATCHER_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub enum FsWatchEvent {
    AddedOrModified { path: PathBuf, is_rename_new: bool },
    Removed { path: PathBuf },
    DirAddedOrRenamed { dir: PathBuf },
    DirModified { dir: PathBuf },
    Overflow { dir: PathBuf },
    Error { dir: PathBuf, message: String },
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

struct DirWatcherHandle {
    dir_handle_raw: usize,
    stop_event_raw: usize,
    thread: Option<JoinHandle<()>>,
}

/// Manages asynchronous recursive `ReadDirectoryChangesW` watchers across all watched directories
/// and forwards parsed filesystem events to a dedicated dispatcher thread.
pub struct DirWatcher {
    stop_flag: Arc<AtomicBool>,
    dir_watchers: Vec<DirWatcherHandle>,
    processor_thread: Option<JoinHandle<()>>,
}

impl DirWatcher {
    /// Starts watching every directory in `dirs` recursively.
    /// `on_event` is invoked sequentially on a dedicated background dispatcher thread so callers
    /// can safely run file inspection, SHA-256 verification, and ACL enforcement without stalling
    /// the kernel notification buffers.
    pub fn start<F>(dirs: &[PathBuf], on_event: F) -> Result<Self, String>
    where
        F: Fn(FsWatchEvent) + Send + Sync + 'static,
    {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<FsWatchEvent>();
        let handler = Arc::new(on_event);

        let stop_for_proc = Arc::clone(&stop_flag);
        let handler_for_proc = Arc::clone(&handler);
        let processor_thread = thread::Builder::new()
            .name("we-watcher-dispatch".to_string())
            .spawn(move || {
                dispatch_loop(rx, stop_for_proc, handler_for_proc);
            })
            .map_err(|e| format!("Failed to spawn watcher dispatcher thread: {}", e))?;

        let mut dir_watchers = Vec::new();
        for dir in dirs {
            if !dir.is_dir() {
                continue;
            }
            match spawn_dir_watcher(dir.clone(), Arc::clone(&stop_flag), tx.clone()) {
                Ok(h) => dir_watchers.push(h),
                Err(msg) => {
                    let _ = tx.send(FsWatchEvent::Error {
                        dir: dir.clone(),
                        message: msg,
                    });
                }
            }
        }

        Ok(Self {
            stop_flag,
            dir_watchers,
            processor_thread: Some(processor_thread),
        })
    }

    pub fn stop(&mut self) {
        if self.stop_flag.swap(true, Ordering::SeqCst) {
            return;
        }

        for w in &self.dir_watchers {
            if w.stop_event_raw != 0 {
                unsafe {
                    let _ = SetEvent(HANDLE(w.stop_event_raw as *mut std::ffi::c_void));
                }
            }
            if w.dir_handle_raw != 0 {
                unsafe {
                    let _ = CancelIoEx(
                        HANDLE(w.dir_handle_raw as *mut std::ffi::c_void),
                        None,
                    );
                }
            }
        }

        for w in &mut self.dir_watchers {
            if let Some(t) = w.thread.take() {
                let _ = t.join();
            }
        }
        self.dir_watchers.clear();

        if let Some(t) = self.processor_thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for DirWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

fn dispatch_loop(
    rx: mpsc::Receiver<FsWatchEvent>,
    stop_flag: Arc<AtomicBool>,
    handler: Arc<dyn Fn(FsWatchEvent) + Send + Sync>,
) {
    while !stop_flag.load(Ordering::SeqCst) {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(ev) => {
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                handler(ev);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn spawn_dir_watcher(
    dir: PathBuf,
    stop_flag: Arc<AtomicBool>,
    tx: mpsc::Sender<FsWatchEvent>,
) -> Result<DirWatcherHandle, String> {
    let wide: Vec<u16> = dir
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let dir_handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_LIST_DIRECTORY.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            None,
        )
    }
    .map_err(|e| format!("无法打开监听目录 {}: {}", dir.display(), e))?;

    let stop_event = unsafe { CreateEventW(None, true, false, None) }.map_err(|e| {
        unsafe {
            let _ = CloseHandle(dir_handle);
        }
        format!("CreateEventW(stop) failed: {}", e)
    })?;

    let io_event = unsafe { CreateEventW(None, true, false, None) }.map_err(|e| {
        unsafe {
            let _ = CloseHandle(stop_event);
            let _ = CloseHandle(dir_handle);
        }
        format!("CreateEventW(io) failed: {}", e)
    })?;

    let dir_handle_raw = dir_handle.0 as usize;
    let stop_event_raw = stop_event.0 as usize;
    let io_event_raw = io_event.0 as usize;

    let thread = thread::Builder::new()
        .name("we-dir-watch".to_string())
        .spawn(move || {
            let dir_h = HANDLE(dir_handle_raw as *mut std::ffi::c_void);
            let stop_h = HANDLE(stop_event_raw as *mut std::ffi::c_void);
            let io_h = HANDLE(io_event_raw as *mut std::ffi::c_void);
            let _dir_guard = HandleGuard(dir_h);
            let _stop_guard = HandleGuard(stop_h);
            let _io_guard = HandleGuard(io_h);

            let mut buf = vec![0u32; WATCHER_BUFFER_BYTES.div_ceil(4)];
            let notify_filter = FILE_NOTIFY_CHANGE_FILE_NAME
                | FILE_NOTIFY_CHANGE_DIR_NAME
                | FILE_NOTIFY_CHANGE_ATTRIBUTES
                | FILE_NOTIFY_CHANGE_SIZE
                | FILE_NOTIFY_CHANGE_LAST_WRITE
                | FILE_NOTIFY_CHANGE_SECURITY;

            while !stop_flag.load(Ordering::SeqCst) {
                unsafe {
                    let _ = ResetEvent(io_h);
                }
                let mut overlapped = OVERLAPPED {
                    hEvent: io_h,
                    ..Default::default()
                };
                let mut bytes_returned: u32 = 0;

                let issued = unsafe {
                    ReadDirectoryChangesW(
                        dir_h,
                        buf.as_mut_ptr().cast(),
                        (buf.len() * 4) as u32,
                        true,
                        notify_filter,
                        Some(&mut bytes_returned),
                        Some(&mut overlapped),
                        None,
                    )
                };

                if let Err(err) = issued {
                    let code = err.code().0 as u32;
                    // HRESULT_FROM_WIN32(ERROR_IO_PENDING) or raw ERROR_IO_PENDING
                    if code != ERROR_IO_PENDING.0 && !is_win32_hresult(code, ERROR_IO_PENDING.0) {
                        if !stop_flag.load(Ordering::SeqCst) {
                            let _ = tx.send(FsWatchEvent::Error {
                                dir: dir.clone(),
                                message: format!("ReadDirectoryChangesW 失败: {}", err),
                            });
                        }
                        break;
                    }
                }

                let wait_handles = [stop_h, io_h];
                let wait_res = unsafe { WaitForMultipleObjects(&wait_handles, false, INFINITE) };
                if wait_res == WAIT_OBJECT_0 || stop_flag.load(Ordering::SeqCst) {
                    unsafe {
                        let _ = CancelIoEx(dir_h, Some(&overlapped));
                    }
                    break;
                }

                let mut transferred: u32 = 0;
                let res = unsafe { GetOverlappedResult(dir_h, &overlapped, &mut transferred, false) };
                match res {
                    Ok(()) => {
                        if transferred == 0 {
                            let _ = tx.send(FsWatchEvent::Overflow { dir: dir.clone() });
                            continue;
                        }
                        let byte_slice = unsafe {
                            std::slice::from_raw_parts(
                                buf.as_ptr() as *const u8,
                                (transferred as usize).min(buf.len() * 4),
                            )
                        };
                        for ev in parse_notify_buffer(&dir, byte_slice) {
                            let _ = tx.send(ev);
                        }
                    }
                    Err(err) => {
                        let code = err.code().0 as u32;
                        if stop_flag.load(Ordering::SeqCst)
                            || is_win32_hresult(code, ERROR_OPERATION_ABORTED.0)
                        {
                            break;
                        }
                        if is_win32_hresult(code, ERROR_NOTIFY_ENUM_DIR.0) {
                            let _ = tx.send(FsWatchEvent::Overflow { dir: dir.clone() });
                            continue;
                        }
                        let _ = tx.send(FsWatchEvent::Error {
                            dir: dir.clone(),
                            message: format!("GetOverlappedResult 失败: {}", err),
                        });
                        break;
                    }
                }
            }
        })
        .map_err(|e| {
            unsafe {
                let _ = CloseHandle(io_event);
                let _ = CloseHandle(stop_event);
                let _ = CloseHandle(dir_handle);
            }
            format!("Failed to spawn directory watcher thread: {}", e)
        })?;

    Ok(DirWatcherHandle {
        dir_handle_raw,
        stop_event_raw,
        thread: Some(thread),
    })
}

fn is_win32_hresult(code: u32, win32_err: u32) -> bool {
    code == win32_err || code == (0x8007_0000 | (win32_err & 0xFFFF))
}

fn parse_notify_buffer(root_dir: &Path, buf: &[u8]) -> Vec<FsWatchEvent> {
    let mut events = Vec::new();
    let mut offset = 0usize;
    let fixed_size = std::mem::size_of::<FILE_NOTIFY_INFORMATION>();
    let name_field_offset = std::mem::offset_of!(FILE_NOTIFY_INFORMATION, FileName);

    while offset + fixed_size <= buf.len() {
        let info = unsafe { &*(buf.as_ptr().add(offset) as *const FILE_NOTIFY_INFORMATION) };
        let name_bytes = info.FileNameLength as usize;
        if name_bytes > 0
            && offset + name_field_offset + name_bytes <= buf.len()
            && name_bytes % 2 == 0
        {
            let name_ptr = unsafe { buf.as_ptr().add(offset + name_field_offset) as *const u16 };
            let wide_slice = unsafe { std::slice::from_raw_parts(name_ptr, name_bytes / 2) };
            let rel_name = OsString::from_wide(wide_slice);
            let full_path = root_dir.join(rel_name);

            if info.Action == FILE_ACTION_REMOVED || info.Action == FILE_ACTION_RENAMED_OLD_NAME {
                events.push(FsWatchEvent::Removed { path: full_path });
            } else if info.Action == FILE_ACTION_ADDED
                || info.Action == FILE_ACTION_MODIFIED
                || info.Action == FILE_ACTION_RENAMED_NEW_NAME
            {
                let is_rename_new = info.Action == FILE_ACTION_RENAMED_NEW_NAME;
                if full_path.is_dir() {
                    if info.Action == FILE_ACTION_ADDED || is_rename_new {
                        events.push(FsWatchEvent::DirAddedOrRenamed { dir: full_path });
                    } else if info.Action == FILE_ACTION_MODIFIED {
                        events.push(FsWatchEvent::DirModified { dir: full_path });
                    }
                } else {
                    events.push(FsWatchEvent::AddedOrModified {
                        path: full_path,
                        is_rename_new,
                    });
                }
            }
        }

        if info.NextEntryOffset == 0 {
            break;
        }
        let next = offset.saturating_add(info.NextEntryOffset as usize);
        if next <= offset {
            break;
        }
        offset = next;
    }

    events
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Mutex;

    #[test]
    fn test_watcher_detects_create_rename_and_remove() {
        let root = std::env::temp_dir().join(format!(
            "we_exec_guard_watch_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let captured: Arc<Mutex<Vec<FsWatchEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);

        let mut watcher = DirWatcher::start(&[root.clone()], move |ev| {
            if let Ok(mut g) = captured_clone.lock() {
                g.push(ev);
            }
        })
        .unwrap();

        thread::sleep(Duration::from_millis(80));
        let f1 = root.join("drop.txt");
        let f2 = root.join("renamed.bat");
        fs::write(&f1, b"echo 1").unwrap();
        thread::sleep(Duration::from_millis(80));
        fs::rename(&f1, &f2).unwrap();
        thread::sleep(Duration::from_millis(80));
        fs::remove_file(&f2).unwrap();
        thread::sleep(Duration::from_millis(120));

        watcher.stop();

        let list = captured.lock().unwrap();
        assert!(
            list.iter().any(|e| matches!(e, FsWatchEvent::AddedOrModified { path, .. } if path == &f2)),
            "Expected rename-new event for {:?}, got {:?}",
            f2,
            *list
        );
        assert!(
            list.iter().any(|e| matches!(e, FsWatchEvent::Removed { path } if path == &f2)),
            "Expected remove event for {:?}, got {:?}",
            f2,
            *list
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_watcher_detects_security_change() {
        let root = std::env::temp_dir().join(format!(
            "we_exec_guard_watch_sec_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let target = root.join("probe.exe");
        fs::write(&target, b"MZ").unwrap();

        let captured: Arc<Mutex<Vec<FsWatchEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);

        let mut watcher = DirWatcher::start(&[root.clone()], move |ev| {
            if let Ok(mut g) = captured_clone.lock() {
                g.push(ev);
            }
        })
        .unwrap();

        thread::sleep(Duration::from_millis(80));
        crate::acl::apply_file_block(&target).unwrap();
        thread::sleep(Duration::from_millis(120));

        watcher.stop();

        let list = captured.lock().unwrap();
        assert!(
            list.iter().any(|e| matches!(e, FsWatchEvent::AddedOrModified { path, .. } if path == &target)),
            "Expected FILE_NOTIFY_CHANGE_SECURITY AddedOrModified event for {:?}, got {:?}",
            target,
            *list
        );

        let _ = crate::acl::clear_file_block_acl(&target);
        let _ = fs::remove_dir_all(&root);
    }
}
