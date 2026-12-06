#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod acl;
mod config;
mod discovery;
mod engine;
mod etw_guard;
mod quarantine;
mod scanner;
mod scheduler;
mod tray;
mod ui;
mod watcher;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError, HANDLE,
};
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
use windows::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
use windows::Win32::System::Threading::CreateMutexW;
use windows::core::w;

use crate::config::{AppConfig, BlockLogEntry, DetectedItem, QuarantineRecord};
use crate::engine::{GuardEngine, StoragePaths};
use crate::ui::{GuardUiBackend, UiEventBridge, run_gui, run_gui_with_options, wakeup_existing_instance};

#[derive(Debug, Clone, PartialEq, Eq)]
enum LaunchMode {
    Gui {
        minimized: bool,
    },
    CliScan {
        extra_dirs: Vec<PathBuf>,
        include_dlls: bool,
    },
    SmokeTest,
    PreviewScan {
        auto_close_ms: Option<u32>,
    },
    AutostartOn,
    AutostartOff,
    Help,
}

fn parse_cli_args<I>(args: I) -> LaunchMode
where
    I: IntoIterator<Item = String>,
{
    let list: Vec<String> = args.into_iter().collect();
    let mut minimized = false;
    let mut cli_scan = false;
    let mut smoke_test = false;
    let mut preview_scan = false;
    let mut autostart_on = false;
    let mut autostart_off = false;
    let mut help = false;
    let mut include_dlls = true;
    let mut extra_dirs = Vec::new();
    let mut auto_close_ms = None;

    let mut i = 0usize;
    while i < list.len() {
        let arg = list[i].as_str();
        match arg {
            "--minimized" | "-m" => minimized = true,
            "--cli-scan" => cli_scan = true,
            "--smoke-test" => smoke_test = true,
            "--preview-scan" => preview_scan = true,
            "--autostart-on" => {
                autostart_on = true;
                autostart_off = false;
            }
            "--autostart-off" => {
                autostart_off = true;
                autostart_on = false;
            }
            "--no-dll" => include_dlls = false,
            "--help" | "-h" | "/?" => help = true,
            "--dir" => {
                if let Some(next) = list.get(i + 1) {
                    extra_dirs.push(PathBuf::from(next));
                    i += 1;
                }
            }
            "--auto-close-ms" => {
                if let Some(next) = list.get(i + 1)
                    && let Ok(ms) = next.parse::<u32>()
                {
                    auto_close_ms = Some(ms);
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }

    if help {
        LaunchMode::Help
    } else if autostart_on {
        LaunchMode::AutostartOn
    } else if autostart_off {
        LaunchMode::AutostartOff
    } else if smoke_test {
        LaunchMode::SmokeTest
    } else if cli_scan {
        LaunchMode::CliScan {
            extra_dirs,
            include_dlls,
        }
    } else if preview_scan {
        LaunchMode::PreviewScan { auto_close_ms }
    } else {
        LaunchMode::Gui { minimized }
    }
}

struct ComApartmentGuard(bool);

impl ComApartmentGuard {
    fn init() -> Self {
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        Self(hr.is_ok())
    }
}

impl Drop for ComApartmentGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe {
                CoUninitialize();
            }
        }
    }
}

struct SingleInstanceMutex(HANDLE);

impl Drop for SingleInstanceMutex {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

enum InstanceAcquireResult {
    Acquired(SingleInstanceMutex),
    AlreadyRunning,
    Failed(String),
}

fn acquire_single_instance_mutex() -> InstanceAcquireResult {
    unsafe {
        match CreateMutexW(None, false, w!(r"Global\WEExecGuard_SingleInstance")) {
            Ok(handle) => {
                if GetLastError() == ERROR_ALREADY_EXISTS {
                    let _ = CloseHandle(handle);
                    return InstanceAcquireResult::AlreadyRunning;
                }
                InstanceAcquireResult::Acquired(SingleInstanceMutex(handle))
            }
            Err(err) => {
                if err.code() == ERROR_ACCESS_DENIED.to_hresult() {
                    return InstanceAcquireResult::AlreadyRunning;
                }
                // Fallback to session-local mutex if Global namespace is unavailable.
                match CreateMutexW(None, false, w!(r"Local\WEExecGuard_SingleInstance")) {
                    Ok(handle) => {
                        if GetLastError() == ERROR_ALREADY_EXISTS {
                            let _ = CloseHandle(handle);
                            return InstanceAcquireResult::AlreadyRunning;
                        }
                        InstanceAcquireResult::Acquired(SingleInstanceMutex(handle))
                    }
                    Err(e2) => InstanceAcquireResult::Failed(format!(
                        "创建单实例互斥锁失败: {} / {}",
                        err, e2
                    )),
                }
            }
        }
    }
}

impl GuardUiBackend for GuardEngine {
    fn snapshot_config(&self) -> AppConfig {
        self.get_config()
    }

    fn snapshot_items(&self) -> Vec<DetectedItem> {
        self.get_items()
    }

    fn snapshot_block_logs(&self) -> Vec<BlockLogEntry> {
        self.get_block_logs()
    }

    fn list_quarantine(&self) -> Result<Vec<QuarantineRecord>, String> {
        GuardEngine::list_quarantine(self)
    }

    fn is_protection_active(&self) -> bool {
        GuardEngine::is_protection_active(self)
    }

    fn is_etw_active(&self) -> bool {
        GuardEngine::is_etw_active(self)
    }

    fn is_se_debug_enabled(&self) -> bool {
        GuardEngine::is_se_debug_enabled(self)
    }

    fn is_backup_privilege_enabled(&self) -> bool {
        GuardEngine::is_backup_privilege_enabled(self)
    }

    fn is_hollowing_guard_active(&self) -> bool {
        GuardEngine::is_hollowing_guard_active(self)
    }

    fn is_autostart_enabled(&self) -> Result<bool, String> {
        scheduler::is_autostart_enabled()
    }

    fn add_watched_dir(&self, dir: &str) -> Result<bool, String> {
        GuardEngine::add_watched_dir(self, Path::new(dir))
    }

    fn remove_watched_dir(&self, dir: &str) -> Result<bool, String> {
        GuardEngine::remove_watched_dir(self, Path::new(dir), true)
    }

    fn auto_discover_dirs(&self) -> Result<Vec<String>, String> {
        let res = self.discover_workshop_dirs(true);
        Ok(res
            .workshop_431960_dirs
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect())
    }

    fn scan_all(&self) -> Result<Vec<DetectedItem>, String> {
        Ok(GuardEngine::scan_all(self))
    }

    fn set_realtime_protection(&self, enabled: bool) -> Result<(), String> {
        if enabled {
            self.start_protection()?;
            if !self.get_config().dir_inherit_acl {
                let _ = GuardEngine::scan_all(self);
            }
            Ok(())
        } else {
            self.pause_protection(true)
        }
    }

    fn set_dir_inherit_acl(&self, enabled: bool) -> Result<(), String> {
        GuardEngine::set_dir_inherit_acl(self, enabled)
    }

    fn set_include_dlls(&self, include_dlls: bool) -> Result<(), String> {
        self.update_preferences(Some(include_dlls), None, None, None, None)
    }

    fn set_deny_read_on_executables(&self, enabled: bool) -> Result<(), String> {
        GuardEngine::set_deny_read_on_executables(self, enabled)
    }

    fn set_hash_chase_enabled(&self, enabled: bool) -> Result<(), String> {
        GuardEngine::set_hash_chase_enabled(self, enabled)
    }

    fn set_hollowing_guard_enabled(&self, enabled: bool) -> Result<(), String> {
        GuardEngine::set_hollowing_guard_enabled(self, enabled)
    }

    fn set_autostart(&self, enabled: bool) -> Result<(), String> {
        if enabled {
            scheduler::register_autostart(None)
        } else {
            scheduler::unregister_autostart()
        }
    }

    fn recycle_items(&self, paths: &[PathBuf]) -> Result<usize, String> {
        batch_op(paths, |p| self.recycle_item(p))
    }

    fn delete_items_permanently(&self, paths: &[PathBuf]) -> Result<usize, String> {
        batch_op(paths, |p| self.delete_item_permanently(p))
    }

    fn quarantine_items(&self, paths: &[PathBuf]) -> Result<usize, String> {
        batch_op(paths, |p| self.quarantine_item(p, "用户手动隔离").map(|_| ()))
    }

    fn restore_quarantine(&self, ids: &[String]) -> Result<usize, String> {
        batch_op(ids, |id| self.restore_quarantined_item(id).map(|_| ()))
    }

    fn delete_quarantine(&self, ids: &[String]) -> Result<usize, String> {
        batch_op(ids, |id| self.delete_quarantined_item(id))
    }

    fn whitelist_items(&self, paths: &[PathBuf]) -> Result<usize, String> {
        batch_op(paths, |p| self.allow_item(p, "用户手动放行").map(|_| ()))
    }

    fn unwhitelist_items(&self, paths: &[PathBuf]) -> Result<usize, String> {
        batch_op(paths, |p| self.revoke_allow(p))
    }

    fn clear_block_logs(&self) -> Result<(), String> {
        GuardEngine::clear_block_logs(self)
    }

    fn shutdown(&self, restore_dir_acl: bool) {
        GuardEngine::shutdown(self);
        if restore_dir_acl {
            let _ = self.restore_all_acls();
        }
    }
}

fn batch_op<T, F>(items: &[T], mut f: F) -> Result<usize, String>
where
    F: FnMut(&T) -> Result<(), String>,
{
    let mut ok_count = 0usize;
    let mut errors = Vec::new();
    for item in items {
        match f(item) {
            Ok(()) => ok_count += 1,
            Err(e) => errors.push(e),
        }
    }
    if errors.is_empty() {
        Ok(ok_count)
    } else {
        Err(errors.join("\n"))
    }
}

fn attach_parent_console_if_present() {
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

fn print_help() {
    println!(
        "Wallpaper Engine 可执行文件探测 v{} (we-exec-guard)",
        env!("CARGO_PKG_VERSION")
    );
    println!("用法:");
    println!("  we-exec-guard.exe                   打开原生 Win32 主界面并驻留系统托盘");
    println!("  we-exec-guard.exe --minimized       托盘静默后台启动（供计划任务自启使用）");
    println!("  we-exec-guard.exe --cli-scan        只读命令行探测 Steam 431960 与可执行文件");
    println!("  we-exec-guard.exe --smoke-test      在隔离临时目录运行自检（含原生窗口创建测试）");
    println!("  we-exec-guard.exe --preview-scan    只读预览模式打开主界面（不写入 ACL/配置）");
    println!("  we-exec-guard.exe --autostart-on    静默注册登录 0 延迟最高权限计划任务");
    println!("  we-exec-guard.exe --autostart-off   静默移除计划任务自启项");
}

fn run_cli_scan(extra_dirs: &[PathBuf], include_dlls: bool) -> ExitCode {
    let disc = discovery::discover_workshop_dirs();
    println!("=== Steam / Wallpaper Engine 431960 自动探测 (只读模式) ===");
    println!("Steam 安装目录 ({}):", disc.steam_paths.len());
    for p in &disc.steam_paths {
        println!("  - {}", p.display());
    }
    println!("Steam 库目录 ({}):", disc.library_folders.len());
    for p in &disc.library_folders {
        println!("  - {}", p.display());
    }
    println!("431960 创意工坊目录 ({}):", disc.workshop_431960_dirs.len());
    for p in &disc.workshop_431960_dirs {
        println!("  - {}", p.display());
    }

    let mut cfg = AppConfig {
        include_dlls,
        realtime_protection: false,
        ..Default::default()
    };
    for d in &disc.workshop_431960_dirs {
        cfg.add_watched_dir(&d.to_string_lossy());
    }
    for d in extra_dirs {
        cfg.add_watched_dir(&d.to_string_lossy());
    }

    let items = scanner::scan_all_dirs(&cfg.watched_dirs, &cfg);
    println!("\n=== 检出可执行/脚本文件 ({} 项) ===", items.len());
    for item in &items {
        println!(
            "[{}] {} | {} | {} | {} | {}",
            item.category.label(),
            item.wallpaper_display(),
            item.file_name,
            item.signature.label(),
            ui::format_bytes(item.size_bytes),
            item.path.display()
        );
    }
    ExitCode::SUCCESS
}

fn run_smoke_test() -> ExitCode {
    println!("=== WEExecGuard v{} Smoke Test ===", env!("CARGO_PKG_VERSION"));
    let base = std::env::temp_dir().join(format!("we_guard_smoke_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let result = (|| -> Result<(), String> {
        let watched = base.join("431960");
        let wp = watched.join("9990001");
        fs::create_dir_all(&wp).map_err(|e| e.to_string())?;
        fs::write(
            wp.join("project.json"),
            r#"{"title":"SmokeTest Wallpaper","type":"application"}"#,
        )
        .map_err(|e| e.to_string())?;

        // Create harmless minimal MZ+PE header disguised as .jpg for scanner verification
        let disguised = wp.join("preview.jpg");
        let mut pe = vec![0u8; 0x90];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        fs::write(&disguised, &pe).map_err(|e| e.to_string())?;
        fs::write(wp.join("wallpaper.js"), b"console.log('ok');").map_err(|e| e.to_string())?;

        let storage = StoragePaths {
            config_file: base.join("data").join("config.json"),
            block_log_file: base.join("data").join("block_log.json"),
            quarantine_dir: base.join("data").join("Quarantine"),
            quarantine_manifest: base.join("data").join("Quarantine").join("manifest.json"),
        };

        let engine = GuardEngine::with_storage(storage);
        engine.update_preferences(Some(true), Some(false), Some(false), Some(false), Some(true))?;
        engine.set_deny_read_on_executables(false)?;
        engine.set_deny_read_on_executables(true)?;
        engine.set_hash_chase_enabled(false)?;
        engine.set_hash_chase_enabled(true)?;
        engine.set_hollowing_guard_enabled(false)?;
        engine.set_hollowing_guard_enabled(true)?;
        let cfg_v11 = engine.get_config();
        if !cfg_v11.deny_read_on_executables
            || !cfg_v11.hash_chase_enabled
            || !cfg_v11.hollowing_guard_enabled
        {
            return Err("v1.1.0 防护开关配置读写未生效".to_string());
        }
        println!(
            "[OK] v1.1.0 加固配置接口校验通过 (SeBackup: {}, 内存防护活跃: {})",
            engine.is_backup_privilege_enabled(),
            engine.is_hollowing_guard_active()
        );
        engine.add_watched_dir(&watched)?;
        let items = engine.scan_all();
        if items.len() != 1 || items[0].file_name != "preview.jpg" {
            return Err(format!("预期检出 1 个伪装 PE，实际: {}", items.len()));
        }
        println!("[OK] 隔离扫描器校验通过 (伪装 PE 检出，正常 .js 未误报)");

        let disc = discovery::discover_workshop_dirs();
        println!(
            "[OK] Steam 431960 自动探测完成 (发现 {} 个目录)",
            disc.workshop_431960_dirs.len()
        );

        let bridge = UiEventBridge::new();
        let bridge_clone = Arc::clone(&bridge);
        engine.subscribe_events(move |ev| {
            bridge_clone.push_event(ev.clone());
        });
        let _com = ComApartmentGuard::init();
        run_gui_with_options(Arc::new(engine), bridge, true, Some(200))?;
        println!("[OK] 原生 Win32 窗口、Common Controls、托盘图标创建与销毁通过");
        Ok(())
    })();

    let _ = fs::remove_dir_all(&base);
    match result {
        Ok(()) => {
            println!("Smoke Test PASSED.");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Smoke Test FAILED: {}", err);
            ExitCode::FAILURE
        }
    }
}

fn run_preview_scan(auto_close_ms: Option<u32>) -> ExitCode {
    let base = std::env::temp_dir().join(format!("we_guard_preview_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let _ = fs::create_dir_all(&base);
    // Pre-seed read-only config so preview never modifies ACLs or starts ETW.
    let init_cfg = AppConfig {
        realtime_protection: false,
        dir_inherit_acl: false,
        etw_enabled: false,
        show_notifications: false,
        ..Default::default()
    };
    let _ = init_cfg.save_to(&base.join("config.json"));

    let storage = StoragePaths {
        config_file: base.join("config.json"),
        block_log_file: base.join("block_log.json"),
        quarantine_dir: base.join("Quarantine"),
        quarantine_manifest: base.join("Quarantine").join("manifest.json"),
    };
    let engine = GuardEngine::with_storage(storage);
    let _ = engine.discover_workshop_dirs(true);

    let bridge = UiEventBridge::new();
    let bridge_clone = Arc::clone(&bridge);
    engine.subscribe_events(move |ev| {
        bridge_clone.push_event(ev.clone());
    });
    let _com = ComApartmentGuard::init();
    let res = run_gui_with_options(Arc::new(engine), bridge, false, auto_close_ms);
    let _ = fs::remove_dir_all(&base);
    if let Err(e) = res {
        eprintln!("Preview GUI error: {}", e);
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn main() -> ExitCode {
    let mode = parse_cli_args(std::env::args().skip(1));
    match mode {
        LaunchMode::Help => {
            attach_parent_console_if_present();
            print_help();
            ExitCode::SUCCESS
        }
        LaunchMode::CliScan {
            extra_dirs,
            include_dlls,
        } => {
            attach_parent_console_if_present();
            run_cli_scan(&extra_dirs, include_dlls)
        }
        LaunchMode::SmokeTest => {
            attach_parent_console_if_present();
            run_smoke_test()
        }
        LaunchMode::PreviewScan { auto_close_ms } => {
            attach_parent_console_if_present();
            run_preview_scan(auto_close_ms)
        }
        LaunchMode::AutostartOn => {
            attach_parent_console_if_present();
            match scheduler::register_autostart(None) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("注册开机自启计划任务失败: {}", err);
                    ExitCode::FAILURE
                }
            }
        }
        LaunchMode::AutostartOff => {
            attach_parent_console_if_present();
            match scheduler::unregister_autostart() {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("卸载开机自启计划任务失败: {}", err);
                    ExitCode::FAILURE
                }
            }
        }
        LaunchMode::Gui { minimized } => {
            let _mutex_guard = match acquire_single_instance_mutex() {
                InstanceAcquireResult::Acquired(g) => g,
                InstanceAcquireResult::AlreadyRunning => {
                    let _ = wakeup_existing_instance();
                    return ExitCode::SUCCESS;
                }
                InstanceAcquireResult::Failed(err) => {
                    eprintln!("{}", err);
                    return ExitCode::FAILURE;
                }
            };

            let _com = ComApartmentGuard::init();

            let engine = GuardEngine::load_default();
            let bridge = UiEventBridge::new();
            let bridge_clone = Arc::clone(&bridge);
            engine.subscribe_events(move |ev| {
                bridge_clone.push_event(ev.clone());
            });

            let _ = engine.discover_workshop_dirs(false);
            if engine.get_config().realtime_protection {
                let _ = engine.start_protection();
            }

            if let Err(err) = run_gui(Arc::new(engine), bridge, minimized) {
                eprintln!("启动主界面失败: {}", err);
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cli_args() {
        assert_eq!(
            parse_cli_args(Vec::<String>::new()),
            LaunchMode::Gui { minimized: false }
        );
        assert_eq!(
            parse_cli_args(["--minimized".to_string()]),
            LaunchMode::Gui { minimized: true }
        );
        assert_eq!(
            parse_cli_args(["--smoke-test".to_string()]),
            LaunchMode::SmokeTest
        );
        assert_eq!(
            parse_cli_args(["--autostart-on".to_string()]),
            LaunchMode::AutostartOn
        );
        assert_eq!(
            parse_cli_args(["--autostart-off".to_string()]),
            LaunchMode::AutostartOff
        );
        assert_eq!(
            parse_cli_args([
                "--cli-scan".to_string(),
                "--no-dll".to_string(),
                "--dir".to_string(),
                r"C:\Temp\431960".to_string()
            ]),
            LaunchMode::CliScan {
                extra_dirs: vec![PathBuf::from(r"C:\Temp\431960")],
                include_dlls: false,
            }
        );
    }
}
