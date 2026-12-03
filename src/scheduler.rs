use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use windows::Win32::System::WindowsProgramming::GetUserNameW;
use windows::core::PWSTR;

use crate::config::normalize_path_display;

pub const TASK_NAME: &str = r"\WallpaperEngineExecGuard";
pub const DEFAULT_ARGS: &str = "--minimized";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Default)]
pub struct ScheduledTaskStatus {
    pub exists: bool,
    pub task_name: String,
    pub enabled: bool,
    pub command: String,
    pub arguments: String,
    pub logon_trigger_delay: String,
    pub run_level: String,
    pub logon_type: String,
    pub disallow_start_if_on_batteries: bool,
    pub stop_if_going_on_batteries: bool,
    pub execution_time_limit: String,
    pub raw_xml: String,
}

/// Returns the current Windows user in `DOMAIN\User` format when available.
pub fn current_sam_user() -> Option<String> {
    let domain = std::env::var("USERDOMAIN").ok().filter(|s| !s.trim().is_empty());
    let user = std::env::var("USERNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(query_win32_username);

    match (domain, user) {
        (Some(d), Some(u)) => Some(format!(r"{}\{}", d.trim(), u.trim())),
        (None, Some(u)) => Some(u.trim().to_string()),
        _ => None,
    }
}

fn query_win32_username() -> Option<String> {
    let mut buf = [0u16; 256];
    let mut len = buf.len() as u32;
    let ok = unsafe { GetUserNameW(Some(PWSTR(buf.as_mut_ptr())), &mut len) };
    if ok.is_ok() && len > 1 {
        let s = String::from_utf16_lossy(&buf[..(len as usize - 1)]);
        if !s.trim().is_empty() {
            return Some(s);
        }
    }
    None
}

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Builds a Task Scheduler 1.3 XML definition for `TASK_NAME`.
pub fn build_task_xml(exe_path: &Path, arguments: &str, user_id: Option<&str>) -> String {
    build_task_xml_for(TASK_NAME, exe_path, arguments, user_id)
}

/// Builds a Task Scheduler 1.3 XML definition for an arbitrary task name matching all security/UX requirements:
/// - LogonTrigger with Delay = PT0S
/// - RunLevel = HighestAvailable (no UAC prompt)
/// - LogonType = InteractiveToken (tray icon visible in user desktop session)
/// - Arguments = --minimized
/// - DisallowStartIfOnBatteries = false, StopIfGoingOnBatteries = false
/// - ExecutionTimeLimit = PT0S
pub fn build_task_xml_for(
    task_name: &str,
    exe_path: &Path,
    arguments: &str,
    user_id: Option<&str>,
) -> String {
    let exe_str = normalize_path_display(exe_path);
    let quoted_cmd = if exe_str.contains(' ') {
        format!("\"{}\"", exe_str)
    } else {
        exe_str
    };
    let task_uri = if task_name.starts_with('\\') {
        task_name.to_string()
    } else {
        format!("\\{}", task_name)
    };
    let user_elem = user_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("      <UserId>{}</UserId>\r\n", escape_xml(u)))
        .unwrap_or_default();

    let args_elem = if arguments.trim().is_empty() {
        String::new()
    } else {
        format!("      <Arguments>{}</Arguments>\r\n", escape_xml(arguments.trim()))
    };

    format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n",
            "<Task version=\"1.3\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n",
            "  <RegistrationInfo>\r\n",
            "    <Description>Wallpaper Engine 可执行文件探测实时守护自启任务</Description>\r\n",
            "    <URI>{task_uri}</URI>\r\n",
            "  </RegistrationInfo>\r\n",
            "  <Triggers>\r\n",
            "    <LogonTrigger>\r\n",
            "      <Enabled>true</Enabled>\r\n",
            "      <Delay>PT0S</Delay>\r\n",
            "{user_elem}",
            "    </LogonTrigger>\r\n",
            "  </Triggers>\r\n",
            "  <Principals>\r\n",
            "    <Principal id=\"Author\">\r\n",
            "{user_elem}",
            "      <LogonType>InteractiveToken</LogonType>\r\n",
            "      <RunLevel>HighestAvailable</RunLevel>\r\n",
            "    </Principal>\r\n",
            "  </Principals>\r\n",
            "  <Settings>\r\n",
            "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n",
            "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n",
            "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n",
            "    <AllowHardTerminate>false</AllowHardTerminate>\r\n",
            "    <StartWhenAvailable>true</StartWhenAvailable>\r\n",
            "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n",
            "    <IdleSettings>\r\n",
            "      <StopOnIdleEnd>false</StopOnIdleEnd>\r\n",
            "      <RestartOnIdle>false</RestartOnIdle>\r\n",
            "    </IdleSettings>\r\n",
            "    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n",
            "    <Enabled>true</Enabled>\r\n",
            "    <Hidden>false</Hidden>\r\n",
            "    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n",
            "    <DisallowStartOnRemoteAppSession>false</DisallowStartOnRemoteAppSession>\r\n",
            "    <UseUnifiedSchedulingEngine>true</UseUnifiedSchedulingEngine>\r\n",
            "    <WakeToRun>false</WakeToRun>\r\n",
            "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n",
            "    <Priority>7</Priority>\r\n",
            "  </Settings>\r\n",
            "  <Actions Context=\"Author\">\r\n",
            "    <Exec>\r\n",
            "      <Command>{cmd}</Command>\r\n",
            "{args_elem}",
            "    </Exec>\r\n",
            "  </Actions>\r\n",
            "</Task>\r\n"
        ),
        task_uri = escape_xml(&task_uri),
        user_elem = user_elem,
        cmd = escape_xml(&quoted_cmd),
        args_elem = args_elem,
    )
}

/// Registers `\WallpaperEngineExecGuard` pointing to `exe_path` (defaults to `current_exe()`) with `--minimized`.
pub fn register_autostart(exe_path: Option<&Path>) -> Result<(), String> {
    let target: PathBuf = match exe_path {
        Some(p) => p.to_path_buf(),
        None => std::env::current_exe()
            .map_err(|e| format!("获取当前程序路径失败: {}", e))?,
    };
    register_task(TASK_NAME, &target, DEFAULT_ARGS)
}

pub fn register_task(task_name: &str, exe_path: &Path, arguments: &str) -> Result<(), String> {
    let user = current_sam_user();
    let xml = build_task_xml_for(task_name, exe_path, arguments, user.as_deref());

    let tmp_xml = std::env::temp_dir().join(format!(
        "we_guard_task_{}_{}.xml",
        std::process::id(),
        chrono::Local::now().timestamp_nanos_opt().unwrap_or(0)
    ));

    // Encode UTF-16LE with BOM as required by Task Scheduler XML import
    let mut bytes = Vec::with_capacity(2 + xml.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for u in xml.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(&tmp_xml, &bytes).map_err(|e| format!("写入临时任务 XML 失败: {}", e))?;

    let tmp_str = tmp_xml.to_string_lossy().into_owned();
    let output = Command::new("schtasks.exe")
        .args(["/Create", "/TN", task_name, "/XML", &tmp_str, "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let _ = fs::remove_file(&tmp_xml);

    let out = output.map_err(|e| format!("调用 schtasks.exe 失败: {}", e))?;
    if !out.status.success() {
        let stderr = decode_windows_output(&out.stderr);
        let stdout = decode_windows_output(&out.stdout);
        return Err(format!(
            "注册计划任务 {} 失败 (exit={:?}): {} {}",
            task_name,
            out.status.code(),
            stdout.trim(),
            stderr.trim()
        ));
    }
    Ok(())
}

/// Removes `\WallpaperEngineExecGuard` from Windows Task Scheduler.
pub fn unregister_autostart() -> Result<(), String> {
    delete_task(TASK_NAME)
}

pub fn delete_task(task_name: &str) -> Result<(), String> {
    // If task does not exist, treat deletion as idempotent success.
    if query_task(task_name)?.is_none() {
        return Ok(());
    }
    let out = Command::new("schtasks.exe")
        .args(["/Delete", "/TN", task_name, "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("调用 schtasks.exe 删除任务失败: {}", e))?;

    if !out.status.success() {
        let stderr = decode_windows_output(&out.stderr);
        let stdout = decode_windows_output(&out.stdout);
        return Err(format!(
            "删除计划任务 {} 失败 (exit={:?}): {} {}",
            task_name,
            out.status.code(),
            stdout.trim(),
            stderr.trim()
        ));
    }
    Ok(())
}

/// Returns `true` if `\WallpaperEngineExecGuard` exists and is enabled.
pub fn is_autostart_enabled() -> Result<bool, String> {
    Ok(query_autostart_info()?.map(|s| s.exists && s.enabled).unwrap_or(false))
}

pub fn query_autostart_info() -> Result<Option<ScheduledTaskStatus>, String> {
    query_task(TASK_NAME)
}

pub fn query_task(task_name: &str) -> Result<Option<ScheduledTaskStatus>, String> {
    let out = Command::new("schtasks.exe")
        .args(["/Query", "/TN", task_name, "/XML"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("查询计划任务失败: {}", e))?;

    if !out.status.success() {
        return Ok(None);
    }
    let xml = decode_windows_output(&out.stdout);
    if !xml.contains("<Task") {
        return Ok(None);
    }
    Ok(Some(parse_task_xml_status(task_name, &xml)))
}

pub fn parse_task_xml_status(task_name: &str, xml: &str) -> ScheduledTaskStatus {
    let settings_enabled = extract_xml_section(xml, "Settings")
        .and_then(|sec| extract_xml_tag(&sec, "Enabled"))
        .map(|v| v.eq_ignore_ascii_case("true"));
    let trigger_enabled = extract_xml_section(xml, "LogonTrigger")
        .and_then(|sec| extract_xml_tag(&sec, "Enabled"))
        .map(|v| v.eq_ignore_ascii_case("true"));
    let enabled = match (settings_enabled, trigger_enabled) {
        (Some(s), Some(t)) => s && t,
        (Some(s), None) => s,
        (None, Some(t)) => t,
        (None, None) => extract_xml_tag(xml, "Enabled")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(true),
    };
    let command = extract_xml_tag(xml, "Command").unwrap_or_default();
    let arguments = extract_xml_tag(xml, "Arguments").unwrap_or_default();
    let logon_trigger_delay = extract_xml_tag(xml, "Delay").unwrap_or_default();
    let run_level = extract_xml_tag(xml, "RunLevel").unwrap_or_default();
    let logon_type = extract_xml_tag(xml, "LogonType").unwrap_or_default();
    let disallow_start_if_on_batteries = extract_xml_tag(xml, "DisallowStartIfOnBatteries")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let stop_if_going_on_batteries = extract_xml_tag(xml, "StopIfGoingOnBatteries")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let execution_time_limit = extract_xml_tag(xml, "ExecutionTimeLimit").unwrap_or_default();

    ScheduledTaskStatus {
        exists: true,
        task_name: task_name.to_string(),
        enabled,
        command,
        arguments,
        logon_trigger_delay,
        run_level,
        logon_type,
        disallow_start_if_on_batteries,
        stop_if_going_on_batteries,
        execution_time_limit,
        raw_xml: xml.to_string(),
    }
}

fn extract_xml_section(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    Some(rest[..end].to_string())
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    Some(
        rest[..end]
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .trim()
            .to_string(),
    )
}

fn decode_windows_output(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) && bytes.len() >= 2 {
        let mut u16s = Vec::with_capacity((bytes.len() - 2) / 2);
        for chunk in bytes[2..].chunks_exact(2) {
            u16s.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        return String::from_utf16_lossy(&u16s);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_task_xml_generation_and_parsing() {
        let xml = build_task_xml_for(
            r"\CustomTestTask",
            Path::new(r"C:\Program Files\WEExecGuard\we-exec-guard.exe"),
            "--minimized",
            Some(r"PC\Tester"),
        );
        assert!(xml.contains("<URI>\\CustomTestTask</URI>"));
        let parsed = parse_task_xml_status(r"\CustomTestTask", &xml);
        assert!(parsed.exists);
        assert!(parsed.enabled);
        assert_eq!(parsed.logon_trigger_delay, "PT0S");
        assert_eq!(parsed.run_level, "HighestAvailable");
        assert_eq!(parsed.logon_type, "InteractiveToken");
        assert_eq!(parsed.arguments, "--minimized");
        assert!(!parsed.disallow_start_if_on_batteries);
        assert!(!parsed.stop_if_going_on_batteries);
        assert_eq!(parsed.execution_time_limit, "PT0S");
        assert!(parsed.command.contains("we-exec-guard.exe"));

        // Verify disabled in <Settings> is detected even if <LogonTrigger> is enabled
        let disabled_settings = xml.replacen("<Enabled>true</Enabled>\r\n    <Hidden>", "<Enabled>false</Enabled>\r\n    <Hidden>", 1);
        assert!(!parse_task_xml_status(TASK_NAME, &disabled_settings).enabled);
    }
}
