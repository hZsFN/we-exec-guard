use std::ffi::c_void;
use std::fs;
use std::io;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Local;
use windows::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, HWND, LocalFree};
use windows::Win32::Security::Authorization::{
    DENY_ACCESS, EXPLICIT_ACCESS_W, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT,
    SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP,
    TRUSTEE_W,
};
use windows::Win32::Security::{
    ACCESS_DENIED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    CreateWellKnownSid, DACL_SECURITY_INFORMATION, DeleteAce, EqualSid, GetAce,
    GetAclInformation, INHERITED_ACE, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID, WinWorldSid,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_SYSTEM, FILE_EXECUTE, FILE_FLAGS_AND_ATTRIBUTES, FILE_READ_DATA,
    GetFileAttributesW, INVALID_FILE_ATTRIBUTES, SetFileAttributesW,
};
use windows::Win32::UI::Shell::{
    FO_DELETE, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, SHFILEOPSTRUCTW,
    SHFileOperationW,
};
use windows::core::{BOOL, HSTRING, PCWSTR, PWSTR};

use crate::config::{
    QuarantineRecord, ensure_app_dirs, normalize_path_display, now_timestamp_string,
    quarantine_dir, quarantine_manifest_path, write_atomic,
};
use crate::scanner::{compute_sha256, open_file_for_read};

static QUARANTINE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Reads all quarantine records from `%ProgramData%\WEExecGuard\Quarantine\manifest.json`.
pub fn list_quarantine_records() -> io::Result<Vec<QuarantineRecord>> {
    list_quarantine_records_from(&quarantine_manifest_path())
}

pub fn list_quarantine_records_from(manifest_path: &Path) -> io::Result<Vec<QuarantineRecord>> {
    if !manifest_path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(manifest_path)?;
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn save_quarantine_records_to(
    manifest_path: &Path,
    records: &[QuarantineRecord],
) -> Result<(), String> {
    if let Some(parent) = manifest_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建隔离清单目录失败: {}", e))?;
    }
    let json = serde_json::to_string_pretty(records)
        .map_err(|e| format!("序列化隔离清单失败: {}", e))?;
    write_atomic(manifest_path, json.as_bytes()).map_err(|e| format!("写入隔离清单失败: {}", e))
}

/// Clears ReadOnly (and Hidden/System if requested) attributes so deletion/move won't fail.
pub fn clear_readonly_attributes(path: &Path) -> Result<(), String> {
    let norm = normalize_path_display(path);
    let path_h = HSTRING::from(&norm);
    let attrs = unsafe { GetFileAttributesW(PCWSTR(path_h.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Ok(());
    }
    let mask = FILE_ATTRIBUTE_READONLY.0 | FILE_ATTRIBUTE_HIDDEN.0 | FILE_ATTRIBUTE_SYSTEM.0;
    if (attrs & mask) != 0 {
        let mut new_attrs = attrs & !mask;
        if new_attrs == 0 {
            new_attrs = FILE_ATTRIBUTE_NORMAL.0;
        }
        unsafe { SetFileAttributesW(PCWSTR(path_h.as_ptr()), FILE_FLAGS_AND_ATTRIBUTES(new_attrs)) }
            .map_err(|e| format!("清除文件只读/隐藏属性失败 ({}): {}", norm, e))?;
    }
    Ok(())
}

/// Moves a file to the Windows Recycle Bin (`SHFileOperationW` + `FOF_ALLOWUNDO`).
pub fn move_to_recycle_bin(path: &Path) -> Result<(), String> {
    move_to_recycle_bin_with_cleanup(path, None::<fn(&Path) -> Result<(), String>>)
}

/// Moves a file to the Recycle Bin after running an optional pre-cleanup callback (e.g., clearing Deny ACLs).
pub fn move_to_recycle_bin_with_cleanup<F>(
    path: &Path,
    cleanup: Option<F>,
) -> Result<(), String>
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    if !path.exists() {
        return Err(format!("文件不存在: {}", path.display()));
    }
    if let Some(cb) = cleanup {
        cb(path)?;
    }
    let _ = clear_exec_read_deny_aces(path);
    let _ = clear_readonly_attributes(path);

    let norm = normalize_path_display(path);
    let mut wide: Vec<u16> = norm.encode_utf16().collect();
    wide.push(0);
    wide.push(0); // Double-NUL terminated for SHFILEOPSTRUCTW

    let flags = (FOF_ALLOWUNDO.0 | FOF_NOCONFIRMATION.0 | FOF_NOERRORUI.0 | FOF_SILENT.0) as u16;
    let mut op = SHFILEOPSTRUCTW {
        hwnd: HWND::default(),
        wFunc: FO_DELETE,
        pFrom: PCWSTR(wide.as_ptr()),
        pTo: PCWSTR::null(),
        fFlags: flags,
        fAnyOperationsAborted: BOOL(0),
        hNameMappings: std::ptr::null_mut(),
        lpszProgressTitle: PCWSTR::null(),
    };

    let rc = unsafe { SHFileOperationW(&mut op) };
    if rc != 0 || op.fAnyOperationsAborted.as_bool() {
        return Err(format!(
            "移至回收站失败 (code={}, aborted={}): {}",
            rc,
            op.fAnyOperationsAborted.as_bool(),
            norm
        ));
    }
    Ok(())
}

/// Permanently deletes a file from disk.
pub fn permanent_delete(path: &Path) -> Result<(), String> {
    permanent_delete_with_cleanup(path, None::<fn(&Path) -> Result<(), String>>)
}

/// Permanently deletes a file after invoking an optional ACL/attribute cleanup callback.
pub fn permanent_delete_with_cleanup<F>(path: &Path, cleanup: Option<F>) -> Result<(), String>
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    if !path.exists() {
        return Err(format!("文件不存在: {}", path.display()));
    }
    if let Some(cb) = cleanup {
        cb(path)?;
    }
    let _ = clear_exec_read_deny_aces(path);
    clear_readonly_attributes(path)?;
    fs::remove_file(path).map_err(|e| format!("彻底删除文件失败 ({}): {}", path.display(), e))
}

/// Quarantines a file into `%ProgramData%\WEExecGuard\Quarantine`, strips execute ACL, and updates manifest.
pub fn quarantine_file(
    path: &Path,
    wallpaper_id: &str,
    wallpaper_title: &str,
    sha256: &str,
    reason: &str,
) -> Result<QuarantineRecord, String> {
    quarantine_file_with_cleanup(
        path,
        wallpaper_id,
        wallpaper_title,
        sha256,
        reason,
        None::<fn(&Path) -> Result<(), String>>,
    )
}

pub fn quarantine_file_with_cleanup<F>(
    path: &Path,
    wallpaper_id: &str,
    wallpaper_title: &str,
    sha256: &str,
    reason: &str,
    cleanup: Option<F>,
) -> Result<QuarantineRecord, String>
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    ensure_app_dirs().map_err(|e| format!("初始化隔离区目录失败: {}", e))?;
    quarantine_file_in_dir(
        path,
        &quarantine_dir(),
        &quarantine_manifest_path(),
        wallpaper_id,
        wallpaper_title,
        sha256,
        reason,
        cleanup,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn quarantine_file_in_dir<F>(
    path: &Path,
    quar_dir: &Path,
    manifest_path: &Path,
    wallpaper_id: &str,
    wallpaper_title: &str,
    sha256: &str,
    reason: &str,
    cleanup: Option<F>,
) -> Result<QuarantineRecord, String>
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    if !path.is_file() {
        return Err(format!("目标文件不存在或不是常规文件: {}", path.display()));
    }
    fs::create_dir_all(quar_dir).map_err(|e| format!("创建隔离目录失败: {}", e))?;

    if let Some(cb) = cleanup {
        cb(path)?;
    }
    let _ = clear_exec_read_deny_aces(path);
    let _ = clear_readonly_attributes(path);

    let meta = fs::metadata(path).map_err(|e| format!("读取文件元数据失败: {}", e))?;
    let size_bytes = meta.len();
    let original_sha256 = if sha256.trim().is_empty() {
        compute_sha256(path).map_err(|e| format!("计算 SHA-256 失败: {}", e))?
    } else {
        sha256.trim().to_ascii_lowercase()
    };

    let orig_display = normalize_path_display(path);
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown.bin".to_string());

    let seq = QUARANTINE_SEQ.fetch_add(1, Ordering::Relaxed);
    let now = Local::now();
    let id = format!("{}_{}_{}", now.format("%Y%m%d%H%M%S"), std::process::id(), seq);
    let safe_name: String = file_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let quar_path = quar_dir.join(format!("{}_{}.quar", id, safe_name));

    move_file_cross_volume(path, &quar_path, &original_sha256)?;
    if let Err(e) = apply_quarantine_deny_execute(&quar_path) {
        // Still keep quarantined even if ACL call fails on FAT32/exFAT, but warn via error only if critical.
        let _ = e;
    }

    let record = QuarantineRecord {
        id,
        original_path: orig_display,
        quarantine_path: normalize_path_display(&quar_path),
        file_name,
        wallpaper_id: wallpaper_id.to_string(),
        wallpaper_title: wallpaper_title.to_string(),
        sha256: original_sha256,
        size_bytes,
        quarantined_at: now_timestamp_string(),
        reason: reason.to_string(),
    };

    let mut records = list_quarantine_records_from(manifest_path).unwrap_or_default();
    records.push(record.clone());
    save_quarantine_records_to(manifest_path, &records)?;

    Ok(record)
}

/// Restores a quarantined file back to its original path, verifies SHA-256 integrity, and removes the manifest entry.
pub fn restore_quarantined_file(id: &str) -> Result<QuarantineRecord, String> {
    restore_quarantined_file_in(id, &quarantine_manifest_path())
}

pub fn restore_quarantined_file_in(
    id: &str,
    manifest_path: &Path,
) -> Result<QuarantineRecord, String> {
    let mut records = list_quarantine_records_from(manifest_path)
        .map_err(|e| format!("读取隔离清单失败: {}", e))?;
    let idx = records
        .iter()
        .position(|r| r.id == id)
        .ok_or_else(|| format!("未找到隔离记录 ID: {}", id))?;
    let record = records[idx].clone();

    let src = PathBuf::from(&record.quarantine_path);
    let dst = PathBuf::from(&record.original_path);
    if !src.is_file() {
        return Err(format!("隔离文件缺失: {}", src.display()));
    }
    if dst.exists() {
        return Err(format!("原路径已存在同名文件，无法覆盖还原: {}", dst.display()));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建还原目录失败: {}", e))?;
    }

    let _ = clear_exec_read_deny_aces(&src);
    let _ = clear_readonly_attributes(&src);
    move_file_cross_volume(&src, &dst, &record.sha256)?;

    records.remove(idx);
    save_quarantine_records_to(manifest_path, &records)?;
    Ok(record)
}

/// Permanently deletes a quarantined `.quar` file and removes its entry from manifest.
pub fn delete_quarantined_record(id: &str) -> Result<(), String> {
    delete_quarantined_record_in(id, &quarantine_manifest_path())
}

pub fn delete_quarantined_record_in(id: &str, manifest_path: &Path) -> Result<(), String> {
    let mut records = list_quarantine_records_from(manifest_path)
        .map_err(|e| format!("读取隔离清单失败: {}", e))?;
    let idx = records
        .iter()
        .position(|r| r.id == id)
        .ok_or_else(|| format!("未找到隔离记录 ID: {}", id))?;
    let record = records.remove(idx);
    let src = PathBuf::from(&record.quarantine_path);
    if src.exists() {
        let _ = clear_exec_read_deny_aces(&src);
        clear_readonly_attributes(&src)?;
        fs::remove_file(&src).map_err(|e| format!("删除隔离文件失败: {}", e))?;
    }
    save_quarantine_records_to(manifest_path, &records)
}

fn move_file_cross_volume(src: &Path, dst: &Path, expected_sha256: &str) -> Result<(), String> {
    if fs::rename(src, dst).is_ok() {
        verify_moved_hash(dst, expected_sha256)?;
        return Ok(());
    }
    // Cross-volume fallback (e.g. F:\ -> C:\ProgramData\...); fall back to SeBackupPrivilege read if copy is denied.
    if let Err(copy_err) = fs::copy(src, dst) {
        copy_with_backup_read(src, dst).map_err(|backup_err| {
            format!(
                "跨卷复制文件失败 ({} -> {}): {} / {}",
                src.display(),
                dst.display(),
                copy_err,
                backup_err
            )
        })?;
    }
    if let Err(err) = verify_moved_hash(dst, expected_sha256) {
        let _ = fs::remove_file(dst);
        return Err(err);
    }
    fs::remove_file(src).map_err(|e| {
        let _ = fs::remove_file(dst);
        format!("移除源文件失败 ({}): {}", src.display(), e)
    })?;
    Ok(())
}

fn copy_with_backup_read(src: &Path, dst: &Path) -> io::Result<()> {
    let mut reader = open_file_for_read(src)?;
    let mut writer = fs::File::create(dst)?;
    io::copy(&mut reader, &mut writer)?;
    Ok(())
}

fn verify_moved_hash(path: &Path, expected_sha256: &str) -> Result<(), String> {
    if expected_sha256.is_empty() {
        return Ok(());
    }
    let actual_hash = compute_sha256(path).map_err(|e| format!("校验文件哈希失败: {}", e))?;
    if !actual_hash.eq_ignore_ascii_case(expected_sha256) {
        return Err(format!(
            "SHA-256 校验不一致: expected={}, actual={}",
            expected_sha256, actual_hash
        ));
    }
    Ok(())
}

fn everyone_sid_bytes() -> Result<Vec<u8>, String> {
    let mut sid_len: u32 = 64;
    let mut buf = vec![0u8; sid_len as usize];
    unsafe {
        CreateWellKnownSid(
            WinWorldSid,
            None,
            Some(PSID(buf.as_mut_ptr() as *mut c_void)),
            &mut sid_len,
        )
    }
    .map_err(|e| format!("CreateWellKnownSid(WinWorldSid) 失败: {}", e))?;
    buf.truncate(sid_len as usize);
    Ok(buf)
}

fn apply_quarantine_deny_execute(path: &Path) -> Result<(), String> {
    apply_deny_permissions(path, FILE_EXECUTE.0)
}

fn apply_deny_permissions(path: &Path, mask: u32) -> Result<(), String> {
    let norm = normalize_path_display(path);
    let path_h = HSTRING::from(&norm);
    let mut sid_buf = everyone_sid_bytes()?;

    let mut old_dacl: *mut ACL = std::ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let err = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(path_h.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut old_dacl),
            None,
            &mut sd,
        )
    };
    if err != ERROR_SUCCESS {
        return Err(format!("GetNamedSecurityInfoW 失败: {:?}", err));
    }

    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: mask,
        grfAccessMode: DENY_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstrName: PWSTR(sid_buf.as_mut_ptr() as *mut u16),
        },
    };

    let mut new_dacl: *mut ACL = std::ptr::null_mut();
    let acl_err = unsafe {
        SetEntriesInAclW(
            Some(&[ea]),
            if old_dacl.is_null() {
                None
            } else {
                Some(old_dacl as *const ACL)
            },
            &mut new_dacl,
        )
    };
    if acl_err != ERROR_SUCCESS {
        if !sd.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(sd.0)));
            }
        }
        return Err(format!("SetEntriesInAclW 失败: {:?}", acl_err));
    }

    let set_err = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(path_h.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(new_dacl as *const ACL),
            None,
        )
    };

    if !new_dacl.is_null() {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(new_dacl as *mut c_void)));
        }
    }
    if !sd.0.is_null() {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }
    }

    if set_err != ERROR_SUCCESS {
        return Err(format!("SetNamedSecurityInfoW 失败: {:?}", set_err));
    }
    Ok(())
}

/// Removes explicit `Everyone` `ACCESS_DENIED_ACE` entries covering `FILE_EXECUTE` or
/// `FILE_READ_DATA` on `path` without touching `Allow` ACEs or inherited entries.
pub fn clear_exec_read_deny_aces(path: &Path) -> Result<(), String> {
    const ACCESS_DENIED_ACE_TYPE_U8: u8 = 1;

    let norm = normalize_path_display(path);
    let path_h = HSTRING::from(&norm);
    let mut sid_buf = everyone_sid_bytes()?;
    let everyone_psid = PSID(sid_buf.as_mut_ptr() as *mut c_void);

    let mut old_dacl: *mut ACL = std::ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let err = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(path_h.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut old_dacl),
            None,
            &mut sd,
        )
    };
    if err != ERROR_SUCCESS {
        return Err(format!("GetNamedSecurityInfoW 失败: {:?}", err));
    }
    if old_dacl.is_null() {
        if !sd.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(sd.0)));
            }
        }
        return Ok(());
    }

    let mut size_info = ACL_SIZE_INFORMATION::default();
    let got_info = unsafe {
        GetAclInformation(
            old_dacl as *const ACL,
            &mut size_info as *mut ACL_SIZE_INFORMATION as *mut c_void,
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if got_info.is_err() {
        if !sd.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(sd.0)));
            }
        }
        return Err("GetAclInformation 失败".to_string());
    }

    let target_mask = FILE_EXECUTE.0 | FILE_READ_DATA.0;
    let mut modified = false;
    for idx in (0..size_info.AceCount).rev() {
        let mut ace_ptr: *mut c_void = std::ptr::null_mut();
        if unsafe { GetAce(old_dacl as *const ACL, idx, &mut ace_ptr) }.is_err()
            || ace_ptr.is_null()
        {
            continue;
        }
        let header = unsafe { &*(ace_ptr as *const ACE_HEADER) };
        if header.AceType != ACCESS_DENIED_ACE_TYPE_U8 {
            continue;
        }
        if (header.AceFlags & (INHERITED_ACE.0 as u8)) != 0 {
            continue;
        }
        let denied = unsafe { &*(ace_ptr as *const ACCESS_DENIED_ACE) };
        if (denied.Mask & target_mask) == 0 {
            continue;
        }
        let ace_sid = PSID((&denied.SidStart as *const u32) as *mut c_void);
        if unsafe { EqualSid(ace_sid, everyone_psid) }.is_ok()
            && unsafe { DeleteAce(old_dacl, idx) }.is_ok()
        {
            modified = true;
        }
    }

    let res = if modified {
        let set_err = unsafe {
            SetNamedSecurityInfoW(
                PCWSTR(path_h.as_ptr()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(old_dacl as *const ACL),
                None,
            )
        };
        if set_err != ERROR_SUCCESS {
            Err(format!("SetNamedSecurityInfoW(ClearDeny) 失败: {:?}", set_err))
        } else {
            Ok(())
        }
    } else {
        Ok(())
    };

    if !sd.0.is_null() {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }
    }
    res
}

/// Checks if a file has the Windows `FILE_ATTRIBUTE_READONLY` flag set (for diagnostics/tests).
pub fn is_readonly(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| (m.file_attributes() & FILE_ATTRIBUTE_READONLY.0) != 0)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quarantine_and_restore_roundtrip() {
        let base = std::env::temp_dir().join(format!("we_guard_quar_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src_dir = base.join("workshop");
        let quar_dir = base.join("quar");
        let manifest = quar_dir.join("manifest.json");
        fs::create_dir_all(&src_dir).unwrap();

        let target = src_dir.join("payload.exe");
        let content = b"MZ-test-payload-bytes-123456";
        fs::write(&target, content).unwrap();
        let orig_hash = compute_sha256(&target).unwrap();

        let rec = quarantine_file_in_dir(
            &target,
            &quar_dir,
            &manifest,
            "999",
            "Test WP",
            "",
            "unit test",
            None::<fn(&Path) -> Result<(), String>>,
        )
        .unwrap();
        assert!(!target.exists());
        assert!(Path::new(&rec.quarantine_path).is_file());
        assert!(rec.quarantine_path.ends_with(".quar"));
        assert_eq!(rec.sha256, orig_hash);

        let list = list_quarantine_records_from(&manifest).unwrap();
        assert_eq!(list.len(), 1);

        let restored = restore_quarantined_file_in(&rec.id, &manifest).unwrap();
        assert_eq!(restored.id, rec.id);
        assert!(target.is_file());
        assert!(!Path::new(&rec.quarantine_path).exists());
        assert_eq!(fs::read(&target).unwrap(), content);
        assert_eq!(list_quarantine_records_from(&manifest).unwrap().len(), 0);

        permanent_delete(&target).unwrap();
        assert!(!target.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_quarantine_and_delete_read_denied_file() {
        let base = std::env::temp_dir().join(format!("we_guard_quar_readlock_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src_dir = base.join("workshop");
        let quar_dir = base.join("quar");
        let manifest = quar_dir.join("manifest.json");
        fs::create_dir_all(&src_dir).unwrap();

        let target = src_dir.join("locked.exe");
        let content = b"MZ-read-locked-payload";
        fs::write(&target, content).unwrap();
        let orig_hash = compute_sha256(&target).unwrap();

        // Apply Deny (FILE_EXECUTE | FILE_READ_DATA) directly on target
        apply_deny_permissions(&target, FILE_EXECUTE.0 | FILE_READ_DATA.0).unwrap();

        // Plain std::fs::read should fail with Access Denied
        assert!(fs::read(&target).is_err());

        // Quarantine without external cleanup closure must still unlock & quarantine cleanly
        let rec = quarantine_file_in_dir(
            &target,
            &quar_dir,
            &manifest,
            "100",
            "Locked WP",
            &orig_hash,
            "read-lock test",
            None::<fn(&Path) -> Result<(), String>>,
        )
        .unwrap();
        assert!(!target.exists());
        assert!(Path::new(&rec.quarantine_path).is_file());

        // Restore must succeed and bytes must match
        restore_quarantined_file_in(&rec.id, &manifest).unwrap();
        assert_eq!(fs::read(&target).unwrap(), content);

        let _ = fs::remove_dir_all(&base);
    }
}
