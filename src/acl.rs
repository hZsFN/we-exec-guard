use std::ffi::c_void;
use std::fs;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use windows::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_NOT_ALL_ASSIGNED, ERROR_PATH_NOT_FOUND,
    ERROR_SUCCESS, GetLastError, HANDLE, HLOCAL, LUID, LocalFree, WIN32_ERROR,
};
use windows::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACCESS_DENIED_ACE, ACE_FLAGS, ACE_HEADER, ACL, ACL_REVISION,
    ACL_REVISION_DS, ACL_SIZE_INFORMATION, AclSizeInformation, AdjustTokenPrivileges,
    AddAccessAllowedAceEx, AddAccessDeniedAceEx, AddAce, CreateWellKnownSid,
    DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetLengthSid,
    GetSecurityDescriptorControl, GetSecurityDescriptorDacl, INHERIT_ONLY_ACE, INHERITED_ACE,
    InitializeAcl, IsValidSid, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, OBJECT_INHERIT_ACE,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE,
    SE_BACKUP_NAME, SE_DACL_PROTECTED, SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY, WinWorldSid,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_READONLY, FILE_EXECUTE, FILE_FLAGS_AND_ATTRIBUTES, FILE_READ_DATA,
    GetFileAttributesW, INVALID_FILE_ATTRIBUTES, SetFileAttributesW,
};
use windows::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE,
    ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE, ACCESS_ALLOWED_OBJECT_ACE_TYPE,
    ACCESS_DENIED_ACE_TYPE, ACCESS_DENIED_CALLBACK_ACE_TYPE,
    ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE, ACCESS_DENIED_OBJECT_ACE_TYPE,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{BOOL, PCWSTR};

const GUARD_FILE_BLOCK_MASK: u32 = FILE_EXECUTE.0 | FILE_READ_DATA.0;

static BACKUP_PRIV_ENABLED: AtomicBool = AtomicBool::new(false);

fn enable_single_token_privilege(token: HANDLE, privilege_name: PCWSTR) -> bool {
    let mut luid = LUID::default();
    if unsafe { LookupPrivilegeValueW(PCWSTR::null(), privilege_name, &mut luid) }.is_err() {
        return false;
    }
    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    if unsafe { AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None) }.is_err() {
        return false;
    }
    unsafe { GetLastError() != ERROR_NOT_ALL_ASSIGNED }
}

/// Attempts to enable `SeBackupPrivilege` and `SeRestorePrivilege` so the guard can scan,
/// hash, and quarantine files even when explicit `Everyone Deny FILE_READ_DATA` is active.
///
/// Gracefully returns `false` when running non-elevated without failing startup.
pub fn enable_backup_restore_privileges() -> bool {
    let mut token = HANDLE::default();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    }
    .is_err()
    {
        BACKUP_PRIV_ENABLED.store(false, Ordering::SeqCst);
        return false;
    }
    let backup_ok = enable_single_token_privilege(token, SE_BACKUP_NAME);
    let restore_ok = enable_single_token_privilege(token, SE_RESTORE_NAME);
    unsafe {
        let _ = CloseHandle(token);
    }
    BACKUP_PRIV_ENABLED.store(backup_ok, Ordering::SeqCst);
    backup_ok && restore_ok
}

/// Returns `true` when `SeBackupPrivilege` was successfully enabled on this process token.
pub fn is_backup_privilege_enabled() -> bool {
    BACKUP_PRIV_ENABLED.load(Ordering::SeqCst)
}

/// Result of verifying/enforcing execution block ACL on a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclBlockOutcome {
    /// Already blocked by parent directory inherited Deny ACE.
    AlreadyBlockedByInheritance,
    /// Already blocked by an explicit Deny FILE_EXECUTE ACE on the file.
    AlreadyBlockedExplicitly,
    /// Newly applied explicit Deny FILE_EXECUTE ACE (and removed any stale Allow ACE).
    AppliedExplicitBlock,
}

impl AclBlockOutcome {
    pub fn is_blocked(self) -> bool {
        true
    }
}

/// RAII guard for Win32 `LocalAlloc` pointers such as security descriptors returned by
/// `GetNamedSecurityInfoW`.
struct LocalAllocGuard(*mut c_void);

impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0)));
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

fn to_win32_wide(path: &Path) -> Vec<u16> {
    let raw: Vec<u16> = path.as_os_str().encode_wide().collect();
    if raw.len() >= 248 && path.is_absolute() {
        let s = path.to_string_lossy();
        if !s.starts_with(r"\\?\") && !s.starts_with(r"\\") {
            let extended = format!(r"\\?\{}", s);
            return extended.encode_utf16().chain(std::iter::once(0)).collect();
        }
    }
    raw.into_iter().chain(std::iter::once(0)).collect()
}

fn everyone_sid_bytes() -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut size = buf.len() as u32;
    unsafe {
        CreateWellKnownSid(
            WinWorldSid,
            None,
            Some(PSID(buf.as_mut_ptr().cast())),
            &mut size,
        )
        .map_err(|e| format!("CreateWellKnownSid(WinWorldSid) failed: {}", e))?;
    }
    buf.truncate(size as usize);
    Ok(buf)
}

fn win32_error_result(err: WIN32_ERROR, ctx: &str) -> Result<(), String> {
    if err == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!("{}: Win32 error {}", ctx, err.0))
    }
}

#[inline]
unsafe fn ace_sid_ptr(ace: *const ACE_HEADER) -> Option<PSID> {
    if ace.is_null() {
        return None;
    }
    let header = unsafe { *ace };
    let ace_type = header.AceType as u32;
    if ace_type == ACCESS_ALLOWED_ACE_TYPE && (header.AceSize as usize) >= size_of::<ACCESS_ALLOWED_ACE>() {
        let typed = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
        let sid = PSID((&raw const typed.SidStart) as *mut c_void);
        if unsafe { IsValidSid(sid).as_bool() } {
            return Some(sid);
        }
    } else if ace_type == ACCESS_DENIED_ACE_TYPE && (header.AceSize as usize) >= size_of::<ACCESS_DENIED_ACE>() {
        let typed = unsafe { &*(ace as *const ACCESS_DENIED_ACE) };
        let sid = PSID((&raw const typed.SidStart) as *mut c_void);
        if unsafe { IsValidSid(sid).as_bool() } {
            return Some(sid);
        }
    }
    None
}

#[inline]
unsafe fn ace_mask(ace: *const ACE_HEADER) -> Option<u32> {
    if ace.is_null() {
        return None;
    }
    let header = unsafe { *ace };
    let ace_type = header.AceType as u32;
    if ace_type == ACCESS_ALLOWED_ACE_TYPE && (header.AceSize as usize) >= size_of::<ACCESS_ALLOWED_ACE>() {
        Some(unsafe { (*(ace as *const ACCESS_ALLOWED_ACE)).Mask })
    } else if ace_type == ACCESS_DENIED_ACE_TYPE && (header.AceSize as usize) >= size_of::<ACCESS_DENIED_ACE>() {
        Some(unsafe { (*(ace as *const ACCESS_DENIED_ACE)).Mask })
    } else {
        None
    }
}

unsafe fn is_everyone_sid(sid: PSID, everyone_sid: PSID) -> bool {
    unsafe { EqualSid(sid, everyone_sid).is_ok() }
}

unsafe fn is_guard_deny_ace(ace: *const ACE_HEADER, everyone_sid: PSID) -> bool {
    let header = unsafe { *ace };
    if header.AceType as u32 != ACCESS_DENIED_ACE_TYPE {
        return false;
    }
    let Some(mask) = (unsafe { ace_mask(ace) }) else {
        return false;
    };
    if mask == 0 || (mask & !GUARD_FILE_BLOCK_MASK) != 0 {
        return false;
    }
    let Some(sid) = (unsafe { ace_sid_ptr(ace) }) else {
        return false;
    };
    unsafe { is_everyone_sid(sid, everyone_sid) }
}

unsafe fn is_guard_allow_ace(ace: *const ACE_HEADER, everyone_sid: PSID) -> bool {
    let header = unsafe { *ace };
    if header.AceType as u32 != ACCESS_ALLOWED_ACE_TYPE {
        return false;
    }
    let Some(mask) = (unsafe { ace_mask(ace) }) else {
        return false;
    };
    if mask == 0 || (mask & !GUARD_FILE_BLOCK_MASK) != 0 {
        return false;
    }
    let Some(sid) = (unsafe { ace_sid_ptr(ace) }) else {
        return false;
    };
    unsafe { is_everyone_sid(sid, everyone_sid) }
}

fn is_denied_ace_type(ace_type: u8) -> bool {
    matches!(
        ace_type as u32,
        ACCESS_DENIED_ACE_TYPE
            | ACCESS_DENIED_OBJECT_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE
    )
}

fn is_allowed_ace_type(ace_type: u8) -> bool {
    matches!(
        ace_type as u32,
        ACCESS_ALLOWED_ACE_TYPE
            | ACCESS_ALLOWED_OBJECT_ACE_TYPE
            | ACCESS_ALLOWED_CALLBACK_ACE_TYPE
            | ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE
    )
}

fn needs_ds_revision(ace_type: u8) -> bool {
    matches!(
        ace_type as u32,
        ACCESS_ALLOWED_OBJECT_ACE_TYPE
            | ACCESS_DENIED_OBJECT_ACE_TYPE
            | ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardAceUpdate {
    /// Remove our explicit Everyone Deny/Allow FILE_EXECUTE|FILE_READ_DATA ACEs (leaving others intact).
    ClearAllGuardAces,
    /// Remove only explicit Everyone Deny guard ACEs (keeping any Allow ACEs untouched).
    ClearGuardDeniesOnly,
    /// Ensure explicit Everyone Deny with specified ACE flags and mask (removing stale Allow).
    SetDeny { flags: ACE_FLAGS, mask: u32 },
    /// Ensure explicit Everyone Allow FILE_EXECUTE with flags = 0 (removing any explicit Deny).
    SetAllow,
}

/// Core ACL rewrite helper that manipulates ONLY our Everyone `FILE_EXECUTE` explicit ACEs
/// while preserving all other explicit ACEs in canonical order and keeping protection flags intact.
fn rewrite_guard_aces(path: &Path, update: GuardAceUpdate) -> Result<(), String> {
    let wide = to_win32_wide(path);
    let mut sid_buf = everyone_sid_bytes()?;
    let everyone_sid = PSID(sid_buf.as_mut_ptr().cast());

    let mut p_dacl: *mut ACL = std::ptr::null_mut();
    let mut p_sd = PSECURITY_DESCRIPTOR::default();

    let err = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut p_dacl),
            None,
            &mut p_sd,
        )
    };
    win32_error_result(
        err,
        &format!("GetNamedSecurityInfoW failed on {}", path.display()),
    )?;
    let _sd_guard = LocalAllocGuard(p_sd.0);

    let mut control: u16 = 0;
    let mut revision: u32 = 0;
    unsafe {
        GetSecurityDescriptorControl(p_sd, &mut control, &mut revision)
            .map_err(|e| format!("GetSecurityDescriptorControl failed: {}", e))?;
    }
    let is_protected = (control & SE_DACL_PROTECTED.0) != 0;

    let mut dacl_present = BOOL(0);
    let mut dacl_defaulted = BOOL(0);
    let mut sd_dacl: *mut ACL = std::ptr::null_mut();
    unsafe {
        GetSecurityDescriptorDacl(p_sd, &mut dacl_present, &mut sd_dacl, &mut dacl_defaulted)
            .map_err(|e| format!("GetSecurityDescriptorDacl failed: {}", e))?;
    }
    if !dacl_present.as_bool() || p_dacl.is_null() {
        return Err(format!(
            "Target {} has a NULL DACL; refusing to overwrite permissive DACL",
            path.display()
        ));
    }

    let mut acl_size_info = ACL_SIZE_INFORMATION::default();
    unsafe {
        GetAclInformation(
            p_dacl,
            (&raw mut acl_size_info).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
        .map_err(|e| format!("GetAclInformation failed: {}", e))?;
    }

    let old_revision = unsafe { (*p_dacl).AclRevision as u32 };
    let mut use_ds_revision = old_revision == ACL_REVISION_DS.0;

    let mut explicit_denied: Vec<Vec<u8>> = Vec::new();
    let mut explicit_allowed: Vec<Vec<u8>> = Vec::new();
    let mut explicit_other: Vec<Vec<u8>> = Vec::new();
    let mut preserved_inherited: Vec<Vec<u8>> = Vec::new();

    for idx in 0..acl_size_info.AceCount {
        let mut p_ace: *mut c_void = std::ptr::null_mut();
        unsafe {
            GetAce(p_dacl, idx, &mut p_ace)
                .map_err(|e| format!("GetAce({}) failed: {}", idx, e))?;
        }
        let header_ptr = p_ace as *const ACE_HEADER;
        let header = unsafe { *header_ptr };
        let is_inherited = (header.AceFlags & (INHERITED_ACE.0 as u8)) != 0;

        if is_inherited {
            // When SE_DACL_PROTECTED is set, inherited ACEs frozen onto the object must be
            // preserved manually; otherwise SetNamedSecurityInfoW re-inherits from parent.
            if is_protected {
                let bytes = unsafe {
                    std::slice::from_raw_parts(p_ace as *const u8, header.AceSize as usize)
                };
                preserved_inherited.push(bytes.to_vec());
                if needs_ds_revision(header.AceType) {
                    use_ds_revision = true;
                }
            }
            continue;
        }

        // Skip our own explicit guard ACEs as requested by the update mode.
        let is_deny = unsafe { is_guard_deny_ace(header_ptr, everyone_sid) };
        let is_allow = unsafe { is_guard_allow_ace(header_ptr, everyone_sid) };
        if is_deny || (is_allow && !matches!(update, GuardAceUpdate::ClearGuardDeniesOnly)) {
            continue;
        }

        if needs_ds_revision(header.AceType) {
            use_ds_revision = true;
        }
        let bytes =
            unsafe { std::slice::from_raw_parts(p_ace as *const u8, header.AceSize as usize) };
        if is_denied_ace_type(header.AceType) {
            explicit_denied.push(bytes.to_vec());
        } else if is_allowed_ace_type(header.AceType) {
            explicit_allowed.push(bytes.to_vec());
        } else {
            explicit_other.push(bytes.to_vec());
        }
    }

    let sid_len = unsafe { GetLengthSid(everyone_sid) as usize };
    let new_guard_ace_size = match update {
        GuardAceUpdate::ClearAllGuardAces | GuardAceUpdate::ClearGuardDeniesOnly => 0,
        GuardAceUpdate::SetDeny { .. } => size_of::<ACCESS_DENIED_ACE>() - size_of::<u32>() + sid_len,
        GuardAceUpdate::SetAllow => size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>() + sid_len,
    };

    let kept_bytes: usize = explicit_denied.iter().map(|v| v.len()).sum::<usize>()
        + explicit_allowed.iter().map(|v| v.len()).sum::<usize>()
        + explicit_other.iter().map(|v| v.len()).sum::<usize>()
        + preserved_inherited.iter().map(|v| v.len()).sum::<usize>();

    let total_bytes = size_of::<ACL>() + kept_bytes + new_guard_ace_size + 64;
    let total_u32 = total_bytes.div_ceil(4);
    let mut acl_words = vec![0u32; total_u32];
    let new_acl_ptr = acl_words.as_mut_ptr() as *mut ACL;
    let acl_rev = if use_ds_revision {
        ACL_REVISION_DS
    } else {
        ACL_REVISION
    };

    unsafe {
        InitializeAcl(new_acl_ptr, (total_u32 * 4) as u32, acl_rev)
            .map_err(|e| format!("InitializeAcl failed: {}", e))?;
    }

    if let GuardAceUpdate::SetDeny { flags, mask } = update {
        unsafe {
            AddAccessDeniedAceEx(new_acl_ptr, acl_rev, flags, mask, everyone_sid)
                .map_err(|e| format!("AddAccessDeniedAceEx failed: {}", e))?;
        }
    }

    for ace in &explicit_denied {
        unsafe {
            AddAce(
                new_acl_ptr,
                acl_rev,
                u32::MAX,
                ace.as_ptr().cast(),
                ace.len() as u32,
            )
            .map_err(|e| format!("AddAce(denied) failed: {}", e))?;
        }
    }

    if matches!(update, GuardAceUpdate::SetAllow) {
        unsafe {
            AddAccessAllowedAceEx(
                new_acl_ptr,
                acl_rev,
                ACE_FLAGS(0),
                FILE_EXECUTE.0,
                everyone_sid,
            )
            .map_err(|e| format!("AddAccessAllowedAceEx failed: {}", e))?;
        }
    }

    for ace in &explicit_allowed {
        unsafe {
            AddAce(
                new_acl_ptr,
                acl_rev,
                u32::MAX,
                ace.as_ptr().cast(),
                ace.len() as u32,
            )
            .map_err(|e| format!("AddAce(allowed) failed: {}", e))?;
        }
    }

    for ace in &explicit_other {
        unsafe {
            AddAce(
                new_acl_ptr,
                acl_rev,
                u32::MAX,
                ace.as_ptr().cast(),
                ace.len() as u32,
            )
            .map_err(|e| format!("AddAce(other) failed: {}", e))?;
        }
    }

    for ace in &preserved_inherited {
        unsafe {
            AddAce(
                new_acl_ptr,
                acl_rev,
                u32::MAX,
                ace.as_ptr().cast(),
                ace.len() as u32,
            )
            .map_err(|e| format!("AddAce(inherited) failed: {}", e))?;
        }
    }

    let sec_info = if is_protected {
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        DACL_SECURITY_INFORMATION
    };

    let set_err = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            sec_info,
            None,
            None,
            Some(new_acl_ptr),
            None,
        )
    };
    win32_error_result(
        set_err,
        &format!("SetNamedSecurityInfoW failed on {}", path.display()),
    )
}

#[derive(Debug, Default)]
struct DaclInspection {
    has_explicit_dir_inherit_deny: bool,
    has_effective_dir_inherit_deny: bool,
    effective_dir_inherit_blocked: bool,
    has_explicit_file_deny: bool,
    has_explicit_file_read_deny: bool,
    has_explicit_file_allow: bool,
    has_inherited_deny: bool,
    effective_blocked: bool,
    effective_read_blocked: bool,
}

fn inspect_dacl(path: &Path) -> Result<DaclInspection, String> {
    let wide = to_win32_wide(path);
    let mut sid_buf = everyone_sid_bytes()?;
    let everyone_sid = PSID(sid_buf.as_mut_ptr().cast());

    let mut p_dacl: *mut ACL = std::ptr::null_mut();
    let mut p_sd = PSECURITY_DESCRIPTOR::default();

    let err = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut p_dacl),
            None,
            &mut p_sd,
        )
    };
    win32_error_result(
        err,
        &format!("GetNamedSecurityInfoW failed on {}", path.display()),
    )?;
    let _sd_guard = LocalAllocGuard(p_sd.0);

    let mut info = DaclInspection::default();
    if p_dacl.is_null() {
        return Ok(info);
    }

    let mut acl_size_info = ACL_SIZE_INFORMATION::default();
    unsafe {
        GetAclInformation(
            p_dacl,
            (&raw mut acl_size_info).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
        .map_err(|e| format!("GetAclInformation failed: {}", e))?;
    }

    let mut decided = false;
    let mut effective_blocked = false;
    let mut decided_read = false;
    let mut effective_read_blocked = false;
    let mut decided_dir_inherit = false;
    let mut effective_dir_inherit_blocked = false;

    for idx in 0..acl_size_info.AceCount {
        let mut p_ace: *mut c_void = std::ptr::null_mut();
        unsafe {
            GetAce(p_dacl, idx, &mut p_ace)
                .map_err(|e| format!("GetAce({}) failed: {}", idx, e))?;
        }
        let header_ptr = p_ace as *const ACE_HEADER;
        let header = unsafe { *header_ptr };
        let flags = header.AceFlags as u32;
        let is_inherited = (flags & INHERITED_ACE.0) != 0;
        let is_inherit_only = (flags & INHERIT_ONLY_ACE.0) != 0;

        let Some(sid) = (unsafe { ace_sid_ptr(header_ptr) }) else {
            continue;
        };
        let Some(mask) = (unsafe { ace_mask(header_ptr) }) else {
            continue;
        };
        let touches_exec = (mask & FILE_EXECUTE.0) != 0;
        let touches_read = (mask & FILE_READ_DATA.0) != 0;
        if !touches_exec && !touches_read {
            continue;
        }
        let is_everyone = unsafe { is_everyone_sid(sid, everyone_sid) };

        if is_denied_ace_type(header.AceType) {
            if !is_everyone {
                continue;
            }
            if touches_exec {
                if (flags & OBJECT_INHERIT_ACE.0) != 0
                    && (flags & INHERIT_ONLY_ACE.0) != 0
                    && (flags & windows::Win32::Security::CONTAINER_INHERIT_ACE.0) == 0
                    && mask == FILE_EXECUTE.0
                {
                    info.has_effective_dir_inherit_deny = true;
                    if !is_inherited {
                        info.has_explicit_dir_inherit_deny = true;
                    }
                    if !decided_dir_inherit {
                        decided_dir_inherit = true;
                        effective_dir_inherit_blocked = true;
                    }
                }
                if !is_inherited
                    && !is_inherit_only
                    && (mask & !GUARD_FILE_BLOCK_MASK) == 0
                {
                    info.has_explicit_file_deny = true;
                }
                if is_inherited && !is_inherit_only {
                    info.has_inherited_deny = true;
                }
                if !is_inherit_only && !decided {
                    decided = true;
                    effective_blocked = true;
                }
            }
            if touches_read && !is_inherit_only {
                if !is_inherited && (mask & !GUARD_FILE_BLOCK_MASK) == 0 {
                    info.has_explicit_file_read_deny = true;
                }
                if !decided_read {
                    decided_read = true;
                    effective_read_blocked = true;
                }
            }
        } else if is_allowed_ace_type(header.AceType) {
            if touches_exec {
                if is_everyone
                    && !is_inherited
                    && !is_inherit_only
                    && (mask & !GUARD_FILE_BLOCK_MASK) == 0
                {
                    info.has_explicit_file_allow = true;
                }
                // Any Allow FILE_EXECUTE (even for a non-Everyone SID such as CurrentUser or
                // Administrators) encountered before Everyone Deny overrides inherited/lower-order
                // Deny in Windows AccessCheck, so we must mark effective_blocked = false for self-heal.
                if !is_inherit_only && !decided {
                    decided = true;
                    effective_blocked = false;
                }
                if (flags & OBJECT_INHERIT_ACE.0) != 0 && !decided_dir_inherit {
                    decided_dir_inherit = true;
                    effective_dir_inherit_blocked = false;
                }
            }
            if touches_read && !is_inherit_only && !decided_read {
                decided_read = true;
                effective_read_blocked = false;
            }
        }
    }

    info.effective_blocked = effective_blocked;
    info.effective_read_blocked = effective_read_blocked;
    info.effective_dir_inherit_blocked = effective_dir_inherit_blocked;
    Ok(info)
}

/// Applies directory-level inherit-only NTFS `Deny FILE_EXECUTE (0x0020)` for `Everyone`
/// (`OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE`, strictly without `CONTAINER_INHERIT_ACE`).
///
/// Child files inherit `Deny FILE_EXECUTE` at creation time (zero TOCTOU race), while
/// subdirectories remain traversable, media/Web files remain readable, and Steam updates/deletes
/// remain completely unaffected.
pub fn apply_dir_inherit_block(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        return Err(format!("Directory does not exist: {}", dir.display()));
    }
    if !dir.is_dir() {
        return Err(format!("Path is not a directory: {}", dir.display()));
    }
    if let Ok(insp) = inspect_dacl(dir)
        && insp.has_explicit_dir_inherit_deny
        && insp.effective_dir_inherit_blocked
        && !insp.has_explicit_file_allow
    {
        return Ok(());
    }
    rewrite_guard_aces(
        dir,
        GuardAceUpdate::SetDeny {
            flags: OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE,
            mask: FILE_EXECUTE.0,
        },
    )
}

/// Removes the directory-level inherit-only `Deny FILE_EXECUTE` ACE from `dir`.
pub fn remove_dir_inherit_block(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    if let Ok(insp) = inspect_dacl(dir)
        && !insp.has_explicit_dir_inherit_deny
        && !insp.has_explicit_file_deny
        && !insp.has_explicit_file_read_deny
        && !insp.has_explicit_file_allow
    {
        return Ok(());
    }
    rewrite_guard_aces(dir, GuardAceUpdate::ClearAllGuardAces)
}

/// Returns `true` if `dir` has our explicit `Everyone Deny FILE_EXECUTE (OI|IO)` ACE
/// effective ahead of any inheritable `Allow FILE_EXECUTE` ACE.
pub fn has_dir_inherit_block(dir: &Path) -> Result<bool, String> {
    let insp = inspect_dacl(dir)?;
    Ok(insp.has_explicit_dir_inherit_deny
        && insp.effective_dir_inherit_blocked
        && !insp.has_explicit_file_allow)
}

/// Returns `true` if `dir` (including child subdirectories) has an explicit or inherited
/// `Everyone Deny FILE_EXECUTE (OI|IO)` ACE ahead of any inheritable `Allow FILE_EXECUTE` ACE.
pub fn has_effective_dir_inherit_block(dir: &Path) -> Result<bool, String> {
    let insp = inspect_dacl(dir)?;
    Ok(insp.has_effective_dir_inherit_deny
        && insp.effective_dir_inherit_blocked
        && !insp.has_explicit_file_allow)
}

/// Single-file mode: applies an explicit `Everyone Deny FILE_EXECUTE (0x0020)` (and optionally
/// `FILE_READ_DATA` `0x0001`, combined `0x0021`) on an individual detected executable/script file.
/// Strictly refuses to run on directories.
pub fn deny_file_exec_and_read(path: &Path, deny_read: bool) -> Result<(), String> {
    if !path.exists() {
        return Err(format!("File does not exist: {}", path.display()));
    }
    if path.is_dir() {
        return Err(format!(
            "Refusing to apply file-level read/execute deny onto directory: {}",
            path.display()
        ));
    }
    if let Ok(insp) = inspect_dacl(path) {
        let exec_ok = insp.has_explicit_file_deny && insp.effective_blocked;
        let read_ok = if deny_read {
            insp.has_explicit_file_read_deny && insp.effective_read_blocked
        } else {
            !insp.has_explicit_file_read_deny
        };
        if exec_ok && read_ok && !insp.has_explicit_file_allow {
            return Ok(());
        }
    }
    let mask = if deny_read {
        FILE_EXECUTE.0 | FILE_READ_DATA.0
    } else {
        FILE_EXECUTE.0
    };
    rewrite_guard_aces(
        path,
        GuardAceUpdate::SetDeny {
            flags: ACE_FLAGS(0),
            mask,
        },
    )
}

/// Applies an explicit `Everyone Deny FILE_EXECUTE (0x0020)` ACE on `path` without `FILE_READ_DATA`.
pub fn deny_file_exec(path: &Path) -> Result<(), String> {
    deny_file_exec_and_read(path, false)
}

/// Single-file precise mode: applies an explicit `Everyone Deny FILE_EXECUTE (0x0020)` ACE
/// on `path` and removes any explicit `Everyone Allow FILE_EXECUTE` ACE.
pub fn apply_file_block(path: &Path) -> Result<(), String> {
    deny_file_exec_and_read(path, false)
}

/// Ensures `path` is effectively blocked by NTFS `Deny FILE_EXECUTE` (and `Deny FILE_READ_DATA`
/// when `deny_read` is `true`).
pub fn ensure_file_blocked_with_read(
    path: &Path,
    prefer_inherited: bool,
    deny_read: bool,
) -> Result<AclBlockOutcome, String> {
    if path.is_dir() {
        return Err(format!(
            "Refusing to apply file block ACL onto directory: {}",
            path.display()
        ));
    }
    let insp = inspect_dacl(path)?;
    if deny_read {
        if insp.effective_blocked
            && insp.has_explicit_file_deny
            && insp.effective_read_blocked
            && insp.has_explicit_file_read_deny
            && !insp.has_explicit_file_allow
        {
            return Ok(AclBlockOutcome::AlreadyBlockedExplicitly);
        }
        deny_file_exec_and_read(path, true)?;
        return Ok(AclBlockOutcome::AppliedExplicitBlock);
    }

    // `deny_read == false`: if stale FILE_READ_DATA Deny exists, remove or downgrade to exec-only
    if insp.has_explicit_file_read_deny {
        if prefer_inherited && insp.has_inherited_deny && !insp.has_explicit_file_allow {
            remove_file_deny(path)?;
            return Ok(AclBlockOutcome::AlreadyBlockedByInheritance);
        }
        deny_file_exec_and_read(path, false)?;
        return Ok(AclBlockOutcome::AppliedExplicitBlock);
    }

    if insp.effective_blocked {
        if insp.has_explicit_file_deny && !insp.has_explicit_file_allow {
            return Ok(AclBlockOutcome::AlreadyBlockedExplicitly);
        }
        if prefer_inherited && insp.has_inherited_deny && !insp.has_explicit_file_allow {
            return Ok(AclBlockOutcome::AlreadyBlockedByInheritance);
        }
    }
    deny_file_exec_and_read(path, false)?;
    Ok(AclBlockOutcome::AppliedExplicitBlock)
}

/// Ensures `path` is effectively blocked by NTFS `Deny FILE_EXECUTE` (compatibility wrapper).
pub fn ensure_file_blocked(path: &Path, prefer_inherited: bool) -> Result<AclBlockOutcome, String> {
    ensure_file_blocked_with_read(path, prefer_inherited, false)
}

/// Removes explicit guard Deny ACEs (`FILE_EXECUTE` and/or `FILE_READ_DATA`) and clears ReadOnly
/// on `path` without touching unrelated permissions.
pub fn remove_file_deny(path: &Path) -> Result<(), String> {
    clear_readonly_attr_if_present(path)?;
    match rewrite_guard_aces(path, GuardAceUpdate::ClearGuardDeniesOnly) {
        Ok(()) => Ok(()),
        Err(msg) if msg.contains("Win32 error 2") || msg.contains("Win32 error 3") => Ok(()),
        Err(msg) => Err(msg),
    }
}

/// Alias for `apply_file_allow(path)`: removes explicit `Deny FILE_EXECUTE | FILE_READ_DATA` ACEs
/// and writes explicit `Everyone Allow FILE_EXECUTE`.
pub fn allow_file_exec(path: &Path) -> Result<(), String> {
    apply_file_allow(path)
}

/// Whitelist allow mode: removes any explicit `Everyone Deny FILE_EXECUTE` ACE and inserts
/// an explicit `Everyone Allow FILE_EXECUTE` ACE so Windows ACL evaluation allows execution
/// even when parent directory inheritance has `Deny FILE_EXECUTE`.
pub fn apply_file_allow(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Err(format!("File does not exist: {}", path.display()));
    }
    if let Ok(insp) = inspect_dacl(path)
        && insp.has_explicit_file_allow
        && !insp.has_explicit_file_deny
        && !insp.effective_blocked
    {
        return Ok(());
    }
    rewrite_guard_aces(path, GuardAceUpdate::SetAllow)
}

/// Revokes whitelist execution allowance on `path`:
/// removes explicit `Everyone Allow FILE_EXECUTE`, and if `reblock_explicit_if_needed` is
/// `true` and the file is not already blocked by an inherited `Deny FILE_EXECUTE` ACE,
/// applies explicit `Deny FILE_EXECUTE`.
pub fn revoke_file_allow(path: &Path, reblock_explicit_if_needed: bool) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    rewrite_guard_aces(path, GuardAceUpdate::ClearAllGuardAces)?;
    if reblock_explicit_if_needed && !is_file_execute_blocked(path)? {
        apply_file_block(path)?;
    }
    Ok(())
}

/// Returns `true` if `path`'s effective DACL denies `FILE_EXECUTE` for `Everyone`.
pub fn is_file_execute_blocked(path: &Path) -> Result<bool, String> {
    Ok(inspect_dacl(path)?.effective_blocked)
}

/// Returns `true` if `path`'s effective DACL denies `FILE_READ_DATA` (`0x0001`) for `Everyone`.
pub fn is_file_read_blocked(path: &Path) -> Result<bool, String> {
    Ok(inspect_dacl(path)?.effective_read_blocked)
}

fn clear_readonly_attr_if_present(path: &Path) -> Result<(), String> {
    let wide = to_win32_wide(path);
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        let last_err = std::io::Error::last_os_error();
        if let Some(code) = last_err.raw_os_error()
            && (code == ERROR_FILE_NOT_FOUND.0 as i32 || code == ERROR_PATH_NOT_FOUND.0 as i32)
        {
            return Ok(());
        }
        return Err(format!(
            "GetFileAttributesW failed on {}: {}",
            path.display(),
            last_err
        ));
    }

    if (attrs & FILE_ATTRIBUTE_READONLY.0) != 0 {
        let cleaned = FILE_FLAGS_AND_ATTRIBUTES(attrs & !FILE_ATTRIBUTE_READONLY.0);
        unsafe {
            SetFileAttributesW(PCWSTR(wide.as_ptr()), cleaned).map_err(|e| {
                format!("SetFileAttributesW failed on {}: {}", path.display(), e)
            })?;
        }
    }
    Ok(())
}

/// Clears protective `FILE_ATTRIBUTE_READONLY` and removes explicit guard `Deny`/`Allow`
/// (`FILE_EXECUTE` / `FILE_READ_DATA`) ACEs on `path` so deletion or quarantine moves will not
/// fail with `Access Denied`.
pub fn clear_file_block_acl(path: &Path) -> Result<(), String> {
    clear_readonly_attr_if_present(path)?;
    match rewrite_guard_aces(path, GuardAceUpdate::ClearAllGuardAces) {
        Ok(()) => Ok(()),
        Err(msg)
            if msg.contains("Win32 error 2")
                || msg.contains("Win32 error 3") =>
        {
            Ok(())
        }
        Err(msg) => Err(msg),
    }
}

/// Recursively removes directory-level inherit-only Deny ACE on `dir` and clears any explicit
/// guard `Deny`/`Allow FILE_EXECUTE` ACEs on descendant files/subdirectories.
pub fn restore_dir_and_children_acl(dir: &Path) -> Result<usize, String> {
    if !dir.exists() {
        return Ok(0);
    }
    let mut cleared = 0usize;
    let mut stack = vec![dir.to_path_buf()];

    while let Some(current) = stack.pop() {
        if current.is_dir() {
            let _ = remove_dir_inherit_block(&current);
            if let Ok(entries) = fs::read_dir(&current) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if let Ok(insp) = inspect_dacl(&p)
                        && (insp.has_explicit_file_deny
                            || insp.has_explicit_file_read_deny
                            || insp.has_explicit_file_allow)
                        && rewrite_guard_aces(&p, GuardAceUpdate::ClearAllGuardAces).is_ok()
                    {
                        cleared += 1;
                    }
                }
            }
        } else if let Ok(insp) = inspect_dacl(&current)
            && (insp.has_explicit_file_deny
                || insp.has_explicit_file_read_deny
                || insp.has_explicit_file_allow)
            && rewrite_guard_aces(&current, GuardAceUpdate::ClearAllGuardAces).is_ok()
        {
            cleared += 1;
        }
    }

    Ok(cleared)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn make_temp_sandbox(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "we_exec_guard_acl_test_{}_{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_dir_inherit_and_whitelist_override_and_restore() {
        let root = make_temp_sandbox("inherit");
        let sub = root.join("1551961057").join("nested");
        fs::create_dir_all(&sub).unwrap();

        let txt = sub.join("readme.txt");
        fs::write(&txt, b"hello wallpaper").unwrap();

        let test_exe = sub.join("probe.exe");
        let sys_exe = Path::new(r"C:\Windows\System32\whoami.exe");
        if sys_exe.exists() {
            fs::copy(sys_exe, &test_exe).unwrap();
        } else {
            fs::write(&test_exe, b"MZ").unwrap();
        }

        apply_dir_inherit_block(&root).unwrap();
        assert!(has_dir_inherit_block(&root).unwrap());
        assert!(is_file_execute_blocked(&test_exe).unwrap());

        // Directories must stay traversable and data files must remain readable/writable/deletable.
        assert_eq!(fs::read_to_string(&txt).unwrap(), "hello wallpaper");
        fs::write(&txt, b"updated").unwrap();
        let extra = sub.join("temp.jpg");
        fs::write(&extra, b"jpegdata").unwrap();
        fs::remove_file(&extra).unwrap();

        if sys_exe.exists() {
            let err = Command::new(&test_exe).output();
            assert!(
                err.is_err(),
                "Expected kernel Access Denied when executing inherited-blocked PE"
            );
        }

        // Whitelist allow overrides inherited deny.
        apply_file_allow(&test_exe).unwrap();
        assert!(!is_file_execute_blocked(&test_exe).unwrap());
        if sys_exe.exists() {
            let out = Command::new(&test_exe).output().unwrap();
            assert!(out.status.success());
        }

        // Revoke allow restores block via inheritance.
        revoke_file_allow(&test_exe, true).unwrap();
        assert!(is_file_execute_blocked(&test_exe).unwrap());
        if sys_exe.exists() {
            assert!(Command::new(&test_exe).output().is_err());
        }

        restore_dir_and_children_acl(&root).unwrap();
        assert!(!has_dir_inherit_block(&root).unwrap());
        assert!(!is_file_execute_blocked(&test_exe).unwrap());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_single_file_block_and_clear_readonly_for_delete() {
        let root = make_temp_sandbox("single");
        let target = root.join("sample.exe");
        let sys_exe = Path::new(r"C:\Windows\System32\whoami.exe");
        if sys_exe.exists() {
            fs::copy(sys_exe, &target).unwrap();
        } else {
            fs::write(&target, b"MZ").unwrap();
        }

        apply_file_block(&target).unwrap();
        assert!(is_file_execute_blocked(&target).unwrap());
        if sys_exe.exists() {
            assert!(Command::new(&target).output().is_err());
        }

        // Set read-only attribute and ensure clear_file_block_acl unlocks clean deletion.
        let mut perms = fs::metadata(&target).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&target, perms).unwrap();

        clear_file_block_acl(&target).unwrap();
        assert!(!is_file_execute_blocked(&target).unwrap());
        fs::remove_file(&target).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_non_everyone_explicit_allow_detected_and_suppressed() {
        let root = make_temp_sandbox("non_everyone_allow");
        let sub = root.join("wp_1");
        fs::create_dir_all(&sub).unwrap();
        apply_dir_inherit_block(&root).unwrap();

        let target = sub.join("inherited_evil.exe");
        let sys_exe = Path::new(r"C:\Windows\System32\whoami.exe");
        if sys_exe.exists() {
            fs::copy(sys_exe, &target).unwrap();
        } else {
            fs::write(&target, b"MZ").unwrap();
        }

        // Initially blocked via directory-inherited Everyone Deny FILE_EXECUTE
        assert!(is_file_execute_blocked(&target).unwrap());
        if sys_exe.exists() {
            assert!(Command::new(&target).output().is_err());
        }

        // R5.3c attack: grant Explicit Allow FILE_EXECUTE to current user (leaving inherited Deny untouched)
        let grant_arg = match std::env::var("USERNAME") {
            Ok(u) if !u.trim().is_empty() => format!("{}:RX", u.trim()),
            _ => "*S-1-5-32-545:RX".to_string(),
        };
        let grant_status = Command::new("icacls")
            .arg(&target)
            .args(["/grant", &grant_arg])
            .status()
            .expect("icacls /grant");
        assert!(grant_status.success());

        // Must detect bypass immediately (effective_blocked == false) even though inherited Everyone Deny remains
        assert!(
            !is_file_execute_blocked(&target).unwrap(),
            "explicit non-Everyone Allow before inherited Deny must report unblocked"
        );
        if sys_exe.exists() {
            let out = Command::new(&target).output().unwrap();
            assert!(out.status.success());
        }

        // apply_file_block places explicit Everyone Deny FILE_EXECUTE at index 0 ahead of explicit Allows
        apply_file_block(&target).unwrap();
        assert!(is_file_execute_blocked(&target).unwrap());
        if sys_exe.exists() {
            assert!(Command::new(&target).output().is_err());
        }

        restore_dir_and_children_acl(&root).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_backup_privilege_graceful_and_file_read_lock_and_allow() {
        // Must never panic in non-elevated test runners.
        let _ = enable_backup_restore_privileges();
        let _ = is_backup_privilege_enabled();

        let root = make_temp_sandbox("read_lock");
        let sub = root.join("wp_read");
        fs::create_dir_all(&sub).unwrap();
        apply_dir_inherit_block(&root).unwrap();

        // Directory must NEVER accept file read lock
        assert!(deny_file_exec_and_read(&sub, true).is_err());

        // Normal wallpaper assets stay readable and untouched
        let asset = sub.join("preview.jpg");
        fs::write(&asset, b"\xFF\xD8\xFF\xE0wallpaper").unwrap();
        assert_eq!(fs::read(&asset).unwrap(), b"\xFF\xD8\xFF\xE0wallpaper");

        let target = sub.join("tool.exe");
        let sys_exe = Path::new(r"C:\Windows\System32\whoami.exe");
        if sys_exe.exists() {
            fs::copy(sys_exe, &target).unwrap();
        } else {
            fs::write(&target, b"MZ\x90\x00").unwrap();
        }

        deny_file_exec_and_read(&target, true).unwrap();
        assert!(is_file_execute_blocked(&target).unwrap());
        assert!(is_file_read_blocked(&target).unwrap());
        // Standard read without FILE_FLAG_BACKUP_SEMANTICS must fail with PermissionDenied
        assert!(fs::read(&target).is_err());
        // Sibling asset must stay readable
        assert_eq!(fs::read(&asset).unwrap(), b"\xFF\xD8\xFF\xE0wallpaper");

        // Verify explicit Everyone Deny ahead of explicit User Allow stays un-bypassable via icacls /grant :R
        let grant_arg = match std::env::var("USERNAME") {
            Ok(u) if !u.trim().is_empty() => format!("{}:R", u.trim()),
            _ => "*S-1-5-32-545:R".to_string(),
        };
        let grant_status = Command::new("icacls")
            .arg(&target)
            .args(["/grant", &grant_arg])
            .status()
            .expect("icacls /grant :R");
        assert!(grant_status.success());
        assert!(is_file_read_blocked(&target).unwrap());
        assert!(fs::read(&target).is_err());

        // Attacker removes explicit Everyone Deny (falling back to dir-inherited FILE_EXECUTE only)
        let rem_status = Command::new("icacls")
            .arg(&target)
            .args(["/remove:d", "*S-1-1-0"])
            .status()
            .expect("icacls /remove:d *S-1-1-0");
        assert!(rem_status.success());
        assert!(is_file_execute_blocked(&target).unwrap());
        assert!(
            !is_file_read_blocked(&target).unwrap(),
            "removing explicit Deny FILE_READ_DATA must be detected even while FILE_EXECUTE remains blocked"
        );
        assert!(fs::read(&target).is_ok());

        // Self-heal re-applies Everyone Deny (FILE_EXECUTE | FILE_READ_DATA) at index 0
        deny_file_exec_and_read(&target, true).unwrap();
        assert!(is_file_execute_blocked(&target).unwrap());
        assert!(is_file_read_blocked(&target).unwrap());
        assert!(fs::read(&target).is_err());

        // Whitelist allow cleanly strips FILE_READ_DATA + FILE_EXECUTE Deny
        allow_file_exec(&target).unwrap();
        assert!(!is_file_execute_blocked(&target).unwrap());
        assert!(!is_file_read_blocked(&target).unwrap());
        assert!(fs::read(&target).is_ok());
        if sys_exe.exists() {
            assert!(Command::new(&target).output().unwrap().status.success());
        }

        // Re-lock and verify Steam-style deletion still succeeds (DELETE right never denied)
        deny_file_exec_and_read(&target, true).unwrap();
        assert!(fs::remove_file(&target).is_ok());

        restore_dir_and_children_acl(&root).unwrap();
        let _ = fs::remove_dir_all(&root);
    }
}
