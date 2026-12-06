use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::thread;
use std::time::{Duration, SystemTime};

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use windows::Win32::Foundation::{GetLastError, HANDLE, HWND};
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext, CryptCATAdminAcquireContext2,
    CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext,
    CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_FIND_SUBJECT_CERT, CERT_INFO, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
    CERT_QUERY_CONTENT_TYPE_FLAGS, CERT_QUERY_ENCODING_TYPE, CERT_QUERY_FORMAT_FLAG_BINARY,
    CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO, CMSG_SIGNER_INFO_PARAM, CertCloseStore,
    CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW, CryptMsgClose,
    CryptMsgGetParam, CryptQueryObject, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_DATA_PROVIDER_FLAGS, WINTRUST_DATA_UNION_CHOICE, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE,
    WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
    WTD_UI_NONE, WTD_UICONTEXT_EXECUTE, WinVerifyTrust,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::core::{HSTRING, PCWSTR, PWSTR};

use crate::config::{
    AppConfig, DetectedItem, FileCategory, ItemStatus, SignatureStatus, normalize_path_display,
    normalize_path_key, now_timestamp_string,
};
use crate::discovery::{
    WallpaperInfo, build_wallpaper_index, resolve_wallpaper_with_index,
};

const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
const FILE_ATTRIBUTE_SYSTEM: u32 = 0x4;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

const PE_EXEC_EXTS: &[&str] = &["exe", "com", "scr", "msi", "msp", "pif"];
const PE_LIB_EXTS: &[&str] = &["dll", "sys", "ocx", "cpl"];
const SCRIPT_EXTS: &[&str] = &[
    "bat", "cmd", "ps1", "psm1", "psd1", "vbs", "vbe", "wsf", "wsh", "hta", "jse", "vb",
];
const ENTRY_EXTS: &[&str] = &["lnk", "reg", "jar"];

const TRUST_E_NOSIGNATURE_CODE: i32 = 0x800B_0100u32 as i32;
const TRUST_E_EXPLICIT_DISTRUST_CODE: i32 = 0x800B_0111u32 as i32;
const TRUST_E_SUBJECT_NOT_TRUSTED_CODE: i32 = 0x800B_0004u32 as i32;
const TRUST_E_SUBJECT_FORM_UNKNOWN_CODE: u32 = 0x800B_0003;
const TRUST_E_PROVIDER_UNKNOWN_CODE: u32 = 0x800B_0001;
const CERT_E_EXPIRED_CODE: i32 = 0x800B_0101u32 as i32;
const CERT_E_UNTRUSTEDROOT_CODE: i32 = 0x800B_0109u32 as i32;
const CERT_E_REVOKED_CODE: i32 = 0x800B_010Cu32 as i32;
const CRYPT_E_SECURITY_SETTINGS_CODE: i32 = 0x8009_2026u32 as i32;
const TRUST_E_BAD_DIGEST_CODE: i32 = 0x8009_6010u32 as i32;

/// Classifies a file path by extension or PE binary header (`MZ` + `e_lfanew` -> `PE\0\0`).
/// Normal Web wallpaper assets (`.js`, `.html`, `.css`, `.png`, `.jpg`, `.mp4`, `.pkg`, etc.)
/// are NOT flagged unless their binary header is a valid PE executable/DLL.
pub fn classify_file(path: &Path) -> Option<FileCategory> {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    if PE_EXEC_EXTS.contains(&ext.as_str()) {
        return Some(FileCategory::PeExecutable);
    }
    if PE_LIB_EXTS.contains(&ext.as_str()) {
        return Some(FileCategory::PeLibrary);
    }
    if SCRIPT_EXTS.contains(&ext.as_str()) {
        return Some(FileCategory::Script);
    }
    if ENTRY_EXTS.contains(&ext.as_str()) {
        return Some(FileCategory::ShortcutOrPackage);
    }

    if is_pe_magic(path) {
        return Some(FileCategory::DisguisedPe);
    }

    None
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeFingerprint {
    pub file_size: u64,
    pub sha256: String,
    pub time_date_stamp: u32,
    pub size_of_image: u32,
    pub entry_point_rva: u32,
    pub section_hash: String,
}

#[derive(Debug, Clone, Copy)]
struct PeParsedHeaders {
    e_lfanew: u64,
    num_sections: u16,
    time_date_stamp: u32,
    size_of_opt_header: u16,
    size_of_image: u32,
    entry_point_rva: u32,
}

/// Checks whether a file starts with DOS `MZ` magic and points via `e_lfanew` to `PE\0\0`.
pub fn is_pe_magic(path: &Path) -> bool {
    let mut file = match open_file_for_read(path) {
        Ok(f) => f,
        Err(_) => return false,
    };

    let len = match file.metadata() {
        Ok(m) => m.len(),
        Err(_) => return false,
    };
    if len < 68 {
        return false;
    }

    let mut dos_hdr = [0u8; 64];
    if file.read_exact(&mut dos_hdr).is_err() {
        return false;
    }
    if dos_hdr[0] != b'M' || dos_hdr[1] != b'Z' {
        return false;
    }

    let e_lfanew = u32::from_le_bytes([dos_hdr[60], dos_hdr[61], dos_hdr[62], dos_hdr[63]]) as u64;
    // Bound e_lfanew within file and reasonable 16 MiB header limit
    if e_lfanew < 4 || e_lfanew + 4 > len || e_lfanew > 16 * 1024 * 1024 {
        return false;
    }

    if file.seek(SeekFrom::Start(e_lfanew)).is_err() {
        return false;
    }
    let mut pe_sig = [0u8; 4];
    if file.read_exact(&mut pe_sig).is_err() {
        return false;
    }
    pe_sig == *b"PE\0\0"
}

fn parse_pe_headers(file: &mut File, file_len: u64) -> Option<PeParsedHeaders> {
    if file_len < 64 {
        return None;
    }
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut dos_hdr = [0u8; 64];
    file.read_exact(&mut dos_hdr).ok()?;
    if dos_hdr[0] != b'M' || dos_hdr[1] != b'Z' {
        return None;
    }

    let e_lfanew = u32::from_le_bytes([dos_hdr[60], dos_hdr[61], dos_hdr[62], dos_hdr[63]]) as u64;
    if e_lfanew < 4
        || e_lfanew > 16 * 1024 * 1024
        || e_lfanew.saturating_add(24 + 60) > file_len
    {
        return None;
    }

    file.seek(SeekFrom::Start(e_lfanew)).ok()?;
    let mut pe_file_hdr = [0u8; 24];
    file.read_exact(&mut pe_file_hdr).ok()?;
    if pe_file_hdr[0..4] != *b"PE\0\0" {
        return None;
    }

    let num_sections = u16::from_le_bytes([pe_file_hdr[6], pe_file_hdr[7]]);
    let time_date_stamp =
        u32::from_le_bytes([pe_file_hdr[8], pe_file_hdr[9], pe_file_hdr[10], pe_file_hdr[11]]);
    let size_of_opt_header = u16::from_le_bytes([pe_file_hdr[20], pe_file_hdr[21]]);

    if size_of_opt_header < 60
        || e_lfanew
            .saturating_add(24)
            .saturating_add(size_of_opt_header as u64)
            > file_len
    {
        return None;
    }

    let mut opt_prefix = [0u8; 60];
    file.read_exact(&mut opt_prefix).ok()?;
    let magic = u16::from_le_bytes([opt_prefix[0], opt_prefix[1]]);
    if magic != 0x010B && magic != 0x020B {
        return None;
    }

    let entry_point_rva =
        u32::from_le_bytes([opt_prefix[16], opt_prefix[17], opt_prefix[18], opt_prefix[19]]);
    let size_of_image =
        u32::from_le_bytes([opt_prefix[56], opt_prefix[57], opt_prefix[58], opt_prefix[59]]);

    Some(PeParsedHeaders {
        e_lfanew,
        num_sections,
        time_date_stamp,
        size_of_opt_header,
        size_of_image,
        entry_point_rva,
    })
}

/// Reads `(TimeDateStamp, SizeOfImage, AddressOfEntryPoint)` from a PE file's headers.
pub fn read_pe_header_key(path: &Path) -> Option<(u32, u32, u32)> {
    let mut file = open_file_for_read(path).ok()?;
    let file_len = file.metadata().ok()?.len();
    let hdr = parse_pe_headers(&mut file, file_len)?;
    Some((hdr.time_date_stamp, hdr.size_of_image, hdr.entry_point_rva))
}

fn compute_pe_section_hash_from_file(
    file: &mut File,
    file_len: u64,
    hdr: &PeParsedHeaders,
) -> Option<String> {
    if hdr.num_sections == 0 || hdr.num_sections > 256 {
        return None;
    }
    let sec_table_off = hdr
        .e_lfanew
        .saturating_add(24)
        .saturating_add(hdr.size_of_opt_header as u64);
    let sec_table_bytes = (hdr.num_sections as usize) * 40;
    if sec_table_off.saturating_add(sec_table_bytes as u64) > file_len {
        return None;
    }

    file.seek(SeekFrom::Start(sec_table_off)).ok()?;
    let mut sec_table = vec![0u8; sec_table_bytes];
    file.read_exact(&mut sec_table).ok()?;

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut hashed_bytes = 0u64;

    for sec in sec_table.chunks_exact(40) {
        let size_of_raw = u32::from_le_bytes([sec[16], sec[17], sec[18], sec[19]]) as u64;
        let ptr_to_raw = u32::from_le_bytes([sec[20], sec[21], sec[22], sec[23]]) as u64;
        if size_of_raw == 0 || ptr_to_raw >= file_len {
            continue;
        }
        let end = ptr_to_raw.saturating_add(size_of_raw).min(file_len);
        let mut remaining = end - ptr_to_raw;
        if remaining == 0 {
            continue;
        }
        file.seek(SeekFrom::Start(ptr_to_raw)).ok()?;
        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            let n = file.read(&mut buf[..to_read]).ok()?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            hashed_bytes += n as u64;
            remaining -= n as u64;
        }
    }

    if hashed_bytes == 0 {
        return None;
    }

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(hex, "{:02x}", byte);
    }
    Some(hex)
}

/// Computes SHA-256 exclusively over PE sections' raw data regions (excluding trailing overlays).
pub fn compute_pe_section_hash(path: &Path) -> Option<String> {
    let mut file = open_file_for_read(path).ok()?;
    let file_len = file.metadata().ok()?.len();
    let hdr = parse_pe_headers(&mut file, file_len)?;
    compute_pe_section_hash_from_file(&mut file, file_len, &hdr)
}

/// Computes full PE structural + content fingerprint for escaped-copy & hollowing tracking.
pub fn compute_pe_fingerprint(path: &Path) -> Option<PeFingerprint> {
    let mut file = open_file_for_read(path).ok()?;
    let file_size = file.metadata().ok()?.len();
    let hdr = parse_pe_headers(&mut file, file_size)?;
    let section_hash = compute_pe_section_hash_from_file(&mut file, file_size, &hdr)?;
    let sha256 = compute_sha256_from_file(&mut file).ok()?;

    Some(PeFingerprint {
        file_size,
        sha256,
        time_date_stamp: hdr.time_date_stamp,
        size_of_image: hdr.size_of_image,
        entry_point_rva: hdr.entry_point_rva,
        section_hash,
    })
}

fn compute_sha256_from_file(file: &mut File) -> io::Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(hex, "{:02x}", byte);
    }
    Ok(hex)
}

/// Computes lowercase hex SHA-256 of a file using streaming 64 KiB reads (`SeBackupPrivilege`-aware).
pub fn compute_sha256(path: &Path) -> io::Result<String> {
    let mut file = open_file_for_read(path)?;
    compute_sha256_from_file(&mut file)
}

/// Opens a file read-only; if standard open fails with `Access Denied` (e.g. due to
/// `Deny FILE_READ_DATA`), falls back to Win32 `CreateFileW` with `FILE_FLAG_BACKUP_SEMANTICS`
/// so the guard (with `SeBackupPrivilege`) can still scan/hash/quarantine read-locked files.
pub fn open_file_for_read(path: &Path) -> io::Result<File> {
    match open_read_plain_with_retry(path) {
        Ok(f) => Ok(f),
        Err(plain_err) => {
            let is_denied = plain_err.kind() == io::ErrorKind::PermissionDenied
                || plain_err.raw_os_error() == Some(5);
            if !is_denied {
                return Err(plain_err);
            }
            open_read_backup_semantics_with_retry(path).or(Err(plain_err))
        }
    }
}

fn open_read_plain_with_retry(path: &Path) -> io::Result<File> {
    let mut last_err = None;
    for attempt in 0..4 {
        match File::open(path) {
            Ok(f) => return Ok(f),
            Err(e) => {
                let is_sharing = e.raw_os_error() == Some(32) || e.raw_os_error() == Some(33);
                last_err = Some(e);
                if !is_sharing || attempt == 3 {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::Other, "open failed")))
}

fn open_read_backup_semantics_with_retry(path: &Path) -> io::Result<File> {
    let norm = normalize_path_display(path);
    let path_h = HSTRING::from(&norm);
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

    for attempt in 0..4 {
        let handle_res = unsafe {
            CreateFileW(
                PCWSTR(path_h.as_ptr()),
                FILE_GENERIC_READ.0,
                share,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
        };
        match handle_res {
            Ok(h) if !h.is_invalid() => {
                // SAFETY: `CreateFileW` returned a newly owned valid Win32 file HANDLE.
                let file = unsafe { File::from_raw_handle(h.0) };
                return Ok(file);
            }
            Ok(_) => {
                return Err(io::Error::last_os_error());
            }
            Err(_) => {
                let err = io::Error::last_os_error();
                let is_sharing = err.raw_os_error() == Some(32) || err.raw_os_error() == Some(33);
                if !is_sharing || attempt == 3 {
                    return Err(err);
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
    Err(io::Error::new(io::ErrorKind::Other, "backup open failed"))
}

/// Verifies Windows Authenticode digital signature using `WinVerifyTrust`,
/// falling back to Windows Security Catalog verification for catalog-signed binaries.
pub fn verify_authenticode(path: &Path, category: &FileCategory) -> SignatureStatus {
    if !category.is_pe() {
        return SignatureStatus::Unknown;
    }

    let norm = normalize_path_display(path);
    let path_h = HSTRING::from(&norm);
    let backup_file = open_file_for_read(path).ok();
    let h_file = backup_file
        .as_ref()
        .map(|f| HANDLE(f.as_raw_handle()))
        .unwrap_or_default();

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path_h.as_ptr()),
        hFile: h_file,
        pgKnownSubject: std::ptr::null_mut(),
    };

    let status = run_wintrust_verify(
        WTD_CHOICE_FILE,
        WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
    );
    drop(backup_file);

    if status == 0 {
        let signer = extract_signer_display_name(&path_h);
        return SignatureStatus::SignedValid { signer };
    }

    if status == TRUST_E_NOSIGNATURE_CODE {
        let last = unsafe { GetLastError().0 };
        if last == TRUST_E_SUBJECT_FORM_UNKNOWN_CODE || last == TRUST_E_PROVIDER_UNKNOWN_CODE {
            return SignatureStatus::Unknown;
        }
        if let Some(cat_status) = verify_catalog_signature(path, &path_h) {
            return cat_status;
        }
        return SignatureStatus::Unsigned;
    }

    map_wintrust_error(status)
}

fn run_wintrust_verify(choice: WINTRUST_DATA_UNION_CHOICE, union_data: WINTRUST_DATA_0) -> i32 {
    let hwnd_none = HWND((-1isize) as *mut c_void);
    let mut action_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut verify_data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: choice,
        Anonymous: union_data,
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: HANDLE::default(),
        pwszURLReference: PWSTR::null(),
        dwProvFlags: WINTRUST_DATA_PROVIDER_FLAGS(
            WTD_CACHE_ONLY_URL_RETRIEVAL.0 | WTD_REVOCATION_CHECK_NONE.0,
        ),
        dwUIContext: WTD_UICONTEXT_EXECUTE,
        pSignatureSettings: std::ptr::null_mut(),
    };

    let status = unsafe {
        WinVerifyTrust(
            hwnd_none,
            &mut action_guid,
            &mut verify_data as *mut WINTRUST_DATA as *mut c_void,
        )
    };

    // Always close WVT state data before returning
    verify_data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            hwnd_none,
            &mut action_guid,
            &mut verify_data as *mut WINTRUST_DATA as *mut c_void,
        );
    }
    status
}

fn verify_catalog_signature(path: &Path, path_h: &HSTRING) -> Option<SignatureStatus> {
    let mut h_cat_admin: isize = 0;
    let acquired = unsafe {
        CryptCATAdminAcquireContext2(&mut h_cat_admin, None, PCWSTR::null(), None, Some(0))
    }
    .is_ok()
        || unsafe { CryptCATAdminAcquireContext(&mut h_cat_admin, None, Some(0)) }.is_ok();
    if !acquired || h_cat_admin == 0 {
        return None;
    }

    let result = verify_catalog_with_admin(h_cat_admin, path, path_h);
    unsafe {
        let _ = CryptCATAdminReleaseContext(h_cat_admin, 0);
    }
    result
}

fn verify_catalog_with_admin(
    h_cat_admin: isize,
    path: &Path,
    path_h: &HSTRING,
) -> Option<SignatureStatus> {
    let file = open_file_for_read(path).ok()?;
    let file_handle = HANDLE(file.as_raw_handle());

    let mut hash_len: u32 = 0;
    let _ = unsafe {
        CryptCATAdminCalcHashFromFileHandle2(h_cat_admin, file_handle, &mut hash_len, None, Some(0))
    };
    if hash_len == 0 {
        return None;
    }

    let mut hash = vec![0u8; hash_len as usize];
    if unsafe {
        CryptCATAdminCalcHashFromFileHandle2(
            h_cat_admin,
            file_handle,
            &mut hash_len,
            Some(hash.as_mut_ptr()),
            Some(0),
        )
    }
    .is_err()
    {
        return None;
    }
    hash.truncate(hash_len as usize);

    let mut member_tag = String::with_capacity(hash.len() * 2);
    for b in &hash {
        use std::fmt::Write;
        let _ = write!(member_tag, "{:02X}", b);
    }
    let tag_h = HSTRING::from(&member_tag);

    let mut h_cat_info = unsafe { CryptCATAdminEnumCatalogFromHash(h_cat_admin, &hash, Some(0), None) };
    let mut invalid_fallback: Option<SignatureStatus> = None;

    while h_cat_info != 0 {
        let mut cat_info = CATALOG_INFO {
            cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32,
            wszCatalogFile: [0u16; 260],
        };
        if unsafe { CryptCATCatalogInfoFromContext(h_cat_info, &mut cat_info, 0) }.is_ok() {
            let mut cat_wvt = WINTRUST_CATALOG_INFO {
                cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
                dwCatalogVersion: 0,
                pcwszCatalogFilePath: PCWSTR(cat_info.wszCatalogFile.as_ptr()),
                pcwszMemberTag: PCWSTR(tag_h.as_ptr()),
                pcwszMemberFilePath: PCWSTR(path_h.as_ptr()),
                hMemberFile: file_handle,
                pbCalculatedFileHash: hash.as_mut_ptr(),
                cbCalculatedFileHash: hash.len() as u32,
                pcCatalogContext: std::ptr::null_mut(),
                hCatAdmin: h_cat_admin,
            };

            let status = run_wintrust_verify(
                WTD_CHOICE_CATALOG,
                WINTRUST_DATA_0 {
                    pCatalog: &mut cat_wvt,
                },
            );
            if status == 0 {
                let end = cat_info
                    .wszCatalogFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(cat_info.wszCatalogFile.len());
                let cat_path_str = String::from_utf16_lossy(&cat_info.wszCatalogFile[..end]);
                let signer = extract_signer_display_name(&HSTRING::from(&cat_path_str))
                    .or_else(|| Some("Windows Catalog".to_string()));
                unsafe {
                    let _ = CryptCATAdminReleaseCatalogContext(h_cat_admin, h_cat_info, 0);
                }
                return Some(SignatureStatus::SignedValid { signer });
            } else if status != TRUST_E_NOSIGNATURE_CODE && invalid_fallback.is_none() {
                invalid_fallback = Some(map_wintrust_error(status));
            }
        }

        h_cat_info = unsafe {
            CryptCATAdminEnumCatalogFromHash(h_cat_admin, &hash, Some(0), Some(&mut h_cat_info))
        };
    }

    invalid_fallback
}

fn map_wintrust_error(status: i32) -> SignatureStatus {
    let reason = match status {
        TRUST_E_EXPLICIT_DISTRUST_CODE => "发布者被明确不信任".to_string(),
        TRUST_E_SUBJECT_NOT_TRUSTED_CODE => "签名主题不受信任".to_string(),
        CERT_E_EXPIRED_CODE => "签名证书已过期".to_string(),
        CERT_E_UNTRUSTEDROOT_CODE => "根证书不受信任".to_string(),
        CERT_E_REVOKED_CODE => "签名证书已被吊销".to_string(),
        TRUST_E_BAD_DIGEST_CODE => "文件内容或哈希已被篡改".to_string(),
        CRYPT_E_SECURITY_SETTINGS_CODE => "被系统安全策略禁止".to_string(),
        other => format!("验证失败 0x{:08X}", other as u32),
    };
    SignatureStatus::Invalid { reason }
}

fn extract_signer_display_name(path_h: &HSTRING) -> Option<String> {
    let mut encoding = CERT_QUERY_ENCODING_TYPE::default();
    let mut content_type = Default::default();
    let mut format_type = Default::default();
    let mut store = HCERTSTORE::default();
    let mut hmsg: *mut c_void = std::ptr::null_mut();

    let ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            path_h.as_ptr() as *const c_void,
            CERT_QUERY_CONTENT_TYPE_FLAGS(
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED.0
                    | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED.0,
            ),
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            Some(&mut encoding),
            Some(&mut content_type),
            Some(&mut format_type),
            Some(&mut store),
            Some(&mut hmsg),
            None,
        )
    };
    if ok.is_err() || hmsg.is_null() || store.is_invalid() {
        if !hmsg.is_null() {
            unsafe {
                let _ = CryptMsgClose(Some(hmsg));
            }
        }
        if !store.is_invalid() {
            unsafe {
                let _ = CertCloseStore(Some(store), 0);
            }
        }
        return None;
    }

    let mut signer_size: u32 = 0;
    let mut result_name: Option<String> = None;

    let got_size = unsafe {
        CryptMsgGetParam(
            hmsg,
            CMSG_SIGNER_INFO_PARAM,
            0,
            None,
            &mut signer_size,
        )
    };
    if got_size.is_ok() && signer_size > 0 {
        let mut buf = vec![0u8; signer_size as usize];
        let got_info = unsafe {
            CryptMsgGetParam(
                hmsg,
                CMSG_SIGNER_INFO_PARAM,
                0,
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut signer_size,
            )
        };
        if got_info.is_ok() {
            let signer_info = unsafe { &*(buf.as_ptr() as *const CMSG_SIGNER_INFO) };
            let mut cert_info = CERT_INFO {
                Issuer: signer_info.Issuer,
                SerialNumber: signer_info.SerialNumber,
                ..Default::default()
            };
            let cert_ctx: *const CERT_CONTEXT = unsafe {
                CertFindCertificateInStore(
                    store,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    0,
                    CERT_FIND_SUBJECT_CERT,
                    Some(&mut cert_info as *mut CERT_INFO as *const c_void),
                    None,
                )
            };
            if !cert_ctx.is_null() {
                let mut name_buf = [0u16; 256];
                let len = unsafe {
                    CertGetNameStringW(
                        cert_ctx,
                        CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        0,
                        None,
                        Some(&mut name_buf),
                    )
                };
                if len > 1 {
                    let s = String::from_utf16_lossy(&name_buf[..(len as usize - 1)])
                        .trim()
                        .to_string();
                    if !s.is_empty() {
                        result_name = Some(s);
                    }
                }
                unsafe {
                    let _ = CertFreeCertificateContext(Some(cert_ctx));
                }
            }
        }
    }

    unsafe {
        let _ = CryptMsgClose(Some(hmsg));
        let _ = CertCloseStore(Some(store), 0);
    }
    result_name
}

/// Scans a single file. Returns `None` if the file does not exist or is not a target executable/script/disguised PE.
pub fn scan_single_file(
    path: &Path,
    watched_dirs: &[String],
    config: &AppConfig,
) -> Option<DetectedItem> {
    scan_single_file_with_index(path, watched_dirs, config, None)
}

/// Scans a single file using an optional prebuilt wallpaper `project.json` index.
pub fn scan_single_file_with_index(
    path: &Path,
    watched_dirs: &[String],
    config: &AppConfig,
    index: Option<&HashMap<String, WallpaperInfo>>,
) -> Option<DetectedItem> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }

    let category = classify_file(path)?;
    let sha256 = compute_sha256(path).unwrap_or_default();
    let signature = verify_authenticode(path, &category);
    let wp = resolve_wallpaper_with_index(path, watched_dirs, index);

    let status = if let Some(entry) = config.find_whitelist_entry(path) {
        if !sha256.is_empty() && entry.sha256.eq_ignore_ascii_case(&sha256) {
            ItemStatus::Allowed
        } else {
            ItemStatus::Tampered
        }
    } else {
        ItemStatus::Detected
    };

    let norm_display = normalize_path_display(path);
    let id = norm_display.to_lowercase();
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let extension = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let attrs = meta.file_attributes();
    let is_hidden_or_system =
        (attrs & FILE_ATTRIBUTE_HIDDEN) != 0 || (attrs & FILE_ATTRIBUTE_SYSTEM) != 0;

    let (modified_at, modified_epoch_secs) = format_system_time(meta.modified().ok());

    Some(DetectedItem {
        id,
        path: std::path::PathBuf::from(norm_display),
        file_name,
        extension,
        wallpaper_id: wp.id,
        wallpaper_title: wp.title,
        wallpaper_type: wp.wallpaper_type,
        category,
        status,
        sha256,
        signature,
        size_bytes: meta.len(),
        modified_at,
        modified_epoch_secs,
        is_hidden_or_system,
        acl_blocked: false,
        detected_at: now_timestamp_string(),
    })
}

fn format_system_time(st: Option<SystemTime>) -> (String, i64) {
    let Some(t) = st else {
        return ("-".to_string(), 0);
    };
    let dt: DateTime<Local> = t.into();
    (dt.format("%Y-%m-%d %H:%M:%S").to_string(), dt.timestamp())
}

/// Recursively scans a single directory (including hidden/system files, skipping symlink loops).
pub fn scan_directory(dir: &Path, config: &AppConfig) -> Vec<DetectedItem> {
    let dir_str = normalize_path_display(dir);
    let watched = vec![dir_str];
    let index = build_wallpaper_index(&watched);
    let mut items = Vec::new();
    collect_dir_recursive(dir, &watched, config, &index, &mut items);
    sort_items(&mut items);
    items
}

/// Recursively scans all configured watched directories and deduplicates detected items by normalized path.
pub fn scan_all_dirs(watched_dirs: &[String], config: &AppConfig) -> Vec<DetectedItem> {
    let index = build_wallpaper_index(watched_dirs);
    let mut items = Vec::new();
    let mut seen_ids = Vec::new();

    for dir_str in watched_dirs {
        let dir = Path::new(dir_str);
        if !dir.is_dir() {
            continue;
        }
        let mut dir_items = Vec::new();
        collect_dir_recursive(dir, watched_dirs, config, &index, &mut dir_items);
        for item in dir_items {
            if !seen_ids.contains(&item.id) {
                seen_ids.push(item.id.clone());
                items.push(item);
            }
        }
    }

    sort_items(&mut items);
    items
}

fn collect_dir_recursive(
    dir: &Path,
    watched_dirs: &[String],
    config: &AppConfig,
    index: &HashMap<String, WallpaperInfo>,
    out: &mut Vec<DetectedItem>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let attrs = meta.file_attributes();
        let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || meta.file_type().is_symlink();
        if meta.is_dir() {
            if !is_reparse {
                collect_dir_recursive(&path, watched_dirs, config, index, out);
            }
            continue;
        }
        let is_target_file = if meta.is_file() {
            true
        } else if is_reparse {
            // Follow file symlinks (`mklink` to PE/script) while skipping directory junctions.
            fs::metadata(&path).map(|m| m.is_file()).unwrap_or(false)
        } else {
            false
        };
        if is_target_file {
            if let Some(item) = scan_single_file_with_index(&path, watched_dirs, config, Some(index))
            {
                out.push(item);
            }
        }
    }
}

fn sort_items(items: &mut [DetectedItem]) {
    items.sort_by(|a, b| {
        a.wallpaper_id
            .cmp(&b.wallpaper_id)
            .then_with(|| a.file_name.to_lowercase().cmp(&b.file_name.to_lowercase()))
            .then_with(|| normalize_path_key(&a.path).cmp(&normalize_path_key(&b.path)))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_classify_extensions_and_disguised_pe() {
        let tmp = std::env::temp_dir().join(format!("we_guard_scan_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        // Normal web JS/HTML should NOT be classified
        let js = tmp.join("app.js");
        fs::write(&js, "console.log('wallpaper');").unwrap();
        assert_eq!(classify_file(&js), None);

        let html = tmp.join("index.html");
        fs::write(&html, "<html><body>Hello</body></html>").unwrap();
        assert_eq!(classify_file(&html), None);

        // Disguised PE (MZ header + e_lfanew -> PE\0\0) with .jpg / no extension
        let mut fake_pe = vec![0u8; 0x90];
        fake_pe[0] = b'M';
        fake_pe[1] = b'Z';
        fake_pe[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        fake_pe[0x80..0x84].copy_from_slice(b"PE\0\0");

        let disguised_jpg = tmp.join("payload.jpg");
        fs::write(&disguised_jpg, &fake_pe).unwrap();
        assert_eq!(classify_file(&disguised_jpg), Some(FileCategory::DisguisedPe));

        let disguised_noext = tmp.join("payload_noext");
        fs::write(&disguised_noext, &fake_pe).unwrap();
        assert_eq!(
            classify_file(&disguised_noext),
            Some(FileCategory::DisguisedPe)
        );

        // Case-insensitive and double extension
        let evil_upper = tmp.join("EVIL.EXE");
        fs::write(&evil_upper, b"dummy").unwrap();
        assert_eq!(classify_file(&evil_upper), Some(FileCategory::PeExecutable));

        let dbl_bat = tmp.join("readme.txt.BaT");
        fs::write(&dbl_bat, b"@echo off").unwrap();
        assert_eq!(classify_file(&dbl_bat), Some(FileCategory::Script));

        let sha = compute_sha256(&disguised_jpg).unwrap();
        assert_eq!(sha.len(), 64);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_winverifytrust_on_system_exe() {
        let sys_cmd = PathBuf::from(r"C:\Windows\System32\cmd.exe");
        if sys_cmd.exists() {
            let status = verify_authenticode(&sys_cmd, &FileCategory::PeExecutable);
            assert!(
                matches!(status, SignatureStatus::SignedValid { .. }),
                "expected cmd.exe to have valid signature, got {:?}",
                status
            );
        }
    }

    #[test]
    fn test_pe_fingerprint_ignores_trailing_overlay() {
        let tmp = std::env::temp_dir().join(format!("we_guard_pe_fp_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        // Build minimal synthetic PE32+ with 1 section (.text at raw offset 0x200, size 0x200)
        let mut pe = vec![0u8; 0x400];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[60..64].copy_from_slice(&0x80u32.to_le_bytes()); // e_lfanew = 0x80
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // Machine AMD64
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
        pe[0x88..0x8C].copy_from_slice(&0x6543_2100u32.to_le_bytes()); // TimeDateStamp
        pe[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes()); // SizeOfOptionalHeader = 240
        // Optional header at 0x98
        pe[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes()); // Magic PE32+
        pe[0xA8..0xAC].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
        pe[0xD0..0xD4].copy_from_slice(&0x4000u32.to_le_bytes()); // SizeOfImage
        // Section header at 0x98 + 0xF0 = 0x188
        pe[0x188..0x18D].copy_from_slice(b".text");
        pe[0x198..0x19C].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
        pe[0x19C..0x1A0].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
        // Section raw payload at 0x200..0x400
        for (i, byte) in pe[0x200..0x400].iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(31).wrapping_add(7);
        }

        let orig_path = tmp.join("sample.exe");
        fs::write(&orig_path, &pe).unwrap();

        // Append random trailing overlay bytes (like an attacker evading SHA-256)
        let mut padded = pe.clone();
        padded.extend_from_slice(b"EXTRA_OVERLAY_GARBAGE_BYTES_1234567890");
        let padded_path = tmp.join("sample_padded.exe");
        fs::write(&padded_path, &padded).unwrap();

        let fp_orig = compute_pe_fingerprint(&orig_path).expect("orig fp");
        let fp_pad = compute_pe_fingerprint(&padded_path).expect("padded fp");

        assert_ne!(fp_orig.file_size, fp_pad.file_size);
        assert_ne!(fp_orig.sha256, fp_pad.sha256);
        assert_eq!(fp_orig.time_date_stamp, 0x6543_2100);
        assert_eq!(fp_orig.size_of_image, 0x4000);
        assert_eq!(fp_orig.entry_point_rva, 0x1000);
        assert_eq!(
            read_pe_header_key(&orig_path),
            Some((0x6543_2100, 0x4000, 0x1000))
        );
        assert_eq!(read_pe_header_key(&orig_path), read_pe_header_key(&padded_path));
        assert_eq!(fp_orig.section_hash, fp_pad.section_hash);
        assert_eq!(
            compute_pe_section_hash(&orig_path),
            compute_pe_section_hash(&padded_path)
        );

        // Verify on a real Windows PE too (e.g. cmd.exe copied + padded)
        let sys_cmd = PathBuf::from(r"C:\Windows\System32\cmd.exe");
        if sys_cmd.exists() {
            let mut cmd_bytes = fs::read(&sys_cmd).unwrap();
            cmd_bytes.extend_from_slice(&[0xAB; 19]);
            let cmd_pad = tmp.join("cmd_padded.exe");
            fs::write(&cmd_pad, &cmd_bytes).unwrap();
            assert_eq!(read_pe_header_key(&sys_cmd), read_pe_header_key(&cmd_pad));
            assert_eq!(
                compute_pe_section_hash(&sys_cmd),
                compute_pe_section_hash(&cmd_pad)
            );
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
