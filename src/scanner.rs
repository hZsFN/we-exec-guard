use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::thread;
use std::time::{Duration, SystemTime};

use chrono::{DateTime, Local};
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

/// Checks whether a file starts with DOS `MZ` magic and points via `e_lfanew` to `PE\0\0`.
pub fn is_pe_magic(path: &Path) -> bool {
    let mut file = match open_read_with_retry(path) {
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

/// Computes lowercase hex SHA-256 of a file using streaming 64 KiB reads.
pub fn compute_sha256(path: &Path) -> io::Result<String> {
    let mut file = open_read_with_retry(path)?;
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

fn open_read_with_retry(path: &Path) -> io::Result<File> {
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

/// Verifies Windows Authenticode digital signature using `WinVerifyTrust`,
/// falling back to Windows Security Catalog verification for catalog-signed binaries.
pub fn verify_authenticode(path: &Path, category: &FileCategory) -> SignatureStatus {
    if !category.is_pe() {
        return SignatureStatus::Unknown;
    }

    let norm = normalize_path_display(path);
    let path_h = HSTRING::from(&norm);

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path_h.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };

    let status = run_wintrust_verify(
        WTD_CHOICE_FILE,
        WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
    );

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
    let file = open_read_with_retry(path).ok()?;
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
}
