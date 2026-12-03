use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, REG_EXPAND_SZ, REG_SZ,
    REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
};
use windows::core::{HSTRING, PCWSTR};

use crate::config::{is_path_under_dir, normalize_path_display, normalize_path_key};

pub const WALLPAPER_ENGINE_APP_ID: &str = "431960";
const DRIVE_FIXED: u32 = 3;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WallpaperInfo {
    pub id: String,
    pub title: String,
    pub wallpaper_type: String,
    pub dir_path: PathBuf,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiscoveryResult {
    pub steam_paths: Vec<PathBuf>,
    pub library_folders: Vec<PathBuf>,
    pub workshop_431960_dirs: Vec<PathBuf>,
}

/// Discovers Steam install roots, parses `libraryfolders.vdf`, falls back to fixed drives,
/// and collects all existing `steamapps\workshop\content\431960` directories.
pub fn discover_workshop_dirs() -> DiscoveryResult {
    let mut steam_paths = Vec::new();
    let mut seen_steam = Vec::new();

    let mut push_steam = |raw: &str| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let disp = normalize_path_display(trimmed);
        let key = disp.to_lowercase();
        let p = PathBuf::from(&disp);
        if p.is_dir() && !seen_steam.contains(&key) {
            seen_steam.push(key);
            steam_paths.push(p);
        }
    };

    // 1. Registry queries
    if let Some(val) = read_reg_string(HKEY_CURRENT_USER, r"Software\Valve\Steam", "SteamPath", false)
    {
        push_steam(&val);
    }
    if let Some(val) = read_reg_string(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\WOW6432Node\Valve\Steam",
        "InstallPath",
        false,
    ) {
        push_steam(&val);
    }
    if let Some(val) = read_reg_string(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Valve\Steam",
        "InstallPath",
        true,
    ) {
        push_steam(&val);
    }
    if let Some(val) = read_reg_string(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Valve\Steam",
        "InstallPath",
        false,
    ) {
        push_steam(&val);
    }

    // 2. Common drive-letter fallback for Steam roots & SteamLibrary folders
    let fallback_roots = enumerate_fallback_library_roots();
    for root in &fallback_roots {
        if root.join("steam.exe").is_file() || root.join("steamapps").is_dir() {
            push_steam(&root.to_string_lossy());
        }
    }

    // 3. Collect library folders from Steam roots + libraryfolders.vdf
    let mut library_folders = Vec::new();
    let mut seen_libs = Vec::new();
    let mut push_lib = |p: PathBuf| {
        let disp = normalize_path_display(&p);
        let key = disp.to_lowercase();
        let norm_p = PathBuf::from(&disp);
        if norm_p.is_dir() && !seen_libs.contains(&key) {
            seen_libs.push(key);
            library_folders.push(norm_p);
        }
    };

    for steam in &steam_paths {
        push_lib(steam.clone());
        for vdf_rel in ["steamapps\\libraryfolders.vdf", "config\\libraryfolders.vdf"] {
            let vdf_path = steam.join(vdf_rel);
            if let Ok(content) = fs::read_to_string(&vdf_path) {
                for lib in parse_vdf_library_paths(&content) {
                    push_lib(lib);
                }
            }
        }
    }

    for fb in fallback_roots {
        push_lib(fb);
    }

    // 4. Match <Library>\steamapps\workshop\content\431960
    let mut workshop_431960_dirs = Vec::new();
    let mut seen_ws = Vec::new();
    for lib in &library_folders {
        for candidate in [
            lib.join("steamapps")
                .join("workshop")
                .join("content")
                .join(WALLPAPER_ENGINE_APP_ID),
            lib.join("workshop")
                .join("content")
                .join(WALLPAPER_ENGINE_APP_ID),
        ] {
            if candidate.is_dir() {
                let disp = normalize_path_display(&candidate);
                let key = disp.to_lowercase();
                if !seen_ws.contains(&key) {
                    seen_ws.push(key);
                    workshop_431960_dirs.push(PathBuf::from(disp));
                }
            }
        }
    }

    DiscoveryResult {
        steam_paths,
        library_folders,
        workshop_431960_dirs,
    }
}

/// Convenience helper returning normalized display strings of discovered 431960 workshop paths.
pub fn discover_workshop_paths() -> Vec<String> {
    discover_workshop_dirs()
        .workshop_431960_dirs
        .into_iter()
        .map(|p| normalize_path_display(&p))
        .collect()
}

fn read_reg_string(root: HKEY, subkey: &str, value_name: &str, wow64_32: bool) -> Option<String> {
    let subkey_h = HSTRING::from(subkey);
    let value_h = HSTRING::from(value_name);
    let mut hkey = HKEY::default();
    let sam = if wow64_32 {
        KEY_READ | KEY_WOW64_32KEY
    } else {
        KEY_READ
    };

    let err = unsafe { RegOpenKeyExW(root, &subkey_h, Some(0), sam, &mut hkey) };
    if err.is_err() {
        return None;
    }

    let mut reg_type = REG_VALUE_TYPE::default();
    let mut byte_len: u32 = 0;
    let err_size = unsafe {
        RegQueryValueExW(
            hkey,
            &value_h,
            None,
            Some(&mut reg_type),
            None,
            Some(&mut byte_len),
        )
    };
    if err_size.is_err() || byte_len == 0 || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        return None;
    }

    let mut buf = vec![0u8; byte_len as usize + 2];
    let mut actual_len = byte_len;
    let err_val = unsafe {
        RegQueryValueExW(
            hkey,
            &value_h,
            None,
            Some(&mut reg_type),
            Some(buf.as_mut_ptr()),
            Some(&mut actual_len),
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if err_val.is_err() || actual_len == 0 {
        return None;
    }

    let u16_count = (actual_len as usize) / 2;
    let mut wide = Vec::with_capacity(u16_count);
    for chunk in buf[..u16_count * 2].chunks_exact(2) {
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
        if code == 0 {
            break;
        }
        wide.push(code);
    }
    let decoded = String::from_utf16_lossy(&wide).trim().to_string();
    if decoded.is_empty() {
        None
    } else {
        Some(decoded)
    }
}

fn enumerate_fallback_library_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mask = unsafe { GetLogicalDrives() };
    for idx in 0..26u32 {
        if (mask & (1u32 << idx)) == 0 {
            continue;
        }
        let letter = (b'A' + idx as u8) as char;
        let root_str = format!("{}:\\", letter);
        let root_h = HSTRING::from(&root_str);
        let dtype = unsafe { GetDriveTypeW(PCWSTR(root_h.as_ptr())) };
        if dtype != DRIVE_FIXED {
            continue;
        }
        for rel in [
            r"Program Files (x86)\Steam",
            r"Program Files\Steam",
            "Steam",
            "SteamLibrary",
            r"Games\Steam",
            r"Games\SteamLibrary",
        ] {
            let cand = PathBuf::from(&root_str).join(rel);
            if cand.is_dir() {
                roots.push(cand);
            }
        }
    }
    roots
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VdfToken {
    Str(String),
    LBrace,
    RBrace,
}

fn tokenize_vdf(input: &str) -> Vec<VdfToken> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut i = 0;

    while i < len {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        // Skip // comments
        if c == '/' && i + 1 < len && chars[i + 1] == '/' {
            i += 2;
            while i < len && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '{' {
            tokens.push(VdfToken::LBrace);
            i += 1;
            continue;
        }
        if c == '}' {
            tokens.push(VdfToken::RBrace);
            i += 1;
            continue;
        }
        if c == '"' {
            i += 1;
            let mut s = String::new();
            while i < len {
                let ch = chars[i];
                if ch == '\\' && i + 1 < len {
                    let next = chars[i + 1];
                    match next {
                        '\\' => s.push('\\'),
                        '"' => s.push('"'),
                        'n' => s.push('\n'),
                        't' => s.push('\t'),
                        'r' => s.push('\r'),
                        other => s.push(other),
                    }
                    i += 2;
                    continue;
                }
                if ch == '"' {
                    i += 1;
                    break;
                }
                s.push(ch);
                i += 1;
            }
            tokens.push(VdfToken::Str(s));
            continue;
        }
        // Unquoted bareword token fallback
        let mut s = String::new();
        while i < len && !chars[i].is_whitespace() && chars[i] != '{' && chars[i] != '}' {
            s.push(chars[i]);
            i += 1;
        }
        if !s.is_empty() {
            tokens.push(VdfToken::Str(s));
        }
    }
    tokens
}

/// Parses Steam `libraryfolders.vdf` (both modern `"path"` format and legacy `"1" "D:\..."` format).
pub fn parse_vdf_library_paths(content: &str) -> Vec<PathBuf> {
    let tokens = tokenize_vdf(content);
    let mut paths = Vec::new();
    let mut seen = Vec::new();

    let mut push_path = |raw: &str| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let disp = normalize_path_display(trimmed);
        let key = disp.to_lowercase();
        if !seen.contains(&key) {
            seen.push(key);
            paths.push(PathBuf::from(disp));
        }
    };

    let mut depth: usize = 0;
    let mut block_stack: Vec<String> = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        match &tokens[i] {
            VdfToken::Str(key) => {
                if i + 1 < tokens.len() {
                    match &tokens[i + 1] {
                        VdfToken::LBrace => {
                            block_stack.push(key.to_ascii_lowercase());
                            depth += 1;
                            i += 2;
                            continue;
                        }
                        VdfToken::Str(val) => {
                            let k_low = key.to_ascii_lowercase();
                            if k_low == "path" {
                                push_path(val);
                            } else if depth == 1
                                && block_stack.first().map(|s| s == "libraryfolders").unwrap_or(false)
                                && k_low.chars().all(|c| c.is_ascii_digit())
                                && (val.contains(':') || val.starts_with(r"\\"))
                            {
                                // Legacy VDF format: "1" "D:\\SteamLibrary"
                                push_path(val);
                            }
                            i += 2;
                            continue;
                        }
                        VdfToken::RBrace => {
                            i += 1;
                            continue;
                        }
                    }
                }
                i += 1;
            }
            VdfToken::LBrace => {
                block_stack.push(String::new());
                depth += 1;
                i += 1;
            }
            VdfToken::RBrace => {
                depth = depth.saturating_sub(1);
                block_stack.pop();
                i += 1;
            }
        }
    }

    paths
}

/// Parses a Wallpaper Engine `project.json` file to extract `title`, `type`, and `id`.
pub fn parse_project_json(json_path: &Path) -> Option<WallpaperInfo> {
    let raw = fs::read_to_string(json_path).ok()?;
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    let val: serde_json::Value = serde_json::from_str(trimmed).ok()?;

    let dir_path = json_path.parent()?.to_path_buf();
    let dir_name = dir_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "-".to_string());

    let id = val
        .get("workshopid")
        .and_then(|v| {
            v.as_str()
                .map(|s| s.trim().to_string())
                .or_else(|| v.as_u64().map(|n| n.to_string()))
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| dir_name.clone());

    let title = val
        .get("title")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| id.clone());

    let wallpaper_type = val
        .get("type")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    Some(WallpaperInfo {
        id,
        title,
        wallpaper_type,
        dir_path,
    })
}

/// Lists all direct wallpaper subdirectories inside a workshop `431960` directory.
pub fn list_wallpapers_in_dir(workshop_dir: &Path) -> Vec<WallpaperInfo> {
    let mut list = Vec::new();
    let Ok(entries) = fs::read_dir(workshop_dir) else {
        return list;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let proj = p.join("project.json");
        if let Some(info) = parse_project_json(&proj) {
            list.push(info);
        } else {
            let id = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "-".to_string());
            list.push(WallpaperInfo {
                id: id.clone(),
                title: id,
                wallpaper_type: String::new(),
                dir_path: p,
            });
        }
    }
    list
}

/// Builds a map from normalized wallpaper root path -> `WallpaperInfo` for fast full-scan lookup.
pub fn build_wallpaper_index(watched_dirs: &[String]) -> HashMap<String, WallpaperInfo> {
    let mut map = HashMap::new();
    for dir in watched_dirs {
        for info in list_wallpapers_in_dir(Path::new(dir)) {
            let key = normalize_path_key(&info.dir_path);
            map.insert(key, info);
        }
    }
    map
}

/// Resolves wallpaper metadata (`id`, `title`, `type`) for a given file inside `watched_dirs`,
/// using an optional prebuilt index and falling back to ancestor `project.json` lookup.
pub fn resolve_wallpaper_with_index(
    file_path: &Path,
    watched_dirs: &[String],
    index: Option<&HashMap<String, WallpaperInfo>>,
) -> WallpaperInfo {
    let matched_root = watched_dirs
        .iter()
        .map(PathBuf::from)
        .find(|root| is_path_under_dir(file_path, root));

    let mut cur = file_path.parent();
    while let Some(dir) = cur {
        if let Some(ref root) = matched_root {
            if normalize_path_key(dir) == normalize_path_key(root) {
                break;
            }
            if !is_path_under_dir(dir, root) {
                break;
            }
        }

        let key = normalize_path_key(dir);
        if let Some(idx) = index {
            if let Some(found) = idx.get(&key) {
                return found.clone();
            }
        }

        let proj = dir.join("project.json");
        if proj.is_file() {
            if let Some(info) = parse_project_json(&proj) {
                return info;
            }
        }

        cur = dir.parent();
    }

    // Fallback: top-level child directory name directly under watched root
    if let Some(root) = matched_root {
        let norm_file = PathBuf::from(normalize_path_display(file_path));
        let norm_root = PathBuf::from(normalize_path_display(&root));
        if let Ok(rel) = norm_file.strip_prefix(&norm_root) {
            if let Some(first_comp) = rel.components().next() {
                let comp_str = first_comp.as_os_str().to_string_lossy().into_owned();
                let wp_dir = norm_root.join(&comp_str);
                if wp_dir.is_dir() {
                    return WallpaperInfo {
                        id: comp_str.clone(),
                        title: comp_str,
                        wallpaper_type: String::new(),
                        dir_path: wp_dir,
                    };
                }
            }
        }
    }

    WallpaperInfo {
        id: "-".to_string(),
        title: "-".to_string(),
        wallpaper_type: String::new(),
        dir_path: file_path.parent().map(PathBuf::from).unwrap_or_default(),
    }
}

pub fn resolve_wallpaper_for_file(file_path: &Path, watched_dirs: &[String]) -> WallpaperInfo {
    resolve_wallpaper_with_index(file_path, watched_dirs, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_modern_and_legacy_vdf() {
        let modern = r#"
"libraryfolders"
{
	"0"
	{
		"path"		"F:\\Program Files (x86)\\Steam"
		"apps"
		{
			"431960"		"826555680"
		}
	}
	"1"
	{
		"path"		"D:\\SteamLibrary"
	}
}
"#;
        let parsed = parse_vdf_library_paths(modern);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], PathBuf::from(r"F:\Program Files (x86)\Steam"));
        assert_eq!(parsed[1], PathBuf::from(r"D:\SteamLibrary"));

        let legacy = r#"
"LibraryFolders"
{
	"TimeNextStatsReport"		"1610000000"
	"1"		"E:\\SteamGames"
}
"#;
        let parsed_legacy = parse_vdf_library_paths(legacy);
        assert_eq!(parsed_legacy, vec![PathBuf::from(r"E:\SteamGames")]);
    }

    #[test]
    fn test_parse_project_json_with_bom() {
        let dir = std::env::temp_dir().join(format!("we_guard_proj_test_{}", std::process::id()));
        let wp_dir = dir.join("2992975191");
        fs::create_dir_all(&wp_dir).unwrap();
        let proj = wp_dir.join("project.json");
        fs::write(
            &proj,
            "\u{feff}{\"title\":\"L2D Test\",\"type\":\"Web\",\"workshopid\":\"2992975191\"}",
        )
        .unwrap();

        let info = parse_project_json(&proj).unwrap();
        assert_eq!(info.id, "2992975191");
        assert_eq!(info.title, "L2D Test");
        assert_eq!(info.wallpaper_type, "web");

        let sub = wp_dir.join("sound").join("wav.bat");
        let resolved = resolve_wallpaper_for_file(&sub, &[dir.to_string_lossy().into_owned()]);
        assert_eq!(resolved.id, "2992975191");
        assert_eq!(resolved.title, "L2D Test");

        let _ = fs::remove_dir_all(&dir);
    }
}
