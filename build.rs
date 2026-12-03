use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/app.manifest");
    println!("cargo:rerun-if-env-changed=WE_GUARD_FORCE_ADMIN_MANIFEST");

    let ico_path = Path::new("assets/app.ico");
    if let Some(parent) = ico_path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    let ico_bytes = generate_shield_ico(&[16, 32, 48, 256]);
    let need_write = match fs::read(ico_path) {
        Ok(existing) => existing != ico_bytes,
        Err(_) => true,
    };
    if need_write {
        fs::write(ico_path, &ico_bytes).expect("Failed to write assets/app.ico");
    }
    println!("cargo:rerun-if-changed=assets/app.ico");

    if env::var_os("CARGO_CFG_WINDOWS").is_some() {
        let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
        let rc_path = out_dir.join("app_resource.rc");
        let res_path = out_dir.join("app_resource.res");

        let is_release = env::var("PROFILE").as_deref() == Ok("release")
            || env::var_os("WE_GUARD_FORCE_ADMIN_MANIFEST").is_some();
        let manifest_path_buf = if is_release {
            PathBuf::from("assets/app.manifest")
        } else {
            // In debug builds (`cargo test` / local dev), use `asInvoker` so unit test binaries
            // execute without triggering UAC elevation error 740, while keeping ComCtl v6 + PerMonitorV2.
            let raw = fs::read_to_string("assets/app.manifest")
                .expect("Failed to read assets/app.manifest");
            let dev_manifest = raw.replace(
                "level=\"requireAdministrator\"",
                "level=\"asInvoker\"",
            );
            let dev_path = out_dir.join("debug_app.manifest");
            fs::write(&dev_path, dev_manifest).expect("Failed to write debug_app.manifest");
            dev_path
        };
        let manifest_str = manifest_path_buf.to_string_lossy().into_owned();

        let mut res = winres::WindowsResource::new();
        res.set_icon_with_id("assets/app.ico", "1");
        res.set_manifest_file(&manifest_str);
        res.set("ProductName", "Wallpaper Engine 可执行文件探测");
        res.set(
            "FileDescription",
            "Wallpaper Engine Executable Detector & Blocker",
        );
        let pkg_ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "1.0.0".to_string());
        let win_ver = format!("{}.0", pkg_ver);
        res.set("FileVersion", &win_ver);
        res.set("ProductVersion", &win_ver);
        res.set("CompanyName", "hZsFN");
        res.write_resource_file(&rc_path)
            .expect("Failed to generate resource.rc");

        let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
        if target_env == "msvc" {
            let rc_exe = find_rc_exe().expect("Failed to locate Windows SDK rc.exe");
            let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap();
            let output = Command::new(&rc_exe)
                .arg("/nologo")
                .arg(format!("/I{}", manifest_dir))
                .arg(format!("/fo{}", res_path.display()))
                .arg(&rc_path)
                .output()
                .expect("Failed to invoke rc.exe");
            if !output.status.success() {
                panic!(
                    "rc.exe failed ({:?}):\n{}\n{}",
                    output.status.code(),
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            // Link manifest + icon ONLY into binary targets so `cargo test` harnesses stay non-elevated.
            println!("cargo:rustc-link-arg-bins={}", res_path.display());
        } else {
            res.compile().expect("Failed to compile Windows resources");
        }
    }
}

fn find_rc_exe() -> Option<PathBuf> {
    let arch_dir = if cfg!(target_arch = "x86_64") {
        "x64"
    } else if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x86"
    };

    if let Ok(out) = Command::new("reg")
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows Kits\Installed Roots",
            "/reg:32",
        ])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut roots: Vec<PathBuf> = Vec::new();
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("KitsRoot") {
                    if let Some(idx) = trimmed.find("REG_SZ") {
                        let kit = trimmed[idx + 6..].trim();
                        roots.push(PathBuf::from(kit));
                    }
                }
            }
            for root in roots.into_iter().rev() {
                let direct = root.join("bin").join(arch_dir).join("rc.exe");
                if direct.is_file() {
                    return Some(direct);
                }
                if let Ok(entries) = fs::read_dir(root.join("bin")) {
                    let mut versions: Vec<PathBuf> = entries
                        .flatten()
                        .map(|e| e.path().join(arch_dir).join("rc.exe"))
                        .filter(|p| p.is_file())
                        .collect();
                    versions.sort();
                    if let Some(latest) = versions.pop() {
                        return Some(latest);
                    }
                }
            }
        }
    }

    if let Ok(entries) = fs::read_dir(r"C:\Program Files (x86)\Windows Kits\10\bin") {
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join(arch_dir).join("rc.exe"))
            .filter(|p| p.is_file())
            .collect();
        versions.sort();
        if let Some(latest) = versions.pop() {
            return Some(latest);
        }
    }

    Some(PathBuf::from("rc.exe"))
}

fn generate_shield_ico(sizes: &[u32]) -> Vec<u8> {
    let mut images: Vec<(u32, Vec<u8>)> = Vec::with_capacity(sizes.len());
    for &sz in sizes {
        images.push((sz, render_shield_dib(sz)));
    }

    let count = images.len() as u16;
    let header_len = 6usize + (images.len() * 16);
    let mut out =
        Vec::with_capacity(header_len + images.iter().map(|(_, d)| d.len()).sum::<usize>());

    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());

    let mut offset = header_len as u32;
    for &(sz, ref dib) in &images {
        let dim = if sz >= 256 { 0u8 } else { sz as u8 };
        out.push(dim);
        out.push(dim);
        out.push(0);
        out.push(0);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&(dib.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += dib.len() as u32;
    }

    for (_, dib) in images {
        out.extend_from_slice(&dib);
    }
    out
}

fn render_shield_dib(size: u32) -> Vec<u8> {
    let w = size as usize;
    let h = size as usize;
    let mask_stride = ((w + 31) / 32) * 4;
    let pixel_bytes = w * h * 4;
    let mask_bytes = mask_stride * h;
    let mut buf = Vec::with_capacity(40 + pixel_bytes + mask_bytes);

    buf.extend_from_slice(&40u32.to_le_bytes());
    buf.extend_from_slice(&(size as i32).to_le_bytes());
    buf.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.extend_from_slice(&32u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&(pixel_bytes as u32).to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    let sub = 4usize;
    let inv_samples = 1.0f32 / ((sub * sub) as f32);

    for row in (0..h).rev() {
        for col in 0..w {
            let mut acc_r = 0.0f32;
            let mut acc_g = 0.0f32;
            let mut acc_b = 0.0f32;
            let mut acc_a = 0.0f32;

            for sy in 0..sub {
                for sx in 0..sub {
                    let nx = ((col as f32) + ((sx as f32 + 0.5) / sub as f32)) / (w as f32) * 2.0
                        - 1.0;
                    let ny = ((row as f32) + ((sy as f32 + 0.5) / sub as f32)) / (h as f32) * 2.0
                        - 1.0;
                    let (r, g, b, a) = sample_shield(nx, ny);
                    acc_r += r * a;
                    acc_g += g * a;
                    acc_b += b * a;
                    acc_a += a;
                }
            }

            let alpha = (acc_a * inv_samples).clamp(0.0, 1.0);
            let (r, g, b) = if alpha > 0.001 {
                (
                    (acc_r * inv_samples / alpha).clamp(0.0, 255.0) as u8,
                    (acc_g * inv_samples / alpha).clamp(0.0, 255.0) as u8,
                    (acc_b * inv_samples / alpha).clamp(0.0, 255.0) as u8,
                )
            } else {
                (0, 0, 0)
            };
            let a = (alpha * 255.0).round().clamp(0.0, 255.0) as u8;
            buf.push(b);
            buf.push(g);
            buf.push(r);
            buf.push(a);
        }
    }

    buf.resize(40 + pixel_bytes + mask_bytes, 0u8);
    buf
}

fn sample_shield(x: f32, y: f32) -> (f32, f32, f32, f32) {
    if !inside_shield_shape(x, y, 1.0) {
        return (0.0, 0.0, 0.0, 0.0);
    }
    if !inside_shield_shape(x, y, 0.87) {
        let t = ((y + 0.9) * 0.55).clamp(0.0, 1.0);
        return (185.0 - t * 65.0, 225.0 - t * 45.0, 255.0 - t * 20.0, 1.0);
    }
    if on_shield_checkmark(x, y) {
        return (240.0, 252.0, 255.0, 1.0);
    }
    let v = ((y + 0.85) / 1.75).clamp(0.0, 1.0);
    let mut r = 24.0 * (1.0 - v) + 10.0 * v;
    let mut g = 132.0 * (1.0 - v) + 58.0 * v;
    let mut b = 232.0 * (1.0 - v) + 148.0 * v;
    if x > 0.0 {
        r *= 0.86;
        g *= 0.88;
        b *= 0.92;
    }
    if y < -0.35 && inside_shield_shape(x, y, 0.78) {
        r += 16.0;
        g += 24.0;
        b += 20.0;
    }
    (r.min(255.0), g.min(255.0), b.min(255.0), 1.0)
}

fn inside_shield_shape(x: f32, y: f32, scale: f32) -> bool {
    let sx = x / scale;
    let sy = y / scale;
    if sy < -0.84 || sy > 0.88 {
        return false;
    }
    let top_y = -0.84 + 0.14 * (sx * sx);
    if sy < top_y {
        return false;
    }
    let half_width = if sy <= -0.10 {
        0.78
    } else {
        let t = ((sy + 0.10) / 0.98).clamp(0.0, 1.0);
        0.78 * (1.0 - t.powf(1.45))
    };
    sx.abs() <= half_width
}

fn on_shield_checkmark(x: f32, y: f32) -> bool {
    let d1 = dist_to_segment(x, y, -0.34, 0.02, -0.08, 0.28);
    let d2 = dist_to_segment(x, y, -0.08, 0.28, 0.36, -0.22);
    d1.min(d2) <= 0.105
}

fn dist_to_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let dx = bx - ax;
    let dy = by - ay;
    let len_sq = dx * dx + dy * dy;
    if len_sq <= f32::EPSILON {
        return ((px - ax).powi(2) + (py - ay).powi(2)).sqrt();
    }
    let t = (((px - ax) * dx + (py - ay) * dy) / len_sq).clamp(0.0, 1.0);
    let proj_x = ax + t * dx;
    let proj_y = ay + t * dy;
    ((px - proj_x).powi(2) + (py - proj_y).powi(2)).sqrt()
}
