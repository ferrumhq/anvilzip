#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

const DELAYLOAD_GUI_DLLS: &[&str] = &[
    "api-ms-win-core-winrt-error-l1-1-0.dll",
    "api-ms-win-core-winrt-l1-1-0.dll",
    "combase.dll",
    "dwmapi.dll",
    "dxgi.dll",
    "gdi32.dll",
    "imm32.dll",
    "ole32.dll",
    "oleaut32.dll",
    "opengl32.dll",
    "setupapi.dll",
    "shell32.dll",
    "uiautomationcore.dll",
    "user32.dll",
    "uxtheme.dll",
];

const ICON_SIZES: &[u16] = &[16, 32, 48, 64];

fn main() {
    println!("cargo::rerun-if-changed=build.rs");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os != "windows" || target_env != "msvc" {
        return;
    }

    // Delay-load GUI/COM/WinRT DLLs so `--internal-sandbox-worker` never runs GUI `DllMain`
    // inside Windows AppContainer + JobObject (prevents `STATUS_DLL_INIT_FAILED` 0xC0000142
    // and keeps GUI DLLs out of the sandboxed worker's address space).
    println!("cargo::rustc-link-arg-bin=anvilzip=delayimp.lib");
    for dll in DELAYLOAD_GUI_DLLS {
        println!("cargo::rustc-link-arg-bin=anvilzip=/DELAYLOAD:{dll}");
    }

    embed_windows_icon();
}

fn embed_windows_icon() {
    let Some(out_dir) = env::var_os("OUT_DIR").map(PathBuf::from) else {
        println!("cargo::warning=OUT_DIR is unset; skipping Win32 icon resource");
        return;
    };
    let Some(rc_exe) = find_rc_exe() else {
        println!("cargo::warning=rc.exe not found in PATH or Windows Kits; skipping Win32 icon");
        return;
    };

    let ico_path = out_dir.join("anvilzip.ico");
    let rc_path = out_dir.join("anvilzip.rc");
    let res_path = out_dir.join("anvilzip.res");

    let ico_bytes = build_multi_size_ico(ICON_SIZES);
    if let Err(err) = fs::write(&ico_path, ico_bytes) {
        println!("cargo::warning=failed to write anvilzip.ico: {err}");
        return;
    }
    if let Err(err) = fs::write(&rc_path, "1 ICON \"anvilzip.ico\"\r\n") {
        println!("cargo::warning=failed to write anvilzip.rc: {err}");
        return;
    }

    let output = match Command::new(&rc_exe)
        .args(["/nologo", "/fo"])
        .arg(&res_path)
        .arg(&rc_path)
        .current_dir(&out_dir)
        .output()
    {
        Ok(out) => out,
        Err(err) => {
            println!(
                "cargo::warning=failed to invoke {}: {err}",
                rc_exe.display()
            );
            return;
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        println!(
            "cargo::warning=rc.exe failed ({}): {} {}",
            output.status,
            stdout.trim(),
            stderr.trim()
        );
        return;
    }

    println!("cargo::rustc-link-arg-bin=anvilzip={}", res_path.display());
}

fn find_rc_exe() -> Option<PathBuf> {
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    let mut kit_bins = Vec::new();
    for env_key in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Some(root) = env::var_os(env_key) {
            kit_bins.push(
                PathBuf::from(root)
                    .join("Windows Kits")
                    .join("10")
                    .join("bin"),
            );
        }
    }
    if let Some(sdk_dir) = env::var_os("WindowsSdkDir") {
        kit_bins.push(PathBuf::from(sdk_dir).join("bin"));
    }

    let mut candidates: Vec<(Vec<u32>, PathBuf)> = Vec::new();
    for bin_dir in kit_bins {
        let Ok(entries) = fs::read_dir(&bin_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(version) = parse_sdk_version(name) else {
                continue;
            };
            let rc = path.join("x64").join("rc.exe");
            if rc.is_file() {
                candidates.push((version, rc));
            }
        }
        let unversioned = bin_dir.join("x64").join("rc.exe");
        if unversioned.is_file() {
            candidates.push((Vec::new(), unversioned));
        }
    }

    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    candidates.into_iter().next().map(|(_, path)| path)
}

fn parse_sdk_version(name: &str) -> Option<Vec<u32>> {
    let parts: Option<Vec<u32>> = name.split('.').map(|p| p.parse::<u32>().ok()).collect();
    parts.filter(|v| !v.is_empty())
}

fn build_multi_size_ico(sizes: &[u16]) -> Vec<u8> {
    let images: Vec<(u16, Vec<u8>)> = sizes
        .iter()
        .copied()
        .map(|size| (size, render_icon_dib(size)))
        .collect();

    let count = u16::try_from(images.len()).unwrap_or(0);
    let header_len = 6usize + images.len() * 16;
    let total_len = header_len + images.iter().map(|(_, data)| data.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total_len);

    // ICONDIR header (6 bytes)
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());

    let mut offset = u32::try_from(header_len).unwrap_or(0);
    for (size, data) in &images {
        let dim = u8::try_from(*size).unwrap_or(0);
        let len = u32::try_from(data.len()).unwrap_or(0);
        out.push(dim);
        out.push(dim);
        out.push(0);
        out.push(0);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset = offset.saturating_add(len);
    }

    for (_, data) in images {
        out.extend_from_slice(&data);
    }
    out
}

fn render_icon_dib(size: u16) -> Vec<u8> {
    const SAMPLES: usize = 4;
    const TILE_FILL: [u32; 3] = [33, 31, 30];
    const TILE_RIM: [u32; 3] = [53, 51, 49];
    const ANVIL_ORANGE: [u32; 3] = [255, 106, 31];

    let dim = usize::from(size);
    let scale = 64.0 / f32::from(size);
    let xor_len = dim * dim * 4;
    let and_stride = dim.div_ceil(32) * 4;
    let and_len = and_stride * dim;
    let image_size = u32::try_from(xor_len + and_len).unwrap_or(0);

    let mut dib = Vec::with_capacity(40 + xor_len + and_len);
    // BITMAPINFOHEADER (40 bytes); biHeight is doubled for XOR + AND masks in ICO format.
    dib.extend_from_slice(&40u32.to_le_bytes());
    dib.extend_from_slice(&i32::from(size).to_le_bytes());
    dib.extend_from_slice(&(i32::from(size) * 2).to_le_bytes());
    dib.extend_from_slice(&1u16.to_le_bytes());
    dib.extend_from_slice(&32u16.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&image_size.to_le_bytes());
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());

    let mut and_mask = vec![0u8; and_len];

    // DIB scanlines are stored bottom-up.
    for row_idx in 0..dim {
        let py = dim - 1 - row_idx;
        let and_row_offset = row_idx * and_stride;
        for px in 0..dim {
            let mut r_sum = 0u32;
            let mut g_sum = 0u32;
            let mut b_sum = 0u32;
            let mut opaque = 0u32;

            for sy in 0..SAMPLES {
                for sx in 0..SAMPLES {
                    #[allow(clippy::cast_precision_loss)]
                    let x = ((px as f32) + ((sx as f32) + 0.5) / (SAMPLES as f32)) * scale;
                    #[allow(clippy::cast_precision_loss)]
                    let y = ((py as f32) + ((sy as f32) + 0.5) / (SAMPLES as f32)) * scale;

                    let tile_d = sdf_rounded_box(x - 32.0, y - 32.0, 29.0, 29.0, 13.0);
                    if tile_d > 0.0 {
                        continue;
                    }
                    let color = if tile_d >= -2.0 {
                        TILE_RIM
                    } else if in_anvil_silhouette(x, y) {
                        ANVIL_ORANGE
                    } else {
                        TILE_FILL
                    };
                    r_sum += color[0];
                    g_sum += color[1];
                    b_sum += color[2];
                    opaque += 1;
                }
            }

            let alpha = if opaque == 0 {
                dib.extend_from_slice(&[0, 0, 0, 0]);
                0u8
            } else {
                let half = opaque / 2;
                let r = u8::try_from((r_sum + half) / opaque).unwrap_or(255);
                let g = u8::try_from((g_sum + half) / opaque).unwrap_or(255);
                let b = u8::try_from((b_sum + half) / opaque).unwrap_or(255);
                let total = u32::try_from(SAMPLES * SAMPLES).unwrap_or(16);
                let a = u8::try_from((opaque * 255 + total / 2) / total).unwrap_or(255);
                dib.extend_from_slice(&[b, g, r, a]);
                a
            };

            if alpha < 128 {
                let byte_idx = and_row_offset + (px / 8);
                and_mask[byte_idx] |= 1u8 << (7 - (px % 8));
            }
        }
    }

    dib.extend_from_slice(&and_mask);
    dib
}

fn sdf_rounded_box(px: f32, py: f32, hx: f32, hy: f32, radius: f32) -> f32 {
    let qx = px.abs() - (hx - radius);
    let qy = py.abs() - (hy - radius);
    let outside = qx.max(0.0).hypot(qy.max(0.0));
    let inside = qx.max(qy).min(0.0);
    outside + inside - radius
}

fn in_anvil_silhouette(x: f32, y: f32) -> bool {
    let in_horn = (12.5..=23.0).contains(&x) && y >= 18.5 && y <= 21.0 + (x - 12.5) * 0.78;
    let in_top = sdf_rounded_box(x - 36.0, y - 23.5, 15.0, 5.2, 2.0) <= 0.0;
    let in_waist = if (28.0..=38.0).contains(&y) {
        let mid = (y - 33.0) / 5.0;
        let inset = 2.2 * (1.0 - mid * mid);
        x >= 25.0 + inset && x <= 44.0 - inset
    } else {
        false
    };
    let in_base = sdf_rounded_box(x - 34.5, y - 41.8, 15.5, 4.2, 2.2) <= 0.0;
    in_horn || in_top || in_waist || in_base
}
