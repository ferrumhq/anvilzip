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

const ICON_RELATIVE_PATH: &str = "../../packaging/icons/anvilzip.ico";

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed={ICON_RELATIVE_PATH}");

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

    embed_windows_resources();
}

fn embed_windows_resources() {
    let Some(manifest_dir) = env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from) else {
        println!("cargo::warning=CARGO_MANIFEST_DIR is unset; skipping Win32 resources");
        return;
    };
    let Some(out_dir) = env::var_os("OUT_DIR").map(PathBuf::from) else {
        println!("cargo::warning=OUT_DIR is unset; skipping Win32 resources");
        return;
    };
    let Some(rc_exe) = find_rc_exe() else {
        println!(
            "cargo::warning=rc.exe not found in PATH or Windows Kits; skipping Win32 resources"
        );
        return;
    };

    let source_ico = manifest_dir.join(ICON_RELATIVE_PATH);
    let ico_path = out_dir.join("anvilzip.ico");
    let rc_path = out_dir.join("anvilzip.rc");
    let res_path = out_dir.join("anvilzip.res");

    if let Err(err) = fs::copy(&source_ico, &ico_path) {
        println!(
            "cargo::warning=failed to copy {}: {err}",
            source_ico.display()
        );
        return;
    }
    if let Err(err) = fs::write(&rc_path, resource_script()) {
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

/// Windows names the app in "Open with" and "Default apps" by `FileDescription`; without the
/// version block it shows the file name.
fn resource_script() -> String {
    let number = |key: &str| env::var(key).unwrap_or_else(|_| "0".to_owned());
    let major = number("CARGO_PKG_VERSION_MAJOR");
    let minor = number("CARGO_PKG_VERSION_MINOR");
    let patch = number("CARGO_PKG_VERSION_PATCH");
    let version = env::var("CARGO_PKG_VERSION").unwrap_or_default();
    format!(
        r#"1 ICON "anvilzip.ico"
1 VERSIONINFO
FILEVERSION {major},{minor},{patch},0
PRODUCTVERSION {major},{minor},{patch},0
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "FerrumHQ"
      VALUE "FileDescription", "AnvilZip"
      VALUE "FileVersion", "{version}"
      VALUE "OriginalFilename", "anvilzip.exe"
      VALUE "ProductName", "AnvilZip"
      VALUE "ProductVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#
    )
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
