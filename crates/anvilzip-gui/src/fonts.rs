use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use egui::{Context, FontData, FontDefinitions, FontFamily};
use tracing::warn;

const MAX_FONT_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_FONT_SCAN_DEPTH: usize = 4;

#[cfg(windows)]
const PROPORTIONAL_CANDIDATES: &[&str] = &["SegUIVar.ttf", "segoeui.ttf"];

#[cfg(windows)]
const MONOSPACE_CANDIDATES: &[&str] = &["CascadiaMono.ttf", "consola.ttf"];

#[cfg(target_os = "linux")]
const PROPORTIONAL_CANDIDATES: &[&str] = &[
    "InterVariable.ttf",
    "Inter-Regular.ttf",
    "Cantarell-VF.otf",
    "Cantarell-Regular.otf",
    "NotoSans-Regular.ttf",
    "UbuntuSans-Regular.ttf",
    "Ubuntu-R.ttf",
    "DejaVuSans.ttf",
    "LiberationSans-Regular.ttf",
];

#[cfg(target_os = "linux")]
const MONOSPACE_CANDIDATES: &[&str] = &[
    "JetBrainsMono-Regular.ttf",
    "NotoSansMono-Regular.ttf",
    "DejaVuSansMono.ttf",
    "LiberationMono-Regular.ttf",
];

#[cfg(not(any(windows, target_os = "linux")))]
const PROPORTIONAL_CANDIDATES: &[&str] = &[];

#[cfg(not(any(windows, target_os = "linux")))]
const MONOSPACE_CANDIDATES: &[&str] = &[];

pub fn install_system_fonts(ctx: &Context) {
    let dirs = system_font_dirs();
    if dirs.is_empty() {
        return;
    }
    let proportional = load_first_font(&dirs, PROPORTIONAL_CANDIDATES, MAX_FONT_SCAN_DEPTH);
    let monospace = load_first_font(&dirs, MONOSPACE_CANDIDATES, MAX_FONT_SCAN_DEPTH);
    if proportional.is_none() && monospace.is_none() {
        return;
    }
    let defs = build_font_definitions(proportional, monospace);
    ctx.set_fonts(defs);
}

fn system_font_dirs() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        let windir = std::env::var_os("WINDIR")
            .filter(|v| !v.is_empty())
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        vec![windir.join("Fonts")]
    }
    #[cfg(target_os = "linux")]
    {
        let mut dirs = Vec::with_capacity(3);
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            dirs.push(PathBuf::from(home).join(".local/share/fonts"));
        }
        dirs.push(PathBuf::from("/usr/local/share/fonts"));
        dirs.push(PathBuf::from("/usr/share/fonts"));
        dirs
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Vec::new()
    }
}

fn build_font_definitions(
    proportional: Option<(&str, Vec<u8>)>,
    monospace: Option<(&str, Vec<u8>)>,
) -> FontDefinitions {
    let mut defs = FontDefinitions::default();
    if let Some((name, bytes)) = proportional {
        defs.font_data
            .insert(name.to_owned(), Arc::new(FontData::from_owned(bytes)));
        defs.families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, name.to_owned());
    }
    if let Some((name, bytes)) = monospace {
        defs.font_data
            .insert(name.to_owned(), Arc::new(FontData::from_owned(bytes)));
        defs.families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, name.to_owned());
    }
    defs
}

fn load_first_font<'a>(
    dirs: &[PathBuf],
    candidates: &[&'a str],
    max_depth: usize,
) -> Option<(&'a str, Vec<u8>)> {
    if dirs.is_empty() || candidates.is_empty() {
        return None;
    }
    let mut matches: Vec<Vec<PathBuf>> = vec![Vec::new(); candidates.len()];
    for root in dirs {
        let mut stack = vec![(root.clone(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            let entries = match fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(err) => {
                    if err.kind() != io::ErrorKind::NotFound {
                        warn!(
                            path = %dir.display(),
                            error = %err,
                            "failed to read system font directory"
                        );
                    }
                    continue;
                }
            };
            for entry_res in entries {
                let entry = match entry_res {
                    Ok(entry) => entry,
                    Err(err) => {
                        warn!(
                            path = %dir.display(),
                            error = %err,
                            "failed to read system font entry"
                        );
                        continue;
                    }
                };
                let path = entry.path();
                if let Some(name) = entry.file_name().to_str()
                    && let Some(idx) = candidates.iter().position(|c| name.eq_ignore_ascii_case(c))
                {
                    matches[idx].push(path);
                    continue;
                }
                if depth < max_depth && is_non_symlink_dir(&path) {
                    stack.push((path, depth + 1));
                }
            }
        }
    }

    for (idx, paths) in matches.into_iter().enumerate() {
        for path in paths {
            if let Some(bytes) = read_font_file(&path) {
                return Some((candidates[idx], bytes));
            }
        }
    }
    None
}

fn is_non_symlink_dir(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => !meta.file_type().is_symlink() && meta.file_type().is_dir(),
        Err(err) => {
            if err.kind() != io::ErrorKind::NotFound {
                warn!(path = %path.display(), error = %err, "failed to stat system font entry");
            }
            false
        }
    }
}

fn read_font_file(path: &Path) -> Option<Vec<u8>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) => {
            if err.kind() != io::ErrorKind::NotFound {
                warn!(path = %path.display(), error = %err, "failed to stat system font");
            }
            return None;
        }
    };
    let ft = meta.file_type();
    if ft.is_symlink() || !ft.is_file() || meta.len() == 0 {
        return None;
    }
    if meta.len() > MAX_FONT_FILE_BYTES {
        warn!(
            path = %path.display(),
            bytes = meta.len(),
            limit = MAX_FONT_FILE_BYTES,
            "skipping oversized system font"
        );
        return None;
    }
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(err) => {
            if err.kind() != io::ErrorKind::NotFound {
                warn!(path = %path.display(), error = %err, "failed to open system font");
            }
            return None;
        }
    };
    let mut bytes = Vec::new();
    if let Err(err) = file.take(MAX_FONT_FILE_BYTES + 1).read_to_end(&mut bytes) {
        warn!(path = %path.display(), error = %err, "failed to read system font");
        return None;
    }
    let within_limit = u64::try_from(bytes.len()).is_ok_and(|n| n <= MAX_FONT_FILE_BYTES);
    if bytes.is_empty() || !within_limit {
        warn!(
            path = %path.display(),
            bytes = bytes.len(),
            limit = MAX_FONT_FILE_BYTES,
            "skipping invalid or oversized system font"
        );
        return None;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_font_definitions_prepends_system_fonts_and_keeps_fallbacks() {
        let base = FontDefinitions::default();
        let base_prop = base.families[&FontFamily::Proportional].clone();
        let base_mono = base.families[&FontFamily::Monospace].clone();
        assert_ne!(base_prop.len(), 0);
        assert_ne!(base_mono.len(), 0);

        let defs = build_font_definitions(
            Some(("SegUIVar.ttf", vec![1, 2, 3, 4])),
            Some(("CascadiaMono.ttf", vec![5, 6, 7, 8])),
        );
        let prop = &defs.families[&FontFamily::Proportional];
        let mono = &defs.families[&FontFamily::Monospace];

        assert_eq!(prop[0], "SegUIVar.ttf");
        assert_eq!(&prop[1..], base_prop.as_slice());
        assert_eq!(mono[0], "CascadiaMono.ttf");
        assert_eq!(&mono[1..], base_mono.as_slice());
        assert!(defs.font_data.contains_key("SegUIVar.ttf"));
        assert!(defs.font_data.contains_key("CascadiaMono.ttf"));
    }

    #[test]
    fn load_first_font_respects_priority_empty_dirs_and_size_limit() {
        let empty = tempfile::TempDir::new().expect("tempdir");
        assert!(load_first_font(&[empty.path().to_path_buf()], &["First.ttf"], 2).is_none());

        let root = tempfile::TempDir::new().expect("tempdir");
        let nested = root.path().join("a").join("b");
        fs::create_dir_all(&nested).expect("create nested");
        fs::write(root.path().join("second.ttf"), b"second").expect("write second");
        fs::write(nested.join("FIRST.TTF"), b"first").expect("write first");

        let candidates = &["First.ttf", "Second.ttf"];
        let found = load_first_font(
            &[root.path().to_path_buf()],
            candidates,
            MAX_FONT_SCAN_DEPTH,
        )
        .expect("expected first candidate");
        assert_eq!(found.0, "First.ttf");
        assert_eq!(found.1, b"first");

        let shallow = load_first_font(&[root.path().to_path_buf()], candidates, 1)
            .expect("depth limit should fall back to root candidate");
        assert_eq!(shallow.0, "Second.ttf");
        assert_eq!(shallow.1, b"second");

        let oversized_dir = tempfile::TempDir::new().expect("tempdir");
        let big_path = oversized_dir.path().join("First.ttf");
        let big = fs::File::create(&big_path).expect("create big");
        big.set_len(MAX_FONT_FILE_BYTES + 1)
            .expect("set oversized len");
        drop(big);
        fs::write(oversized_dir.path().join("Second.ttf"), b"ok-font").expect("write fallback");

        let fallback = load_first_font(&[oversized_dir.path().to_path_buf()], candidates, 1)
            .expect("should skip oversized file and use fallback");
        assert_eq!(fallback.0, "Second.ttf");
        assert_eq!(fallback.1, b"ok-font");
    }
}
