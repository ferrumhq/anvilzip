use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use image::imageops::FilterType;
use resvg::tiny_skia::Pixmap;
use resvg::usvg::{Options, Transform, Tree};
use tracing::warn;

use super::{IconKey, RgbaIcon};

#[path = "linux_theme.rs"]
mod linux_theme;
use linux_theme::{ThemeIndex, read_ini_value};

pub(super) struct PlatformBackend {
    theme_index: ThemeIndex,
    ext_to_mime: HashMap<String, String>,
    mime_generic_icons: HashMap<String, String>,
}

impl PlatformBackend {
    pub(super) fn new() -> Self {
        Self {
            theme_index: ThemeIndex::new(),
            ext_to_mime: load_mime_globs(),
            mime_generic_icons: load_mime_generic_icons(),
        }
    }

    pub(super) fn extract(
        &mut self,
        key: &IconKey,
        target_px: u32,
        dark_mode: bool,
    ) -> Option<RgbaIcon> {
        self.theme_index.ensure_theme_chain(dark_mode);
        let candidates = self.icon_candidates(key);
        for candidate in candidates {
            let resolved_path = if candidate.contains('/') {
                let direct = PathBuf::from(&candidate);
                direct.is_file().then_some(direct)
            } else {
                self.theme_index.lookup(&candidate, target_px)
            };
            if let Some(icon_path) = resolved_path
                && let Some(icon) = decode_icon_file(&icon_path, target_px)
            {
                return Some(icon);
            }
        }
        None
    }

    fn icon_candidates(&self, key: &IconKey) -> Vec<String> {
        match key {
            IconKey::Folder => vec!["folder".to_owned(), "inode-directory".to_owned()],
            IconKey::GenericFile => vec![
                "text-x-generic".to_owned(),
                "application-octet-stream".to_owned(),
                "unknown".to_owned(),
            ],
            IconKey::Extension(ext) => self.candidates_for_extension(ext),
            IconKey::LocalPath(path) => self.candidates_for_local_path(path),
        }
    }

    fn candidates_for_local_path(&self, path: &Path) -> Vec<String> {
        let mut out = Vec::new();
        if path.is_dir() {
            let dot_dir = path.join(".directory");
            if let Some(icon) = read_ini_value(&dot_dir, "Desktop Entry", "Icon") {
                out.push(icon);
            }
            out.push("folder".to_owned());
            out.push("inode-directory".to_owned());
            return out;
        }
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("desktop"))
            && let Some(icon) = read_ini_value(path, "Desktop Entry", "Icon")
        {
            out.push(icon);
        }
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            out.extend(self.candidates_for_extension(&ext.to_ascii_lowercase()));
        } else {
            out.push("text-x-generic".to_owned());
            out.push("application-octet-stream".to_owned());
        }
        out
    }

    fn candidates_for_extension(&self, ext: &str) -> Vec<String> {
        let mime = self
            .ext_to_mime
            .get(ext)
            .or_else(|| {
                ext.rsplit_once('.')
                    .and_then(|(_, last)| self.ext_to_mime.get(last))
            })
            .map(String::as_str)
            .or_else(|| fallback_mime_for_ext(ext));

        let mut names = Vec::new();
        if let Some(mime_str) = mime {
            let dashed = mime_str.replace('/', "-");
            names.push(dashed.clone());
            names.push(format!("gnome-mime-{dashed}"));
            if let Some(generic) = self.mime_generic_icons.get(mime_str) {
                names.push(generic.clone());
            }
            if let Some(generic) = generic_icon_for_mime(mime_str) {
                names.push(generic.to_owned());
            }
        }
        names.push("text-x-generic".to_owned());
        names.push("application-octet-stream".to_owned());
        names
    }
}

fn decode_icon_file(path: &Path, target_px: u32) -> Option<RgbaIcon> {
    let is_svg = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("svg"));
    if is_svg {
        return render_svg_icon(path, target_px);
    }
    let decoded = match image::open(path) {
        Ok(img) => img.to_rgba8(),
        Err(err) => {
            warn!(path = %path.display(), error = %err, "failed to decode Linux theme icon");
            return None;
        }
    };
    let final_img = if decoded.width() > target_px.saturating_mul(2)
        || decoded.height() > target_px.saturating_mul(2)
    {
        image::imageops::resize(&decoded, target_px, target_px, FilterType::Triangle)
    } else {
        decoded
    };
    RgbaIcon::from_rgba(
        final_img.width(),
        final_img.height(),
        final_img.into_raw(),
        false,
    )
}

fn render_svg_icon(path: &Path, target_px: u32) -> Option<RgbaIcon> {
    let bytes = match fs::read(path) {
        Ok(data) => data,
        Err(err) => {
            warn!(path = %path.display(), error = %err, "failed to read Linux SVG icon");
            return None;
        }
    };
    let options = Options::default();
    let tree = match Tree::from_data(&bytes, &options) {
        Ok(t) => t,
        Err(err) => {
            warn!(path = %path.display(), error = %err, "failed to parse Linux SVG icon");
            return None;
        }
    };
    let size = tree.size();
    let raw_w = size.width().max(1.0);
    let raw_h = size.height().max(1.0);
    #[allow(clippy::cast_precision_loss)]
    let target_f = target_px.max(16) as f32;
    let scale = (target_f / raw_w).min(target_f / raw_h);
    let tx = (target_f - raw_w * scale) * 0.5;
    let ty = (target_f - raw_h * scale) * 0.5;
    let canvas_px = target_px.max(16);
    let mut pixmap = Pixmap::new(canvas_px, canvas_px)?;
    let transform = Transform::from_scale(scale, scale).post_translate(tx, ty);
    resvg::render(&tree, transform, &mut pixmap.as_mut());
    RgbaIcon::from_rgba(canvas_px, canvas_px, pixmap.data().to_vec(), true)
}

fn mime_data_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let data_dirs = env::var("XDG_DATA_DIRS")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".to_owned());
    for entry in data_dirs.split(':').filter(|s| !s.is_empty()) {
        dirs.push(PathBuf::from(entry).join("mime"));
    }
    if let Ok(xdg_data_home) = env::var("XDG_DATA_HOME")
        && !xdg_data_home.is_empty()
    {
        dirs.push(PathBuf::from(xdg_data_home).join("mime"));
    } else if let Some(data_dir) = dirs::data_dir() {
        dirs.push(data_dir.join("mime"));
    }
    dirs
}

fn load_mime_globs() -> HashMap<String, String> {
    let mut map: HashMap<String, (u32, String)> = HashMap::new();
    for dir in mime_data_dirs() {
        let Ok(content) = fs::read_to_string(dir.join("globs2")) else {
            continue;
        };
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.splitn(4, ':');
            let Some(weight) = parts.next().and_then(|w| w.parse::<u32>().ok()) else {
                continue;
            };
            let Some(mime) = parts.next() else {
                continue;
            };
            let Some(pattern) = parts.next() else {
                continue;
            };
            let Some(ext) = pattern.strip_prefix("*.") else {
                continue;
            };
            if ext.contains('*') || ext.contains('?') || ext.contains('[') {
                continue;
            }
            let key = ext.to_ascii_lowercase();
            let replace = map.get(&key).is_none_or(|(prev_w, _)| weight >= *prev_w);
            if replace {
                map.insert(key, (weight, mime.to_owned()));
            }
        }
    }
    map.into_iter().map(|(k, (_, v))| (k, v)).collect()
}

fn load_mime_generic_icons() -> HashMap<String, String> {
    let mut map = HashMap::new();
    for dir in mime_data_dirs() {
        let Ok(content) = fs::read_to_string(dir.join("generic-icons")) else {
            continue;
        };
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((mime, icon)) = line.split_once(':') {
                map.insert(mime.trim().to_owned(), icon.trim().to_owned());
            }
        }
    }
    map
}

fn fallback_mime_for_ext(ext: &str) -> Option<&'static str> {
    match ext {
        "zip" => Some("application/zip"),
        "7z" => Some("application/x-7z-compressed"),
        "rar" => Some("application/vnd.rar"),
        "tar.zst" | "zst" | "tzst" => Some("application/zstd"),
        "tar.gz" | "tgz" | "gz" => Some("application/gzip"),
        "tar.xz" | "txz" | "xz" => Some("application/x-xz"),
        "tar.bz2" | "bz2" => Some("application/x-bzip2"),
        "tar" => Some("application/x-tar"),
        "txt" | "md" | "log" => Some("text/plain"),
        "pdf" => Some("application/pdf"),
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "svg" => Some("image/svg+xml"),
        "mp3" | "flac" | "wav" | "ogg" => Some("audio/mpeg"),
        "mp4" | "mkv" | "webm" => Some("video/mp4"),
        _ => None,
    }
}

fn generic_icon_for_mime(mime: &str) -> Option<&'static str> {
    if mime.contains("zip")
        || mime.contains("7z")
        || mime.contains("rar")
        || mime.contains("tar")
        || mime.contains("zstd")
        || mime.contains("gzip")
        || mime.contains("xz")
        || mime.contains("bzip")
        || mime.contains("archive")
        || mime.contains("compressed")
    {
        return Some("package-x-generic");
    }
    if mime.starts_with("text/") {
        return Some("text-x-generic");
    }
    if mime.starts_with("image/") {
        return Some("image-x-generic");
    }
    if mime.starts_with("audio/") {
        return Some("audio-x-generic");
    }
    if mime.starts_with("video/") {
        return Some("video-x-generic");
    }
    if mime == "application/x-executable" || mime == "application/x-sharedlib" {
        return Some("application-x-executable");
    }
    None
}
