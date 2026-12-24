use std::path::Path;

use image::ImageFormat;
use tempfile::TempDir;
use tracing::warn;
use windows_icons::{IconSize, get_icon_by_path, get_icon_by_path_with_size};

use super::{IconKey, RgbaIcon};

pub(super) struct PlatformBackend {
    // Kept alive for the worker lifetime so generic folder queries reuse one plain directory.
    plain_folder: Option<TempDir>,
}

impl PlatformBackend {
    pub(super) fn new() -> Self {
        Self { plain_folder: None }
    }

    pub(super) fn extract(
        &mut self,
        key: &IconKey,
        target_px: u32,
        _dark_mode: bool,
    ) -> Option<RgbaIcon> {
        match key {
            IconKey::Folder => self.extract_generic_folder(target_px),
            IconKey::GenericFile => extract_by_extension_query("file", target_px),
            IconKey::Extension(ext) => {
                let query = format!(".{ext}");
                extract_by_extension_query(&query, target_px)
            }
            IconKey::LocalPath(path) => self.extract_local_path(path, target_px),
        }
    }

    fn extract_generic_folder(&mut self, target_px: u32) -> Option<RgbaIcon> {
        if self.plain_folder.is_none() {
            match TempDir::new() {
                Ok(dir) => self.plain_folder = Some(dir),
                Err(err) => {
                    warn!(error = %err, "failed to create temp folder for generic folder icon");
                }
            }
        }
        let dir_path = self.plain_folder.as_ref()?.path();
        extract_existing_path(dir_path, target_px)
    }

    fn extract_local_path(&mut self, path: &Path, target_px: u32) -> Option<RgbaIcon> {
        if let Some(icon) = extract_existing_path(path, target_px) {
            return Some(icon);
        }
        if path.is_dir() {
            return self.extract_generic_folder(target_px);
        }
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            let query = format!(".{}", ext.to_ascii_lowercase());
            extract_by_extension_query(&query, target_px)
        } else {
            extract_by_extension_query("file", target_px)
        }
    }
}

fn extract_existing_path(path: &Path, target_px: u32) -> Option<RgbaIcon> {
    let preferred = if target_px <= 16 {
        IconSize::Small
    } else {
        IconSize::Medium
    };
    let rgba = match get_icon_by_path_with_size(path, preferred) {
        Ok(img) => img,
        Err(first_err) => match get_icon_by_path(path) {
            Ok(img) => img,
            Err(fallback_err) => {
                warn!(
                    path = %path.display(),
                    first_error = %first_err,
                    fallback_error = %fallback_err,
                    "failed to extract Windows shell icon for path"
                );
                return None;
            }
        },
    };
    rgba_image_to_icon(rgba)
}

fn extract_by_extension_query(query: &str, target_px: u32) -> Option<RgbaIcon> {
    let request_px = if target_px <= 16 { 16 } else { 32 };
    let png_bytes = match systemicons::get_icon(query, request_px) {
        Ok(bytes) => bytes,
        Err(err) => {
            warn!(query, error = ?err, "failed to query Windows shell icon by extension");
            return None;
        }
    };
    let decoded = match image::load_from_memory_with_format(&png_bytes, ImageFormat::Png) {
        Ok(img) => img.to_rgba8(),
        Err(err) => {
            warn!(query, error = %err, "failed to decode Windows shell icon PNG");
            return None;
        }
    };
    rgba_image_to_icon(decoded)
}

fn rgba_image_to_icon(img: image::RgbaImage) -> Option<RgbaIcon> {
    let width = img.width();
    let height = img.height();
    let rgba = img.into_raw();
    RgbaIcon::from_rgba(width, height, rgba, false)
}
