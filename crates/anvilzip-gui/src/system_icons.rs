use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use egui::{
    Color32, ColorImage, Context, Rect, Sense, TextureHandle, TextureOptions, Ui, Vec2, pos2,
};
use tracing::warn;

use crate::dialogs::InfoTarget;
use crate::fs_model::RowKind;
use crate::viewer::ViewSource;

#[cfg(target_os = "linux")]
#[path = "system_icons/linux.rs"]
mod platform;
#[cfg(windows)]
#[path = "system_icons/windows.rs"]
mod platform;
#[cfg(not(any(windows, target_os = "linux")))]
#[path = "system_icons/fallback.rs"]
mod platform;

pub const DEFAULT_MAX_LOCAL_PATH_ENTRIES: usize = 256;

const COMPOUND_EXTENSIONS: &[&str] = &["tar.zst", "tar.gz", "tar.xz", "tar.bz2"];
const PER_PATH_EXTENSIONS: &[&str] = &["exe", "lnk", "ico", "url", "scr", "desktop"];

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IconKey {
    Folder,
    GenericFile,
    Extension(String),
    LocalPath(PathBuf),
}

impl IconKey {
    #[must_use]
    pub fn for_row_parts(
        kind: RowKind,
        name: &str,
        local_path: Option<&Path>,
        has_custom_icon: bool,
    ) -> Self {
        match kind {
            RowKind::Folder => {
                if has_custom_icon && let Some(path) = local_path {
                    Self::LocalPath(path.to_path_buf())
                } else {
                    Self::Folder
                }
            }
            RowKind::Archive(_) | RowKind::File | RowKind::Link => Self::for_file(name, local_path),
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn for_browser_row(row: &crate::fs_model::BrowserRow) -> Self {
        Self::for_row_parts(
            row.kind,
            &row.name,
            row.local_path.as_deref(),
            row.has_custom_icon,
        )
    }

    #[must_use]
    pub fn for_file(name: &str, local_path: Option<&Path>) -> Self {
        let ext = normalized_extension(name);
        if let (Some(path), Some(ext_str)) = (local_path, ext.as_deref())
            && is_per_path_extension(ext_str)
        {
            return Self::LocalPath(path.to_path_buf());
        }
        match ext {
            Some(ext_str) => Self::Extension(ext_str),
            None => Self::GenericFile,
        }
    }

    #[must_use]
    pub fn for_view_source(display_name: &str, source: &ViewSource) -> Self {
        match source {
            ViewSource::Local { path } => Self::for_file(display_name, Some(path)),
            ViewSource::Archive { .. } => Self::for_file(display_name, None),
        }
    }

    #[must_use]
    pub fn for_info_target(target: &InfoTarget) -> Option<Self> {
        match target {
            InfoTarget::OpenArchive { path, .. } => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                Some(Self::for_file(&name, Some(path)))
            }
            InfoTarget::ArchiveEntry {
                entry_path, kind, ..
            } => match kind {
                RowKind::Folder => Some(Self::Folder),
                RowKind::Archive(_) | RowKind::File | RowKind::Link => {
                    let name = entry_path.rsplit('/').next().unwrap_or(entry_path);
                    Some(Self::for_file(name, None))
                }
            },
            InfoTarget::LocalItem { path, kind, .. } => match kind {
                RowKind::Folder => Some(Self::LocalPath(path.clone())),
                RowKind::Archive(_) | RowKind::File | RowKind::Link => {
                    let name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    Some(Self::for_file(&name, Some(path)))
                }
            },
            InfoTarget::SelectionSummary { .. } | InfoTarget::ComputerRoot { .. } => None,
        }
    }

    #[must_use]
    const fn is_local_path(&self) -> bool {
        matches!(self, Self::LocalPath(_))
    }
}

#[must_use]
pub fn normalized_extension(name: &str) -> Option<String> {
    for &compound in COMPOUND_EXTENSIONS {
        let suffix_len = compound.len() + 1;
        if let Some(prefix_len) = name.len().checked_sub(suffix_len)
            && prefix_len > 0
            && name.is_char_boundary(prefix_len)
            && name.as_bytes()[prefix_len] == b'.'
            && name[prefix_len + 1..].eq_ignore_ascii_case(compound)
        {
            return Some(compound.to_owned());
        }
    }
    let (stem, ext) = name.rsplit_once('.')?;
    if stem.is_empty() || ext.is_empty() {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

#[must_use]
pub fn is_per_path_extension(ext: &str) -> bool {
    PER_PATH_EXTENSIONS
        .iter()
        .any(|candidate| ext.eq_ignore_ascii_case(candidate))
}

#[must_use]
pub fn target_icon_px(pixels_per_point: f32) -> u32 {
    if pixels_per_point > 2.25 {
        64
    } else if pixels_per_point > 1.25 {
        48
    } else {
        32
    }
}

#[derive(Debug, Clone)]
pub struct RgbaIcon {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
    pub premultiplied: bool,
}

impl RgbaIcon {
    #[must_use]
    pub fn from_rgba(width: u32, height: u32, rgba: Vec<u8>, premultiplied: bool) -> Option<Self> {
        let expected = usize::try_from(width)
            .ok()?
            .checked_mul(usize::try_from(height).ok()?)?
            .checked_mul(4)?;
        if width == 0 || height == 0 || rgba.len() != expected {
            return None;
        }
        Some(Self {
            width,
            height,
            rgba,
            premultiplied,
        })
    }

    #[must_use]
    fn to_color_image(&self) -> ColorImage {
        let size = [self.width as usize, self.height as usize];
        if self.premultiplied {
            ColorImage::from_rgba_premultiplied(size, &self.rgba)
        } else {
            ColorImage::from_rgba_unmultiplied(size, &self.rgba)
        }
    }
}

struct WorkerRequest {
    generation: u64,
    key: IconKey,
    target_px: u32,
    dark_mode: bool,
}

struct WorkerResponse {
    generation: u64,
    key: IconKey,
    icon: Option<RgbaIcon>,
}

enum CachedEntry {
    Loaded(TextureHandle),
    Unavailable,
}

pub struct SystemIconCache {
    request_tx: Option<Sender<WorkerRequest>>,
    response_rx: Receiver<WorkerResponse>,
    entries: HashMap<IconKey, CachedEntry>,
    local_path_lru: HashMap<IconKey, u64>,
    pending: HashSet<IconKey>,
    max_local_paths: usize,
    access_tick: u64,
    generation: u64,
    target_px: u32,
    dark_mode: bool,
}

impl SystemIconCache {
    #[must_use]
    pub fn new(ctx: &Context) -> Self {
        Self::with_max_local_paths(ctx, DEFAULT_MAX_LOCAL_PATH_ENTRIES)
    }

    #[must_use]
    pub fn with_max_local_paths(ctx: &Context, max_local_paths: usize) -> Self {
        let (request_tx, request_rx) = mpsc::channel();
        let (response_tx, response_rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();

        if let Err(err) = thread::Builder::new()
            .name("anvilzip-icons".to_owned())
            .spawn(move || run_icon_worker(&request_rx, &response_tx, &repaint_ctx))
        {
            warn!(error = %err, "failed to spawn system icon worker thread");
        }

        Self {
            request_tx: Some(request_tx),
            response_rx,
            entries: HashMap::new(),
            local_path_lru: HashMap::new(),
            pending: HashSet::new(),
            max_local_paths: max_local_paths.max(1),
            access_tick: 0,
            generation: 0,
            target_px: target_icon_px(ctx.pixels_per_point()),
            dark_mode: false,
        }
    }

    pub fn sync_environment(&mut self, ctx: &Context, dark_mode: bool) {
        let next_px = target_icon_px(ctx.pixels_per_point());
        let theme_changed = cfg!(target_os = "linux") && self.dark_mode != dark_mode;
        if self.target_px != next_px || theme_changed {
            self.target_px = next_px;
            self.dark_mode = dark_mode;
            self.invalidate();
        } else {
            self.dark_mode = dark_mode;
        }
    }

    pub fn poll(&mut self, ctx: &Context) {
        while let Ok(resp) = self.response_rx.try_recv() {
            if resp.generation != self.generation {
                continue;
            }
            self.pending.remove(&resp.key);
            let entry = match resp.icon {
                Some(rgba) => {
                    let texture = ctx.load_texture(
                        format!("sys_icon_{}_{:?}", resp.generation, resp.key),
                        rgba.to_color_image(),
                        TextureOptions::LINEAR,
                    );
                    CachedEntry::Loaded(texture)
                }
                None => CachedEntry::Unavailable,
            };
            self.insert_entry(resp.key, entry);
        }
    }

    pub fn paint_icon(&mut self, ui: &mut Ui, key: &IconKey, logical_size: f32) -> Rect {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(logical_size), Sense::hover());
        self.touch_if_local(key);
        match self.entries.get(key) {
            Some(CachedEntry::Loaded(texture)) => {
                ui.painter().image(
                    texture.id(),
                    rect,
                    Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
                    Color32::WHITE,
                );
            }
            Some(CachedEntry::Unavailable) => {}
            None => self.enqueue(key),
        }
        rect
    }

    fn invalidate(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.entries.clear();
        self.local_path_lru.clear();
        self.pending.clear();
    }

    fn enqueue(&mut self, key: &IconKey) {
        if !self.pending.insert(key.clone()) {
            return;
        }
        let Some(tx) = &self.request_tx else {
            return;
        };
        let req = WorkerRequest {
            generation: self.generation,
            key: key.clone(),
            target_px: self.target_px,
            dark_mode: self.dark_mode,
        };
        if let Err(err) = tx.send(req) {
            warn!(error = %err, "system icon worker channel closed");
            self.pending.remove(key);
        }
    }

    fn touch_if_local(&mut self, key: &IconKey) {
        if key.is_local_path()
            && let Some(tick) = self.local_path_lru.get_mut(key)
        {
            self.access_tick = self.access_tick.wrapping_add(1);
            *tick = self.access_tick;
        }
    }

    fn insert_entry(&mut self, key: IconKey, entry: CachedEntry) {
        let is_local = key.is_local_path();
        self.entries.insert(key.clone(), entry);
        if is_local {
            self.access_tick = self.access_tick.wrapping_add(1);
            self.local_path_lru.insert(key, self.access_tick);
            self.evict_excess_local_paths();
        }
    }

    fn evict_excess_local_paths(&mut self) {
        while self.local_path_lru.len() > self.max_local_paths {
            let oldest = self
                .local_path_lru
                .iter()
                .min_by_key(|(_, tick)| **tick)
                .map(|(k, _)| k.clone());
            let Some(victim) = oldest else {
                break;
            };
            self.local_path_lru.remove(&victim);
            self.entries.remove(&victim);
        }
    }
}

impl Drop for SystemIconCache {
    fn drop(&mut self) {
        self.request_tx = None;
    }
}

fn run_icon_worker(
    request_rx: &Receiver<WorkerRequest>,
    response_tx: &Sender<WorkerResponse>,
    repaint_ctx: &Context,
) {
    let mut backend = platform::PlatformBackend::new();
    while let Ok(first) = request_rx.recv() {
        let mut batch = vec![first];
        while let Ok(next) = request_rx.try_recv() {
            batch.push(next);
            if batch.len() >= 16 {
                break;
            }
        }
        let mut sent_any = false;
        for req in batch {
            let icon = backend.extract(&req.key, req.target_px, req.dark_mode);
            let resp = WorkerResponse {
                generation: req.generation,
                key: req.key,
                icon,
            };
            if response_tx.send(resp).is_err() {
                return;
            }
            sent_any = true;
        }
        if sent_any {
            repaint_ctx.request_repaint();
        }
    }
}

#[cfg(test)]
pub(crate) fn extract_icon_sync_for_test(
    key: &IconKey,
    target_px: u32,
    dark_mode: bool,
) -> Option<RgbaIcon> {
    let mut backend = platform::PlatformBackend::new();
    backend.extract(key, target_px, dark_mode)
}

#[cfg(test)]
#[path = "system_icons_tests.rs"]
mod tests;
