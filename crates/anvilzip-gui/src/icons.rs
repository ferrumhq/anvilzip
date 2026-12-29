use std::f32::consts::TAU;

use egui::{Color32, IconData, Image, ImageSource, Pos2, Rect, Sense, Stroke, Ui, Vec2, pos2};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Icon {
    Add,
    Back,
    Check,
    ChevronDown,
    ChevronRight,
    ChevronUp,
    Close,
    Delete,
    Done,
    Extract,
    Eye,
    EyeOff,
    Find,
    FolderOpen,
    Forward,
    Info,
    Lock,
    MusicNote,
    Search,
    Test,
    Up,
    View,
    Warning,
    Copy,
    Paste,
    NewFolder,
    Rename,
    Refresh,
    SelectAll,
}

impl Icon {
    #[cfg(test)]
    pub const ALL: [Self; 29] = [
        Self::Add,
        Self::Back,
        Self::Check,
        Self::ChevronDown,
        Self::ChevronRight,
        Self::ChevronUp,
        Self::Close,
        Self::Delete,
        Self::Done,
        Self::Extract,
        Self::Eye,
        Self::EyeOff,
        Self::Find,
        Self::FolderOpen,
        Self::Forward,
        Self::Info,
        Self::Lock,
        Self::MusicNote,
        Self::Search,
        Self::Test,
        Self::Up,
        Self::View,
        Self::Warning,
        Self::Copy,
        Self::Paste,
        Self::NewFolder,
        Self::Rename,
        Self::Refresh,
        Self::SelectAll,
    ];

    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::Add => "bytes://icons/add.svg",
            Self::Back => "bytes://icons/back.svg",
            Self::Check => "bytes://icons/check.svg",
            Self::ChevronDown => "bytes://icons/chevronDown.svg",
            Self::ChevronRight => "bytes://icons/chevronRight.svg",
            Self::ChevronUp => "bytes://icons/chevronUp.svg",
            Self::Close => "bytes://icons/close.svg",
            Self::Delete => "bytes://icons/delete.svg",
            Self::Done => "bytes://icons/done.svg",
            Self::Extract => "bytes://icons/extract.svg",
            Self::Eye => "bytes://icons/eye.svg",
            Self::EyeOff => "bytes://icons/eyeOff.svg",
            Self::Find => "bytes://icons/find.svg",
            Self::FolderOpen => "bytes://icons/folderOpen.svg",
            Self::Forward => "bytes://icons/forward.svg",
            Self::Info => "bytes://icons/info.svg",
            Self::Lock => "bytes://icons/lock.svg",
            Self::MusicNote => "bytes://icons/music_note.svg",
            Self::Search => "bytes://icons/search.svg",
            Self::Test => "bytes://icons/test.svg",
            Self::Up => "bytes://icons/up.svg",
            Self::View => "bytes://icons/view.svg",
            Self::Warning => "bytes://icons/warning.svg",
            Self::Copy => "bytes://icons/copy.svg",
            Self::Paste => "bytes://icons/paste.svg",
            Self::NewFolder => "bytes://icons/newFolder.svg",
            Self::Rename => "bytes://icons/rename.svg",
            Self::Refresh => "bytes://icons/refresh.svg",
            Self::SelectAll => "bytes://icons/selectAll.svg",
        }
    }

    #[must_use]
    pub const fn bytes(self) -> &'static [u8] {
        match self {
            Self::Add => include_bytes!("../assets/icons/add.svg"),
            Self::Back => include_bytes!("../assets/icons/back.svg"),
            Self::Check => include_bytes!("../assets/icons/check.svg"),
            Self::ChevronDown => include_bytes!("../assets/icons/chevronDown.svg"),
            Self::ChevronRight => include_bytes!("../assets/icons/chevronRight.svg"),
            Self::ChevronUp => include_bytes!("../assets/icons/chevronUp.svg"),
            Self::Close => include_bytes!("../assets/icons/close.svg"),
            Self::Delete => include_bytes!("../assets/icons/delete.svg"),
            Self::Done => include_bytes!("../assets/icons/done.svg"),
            Self::Extract => include_bytes!("../assets/icons/extract.svg"),
            Self::Eye => include_bytes!("../assets/icons/eye.svg"),
            Self::EyeOff => include_bytes!("../assets/icons/eyeOff.svg"),
            Self::Find => include_bytes!("../assets/icons/find.svg"),
            Self::FolderOpen => include_bytes!("../assets/icons/folderOpen.svg"),
            Self::Forward => include_bytes!("../assets/icons/forward.svg"),
            Self::Info => include_bytes!("../assets/icons/info.svg"),
            Self::Lock => include_bytes!("../assets/icons/lock.svg"),
            Self::MusicNote => include_bytes!("../assets/icons/music_note.svg"),
            Self::Search => include_bytes!("../assets/icons/search.svg"),
            Self::Test => include_bytes!("../assets/icons/test.svg"),
            Self::Up => include_bytes!("../assets/icons/up.svg"),
            Self::View => include_bytes!("../assets/icons/view.svg"),
            Self::Warning => include_bytes!("../assets/icons/warning.svg"),
            Self::Copy => include_bytes!("../assets/icons/copy.svg"),
            Self::Paste => include_bytes!("../assets/icons/paste.svg"),
            Self::NewFolder => include_bytes!("../assets/icons/newFolder.svg"),
            Self::Rename => include_bytes!("../assets/icons/rename.svg"),
            Self::Refresh => include_bytes!("../assets/icons/refresh.svg"),
            Self::SelectAll => include_bytes!("../assets/icons/selectAll.svg"),
        }
    }

    #[must_use]
    pub fn source(self) -> ImageSource<'static> {
        ImageSource::Bytes {
            uri: self.uri().into(),
            bytes: self.bytes().into(),
        }
    }

    pub fn image(self, size: f32, tint: Color32) -> Image<'static> {
        Image::new(self.source())
            .fit_to_exact_size(Vec2::splat(size))
            .tint(tint)
    }
}

pub fn paint_settings_icon(ui: &mut Ui, size: f32, color: Color32) -> Rect {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let p = ui.painter();
    let center: Pos2 = rect.center();
    let r_ring = size * 0.25;
    let r_inner = size * 0.30;
    let r_outer = size * 0.43;
    let stroke = Stroke::new((size * 0.11).max(1.5), color);

    p.circle_stroke(center, r_ring, stroke);
    for i in 0u8..8 {
        let angle = f32::from(i) * (TAU / 8.0);
        let (sin, cos) = angle.sin_cos();
        let a = pos2(center.x + cos * r_inner, center.y + sin * r_inner);
        let b = pos2(center.x + cos * r_outer, center.y + sin * r_outer);
        p.line_segment([a, b], stroke);
    }
    rect
}

const APP_ICON_PNG: &[u8] = include_bytes!("../../../packaging/icons/anvilzip.png");

#[must_use]
pub fn app_window_icon() -> IconData {
    match image::load_from_memory_with_format(APP_ICON_PNG, image::ImageFormat::Png) {
        Ok(img) => {
            let rgba = img.to_rgba8();
            let (width, height) = rgba.dimensions();
            IconData {
                rgba: rgba.into_raw(),
                width,
                height,
            }
        }
        Err(err) => {
            tracing::warn!(error = %err, "failed to decode embedded application icon");
            IconData {
                rgba: vec![0, 0, 0, 0],
                width: 1,
                height: 1,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_embedded_icons_contain_svg_markup() {
        for icon in Icon::ALL {
            let text = std::str::from_utf8(icon.bytes()).expect("valid UTF-8 SVG");
            assert!(
                text.trim_start().starts_with("<svg"),
                "expected SVG header for {icon:?}",
            );
            assert!(icon.uri().starts_with("bytes://icons/"));
        }
    }

    #[test]
    fn app_window_icon_has_valid_rgba_dimensions_and_corners() {
        let icon = app_window_icon();
        assert_eq!(icon.width, 256);
        assert_eq!(icon.height, 256);
        assert_eq!(icon.rgba.len(), 256 * 256 * 4);

        let pixel = |x: usize, y: usize| -> [u8; 4] {
            let i = (y * 256 + x) * 4;
            [
                icon.rgba[i],
                icon.rgba[i + 1],
                icon.rgba[i + 2],
                icon.rgba[i + 3],
            ]
        };

        for (x, y) in [(0, 0), (255, 0), (0, 255), (255, 255)] {
            assert_eq!(pixel(x, y)[3], 0, "corner ({x}, {y}) must be transparent");
        }

        let has_brand_orange = icon
            .rgba
            .as_chunks::<4>()
            .0
            .iter()
            .any(|p| p[3] > 200 && p[0] > 220 && p[1] >= 60 && p[1] <= 140 && p[2] < 40);
        assert!(has_brand_orange, "expected opaque brand orange pixels");

        let has_opaque_pixels = icon.rgba.as_chunks::<4>().0.iter().any(|p| p[3] == 255);
        assert!(has_opaque_pixels, "expected opaque logo pixels");
    }
}
