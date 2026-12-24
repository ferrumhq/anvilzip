use std::f32::consts::TAU;

use egui::{Color32, IconData, Image, ImageSource, Pos2, Rect, Sense, Stroke, Ui, Vec2, pos2};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Icon {
    Add,
    Back,
    Check,
    ChevronDown,
    ChevronUp,
    Close,
    Done,
    Extract,
    Eye,
    EyeOff,
    Find,
    FolderOpen,
    Forward,
    Info,
    Lock,
    Search,
    Up,
    View,
    Warning,
}

impl Icon {
    #[cfg(test)]
    pub const ALL: [Self; 19] = [
        Self::Add,
        Self::Back,
        Self::Check,
        Self::ChevronDown,
        Self::ChevronUp,
        Self::Close,
        Self::Done,
        Self::Extract,
        Self::Eye,
        Self::EyeOff,
        Self::Find,
        Self::FolderOpen,
        Self::Forward,
        Self::Info,
        Self::Lock,
        Self::Search,
        Self::Up,
        Self::View,
        Self::Warning,
    ];

    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::Add => "bytes://icons/add.svg",
            Self::Back => "bytes://icons/back.svg",
            Self::Check => "bytes://icons/check.svg",
            Self::ChevronDown => "bytes://icons/chevronDown.svg",
            Self::ChevronUp => "bytes://icons/chevronUp.svg",
            Self::Close => "bytes://icons/close.svg",
            Self::Done => "bytes://icons/done.svg",
            Self::Extract => "bytes://icons/extract.svg",
            Self::Eye => "bytes://icons/eye.svg",
            Self::EyeOff => "bytes://icons/eyeOff.svg",
            Self::Find => "bytes://icons/find.svg",
            Self::FolderOpen => "bytes://icons/folderOpen.svg",
            Self::Forward => "bytes://icons/forward.svg",
            Self::Info => "bytes://icons/info.svg",
            Self::Lock => "bytes://icons/lock.svg",
            Self::Search => "bytes://icons/search.svg",
            Self::Up => "bytes://icons/up.svg",
            Self::View => "bytes://icons/view.svg",
            Self::Warning => "bytes://icons/warning.svg",
        }
    }

    #[must_use]
    pub const fn bytes(self) -> &'static [u8] {
        match self {
            Self::Add => include_bytes!("../assets/icons/add.svg"),
            Self::Back => include_bytes!("../assets/icons/back.svg"),
            Self::Check => include_bytes!("../assets/icons/check.svg"),
            Self::ChevronDown => include_bytes!("../assets/icons/chevronDown.svg"),
            Self::ChevronUp => include_bytes!("../assets/icons/chevronUp.svg"),
            Self::Close => include_bytes!("../assets/icons/close.svg"),
            Self::Done => include_bytes!("../assets/icons/done.svg"),
            Self::Extract => include_bytes!("../assets/icons/extract.svg"),
            Self::Eye => include_bytes!("../assets/icons/eye.svg"),
            Self::EyeOff => include_bytes!("../assets/icons/eyeOff.svg"),
            Self::Find => include_bytes!("../assets/icons/find.svg"),
            Self::FolderOpen => include_bytes!("../assets/icons/folderOpen.svg"),
            Self::Forward => include_bytes!("../assets/icons/forward.svg"),
            Self::Info => include_bytes!("../assets/icons/info.svg"),
            Self::Lock => include_bytes!("../assets/icons/lock.svg"),
            Self::Search => include_bytes!("../assets/icons/search.svg"),
            Self::Up => include_bytes!("../assets/icons/up.svg"),
            Self::View => include_bytes!("../assets/icons/view.svg"),
            Self::Warning => include_bytes!("../assets/icons/warning.svg"),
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

#[must_use]
pub fn app_window_icon() -> IconData {
    const SIZE: usize = 64;
    const SAMPLES: usize = 4;
    const TILE_FILL: [u32; 3] = [33, 31, 30];
    const TILE_RIM: [u32; 3] = [53, 51, 49];
    const ANVIL_ORANGE: [u32; 3] = [255, 106, 31];

    let mut rgba = Vec::with_capacity(SIZE * SIZE * 4);
    for py in 0..SIZE {
        for px in 0..SIZE {
            let mut r_sum = 0u32;
            let mut g_sum = 0u32;
            let mut b_sum = 0u32;
            let mut opaque = 0u32;

            for sy in 0..SAMPLES {
                for sx in 0..SAMPLES {
                    #[allow(clippy::cast_precision_loss)]
                    let x = (px as f32) + ((sx as f32) + 0.5) / (SAMPLES as f32);
                    #[allow(clippy::cast_precision_loss)]
                    let y = (py as f32) + ((sy as f32) + 0.5) / (SAMPLES as f32);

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

            if opaque == 0 {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            } else {
                let half = opaque / 2;
                let r = u8::try_from((r_sum + half) / opaque).unwrap_or(255);
                let g = u8::try_from((g_sum + half) / opaque).unwrap_or(255);
                let b = u8::try_from((b_sum + half) / opaque).unwrap_or(255);
                let total = u32::try_from(SAMPLES * SAMPLES).unwrap_or(16);
                let a = u8::try_from((opaque * 255 + total / 2) / total).unwrap_or(255);
                rgba.extend_from_slice(&[r, g, b, a]);
            }
        }
    }

    IconData {
        rgba,
        width: 64,
        height: 64,
    }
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
        assert_eq!(icon.width, 64);
        assert_eq!(icon.height, 64);
        assert_eq!(icon.rgba.len(), 64 * 64 * 4);

        let pixel = |x: usize, y: usize| -> [u8; 4] {
            let i = (y * 64 + x) * 4;
            [
                icon.rgba[i],
                icon.rgba[i + 1],
                icon.rgba[i + 2],
                icon.rgba[i + 3],
            ]
        };

        for (x, y) in [(0, 0), (63, 0), (0, 63), (63, 63)] {
            assert_eq!(pixel(x, y)[3], 0, "corner ({x}, {y}) must be transparent");
        }

        let has_brand_orange = icon.rgba.as_chunks::<4>().0.contains(&[255, 106, 31, 255]);
        assert!(has_brand_orange, "expected opaque brand orange pixels");
        assert_eq!(pixel(32, 32)[3], 255, "center pixel must be opaque");
    }
}
