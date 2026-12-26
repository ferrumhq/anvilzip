use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anvilzip_sandbox::{SystemVolume, VolumeKind};
use egui::scroll_area::ScrollBarVisibility;
use egui::{
    Button, Color32, CornerRadius, Frame, Margin, RichText, ScrollArea, Sense, Stroke, Ui, Vec2,
    pos2,
};

use crate::fs_model::{display_clean_path, strip_verbatim_prefix};
use crate::theme::{Theme, size};

const PLACES_BAR_H: f32 = 28.0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickPlace {
    pub label: &'static str,
    pub path: PathBuf,
}

#[must_use]
pub fn collect_quick_places() -> Vec<QuickPlace> {
    let candidates = [
        ("Home", dirs::home_dir()),
        ("Desktop", dirs::desktop_dir()),
        ("Downloads", dirs::download_dir()),
        ("Documents", dirs::document_dir()),
    ];
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(candidates.len());
    for (label, maybe_dir) in candidates {
        let Some(dir) = maybe_dir else {
            continue;
        };
        if !dir.is_dir() {
            continue;
        }
        let clean = strip_verbatim_prefix(dir);
        if seen.insert(normalized_path_key(&clean)) {
            out.push(QuickPlace { label, path: clean });
        }
    }
    out
}

pub fn show_places_bar(
    ui: &mut Ui,
    theme: &Theme,
    current_dir: Option<&Path>,
    places: &[QuickPlace],
    volumes: &[SystemVolume],
) -> Option<PathBuf> {
    if places.is_empty() && volumes.is_empty() {
        return None;
    }

    let mut clicked = None;
    let active_vol = active_volume_index(current_dir, volumes);
    let frame = Frame::NONE
        .fill(theme.base)
        .inner_margin(Margin::symmetric(10, 2));

    let resp = egui::Panel::top("places_bar")
        .exact_size(PLACES_BAR_H)
        .show_separator_line(false)
        .frame(frame)
        .show(ui, |ui| {
            ScrollArea::horizontal()
                .id_salt("places_bar_scroll")
                .scroll_bar_visibility(ScrollBarVisibility::AlwaysHidden)
                .show(ui, |ui| {
                    ui.horizontal_centered(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        for place in places {
                            let active =
                                current_dir.is_some_and(|dir| paths_equivalent(dir, &place.path));
                            let tip = display_clean_path(&place.path);
                            if place_chip(ui, theme, place.label, active, &tip) {
                                clicked = Some(place.path.clone());
                            }
                        }
                        if !places.is_empty() && !volumes.is_empty() {
                            paint_divider(ui, theme);
                        }
                        for (idx, vol) in volumes.iter().enumerate() {
                            let active = active_vol == Some(idx);
                            let tip = volume_tooltip(vol);
                            if place_chip(ui, theme, &vol.label, active, &tip) {
                                clicked = Some(vol.path.clone());
                            }
                        }
                    });
                });
        });

    let rect = resp.response.rect;
    ui.painter().hline(
        rect.x_range(),
        rect.bottom() - 0.5,
        Stroke::new(1.0, theme.line),
    );
    clicked
}

fn place_chip(ui: &mut Ui, theme: &Theme, label: &str, active: bool, tooltip: &str) -> bool {
    let fill = if active {
        theme.selected
    } else {
        Color32::TRANSPARENT
    };
    let stroke = if active {
        Stroke::new(1.0, theme.accent)
    } else {
        Stroke::NONE
    };
    let text_color = if active { theme.text } else { theme.text_2 };
    let btn = Button::new(RichText::new(label).size(12.0).color(text_color))
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(size::RADIUS_CONTROL))
        .min_size(Vec2::new(0.0, PLACES_BAR_H - 6.0));
    ui.add(btn).on_hover_text(tooltip).clicked()
}

fn paint_divider(ui: &mut Ui, theme: &Theme) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(7.0, PLACES_BAR_H - 8.0), Sense::hover());
    let x = rect.center().x;
    let top = pos2(x, rect.top() + 2.0);
    let bottom = pos2(x, rect.bottom() - 2.0);
    ui.painter()
        .line_segment([top, bottom], Stroke::new(1.0, theme.line));
}

fn volume_tooltip(vol: &SystemVolume) -> String {
    let kind = match vol.kind {
        VolumeKind::Fixed => "Local Disk",
        VolumeKind::Removable => "Removable Drive",
        VolumeKind::Network => "Network Drive",
        VolumeKind::Optical => "Optical Drive",
        VolumeKind::RamDisk => "RAM Disk",
        VolumeKind::Root => "Root Filesystem",
        VolumeKind::Mount => "Mounted Volume",
    };
    format!("{} ({kind})", display_clean_path(&vol.path))
}

fn normalized_path_key(path: &Path) -> String {
    let cleaned = display_clean_path(path);
    let trimmed = if cleaned.len() > 1 {
        cleaned.trim_end_matches(['\\', '/'])
    } else {
        cleaned.as_str()
    };
    #[cfg(windows)]
    {
        trimmed.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        trimmed.to_owned()
    }
}

fn paths_equivalent(a: &Path, b: &Path) -> bool {
    normalized_path_key(a) == normalized_path_key(b)
}

fn path_has_volume_prefix(dir_key: &str, vol_key: &str) -> bool {
    if vol_key == "/" {
        return dir_key.starts_with('/');
    }
    if dir_key == vol_key {
        return true;
    }
    let Some(rest) = dir_key.strip_prefix(vol_key) else {
        return false;
    };
    rest.starts_with('\\') || rest.starts_with('/')
}

fn active_volume_index(current_dir: Option<&Path>, volumes: &[SystemVolume]) -> Option<usize> {
    let dir = current_dir?;
    let dir_key = normalized_path_key(dir);
    let mut best: Option<(usize, usize)> = None;
    for (idx, vol) in volumes.iter().enumerate() {
        let vol_key = normalized_path_key(&vol.path);
        if path_has_volume_prefix(&dir_key, &vol_key) {
            let len = vol_key.len();
            if best.is_none_or(|(_, best_len)| len > best_len) {
                best = Some((idx, len));
            }
        }
    }
    best.map(|(idx, _)| idx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_volume_selects_longest_matching_mount() {
        let volumes = vec![
            SystemVolume {
                label: "/".to_owned(),
                path: PathBuf::from("/"),
                kind: VolumeKind::Root,
            },
            SystemVolume {
                label: "data".to_owned(),
                path: PathBuf::from("/mnt/data"),
                kind: VolumeKind::Mount,
            },
        ];
        assert_eq!(
            active_volume_index(Some(Path::new("/etc")), &volumes),
            Some(0)
        );
        assert_eq!(
            active_volume_index(Some(Path::new("/mnt/data/projects")), &volumes),
            Some(1)
        );
        assert_eq!(
            active_volume_index(Some(Path::new("/mnt/data2")), &volumes),
            Some(0)
        );
    }

    #[cfg(windows)]
    #[test]
    fn active_volume_matches_windows_drive_case_insensitively() {
        let volumes = vec![
            SystemVolume {
                label: "C:".to_owned(),
                path: PathBuf::from(r"C:\"),
                kind: VolumeKind::Fixed,
            },
            SystemVolume {
                label: "D:".to_owned(),
                path: PathBuf::from(r"D:\"),
                kind: VolumeKind::Fixed,
            },
        ];
        assert_eq!(
            active_volume_index(Some(Path::new(r"c:\Users\Test")), &volumes),
            Some(0)
        );
        assert_eq!(
            active_volume_index(Some(Path::new(r"D:\")), &volumes),
            Some(1)
        );
    }
}
