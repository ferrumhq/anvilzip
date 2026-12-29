//! The section list on the left of `Settings`.

use egui::{
    CornerRadius, Rect, Response, Role, Sense, StrokeKind, TextStyle, Ui, WidgetInfo, pos2, vec2,
};

use crate::theme::{Theme, size};
use crate::ui::controls::paint_focus;

const LABEL_INSET: f32 = 12.0;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum SettingsSection {
    #[default]
    Appearance,
    Files,
    Archives,
    Security,
    Integration,
}

impl SettingsSection {
    pub(super) const ALL: [(Self, &'static str); 5] = [
        (Self::Appearance, "Appearance"),
        (Self::Files, "Files"),
        (Self::Archives, "Archives"),
        (Self::Security, "Security"),
        (Self::Integration, "Integration"),
    ];
}

pub(super) fn section_list(ui: &mut Ui, theme: &Theme, current: &mut SettingsSection) {
    ui.spacing_mut().item_spacing.y = 0.0;
    for (section, label) in SettingsSection::ALL {
        if nav_item(ui, theme, label, *current == section).clicked() {
            *current = section;
        }
    }
}

fn nav_item(ui: &mut Ui, theme: &Theme, label: &str, selected: bool) -> Response {
    let desired = vec2(ui.available_width(), size::ROW_H);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());
    let enabled = ui.is_enabled();
    response.widget_info(|| WidgetInfo::selected(Role::Button, enabled, selected, label));

    if selected || response.hovered() {
        let radius = CornerRadius::same(size::RADIUS_CONTROL);
        ui.painter().rect_filled(rect, radius, theme.hover);
    }
    if selected {
        let [width, height] = size::SELECTION_MARK;
        let min = pos2(rect.min.x, rect.center().y - height / 2.0);
        let mark = Rect::from_min_size(min, vec2(width, height));
        ui.painter().rect_filled(mark, width / 2.0, theme.accent);
    }
    let font = TextStyle::Button.resolve(ui.style());
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font, theme.text);
    let pos = pos2(
        rect.min.x + LABEL_INSET,
        rect.center().y - galley.size().y / 2.0,
    );
    ui.painter().galley(pos, galley, theme.text);
    if response.has_focus() {
        paint_focus(ui, theme, rect, StrokeKind::Inside);
    }
    response
}
