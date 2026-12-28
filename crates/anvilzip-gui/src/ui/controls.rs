//! Controls drawn by hand so that menus and dialogs share one look.

use egui::text::{LayoutJob, TextWrapping};
use egui::{
    CornerRadius, Rect, Response, Role, Sense, Separator, Stroke, StrokeKind, TextStyle, Ui, Vec2,
    WidgetInfo, pos2, vec2,
};

use crate::icons::Icon;
use crate::theme::{Theme, size};

fn paint_focus(ui: &Ui, theme: &Theme, rect: Rect) {
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(size::RADIUS_CONTROL),
        Stroke::new(size::FOCUS_STROKE, theme.accent),
        StrokeKind::Outside,
    );
}

/// Gives a popup the shared menu width and stacks its rows without gaps.
pub fn configure_menu(ui: &mut Ui) {
    ui.set_width(size::MENU_W);
    ui.spacing_mut().item_spacing.y = 0.0;
}

pub fn menu_separator(ui: &mut Ui) {
    let pad = f32::from(size::MENU_PAD);
    ui.add(Separator::default().spacing(2.0 * pad + 1.0).shrink(pad));
}

struct Row<'a> {
    icon_column: bool,
    icon: Option<Icon>,
    label: &'a str,
    shortcut: &'a str,
    enabled: bool,
}

pub fn menu_row(
    ui: &mut Ui,
    theme: &Theme,
    icon: Option<Icon>,
    label: &str,
    shortcut: &str,
    enabled: bool,
) -> bool {
    let row = Row {
        icon_column: true,
        icon,
        label,
        shortcut,
        enabled,
    };
    paint_row(ui, theme, &row).clicked() && enabled
}

fn paint_row(ui: &mut Ui, theme: &Theme, row: &Row<'_>) -> Response {
    let enabled = row.enabled && ui.is_enabled();
    let ink = if enabled { theme.text } else { theme.text_off };
    let shortcut_ink = if enabled {
        theme.text_2
    } else {
        theme.text_off
    };
    let font = TextStyle::Button.resolve(ui.style());
    let shortcut = (!row.shortcut.is_empty()).then(|| {
        let small = TextStyle::Small.resolve(ui.style());
        ui.painter()
            .layout_no_wrap(row.shortcut.to_owned(), small, shortcut_ink)
    });
    let shortcut_w = shortcut
        .as_ref()
        .map_or(0.0, |galley| galley.size().x + size::CONTROL_PAD);
    let icon_w = if row.icon_column {
        size::MENU_ICON + size::CONTROL_PAD
    } else {
        0.0
    };

    // A popup measures itself on its first frame, so the row must report its own width then.
    let width = if ui.is_sizing_pass() {
        let label = ui
            .painter()
            .layout_no_wrap(row.label.to_owned(), font.clone(), ink);
        let natural = 2.0 * size::CONTROL_PAD + icon_w + label.size().x + shortcut_w;
        natural.min(ui.available_width())
    } else {
        ui.available_width()
    };
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(vec2(width, size::MENU_ROW_H), sense);
    response.widget_info(|| WidgetInfo::labeled(Role::Button, enabled, row.label));
    if !ui.is_rect_visible(rect) {
        return response;
    }

    let fill = if !enabled {
        None
    } else if response.is_pointer_button_down_on() {
        Some(theme.press)
    } else if response.hovered() || response.has_focus() {
        Some(theme.hover)
    } else {
        None
    };
    if let Some(fill) = fill {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(size::RADIUS_CONTROL), fill);
    }
    if response.has_focus() {
        paint_focus(ui, theme, rect.shrink(size::FOCUS_STROKE));
    }

    let mut x = rect.min.x + size::CONTROL_PAD;
    if let Some(icon) = row.icon {
        let center = pos2(x + size::MENU_ICON / 2.0, rect.center().y);
        let icon_rect = Rect::from_center_size(center, Vec2::splat(size::MENU_ICON));
        icon.image(size::MENU_ICON, ink).paint_at(ui, icon_rect);
    }
    x += icon_w;

    let mut job = LayoutJob::simple_singleline(row.label.to_owned(), font, ink);
    let room = rect.max.x - size::CONTROL_PAD - shortcut_w - x;
    job.wrap = TextWrapping::truncate_at_width(room.max(0.0));
    let label = ui.painter().layout_job(job);
    let pos = pos2(x, rect.center().y - label.size().y / 2.0);
    ui.painter().galley(pos, label, ink);

    if let Some(galley) = shortcut {
        let pos = pos2(
            rect.max.x - size::CONTROL_PAD - galley.size().x,
            rect.center().y - galley.size().y / 2.0,
        );
        ui.painter().galley(pos, galley, shortcut_ink);
    }
    response
}
