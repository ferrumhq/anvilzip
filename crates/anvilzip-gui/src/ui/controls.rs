//! Controls drawn by hand so that menus and dialogs share one look.

use egui::text::{LayoutJob, TextWrapping};
use egui::text_edit::TextEditOutput;
use egui::{
    Align2, ComboBox, CornerRadius, Margin, Rect, Response, Role, Sense, Separator, Stroke,
    StrokeKind, TextEdit, TextStyle, TextWrapMode, Ui, Vec2, WidgetInfo, pos2, vec2,
};

use crate::icons::Icon;
use crate::theme::{Theme, size};

pub(crate) fn paint_focus(ui: &Ui, theme: &Theme, rect: Rect, kind: StrokeKind) {
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(size::RADIUS_CONTROL),
        Stroke::new(size::STROKE, theme.accent),
        kind,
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
    icon: Option<Icon>,
    label: &'a str,
    shortcut: &'a str,
    enabled: bool,
    selected: Option<bool>,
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
        icon,
        label,
        shortcut,
        enabled,
        selected: None,
    };
    paint_row(ui, theme, &row).clicked() && enabled
}

/// One choice of a [`dropdown`], ticked when it is the current one.
pub fn option_row(ui: &mut Ui, theme: &Theme, label: &str, selected: bool) -> bool {
    let row = Row {
        icon: selected.then_some(Icon::Check),
        label,
        shortcut: "",
        enabled: true,
        selected: Some(selected),
    };
    paint_row(ui, theme, &row).clicked()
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
    let icon_w = size::MENU_ICON + size::CONTROL_PAD;

    // A popup measures itself on its first frame, so the row must report its own width then.
    let width = if ui.is_sizing_pass() {
        let label = ui
            .painter()
            .layout_no_wrap(row.label.to_owned(), font.clone(), ink);
        let natural = 2.0 * size::CONTROL_PAD + icon_w + label.size().x + shortcut_w;
        natural.min(size::ROW_MAX_W)
    } else {
        ui.available_width()
    };
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(vec2(width, size::MENU_ROW_H), sense);
    response.widget_info(|| match row.selected {
        Some(selected) => WidgetInfo::selected(Role::Button, enabled, selected, row.label),
        None => WidgetInfo::labeled(Role::Button, enabled, row.label),
    });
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
        paint_focus(ui, theme, rect, StrokeKind::Inside);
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

/// A [`ComboBox`] with a chevron, so popup, scrolling and accessibility stay egui's own.
pub fn dropdown(
    ui: &mut Ui,
    theme: &Theme,
    id_salt: &str,
    selected: &str,
    width: f32,
    options: impl FnOnce(&mut Ui),
) -> Response {
    let tint = theme.text_2;
    let response = ComboBox::from_id_salt(id_salt)
        .width(width)
        .selected_text(selected)
        .icon(move |ui, rect, _, _| {
            let rect = Rect::from_center_size(rect.center(), Vec2::splat(size::CHEVRON));
            Icon::ChevronDown
                .image(size::CHEVRON, tint)
                .paint_at(ui, rect);
        })
        .show_ui(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            options(ui);
        })
        .response;
    if response.has_focus() {
        paint_focus(ui, theme, response.rect, StrokeKind::Inside);
    }
    response
}

/// One framed strip of exclusive choices that wraps in a narrow column.
/// Returns the choice clicked in this frame.
pub fn segmented<T: Copy + PartialEq>(
    ui: &mut Ui,
    theme: &Theme,
    current: T,
    choices: &[(T, &str)],
) -> Option<T> {
    let inset = size::SEGMENT_GAP + size::STROKE;
    let segment_h = size::CONTROL_H - 2.0 * inset;
    let font = TextStyle::Button.resolve(ui.style());
    let limit = ui.available_width();
    let mut next = vec2(inset, inset);
    let mut width: f32 = 0.0;
    let segments: Vec<_> = choices
        .iter()
        .map(|&(value, label)| {
            let galley = ui
                .painter()
                .layout_no_wrap(label.to_owned(), font.clone(), theme.text);
            let w = galley.size().x + 2.0 * size::SEGMENT_PAD;
            if next.x > inset && next.x + w + inset > limit {
                next = vec2(inset, next.y + segment_h + size::SEGMENT_GAP);
            }
            let rect = Rect::from_min_size(next.to_pos2(), vec2(w, segment_h));
            width = width.max(rect.max.x + inset);
            next.x = rect.max.x + size::SEGMENT_GAP;
            (value, label, galley, rect)
        })
        .collect();

    let total = vec2(width, next.y + segment_h + inset);
    let (outer, frame) = ui.allocate_exact_size(total, Sense::hover());
    let radius = CornerRadius::same(size::RADIUS_CONTROL);
    let border = Stroke::new(size::STROKE, theme.line_strong);
    ui.painter()
        .rect(outer, radius, theme.control, border, StrokeKind::Inside);

    let mut clicked = None;
    for (index, (value, label, galley, rect)) in segments.into_iter().enumerate() {
        let rect = rect.translate(outer.min.to_vec2());
        let response = ui.interact(rect, frame.id.with(index), Sense::click());
        let selected = value == current;
        let enabled = ui.is_enabled();
        response.widget_info(|| WidgetInfo::selected(Role::RadioButton, enabled, selected, label));
        if selected {
            ui.painter()
                .rect(rect, radius, theme.selected, border, StrokeKind::Inside);
        } else if response.is_pointer_button_down_on() {
            ui.painter().rect_filled(rect, radius, theme.press);
        } else if response.hovered() {
            ui.painter().rect_filled(rect, radius, theme.hover);
        }
        if response.has_focus() {
            paint_focus(ui, theme, rect, StrokeKind::Inside);
        }
        let pos = rect.center() - galley.size() / 2.0;
        ui.painter().galley(pos, galley, theme.text);
        if response.clicked() {
            clicked = Some(value);
        }
    }
    clicked
}

/// An on/off switch with its label; Space and Enter flip it when focused.
pub fn toggle(ui: &mut Ui, theme: &Theme, on: &mut bool, label: &str) -> Response {
    let enabled = ui.is_enabled();
    let ink = if enabled { theme.text } else { theme.text_off };
    let [track_w, track_h] = size::SWITCH;
    let text_x = track_w + size::CONTROL_PAD;
    let font = TextStyle::Body.resolve(ui.style());
    let room = (ui.available_width() - text_x).max(0.0);
    // The disabled colors are explicit, so egui's extra fade is switched off.
    let mut painter = ui.painter().clone();
    painter.set_opacity(1.0);
    let galley = painter.layout(label.to_owned(), font, ink, room);
    // Without a label only the track takes room, so it lines up with other controls.
    let width = if label.is_empty() {
        track_w
    } else {
        text_x + galley.size().x
    };
    let desired = vec2(width, galley.size().y.max(size::CONTROL_H));
    let (rect, mut response) = ui.allocate_exact_size(desired, Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    let checked = *on;
    response.widget_info(|| WidgetInfo::selected(Role::CheckBox, enabled, checked, label));

    let min = pos2(rect.min.x, rect.center().y - track_h / 2.0);
    let track = Rect::from_min_size(min, vec2(track_w, track_h));
    let hovered = response.hovered();
    let fill = match (enabled, checked, hovered) {
        (false, true, _) => Some(theme.text_off),
        (_, true, true) => Some(theme.accent_hover),
        (_, true, false) => Some(theme.accent),
        (_, false, true) => Some(theme.hover),
        (_, false, false) => None,
    };
    if let Some(fill) = fill {
        painter.rect_filled(track, track_h / 2.0, fill);
    }
    let border = match (enabled, checked) {
        (_, true) => None,
        (false, false) => Some(theme.text_off),
        (true, false) => Some(theme.text_2),
    };
    if let Some(color) = border {
        let stroke = Stroke::new(size::STROKE, color);
        painter.rect_stroke(track, track_h / 2.0, stroke, StrokeKind::Inside);
    }

    let knob_w = if response.is_pointer_button_down_on() {
        size::SWITCH_KNOB_PRESSED
    } else {
        size::SWITCH_KNOB
    };
    let gap = (track_h - size::SWITCH_KNOB) / 2.0;
    let left = if checked {
        track.max.x - gap - knob_w
    } else {
        track.min.x + gap
    };
    let knob = Rect::from_min_size(
        pos2(left, track.min.y + gap),
        vec2(knob_w, size::SWITCH_KNOB),
    );
    let knob_color = match (enabled, checked) {
        (false, false) => theme.text_off,
        // The window surface stands out against the grey track in both themes.
        (false, true) => theme.flyout,
        (true, true) => theme.on_accent,
        (true, false) => theme.text_2,
    };
    painter.rect_filled(knob, size::SWITCH_KNOB / 2.0, knob_color);

    let pos = pos2(rect.min.x + text_x, rect.center().y - galley.size().y / 2.0);
    painter.galley(pos, galley, ink);
    if response.has_focus() {
        paint_focus(ui, theme, rect, StrokeKind::Outside);
    }
    response
}

/// A box left of its label, which wraps or extends as the caller's `wrap_mode` says.
pub fn checkbox(ui: &mut Ui, theme: &Theme, on: &mut bool, label: &str) -> Response {
    let enabled = ui.is_enabled();
    let ink = if enabled { theme.text } else { theme.text_off };
    let side = size::CHECKBOX;
    let text_x = side + size::BUTTON_GAP;
    let font = TextStyle::Body.resolve(ui.style());
    let room = (ui.available_width() - text_x).max(0.0);
    let mut job = LayoutJob::simple_singleline(label.to_owned(), font, ink);
    job.wrap = match ui.wrap_mode() {
        TextWrapMode::Extend => TextWrapping::no_max_width(),
        TextWrapMode::Wrap => TextWrapping::wrap_at_width(room),
        TextWrapMode::Truncate => TextWrapping::truncate_at_width(room),
    };
    // The disabled colors are explicit, so egui's extra fade is switched off.
    let mut painter = ui.painter().clone();
    painter.set_opacity(1.0);
    let galley = painter.layout_job(job);
    let desired = vec2(
        text_x + galley.size().x,
        galley.size().y.max(size::ROW_COMPACT_H),
    );
    let (rect, mut response) = ui.allocate_exact_size(desired, Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    let checked = *on;
    response.widget_info(|| WidgetInfo::selected(Role::CheckBox, enabled, checked, label));

    let min = pos2(rect.min.x, rect.center().y - side / 2.0);
    let mark = Rect::from_min_size(min, Vec2::splat(side));
    let radius = CornerRadius::same(size::RADIUS_CHECKBOX);
    let down = response.is_pointer_button_down_on();
    let over = response.hovered();
    let (fill, border) = match (enabled, checked) {
        (false, true) => (theme.text_off, None),
        (false, false) => (theme.control, Some(theme.text_off)),
        (true, true) if down => (theme.accent_press, None),
        (true, true) if over => (theme.accent_hover, None),
        (true, true) => (theme.accent, None),
        (true, false) if over => (theme.control, Some(theme.accent)),
        (true, false) => (theme.control, Some(theme.text_2)),
    };
    painter.rect_filled(mark, radius, fill);
    if let Some(color) = border {
        let stroke = Stroke::new(size::STROKE, color);
        painter.rect_stroke(mark, radius, stroke, StrokeKind::Inside);
    }
    if checked {
        // The window surface stands out against the grey box in both themes.
        let tick = if enabled {
            theme.on_accent
        } else {
            theme.flyout
        };
        let points = [(0.22, 0.52), (0.42, 0.72), (0.78, 0.30)]
            .map(|(x, y)| mark.min + vec2(side * x, side * y));
        painter.line(points.to_vec(), Stroke::new(2.0, tick));
    }

    let pos = pos2(rect.min.x + text_x, rect.center().y - galley.size().y / 2.0);
    painter.galley(pos, galley, ink);
    if response.has_focus() {
        paint_focus(ui, theme, rect, StrokeKind::Outside);
    }
    response
}

/// A chevron and a label that show or hide the section below.
pub fn disclosure(ui: &mut Ui, theme: &Theme, open: &mut bool, label: &str) -> Response {
    let font = TextStyle::Button.resolve(ui.style());
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font, theme.text);
    let text_x = size::CHEVRON + size::BUTTON_GAP;
    let desired = vec2(text_x + galley.size().x, size::CONTROL_H);
    let (rect, mut response) = ui.allocate_exact_size(desired, Sense::click());
    if response.clicked() {
        *open = !*open;
        response.mark_changed();
    }
    let expanded = *open;
    let enabled = ui.is_enabled();
    response.widget_info(|| WidgetInfo::selected(Role::Button, enabled, expanded, label));

    let icon = if expanded {
        Icon::ChevronDown
    } else {
        Icon::ChevronRight
    };
    let center = pos2(rect.min.x + size::CHEVRON / 2.0, rect.center().y);
    let icon_rect = Rect::from_center_size(center, Vec2::splat(size::CHEVRON));
    icon.image(size::CHEVRON, theme.text)
        .paint_at(ui, icon_rect);
    let pos = pos2(rect.min.x + text_x, rect.center().y - galley.size().y / 2.0);
    ui.painter().galley(pos, galley, theme.text);
    if response.has_focus() {
        paint_focus(ui, theme, rect, StrokeKind::Outside);
    }
    response
}

/// A password field filling the row, with a square button that reveals the text.
/// Returns the field's response.
pub fn password_row(
    ui: &mut Ui,
    theme: &Theme,
    value: &mut String,
    reveal: &mut bool,
    hint: &str,
) -> Response {
    ui.horizontal(|ui| {
        let width = ui.available_width() - size::CONTROL_H - ui.spacing().item_spacing.x;
        let field = TextEdit::singleline(value)
            .password(!*reveal)
            .desired_width(width)
            .hint_text(hint);
        let response = text_field(ui, theme, field).response.response;
        eye_button(ui, theme, reveal);
        response
    })
    .inner
}

fn eye_button(ui: &mut Ui, theme: &Theme, reveal: &mut bool) {
    let (icon, label) = if *reveal {
        (Icon::EyeOff, "Hide password")
    } else {
        (Icon::Eye, "Show password")
    };
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size::CONTROL_H), Sense::click());
    let enabled = ui.is_enabled();
    response.widget_info(|| WidgetInfo::labeled(Role::Button, enabled, label));

    let widgets = &ui.visuals().widgets;
    let fill = if response.is_pointer_button_down_on() {
        widgets.active.bg_fill
    } else if response.hovered() {
        widgets.hovered.bg_fill
    } else {
        theme.control
    };
    let radius = CornerRadius::same(size::RADIUS_CONTROL);
    let border = Stroke::new(size::STROKE, theme.line_strong);
    ui.painter()
        .rect(rect, radius, fill, border, StrokeKind::Inside);
    let icon_rect = Rect::from_center_size(rect.center(), Vec2::splat(size::MENU_ICON));
    icon.image(size::MENU_ICON, theme.text_2)
        .paint_at(ui, icon_rect);
    if response.has_focus() {
        paint_focus(ui, theme, rect, StrokeKind::Outside);
    }
    if response.on_hover_text(label).clicked() {
        *reveal = !*reveal;
    }
}

/// The one accented button of a dialog; neutral and inert while `enabled` is false.
pub fn primary_button(ui: &mut Ui, theme: &Theme, label: &str, enabled: bool) -> Response {
    button(ui, theme, ButtonKind::Primary, label, None, enabled)
}

/// The quiet button of a dialog, with an optional mark after its label.
pub fn secondary_button(
    ui: &mut Ui,
    theme: &Theme,
    label: &str,
    trailing: Option<Icon>,
) -> Response {
    button(ui, theme, ButtonKind::Secondary, label, trailing, true)
}

/// The quiet button set into a compact settings row.
pub fn compact_button(ui: &mut Ui, theme: &Theme, label: &str) -> Response {
    let height = size::CONTROL_COMPACT_H;
    sized_button(ui, theme, ButtonKind::Secondary, label, None, true, height)
}

/// The filled button that confirms a deletion.
pub fn danger_button(ui: &mut Ui, theme: &Theme, label: &str) -> Response {
    button(ui, theme, ButtonKind::Danger, label, None, true)
}

/// A risky but non-destructive choice, such as opening an executable anyway.
pub fn danger_outline_button(ui: &mut Ui, theme: &Theme, label: &str) -> Response {
    button(ui, theme, ButtonKind::DangerOutline, label, None, true)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ButtonKind {
    Primary,
    Secondary,
    Danger,
    DangerOutline,
}

fn button(
    ui: &mut Ui,
    theme: &Theme,
    kind: ButtonKind,
    label: &str,
    trailing: Option<Icon>,
    enabled: bool,
) -> Response {
    let height = size::CONTROL_H;
    sized_button(ui, theme, kind, label, trailing, enabled, height)
}

fn sized_button(
    ui: &mut Ui,
    theme: &Theme,
    kind: ButtonKind,
    label: &str,
    trailing: Option<Icon>,
    enabled: bool,
    height: f32,
) -> Response {
    let enabled = enabled && ui.is_enabled();
    let ink = match (enabled, kind) {
        (false, _) => theme.text_off,
        (true, ButtonKind::Primary) => theme.on_accent,
        (true, ButtonKind::Secondary) => theme.text,
        // The window surface contrasts with `danger` in both themes, whatever the accent is.
        (true, ButtonKind::Danger) => theme.flyout,
        (true, ButtonKind::DangerOutline) => theme.danger,
    };
    let font = TextStyle::Button.resolve(ui.style());
    let galley = ui.painter().layout_no_wrap(label.to_owned(), font, ink);
    let trailing_w = trailing.map_or(0.0, |_| size::BUTTON_GAP + size::CHEVRON);
    let width = galley.size().x + trailing_w + 2.0 * size::BUTTON_PAD;
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(vec2(width, height), sense);
    response.widget_info(|| WidgetInfo::labeled(Role::Button, enabled, label));

    let down = response.is_pointer_button_down_on();
    let over = response.hovered();
    let widgets = &ui.visuals().widgets;
    let (fill, border) = match (enabled, kind) {
        (false, _) => (theme.control, Some(theme.line)),
        (true, ButtonKind::Primary) if down => (theme.accent_press, None),
        (true, ButtonKind::Primary) if over => (theme.accent_hover, None),
        (true, ButtonKind::Primary) => (theme.accent, None),
        (true, ButtonKind::Secondary) if down => (widgets.active.bg_fill, Some(theme.line_strong)),
        (true, ButtonKind::Secondary) if over => (widgets.hovered.bg_fill, Some(theme.line_strong)),
        (true, ButtonKind::Secondary) => (theme.control, Some(theme.line_strong)),
        (true, ButtonKind::Danger) if down => (theme.danger.gamma_multiply(0.8), None),
        (true, ButtonKind::Danger) if over => (theme.danger.gamma_multiply(0.9), None),
        (true, ButtonKind::Danger) => (theme.danger, None),
        (true, ButtonKind::DangerOutline) if down => (widgets.active.bg_fill, Some(theme.danger)),
        (true, ButtonKind::DangerOutline) if over => (widgets.hovered.bg_fill, Some(theme.danger)),
        (true, ButtonKind::DangerOutline) => (theme.control, Some(theme.danger)),
    };
    let radius = CornerRadius::same(size::RADIUS_CONTROL);
    // The disabled colors are explicit, so egui's extra fade is switched off.
    let mut painter = ui.painter().clone();
    painter.set_opacity(1.0);
    painter.rect_filled(rect, radius, fill);
    if let Some(color) = border {
        let stroke = Stroke::new(size::STROKE, color);
        painter.rect_stroke(rect, radius, stroke, StrokeKind::Inside);
    }

    let text = pos2(
        rect.min.x + size::BUTTON_PAD,
        rect.center().y - galley.size().y / 2.0,
    );
    painter.galley(text, galley, ink);
    if let Some(icon) = trailing {
        let center = pos2(
            rect.max.x - size::BUTTON_PAD - size::CHEVRON / 2.0,
            rect.center().y,
        );
        let icon_rect = Rect::from_center_size(center, Vec2::splat(size::CHEVRON));
        icon.image(size::CHEVRON, ink).paint_at(ui, icon_rect);
    }
    if response.has_focus() {
        paint_focus(ui, theme, rect, StrokeKind::Outside);
    }
    response
}

/// Shows a single-line field at the shared height; the caller keeps the cursor state.
pub fn text_field(ui: &mut Ui, theme: &Theme, edit: TextEdit<'_>) -> TextEditOutput {
    let [x, y] = size::FIELD_MARGIN;
    let output = edit
        .margin(Margin::symmetric(x, y))
        .align(Align2::LEFT_CENTER)
        .min_size(vec2(0.0, size::CONTROL_H))
        .show(ui);
    if output.response.has_focus() {
        paint_focus(ui, theme, output.response.rect, StrokeKind::Inside);
    }
    output
}

#[cfg(test)]
mod tests {
    use egui::{Context, Event, Modifiers, PointerButton, Pos2, RawInput, Rect, vec2};

    use super::*;
    use crate::theme::LIGHT;

    #[test]
    fn dropdown_menu_is_wide_enough_for_its_longest_row() {
        let ctx = Context::default();
        LIGHT.apply_to_ctx(&ctx, false);
        let mut button = Rect::NOTHING;
        let mut row = (0.0_f32, 0.0_f32);
        let mut run = |events: Vec<Event>| {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(600.0, 400.0))),
                events,
                ..RawInput::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                // Narrower than its longest choice, like the theme list in `Settings`.
                button = dropdown(ui, &LIGHT, "theme", "System", 40.0, |ui| {
                    let font = TextStyle::Button.resolve(ui.style());
                    let label = ui
                        .painter()
                        .layout_no_wrap("System".to_owned(), font, LIGHT.text);
                    let needed = 3.0 * size::CONTROL_PAD + size::MENU_ICON + label.size().x;
                    option_row(ui, &LIGHT, "System", true);
                    row = (ui.min_rect().width(), needed);
                })
                .rect;
            });
            output.textures_delta.clear();
            button
        };
        let center = run(Vec::new()).center();
        for pressed in [true, false] {
            run(vec![
                Event::PointerMoved(center),
                Event::PointerButton {
                    pos: center,
                    button: PointerButton::Primary,
                    pressed,
                    modifiers: Modifiers::NONE,
                },
            ]);
        }
        for _ in 0..3 {
            run(Vec::new());
        }
        let (width, needed) = row;
        assert!(needed > 0.0, "the menu never opened");
        assert!(width + 0.5 >= needed, "menu {width} < row {needed}");
    }
}
