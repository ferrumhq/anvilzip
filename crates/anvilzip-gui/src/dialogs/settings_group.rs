//! Titled groups, columns and rows shared by the Settings sections.

use egui::{
    Align, CornerRadius, Frame, Label, Layout, Margin, Rect, Response, RichText, Stroke, TextStyle,
    TextWrapMode, Ui, UiBuilder, pos2, vec2,
};

use crate::theme::{Theme, size};
use crate::ui::controls::checkbox;

const COLUMN_GAP: f32 = 12.0;
const TITLE_INSET: f32 = 10.0;
const TITLE_PAD: f32 = 6.0;
/// Space between two groups under one another.
pub(super) const GROUP_GAP: f32 = 8.0;

/// A frame with its title set into the top line.
pub(super) fn group<R>(
    ui: &mut Ui,
    theme: &Theme,
    title: &str,
    add: impl FnOnce(&mut Ui) -> R,
) -> R {
    let font = TextStyle::Button.resolve(ui.style());
    let galley = ui
        .painter()
        .layout_no_wrap(title.to_owned(), font, theme.text);
    ui.add_space((galley.size().y / 2.0).ceil());

    let margin = Margin {
        left: 16,
        right: 16,
        top: 12,
        bottom: 8,
    };
    let framed = Frame::NONE
        .stroke(Stroke::new(size::STROKE, theme.line))
        .corner_radius(CornerRadius::same(size::RADIUS_COMMAND))
        .inner_margin(margin)
        .show(ui, |ui| {
            ui.with_layout(Layout::top_down(Align::Min), |ui| {
                ui.set_width(ui.available_width());
                // The row height alone sets the pitch.
                ui.spacing_mut().item_spacing.y = 0.0;
                add(ui)
            })
            .inner
        });

    let frame = framed.response.rect;
    let min = pos2(
        frame.min.x + TITLE_INSET,
        frame.min.y - galley.size().y / 2.0,
    );
    let rect = Rect::from_min_size(min, galley.size());
    ui.painter()
        .rect_filled(rect.expand2(vec2(TITLE_PAD, 0.0)), 0.0, theme.flyout);
    let text = RichText::new(title)
        .text_style(TextStyle::Button)
        .color(theme.text);
    ui.new_child(UiBuilder::new().max_rect(rect))
        .add(Label::new(text).extend());
    framed.inner
}

/// Two equal columns with the shared gap.
pub(super) fn two_columns<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui, &mut Ui) -> R) -> R {
    ui.scope(|ui| {
        let spacing = ui.spacing().item_spacing.x;
        ui.spacing_mut().item_spacing.x = COLUMN_GAP;
        ui.columns(2, |columns| {
            let (left, right) = columns.split_at_mut(1);
            left[0].spacing_mut().item_spacing.x = spacing;
            right[0].spacing_mut().item_spacing.x = spacing;
            add(&mut left[0], &mut right[0])
        })
    })
    .inner
}

/// One line with its content centered vertically.
pub(super) fn row<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    let desired = vec2(ui.available_width(), size::ROW_H);
    ui.allocate_ui_with_layout(desired, Layout::left_to_right(Align::Center), |ui| {
        ui.set_min_height(size::ROW_H);
        add(ui)
    })
    .inner
}

/// A checkbox on a line of its own; a long label wraps.
pub(super) fn check_row(ui: &mut Ui, theme: &Theme, on: &mut bool, label: &str) -> Response {
    row(ui, |ui| {
        ui.style_mut().wrap_mode = Some(TextWrapMode::Wrap);
        checkbox(ui, theme, on, label)
    })
}
