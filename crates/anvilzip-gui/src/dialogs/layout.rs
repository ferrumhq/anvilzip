use egui::{
    Align, Context, CornerRadius, Frame, Id, Label, Layout, Margin, Modal, RichText, ScrollArea,
    Stroke, Ui,
};

use crate::theme::{Theme, size};

/// Space between dialog content and the window or modal edge.
pub const DIALOG_MARGIN: i8 = 20;

const FOOTER_GAP: f32 = 20.0;
const MIN_BODY_HEIGHT: f32 = 48.0;
const FIRST_FRAME_FOOTER_HEIGHT: f32 = 50.0;
const MODAL_CLEARANCE: f32 = 8.0;

/// Content height budget for a modal dialog over the current window.
pub fn modal_max_height(ctx: &Context) -> f32 {
    ctx.content_rect().height() - 2.0 * f32::from(DIALOG_MARGIN) - MODAL_CLEARANCE
}

/// Content width of a modal that wants `wanted` over the current window.
pub fn modal_width(ctx: &Context, wanted: f32) -> f32 {
    wanted.min(ctx.content_rect().width() - 2.0 * f32::from(DIALOG_MARGIN) - MODAL_CLEARANCE)
}

/// The quiet line above the footer buttons.
#[derive(Clone, Copy)]
pub enum FooterNote<'a> {
    None,
    /// Why the primary button is unavailable.
    Reason(&'a str),
    Error(&'a str),
}

/// Shows a modal in the shared frame and reports whether the user asked to close it.
pub fn show_modal(
    ctx: &Context,
    theme: &Theme,
    id: &'static str,
    width: f32,
    add: impl FnOnce(&mut Ui, &mut DialogLayout),
) -> bool {
    Modal::new(Id::unique(id))
        .backdrop_color(theme.scrim)
        .frame(modal_frame(theme))
        .show(ctx, |ui| {
            ui.set_width(width);
            let mut layout = DialogLayout::begin(ui, modal_max_height(ui.ctx()));
            add(ui, &mut layout);
        })
        .should_close()
}

fn modal_frame(theme: &Theme) -> Frame {
    Frame::NONE
        .fill(theme.flyout)
        .stroke(Stroke::new(size::STROKE, theme.line_strong))
        .corner_radius(CornerRadius::same(size::RADIUS_FLYOUT))
        .inner_margin(Margin::same(DIALOG_MARGIN))
}

/// Mark, title and an optional right-hand part, which claims its width first.
pub fn dialog_title(
    ui: &mut Ui,
    mark: impl FnOnce(&mut Ui),
    title: &str,
    trailing: impl FnOnce(&mut Ui),
) {
    ui.horizontal(|ui| {
        ui.set_min_height(size::CONTROL_H);
        mark(ui);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            trailing(ui);
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                ui.add(Label::new(RichText::new(title).size(18.0).strong()).truncate());
            });
        });
    });
    ui.add_space(12.0);
}

/// Lays out footer buttons right to left, so the first one added ends up rightmost.
pub(super) fn modal_footer_right(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.with_layout(Layout::right_to_left(Align::Center), add);
    });
}

/// Header / scrollable body / pinned footer. Whatever is drawn before [`Self::body`] is the header.
pub struct DialogLayout {
    max_height: f32,
    top: f32,
    clipped: f32,
    bottom: f32,
    footer_id: Id,
}

impl DialogLayout {
    pub fn begin(ui: &mut Ui, max_height: f32) -> Self {
        // A modal remembers its previous size; without this the dialog could never grow again.
        ui.set_max_height(max_height);
        Self {
            max_height,
            top: ui.next_widget_position().y,
            clipped: 0.0,
            bottom: 0.0,
            footer_id: ui.scope_id().with("dialog_footer_height"),
        }
    }

    pub fn body<R>(&mut self, ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
        let footer = ui
            .data(|d| d.get_temp::<f32>(self.footer_id))
            .unwrap_or(FIRST_FRAME_FOOTER_HEIGHT);
        let header = ui.next_widget_position().y - self.top;
        let spacing = ui.spacing().item_spacing.y;
        let room = (self.max_height - header - spacing - footer).max(MIN_BODY_HEIGHT);
        let output = ScrollArea::vertical()
            .id_salt("dialog_body")
            .max_height(room)
            .min_scrolled_height(MIN_BODY_HEIGHT)
            .auto_shrink([false, true])
            .show(ui, add);
        self.clipped = (output.content_size.y - output.inner_rect.height()).max(0.0);
        output.inner
    }

    pub fn footer<R>(&mut self, ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
        let start = ui.next_widget_position().y;
        ui.add_space(FOOTER_GAP);
        // A scope reports what the footer really covers, even when it spills past the budget.
        let output = ui.scope(add);
        self.bottom = output.response.rect.bottom();
        ui.data_mut(|d| d.insert_temp(self.footer_id, self.bottom - start));
        output.inner
    }

    /// The footer of a dialog: an optional note, then the buttons.
    pub fn buttons(
        &mut self,
        ui: &mut Ui,
        theme: &Theme,
        note: FooterNote<'_>,
        add: impl FnOnce(&mut Ui),
    ) {
        self.footer(ui, |ui| {
            let line = match note {
                FooterNote::None => None,
                FooterNote::Reason(text) => Some((text, theme.text_2)),
                FooterNote::Error(text) => Some((text, theme.danger)),
            };
            if let Some((text, color)) = line {
                ui.add(Label::new(RichText::new(text).color(color)).wrap());
                ui.add_space(8.0);
            }
            modal_footer_right(ui, add);
        });
    }

    /// Height the dialog needs to show everything without scrolling.
    ///
    /// Taken from the footer itself: a panel's `min_rect` is already stretched to the whole window,
    /// and sizing a window from it would make it grow on every frame.
    pub fn natural_height(&self) -> f32 {
        self.bottom - self.top + self.clipped
    }
}

#[cfg(test)]
mod tests {
    use egui::{CentralPanel, Context, RawInput, Rect, vec2};

    use super::DialogLayout;

    /// Returns the natural height and the bottom edge of the footer button once it has settled.
    fn measure(window_height: f32, rows: usize) -> (f32, f32) {
        let ctx = Context::default();
        let mut measured = (0.0, 0.0);
        // Enough frames for a drifting footer measurement to show up.
        for _ in 0..6 {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(400.0, window_height),
                )),
                ..RawInput::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                CentralPanel::default().show(ui, |ui| {
                    let mut layout = DialogLayout::begin(ui, ui.available_height());
                    ui.heading("Title");
                    layout.body(ui, |ui| {
                        for row in 0..rows {
                            ui.label(format!("row {row}"));
                        }
                    });
                    let bottom = layout.footer(ui, |ui| ui.button("OK").rect.bottom());
                    measured = (layout.natural_height(), bottom);
                });
            });
            output.textures_delta.clear();
        }
        measured
    }

    #[test]
    fn footer_stays_visible_and_height_ignores_the_window() {
        let (small_natural, small_footer) = measure(240.0, 40);
        let (large_natural, large_footer) = measure(2000.0, 40);
        assert!(small_footer <= 240.0, "footer at {small_footer}");
        assert!(
            (small_natural - large_natural).abs() < 2.0,
            "{small_natural} vs {large_natural}"
        );
        assert!(large_footer > 240.0);

        let (short_natural, _) = measure(2000.0, 2);
        assert!(
            short_natural < 200.0,
            "body must shrink, got {short_natural}"
        );
    }
}
