use egui::{
    Align, Button, Context, CornerRadius, Frame, Id, Key, Layout, Margin, Modal, RichText, Stroke,
    TextEdit, Ui, Vec2,
};
use zeroize::Zeroizing;

use crate::icons::Icon;
use crate::theme::Theme;

pub struct PasswordDialogState {
    pub archive_name: String,
    pub invalid_attempt: bool,
    pub input: Zeroizing<String>,
    pub reveal: bool,
    pub needs_focus: bool,
}

impl PasswordDialogState {
    #[must_use]
    pub fn new(archive_name: String, invalid_attempt: bool) -> Self {
        Self {
            archive_name,
            invalid_attempt,
            input: Zeroizing::new(String::new()),
            reveal: false,
            needs_focus: true,
        }
    }
}

pub enum PasswordAction {
    Submit(Zeroizing<String>),
    Cancel,
}

pub fn show_password_dialog(
    ctx: &Context,
    theme: &Theme,
    state: &mut PasswordDialogState,
) -> Option<PasswordAction> {
    let mut action = None;
    let modal = Modal::new(Id::unique("password_dialog"))
        .backdrop_color(theme.scrim)
        .frame(modal_frame(theme));

    let resp = modal.show(ctx, |ui| {
        ui.set_width(360.0);
        ui.horizontal(|ui| {
            ui.add(Icon::Lock.image(20.0, theme.accent));
            ui.label(RichText::new("Enter password").size(18.0).strong());
        });
        ui.add_space(6.0);
        ui.label(RichText::new(&state.archive_name).color(theme.text_2));
        if state.invalid_attempt {
            ui.add_space(4.0);
            ui.label(RichText::new("Incorrect password. Try again.").color(theme.danger));
        }
        ui.add_space(10.0);

        let mut submitted_enter = false;
        ui.horizontal(|ui| {
            let edit = TextEdit::singleline(&mut *state.input)
                .password(!state.reveal)
                .hint_text("Password")
                .desired_width(310.0);
            let edit_resp = ui.add(edit);
            if state.needs_focus {
                edit_resp.request_focus();
                state.needs_focus = false;
            }
            if edit_resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                submitted_enter = true;
            }

            let eye = if state.reveal {
                Icon::EyeOff
            } else {
                Icon::Eye
            };
            if ui
                .add(Button::image(eye.image(16.0, theme.text_2)).min_size(Vec2::splat(28.0)))
                .on_hover_text(if state.reveal {
                    "Hide password"
                } else {
                    "Show password"
                })
                .clicked()
            {
                state.reveal = !state.reveal;
            }
        });

        ui.add_space(14.0);
        modal_footer_right(ui, |ui| {
            let can_submit = !state.input.is_empty();
            let continue_btn = Button::new(RichText::new("Continue").color(theme.on_accent))
                .fill(if can_submit {
                    theme.accent
                } else {
                    theme.control
                })
                .stroke(Stroke::NONE)
                .corner_radius(CornerRadius::same(4));
            if (ui.add_enabled(can_submit, continue_btn).clicked() || submitted_enter) && can_submit
            {
                let pwd = std::mem::take(&mut state.input);
                action = Some(PasswordAction::Submit(pwd));
            }
            if ui.button("Cancel").clicked() {
                action = Some(PasswordAction::Cancel);
            }
        });
    });

    if resp.should_close() && action.is_none() {
        action = Some(PasswordAction::Cancel);
    }
    action
}

pub(super) fn modal_footer_right(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.with_layout(Layout::right_to_left(Align::Center), add);
    });
}

pub(super) fn modal_frame(theme: &Theme) -> Frame {
    Frame::NONE
        .fill(theme.flyout)
        .stroke(Stroke::new(1.0, theme.line_strong))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(18))
}
