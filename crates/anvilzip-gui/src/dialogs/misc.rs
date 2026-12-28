use egui::{Context, Key, RichText, Ui};
use zeroize::Zeroizing;

use super::layout::{DialogLayout, FooterNote, dialog_title, show_modal};
use crate::icons::Icon;
use crate::theme::Theme;
use crate::ui::controls::{password_row, primary_button, secondary_button};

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
    let close = show_modal(ctx, theme, "password_dialog", 360.0, |ui, layout| {
        action = show_password_content(ui, theme, state, layout);
    });

    if close && action.is_none() {
        action = Some(PasswordAction::Cancel);
    }
    action
}

pub fn show_password_content(
    ui: &mut Ui,
    theme: &Theme,
    state: &mut PasswordDialogState,
    layout: &mut DialogLayout,
) -> Option<PasswordAction> {
    let mut action = None;
    dialog_title(
        ui,
        |ui| {
            ui.add(Icon::Lock.image(20.0, theme.accent));
        },
        "Enter password",
        |_| {},
    );
    let mut submitted_enter = false;
    layout.body(ui, |ui| {
        ui.add(egui::Label::new(RichText::new(&state.archive_name).color(theme.text_2)).truncate());
        if state.invalid_attempt {
            ui.add_space(4.0);
            ui.label(RichText::new("Incorrect password. Try again.").color(theme.danger));
        }
        ui.add_space(10.0);

        let field = password_row(ui, theme, &mut state.input, &mut state.reveal, "Password");
        if state.needs_focus {
            field.request_focus();
            state.needs_focus = false;
        }
        if field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            submitted_enter = true;
        }
    });

    let can_submit = !state.input.is_empty();
    let note = if can_submit {
        FooterNote::None
    } else {
        FooterNote::Reason("Enter the password.")
    };
    layout.buttons(ui, theme, note, |ui| {
        if secondary_button(ui, theme, "Cancel", None).clicked() {
            action = Some(PasswordAction::Cancel);
        }
        let submit = primary_button(ui, theme, "Continue", can_submit).clicked();
        if (submit || submitted_enter) && can_submit {
            let pwd = std::mem::take(&mut state.input);
            action = Some(PasswordAction::Submit(pwd));
        }
    });
    action
}
