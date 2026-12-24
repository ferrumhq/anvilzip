use std::path::PathBuf;

use egui::{Button, Context, CornerRadius, Id, Key, Modal, RichText, Stroke, TextEdit};

use super::misc::{modal_footer_right, modal_frame};
use crate::icons::Icon;
use crate::theme::Theme;

pub struct NewFolderDialogState {
    pub parent_dir: PathBuf,
    pub name: String,
    pub error: Option<String>,
    focus_requested: bool,
}

impl NewFolderDialogState {
    #[must_use]
    pub fn new(parent_dir: PathBuf) -> Self {
        Self {
            parent_dir,
            name: "New folder".to_owned(),
            error: None,
            focus_requested: false,
        }
    }
}

pub enum NewFolderAction {
    Create { parent_dir: PathBuf, name: String },
    Cancel,
}

pub fn show_new_folder_dialog(
    ctx: &Context,
    theme: &Theme,
    state: &mut NewFolderDialogState,
) -> Option<NewFolderAction> {
    let mut action = None;
    let modal = Modal::new(Id::unique("new_folder_dialog"))
        .backdrop_color(theme.scrim)
        .frame(modal_frame(theme));

    let resp = modal.show(ctx, |ui| {
        ui.set_width(400.0);
        ui.label(RichText::new("New folder").size(18.0).strong());
        ui.add_space(4.0);
        ui.label(
            RichText::new(state.parent_dir.display().to_string())
                .size(12.0)
                .color(theme.text_2),
        );
        ui.add_space(10.0);

        let edit = ui.add(
            TextEdit::singleline(&mut state.name)
                .desired_width(380.0)
                .hint_text("Folder name"),
        );
        if !state.focus_requested {
            edit.request_focus();
            state.focus_requested = true;
        }
        if edit.changed() {
            state.error = None;
        }
        let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));

        if let Some(err) = &state.error {
            ui.add_space(6.0);
            ui.label(RichText::new(err).color(theme.danger));
        }

        ui.add_space(14.0);
        modal_footer_right(ui, |ui| {
            let can_create = !state.name.trim().is_empty();
            let create_btn = Button::new(RichText::new("Create").color(theme.on_accent))
                .fill(if can_create {
                    theme.accent
                } else {
                    theme.control
                })
                .stroke(Stroke::NONE)
                .corner_radius(CornerRadius::same(4));
            if (ui.add_enabled(can_create, create_btn).clicked() || enter) && can_create {
                action = Some(NewFolderAction::Create {
                    parent_dir: state.parent_dir.clone(),
                    name: state.name.clone(),
                });
            }
            if ui.button("Cancel").clicked() {
                action = Some(NewFolderAction::Cancel);
            }
        });
    });

    if resp.should_close() && action.is_none() {
        action = Some(NewFolderAction::Cancel);
    }
    action
}

pub struct DeleteConfirmState {
    pub paths: Vec<PathBuf>,
    pub names: Vec<String>,
    pub permanent: bool,
}

pub enum DeleteConfirmAction {
    Confirm,
    Cancel,
}

pub fn show_delete_confirm_dialog(
    ctx: &Context,
    theme: &Theme,
    state: &DeleteConfirmState,
) -> Option<DeleteConfirmAction> {
    let mut action = None;
    let modal = Modal::new(Id::unique("delete_confirm_dialog"))
        .backdrop_color(theme.scrim)
        .frame(modal_frame(theme));

    let resp = modal.show(ctx, |ui| {
        ui.set_width(420.0);
        ui.horizontal(|ui| {
            ui.add(Icon::Warning.image(20.0, theme.danger));
            let title = if state.permanent {
                "Permanently delete?"
            } else {
                "Move to Recycle Bin / Trash?"
            };
            ui.label(RichText::new(title).size(18.0).strong());
        });
        ui.add_space(10.0);

        let message = if state.names.len() == 1 {
            format!("Delete \"{}\"?", state.names[0])
        } else {
            format!("Delete {} selected items?", state.names.len())
        };
        ui.label(RichText::new(message).color(theme.text));

        if state.permanent {
            ui.add_space(4.0);
            ui.label(
                RichText::new("This action cannot be undone.")
                    .size(12.0)
                    .color(theme.danger),
            );
        }

        ui.add_space(14.0);
        modal_footer_right(ui, |ui| {
            let confirm_label = if state.permanent {
                "Delete permanently"
            } else {
                "Delete"
            };
            let del_btn = Button::new(RichText::new(confirm_label).color(theme.on_accent))
                .fill(theme.danger)
                .stroke(Stroke::NONE)
                .corner_radius(CornerRadius::same(4));
            if ui.add(del_btn).clicked() || ui.input(|i| i.key_pressed(Key::Enter)) {
                action = Some(DeleteConfirmAction::Confirm);
            }
            if ui.button("Cancel").clicked() {
                action = Some(DeleteConfirmAction::Cancel);
            }
        });
    });

    if resp.should_close() && action.is_none() {
        action = Some(DeleteConfirmAction::Cancel);
    }
    action
}
