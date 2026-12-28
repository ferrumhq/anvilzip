use std::path::PathBuf;

use anvilzip_types::ArchiveFormat;
use egui::text::{CCursor, CCursorRange};
use egui::{Context, Key, RichText, TextEdit};

use super::layout::{FooterNote, dialog_title, show_modal};
use crate::fs_model::display_clean_path;
use crate::icons::Icon;
use crate::mutate::ArchiveDeleteTarget;
use crate::theme::Theme;
use crate::ui::controls::{danger_button, primary_button, secondary_button, text_field};

#[derive(Debug, Clone)]
pub enum NewFolderTarget {
    Local {
        parent_dir: PathBuf,
    },
    Archive {
        inner_dir: Vec<String>,
        display_location: String,
    },
}

pub struct NewFolderDialogState {
    pub target: NewFolderTarget,
    pub name: String,
    pub error: Option<String>,
    focus_requested: bool,
}

impl NewFolderDialogState {
    #[must_use]
    pub fn local(parent_dir: PathBuf) -> Self {
        Self {
            target: NewFolderTarget::Local { parent_dir },
            name: "New folder".to_owned(),
            error: None,
            focus_requested: false,
        }
    }

    #[must_use]
    pub fn archive(inner_dir: Vec<String>, display_location: String) -> Self {
        Self {
            target: NewFolderTarget::Archive {
                inner_dir,
                display_location,
            },
            name: "New folder".to_owned(),
            error: None,
            focus_requested: false,
        }
    }

    fn location_label(&self) -> String {
        match &self.target {
            NewFolderTarget::Local { parent_dir } => display_clean_path(parent_dir),
            NewFolderTarget::Archive {
                display_location, ..
            } => display_location.clone(),
        }
    }
}

pub enum NewFolderAction {
    Create {
        target: NewFolderTarget,
        name: String,
    },
    Cancel,
}

pub fn show_new_folder_dialog(
    ctx: &Context,
    theme: &Theme,
    state: &mut NewFolderDialogState,
) -> Option<NewFolderAction> {
    let mut action = None;
    let close = show_modal(ctx, theme, "new_folder_dialog", 400.0, |ui, layout| {
        dialog_title(
            ui,
            |ui| {
                ui.add(Icon::NewFolder.image(20.0, theme.accent));
            },
            "New folder",
            |_| {},
        );
        ui.label(
            RichText::new(state.location_label())
                .size(12.0)
                .color(theme.text_2),
        );
        ui.add_space(10.0);

        let enter = layout.body(ui, |ui| {
            let field = TextEdit::singleline(&mut state.name)
                .desired_width(f32::INFINITY)
                .hint_text("Folder name");
            let mut output = text_field(ui, theme, field);
            if !state.focus_requested {
                output.response.request_focus();
                let len = state.name.chars().count();
                output
                    .state
                    .cursor
                    .set_char_range(Some(CCursorRange::two(CCursor::new(0), CCursor::new(len))));
                output.state.store(ui.ctx(), output.response.id);
                state.focus_requested = true;
            }
            let edit = output.response;
            if edit.changed() {
                state.error = None;
            }
            edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter))
        });

        let can_create = !state.name.trim().is_empty();
        let error = state.error.clone();
        let note = match &error {
            _ if !can_create => FooterNote::Reason("Enter a folder name."),
            Some(err) => FooterNote::Error(err),
            None => FooterNote::None,
        };
        layout.buttons(ui, theme, note, |ui| {
            if secondary_button(ui, theme, "Cancel", None).clicked() {
                action = Some(NewFolderAction::Cancel);
            }
            let create = primary_button(ui, theme, "Create", can_create).clicked();
            if (create || enter) && can_create {
                action = Some(NewFolderAction::Create {
                    target: state.target.clone(),
                    name: state.name.clone(),
                });
            }
        });
    });

    if close && action.is_none() {
        action = Some(NewFolderAction::Cancel);
    }
    action
}

#[derive(Debug, Clone)]
pub enum DeleteTarget {
    Local {
        paths: Vec<PathBuf>,
        permanent: bool,
    },
    Archive {
        archive_path: PathBuf,
        format: ArchiveFormat,
        targets: Vec<ArchiveDeleteTarget>,
    },
}

pub struct DeleteConfirmState {
    pub target: DeleteTarget,
    pub names: Vec<String>,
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
    let is_archive = matches!(state.target, DeleteTarget::Archive { .. });
    let is_permanent = matches!(
        state.target,
        DeleteTarget::Archive { .. }
            | DeleteTarget::Local {
                permanent: true,
                ..
            }
    );

    let close = show_modal(ctx, theme, "delete_confirm_dialog", 420.0, |ui, layout| {
        let title = if is_archive {
            "Delete from archive?"
        } else if is_permanent {
            "Permanently delete?"
        } else {
            "Move to Recycle Bin / Trash?"
        };
        dialog_title(
            ui,
            |ui| {
                ui.add(Icon::Warning.image(20.0, theme.danger));
            },
            title,
            |_| {},
        );

        layout.body(ui, |ui| {
            let message = if state.names.len() == 1 {
                format!("Delete \"{}\"?", state.names[0])
            } else {
                format!("Delete {} selected items?", state.names.len())
            };
            ui.label(RichText::new(message).color(theme.text));

            if is_permanent {
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Cannot be undone.")
                        .size(12.0)
                        .color(theme.danger),
                );
            }
        });

        layout.buttons(ui, theme, FooterNote::None, |ui| {
            if secondary_button(ui, theme, "Cancel", None).clicked() {
                action = Some(DeleteConfirmAction::Cancel);
            }
            let confirm_label = if is_archive {
                "Delete from archive"
            } else if is_permanent {
                "Delete permanently"
            } else {
                "Delete"
            };
            if danger_button(ui, theme, confirm_label).clicked()
                || ui.input(|i| i.key_pressed(Key::Enter))
            {
                action = Some(DeleteConfirmAction::Confirm);
            }
        });
    });

    if close && action.is_none() {
        action = Some(DeleteConfirmAction::Cancel);
    }
    action
}
