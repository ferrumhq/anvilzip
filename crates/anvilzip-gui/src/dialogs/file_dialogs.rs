use std::path::PathBuf;

use anvilzip_types::ArchiveFormat;
use egui::text::{CCursor, CCursorRange};
use egui::{Button, Context, CornerRadius, Id, Key, Modal, RichText, Stroke, TextEdit};

use super::layout::{DialogLayout, modal_max_height};
use super::misc::{modal_footer_right, modal_frame};
use crate::fs_model::display_clean_path;
use crate::icons::Icon;
use crate::mutate::ArchiveDeleteTarget;
use crate::theme::Theme;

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
    let modal = Modal::new(Id::unique("new_folder_dialog"))
        .backdrop_color(theme.scrim)
        .frame(modal_frame(theme));

    let resp = modal.show(ctx, |ui| {
        ui.set_width(400.0);
        let mut layout = DialogLayout::begin(ui, modal_max_height(ui.ctx()));
        ui.label(RichText::new("New folder").size(18.0).strong());
        ui.add_space(4.0);
        ui.label(
            RichText::new(state.location_label())
                .size(12.0)
                .color(theme.text_2),
        );
        ui.add_space(10.0);

        let enter = layout.body(ui, |ui| {
            let mut output = TextEdit::singleline(&mut state.name)
                .desired_width(380.0)
                .hint_text("Folder name")
                .show(ui);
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
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));

            if let Some(err) = &state.error {
                ui.add_space(6.0);
                ui.label(RichText::new(err).color(theme.danger));
            }
            enter
        });

        layout.footer(ui, |ui| {
            modal_footer_right(ui, |ui| {
                if ui.button("Cancel").clicked() {
                    action = Some(NewFolderAction::Cancel);
                }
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
                        target: state.target.clone(),
                        name: state.name.clone(),
                    });
                }
            });
        });
    });

    if resp.should_close() && action.is_none() {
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
    let modal = Modal::new(Id::unique("delete_confirm_dialog"))
        .backdrop_color(theme.scrim)
        .frame(modal_frame(theme));

    let is_archive = matches!(state.target, DeleteTarget::Archive { .. });
    let is_permanent = matches!(
        state.target,
        DeleteTarget::Archive { .. }
            | DeleteTarget::Local {
                permanent: true,
                ..
            }
    );

    let resp = modal.show(ctx, |ui| {
        ui.set_width(420.0);
        let mut layout = DialogLayout::begin(ui, modal_max_height(ui.ctx()));
        ui.horizontal(|ui| {
            ui.add(Icon::Warning.image(20.0, theme.danger));
            let title = if is_archive {
                "Delete from archive?"
            } else if is_permanent {
                "Permanently delete?"
            } else {
                "Move to Recycle Bin / Trash?"
            };
            ui.label(RichText::new(title).size(18.0).strong());
        });
        ui.add_space(10.0);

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

        layout.footer(ui, |ui| {
            modal_footer_right(ui, |ui| {
                if ui.button("Cancel").clicked() {
                    action = Some(DeleteConfirmAction::Cancel);
                }
                let confirm_label = if is_archive {
                    "Delete from archive"
                } else if is_permanent {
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
            });
        });
    });

    if resp.should_close() && action.is_none() {
        action = Some(DeleteConfirmAction::Cancel);
    }
    action
}
