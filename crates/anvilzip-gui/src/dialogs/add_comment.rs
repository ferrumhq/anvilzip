//! The `.zip` comment editor, opened over `Add`.

use anvilzip_types::MAX_COMMENT_BYTES;
use egui::{Context, TextEdit, Ui};

use super::add::AddDialogState;
use super::layout::{DialogLayout, FooterNote, dialog_title, modal_width, show_modal};
use crate::icons::Icon;
use crate::theme::Theme;
use crate::ui::controls::{primary_button, secondary_button};

const EDITOR_WIDTH: f32 = 480.0;
const EDITOR_ROWS: usize = 6;

#[derive(Clone, Copy)]
enum Choice {
    Accept,
    Discard,
}

impl AddDialogState {
    #[must_use]
    pub const fn is_editing_comment(&self) -> bool {
        self.comment_draft.is_some()
    }

    pub(super) fn open_comment_editor(&mut self) {
        self.comment_draft = Some(self.comment.clone());
        self.comment_needs_focus = true;
    }

    fn accept_comment(&mut self) {
        if let Some(draft) = self.comment_draft.take() {
            self.comment = draft;
            self.error = None;
        }
    }

    fn discard_comment(&mut self) {
        self.comment_draft = None;
    }
}

pub(super) fn show_comment_editor(ctx: &Context, theme: &Theme, state: &mut AddDialogState) {
    let Some(draft) = state.comment_draft.as_mut() else {
        return;
    };
    let focus = std::mem::take(&mut state.comment_needs_focus);
    let mut choice = None;
    let width = modal_width(ctx, EDITOR_WIDTH);
    let close = show_modal(ctx, theme, "add_comment_dialog", width, |ui, layout| {
        choice = render_editor(ui, theme, draft, focus, layout);
    });
    match choice {
        Some(Choice::Accept) => state.accept_comment(),
        Some(Choice::Discard) => state.discard_comment(),
        None if close => state.discard_comment(),
        None => {}
    }
}

fn render_editor(
    ui: &mut Ui,
    theme: &Theme,
    draft: &mut String,
    focus: bool,
    layout: &mut DialogLayout,
) -> Option<Choice> {
    dialog_title(
        ui,
        |ui| {
            ui.add(Icon::Add.image(20.0, theme.accent));
        },
        "Archive comment",
        |_| {},
    );
    layout.body(ui, |ui| {
        let edit = ui.add(
            TextEdit::multiline(draft)
                .desired_rows(EDITOR_ROWS)
                .desired_width(f32::INFINITY),
        );
        if focus {
            edit.request_focus();
        }
    });

    let too_long = draft.trim_end().len() > MAX_COMMENT_BYTES;
    let note = if too_long {
        FooterNote::Reason("The comment is longer than 65535 bytes.")
    } else {
        FooterNote::None
    };
    let mut choice = None;
    layout.buttons(ui, theme, note, |ui| {
        if secondary_button(ui, theme, "Cancel", None).clicked() {
            choice = Some(Choice::Discard);
        }
        if primary_button(ui, theme, "OK", !too_long).clicked() {
            choice = Some(Choice::Accept);
        }
    });
    choice
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use egui::{Event, Key, Modifiers, RawInput};

    use super::super::add::{AddDialogAction, show_add_dialog};
    use super::*;
    use crate::settings::GuiSettings;
    use crate::theme::LIGHT;

    fn new_state() -> AddDialogState {
        AddDialogState::new(
            vec![PathBuf::from("/tmp/work/sample.txt")],
            Path::new("/tmp/work"),
            &GuiSettings::default(),
        )
    }

    #[test]
    fn the_draft_replaces_the_comment_only_when_accepted() {
        let mut state = new_state();
        state.comment = "old".to_owned();

        state.open_comment_editor();
        assert!(state.is_editing_comment());
        state.comment_draft = Some("dropped".to_owned());
        state.discard_comment();
        assert!(!state.is_editing_comment());
        assert_eq!(state.comment, "old");

        state.open_comment_editor();
        assert_eq!(state.comment_draft.as_deref(), Some("old"));
        state.comment_draft = Some("new".to_owned());
        state.error = Some("stale".to_owned());
        state.accept_comment();
        assert_eq!(state.comment, "new");
        assert_eq!(state.error, None);
    }

    #[test]
    fn enter_stays_in_the_editor_and_escape_closes_only_it() {
        let ctx = Context::default();
        LIGHT.apply_to_ctx(&ctx, false);
        let mut state = new_state();
        state.needs_initial_focus = false;
        state.comment = "text".to_owned();
        state.open_comment_editor();

        let frame = |state: &mut AddDialogState, key: Option<Key>| -> Option<AddDialogAction> {
            let events = key.map(|key| Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            });
            let input = RawInput {
                events: events.into_iter().collect(),
                ..RawInput::default()
            };
            let mut action = None;
            let mut output = ctx.run_ui(input, |ui| {
                action = show_add_dialog(ui.ctx(), &LIGHT, state);
            });
            output.textures_delta.clear();
            action
        };

        for _ in 0..3 {
            assert!(frame(&mut state, None).is_none());
        }
        assert!(frame(&mut state, Some(Key::Enter)).is_none());
        let draft = state.comment_draft.clone().unwrap_or_default();
        assert_eq!(draft.trim(), "text");
        assert!(draft.contains('\n'), "Enter must break the line: {draft:?}");

        assert!(frame(&mut state, Some(Key::Escape)).is_none());
        assert!(!state.is_editing_comment());
        assert_eq!(state.comment, "text");
    }
}
