use egui::{Context, Event, InputState, Key, PointerButton};

use super::AnvilZipApp;

#[derive(Clone, Copy)]
enum ShiftRule {
    Any,
    Required,
    Forbidden,
}

impl ShiftRule {
    const fn matches(self, shift: bool) -> bool {
        match self {
            Self::Any => true,
            Self::Required => shift,
            Self::Forbidden => !shift,
        }
    }
}

#[derive(Clone, Copy)]
struct KeyBinding<T> {
    key: Key,
    alt: bool,
    cmd: bool,
    shift: ShiftRule,
    allow_repeat: bool,
    action: T,
}

impl<T> KeyBinding<T> {
    const fn plain(key: Key, action: T) -> Self {
        Self {
            key,
            alt: false,
            cmd: false,
            shift: ShiftRule::Any,
            allow_repeat: false,
            action,
        }
    }

    const fn repeat(key: Key, action: T) -> Self {
        Self {
            key,
            alt: false,
            cmd: false,
            shift: ShiftRule::Any,
            allow_repeat: true,
            action,
        }
    }

    const fn alt(key: Key, action: T) -> Self {
        Self {
            key,
            alt: true,
            cmd: false,
            shift: ShiftRule::Any,
            allow_repeat: false,
            action,
        }
    }

    const fn cmd(key: Key, shift: ShiftRule, action: T) -> Self {
        Self {
            key,
            alt: false,
            cmd: true,
            shift,
            allow_repeat: false,
            action,
        }
    }

    const fn shifted(key: Key, shift: ShiftRule, action: T) -> Self {
        Self {
            key,
            alt: false,
            cmd: false,
            shift,
            allow_repeat: false,
            action,
        }
    }
}

fn match_key_bindings<T: Copy>(input: &InputState, bindings: &[KeyBinding<T>]) -> Option<T> {
    bindings.iter().find_map(|binding| {
        let matched = input.events.iter().any(|ev| {
            matches!(
                ev,
                Event::Key {
                    key,
                    physical_key,
                    pressed: true,
                    repeat,
                    modifiers,
                } if physical_key.unwrap_or(*key) == binding.key
                    && (binding.allow_repeat || !*repeat)
                    && modifiers.alt == binding.alt
                    && (modifiers.command || modifiers.ctrl) == binding.cmd
                    && binding.shift.matches(modifiers.shift)
            )
        });
        matched.then_some(binding.action)
    })
}

impl AnvilZipApp {
    pub(super) fn handle_click_row(&mut self, key: String, ctrl: bool, shift: bool) {
        self.cursor = Some(key.clone());
        if shift {
            let anchor_idx = self
                .anchor
                .as_deref()
                .and_then(|a| self.visible_rows.iter().position(|r| r.key == a))
                .unwrap_or(0);
            if let Some(target_idx) = self.visible_rows.iter().position(|r| r.key == key) {
                let (lo, hi) = if anchor_idx <= target_idx {
                    (anchor_idx, target_idx)
                } else {
                    (target_idx, anchor_idx)
                };
                self.selected.clear();
                for row in &self.visible_rows[lo..=hi] {
                    self.selected.insert(row.key.clone());
                }
            }
            return;
        }
        self.anchor = Some(key.clone());
        if ctrl {
            if !self.selected.remove(&key) {
                self.selected.insert(key);
            }
        } else {
            self.selected.clear();
            self.selected.insert(key);
        }
    }

    pub(super) fn handle_shortcuts(&mut self, ctx: &Context) {
        if self.has_modal_open() {
            return;
        }
        let typing = ctx.egui_wants_keyboard_input();

        if let Some(action) = ctx.input(read_global_shortcut) {
            match action {
                GlobalShortcut::Find => self.focus_search = true,
                GlobalShortcut::Open => self.open_archive_picker(ctx),
                GlobalShortcut::Back => self.go_back(ctx),
                GlobalShortcut::Forward => self.go_forward(ctx),
                GlobalShortcut::Up => self.go_up(ctx),
                GlobalShortcut::Add => self.open_add_dialog(ctx),
                GlobalShortcut::Extract => self.open_extract_dialog(ctx),
                GlobalShortcut::ExtractHere => self.start_extract_here(ctx),
                GlobalShortcut::Test => self.start_test_archive(ctx),
                GlobalShortcut::View => self.start_view_selected(ctx),
                GlobalShortcut::Info => self.open_info_dialog(ctx),
            }
            return;
        }
        if typing || self.inline_rename.is_some() {
            return;
        }

        let Some(action) = ctx.input(read_table_shortcut) else {
            return;
        };
        match action {
            TableShortcut::SelectAll => self.select_all_visible(),
            TableShortcut::CopyFiles => self.copy_selected_files(ctx),
            TableShortcut::CopyPaths => self.copy_selected_paths(),
            TableShortcut::PasteFiles => self.paste_clipboard_files(ctx),
            TableShortcut::NewFolder => self.open_new_folder_dialog(),
            TableShortcut::Rename => self.start_inline_rename(),
            TableShortcut::Delete { permanent } => self.request_delete_selected(permanent, ctx),
            TableShortcut::Refresh => self.refresh_current_dir(ctx),
            TableShortcut::Escape => {
                if self.search_query.is_empty() {
                    self.clear_selection();
                } else {
                    self.search_query.clear();
                    self.rebuild_visible_rows();
                }
            }
            TableShortcut::Back => self.go_up(ctx),
            TableShortcut::Enter => {
                if let Some(idx) = self.active_row_index() {
                    self.activate_row(idx, ctx);
                }
            }
            TableShortcut::OpenAsArchive => self.open_selected_as_archive(ctx),
            TableShortcut::Space => self.request_selected_folder_sizes(ctx),
            TableShortcut::MoveSelection { forward } => self.move_selection_step(forward),
        }
    }

    pub(super) fn active_row_index(&self) -> Option<usize> {
        if let Some(cur) = self.cursor.as_deref()
            && let Some(idx) = self.visible_rows.iter().position(|r| r.key == cur)
        {
            return Some(idx);
        }
        if self.selected.len() == 1
            && let Some(key) = self.selected.iter().next()
        {
            return self.visible_rows.iter().position(|r| &r.key == key);
        }
        None
    }

    fn move_selection_step(&mut self, forward: bool) {
        if self.visible_rows.is_empty() {
            return;
        }
        let next_idx = match self.active_row_index() {
            None => 0,
            Some(i) if forward => (i + 1).min(self.visible_rows.len() - 1),
            Some(i) => i.saturating_sub(1),
        };
        let key = self.visible_rows[next_idx].key.clone();
        self.selected.clear();
        self.selected.insert(key.clone());
        self.cursor = Some(key.clone());
        self.anchor = Some(key);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GlobalShortcut {
    Find,
    Open,
    Back,
    Forward,
    Up,
    Add,
    Extract,
    ExtractHere,
    Test,
    View,
    Info,
}

const GLOBAL_KEY_BINDINGS: &[KeyBinding<GlobalShortcut>] = &[
    KeyBinding::plain(Key::F3, GlobalShortcut::Find),
    KeyBinding::cmd(Key::F, ShiftRule::Any, GlobalShortcut::Find),
    KeyBinding::cmd(Key::O, ShiftRule::Any, GlobalShortcut::Open),
    KeyBinding::alt(Key::ArrowLeft, GlobalShortcut::Back),
    KeyBinding::alt(Key::ArrowRight, GlobalShortcut::Forward),
    KeyBinding::alt(Key::ArrowUp, GlobalShortcut::Up),
    KeyBinding::alt(Key::A, GlobalShortcut::Add),
    KeyBinding::alt(Key::E, GlobalShortcut::Extract),
    KeyBinding::alt(Key::W, GlobalShortcut::ExtractHere),
    KeyBinding::alt(Key::T, GlobalShortcut::Test),
    KeyBinding::alt(Key::V, GlobalShortcut::View),
    KeyBinding::alt(Key::I, GlobalShortcut::Info),
];

fn read_global_shortcut(input: &InputState) -> Option<GlobalShortcut> {
    if let Some(action) = match_key_bindings(input, GLOBAL_KEY_BINDINGS) {
        return Some(action);
    }
    if input.pointer.button_pressed(PointerButton::Extra1) {
        return Some(GlobalShortcut::Back);
    }
    if input.pointer.button_pressed(PointerButton::Extra2) {
        return Some(GlobalShortcut::Forward);
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TableShortcut {
    SelectAll,
    CopyFiles,
    CopyPaths,
    PasteFiles,
    NewFolder,
    Rename,
    Delete { permanent: bool },
    Refresh,
    Escape,
    Back,
    Enter,
    OpenAsArchive,
    Space,
    MoveSelection { forward: bool },
}

const TABLE_KEY_BINDINGS: &[KeyBinding<TableShortcut>] = &[
    KeyBinding::cmd(Key::A, ShiftRule::Forbidden, TableShortcut::SelectAll),
    KeyBinding::cmd(Key::C, ShiftRule::Forbidden, TableShortcut::CopyFiles),
    KeyBinding::cmd(Key::C, ShiftRule::Required, TableShortcut::CopyPaths),
    KeyBinding::cmd(Key::V, ShiftRule::Forbidden, TableShortcut::PasteFiles),
    KeyBinding::cmd(Key::N, ShiftRule::Required, TableShortcut::NewFolder),
    KeyBinding::plain(Key::F2, TableShortcut::Rename),
    KeyBinding::shifted(
        Key::Delete,
        ShiftRule::Required,
        TableShortcut::Delete { permanent: true },
    ),
    KeyBinding::shifted(
        Key::Delete,
        ShiftRule::Forbidden,
        TableShortcut::Delete { permanent: false },
    ),
    KeyBinding::plain(Key::F5, TableShortcut::Refresh),
    KeyBinding::plain(Key::Escape, TableShortcut::Escape),
    KeyBinding::plain(Key::Backspace, TableShortcut::Back),
    KeyBinding::plain(Key::Enter, TableShortcut::Enter),
    KeyBinding::cmd(
        Key::PageDown,
        ShiftRule::Forbidden,
        TableShortcut::OpenAsArchive,
    ),
    KeyBinding::plain(Key::Space, TableShortcut::Space),
    KeyBinding::repeat(
        Key::ArrowDown,
        TableShortcut::MoveSelection { forward: true },
    ),
    KeyBinding::repeat(
        Key::ArrowUp,
        TableShortcut::MoveSelection { forward: false },
    ),
];

fn read_table_shortcut(input: &InputState) -> Option<TableShortcut> {
    let shift = input.modifiers.shift;
    let cmd = input.modifiers.command || input.modifiers.ctrl;
    for ev in &input.events {
        match ev {
            Event::Copy if !shift => return Some(TableShortcut::CopyFiles),
            Event::Paste(_) => return Some(TableShortcut::PasteFiles),
            // egui-winit translates Windows Shift+Delete into Event::Cut; exclude Ctrl+X via !cmd.
            Event::Cut if !cmd => return Some(TableShortcut::Delete { permanent: true }),
            _ => {}
        }
    }
    match_key_bindings(input, TABLE_KEY_BINDINGS)
}

#[cfg(test)]
mod tests {
    use egui::{Modifiers, Pos2, RawInput};

    use super::*;

    fn key_event(key: Key, physical_key: Option<Key>, modifiers: Modifiers, repeat: bool) -> Event {
        Event::Key {
            key,
            physical_key,
            pressed: true,
            repeat,
            modifiers,
        }
    }

    fn eval_global(events: Vec<Event>, modifiers: Modifiers) -> Option<GlobalShortcut> {
        let mut state = InputState::default();
        state.events = events;
        state.modifiers = modifiers;
        read_global_shortcut(&state)
    }

    fn eval_global_raw(events: Vec<Event>) -> Option<GlobalShortcut> {
        let ctx = Context::default();
        let raw = RawInput {
            events,
            ..RawInput::default()
        };
        ctx.begin_pass(raw);
        let result = ctx.input(read_global_shortcut);
        let mut output = ctx.end_pass();
        output.textures_delta.clear();
        result
    }

    fn eval_table(events: Vec<Event>, modifiers: Modifiers) -> Option<TableShortcut> {
        let mut state = InputState::default();
        state.events = events;
        state.modifiers = modifiers;
        read_table_shortcut(&state)
    }

    #[test]
    fn global_shortcuts_support_physical_key_f3_and_mouse_extra_buttons() {
        assert_eq!(
            eval_global(
                vec![key_event(Key::F, Some(Key::E), Modifiers::ALT, false)],
                Modifiers::ALT,
            ),
            Some(GlobalShortcut::Extract)
        );
        assert_eq!(
            eval_global(
                vec![key_event(Key::F3, Some(Key::F3), Modifiers::NONE, false)],
                Modifiers::NONE,
            ),
            Some(GlobalShortcut::Find)
        );
        assert_eq!(
            eval_global_raw(vec![Event::PointerButton {
                pos: Pos2::ZERO,
                button: PointerButton::Extra1,
                pressed: true,
                modifiers: Modifiers::NONE,
            }]),
            Some(GlobalShortcut::Back)
        );
        assert_eq!(
            eval_global_raw(vec![Event::PointerButton {
                pos: Pos2::ZERO,
                button: PointerButton::Extra2,
                pressed: true,
                modifiers: Modifiers::NONE,
            }]),
            Some(GlobalShortcut::Forward)
        );
    }

    #[test]
    fn clipboard_delete_copy_variants_and_repeat_rules_match_table_shortcuts() {
        let cmd_shift = Modifiers::COMMAND | Modifiers::SHIFT;

        assert_eq!(
            eval_table(vec![Event::Copy], Modifiers::COMMAND),
            Some(TableShortcut::CopyFiles)
        );
        assert_eq!(
            eval_table(
                vec![key_event(Key::C, Some(Key::C), Modifiers::COMMAND, false)],
                Modifiers::COMMAND,
            ),
            Some(TableShortcut::CopyFiles)
        );
        assert_eq!(
            eval_table(
                vec![
                    Event::Copy,
                    key_event(Key::C, Some(Key::C), cmd_shift, false),
                ],
                cmd_shift,
            ),
            Some(TableShortcut::CopyPaths)
        );
        assert_eq!(
            eval_table(vec![Event::Paste(String::new())], Modifiers::COMMAND),
            Some(TableShortcut::PasteFiles)
        );
        assert_eq!(
            eval_table(vec![Event::Cut], Modifiers::SHIFT),
            Some(TableShortcut::Delete { permanent: true })
        );
        assert_eq!(eval_table(vec![Event::Cut], Modifiers::COMMAND), None);
        assert_eq!(
            eval_table(
                vec![key_event(
                    Key::Delete,
                    Some(Key::Delete),
                    Modifiers::SHIFT,
                    false
                )],
                Modifiers::SHIFT,
            ),
            Some(TableShortcut::Delete { permanent: true })
        );
        assert_eq!(
            eval_table(
                vec![key_event(
                    Key::Delete,
                    Some(Key::Delete),
                    Modifiers::NONE,
                    false
                )],
                Modifiers::NONE,
            ),
            Some(TableShortcut::Delete { permanent: false })
        );
        assert_eq!(
            eval_table(
                vec![key_event(
                    Key::ArrowDown,
                    Some(Key::ArrowDown),
                    Modifiers::NONE,
                    true
                )],
                Modifiers::NONE,
            ),
            Some(TableShortcut::MoveSelection { forward: true })
        );
        assert_eq!(
            eval_table(
                vec![key_event(
                    Key::ArrowUp,
                    Some(Key::ArrowUp),
                    Modifiers::NONE,
                    true
                )],
                Modifiers::NONE,
            ),
            Some(TableShortcut::MoveSelection { forward: false })
        );
        assert_eq!(
            eval_table(
                vec![key_event(
                    Key::Delete,
                    Some(Key::Delete),
                    Modifiers::NONE,
                    true
                )],
                Modifiers::NONE,
            ),
            None
        );
        assert_eq!(
            eval_table(
                vec![key_event(Key::F2, Some(Key::F2), Modifiers::NONE, true)],
                Modifiers::NONE,
            ),
            None
        );
    }

    #[test]
    fn ctrl_page_down_maps_to_open_as_archive() {
        let cmd_shift = Modifiers::COMMAND | Modifiers::SHIFT;
        assert_eq!(
            eval_table(
                vec![key_event(
                    Key::PageDown,
                    Some(Key::PageDown),
                    Modifiers::COMMAND,
                    false
                )],
                Modifiers::COMMAND,
            ),
            Some(TableShortcut::OpenAsArchive)
        );
        assert_eq!(
            eval_table(
                vec![key_event(
                    Key::PageDown,
                    Some(Key::PageDown),
                    cmd_shift,
                    false
                )],
                cmd_shift,
            ),
            None
        );
    }
}
