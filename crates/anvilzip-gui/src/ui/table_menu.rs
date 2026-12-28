use egui::Ui;

use crate::fs_model::{BrowserRow, RowKind};
use crate::icons::Icon;
use crate::theme::Theme;
use crate::ui::controls::{configure_menu, menu_row, menu_separator};
use crate::ui::table::{TableAction, TableView};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowContextCommand {
    Open,
    OpenAsArchive,
    View,
    CopyFiles,
    CopyPaths,
    PasteFiles,
    AddArchive,
    ExtractDialog,
    ExtractHere,
    ExtractToSubdir,
    TestArchive,
    Rename,
    Delete,
    NewFolder,
    SelectAll,
    Refresh,
    Info,
}

pub(super) fn render_row_context_menu(
    ui: &mut Ui,
    theme: &Theme,
    item: &BrowserRow,
    data_idx: usize,
    view: &TableView<'_>,
    action: &mut Option<TableAction>,
) {
    configure_menu(ui);
    let multi = view.selected.len() > 1 && view.selected.contains(&item.key);
    if view.flags.is_computer {
        if let Some(command) = render_computer_row_context_menu(ui, theme, multi) {
            *action = Some(TableAction::ContextCommand {
                key: item.key.clone(),
                data_idx,
                command,
            });
            ui.close();
        }
        return;
    }

    let mut chosen = None;
    let in_archive = view.flags.in_archive;
    let can_mutate = in_archive && view.flags.can_mutate_archive;
    let can_open = !multi
        && (matches!(item.kind, RowKind::Folder | RowKind::File)
            || (!in_archive && matches!(item.kind, RowKind::Archive(_))));
    let can_view = !multi && matches!(item.kind, RowKind::File);

    if can_open && menu_row(ui, theme, Some(Icon::FolderOpen), "Open", "Enter", true) {
        chosen = Some(RowContextCommand::Open);
    }
    if !in_archive
        && !multi
        && matches!(item.kind, RowKind::File)
        && menu_row(ui, theme, None, "Open as archive", "Ctrl+PgDn", !view.busy)
    {
        chosen = Some(RowContextCommand::OpenAsArchive);
    }
    if can_view && menu_row(ui, theme, Some(Icon::View), "View", "Alt+V", !view.busy) {
        chosen = Some(RowContextCommand::View);
    }
    if can_open || can_view {
        menu_separator(ui);
    }

    if menu_row(ui, theme, Some(Icon::Copy), "Copy", "Ctrl+C", !view.busy) {
        chosen = Some(RowContextCommand::CopyFiles);
    }
    if menu_row(ui, theme, None, "Copy path", "Ctrl+Shift+C", true) {
        chosen = Some(RowContextCommand::CopyPaths);
    }
    if !in_archive && menu_row(ui, theme, Some(Icon::Paste), "Paste", "Ctrl+V", !view.busy) {
        chosen = Some(RowContextCommand::PasteFiles);
    }

    menu_separator(ui);
    if let Some(cmd) = render_archive_context_section(ui, theme, item, view, multi) {
        chosen = Some(cmd);
    }

    if !in_archive || can_mutate {
        menu_separator(ui);
        if !multi
            && (!in_archive || !matches!(item.kind, RowKind::Link))
            && menu_row(ui, theme, Some(Icon::Rename), "Rename", "F2", !view.busy)
        {
            chosen = Some(RowContextCommand::Rename);
        }
        if menu_row(ui, theme, Some(Icon::Delete), "Delete", "Del", !view.busy) {
            chosen = Some(RowContextCommand::Delete);
        }
        if menu_row(
            ui,
            theme,
            Some(Icon::NewFolder),
            "New folder...",
            "Ctrl+Shift+N",
            !view.busy,
        ) {
            chosen = Some(RowContextCommand::NewFolder);
        }
    }

    menu_separator(ui);
    if menu_row(
        ui,
        theme,
        Some(Icon::SelectAll),
        "Select all",
        "Ctrl+A",
        true,
    ) {
        chosen = Some(RowContextCommand::SelectAll);
    }
    if menu_row(ui, theme, Some(Icon::Info), "Properties...", "Alt+I", true) {
        chosen = Some(RowContextCommand::Info);
    }

    if let Some(command) = chosen {
        *action = Some(TableAction::ContextCommand {
            key: item.key.clone(),
            data_idx,
            command,
        });
        ui.close();
    }
}

fn render_archive_context_section(
    ui: &mut Ui,
    theme: &Theme,
    item: &BrowserRow,
    view: &TableView<'_>,
    multi: bool,
) -> Option<RowContextCommand> {
    let in_archive = view.flags.in_archive;
    let can_mutate = in_archive && view.flags.can_mutate_archive;
    let is_archive_item = matches!(item.kind, RowKind::Archive(_));
    let can_archive_ops = in_archive || (!multi && is_archive_item);
    let mut selected_rows = view
        .rows
        .iter()
        .filter(|r| view.selected.contains(&r.key))
        .peekable();
    let all_selected_archives = !in_archive
        && multi
        && selected_rows.peek().is_some()
        && selected_rows.all(|r| matches!(r.kind, RowKind::Archive(_)));

    let mut chosen = None;
    if !in_archive
        && menu_row(
            ui,
            theme,
            Some(Icon::Add),
            "Add to archive...",
            "Alt+A",
            !view.busy,
        )
    {
        chosen = Some(RowContextCommand::AddArchive);
    }
    if can_mutate
        && menu_row(
            ui,
            theme,
            Some(Icon::Add),
            "Add files...",
            "Alt+A",
            !view.busy,
        )
    {
        chosen = Some(RowContextCommand::AddArchive);
    }
    if can_archive_ops || all_selected_archives {
        if menu_row(
            ui,
            theme,
            Some(Icon::Extract),
            "Extract here",
            "Alt+W",
            !view.busy,
        ) {
            chosen = Some(RowContextCommand::ExtractHere);
        }
        if menu_row(ui, theme, None, "Extract to subfolder", "", !view.busy) {
            chosen = Some(RowContextCommand::ExtractToSubdir);
        }
        if can_archive_ops && menu_row(ui, theme, None, "Extract to...", "Alt+E", !view.busy) {
            chosen = Some(RowContextCommand::ExtractDialog);
        }
        if menu_row(
            ui,
            theme,
            Some(Icon::Test),
            "Test archive",
            "Alt+T",
            !view.busy,
        ) {
            chosen = Some(RowContextCommand::TestArchive);
        }
    }
    chosen
}

fn render_computer_row_context_menu(
    ui: &mut Ui,
    theme: &Theme,
    multi: bool,
) -> Option<RowContextCommand> {
    let mut chosen = None;
    if !multi && menu_row(ui, theme, Some(Icon::FolderOpen), "Open", "Enter", true) {
        chosen = Some(RowContextCommand::Open);
    }
    if !multi {
        menu_separator(ui);
    }
    if menu_row(ui, theme, None, "Copy path", "Ctrl+Shift+C", true) {
        chosen = Some(RowContextCommand::CopyPaths);
    }
    menu_separator(ui);
    if menu_row(
        ui,
        theme,
        Some(Icon::SelectAll),
        "Select all",
        "Ctrl+A",
        true,
    ) {
        chosen = Some(RowContextCommand::SelectAll);
    }
    if menu_row(ui, theme, Some(Icon::Info), "Properties...", "Alt+I", true) {
        chosen = Some(RowContextCommand::Info);
    }
    chosen
}

pub(super) fn render_empty_context_menu(
    ui: &mut Ui,
    theme: &Theme,
    view: &TableView<'_>,
    action: &mut Option<TableAction>,
) {
    configure_menu(ui);
    let mut chosen = None;
    if view.flags.is_computer {
        if menu_row(ui, theme, Some(Icon::Refresh), "Refresh", "F5", !view.busy) {
            chosen = Some(RowContextCommand::Refresh);
        }
    } else if view.flags.in_archive {
        if view.flags.can_mutate_archive {
            if menu_row(
                ui,
                theme,
                Some(Icon::Add),
                "Add files...",
                "Alt+A",
                !view.busy,
            ) {
                chosen = Some(RowContextCommand::AddArchive);
            }
            if menu_row(
                ui,
                theme,
                Some(Icon::NewFolder),
                "New folder...",
                "Ctrl+Shift+N",
                !view.busy,
            ) {
                chosen = Some(RowContextCommand::NewFolder);
            }
            menu_separator(ui);
        }
        if menu_row(
            ui,
            theme,
            Some(Icon::Extract),
            "Extract all...",
            "Alt+E",
            !view.busy,
        ) {
            chosen = Some(RowContextCommand::ExtractDialog);
        }
        if menu_row(
            ui,
            theme,
            Some(Icon::Test),
            "Test archive",
            "Alt+T",
            !view.busy,
        ) {
            chosen = Some(RowContextCommand::TestArchive);
        }
    } else {
        if menu_row(ui, theme, Some(Icon::Paste), "Paste", "Ctrl+V", !view.busy) {
            chosen = Some(RowContextCommand::PasteFiles);
        }
        if menu_row(
            ui,
            theme,
            Some(Icon::NewFolder),
            "New folder...",
            "Ctrl+Shift+N",
            !view.busy,
        ) {
            chosen = Some(RowContextCommand::NewFolder);
        }
        if menu_row(ui, theme, Some(Icon::Refresh), "Refresh", "F5", !view.busy) {
            chosen = Some(RowContextCommand::Refresh);
        }
    }
    menu_separator(ui);
    if menu_row(
        ui,
        theme,
        Some(Icon::SelectAll),
        "Select all",
        "Ctrl+A",
        true,
    ) {
        chosen = Some(RowContextCommand::SelectAll);
    }
    if menu_row(ui, theme, Some(Icon::Info), "Properties...", "Alt+I", true) {
        chosen = Some(RowContextCommand::Info);
    }

    if let Some(command) = chosen {
        *action = Some(TableAction::BackgroundCommand(command));
        ui.close();
    }
}
