use egui::{Align, Layout, RichText, Sense, Ui};

use crate::fs_model::{SortKey, SortSpec};
use crate::icons::Icon;
use crate::theme::Theme;
use crate::ui::table::{TableAction, TableView};

pub(super) fn render_table_header(
    header: &mut egui_extras::TableRow<'_, '_>,
    theme: &Theme,
    view: &TableView<'_>,
    action: &mut Option<TableAction>,
) -> f32 {
    let third_label = if view.flags.searching && view.flags.in_archive {
        "Folder"
    } else {
        "Type"
    };
    header.col(|ui| {
        if sort_header(ui, theme, "Name", SortKey::Name, view.sort, false) {
            *action = Some(TableAction::ToggleSort(SortKey::Name));
        }
    });
    header.col(|ui| {
        if sort_header(ui, theme, "Size", SortKey::Size, view.sort, true) {
            *action = Some(TableAction::ToggleSort(SortKey::Size));
        }
    });
    if view.flags.in_archive {
        header.col(|ui| {
            if sort_header(ui, theme, "Packed", SortKey::Packed, view.sort, true) {
                *action = Some(TableAction::ToggleSort(SortKey::Packed));
            }
        });
    }
    header.col(|ui| {
        if sort_header(ui, theme, third_label, SortKey::Type, view.sort, false) {
            *action = Some(TableAction::ToggleSort(SortKey::Type));
        }
    });
    let (_, last_resp) = header.col(|ui| {
        if sort_header(ui, theme, "Modified", SortKey::Modified, view.sort, false) {
            *action = Some(TableAction::ToggleSort(SortKey::Modified));
        }
    });
    last_resp.rect.max.x
}

fn sort_header(
    ui: &mut Ui,
    theme: &Theme,
    label: &str,
    key: SortKey,
    active: SortSpec,
    align_right: bool,
) -> bool {
    let layout = if align_right {
        Layout::right_to_left(Align::Center)
    } else {
        Layout::left_to_right(Align::Center)
    };
    let mut clicked = false;
    ui.with_layout(layout, |ui| {
        let resp = ui.interact(
            ui.max_rect(),
            ui.scope_id().with(("header", label)),
            Sense::click(),
        );
        if resp.hovered() {
            ui.painter().rect_filled(ui.max_rect(), 2.0, theme.hover);
        }
        ui.add_space(if align_right { 12.0 } else { 10.0 });
        let is_active = active.key == key;
        let text_color = if is_active { theme.text } else { theme.text_2 };
        if is_active && align_right {
            let icon = if active.asc {
                Icon::ChevronUp
            } else {
                Icon::ChevronDown
            };
            ui.add(icon.image(12.0, theme.text_2));
        }
        ui.label(RichText::new(label).size(12.0).color(text_color).strong());
        if is_active && !align_right {
            let icon = if active.asc {
                Icon::ChevronUp
            } else {
                Icon::ChevronDown
            };
            ui.add(icon.image(12.0, theme.text_2));
        }
        clicked = resp.clicked();
    });
    clicked
}
