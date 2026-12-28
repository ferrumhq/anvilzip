use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use egui::text::{CCursor, CCursorRange};
use egui::{
    Align, CornerRadius, Key, Layout, Rect, RichText, ScrollArea, Sense, Stroke, TextEdit, Ui,
    Vec2, pos2,
};
use egui_extras::{Column, TableBuilder};

use crate::file_ops::rename_selection_chars;
use crate::folder_size::FolderSizeHandle;
use crate::fs_model::{BrowserRow, SortKey, SortSpec, format_size};
use crate::icons::Icon;
use crate::system_icons::{IconKey, SystemIconCache};
use crate::theme::{Theme, size};
use crate::ui::table_dnd::{InternalDropTarget, TableDragState, update_and_paint_table_drag};
use crate::ui::table_header::render_table_header;
use crate::ui::table_marquee::{MarqueeGeometry, TableMarqueeState, update_and_paint_marquee};
pub use crate::ui::table_menu::RowContextCommand;
use crate::ui::table_menu::{render_empty_context_menu, render_row_context_menu};
use crate::ui::throttled_spinner;

#[derive(Debug, Clone)]
pub struct InlineRenameState {
    pub key: String,
    pub draft: String,
    pub is_dir: bool,
    pub initialized: bool,
}

impl InlineRenameState {
    #[must_use]
    pub fn new(key: String, current_name: String, is_dir: bool) -> Self {
        Self {
            key,
            draft: current_name,
            is_dir,
            initialized: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct TableFlags {
    pub in_archive: bool,
    pub is_computer: bool,
    pub can_mutate_archive: bool,
    pub searching: bool,
    pub has_up_row: bool,
}

pub struct TableView<'a> {
    pub rows: &'a [BrowserRow],
    pub selected: &'a HashSet<String>,
    pub folder_size_jobs: &'a HashMap<PathBuf, FolderSizeHandle>,
    pub sort: SortSpec,
    pub flags: TableFlags,
    pub row_height: f32,
    pub scroll_multiplier: f32,
    pub loading_message: Option<&'a str>,
    pub busy: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TableAction {
    ClickRow {
        key: String,
        ctrl: bool,
        shift: bool,
    },
    ClickUpRow,
    ClearSelection,
    MarqueeSelect {
        keys: HashSet<String>,
        cursor: Option<String>,
    },
    DragSelect {
        keys: HashSet<String>,
        cursor: Option<String>,
    },
    InternalDrop {
        keys: Vec<String>,
        target: InternalDropTarget,
        copy: bool,
    },
    StartOutboundDrag {
        keys: Vec<String>,
        zones: Vec<(InternalDropTarget, egui::Rect)>,
        /// Selection to apply before the drag blocks the UI.
        select: Option<(HashSet<String>, Option<String>)>,
    },
    ActivateRow(usize),
    ActivateUp,
    ToggleSort(SortKey),
    ContextSelect(String),
    ContextCommand {
        key: String,
        data_idx: usize,
        command: RowContextCommand,
    },
    BackgroundCommand(RowContextCommand),
    CommitRename {
        key: String,
        new_name: String,
    },
    CancelRename,
}

pub fn show_file_table(
    ui: &mut Ui,
    theme: &Theme,
    view: &TableView<'_>,
    marquee: Option<&mut TableMarqueeState>,
    drag: Option<&mut TableDragState>,
    inline_rename: Option<&mut InlineRenameState>,
    icons: &mut SystemIconCache,
) -> Option<TableAction> {
    let mut action = None;
    ui.set_min_size(ui.available_size());

    if let Some(msg) = view.loading_message
        && view.rows.is_empty()
    {
        ui.centered_and_justified(|ui| {
            ui.horizontal(|ui| {
                throttled_spinner(ui);
                ui.label(RichText::new(msg).color(theme.text_2));
            });
        });
        return None;
    }

    let original_scroll = boost_table_scroll(ui, ui.max_rect(), view.scroll_multiplier);
    // Always present so that column widths keep their id when the horizontal bar appears.
    let columns_area = ScrollArea::horizontal()
        .id_salt("file_table_hscroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            show_columns(ui, theme, view, inline_rename, icons, &mut action)
        });
    let viewport = columns_area.inner_rect;
    let scroll_offset_x = columns_area.state.clamped_offset().x;
    let DrawnTable {
        scroll_out,
        columns_end_x,
        row_outer_height,
        row_stride,
        total_rows,
    } = columns_area.inner;

    if let Some(prev) = original_scroll {
        ui.ctx().input_mut(|i| {
            i.smooth_scroll_delta = prev;
        });
    }
    let body_rect = visible_body_rect(ui, &scroll_out, viewport);
    paint_table_chrome(
        ui,
        theme,
        view,
        &scroll_out,
        viewport,
        columns_end_x,
        total_rows,
    );
    handle_right_empty_zone(ui, theme, view, body_rect, columns_end_x, &mut action);

    if marquee.is_some() || drag.is_some() {
        apply_table_pointer_interactions(
            ui,
            theme,
            view,
            marquee,
            drag,
            &MarqueeGeometry {
                body_rect,
                columns_end_x,
                resize_grab_radius: ui.style().interaction.resize_grab_radius_side,
                scroll_offset_x,
                scroll_offset_y: scroll_out.state.clamped_offset().y,
                row_outer_height,
                row_stride,
                has_up_row: view.flags.has_up_row,
            },
            &mut action,
        );
    }

    action
}

struct DrawnTable {
    scroll_out: egui::scroll_area::ScrollAreaOutput<()>,
    columns_end_x: f32,
    row_outer_height: f32,
    row_stride: f32,
    total_rows: usize,
}

fn show_columns(
    ui: &mut Ui,
    theme: &Theme,
    view: &TableView<'_>,
    mut inline_rename: Option<&mut InlineRenameState>,
    icons: &mut SystemIconCache,
    action: &mut Option<TableAction>,
) -> DrawnTable {
    let total_rows = view.rows.len() + usize::from(view.flags.has_up_row);
    let col_count = if view.flags.in_archive { 5 } else { 4 };
    let mut row_outer_height = view.row_height;
    let mut row_stride = view.row_height;
    let mut columns_end_x = ui.max_rect().min.x;

    let scroll_out = build_table(ui, view.flags.in_archive)
        .header(size::HEADER_H, |mut header| {
            columns_end_x = render_table_header(&mut header, theme, view, action);
        })
        .body(|mut body| {
            let table_style = body.ui_mut().visuals().table;
            let cell_margin_y = table_style.cell_margin.sum().y;
            row_outer_height = view.row_height + cell_margin_y;
            row_stride = row_outer_height + table_style.row_stroke.width;

            #[allow(clippy::cast_precision_loss)]
            let rows_height = total_rows as f32 * row_stride;
            let viewport_h = body.max_rect().height();
            let tail_inner_h = (viewport_h - rows_height - cell_margin_y).max(0.0);
            let tail = (tail_inner_h > 0.5).then_some(tail_inner_h);
            let heights = std::iter::repeat_n(view.row_height, total_rows).chain(tail);

            body.heterogeneous_rows(heights, |mut row| {
                let visual_idx = row.index();
                if visual_idx == total_rows {
                    render_empty_tail_row(&mut row, theme, col_count, view, action);
                    return;
                }
                if view.flags.has_up_row && visual_idx == 0 {
                    render_up_row(&mut row, theme, view.flags.in_archive, icons, action);
                    return;
                }
                let data_idx = visual_idx - usize::from(view.flags.has_up_row);
                if let Some(item) = view.rows.get(data_idx) {
                    render_data_row(
                        &mut row,
                        theme,
                        item,
                        data_idx,
                        view,
                        inline_rename.as_deref_mut(),
                        icons,
                        action,
                    );
                }
            });
        });

    DrawnTable {
        scroll_out,
        columns_end_x,
        row_outer_height,
        row_stride,
        total_rows,
    }
}

fn boost_table_scroll(ui: &Ui, rect: egui::Rect, multiplier: f32) -> Option<Vec2> {
    if multiplier <= 1.01 || !ui.rect_contains_pointer(rect) {
        return None;
    }
    ui.ctx().input_mut(|i| {
        let prev = i.smooth_scroll_delta;
        i.smooth_scroll_delta.y *= multiplier;
        Some(prev)
    })
}

/// Body area that is actually on screen: inside the horizontal viewport, left of the scroll bar.
fn visible_body_rect(
    ui: &Ui,
    scroll_out: &egui::scroll_area::ScrollAreaOutput<()>,
    viewport: Rect,
) -> Rect {
    let scrollbar_w = if scroll_out.content_size.y > scroll_out.inner_rect.height() {
        ui.spacing().scroll.allocated_width()
    } else {
        0.0
    };
    let mut rect = scroll_out.inner_rect;
    rect.min.x = rect.min.x.max(viewport.min.x);
    rect.max.x = (rect.max.x.min(viewport.max.x) - scrollbar_w).max(rect.min.x);
    rect
}

fn paint_table_chrome(
    ui: &Ui,
    theme: &Theme,
    view: &TableView<'_>,
    scroll_out: &egui::scroll_area::ScrollAreaOutput<()>,
    viewport: Rect,
    columns_end_x: f32,
    total_rows: usize,
) {
    if columns_end_x < viewport.max.x {
        ui.painter().hline(
            columns_end_x..=viewport.max.x,
            scroll_out.inner_rect.top() - 0.5,
            Stroke::new(1.0, theme.line),
        );
    }

    if total_rows == 0 {
        let msg = if view.flags.searching {
            "No matching items"
        } else if view.flags.is_computer {
            "No drives available"
        } else {
            "This folder is empty"
        };
        ui.painter().text(
            scroll_out.inner_rect.intersect(viewport).center(),
            egui::Align2::CENTER_CENTER,
            msg,
            egui::FontId::proportional(13.0),
            theme.text_2,
        );
    }
}

fn handle_right_empty_zone(
    ui: &mut Ui,
    theme: &Theme,
    view: &TableView<'_>,
    body_rect: Rect,
    columns_end_x: f32,
    action: &mut Option<TableAction>,
) {
    let left = columns_end_x + ui.style().interaction.resize_grab_radius_side;
    if body_rect.max.x - left < 4.0 {
        return;
    }
    let rect = Rect::from_min_max(pos2(left, body_rect.top()), body_rect.right_bottom());
    let resp = ui.interact(
        rect,
        ui.scope_id().with("table_right_empty"),
        Sense::click(),
    );
    if resp.clicked() {
        *action = Some(TableAction::ClearSelection);
    }
    resp.context_menu(|ui| {
        render_empty_context_menu(ui, theme, view, action);
    });
}

fn build_table(ui: &mut Ui, in_archive: bool) -> TableBuilder<'_> {
    let salt = if in_archive {
        "anvilzip_archive_table"
    } else {
        "anvilzip_local_table"
    };
    let mut builder = TableBuilder::new(ui)
        .id_salt(salt)
        .striped(false)
        .resizable(true)
        .auto_shrink(egui::Vec2b::new(false, false))
        .sense(Sense::click())
        .cell_layout(Layout::left_to_right(Align::Center))
        .column(Column::initial(420.0).range(160.0..=800.0).clip(true))
        .column(Column::initial(114.0).range(80.0..=220.0).clip(true));
    if in_archive {
        builder = builder.column(Column::initial(114.0).range(80.0..=220.0).clip(true));
    }
    builder
        .column(Column::initial(190.0).range(96.0..=420.0).clip(true))
        .column(Column::initial(155.0).range(120.0..=260.0).clip(true))
}

#[allow(clippy::too_many_arguments)]
fn apply_table_pointer_interactions(
    ui: &Ui,
    theme: &Theme,
    view: &TableView<'_>,
    marquee: Option<&mut TableMarqueeState>,
    drag: Option<&mut TableDragState>,
    geom: &MarqueeGeometry,
    action: &mut Option<TableAction>,
) {
    let mut drag_active = false;
    if let Some(drag) = drag {
        let drag_out = update_and_paint_table_drag(
            ui,
            theme,
            drag,
            geom,
            view.rows,
            view.selected,
            view.flags.in_archive,
            view.busy,
        );
        drag_active =
            drag.is_active() || drag_out.suppress_clicks || drag_out.start_outbound_drag.is_some();
        if drag_out.suppress_clicks {
            suppress_row_click_action(action);
        }
        if let Some(keys) = drag_out.start_outbound_drag {
            *action = Some(TableAction::StartOutboundDrag {
                keys,
                zones: drag_out.zones,
                select: drag_out.select,
            });
        } else if let Some((keys, target, copy)) = drag_out.drop_internal {
            *action = Some(TableAction::InternalDrop { keys, target, copy });
        } else if let Some((keys, cursor)) = drag_out.select {
            *action = Some(TableAction::DragSelect { keys, cursor });
        }
    }

    if let Some(marquee) = marquee {
        if drag_active {
            marquee.reset();
            return;
        }
        let outcome = update_and_paint_marquee(ui, theme, marquee, geom, view.rows, view.selected);
        if outcome.suppress_clicks {
            suppress_row_click_action(action);
        }
        if let Some((keys, cursor)) = outcome.selection {
            *action = Some(TableAction::MarqueeSelect { keys, cursor });
        } else if outcome.clear_selection && action.is_none() {
            *action = Some(TableAction::ClearSelection);
        }
    }
}

fn suppress_row_click_action(action: &mut Option<TableAction>) {
    if matches!(
        action,
        Some(
            TableAction::ClickRow { .. }
                | TableAction::ClickUpRow
                | TableAction::ClearSelection
                | TableAction::ActivateRow(_)
                | TableAction::ActivateUp
        )
    ) {
        *action = None;
    }
}

fn render_empty_tail_row(
    row: &mut egui_extras::TableRow<'_, '_>,
    theme: &Theme,
    col_count: usize,
    view: &TableView<'_>,
    action: &mut Option<TableAction>,
) {
    row.set_hovered(false);
    row.set_selected(false);
    for _ in 0..col_count {
        row.col(|_| {});
    }
    let resp = row.response();
    if resp.clicked() {
        *action = Some(TableAction::ClearSelection);
    }
    resp.context_menu(|ui| {
        render_empty_context_menu(ui, theme, view, action);
    });
}

fn render_up_row(
    row: &mut egui_extras::TableRow<'_, '_>,
    theme: &Theme,
    in_archive: bool,
    icons: &mut SystemIconCache,
    action: &mut Option<TableAction>,
) {
    row.col(|ui| {
        ui.add_space(8.0);
        icons.paint_icon(ui, &IconKey::Folder, size::ROW_ICON);
        ui.add_space(4.0);
        ui.label(RichText::new("..").color(theme.text_2));
    });
    row.col(|_| {});
    if in_archive {
        row.col(|_| {});
    }
    row.col(|ui| {
        ui.add_space(12.0);
        ui.label(RichText::new("Parent folder").color(theme.text_2));
    });
    row.col(|_| {});

    let resp = row.response();
    if resp.double_clicked() {
        *action = Some(TableAction::ActivateUp);
    } else if resp.clicked() {
        *action = Some(TableAction::ClickUpRow);
    }
}

#[allow(clippy::too_many_arguments)]
fn render_data_row(
    row: &mut egui_extras::TableRow<'_, '_>,
    theme: &Theme,
    item: &BrowserRow,
    data_idx: usize,
    view: &TableView<'_>,
    inline_rename: Option<&mut InlineRenameState>,
    icons: &mut SystemIconCache,
    action: &mut Option<TableAction>,
) {
    let is_selected = view.selected.contains(&item.key);
    let is_renaming = inline_rename
        .as_ref()
        .is_some_and(|rename| rename.key == item.key);
    row.set_selected(is_selected);

    row.col(|ui| {
        if is_selected {
            let mark = egui::Rect::from_center_size(
                pos2(ui.max_rect().min.x + 2.5, ui.max_rect().center().y),
                Vec2::from(size::SELECTION_MARK),
            );
            ui.painter()
                .rect_filled(mark, CornerRadius::same(1), theme.accent);
        }
        ui.add_space(8.0);
        icons.paint_icon(ui, &item.icon_key, size::ROW_ICON);
        ui.add_space(4.0);
        if let Some(rename) = inline_rename.filter(|r| r.key == item.key) {
            render_inline_rename(ui, rename, action);
        } else {
            ui.add(egui::Label::new(RichText::new(&item.name).color(theme.text)).truncate());
            if item.encrypted {
                ui.add_space(4.0);
                ui.add(Icon::Lock.image(13.0, theme.text_2));
            }
        }
    });

    row.col(|ui| {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add_space(12.0);
            if !item.size_known
                && !view.folder_size_jobs.is_empty()
                && let Some(path) = item.local_path.as_deref()
                && let Some(job) = view.folder_size_jobs.get(path)
            {
                let live_bytes = job.snapshot().bytes;
                if live_bytes > 0 {
                    ui.label(
                        RichText::new(format!("~{}", format_size(live_bytes)))
                            .color(theme.text_off),
                    );
                } else {
                    ui.label(RichText::new("...").color(theme.text_off));
                }
            } else if item.size_known {
                ui.label(RichText::new(&item.size_text).color(theme.text_2));
            }
        });
    });

    if view.flags.in_archive {
        row.col(|ui| {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add_space(12.0);
                if item.packed.is_some() {
                    ui.label(RichText::new(&item.packed_text).color(theme.text_2));
                }
            });
        });
    }

    row.col(|ui| {
        ui.add_space(12.0);
        let text: &str = if view.flags.searching && view.flags.in_archive {
            item.location_hint.as_deref().unwrap_or("/")
        } else {
            &item.type_text
        };
        ui.add(egui::Label::new(RichText::new(text).color(theme.text_2)).truncate());
        ui.add_space(8.0);
    });

    row.col(|ui| {
        ui.add_space(10.0);
        ui.add(egui::Label::new(RichText::new(&item.modified_text).color(theme.text_2)).truncate());
        ui.add_space(8.0);
    });

    let resp = row.response();
    if !is_renaming {
        if resp.double_clicked() {
            *action = Some(TableAction::ActivateRow(data_idx));
        } else if resp.clicked() {
            let (ctrl, shift) = resp
                .ctx
                .input(|i| (i.modifiers.command || i.modifiers.ctrl, i.modifiers.shift));
            *action = Some(TableAction::ClickRow {
                key: item.key.clone(),
                ctrl,
                shift,
            });
        } else if resp.secondary_clicked() && !is_selected {
            *action = Some(TableAction::ContextSelect(item.key.clone()));
        }

        resp.context_menu(|ui| {
            render_row_context_menu(ui, theme, item, data_idx, view, action);
        });
    }
}

fn render_inline_rename(
    ui: &mut Ui,
    rename: &mut InlineRenameState,
    action: &mut Option<TableAction>,
) {
    let edit_id = egui::Id::unique("anvilzip_inline_rename");
    let width = (ui.available_width() - 8.0).max(80.0);
    ui.spacing_mut().interact_size.y = size::CONTROL_H_INLINE;
    let output = TextEdit::singleline(&mut rename.draft)
        .id(edit_id)
        .desired_width(width)
        .show(ui);
    if !rename.initialized {
        output.response.request_focus();
        let end = rename_selection_chars(&rename.draft, rename.is_dir);
        let mut state = output.state;
        state
            .cursor
            .set_char_range(Some(CCursorRange::two(CCursor::new(0), CCursor::new(end))));
        state.store(ui.ctx(), edit_id);
        rename.initialized = true;
        return;
    }
    let (enter, esc) = ui
        .ctx()
        .input(|i| (i.key_pressed(Key::Enter), i.key_pressed(Key::Escape)));
    if esc {
        *action = Some(TableAction::CancelRename);
    } else if enter || output.response.lost_focus() {
        *action = Some(TableAction::CommitRename {
            key: rename.key.clone(),
            new_name: rename.draft.clone(),
        });
    }
}
