use std::collections::HashSet;

use egui::{
    Area, CornerRadius, CursorIcon, Frame, Id, Key, Margin, Order, Pos2, Rect, RichText, Stroke,
    StrokeKind, Ui, pos2, vec2,
};

use crate::fs_model::{BrowserRow, RowKind};
use crate::mutate::check_archive_mutable;
use crate::theme::Theme;
use crate::ui::table_marquee::{MarqueeGeometry, TableHit, hit_test_table_body};

const ROW_DRAG_THRESHOLD_PX: f32 = 6.0;
/// Above egui's `max_click_dist`: a release after the drag ends must not count as a click,
/// which would collapse the multi-selection.
const NATIVE_DRAG_THRESHOLD_PX: f32 = 8.0;
const OUTBOUND_EDGE_MARGIN_PX: f32 = 2.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub enum InternalDropTarget {
    UpRow,
    FolderRow(usize),
    ArchiveRow(usize),
}

#[derive(Debug, Default)]
pub struct TableDragState {
    phase: DragPhase,
}

#[derive(Debug, Default)]
enum DragPhase {
    #[default]
    Idle,
    Armed {
        pressed_key: String,
        press_pos: Pos2,
        ctrl_at_press: bool,
    },
    Active {
        dragged_keys: Vec<String>,
        hovered_target: Option<InternalDropTarget>,
    },
}

impl TableDragState {
    pub fn reset(&mut self) {
        self.phase = DragPhase::Idle;
    }

    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(self.phase, DragPhase::Active { .. })
    }
}

type SelectionUpdate = (HashSet<String>, Option<String>);

#[derive(Debug, Default, PartialEq)]
pub struct TableDragOutcome {
    pub suppress_clicks: bool,
    pub select: Option<SelectionUpdate>,
    pub drop_internal: Option<(Vec<String>, InternalDropTarget, bool)>,
    pub start_outbound_drag: Option<Vec<String>>,
    /// In-window drop targets of a native drag, in points.
    pub zones: Vec<(InternalDropTarget, Rect)>,
}

#[derive(Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
struct TableDragInput {
    primary_pressed: bool,
    primary_down: bool,
    primary_released: bool,
    escape_pressed: bool,
    ctrl: bool,
    shift: bool,
    /// The OS drag starts with the gesture instead of at the window edge.
    native: bool,
    pointer_pos: Option<Pos2>,
    viewport_rect: Rect,
    can_interact: bool,
    /// The table's column resize handle is under the pointer or being dragged.
    over_resize_handle: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn update_and_paint_table_drag(
    ui: &Ui,
    theme: &Theme,
    state: &mut TableDragState,
    geom: &MarqueeGeometry,
    rows: &[BrowserRow],
    current_selection: &HashSet<String>,
    in_archive: bool,
    busy: bool,
) -> TableDragOutcome {
    let can_interact =
        !busy && !egui::Popup::is_any_open(ui.ctx()) && ui.ctx().dragged_id().is_none();
    // `egui_extras` sets this cursor while building the table, earlier in the same frame.
    // Read before `ui.input`: both lock the context, and nesting them deadlocks.
    let over_resize_handle = ui
        .ctx()
        .output(|o| o.cursor_icon == CursorIcon::ResizeColumn);
    let input = ui.input(|i| TableDragInput {
        primary_pressed: i.pointer.primary_pressed(),
        primary_down: i.pointer.primary_down(),
        primary_released: i.pointer.primary_released(),
        escape_pressed: i.key_pressed(Key::Escape),
        ctrl: i.modifiers.command || i.modifiers.ctrl,
        shift: i.modifiers.shift,
        native: cfg!(windows),
        pointer_pos: i.pointer.interact_pos().or_else(|| i.pointer.latest_pos()),
        viewport_rect: i.content_rect(),
        can_interact,
        over_resize_handle,
    });
    let (pointer_pos, ctrl) = (input.pointer_pos, input.ctrl);

    let outcome = step_table_drag(state, input, geom, rows, current_selection, in_archive);

    if let DragPhase::Active {
        dragged_keys,
        hovered_target,
    } = &state.phase
    {
        if let Some(target) = *hovered_target {
            paint_drop_target_highlight(ui, theme, geom, target);
        }
        if let Some(pos) = pointer_pos {
            let label =
                drag_badge_label(dragged_keys.len(), *hovered_target, rows, in_archive, ctrl);
            paint_drag_badge(ui, theme, pos, &label);
        }
    }

    outcome
}

fn step_table_drag(
    state: &mut TableDragState,
    input: TableDragInput,
    geom: &MarqueeGeometry,
    rows: &[BrowserRow],
    current_selection: &HashSet<String>,
    in_archive: bool,
) -> TableDragOutcome {
    let mut outcome = TableDragOutcome::default();
    if !input.can_interact || input.escape_pressed {
        state.reset();
        return outcome;
    }

    if matches!(state.phase, DragPhase::Idle) {
        outcome.select = arm_on_press(state, input, geom, rows, current_selection);
        return outcome;
    }

    if let DragPhase::Armed {
        pressed_key,
        press_pos,
        ctrl_at_press,
    } = &state.phase
    {
        if input.primary_released || !input.primary_down {
            state.reset();
            return outcome;
        }
        let Some(pos) = input.pointer_pos else {
            return outcome;
        };
        let threshold = if input.native {
            NATIVE_DRAG_THRESHOLD_PX
        } else {
            ROW_DRAG_THRESHOLD_PX
        };
        if pos.distance(*press_pos) < threshold {
            return outcome;
        }
        let (dragged_keys, next_selection) = resolve_drag_keys(
            pressed_key,
            *ctrl_at_press || input.ctrl,
            rows,
            current_selection,
        );
        if dragged_keys.is_empty() {
            state.reset();
            return outcome;
        }
        outcome.select = next_selection;
        if input.native {
            state.reset();
            outcome.suppress_clicks = true;
            outcome.zones = drop_zones(geom, rows, &dragged_keys, in_archive);
            outcome.start_outbound_drag = Some(dragged_keys);
            return outcome;
        }
        state.phase = DragPhase::Active {
            dragged_keys,
            hovered_target: None,
        };
    }

    if let DragPhase::Active {
        dragged_keys,
        hovered_target,
    } = &mut state.phase
    {
        outcome.suppress_clicks = true;
        let inner_viewport = input.viewport_rect.shrink(OUTBOUND_EDGE_MARGIN_PX);
        if input.primary_down
            && !input.primary_released
            && input
                .pointer_pos
                .is_none_or(|pos| !inner_viewport.contains(pos))
        {
            let keys = std::mem::take(dragged_keys);
            state.reset();
            outcome.start_outbound_drag = Some(keys);
            return outcome;
        }

        let target = input
            .pointer_pos
            .and_then(|pos| resolve_internal_target(pos, geom, rows, dragged_keys, in_archive));
        *hovered_target = target;

        if input.primary_released || !input.primary_down {
            if input.primary_released
                && let Some(drop_target) = target
            {
                let keys = std::mem::take(dragged_keys);
                outcome.drop_internal = Some((keys, drop_target, input.ctrl));
            }
            state.reset();
        }
    }

    outcome
}

/// Returns the selection to apply at once when a native drag is armed on an unselected row.
fn arm_on_press(
    state: &mut TableDragState,
    input: TableDragInput,
    geom: &MarqueeGeometry,
    rows: &[BrowserRow],
    current_selection: &HashSet<String>,
) -> Option<SelectionUpdate> {
    let pos = input.pointer_pos.filter(|_| input.primary_pressed)?;
    if input.over_resize_handle || (pos.x - geom.columns_end_x).abs() <= geom.resize_grab_radius {
        return None;
    }
    let TableHit::DataRow(idx) = hit_test_table_body(pos, geom, rows.len()) else {
        return None;
    };
    let row = rows.get(idx)?;
    state.phase = DragPhase::Armed {
        pressed_key: row.key.clone(),
        press_pos: pos,
        ctrl_at_press: input.ctrl,
    };
    // The UI cannot repaint during a native drag, so the dragged row has to be selected
    // before it starts.
    let select_now =
        input.native && !input.ctrl && !input.shift && !current_selection.contains(&row.key);
    select_now.then(|| (HashSet::from([row.key.clone()]), Some(row.key.clone())))
}

fn resolve_drag_keys(
    pressed_key: &str,
    add_to_selection: bool,
    rows: &[BrowserRow],
    current_selection: &HashSet<String>,
) -> (Vec<String>, Option<SelectionUpdate>) {
    if current_selection.contains(pressed_key) {
        let keys = rows
            .iter()
            .filter(|r| current_selection.contains(&r.key))
            .map(|r| r.key.clone())
            .collect();
        return (keys, None);
    }
    if add_to_selection {
        let mut next = current_selection.clone();
        next.insert(pressed_key.to_owned());
        let keys = rows
            .iter()
            .filter(|r| next.contains(&r.key))
            .map(|r| r.key.clone())
            .collect();
        return (keys, Some((next, Some(pressed_key.to_owned()))));
    }
    let next = HashSet::from([pressed_key.to_owned()]);
    (
        vec![pressed_key.to_owned()],
        Some((next, Some(pressed_key.to_owned()))),
    )
}

fn resolve_internal_target(
    pos: Pos2,
    geom: &MarqueeGeometry,
    rows: &[BrowserRow],
    dragged_keys: &[String],
    in_archive: bool,
) -> Option<InternalDropTarget> {
    if in_archive {
        return None;
    }
    match hit_test_table_body(pos, geom, rows.len()) {
        TableHit::UpRow => geom.has_up_row.then_some(InternalDropTarget::UpRow),
        TableHit::DataRow(idx) => {
            let row = rows.get(idx)?;
            if dragged_keys.iter().any(|k| k == &row.key) {
                return None;
            }
            match row.kind {
                RowKind::Folder => Some(InternalDropTarget::FolderRow(idx)),
                RowKind::Archive(fmt) => row
                    .local_path
                    .as_deref()
                    .is_some_and(|path| check_archive_mutable(path, fmt, false).is_ok())
                    .then_some(InternalDropTarget::ArchiveRow(idx)),
                RowKind::File | RowKind::Link => None,
            }
        }
        TableHit::Empty => None,
    }
}

fn visible_row_rect(geom: &MarqueeGeometry, visual_idx: usize) -> Rect {
    #[allow(clippy::cast_precision_loss)]
    let top_y = geom.body_rect.min.y + visual_idx as f32 * geom.row_stride - geom.scroll_offset_y;
    let right_x = geom.columns_end_x.min(geom.body_rect.max.x);
    Rect::from_min_max(
        pos2(geom.body_rect.min.x, top_y),
        pos2(right_x, top_y + geom.row_outer_height),
    )
    .intersect(geom.body_rect)
}

/// Visible parts of the rows that accept a drop of `dragged_keys`, in points.
fn drop_zones(
    geom: &MarqueeGeometry,
    rows: &[BrowserRow],
    dragged_keys: &[String],
    in_archive: bool,
) -> Vec<(InternalDropTarget, Rect)> {
    if in_archive {
        return Vec::new();
    }
    (0..rows.len() + usize::from(geom.has_up_row))
        .map(|visual_idx| visible_row_rect(geom, visual_idx))
        .skip_while(|rect| !rect.is_positive())
        .take_while(Rect::is_positive)
        .filter_map(|rect| {
            resolve_internal_target(rect.center(), geom, rows, dragged_keys, in_archive)
                .map(|target| (target, rect))
        })
        .collect()
}

fn paint_drop_target_highlight(
    ui: &Ui,
    theme: &Theme,
    geom: &MarqueeGeometry,
    target: InternalDropTarget,
) {
    let visual_idx = match target {
        InternalDropTarget::UpRow => 0,
        InternalDropTarget::FolderRow(idx) | InternalDropTarget::ArchiveRow(idx) => {
            idx + usize::from(geom.has_up_row)
        }
    };
    let visible = visible_row_rect(geom, visual_idx);
    if visible.is_positive() {
        let painter = ui.painter().with_clip_rect(geom.body_rect);
        painter.rect_filled(visible, 3.0, theme.selected);
        painter.rect_stroke(
            visible,
            3.0,
            Stroke::new(1.5, theme.accent),
            StrokeKind::Inside,
        );
    }
}

fn drag_badge_label(
    count: usize,
    hovered_target: Option<InternalDropTarget>,
    rows: &[BrowserRow],
    in_archive: bool,
    ctrl: bool,
) -> String {
    if in_archive {
        return format!("Drag outside window to extract {count} item(s)");
    }
    match hovered_target {
        Some(InternalDropTarget::UpRow) => {
            let verb = if ctrl { "Copy" } else { "Move" };
            format!("{verb} {count} item(s) \u{2192} Parent folder")
        }
        Some(InternalDropTarget::FolderRow(idx)) => {
            let verb = if ctrl { "Copy" } else { "Move" };
            let name = rows.get(idx).map_or("folder", |r| r.name.as_str());
            format!("{verb} {count} item(s) \u{2192} {name}")
        }
        Some(InternalDropTarget::ArchiveRow(idx)) => {
            let name = rows.get(idx).map_or("archive", |r| r.name.as_str());
            format!("Add {count} item(s) \u{2192} {name}")
        }
        None => format!("Drag {count} item(s)"),
    }
}

fn paint_drag_badge(ui: &Ui, theme: &Theme, pos: Pos2, label: &str) {
    Area::new(Id::unique("anvilzip_table_drag_badge"))
        .order(Order::Tooltip)
        .interactable(false)
        .fixed_pos(pos + vec2(14.0, 14.0))
        .show(ui.ctx(), |ui| {
            Frame::NONE
                .fill(theme.flyout)
                .stroke(Stroke::new(1.0, theme.accent))
                .corner_radius(CornerRadius::same(4))
                .inner_margin(Margin::symmetric(8, 4))
                .show(ui, |ui| {
                    ui.label(RichText::new(label).size(12.5).color(theme.text));
                });
        });
}

#[cfg(test)]
#[path = "table_dnd_tests.rs"]
mod tests;
