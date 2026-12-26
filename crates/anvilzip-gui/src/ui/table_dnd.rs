use std::collections::HashSet;

use egui::{
    Area, CornerRadius, Frame, Id, Key, Margin, Order, Pos2, Rect, RichText, Stroke, StrokeKind,
    Ui, pos2, vec2,
};

use crate::fs_model::{BrowserRow, RowKind};
use crate::mutate::check_archive_mutable;
use crate::theme::Theme;
use crate::ui::table_marquee::{MarqueeGeometry, TableHit, hit_test_table_body};

const ROW_DRAG_THRESHOLD_PX: f32 = 6.0;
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

#[derive(Debug, Default, PartialEq, Eq)]
pub struct TableDragOutcome {
    pub suppress_clicks: bool,
    pub select: Option<SelectionUpdate>,
    pub drop_internal: Option<(Vec<String>, InternalDropTarget, bool)>,
    pub start_outbound_drag: Option<Vec<String>>,
}

#[derive(Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
struct TableDragInput {
    primary_pressed: bool,
    primary_down: bool,
    primary_released: bool,
    escape_pressed: bool,
    ctrl: bool,
    pointer_pos: Option<Pos2>,
    viewport_rect: Rect,
    can_interact: bool,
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
    let (primary_pressed, primary_down, primary_released, escape_pressed, ctrl, pointer_pos) = ui
        .input(|i| {
            (
                i.pointer.primary_pressed(),
                i.pointer.primary_down(),
                i.pointer.primary_released(),
                i.key_pressed(Key::Escape),
                i.modifiers.command || i.modifiers.ctrl,
                i.pointer.interact_pos().or_else(|| i.pointer.latest_pos()),
            )
        });
    let viewport_rect = ui.ctx().content_rect();

    let outcome = step_table_drag(
        state,
        TableDragInput {
            primary_pressed,
            primary_down,
            primary_released,
            escape_pressed,
            ctrl,
            pointer_pos,
            viewport_rect,
            can_interact,
        },
        geom,
        rows,
        current_selection,
        in_archive,
    );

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
        if input.primary_pressed
            && let Some(pos) = input.pointer_pos
            && (pos.x - geom.columns_end_x).abs() > geom.resize_grab_radius
            && let TableHit::DataRow(idx) = hit_test_table_body(pos, geom, rows.len())
            && let Some(row) = rows.get(idx)
        {
            state.phase = DragPhase::Armed {
                pressed_key: row.key.clone(),
                press_pos: pos,
                ctrl_at_press: input.ctrl,
            };
        }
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
        if pos.distance(*press_pos) < ROW_DRAG_THRESHOLD_PX {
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
    #[allow(clippy::cast_precision_loss)]
    let top_y = geom.body_rect.min.y + visual_idx as f32 * geom.row_stride - geom.scroll_offset_y;
    let right_x = geom.columns_end_x.min(geom.body_rect.max.x);
    let row_rect = Rect::from_min_max(
        pos2(geom.body_rect.min.x, top_y),
        pos2(right_x, top_y + geom.row_outer_height),
    );
    let visible = row_rect.intersect(geom.body_rect);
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
mod tests {
    use std::path::PathBuf;

    use anvilzip_types::ArchiveFormat;

    use super::*;
    use crate::fs_model::RowFields;

    fn sample_geom(has_up_row: bool) -> MarqueeGeometry {
        MarqueeGeometry {
            body_rect: Rect::from_min_max(pos2(10.0, 40.0), pos2(900.0, 400.0)),
            columns_end_x: 620.0,
            resize_grab_radius: 5.0,
            scroll_offset_y: 0.0,
            row_outer_height: 30.0,
            row_stride: 32.0,
            has_up_row,
        }
    }

    fn make_row(name: &str, kind: RowKind) -> BrowserRow {
        BrowserRow::with_display_fields(RowFields {
            key: format!("k:{name}"),
            name: name.to_owned(),
            location_hint: None,
            kind,
            size: 100,
            size_known: true,
            packed: None,
            method: None,
            modified_unix_secs: None,
            encrypted: false,
            has_custom_icon: false,
            local_path: Some(PathBuf::from(format!("/work/{name}"))),
            archive_entry_path: None,
        })
    }

    fn base_input(pos: Option<Pos2>) -> TableDragInput {
        TableDragInput {
            primary_pressed: false,
            primary_down: true,
            primary_released: false,
            escape_pressed: false,
            ctrl: false,
            pointer_pos: pos,
            viewport_rect: Rect::from_min_max(pos2(0.0, 0.0), pos2(1000.0, 600.0)),
            can_interact: true,
        }
    }

    #[test]
    fn arms_only_on_data_row_and_activates_past_six_pixel_threshold() {
        let geom = sample_geom(true);
        let rows = vec![
            make_row("Docs", RowKind::Folder),
            make_row("a.txt", RowKind::File),
        ];
        let mut state = TableDragState::default();
        let sel = HashSet::new();

        // Clicking UpRow or empty space does not arm.
        let mut inp = base_input(Some(pos2(100.0, 50.0)));
        inp.primary_pressed = true;
        step_table_drag(&mut state, inp, &geom, &rows, &sel, false);
        assert!(matches!(state.phase, DragPhase::Idle));

        let mut empty_inp = base_input(Some(pos2(750.0, 80.0)));
        empty_inp.primary_pressed = true;
        step_table_drag(&mut state, empty_inp, &geom, &rows, &sel, false);
        assert!(matches!(state.phase, DragPhase::Idle));

        // Pressing DataRow(1) (visual row 2 -> y = 40 + 64 = 104..134) arms drag.
        let mut press = base_input(Some(pos2(100.0, 115.0)));
        press.primary_pressed = true;
        let out = step_table_drag(&mut state, press, &geom, &rows, &sel, false);
        assert!(!out.suppress_clicks);
        assert!(!state.is_active());

        // Moving < 6px stays Armed.
        let out = step_table_drag(
            &mut state,
            base_input(Some(pos2(104.0, 115.0))),
            &geom,
            &rows,
            &sel,
            false,
        );
        assert!(!out.suppress_clicks);
        assert!(!state.is_active());

        // Moving >= 6px activates and selects the pressed unselected row.
        let out = step_table_drag(
            &mut state,
            base_input(Some(pos2(108.0, 115.0))),
            &geom,
            &rows,
            &sel,
            false,
        );
        assert!(out.suppress_clicks);
        assert!(state.is_active());
        assert_eq!(
            out.select,
            Some((
                HashSet::from(["k:a.txt".to_owned()]),
                Some("k:a.txt".to_owned())
            ))
        );
    }

    #[test]
    fn preserves_multiselection_excludes_self_drop_and_triggers_outbound_drag() {
        let geom = sample_geom(true);
        let rows = vec![
            make_row("Docs", RowKind::Folder),
            make_row("a.txt", RowKind::File),
            make_row("pack.zip", RowKind::Archive(ArchiveFormat::Zip)),
        ];
        let sel = HashSet::from(["k:Docs".to_owned(), "k:a.txt".to_owned()]);
        let mut state = TableDragState::default();

        // Press on already-selected DataRow(0) ("Docs").
        let mut press = base_input(Some(pos2(100.0, 80.0)));
        press.primary_pressed = true;
        step_table_drag(&mut state, press, &geom, &rows, &sel, false);

        // Drag 10px within DataRow(0) -> preserves full multi-selection (no select override),
        // and self-drop onto "Docs" is excluded (hovered_target == None).
        let out = step_table_drag(
            &mut state,
            base_input(Some(pos2(110.0, 80.0))),
            &geom,
            &rows,
            &sel,
            false,
        );
        assert!(out.select.is_none());
        assert!(matches!(
            state.phase,
            DragPhase::Active {
                hovered_target: None,
                ..
            }
        ));

        // Hover over mutable archive row DataRow(2) (visual row 3 -> y = 136..166).
        step_table_drag(
            &mut state,
            base_input(Some(pos2(110.0, 145.0))),
            &geom,
            &rows,
            &sel,
            false,
        );
        assert!(matches!(
            state.phase,
            DragPhase::Active {
                hovered_target: Some(InternalDropTarget::ArchiveRow(2)),
                ..
            }
        ));

        // Move pointer outside viewport_rect -> immediately triggers StartOutboundDrag and resets.
        let out = step_table_drag(
            &mut state,
            base_input(Some(pos2(-5.0, 145.0))),
            &geom,
            &rows,
            &sel,
            false,
        );
        assert_eq!(
            out.start_outbound_drag,
            Some(vec!["k:Docs".to_owned(), "k:a.txt".to_owned()])
        );
        assert!(!state.is_active());
    }
}
