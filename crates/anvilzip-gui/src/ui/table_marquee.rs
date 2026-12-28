use std::collections::HashSet;
use std::ops::Range;

use egui::{Color32, Pos2, Rect, Stroke, StrokeKind, Ui, pos2};

use crate::fs_model::BrowserRow;
use crate::theme::Theme;

const DRAG_THRESHOLD_PX: f32 = 4.5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableHit {
    Empty,
    UpRow,
    DataRow(usize),
}

#[derive(Debug, Default)]
pub struct TableMarqueeState {
    press_content: Option<Pos2>,
    active: bool,
    pressed_in_right_empty: bool,
    base_selection: HashSet<String>,
}

impl TableMarqueeState {
    pub fn reset(&mut self) {
        self.press_content = None;
        self.active = false;
        self.pressed_in_right_empty = false;
        self.base_selection.clear();
    }
}

pub struct MarqueeGeometry {
    pub body_rect: Rect,
    pub columns_end_x: f32,
    pub resize_grab_radius: f32,
    pub scroll_offset_x: f32,
    pub scroll_offset_y: f32,
    pub row_outer_height: f32,
    pub row_stride: f32,
    pub has_up_row: bool,
}

pub struct MarqueeOutcome {
    pub suppress_clicks: bool,
    pub clear_selection: bool,
    pub selection: Option<(HashSet<String>, Option<String>)>,
}

pub fn update_and_paint_marquee(
    ui: &Ui,
    theme: &Theme,
    state: &mut TableMarqueeState,
    geom: &MarqueeGeometry,
    rows: &[BrowserRow],
    current_selection: &HashSet<String>,
) -> MarqueeOutcome {
    let mut outcome = MarqueeOutcome {
        suppress_clicks: false,
        clear_selection: false,
        selection: None,
    };

    if egui::Popup::is_any_open(ui.ctx()) || ui.ctx().dragged_id().is_some() {
        state.reset();
        return outcome;
    }

    let (primary_pressed, primary_down, primary_released, pointer_pos, ctrl) = ui.input(|i| {
        (
            i.pointer.primary_pressed(),
            i.pointer.primary_down(),
            i.pointer.primary_released(),
            i.pointer.interact_pos(),
            i.modifiers.command || i.modifiers.ctrl,
        )
    });

    if primary_pressed
        && let Some(pos) = pointer_pos
        && geom.body_rect.contains(pos)
        && (pos.x - geom.columns_end_x).abs() > geom.resize_grab_radius
        && hit_test_table_body(pos, geom, rows.len()) == TableHit::Empty
    {
        state.press_content = Some(screen_to_content(pos, geom));
        state.active = false;
        state.pressed_in_right_empty = is_in_right_empty_zone(
            pos,
            geom.body_rect,
            geom.columns_end_x,
            geom.resize_grab_radius,
        );
        state.base_selection.clone_from(current_selection);
    }

    let Some(start_content) = state.press_content else {
        return outcome;
    };

    let current_screen = pointer_pos.unwrap_or_else(|| content_to_screen(start_content, geom));
    let current_content = screen_to_content(current_screen, geom);
    let start_screen = content_to_screen(start_content, geom);

    if !state.active && primary_down && start_screen.distance(current_screen) >= DRAG_THRESHOLD_PX {
        state.active = true;
    }

    if state.active {
        outcome.suppress_clicks = true;
        let content_rect = Rect::from_two_pos(start_content, current_content);
        let hit_range = if marquee_intersects_columns(
            content_rect,
            geom.columns_end_x + geom.scroll_offset_x,
        ) {
            intersecting_data_rows(
                content_rect.min.y,
                content_rect.max.y,
                geom.row_outer_height,
                geom.row_stride,
                geom.has_up_row,
                rows.len(),
            )
        } else {
            0..0
        };
        let mut next = if ctrl {
            state.base_selection.clone()
        } else {
            HashSet::with_capacity(hit_range.len())
        };
        let mut last_hit = None;
        for row in &rows[hit_range] {
            next.insert(row.key.clone());
            last_hit = Some(row.key.clone());
        }
        if next != *current_selection {
            outcome.selection = Some((next, last_hit));
        }

        paint_marquee_rect(ui, theme, geom.body_rect, start_screen, current_screen);
    } else if primary_released
        && state.pressed_in_right_empty
        && is_in_right_empty_zone(
            current_screen,
            geom.body_rect,
            geom.columns_end_x,
            geom.resize_grab_radius,
        )
    {
        outcome.clear_selection = true;
    }

    if primary_released || !primary_down {
        state.reset();
    }

    outcome
}

fn paint_marquee_rect(
    ui: &Ui,
    theme: &Theme,
    body_rect: Rect,
    start_screen: Pos2,
    current_screen: Pos2,
) {
    let visible_rect = Rect::from_two_pos(start_screen, current_screen).intersect(body_rect);
    if visible_rect.is_positive() {
        let fill = Color32::from_rgba_unmultiplied(
            theme.accent.r(),
            theme.accent.g(),
            theme.accent.b(),
            38,
        );
        let painter = ui.painter().with_clip_rect(body_rect);
        painter.rect_filled(visible_rect, 2.0, fill);
        painter.rect_stroke(
            visible_rect,
            2.0,
            Stroke::new(1.0, theme.accent),
            StrokeKind::Inside,
        );
    }
}

#[must_use]
pub fn hit_test_table_body(pos: Pos2, geom: &MarqueeGeometry, data_row_count: usize) -> TableHit {
    if !geom.body_rect.contains(pos)
        || geom.row_stride <= 0.0
        || geom.row_outer_height <= 0.0
        || pos.x > geom.columns_end_x
    {
        return TableHit::Empty;
    }

    let content_y = pos.y - geom.body_rect.min.y + geom.scroll_offset_y;
    if content_y < 0.0 {
        return TableHit::Empty;
    }

    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let (visual_idx, offset) = {
        let idx = (content_y / geom.row_stride).floor() as usize;
        (idx, content_y - idx as f32 * geom.row_stride)
    };
    if offset > geom.row_outer_height {
        return TableHit::Empty;
    }

    let up_offset = usize::from(geom.has_up_row);
    let total_visual = data_row_count + up_offset;
    if visual_idx >= total_visual {
        return TableHit::Empty;
    }
    if geom.has_up_row && visual_idx == 0 {
        TableHit::UpRow
    } else {
        TableHit::DataRow(visual_idx - up_offset)
    }
}

#[must_use]
pub fn is_in_right_empty_zone(
    pos: Pos2,
    body_rect: Rect,
    columns_end_x: f32,
    resize_grab_radius: f32,
) -> bool {
    body_rect.contains(pos) && pos.x > columns_end_x + resize_grab_radius.max(0.0)
}

#[must_use]
pub fn marquee_intersects_columns(marquee_rect: Rect, columns_end_x: f32) -> bool {
    marquee_rect.min.x <= columns_end_x
}

/// Content coordinates stay put while the table scrolls in either direction.
fn screen_to_content(pos: Pos2, geom: &MarqueeGeometry) -> Pos2 {
    let clamped_x = pos.x.clamp(geom.body_rect.min.x, geom.body_rect.max.x);
    pos2(
        clamped_x + geom.scroll_offset_x,
        pos.y - geom.body_rect.min.y + geom.scroll_offset_y,
    )
}

fn content_to_screen(pos: Pos2, geom: &MarqueeGeometry) -> Pos2 {
    pos2(
        pos.x - geom.scroll_offset_x,
        pos.y - geom.scroll_offset_y + geom.body_rect.min.y,
    )
}

#[must_use]
pub fn intersecting_data_rows(
    y_min: f32,
    y_max: f32,
    row_outer_height: f32,
    row_stride: f32,
    has_up_row: bool,
    data_row_count: usize,
) -> Range<usize> {
    if data_row_count == 0 || row_stride <= 0.0 || row_outer_height <= 0.0 || y_max < 0.0 {
        return 0..0;
    }
    let up_offset = usize::from(has_up_row);
    let total_visual = data_row_count + up_offset;

    let first_visual = if y_min <= 0.0 {
        0
    } else {
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss
        )]
        let (candidate, row_bottom) = {
            let idx = (y_min / row_stride).floor() as usize;
            (idx, idx as f32 * row_stride + row_outer_height)
        };
        if y_min > row_bottom {
            candidate.saturating_add(1)
        } else {
            candidate
        }
    };

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let last_visual_excl = ((y_max / row_stride).floor() as usize)
        .saturating_add(1)
        .min(total_visual);

    let start_visual = first_visual.max(up_offset).min(total_visual);
    if start_visual >= last_visual_excl {
        return 0..0;
    }
    (start_visual - up_offset)..(last_visual_excl - up_offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intersecting_rows_skips_up_row_and_handles_boundaries() {
        // Without up row: 4 data rows, height 32, stride 32.
        assert_eq!(
            intersecting_data_rows(0.0, 10.0, 32.0, 32.0, false, 4),
            0..1
        );
        assert_eq!(
            intersecting_data_rows(16.0, 70.0, 32.0, 32.0, false, 4),
            0..3
        );
        assert_eq!(
            intersecting_data_rows(200.0, 300.0, 32.0, 32.0, false, 4),
            0..0
        );

        // With up row at visual index 0: data rows are visual indices 1..=4.
        assert_eq!(intersecting_data_rows(0.0, 20.0, 32.0, 32.0, true, 4), 0..0);
        assert_eq!(
            intersecting_data_rows(10.0, 40.0, 32.0, 32.0, true, 4),
            0..1
        );
        assert_eq!(
            intersecting_data_rows(35.0, 140.0, 32.0, 32.0, true, 4),
            0..4
        );
        assert_eq!(
            intersecting_data_rows(64.0, 100.0, 32.0, 32.0, true, 4),
            1..3
        );
    }

    #[test]
    fn intersecting_rows_respects_row_stroke_gap() {
        // Row outer height 30, stride 32 (2px gap between rows).
        // Drag entirely in the gap between row 0 (0..30) and row 1 (32..62) does not hit row 0.
        assert_eq!(
            intersecting_data_rows(30.5, 31.5, 30.0, 32.0, false, 3),
            0..0
        );
        assert_eq!(
            intersecting_data_rows(30.5, 35.0, 30.0, 32.0, false, 3),
            1..2
        );
    }

    #[test]
    fn right_empty_zone_excludes_columns_and_resize_handle() {
        let body = Rect::from_min_max(pos2(10.0, 40.0), pos2(900.0, 500.0));
        let columns_end_x = 620.0;
        let grab = 5.0;

        assert!(!is_in_right_empty_zone(
            pos2(200.0, 100.0),
            body,
            columns_end_x,
            grab
        ));
        assert!(!is_in_right_empty_zone(
            pos2(620.0, 100.0),
            body,
            columns_end_x,
            grab
        ));
        assert!(!is_in_right_empty_zone(
            pos2(624.5, 100.0),
            body,
            columns_end_x,
            grab
        ));
        assert!(is_in_right_empty_zone(
            pos2(626.0, 100.0),
            body,
            columns_end_x,
            grab
        ));
        assert!(is_in_right_empty_zone(
            pos2(850.0, 490.0),
            body,
            columns_end_x,
            grab
        ));
        assert!(!is_in_right_empty_zone(
            pos2(850.0, 20.0),
            body,
            columns_end_x,
            grab
        ));
        assert!(!is_in_right_empty_zone(
            pos2(920.0, 100.0),
            body,
            columns_end_x,
            grab
        ));
    }

    #[test]
    fn marquee_column_intersection_ignores_purely_empty_right_drags() {
        let columns_end_x = 620.0;
        let only_right = Rect::from_min_max(pos2(640.0, 10.0), pos2(800.0, 120.0));
        assert!(!marquee_intersects_columns(only_right, columns_end_x));

        let touches_boundary = Rect::from_min_max(pos2(620.0, 10.0), pos2(750.0, 120.0));
        assert!(marquee_intersects_columns(touches_boundary, columns_end_x));

        let dragged_left_into_columns = Rect::from_min_max(pos2(500.0, 10.0), pos2(750.0, 120.0));
        assert!(marquee_intersects_columns(
            dragged_left_into_columns,
            columns_end_x
        ));
    }

    #[test]
    fn hit_test_table_body_distinguishes_rows_up_row_and_empty_zones() {
        let geom = MarqueeGeometry {
            body_rect: Rect::from_min_max(pos2(10.0, 40.0), pos2(900.0, 400.0)),
            columns_end_x: 620.0,
            resize_grab_radius: 5.0,
            scroll_offset_x: 0.0,
            scroll_offset_y: 0.0,
            row_outer_height: 30.0,
            row_stride: 32.0,
            has_up_row: true,
        };

        // Visual row 0 is the `..` UpRow; data rows 0..3 occupy visual rows 1..=3.
        assert_eq!(
            hit_test_table_body(pos2(120.0, 50.0), &geom, 3),
            TableHit::UpRow
        );
        assert_eq!(
            hit_test_table_body(pos2(120.0, 80.0), &geom, 3),
            TableHit::DataRow(0)
        );
        assert_eq!(
            hit_test_table_body(pos2(620.0, 140.0), &geom, 3),
            TableHit::DataRow(2)
        );

        // Inter-row 2px gap between visual row 0 (y 40..70) and visual row 1 (y 72..102).
        assert_eq!(
            hit_test_table_body(pos2(120.0, 71.0), &geom, 3),
            TableHit::Empty
        );

        // Empty tail below the last row (4 visual rows end at y = 40 + 4 * 32 = 168).
        assert_eq!(
            hit_test_table_body(pos2(120.0, 180.0), &geom, 3),
            TableHit::Empty
        );

        // Resize zone just past `columns_end_x` and right empty zone.
        assert_eq!(
            hit_test_table_body(pos2(622.0, 80.0), &geom, 3),
            TableHit::Empty
        );
        assert_eq!(
            hit_test_table_body(pos2(750.0, 80.0), &geom, 3),
            TableHit::Empty
        );

        // Outside body_rect.
        assert_eq!(
            hit_test_table_body(pos2(120.0, 20.0), &geom, 3),
            TableHit::Empty
        );
        assert_eq!(
            hit_test_table_body(pos2(5.0, 80.0), &geom, 3),
            TableHit::Empty
        );
    }

    #[test]
    fn hit_test_table_body_handles_scroll_and_no_up_row() {
        let geom = MarqueeGeometry {
            body_rect: Rect::from_min_max(pos2(0.0, 100.0), pos2(800.0, 400.0)),
            columns_end_x: 600.0,
            resize_grab_radius: 4.0,
            scroll_offset_x: 0.0,
            scroll_offset_y: 64.0,
            row_outer_height: 32.0,
            row_stride: 32.0,
            has_up_row: false,
        };
        // Screen y = 110 -> content_y = 74 -> visual row 2 -> DataRow(2).
        assert_eq!(
            hit_test_table_body(pos2(50.0, 110.0), &geom, 5),
            TableHit::DataRow(2)
        );
    }

    #[test]
    fn content_coordinates_survive_horizontal_scroll() {
        let mut geom = MarqueeGeometry {
            body_rect: Rect::from_min_max(pos2(10.0, 40.0), pos2(400.0, 300.0)),
            columns_end_x: 900.0,
            resize_grab_radius: 3.0,
            scroll_offset_x: 0.0,
            scroll_offset_y: 0.0,
            row_outer_height: 32.0,
            row_stride: 32.0,
            has_up_row: false,
        };
        let start = screen_to_content(pos2(110.0, 90.0), &geom);
        geom.scroll_offset_x = 50.0;
        geom.scroll_offset_y = 20.0;
        assert_eq!(content_to_screen(start, &geom), pos2(60.0, 70.0));
    }
}
