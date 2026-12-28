use std::path::PathBuf;

use anvilzip_types::ArchiveFormat;

use super::*;
use crate::fs_model::RowFields;

fn sample_geom(has_up_row: bool) -> MarqueeGeometry {
    MarqueeGeometry {
        body_rect: Rect::from_min_max(pos2(10.0, 40.0), pos2(900.0, 400.0)),
        columns_end_x: 620.0,
        resize_grab_radius: 5.0,
        scroll_offset_x: 0.0,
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
        shift: false,
        native: false,
        pointer_pos: pos,
        viewport_rect: Rect::from_min_max(pos2(0.0, 0.0), pos2(1000.0, 600.0)),
        can_interact: true,
        over_resize_handle: false,
    }
}

#[test]
fn press_on_a_column_resize_handle_neither_arms_nor_selects() {
    let geom = sample_geom(true);
    let rows = vec![make_row("a.txt", RowKind::File)];
    let mut state = TableDragState::default();
    // Inside the first data row, away from the right edge of the columns.
    let mut press = base_input(Some(pos2(430.0, 85.0)));
    press.primary_pressed = true;
    press.native = true;
    press.over_resize_handle = true;

    let out = step_table_drag(&mut state, press, &geom, &rows, &HashSet::new(), false);

    assert_eq!(out.select, None);
    assert!(matches!(state.phase, DragPhase::Idle));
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

fn drag_rows() -> Vec<BrowserRow> {
    vec![
        make_row("Docs", RowKind::Folder),
        make_row("a.txt", RowKind::File),
        make_row("pack.zip", RowKind::Archive(ArchiveFormat::Zip)),
        make_row("Music", RowKind::Folder),
    ]
}

fn native_input(pos: Pos2) -> TableDragInput {
    TableDragInput {
        native: true,
        ..base_input(Some(pos))
    }
}

#[test]
fn drop_zones_cover_visible_targets_except_dragged_rows() {
    let geom = sample_geom(true);
    let rows = drag_rows();
    let row_rect = |top, bottom| Rect::from_min_max(pos2(10.0, top), pos2(620.0, bottom));

    let zones = drop_zones(&geom, &rows, &["k:Docs".to_owned()], false);
    assert_eq!(
        zones,
        vec![
            (InternalDropTarget::UpRow, row_rect(40.0, 70.0)),
            (InternalDropTarget::ArchiveRow(2), row_rect(136.0, 166.0)),
            (InternalDropTarget::FolderRow(3), row_rect(168.0, 198.0)),
        ]
    );
    assert_eq!(drop_zones(&geom, &rows, &[], true), vec![]);

    // Scrolled by 1.5 rows with room for two: partly visible rows are clipped.
    let mut scrolled = sample_geom(true);
    scrolled.scroll_offset_y = 48.0;
    scrolled.body_rect.max.y = 100.0;
    assert_eq!(
        drop_zones(&scrolled, &rows, &["k:a.txt".to_owned()], false),
        vec![
            (InternalDropTarget::FolderRow(0), row_rect(40.0, 54.0)),
            (InternalDropTarget::ArchiveRow(2), row_rect(88.0, 100.0)),
        ]
    );
}

#[test]
fn native_press_selects_and_drag_starts_past_eight_pixels() {
    let geom = sample_geom(true);
    let rows = drag_rows();
    let mut state = TableDragState::default();
    let mut selection = HashSet::from(["k:Docs".to_owned()]);

    let mut press = native_input(pos2(100.0, 115.0));
    press.primary_pressed = true;
    let out = step_table_drag(&mut state, press, &geom, &rows, &selection, false);
    let only_file = HashSet::from(["k:a.txt".to_owned()]);
    assert_eq!(
        out.select,
        Some((only_file.clone(), Some("k:a.txt".to_owned())))
    );
    selection = only_file;

    let short = native_input(pos2(107.0, 115.0));
    let out = step_table_drag(&mut state, short, &geom, &rows, &selection, false);
    assert!(out.start_outbound_drag.is_none());

    let far = native_input(pos2(108.0, 115.0));
    let out = step_table_drag(&mut state, far, &geom, &rows, &selection, false);
    assert!(out.suppress_clicks);
    assert_eq!(out.start_outbound_drag, Some(vec!["k:a.txt".to_owned()]));
    assert_eq!(out.zones.len(), 4);
    assert!(matches!(state.phase, DragPhase::Idle));
}

#[test]
fn native_press_keeps_selection_with_modifiers_or_on_a_selected_row() {
    let geom = sample_geom(true);
    let rows = drag_rows();
    let selection = HashSet::from(["k:Docs".to_owned(), "k:a.txt".to_owned()]);
    for (pos, ctrl, shift) in [
        (pos2(100.0, 115.0), false, false),
        (pos2(100.0, 145.0), true, false),
        (pos2(100.0, 145.0), false, true),
    ] {
        let mut press = native_input(pos);
        press.primary_pressed = true;
        press.ctrl = ctrl;
        press.shift = shift;
        let mut state = TableDragState::default();
        let out = step_table_drag(&mut state, press, &geom, &rows, &selection, false);
        assert!(out.select.is_none());
    }
}

#[test]
fn a_frame_with_the_table_drag_completes() {
    let ctx = egui::Context::default();
    let theme = crate::theme::DARK;
    let geom = sample_geom(false);
    let rows = vec![make_row("a.txt", RowKind::File)];
    let mut state = TableDragState::default();

    let mut frames = 0;
    let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
        update_and_paint_table_drag(
            ui,
            &theme,
            &mut state,
            &geom,
            &rows,
            &HashSet::new(),
            false,
            false,
        );
        frames += 1;
    });

    output.textures_delta.clear();
    assert!(frames > 0);
}
