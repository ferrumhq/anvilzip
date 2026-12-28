use std::f32::consts::{PI, TAU};
use std::time::Duration;

use egui::{Pos2, Response, Sense, Shape, Stroke, Ui, Vec2, vec2};

use crate::theme::size;

pub mod address;
pub mod controls;
pub mod status;
pub mod table;
pub mod table_dnd;
mod table_header;
pub mod table_marquee;
pub mod table_menu;
pub mod toolbar;

const SPINNER_FRAME_INTERVAL: Duration = Duration::from_millis(50);
const SPINNER_ARC_SEGMENTS: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NavCaps {
    pub can_back: bool,
    pub can_forward: bool,
    pub can_up: bool,
}

/// Paints an indeterminate spinner throttled to ~20 FPS so loading states avoid saturating CPU.
pub fn throttled_spinner(ui: &mut Ui) -> Response {
    let size = size::CONTROL_H_INLINE;
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    if ui.is_rect_visible(rect) {
        ui.ctx().request_repaint_after(SPINNER_FRAME_INTERVAL);
        let radius = (0.5 * size - 2.0).max(2.0);
        let center = rect.center();
        let time = ui.input(|i| i.time);
        #[allow(clippy::cast_possible_truncation)]
        let start_angle = (time.rem_euclid(1.2) / 1.2) as f32 * TAU;
        let sweep = 1.5 * PI;
        let color = ui.visuals().strong_text_color();

        let points: Vec<Pos2> = (0..=SPINNER_ARC_SEGMENTS)
            .map(|i| {
                #[allow(clippy::cast_precision_loss)]
                let t = i as f32 / SPINNER_ARC_SEGMENTS as f32;
                let angle = start_angle + t * sweep;
                let (sin, cos) = angle.sin_cos();
                center + vec2(radius * cos, radius * sin)
            })
            .collect();
        ui.painter()
            .add(Shape::line(points, Stroke::new(2.0, color)));
    }
    response
}
