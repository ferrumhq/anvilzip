use std::time::{Duration, Instant};

use egui::{
    Align, Align2, Area, Button, Context, CornerRadius, Frame, Id, Layout, Margin, Modal, Order,
    ProgressBar, RichText, Stroke, Ui, Vec2,
};

use super::layout::{DialogLayout, modal_max_height};
use super::misc::{modal_footer_right, modal_frame};
use crate::fs_model::format_size;
use crate::icons::Icon;
use crate::jobs::{ActiveJob, Toast};
use crate::theme::Theme;

pub fn show_progress_dialog(ctx: &Context, theme: &Theme, job: &mut ActiveJob) {
    if job.backgrounded {
        return;
    }
    if matches!(job.spec, crate::jobs::JobSpec::View(_))
        && job.started_at.elapsed() < Duration::from_millis(120)
    {
        ctx.request_repaint_after(Duration::from_millis(60));
        return;
    }

    let modal = Modal::new(Id::unique("job_progress_dialog"))
        .backdrop_color(theme.scrim)
        .frame(modal_frame(theme));

    modal.show(ctx, |ui| {
        ui.set_width(440.0);
        let mut layout = DialogLayout::begin(ui, modal_max_height(ui.ctx()));
        show_progress_content(ui, theme, job, true, &mut layout);
    });
}

pub fn show_progress_content(
    ui: &mut Ui,
    theme: &Theme,
    job: &mut ActiveJob,
    allow_background: bool,
    layout: &mut DialogLayout,
) {
    ui.label(RichText::new(&job.title).size(18.0).strong());
    ui.add_space(4.0);
    ui.add(egui::Label::new(RichText::new(&job.subtitle).color(theme.text_2)).truncate());
    ui.add_space(12.0);

    layout.body(ui, |ui| {
        let bar = match job.fraction() {
            Some(frac) => ProgressBar::new(frac)
                .fill(theme.accent)
                .show_percentage()
                .desired_height(18.0),
            None => ProgressBar::new(1.0)
                .fill(theme.accent)
                .animate(true)
                .desired_height(18.0),
        };
        ui.add(bar);
        ui.add_space(8.0);

        let elapsed = job.started_at.elapsed();
        let bytes_text = match job.progress.bytes_total {
            Some(total) if total > 0 => format!(
                "{} / {}",
                format_size(job.progress.bytes_done),
                format_size(total)
            ),
            _ => format_size(job.progress.bytes_done),
        };
        let files_text = match job.progress.files_total {
            Some(total) => format!("{} / {total} files", job.progress.files_done),
            None => format!("{} files", job.progress.files_done),
        };

        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("{bytes_text}  •  {files_text}"))
                    .size(12.0)
                    .color(theme.text_2),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let time_label = estimate_remaining(elapsed, job.fraction()).map_or_else(
                    || format!("Elapsed {}", format_duration(elapsed)),
                    |rem| format!("~{} left", format_duration(rem)),
                );
                ui.label(RichText::new(time_label).size(12.0).color(theme.text_2));
            });
        });

        if let Some(item) = &job.progress.current_item {
            ui.add_space(4.0);
            ui.add(egui::Label::new(RichText::new(item).size(12.0).color(theme.text_2)).truncate());
        }
    });

    layout.footer(ui, |ui| {
        modal_footer_right(ui, |ui| {
            let cancel_label = if job.cancelling {
                "Cancelling..."
            } else {
                "Cancel"
            };
            if ui
                .add_enabled(!job.cancelling, Button::new(cancel_label))
                .clicked()
            {
                job.cancel();
            }
            if allow_background && ui.button("Background").clicked() {
                job.backgrounded = true;
            }
        });
    });

    ui.ctx().request_repaint_after(Duration::from_millis(120));
}

pub fn show_toast(ctx: &Context, theme: &Theme, toast: &Toast) -> bool {
    let now = Instant::now();
    if now >= toast.expires_at {
        return true;
    }
    ctx.request_repaint_after(toast.expires_at.saturating_duration_since(now));

    let mut dismiss = false;
    Area::new(Id::unique("anvilzip_toast"))
        .order(Order::Foreground)
        .anchor(Align2::RIGHT_BOTTOM, Vec2::new(-16.0, -38.0))
        .show(ctx, |ui| {
            Frame::NONE
                .fill(theme.flyout)
                .stroke(Stroke::new(1.0, theme.ok))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.add(Icon::Done.image(16.0, theme.ok));
                        ui.label(RichText::new(&toast.message).color(theme.text));
                        let close = Button::image(Icon::Close.image(12.0, theme.text_2))
                            .fill(egui::Color32::TRANSPARENT)
                            .stroke(Stroke::NONE)
                            .min_size(Vec2::splat(18.0));
                        if ui.add(close).clicked() {
                            dismiss = true;
                        }
                    });
                });
        });

    dismiss
}

fn estimate_remaining(elapsed: Duration, fraction: Option<f32>) -> Option<Duration> {
    let frac = fraction?;
    if frac < 0.02 || frac >= 1.0 || elapsed.as_secs_f64() < 0.4 {
        return None;
    }
    let total_secs = elapsed.as_secs_f64() / f64::from(frac);
    let rem_secs = (total_secs - elapsed.as_secs_f64()).max(0.0);
    Duration::try_from_secs_f64(rem_secs).ok()
}

fn format_duration(duration: Duration) -> String {
    let secs = duration.as_secs();
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else {
        format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60)
    }
}
