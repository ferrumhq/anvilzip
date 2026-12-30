use egui::{Align, Button, Frame, Label, Layout, Margin, RichText, Stroke, Ui};

use crate::theme::{Theme, size};
use crate::ui::throttled_spinner;
use crate::update::Notice;

pub struct StatusView<'a> {
    pub total_items: usize,
    pub selected_count: usize,
    pub selected_bytes: u64,
    pub searching: bool,
    pub loading_label: Option<&'a str>,
    pub background_job_label: Option<&'a str>,
    pub background_job_cancelling: bool,
    pub update: Option<&'a Notice>,
}

pub enum StatusAction {
    CancelLoading,
    ShowJobProgress,
    CancelJob,
    Update,
}

pub fn show_status_bar(ui: &mut Ui, theme: &Theme, view: &StatusView<'_>) -> Option<StatusAction> {
    let mut action = None;
    let frame = Frame::NONE
        .fill(theme.base)
        .inner_margin(Margin::symmetric(12, 4));

    let resp = egui::Panel::bottom("status_bar")
        .exact_size(size::STATUS_H)
        .show_separator_line(false)
        .frame(frame)
        .show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                let left_text = build_summary_text(view);
                ui.label(RichText::new(left_text).size(12.0).color(theme.text_2));

                if let Some(job_label) = view.background_job_label {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add_enabled(
                                !view.background_job_cancelling,
                                Button::new(RichText::new("Cancel").size(12.0)).small(),
                            )
                            .clicked()
                        {
                            action = Some(StatusAction::CancelJob);
                        }
                        if ui
                            .add(Button::new(RichText::new("Show").size(12.0)).small())
                            .clicked()
                        {
                            action = Some(StatusAction::ShowJobProgress);
                        }
                        ui.label(RichText::new(job_label).size(12.0).color(theme.text_2));
                        throttled_spinner(ui);
                    });
                } else if let Some(label) = view.loading_label {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(Button::new(RichText::new("Cancel").size(12.0)).small())
                            .clicked()
                        {
                            action = Some(StatusAction::CancelLoading);
                        }
                        ui.label(RichText::new(label).size(12.0).color(theme.text_2));
                        throttled_spinner(ui);
                    });
                } else if let Some(notice) = view.update {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if let Some(button) = notice.button
                            && ui
                                .add(Button::new(RichText::new(button).size(12.0)).small())
                                .clicked()
                        {
                            action = Some(StatusAction::Update);
                        }
                        let text = RichText::new(&notice.text).size(12.0).color(theme.text_2);
                        ui.add(Label::new(text).truncate());
                    });
                }
            });
        });
    let rect = resp.response.rect;
    ui.painter().hline(
        rect.x_range(),
        rect.top() + 0.5,
        Stroke::new(1.0, theme.line),
    );

    action
}

fn build_summary_text(view: &StatusView<'_>) -> String {
    let noun = if view.searching {
        if view.total_items == 1 {
            "match"
        } else {
            "matches"
        }
    } else if view.total_items == 1 {
        "item"
    } else {
        "items"
    };

    if view.selected_count == 0 {
        format!("{} {noun}", view.total_items)
    } else if view.selected_bytes > 0 {
        format!(
            "{} {noun}  |  {} selected ({})",
            view.total_items,
            view.selected_count,
            crate::fs_model::format_size(view.selected_bytes)
        )
    } else {
        format!(
            "{} {noun}  |  {} selected",
            view.total_items, view.selected_count
        )
    }
}
