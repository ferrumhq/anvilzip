use egui::{
    Align, Align2, Button, Color32, CornerRadius, Frame, Id, Key, Layout, Margin, Rect, Sense,
    Stroke, TextEdit, Ui, Vec2,
};

use crate::icons::Icon;
use crate::theme::{Theme, size};
use crate::ui::NavCaps;

pub struct AddressState<'a> {
    pub nav: NavCaps,
    pub display_path: &'a str,
    pub path_input: &'a mut String,
    pub editing_path: &'a mut bool,
    pub path_error: &'a mut Option<String>,
    pub search_query: &'a mut String,
    pub focus_search: &'a mut bool,
    pub in_archive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressAction {
    Back,
    Forward,
    Up,
    SubmitPath(String),
    QueryChanged,
}

pub fn show_address_bar(
    ui: &mut Ui,
    theme: &Theme,
    state: &mut AddressState<'_>,
) -> Option<AddressAction> {
    let mut action = None;
    let frame = Frame::NONE
        .fill(theme.base)
        .inner_margin(Margin::symmetric(10, 4));

    let resp = egui::Panel::top("address_bar")
        .exact_size(size::ADDRESS_H + 8.0)
        .show_separator_line(false)
        .frame(frame)
        .show(ui, |ui| {
            ui.spacing_mut().interact_size.y = size::CONTROL_H_INLINE;
            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;

                if nav_icon_btn(ui, theme, Icon::Back, "Back (Alt+Left)", state.nav.can_back) {
                    action = Some(AddressAction::Back);
                }
                if nav_icon_btn(
                    ui,
                    theme,
                    Icon::Forward,
                    "Forward (Alt+Right)",
                    state.nav.can_forward,
                ) {
                    action = Some(AddressAction::Forward);
                }
                if nav_icon_btn(ui, theme, Icon::Up, "Up (Alt+Up)", state.nav.can_up) {
                    action = Some(AddressAction::Up);
                }

                ui.add_space(4.0);
                let search_width = 230.0_f32.min((ui.available_width() * 0.35).max(140.0));
                let path_width = (ui.available_width() - search_width - 10.0).max(120.0);

                if let Some(a) = show_path_box(ui, theme, state, path_width) {
                    action = Some(a);
                }
                ui.add_space(4.0);
                if let Some(a) = show_search_box(ui, theme, state, search_width) {
                    action = Some(a);
                }
            });
        });
    let rect = resp.response.rect;
    ui.painter().hline(
        rect.x_range(),
        rect.bottom() - 0.5,
        Stroke::new(1.0, theme.line),
    );

    action
}

fn show_path_box(
    ui: &mut Ui,
    theme: &Theme,
    state: &mut AddressState<'_>,
    width: f32,
) -> Option<AddressAction> {
    let mut action = None;
    let border_color = if state.path_error.is_some() {
        theme.danger
    } else {
        theme.line_strong
    };
    Frame::NONE
        .fill(theme.panel)
        .stroke(Stroke::new(1.0, border_color))
        .corner_radius(CornerRadius::same(size::RADIUS_CONTROL))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            let row_h = size::ADDRESS_H - 8.0;
            let inner_w = (width - 16.0).max(40.0);
            ui.set_width(inner_w);
            ui.set_height(row_h);
            if !*state.editing_path && state.path_input.as_str() != state.display_path {
                state.path_input.clear();
                state.path_input.push_str(state.display_path);
            }
            let resp = ui.add(
                TextEdit::singleline(state.path_input)
                    .frame(Frame::NONE)
                    .align(Align2::LEFT_CENTER)
                    .min_size(Vec2::new(inner_w, row_h)),
            );
            if resp.gained_focus() {
                *state.editing_path = true;
                *state.path_error = None;
            }
            if resp.changed() {
                *state.path_error = None;
            }
            if resp.lost_focus() {
                let enter = ui.input(|i| i.key_pressed(Key::Enter));
                *state.editing_path = false;
                if enter {
                    action = Some(AddressAction::SubmitPath(state.path_input.clone()));
                } else if state.path_error.is_none() {
                    state.path_input.clear();
                    state.path_input.push_str(state.display_path);
                }
            }
        });
    action
}

fn show_search_box(
    ui: &mut Ui,
    theme: &Theme,
    state: &mut AddressState<'_>,
    width: f32,
) -> Option<AddressAction> {
    let mut action = None;
    Frame::NONE
        .fill(theme.panel)
        .stroke(Stroke::new(1.0, theme.line_strong))
        .corner_radius(CornerRadius::same(size::RADIUS_CONTROL))
        .inner_margin(Margin::symmetric(6, 3))
        .show(ui, |ui| {
            let row_h = size::ADDRESS_H - 8.0;
            ui.set_width(width - 12.0);
            ui.set_height(row_h);
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                let (icon_slot, _) = ui.allocate_exact_size(Vec2::new(15.0, row_h), Sense::hover());
                let icon_rect = Rect::from_center_size(icon_slot.center(), Vec2::splat(15.0));
                Icon::Search
                    .image(15.0, theme.text_2)
                    .paint_at(ui, icon_rect);
                let hint = if state.in_archive {
                    "Find in archive"
                } else {
                    "Find in folder"
                };
                let has_query = !state.search_query.is_empty();
                let input_w = (ui.available_width() - if has_query { 22.0 } else { 4.0 }).max(40.0);
                let search_id = Id::unique("address_search_input");
                let resp = ui.add(
                    TextEdit::singleline(state.search_query)
                        .id(search_id)
                        .frame(Frame::NONE)
                        .align(Align2::LEFT_CENTER)
                        .hint_text(hint)
                        .min_size(Vec2::new(input_w, row_h)),
                );
                if *state.focus_search {
                    resp.request_focus();
                    *state.focus_search = false;
                }
                if resp.changed() {
                    action = Some(AddressAction::QueryChanged);
                }
                if has_query {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let clear = Button::image(Icon::Close.image(13.0, theme.text_2))
                            .fill(Color32::TRANSPARENT)
                            .stroke(Stroke::NONE)
                            .min_size(Vec2::splat(row_h.min(18.0)));
                        if ui.add(clear).on_hover_text("Clear search").clicked() {
                            state.search_query.clear();
                            action = Some(AddressAction::QueryChanged);
                        }
                    });
                }
            });
        });
    action
}

fn nav_icon_btn(ui: &mut Ui, theme: &Theme, icon: Icon, tooltip: &str, enabled: bool) -> bool {
    let tint = if enabled { theme.text } else { theme.text_off };
    let btn = Button::image(icon.image(16.0, tint))
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(size::RADIUS_CONTROL))
        .min_size(Vec2::splat(size::ADDRESS_H - 2.0));
    ui.add_enabled(enabled, btn)
        .on_hover_text(tooltip)
        .clicked()
}
