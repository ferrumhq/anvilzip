use egui::{
    Align, Color32, CornerRadius, Frame, Layout, Margin, RichText, Sense, Stroke, Ui, Vec2, pos2,
};

use crate::icons::{Icon, paint_settings_icon};
use crate::settings::{GuiSettings, ToolbarStyle};
use crate::theme::{Theme, size};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccentCommand {
    Add,
    Extract,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct CommandCaps {
    pub can_add: bool,
    pub can_extract: bool,
    pub can_test: bool,
    pub can_delete: bool,
}

pub struct ToolbarState {
    pub can_view: bool,
    pub commands: CommandCaps,
    pub accent: Option<AccentCommand>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolbarAction {
    AddArchive,
    OpenArchive,
    ExtractDialog,
    ExtractHere,
    ExtractToSubdir,
    TestArchive,
    DeleteSelected,
    ViewFile,
    OpenInfo,
    FocusFind,
    OpenSettings,
}

pub fn show_command_bar(
    ui: &mut Ui,
    theme: &Theme,
    state: &ToolbarState,
    settings: &GuiSettings,
) -> Option<ToolbarAction> {
    let mut action = None;
    let bar_h = match settings.toolbar_style {
        ToolbarStyle::LabelsBelow => size::COMMAND_H + 12.0,
        ToolbarStyle::LabelsBeside | ToolbarStyle::IconsOnly => 44.0,
    };
    let frame = Frame::NONE
        .fill(theme.base)
        .inner_margin(Margin::symmetric(10, 6));

    let resp = egui::Panel::top("command_bar")
        .exact_size(bar_h)
        .show_separator_line(false)
        .frame(frame)
        .show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;

                if command_button(
                    ui,
                    theme,
                    settings.toolbar_style,
                    CommandIcon::Svg(Icon::Add),
                    "Add",
                    "Add files to archive (Alt+A)",
                    state.commands.can_add,
                    state.accent == Some(AccentCommand::Add),
                ) {
                    action = Some(ToolbarAction::AddArchive);
                }

                if let Some(extract_action) = show_extract_split_button(ui, theme, state, settings)
                {
                    action = Some(extract_action);
                }

                if command_button(
                    ui,
                    theme,
                    settings.toolbar_style,
                    CommandIcon::Svg(Icon::Test),
                    "Test",
                    "Test archive integrity (Alt+T)",
                    state.commands.can_test,
                    false,
                ) {
                    action = Some(ToolbarAction::TestArchive);
                }

                ui.separator();

                if let Some(sec) = show_secondary_command_groups(ui, theme, state, settings) {
                    action = Some(sec);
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

fn show_secondary_command_groups(
    ui: &mut Ui,
    theme: &Theme,
    state: &ToolbarState,
    settings: &GuiSettings,
) -> Option<ToolbarAction> {
    let mut action = None;
    if command_button(
        ui,
        theme,
        settings.toolbar_style,
        CommandIcon::Svg(Icon::View),
        "View",
        "View selected file safely (Alt+V)",
        state.can_view,
        false,
    ) {
        action = Some(ToolbarAction::ViewFile);
    }

    if command_button(
        ui,
        theme,
        settings.toolbar_style,
        CommandIcon::Svg(Icon::FolderOpen),
        "Open",
        "Open archive (Ctrl+O)",
        true,
        false,
    ) {
        action = Some(ToolbarAction::OpenArchive);
    }

    if command_button(
        ui,
        theme,
        settings.toolbar_style,
        CommandIcon::Svg(Icon::Delete),
        "Delete",
        "Delete selected items (Del)",
        state.commands.can_delete,
        false,
    ) {
        action = Some(ToolbarAction::DeleteSelected);
    }

    ui.separator();

    if command_button(
        ui,
        theme,
        settings.toolbar_style,
        CommandIcon::Svg(Icon::Find),
        "Find",
        "Find files (Ctrl+F / F3)",
        true,
        false,
    ) {
        action = Some(ToolbarAction::FocusFind);
    }

    if command_button(
        ui,
        theme,
        settings.toolbar_style,
        CommandIcon::Svg(Icon::Info),
        "Info",
        "Item and archive properties (Alt+I)",
        true,
        false,
    ) {
        action = Some(ToolbarAction::OpenInfo);
    }

    if command_button(
        ui,
        theme,
        settings.toolbar_style,
        CommandIcon::SettingsGear,
        "Settings",
        "Preferences",
        true,
        false,
    ) {
        action = Some(ToolbarAction::OpenSettings);
    }
    action
}

fn show_extract_split_button(
    ui: &mut Ui,
    theme: &Theme,
    state: &ToolbarState,
    settings: &GuiSettings,
) -> Option<ToolbarAction> {
    const SPLIT_GAP: f32 = 1.0;

    let mut action = None;
    let enabled = state.commands.can_extract;
    let accent = enabled && state.accent == Some(AccentCommand::Extract);
    let main_size = command_btn_size(settings.toolbar_style);
    let arrow_size = Vec2::new(20.0, main_size.y);
    let total_size = Vec2::new(main_size.x + SPLIT_GAP + arrow_size.x, main_size.y);

    // Allocate directly in the parent horizontal_centered layout so vertical alignment matches sibling buttons.
    let (total_rect, _) = ui.allocate_exact_size(total_size, Sense::hover());
    let main_rect = egui::Rect::from_min_size(total_rect.min, main_size);
    let arrow_rect = egui::Rect::from_min_size(
        pos2(main_rect.max.x + SPLIT_GAP, total_rect.min.y),
        arrow_size,
    );
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let main_resp = ui.interact(main_rect, ui.scope_id().with("extract_main"), sense);
    let arrow_resp = ui.interact(arrow_rect, ui.scope_id().with("extract_arrow"), sense);

    let r = size::RADIUS_COMMAND;
    let left_radius = CornerRadius {
        nw: r,
        sw: r,
        ne: 0,
        se: 0,
    };
    let right_radius = CornerRadius {
        nw: 0,
        sw: 0,
        ne: r,
        se: r,
    };

    let (main_fill, main_ink) = button_colors(theme, enabled, accent, &main_resp);
    let (arrow_fill, arrow_ink) = button_colors(theme, enabled, accent, &arrow_resp);

    ui.painter().rect_filled(main_rect, left_radius, main_fill);
    ui.painter()
        .rect_filled(arrow_rect, right_radius, arrow_fill);

    paint_command_content(
        ui,
        main_rect,
        settings.toolbar_style,
        CommandIcon::Svg(Icon::Extract),
        "Extract",
        main_ink,
    );
    let chevron_rect = egui::Rect::from_center_size(arrow_rect.center(), Vec2::splat(12.0));
    Icon::ChevronDown
        .image(12.0, arrow_ink)
        .paint_at(ui, chevron_rect);

    if main_resp.on_hover_text("Extract... (Alt+E)").clicked() && enabled {
        action = Some(ToolbarAction::ExtractDialog);
    }

    let arrow_resp = arrow_resp.on_hover_text("More extract options");
    if enabled {
        egui::Popup::from_toggle_button_response(&arrow_resp).show(|ui| {
            if menu_item(ui, "Extract here", "Alt+W", true) {
                action = Some(ToolbarAction::ExtractHere);
                ui.close();
            }
            if menu_item(ui, "Extract to subfolder", "", true) {
                action = Some(ToolbarAction::ExtractToSubdir);
                ui.close();
            }
            if menu_item(ui, "Extract to...", "Alt+E", true) {
                action = Some(ToolbarAction::ExtractDialog);
                ui.close();
            }
        });
    }

    action
}

#[derive(Clone, Copy)]
enum CommandIcon {
    Svg(Icon),
    SettingsGear,
}

const fn command_btn_size(style: ToolbarStyle) -> Vec2 {
    match style {
        ToolbarStyle::LabelsBelow => Vec2::new(size::COMMAND_W, size::COMMAND_H),
        ToolbarStyle::LabelsBeside => Vec2::new(92.0, 32.0),
        ToolbarStyle::IconsOnly => Vec2::new(38.0, 32.0),
    }
}

fn button_colors(
    theme: &Theme,
    enabled: bool,
    accent: bool,
    response: &egui::Response,
) -> (Color32, Color32) {
    if !enabled {
        return (Color32::TRANSPARENT, theme.text_off);
    }
    let bg = if accent {
        if response.is_pointer_button_down_on() {
            theme.accent_press
        } else if response.hovered() {
            theme.accent_hover
        } else {
            theme.accent
        }
    } else if response.is_pointer_button_down_on() {
        theme.press
    } else if response.hovered() {
        theme.hover
    } else {
        Color32::TRANSPARENT
    };
    let fg = if accent { theme.on_accent } else { theme.text };
    (bg, fg)
}

#[allow(clippy::too_many_arguments)]
fn command_button(
    ui: &mut Ui,
    theme: &Theme,
    style: ToolbarStyle,
    icon: CommandIcon,
    label: &str,
    tooltip: &str,
    enabled: bool,
    accent: bool,
) -> bool {
    let btn_size = command_btn_size(style);
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(btn_size, sense);
    let (bg, fg) = button_colors(theme, enabled, accent && enabled, &response);

    ui.painter()
        .rect_filled(rect, CornerRadius::same(size::RADIUS_COMMAND), bg);
    paint_command_content(ui, rect, style, icon, label, fg);

    response.on_hover_text(tooltip).clicked() && enabled
}

fn paint_command_content(
    ui: &mut Ui,
    rect: egui::Rect,
    style: ToolbarStyle,
    icon: CommandIcon,
    label: &str,
    fg: Color32,
) {
    match style {
        ToolbarStyle::LabelsBelow => {
            let icon_size = size::COMMAND_ICON;
            let icon_rect = egui::Rect::from_center_size(
                pos2(rect.center().x, rect.min.y + 19.0),
                Vec2::splat(icon_size),
            );
            paint_command_icon(ui, icon_rect, icon, fg);
            ui.painter().text(
                pos2(rect.center().x, rect.max.y - 13.0),
                egui::Align2::CENTER_CENTER,
                label,
                egui::FontId::proportional(12.0),
                fg,
            );
        }
        ToolbarStyle::LabelsBeside => {
            let icon_rect = egui::Rect::from_center_size(
                pos2(rect.min.x + 18.0, rect.center().y),
                Vec2::splat(18.0),
            );
            paint_command_icon(ui, icon_rect, icon, fg);
            ui.painter().text(
                pos2(rect.min.x + 33.0, rect.center().y),
                egui::Align2::LEFT_CENTER,
                label,
                egui::FontId::proportional(13.0),
                fg,
            );
        }
        ToolbarStyle::IconsOnly => {
            let icon_rect = egui::Rect::from_center_size(rect.center(), Vec2::splat(20.0));
            paint_command_icon(ui, icon_rect, icon, fg);
        }
    }
}

fn paint_command_icon(ui: &mut Ui, rect: egui::Rect, icon: CommandIcon, tint: Color32) {
    match icon {
        CommandIcon::Svg(svg) => {
            svg.image(rect.width(), tint).paint_at(ui, rect);
        }
        CommandIcon::SettingsGear => {
            let mut child = ui.new_child(egui::UiBuilder::new().max_rect(rect));
            paint_settings_icon(&mut child, rect.width(), tint);
        }
    }
}

fn menu_item(ui: &mut Ui, label: &str, shortcut: &str, enabled: bool) -> bool {
    let mut clicked = false;
    ui.add_enabled_ui(enabled, |ui| {
        ui.horizontal(|ui| {
            let btn = ui.add(
                egui::Button::new(label)
                    .fill(Color32::TRANSPARENT)
                    .stroke(Stroke::NONE)
                    .min_size(Vec2::new(165.0, 22.0)),
            );
            if btn.clicked() {
                clicked = true;
            }
            if !shortcut.is_empty() {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new(shortcut).size(11.0).weak());
                });
            }
        });
    });
    clicked
}
