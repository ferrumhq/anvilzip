use std::sync::{Arc, Mutex, PoisonError};

use egui::{
    Color32, Context, CornerRadius, FontId, Margin, Shadow, Stroke, Style, TextStyle, Visuals,
};
use mundy::{ColorScheme, Interest, Preferences, Srgba, Subscription};

use crate::settings::ThemeMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    pub base: Color32,
    pub panel: Color32,
    pub flyout: Color32,
    pub footer: Color32,
    pub control: Color32,
    pub text: Color32,
    pub text_2: Color32,
    pub text_off: Color32,
    pub line: Color32,
    pub line_strong: Color32,
    pub hover: Color32,
    pub press: Color32,
    pub selected: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub accent_press: Color32,
    pub on_accent: Color32,
    pub danger: Color32,
    pub ok: Color32,
    pub scrim: Color32,
}

pub const DARK: Theme = Theme {
    base: Color32::from_rgb(33, 31, 30),
    panel: Color32::from_rgb(25, 24, 23),
    flyout: Color32::from_rgb(43, 41, 40),
    footer: Color32::from_rgb(35, 33, 32),
    control: Color32::from_rgb(53, 51, 49),
    text: Color32::from_rgb(245, 243, 241),
    text_2: Color32::from_rgb(176, 171, 166),
    text_off: Color32::from_rgb(107, 103, 98),
    line: Color32::from_rgba_premultiplied(18, 18, 18, 18),
    line_strong: Color32::from_rgba_premultiplied(41, 41, 41, 41),
    hover: Color32::from_rgba_premultiplied(13, 13, 13, 13),
    press: Color32::from_rgba_premultiplied(23, 23, 23, 23),
    selected: Color32::from_rgba_premultiplied(26, 26, 26, 26),
    accent: Color32::from_rgb(255, 106, 31),
    accent_hover: Color32::from_rgb(255, 124, 57),
    accent_press: Color32::from_rgb(232, 93, 23),
    on_accent: Color32::from_rgb(29, 11, 2),
    danger: Color32::from_rgb(255, 154, 143),
    ok: Color32::from_rgb(116, 201, 135),
    scrim: Color32::from_rgba_premultiplied(0, 0, 0, 117),
};

pub const LIGHT: Theme = Theme {
    base: Color32::from_rgb(239, 238, 236),
    panel: Color32::from_rgb(255, 255, 255),
    flyout: Color32::from_rgb(250, 249, 248),
    footer: Color32::from_rgb(232, 230, 228),
    control: Color32::from_rgb(255, 255, 255),
    text: Color32::from_rgb(24, 23, 22),
    text_2: Color32::from_rgb(86, 83, 80),
    text_off: Color32::from_rgb(138, 134, 130),
    line: Color32::from_rgba_premultiplied(0, 0, 0, 30),
    line_strong: Color32::from_rgba_premultiplied(0, 0, 0, 56),
    hover: Color32::from_rgba_premultiplied(0, 0, 0, 15),
    press: Color32::from_rgba_premultiplied(0, 0, 0, 26),
    selected: Color32::from_rgba_premultiplied(0, 0, 0, 24),
    accent: Color32::from_rgb(201, 69, 0),
    accent_hover: Color32::from_rgb(184, 63, 0),
    accent_press: Color32::from_rgb(166, 57, 0),
    on_accent: Color32::from_rgb(255, 255, 255),
    danger: Color32::from_rgb(179, 38, 30),
    ok: Color32::from_rgb(44, 122, 63),
    scrim: Color32::from_rgba_premultiplied(0, 0, 0, 61),
};

pub mod size {
    pub const COMMAND_W: f32 = 78.0;
    pub const COMMAND_H: f32 = 56.0;
    pub const COMMAND_ICON: f32 = 22.0;
    pub const ADDRESS_H: f32 = 30.0;
    pub const HEADER_H: f32 = 30.0;
    pub const ROW_H: f32 = 32.0;
    pub const ROW_H_COMPACT: f32 = 24.0;
    pub const ROW_ICON: f32 = 18.0;
    pub const STATUS_H: f32 = 28.0;
    pub const RADIUS_CONTROL: u8 = 4;
    pub const RADIUS_COMMAND: u8 = 6;
    pub const RADIUS_FLYOUT: u8 = 8;
    pub const CONTROL_H: f32 = 30.0;
    /// Height for fields and buttons set into a bar or table row too low for `CONTROL_H`.
    pub const CONTROL_H_INLINE: f32 = 20.0;
    /// Row and control height of the Settings groups, which show everything at once.
    pub const ROW_COMPACT_H: f32 = 24.0;
    pub const CONTROL_COMPACT_H: f32 = 22.0;
    pub const CHECKBOX: f32 = 16.0;
    pub const RADIUS_CHECKBOX: u8 = 3;
    pub const MENU_PAD: i8 = 4;
    pub const MENU_W: f32 = 240.0;
    pub const MENU_ROW_H: f32 = 28.0;
    pub const MENU_ICON: f32 = 16.0;
    /// Side padding inside rows and fields, and the gap between an icon and its label.
    pub const CONTROL_PAD: f32 = 8.0;
    pub const STROKE: f32 = 1.0;
    pub const SEGMENT_PAD: f32 = 10.0;
    pub const SEGMENT_GAP: f32 = 2.0;
    pub const CHEVRON: f32 = 12.0;
    pub const BUTTON_PAD: f32 = 12.0;
    pub const BUTTON_GAP: f32 = 6.0;
    /// Widest a popup row grows to before its text is cut off.
    pub const ROW_MAX_W: f32 = 420.0;
    pub const FIELD_MARGIN: [i8; 2] = [8, 5];
    pub const SWITCH: [f32; 2] = [36.0, 18.0];
    pub const SWITCH_KNOB: f32 = 10.0;
    pub const SWITCH_KNOB_PRESSED: f32 = 13.0;
    pub const SELECTION_MARK: [f32; 2] = [3.0, 16.0];
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemAppearance {
    pub color_scheme: Option<bool>,
    pub accent: Option<Color32>,
}

impl SystemAppearance {
    fn from_preferences(prefs: Preferences) -> Self {
        let color_scheme = match prefs.color_scheme {
            ColorScheme::Dark => Some(true),
            ColorScheme::Light => Some(false),
            ColorScheme::NoPreference => None,
        };
        let accent = prefs.accent_color.0.and_then(srgba_to_color32);
        Self {
            color_scheme,
            accent,
        }
    }
}

pub struct SystemThemeObserver {
    state: Arc<Mutex<SystemAppearance>>,
    _subscription: Subscription,
}

impl SystemThemeObserver {
    #[must_use]
    pub fn new(ctx: Context) -> Self {
        let interests = Interest::ColorScheme | Interest::AccentColor;
        let state = Arc::new(Mutex::new(SystemAppearance::default()));
        let shared = Arc::clone(&state);
        let subscription = Preferences::subscribe(interests, move |prefs| {
            let updated = SystemAppearance::from_preferences(prefs);
            let mut guard = shared.lock().unwrap_or_else(PoisonError::into_inner);
            if *guard != updated {
                *guard = updated;
                drop(guard);
                ctx.request_repaint();
            }
        });
        Self {
            state,
            _subscription: subscription,
        }
    }

    #[must_use]
    pub fn current(&self) -> SystemAppearance {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Theme {
    #[must_use]
    pub fn resolve(
        mode: ThemeMode,
        use_system_accent: bool,
        system: SystemAppearance,
    ) -> (Self, bool) {
        let dark = match mode {
            ThemeMode::System => system.color_scheme.unwrap_or(false),
            ThemeMode::Light => false,
            ThemeMode::Dark => true,
        };
        let base = if dark { DARK } else { LIGHT };
        let theme = if use_system_accent {
            if let Some(accent) = system.accent {
                base.with_accent(accent, dark)
            } else {
                base
            }
        } else {
            base
        };
        (theme, dark)
    }

    #[must_use]
    pub fn with_accent(mut self, accent: Color32, dark: bool) -> Self {
        self.accent = accent;
        if dark {
            self.accent_hover = mix_color(accent, Color32::WHITE, 0.14);
            self.accent_press = mix_color(accent, Color32::BLACK, 0.14);
        } else {
            self.accent_hover = mix_color(accent, Color32::BLACK, 0.10);
            self.accent_press = mix_color(accent, Color32::BLACK, 0.20);
        }
        self.on_accent = contrasting_text_color(accent);
        self
    }

    #[must_use]
    pub fn visuals(&self, dark: bool) -> Visuals {
        let mut v = if dark {
            Visuals::dark()
        } else {
            Visuals::light()
        };
        let control_hover = mix_color(self.control, self.text, if dark { 0.08 } else { 0.05 });
        let control_press = mix_color(self.control, self.text, if dark { 0.14 } else { 0.10 });
        v.override_text_color = Some(self.text);
        v.panel_fill = self.base;
        v.window_fill = self.flyout;
        v.window_stroke = Stroke::new(1.0, self.line_strong);
        v.faint_bg_color = self.footer;
        v.extreme_bg_color = self.control;
        v.selection.bg_fill = self.accent.gamma_multiply(0.35);
        v.selection.stroke = Stroke::new(1.0, self.text);
        v.widgets.inactive.weak_bg_fill = Color32::TRANSPARENT;
        v.widgets.inactive.bg_fill = self.control;
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, self.line_strong);
        v.widgets.hovered.weak_bg_fill = self.hover;
        v.widgets.hovered.bg_fill = control_hover;
        v.widgets.hovered.bg_stroke = Stroke::new(1.0, self.line_strong);
        v.widgets.active.weak_bg_fill = self.press;
        v.widgets.active.bg_fill = control_press;
        v.widgets.active.bg_stroke = Stroke::new(1.0, self.accent);
        v.widgets.open.weak_bg_fill = self.press;
        v.widgets.open.bg_fill = control_press;
        v.widgets.noninteractive.bg_fill = self.panel;
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, self.line);
        v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, self.text);
        v.table.header_stroke = Stroke::new(1.0, self.line);
        v.table.hovered_row_fill = Some(self.hover);
        v.table.selected_row_fill = Some(self.selected);
        let r = CornerRadius::same(size::RADIUS_CONTROL);
        v.widgets.inactive.corner_radius = r;
        v.widgets.hovered.corner_radius = r;
        v.widgets.active.corner_radius = r;
        v.widgets.open.corner_radius = r;
        let flyout_radius = CornerRadius::same(size::RADIUS_FLYOUT);
        v.window_corner_radius = flyout_radius;
        v.menu_corner_radius = flyout_radius;
        let shadow = Shadow {
            offset: [0, 8],
            blur: 24,
            spread: 0,
            color: Color32::from_black_alpha(if dark { 96 } else { 40 }),
        };
        v.popup_shadow = shadow;
        v.window_shadow = shadow;
        v
    }

    pub fn apply_to_ctx(&self, ctx: &Context, dark: bool) {
        // Sync native window titlebar / frame theme before writing the active style slot.
        ctx.set_theme(if dark {
            egui::Theme::Dark
        } else {
            egui::Theme::Light
        });
        let mut style: Style = (*ctx.global_style()).clone();
        style.visuals = self.visuals(dark);
        style
            .text_styles
            .insert(TextStyle::Body, FontId::proportional(14.0));
        style
            .text_styles
            .insert(TextStyle::Button, FontId::proportional(13.5));
        style
            .text_styles
            .insert(TextStyle::Small, FontId::proportional(12.0));
        style
            .text_styles
            .insert(TextStyle::Heading, FontId::proportional(20.0));
        style
            .text_styles
            .insert(TextStyle::Monospace, FontId::monospace(13.0));
        style.interaction.selectable_labels = false;
        style.spacing.item_spacing = egui::vec2(6.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        style.spacing.menu_margin = Margin::same(size::MENU_PAD);
        style.spacing.interact_size.y = size::CONTROL_H;
        ctx.set_global_style(style);
    }
}

fn srgba_to_color32(color: Srgba) -> Option<Color32> {
    let [r, g, b, a] = color.to_u8_array();
    if a == 0 {
        return None;
    }
    Some(Color32::from_rgb(r, g, b))
}

fn mix_color(from: Color32, toward: Color32, t: f32) -> Color32 {
    let blend = |a: u8, b: u8| -> u8 {
        let af = f32::from(a);
        let bf = f32::from(b);
        let mixed = (bf - af).mul_add(t.clamp(0.0, 1.0), af).round();
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        {
            mixed.clamp(0.0, 255.0) as u8
        }
    };
    Color32::from_rgb(
        blend(from.r(), toward.r()),
        blend(from.g(), toward.g()),
        blend(from.b(), toward.b()),
    )
}

fn relative_luminance(color: Color32) -> f64 {
    let linear = |channel: u8| -> f64 {
        let s = f64::from(channel) / 255.0;
        if s <= 0.04045 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    };
    let r = linear(color.r());
    let g = linear(color.g());
    let b = linear(color.b());
    0.0722f64.mul_add(b, 0.2126f64.mul_add(r, 0.7152 * g))
}

#[must_use]
pub fn contrast_ratio(a: Color32, b: Color32) -> f64 {
    let la = relative_luminance(a);
    let lb = relative_luminance(b);
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

#[must_use]
pub fn contrasting_text_color(background: Color32) -> Color32 {
    const DARK_INK: Color32 = Color32::from_rgb(24, 22, 20);
    if contrast_ratio(background, Color32::WHITE) >= contrast_ratio(background, DARK_INK) {
        Color32::WHITE
    } else {
        DARK_INK
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wcag_on_accent_picks_readable_foreground() {
        let samples = [
            Color32::from_rgb(255, 220, 60),
            Color32::from_rgb(0, 120, 212),
            Color32::from_rgb(201, 69, 0),
            Color32::from_rgb(120, 230, 190),
            Color32::from_rgb(35, 35, 40),
        ];
        for bg in samples {
            let fg = contrasting_text_color(bg);
            let ratio = contrast_ratio(bg, fg);
            assert!(
                ratio >= 4.5,
                "expected WCAG AA contrast >= 4.5 for {bg:?} / {fg:?}, got {ratio:.2}"
            );
        }
    }

    #[test]
    fn resolve_uses_os_accent_or_falls_back_to_palette() {
        let os_blue = Color32::from_rgb(0, 120, 212);
        let sys = SystemAppearance {
            color_scheme: Some(true),
            accent: Some(os_blue),
        };
        let (with_sys, dark) = Theme::resolve(ThemeMode::System, true, sys);
        assert!(dark);
        assert_eq!(with_sys.accent, os_blue);
        assert_ne!(with_sys.accent_hover, os_blue);
        assert_ne!(with_sys.accent_press, os_blue);
        assert!(contrast_ratio(with_sys.accent, with_sys.on_accent) >= 4.5);

        let (disabled_sys, _) = Theme::resolve(ThemeMode::System, false, sys);
        assert_eq!(disabled_sys.accent, DARK.accent);

        let (no_accent, light_is_dark) = Theme::resolve(
            ThemeMode::Light,
            true,
            SystemAppearance {
                color_scheme: Some(true),
                accent: None,
            },
        );
        assert!(!light_is_dark);
        assert_eq!(no_accent.accent, LIGHT.accent);
    }

    #[test]
    fn light_and_dark_palettes_maintain_surface_and_text_contrast() {
        assert_ne!(LIGHT.base, LIGHT.panel);
        assert_ne!(DARK.base, DARK.panel);
        for palette in [LIGHT, DARK] {
            assert!(contrast_ratio(palette.text, palette.panel) >= 10.0);
            assert!(contrast_ratio(palette.text, palette.base) >= 10.0);
            assert!(contrast_ratio(palette.text, palette.flyout) >= 4.5);
            assert!(contrast_ratio(palette.text_2, palette.panel) >= 4.5);
            assert!(contrast_ratio(palette.text_off, palette.base) >= 2.5);
        }
    }
}
