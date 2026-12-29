//! The music card: cover art with the track's title and artist under it.
//! The tags are untrusted text and are only ever shown as plain labels.

use std::path::Path;

use egui::{
    ColorImage, CornerRadius, Image, Label, Rect, RichText, Sense, TextureHandle, TextureOptions,
    Ui, Vec2,
};

use crate::icons::Icon;
use crate::theme::Theme;
use crate::viewer::AudioCardPreview;

const COVER_EDGE: f32 = 320.0;
const PLACEHOLDER_EDGE: f32 = 200.0;
const MIN_COVER_EDGE: f32 = 120.0;
/// Height kept free under the cover for the three lines of text.
const CAPTION_HEIGHT: f32 = 96.0;
const RADIUS: u8 = 6;
const NOTE_SIZE: f32 = 64.0;

pub struct AudioUiState {
    /// Cover pixels waiting for the first frame, which turns them into `texture`.
    pending: Option<ColorImage>,
    texture: Option<TextureHandle>,
}

impl AudioUiState {
    #[must_use]
    pub fn new(preview: &mut AudioCardPreview) -> Self {
        // The broker guarantees `rgba.len() == width * height * 4`.
        let pending = preview.cover.as_mut().map(|pixels| {
            let size = [pixels.width as usize, pixels.height as usize];
            let rgba = std::mem::take(&mut pixels.rgba);
            ColorImage::from_rgba_unmultiplied(size, &rgba)
        });
        Self {
            pending,
            texture: None,
        }
    }
}

fn fallback_title(file_name: &str) -> String {
    Path::new(file_name).file_stem().map_or_else(
        || file_name.to_owned(),
        |stem| stem.to_string_lossy().into_owned(),
    )
}

pub fn show_audio_panel(
    ui: &mut Ui,
    theme: &Theme,
    card: &AudioCardPreview,
    file_name: &str,
    state: &mut AudioUiState,
) {
    if let Some(image) = state.pending.take() {
        state.texture = Some(ui.ctx().load_texture(
            "viewer_audio_cover",
            image,
            TextureOptions::LINEAR,
        ));
    }
    let room = (ui.available_height() - CAPTION_HEIGHT)
        .max(MIN_COVER_EDGE)
        .min(ui.available_width());

    ui.vertical_centered(|ui| {
        if let Some(texture) = &state.texture {
            let natural = texture.resolution_vec2();
            let scale = COVER_EDGE.min(room) / natural.max_elem();
            let cover = Image::new((texture.id(), natural * scale));
            ui.add(cover.corner_radius(CornerRadius::same(RADIUS)));
        } else {
            let edge = Vec2::splat(PLACEHOLDER_EDGE.min(room));
            let (rect, _) = ui.allocate_exact_size(edge, Sense::hover());
            ui.painter()
                .rect_filled(rect, CornerRadius::same(RADIUS), theme.panel);
            let note = Rect::from_center_size(rect.center(), Vec2::splat(NOTE_SIZE));
            Icon::MusicNote
                .image(NOTE_SIZE, theme.text_2)
                .paint_at(ui, note);
        }
        ui.add_space(12.0);

        let title = card
            .title
            .clone()
            .unwrap_or_else(|| fallback_title(file_name));
        let title = RichText::new(title).size(20.0).strong().color(theme.text);
        ui.add(Label::new(title).wrap());
        if let Some(artist) = &card.artist {
            let artist = RichText::new(artist).size(13.0).color(theme.text_2);
            ui.add(Label::new(artist).wrap());
        }
        ui.label(
            RichText::new(card.format_label)
                .size(12.0)
                .color(theme.text_2),
        );
    });
}

#[cfg(test)]
mod tests {
    use anvilzip_sandbox::ImagePreviewPixels;
    use egui::{CentralPanel, Context, Pos2, RawInput, vec2};

    use super::*;
    use crate::theme::LIGHT;

    /// Size the panel takes inside a card `width` wide.
    fn panel_size(mut card: AudioCardPreview, width: f32) -> Vec2 {
        let ctx = Context::default();
        LIGHT.apply_to_ctx(&ctx, false);
        let mut state = AudioUiState::new(&mut card);
        let mut used = Vec2::ZERO;
        for _ in 0..3 {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900.0, 900.0))),
                ..RawInput::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                CentralPanel::default().show(ui, |ui| {
                    ui.allocate_ui(vec2(width, 600.0), |ui| {
                        ui.set_width(width);
                        show_audio_panel(ui, &LIGHT, &card, "song.mp3", &mut state);
                        used = ui.min_rect().size();
                    });
                });
            });
            output.textures_delta.clear();
        }
        used
    }

    fn card(cover: Option<ImagePreviewPixels>, title: Option<String>) -> AudioCardPreview {
        AudioCardPreview {
            format_label: "MP3 Audio",
            title,
            artist: Some("Artist ".repeat(30)),
            cover,
        }
    }

    #[test]
    fn long_tags_wrap_and_the_cover_fits_its_box() {
        let wide = ImagePreviewPixels {
            width: 800,
            height: 400,
            source_width: 800,
            source_height: 400,
            rgba: vec![255; 800 * 400 * 4],
        };
        let title = Some("Title ".repeat(40));
        let with_cover = panel_size(card(Some(wide), title.clone()), 440.0);
        let without = panel_size(card(None, title), 440.0);
        for used in [with_cover, without] {
            assert!(used.x <= 440.5, "{used:?}");
        }
        // A 2:1 cover in the 320 px box is 160 px high, lower than the 200 px placeholder.
        assert!(
            (without.y - with_cover.y - 40.0).abs() < 1.0,
            "{with_cover:?} {without:?}"
        );
    }

    #[test]
    fn a_missing_title_falls_back_to_the_file_name() {
        assert_eq!(fallback_title("01 - Intro.flac"), "01 - Intro");
        assert_eq!(fallback_title(".mp3"), ".mp3");
    }
}
