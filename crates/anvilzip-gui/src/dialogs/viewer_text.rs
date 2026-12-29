use std::time::{Duration, Instant};

use egui::text::LayoutJob;
use egui::{
    Align, Context, CornerRadius, FontId, Frame, Key, Layout, Margin, RichText, ScrollArea, Stroke,
    TextEdit, TextFormat, Ui,
};

use crate::fs_model::format_size;
use crate::icons::Icon;
use crate::theme::Theme;
use crate::ui::controls::secondary_button;
use crate::viewer::TextPreview;
use crate::viewer::text_model::{
    TextMatch, VisualRow, build_wrapped_rows, find_line_matches, split_line_ranges,
};

const COPY_FEEDBACK_DURATION: Duration = Duration::from_secs(2);
const MIN_VIEWPORT_HEIGHT: f32 = 96.0;
const TEXT_FONT_SIZE: f32 = 12.5;

pub struct TextUiState {
    line_ranges: Vec<(usize, usize)>,
    word_wrap: bool,
    wrap_cols: usize,
    wrapped_rows: Vec<VisualRow>,
    search_open: bool,
    search_query: String,
    last_query: String,
    focus_search: bool,
    matches: Vec<TextMatch>,
    active_match: usize,
    scroll_to_row: Option<usize>,
    copied_until: Option<Instant>,
}

impl TextUiState {
    #[must_use]
    pub fn new(content: &str) -> Self {
        let line_ranges = split_line_ranges(content);
        Self {
            line_ranges,
            word_wrap: false,
            wrap_cols: 0,
            wrapped_rows: Vec::new(),
            search_open: false,
            search_query: String::new(),
            last_query: String::new(),
            focus_search: false,
            matches: Vec::new(),
            active_match: 0,
            scroll_to_row: None,
            copied_until: None,
        }
    }

    #[must_use]
    pub const fn is_search_open(&self) -> bool {
        self.search_open
    }

    pub fn close_search(&mut self) {
        self.search_open = false;
        self.search_query.clear();
        self.last_query.clear();
        self.matches.clear();
        self.active_match = 0;
    }

    fn refresh_matches(&mut self, content: &str) {
        if self.search_query == self.last_query {
            return;
        }
        self.last_query.clone_from(&self.search_query);
        self.matches.clear();
        self.active_match = 0;

        let query = self.search_query.as_str();
        if query.is_empty() {
            return;
        }
        for (line_idx, &(start, end)) in self.line_ranges.iter().enumerate() {
            find_line_matches(
                &content[start..end],
                query,
                start,
                line_idx,
                &mut self.matches,
            );
        }
        if !self.matches.is_empty() {
            self.queue_scroll_to_active_match();
        }
    }

    fn step_match(&mut self, forward: bool) {
        if self.matches.is_empty() {
            return;
        }
        let len = self.matches.len();
        self.active_match = if forward {
            (self.active_match + 1) % len
        } else {
            (self.active_match + len - 1) % len
        };
        self.queue_scroll_to_active_match();
    }

    fn queue_scroll_to_active_match(&mut self) {
        let Some(m) = self.matches.get(self.active_match) else {
            return;
        };
        let row = if self.word_wrap && !self.wrapped_rows.is_empty() {
            self.wrapped_rows
                .iter()
                .position(|r| r.line_idx == m.line_idx && m.start >= r.start && m.start <= r.end)
                .unwrap_or(m.line_idx)
        } else {
            m.line_idx
        };
        self.scroll_to_row = Some(row);
    }

    fn ensure_wrapped_rows(&mut self, content: &str, cols: usize) {
        let cols = cols.max(20);
        if self.wrap_cols == cols && !self.wrapped_rows.is_empty() {
            return;
        }
        self.wrap_cols = cols;
        build_wrapped_rows(content, &self.line_ranges, cols, &mut self.wrapped_rows);
    }
}

pub fn show_text_panel(
    ui: &mut Ui,
    ctx: &Context,
    theme: &Theme,
    text: &TextPreview,
    total_bytes: u64,
    state: &mut TextUiState,
) {
    let find_pressed =
        ctx.input(|i| (i.modifiers.command || i.modifiers.ctrl) && i.key_pressed(Key::F));
    if find_pressed {
        state.search_open = true;
        state.focus_search = true;
    }

    ui.horizontal(|ui| {
        let tick = state.word_wrap.then_some(Icon::Check);
        if secondary_button(ui, theme, "Word wrap", tick).clicked() {
            state.word_wrap = !state.word_wrap;
            state.wrap_cols = 0;
        }
        let copied = state
            .copied_until
            .is_some_and(|until| Instant::now() < until);
        if copied {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        let copy_label = if copied { "Copied" } else { "Copy all" };
        if secondary_button(ui, theme, copy_label, None).clicked() {
            ctx.copy_text(text.content.clone());
            state.copied_until = Some(Instant::now() + COPY_FEEDBACK_DURATION);
        }
        if secondary_button(ui, theme, "Find (Ctrl+F)", None).clicked() {
            state.search_open = !state.search_open;
            if state.search_open {
                state.focus_search = true;
            } else {
                state.close_search();
            }
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(
                RichText::new(format!("{} line(s)", text.line_count))
                    .size(12.0)
                    .color(theme.text_2),
            );
        });
    });

    if state.search_open {
        ui.add_space(6.0);
        show_search_bar(ui, theme, &text.content, state);
    }

    if text.truncated {
        ui.add_space(6.0);
        Frame::NONE
            .fill(theme.footer)
            .stroke(Stroke::new(1.0, theme.line_strong))
            .corner_radius(CornerRadius::same(4))
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.add(Icon::Info.image(14.0, theme.accent));
                    ui.label(
                        RichText::new(format!(
                            "Showing first 2 MiB of {}",
                            format_size(total_bytes)
                        ))
                        .size(12.0)
                        .color(theme.text),
                    );
                });
            });
    }

    ui.add_space(8.0);
    render_text_viewport(ui, theme, text, state);
}

fn show_search_bar(ui: &mut Ui, theme: &Theme, content: &str, state: &mut TextUiState) {
    ui.horizontal(|ui| {
        let resp = ui.add(
            TextEdit::singleline(&mut state.search_query)
                .hint_text("Find in file...")
                .desired_width(240.0),
        );
        if state.focus_search {
            resp.request_focus();
            state.focus_search = false;
        }
        state.refresh_matches(content);

        if resp.has_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            let shift = ui.input(|i| i.modifiers.shift);
            state.step_match(!shift);
        }

        let has_matches = !state.matches.is_empty();
        ui.add_enabled_ui(has_matches, |ui| {
            let prev = secondary_button(ui, theme, "Prev", None);
            if prev.on_disabled_hover_text("No matches").clicked() {
                state.step_match(false);
            }
            let next = secondary_button(ui, theme, "Next", None);
            if next.on_disabled_hover_text("No matches").clicked() {
                state.step_match(true);
            }
        });
        if !state.search_query.is_empty() {
            let status = if has_matches {
                format!("{} / {}", state.active_match + 1, state.matches.len())
            } else {
                "No matches".to_owned()
            };
            ui.label(RichText::new(status).size(12.0).color(theme.text_2));
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if secondary_button(ui, theme, "Close find", None).clicked() {
                state.close_search();
            }
        });
    });
}

fn render_text_viewport(ui: &mut Ui, theme: &Theme, text: &TextPreview, state: &mut TextUiState) {
    let font_id = FontId::monospace(TEXT_FONT_SIZE);
    let (char_w, row_height) = ui.fonts_mut(|f| {
        (
            f.glyph_width(&font_id, '0').max(7.0),
            f.row_height(&font_id),
        )
    });
    let digits = (text.line_count.max(1).ilog10() as usize + 1).max(3);
    #[allow(clippy::cast_precision_loss)]
    let gutter_w = (digits as f32 * char_w) + 14.0;

    let room = ui.available_height() - 2.0 * 6.0 - 2.0;
    Frame::NONE
        .fill(theme.panel)
        .stroke(Stroke::new(1.0, theme.line))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(8, 6))
        .show(ui, |ui| {
            let content_w = (ui.available_width() - gutter_w - 28.0).max(120.0);
            if state.word_wrap {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let cols = (content_w / char_w).floor().max(20.0) as usize;
                state.ensure_wrapped_rows(&text.content, cols);
            }

            let total_rows = if state.word_wrap {
                state.wrapped_rows.len()
            } else {
                state.line_ranges.len()
            };

            if total_rows == 0 {
                ui.set_min_height(48.0);
                ui.centered_and_justified(|ui| {
                    ui.label(RichText::new("(empty file)").color(theme.text_2));
                });
                return;
            }

            // Set zero row spacing before show_rows so ScrollArea computes exact virtual height.
            ui.spacing_mut().item_spacing.y = 0.0;
            ui.spacing_mut().interact_size.y = 0.0;

            let mut scroll = if state.word_wrap {
                ScrollArea::vertical()
            } else {
                ScrollArea::both()
            }
            .id_salt("viewer_text_scroll")
            .max_height(room.clamp(MIN_VIEWPORT_HEIGHT, 430.0))
            .min_scrolled_height(MIN_VIEWPORT_HEIGHT)
            .auto_shrink([false, true]);

            if let Some(target_row) = state.scroll_to_row.take() {
                #[allow(clippy::cast_precision_loss)]
                let offset_y = target_row.saturating_sub(4) as f32 * row_height;
                scroll = scroll.vertical_scroll_offset(offset_y);
            }

            scroll.show_rows(ui, row_height, total_rows, |ui, row_range| {
                ui.style_mut().interaction.selectable_labels = true;
                for row_idx in row_range {
                    let row = if state.word_wrap {
                        state.wrapped_rows[row_idx]
                    } else {
                        let (start, end) = state.line_ranges[row_idx];
                        VisualRow {
                            line_no: Some(row_idx + 1),
                            start,
                            end,
                            line_idx: row_idx,
                        }
                    };
                    render_single_text_row(
                        ui,
                        theme,
                        &font_id,
                        gutter_w,
                        row_height,
                        &text.content,
                        row,
                        state,
                    );
                }
            });
        });
}

#[allow(clippy::too_many_arguments)]
fn render_single_text_row(
    ui: &mut Ui,
    theme: &Theme,
    font_id: &FontId,
    gutter_w: f32,
    row_height: f32,
    content: &str,
    row: VisualRow,
    state: &TextUiState,
) {
    ui.horizontal(|ui| {
        ui.set_height(row_height);
        ui.allocate_ui_with_layout(
            egui::vec2(gutter_w, row_height),
            Layout::right_to_left(Align::Center),
            |ui| {
                ui.add_space(6.0);
                if let Some(num) = row.line_no {
                    ui.label(
                        RichText::new(num.to_string())
                            .font(font_id.clone())
                            .color(theme.text_off),
                    );
                }
            },
        );
        ui.separator();
        let job = build_row_layout_job(theme, font_id, content, row, state);
        ui.add(egui::Label::new(job).selectable(true).extend());
    });
}

fn build_row_layout_job(
    theme: &Theme,
    font_id: &FontId,
    content: &str,
    row: VisualRow,
    state: &TextUiState,
) -> LayoutJob {
    let mut job = LayoutJob::default();
    let normal = TextFormat {
        font_id: font_id.clone(),
        color: theme.text,
        ..TextFormat::default()
    };
    let slice = &content[row.start..row.end];
    if state.matches.is_empty() {
        job.append(slice, 0.0, normal);
        return job;
    }

    let mut cursor = row.start;
    for (idx, m) in state.matches.iter().enumerate() {
        if m.line_idx < row.line_idx || m.end <= row.start {
            continue;
        }
        if m.line_idx > row.line_idx || m.start >= row.end {
            break;
        }
        let hi_start = m.start.max(row.start);
        let hi_end = m.end.min(row.end);
        if hi_start > cursor {
            job.append(&content[cursor..hi_start], 0.0, normal.clone());
        }
        let is_active = idx == state.active_match;
        let highlight = TextFormat {
            font_id: font_id.clone(),
            color: if is_active {
                theme.on_accent
            } else {
                theme.text
            },
            background: if is_active {
                theme.accent
            } else {
                theme.selected
            },
            ..TextFormat::default()
        };
        job.append(&content[hi_start..hi_end], 0.0, highlight);
        cursor = hi_end;
    }
    if cursor < row.end {
        job.append(&content[cursor..row.end], 0.0, normal);
    }
    job
}
