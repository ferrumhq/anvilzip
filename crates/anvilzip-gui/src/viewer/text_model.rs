#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VisualRow {
    pub line_no: Option<usize>,
    pub start: usize,
    pub end: usize,
    pub line_idx: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextMatch {
    pub start: usize,
    pub end: usize,
    pub line_idx: usize,
}

#[must_use]
pub fn split_line_ranges(content: &str) -> Vec<(usize, usize)> {
    if content.is_empty() {
        return Vec::new();
    }
    let mut ranges = Vec::new();
    let mut start = 0usize;
    for (idx, byte) in content.bytes().enumerate() {
        if byte == b'\n' {
            let end = if idx > start && content.as_bytes()[idx - 1] == b'\r' {
                idx - 1
            } else {
                idx
            };
            ranges.push((start, end));
            start = idx + 1;
        }
    }
    if start <= content.len() {
        let mut end = content.len();
        if end > start && content.as_bytes()[end - 1] == b'\r' {
            end -= 1;
        }
        ranges.push((start, end));
    }
    ranges
}

pub fn build_wrapped_rows(
    content: &str,
    line_ranges: &[(usize, usize)],
    cols: usize,
    out: &mut Vec<VisualRow>,
) {
    let cols = cols.max(20);
    out.clear();
    for (line_idx, &(start, end)) in line_ranges.iter().enumerate() {
        let line = &content[start..end];
        if line.is_empty() {
            out.push(VisualRow {
                line_no: Some(line_idx + 1),
                start,
                end,
                line_idx,
            });
            continue;
        }
        let mut seg_start = 0usize;
        let mut count = 0usize;
        let mut first = true;
        for (idx, _) in line.char_indices() {
            if count == cols {
                out.push(VisualRow {
                    line_no: first.then_some(line_idx + 1),
                    start: start + seg_start,
                    end: start + idx,
                    line_idx,
                });
                seg_start = idx;
                count = 0;
                first = false;
            }
            count += 1;
        }
        out.push(VisualRow {
            line_no: first.then_some(line_idx + 1),
            start: start + seg_start,
            end,
            line_idx,
        });
    }
}

pub fn find_line_matches(
    line: &str,
    query: &str,
    line_start: usize,
    line_idx: usize,
    out: &mut Vec<TextMatch>,
) {
    if query.is_empty() || line.is_empty() {
        return;
    }
    if query.is_ascii() {
        let needle = query.as_bytes();
        let hay = line.as_bytes();
        if hay.len() < needle.len() {
            return;
        }
        let mut i = 0;
        while i + needle.len() <= hay.len() {
            if hay[i..i + needle.len()].eq_ignore_ascii_case(needle) {
                out.push(TextMatch {
                    start: line_start + i,
                    end: line_start + i + needle.len(),
                    line_idx,
                });
                i += needle.len();
            } else {
                i += 1;
            }
        }
        return;
    }

    let query_lower = query.to_lowercase();
    let query_chars = query_lower.chars().count();
    let char_starts: Vec<usize> = line.char_indices().map(|(i, _)| i).collect();
    let mut idx = 0;
    while idx + query_chars <= char_starts.len() {
        let byte_start = char_starts[idx];
        let byte_end = char_starts
            .get(idx + query_chars)
            .copied()
            .unwrap_or(line.len());
        if line[byte_start..byte_end].to_lowercase() == query_lower {
            out.push(TextMatch {
                start: line_start + byte_start,
                end: line_start + byte_end,
                line_idx,
            });
            idx += query_chars;
        } else {
            idx += 1;
        }
    }
}
