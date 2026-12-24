use std::collections::{HashMap, HashSet, VecDeque};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirType {
    Fixed,
    Scalable,
    Threshold,
}

#[derive(Debug, Clone)]
struct ThemeDir {
    subdir: String,
    size: u32,
    scale: u32,
    kind: DirType,
    min_size: u32,
    max_size: u32,
    threshold: u32,
}

impl ThemeDir {
    fn matches_size(&self, target_px: u32) -> bool {
        let effective = self.size.saturating_mul(self.scale);
        match self.kind {
            DirType::Fixed => effective == target_px,
            DirType::Scalable => {
                let min = self.min_size.saturating_mul(self.scale);
                let max = self.max_size.saturating_mul(self.scale);
                target_px >= min && target_px <= max
            }
            DirType::Threshold => {
                let delta = self.threshold.saturating_mul(self.scale);
                target_px >= effective.saturating_sub(delta)
                    && target_px <= effective.saturating_add(delta)
            }
        }
    }

    fn size_distance(&self, target_px: u32) -> u32 {
        match self.kind {
            DirType::Fixed => self.size.saturating_mul(self.scale).abs_diff(target_px),
            DirType::Scalable => range_distance(
                target_px,
                self.min_size.saturating_mul(self.scale),
                self.max_size.saturating_mul(self.scale),
            ),
            DirType::Threshold => {
                let effective = self.size.saturating_mul(self.scale);
                let delta = self.threshold.saturating_mul(self.scale);
                range_distance(
                    target_px,
                    effective.saturating_sub(delta),
                    effective.saturating_add(delta),
                )
            }
        }
    }
}

const fn range_distance(value: u32, min: u32, max: u32) -> u32 {
    if value < min {
        min - value
    } else if value > max {
        value - max
    } else {
        0
    }
}

#[derive(Debug, Clone)]
pub(super) struct ParsedTheme {
    pub(super) inherits: Vec<String>,
    dirs: Vec<ThemeDir>,
    roots: Vec<PathBuf>,
}

pub(super) struct ThemeIndex {
    base_dirs: Vec<PathBuf>,
    themes: HashMap<String, ParsedTheme>,
    active_chain: Vec<String>,
    last_dark: Option<bool>,
}

impl ThemeIndex {
    pub(super) fn new() -> Self {
        Self {
            base_dirs: icon_base_dirs(),
            themes: HashMap::new(),
            active_chain: Vec::new(),
            last_dark: None,
        }
    }

    pub(super) fn ensure_theme_chain(&mut self, dark_mode: bool) {
        if self.last_dark == Some(dark_mode) && !self.active_chain.is_empty() {
            return;
        }
        self.last_dark = Some(dark_mode);
        let seeds = detect_active_themes(dark_mode);
        let mut chain = Vec::new();
        let mut visited = HashSet::new();
        let mut queue: VecDeque<String> = seeds.into_iter().collect();

        while let Some(name) = queue.pop_front() {
            if !visited.insert(name.clone()) {
                continue;
            }
            if let Some(theme) = self.load_theme(&name) {
                for parent in &theme.inherits {
                    if !visited.contains(parent) {
                        queue.push_back(parent.clone());
                    }
                }
                chain.push(name);
            }
        }
        if !visited.contains("hicolor") && self.load_theme("hicolor").is_some() {
            chain.push("hicolor".to_owned());
        }
        self.active_chain = chain;
    }

    pub(super) fn lookup(&self, name: &str, target_px: u32) -> Option<PathBuf> {
        let mut best: Option<(u32, u8, PathBuf)> = None;
        for theme_name in &self.active_chain {
            let Some(theme) = self.themes.get(theme_name) else {
                continue;
            };
            if let Some(exact) = find_exact_match(theme, name, target_px) {
                return Some(exact);
            }
            if let Some((dist, rank, path)) = find_closest_match(theme, name, target_px) {
                let replace = best
                    .as_ref()
                    .is_none_or(|(b_dist, b_rank, _)| (dist, rank) < (*b_dist, *b_rank));
                if replace {
                    best = Some((dist, rank, path));
                }
            }
        }
        if let Some((_, _, path)) = best {
            return Some(path);
        }
        for ext in ["png", "svg", "xpm"] {
            let candidate = Path::new("/usr/share/pixmaps").join(format!("{name}.{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    fn load_theme(&mut self, theme_name: &str) -> Option<&ParsedTheme> {
        if !self.themes.contains_key(theme_name) {
            let parsed = parse_theme_from_bases(&self.base_dirs, theme_name)?;
            self.themes.insert(theme_name.to_owned(), parsed);
        }
        self.themes.get(theme_name)
    }
}

fn find_exact_match(theme: &ParsedTheme, icon_name: &str, target_px: u32) -> Option<PathBuf> {
    for dir in &theme.dirs {
        if !dir.matches_size(target_px) {
            continue;
        }
        if let Some(path) = probe_icon_file(&theme.roots, &dir.subdir, icon_name) {
            return Some(path);
        }
    }
    None
}

fn find_closest_match(
    theme: &ParsedTheme,
    icon_name: &str,
    target_px: u32,
) -> Option<(u32, u8, PathBuf)> {
    let mut best: Option<(u32, u8, PathBuf)> = None;
    for dir in &theme.dirs {
        let dist = dir.size_distance(target_px);
        let rank = u8::from(dir.kind != DirType::Scalable);
        if best
            .as_ref()
            .is_some_and(|(b_dist, b_rank, _)| (dist, rank) >= (*b_dist, *b_rank))
        {
            continue;
        }
        if let Some(path) = probe_icon_file(&theme.roots, &dir.subdir, icon_name) {
            best = Some((dist, rank, path));
        }
    }
    best
}

fn probe_icon_file(roots: &[PathBuf], subdir: &str, icon_name: &str) -> Option<PathBuf> {
    for root in roots {
        let base = root.join(subdir);
        for ext in ["png", "svg"] {
            let path = base.join(format!("{icon_name}.{ext}"));
            if path.is_file() {
                return Some(path);
            }
        }
    }
    None
}

fn icon_base_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = dirs::home_dir() {
        dirs.push(home.join(".icons"));
    }
    if let Ok(xdg_data_home) = env::var("XDG_DATA_HOME")
        && !xdg_data_home.is_empty()
    {
        dirs.push(PathBuf::from(xdg_data_home).join("icons"));
    } else if let Some(data_dir) = dirs::data_dir() {
        dirs.push(data_dir.join("icons"));
    }
    let data_dirs = env::var("XDG_DATA_DIRS")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".to_owned());
    for entry in data_dirs.split(':').filter(|s| !s.is_empty()) {
        dirs.push(PathBuf::from(entry).join("icons"));
    }
    dirs
}

fn detect_active_themes(dark_mode: bool) -> Vec<String> {
    let mut seeds = Vec::new();
    if let Some(config_dir) = dirs::config_dir() {
        if let Some(kde_theme) = read_ini_value(&config_dir.join("kdeglobals"), "Icons", "Theme") {
            push_unique(&mut seeds, &kde_theme);
        }
        for gtk in ["gtk-4.0/settings.ini", "gtk-3.0/settings.ini"] {
            if let Some(gtk_theme) =
                read_ini_value(&config_dir.join(gtk), "Settings", "gtk-icon-theme-name")
            {
                push_unique(&mut seeds, &gtk_theme);
            }
        }
    }
    if dark_mode && let Some(first) = seeds.first().cloned() {
        if first.eq_ignore_ascii_case("breeze") {
            seeds.insert(0, "breeze-dark".to_owned());
        } else if first.eq_ignore_ascii_case("Papirus") {
            seeds.insert(0, "Papirus-Dark".to_owned());
        }
    }
    if let Ok(desktop) = env::var("XDG_CURRENT_DESKTOP") {
        let lower = desktop.to_ascii_lowercase();
        if lower.contains("kde") {
            push_unique(&mut seeds, if dark_mode { "breeze-dark" } else { "breeze" });
        } else if lower.contains("ubuntu") {
            push_unique(&mut seeds, "Yaru");
        } else if lower.contains("gnome") {
            push_unique(&mut seeds, "Adwaita");
        }
    }
    for fallback in ["Adwaita", "breeze", "Papirus", "Yaru", "hicolor"] {
        push_unique(&mut seeds, fallback);
    }
    seeds
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    let trimmed = item.trim().trim_matches('"');
    if !trimmed.is_empty() && !list.iter().any(|existing| existing == trimmed) {
        list.push(trimmed.to_owned());
    }
}

fn parse_theme_from_bases(base_dirs: &[PathBuf], theme_name: &str) -> Option<ParsedTheme> {
    let mut roots = Vec::new();
    let mut index_content = None;
    for base in base_dirs {
        let root = base.join(theme_name);
        if root.is_dir() {
            if index_content.is_none() {
                let index_path = root.join("index.theme");
                if let Ok(content) = fs::read_to_string(&index_path) {
                    index_content = Some(content);
                }
            }
            roots.push(root);
        }
    }
    let content = index_content?;
    Some(parse_index_theme(&content, roots))
}

fn parse_index_theme(content: &str, roots: Vec<PathBuf>) -> ParsedTheme {
    let mut sections: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut current_section = String::new();

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(sec) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            current_section = sec.trim().to_owned();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            sections
                .entry(current_section.clone())
                .or_default()
                .insert(k.trim().to_owned(), v.trim().to_owned());
        }
    }

    let header = sections.get("Icon Theme");
    let inherits = split_csv(header, "Inherits");
    let dir_names = split_csv(header, "Directories");

    let mut dirs = Vec::new();
    for subdir in dir_names {
        let Some(meta) = sections.get(&subdir) else {
            continue;
        };
        let Some(size) = meta.get("Size").and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let scale = meta
            .get("Scale")
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(1);
        let kind = match meta.get("Type").map(String::as_str) {
            Some("Fixed") => DirType::Fixed,
            Some("Scalable") => DirType::Scalable,
            _ => DirType::Threshold,
        };
        let min_size = meta
            .get("MinSize")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(size);
        let max_size = meta
            .get("MaxSize")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(size);
        let threshold = meta
            .get("Threshold")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(2);
        dirs.push(ThemeDir {
            subdir,
            size,
            scale,
            kind,
            min_size,
            max_size,
            threshold,
        });
    }

    ParsedTheme {
        inherits,
        dirs,
        roots,
    }
}

fn split_csv(section: Option<&HashMap<String, String>>, key: &str) -> Vec<String> {
    section
        .and_then(|h| h.get(key))
        .map(|s| {
            s.split(',')
                .map(|p| p.trim().to_owned())
                .filter(|p| !p.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn read_ini_value(path: &Path, section: &str, key: &str) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    let mut in_section = false;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(sec) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            in_section = sec.trim().eq_ignore_ascii_case(section);
            continue;
        }
        if in_section
            && let Some((k, v)) = line.split_once('=')
            && k.trim().eq_ignore_ascii_case(key)
        {
            let value = v.trim().trim_matches('"');
            if !value.is_empty() {
                return Some(value.to_owned());
            }
        }
    }
    None
}
