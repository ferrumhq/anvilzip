//! Per-user integration on Linux: default applications in `mimeapps.list` and, for a build that
//! did not come from a package, its own application entry and menu files.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use anvilzip_types::{AnvilZipError, Result};

use super::linux_files::{
    DESKTOP_ID, LinuxFile, desktop_entry, menu_files, mime_types, nemo_action_path,
};
use super::{CONTEXT_MENU_ITEMS, FORMAT_ASSOC_GROUPS, IntegrationApplyReport, IntegrationConfig};

const DEFAULTS: &str = "[Default Applications]";
const ADDED: &str = "[Added Associations]";
const REMOVED: &str = "[Removed Associations]";
const ICON: &[u8] = include_bytes!("../../../../packaging/icons/anvilzip.png");
const ICON_PATH: &str = "icons/hicolor/256x256/apps/anvilzip.png";

/// Where this user's files are and what the entries in them have to run.
pub(super) struct Session {
    exec: String,
    /// Installed by a package, which brings the application entry and the menus.
    pub(super) packaged: bool,
    config_home: PathBuf,
    data_home: PathBuf,
}

fn invalid(message: &str) -> AnvilZipError {
    AnvilZipError::Io(io::Error::new(io::ErrorKind::InvalidInput, message))
}

fn xdg_dir(value: Option<OsString>, home: &Path, fallback: &str) -> PathBuf {
    value
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .unwrap_or_else(|| home.join(fallback))
}

impl Session {
    pub(super) fn from_env(exe_path: &Path) -> Result<Self> {
        let home = env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute())
            .ok_or_else(|| invalid("HOME is not set"))?;
        // An AppImage runs from a temporary mount, so the entries have to name the image. The
        // variables are inherited, so they count only if this program is inside that mount.
        let image = env::var_os("APPIMAGE")
            .zip(env::var_os("APPDIR"))
            .filter(|(_, mount)| exe_path.starts_with(mount))
            .map(|(image, _)| PathBuf::from(image));
        let packaged = image.is_none()
            && exe_path.parent() == Some(Path::new("/usr/bin"))
            && Path::new("/usr/share/applications")
                .join(DESKTOP_ID)
                .is_file();
        let program = image.as_deref().unwrap_or(exe_path);
        let exec = program
            .to_str()
            .filter(|path| !path.is_empty() && !path.contains(['\n', '\r', '\0']))
            .ok_or_else(|| invalid("the program path cannot be written to a desktop entry"))?;
        Ok(Self {
            exec: exec.to_owned(),
            packaged,
            config_home: xdg_dir(env::var_os("XDG_CONFIG_HOME"), &home, ".config"),
            data_home: xdg_dir(env::var_os("XDG_DATA_HOME"), &home, ".local/share"),
        })
    }

    fn mimeapps_path(&self) -> PathBuf {
        self.config_home.join("mimeapps.list")
    }

    fn read_mimeapps(&self) -> Result<String> {
        match fs::read_to_string(self.mimeapps_path()) {
            Ok(content) => Ok(content),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            Err(err) => Err(AnvilZipError::Io(err)),
        }
    }

    pub(super) fn query(&self) -> Result<IntegrationConfig> {
        let content = self.read_mimeapps()?;
        let mut config = IntegrationConfig::empty();
        config.associated_formats = FORMAT_ASSOC_GROUPS
            .iter()
            .filter(|group| is_default_for(&content, mime_types(group.id)))
            .map(|group| group.id.to_owned())
            .collect();
        if !self.packaged {
            config.context_menu_items = CONTEXT_MENU_ITEMS
                .iter()
                .filter(|item| self.user_path(&nemo_action_path(item.id)).is_file())
                .map(|item| item.id.to_owned())
                .collect();
            config.context_menu_enabled = !config.context_menu_items.is_empty();
        }
        Ok(config)
    }

    /// Where a file listed relative to an installation prefix goes for this user.
    fn user_path(&self, relative: &str) -> PathBuf {
        self.data_home
            .join(relative.strip_prefix("share/").unwrap_or(relative))
    }

    pub(super) fn apply(&self, config: &IntegrationConfig) -> Result<IntegrationApplyReport> {
        let menu_items = if config.context_menu_enabled && !self.packaged {
            menu_files(&self.exec, |id| config.context_menu_items.contains(id))
        } else {
            Vec::new()
        };
        let context_menu_count = if menu_items.is_empty() {
            0
        } else {
            config.context_menu_items.len()
        };

        // Removing first also clears what a portable build left before a package was installed,
        // which would otherwise take precedence over the package's files.
        self.remove_user_files()?;
        if !self.packaged && (!config.associated_formats.is_empty() || !menu_items.is_empty()) {
            self.write_user_file(&desktop_entry(&self.exec))?;
            write_replacing(&self.data_home.join(ICON_PATH), ICON, false)?;
        }
        for menu in &menu_items {
            self.write_user_file(menu)?;
        }

        let before = self.read_mimeapps()?;
        let mut content = before.clone();
        let mut associated_count = 0;
        for group in FORMAT_ASSOC_GROUPS {
            let types = mime_types(group.id);
            if types.is_empty() {
                continue;
            }
            if config.associated_formats.contains(group.id) {
                content = set_app(&content, types, true);
                associated_count += 1;
            } else if is_default_for(&content, types) {
                content = set_app(&content, types, false);
            }
        }
        if content != before {
            write_replacing(&self.mimeapps_path(), content.as_bytes(), false)?;
        }

        Ok(IntegrationApplyReport {
            associated_count,
            context_menu_count,
            path_changed: false,
        })
    }

    pub(super) fn remove_all(&self) -> Result<()> {
        self.remove_user_files()?;
        let before = self.read_mimeapps()?;
        let content = FORMAT_ASSOC_GROUPS
            .iter()
            .fold(before.clone(), |content, group| {
                set_app(&content, mime_types(group.id), false)
            });
        if content != before {
            write_replacing(&self.mimeapps_path(), content.as_bytes(), false)?;
        }
        Ok(())
    }

    fn write_user_file(&self, file: &LinuxFile) -> Result<()> {
        write_replacing(
            &self.user_path(&file.relative_path),
            file.contents.as_bytes(),
            file.executable,
        )
    }

    fn remove_user_files(&self) -> Result<()> {
        let entry = desktop_entry(&self.exec);
        let menus = menu_files(&self.exec, |_| true);
        let paths = menus
            .iter()
            .chain([&entry])
            .map(|file| self.user_path(&file.relative_path))
            .chain([self.data_home.join(ICON_PATH)]);
        for path in paths {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(AnvilZipError::Io(err)),
            }
        }
        Ok(())
    }
}

/// Writes a sibling temporary file and renames it over `path`.
pub(super) fn write_replacing(path: &Path, contents: &[u8], executable: bool) -> Result<()> {
    let parent = path.parent().ok_or_else(|| invalid("path has no parent"))?;
    fs::create_dir_all(parent)?;
    let mut temp_name = path.file_name().unwrap_or_default().to_os_string();
    temp_name.push(".anvilzip-new");
    let temp = parent.join(temp_name);
    let mut file = fs::File::create(&temp)?;
    file.write_all(contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if executable { 0o755 } else { 0o644 };
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _: bool = executable;
    drop(file);
    fs::rename(&temp, path)?;
    Ok(())
}

fn key_of(line: &str) -> Option<&str> {
    line.split_once('=').map(|(key, _)| key.trim())
}

/// Line numbers of the keys of `section`, if the file has that section.
fn section_range(lines: &[String], section: &str) -> Option<std::ops::Range<usize>> {
    let start = lines.iter().position(|line| line.trim() == section)? + 1;
    let end = lines[start..]
        .iter()
        .position(|line| line.trim_start().starts_with('['))
        .map_or(lines.len(), |offset| start + offset);
    Some(start..end)
}

/// Whether `AnvilZip` is the first default application listed for every type.
fn is_default_for(content: &str, types: &[&str]) -> bool {
    let lines: Vec<String> = content.lines().map(str::to_owned).collect();
    let Some(range) = section_range(&lines, DEFAULTS) else {
        return false;
    };
    !types.is_empty()
        && types.iter().all(|mime| {
            lines[range.clone()]
                .iter()
                .find(|line| key_of(line) == Some(mime))
                .and_then(|line| line.split_once('='))
                .is_some_and(|(_, apps)| apps.split(';').next() == Some(DESKTOP_ID))
        })
}

/// Puts `AnvilZip` in front of the other applications for `types`, or takes it out. The others
/// keep their order, so what opened a type before is back after taking it out.
fn set_app(content: &str, types: &[&str], enabled: bool) -> String {
    let mut lines: Vec<String> = content.lines().map(str::to_owned).collect();
    for mime in types {
        set_in_section(&mut lines, DEFAULTS, mime, enabled);
        set_in_section(&mut lines, ADDED, mime, enabled);
        if enabled {
            set_in_section(&mut lines, REMOVED, mime, false);
        }
    }
    let mut result = lines.join("\n");
    if !result.is_empty() {
        result.push('\n');
    }
    result
}

fn set_in_section(lines: &mut Vec<String>, section: &str, mime: &str, enabled: bool) {
    let range = match section_range(lines, section) {
        Some(range) => range,
        None if enabled => {
            if lines.last().is_some_and(|line| !line.is_empty()) {
                lines.push(String::new());
            }
            lines.push(section.to_owned());
            lines.len()..lines.len()
        }
        None => return,
    };
    let found = range.clone().find(|&i| key_of(&lines[i]) == Some(mime));
    let listed: Vec<&str> = found
        .and_then(|i| lines[i].split_once('='))
        .map(|(_, apps)| apps.split(';').filter(|app| !app.is_empty()).collect())
        .unwrap_or_default();
    if !enabled && !listed.contains(&DESKTOP_ID) {
        return;
    }
    let mut apps: Vec<&str> = listed
        .into_iter()
        .filter(|app| *app != DESKTOP_ID)
        .collect();
    if enabled {
        apps.insert(0, DESKTOP_ID);
    }
    let line = (!apps.is_empty()).then(|| format!("{mime}={};", apps.join(";")));
    match (found, line) {
        (Some(i), Some(line)) => lines[i] = line,
        (Some(i), None) => {
            lines.remove(i);
        }
        (None, Some(line)) => {
            // Before the blank lines that separate this section from the next one.
            let mut at = range.end;
            while at > range.start && lines[at - 1].trim().is_empty() {
                at -= 1;
            }
            lines.insert(at, line);
        }
        (None, None) => {}
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn session(root: &Path, packaged: bool) -> Session {
        Session {
            exec: "/opt/Anvil Zip/anvilzip".to_owned(),
            packaged,
            config_home: root.join("config"),
            data_home: root.join("data"),
        }
    }

    #[test]
    fn taking_anvilzip_out_brings_the_earlier_default_back() {
        let before = "[Default Applications]\n\
                      application/zip=org.gnome.FileRoller.desktop;\n\
                      text/plain=gedit.desktop\n\n\
                      [Added Associations]\n\
                      text/plain=gedit.desktop;\n";
        let enabled = set_app(before, &["application/zip"], true);
        assert!(is_default_for(&enabled, &["application/zip"]));
        assert!(enabled.contains("application/zip=anvilzip.desktop;org.gnome.FileRoller.desktop;"));
        assert!(enabled.contains("text/plain=gedit.desktop\n\n[Added Associations]"));

        let disabled = set_app(&enabled, &["application/zip"], false);
        assert_eq!(disabled, before);
    }

    #[test]
    fn a_portable_build_writes_and_removes_its_own_files() {
        let tmp = TempDir::new().expect("temp dir");
        let portable = session(tmp.path(), false);
        let mut config = IntegrationConfig::recommended_defaults();
        config.start_menu_shortcut = false;

        let report = portable.apply(&config).expect("apply");
        assert_eq!(report.context_menu_count, 6);
        assert_eq!(report.associated_count, 8);

        let entry = fs::read_to_string(tmp.path().join("data/applications/anvilzip.desktop"))
            .expect("entry");
        assert!(entry.contains("Exec=\"/opt/Anvil Zip/anvilzip\" %F\n"));
        for path in [
            "data/kio/servicemenus/anvilzip-archives.desktop",
            "data/kio/servicemenus/anvilzip-files.desktop",
            "data/nemo/actions/anvilzip-extract_here.nemo_action",
            "data/nautilus-python/extensions/anvilzip.py",
            "data/icons/hicolor/256x256/apps/anvilzip.png",
        ] {
            assert!(tmp.path().join(path).is_file(), "{path}");
        }

        let state = portable.query().expect("query");
        assert_eq!(state.associated_formats, config.associated_formats);
        assert_eq!(state.context_menu_items, config.context_menu_items);

        portable.remove_all().expect("remove");
        assert_eq!(portable.query().expect("query"), IntegrationConfig::empty());
        assert!(
            !tmp.path()
                .join("data/applications/anvilzip.desktop")
                .exists()
        );
        assert!(
            !tmp.path()
                .join("data/nautilus-python/extensions/anvilzip.py")
                .exists()
        );
    }

    #[test]
    fn a_packaged_build_only_edits_the_default_applications() {
        let tmp = TempDir::new().expect("temp dir");
        let packaged = session(tmp.path(), true);
        let report = packaged
            .apply(&IntegrationConfig::recommended_defaults())
            .expect("apply");
        assert_eq!(report.context_menu_count, 0);
        assert!(!tmp.path().join("data").exists());
        assert!(tmp.path().join("config/mimeapps.list").is_file());
    }
}
