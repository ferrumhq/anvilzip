use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use anvilzip_sandbox::integration::LEGACY_CONTAINERS_ID;
use anvilzip_sandbox::{CONTEXT_MENU_ITEMS, FORMAT_ASSOC_GROUPS, IntegrationConfig};

use crate::viewer::VIEWER_WATCH_FLAG;

pub const ARGS_FILE_MAGIC: &[u8] = b"ANVILZIP-ARGS-V1\0";
const MAX_ARGS_FILE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupMode {
    SandboxWorker,
    ViewerWatch,
    ApplyIntegration {
        config: IntegrationConfig,
        keep_foreign: bool,
    },
    ListUnownedTypes {
        formats: BTreeSet<String>,
        output: PathBuf,
    },
    RemoveIntegration,
    /// Writes the files a Linux package installs; used by the packaging script.
    ExportLinuxFiles {
        prefix: PathBuf,
    },
    Cli,
    Gui(GuiLaunchAction),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuiLaunchAction {
    Default,
    SetupIntegration,
    OpenPaths(Vec<PathBuf>),
    ExtractHere(Vec<PathBuf>),
    ExtractToSubdir(Vec<PathBuf>),
    ExtractTo(PathBuf),
    AddInputs(Vec<PathBuf>),
    QuickZip(Vec<PathBuf>),
    TestArchives(Vec<PathBuf>),
}

/// Which dialog a standalone shell window is currently showing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandalonePhase {
    Add,
    Extract,
    Progress,
    Password,
    Error,
}

impl StandalonePhase {
    /// Width is fixed per phase; height is only the starting value until content is measured.
    #[must_use]
    pub const fn inner_size(self) -> [f32; 2] {
        match self {
            Self::Add => [800.0, 500.0],
            Self::Extract => [560.0, 420.0],
            Self::Progress => [480.0, 220.0],
            Self::Password => [420.0, 225.0],
            Self::Error => [460.0, 210.0],
        }
    }
}

impl GuiLaunchAction {
    #[must_use]
    pub const fn standalone_phase(&self) -> Option<StandalonePhase> {
        match self {
            Self::AddInputs(_) => Some(StandalonePhase::Add),
            Self::ExtractTo(_) => Some(StandalonePhase::Extract),
            Self::ExtractHere(_)
            | Self::ExtractToSubdir(_)
            | Self::QuickZip(_)
            | Self::TestArchives(_) => Some(StandalonePhase::Progress),
            Self::Default | Self::SetupIntegration | Self::OpenPaths(_) => None,
        }
    }

    #[must_use]
    pub const fn is_standalone_shell(&self) -> bool {
        self.standalone_phase().is_some()
    }

    #[must_use]
    pub const fn initial_window_size(&self) -> [f32; 2] {
        match self.standalone_phase() {
            Some(phase) => phase.inner_size(),
            None => [1120.0, 720.0],
        }
    }

    #[must_use]
    pub const fn min_window_size(&self) -> [f32; 2] {
        if self.is_standalone_shell() {
            [380.0, 180.0]
        } else {
            [720.0, 460.0]
        }
    }

    #[must_use]
    pub const fn initial_window_title(&self) -> &'static str {
        match self {
            Self::Default | Self::SetupIntegration | Self::OpenPaths(_) => "AnvilZip",
            Self::AddInputs(_) => "Add to archive \u{2014} AnvilZip",
            Self::ExtractTo(_) => "Extract \u{2014} AnvilZip",
            Self::ExtractHere(_) | Self::ExtractToSubdir(_) => "Extracting \u{2014} AnvilZip",
            Self::QuickZip(_) => "Creating archive \u{2014} AnvilZip",
            Self::TestArchives(_) => "Testing archive \u{2014} AnvilZip",
        }
    }
}

/// Classifies process arguments before initializing the GUI event loop.
///
/// # Errors
///
/// Returns a user-facing error message for malformed shell flags or unknown leading `-` options.
pub fn parse_startup_mode(args: &[OsString]) -> std::result::Result<StartupMode, String> {
    let Some(first) = args.get(1) else {
        return Ok(StartupMode::Gui(GuiLaunchAction::Default));
    };

    if first == anvilzip_sandbox::WORKER_FLAG {
        return Ok(StartupMode::SandboxWorker);
    }
    if first == VIEWER_WATCH_FLAG {
        return Ok(StartupMode::ViewerWatch);
    }

    if let Some(flag) = first.to_str() {
        if flag == "--apply-integration" {
            return parse_apply_integration_args(&args[2..]);
        }
        if flag == "--list-unowned-types" {
            return parse_list_unowned_types_args(&args[2..]);
        }
        if flag == "--remove-integration" {
            return parse_no_args(flag, &args[2..]).map(|()| StartupMode::RemoveIntegration);
        }
        if flag == "--export-linux-integration" {
            return parse_single_path_arg(flag, &args[2..])
                .map(|prefix| StartupMode::ExportLinuxFiles { prefix });
        }
        if flag == "--setup-integration" {
            return parse_no_args(flag, &args[2..])
                .map(|()| StartupMode::Gui(GuiLaunchAction::SetupIntegration));
        }
        if flag == "--args-file" {
            let path = parse_single_path_arg(flag, &args[2..])?;
            return parse_args_file(&path).map(StartupMode::Gui);
        }
        if let Some(action) = parse_shell_flag(flag, &args[2..]) {
            return action.map(StartupMode::Gui);
        }
    }

    if anvilzip_cli::is_cli_invocation(first) {
        return Ok(StartupMode::Cli);
    }

    if let Some(flag) = first.to_str().filter(|s| s.starts_with('-')) {
        return Err(format!(
            "unknown option `{flag}` (run `anvilzip --help` for usage, or pass `anvilzip --open <PATH>` for paths starting with `-`)"
        ));
    }

    if args.len() == 2 {
        Ok(StartupMode::Gui(GuiLaunchAction::OpenPaths(vec![
            PathBuf::from(first),
        ])))
    } else {
        let paths = args[1..].iter().map(PathBuf::from).collect();
        Ok(StartupMode::Gui(GuiLaunchAction::AddInputs(paths)))
    }
}

fn parse_shell_flag(
    flag: &str,
    rest: &[OsString],
) -> Option<std::result::Result<GuiLaunchAction, String>> {
    let result = match flag {
        "--open" => parse_multi_path_args(flag, rest).map(GuiLaunchAction::OpenPaths),
        "--extract-here" => parse_multi_path_args(flag, rest).map(GuiLaunchAction::ExtractHere),
        "--extract-to-subdir" | "--extract-each" => {
            parse_multi_path_args(flag, rest).map(GuiLaunchAction::ExtractToSubdir)
        }
        "--extract-to" => parse_single_path_arg(flag, rest).map(GuiLaunchAction::ExtractTo),
        "--add" => parse_multi_path_args(flag, rest).map(GuiLaunchAction::AddInputs),
        "--quick-zip" => parse_multi_path_args(flag, rest).map(GuiLaunchAction::QuickZip),
        "--test" => parse_multi_path_args(flag, rest).map(GuiLaunchAction::TestArchives),
        _ => return None,
    };
    Some(result)
}

/// Loads and unlinks a NUL-delimited shell action file written by an Explorer integration.
///
/// The file is removed only after confirming it is a regular non-reparse file prefixed with
/// [`ARGS_FILE_MAGIC`].
///
/// # Errors
///
/// Returns an error if the path is missing, a symlink/reparse point, oversized, lacks
/// [`ARGS_FILE_MAGIC`], contains invalid UTF-8, or requests a disallowed action.
pub fn parse_args_file(path: &Path) -> std::result::Result<GuiLaunchAction, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| format!("cannot inspect args file `{}`: {err}", path.display()))?;
    if is_unfollowed_link(&meta) {
        return Err(format!(
            "refusing to read args file `{}`: symbolic links and reparse points are not allowed",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "refusing to read args file `{}`: path is not a regular file",
            path.display()
        ));
    }

    let mut buf = Vec::new();
    {
        let file = fs::File::open(path)
            .map_err(|err| format!("cannot open args file `{}`: {err}", path.display()))?;
        file.take(MAX_ARGS_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|err| format!("cannot read args file `{}`: {err}", path.display()))?;
    }
    if buf.len() as u64 > MAX_ARGS_FILE_BYTES {
        return Err(format!(
            "args file `{}` exceeds maximum size of {MAX_ARGS_FILE_BYTES} bytes",
            path.display()
        ));
    }

    let Some(payload) = buf.strip_prefix(ARGS_FILE_MAGIC) else {
        return Err("invalid args file header".to_owned());
    };

    if let Err(err) = fs::remove_file(path) {
        tracing::warn!(
            path = %path.display(),
            error = %err,
            "failed to remove consumed args file"
        );
    }

    let payload = payload.strip_suffix(&[0]).unwrap_or(payload);
    if payload.is_empty() {
        return Err("args file contains no arguments".to_owned());
    }

    let mut tokens = Vec::new();
    for raw in payload.split(|&b| b == 0) {
        let token =
            std::str::from_utf8(raw).map_err(|_| "args file contains invalid UTF-8".to_owned())?;
        if token.is_empty() {
            return Err("args file contains an empty argument".to_owned());
        }
        tokens.push(token);
    }

    let flag = tokens[0];
    let rest: Vec<OsString> = tokens[1..].iter().map(OsString::from).collect();
    match parse_shell_flag(flag, &rest) {
        Some(result) => result,
        None => Err(format!("disallowed action `{flag}` in args file")),
    }
}

fn parse_formats(value: &str) -> std::result::Result<BTreeSet<String>, String> {
    let mut formats = parse_csv_selection("--formats", value, |id| {
        id == LEGACY_CONTAINERS_ID || FORMAT_ASSOC_GROUPS.iter().any(|group| group.id == id)
    })?;
    if formats.remove(LEGACY_CONTAINERS_ID) {
        let containers = FORMAT_ASSOC_GROUPS.iter().filter(|group| group.extra);
        formats.extend(containers.map(|group| group.id.to_owned()));
    }
    Ok(formats)
}

fn parse_list_unowned_types_args(rest: &[OsString]) -> std::result::Result<StartupMode, String> {
    let [formats, output] = rest else {
        return Err("`--list-unowned-types` requires <FORMATS> <OUTPUT_FILE>".to_owned());
    };
    let formats = formats
        .to_str()
        .ok_or_else(|| "`--list-unowned-types` formats must be valid UTF-8".to_owned())?;
    Ok(StartupMode::ListUnownedTypes {
        formats: parse_formats(formats)?,
        output: PathBuf::from(output),
    })
}

fn parse_apply_integration_args(rest: &[OsString]) -> std::result::Result<StartupMode, String> {
    if rest.is_empty() {
        return Err(
            "`--apply-integration` requires `--defaults` or at least one option (--formats, --desktop-shortcut, --start-menu-shortcut, --add-to-path, --context-menu)"
                .to_owned(),
        );
    }

    let mut use_defaults = false;
    let mut has_explicit = false;
    let mut keep_foreign = false;
    let mut config = IntegrationConfig::empty();
    let mut i = 0usize;

    while i < rest.len() {
        let arg = rest[i]
            .to_str()
            .ok_or_else(|| "`--apply-integration` arguments must be valid UTF-8".to_owned())?;
        match arg {
            "--defaults" => {
                use_defaults = true;
                i += 1;
            }
            "--keep-foreign-defaults" => {
                keep_foreign = true;
                i += 1;
            }
            "--desktop-shortcut" => {
                has_explicit = true;
                config.desktop_shortcut = true;
                i += 1;
            }
            "--start-menu-shortcut" => {
                has_explicit = true;
                config.start_menu_shortcut = true;
                i += 1;
            }
            "--add-to-path" => {
                has_explicit = true;
                config.add_to_path = true;
                i += 1;
            }
            "--formats" => {
                has_explicit = true;
                let value = next_utf8_value("--formats", rest, i)?;
                config.associated_formats = parse_formats(value)?;
                i += 2;
            }
            "--context-menu" => {
                has_explicit = true;
                let value = next_utf8_value("--context-menu", rest, i)?;
                let items = parse_csv_selection("--context-menu", value, |id| {
                    CONTEXT_MENU_ITEMS.iter().any(|item| item.id == id)
                })?;
                config.context_menu_enabled = !items.is_empty();
                config.context_menu_items = items;
                i += 2;
            }
            other => {
                return Err(format!("unknown `--apply-integration` option `{other}`"));
            }
        }
    }

    if use_defaults && has_explicit {
        return Err(
            "`--defaults` cannot be combined with other `--apply-integration` options".to_owned(),
        );
    }
    if use_defaults {
        config = IntegrationConfig::recommended_defaults();
    }
    Ok(StartupMode::ApplyIntegration {
        config,
        keep_foreign,
    })
}

fn next_utf8_value<'a>(
    flag: &str,
    rest: &'a [OsString],
    index: usize,
) -> std::result::Result<&'a str, String> {
    let raw = rest
        .get(index + 1)
        .ok_or_else(|| format!("`{flag}` requires a value (`none` or comma-separated IDs)"))?;
    raw.to_str()
        .ok_or_else(|| format!("`{flag}` value must be valid UTF-8"))
}

fn parse_csv_selection(
    flag: &str,
    raw: &str,
    is_valid: impl Fn(&str) -> bool,
) -> std::result::Result<BTreeSet<String>, String> {
    if raw == "none" {
        return Ok(BTreeSet::new());
    }
    if raw.is_empty() {
        return Err(format!(
            "`{flag}` value must not be empty (pass `none` to disable)"
        ));
    }
    let mut selected = BTreeSet::new();
    for token in raw.split(',') {
        if token.is_empty() {
            return Err(format!("`{flag}` contains an empty entry in `{raw}`"));
        }
        if !is_valid(token) {
            return Err(format!("unknown `{flag}` id `{token}`"));
        }
        selected.insert(token.to_owned());
    }
    Ok(selected)
}

fn parse_no_args(flag: &str, rest: &[OsString]) -> std::result::Result<(), String> {
    if rest.is_empty() {
        Ok(())
    } else {
        Err(format!("`{flag}` does not accept any arguments"))
    }
}

fn parse_single_path_arg(flag: &str, rest: &[OsString]) -> std::result::Result<PathBuf, String> {
    match rest {
        [single] => Ok(PathBuf::from(single)),
        [] => Err(format!("`{flag}` requires a path argument")),
        _ => Err(format!("`{flag}` accepts exactly one path argument")),
    }
}

fn parse_multi_path_args(
    flag: &str,
    rest: &[OsString],
) -> std::result::Result<Vec<PathBuf>, String> {
    if rest.is_empty() {
        return Err(format!("`{flag}` requires at least one path argument"));
    }
    Ok(rest.iter().map(PathBuf::from).collect())
}

pub(crate) fn is_unfollowed_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn standalone_phase_sizes_and_launch_mapping_match_spec() {
        assert_eq!(StandalonePhase::Add.inner_size(), [800.0, 500.0]);
        assert_eq!(StandalonePhase::Extract.inner_size(), [560.0, 420.0]);
        assert_eq!(StandalonePhase::Progress.inner_size(), [480.0, 220.0]);
        assert_eq!(StandalonePhase::Password.inner_size(), [420.0, 225.0]);
        assert_eq!(StandalonePhase::Error.inner_size(), [460.0, 210.0]);

        assert_eq!(GuiLaunchAction::Default.standalone_phase(), None);
        for (action, phase) in [
            (
                GuiLaunchAction::AddInputs(vec![PathBuf::from("a.txt")]),
                StandalonePhase::Add,
            ),
            (
                GuiLaunchAction::ExtractTo(PathBuf::from("a.zip")),
                StandalonePhase::Extract,
            ),
            (
                GuiLaunchAction::QuickZip(vec![PathBuf::from("a.txt")]),
                StandalonePhase::Progress,
            ),
        ] {
            assert_eq!(action.standalone_phase(), Some(phase));
        }
    }

    #[test]
    fn internal_worker_and_viewer_watch_take_priority() {
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", anvilzip_sandbox::WORKER_FLAG])),
            Ok(StartupMode::SandboxWorker)
        );
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", VIEWER_WATCH_FLAG])),
            Ok(StartupMode::ViewerWatch)
        );
    }

    #[test]
    fn cli_subcommands_and_meta_flags_route_to_cli() {
        for arg in [
            "add",
            "a",
            "extract",
            "x",
            "list",
            "l",
            "test",
            "t",
            "verify-security",
            "help",
            "-h",
            "--help",
            "-V",
            "--version",
        ] {
            assert_eq!(
                parse_startup_mode(&os_args(&["anvilzip", arg])),
                Ok(StartupMode::Cli),
                "expected CLI mode for `{arg}`"
            );
        }
    }

    #[test]
    fn empty_single_path_and_multi_drop_route_to_gui() {
        assert_eq!(
            parse_startup_mode(&os_args(&[])),
            Ok(StartupMode::Gui(GuiLaunchAction::Default))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip"])),
            Ok(StartupMode::Gui(GuiLaunchAction::Default))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", "archive.zip"])),
            Ok(StartupMode::Gui(GuiLaunchAction::OpenPaths(vec![
                PathBuf::from("archive.zip")
            ])))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", "./pack"])),
            Ok(StartupMode::Gui(GuiLaunchAction::OpenPaths(vec![
                PathBuf::from("./pack")
            ])))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", "a.txt", "b.txt"])),
            Ok(StartupMode::Gui(GuiLaunchAction::AddInputs(vec![
                PathBuf::from("a.txt"),
                PathBuf::from("b.txt"),
            ])))
        );
    }

    #[test]
    fn shell_flags_parse_valid_arguments() {
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", "--open", "-dash.zip"])),
            Ok(StartupMode::Gui(GuiLaunchAction::OpenPaths(vec![
                PathBuf::from("-dash.zip")
            ])))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", "--open", "a.png", "desktop.ini"])),
            Ok(StartupMode::Gui(GuiLaunchAction::OpenPaths(vec![
                PathBuf::from("a.png"),
                PathBuf::from("desktop.ini"),
            ])))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", "--extract-here", "bundle.7z"])),
            Ok(StartupMode::Gui(GuiLaunchAction::ExtractHere(vec![
                PathBuf::from("bundle.7z")
            ])))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", "--extract-here", "a.zip", "b.7z"])),
            Ok(StartupMode::Gui(GuiLaunchAction::ExtractHere(vec![
                PathBuf::from("a.zip"),
                PathBuf::from("b.7z"),
            ])))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", "--extract-to-subdir", "bundle.zip"])),
            Ok(StartupMode::Gui(GuiLaunchAction::ExtractToSubdir(vec![
                PathBuf::from("bundle.zip")
            ])))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&[
                "anvilzip",
                "--extract-each",
                "first.zip",
                "second.tar.zst"
            ])),
            Ok(StartupMode::Gui(GuiLaunchAction::ExtractToSubdir(vec![
                PathBuf::from("first.zip"),
                PathBuf::from("second.tar.zst"),
            ])))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", "--extract-to", "bundle.tar.zst"])),
            Ok(StartupMode::Gui(GuiLaunchAction::ExtractTo(PathBuf::from(
                "bundle.tar.zst"
            ))))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", "--quick-zip", "a.txt", "dir"])),
            Ok(StartupMode::Gui(GuiLaunchAction::QuickZip(vec![
                PathBuf::from("a.txt"),
                PathBuf::from("dir"),
            ])))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", "--test", "one.zip", "two.7z"])),
            Ok(StartupMode::Gui(GuiLaunchAction::TestArchives(vec![
                PathBuf::from("one.zip"),
                PathBuf::from("two.7z"),
            ])))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", "--add", "one.txt"])),
            Ok(StartupMode::Gui(GuiLaunchAction::AddInputs(vec![
                PathBuf::from("one.txt")
            ])))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&[
                "anvilzip", "--add", "one.txt", "two.txt", "dir"
            ])),
            Ok(StartupMode::Gui(GuiLaunchAction::AddInputs(vec![
                PathBuf::from("one.txt"),
                PathBuf::from("two.txt"),
                PathBuf::from("dir"),
            ])))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", "--setup-integration"])),
            Ok(StartupMode::Gui(GuiLaunchAction::SetupIntegration))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", "--remove-integration"])),
            Ok(StartupMode::RemoveIntegration)
        );
    }

    #[test]
    fn invalid_flags_and_missing_paths_return_errors() {
        let unknown = parse_startup_mode(&os_args(&["anvilzip", "--does-not-exist"])).unwrap_err();
        assert!(unknown.contains("--help") && unknown.contains("--open"));

        for invalid in [
            os_args(&["anvilzip", "--setup-integration", "extra"]),
            os_args(&["anvilzip", "--remove-integration", "extra"]),
            os_args(&["anvilzip", "--open"]),
            os_args(&["anvilzip", "--extract-here"]),
            os_args(&["anvilzip", "--extract-to-subdir"]),
            os_args(&["anvilzip", "--extract-each"]),
            os_args(&["anvilzip", "--extract-to"]),
            os_args(&["anvilzip", "--extract-to", "a.zip", "b.zip"]),
            os_args(&["anvilzip", "--add"]),
            os_args(&["anvilzip", "--quick-zip"]),
            os_args(&["anvilzip", "--test"]),
            os_args(&["anvilzip", "--args-file"]),
            os_args(&["anvilzip", "--args-file", "one.bin", "two.bin"]),
        ] {
            assert!(
                parse_startup_mode(&invalid).is_err(),
                "expected error for {invalid:?}"
            );
        }
    }

    #[test]
    fn args_file_parses_valid_payload_and_unlinks_temp_file() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let file = dir.path().join("batch.args");
        let mut content = ARGS_FILE_MAGIC.to_vec();
        content.extend_from_slice(b"--extract-each\0first.zip\0second.7z\0");
        fs::write(&file, content).expect("write args file");

        let parsed = parse_startup_mode(&[
            OsString::from("anvilzip"),
            OsString::from("--args-file"),
            file.as_os_str().to_os_string(),
        ]);
        assert_eq!(
            parsed,
            Ok(StartupMode::Gui(GuiLaunchAction::ExtractToSubdir(vec![
                PathBuf::from("first.zip"),
                PathBuf::from("second.7z"),
            ])))
        );
        assert!(
            !file.exists(),
            "consumed args file must be unlinked after valid header check"
        );

        let multi_open = dir.path().join("open_multi.args");
        let mut open_content = ARGS_FILE_MAGIC.to_vec();
        open_content.extend_from_slice(b"--open\0photo.png\0desktop.ini\0");
        fs::write(&multi_open, open_content).expect("write multi-open args file");
        let parsed_open = parse_startup_mode(&[
            OsString::from("anvilzip"),
            OsString::from("--args-file"),
            multi_open.as_os_str().to_os_string(),
        ]);
        assert_eq!(
            parsed_open,
            Ok(StartupMode::Gui(GuiLaunchAction::OpenPaths(vec![
                PathBuf::from("photo.png"),
                PathBuf::from("desktop.ini"),
            ])))
        );
        assert!(!multi_open.exists());
    }

    #[test]
    fn args_file_rejects_bad_header_without_deleting_file() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let precious = dir.path().join("user_document.txt");
        fs::write(&precious, b"--extract-here\0a.zip\0").expect("write");

        let err = parse_args_file(&precious).unwrap_err();
        assert!(err.contains("invalid args file header"), "got: {err}");
        assert!(
            precious.is_file(),
            "file without ARGS_FILE_MAGIC must never be deleted"
        );
    }

    #[test]
    fn args_file_rejects_disallowed_internal_recursive_and_cli_actions() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        for payload in [
            format!("{}\0", anvilzip_sandbox::WORKER_FLAG),
            format!("{VIEWER_WATCH_FLAG}\0"),
            "--setup-integration\0".to_owned(),
            "--apply-integration\0--defaults\0".to_owned(),
            "--remove-integration\0".to_owned(),
            "--args-file\0nested.args\0".to_owned(),
            "add\0out.zip\0in.txt\0".to_owned(),
            "plain_path.zip\0".to_owned(),
            String::new(),
        ] {
            let file = dir.path().join("disallowed.args");
            let mut content = ARGS_FILE_MAGIC.to_vec();
            content.extend_from_slice(payload.as_bytes());
            fs::write(&file, content).expect("write");
            assert!(
                parse_args_file(&file).is_err(),
                "expected `{payload:?}` inside args file to be rejected"
            );
        }
    }

    #[test]
    fn args_file_rejects_directories_and_invalid_utf8() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        assert!(parse_args_file(dir.path()).is_err());

        let bad_utf8 = dir.path().join("bad_utf8.args");
        let mut content = ARGS_FILE_MAGIC.to_vec();
        content.extend_from_slice(b"--open\0\xFF\xFE\0");
        fs::write(&bad_utf8, content).expect("write");
        assert!(parse_args_file(&bad_utf8).is_err());
    }

    fn applying(config: IntegrationConfig) -> StartupMode {
        StartupMode::ApplyIntegration {
            config,
            keep_foreign: false,
        }
    }

    #[test]
    fn apply_integration_parses_defaults_and_explicit_options() {
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", "--apply-integration", "--defaults"])),
            Ok(applying(IntegrationConfig::recommended_defaults()))
        );

        let all_explicit = parse_startup_mode(&os_args(&[
            "anvilzip",
            "--apply-integration",
            "--formats",
            "zip,7z,rar,tar_zst,tar_gz,tar_xz,tar_bz2,tar,containers",
            "--desktop-shortcut",
            "--start-menu-shortcut",
            "--add-to-path",
            "--context-menu",
            "open,extract_here,extract_to_subdir,extract_to,add,quick_zip,test",
        ]))
        .expect("valid full explicit apply-integration");
        let mut expected = IntegrationConfig::empty();
        // Every listed id is taken as given, whether or not this system can associate it.
        expected.associated_formats = FORMAT_ASSOC_GROUPS
            .iter()
            .map(|group| group.id.to_owned())
            .collect();
        expected.desktop_shortcut = true;
        expected.start_menu_shortcut = true;
        expected.add_to_path = true;
        expected.context_menu_enabled = true;
        for item in CONTEXT_MENU_ITEMS {
            expected.context_menu_items.insert(item.id.to_owned());
        }
        assert_eq!(all_explicit, applying(expected));

        let disabled = parse_startup_mode(&os_args(&[
            "anvilzip",
            "--apply-integration",
            "--formats",
            "none",
            "--context-menu",
            "none",
        ]))
        .expect("valid explicit none");
        assert_eq!(disabled, applying(IntegrationConfig::empty()));
    }

    #[test]
    fn installer_commands_parse_keep_and_list() {
        assert_eq!(
            parse_startup_mode(&os_args(&[
                "anvilzip",
                "--apply-integration",
                "--defaults",
                "--keep-foreign-defaults",
            ])),
            Ok(StartupMode::ApplyIntegration {
                config: IntegrationConfig::recommended_defaults(),
                keep_foreign: true,
            })
        );
        assert_eq!(
            parse_startup_mode(&os_args(&[
                "anvilzip",
                "--list-unowned-types",
                "zip,7z",
                "out.txt",
            ])),
            Ok(StartupMode::ListUnownedTypes {
                formats: ["7z", "zip"].map(str::to_owned).into(),
                output: PathBuf::from("out.txt"),
            })
        );
        assert!(
            parse_startup_mode(&os_args(&["anvilzip", "--list-unowned-types", "zip"])).is_err()
        );
    }

    #[test]
    fn apply_integration_expands_the_old_containers_id() {
        let args = os_args(&["anvilzip", "--apply-integration", "--formats", "containers"]);
        let Ok(StartupMode::ApplyIntegration { config, .. }) = parse_startup_mode(&args) else {
            panic!("`containers` must stay accepted");
        };
        assert_eq!(config.associated_formats.len(), 17);
        assert!(config.associated_formats.contains("jar"));
        assert!(config.associated_formats.contains("love"));
        assert!(!config.associated_formats.contains(LEGACY_CONTAINERS_ID));
    }

    #[test]
    fn apply_integration_rejects_empty_unknown_and_conflicting_flags() {
        for invalid in [
            os_args(&["anvilzip", "--apply-integration"]),
            os_args(&[
                "anvilzip",
                "--apply-integration",
                "--defaults",
                "--desktop-shortcut",
            ]),
            os_args(&[
                "anvilzip",
                "--apply-integration",
                "--start-menu-shortcut",
                "--defaults",
            ]),
            os_args(&["anvilzip", "--apply-integration", "--formats"]),
            os_args(&["anvilzip", "--apply-integration", "--formats", ""]),
            os_args(&["anvilzip", "--apply-integration", "--formats", "zip,,7z"]),
            os_args(&[
                "anvilzip",
                "--apply-integration",
                "--formats",
                "unknown_fmt",
            ]),
            os_args(&["anvilzip", "--apply-integration", "--context-menu"]),
            os_args(&["anvilzip", "--apply-integration", "--context-menu", ""]),
            os_args(&[
                "anvilzip",
                "--apply-integration",
                "--context-menu",
                "open,,test",
            ]),
            os_args(&[
                "anvilzip",
                "--apply-integration",
                "--context-menu",
                "bad_item",
            ]),
            os_args(&["anvilzip", "--apply-integration", "--bogus"]),
        ] {
            assert!(
                parse_startup_mode(&invalid).is_err(),
                "expected error for {invalid:?}"
            );
        }
    }

    #[test]
    fn standalone_shell_classification_sizes_and_titles_match_launch_actions() {
        for full in [
            GuiLaunchAction::Default,
            GuiLaunchAction::SetupIntegration,
            GuiLaunchAction::OpenPaths(vec![PathBuf::from("a.zip")]),
        ] {
            assert!(!full.is_standalone_shell());
            assert_eq!(full.initial_window_size(), [1120.0, 720.0]);
            assert_eq!(full.min_window_size(), [720.0, 460.0]);
            assert_eq!(full.initial_window_title(), "AnvilZip");
        }

        let add = GuiLaunchAction::AddInputs(vec![PathBuf::from("a.txt")]);
        assert!(add.is_standalone_shell());
        assert_eq!(add.initial_window_size(), [800.0, 500.0]);
        assert_eq!(add.min_window_size(), [380.0, 180.0]);
        assert_eq!(
            add.initial_window_title(),
            "Add to archive \u{2014} AnvilZip"
        );

        let extract_to = GuiLaunchAction::ExtractTo(PathBuf::from("a.zip"));
        assert!(extract_to.is_standalone_shell());
        assert_eq!(extract_to.initial_window_size(), [560.0, 420.0]);
        assert_eq!(extract_to.min_window_size(), [380.0, 180.0]);
        assert_eq!(
            extract_to.initial_window_title(),
            "Extract \u{2014} AnvilZip"
        );

        for (action, expected_title) in [
            (
                GuiLaunchAction::ExtractHere(vec![PathBuf::from("a.zip")]),
                "Extracting \u{2014} AnvilZip",
            ),
            (
                GuiLaunchAction::ExtractToSubdir(vec![PathBuf::from("a.zip")]),
                "Extracting \u{2014} AnvilZip",
            ),
            (
                GuiLaunchAction::QuickZip(vec![PathBuf::from("a.txt")]),
                "Creating archive \u{2014} AnvilZip",
            ),
            (
                GuiLaunchAction::TestArchives(vec![PathBuf::from("a.zip")]),
                "Testing archive \u{2014} AnvilZip",
            ),
        ] {
            assert!(action.is_standalone_shell());
            assert_eq!(action.initial_window_size(), [480.0, 220.0]);
            assert_eq!(action.min_window_size(), [380.0, 180.0]);
            assert_eq!(action.initial_window_title(), expected_title);
        }
    }
}
