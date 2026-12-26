use std::ffi::OsString;
use std::path::PathBuf;

use crate::viewer::VIEWER_WATCH_FLAG;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupMode {
    SandboxWorker,
    ViewerWatch,
    Cli,
    Gui(GuiLaunchAction),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuiLaunchAction {
    Default,
    OpenPath(PathBuf),
    ExtractHere(PathBuf),
    ExtractToSubdir(PathBuf),
    ExtractTo(PathBuf),
    AddInputs(Vec<PathBuf>),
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
        match flag {
            "--open" => {
                let path = parse_single_path_arg(flag, &args[2..])?;
                return Ok(StartupMode::Gui(GuiLaunchAction::OpenPath(path)));
            }
            "--extract-here" => {
                let path = parse_single_path_arg(flag, &args[2..])?;
                return Ok(StartupMode::Gui(GuiLaunchAction::ExtractHere(path)));
            }
            "--extract-to-subdir" => {
                let path = parse_single_path_arg(flag, &args[2..])?;
                return Ok(StartupMode::Gui(GuiLaunchAction::ExtractToSubdir(path)));
            }
            "--extract-to" => {
                let path = parse_single_path_arg(flag, &args[2..])?;
                return Ok(StartupMode::Gui(GuiLaunchAction::ExtractTo(path)));
            }
            "--add" => {
                if args.len() < 3 {
                    return Err("`--add` requires at least one path argument".to_owned());
                }
                let paths = args[2..].iter().map(PathBuf::from).collect();
                return Ok(StartupMode::Gui(GuiLaunchAction::AddInputs(paths)));
            }
            _ => {}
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
        Ok(StartupMode::Gui(GuiLaunchAction::OpenPath(PathBuf::from(
            first,
        ))))
    } else {
        let paths = args[1..].iter().map(PathBuf::from).collect();
        Ok(StartupMode::Gui(GuiLaunchAction::AddInputs(paths)))
    }
}

fn parse_single_path_arg(flag: &str, rest: &[OsString]) -> std::result::Result<PathBuf, String> {
    match rest {
        [single] => Ok(PathBuf::from(single)),
        [] => Err(format!("`{flag}` requires a path argument")),
        _ => Err(format!("`{flag}` accepts exactly one path argument")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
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
            "pack",
            "unpack",
            "list",
            "extract-one",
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
            Ok(StartupMode::Gui(GuiLaunchAction::OpenPath(PathBuf::from(
                "archive.zip"
            ))))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", "./pack"])),
            Ok(StartupMode::Gui(GuiLaunchAction::OpenPath(PathBuf::from(
                "./pack"
            ))))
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
            Ok(StartupMode::Gui(GuiLaunchAction::OpenPath(PathBuf::from(
                "-dash.zip"
            ))))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", "--extract-here", "bundle.7z"])),
            Ok(StartupMode::Gui(GuiLaunchAction::ExtractHere(
                PathBuf::from("bundle.7z")
            )))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", "--extract-to-subdir", "bundle.zip"])),
            Ok(StartupMode::Gui(GuiLaunchAction::ExtractToSubdir(
                PathBuf::from("bundle.zip")
            )))
        );
        assert_eq!(
            parse_startup_mode(&os_args(&["anvilzip", "--extract-to", "bundle.tar.zst"])),
            Ok(StartupMode::Gui(GuiLaunchAction::ExtractTo(PathBuf::from(
                "bundle.tar.zst"
            ))))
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
    }

    #[test]
    fn invalid_flags_and_missing_paths_return_errors() {
        let unknown = parse_startup_mode(&os_args(&["anvilzip", "--does-not-exist"])).unwrap_err();
        assert!(unknown.contains("--help") && unknown.contains("--open"));

        for invalid in [
            os_args(&["anvilzip", "--open"]),
            os_args(&["anvilzip", "--open", "a.zip", "b.zip"]),
            os_args(&["anvilzip", "--extract-here"]),
            os_args(&["anvilzip", "--extract-here", "a.zip", "b.zip"]),
            os_args(&["anvilzip", "--extract-to-subdir"]),
            os_args(&["anvilzip", "--extract-to-subdir", "a.zip", "b.zip"]),
            os_args(&["anvilzip", "--extract-to"]),
            os_args(&["anvilzip", "--extract-to", "a.zip", "b.zip"]),
            os_args(&["anvilzip", "--add"]),
        ] {
            assert!(
                parse_startup_mode(&invalid).is_err(),
                "expected error for {invalid:?}"
            );
        }
    }
}
