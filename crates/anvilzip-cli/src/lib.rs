#![forbid(unsafe_code)]

mod args;
mod cli;
mod cmd_add;
mod cmd_extract;
mod cmd_list;
mod cmd_verify;
mod help;
mod password;
mod progress;

use std::ffi::{OsStr, OsString};
use std::io;
use std::process::ExitCode;

use anvilzip_types::{AnvilZipError, Result};
use clap::FromArgMatches;

use crate::args::UsageError;
use crate::cli::{Cli, Commands};

pub const CLI_SUBCOMMANDS: &[&str] = &[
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
];

#[must_use]
pub fn is_cli_invocation(first_arg: &OsStr) -> bool {
    first_arg.to_str().is_some_and(|arg| {
        CLI_SUBCOMMANDS.contains(&arg) || matches!(arg, "-h" | "--help" | "-V" | "--version")
    })
}

pub fn run_from_args<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let parsed = help::command(args.first().map(OsString::as_os_str))
        .try_get_matches_from(args)
        .and_then(|matches| Cli::from_arg_matches(&matches));
    match parsed {
        Ok(cli) => match dispatch(cli) {
            Ok(code) => code,
            Err(err) => {
                eprintln!("error: {}", format_error(&err).replace(['\r', '\n'], " "));
                exit_code_for_error(&err)
            }
        },
        Err(err) => {
            if let Err(print_err) = err.print() {
                eprintln!("failed to print CLI output: {print_err}");
            }
            ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2))
        }
    }
}

pub fn run_from_env() -> ExitCode {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == anvilzip_sandbox::WORKER_FLAG)
    {
        return match anvilzip_sandbox::run_worker_stdio() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("anvilzip worker error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    run_from_args(std::env::args_os())
}

fn dispatch(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Commands::Add(args) => cmd_add::run(&args)?,
        Commands::Extract(args) => cmd_extract::run_extract(&args)?,
        Commands::List(args) => cmd_list::run(&args)?,
        Commands::Test(args) => cmd_extract::run_test(&args)?,
        Commands::VerifySecurity(args) => return cmd_verify::run(&args),
    }
    Ok(ExitCode::SUCCESS)
}

fn format_error(err: &AnvilZipError) -> String {
    match err {
        AnvilZipError::PasswordRequired => {
            "the archive requires a password: pass -p PASSWORD or -e".to_owned()
        }
        AnvilZipError::InvalidPassword => "incorrect password".to_owned(),
        AnvilZipError::SandboxUnavailable { reason } => {
            format!("OS sandbox unavailable: {reason} (--allow-degraded-sandbox runs without it)")
        }
        AnvilZipError::Io(io_err) if io_err.kind() == io::ErrorKind::Interrupted => {
            "cancelled".to_owned()
        }
        other => other.to_string(),
    }
}

fn exit_code_for_error(err: &AnvilZipError) -> ExitCode {
    match err {
        AnvilZipError::Io(io_err) if io_err.kind() == io::ErrorKind::Interrupted => {
            ExitCode::from(130)
        }
        AnvilZipError::Io(io_err) if matches!(io_err.get_ref(), Some(e) if e.is::<UsageError>()) => {
            ExitCode::from(2)
        }
        _ => ExitCode::FAILURE,
    }
}
