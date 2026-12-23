#![forbid(unsafe_code)]

mod cli;
mod cmd_extract;
mod cmd_list;
mod cmd_pack;
mod cmd_verify;
mod progress;

use std::io;
use std::process::ExitCode;

use anvilzip_types::{AnvilZipError, Result};
use clap::Parser;

use crate::cli::{Cli, Commands};

fn main() -> ExitCode {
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

    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {}", format_error(&err));
            exit_code_for_error(&err)
        }
    }
}

fn dispatch(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Commands::Pack(args) => {
            cmd_pack::run(&args)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Unpack(args) => {
            cmd_extract::run_unpack(&args)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::List(args) => {
            cmd_list::run(&args)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::ExtractOne(args) => {
            cmd_extract::run_extract_one(&args)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::VerifySecurity(args) => cmd_verify::run(&args),
    }
}

fn format_error(err: &AnvilZipError) -> String {
    match err {
        AnvilZipError::PasswordRequired => {
            "archive is encrypted and requires a password (pass `-p` / `--password`)".to_owned()
        }
        AnvilZipError::InvalidPassword => "incorrect password for encrypted archive".to_owned(),
        AnvilZipError::SandboxUnavailable { reason } => format!(
            "OS sandbox unavailable: {reason} (pass `--allow-degraded-sandbox` to run without full OS sandbox enforcement, or run `anvilzip verify-security` for diagnostics)"
        ),
        AnvilZipError::Io(io_err) if io_err.kind() == io::ErrorKind::Interrupted => {
            "operation cancelled".to_owned()
        }
        other => other.to_string(),
    }
}

fn exit_code_for_error(err: &AnvilZipError) -> ExitCode {
    match err {
        AnvilZipError::Io(io_err) if io_err.kind() == io::ErrorKind::Interrupted => {
            ExitCode::from(130)
        }
        _ => ExitCode::FAILURE,
    }
}
