#![forbid(unsafe_code)]

mod cli;
mod cmd_extract;
mod cmd_list;
mod cmd_pack;
mod cmd_verify;
mod progress;

use std::io;
use std::process::ExitCode;

use clap::Parser;
use fastzip_types::{FastZipError, Result};

use crate::cli::{Cli, Commands};

fn main() -> ExitCode {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == fastzip_sandbox::WORKER_FLAG)
    {
        return match fastzip_sandbox::run_worker_stdio() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("fastzip worker error: {err}");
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

fn format_error(err: &FastZipError) -> String {
    match err {
        FastZipError::PasswordRequired => {
            "archive is encrypted and requires a password (pass `-p` / `--password`)".to_owned()
        }
        FastZipError::InvalidPassword => "incorrect password for encrypted archive".to_owned(),
        FastZipError::Io(io_err) if io_err.kind() == io::ErrorKind::Interrupted => {
            "operation cancelled".to_owned()
        }
        other => other.to_string(),
    }
}

fn exit_code_for_error(err: &FastZipError) -> ExitCode {
    match err {
        FastZipError::Io(io_err) if io_err.kind() == io::ErrorKind::Interrupted => {
            ExitCode::from(130)
        }
        _ => ExitCode::FAILURE,
    }
}
