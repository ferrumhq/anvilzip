#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    anvilzip_cli::run_from_env()
}
