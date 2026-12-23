#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    if let Err(err) = fastzip_sandbox::run_worker_stdio() {
        eprintln!("fastzip-worker error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
