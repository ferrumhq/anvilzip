#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    if let Err(err) = anvilzip_sandbox::run_worker_stdio() {
        eprintln!("anvilzip-worker error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
