#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    if let Err(err) = anvilzip_sandbox::run_worker_stdio() {
        eprintln!("anvilzip-worker error: {err}");
        return ExitCode::FAILURE;
    }
    // Lets the isolation tests model a worker that replies and then never exits.
    if std::env::args().any(|arg| arg == "--linger-after-reply") {
        std::thread::sleep(std::time::Duration::from_secs(90));
    }
    ExitCode::SUCCESS
}
