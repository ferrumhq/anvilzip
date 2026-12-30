//! Hidden password input and the retry for encrypted archives.

use std::io::{self, IsTerminal};

use anvilzip_sandbox::CancelHandle;
use anvilzip_types::{AnvilZipError, Result};
use zeroize::Zeroizing;

use crate::args::{Password, PasswordArgs, usage_error};

/// The password for reading an archive: `-p`, or asked now because of `-e`.
pub fn requested(args: &PasswordArgs) -> Result<Option<Zeroizing<String>>> {
    if args.ask_password {
        if !io::stdin().is_terminal() {
            return Err(usage_error("-e needs a terminal; pass -p instead"));
        }
        return prompt("Password: ").map(Some);
    }
    Ok(args.password.as_ref().map(Password::secret))
}

/// The password for a new archive; an asked one is typed twice.
pub fn requested_for_new(args: &PasswordArgs) -> Result<Option<Zeroizing<String>>> {
    let first = requested(args)?;
    if args.ask_password && first != Some(prompt("Repeat password: ")?) {
        return Err(usage_error("the passwords do not match"));
    }
    Ok(first)
}

/// Runs `operation`, and runs it once more with a typed password if the archive turns out
/// to be encrypted and nobody supplied one.
pub fn with_password<T>(
    initial: Option<Zeroizing<String>>,
    cancel: &CancelHandle,
    mut operation: impl FnMut(Option<Zeroizing<String>>) -> Result<T>,
) -> Result<T> {
    let missing = initial.is_none();
    match operation(initial) {
        Err(AnvilZipError::PasswordRequired) if missing && io::stdin().is_terminal() => {
            let password = prompt("Password: ")?;
            // Ctrl+C at the prompt only sets the flag, so it is honoured here.
            if cancel.is_cancelled() {
                return Err(AnvilZipError::Io(io::ErrorKind::Interrupted.into()));
            }
            operation(Some(password))
        }
        other => other,
    }
}

fn prompt(label: &str) -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(rpassword::prompt_password(label)?))
}
