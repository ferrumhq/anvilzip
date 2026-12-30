//! The parts of `--help` that depend on the name the program was started with.

use std::ffi::OsStr;
use std::path::Path;

use clap::{Command, CommandFactory};

use crate::cli::Cli;

pub fn command(argv0: Option<&OsStr>) -> Command {
    let name = argv0
        .and_then(|path| Path::new(path).file_stem())
        .and_then(OsStr::to_str)
        .unwrap_or("anvilzip")
        .to_owned();
    Cli::command().after_long_help(footer(&name)).bin_name(name)
}

fn footer(name: &str) -> String {
    format!(
        "\
Examples:
  {name} add backup.tar.zst documents/     Create an archive
  {name} add -e secret.7z report.pdf       Create it with a password that is asked
  {name} extract photos.zip -o photos      Extract into a folder
  {name} test backup.tar.zst               Check an archive

Exit codes:
  0    success
  1    the operation failed
  2    wrong arguments
  130  cancelled"
    )
}
