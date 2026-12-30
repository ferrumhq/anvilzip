//! The command tree.

use std::path::PathBuf;

use anvilzip_guard::ConflictPolicy;
use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::args::{LimitArgs, PasswordArgs, SandboxArgs};

#[derive(Debug, Parser)]
#[command(
    name = "anvilzip",
    version,
    about = "Sandboxed archive manager: create, extract, list and test archives",
    long_about = None
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Create an archive (.zip, .7z, .tar, .tar.zst, .tar.gz, .tar.xz, .tar.bz2)
    #[command(visible_alias = "a")]
    Add(AddArgs),
    /// Extract an archive, or some of its entries
    #[command(visible_alias = "x")]
    Extract(ExtractArgs),
    /// List the entries of an archive
    #[command(visible_alias = "l")]
    List(ListArgs),
    /// Check that every entry of an archive can be extracted
    #[command(visible_alias = "t")]
    Test(TestArgs),
    /// Run the OS sandbox self-tests
    #[command(hide = true)]
    VerifySecurity(VerifySecurityArgs),
}

#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct AddArgs {
    /// Archive to create; the extension picks the format
    pub archive: PathBuf,
    /// Files and folders to put into it
    #[arg(required = true)]
    pub inputs: Vec<PathBuf>,
    #[command(flatten)]
    pub password: PasswordArgs,
    /// Replace the archive if it already exists
    #[arg(short = 'y', long)]
    pub overwrite: bool,
    /// Compression level (0-9; 1-9 for .tar.bz2; 1-22 for .tar.zst and --zip-zstd)
    #[arg(short = 'l', long)]
    pub level: Option<i32>,
    /// Number of compression threads
    #[arg(short = 't', long)]
    pub threads: Option<usize>,
    /// Store without compression (.zip and .7z)
    #[arg(long)]
    pub store: bool,
    /// Keep the folder name itself when adding a single folder
    #[arg(long)]
    pub include_root: bool,
    /// Archive comment (.zip)
    #[arg(long, value_name = "TEXT")]
    pub comment: Option<String>,
    /// Weak old ZIP encryption, the only kind Windows Explorer opens (.zip)
    #[arg(long)]
    pub zip_crypto: bool,
    /// Zstandard inside .zip, which Windows Explorer cannot open
    #[arg(long)]
    pub zip_zstd: bool,
    /// Largest solid block in MiB (.7z, 1-512)
    #[arg(long, value_name = "MIB")]
    pub solid_block_mib: Option<u64>,
    /// No progress and no summary
    #[arg(short = 'q', long)]
    pub quiet: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum ConflictArg {
    #[default]
    Fail,
    Skip,
    Overwrite,
}

impl From<ConflictArg> for ConflictPolicy {
    fn from(arg: ConflictArg) -> Self {
        match arg {
            ConflictArg::Fail => Self::Fail,
            ConflictArg::Skip => Self::Skip,
            ConflictArg::Overwrite => Self::Overwrite,
        }
    }
}

#[derive(Debug, Args)]
pub struct ExtractArgs {
    /// Archive to extract
    pub archive: PathBuf,
    /// Entries to extract, as `list` prints them (a folder includes its contents)
    pub entries: Vec<String>,
    /// Destination folder
    #[arg(short = 'o', long, value_name = "DIR", default_value = ".")]
    pub output: PathBuf,
    #[command(flatten)]
    pub password: PasswordArgs,
    /// Overwrite files that already exist
    #[arg(short = 'y', long, conflicts_with = "on_conflict")]
    pub overwrite: bool,
    /// What to do when a file already exists
    #[arg(long, value_enum, value_name = "ACTION", default_value_t = ConflictArg::Fail)]
    pub on_conflict: ConflictArg,
    /// No progress and no summary
    #[arg(short = 'q', long)]
    pub quiet: bool,
    #[command(flatten)]
    pub limits: LimitArgs,
    #[command(flatten)]
    pub sandbox: SandboxArgs,
}

#[derive(Debug, Args)]
pub struct ListArgs {
    /// Archive to list
    pub archive: PathBuf,
    #[command(flatten)]
    pub password: PasswordArgs,
    /// Print the entries as JSON
    #[arg(long)]
    pub json: bool,
    /// Most entries accepted from the sandbox worker
    #[arg(
        long,
        value_name = "COUNT",
        help_heading = "Advanced",
        hide_short_help = true
    )]
    pub max_entries: Option<usize>,
    #[command(flatten)]
    pub sandbox: SandboxArgs,
}

#[derive(Debug, Args)]
pub struct TestArgs {
    /// Archive to check
    pub archive: PathBuf,
    #[command(flatten)]
    pub password: PasswordArgs,
    /// Print nothing when the archive is fine
    #[arg(short = 'q', long)]
    pub quiet: bool,
    #[command(flatten)]
    pub limits: LimitArgs,
    #[command(flatten)]
    pub sandbox: SandboxArgs,
}

#[derive(Debug, Args)]
pub struct VerifySecurityArgs {
    /// Print the report as JSON
    #[arg(long)]
    pub json: bool,
}
