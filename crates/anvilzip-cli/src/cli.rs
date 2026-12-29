use std::io;
use std::path::{Path, PathBuf};

use anvilzip_guard::{ConflictPolicy, DiskReservePolicy, ExtractionPolicy};
use anvilzip_sandbox::{Broker, SandboxConfig};
use anvilzip_types::{AnvilZipError, ArchiveFormat, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};

const MIB: u64 = 1024 * 1024;
const AFTER_HELP: &str = "\
GUI & shell actions (unified `anvilzip` binary):
  anvilzip                                  Launch the desktop archive manager
  anvilzip [PATH]                           Open a folder, archive, or container in the GUI
  anvilzip --open <PATH>...                 Open folder(s), archive(s), or files in the GUI
  anvilzip --extract-here <ARCHIVE>...      Extract container(s) next to themselves in the GUI
  anvilzip --extract-to-subdir <ARCHIVE>... Smart-extract container(s) into subfolder(s) in the GUI
  anvilzip --extract-each <ARCHIVE>...      Alias for --extract-to-subdir
  anvilzip --extract-to <ARCHIVE>           Open the Extract dialog for a container
  anvilzip --add <PATH>...                  Open the Create Archive dialog for paths
  anvilzip --quick-zip <PATH>...            Immediately create a .zip archive next to input paths
  anvilzip --test <ARCHIVE>...              Test archive integrity inside the OS sandbox
  anvilzip --args-file <FILE>               Load a shell action from a NUL-delimited args file
  anvilzip --setup-integration              Open Settings -> Integration to configure Explorer & shortcuts
  anvilzip --apply-integration [OPTIONS]    Apply per-user Windows integration headlessly (--defaults or explicit flags)
  anvilzip --list-unowned-types <FORMATS> <FILE>
                                            Write the types AnvilZip does not open by default
  anvilzip --remove-integration             Remove per-user Windows associations, shortcuts, and PATH entry";

#[derive(Debug, Parser)]
#[command(
    name = "anvilzip",
    version,
    about = "Fast, sandboxed archive manager with content auto-detection (.zip, .7z, .tar, .tar.zst, .tar.gz, .tar.xz, .tar.bz2, .gz, .bz2, .xz, .zst, .rar, SFX, PE)",
    after_help = AFTER_HELP
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Create an archive (.zip, .7z, .tar.zst / .tzst, .tar) from files or directories
    Pack(PackArgs),
    /// Extract all entries from an archive inside an OS sandbox
    Unpack(UnpackArgs),
    /// List archive entries inside a read-only OS sandbox
    List(ListArgs),
    /// Extract a single archive entry inside an OS sandbox
    ExtractOne(ExtractOneArgs),
    /// Run live OS sandbox isolation self-tests
    VerifySecurity(VerifySecurityArgs),
}

#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct PackArgs {
    /// Output archive path (.zip, .7z, .tar.zst, .tzst, .tar)
    pub output: PathBuf,
    /// One or more input files or directories to pack
    #[arg(required = true)]
    pub inputs: Vec<PathBuf>,
    /// Number of compression worker threads
    #[arg(long)]
    pub threads: Option<usize>,
    /// Compression level (0-9 for .zip Deflate, .7z, .tar.gz and .tar.xz; 1-9 for .tar.bz2; 1-22 for .tar.zst and --zip-zstd)
    #[arg(long)]
    pub level: Option<i32>,
    /// Store files without compression (.zip and .7z only)
    #[arg(long)]
    pub store: bool,
    /// Use Zstandard (method 93) inside .zip (not supported by Windows 11 Explorer)
    #[arg(long)]
    pub zip_zstd: bool,
    /// Solid block size cap in MiB for .7z archives (1-512)
    #[arg(long, value_name = "MIB")]
    pub solid_block_mib: Option<u64>,
    /// Encrypt the output: AES-256 for .zip and .7z, `age` for tar archives (name them
    /// *.tar.*.age). File names inside .zip stay readable
    #[arg(short = 'p', long)]
    pub password: Option<String>,
    /// Use weak legacy ZIP 2.0 encryption, the only kind Windows Explorer opens (.zip)
    #[arg(long, requires = "password")]
    pub zip_crypto: bool,
    /// Archive comment (.zip only)
    #[arg(long, value_name = "TEXT")]
    pub comment: Option<String>,
    /// Include the root directory name when packing a single directory
    #[arg(long)]
    pub include_root: bool,
    /// Suppress progress output and summary lines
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
#[allow(clippy::struct_excessive_bools)]
pub struct ExtractPolicyArgs {
    /// Use strict extraction quotas (128 MiB/entry, 512 MiB total, 10,000 entries, 50x ratio)
    #[arg(long)]
    pub strict: bool,
    /// Maximum uncompressed size per entry in MiB (0 disables limit)
    #[arg(long, value_name = "MIB")]
    pub max_entry_mib: Option<u64>,
    /// Maximum total uncompressed size in MiB (0 disables limit)
    #[arg(long, value_name = "MIB")]
    pub max_total_mib: Option<u64>,
    /// Maximum number of entries allowed during extraction (0 disables limit)
    #[arg(long)]
    pub max_entries: Option<u64>,
    /// Maximum decompression ratio allowed (0 disables ratio check)
    #[arg(long)]
    pub max_ratio: Option<u64>,
    /// Minimum free disk space to keep on the target volume in MiB (0 disables check; default is adaptive)
    #[arg(long, value_name = "MIB")]
    pub min_free_mib: Option<u64>,
    /// Disable Windows Mark-of-the-Web (Zone.Identifier) propagation
    #[arg(long)]
    pub no_motw: bool,
    /// Behavior when a destination file already exists
    #[arg(long, value_enum, default_value_t = ConflictArg::Fail)]
    pub on_conflict: ConflictArg,
    /// Overwrite existing files (shorthand for --on-conflict overwrite)
    #[arg(long, conflicts_with = "on_conflict")]
    pub overwrite: bool,
    /// Sandbox worker memory ceiling in MiB
    #[arg(long, value_name = "MIB")]
    pub memory_limit_mib: Option<u64>,
    /// Allow running without full OS sandbox enforcement when kernel primitives are unavailable
    #[arg(long)]
    pub allow_degraded_sandbox: bool,
}

impl ExtractPolicyArgs {
    pub fn to_policy(&self) -> Result<ExtractionPolicy> {
        let mut policy = if self.strict {
            ExtractionPolicy::strict()
        } else {
            ExtractionPolicy::default()
        };
        if let Some(mib) = self.max_entry_mib {
            policy.max_entry_bytes = optional_mib_to_bytes(mib, "--max-entry-mib")?;
        }
        if let Some(mib) = self.max_total_mib {
            policy.max_total_bytes = optional_mib_to_bytes(mib, "--max-total-mib")?;
        }
        if let Some(max_entries) = self.max_entries {
            policy.max_entries = (max_entries > 0).then_some(max_entries);
        }
        if let Some(max_ratio) = self.max_ratio {
            policy.max_compression_ratio = (max_ratio > 0).then_some(max_ratio);
        }
        if let Some(min_free_mib) = self.min_free_mib {
            policy.disk_reserve = match optional_mib_to_bytes(min_free_mib, "--min-free-mib")? {
                Some(bytes) => DiskReservePolicy::FixedBytes(bytes),
                None => DiskReservePolicy::Disabled,
            };
        }
        if self.no_motw {
            policy.propagate_motw = false;
        }
        policy.conflict_policy = if self.overwrite {
            ConflictPolicy::Overwrite
        } else {
            self.on_conflict.into()
        };
        Ok(policy)
    }

    pub fn build_broker(&self) -> Result<Broker> {
        let mut config = SandboxConfig::default();
        if let Some(mib) = self.memory_limit_mib {
            config.memory_limit_bytes = mib_to_bytes(mib, "--memory-limit-mib")?;
        }
        config.allow_degraded_sandbox = self.allow_degraded_sandbox;
        Ok(Broker::new(config))
    }
}

#[derive(Debug, Args)]
pub struct UnpackArgs {
    /// Archive file to extract
    pub archive: PathBuf,
    /// Destination directory
    #[arg(short = 'o', long, default_value = ".")]
    pub output: PathBuf,
    /// Password for encrypted archives
    #[arg(short = 'p', long)]
    pub password: Option<String>,
    #[command(flatten)]
    pub policy: ExtractPolicyArgs,
    /// Suppress progress output and summary lines
    #[arg(short = 'q', long)]
    pub quiet: bool,
}

#[derive(Debug, Args)]
pub struct ExtractOneArgs {
    /// Archive file to read from
    pub archive: PathBuf,
    /// Normalized relative entry path inside the archive
    pub entry: String,
    /// Destination directory
    #[arg(short = 'o', long, default_value = ".")]
    pub output: PathBuf,
    /// Password for encrypted archives
    #[arg(short = 'p', long)]
    pub password: Option<String>,
    #[command(flatten)]
    pub policy: ExtractPolicyArgs,
    /// Suppress progress output and summary lines
    #[arg(short = 'q', long)]
    pub quiet: bool,
}

#[derive(Debug, Args)]
pub struct ListArgs {
    /// Archive file to inspect
    pub archive: PathBuf,
    /// Password for encrypted archives (required for encrypted .7z/.rar headers and .age)
    #[arg(short = 'p', long)]
    pub password: Option<String>,
    /// Emit machine-readable JSON array of entry metadata
    #[arg(long)]
    pub json: bool,
    /// Maximum number of entries accepted over IPC
    #[arg(long)]
    pub max_entries: Option<usize>,
    /// Sandbox worker memory ceiling in MiB
    #[arg(long, value_name = "MIB")]
    pub memory_limit_mib: Option<u64>,
    /// Allow running without full OS sandbox enforcement when kernel primitives are unavailable
    #[arg(long)]
    pub allow_degraded_sandbox: bool,
}

#[derive(Debug, Args)]
pub struct VerifySecurityArgs {
    /// Emit machine-readable JSON report
    #[arg(long)]
    pub json: bool,
}

pub fn detect_format(path: &Path) -> Result<ArchiveFormat> {
    ArchiveFormat::from_path(path).ok_or_else(|| {
        AnvilZipError::UnsupportedFormat(format!(
            "cannot detect archive format from extension of `{}`",
            path.display()
        ))
    })
}

pub fn mib_to_bytes(mib: u64, flag: &str) -> Result<u64> {
    if mib == 0 {
        return Err(invalid_input(&format!("{flag} must be >= 1")));
    }
    mib.checked_mul(MIB)
        .ok_or_else(|| invalid_input(&format!("{flag} overflows byte limit")))
}

fn optional_mib_to_bytes(mib: u64, flag: &str) -> Result<Option<u64>> {
    if mib == 0 {
        return Ok(None);
    }
    mib_to_bytes(mib, flag).map(Some)
}

pub fn invalid_input(msg: &str) -> AnvilZipError {
    AnvilZipError::Io(io::Error::new(io::ErrorKind::InvalidInput, msg))
}
