//! Argument pieces shared by several commands.

use std::convert::Infallible;
use std::fmt;
use std::io;
use std::str::FromStr;

use anvilzip_guard::{DiskReservePolicy, ExtractionPolicy};
use anvilzip_sandbox::SandboxConfig;
use anvilzip_types::{AnvilZipError, Result};
use clap::Args;
use zeroize::Zeroizing;

const MIB: u64 = 1024 * 1024;
const ADVANCED: &str = "Advanced";

/// A password taken from the command line: zeroized on drop, never printed by `Debug`.
#[derive(Clone)]
pub struct Password(Zeroizing<String>);

impl Password {
    pub fn secret(&self) -> Zeroizing<String> {
        self.0.clone()
    }
}

impl FromStr for Password {
    type Err = Infallible;

    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        Ok(Self(Zeroizing::new(text.to_owned())))
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Args)]
pub struct PasswordArgs {
    /// Password (visible to other programs while the command runs; -e is safer)
    #[arg(short = 'p', long, value_name = "PASSWORD")]
    pub password: Option<Password>,
    /// Ask for the password without showing it
    #[arg(short = 'e', long, conflicts_with = "password")]
    pub ask_password: bool,
}

#[derive(Debug, Args)]
pub struct SandboxArgs {
    /// Sandbox worker memory ceiling in MiB
    #[arg(long, value_name = "MIB", help_heading = ADVANCED, hide_short_help = true)]
    pub memory_limit_mib: Option<u64>,
    /// Run without full OS sandbox enforcement when the system cannot provide it
    #[arg(long, help_heading = ADVANCED, hide_short_help = true)]
    pub allow_degraded_sandbox: bool,
}

impl SandboxArgs {
    pub fn config(&self) -> Result<SandboxConfig> {
        let mut config = SandboxConfig::default();
        if let Some(mib) = self.memory_limit_mib {
            config.memory_limit_bytes = mib_to_bytes(mib, "--memory-limit-mib")?;
        }
        config.allow_degraded_sandbox = self.allow_degraded_sandbox;
        Ok(config)
    }
}

#[derive(Debug, Args)]
pub struct LimitArgs {
    /// Strict limits (128 MiB per entry, 512 MiB total, 10,000 entries, 50x ratio)
    #[arg(long, help_heading = ADVANCED, hide_short_help = true)]
    pub strict: bool,
    /// Largest unpacked entry in MiB (0 removes the limit)
    #[arg(long, value_name = "MIB", help_heading = ADVANCED, hide_short_help = true)]
    pub max_entry_mib: Option<u64>,
    /// Largest unpacked total in MiB (0 removes the limit)
    #[arg(long, value_name = "MIB", help_heading = ADVANCED, hide_short_help = true)]
    pub max_total_mib: Option<u64>,
    /// Most entries allowed (0 removes the limit)
    #[arg(long, value_name = "COUNT", help_heading = ADVANCED, hide_short_help = true)]
    pub max_entries: Option<u64>,
    /// Highest compression ratio allowed (0 removes the check)
    #[arg(long, value_name = "RATIO", help_heading = ADVANCED, hide_short_help = true)]
    pub max_ratio: Option<u64>,
    /// Free disk space to keep in MiB (0 removes the check; adaptive by default)
    #[arg(long, value_name = "MIB", help_heading = ADVANCED, hide_short_help = true)]
    pub min_free_mib: Option<u64>,
}

impl LimitArgs {
    pub fn policy(&self) -> Result<ExtractionPolicy> {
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
        if let Some(mib) = self.min_free_mib {
            policy.disk_reserve = match optional_mib_to_bytes(mib, "--min-free-mib")? {
                Some(bytes) => DiskReservePolicy::FixedBytes(bytes),
                None => DiskReservePolicy::Disabled,
            };
        }
        Ok(policy)
    }
}

/// Marks an error as a mistake in the arguments, which exits with code 2.
#[derive(Debug)]
pub struct UsageError(String);

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UsageError {}

pub fn usage_error(message: impl Into<String>) -> AnvilZipError {
    AnvilZipError::Io(io::Error::new(
        io::ErrorKind::InvalidInput,
        UsageError(message.into()),
    ))
}

pub fn mib_to_bytes(mib: u64, flag: &str) -> Result<u64> {
    if mib == 0 {
        return Err(usage_error(format!("{flag} must be at least 1")));
    }
    mib.checked_mul(MIB)
        .ok_or_else(|| usage_error(format!("{flag} is too large")))
}

fn optional_mib_to_bytes(mib: u64, flag: &str) -> Result<Option<u64>> {
    if mib == 0 {
        return Ok(None);
    }
    mib_to_bytes(mib, flag).map(Some)
}
