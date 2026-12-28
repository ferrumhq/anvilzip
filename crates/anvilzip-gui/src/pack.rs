use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

pub use anvilzip_formats::pack::{MAX_7Z_SOLID_BLOCK_MIB, SevenZMode, ZipEncryption, ZipMode};
use anvilzip_formats::pack::{PackMethod, PackOptions, pack_inputs_to_file};
use anvilzip_guard::ExtractionPolicy;
use anvilzip_sandbox::{Broker, CancelHandle, SecureTempDir};
use anvilzip_types::{AnvilZipError, ArchiveFormat, Result};
use zeroize::Zeroizing;

use crate::jobs::JobProgress;

#[derive(Clone)]
pub struct PackJobSpec {
    pub inputs: Vec<PathBuf>,
    pub output_path: PathBuf,
    pub format: ArchiveFormat,
    pub zip_mode: ZipMode,
    pub seven_z_mode: SevenZMode,
    pub compression_level: i32,
    pub solid_block_mib: u64,
    pub password: Option<Zeroizing<String>>,
    pub zip_encryption: ZipEncryption,
    pub comment: Option<Vec<u8>>,
    pub threads: usize,
    pub include_root: bool,
    pub test_after_creation: bool,
    pub delete_sources_after_creation: bool,
}

#[derive(Debug, Clone)]
pub struct PackOutcome {
    pub output_path: PathBuf,
    pub entries_packed: u64,
    pub archive_bytes: u64,
    pub tested: bool,
}

#[must_use]
pub fn default_pack_threads() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get().saturating_sub(1).clamp(1, 64))
}

#[must_use]
pub fn max_pack_threads() -> usize {
    std::thread::available_parallelism().map_or(4, |n| n.get().clamp(1, 64))
}

pub fn run_pack_job<F>(
    spec: &PackJobSpec,
    cancel: &CancelHandle,
    cancel_flag: &Arc<AtomicBool>,
    on_progress: F,
) -> Result<PackOutcome>
where
    F: FnMut(JobProgress),
{
    run_pack_job_with_verifier(
        spec,
        cancel_flag,
        on_progress,
        |output_path, format, password, expected_bytes, total_files, report_progress| {
            verify_in_sandbox(
                output_path,
                format,
                password,
                cancel,
                expected_bytes,
                total_files,
                report_progress,
            )
        },
    )
}

fn run_pack_job_with_verifier<F, V>(
    spec: &PackJobSpec,
    cancel_flag: &Arc<AtomicBool>,
    mut on_progress: F,
    verify: V,
) -> Result<PackOutcome>
where
    F: FnMut(JobProgress),
    V: FnOnce(
        &Path,
        ArchiveFormat,
        Option<Zeroizing<String>>,
        u64,
        u64,
        &mut dyn FnMut(JobProgress),
    ) -> Result<()>,
{
    let opts = spec_to_pack_options(spec)?;
    let create_label = format!("Creating {}", file_label(&spec.output_path));
    let mut first_progress = true;

    let packed = pack_inputs_to_file(
        &spec.inputs,
        &spec.output_path,
        &opts,
        cancel_flag.as_ref(),
        |p| {
            let current_item = if first_progress {
                first_progress = false;
                Some(create_label.clone())
            } else {
                None
            };
            on_progress(JobProgress {
                bytes_done: p.bytes_written.min(p.total_input_bytes),
                bytes_total: Some(p.total_input_bytes),
                files_done: 0,
                files_total: Some(p.total_files),
                current_item,
            });
        },
    )?;

    if spec.test_after_creation {
        verify(
            &spec.output_path,
            spec.format,
            spec.password.clone(),
            packed.report.uncompressed_bytes,
            packed.total_files,
            &mut on_progress,
        )?;
    }

    if spec.delete_sources_after_creation {
        let output_canon = fs::canonicalize(&spec.output_path).ok();
        for input in &spec.inputs {
            if output_canon.is_some() && fs::canonicalize(input).ok() == output_canon {
                continue;
            }
            if let Err(err) = trash::delete(input) {
                tracing::warn!(
                    path = %input.display(),
                    error = %err,
                    "failed to move archived source to trash"
                );
            }
        }
    }

    Ok(PackOutcome {
        output_path: spec.output_path.clone(),
        entries_packed: packed.report.entries_packed,
        archive_bytes: packed.archive_bytes,
        tested: spec.test_after_creation,
    })
}

fn spec_to_pack_options(spec: &PackJobSpec) -> Result<PackOptions> {
    let method = match spec.format {
        ArchiveFormat::Zip => PackMethod::Zip {
            mode: spec.zip_mode,
            level: (spec.zip_mode != ZipMode::Store).then_some(spec.compression_level),
        },
        ArchiveFormat::SevenZ => PackMethod::SevenZ {
            mode: spec.seven_z_mode,
            level: (spec.seven_z_mode != SevenZMode::Store).then_some(spec.compression_level),
            solid_block_mib: Some(spec.solid_block_mib),
        },
        ArchiveFormat::TarZst => PackMethod::TarZst {
            level: Some(spec.compression_level),
        },
        ArchiveFormat::Tar => PackMethod::Tar,
        ArchiveFormat::TarGz => PackMethod::TarGz {
            level: Some(spec.compression_level),
        },
        ArchiveFormat::TarXz => PackMethod::TarXz {
            level: Some(spec.compression_level),
        },
        ArchiveFormat::TarBz2 => PackMethod::TarBz2 {
            level: Some(spec.compression_level),
        },
        other => {
            return Err(AnvilZipError::UnsupportedFormat(format!(
                "creating `.{other}` archives is not supported"
            )));
        }
    };

    Ok(PackOptions {
        method,
        threads: Some(spec.threads),
        include_root: spec.include_root,
        password: spec.password.clone(),
        zip_encryption: spec.zip_encryption,
        comment: spec.comment.clone(),
    })
}

fn verify_in_sandbox(
    output_path: &Path,
    format: ArchiveFormat,
    password: Option<Zeroizing<String>>,
    cancel: &CancelHandle,
    expected_bytes: u64,
    total_files: u64,
    on_progress: &mut dyn FnMut(JobProgress),
) -> Result<()> {
    let test_dir = SecureTempDir::new()?;
    let test_label = format!("Testing {}", file_label(output_path));
    on_progress(JobProgress {
        bytes_done: 0,
        bytes_total: Some(expected_bytes),
        files_done: 0,
        files_total: Some(total_files),
        current_item: Some(test_label.clone()),
    });
    Broker::default().extract_with_progress(
        output_path,
        format,
        test_dir.path(),
        &ExtractionPolicy::default(),
        password,
        Some(cancel),
        |summary| {
            on_progress(JobProgress {
                bytes_done: summary.bytes_written,
                bytes_total: Some(expected_bytes),
                files_done: summary.files_extracted,
                files_total: Some(total_files),
                current_item: Some(test_label.clone()),
            });
        },
    )?;
    drop(test_dir);
    Ok(())
}

fn file_label(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

#[cfg(test)]
#[path = "pack_tests.rs"]
mod tests;
