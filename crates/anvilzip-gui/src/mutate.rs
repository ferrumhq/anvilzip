use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anvilzip_formats::common::{InputEntry, collect_directory};
use anvilzip_formats::pack::{
    PackMethod, PackOptions, SevenZMode, ZipEncryption, ZipMode, collect_inputs,
    pack_entries_to_temp_file, validate_pack_options,
};
use anvilzip_guard::{ConflictPolicy, ExtractionPolicy};
use anvilzip_sandbox::{Broker, CancelHandle, ExtractSummary, SandboxConfig, SecureTempDir};
use anvilzip_types::{AnvilZipError, ArchiveFormat, Result, SafeRelativePath};
use zeroize::Zeroizing;

use crate::jobs::{JobProgress, file_name_string};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveDeleteTarget {
    pub path: SafeRelativePath,
    pub is_dir: bool,
}

#[derive(Debug, Clone)]
pub enum ArchiveMutationOp {
    AddInputs {
        target_dir: Vec<String>,
        sources: Vec<PathBuf>,
    },
    DeleteEntries {
        targets: Vec<ArchiveDeleteTarget>,
    },
    RenameEntry {
        old_path: SafeRelativePath,
        is_dir: bool,
        new_name: String,
    },
    CreateFolder {
        parent_dir: Vec<String>,
        folder_name: String,
    },
}

#[derive(Clone)]
pub struct ArchiveMutationJobSpec {
    pub archive_path: PathBuf,
    pub format: ArchiveFormat,
    pub is_encrypted: bool,
    pub op: ArchiveMutationOp,
    pub policy: ExtractionPolicy,
    pub allow_degraded_sandbox: bool,
    pub password: Option<Zeroizing<String>>,
    pub threads: usize,
    pub zip_mode: ZipMode,
    pub seven_z_mode: SevenZMode,
    pub compression_level: i32,
    pub solid_block_mib: u64,
}

impl fmt::Debug for ArchiveMutationJobSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArchiveMutationJobSpec")
            .field("archive_path", &self.archive_path)
            .field("format", &self.format)
            .field("is_encrypted", &self.is_encrypted)
            .field("op", &self.op)
            .field("allow_degraded_sandbox", &self.allow_degraded_sandbox)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("threads", &self.threads)
            .field("zip_mode", &self.zip_mode)
            .field("seven_z_mode", &self.seven_z_mode)
            .field("compression_level", &self.compression_level)
            .field("solid_block_mib", &self.solid_block_mib)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct ArchiveMutationOutcome {
    pub archive_path: PathBuf,
    pub format: ArchiveFormat,
    pub summary: String,
    pub focus_name: Option<String>,
    pub next_inner_dir: Option<Vec<String>>,
}

/// Single source of truth determining whether an open archive can be mutated safely.
///
/// # Errors
///
/// Returns a static user-facing reason when editing is forbidden for this container.
pub fn check_archive_mutable(
    archive_path: &Path,
    format: ArchiveFormat,
    is_encrypted: bool,
) -> std::result::Result<(), &'static str> {
    // Compressed tarballs can be created, but live editing of them is not offered.
    if !matches!(
        format,
        ArchiveFormat::Zip | ArchiveFormat::SevenZ | ArchiveFormat::TarZst | ArchiveFormat::Tar
    ) {
        return Err("Editing is only supported for .zip, .7z, .tar.zst, and .tar archives");
    }
    if ArchiveFormat::from_path(archive_path) != Some(format) {
        return Err(
            "Editing self-extracting, multi-volume, or mismatched containers is not supported",
        );
    }
    // Rebuilding would drop the encryption; only `.7z` keeps it. A drop onto a closed
    // archive has not listed it yet, so the `.age` name counts on its own.
    let sealed_name = archive_path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("age"));
    if sealed_name || (is_encrypted && format != ArchiveFormat::SevenZ) {
        return Err("Password-protected .zip and tar archives cannot be edited yet.");
    }
    Ok(())
}

/// Validates a user-entered single file or folder name against [`SafeRelativePath`].
///
/// # Errors
///
/// Returns a user-facing validation error if the name is empty, contains separators,
/// or violates archive path safety rules.
pub fn validate_single_segment_name(raw: &str) -> std::result::Result<SafeRelativePath, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Name must not be empty".to_owned());
    }
    if trimmed.contains('/') || trimmed.contains('\\') {
        return Err("Name must not contain path separators".to_owned());
    }
    let rel = SafeRelativePath::parse(trimmed).map_err(|err| err.to_string())?;
    if rel.components().count() != 1 {
        return Err("Name must be a single path segment".to_owned());
    }
    Ok(rel)
}

/// Rebuilds an existing archive transactionally: extracts in sandbox, applies the mutation,
/// writes to a sibling `.tmp`, verifies `.tmp` in sandbox, preserves MoTW, and atomically replaces.
///
/// # Errors
///
/// Returns validation, sandbox, quota, MoTW, cancellation, or I/O errors while leaving the
/// original archive untouched.
pub fn run_archive_mutation_job<F>(
    spec: &ArchiveMutationJobSpec,
    cancel: &CancelHandle,
    cancel_flag: &Arc<AtomicBool>,
    on_progress: F,
) -> Result<ArchiveMutationOutcome>
where
    F: FnMut(JobProgress),
{
    let broker = Broker::new(SandboxConfig {
        allow_degraded_sandbox: spec.allow_degraded_sandbox,
        ..SandboxConfig::default()
    });
    run_archive_mutation_job_with_extractor(
        spec,
        cancel_flag,
        on_progress,
        |archive_path, password| {
            broker
                .list_listing_with_cancel(
                    archive_path,
                    Some(ArchiveFormat::Zip),
                    password.cloned(),
                    Some(cancel),
                )
                .map(|listing| listing.comment)
        },
        |archive_path, format, dest, policy, password, progress_cb| {
            broker.extract_with_progress(
                archive_path,
                format,
                dest,
                policy,
                password.cloned(),
                Some(cancel),
                progress_cb,
            )?;
            Ok(())
        },
    )
}

#[allow(clippy::too_many_lines)]
fn run_archive_mutation_job_with_extractor<F, C, E>(
    spec: &ArchiveMutationJobSpec,
    cancel_flag: &Arc<AtomicBool>,
    mut on_progress: F,
    read_comment: C,
    mut extract_in_sandbox: E,
) -> Result<ArchiveMutationOutcome>
where
    F: FnMut(JobProgress),
    C: FnOnce(&Path, Option<&Zeroizing<String>>) -> Result<Option<Vec<u8>>>,
    E: FnMut(
        &Path,
        ArchiveFormat,
        &Path,
        &ExtractionPolicy,
        Option<&Zeroizing<String>>,
        &mut dyn FnMut(ExtractSummary),
    ) -> Result<()>,
{
    check_archive_mutable(&spec.archive_path, spec.format, spec.is_encrypted)
        .map_err(invalid_input)?;
    check_cancelled(cancel_flag)?;
    prevalidate_op(&spec.archive_path, &spec.op)?;

    let mut pack_opts = build_pack_options(spec)?;
    // Only `.zip` carries a comment; its raw bytes are copied over without re-encoding.
    if spec.format == ArchiveFormat::Zip {
        pack_opts.comment = read_comment(&spec.archive_path, spec.password.as_ref())?;
    }
    validate_pack_options(&pack_opts)?;
    let archive_name = file_name_string(&spec.archive_path);

    let staging_dir = SecureTempDir::new()?;
    let mut internal_policy = spec.policy.clone();
    internal_policy.propagate_motw = false;
    internal_policy.conflict_policy = ConflictPolicy::Overwrite;

    let stage_label = format!("Preparing {archive_name}");
    on_progress(JobProgress {
        current_item: Some(stage_label.clone()),
        ..JobProgress::default()
    });
    extract_in_sandbox(
        &spec.archive_path,
        spec.format,
        staging_dir.path(),
        &internal_policy,
        spec.password.as_ref(),
        &mut |summary| {
            on_progress(JobProgress {
                bytes_done: summary.bytes_written,
                bytes_total: None,
                files_done: summary.files_extracted,
                files_total: None,
                current_item: Some(stage_label.clone()),
            });
        },
    )?;
    check_cancelled(cancel_flag)?;

    let mut entries = collect_directory(staging_dir.path(), false)?;
    let (summary, focus_name, next_inner_dir) =
        apply_mutation(&mut entries, staging_dir.path(), &spec.op, &archive_name)?;
    check_cancelled(cancel_flag)?;

    let pack_label = format!("Rebuilding {archive_name}");
    let mut first_pack = true;
    let (pending, packed) = pack_entries_to_temp_file(
        &entries,
        &spec.archive_path,
        &pack_opts,
        cancel_flag.as_ref(),
        |p| {
            let current_item = if first_pack {
                first_pack = false;
                Some(pack_label.clone())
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
    check_cancelled(cancel_flag)?;

    let verify_dir = SecureTempDir::new()?;
    let verify_label = format!("Verifying {archive_name}");
    on_progress(JobProgress {
        bytes_done: 0,
        bytes_total: Some(packed.report.uncompressed_bytes),
        files_done: 0,
        files_total: Some(packed.total_files),
        current_item: Some(verify_label.clone()),
    });
    extract_in_sandbox(
        pending.path(),
        spec.format,
        verify_dir.path(),
        &internal_policy,
        spec.password.as_ref(),
        &mut |summary| {
            on_progress(JobProgress {
                bytes_done: summary.bytes_written,
                bytes_total: Some(packed.report.uncompressed_bytes),
                files_done: summary.files_extracted,
                files_total: Some(packed.total_files),
                current_item: Some(verify_label.clone()),
            });
        },
    )?;
    check_cancelled(cancel_flag)?;
    drop(verify_dir);
    drop(staging_dir);

    if let Some(motw) = anvilzip_guard::read_motw(&spec.archive_path)? {
        anvilzip_guard::write_motw(pending.path(), &motw)?;
    }
    check_cancelled(cancel_flag)?;
    pending.persist(&spec.archive_path)?;

    Ok(ArchiveMutationOutcome {
        archive_path: spec.archive_path.clone(),
        format: spec.format,
        summary,
        focus_name,
        next_inner_dir,
    })
}

fn prevalidate_op(archive_path: &Path, op: &ArchiveMutationOp) -> Result<()> {
    match op {
        ArchiveMutationOp::AddInputs {
            target_dir,
            sources,
        } => {
            if sources.is_empty() {
                return Err(invalid_input("at least one file or folder is required"));
            }
            parse_dir_prefix(target_dir)?;
            let archive_canon =
                fs::canonicalize(archive_path).unwrap_or_else(|_| archive_path.to_path_buf());
            for src in sources {
                let meta = fs::symlink_metadata(src)?;
                if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                    return Err(invalid_input(&format!(
                        "refusing to add symlink or reparse point `{}`",
                        src.display()
                    )));
                }
                let src_canon = fs::canonicalize(src).unwrap_or_else(|_| src.clone());
                if src_canon == archive_canon
                    || (meta.is_dir() && archive_canon.starts_with(&src_canon))
                {
                    return Err(invalid_input(
                        "cannot add an open archive (or its parent folder) into itself",
                    ));
                }
            }
        }
        ArchiveMutationOp::DeleteEntries { targets } => {
            if targets.is_empty() {
                return Err(invalid_input("no entries selected for deletion"));
            }
        }
        ArchiveMutationOp::RenameEntry { new_name, .. } => {
            validate_single_segment_name(new_name).map_err(|msg| invalid_input(&msg))?;
        }
        ArchiveMutationOp::CreateFolder {
            parent_dir,
            folder_name,
        } => {
            parse_dir_prefix(parent_dir)?;
            validate_single_segment_name(folder_name).map_err(|msg| invalid_input(&msg))?;
        }
    }
    Ok(())
}

fn apply_mutation(
    entries: &mut Vec<InputEntry>,
    staging_root: &Path,
    op: &ArchiveMutationOp,
    archive_name: &str,
) -> Result<(String, Option<String>, Option<Vec<String>>)> {
    match op {
        ArchiveMutationOp::AddInputs {
            target_dir,
            sources,
        } => {
            let prefix = parse_dir_prefix(target_dir)?;
            let mut collected = collect_inputs(sources, true)?.entries;
            if let Some(dir_prefix) = &prefix {
                for entry in &mut collected {
                    let combined = format!("{}/{}", dir_prefix.as_str(), entry.archive_path);
                    entry.archive_path = SafeRelativePath::parse(&combined)?;
                }
            }
            merge_added_entries(entries, collected)?;
            let focus = if sources.len() == 1 {
                sources[0]
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
            } else {
                None
            };
            let summary = format!("Added {} item(s) to {archive_name}", sources.len());
            Ok((summary, focus, None))
        }
        ArchiveMutationOp::DeleteEntries { targets } => {
            entries.retain(|entry| {
                !targets.iter().any(|target| {
                    entry.archive_path == target.path
                        || (target.is_dir && is_descendant_of(&entry.archive_path, &target.path))
                })
            });
            let summary = format!("Deleted {} item(s) from {archive_name}", targets.len());
            Ok((summary, None, None))
        }
        ArchiveMutationOp::RenameEntry {
            old_path,
            is_dir,
            new_name,
        } => {
            let new_seg =
                validate_single_segment_name(new_name).map_err(|msg| invalid_input(&msg))?;
            let old_name = old_path
                .components()
                .last()
                .unwrap_or(old_path.as_str())
                .to_owned();
            rename_entries(entries, old_path, *is_dir, &new_seg)?;
            let summary = format!(
                "Renamed \"{old_name}\" to \"{}\" in {archive_name}",
                new_seg.as_str()
            );
            Ok((summary, Some(new_seg.as_str().to_owned()), None))
        }
        ArchiveMutationOp::CreateFolder {
            parent_dir,
            folder_name,
        } => {
            let folder_seg =
                validate_single_segment_name(folder_name).map_err(|msg| invalid_input(&msg))?;
            let new_dir = join_dir_segment(parent_dir, &folder_seg)?;
            if entries
                .iter()
                .any(|e| entry_conflicts_with_target(e, &new_dir))
            {
                return Err(invalid_input(&format!(
                    "an entry named `{}` already exists in this folder",
                    folder_seg.as_str()
                )));
            }
            let on_disk = new_dir.join_onto(staging_root);
            fs::create_dir_all(&on_disk)?;
            *entries = collect_directory(staging_root, false)?;
            let summary = format!(
                "Created folder \"{}\" in {archive_name}",
                folder_seg.as_str()
            );
            Ok((summary, Some(folder_seg.as_str().to_owned()), None))
        }
    }
}

fn merge_added_entries(existing: &mut Vec<InputEntry>, added: Vec<InputEntry>) -> Result<()> {
    let mut index_by_path: HashMap<String, (usize, bool)> = existing
        .iter()
        .enumerate()
        .map(|(i, e)| (e.archive_path.as_str().to_owned(), (i, e.is_dir)))
        .collect();

    for incoming in added {
        let path_str = incoming.archive_path.as_str();
        for ancestor in ancestor_prefixes(path_str) {
            if let Some(&(_, is_dir)) = index_by_path.get(ancestor)
                && !is_dir
            {
                return Err(invalid_input(&format!(
                    "cannot add `{path_str}` because `{ancestor}` is an existing file"
                )));
            }
        }

        if let Some(&(idx, existing_is_dir)) = index_by_path.get(path_str) {
            if existing_is_dir != incoming.is_dir {
                return Err(invalid_input(&format!(
                    "cannot replace {} `{path_str}` with a {}",
                    if existing_is_dir { "folder" } else { "file" },
                    if incoming.is_dir { "folder" } else { "file" }
                )));
            }
            existing[idx] = incoming;
            continue;
        }

        if !incoming.is_dir
            && existing
                .iter()
                .any(|e| is_descendant_of(&e.archive_path, &incoming.archive_path))
        {
            return Err(invalid_input(&format!(
                "cannot add file `{path_str}` because a folder with that name already exists"
            )));
        }

        let idx = existing.len();
        index_by_path.insert(path_str.to_owned(), (idx, incoming.is_dir));
        existing.push(incoming);
    }

    existing.sort_by(|a, b| a.archive_path.cmp(&b.archive_path));
    Ok(())
}

fn rename_entries(
    entries: &mut [InputEntry],
    old_path: &SafeRelativePath,
    is_dir: bool,
    new_seg: &SafeRelativePath,
) -> Result<()> {
    let new_path = replace_last_component(old_path, new_seg)?;
    if new_path == *old_path {
        return Err(invalid_input("new name is identical to the current name"));
    }

    let is_target =
        |p: &SafeRelativePath| p == old_path || (is_dir && is_descendant_of(p, old_path));

    if !entries.iter().any(|e| is_target(&e.archive_path)) {
        return Err(invalid_input(&format!(
            "entry `{}` was not found in the archive",
            old_path.as_str()
        )));
    }

    for entry in entries.iter().filter(|e| !is_target(&e.archive_path)) {
        if entry_conflicts_with_target(entry, &new_path) {
            return Err(invalid_input(&format!(
                "an entry named `{}` already exists in this folder",
                new_seg.as_str()
            )));
        }
    }

    let old_prefix = format!("{}/", old_path.as_str());
    for entry in entries.iter_mut() {
        if entry.archive_path == *old_path {
            entry.archive_path = new_path.clone();
        } else if is_dir && let Some(suffix) = entry.archive_path.as_str().strip_prefix(&old_prefix)
        {
            let combined = format!("{}/{suffix}", new_path.as_str());
            entry.archive_path = SafeRelativePath::parse(&combined)?;
        }
    }

    entries.sort_by(|a, b| a.archive_path.cmp(&b.archive_path));
    Ok(())
}

fn build_pack_options(spec: &ArchiveMutationJobSpec) -> Result<PackOptions> {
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
        other => {
            return Err(AnvilZipError::UnsupportedFormat(format!(
                "editing `.{other}` archives is not supported"
            )));
        }
    };

    Ok(PackOptions {
        method,
        threads: Some(spec.threads.max(1)),
        include_root: false,
        password: (spec.format == ArchiveFormat::SevenZ)
            .then(|| spec.password.clone())
            .flatten(),
        zip_encryption: ZipEncryption::Aes256,
        comment: None,
    })
}

fn parse_dir_prefix(dir: &[String]) -> Result<Option<SafeRelativePath>> {
    if dir.is_empty() {
        return Ok(None);
    }
    let joined = dir.join("/");
    Ok(Some(SafeRelativePath::parse(&joined)?))
}

fn join_dir_segment(parent_dir: &[String], seg: &SafeRelativePath) -> Result<SafeRelativePath> {
    match parse_dir_prefix(parent_dir)? {
        Some(prefix) => Ok(SafeRelativePath::parse(&format!(
            "{}/{}",
            prefix.as_str(),
            seg.as_str()
        ))?),
        None => Ok(seg.clone()),
    }
}

fn replace_last_component(
    path: &SafeRelativePath,
    new_seg: &SafeRelativePath,
) -> Result<SafeRelativePath> {
    let mut parts: Vec<&str> = path.components().collect();
    if let Some(last) = parts.last_mut() {
        *last = new_seg.as_str();
    }
    Ok(SafeRelativePath::parse(&parts.join("/"))?)
}

fn is_descendant_of(candidate: &SafeRelativePath, ancestor: &SafeRelativePath) -> bool {
    candidate
        .as_str()
        .strip_prefix(ancestor.as_str())
        .is_some_and(|rest| rest.starts_with('/'))
}

fn ancestor_prefixes(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').map(|(idx, _)| &path[..idx])
}

fn entry_conflicts_with_target(entry: &InputEntry, target: &SafeRelativePath) -> bool {
    let mut e_it = entry.archive_path.components();
    let mut t_it = target.components();
    loop {
        match (e_it.next(), t_it.next()) {
            (Some(x), Some(y)) => {
                if !x.eq_ignore_ascii_case(y) {
                    return false;
                }
            }
            (_, None) => return true,
            (None, Some(_)) => return !entry.is_dir,
        }
    }
}

fn check_cancelled(flag: &AtomicBool) -> Result<()> {
    if flag.load(Ordering::SeqCst) {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::Interrupted,
            "operation cancelled",
        )));
    }
    Ok(())
}

fn invalid_input(msg: &str) -> AnvilZipError {
    AnvilZipError::Io(io::Error::new(io::ErrorKind::InvalidInput, msg))
}

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
const fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

#[cfg(test)]
#[path = "mutate_tests.rs"]
mod tests;
