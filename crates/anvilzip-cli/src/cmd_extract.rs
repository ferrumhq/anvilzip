//! `extract` and `test`.

use std::io;
use std::path::Path;

use anvilzip_guard::{ConflictPolicy, ExtractionPolicy};
use anvilzip_sandbox::{Broker, CancelHandle, ExtractSummary, SecureTempDir};
use anvilzip_types::{AnvilZipError, Result, SafeRelativePath};
use zeroize::Zeroizing;

use crate::args::usage_error;
use crate::cli::{ExtractArgs, TestArgs};
use crate::password;
use crate::progress::{format_bytes, install_broker_cancel, make_extract_spinner};

struct Job<'a> {
    broker: Broker,
    archive: &'a Path,
    destination: &'a Path,
    policy: ExtractionPolicy,
    cancel: CancelHandle,
    quiet: bool,
}

pub fn run_extract(args: &ExtractArgs) -> Result<()> {
    let wanted = parse_entries(&args.entries)?;
    let mut policy = args.limits.policy()?;
    policy.conflict_policy = if args.overwrite {
        ConflictPolicy::Overwrite
    } else {
        args.on_conflict.into()
    };
    let job = Job {
        broker: Broker::new(args.sandbox.config()?),
        archive: &args.archive,
        destination: &args.output,
        policy,
        cancel: CancelHandle::new(),
        quiet: args.quiet,
    };

    let initial = password::requested(&args.password)?;
    install_broker_cancel(&job.cancel);
    let report = password::with_password(initial, &job.cancel, |password| {
        let targets = if wanted.is_empty() {
            Vec::new()
        } else {
            select_entries(&job, &wanted, password.clone())?
        };
        job.extract(password, targets)
    })?;

    if !args.quiet {
        println!(
            "Extracted {} files, {} folders ({}) -> {}",
            report.files_extracted,
            report.dirs_created,
            format_bytes(report.bytes_written),
            args.output.display()
        );
    }
    Ok(())
}

/// Unpacks everything into a private temporary folder, the same way the window tests an archive.
pub fn run_test(args: &TestArgs) -> Result<()> {
    let temp = SecureTempDir::new()?;
    let job = Job {
        broker: Broker::new(args.sandbox.config()?),
        archive: &args.archive,
        destination: temp.path(),
        policy: args.limits.policy()?,
        cancel: CancelHandle::new(),
        quiet: args.quiet,
    };

    let initial = password::requested(&args.password)?;
    install_broker_cancel(&job.cancel);
    let report = password::with_password(initial, &job.cancel, |password| {
        job.extract(password, Vec::new())
    })?;

    if !args.quiet {
        println!(
            "OK: {} files, {} folders ({})",
            report.files_extracted,
            report.dirs_created,
            format_bytes(report.bytes_written)
        );
    }
    Ok(())
}

impl Job<'_> {
    fn extract(
        &self,
        password: Option<Zeroizing<String>>,
        targets: Vec<SafeRelativePath>,
    ) -> Result<anvilzip_formats::ExtractReport> {
        let spinner = make_extract_spinner(self.quiet);
        let result = self.broker.extract_auto_with_progress(
            self.archive,
            None,
            self.destination,
            &self.policy,
            password,
            targets,
            Some(&self.cancel),
            |summary| update_spinner(spinner.as_ref(), summary),
        );
        if let Some(pb) = &spinner {
            pb.finish_and_clear();
        }
        result
    }
}

fn parse_entries(entries: &[String]) -> Result<Vec<SafeRelativePath>> {
    entries
        .iter()
        .map(|entry| {
            SafeRelativePath::parse(entry.trim_end_matches(['/', '\\']))
                .map_err(|err| usage_error(format!("`{entry}` is not an entry path: {err}")))
        })
        .collect()
}

/// Expands every requested path to the entries of the archive it names.
fn select_entries(
    job: &Job<'_>,
    wanted: &[SafeRelativePath],
    password: Option<Zeroizing<String>>,
) -> Result<Vec<SafeRelativePath>> {
    let listing =
        job.broker
            .list_listing_with_cancel(job.archive, None, password, Some(&job.cancel))?;
    let paths: Vec<SafeRelativePath> = listing.entries.into_iter().map(|e| e.path).collect();
    matching(&paths, wanted)
}

fn matching(
    paths: &[SafeRelativePath],
    wanted: &[SafeRelativePath],
) -> Result<Vec<SafeRelativePath>> {
    let mut selected: Vec<SafeRelativePath> = Vec::new();
    for target in wanted {
        let folder = format!("{}/", target.as_str());
        let before = selected.len();
        let found = paths
            .iter()
            .filter(|path| path.as_str() == target.as_str() || path.as_str().starts_with(&folder));
        selected.extend(found.cloned());
        if selected.len() == before {
            return Err(AnvilZipError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                format!("`{target}` is not in the archive"),
            )));
        }
    }
    selected.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    selected.dedup();
    Ok(selected)
}

fn update_spinner(spinner: Option<&indicatif::ProgressBar>, summary: ExtractSummary) {
    if let Some(pb) = spinner {
        pb.set_position(summary.bytes_written);
        pb.set_message(format!("{} files", summary.files_extracted));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::{matching, parse_entries};

    #[test]
    fn a_folder_selects_its_contents_and_nothing_with_a_shared_prefix() {
        let paths = parse_entries(&["a/x".into(), "a/y/z".into(), "ab".into()]).unwrap();
        let picked = matching(&paths, &parse_entries(&["a/".into()]).unwrap()).unwrap();
        assert_eq!(picked, paths[..2]);
        assert!(matching(&paths, &parse_entries(&["b".into()]).unwrap()).is_err());
    }
}
