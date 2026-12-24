use anvilzip_sandbox::{CancelHandle, ExtractSummary};
use anvilzip_types::{Result, SafeRelativePath};
use zeroize::Zeroizing;

use crate::cli::{ExtractOneArgs, UnpackArgs, detect_format};
use crate::progress::{format_bytes, install_broker_cancel, make_extract_spinner};

pub fn run_unpack(args: &UnpackArgs) -> Result<()> {
    let format = detect_format(&args.archive)?;
    let policy = args.policy.to_policy()?;
    let broker = args.policy.build_broker()?;

    let cancel = CancelHandle::new();
    install_broker_cancel(&cancel);
    let spinner = make_extract_spinner(args.quiet);

    let result = broker.extract_with_progress(
        &args.archive,
        format,
        &args.output,
        &policy,
        args.password.clone().map(Zeroizing::new),
        Some(&cancel),
        |summary| update_spinner(spinner.as_ref(), summary),
    );

    if let Some(pb) = &spinner {
        pb.finish_and_clear();
    }

    let report = result?;
    if !args.quiet {
        println!(
            "Extracted {} files, {} dirs ({}) -> {}",
            report.files_extracted,
            report.dirs_created,
            format_bytes(report.bytes_written),
            args.output.display()
        );
    }
    Ok(())
}

pub fn run_extract_one(args: &ExtractOneArgs) -> Result<()> {
    let format = detect_format(&args.archive)?;
    let target = SafeRelativePath::parse(&args.entry)?;
    let policy = args.policy.to_policy()?;
    let broker = args.policy.build_broker()?;

    let cancel = CancelHandle::new();
    install_broker_cancel(&cancel);
    let spinner = make_extract_spinner(args.quiet);

    let result = broker.extract_one_with_progress(
        &args.archive,
        format,
        &target,
        &args.output,
        &policy,
        args.password.clone().map(Zeroizing::new),
        Some(&cancel),
        |summary| update_spinner(spinner.as_ref(), summary),
    );

    if let Some(pb) = &spinner {
        pb.finish_and_clear();
    }

    let bytes = result?;
    if !args.quiet {
        println!(
            "Extracted `{}` ({}) -> {}",
            target,
            format_bytes(bytes),
            args.output.display()
        );
    }
    Ok(())
}

fn update_spinner(spinner: Option<&indicatif::ProgressBar>, summary: ExtractSummary) {
    if let Some(pb) = spinner {
        pb.set_position(summary.bytes_written);
        pb.set_message(format!("{} files", summary.files_extracted));
    }
}
