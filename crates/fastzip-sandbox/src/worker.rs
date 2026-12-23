use std::fs::File;
use std::io;
use std::path::Path;
use std::process::{Command, Stdio};

use fastzip_formats::{seven_z, tar_gz, tar_xz, tar_zst, zip};
use fastzip_guard::{ExtractionPolicy, GuardContext, MotwTag};
use fastzip_types::{ArchiveFormat, EntryMetadata, FastZipError, Result, SafeRelativePath};

use crate::ipc::{
    ExtractSummary, ExtractionPolicyDto, SandboxSelfTestReport, SandboxStatus, WorkerEnvelope,
    WorkerRequest, WorkerResponse, read_frame, write_frame,
};
use crate::platform::apply_worker_sandbox;

/// Entry point executed inside the isolated worker process.
///
/// Reads a single [`WorkerEnvelope`] from `stdin`, enforces OS sandbox restrictions before
/// touching any archive path, executes the requested operation, and writes the
/// [`WorkerResponse`] frame to `stdout`.
///
/// # Errors
///
/// Returns an error if IPC framing fails. Operational archive/security errors are encoded
/// into [`WorkerResponse::Error`] and returned cleanly to the broker.
pub fn run_worker_stdio() -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    let envelope: WorkerEnvelope = read_frame(&mut reader)?;

    let response = match apply_worker_sandbox(&envelope.sandbox) {
        Ok(status) => dispatch_request(status, envelope.request),
        Err(err) => WorkerResponse::from_error(&err),
    };

    write_frame(&mut writer, &response)
}

fn dispatch_request(status: SandboxStatus, request: WorkerRequest) -> WorkerResponse {
    match request {
        WorkerRequest::List {
            archive_path,
            format,
            password,
        } => match handle_list(&archive_path, format, password.as_deref()) {
            Ok(entries) => WorkerResponse::Entries(entries),
            Err(err) => WorkerResponse::from_error(&err),
        },
        WorkerRequest::Extract {
            archive_path,
            format,
            dest_root,
            policy,
            password,
            target,
            source_motw_raw,
        } => match handle_extract(
            &archive_path,
            format,
            &dest_root,
            policy,
            password.as_deref(),
            target.as_ref(),
            source_motw_raw,
        ) {
            Ok(summary) => WorkerResponse::Extracted(summary),
            Err(err) => WorkerResponse::from_error(&err),
        },
        WorkerRequest::SelfTest { forbidden_path } => {
            WorkerResponse::SelfTest(run_self_test(status, forbidden_path.as_deref()))
        }
    }
}

fn handle_list(
    archive_path: &Path,
    format: ArchiveFormat,
    password: Option<&str>,
) -> Result<Vec<EntryMetadata>> {
    match format {
        ArchiveFormat::Zip => zip::list_file(archive_path),
        ArchiveFormat::SevenZ => seven_z::list_file_with_password(archive_path, password),
        ArchiveFormat::TarZst => tar_zst::list_file(archive_path),
        ArchiveFormat::TarGz => tar_gz::list_file(archive_path),
        ArchiveFormat::TarXz => tar_xz::list_file(archive_path),
        ArchiveFormat::Rar => Err(FastZipError::UnsupportedFormat(
            "RAR worker backend is not yet enabled".to_owned(),
        )),
    }
}

fn handle_extract(
    archive_path: &Path,
    format: ArchiveFormat,
    dest_root: &Path,
    policy_dto: ExtractionPolicyDto,
    password: Option<&str>,
    target: Option<&SafeRelativePath>,
    source_motw_raw: Option<String>,
) -> Result<ExtractSummary> {
    let policy = ExtractionPolicy::from(policy_dto);
    let motw = source_motw_raw.and_then(MotwTag::from_raw);
    let mut guard = GuardContext::new(dest_root, policy)?.with_motw(motw);
    let file = File::open(archive_path)?;

    if let Some(target_path) = target {
        let bytes_written = match format {
            ArchiveFormat::Zip => zip::extract_one_from_reader(file, target_path, &mut guard)?,
            ArchiveFormat::SevenZ => seven_z::extract_one_from_reader_with_password(
                file,
                password,
                target_path,
                &mut guard,
            )?,
            ArchiveFormat::TarZst => {
                tar_zst::extract_one_from_reader(file, target_path, &mut guard)?
            }
            ArchiveFormat::TarGz => tar_gz::extract_one_from_reader(file, target_path, &mut guard)?,
            ArchiveFormat::TarXz => tar_xz::extract_one_from_reader(file, target_path, &mut guard)?,
            ArchiveFormat::Rar => {
                return Err(FastZipError::UnsupportedFormat(
                    "RAR worker backend is not yet enabled".to_owned(),
                ));
            }
        };
        return Ok(ExtractSummary {
            files_extracted: 1,
            dirs_created: 0,
            bytes_written,
        });
    }

    let report = match format {
        ArchiveFormat::Zip => zip::extract_reader(file, &mut guard)?,
        ArchiveFormat::SevenZ => seven_z::extract_reader_with_password(file, password, &mut guard)?,
        ArchiveFormat::TarZst => tar_zst::extract_reader(file, &mut guard)?,
        ArchiveFormat::TarGz => tar_gz::extract_reader(file, &mut guard)?,
        ArchiveFormat::TarXz => tar_xz::extract_reader(file, &mut guard)?,
        ArchiveFormat::Rar => {
            return Err(FastZipError::UnsupportedFormat(
                "RAR worker backend is not yet enabled".to_owned(),
            ));
        }
    };
    Ok(ExtractSummary::from(report))
}

fn run_self_test(status: SandboxStatus, forbidden_path: Option<&Path>) -> SandboxSelfTestReport {
    let child_process_blocked = probe_child_process_blocked();
    let network_socket_blocked = probe_network_socket_blocked();
    let forbidden_read_blocked = forbidden_path.map(|path| File::open(path).is_err());

    SandboxSelfTestReport {
        status,
        child_process_blocked,
        network_socket_blocked,
        forbidden_read_blocked,
    }
}

fn probe_child_process_blocked() -> bool {
    #[cfg(windows)]
    let mut cmd = {
        let mut c = Command::new("cmd.exe");
        c.args(["/C", "exit", "0"]);
        c
    };
    #[cfg(not(windows))]
    let mut cmd = Command::new("/bin/true");

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    match cmd.spawn() {
        Ok(mut child) => {
            if let Err(err) = child.wait() {
                tracing::warn!(error = %err, "failed to wait on self-test child process");
            }
            false
        }
        Err(_) => true,
    }
}

fn probe_network_socket_blocked() -> bool {
    std::net::UdpSocket::bind("127.0.0.1:0").is_err()
}
