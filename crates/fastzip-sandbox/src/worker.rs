use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(feature = "rar")]
use fastzip_formats::rar;
use fastzip_formats::{seven_z, tar_gz, tar_xz, tar_zst, zip};
use fastzip_guard::{ExtractionPolicy, GuardContext, MotwTag};
#[cfg(not(feature = "rar"))]
use fastzip_types::FastZipError;
use fastzip_types::{ArchiveFormat, EntryMetadata, Result, SafeRelativePath};

use crate::ipc::{
    ExtractSummary, ExtractionPolicyDto, SandboxSelfTestReport, SandboxStatus, WorkerEnvelope,
    WorkerRequest, WorkerResponse, read_frame, write_entries_chunks, write_frame,
};
use crate::platform::apply_worker_sandbox;

/// Entry point executed inside the isolated worker process.
///
/// Reads a single [`WorkerEnvelope`] from `stdin`, enforces OS sandbox restrictions before
/// touching any archive path, executes the requested operation, and writes one or more
/// [`WorkerResponse`] frames to `stdout`.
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

    let status = match apply_worker_sandbox(&envelope.sandbox) {
        Ok(status) => status,
        Err(err) => return write_frame(&mut writer, &WorkerResponse::from_error(&err)),
    };

    dispatch_request(
        status,
        &envelope.inherited_handles,
        envelope.request,
        &mut writer,
    )
}

fn dispatch_request<W: Write>(
    status: SandboxStatus,
    inherited_handles: &[(PathBuf, u64)],
    request: WorkerRequest,
    writer: &mut W,
) -> Result<()> {
    match request {
        WorkerRequest::List {
            archive_path,
            format,
            password,
        } => match handle_list(
            &archive_path,
            inherited_handles,
            format,
            password.as_deref(),
        ) {
            Ok(entries) => write_entries_chunks(writer, &entries),
            Err(err) => write_frame(writer, &WorkerResponse::from_error(&err)),
        },
        WorkerRequest::Extract {
            archive_path,
            format,
            dest_root,
            policy,
            password,
            target,
            source_motw_raw,
        } => {
            let response = match handle_extract(
                &archive_path,
                inherited_handles,
                format,
                &dest_root,
                policy,
                password.as_deref(),
                target.as_ref(),
                source_motw_raw,
            ) {
                Ok(summary) => WorkerResponse::Extracted(summary),
                Err(err) => WorkerResponse::from_error(&err),
            };
            write_frame(writer, &response)
        }
        WorkerRequest::SelfTest {
            forbidden_path,
            allowed_write_dir,
        } => write_frame(
            writer,
            &WorkerResponse::SelfTest(run_self_test(
                status,
                forbidden_path.as_deref(),
                allowed_write_dir.as_deref(),
            )),
        ),
    }
}

#[cfg_attr(not(windows), allow(unused_variables))]
fn open_archive_file(archive_path: &Path, inherited_handles: &[(PathBuf, u64)]) -> Result<File> {
    #[cfg(windows)]
    if let Some((_, raw)) = inherited_handles.iter().find(|(p, _)| p == archive_path) {
        return crate::platform::windows::file_from_inherited_handle(*raw);
    }
    Ok(File::open(archive_path)?)
}

fn handle_list(
    archive_path: &Path,
    inherited_handles: &[(PathBuf, u64)],
    format: ArchiveFormat,
    password: Option<&str>,
) -> Result<Vec<EntryMetadata>> {
    let file = open_archive_file(archive_path, inherited_handles)?;
    match format {
        ArchiveFormat::Zip => zip::list_reader(file),
        ArchiveFormat::SevenZ => seven_z::list_reader_with_password(file, password),
        ArchiveFormat::TarZst => tar_zst::list_reader(file),
        ArchiveFormat::TarGz => tar_gz::list_reader(file),
        ArchiveFormat::TarXz => tar_xz::list_reader(file),
        #[cfg(feature = "rar")]
        ArchiveFormat::Rar => rar::list_reader_with_password(file, password),
        #[cfg(not(feature = "rar"))]
        ArchiveFormat::Rar => Err(FastZipError::UnsupportedFormat(
            "RAR reader support requires the `rar` Cargo feature".to_owned(),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_extract(
    archive_path: &Path,
    inherited_handles: &[(PathBuf, u64)],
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
    let file = open_archive_file(archive_path, inherited_handles)?;

    if let Some(target_path) = target {
        let bytes_written = match format {
            ArchiveFormat::Zip => {
                zip::extract_one_from_reader_with_password(file, password, target_path, &mut guard)?
            }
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
            #[cfg(feature = "rar")]
            ArchiveFormat::Rar => {
                rar::extract_one_from_reader_with_password(file, password, target_path, &mut guard)?
            }
            #[cfg(not(feature = "rar"))]
            ArchiveFormat::Rar => {
                return Err(FastZipError::UnsupportedFormat(
                    "RAR reader support requires the `rar` Cargo feature".to_owned(),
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
        ArchiveFormat::Zip => zip::extract_reader_with_password(file, password, &mut guard)?,
        ArchiveFormat::SevenZ => seven_z::extract_reader_with_password(file, password, &mut guard)?,
        ArchiveFormat::TarZst => tar_zst::extract_reader(file, &mut guard)?,
        ArchiveFormat::TarGz => tar_gz::extract_reader(file, &mut guard)?,
        ArchiveFormat::TarXz => tar_xz::extract_reader(file, &mut guard)?,
        #[cfg(feature = "rar")]
        ArchiveFormat::Rar => rar::extract_reader_with_password(file, password, &mut guard)?,
        #[cfg(not(feature = "rar"))]
        ArchiveFormat::Rar => {
            return Err(FastZipError::UnsupportedFormat(
                "RAR reader support requires the `rar` Cargo feature".to_owned(),
            ));
        }
    };
    Ok(ExtractSummary::from(report))
}

fn run_self_test(
    status: SandboxStatus,
    forbidden_path: Option<&Path>,
    allowed_write_dir: Option<&Path>,
) -> SandboxSelfTestReport {
    let child_process_blocked = probe_child_process_blocked();
    let network_socket_blocked = probe_network_socket_blocked();
    let forbidden_read_blocked = forbidden_path.map(|path| File::open(path).is_err());
    let allowed_write_succeeded = allowed_write_dir.map(|dir| {
        let probe = dir.join(".fastzip-sandbox-probe");
        let wrote = fs::write(&probe, b"ok").is_ok();
        if wrote && let Err(err) = fs::remove_file(&probe) {
            tracing::warn!(error = %err, "failed to remove sandbox write probe");
        }
        wrote
    });

    SandboxSelfTestReport {
        status,
        child_process_blocked,
        network_socket_blocked,
        forbidden_read_blocked,
        allowed_write_succeeded,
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
    let listener_blocked = match std::net::TcpListener::bind("127.0.0.1:0") {
        Ok(_) => false,
        Err(err) => err.kind() == io::ErrorKind::PermissionDenied,
    };
    if listener_blocked {
        return true;
    }
    std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([192, 0, 2, 1], 80)),
        std::time::Duration::from_millis(200),
    )
    .is_err_and(|err| err.kind() == io::ErrorKind::PermissionDenied)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use ::zip::write::SimpleFileOptions;
    use ::zip::{CompressionMethod, ZipWriter};
    use fastzip_types::FastZipError;

    use super::*;
    use crate::broker::{WorkerOutcome, read_list_stream};
    use crate::ipc::{MAX_LIST_CHUNK_ENTRIES, write_entries_chunks_with_limits};

    fn make_zip_entries(names: &[String]) -> Vec<EntryMetadata> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            for name in names {
                zw.start_file(name, opts).expect("start zip entry");
            }
            zw.finish().expect("finish zip");
        }
        cursor.set_position(0);
        zip::list_reader(cursor).expect("list in-memory zip")
    }

    fn decode_all_chunks(buf: &[u8]) -> Vec<(usize, bool, usize)> {
        let mut cursor = Cursor::new(buf);
        let mut stats = Vec::new();
        while usize::try_from(cursor.position()).expect("pos") < buf.len() {
            let start = usize::try_from(cursor.position()).expect("pos");
            let WorkerResponse::EntriesChunk { entries, done } =
                read_frame::<_, WorkerResponse>(&mut cursor).expect("decode chunk")
            else {
                panic!("expected EntriesChunk");
            };
            let end = usize::try_from(cursor.position()).expect("pos");
            stats.push((entries.len(), done, end - start - 4));
        }
        stats
    }

    fn read_ok(buf: &[u8], max_entries: usize) -> Vec<EntryMetadata> {
        match read_list_stream(Cursor::new(buf), max_entries).expect("read list stream") {
            WorkerOutcome::Ok(entries) => entries,
            _ => panic!("expected WorkerOutcome::Ok"),
        }
    }

    #[test]
    fn list_chunking_handles_empty_large_and_long_path_streams() {
        let mut empty_buf = Vec::new();
        write_entries_chunks(&mut empty_buf, &[]).expect("write empty");
        let empty_stats = decode_all_chunks(&empty_buf);
        assert_eq!(empty_stats.len(), 1);
        assert!(empty_stats[0].1);
        assert_eq!(read_ok(&empty_buf, 10).len(), 0);

        let names: Vec<String> = (0..2_500).map(|i| format!("entry_{i:04}.txt")).collect();
        let mut large_buf = Vec::new();
        write_entries_chunks(&mut large_buf, &make_zip_entries(&names)).expect("write large");
        let stats = decode_all_chunks(&large_buf);
        assert_eq!(
            stats.iter().map(|&(n, d, _)| (n, d)).collect::<Vec<_>>(),
            vec![
                (MAX_LIST_CHUNK_ENTRIES, false),
                (MAX_LIST_CHUNK_ENTRIES, false),
                (2_500 - 2 * MAX_LIST_CHUNK_ENTRIES, true),
            ]
        );
        let decoded = read_ok(&large_buf, 2_500);
        assert_eq!(decoded.len(), 2_500);
        assert_eq!(decoded[0].path.as_str(), "entry_0000.txt");
        assert_eq!(decoded[2_499].path.as_str(), "entry_2499.txt");

        let seg = "a".repeat(200);
        let long_names: Vec<String> = (0..64)
            .map(|i| format!("{seg}/{seg}/{seg}/{seg}/f_{i:03}.txt"))
            .collect();
        let target_bytes = 8 * 1024;
        let mut long_buf = Vec::new();
        write_entries_chunks_with_limits(
            &mut long_buf,
            &make_zip_entries(&long_names),
            MAX_LIST_CHUNK_ENTRIES,
            target_bytes,
        )
        .expect("write long paths");
        let long_stats = decode_all_chunks(&long_buf);
        assert!(long_stats.len() > 1);
        assert!(long_stats.iter().all(|(_, _, b)| *b <= target_bytes));
        assert!(long_stats.last().is_some_and(|(_, done, _)| *done));
        assert_eq!(read_ok(&long_buf, 64).len(), 64);
    }

    #[test]
    fn broker_stream_rejects_excess_entries_and_empty_non_final_chunk() {
        let names: Vec<String> = (0..12).map(|i| format!("f_{i:02}.txt")).collect();
        let mut buf = Vec::new();
        write_entries_chunks_with_limits(&mut buf, &make_zip_entries(&names), 5, 64 * 1024)
            .expect("write chunks");
        assert!(matches!(
            read_list_stream(Cursor::new(buf), 8).expect("read stream"),
            WorkerOutcome::ProtocolError(FastZipError::CorruptArchive { .. })
        ));

        let mut bad_buf = Vec::new();
        write_frame(
            &mut bad_buf,
            &WorkerResponse::EntriesChunk {
                entries: Vec::new(),
                done: false,
            },
        )
        .expect("write bad chunk");
        assert!(matches!(
            read_list_stream(Cursor::new(bad_buf), 100).expect("read bad stream"),
            WorkerOutcome::ProtocolError(FastZipError::CorruptArchive { .. })
        ));
    }
}
