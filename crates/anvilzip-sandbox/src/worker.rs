use std::fs::{self, File};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anvilzip_formats::age_envelope::is_age_stream;
#[cfg(feature = "rar")]
use anvilzip_formats::rar;
use anvilzip_formats::single_stream::{self, StreamCodec};
use anvilzip_formats::{
    OffsetReader, SharedOffsetFile, cab, detect, iso, pe, seven_z, tar_bz2, tar_gz, tar_raw,
    tar_xz, tar_zst, zip,
};
use anvilzip_guard::{ExtractionPolicy, GuardContext, MotwTag};
use anvilzip_types::{
    AnvilZipError, ArchiveFormat, EntryMetadata, MAX_COMMENT_BYTES, Result, SafeRelativePath,
};

use crate::audio_preview::{self, DecodedAudio};
use crate::image_preview::{self, DecodedPreview};
use crate::ipc::{
    CoverHeader, ExtractSummary, ExtractionPolicyDto, SandboxSelfTestReport, SandboxStatus,
    WorkerEnvelope, WorkerRequest, WorkerResponse, read_frame, write_entries_chunks_with_comment,
    write_frame,
};
use crate::platform::{apply_worker_sandbox, query_volume_space};
use crate::worker_age;

const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(50);
const LIST_BUF_CAPACITY: usize = 64 * 1024;
const EXTRACT_BUF_CAPACITY: usize = 256 * 1024;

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
    let mut reader = stdin.lock();
    let envelope: WorkerEnvelope = read_frame(&mut reader)?;
    drop(reader);

    let status = match apply_worker_sandbox(&envelope.sandbox) {
        Ok(status) => status,
        Err(err) => {
            let mut writer = io::stdout().lock();
            return write_frame(&mut writer, &WorkerResponse::from_error(&err));
        }
    };

    dispatch_request(status, &envelope.inherited_handles, envelope.request)
}

fn dispatch_request(
    status: SandboxStatus,
    inherited_handles: &[(PathBuf, u64)],
    request: WorkerRequest,
) -> Result<()> {
    match request {
        WorkerRequest::List {
            archive_path,
            format,
            password,
        } => {
            let res = handle_list(
                &archive_path,
                inherited_handles,
                format,
                password.as_deref().map(String::as_str),
            );
            let mut writer = io::stdout().lock();
            match res {
                Ok((resolved_format, entries, comment)) => write_entries_chunks_with_comment(
                    &mut writer,
                    Some(resolved_format),
                    comment.as_deref(),
                    &entries,
                ),
                Err(err) => write_frame(&mut writer, &WorkerResponse::from_error(&err)),
            }
        }
        WorkerRequest::Extract {
            archive_path,
            format,
            dest_root,
            policy,
            password,
            targets,
            source_motw_raw,
            min_free_bytes,
            report_progress,
        } => {
            let response = match handle_extract(
                &archive_path,
                inherited_handles,
                format,
                &dest_root,
                policy,
                password.as_deref().map(String::as_str),
                &targets,
                source_motw_raw,
                min_free_bytes,
                report_progress,
            ) {
                Ok(summary) => WorkerResponse::Extracted(summary),
                Err(err) => WorkerResponse::from_error(&err),
            };
            let mut writer = io::stdout().lock();
            write_frame(&mut writer, &response)
        }
        WorkerRequest::DecodeImage {
            image_path,
            max_edge,
        } => {
            let res = open_archive_file(&image_path, inherited_handles)
                .and_then(|file| image_preview::decode_preview(file, max_edge));
            let mut writer = io::stdout().lock();
            match res {
                Ok(preview) => write_image(&mut writer, &preview),
                Err(err) => write_frame(&mut writer, &WorkerResponse::from_error(&err)),
            }
        }
        WorkerRequest::ReadAudio {
            audio_path,
            max_edge,
        } => {
            let res = open_archive_file(&audio_path, inherited_handles)
                .and_then(|file| audio_preview::read_audio(file, max_edge));
            let mut writer = io::stdout().lock();
            match res {
                Ok(audio) => write_audio(&mut writer, audio),
                Err(err) => write_frame(&mut writer, &WorkerResponse::from_error(&err)),
            }
        }
        WorkerRequest::SelfTest {
            forbidden_path,
            allowed_write_dir,
        } => {
            let report = run_self_test(
                status,
                forbidden_path.as_deref(),
                allowed_write_dir.as_deref(),
            );
            let mut writer = io::stdout().lock();
            write_frame(&mut writer, &WorkerResponse::SelfTest(report))
        }
    }
}

fn write_image<W: Write>(writer: &mut W, preview: &DecodedPreview) -> Result<()> {
    write_frame(
        writer,
        &WorkerResponse::Image {
            width: preview.width,
            height: preview.height,
            source_width: preview.source_width,
            source_height: preview.source_height,
            byte_len: preview.rgba.len() as u64,
        },
    )?;
    writer.write_all(&preview.rgba)?;
    writer.flush()?;
    Ok(())
}

fn write_audio<W: Write>(writer: &mut W, audio: DecodedAudio) -> Result<()> {
    let cover = audio.cover.as_ref().map(|preview| CoverHeader {
        width: preview.width,
        height: preview.height,
        source_width: preview.source_width,
        source_height: preview.source_height,
        byte_len: preview.rgba.len() as u64,
    });
    write_frame(
        writer,
        &WorkerResponse::Audio {
            title: audio.title,
            artist: audio.artist,
            cover,
        },
    )?;
    if let Some(preview) = &audio.cover {
        writer.write_all(&preview.rgba)?;
    }
    writer.flush()?;
    Ok(())
}

#[cfg_attr(not(windows), allow(unused_variables))]
fn open_archive_file(archive_path: &Path, inherited_handles: &[(PathBuf, u64)]) -> Result<File> {
    #[cfg(windows)]
    if let Some((_, raw)) = inherited_handles.iter().find(|(p, _)| p == archive_path) {
        return crate::platform::windows::file_from_inherited_handle(*raw);
    }
    Ok(File::open(archive_path)?)
}

pub(crate) fn resolve_container<R: io::Read + Seek>(
    reader: &mut R,
    format_hint: Option<ArchiveFormat>,
) -> Result<detect::DetectedContainer> {
    match detect::probe_reader(reader) {
        Ok(detected) => Ok(detected),
        Err(AnvilZipError::UnsupportedFormat(msg)) => match format_hint {
            Some(hint) => {
                reader.seek(SeekFrom::Start(0))?;
                Ok(detect::DetectedContainer {
                    format: hint,
                    offset: 0,
                })
            }
            None => Err(AnvilZipError::UnsupportedFormat(msg)),
        },
        Err(err) => Err(err),
    }
}

fn bounded_comment(comment: Vec<u8>) -> Option<Vec<u8>> {
    if comment.len() > MAX_COMMENT_BYTES {
        tracing::warn!(len = comment.len(), "dropping an oversized archive comment");
        return None;
    }
    Some(comment)
}

fn handle_list(
    archive_path: &Path,
    inherited_handles: &[(PathBuf, u64)],
    format: Option<ArchiveFormat>,
    password: Option<&str>,
) -> Result<(ArchiveFormat, Vec<EntryMetadata>, Option<Vec<u8>>)> {
    let mut file = open_archive_file(archive_path, inherited_handles)?;
    // Checked first: a format hint from the name would send ciphertext to a tar parser.
    if is_age_stream(&mut file)? {
        let (format, entries) = worker_age::list(file, format, password)?;
        return Ok((format, entries, None));
    }
    let detected = resolve_container(&mut file, format)?;
    let offset_reader = OffsetReader::new(file, detected.offset)?;
    let reader = io::BufReader::with_capacity(LIST_BUF_CAPACITY, offset_reader);
    let archive_name = archive_path.file_name().and_then(|n| n.to_str());
    let mut comment = None;
    let entries = match detected.format {
        ArchiveFormat::Zip => {
            let (entries, raw) = zip::list_reader_with_comment(reader)?;
            comment = raw;
            entries
        }
        ArchiveFormat::SevenZ => seven_z::list_reader_with_password(reader, password)?,
        ArchiveFormat::Tar => tar_raw::list_reader(reader)?,
        ArchiveFormat::TarZst => tar_zst::list_reader(reader)?,
        ArchiveFormat::TarGz => tar_gz::list_reader(reader)?,
        ArchiveFormat::TarXz => tar_xz::list_reader(reader)?,
        ArchiveFormat::TarBz2 => tar_bz2::list_reader(reader)?,
        ArchiveFormat::Gz => single_stream::list_reader(reader, StreamCodec::Gz, archive_name)?,
        ArchiveFormat::Bz2 => single_stream::list_reader(reader, StreamCodec::Bz2, archive_name)?,
        ArchiveFormat::Xz => single_stream::list_reader(reader, StreamCodec::Xz, archive_name)?,
        ArchiveFormat::Zst => single_stream::list_reader(reader, StreamCodec::Zst, archive_name)?,
        ArchiveFormat::Pe => pe::list_reader(reader)?,
        ArchiveFormat::Cab => cab::list_reader(reader)?,
        ArchiveFormat::Iso => iso::list_reader(reader)?,
        #[cfg(feature = "rar")]
        ArchiveFormat::Rar => {
            let (entries, raw) = rar::list_reader_with_comment(reader, password)?;
            comment = raw;
            entries
        }
        #[cfg(not(feature = "rar"))]
        ArchiveFormat::Rar => {
            return Err(AnvilZipError::UnsupportedFormat(
                "RAR reader support requires the `rar` Cargo feature".to_owned(),
            ));
        }
    };
    Ok((detected.format, entries, comment.and_then(bounded_comment)))
}

#[derive(Clone, Copy)]
enum SharedFormat {
    Zip,
    TarZst,
    SevenZ,
}

fn extract_shared_format(
    format: SharedFormat,
    shared: SharedOffsetFile,
    password: Option<&str>,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
) -> Result<ExtractSummary> {
    let report = if targets.is_empty() {
        match format {
            SharedFormat::Zip => zip::extract_shared_file_with_password(shared, password, guard)?,
            SharedFormat::TarZst => tar_zst::extract_shared_file(shared, guard)?,
            SharedFormat::SevenZ => {
                seven_z::extract_shared_file_with_password(shared, password, guard)?
            }
        }
    } else {
        match format {
            SharedFormat::Zip => {
                zip::extract_many_from_shared_file_with_password(shared, password, targets, guard)?
            }
            SharedFormat::TarZst => tar_zst::extract_many_from_shared_file(shared, targets, guard)?,
            SharedFormat::SevenZ => seven_z::extract_many_from_shared_file_with_password(
                shared, password, targets, guard,
            )?,
        }
    };
    Ok(ExtractSummary::from(report))
}

#[allow(clippy::too_many_arguments)]
fn handle_extract(
    archive_path: &Path,
    inherited_handles: &[(PathBuf, u64)],
    format: Option<ArchiveFormat>,
    dest_root: &Path,
    policy_dto: ExtractionPolicyDto,
    password: Option<&str>,
    targets: &[SafeRelativePath],
    source_motw_raw: Option<String>,
    min_free_bytes: Option<u64>,
    report_progress: bool,
) -> Result<ExtractSummary> {
    let policy = ExtractionPolicy::from(policy_dto);
    let motw = source_motw_raw.and_then(MotwTag::from_raw);
    let mut file = open_archive_file(archive_path, inherited_handles)?;
    let archive_name = archive_path.file_name().and_then(|n| n.to_str());

    if is_age_stream(&mut file)? {
        let archive_bytes = file.metadata()?.len();
        let (format, stream) = worker_age::open(file, format, password)?;
        let mut guard = build_extract_guard(
            dest_root,
            policy,
            motw,
            archive_bytes,
            min_free_bytes,
            report_progress,
        )?;
        let report = extract_stream_format(format, stream, archive_name, None, targets, &mut guard)
            .map_err(worker_age::damaged_payload)?;
        return Ok(ExtractSummary::from(report));
    }

    let detected = resolve_container(&mut file, format)?;

    let shared_format = match detected.format {
        ArchiveFormat::Zip => Some(SharedFormat::Zip),
        ArchiveFormat::TarZst => Some(SharedFormat::TarZst),
        ArchiveFormat::SevenZ => Some(SharedFormat::SevenZ),
        _ => None,
    };

    if let Some(shared_fmt) = shared_format {
        let shared = SharedOffsetFile::new(file, detected.offset)?
            .with_extent_cloner(Arc::new(crate::reflink::try_clone_file_extent));
        let archive_bytes = shared.logical_len();
        let mut guard = build_extract_guard(
            dest_root,
            policy,
            motw,
            archive_bytes,
            min_free_bytes,
            report_progress,
        )?;
        return extract_shared_format(shared_fmt, shared, password, targets, &mut guard);
    }

    let stream = OffsetReader::new(file, detected.offset)?;
    let archive_bytes = stream.logical_len();
    let stream = io::BufReader::with_capacity(EXTRACT_BUF_CAPACITY, stream);
    let mut guard = build_extract_guard(
        dest_root,
        policy,
        motw,
        archive_bytes,
        min_free_bytes,
        report_progress,
    )?;

    let report = extract_stream_format(
        detected.format,
        stream,
        archive_name,
        password,
        targets,
        &mut guard,
    )?;
    Ok(ExtractSummary::from(report))
}

fn extract_stream_format<R: io::Read + Seek + Send + 'static>(
    format: ArchiveFormat,
    stream: R,
    archive_name: Option<&str>,
    password: Option<&str>,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
) -> Result<anvilzip_formats::ExtractReport> {
    if let Some(codec) = StreamCodec::from_archive_format(format) {
        return if targets.is_empty() {
            single_stream::extract_reader(stream, codec, archive_name, guard)
        } else {
            single_stream::extract_many_from_reader(stream, codec, archive_name, targets, guard)
        };
    }

    if targets.is_empty() {
        match format {
            ArchiveFormat::Zip => zip::extract_reader_with_password(stream, password, guard),
            ArchiveFormat::SevenZ => seven_z::extract_reader_with_password(stream, password, guard),
            ArchiveFormat::Tar => tar_raw::extract_reader(stream, guard),
            ArchiveFormat::TarZst => tar_zst::extract_reader(stream, guard),
            ArchiveFormat::TarGz => tar_gz::extract_reader(stream, guard),
            ArchiveFormat::TarXz => tar_xz::extract_reader(stream, guard),
            ArchiveFormat::TarBz2 => tar_bz2::extract_reader(stream, guard),
            ArchiveFormat::Pe => pe::extract_reader(stream, guard),
            ArchiveFormat::Cab => cab::extract_reader(stream, guard),
            ArchiveFormat::Iso => iso::extract_reader(stream, guard),
            #[cfg(feature = "rar")]
            ArchiveFormat::Rar => rar::extract_reader_with_password(stream, password, guard),
            #[cfg(not(feature = "rar"))]
            ArchiveFormat::Rar => Err(AnvilZipError::UnsupportedFormat(
                "RAR reader support requires the `rar` Cargo feature".to_owned(),
            )),
            ArchiveFormat::Gz | ArchiveFormat::Bz2 | ArchiveFormat::Xz | ArchiveFormat::Zst => {
                Err(AnvilZipError::UnsupportedFormat(format!(
                    "unexpected single-stream format: {format}"
                )))
            }
        }
    } else {
        match format {
            ArchiveFormat::Zip => {
                zip::extract_many_from_reader_with_password(stream, password, targets, guard)
            }
            ArchiveFormat::SevenZ => {
                seven_z::extract_many_from_reader_with_password(stream, password, targets, guard)
            }
            ArchiveFormat::Tar => tar_raw::extract_many_from_reader(stream, targets, guard),
            ArchiveFormat::TarZst => tar_zst::extract_many_from_reader(stream, targets, guard),
            ArchiveFormat::TarGz => tar_gz::extract_many_from_reader(stream, targets, guard),
            ArchiveFormat::TarXz => tar_xz::extract_many_from_reader(stream, targets, guard),
            ArchiveFormat::TarBz2 => tar_bz2::extract_many_from_reader(stream, targets, guard),
            ArchiveFormat::Pe => pe::extract_many_reader(stream, targets, guard),
            ArchiveFormat::Cab => cab::extract_many_reader(stream, targets, guard),
            ArchiveFormat::Iso => iso::extract_many_reader(stream, targets, guard),
            #[cfg(feature = "rar")]
            ArchiveFormat::Rar => {
                rar::extract_many_from_reader_with_password(stream, password, targets, guard)
            }
            #[cfg(not(feature = "rar"))]
            ArchiveFormat::Rar => Err(AnvilZipError::UnsupportedFormat(
                "RAR reader support requires the `rar` Cargo feature".to_owned(),
            )),
            ArchiveFormat::Gz | ArchiveFormat::Bz2 | ArchiveFormat::Xz | ArchiveFormat::Zst => {
                Err(AnvilZipError::UnsupportedFormat(format!(
                    "unexpected single-stream format: {format}"
                )))
            }
        }
    }
}

fn build_extract_guard(
    dest_root: &Path,
    policy: ExtractionPolicy,
    motw: Option<MotwTag>,
    archive_bytes: u64,
    min_free_bytes: Option<u64>,
    report_progress: bool,
) -> Result<GuardContext> {
    let mut guard = GuardContext::new(dest_root, policy)?
        .with_motw(motw)
        .with_archive_size(Some(archive_bytes));
    if let Some(min_free) = min_free_bytes {
        let probe_root = dest_root.to_path_buf();
        guard = guard.with_free_space_check(min_free, move || {
            query_volume_space(&probe_root).map(|s| s.available_bytes)
        });
    }
    if report_progress {
        let mut last_emit = Instant::now()
            .checked_sub(PROGRESS_EMIT_INTERVAL)
            .unwrap_or_else(Instant::now);
        guard = guard.with_progress(move |snap| {
            let now = Instant::now();
            if now.duration_since(last_emit) < PROGRESS_EMIT_INTERVAL {
                return;
            }
            last_emit = now;
            let summary = ExtractSummary {
                files_extracted: snap.files_extracted,
                dirs_created: snap.dirs_created,
                bytes_written: snap.bytes_written,
            };
            let mut writer = io::stdout().lock();
            if let Err(err) = write_frame(&mut writer, &WorkerResponse::Progress(summary)) {
                tracing::warn!(error = %err, "failed to write worker progress frame");
            }
        });
    }
    Ok(guard)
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
        let probe = dir.join(".anvilzip-sandbox-probe");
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
