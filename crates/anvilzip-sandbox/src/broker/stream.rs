use std::io;
use std::time::Duration;

use anvilzip_types::{AnvilZipError, ArchiveFormat, EntryMetadata, MAX_COMMENT_BYTES, Result};
use tracing::warn;

use crate::cancel::cancelled_error;
use crate::ipc::{ExtractSummary, WorkerErrorKind, WorkerResponse, read_frame};
use crate::platform::SpawnedWorker;

/// How long a worker that has already sent its final reply may take to exit.
const WORKER_EXIT_GRACE: Duration = Duration::from_secs(10);

pub(crate) enum WorkerOutcome<T> {
    Ok(T),
    WorkerError {
        kind: WorkerErrorKind,
        message: String,
    },
    ProtocolError(AnvilZipError),
}

#[derive(Debug)]
pub(crate) struct ListReply {
    pub(crate) format: Option<ArchiveFormat>,
    pub(crate) entries: Vec<EntryMetadata>,
    pub(crate) comment: Option<Vec<u8>>,
}

pub(crate) fn read_list_stream<R: io::Read>(
    mut reader: R,
    max_entries: usize,
) -> Result<WorkerOutcome<ListReply>> {
    let mut resolved_format: Option<ArchiveFormat> = None;
    let mut entries = Vec::new();
    loop {
        match read_frame::<_, WorkerResponse>(&mut reader)? {
            WorkerResponse::EntriesChunk {
                format,
                comment,
                entries: chunk,
                done,
            } => {
                if let Some(bytes) = &comment
                    && (!done || bytes.len() > MAX_COMMENT_BYTES)
                {
                    return Ok(WorkerOutcome::ProtocolError(
                        AnvilZipError::CorruptArchive {
                            context: "sandbox worker sent an invalid archive comment".to_owned(),
                        },
                    ));
                }
                if let Some(fmt) = format {
                    if let Some(prev) = resolved_format
                        && prev != fmt
                    {
                        return Ok(WorkerOutcome::ProtocolError(
                            AnvilZipError::CorruptArchive {
                                context: "sandbox worker reported conflicting archive formats across list chunks".to_owned(),
                            },
                        ));
                    }
                    resolved_format = Some(fmt);
                }
                if chunk.is_empty() && !done {
                    return Ok(WorkerOutcome::ProtocolError(
                        AnvilZipError::CorruptArchive {
                            context: "sandbox worker sent empty non-final list chunk".to_owned(),
                        },
                    ));
                }
                let new_total = entries.len().saturating_add(chunk.len());
                if new_total > max_entries {
                    return Ok(WorkerOutcome::ProtocolError(
                        AnvilZipError::CorruptArchive {
                            context: format!(
                                "sandbox worker exceeded IPC list entry limit ({new_total} > {max_entries})"
                            ),
                        },
                    ));
                }
                entries.extend(chunk);
                if done {
                    return Ok(WorkerOutcome::Ok(ListReply {
                        format: resolved_format,
                        entries,
                        comment,
                    }));
                }
            }
            WorkerResponse::Error { kind, message } => {
                return Ok(WorkerOutcome::WorkerError { kind, message });
            }
            other => {
                return Ok(WorkerOutcome::ProtocolError(unexpected_response(
                    "EntriesChunk",
                    &other,
                )));
            }
        }
    }
}

pub(crate) fn read_extract_stream<R: io::Read>(
    mut reader: R,
    mut on_progress: Option<&mut dyn FnMut(ExtractSummary)>,
) -> Result<WorkerOutcome<ExtractSummary>> {
    loop {
        match read_frame::<_, WorkerResponse>(&mut reader)? {
            WorkerResponse::Progress(summary) => {
                if let Some(cb) = on_progress.as_deref_mut() {
                    cb(summary);
                } else {
                    return Ok(WorkerOutcome::ProtocolError(unexpected_response(
                        "Extracted",
                        &WorkerResponse::Progress(summary),
                    )));
                }
            }
            WorkerResponse::Extracted(summary) => return Ok(WorkerOutcome::Ok(summary)),
            WorkerResponse::Error { kind, message } => {
                return Ok(WorkerOutcome::WorkerError { kind, message });
            }
            other => {
                return Ok(WorkerOutcome::ProtocolError(unexpected_response(
                    "Extracted",
                    &other,
                )));
            }
        }
    }
}

pub(crate) fn unexpected_response(expected: &str, actual: &WorkerResponse) -> AnvilZipError {
    AnvilZipError::CorruptArchive {
        context: format!("unexpected sandbox worker response: expected {expected}, got {actual:?}"),
    }
}

pub(crate) fn finalize_worker_outcome<T>(
    worker: SpawnedWorker,
    response_res: Result<WorkerOutcome<T>>,
    was_cancelled: bool,
) -> Result<T> {
    match response_res {
        Ok(WorkerOutcome::WorkerError { kind, message }) => {
            if let Err(wait_err) = worker.wait_timeout(WORKER_EXIT_GRACE) {
                warn!(error = %wait_err, "failed to reap worker after error response");
            }
            Err(WorkerResponse::into_anvilzip_error(kind, message))
        }
        Ok(WorkerOutcome::ProtocolError(err)) => {
            if let Err(wait_err) = worker.terminate_and_wait() {
                warn!(error = %wait_err, "failed to terminate worker after IPC protocol error");
            }
            Err(err)
        }
        Ok(WorkerOutcome::Ok(value)) => {
            let exit_code = worker.wait_timeout(WORKER_EXIT_GRACE)?;
            if exit_code != 0 {
                return Err(AnvilZipError::Io(io::Error::other(format!(
                    "sandbox worker exited with status {exit_code}"
                ))));
            }
            Ok(value)
        }
        Err(read_err) => {
            if was_cancelled {
                if let Err(wait_err) = worker.terminate_and_wait() {
                    warn!(error = %wait_err, "failed to terminate cancelled sandbox worker");
                }
                return Err(cancelled_error());
            }
            if matches!(read_err, AnvilZipError::CorruptArchive { .. }) {
                if let Err(wait_err) = worker.terminate_and_wait() {
                    warn!(error = %wait_err, "failed to terminate worker after IPC framing error");
                }
                return Err(read_err);
            }
            match worker.terminate_and_wait() {
                Ok(exit_code) if exit_code != 0 => Err(AnvilZipError::Io(io::Error::other(
                    format!("sandbox worker terminated abnormally (exit {exit_code}): {read_err}"),
                ))),
                Ok(_) => Err(read_err),
                Err(wait_err) => {
                    warn!(error = %wait_err, "failed to terminate worker after IPC read failure");
                    Err(read_err)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use ::zip::write::SimpleFileOptions;
    use ::zip::{CompressionMethod, ZipWriter};
    use anvilzip_formats::zip;
    use anvilzip_types::{AnvilZipError, EntryMetadata};

    use super::*;
    use crate::ipc::{
        MAX_LIST_CHUNK_ENTRIES, write_entries_chunks, write_entries_chunks_with_format,
        write_entries_chunks_with_limits, write_frame,
    };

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

    fn decode_all_chunks(buf: &[u8]) -> Vec<(Option<ArchiveFormat>, usize, bool, usize)> {
        let mut cursor = Cursor::new(buf);
        let mut stats = Vec::new();
        while usize::try_from(cursor.position()).expect("pos") < buf.len() {
            let start = usize::try_from(cursor.position()).expect("pos");
            let WorkerResponse::EntriesChunk {
                format,
                entries,
                done,
                ..
            } = read_frame::<_, WorkerResponse>(&mut cursor).expect("decode chunk")
            else {
                panic!("expected EntriesChunk");
            };
            let end = usize::try_from(cursor.position()).expect("pos");
            stats.push((format, entries.len(), done, end - start - 4));
        }
        stats
    }

    fn read_ok(buf: &[u8], max_entries: usize) -> (Option<ArchiveFormat>, Vec<EntryMetadata>) {
        match read_list_stream(Cursor::new(buf), max_entries).expect("read list stream") {
            WorkerOutcome::Ok(reply) => (reply.format, reply.entries),
            _ => panic!("expected WorkerOutcome::Ok"),
        }
    }

    #[test]
    fn list_chunking_handles_empty_large_and_long_path_streams() {
        let mut empty_buf = Vec::new();
        write_entries_chunks(&mut empty_buf, &[]).expect("write empty");
        let empty_stats = decode_all_chunks(&empty_buf);
        assert_eq!(empty_stats.len(), 1);
        assert!(empty_stats[0].2);
        let (empty_fmt, empty_entries) = read_ok(&empty_buf, 10);
        assert_eq!(empty_fmt, None);
        assert_eq!(empty_entries.len(), 0);

        let names: Vec<String> = (0..2_500).map(|i| format!("entry_{i:04}.txt")).collect();
        let mut large_buf = Vec::new();
        write_entries_chunks_with_format(
            &mut large_buf,
            Some(ArchiveFormat::Zip),
            &make_zip_entries(&names),
        )
        .expect("write large");
        let stats = decode_all_chunks(&large_buf);
        assert_eq!(
            stats.iter().map(|&(_, n, d, _)| (n, d)).collect::<Vec<_>>(),
            vec![
                (MAX_LIST_CHUNK_ENTRIES, false),
                (MAX_LIST_CHUNK_ENTRIES, false),
                (2_500 - 2 * MAX_LIST_CHUNK_ENTRIES, true),
            ]
        );
        let (decoded_fmt, decoded) = read_ok(&large_buf, 2_500);
        assert_eq!(decoded_fmt, Some(ArchiveFormat::Zip));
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
            Some(ArchiveFormat::Pe),
            None,
            &make_zip_entries(&long_names),
            MAX_LIST_CHUNK_ENTRIES,
            target_bytes,
        )
        .expect("write long paths");
        let long_stats = decode_all_chunks(&long_buf);
        assert!(long_stats.len() > 1);
        assert!(long_stats.iter().all(|(_, _, _, b)| *b <= target_bytes));
        assert!(long_stats.last().is_some_and(|(_, _, done, _)| *done));
        let (long_fmt, long_entries) = read_ok(&long_buf, 64);
        assert_eq!(long_fmt, Some(ArchiveFormat::Pe));
        assert_eq!(long_entries.len(), 64);
    }

    #[test]
    fn broker_stream_rejects_excess_entries_empty_chunk_and_unsolicited_progress() {
        let names: Vec<String> = (0..12).map(|i| format!("f_{i:02}.txt")).collect();
        let mut buf = Vec::new();
        write_entries_chunks_with_limits(
            &mut buf,
            None,
            None,
            &make_zip_entries(&names),
            5,
            64 * 1024,
        )
        .expect("write chunks");
        assert!(matches!(
            read_list_stream(Cursor::new(buf), 8).expect("read stream"),
            WorkerOutcome::ProtocolError(AnvilZipError::CorruptArchive { .. })
        ));

        let mut bad_buf = Vec::new();
        write_frame(
            &mut bad_buf,
            &WorkerResponse::EntriesChunk {
                format: None,
                comment: None,
                entries: Vec::new(),
                done: false,
            },
        )
        .expect("write bad chunk");
        assert!(matches!(
            read_list_stream(Cursor::new(bad_buf), 100).expect("read bad stream"),
            WorkerOutcome::ProtocolError(AnvilZipError::CorruptArchive { .. })
        ));

        let mut conflict_buf = Vec::new();
        let sample = make_zip_entries(&["a.txt".to_owned()]);
        write_frame(
            &mut conflict_buf,
            &WorkerResponse::EntriesChunk {
                format: Some(ArchiveFormat::Zip),
                comment: None,
                entries: sample.clone(),
                done: false,
            },
        )
        .expect("write first chunk");
        write_frame(
            &mut conflict_buf,
            &WorkerResponse::EntriesChunk {
                format: Some(ArchiveFormat::Pe),
                comment: None,
                entries: sample,
                done: true,
            },
        )
        .expect("write conflicting chunk");
        assert!(matches!(
            read_list_stream(Cursor::new(conflict_buf), 100).expect("read conflicting stream"),
            WorkerOutcome::ProtocolError(AnvilZipError::CorruptArchive { .. })
        ));

        let mut prog_buf = Vec::new();
        let p1 = ExtractSummary {
            files_extracted: 1,
            dirs_created: 0,
            bytes_written: 1024,
        };
        let done = ExtractSummary {
            files_extracted: 2,
            dirs_created: 1,
            bytes_written: 2048,
        };
        write_frame(&mut prog_buf, &WorkerResponse::Progress(p1)).expect("write progress");
        write_frame(&mut prog_buf, &WorkerResponse::Extracted(done)).expect("write extracted");

        assert!(matches!(
            read_extract_stream(Cursor::new(&prog_buf), None).expect("read unsolicited"),
            WorkerOutcome::ProtocolError(AnvilZipError::CorruptArchive { .. })
        ));

        let mut seen = Vec::new();
        let mut cb = |s: ExtractSummary| seen.push(s);
        let outcome =
            read_extract_stream(Cursor::new(&prog_buf), Some(&mut cb)).expect("read with progress");
        assert!(matches!(outcome, WorkerOutcome::Ok(s) if s == done));
        assert_eq!(seen, vec![p1]);
    }

    #[test]
    fn comment_travels_with_the_final_chunk_and_is_bounded() {
        let names: Vec<String> = (0..5).map(|i| format!("f{i}.txt")).collect();
        let entries = make_zip_entries(&names);
        let mut buf = Vec::new();
        write_entries_chunks_with_limits(&mut buf, None, Some(b"note"), &entries, 2, 64 * 1024)
            .expect("write chunks");
        let WorkerOutcome::Ok(reply) =
            read_list_stream(Cursor::new(buf), 100).expect("read stream")
        else {
            panic!("expected WorkerOutcome::Ok");
        };
        assert_eq!(reply.comment.as_deref(), Some(&b"note"[..]));
        assert_eq!(reply.entries.len(), 5);

        for (comment, done) in [(vec![b'a'; MAX_COMMENT_BYTES + 1], true), (vec![1], false)] {
            let mut buf = Vec::new();
            write_frame(
                &mut buf,
                &WorkerResponse::EntriesChunk {
                    format: None,
                    comment: Some(comment),
                    entries: entries.clone(),
                    done,
                },
            )
            .expect("write chunk");
            assert!(matches!(
                read_list_stream(Cursor::new(buf), 100).expect("read stream"),
                WorkerOutcome::ProtocolError(AnvilZipError::CorruptArchive { .. })
            ));
        }
    }
}
