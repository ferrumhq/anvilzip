use std::collections::BTreeMap;
use std::io::{self, Seek, Write};
use std::sync::{Arc, Condvar, Mutex};

use anvilzip_types::{AnvilZipError, Result};
use sevenz_rust2::{ArchiveWriter, PreparedBlock, SourceReader, prepare_block};

use super::{PlannedFile, SevenZPackOptions, build_lzma2_methods_with_threads};
use crate::common::PackReport;
use crate::seven_z::{LazyFileReader, map_7z_error};

const MAX_IN_FLIGHT_BLOCKS: usize = 16;

struct PreparedChunkBlock {
    block: PreparedBlock,
    file_count: u64,
    expected_bytes: u64,
}

struct SolidPipelineState<'a> {
    chunks: Vec<Option<Vec<PlannedFile<'a>>>>,
    next_dispatch: usize,
    next_to_write: usize,
    completed: BTreeMap<usize, PreparedChunkBlock>,
    abort: bool,
    first_error: Option<AnvilZipError>,
}

impl<'a> SolidPipelineState<'a> {
    fn new(chunks: Vec<Vec<PlannedFile<'a>>>) -> Self {
        Self {
            chunks: chunks.into_iter().map(Some).collect(),
            next_dispatch: 0,
            next_to_write: 0,
            completed: BTreeMap::new(),
            abort: false,
            first_error: None,
        }
    }

    fn record_error(&mut self, err: AnvilZipError) {
        self.abort = true;
        if self.first_error.is_none() {
            self.first_error = Some(err);
        }
    }
}

/// Encodes independent Chunked Solid blocks concurrently across workers with a bounded
/// in-flight window and writes finished blocks in deterministic order.
pub(super) fn write_solid_chunks_parallel<W: Write + Seek>(
    archive: &mut ArchiveWriter<W>,
    chunks: Vec<Vec<PlannedFile<'_>>>,
    options: &SevenZPackOptions,
    password: Option<&str>,
    report: &mut PackReport,
) -> Result<()> {
    let total_chunks = chunks.len();
    let total_threads = usize::try_from(options.threads).unwrap_or(1).max(1);
    let block_workers = total_threads.min(total_chunks);
    let inner_threads = u32::try_from((total_threads / block_workers).max(1)).unwrap_or(1);
    let max_in_flight = block_workers
        .saturating_mul(2)
        .clamp(2, MAX_IN_FLIGHT_BLOCKS);

    let shared_plain_methods = if password.is_none() {
        Some(Arc::new(build_lzma2_methods_with_threads(
            options,
            inner_threads,
            None,
        )))
    } else {
        None
    };

    let shared = (Mutex::new(SolidPipelineState::new(chunks)), Condvar::new());

    let join_results: Vec<Result<()>> = std::thread::scope(|scope| {
        let shared_ref = &shared;
        let plain_ref = &shared_plain_methods;
        let workers: Vec<_> = (0..block_workers)
            .map(|_| {
                scope.spawn(move || {
                    run_block_worker(
                        options,
                        inner_threads,
                        password,
                        plain_ref.as_ref(),
                        total_chunks,
                        max_in_flight,
                        shared_ref,
                    );
                })
            })
            .collect();

        drain_ordered_blocks(archive, total_chunks, shared_ref, report);

        workers
            .into_iter()
            .map(|h| {
                h.join().map_err(|_| {
                    AnvilZipError::Io(io::Error::other("7z solid block worker thread panicked"))
                })
            })
            .collect()
    });

    if let Some(err) = lock_state(&shared.0).first_error.take() {
        return Err(err);
    }
    for join_res in join_results {
        join_res?;
    }
    Ok(())
}

fn run_block_worker(
    options: &SevenZPackOptions,
    inner_threads: u32,
    password: Option<&str>,
    shared_plain_methods: Option<&Arc<Vec<sevenz_rust2::EncoderConfiguration>>>,
    total_chunks: usize,
    max_in_flight: usize,
    shared: &(Mutex<SolidPipelineState<'_>>, Condvar),
) {
    let (lock, cvar) = shared;
    loop {
        let (idx, chunk) = {
            let mut state = lock_state(lock);
            loop {
                if state.abort || state.next_dispatch >= total_chunks {
                    return;
                }
                if state.next_dispatch < state.next_to_write.saturating_add(max_in_flight) {
                    let idx = state.next_dispatch;
                    state.next_dispatch += 1;
                    let Some(chunk) = state.chunks[idx].take() else {
                        state.record_error(AnvilZipError::Io(io::Error::other(
                            "missing solid chunk in 7z worker queue",
                        )));
                        cvar.notify_all();
                        return;
                    };
                    break (idx, chunk);
                }
                state = wait_state(cvar, state);
            }
        };

        let mut entries = Vec::with_capacity(chunk.len());
        let mut readers = Vec::with_capacity(chunk.len());
        let mut expected_bytes = 0u64;
        for item in chunk {
            expected_bytes = expected_bytes.saturating_add(item.size);
            entries.push(item.archive_entry);
            readers.push(SourceReader::new(LazyFileReader::new(
                item.entry.source_path.clone(),
            )));
        }
        let file_count = entries.len() as u64;

        // Build fresh AES options per block so every encrypted block gets a distinct random IV.
        let methods = match shared_plain_methods {
            Some(plain) => Arc::clone(plain),
            None => Arc::new(build_lzma2_methods_with_threads(
                options,
                inner_threads,
                password,
            )),
        };

        match prepare_block(methods, entries, readers).map_err(map_7z_error) {
            Ok(block) => {
                let mut state = lock_state(lock);
                if state.abort {
                    return;
                }
                state.completed.insert(
                    idx,
                    PreparedChunkBlock {
                        block,
                        file_count,
                        expected_bytes,
                    },
                );
                cvar.notify_all();
            }
            Err(err) => {
                let mut state = lock_state(lock);
                state.record_error(err);
                cvar.notify_all();
                return;
            }
        }
    }
}

fn drain_ordered_blocks<W: Write + Seek>(
    archive: &mut ArchiveWriter<W>,
    total_chunks: usize,
    shared: &(Mutex<SolidPipelineState<'_>>, Condvar),
    report: &mut PackReport,
) {
    let (lock, cvar) = shared;
    for expected_idx in 0..total_chunks {
        let prepared = {
            let mut state = lock_state(lock);
            loop {
                if state.abort {
                    return;
                }
                if let Some(prepared) = state.completed.remove(&expected_idx) {
                    state.next_to_write = expected_idx + 1;
                    cvar.notify_all();
                    break prepared;
                }
                state = wait_state(cvar, state);
            }
        };

        if let Err(err) = archive
            .push_prepared_block(prepared.block)
            .map_err(map_7z_error)
        {
            let mut state = lock_state(lock);
            state.record_error(err);
            cvar.notify_all();
            return;
        }

        report.entries_packed += prepared.file_count;
        report.files_compressed += prepared.file_count;
        report.uncompressed_bytes = report
            .uncompressed_bytes
            .saturating_add(prepared.expected_bytes);
    }
}

fn lock_state<'a, 'b>(
    mutex: &'a Mutex<SolidPipelineState<'b>>,
) -> std::sync::MutexGuard<'a, SolidPipelineState<'b>> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            tracing::warn!("7z solid pipeline mutex poisoned; recovering");
            poisoned.into_inner()
        }
    }
}

fn wait_state<'a, 'b>(
    cvar: &Condvar,
    guard: std::sync::MutexGuard<'a, SolidPipelineState<'b>>,
) -> std::sync::MutexGuard<'a, SolidPipelineState<'b>> {
    match cvar.wait(guard) {
        Ok(g) => g,
        Err(poisoned) => {
            tracing::warn!("7z solid pipeline condvar wait poisoned; recovering");
            poisoned.into_inner()
        }
    }
}
