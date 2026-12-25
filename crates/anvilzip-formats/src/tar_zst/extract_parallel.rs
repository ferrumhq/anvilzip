use std::collections::{BTreeMap, HashSet};
use std::io::{self, BufReader, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard};

use anvilzip_guard::{
    ExtractionPolicy, GuardContext, ParallelGuard, ParallelGuardedFile, extract_anvilzip_error,
};
use anvilzip_types::{AnvilZipError, EntryMetadata, QuotaKind, Result, SafeRelativePath};
use tracing::warn;

use crate::common::{ExtractReport, SlabPool, check_decompressed_quota, default_worker_threads};
use crate::extract_pipeline::{DiskWriterHandle, DiskWriterPool, SMALL_FILE_THRESHOLD};
use crate::offset_reader::SharedOffsetFile;
use crate::tar_zst::extract::{
    extract_many_from_reader, extract_reader, find_covering_frame_range, select_toc_targets,
};
use crate::tar_zst::toc::{
    FrameIndexEntry, TarZstToc, TocEntry, TocEntryKind, corrupt, read_toc_from_reader,
};

const PARALLEL_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const FALLBACK_BUF_CAPACITY: usize = 256 * 1024;

/// Extracts all entries from a [`SharedOffsetFile`] `.tar.zst` archive, decoding
/// independent Seekable Zstandard frames in parallel via `AZTOC001` when beneficial.
///
/// Falls back transparently to streaming extraction when no `AZTOC001` table is present,
/// fewer than two frames are active, any frame exceeds `16 MiB`, or duplicate paths exist.
///
/// # Errors
///
/// Returns security policy, quota, MoTW, Zstandard decoding, or filesystem I/O errors.
#[allow(clippy::needless_pass_by_value)]
pub fn extract_shared_file(
    source: SharedOffsetFile,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    extract_shared_inner(&source, None, guard)
}

/// Extracts the selected `targets` from a [`SharedOffsetFile`] `.tar.zst` archive,
/// decoding all touched `AZTOC001` frames in parallel when two or more frames are active.
///
/// # Errors
///
/// Returns `NotFound` if any target is missing, or security policy, quota, MoTW, decoding,
/// or filesystem I/O errors.
#[allow(clippy::needless_pass_by_value)]
pub fn extract_many_from_shared_file(
    source: SharedOffsetFile,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    if targets.is_empty() {
        return Ok(ExtractReport::default());
    }
    extract_shared_inner(&source, Some(targets), guard)
}

fn fallback_extract(
    source: &SharedOffsetFile,
    targets: Option<&[SafeRelativePath]>,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    let reader = BufReader::with_capacity(FALLBACK_BUF_CAPACITY, source.cursor());
    match targets {
        None => extract_reader(reader, guard),
        Some(ts) => extract_many_from_reader(reader, ts, guard),
    }
}

fn extract_shared_inner(
    source: &SharedOffsetFile,
    targets: Option<&[SafeRelativePath]>,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    let worker_threads = default_worker_threads();
    let Some(toc) = read_toc_from_reader(&mut source.cursor())? else {
        return fallback_extract(source, targets, guard);
    };
    if worker_threads <= 1 {
        return fallback_extract(source, targets, guard);
    }

    let policy = guard.policy().clone();
    let Some((dirs, empty_files, non_empty_files)) =
        select_entries(&toc, targets, guard.entries_seen(), &policy)?
    else {
        return fallback_extract(source, targets, guard);
    };

    let Some(dag) = build_dag_plan(&toc, &non_empty_files, source.logical_len())? else {
        return fallback_extract(source, targets, guard);
    };

    let mut report = ExtractReport::default();
    for dir in &dirs {
        guard.create_directory(&dir.to_metadata())?;
        report.dirs_created += 1;
    }
    for empty in &empty_files {
        let guarded = guard.create_file(&empty.to_metadata())?;
        guarded.finish()?;
        report.files_extracted += 1;
    }

    guard.precreate_parent_dirs(non_empty_files.iter().map(|e| &e.path))?;

    let base_total_bytes = guard.total_bytes_written();
    let quota = ParallelQuota {
        policy: &policy,
        archive_bytes: guard.archive_bytes(),
        base_total_bytes,
        max_total_remaining: policy
            .max_total_bytes
            .map(|limit| limit.saturating_sub(base_total_bytes)),
    };

    let (par_files, par_bytes) = guard.with_parallel_session(|session| {
        run_parallel_dag(source, dag, worker_threads, &quota, session)
    })?;

    report.files_extracted = report.files_extracted.saturating_add(par_files);
    report.bytes_written = report.bytes_written.saturating_add(par_bytes);
    Ok(report)
}

type SelectedEntries<'a> = (Vec<&'a TocEntry>, Vec<&'a TocEntry>, Vec<&'a TocEntry>);

fn select_entries<'a>(
    toc: &'a TarZstToc,
    targets: Option<&[SafeRelativePath]>,
    base_entries_seen: u64,
    policy: &ExtractionPolicy,
) -> Result<Option<SelectedEntries<'a>>> {
    match targets {
        None => {
            if let Some(limit) = policy.max_entries {
                let observed = base_entries_seen.saturating_add(toc.entries.len() as u64);
                if observed > limit {
                    return Err(AnvilZipError::QuotaExceeded {
                        kind: QuotaKind::EntryCount,
                        limit,
                        observed,
                    });
                }
            }
            let mut seen = HashSet::with_capacity(toc.entries.len());
            let mut dirs = Vec::new();
            let mut empty_files = Vec::new();
            let mut non_empty_files = Vec::new();
            for entry in &toc.entries {
                if !seen.insert(&entry.path) {
                    return Ok(None);
                }
                match entry.kind {
                    TocEntryKind::Directory => dirs.push(entry),
                    TocEntryKind::File if entry.uncompressed_size == 0 => empty_files.push(entry),
                    TocEntryKind::File => non_empty_files.push(entry),
                }
            }
            Ok(Some((dirs, empty_files, non_empty_files)))
        }
        Some(ts) => {
            let target_set: HashSet<&SafeRelativePath> = ts.iter().collect();
            let mut seen_targets = HashSet::with_capacity(target_set.len());
            for entry in &toc.entries {
                if target_set.contains(&entry.path) && !seen_targets.insert(&entry.path) {
                    return Ok(None);
                }
            }
            let (dirs, files) = select_toc_targets(toc, ts, base_entries_seen, policy)?;
            let mut empty_files = Vec::new();
            let mut non_empty_files = Vec::new();
            for entry in files {
                if entry.uncompressed_size == 0 {
                    empty_files.push(entry);
                } else {
                    non_empty_files.push(entry);
                }
            }
            Ok(Some((dirs, empty_files, non_empty_files)))
        }
    }
}

struct IntraFile {
    meta: EntryMetadata,
    offset_in_frame: usize,
    len: usize,
}

struct SpanningRef {
    spanning_id: usize,
    piece_idx: usize,
    offset_in_frame: usize,
    len: usize,
}

struct FramePlan {
    frame: FrameIndexEntry,
    intra_files: Vec<IntraFile>,
    spanning_refs: Vec<SpanningRef>,
}

struct SpanningPlan {
    meta: EntryMetadata,
    piece_count: usize,
}

struct DagPlan {
    frames: Vec<FramePlan>,
    spanning: Vec<SpanningPlan>,
}

fn validate_covering_range(
    frames: &[FrameIndexEntry],
    start: u64,
    end: u64,
) -> Result<(std::ops::Range<usize>, u64)> {
    let frame_range = find_covering_frame_range(frames, start, end)?;
    if frame_range.is_empty() {
        return Err(corrupt(
            "tar.zst TOC frame table did not cover full entry payload",
        ));
    }

    let first = &frames[frame_range.start];
    let first_end = first
        .decompressed_offset
        .checked_add(u64::from(first.decompressed_size))
        .ok_or_else(|| corrupt("tar.zst frame offset overflow"))?;
    if start < first.decompressed_offset || start >= first_end {
        return Err(corrupt("tar.zst entry start outside covering frame"));
    }

    let mut compressed_size = u64::from(first.compressed_size);
    for idx in (frame_range.start + 1)..frame_range.end {
        let prev = &frames[idx - 1];
        let curr = &frames[idx];
        let prev_end = prev
            .decompressed_offset
            .checked_add(u64::from(prev.decompressed_size))
            .ok_or_else(|| corrupt("tar.zst frame offset overflow"))?;
        if prev_end != curr.decompressed_offset {
            return Err(corrupt("tar.zst frame range gap"));
        }
        compressed_size = compressed_size.saturating_add(u64::from(curr.compressed_size));
    }

    let last = &frames[frame_range.end - 1];
    let last_end = last
        .decompressed_offset
        .checked_add(u64::from(last.decompressed_size))
        .ok_or_else(|| corrupt("tar.zst frame offset overflow"))?;
    if last_end < end {
        return Err(corrupt(
            "tar.zst TOC frame table did not cover full entry payload",
        ));
    }

    Ok((frame_range, compressed_size))
}

fn build_dag_plan(
    toc: &TarZstToc,
    files: &[&TocEntry],
    logical_len: u64,
) -> Result<Option<DagPlan>> {
    if files.is_empty() || toc.frames.len() < 2 {
        return Ok(None);
    }

    let mut by_frame: BTreeMap<usize, FramePlan> = BTreeMap::new();
    let mut spanning: Vec<SpanningPlan> = Vec::new();

    for &entry in files {
        let start = entry.data_offset;
        let end = start
            .checked_add(entry.uncompressed_size)
            .ok_or_else(|| corrupt("tar.zst entry offset overflow"))?;
        let (frame_range, compressed_size) = validate_covering_range(&toc.frames, start, end)?;

        let mut meta = entry.to_metadata();
        meta.compressed_size = compressed_size;

        if frame_range.len() == 1 {
            let fidx = frame_range.start;
            let frame = toc.frames[fidx];
            let offset_in_frame = usize::try_from(start - frame.decompressed_offset)
                .map_err(|_| corrupt("tar.zst intra-frame offset overflow"))?;
            let len = usize::try_from(entry.uncompressed_size)
                .map_err(|_| corrupt("tar.zst intra-frame length overflow"))?;
            let plan = by_frame.entry(fidx).or_insert_with(|| FramePlan {
                frame,
                intra_files: Vec::new(),
                spanning_refs: Vec::new(),
            });
            plan.intra_files.push(IntraFile {
                meta,
                offset_in_frame,
                len,
            });
        } else {
            let spanning_id = spanning.len();
            spanning.push(SpanningPlan {
                meta,
                piece_count: frame_range.len(),
            });
            for (piece_idx, fidx) in frame_range.enumerate() {
                let frame = toc.frames[fidx];
                let f_start = frame.decompressed_offset;
                let f_end = f_start.saturating_add(u64::from(frame.decompressed_size));
                let slice_start = start.max(f_start);
                let slice_end = end.min(f_end);
                let offset_in_frame = usize::try_from(slice_start - f_start)
                    .map_err(|_| corrupt("tar.zst spanning offset overflow"))?;
                let len = usize::try_from(slice_end - slice_start)
                    .map_err(|_| corrupt("tar.zst spanning length overflow"))?;
                let plan = by_frame.entry(fidx).or_insert_with(|| FramePlan {
                    frame,
                    intra_files: Vec::new(),
                    spanning_refs: Vec::new(),
                });
                plan.spanning_refs.push(SpanningRef {
                    spanning_id,
                    piece_idx,
                    offset_in_frame,
                    len,
                });
            }
        }
    }

    if by_frame.len() < 2 {
        return Ok(None);
    }

    let mut frames = Vec::with_capacity(by_frame.len());
    for (_, plan) in by_frame {
        let comp_sz = plan.frame.compressed_size as usize;
        let decomp_sz = plan.frame.decompressed_size as usize;
        if comp_sz > PARALLEL_MAX_FRAME_BYTES || decomp_sz > PARALLEL_MAX_FRAME_BYTES {
            return Ok(None);
        }
        let frame_end = plan
            .frame
            .compressed_offset
            .checked_add(u64::from(plan.frame.compressed_size))
            .ok_or_else(|| corrupt("tar.zst frame compressed offset overflow"))?;
        if frame_end > logical_len {
            return Err(corrupt("tar.zst frame range exceeds archive length"));
        }
        frames.push(plan);
    }

    Ok(Some(DagPlan { frames, spanning }))
}

struct ParallelQuota<'a> {
    policy: &'a ExtractionPolicy,
    archive_bytes: Option<u64>,
    base_total_bytes: u64,
    max_total_remaining: Option<u64>,
}

struct AdmissionState {
    next_uncommitted_slot: usize,
    completed_slots: Vec<bool>,
    aborted: bool,
}

struct TwoFrameState {
    meta: Option<EntryMetadata>,
    part0: Option<Vec<u8>>,
    part1: Option<Vec<u8>>,
}

struct MultiFrameState<'a> {
    meta: EntryMetadata,
    piece_count: usize,
    next_piece: usize,
    file: Option<ParallelGuardedFile<'a>>,
    pending: BTreeMap<usize, Vec<u8>>,
    failed: bool,
}

enum SpanningRuntime<'a> {
    TwoFrame(Mutex<TwoFrameState>),
    MultiFrame(Box<Mutex<MultiFrameState<'a>>>),
}

struct SharedDagContext<'a> {
    source: &'a SharedOffsetFile,
    frames: Vec<FramePlan>,
    spanning: Vec<SpanningRuntime<'a>>,
    next_slot: AtomicUsize,
    total_compressed_read: AtomicU64,
    total_decompressed: AtomicU64,
    aborted: AtomicBool,
    admission_mu: Mutex<AdmissionState>,
    admission_cv: Condvar,
    max_inflight: usize,
    quota: &'a ParallelQuota<'a>,
}

impl SharedDagContext<'_> {
    fn mark_admission_aborted(&self) {
        self.aborted.store(true, Ordering::Release);
        {
            let mut st = lock_or_recover(&self.admission_mu, "tar_zst_admission");
            st.aborted = true;
        }
        self.admission_cv.notify_all();
    }

    fn trigger_abort(&self, writer_handle: &DiskWriterHandle<'_>, err: AnvilZipError) {
        self.aborted.store(true, Ordering::Release);
        writer_handle.abort(err);
        self.mark_admission_aborted();
    }
}

fn run_parallel_dag<'a>(
    source: &'a SharedOffsetFile,
    dag: DagPlan,
    worker_threads: usize,
    quota: &'a ParallelQuota<'a>,
    session: &'a ParallelGuard<'a>,
) -> Result<(u64, u64)> {
    let decoder_threads = worker_threads.min(dag.frames.len()).max(1);
    let max_inflight = (decoder_threads * 2).clamp(4, 12);
    let slab_pool = SlabPool::new((worker_threads * 6).clamp(16, 96), SMALL_FILE_THRESHOLD);

    let spanning: Vec<SpanningRuntime<'a>> = dag
        .spanning
        .into_iter()
        .map(|plan| {
            if plan.piece_count == 2 {
                SpanningRuntime::TwoFrame(Mutex::new(TwoFrameState {
                    meta: Some(plan.meta),
                    part0: None,
                    part1: None,
                }))
            } else {
                SpanningRuntime::MultiFrame(Box::new(Mutex::new(MultiFrameState {
                    meta: plan.meta,
                    piece_count: plan.piece_count,
                    next_piece: 0,
                    file: None,
                    pending: BTreeMap::new(),
                    failed: false,
                })))
            }
        })
        .collect();

    let frame_count = dag.frames.len();
    let ctx = SharedDagContext {
        source,
        frames: dag.frames,
        spanning,
        next_slot: AtomicUsize::new(0),
        total_compressed_read: AtomicU64::new(0),
        total_decompressed: AtomicU64::new(0),
        aborted: AtomicBool::new(false),
        admission_mu: Mutex::new(AdmissionState {
            next_uncommitted_slot: 0,
            completed_slots: vec![false; frame_count],
            aborted: false,
        }),
        admission_cv: Condvar::new(),
        max_inflight,
        quota,
    };

    DiskWriterPool::run(session, &slab_pool, worker_threads, |writer_handle| {
        std::thread::scope(|scope| {
            for _ in 0..decoder_threads {
                scope.spawn(|| {
                    decode_worker(&ctx, session, &slab_pool, writer_handle);
                });
            }
        });
        Ok(())
    })
}

fn decode_worker<'a>(
    ctx: &SharedDagContext<'a>,
    session: &'a ParallelGuard<'a>,
    slab_pool: &SlabPool,
    writer_handle: &DiskWriterHandle<'_>,
) {
    let mut decomp = match zstd::bulk::Decompressor::new() {
        Ok(d) => d,
        Err(err) => {
            ctx.trigger_abort(writer_handle, AnvilZipError::Io(err));
            return;
        }
    };
    let mut comp_buf = Vec::new();
    let mut decomp_buf = Vec::new();

    while !ctx.aborted.load(Ordering::Acquire) {
        if writer_handle.is_aborted() {
            ctx.mark_admission_aborted();
            break;
        }

        let slot = ctx.next_slot.fetch_add(1, Ordering::Relaxed);
        let Some(plan) = ctx.frames.get(slot) else {
            break;
        };

        {
            let mut st = lock_or_recover(&ctx.admission_mu, "tar_zst_admission");
            while slot >= st.next_uncommitted_slot.saturating_add(ctx.max_inflight) && !st.aborted {
                st = wait_or_recover(&ctx.admission_cv, st);
            }
            if st.aborted {
                break;
            }
        }
        if ctx.aborted.load(Ordering::Acquire) || writer_handle.is_aborted() {
            ctx.mark_admission_aborted();
            break;
        }

        if let Err(err) = decode_and_dispatch_frame(
            ctx,
            plan,
            &mut decomp,
            &mut comp_buf,
            &mut decomp_buf,
            session,
            slab_pool,
            writer_handle,
        ) {
            ctx.trigger_abort(writer_handle, err);
            break;
        }

        {
            let mut st = lock_or_recover(&ctx.admission_mu, "tar_zst_admission");
            if let Some(done) = st.completed_slots.get_mut(slot) {
                *done = true;
            }
            let mut advanced = false;
            while st
                .completed_slots
                .get(st.next_uncommitted_slot)
                .copied()
                .unwrap_or(false)
            {
                st.next_uncommitted_slot += 1;
                advanced = true;
            }
            if advanced {
                ctx.admission_cv.notify_all();
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_and_dispatch_frame<'a>(
    ctx: &SharedDagContext<'a>,
    plan: &FramePlan,
    decomp: &mut zstd::bulk::Decompressor<'_>,
    comp_buf: &mut Vec<u8>,
    decomp_buf: &mut Vec<u8>,
    session: &'a ParallelGuard<'a>,
    slab_pool: &SlabPool,
    writer_handle: &DiskWriterHandle<'_>,
) -> Result<()> {
    let comp_len = plan.frame.compressed_size as usize;
    let expected_len = plan.frame.decompressed_size as usize;
    if comp_buf.len() < comp_len {
        comp_buf.resize(comp_len, 0);
    }
    if decomp_buf.len() < expected_len {
        decomp_buf.resize(expected_len, 0);
    }

    ctx.source
        .read_exact_at(plan.frame.compressed_offset, &mut comp_buf[..comp_len])
        .map_err(|err| {
            if err.kind() == io::ErrorKind::UnexpectedEof {
                corrupt("unexpected EOF while reading tar.zst frame")
            } else {
                AnvilZipError::Io(err)
            }
        })?;
    let comp_now = ctx
        .total_compressed_read
        .fetch_add(comp_len as u64, Ordering::AcqRel)
        .saturating_add(comp_len as u64);

    let written = decomp
        .decompress_to_buffer(&comp_buf[..comp_len], &mut decomp_buf[..expected_len])
        .map_err(|err| corrupt(format!("failed to decompress tar.zst frame: {err}")))?;
    if written != expected_len {
        return Err(corrupt(format!(
            "tar.zst frame decompressed size mismatch: expected {expected_len}, got {written}"
        )));
    }

    let decomp_now = ctx
        .total_decompressed
        .fetch_add(expected_len as u64, Ordering::AcqRel)
        .saturating_add(expected_len as u64);
    check_decompressed_quota(
        ctx.quota.policy,
        ctx.quota.archive_bytes,
        ctx.quota.base_total_bytes,
        ctx.quota.max_total_remaining,
        decomp_now,
        comp_now,
    )?;

    let frame_bytes = &decomp_buf[..expected_len];
    for intra in &plan.intra_files {
        if ctx.aborted.load(Ordering::Acquire) || writer_handle.is_aborted() {
            return Ok(());
        }
        let end = intra
            .offset_in_frame
            .checked_add(intra.len)
            .ok_or_else(|| corrupt("tar.zst intra-frame slice overflow"))?;
        let slice = frame_bytes
            .get(intra.offset_in_frame..end)
            .ok_or_else(|| corrupt("tar.zst intra-frame slice out of bounds"))?;
        if intra.len <= SMALL_FILE_THRESHOLD {
            let mut buf = slab_pool.acquire(intra.len);
            buf.extend_from_slice(slice);
            writer_handle.submit(intra.meta.clone(), buf)?;
        } else {
            let mut guarded = session.create_file(&intra.meta)?;
            guarded.write_all(slice).map_err(extract_anvilzip_error)?;
            let written_bytes = guarded.finish()?;
            writer_handle.record_direct_file(written_bytes);
        }
    }

    for sref in &plan.spanning_refs {
        if ctx.aborted.load(Ordering::Acquire) || writer_handle.is_aborted() {
            return Ok(());
        }
        let end = sref
            .offset_in_frame
            .checked_add(sref.len)
            .ok_or_else(|| corrupt("tar.zst spanning slice overflow"))?;
        let slice = frame_bytes
            .get(sref.offset_in_frame..end)
            .ok_or_else(|| corrupt("tar.zst spanning slice out of bounds"))?;
        let state = ctx
            .spanning
            .get(sref.spanning_id)
            .ok_or_else(|| corrupt("tar.zst spanning state index out of bounds"))?;
        dispatch_spanning_piece(
            state,
            sref.piece_idx,
            slice,
            session,
            slab_pool,
            writer_handle,
        )?;
    }

    Ok(())
}

fn dispatch_spanning_piece<'a>(
    state: &SpanningRuntime<'a>,
    piece_idx: usize,
    slice: &[u8],
    session: &'a ParallelGuard<'a>,
    slab_pool: &SlabPool,
    writer_handle: &DiskWriterHandle<'_>,
) -> Result<()> {
    match state {
        SpanningRuntime::TwoFrame(mu) => {
            enum ReadyTwoFrame {
                Pending,
                ArrivedSecond0 { meta: EntryMetadata, part1: Vec<u8> },
                ArrivedSecond1 { meta: EntryMetadata, part0: Vec<u8> },
            }

            let action = {
                let mut st = lock_or_recover(mu, "tar_zst_two_frame");
                match piece_idx {
                    0 => {
                        if let Some(part1) = st.part1.take() {
                            let meta = st
                                .meta
                                .take()
                                .ok_or_else(|| corrupt("tar.zst duplicate spanning piece 0"))?;
                            ReadyTwoFrame::ArrivedSecond0 { meta, part1 }
                        } else {
                            st.part0 = Some(slice.to_vec());
                            ReadyTwoFrame::Pending
                        }
                    }
                    1 => {
                        if let Some(part0) = st.part0.take() {
                            let meta = st
                                .meta
                                .take()
                                .ok_or_else(|| corrupt("tar.zst duplicate spanning piece 1"))?;
                            ReadyTwoFrame::ArrivedSecond1 { meta, part0 }
                        } else {
                            st.part1 = Some(slice.to_vec());
                            ReadyTwoFrame::Pending
                        }
                    }
                    _ => return Err(corrupt("tar.zst invalid two-frame piece index")),
                }
            };

            match action {
                ReadyTwoFrame::Pending => Ok(()),
                ReadyTwoFrame::ArrivedSecond0 { meta, part1 } => write_two_frame_file(
                    meta,
                    part1,
                    slice,
                    false,
                    session,
                    slab_pool,
                    writer_handle,
                ),
                ReadyTwoFrame::ArrivedSecond1 { meta, part0 } => write_two_frame_file(
                    meta,
                    part0,
                    slice,
                    true,
                    session,
                    slab_pool,
                    writer_handle,
                ),
            }
        }
        SpanningRuntime::MultiFrame(mu) => {
            let mut st = lock_or_recover(mu, "tar_zst_multi_frame");
            if st.failed {
                return Ok(());
            }
            if piece_idx != st.next_piece {
                st.pending.insert(piece_idx, slice.to_vec());
                return Ok(());
            }

            let res = drain_multi_frame_pieces(&mut st, slice, session, writer_handle);
            if res.is_err() {
                st.failed = true;
                st.file = None;
                st.pending.clear();
            }
            res
        }
    }
}

fn write_two_frame_file(
    meta: EntryMetadata,
    owned: Vec<u8>,
    borrowed: &[u8],
    owned_is_first: bool,
    session: &ParallelGuard<'_>,
    slab_pool: &SlabPool,
    writer_handle: &DiskWriterHandle<'_>,
) -> Result<()> {
    let (part0, part1) = if owned_is_first {
        (owned.as_slice(), borrowed)
    } else {
        (borrowed, owned.as_slice())
    };
    let total_len = part0.len().saturating_add(part1.len());
    if total_len <= SMALL_FILE_THRESHOLD {
        let mut buf = slab_pool.acquire(total_len);
        buf.extend_from_slice(part0);
        buf.extend_from_slice(part1);
        drop(owned);
        writer_handle.submit(meta, buf)?;
    } else {
        let mut guarded = session.create_file(&meta)?;
        guarded.write_all(part0).map_err(extract_anvilzip_error)?;
        guarded.write_all(part1).map_err(extract_anvilzip_error)?;
        drop(owned);
        let written = guarded.finish()?;
        writer_handle.record_direct_file(written);
    }
    Ok(())
}

fn drain_multi_frame_pieces<'a>(
    st: &mut MultiFrameState<'a>,
    current_slice: &[u8],
    session: &'a ParallelGuard<'a>,
    writer_handle: &DiskWriterHandle<'_>,
) -> Result<()> {
    if st.file.is_none() {
        st.file = Some(session.create_file(&st.meta)?);
    }
    if let Some(guarded) = st.file.as_mut() {
        guarded
            .write_all(current_slice)
            .map_err(extract_anvilzip_error)?;
    }
    st.next_piece += 1;

    while let Some(next_buf) = st.pending.remove(&st.next_piece) {
        if let Some(guarded) = st.file.as_mut() {
            guarded
                .write_all(&next_buf)
                .map_err(extract_anvilzip_error)?;
        }
        st.next_piece += 1;
    }

    if st.next_piece == st.piece_count
        && let Some(guarded) = st.file.take()
    {
        let written = guarded.finish()?;
        writer_handle.record_direct_file(written);
    }
    Ok(())
}

fn lock_or_recover<'a, T>(mutex: &'a Mutex<T>, label: &str) -> MutexGuard<'a, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            warn!(mutex = label, "parallel tar.zst mutex poisoned; recovering");
            poisoned.into_inner()
        }
    }
}

fn wait_or_recover<'a, T>(cv: &Condvar, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    match cv.wait(guard) {
        Ok(g) => g,
        Err(poisoned) => {
            warn!("parallel tar.zst condvar mutex poisoned; recovering");
            poisoned.into_inner()
        }
    }
}
