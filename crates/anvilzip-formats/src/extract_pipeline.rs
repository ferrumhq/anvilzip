use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Instant;

#[cfg(feature = "rar")]
use anvilzip_guard::ParallelGuardedFile;
use anvilzip_guard::{ParallelGuard, extract_anvilzip_error};
use anvilzip_types::{AnvilZipError, EntryMetadata, Result, SafeRelativePath};
use tracing::warn;

use crate::common::SlabPool;

pub(crate) const SMALL_FILE_THRESHOLD: usize = 2 * 1024 * 1024;
pub(crate) const STREAM_SCRATCH_LEN: usize = 128 * 1024;

const SHARD_COUNT: usize = 8;
const MAX_BATCH_PER_CLAIM: usize = 8;
const MAX_QUEUE_BYTES: usize = 32 * 1024 * 1024;
const MIN_WRITER_THREADS: usize = 2;
const MAX_WRITER_THREADS: usize = 8;
const MIN_QUEUE_ITEMS: usize = 32;
const MAX_QUEUE_ITEMS: usize = 128;

const BBR_WINDOW_FILES: u64 = 64;
const BBR_PROBE_INTERVAL: u64 = 8;

struct ReadyDiskFile {
    meta: EntryMetadata,
    data: Vec<u8>,
}

struct BbrController {
    max_lanes: usize,
    window_start: Instant,
    window_files: u64,
    window_write_ns: u64,
    prev_rate: Option<f64>,
    min_avg_write_ns: u64,
    windows_seen: u64,
}

impl BbrController {
    fn new(max_lanes: usize) -> Self {
        Self {
            max_lanes,
            window_start: Instant::now(),
            window_files: 0,
            window_write_ns: 0,
            prev_rate: None,
            min_avg_write_ns: u64::MAX,
            windows_seen: 0,
        }
    }

    fn record_batch(
        &mut self,
        files: u64,
        write_ns: u64,
        total_queued: usize,
        active_limit: &AtomicUsize,
    ) -> bool {
        self.window_files = self.window_files.saturating_add(files);
        self.window_write_ns = self.window_write_ns.saturating_add(write_ns);
        if self.window_files < BBR_WINDOW_FILES {
            return false;
        }

        let now = Instant::now();
        let wall_secs = now
            .saturating_duration_since(self.window_start)
            .as_secs_f64()
            .max(1e-6);
        let rate = f64::from(u32::try_from(self.window_files).unwrap_or(u32::MAX)) / wall_secs;
        let avg_write_ns = (self.window_write_ns / self.window_files.max(1)).max(1);
        self.min_avg_write_ns = self.min_avg_write_ns.min(avg_write_ns);
        self.windows_seen = self.windows_seen.saturating_add(1);

        let cur = active_limit.load(Ordering::Acquire);
        let latency_ceiling = self.min_avg_write_ns.saturating_mul(cur as u64);
        let next = if let Some(prev) = self.prev_rate {
            if rate < prev * 0.88 || avg_write_ns > latency_ceiling {
                cur.saturating_sub(1).max(1)
            } else if (total_queued >= cur * 4 && rate >= prev * 1.08)
                || (self.windows_seen.is_multiple_of(BBR_PROBE_INTERVAL) && total_queued >= cur * 2)
            {
                (cur + 1).min(self.max_lanes)
            } else {
                cur
            }
        } else if total_queued >= cur * 4 {
            // Take one initial step up under load so the next window measures real gradient.
            (cur + 1).min(self.max_lanes)
        } else {
            cur
        };

        self.prev_rate = Some(rate);
        self.window_start = now;
        self.window_files = 0;
        self.window_write_ns = 0;

        if next != cur {
            active_limit.store(next, Ordering::Release);
            return next > cur;
        }
        false
    }
}

fn shard_for_parent(path: &SafeRelativePath) -> usize {
    let parent = path.as_str().rsplit_once('/').map_or("", |(p, _)| p);
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in parent.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let mixed = hash ^ (hash >> 32);
    usize::try_from(mixed & ((SHARD_COUNT as u64) - 1)).unwrap_or(0)
}

struct QueueState {
    shards: [VecDeque<ReadyDiskFile>; SHARD_COUNT],
    busy_shards_mask: u8,
    total_queued: usize,
    queued_bytes: usize,
    running_lanes: usize,
    rr_cursor: usize,
    closed: bool,
    first_err: Option<AnvilZipError>,
    bbr: BbrController,
}

impl QueueState {
    fn new(max_lanes: usize) -> Self {
        Self {
            shards: std::array::from_fn(|_| VecDeque::new()),
            busy_shards_mask: 0,
            total_queued: 0,
            queued_bytes: 0,
            running_lanes: 0,
            rr_cursor: 0,
            closed: false,
            first_err: None,
            bbr: BbrController::new(max_lanes),
        }
    }

    fn take_all_shards(&mut self) -> Vec<ReadyDiskFile> {
        let mut drained = Vec::with_capacity(self.total_queued);
        for shard in &mut self.shards {
            drained.extend(shard.drain(..));
        }
        self.total_queued = 0;
        self.queued_bytes = 0;
        drained
    }

    fn claim_shard_batch(&mut self, batch: &mut Vec<ReadyDiskFile>) -> Option<usize> {
        for offset in 0..SHARD_COUNT {
            let idx = (self.rr_cursor + offset) & (SHARD_COUNT - 1);
            if (self.busy_shards_mask & (1u8 << idx)) != 0 || self.shards[idx].is_empty() {
                continue;
            }
            self.busy_shards_mask |= 1u8 << idx;
            self.running_lanes += 1;
            self.rr_cursor = (idx + 1) & (SHARD_COUNT - 1);

            batch.clear();
            let shard = &mut self.shards[idx];
            let take_count = shard.len().min(MAX_BATCH_PER_CLAIM);
            for _ in 0..take_count {
                if let Some(item) = shard.pop_front() {
                    self.total_queued = self.total_queued.saturating_sub(1);
                    self.queued_bytes = self.queued_bytes.saturating_sub(item.data.len());
                    batch.push(item);
                }
            }
            return Some(idx);
        }
        None
    }
}

struct SharedQueue {
    state: Mutex<QueueState>,
    not_empty: Condvar,
    not_full: Condvar,
    drained: Condvar,
    aborted: AtomicBool,
    active_limit: AtomicUsize,
    files_extracted: AtomicU64,
    bytes_written: AtomicU64,
    max_items: usize,
}

impl SharedQueue {
    fn new(max_items: usize, max_lanes: usize) -> Self {
        Self {
            state: Mutex::new(QueueState::new(max_lanes)),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
            drained: Condvar::new(),
            aborted: AtomicBool::new(false),
            active_limit: AtomicUsize::new(2.min(max_lanes).max(1)),
            files_extracted: AtomicU64::new(0),
            bytes_written: AtomicU64::new(0),
            max_items,
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, QueueState> {
        match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                warn!("disk writer queue mutex was poisoned; recovering");
                poisoned.into_inner()
            }
        }
    }

    fn record_abort(&self, err: AnvilZipError, pool: &SlabPool) {
        self.aborted.store(true, Ordering::Release);
        let drained = {
            let mut st = self.lock_state();
            if st.first_err.is_none() {
                st.first_err = Some(err);
            }
            st.closed = true;
            st.take_all_shards()
        };
        for item in drained {
            pool.release(item.data);
        }
        self.not_empty.notify_all();
        self.not_full.notify_all();
        self.drained.notify_all();
    }

    fn drain_remaining(&self, pool: &SlabPool) {
        let drained = {
            let mut st = self.lock_state();
            st.take_all_shards()
        };
        for item in drained {
            pool.release(item.data);
        }
    }
}

/// Producer handle for submitting decoded files to a running [`DiskWriterPool`].
pub(crate) struct DiskWriterHandle<'a> {
    shared: &'a SharedQueue,
    guard: &'a ParallelGuard<'a>,
    pool: &'a SlabPool,
}

impl<'a> DiskWriterHandle<'a> {
    #[must_use]
    pub(crate) const fn guard(&self) -> &'a ParallelGuard<'a> {
        self.guard
    }

    #[cfg(feature = "rar")]
    #[must_use]
    pub(crate) const fn pool(&self) -> &'a SlabPool {
        self.pool
    }

    #[must_use]
    pub(crate) fn is_aborted(&self) -> bool {
        self.shared.aborted.load(Ordering::Acquire)
    }

    pub(crate) fn record_direct_file(&self, written: u64) {
        self.shared.files_extracted.fetch_add(1, Ordering::Relaxed);
        self.shared
            .bytes_written
            .fetch_add(written, Ordering::Relaxed);
    }

    /// Enqueues a decoded file into its parent-directory shard, blocking when either the
    /// global item count or memory ceiling (`32 MiB`) is reached. Immediately releases `data`
    /// back into the [`SlabPool`] and returns an error if the pool has aborted.
    pub(crate) fn submit(&self, meta: EntryMetadata, data: Vec<u8>) -> Result<()> {
        let item_bytes = data.len();
        if self.is_aborted() {
            self.pool.release(data);
            return Err(Self::aborted_error());
        }

        let shard_idx = shard_for_parent(&meta.path);
        let mut st = self.shared.lock_state();
        while !self.shared.aborted.load(Ordering::Acquire)
            && !st.closed
            && (st.total_queued >= self.shared.max_items
                || (st.total_queued > 0
                    && st.queued_bytes.saturating_add(item_bytes) > MAX_QUEUE_BYTES))
        {
            st = wait_condvar(&self.shared.not_full, st);
        }

        if self.shared.aborted.load(Ordering::Acquire) || st.closed {
            drop(st);
            self.pool.release(data);
            return Err(Self::aborted_error());
        }

        st.total_queued = st.total_queued.saturating_add(1);
        st.queued_bytes = st.queued_bytes.saturating_add(item_bytes);
        st.shards[shard_idx].push_back(ReadyDiskFile { meta, data });
        let can_wake = (st.busy_shards_mask & (1u8 << shard_idx)) == 0
            && st.running_lanes < self.shared.active_limit.load(Ordering::Acquire);
        drop(st);
        if can_wake {
            self.shared.not_empty.notify_one();
        }
        Ok(())
    }

    /// Waits until all queued and in-flight writes have finished on disk.
    ///
    /// Preserves exact [`anvilzip_guard::ConflictPolicy`] ordering when an archive
    /// contains duplicate entry paths.
    pub(crate) fn flush_barrier(&self) -> Result<()> {
        let mut st = self.shared.lock_state();
        while !self.shared.aborted.load(Ordering::Acquire)
            && (st.total_queued > 0 || st.busy_shards_mask != 0)
        {
            st = wait_condvar(&self.shared.drained, st);
        }
        if self.shared.aborted.load(Ordering::Acquire) {
            return Err(Self::aborted_error());
        }
        Ok(())
    }

    /// Reads an entry payload from `reader`, routing small entries (`<= 2 MiB`) into a
    /// reusable [`SlabPool`] buffer for asynchronous writing while spilling oversized or
    /// misreported streams directly into [`ParallelGuard::create_file`] without OOM.
    pub(crate) fn submit_reader_entry<R: Read + ?Sized>(
        &self,
        meta: EntryMetadata,
        reader: &mut R,
        scratch: &mut [u8],
    ) -> Result<u64> {
        if self.is_aborted() {
            return Err(Self::aborted_error());
        }

        if meta.uncompressed_size > SMALL_FILE_THRESHOLD as u64 {
            return self.stream_entry_direct(&meta, None, None, reader, scratch);
        }

        let initial_cap = usize::try_from(meta.uncompressed_size)
            .unwrap_or(SMALL_FILE_THRESHOLD)
            .min(SMALL_FILE_THRESHOLD);
        let mut buf = self.pool.acquire(initial_cap);
        let mut spill_tail: Option<(usize, usize)> = None;

        loop {
            if self.is_aborted() {
                self.pool.release(buf);
                return Err(Self::aborted_error());
            }
            let room = (SMALL_FILE_THRESHOLD + 1).saturating_sub(buf.len());
            let to_read = room.min(scratch.len()).max(1);
            let n = match reader.read(&mut scratch[..to_read]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    self.pool.release(buf);
                    return Err(AnvilZipError::Io(err));
                }
            };
            if buf.len().saturating_add(n) <= SMALL_FILE_THRESHOLD {
                buf.extend_from_slice(&scratch[..n]);
            } else {
                let fit = SMALL_FILE_THRESHOLD.saturating_sub(buf.len());
                buf.extend_from_slice(&scratch[..fit]);
                spill_tail = Some((fit, n));
                break;
            }
        }

        if let Some((tail_start, tail_end)) = spill_tail {
            return self.stream_entry_direct(
                &meta,
                Some(buf),
                Some((tail_start, tail_end)),
                reader,
                scratch,
            );
        }

        let len = buf.len() as u64;
        self.submit(meta, buf)?;
        Ok(len)
    }

    fn stream_entry_direct<R: Read + ?Sized>(
        &self,
        meta: &EntryMetadata,
        prefix_buf: Option<Vec<u8>>,
        tail_range: Option<(usize, usize)>,
        reader: &mut R,
        scratch: &mut [u8],
    ) -> Result<u64> {
        let mut guarded = match self.guard().create_file(meta) {
            Ok(g) => g,
            Err(err) => {
                if let Some(buf) = prefix_buf {
                    self.pool.release(buf);
                }
                return Err(err);
            }
        };

        if let Some(buf) = prefix_buf {
            let write_res = guarded.write_all(&buf).map_err(extract_anvilzip_error);
            self.pool.release(buf);
            write_res?;
        }
        if let Some((start, end)) = tail_range
            && start < end
        {
            guarded
                .write_all(&scratch[start..end])
                .map_err(extract_anvilzip_error)?;
        }

        loop {
            if self.is_aborted() {
                return Err(Self::aborted_error());
            }
            let n = match reader.read(scratch) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(AnvilZipError::Io(err)),
            };
            guarded
                .write_all(&scratch[..n])
                .map_err(extract_anvilzip_error)?;
        }

        let written = guarded.finish()?;
        self.record_direct_file(written);
        Ok(written)
    }

    pub(crate) fn abort(&self, err: AnvilZipError) {
        self.shared.record_abort(err, self.pool);
    }

    fn aborted_error() -> AnvilZipError {
        AnvilZipError::Io(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "disk writer pool aborted due to an earlier error",
        ))
    }
}

#[cfg(feature = "rar")]
enum SpillState<'a> {
    Buffered(Vec<u8>),
    Streaming(Box<ParallelGuardedFile<'a>>),
    Done,
}

/// `Write` adapter for push-based decoders (`unrar-rs::copy_to`) that buffers up to
/// `SMALL_FILE_THRESHOLD` bytes in a [`SlabPool`] buffer and seamlessly spills to a
/// streaming [`ParallelGuardedFile`] if the stream exceeds the threshold.
#[cfg(feature = "rar")]
pub(crate) struct SlabSpillWriter<'a> {
    handle: &'a DiskWriterHandle<'a>,
    meta: Option<EntryMetadata>,
    state: SpillState<'a>,
}

#[cfg(feature = "rar")]
impl<'a> SlabSpillWriter<'a> {
    pub(crate) fn new(handle: &'a DiskWriterHandle<'a>, meta: EntryMetadata) -> Self {
        let cap = usize::try_from(meta.uncompressed_size)
            .unwrap_or(SMALL_FILE_THRESHOLD)
            .min(SMALL_FILE_THRESHOLD);
        let buf = handle.pool().acquire(cap);
        Self {
            handle,
            meta: Some(meta),
            state: SpillState::Buffered(buf),
        }
    }

    pub(crate) fn finish(mut self) -> Result<()> {
        match std::mem::replace(&mut self.state, SpillState::Done) {
            SpillState::Buffered(buf) => {
                if let Some(meta) = self.meta.take() {
                    self.handle.submit(meta, buf)?;
                } else {
                    self.handle.pool().release(buf);
                }
                Ok(())
            }
            SpillState::Streaming(guarded) => {
                let written = guarded.finish()?;
                self.handle.record_direct_file(written);
                Ok(())
            }
            SpillState::Done => Ok(()),
        }
    }
}

#[cfg(feature = "rar")]
impl Write for SlabSpillWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.handle.is_aborted() {
            return Err(io::Error::other(DiskWriterHandle::aborted_error()));
        }
        match &mut self.state {
            SpillState::Buffered(buf) => {
                if buf.len().saturating_add(data.len()) <= SMALL_FILE_THRESHOLD {
                    buf.extend_from_slice(data);
                    return Ok(data.len());
                }
                let Some(meta) = self.meta.take() else {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "slab spill writer missing metadata",
                    ));
                };
                let mut guarded = self
                    .handle
                    .guard()
                    .create_file(&meta)
                    .map_err(io::Error::other)?;
                let prev = match std::mem::replace(&mut self.state, SpillState::Done) {
                    SpillState::Buffered(b) => b,
                    _ => Vec::new(),
                };
                let write_prev = guarded.write_all(&prev);
                self.handle.pool().release(prev);
                write_prev?;
                guarded.write_all(data)?;
                self.state = SpillState::Streaming(Box::new(guarded));
                Ok(data.len())
            }
            SpillState::Streaming(guarded) => guarded.write(data),
            SpillState::Done => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "slab spill writer already finalized",
            )),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.state {
            SpillState::Streaming(guarded) => guarded.flush(),
            SpillState::Buffered(_) | SpillState::Done => Ok(()),
        }
    }
}

#[cfg(feature = "rar")]
impl Drop for SlabSpillWriter<'_> {
    fn drop(&mut self) {
        if let SpillState::Buffered(buf) = std::mem::replace(&mut self.state, SpillState::Done) {
            self.handle.pool().release(buf);
        }
    }
}

/// Directory-sharded, latency-adaptive multi-threaded disk writer pool decoupled from
/// archive decompression.
///
/// Routes files to `8` parent-directory shards where at most one writer drains a given
/// shard at a time (eliminating concurrent same-directory `CreateFile` contention in
/// NTFS/ext4), while a latency-gradient controller adapts active writer lanes to actual
/// storage/AV throughput under strict `32 MiB` / `128` item backpressure ceilings.
pub(crate) struct DiskWriterPool;

impl DiskWriterPool {
    /// Spawns `max_lanes` (`threads.clamp(2, 8)`) inside a scoped thread pool, invokes
    /// `producer` with a [`DiskWriterHandle`], drains pending writes on clean completion,
    /// and returns `(files_extracted, bytes_written)` or the first error.
    pub(crate) fn run<F>(
        guard: &ParallelGuard<'_>,
        pool: &SlabPool,
        threads: usize,
        producer: F,
    ) -> Result<(u64, u64)>
    where
        F: FnOnce(&DiskWriterHandle<'_>) -> Result<()>,
    {
        let max_lanes = threads.clamp(MIN_WRITER_THREADS, MAX_WRITER_THREADS);
        let max_items = (max_lanes * 16).clamp(MIN_QUEUE_ITEMS, MAX_QUEUE_ITEMS);
        let shared = SharedQueue::new(max_items, max_lanes);
        let handle = DiskWriterHandle {
            shared: &shared,
            guard,
            pool,
        };

        std::thread::scope(|scope| {
            for _ in 0..max_lanes {
                scope.spawn(|| writer_worker(&shared, guard, pool));
            }

            let prod_res = producer(&handle);
            if let Err(err) = prod_res {
                shared.record_abort(err, pool);
            } else {
                let mut st = shared.lock_state();
                st.closed = true;
                drop(st);
                shared.not_empty.notify_all();
            }
        });

        shared.drain_remaining(pool);
        let mut st = shared.lock_state();
        if let Some(err) = st.first_err.take() {
            return Err(err);
        }
        Ok((
            shared.files_extracted.load(Ordering::Relaxed),
            shared.bytes_written.load(Ordering::Relaxed),
        ))
    }
}

fn writer_worker(shared: &SharedQueue, guard: &ParallelGuard<'_>, pool: &SlabPool) {
    let mut batch: Vec<ReadyDiskFile> = Vec::with_capacity(MAX_BATCH_PER_CLAIM);

    loop {
        let shard_idx = {
            let mut st = shared.lock_state();
            loop {
                if shared.aborted.load(Ordering::Acquire) {
                    return;
                }
                if st.total_queued == 0 {
                    if st.closed {
                        return;
                    }
                    st = wait_condvar(&shared.not_empty, st);
                    continue;
                }
                let limit = shared.active_limit.load(Ordering::Acquire);
                if st.running_lanes < limit
                    && let Some(idx) = st.claim_shard_batch(&mut batch)
                {
                    break idx;
                }
                st = wait_condvar(&shared.not_empty, st);
            }
        };
        shared.not_full.notify_all();

        let mut batch_files = 0u64;
        let mut batch_bytes = 0u64;
        let mut batch_write_ns = 0u64;
        let mut failed_err: Option<AnvilZipError> = None;

        for item in batch.drain(..) {
            if failed_err.is_some() || shared.aborted.load(Ordering::Acquire) {
                pool.release(item.data);
                continue;
            }
            let started = Instant::now();
            let write_res = guard.write_ready_file(&item.meta, &item.data);
            let elapsed_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
            pool.release(item.data);

            match write_res {
                Ok(written) => {
                    batch_files += 1;
                    batch_bytes = batch_bytes.saturating_add(written);
                    batch_write_ns = batch_write_ns.saturating_add(elapsed_ns);
                }
                Err(err) => {
                    failed_err = Some(err);
                }
            }
        }

        if batch_files > 0 {
            shared
                .files_extracted
                .fetch_add(batch_files, Ordering::Relaxed);
            shared
                .bytes_written
                .fetch_add(batch_bytes, Ordering::Relaxed);
        }

        let (is_drained, wake_all, wake_one) = {
            let mut st = shared.lock_state();
            st.busy_shards_mask &= !(1u8 << shard_idx);
            st.running_lanes = st.running_lanes.saturating_sub(1);
            let grew_limit = if batch_files > 0 && failed_err.is_none() {
                let queued = st.total_queued;
                st.bbr
                    .record_batch(batch_files, batch_write_ns, queued, &shared.active_limit)
            } else {
                false
            };
            let drained = st.total_queued == 0 && st.busy_shards_mask == 0;
            let all = grew_limit || (st.closed && st.total_queued == 0);
            let one = !all
                && st.total_queued > 0
                && st.running_lanes < shared.active_limit.load(Ordering::Acquire);
            (drained, all, one)
        };

        if let Some(err) = failed_err {
            shared.record_abort(err, pool);
            return;
        }
        if is_drained {
            shared.drained.notify_all();
        }
        if wake_all {
            shared.not_empty.notify_all();
        } else if wake_one {
            shared.not_empty.notify_one();
        }
    }
}

fn wait_condvar<'a>(cv: &Condvar, guard: MutexGuard<'a, QueueState>) -> MutexGuard<'a, QueueState> {
    match cv.wait(guard) {
        Ok(g) => g,
        Err(poisoned) => {
            warn!("disk writer queue condvar mutex poisoned; recovering");
            poisoned.into_inner()
        }
    }
}
