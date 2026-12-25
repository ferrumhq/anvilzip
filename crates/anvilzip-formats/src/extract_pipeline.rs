use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard};

use anvilzip_guard::ParallelGuard;
use anvilzip_types::{AnvilZipError, EntryMetadata, Result};
use tracing::warn;

use crate::common::SlabPool;

const MAX_QUEUE_BYTES: usize = 32 * 1024 * 1024;
const MIN_WRITER_THREADS: usize = 2;
const MAX_WRITER_THREADS: usize = 8;
const MIN_QUEUE_ITEMS: usize = 32;
const MAX_QUEUE_ITEMS: usize = 128;

struct ReadyDiskFile {
    meta: EntryMetadata,
    data: Vec<u8>,
}

struct QueueState {
    items: VecDeque<ReadyDiskFile>,
    queued_bytes: usize,
    closed: bool,
    first_err: Option<AnvilZipError>,
}

struct SharedQueue {
    state: Mutex<QueueState>,
    not_empty: Condvar,
    not_full: Condvar,
    aborted: AtomicBool,
    files_extracted: AtomicU64,
    bytes_written: AtomicU64,
    max_items: usize,
}

impl SharedQueue {
    fn new(max_items: usize) -> Self {
        Self {
            state: Mutex::new(QueueState {
                items: VecDeque::with_capacity(max_items),
                queued_bytes: 0,
                closed: false,
                first_err: None,
            }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
            aborted: AtomicBool::new(false),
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
            st.queued_bytes = 0;
            std::mem::take(&mut st.items)
        };
        for item in drained {
            pool.release(item.data);
        }
        self.not_empty.notify_all();
        self.not_full.notify_all();
    }

    fn drain_remaining(&self, pool: &SlabPool) {
        let drained = {
            let mut st = self.lock_state();
            st.queued_bytes = 0;
            std::mem::take(&mut st.items)
        };
        for item in drained {
            pool.release(item.data);
        }
    }
}

/// Producer handle for submitting decoded files to a running [`DiskWriterPool`].
pub(crate) struct DiskWriterHandle<'a> {
    shared: &'a SharedQueue,
    pool: &'a SlabPool,
}

impl DiskWriterHandle<'_> {
    #[must_use]
    pub(crate) fn is_aborted(&self) -> bool {
        self.shared.aborted.load(Ordering::Acquire)
    }

    /// Enqueues a decoded file for asynchronous disk write, blocking when either the
    /// item count or memory ceiling (`32 MiB`) is reached. Immediately releases `data`
    /// back into the [`SlabPool`] and returns an error if the pool has aborted.
    pub(crate) fn submit(&self, meta: EntryMetadata, data: Vec<u8>) -> Result<()> {
        let item_bytes = data.len();
        if self.is_aborted() {
            self.pool.release(data);
            return Err(Self::aborted_error());
        }

        let mut st = self.shared.lock_state();
        while !self.shared.aborted.load(Ordering::Acquire)
            && !st.closed
            && (st.items.len() >= self.shared.max_items
                || (!st.items.is_empty()
                    && st.queued_bytes.saturating_add(item_bytes) > MAX_QUEUE_BYTES))
        {
            st = match self.shared.not_full.wait(st) {
                Ok(g) => g,
                Err(poisoned) => {
                    warn!("disk writer queue condvar mutex poisoned; recovering");
                    poisoned.into_inner()
                }
            };
        }

        if self.shared.aborted.load(Ordering::Acquire) || st.closed {
            drop(st);
            self.pool.release(data);
            return Err(Self::aborted_error());
        }

        st.queued_bytes = st.queued_bytes.saturating_add(item_bytes);
        st.items.push_back(ReadyDiskFile { meta, data });
        drop(st);
        self.shared.not_empty.notify_one();
        Ok(())
    }

    pub(crate) fn abort(&self, err: AnvilZipError) {
        self.shared.record_abort(err, self.pool);
    }

    fn aborted_error() -> AnvilZipError {
        AnvilZipError::Io(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "disk writer pool aborted due to an earlier error",
        ))
    }
}

/// Bounded multi-threaded disk writer pool decoupled from archive decompression.
///
/// Reuses decoded payload buffers via [`SlabPool`] and enforces both item-count and
/// memory ceilings so producer threads cannot cause unbounded RAM growth when disk I/O
/// or antivirus scanning lags behind decompression.
pub(crate) struct DiskWriterPool;

impl DiskWriterPool {
    /// Spawns `writer_threads` (`threads.clamp(2, 8)`) inside a scoped thread pool,
    /// invokes `producer` with a [`DiskWriterHandle`], drains pending writes on clean
    /// completion, and returns `(files_extracted, bytes_written)` or the first error.
    pub(crate) fn run<F>(
        guard: &ParallelGuard<'_>,
        pool: &SlabPool,
        threads: usize,
        producer: F,
    ) -> Result<(u64, u64)>
    where
        F: FnOnce(&DiskWriterHandle<'_>) -> Result<()>,
    {
        let writer_threads = threads.clamp(MIN_WRITER_THREADS, MAX_WRITER_THREADS);
        let max_items = (writer_threads * 8).clamp(MIN_QUEUE_ITEMS, MAX_QUEUE_ITEMS);
        let shared = SharedQueue::new(max_items);
        let handle = DiskWriterHandle {
            shared: &shared,
            pool,
        };

        std::thread::scope(|scope| {
            for _ in 0..writer_threads {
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
    loop {
        let item = {
            let mut st = shared.lock_state();
            loop {
                if shared.aborted.load(Ordering::Acquire) {
                    return;
                }
                if let Some(item) = st.items.pop_front() {
                    st.queued_bytes = st.queued_bytes.saturating_sub(item.data.len());
                    break item;
                }
                if st.closed {
                    return;
                }
                st = match shared.not_empty.wait(st) {
                    Ok(g) => g,
                    Err(poisoned) => {
                        warn!("disk writer queue condvar mutex poisoned; recovering");
                        poisoned.into_inner()
                    }
                };
            }
        };
        shared.not_full.notify_one();

        let write_res = guard.write_ready_file(&item.meta, &item.data);
        pool.release(item.data);

        match write_res {
            Ok(written) => {
                shared.files_extracted.fetch_add(1, Ordering::Relaxed);
                shared.bytes_written.fetch_add(written, Ordering::Relaxed);
            }
            Err(err) => {
                shared.record_abort(err, pool);
                return;
            }
        }
    }
}
