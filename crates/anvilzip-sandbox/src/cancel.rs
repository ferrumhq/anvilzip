use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use anvilzip_types::AnvilZipError;

use crate::platform::WorkerKiller;

#[derive(Default)]
struct CancelState {
    cancelled: AtomicBool,
    killer: Mutex<Option<WorkerKiller>>,
}

/// Thread-safe cancellation handle that can immediately terminate an active sandboxed worker
/// (for example from a `Ctrl+C` signal handler).
#[derive(Clone, Default)]
pub struct CancelHandle {
    state: Arc<CancelState>,
}

impl std::fmt::Debug for CancelHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CancelHandle")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl CancelHandle {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.state.cancelled.load(Ordering::SeqCst)
    }

    /// Marks the operation cancelled and terminates any currently running worker immediately.
    pub fn cancel(&self) {
        self.state.cancelled.store(true, Ordering::SeqCst);
        let guard = self
            .state
            .killer
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(killer) = guard.as_ref() {
            killer.kill();
        }
    }

    pub(crate) fn register(&self, killer: WorkerKiller) -> WorkerCancelGuard<'_> {
        let mut guard = self
            .state
            .killer
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.state.cancelled.load(Ordering::SeqCst) {
            killer.kill();
            drop(guard);
            return WorkerCancelGuard {
                cancel: self,
                armed: false,
            };
        }
        *guard = Some(killer);
        drop(guard);
        WorkerCancelGuard {
            cancel: self,
            armed: true,
        }
    }
}

/// Clears the active [`WorkerKiller`] before the broker waits on or closes the worker handle,
/// preventing handle-close or PID-reuse races.
pub(crate) struct WorkerCancelGuard<'a> {
    cancel: &'a CancelHandle,
    armed: bool,
}

impl Drop for WorkerCancelGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut guard = self
                .cancel
                .state
                .killer
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *guard = None;
            self.armed = false;
        }
    }
}

pub(crate) fn cancelled_error() -> AnvilZipError {
    AnvilZipError::Io(io::Error::new(
        io::ErrorKind::Interrupted,
        "operation cancelled",
    ))
}
