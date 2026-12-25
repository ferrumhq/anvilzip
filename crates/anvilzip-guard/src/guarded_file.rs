use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use anvilzip_types::{Result, SafeRelativePath};
use tracing::warn;

use super::GuardContext;
use crate::motw::apply_motw_before_close;
use crate::quota::{QuotaWriter, extract_anvilzip_error};

pub(crate) const PROGRESS_WRITE_STRIDE_BYTES: u64 = 256 * 1024;
const MIN_WRITE_BUF_BYTES: usize = 4 * 1024;
const MAX_WRITE_BUF_BYTES: usize = 256 * 1024;

pub(crate) enum GuardedWriter {
    File(BufWriter<File>),
    Sink(io::Sink),
}

impl GuardedWriter {
    pub(crate) fn buffered_file(file: File, expected_size: u64) -> Self {
        let capacity = usize::try_from(expected_size)
            .unwrap_or(MAX_WRITE_BUF_BYTES)
            .clamp(MIN_WRITE_BUF_BYTES, MAX_WRITE_BUF_BYTES);
        Self::File(BufWriter::with_capacity(capacity, file))
    }
}

impl Write for GuardedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::File(file) => file.write(buf),
            Self::Sink(sink) => sink.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::File(file) => file.flush(),
            Self::Sink(sink) => sink.flush(),
        }
    }
}

/// Quota-checked output file handle. Removes the partial file on drop unless
/// [`GuardedFile::finish`] completes successfully or the entry was skipped.
pub struct GuardedFile<'a> {
    pub(super) ctx: &'a mut GuardContext,
    pub(super) entry_path: SafeRelativePath,
    pub(super) dest_path: PathBuf,
    pub(super) writer: Option<QuotaWriter<GuardedWriter>>,
    pub(super) last_reported_bytes: u64,
    pub(super) skipped: bool,
    pub(super) committed: bool,
}

impl GuardedFile<'_> {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.dest_path
    }

    /// Flushes the file, closes the handle, records bytes written against the session
    /// quota, and propagates Mark-of-the-Web metadata if present.
    ///
    /// # Errors
    ///
    /// Returns [`anvilzip_types::AnvilZipError::QuotaExceeded`],
    /// [`anvilzip_types::AnvilZipError::MotwPropagationFailed`], or
    /// [`anvilzip_types::AnvilZipError::Io`].
    pub fn finish(mut self) -> Result<u64> {
        let mut writer = self.writer.take();
        let written = if let Some(w) = writer.as_mut() {
            w.flush().map_err(extract_anvilzip_error)?;
            w.bytes_written()
        } else {
            0
        };

        self.ctx.total_bytes_processed = self.ctx.total_bytes_processed.saturating_add(written);
        if self.skipped {
            drop(writer);
            self.committed = true;
            return Ok(0);
        }

        if self.ctx.policy.propagate_motw
            && let Some(motw) = self.ctx.source_motw.clone()
        {
            apply_motw_before_close(&self.dest_path, &motw, &self.entry_path, || drop(writer))?;
        } else {
            drop(writer);
        }

        self.ctx.total_bytes_written = self.ctx.total_bytes_written.saturating_add(written);
        self.ctx.files_extracted = self.ctx.files_extracted.saturating_add(1);
        self.committed = true;
        self.ctx.notify_progress(0);
        Ok(written)
    }
}

impl Write for GuardedFile<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = match self.writer.as_mut() {
            Some(writer) => writer.write(buf)?,
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "guarded file already finalized",
                ));
            }
        };
        if !self.skipped {
            self.ctx
                .check_free_space(written as u64, false)
                .map_err(io::Error::other)?;
            if let Some(writer) = self.writer.as_ref() {
                let current = writer.bytes_written();
                if current.saturating_sub(self.last_reported_bytes) >= PROGRESS_WRITE_STRIDE_BYTES {
                    self.last_reported_bytes = current;
                    self.ctx.notify_progress(current);
                }
            }
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.writer.as_mut() {
            Some(writer) => writer.flush(),
            None => Ok(()),
        }
    }
}

impl Drop for GuardedFile<'_> {
    fn drop(&mut self) {
        if !self.committed && !self.skipped {
            drop(self.writer.take());
            if let Err(err) = fs::remove_file(&self.dest_path)
                && err.kind() != io::ErrorKind::NotFound
            {
                warn!(
                    path = %self.dest_path.display(),
                    error = %err,
                    "failed to remove uncommitted guarded file"
                );
            }
        }
    }
}
