use std::io::{self, Read, Write};

use anvilzip_types::{AnvilZipError, QuotaKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaConfig {
    pub max_entry_bytes: Option<u64>,
    pub max_total_remaining: Option<u64>,
    pub compressed_bytes_hint: Option<u64>,
    pub max_compression_ratio: Option<u64>,
    pub ratio_check_min_bytes: u64,
    pub archive_bytes: Option<u64>,
    pub prior_total_bytes: u64,
    pub global_ratio_min_bytes: u64,
}

impl QuotaConfig {
    fn check(&self, observed: u64) -> Result<(), AnvilZipError> {
        if let Some(limit) = self.max_entry_bytes
            && observed > limit
        {
            return Err(AnvilZipError::QuotaExceeded {
                kind: QuotaKind::EntryBytes,
                limit,
                observed,
            });
        }
        if let Some(remaining) = self.max_total_remaining
            && observed > remaining
        {
            return Err(AnvilZipError::QuotaExceeded {
                kind: QuotaKind::TotalBytes,
                limit: remaining,
                observed,
            });
        }
        if let Some(max_ratio) = self.max_compression_ratio {
            if let Some(compressed) = self.compressed_bytes_hint
                && observed >= self.ratio_check_min_bytes
            {
                let ratio = observed / compressed.max(1);
                if ratio > max_ratio {
                    return Err(AnvilZipError::QuotaExceeded {
                        kind: QuotaKind::CompressionRatio,
                        limit: max_ratio,
                        observed: ratio,
                    });
                }
            }
            if let Some(archive_bytes) = self.archive_bytes {
                let cumulative = self.prior_total_bytes.saturating_add(observed);
                if cumulative >= self.global_ratio_min_bytes {
                    let ratio = cumulative / archive_bytes.max(1);
                    if ratio > max_ratio {
                        return Err(AnvilZipError::QuotaExceeded {
                            kind: QuotaKind::CompressionRatio,
                            limit: max_ratio,
                            observed: ratio,
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

/// Unwraps a [`AnvilZipError`] embedded inside an `io::Error` produced by
/// [`QuotaReader`] or [`QuotaWriter`].
#[must_use]
pub fn extract_anvilzip_error(err: io::Error) -> AnvilZipError {
    match err.downcast::<AnvilZipError>() {
        Ok(fz) => fz,
        Err(other) => AnvilZipError::Io(other),
    }
}

/// Streaming reader enforcing byte and compression-ratio quotas without trusting headers.
pub struct QuotaReader<R> {
    inner: R,
    config: QuotaConfig,
    bytes_read: u64,
}

impl<R> QuotaReader<R> {
    pub const fn new(inner: R, config: QuotaConfig) -> Self {
        Self {
            inner,
            config,
            bytes_read: 0,
        }
    }

    #[must_use]
    pub const fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Read for QuotaReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read = self.bytes_read.saturating_add(n as u64);
        self.config
            .check(self.bytes_read)
            .map_err(io::Error::other)?;
        Ok(n)
    }
}

/// Streaming writer enforcing byte and compression-ratio quotas before data reaches disk.
pub struct QuotaWriter<W> {
    inner: W,
    config: QuotaConfig,
    bytes_written: u64,
}

impl<W> QuotaWriter<W> {
    pub const fn new(inner: W, config: QuotaConfig) -> Self {
        Self {
            inner,
            config,
            bytes_written: 0,
        }
    }

    #[must_use]
    pub const fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    pub const fn inner_ref(&self) -> &W {
        &self.inner
    }

    pub(crate) fn check_projected_bytes(&self, bytes: u64) -> Result<(), AnvilZipError> {
        let projected = self.bytes_written.saturating_add(bytes);
        self.config.check(projected)
    }

    /// Records `bytes` written directly to the underlying target (such as an OS block clone)
    /// after verifying all configured byte and compression-ratio quotas.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::QuotaExceeded`] if adding `bytes` exceeds any quota.
    pub fn record_direct_bytes(&mut self, bytes: u64) -> Result<(), AnvilZipError> {
        let projected = self.bytes_written.saturating_add(bytes);
        self.config.check(projected)?;
        self.bytes_written = projected;
        Ok(())
    }

    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for QuotaWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let projected = self.bytes_written.saturating_add(buf.len() as u64);
        self.config.check(projected).map_err(io::Error::other)?;
        let n = self.inner.write(buf)?;
        self.bytes_written = self.bytes_written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
