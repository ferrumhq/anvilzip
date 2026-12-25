use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anvilzip_types::{AnvilZipError, Result};

/// Minimum extent size eligible for Copy-on-Write block cloning (1 MiB).
pub const REFLINK_MIN_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtentCloneOutcome {
    Cloned,
    UnsupportedForFilesystem,
    NotApplicable,
}

pub type ExtentCloner =
    Arc<dyn Fn(&File, u64, &File, u64, u64) -> ExtentCloneOutcome + Send + Sync>;

/// Wrapper around a seekable stream that exposes `[base_offset..total_len]`
/// as a logical stream starting at offset `0`.
#[derive(Debug)]
pub struct OffsetReader<R> {
    inner: R,
    base_offset: u64,
    logical_len: u64,
}

impl<R: Read + Seek> OffsetReader<R> {
    /// Creates an `OffsetReader` anchored at `base_offset` and seeks to logical offset `0`.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::Io`] with [`io::ErrorKind::InvalidInput`] if `base_offset`
    /// exceeds the underlying stream length, or propagates underlying seek errors.
    pub fn new(mut inner: R, base_offset: u64) -> Result<Self> {
        let total_len = inner.seek(SeekFrom::End(0))?;
        if base_offset > total_len {
            return Err(AnvilZipError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "offset reader base_offset ({base_offset}) exceeds stream length ({total_len})"
                ),
            )));
        }
        let logical_len = total_len - base_offset;
        inner.seek(SeekFrom::Start(base_offset))?;
        Ok(Self {
            inner,
            base_offset,
            logical_len,
        })
    }
}

impl<R> OffsetReader<R> {
    #[must_use]
    pub const fn base_offset(&self) -> u64 {
        self.base_offset
    }

    #[must_use]
    pub const fn logical_len(&self) -> u64 {
        self.logical_len
    }

    #[must_use]
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Read for OffsetReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl<R: Seek> Seek for OffsetReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let target = match pos {
            SeekFrom::Start(offset) => self.base_offset.checked_add(offset).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "offset reader seek overflow")
            })?,
            SeekFrom::End(delta) => {
                let logical_target = i128::from(self.logical_len) + i128::from(delta);
                if logical_target < 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "cannot seek before offset reader start",
                    ));
                }
                let logical_u64 = u64::try_from(logical_target).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "offset reader seek overflow")
                })?;
                self.base_offset.checked_add(logical_u64).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "offset reader seek overflow")
                })?
            }
            SeekFrom::Current(delta) => {
                let raw_pos = self.inner.stream_position()?;
                let raw_target = i128::from(raw_pos) + i128::from(delta);
                if raw_target < i128::from(self.base_offset) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "cannot seek before offset reader start",
                    ));
                }
                u64::try_from(raw_target).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "offset reader seek overflow")
                })?
            }
        };

        let actual = self.inner.seek(SeekFrom::Start(target))?;
        actual.checked_sub(self.base_offset).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "underlying seek moved before offset reader base",
            )
        })
    }
}

/// Thread-safe (`Send + Sync`) positioned file view over `[base_offset..total_len]`.
///
/// Uses lock-free positional OS reads (`seek_read` on Windows, `read_at` on Unix) so
/// multiple worker threads can read independent archive slices concurrently from a
/// single open file handle.
#[derive(Clone)]
pub struct SharedOffsetFile {
    file: Arc<File>,
    base_offset: u64,
    logical_len: u64,
    extent_cloner: Option<ExtentCloner>,
    reflink_disabled: Arc<AtomicBool>,
}

impl fmt::Debug for SharedOffsetFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedOffsetFile")
            .field("file", &self.file)
            .field("base_offset", &self.base_offset)
            .field("logical_len", &self.logical_len)
            .field("has_extent_cloner", &self.extent_cloner.is_some())
            .field(
                "reflink_disabled",
                &self.reflink_disabled.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl SharedOffsetFile {
    /// Creates a [`SharedOffsetFile`] anchored at `base_offset`.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::Io`] with [`io::ErrorKind::InvalidInput`] if `base_offset`
    /// exceeds the file length, or propagates underlying OS seek errors.
    pub fn new(mut file: File, base_offset: u64) -> Result<Self> {
        let total_len = file.seek(SeekFrom::End(0))?;
        if base_offset > total_len {
            return Err(AnvilZipError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "shared offset file base_offset ({base_offset}) exceeds file length ({total_len})"
                ),
            )));
        }
        let logical_len = total_len - base_offset;
        Ok(Self {
            file: Arc::new(file),
            base_offset,
            logical_len,
            extent_cloner: None,
            reflink_disabled: Arc::new(AtomicBool::new(false)),
        })
    }

    #[must_use]
    pub fn with_extent_cloner(mut self, cloner: ExtentCloner) -> Self {
        self.extent_cloner = Some(cloner);
        self
    }

    #[must_use]
    pub fn is_reflink_disabled(&self) -> bool {
        self.reflink_disabled.load(Ordering::Relaxed)
    }

    /// Attempts to clone `[logical_offset .. logical_offset + len)` into `dst` at `dst_offset`
    /// via the configured OS Copy-on-Write callback. Latches `reflink_disabled` after the first
    /// [`ExtentCloneOutcome::UnsupportedForFilesystem`] so subsequent calls issue zero syscalls.
    #[must_use]
    pub fn try_clone_extent(
        &self,
        logical_offset: u64,
        dst: &File,
        dst_offset: u64,
        len: u64,
    ) -> ExtentCloneOutcome {
        if len < REFLINK_MIN_BYTES {
            return ExtentCloneOutcome::NotApplicable;
        }
        if self.reflink_disabled.load(Ordering::Relaxed) {
            return ExtentCloneOutcome::UnsupportedForFilesystem;
        }
        let Some(cloner) = &self.extent_cloner else {
            return ExtentCloneOutcome::UnsupportedForFilesystem;
        };
        let Some(end) = logical_offset.checked_add(len) else {
            return ExtentCloneOutcome::NotApplicable;
        };
        if end > self.logical_len {
            return ExtentCloneOutcome::NotApplicable;
        }
        let Some(raw_offset) = self.base_offset.checked_add(logical_offset) else {
            return ExtentCloneOutcome::NotApplicable;
        };
        let outcome = cloner(&self.file, raw_offset, dst, dst_offset, len);
        if outcome == ExtentCloneOutcome::UnsupportedForFilesystem {
            self.reflink_disabled.store(true, Ordering::Relaxed);
        }
        outcome
    }

    #[must_use]
    pub const fn base_offset(&self) -> u64 {
        self.base_offset
    }

    #[must_use]
    pub const fn logical_len(&self) -> u64 {
        self.logical_len
    }

    /// Reads bytes starting at `logical_offset` without mutating any shared cursor.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the offset overflows or the OS read fails.
    pub fn read_at(&self, logical_offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if logical_offset >= self.logical_len || buf.is_empty() {
            return Ok(0);
        }
        let remaining = self.logical_len - logical_offset;
        let to_read = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let raw_offset = self
            .base_offset
            .checked_add(logical_offset)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "shared offset file overflow")
            })?;
        read_file_at(&self.file, raw_offset, &mut buf[..to_read])
    }

    /// Reads exactly `buf.len()` bytes starting at `logical_offset`, retrying on `Interrupted`.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::UnexpectedEof`] if EOF is reached before filling `buf`,
    /// or propagates underlying OS I/O errors.
    pub fn read_exact_at(&self, mut logical_offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = match self.read_at(logical_offset, buf) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF in shared offset file",
                    ));
                }
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            };
            logical_offset = logical_offset.saturating_add(n as u64);
            buf = &mut buf[n..];
        }
        Ok(())
    }

    #[must_use]
    pub fn cursor(&self) -> PositionedFileCursor {
        PositionedFileCursor {
            source: self.clone(),
            pos: 0,
        }
    }

    /// Returns a bounded read-only slice `[logical_offset .. logical_offset + len]`.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::CorruptArchive`] if the requested range exceeds `logical_len`.
    pub fn slice(&self, logical_offset: u64, len: u64) -> Result<PositionedFileSlice> {
        let end = logical_offset
            .checked_add(len)
            .ok_or_else(|| AnvilZipError::CorruptArchive {
                context: "archive entry slice offset overflow".to_owned(),
            })?;
        if end > self.logical_len {
            return Err(AnvilZipError::CorruptArchive {
                context: format!(
                    "archive entry slice [{logical_offset}..{end}) exceeds logical length {}",
                    self.logical_len
                ),
            });
        }
        Ok(PositionedFileSlice {
            source: self.clone(),
            pos: logical_offset,
            end,
        })
    }
}

/// Independent `Read + Seek` cursor backed by a [`SharedOffsetFile`].
#[derive(Debug, Clone)]
pub struct PositionedFileCursor {
    source: SharedOffsetFile,
    pos: u64,
}

impl Read for PositionedFileCursor {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.source.read_at(self.pos, buf)?;
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }
}

impl Seek for PositionedFileCursor {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let target = match pos {
            SeekFrom::Start(offset) => offset,
            SeekFrom::End(delta) => {
                let signed = i128::from(self.source.logical_len) + i128::from(delta);
                if signed < 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "cannot seek before positioned cursor start",
                    ));
                }
                u64::try_from(signed).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "positioned cursor seek overflow",
                    )
                })?
            }
            SeekFrom::Current(delta) => {
                let signed = i128::from(self.pos) + i128::from(delta);
                if signed < 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "cannot seek before positioned cursor start",
                    ));
                }
                u64::try_from(signed).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "positioned cursor seek overflow",
                    )
                })?
            }
        };
        self.pos = target;
        Ok(target)
    }
}

/// Bounded read-only slice over a [`SharedOffsetFile`] that never reads past `end`.
#[derive(Debug, Clone)]
pub struct PositionedFileSlice {
    source: SharedOffsetFile,
    pos: u64,
    end: u64,
}

impl PositionedFileSlice {
    #[must_use]
    pub const fn remaining(&self) -> u64 {
        self.end.saturating_sub(self.pos)
    }
}

impl Read for PositionedFileSlice {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.end || buf.is_empty() {
            return Ok(0);
        }
        let remaining = self.end - self.pos;
        let to_read = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let n = self.source.read_at(self.pos, &mut buf[..to_read])?;
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }
}

#[cfg(windows)]
fn read_file_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_read(buf, offset)
}

#[cfg(unix)]
fn read_file_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.read_at(buf, offset)
}
