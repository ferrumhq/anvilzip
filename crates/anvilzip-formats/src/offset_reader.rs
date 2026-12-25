use std::io::{self, Read, Seek, SeekFrom};

use anvilzip_types::{AnvilZipError, Result};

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
