use std::cell::Cell;
use std::io::{self, Read, Write};
use std::rc::Rc;

use anvilzip_types::Result;

use crate::tar_zst::toc::FrameIndexEntry;

pub(super) const INCOMPRESSIBLE_ZSTD_LEVEL: i32 = -5;
const MAX_PENDING_FRAMES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PayloadTag {
    HeaderOrPadding,
    Payload { incompressible: bool },
}

pub(super) struct TaggingReader<R> {
    pub(super) inner: R,
    pub(super) tag: Rc<Cell<PayloadTag>>,
    pub(super) incompressible: bool,
}

impl<R: Read> Read for TaggingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.tag.set(PayloadTag::Payload {
                incompressible: self.incompressible,
            });
        } else {
            self.tag.set(PayloadTag::HeaderOrPadding);
        }
        Ok(n)
    }
}

impl<R> Drop for TaggingReader<R> {
    fn drop(&mut self) {
        self.tag.set(PayloadTag::HeaderOrPadding);
    }
}

struct PendingFrame {
    data: Vec<u8>,
    level: i32,
}

pub(super) struct FramedZstdWriter<W: Write> {
    inner: W,
    frame_size: usize,
    compression_level: i32,
    threads: usize,
    adaptive_entropy: bool,
    payload_tag: Rc<Cell<PayloadTag>>,
    buffer: Vec<u8>,
    frame_payload_bytes: usize,
    frame_incompressible_bytes: usize,
    pending: Vec<PendingFrame>,
    frames: Vec<FrameIndexEntry>,
    compressed_offset: u64,
    decompressed_offset: u64,
    total_written: u64,
}

impl<W: Write> FramedZstdWriter<W> {
    pub(super) fn new(
        inner: W,
        frame_size: usize,
        compression_level: i32,
        threads: usize,
        adaptive_entropy: bool,
        payload_tag: Rc<Cell<PayloadTag>>,
    ) -> Self {
        Self {
            inner,
            frame_size,
            compression_level,
            threads: threads.max(1),
            adaptive_entropy,
            payload_tag,
            buffer: Vec::with_capacity(frame_size),
            frame_payload_bytes: 0,
            frame_incompressible_bytes: 0,
            pending: Vec::new(),
            frames: Vec::new(),
            compressed_offset: 0,
            decompressed_offset: 0,
            total_written: 0,
        }
    }

    pub(super) const fn total_uncompressed_bytes(&self) -> u64 {
        self.total_written
    }

    const fn select_frame_level(&self) -> i32 {
        if self.adaptive_entropy
            && self.frame_payload_bytes > 0
            && self.frame_incompressible_bytes.saturating_mul(2) >= self.frame_payload_bytes
        {
            INCOMPRESSIBLE_ZSTD_LEVEL
        } else {
            self.compression_level
        }
    }

    fn queue_current_frame(&mut self) -> io::Result<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        let level = self.select_frame_level();
        let data = std::mem::replace(&mut self.buffer, Vec::with_capacity(self.frame_size));
        self.frame_payload_bytes = 0;
        self.frame_incompressible_bytes = 0;

        if self.threads <= 1 {
            let compressed = zstd::bulk::compress(&data, level)?;
            return self.write_compressed_frame(data.len(), &compressed);
        }

        self.pending.push(PendingFrame { data, level });
        if self.pending.len() >= self.threads.min(MAX_PENDING_FRAMES) {
            self.flush_pending()?;
        }
        Ok(())
    }

    fn flush_pending(&mut self) -> io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let batch = std::mem::take(&mut self.pending);
        if batch.len() == 1 {
            let frame = &batch[0];
            let compressed = zstd::bulk::compress(&frame.data, frame.level)?;
            return self.write_compressed_frame(frame.data.len(), &compressed);
        }

        let results: Vec<io::Result<(usize, Vec<u8>)>> = std::thread::scope(|scope| {
            let handles: Vec<_> = batch
                .into_iter()
                .map(|frame| {
                    scope.spawn(move || {
                        let len = frame.data.len();
                        let compressed = zstd::bulk::compress(&frame.data, frame.level)?;
                        Ok((len, compressed))
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err(io::Error::other("zstd worker thread panicked")))
                })
                .collect()
        });

        for item in results {
            let (decompressed_len, compressed) = item?;
            self.write_compressed_frame(decompressed_len, &compressed)?;
        }
        Ok(())
    }

    fn write_compressed_frame(
        &mut self,
        decompressed_len: usize,
        compressed: &[u8],
    ) -> io::Result<()> {
        let compressed_size = u32::try_from(compressed.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "compressed zstd frame exceeds u32::MAX",
            )
        })?;
        let decompressed_size = u32::try_from(decompressed_len).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed zstd frame exceeds u32::MAX",
            )
        })?;

        self.inner.write_all(compressed)?;
        self.frames.push(FrameIndexEntry {
            compressed_offset: self.compressed_offset,
            compressed_size,
            decompressed_offset: self.decompressed_offset,
            decompressed_size,
        });
        self.compressed_offset = self
            .compressed_offset
            .saturating_add(u64::from(compressed_size));
        self.decompressed_offset = self
            .decompressed_offset
            .saturating_add(u64::from(decompressed_size));
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<(W, Vec<FrameIndexEntry>)> {
        self.queue_current_frame()?;
        self.flush_pending()?;
        Ok((self.inner, self.frames))
    }
}

impl<W: Write> Write for FramedZstdWriter<W> {
    fn write(&mut self, mut buf: &[u8]) -> io::Result<usize> {
        let total = buf.len();
        let tag = self.payload_tag.get();
        while !buf.is_empty() {
            let space = self.frame_size - self.buffer.len();
            let take = buf.len().min(space);
            self.buffer.extend_from_slice(&buf[..take]);
            self.total_written = self.total_written.saturating_add(take as u64);
            if let PayloadTag::Payload { incompressible } = tag {
                self.frame_payload_bytes += take;
                if incompressible {
                    self.frame_incompressible_bytes += take;
                }
            }
            buf = &buf[take..];
            if self.buffer.len() == self.frame_size {
                self.queue_current_frame()?;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
