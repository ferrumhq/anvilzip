use std::io::{self, Seek, SeekFrom, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anvilzip_sandbox::CancelHandle;
use indicatif::{ProgressBar, ProgressStyle};

pub fn install_broker_cancel(cancel: &CancelHandle) {
    let handle = cancel.clone();
    if let Err(err) = ctrlc::set_handler(move || {
        handle.cancel();
    }) {
        eprintln!("warning: failed to install Ctrl+C handler: {err}");
    }
}

pub fn install_atomic_cancel(flag: &Arc<AtomicBool>) {
    let cancel_flag = Arc::clone(flag);
    if let Err(err) = ctrlc::set_handler(move || {
        cancel_flag.store(true, Ordering::SeqCst);
    }) {
        eprintln!("warning: failed to install Ctrl+C handler: {err}");
    }
}

pub fn make_pack_bar(total_bytes: u64, quiet: bool) -> Option<ProgressBar> {
    if quiet {
        return None;
    }
    let bar = if total_bytes > 0 {
        let pb = ProgressBar::new(total_bytes);
        if let Ok(style) = ProgressStyle::with_template(
            "{spinner:.cyan} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec})",
        ) {
            pb.set_style(style.progress_chars("=>-"));
        }
        pb
    } else {
        let pb = ProgressBar::new_spinner();
        if let Ok(style) = ProgressStyle::with_template(
            "{spinner:.cyan} [{elapsed_precise}] {bytes} ({bytes_per_sec})",
        ) {
            pb.set_style(style);
        }
        pb
    };
    bar.enable_steady_tick(Duration::from_millis(100));
    Some(bar)
}

pub fn make_extract_spinner(quiet: bool) -> Option<ProgressBar> {
    if quiet {
        return None;
    }
    let pb = ProgressBar::new_spinner();
    if let Ok(style) = ProgressStyle::with_template(
        "{spinner:.cyan} [{elapsed_precise}] {bytes} ({bytes_per_sec}) {msg}",
    ) {
        pb.set_style(style);
    }
    pb.enable_steady_tick(Duration::from_millis(100));
    Some(pb)
}

pub struct ProgressCancelWriter<W> {
    inner: W,
    cancel: Arc<AtomicBool>,
    bar: Option<ProgressBar>,
    max_len: u64,
    written: u64,
}

impl<W> ProgressCancelWriter<W> {
    pub const fn new(
        inner: W,
        cancel: Arc<AtomicBool>,
        bar: Option<ProgressBar>,
        max_len: u64,
    ) -> Self {
        Self {
            inner,
            cancel,
            bar,
            max_len,
            written: 0,
        }
    }

    pub fn finish_progress(&self) {
        if let Some(bar) = &self.bar {
            bar.finish_and_clear();
        }
    }
}

impl<W: Write> Write for ProgressCancelWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled",
            ));
        }
        let n = self.inner.write(buf)?;
        self.written = self.written.saturating_add(n as u64);
        if let Some(bar) = &self.bar {
            let pos = if self.max_len > 0 {
                self.written.min(self.max_len)
            } else {
                self.written
            };
            bar.set_position(pos);
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled",
            ));
        }
        self.inner.flush()
    }
}

impl<W: Seek> Seek for ProgressCancelWriter<W> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    #[allow(clippy::cast_precision_loss)]
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    format!("{val:.1} {}", UNITS[idx])
}
