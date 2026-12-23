use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use anvilzip_types::Result;

use crate::entropy::shannon_entropy;
use crate::magic::{KnownFormat, detect_incompressible_magic};

pub const DEFAULT_SAMPLE_SIZE: usize = 16 * 1024;
pub const DEFAULT_ENTROPY_THRESHOLD: f64 = 7.85;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompressionRoute {
    Store,
    Compress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClassificationReason {
    Empty,
    MagicSignature(KnownFormat),
    HighEntropy,
    Compressible,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Classification {
    pub route: CompressionRoute,
    pub reason: ClassificationReason,
    pub entropy_bits: Option<f64>,
    pub sample_bytes: usize,
}

impl Classification {
    #[must_use]
    pub const fn should_store(self) -> bool {
        matches!(self.route, CompressionRoute::Store)
    }

    #[must_use]
    pub const fn should_compress(self) -> bool {
        matches!(self.route, CompressionRoute::Compress)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ClassifierConfig {
    pub sample_size: usize,
    pub entropy_threshold: f64,
    pub use_magic_signatures: bool,
}

impl Default for ClassifierConfig {
    fn default() -> Self {
        Self {
            sample_size: DEFAULT_SAMPLE_SIZE,
            entropy_threshold: DEFAULT_ENTROPY_THRESHOLD,
            use_magic_signatures: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct EntropyClassifier {
    config: ClassifierConfig,
}

impl EntropyClassifier {
    #[must_use]
    pub const fn new(config: ClassifierConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub const fn config(&self) -> ClassifierConfig {
        self.config
    }

    /// Classifies `data` by inspecting at most `config.sample_size` leading bytes.
    ///
    /// When `use_magic_signatures` is enabled and a known already-compressed format
    /// matches, classification short-circuits to [`CompressionRoute::Store`] without
    /// scanning the full sample histogram (`entropy_bits` is `None`).
    #[must_use]
    pub fn classify_bytes(&self, data: &[u8]) -> Classification {
        let len = data.len().min(self.config.sample_size);
        let sample = &data[..len];

        if sample.is_empty() {
            return Classification {
                route: CompressionRoute::Store,
                reason: ClassificationReason::Empty,
                entropy_bits: Some(0.0),
                sample_bytes: 0,
            };
        }

        if self.config.use_magic_signatures
            && let Some(format) = detect_incompressible_magic(sample)
        {
            return Classification {
                route: CompressionRoute::Store,
                reason: ClassificationReason::MagicSignature(format),
                entropy_bits: None,
                sample_bytes: sample.len(),
            };
        }

        let entropy = shannon_entropy(sample);
        let (route, reason) = if entropy > self.config.entropy_threshold {
            (CompressionRoute::Store, ClassificationReason::HighEntropy)
        } else {
            (
                CompressionRoute::Compress,
                ClassificationReason::Compressible,
            )
        };

        Classification {
            route,
            reason,
            entropy_bits: Some(entropy),
            sample_bytes: sample.len(),
        }
    }

    /// Reads at most `config.sample_size` bytes from `reader` and classifies the stream.
    ///
    /// # Errors
    ///
    /// Returns [`anvilzip_types::AnvilZipError::Io`] if reading from `reader` fails.
    pub fn classify_reader<R: Read>(&self, reader: &mut R) -> Result<Classification> {
        let target = self.config.sample_size;
        if target == 0 {
            return Ok(self.classify_bytes(&[]));
        }

        if target <= DEFAULT_SAMPLE_SIZE {
            let mut buf = [0u8; DEFAULT_SAMPLE_SIZE];
            let n = read_up_to(reader, &mut buf[..target])?;
            Ok(self.classify_bytes(&buf[..n]))
        } else {
            let mut buf = vec![0u8; target];
            let n = read_up_to(reader, &mut buf)?;
            Ok(self.classify_bytes(&buf[..n]))
        }
    }

    /// Opens `path` and classifies its leading sample window.
    ///
    /// # Errors
    ///
    /// Returns [`anvilzip_types::AnvilZipError::Io`] if the file cannot be opened or read.
    pub fn classify_file(&self, path: &Path) -> Result<Classification> {
        let mut file = File::open(path)?;
        self.classify_reader(&mut file)
    }
}

#[must_use]
pub fn classify_bytes(data: &[u8]) -> Classification {
    EntropyClassifier::default().classify_bytes(data)
}

/// Reads up to [`DEFAULT_SAMPLE_SIZE`] bytes from `reader` and classifies using default settings.
///
/// # Errors
///
/// Returns [`anvilzip_types::AnvilZipError::Io`] if reading from `reader` fails.
pub fn classify_reader<R: Read>(reader: &mut R) -> Result<Classification> {
    EntropyClassifier::default().classify_reader(reader)
}

/// Opens `path` and classifies its leading [`DEFAULT_SAMPLE_SIZE`] bytes using default settings.
///
/// # Errors
///
/// Returns [`anvilzip_types::AnvilZipError::Io`] if the file cannot be opened or read.
pub fn classify_file(path: &Path) -> Result<Classification> {
    EntropyClassifier::default().classify_file(path)
}

fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let n = match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        total += n;
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{self, Read};

    use tempfile::TempDir;

    use super::{
        ClassificationReason, ClassifierConfig, CompressionRoute, DEFAULT_SAMPLE_SIZE,
        EntropyClassifier, classify_bytes, classify_file, classify_reader,
    };
    use crate::magic::KnownFormat;

    fn pseudo_random_bytes(len: usize) -> Vec<u8> {
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push((state >> 56) as u8);
        }
        out
    }

    struct ChunkedReader<'a> {
        data: &'a [u8],
        pos: usize,
        chunk_size: usize,
        interrupt_once: bool,
    }

    impl Read for ChunkedReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.interrupt_once {
                self.interrupt_once = false;
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "simulated eintr",
                ));
            }
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let remaining = self.data.len() - self.pos;
            let n = remaining.min(self.chunk_size).min(buf.len());
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn empty_input_routes_to_store() {
        let res = classify_bytes(&[]);
        assert!(res.should_store());
        assert!(!res.should_compress());
        assert_eq!(res.reason, ClassificationReason::Empty);
        assert_eq!(res.sample_bytes, 0);
    }

    #[test]
    fn magic_signature_short_circuits_before_entropy() {
        let mut fake_png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        fake_png.resize(DEFAULT_SAMPLE_SIZE, 0x00);

        let res = classify_bytes(&fake_png);
        assert_eq!(res.route, CompressionRoute::Store);
        assert_eq!(
            res.reason,
            ClassificationReason::MagicSignature(KnownFormat::Png)
        );
        assert_eq!(res.entropy_bits, None);
        assert_eq!(res.sample_bytes, DEFAULT_SAMPLE_SIZE);
    }

    #[test]
    fn high_entropy_random_payload_routes_to_store() {
        let data = pseudo_random_bytes(DEFAULT_SAMPLE_SIZE * 2);
        let res = classify_bytes(&data);
        assert!(res.should_store());
        assert_eq!(res.reason, ClassificationReason::HighEntropy);
        assert_eq!(res.sample_bytes, DEFAULT_SAMPLE_SIZE);
        let bits = res.entropy_bits.expect("entropy must be computed");
        assert!(bits > 7.85, "expected > 7.85 bits/byte, got {bits}");
    }

    #[test]
    fn text_and_structured_data_route_to_compress() {
        let json = br#"{"name":"anvilzip","entries":[1,2,3,4,5],"compress":true}"#.repeat(500);
        let res = classify_bytes(&json);
        assert!(res.should_compress());
        assert_eq!(res.reason, ClassificationReason::Compressible);
        assert_eq!(res.sample_bytes, DEFAULT_SAMPLE_SIZE);
        let bits = res.entropy_bits.expect("entropy must be computed");
        assert!(bits < 6.0, "expected compressible JSON entropy, got {bits}");
    }

    #[test]
    fn inspects_only_leading_sample_window() {
        let mut data = vec![b'a'; DEFAULT_SAMPLE_SIZE];
        data.extend_from_slice(&pseudo_random_bytes(DEFAULT_SAMPLE_SIZE * 2));

        let res = classify_bytes(&data);
        assert!(res.should_compress());
        assert_eq!(res.sample_bytes, DEFAULT_SAMPLE_SIZE);
    }

    #[test]
    fn reader_handles_chunked_and_interrupted_reads() {
        let payload = pseudo_random_bytes(DEFAULT_SAMPLE_SIZE + 4096);
        let mut reader = ChunkedReader {
            data: &payload,
            pos: 0,
            chunk_size: 137,
            interrupt_once: true,
        };

        let res = classify_reader(&mut reader).expect("chunked read must succeed");
        assert!(res.should_store());
        assert_eq!(res.reason, ClassificationReason::HighEntropy);
        assert_eq!(res.sample_bytes, DEFAULT_SAMPLE_SIZE);
        assert_eq!(reader.pos, DEFAULT_SAMPLE_SIZE);
    }

    #[test]
    fn custom_config_supports_disabling_magic_and_large_window() {
        let mut fake_zip = b"PK\x03\x04".to_vec();
        fake_zip.resize(DEFAULT_SAMPLE_SIZE * 2, 0x00);

        let classifier = EntropyClassifier::new(ClassifierConfig {
            sample_size: DEFAULT_SAMPLE_SIZE * 2,
            entropy_threshold: 7.5,
            use_magic_signatures: false,
        });
        assert_eq!(classifier.config().sample_size, DEFAULT_SAMPLE_SIZE * 2);

        let mut cursor = io::Cursor::new(&fake_zip);
        let res = classifier
            .classify_reader(&mut cursor)
            .expect("reader classification must succeed");
        assert!(res.should_compress());
        assert_eq!(res.sample_bytes, DEFAULT_SAMPLE_SIZE * 2);

        let zero_window = EntropyClassifier::new(ClassifierConfig {
            sample_size: 0,
            ..ClassifierConfig::default()
        });
        let empty = zero_window
            .classify_reader(&mut io::Cursor::new(&fake_zip))
            .expect("zero window must succeed");
        assert_eq!(empty.reason, ClassificationReason::Empty);
    }

    #[test]
    fn classifies_files_on_disk_and_reports_missing_file() {
        let dir = TempDir::new().expect("tempdir");
        let text_path = dir.path().join("notes.txt");
        let media_path = dir.path().join("photo.bin");
        let random_path = dir.path().join("encrypted.dat");

        fs::write(&text_path, "anvilzip adaptive compression\n".repeat(1024)).expect("write text");
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1];
        jpeg.extend_from_slice(&[0u8; 512]);
        fs::write(&media_path, jpeg).expect("write jpeg");
        fs::write(&random_path, pseudo_random_bytes(32 * 1024)).expect("write random");

        assert!(classify_file(&text_path).expect("text").should_compress());
        assert_eq!(
            classify_file(&media_path).expect("media").reason,
            ClassificationReason::MagicSignature(KnownFormat::Jpeg)
        );
        assert_eq!(
            classify_file(&random_path).expect("random").reason,
            ClassificationReason::HighEntropy
        );
        assert!(classify_file(&dir.path().join("missing.bin")).is_err());
    }
}
