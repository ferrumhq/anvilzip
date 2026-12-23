#![forbid(unsafe_code)]

pub mod classifier;
pub mod entropy;
pub mod magic;

pub use classifier::{
    Classification, ClassificationReason, ClassifierConfig, CompressionRoute,
    DEFAULT_ENTROPY_THRESHOLD, DEFAULT_SAMPLE_SIZE, EntropyClassifier, classify_bytes,
    classify_file, classify_reader,
};
pub use entropy::shannon_entropy;
pub use magic::{KnownFormat, detect_incompressible_magic};
