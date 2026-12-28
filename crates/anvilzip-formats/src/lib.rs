#![forbid(unsafe_code)]

pub mod age_envelope;
pub mod cab;
pub mod common;
pub mod detect;
pub(crate) mod extract_pipeline;
pub mod iso;
pub mod offset_reader;
pub mod pack;
pub mod pe;
mod pe_rsrc;
#[cfg(feature = "rar")]
pub mod rar;
pub mod seven_z;
pub mod single_stream;
pub mod tar_bz2;
mod tar_common;
pub mod tar_gz;
pub mod tar_raw;
pub mod tar_xz;
pub mod tar_zst;
pub mod zip;

pub use common::{ExtractReport, InputEntry, PackReport, collect_directory};
pub use detect::{DetectedContainer, open_detected, probe_reader};
pub use offset_reader::{
    OffsetReader, PositionedFileCursor, PositionedFileSlice, SharedOffsetFile,
};
