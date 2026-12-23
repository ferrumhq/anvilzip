#![forbid(unsafe_code)]

pub mod entropy;
pub mod magic;

pub use entropy::shannon_entropy;
pub use magic::{KnownFormat, detect_incompressible_magic};
