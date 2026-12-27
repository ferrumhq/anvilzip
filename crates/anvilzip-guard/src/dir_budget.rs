use std::fs;
use std::io;
use std::path::Path;

use anvilzip_types::{AnvilZipError, Result};

use crate::fs_guard::ensure_contained_and_no_link;

pub(crate) struct DirState {
    pub(crate) is_dir: bool,
}

/// Creates `dir` unless it already exists, then verifies it is not a link and stays
/// inside `canonical_root`.
pub(crate) fn create_verified_dir(
    dir: &Path,
    canonical_root: &Path,
    restricted: &mut bool,
) -> Result<DirState> {
    match fs::create_dir(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(AnvilZipError::Io(err)),
    }
    let is_dir = ensure_contained_and_no_link(dir, canonical_root, restricted)?;
    Ok(DirState { is_dir })
}
