use std::io;
use std::path::PathBuf;

use fastzip_types::{FastZipError, PathValidationError, QuotaKind};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcIoErrorKind {
    NotFound,
    PermissionDenied,
    AlreadyExists,
    InvalidInput,
    InvalidData,
    TimedOut,
    Interrupted,
    UnexpectedEof,
    #[default]
    Other,
}

impl From<io::ErrorKind> for IpcIoErrorKind {
    fn from(kind: io::ErrorKind) -> Self {
        match kind {
            io::ErrorKind::NotFound => Self::NotFound,
            io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            io::ErrorKind::AlreadyExists => Self::AlreadyExists,
            io::ErrorKind::InvalidInput => Self::InvalidInput,
            io::ErrorKind::InvalidData => Self::InvalidData,
            io::ErrorKind::TimedOut => Self::TimedOut,
            io::ErrorKind::Interrupted => Self::Interrupted,
            io::ErrorKind::UnexpectedEof => Self::UnexpectedEof,
            _ => Self::Other,
        }
    }
}

impl From<IpcIoErrorKind> for io::ErrorKind {
    fn from(kind: IpcIoErrorKind) -> Self {
        match kind {
            IpcIoErrorKind::NotFound => Self::NotFound,
            IpcIoErrorKind::PermissionDenied => Self::PermissionDenied,
            IpcIoErrorKind::AlreadyExists => Self::AlreadyExists,
            IpcIoErrorKind::InvalidInput => Self::InvalidInput,
            IpcIoErrorKind::InvalidData => Self::InvalidData,
            IpcIoErrorKind::TimedOut => Self::TimedOut,
            IpcIoErrorKind::Interrupted => Self::Interrupted,
            IpcIoErrorKind::UnexpectedEof => Self::UnexpectedEof,
            IpcIoErrorKind::Other => Self::Other,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkerErrorKind {
    InvalidPath(PathValidationError),
    SymlinkBlocked {
        path: String,
        target: String,
    },
    HardlinkBlocked {
        path: String,
        target: String,
    },
    QuotaExceeded {
        kind: QuotaKind,
        limit: u64,
        observed: u64,
    },
    RootEscape {
        root: PathBuf,
        path: PathBuf,
    },
    MotwPropagationFailed {
        path: PathBuf,
        #[serde(default)]
        io_kind: IpcIoErrorKind,
        message: String,
    },
    UnsupportedFormat,
    CorruptArchive,
    PasswordRequired,
    InvalidPassword,
    Io {
        #[serde(default)]
        io_kind: IpcIoErrorKind,
    },
}

impl WorkerErrorKind {
    #[must_use]
    pub fn from_fastzip_error(err: &FastZipError) -> Self {
        match err {
            FastZipError::InvalidPath(path_err) => Self::InvalidPath(path_err.clone()),
            FastZipError::SymlinkBlocked { path, target } => Self::SymlinkBlocked {
                path: path.clone(),
                target: target.clone(),
            },
            FastZipError::HardlinkBlocked { path, target } => Self::HardlinkBlocked {
                path: path.clone(),
                target: target.clone(),
            },
            FastZipError::QuotaExceeded {
                kind,
                limit,
                observed,
            } => Self::QuotaExceeded {
                kind: *kind,
                limit: *limit,
                observed: *observed,
            },
            FastZipError::RootEscape { root, path } => Self::RootEscape {
                root: root.clone(),
                path: path.clone(),
            },
            FastZipError::MotwPropagationFailed { path, source } => Self::MotwPropagationFailed {
                path: path.clone(),
                io_kind: IpcIoErrorKind::from(source.kind()),
                message: source.to_string(),
            },
            FastZipError::UnsupportedFormat(_) => Self::UnsupportedFormat,
            FastZipError::CorruptArchive { .. } => Self::CorruptArchive,
            FastZipError::PasswordRequired => Self::PasswordRequired,
            FastZipError::InvalidPassword => Self::InvalidPassword,
            FastZipError::Io(source) => Self::Io {
                io_kind: IpcIoErrorKind::from(source.kind()),
            },
        }
    }
}

impl WorkerErrorKind {
    #[must_use]
    pub fn into_fastzip_error(self, message: String) -> FastZipError {
        match self {
            Self::InvalidPath(path_err) => FastZipError::InvalidPath(path_err),
            Self::SymlinkBlocked { path, target } => FastZipError::SymlinkBlocked { path, target },
            Self::HardlinkBlocked { path, target } => {
                FastZipError::HardlinkBlocked { path, target }
            }
            Self::QuotaExceeded {
                kind,
                limit,
                observed,
            } => FastZipError::QuotaExceeded {
                kind,
                limit,
                observed,
            },
            Self::RootEscape { root, path } => FastZipError::RootEscape { root, path },
            Self::MotwPropagationFailed {
                path,
                io_kind,
                message: source_msg,
            } => FastZipError::MotwPropagationFailed {
                path,
                source: io::Error::new(io::ErrorKind::from(io_kind), source_msg),
            },
            Self::UnsupportedFormat => FastZipError::UnsupportedFormat(message),
            Self::CorruptArchive => FastZipError::CorruptArchive { context: message },
            Self::PasswordRequired => FastZipError::PasswordRequired,
            Self::InvalidPassword => FastZipError::InvalidPassword,
            Self::Io { io_kind } => {
                FastZipError::Io(io::Error::new(io::ErrorKind::from(io_kind), message))
            }
        }
    }
}
