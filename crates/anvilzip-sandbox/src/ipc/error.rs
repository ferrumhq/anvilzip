use std::io;
use std::path::PathBuf;

use anvilzip_types::{AnvilZipError, PathValidationError, QuotaKind};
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
    FileAlreadyExists {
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
    SandboxUnavailable {
        reason: String,
    },
    Io {
        #[serde(default)]
        io_kind: IpcIoErrorKind,
    },
}

impl WorkerErrorKind {
    #[must_use]
    pub fn from_anvilzip_error(err: &AnvilZipError) -> Self {
        match err {
            AnvilZipError::InvalidPath(path_err) => Self::InvalidPath(path_err.clone()),
            AnvilZipError::SymlinkBlocked { path, target } => Self::SymlinkBlocked {
                path: path.clone(),
                target: target.clone(),
            },
            AnvilZipError::HardlinkBlocked { path, target } => Self::HardlinkBlocked {
                path: path.clone(),
                target: target.clone(),
            },
            AnvilZipError::QuotaExceeded {
                kind,
                limit,
                observed,
            } => Self::QuotaExceeded {
                kind: *kind,
                limit: *limit,
                observed: *observed,
            },
            AnvilZipError::RootEscape { root, path } => Self::RootEscape {
                root: root.clone(),
                path: path.clone(),
            },
            AnvilZipError::FileAlreadyExists { path } => {
                Self::FileAlreadyExists { path: path.clone() }
            }
            AnvilZipError::MotwPropagationFailed { path, source } => Self::MotwPropagationFailed {
                path: path.clone(),
                io_kind: IpcIoErrorKind::from(source.kind()),
                message: source.to_string(),
            },
            AnvilZipError::UnsupportedFormat(_) => Self::UnsupportedFormat,
            AnvilZipError::CorruptArchive { .. } => Self::CorruptArchive,
            AnvilZipError::PasswordRequired => Self::PasswordRequired,
            AnvilZipError::InvalidPassword => Self::InvalidPassword,
            AnvilZipError::SandboxUnavailable { reason } => Self::SandboxUnavailable {
                reason: reason.clone(),
            },
            AnvilZipError::Io(source) => Self::Io {
                io_kind: IpcIoErrorKind::from(source.kind()),
            },
        }
    }
}

impl WorkerErrorKind {
    #[must_use]
    pub fn into_anvilzip_error(self, message: String) -> AnvilZipError {
        match self {
            Self::InvalidPath(path_err) => AnvilZipError::InvalidPath(path_err),
            Self::SymlinkBlocked { path, target } => AnvilZipError::SymlinkBlocked { path, target },
            Self::HardlinkBlocked { path, target } => {
                AnvilZipError::HardlinkBlocked { path, target }
            }
            Self::QuotaExceeded {
                kind,
                limit,
                observed,
            } => AnvilZipError::QuotaExceeded {
                kind,
                limit,
                observed,
            },
            Self::RootEscape { root, path } => AnvilZipError::RootEscape { root, path },
            Self::FileAlreadyExists { path } => AnvilZipError::FileAlreadyExists { path },
            Self::MotwPropagationFailed {
                path,
                io_kind,
                message: source_msg,
            } => AnvilZipError::MotwPropagationFailed {
                path,
                source: io::Error::new(io::ErrorKind::from(io_kind), source_msg),
            },
            Self::UnsupportedFormat => AnvilZipError::UnsupportedFormat(message),
            Self::CorruptArchive => AnvilZipError::CorruptArchive { context: message },
            Self::PasswordRequired => AnvilZipError::PasswordRequired,
            Self::InvalidPassword => AnvilZipError::InvalidPassword,
            Self::SandboxUnavailable { reason } => AnvilZipError::SandboxUnavailable { reason },
            Self::Io { io_kind } => {
                AnvilZipError::Io(io::Error::new(io::ErrorKind::from(io_kind), message))
            }
        }
    }
}
