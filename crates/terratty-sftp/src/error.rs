use thiserror::Error;

use crate::model::{BatchId, FileVersionFingerprint, TaskId};

/// Convenience result alias for `terratty-sftp`.
pub type SftpResult<T> = Result<T, SftpError>;

/// Errors returned by SFTP client operations, local pane helpers, and transfer queue jobs.
#[derive(Debug, Error)]
pub enum SftpError {
    #[error("ssh error: {0}")]
    Ssh(#[from] terratty_ssh::SshError),

    #[error("sftp protocol error: {0}")]
    Protocol(#[from] russh_sftp::client::error::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("file '{path}' ({size} bytes) exceeds maximum allowed text size ({max_bytes} bytes)")]
    FileTooLarge {
        path: String,
        size: u64,
        max_bytes: usize,
    },

    #[error("file '{path}' appears to be binary (contains NUL byte)")]
    BinaryFile { path: String },

    #[error("file '{path}' is not valid UTF-8")]
    InvalidUtf8 { path: String },

    #[error("transfer cancelled")]
    Cancelled,

    #[error("transfer job {0} not found")]
    JobNotFound(uuid::Uuid),

    #[error("transfer batch {0} not found")]
    BatchNotFound(BatchId),

    #[error("transfer task {0} not found")]
    TaskNotFound(TaskId),

    #[error("invalid path: {0}")]
    InvalidPath(String),

    #[error("target file '{path}' already exists")]
    AlreadyExists { path: String },

    #[error("target '{path}' changed after conflict preview; re-confirmation required")]
    TargetChangedAfterPreview {
        path: String,
        expected: Option<FileVersionFingerprint>,
        actual: Option<FileVersionFingerprint>,
    },

    #[error("cannot safely replace '{path}' ({reason}); save as '{suggested_save_as}' instead")]
    SafeReplaceUnsupported {
        path: String,
        suggested_save_as: String,
        reason: String,
    },

    #[error("source file '{path}' changed since original attempt; explicit confirmation required")]
    SourceChangedConfirmationRequired {
        task_id: TaskId,
        path: String,
        original: FileVersionFingerprint,
        current: FileVersionFingerprint,
    },

    #[error("batch host mismatch: expected '{expected}', connected to '{actual}'")]
    HostMismatch { expected: String, actual: String },
}
