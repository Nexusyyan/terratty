use thiserror::Error;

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

    #[error("invalid path: {0}")]
    InvalidPath(String),
}
