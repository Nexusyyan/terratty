use thiserror::Error;

/// Unified error type for `terratty-core`.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("keyring error: {0}")]
    Keyring(String),

    #[error("ssh config parse error: {0}")]
    SshConfig(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("runtime error: {0}")]
    Runtime(String),

    #[error("vault migration error: {0}")]
    Migration(String),

    #[error("internal lock poisoned")]
    LockPoisoned,
}

/// Convenience result alias for `terratty-core`.
pub type CoreResult<T> = Result<T, CoreError>;
