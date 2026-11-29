use thiserror::Error;
use uuid::Uuid;

/// Errors produced by `terratty-forward` port forwarding and SOCKS5 handling.
#[derive(Debug, Error)]
pub enum ForwardError {
    #[error("invalid forward rule: {0}")]
    InvalidRule(String),

    #[error("forward rule {0} is already active")]
    AlreadyRunning(Uuid),

    #[error("forward rule {0} not found")]
    NotFound(Uuid),

    #[error("failed to bind local address {addr}: {source}")]
    BindFailed {
        addr: String,
        #[source]
        source: std::io::Error,
    },

    #[error("socks5 protocol error: {0}")]
    Socks5Protocol(String),

    #[error("socks5 client offered no acceptable authentication method")]
    Socks5UnsupportedAuth,

    #[error("socks5 command 0x{0:02x} is not supported")]
    Socks5UnsupportedCommand(u8),

    #[error("socks5 address type 0x{0:02x} is not supported")]
    Socks5UnsupportedAddressType(u8),

    #[error("tunnel transport error: {0}")]
    Transport(String),

    #[error("ssh error: {0}")]
    Ssh(#[from] terratty_ssh::SshError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("forward operation cancelled")]
    Cancelled,
}

/// Convenience result alias for `terratty-forward`.
pub type ForwardResult<T> = Result<T, ForwardError>;
