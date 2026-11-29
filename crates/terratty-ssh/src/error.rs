use std::time::Duration;

use thiserror::Error;

/// Convenience result alias for `terratty-ssh`.
pub type SshResult<T> = Result<T, SshError>;

/// Errors produced during SSH connection setup, host verification, authentication,
/// channel multiplexing, or ProxyJump tunneling.
#[derive(Debug, Error)]
pub enum SshError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("ssh protocol error: {0}")]
    Protocol(#[from] russh::Error),

    #[error("ssh key error: {0}")]
    Key(#[from] russh::keys::Error),

    #[error("core error: {0}")]
    Core(#[from] terratty_core::CoreError),

    #[error("host key rejected for {host}:{port}: {reason}")]
    HostKeyRejected {
        host: String,
        port: u16,
        reason: String,
    },

    #[error("host key mismatch for {host}:{port}: expected {expected}, got {actual}")]
    HostKeyMismatch {
        host: String,
        port: u16,
        expected: String,
        actual: String,
    },

    #[error("authentication failed for user '{user}': {reason}")]
    AuthFailed { user: String, reason: String },

    #[error("ssh agent unavailable: {0}")]
    AgentUnavailable(String),

    #[error("ssh operation timed out after {0:?}")]
    Timeout(Duration),

    #[error("ssh channel closed: {0}")]
    ChannelClosed(String),

    #[error("ssh session disconnected: {0}")]
    Disconnected(String),

    #[error("invalid ssh configuration: {0}")]
    InvalidConfig(String),

    #[error("proxy jump hop {hop} ({target}) failed: {source}")]
    ProxyJumpFailed {
        hop: usize,
        target: String,
        #[source]
        source: Box<SshError>,
    },

    #[error("remote ssh request denied: {0}")]
    RequestDenied(String),
}
