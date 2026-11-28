use thiserror::Error;

/// Errors produced by `tt-monitor` host telemetry collection and parsing.
#[derive(Debug, Error)]
pub enum MonitorError {
    #[error("remote probe command failed (exit {exit_status:?}): {stderr}")]
    CommandFailed {
        command: String,
        exit_status: Option<u32>,
        stderr: String,
    },

    #[error("failed to parse host telemetry output: {0}")]
    ParseError(String),

    #[error("remote probe command timed out")]
    Timeout,

    #[error("monitor transport error: {0}")]
    Transport(String),

    #[error("ssh error: {0}")]
    Ssh(#[from] tt_ssh::SshError),
}

/// Convenience result alias for `tt-monitor`.
pub type MonitorResult<T> = Result<T, MonitorError>;
