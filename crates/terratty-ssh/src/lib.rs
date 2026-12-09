pub mod auth;
pub mod client;
pub mod error;
pub mod known_hosts;
pub mod progress;

#[cfg(any(test, feature = "test-harness"))]
pub mod test_harness;

#[cfg(test)]
mod integration_tests;

pub use auth::{
    AuthCallbacks, AuthOutcome, KeyboardInteractiveCallback, KeyboardInteractiveChallenge,
    KeyboardInteractivePrompt, PassphraseCallback, PasswordCallback, SshAuthMethod, expand_tilde,
};
pub use client::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_FORWARDED_CHANNEL_CAPACITY, DEFAULT_KEEPALIVE_INTERVAL,
    DEFAULT_KEEPALIVE_MAX, DEFAULT_SHELL_EVENT_CAPACITY, ExecOutput, ForwardedTcpipConnection,
    SessionEvent, SessionState, SshClientHandler, SshConnectConfig, SshSession, SshShellChannel,
    SshShellEvent, SshShellWriter,
};
pub use error::{SshError, SshResult};
pub use known_hosts::{
    HostKeyChallenge, HostKeyDecision, HostKeyPromptRequest, HostKeyStatus, HostKeyVerifierFn,
    KnownHostsStore, ParsedKnownHostLine, default_known_hosts_path, format_host_pattern,
    host_key_verifier_from_channel, parse_known_hosts_str, public_key_fingerprint_sha256,
    reject_all_verifier,
};
pub use progress::{SshConnectStage, SshProgressEvent, SshProgressLevel, SshProgressSink};

/// Re-export key `russh` types commonly needed by downstream crates (`terratty-sftp`, `terratty-forward`).
pub use russh::{Channel, ChannelStream, client::Msg as ClientChannelMsg};

/// Smoke check confirming `russh` and `terratty-core` link cleanly.
pub fn crate_ready() -> bool {
    let _ = std::any::type_name::<russh::client::Config>();
    let _ = std::any::type_name::<terratty_core::HostProfile>();
    true
}
