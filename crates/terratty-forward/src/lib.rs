pub mod error;
pub mod manager;
pub mod socks5;
pub mod stats;
pub mod transport;

pub use error::{ForwardError, ForwardResult};
pub use manager::{ForwardHandle, ForwardManager, ForwardStatus, ForwardTimeouts};
pub use socks5::{
    ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, AUTH_NO_ACCEPTABLE, AUTH_NO_AUTH, CMD_CONNECT,
    REP_ADDRESS_TYPE_NOT_SUPPORTED, REP_COMMAND_NOT_SUPPORTED, REP_CONNECTION_REFUSED,
    REP_GENERAL_FAILURE, REP_HOST_UNREACHABLE, REP_SUCCEEDED, SOCKS_VERSION, negotiate_socks5,
    relay_bidirectional, send_socks5_reply,
};
pub use stats::{
    ActiveConnectionGuard, BackoffPolicy, BackoffTracker, CancellationToken, ForwardMetrics,
    ForwardMetricsSnapshot, ForwardState,
};
pub use transport::{
    AsyncStream, BoxFuture, BoxedStream, ForwardedConnection, LiveSshSessionLookup,
    SshConnectConfigFactory, SshSessionConnectedCallback, SshSessionFailedCallback,
    SshTransportProvider, SshTunnelTransport, StaticTransportProvider, TransportProvider,
    TunnelTransport, box_stream,
};

/// Smoke check confirming `terratty-forward` links cleanly against `terratty-core` and `terratty-ssh`.
pub fn crate_ready() -> bool {
    terratty_ssh::crate_ready()
}
