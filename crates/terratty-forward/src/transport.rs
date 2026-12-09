use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use terratty_ssh::{ForwardedTcpipConnection, SessionEvent, SshConnectConfig, SshSession};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Mutex as AsyncMutex, broadcast, mpsc};

use crate::error::{ForwardError, ForwardResult};

/// Dyn-compatible boxed future helper for async transport traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Marker trait for bidirectional async byte streams carried over a tunnel.
pub trait AsyncStream: AsyncRead + AsyncWrite + Send {}

impl<T: AsyncRead + AsyncWrite + Send> AsyncStream for T {}

/// Type-erased, `Unpin`-safe bidirectional async stream.
pub type BoxedStream = Pin<Box<dyn AsyncStream>>;

/// Wrap any `AsyncRead + AsyncWrite + Send + 'static` stream into a [`BoxedStream`].
pub fn box_stream<S>(stream: S) -> BoxedStream
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    Box::pin(stream)
}

/// Incoming remote-forwarded TCP connection accepted from the tunnel server.
pub struct ForwardedConnection {
    pub connected_address: String,
    pub connected_port: u16,
    pub origin_address: String,
    pub origin_port: u16,
    pub stream: BoxedStream,
}

/// Abstract SSH/tunnel transport supporting `-L`, `-R`, and `-D` forwarding.
///
/// Production code wires this to `terratty-ssh::SshSession` via `SshTunnelTransport`;
/// tests can supply an in-process loopback transport without requiring a full
/// SSH daemon.
pub trait TunnelTransport: Send + Sync {
    /// Open an outbound `direct-tcpip` channel to `target_host:target_port`.
    fn open_direct_tcpip<'a>(
        &'a self,
        target_host: &'a str,
        target_port: u16,
        origin_ip: &'a str,
        origin_port: u16,
    ) -> BoxFuture<'a, ForwardResult<BoxedStream>>;

    /// Request the remote side to listen on `bind_address:bind_port` (`-R`).
    ///
    /// Returns the actual port allocated by the remote side (useful when `bind_port == 0`).
    fn request_tcpip_forward<'a>(
        &'a self,
        bind_address: &'a str,
        bind_port: u16,
    ) -> BoxFuture<'a, ForwardResult<u16>>;

    /// Cancel a previously requested remote `tcpip-forward` listener.
    fn cancel_tcpip_forward<'a>(
        &'a self,
        bind_address: &'a str,
        bind_port: u16,
    ) -> BoxFuture<'a, ForwardResult<()>>;

    /// Accept the next incoming remote-forwarded TCP connection bound to
    /// `(bind_address, bind_port)`.
    fn accept_forwarded_tcpip<'a>(
        &'a self,
        bind_address: &'a str,
        bind_port: u16,
    ) -> BoxFuture<'a, ForwardResult<ForwardedConnection>>;

    /// Resolves when the underlying transport disconnects.
    ///
    /// Default implementation never resolves (useful for stateless/loopback transports).
    fn wait_closed(&self) -> BoxFuture<'_, ()> {
        Box::pin(std::future::pending())
    }
}

/// Provider capable of supplying (or re-acquiring) a [`TunnelTransport`] on
/// initial startup and subsequent reconnect attempts.
pub trait TransportProvider: Send + Sync {
    fn acquire(&self) -> BoxFuture<'_, ForwardResult<Arc<dyn TunnelTransport>>>;
}

/// Simple [`TransportProvider`] returning the same pre-built transport instance.
pub struct StaticTransportProvider {
    transport: Arc<dyn TunnelTransport>,
}

impl StaticTransportProvider {
    pub fn new(transport: Arc<dyn TunnelTransport>) -> Self {
        Self { transport }
    }
}

impl TransportProvider for StaticTransportProvider {
    fn acquire(&self) -> BoxFuture<'_, ForwardResult<Arc<dyn TunnelTransport>>> {
        let transport = Arc::clone(&self.transport);
        Box::pin(async move { Ok(transport) })
    }
}

/// Callback returning an already-live multiplexed [`SshSession`] if one is currently healthy.
pub type LiveSshSessionLookup = Arc<dyn Fn() -> Option<SshSession> + Send + Sync>;
/// Factory producing a fresh [`SshConnectConfig`] for establishing or re-establishing an SSH session.
pub type SshConnectConfigFactory = Arc<dyn Fn() -> ForwardResult<SshConnectConfig> + Send + Sync>;
/// Callback invoked whenever [`SshTransportProvider`] establishes a fresh [`SshSession`].
pub type SshSessionConnectedCallback = Arc<dyn Fn(SshSession) + Send + Sync>;
/// Callback invoked whenever [`SshTransportProvider`] fails to establish a fresh [`SshSession`].
pub type SshSessionFailedCallback = Arc<dyn Fn(&str) + Send + Sync>;

/// Reconnecting [`TransportProvider`] backed by [`terratty_ssh::SshSession`].
///
/// Reuses an existing healthy session when available and dials a brand-new SSH session using
/// `config_factory` whenever the previous session has disconnected or closed.
pub struct SshTransportProvider {
    live_session: Option<LiveSshSessionLookup>,
    config_factory: SshConnectConfigFactory,
    on_connected: Option<SshSessionConnectedCallback>,
    on_failed: Option<SshSessionFailedCallback>,
    connect_lock: Arc<AsyncMutex<()>>,
}

impl SshTransportProvider {
    /// Create a provider that builds a fresh [`SshConnectConfig`] for each reconnect attempt.
    pub fn new(config_factory: SshConnectConfigFactory) -> Self {
        Self {
            live_session: None,
            config_factory,
            on_connected: None,
            on_failed: None,
            connect_lock: Arc::new(AsyncMutex::new(())),
        }
    }

    /// Attach a lookup callback that supplies an already-connected [`SshSession`] if healthy.
    pub fn with_live_session_lookup(mut self, lookup: LiveSshSessionLookup) -> Self {
        self.live_session = Some(lookup);
        self
    }

    /// Attach a callback invoked whenever a fresh [`SshSession`] is established.
    pub fn with_on_connected(mut self, callback: SshSessionConnectedCallback) -> Self {
        self.on_connected = Some(callback);
        self
    }

    /// Attach a callback invoked whenever dialing a fresh [`SshSession`] fails.
    pub fn with_on_failed(mut self, callback: SshSessionFailedCallback) -> Self {
        self.on_failed = Some(callback);
        self
    }

    /// Share a per-host async lock across rules targeting the same host to coalesce reconnects.
    pub fn with_connect_lock(mut self, lock: Arc<AsyncMutex<()>>) -> Self {
        self.connect_lock = lock;
        self
    }
}

impl TransportProvider for SshTransportProvider {
    fn acquire(&self) -> BoxFuture<'_, ForwardResult<Arc<dyn TunnelTransport>>> {
        Box::pin(async move {
            if let Some(ref lookup) = self.live_session
                && let Some(session) = lookup()
                && session.is_connected()
            {
                return Ok(Arc::new(SshTunnelTransport::new(session)) as Arc<dyn TunnelTransport>);
            }

            let _guard = self.connect_lock.lock().await;

            // Re-check after acquiring the lock in case another tunnel for the same host just reconnected.
            if let Some(ref lookup) = self.live_session
                && let Some(session) = lookup()
                && session.is_connected()
            {
                return Ok(Arc::new(SshTunnelTransport::new(session)) as Arc<dyn TunnelTransport>);
            }

            let cfg = (self.config_factory)()?;
            let session = match SshSession::connect(cfg).await {
                Ok(session) => session,
                Err(err) => {
                    if let Some(ref cb) = self.on_failed {
                        cb(&err.to_string());
                    }
                    return Err(err.into());
                }
            };
            if let Some(ref cb) = self.on_connected {
                cb(session.clone());
            }
            Ok(Arc::new(SshTunnelTransport::new(session)) as Arc<dyn TunnelTransport>)
        })
    }
}

type ForwardedRxHandle = Arc<AsyncMutex<mpsc::Receiver<ForwardedTcpipConnection>>>;

/// Production [`TunnelTransport`] adapter backed by a multiplexed [`terratty_ssh::SshSession`].
pub struct SshTunnelTransport {
    session: SshSession,
    receivers: AsyncMutex<HashMap<(String, u16), ForwardedRxHandle>>,
}

impl SshTunnelTransport {
    /// Wrap an active [`SshSession`] for `-L`, `-R`, and `-D` forwarding.
    pub fn new(session: SshSession) -> Self {
        Self {
            session,
            receivers: AsyncMutex::new(HashMap::new()),
        }
    }

    /// Borrow the underlying [`SshSession`].
    pub fn session(&self) -> &SshSession {
        &self.session
    }
}

impl TunnelTransport for SshTunnelTransport {
    fn open_direct_tcpip<'a>(
        &'a self,
        target_host: &'a str,
        target_port: u16,
        origin_ip: &'a str,
        origin_port: u16,
    ) -> BoxFuture<'a, ForwardResult<BoxedStream>> {
        Box::pin(async move {
            let stream = self
                .session
                .open_direct_tcpip(
                    target_host,
                    u32::from(target_port),
                    origin_ip,
                    u32::from(origin_port),
                )
                .await?;
            Ok(box_stream(stream))
        })
    }

    fn request_tcpip_forward<'a>(
        &'a self,
        bind_address: &'a str,
        bind_port: u16,
    ) -> BoxFuture<'a, ForwardResult<u16>> {
        Box::pin(async move {
            let (bound_u32, rx) = self
                .session
                .request_tcpip_forward_with_receiver(bind_address, u32::from(bind_port))
                .await?;
            let bound_port = u16::try_from(bound_u32).map_err(|_| {
                ForwardError::Transport(format!(
                    "ssh server returned out-of-range forwarded port {bound_u32}"
                ))
            })?;
            self.receivers.lock().await.insert(
                (bind_address.to_string(), bound_port),
                Arc::new(AsyncMutex::new(rx)),
            );
            Ok(bound_port)
        })
    }

    fn cancel_tcpip_forward<'a>(
        &'a self,
        bind_address: &'a str,
        bind_port: u16,
    ) -> BoxFuture<'a, ForwardResult<()>> {
        Box::pin(async move {
            self.receivers
                .lock()
                .await
                .remove(&(bind_address.to_string(), bind_port));
            self.session
                .cancel_tcpip_forward(bind_address, u32::from(bind_port))
                .await?;
            Ok(())
        })
    }

    fn accept_forwarded_tcpip<'a>(
        &'a self,
        bind_address: &'a str,
        bind_port: u16,
    ) -> BoxFuture<'a, ForwardResult<ForwardedConnection>> {
        Box::pin(async move {
            let key = (bind_address.to_string(), bind_port);
            let rx_handle = {
                let map = self.receivers.lock().await;
                map.get(&key).cloned()
            };
            let Some(rx_handle) = rx_handle else {
                return Err(ForwardError::Transport(format!(
                    "no active ssh tcpip-forward listener for {}:{}",
                    key.0, key.1
                )));
            };
            let mut rx = rx_handle.lock().await;
            let conn = rx.recv().await.ok_or_else(|| {
                ForwardError::Transport("ssh forwarded-tcpip channel closed".to_string())
            })?;
            let connected_port = u16::try_from(conn.connected_port).unwrap_or(bind_port);
            let origin_port = u16::try_from(conn.originator_port).unwrap_or(0);
            Ok(ForwardedConnection {
                connected_address: conn.connected_address,
                connected_port,
                origin_address: conn.originator_address,
                origin_port,
                stream: box_stream(conn.stream),
            })
        })
    }

    fn wait_closed(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut events = self.session.subscribe_events();
            if !self.session.is_connected() {
                return;
            }
            loop {
                match events.recv().await {
                    Ok(SessionEvent::Disconnected { .. })
                    | Err(broadcast::error::RecvError::Closed) => return,
                    Ok(SessionEvent::Banner(_)) | Err(broadcast::error::RecvError::Lagged(_)) => {
                        if !self.session.is_connected() {
                            return;
                        }
                    }
                }
            }
        })
    }
}
