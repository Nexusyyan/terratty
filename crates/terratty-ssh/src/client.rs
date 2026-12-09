use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use russh::client::{self, Config, DisconnectReason, Handle, Handler, Msg};
use russh::keys::PublicKeyOrCertificate;
use russh::{Channel, ChannelMsg, ChannelOpenFailure, ChannelStream, ChannelWriteHalf, Disconnect};
use serde::{Deserialize, Serialize};
use terratty_core::{HostProfile, SecretStore};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Mutex, broadcast, mpsc};

use crate::auth::{AuthCallbacks, SshAuthMethod, authenticate_pipeline};
use crate::error::{SshError, SshResult};
use crate::known_hosts::{HostKeyVerifierFn, KnownHostsStore, verify_server_key_strict};
use crate::progress::{
    ProgressEmitter, SshConnectStage, SshProgressEvent, SshProgressLevel, SshProgressSink,
};

/// Default bounded capacity for interactive shell output events.
pub const DEFAULT_SHELL_EVENT_CAPACITY: usize = 256;
/// Default bounded capacity for incoming remote-forwarded TCP/IP streams.
pub const DEFAULT_FORWARDED_CHANNEL_CAPACITY: usize = 64;
/// Default connection timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Default SSH keepalive interval.
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// Default maximum missed keepalives before dropping the session.
pub const DEFAULT_KEEPALIVE_MAX: usize = 3;

/// Connection lifecycle state for an SSH session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionState {
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
}

/// Session-level lifecycle notifications broadcast to subscribers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// Authentication banner emitted by the server before or during auth.
    Banner(String),
    /// Session disconnected (gracefully or due to transport/keepalive error).
    Disconnected { reason: String },
}

/// Incoming remote-forwarded TCP/IP connection delivered by the server (`-R` / `tcpip-forward`).
pub struct ForwardedTcpipConnection {
    pub connected_address: String,
    pub connected_port: u32,
    pub originator_address: String,
    pub originator_port: u32,
    pub stream: ChannelStream<Msg>,
}

impl std::fmt::Debug for ForwardedTcpipConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardedTcpipConnection")
            .field("connected_address", &self.connected_address)
            .field("connected_port", &self.connected_port)
            .field("originator_address", &self.originator_address)
            .field("originator_port", &self.originator_port)
            .finish()
    }
}

/// Events produced by an interactive remote PTY shell channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshShellEvent {
    /// Standard terminal output bytes.
    Data(Vec<u8>),
    /// Extended stream output (e.g. `ext == 1` for stderr).
    ExtendedData { ext: u32, data: Vec<u8> },
    /// Remote shell exited with status code.
    ExitStatus(u32),
    /// Remote shell terminated by signal.
    ExitSignal {
        signal: String,
        core_dumped: bool,
        message: String,
    },
    /// Remote side sent EOF.
    Eof,
    /// Channel closed.
    Closed,
}

/// Output captured from a one-shot multiplexed SSH `exec` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_status: Option<u32>,
}

/// Configuration for establishing an [`SshSession`] (including optional multi-hop `ProxyJump`).
#[derive(Clone)]
pub struct SshConnectConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: Vec<SshAuthMethod>,
    /// Ordered outer-to-inner jump hosts (`[bastion1, bastion2]` connects to `bastion1`,
    /// then tunnels to `bastion2`, then tunnels to `self.host:self.port`).
    pub jump_chain: Vec<SshConnectConfig>,
    pub keepalive_interval: Option<Duration>,
    pub keepalive_max: usize,
    pub connect_timeout: Duration,
    pub inactivity_timeout: Option<Duration>,
    pub nodelay: bool,
    pub known_hosts: KnownHostsStore,
    pub host_key_verifier: Option<HostKeyVerifierFn>,
    pub secret_store: Option<Arc<dyn SecretStore>>,
    pub auth_callbacks: AuthCallbacks,
    pub agent_socket_override: Option<PathBuf>,
    pub forward_agent: bool,
    pub progress_sink: Option<SshProgressSink>,
}

impl std::fmt::Debug for SshConnectConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshConnectConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("auth", &self.auth)
            .field("jump_chain_len", &self.jump_chain.len())
            .field("keepalive_interval", &self.keepalive_interval)
            .field("keepalive_max", &self.keepalive_max)
            .field("connect_timeout", &self.connect_timeout)
            .field("nodelay", &self.nodelay)
            .field("known_hosts", &self.known_hosts)
            .field("has_verifier", &self.host_key_verifier.is_some())
            .field("has_secret_store", &self.secret_store.is_some())
            .field("forward_agent", &self.forward_agent)
            .field("has_progress_sink", &self.progress_sink.is_some())
            .finish()
    }
}

impl SshConnectConfig {
    /// Construct a new SSH connection config with secure defaults.
    pub fn new(host: impl Into<String>, port: u16, username: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port,
            username: username.into(),
            auth: vec![SshAuthMethod::Agent],
            jump_chain: Vec::new(),
            keepalive_interval: Some(DEFAULT_KEEPALIVE_INTERVAL),
            keepalive_max: DEFAULT_KEEPALIVE_MAX,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            inactivity_timeout: None,
            nodelay: true,
            known_hosts: KnownHostsStore::system(),
            host_key_verifier: None,
            secret_store: None,
            auth_callbacks: AuthCallbacks::default(),
            agent_socket_override: None,
            forward_agent: false,
            progress_sink: None,
        }
    }

    /// Build a connection config from a persisted `terratty_core::HostProfile`.
    pub fn from_host_profile(profile: &HostProfile) -> Self {
        let mut cfg = Self::new(&profile.hostname, profile.port, &profile.username);
        cfg.auth = vec![SshAuthMethod::from_core(&profile.auth)];
        cfg.forward_agent = profile.forward_agent;
        if let Some(secs) = profile.keepalive_secs {
            cfg.keepalive_interval = if secs == 0 {
                None
            } else {
                Some(Duration::from_secs(u64::from(secs)))
            };
        }
        cfg
    }

    pub fn with_auth(mut self, auth: Vec<SshAuthMethod>) -> Self {
        self.auth = auth;
        self
    }

    pub fn with_jump_chain(mut self, jump_chain: Vec<SshConnectConfig>) -> Self {
        self.jump_chain = jump_chain;
        self
    }

    pub fn with_known_hosts(mut self, known_hosts: KnownHostsStore) -> Self {
        self.known_hosts = known_hosts;
        self
    }

    pub fn with_host_key_verifier(mut self, verifier: HostKeyVerifierFn) -> Self {
        self.host_key_verifier = Some(verifier);
        self
    }

    pub fn with_secret_store(mut self, store: Arc<dyn SecretStore>) -> Self {
        self.secret_store = Some(store);
        self
    }

    pub fn with_auth_callbacks(mut self, callbacks: AuthCallbacks) -> Self {
        self.auth_callbacks = callbacks;
        self
    }

    pub fn with_keepalive(mut self, interval: Option<Duration>, max: usize) -> Self {
        self.keepalive_interval = interval;
        self.keepalive_max = max;
        self
    }

    pub fn with_progress_sink(mut self, sink: SshProgressSink) -> Self {
        self.progress_sink = Some(sink);
        self
    }

    fn to_russh_config(&self) -> Arc<Config> {
        Arc::new(Config {
            keepalive_interval: self.keepalive_interval,
            keepalive_max: self.keepalive_max,
            inactivity_timeout: self.inactivity_timeout,
            nodelay: self.nodelay,
            ..Config::default()
        })
    }
}

#[derive(Default)]
struct ForwardedTcpipRouter {
    per_bind: HashMap<(String, u32), mpsc::Sender<ForwardedTcpipConnection>>,
    catch_all: Option<mpsc::Sender<ForwardedTcpipConnection>>,
}

impl ForwardedTcpipRouter {
    fn normalize_addr(address: &str) -> String {
        address.trim().to_ascii_lowercase()
    }

    fn register_bind(
        &mut self,
        address: &str,
        port: u32,
    ) -> mpsc::Receiver<ForwardedTcpipConnection> {
        let (tx, rx) = mpsc::channel(DEFAULT_FORWARDED_CHANNEL_CAPACITY);
        self.per_bind
            .insert((Self::normalize_addr(address), port), tx);
        rx
    }

    fn unregister_bind(&mut self, address: &str, port: u32) {
        self.per_bind.remove(&(Self::normalize_addr(address), port));
    }

    fn register_catch_all(&mut self) -> mpsc::Receiver<ForwardedTcpipConnection> {
        let (tx, rx) = mpsc::channel(DEFAULT_FORWARDED_CHANNEL_CAPACITY);
        self.catch_all = Some(tx);
        rx
    }

    fn find_sender(
        &mut self,
        address: &str,
        port: u32,
    ) -> Option<mpsc::Sender<ForwardedTcpipConnection>> {
        let norm = Self::normalize_addr(address);
        if let Some(tx) = self.per_bind.get(&(norm, port))
            && !tx.is_closed()
        {
            return Some(tx.clone());
        }
        // Fallback: match any active route bound to the same port (handles wildcard "" / "0.0.0.0" / "localhost").
        if let Some((_, tx)) = self
            .per_bind
            .iter()
            .find(|((_, p), tx)| *p == port && !tx.is_closed())
        {
            return Some(tx.clone());
        }
        if let Some(tx) = &self.catch_all
            && !tx.is_closed()
        {
            return Some(tx.clone());
        }
        None
    }
}

/// Internal `russh::client::Handler` wired to strict host verification,
/// disconnect broadcasting, and remote-forwarded TCP/IP routing.
pub struct SshClientHandler {
    host: String,
    port: u16,
    known_hosts: KnownHostsStore,
    host_key_verifier: Option<HostKeyVerifierFn>,
    connected: Arc<AtomicBool>,
    events_tx: broadcast::Sender<SessionEvent>,
    forwarded_router: Arc<Mutex<ForwardedTcpipRouter>>,
    progress: Option<ProgressEmitter>,
}

impl Handler for SshClientHandler {
    type Error = SshError;

    async fn auth_banner(
        &mut self,
        banner: &str,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        if let Some(ref progress) = self.progress {
            let trimmed = banner.trim();
            if !trimmed.is_empty() {
                let first_line = trimmed.lines().next().unwrap_or(trimmed);
                let preview: String = first_line.chars().take(96).collect();
                progress.info(
                    SshConnectStage::Handshake,
                    format!("Server banner: {preview}"),
                );
            }
        }
        let _ = self
            .events_tx
            .send(SessionEvent::Banner(banner.to_string()));
        Ok(())
    }

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let pubkey = server_public_key.public_key();
        verify_server_key_strict(
            &self.host,
            self.port,
            &pubkey,
            &self.known_hosts,
            self.host_key_verifier.as_ref(),
            self.progress.as_ref(),
        )
        .await?;
        Ok(true)
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let sender = {
            let mut router = self.forwarded_router.lock().await;
            router.find_sender(connected_address, connected_port)
        };

        let Some(tx) = sender else {
            tracing::debug!(
                connected_address,
                connected_port,
                "rejecting unsolicited forwarded-tcpip channel"
            );
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };

        reply.accept().await;
        let conn = ForwardedTcpipConnection {
            connected_address: connected_address.to_string(),
            connected_port,
            originator_address: originator_address.to_string(),
            originator_port,
            stream: channel.into_stream(),
        };

        if let Err(err) = tx.try_send(conn) {
            tracing::warn!(
                connected_address,
                connected_port,
                error = %err,
                "dropping forwarded-tcpip connection because receiver queue is full or closed"
            );
        }
        Ok(())
    }

    async fn disconnected(
        &mut self,
        reason: DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        self.connected.store(false, Ordering::Release);
        match reason {
            DisconnectReason::ReceivedDisconnect(info) => {
                let msg = format!("{:?}: {}", info.reason_code, info.message);
                let _ = self
                    .events_tx
                    .send(SessionEvent::Disconnected { reason: msg });
                Ok(())
            }
            DisconnectReason::Error(err) => {
                let _ = self.events_tx.send(SessionEvent::Disconnected {
                    reason: err.to_string(),
                });
                Err(err)
            }
        }
    }
}

struct SshSessionInner {
    handle: Arc<Handle<SshClientHandler>>,
    connected: Arc<AtomicBool>,
    events_tx: broadcast::Sender<SessionEvent>,
    forwarded_router: Arc<Mutex<ForwardedTcpipRouter>>,
    remote_host: String,
    remote_port: u16,
    username: String,
    auth_method: &'static str,
    // Keep parent ProxyJump sessions alive for the lifetime of this session.
    jump_sessions: Vec<SshSession>,
}

/// Multiplexed asynchronous SSH 2.0 session shared across shells, SFTP, port forwards,
/// and host telemetry collectors.
///
/// Cloning an `SshSession` is cheap (shares the underlying `Arc` session handle).
#[derive(Clone)]
pub struct SshSession {
    inner: Arc<SshSessionInner>,
}

impl std::fmt::Debug for SshSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshSession")
            .field("remote_host", &self.inner.remote_host)
            .field("remote_port", &self.inner.remote_port)
            .field("username", &self.inner.username)
            .field("auth_method", &self.inner.auth_method)
            .field("connected", &self.is_connected())
            .field("jump_hops", &self.inner.jump_sessions.len())
            .finish()
    }
}

impl SshSession {
    /// Connect and authenticate an SSH session, automatically traversing `config.jump_chain`
    /// via nested `direct-tcpip` channels when ProxyJump hops are configured.
    pub fn connect(
        config: SshConnectConfig,
    ) -> Pin<Box<dyn Future<Output = SshResult<Self>> + Send>> {
        Box::pin(async move {
            let started_at = Instant::now();
            let progress = ProgressEmitter::new(config.progress_sink.clone(), started_at);

            if config.jump_chain.is_empty() {
                return Self::connect_direct(config, Vec::new(), progress).await;
            }

            let hop_total = config.jump_chain.len();
            progress.info(
                SshConnectStage::ProxyJump,
                format!(
                    "Preparing ProxyJump route ({hop_total} jump hop(s)) -> {}:{}",
                    config.host, config.port
                ),
            );

            let mut jump_sessions: Vec<SshSession> = Vec::with_capacity(hop_total);
            for (idx, mut hop_cfg) in config.jump_chain.iter().cloned().enumerate() {
                let target_label = format!("{}:{}", hop_cfg.host, hop_cfg.port);
                let hop_emitter = progress.for_hop(idx, hop_total);
                hop_emitter.info(
                    SshConnectStage::ProxyJump,
                    format!(
                        "Connecting jump hop {}/{hop_total}: {}@{target_label}...",
                        idx + 1,
                        hop_cfg.username
                    ),
                );
                if let Some(child_sink) = progress.hop_sink(idx, hop_total) {
                    hop_cfg.progress_sink = Some(child_sink);
                }

                let hop_session = if let Some(prev) = jump_sessions.last() {
                    hop_emitter.info(
                        SshConnectStage::ProxyJump,
                        format!(
                            "Opening direct-tcpip tunnel through {}:{} to {target_label}...",
                            prev.remote_host(),
                            prev.remote_port()
                        ),
                    );
                    let stream = prev
                        .open_direct_tcpip(&hop_cfg.host, u32::from(hop_cfg.port), "127.0.0.1", 0)
                        .await
                        .map_err(|source| {
                            hop_emitter.error(
                                SshConnectStage::ProxyJump,
                                format!("Jump tunnel to {target_label} failed: {source}"),
                            );
                            SshError::ProxyJumpFailed {
                                hop: idx,
                                target: target_label.clone(),
                                source: Box::new(source),
                            }
                        })?;
                    Self::connect_over_stream_with_progress(
                        hop_cfg,
                        stream,
                        Vec::new(),
                        hop_emitter.clone(),
                    )
                    .await
                    .map_err(|source| SshError::ProxyJumpFailed {
                        hop: idx,
                        target: target_label.clone(),
                        source: Box::new(source),
                    })?
                } else {
                    Self::connect(hop_cfg)
                        .await
                        .map_err(|source| SshError::ProxyJumpFailed {
                            hop: idx,
                            target: target_label.clone(),
                            source: Box::new(source),
                        })?
                };
                hop_emitter.success(
                    SshConnectStage::ProxyJump,
                    format!("Jump hop {}/{hop_total} ({target_label}) ready", idx + 1),
                );
                jump_sessions.push(hop_session);
            }

            let last_jump = jump_sessions
                .last()
                .expect("jump_chain was checked non-empty");
            progress.info(
                SshConnectStage::ProxyJump,
                format!(
                    "Opening direct-tcpip tunnel via {}:{} -> {}:{}...",
                    last_jump.remote_host(),
                    last_jump.remote_port(),
                    config.host,
                    config.port
                ),
            );
            let tunnel_stream = last_jump
                .open_direct_tcpip(&config.host, u32::from(config.port), "127.0.0.1", 0)
                .await
                .map_err(|source| {
                    progress.error(
                        SshConnectStage::ProxyJump,
                        format!(
                            "Failed to open jump tunnel to {}:{}: {source}",
                            config.host, config.port
                        ),
                    );
                    SshError::ProxyJumpFailed {
                        hop: jump_sessions.len(),
                        target: format!("{}:{}", config.host, config.port),
                        source: Box::new(source),
                    }
                })?;
            progress.success(
                SshConnectStage::ProxyJump,
                format!(
                    "ProxyJump tunnel established to {}:{}",
                    config.host, config.port
                ),
            );

            Self::connect_over_stream_with_progress(config, tunnel_stream, jump_sessions, progress)
                .await
        })
    }

    async fn connect_direct(
        config: SshConnectConfig,
        jump_sessions: Vec<SshSession>,
        progress: ProgressEmitter,
    ) -> SshResult<Self> {
        let connect_timeout = config.connect_timeout;
        let dial_started = Instant::now();

        let addrs: Vec<SocketAddr> = if let Ok(ip) = config.host.trim().parse::<IpAddr>() {
            let sock = SocketAddr::new(ip, config.port);
            progress.emit(
                SshProgressEvent::new(
                    SshConnectStage::DnsResolve,
                    SshProgressLevel::Success,
                    format!("Direct IP target {sock}"),
                    progress.elapsed_ms(),
                )
                .with_remote_addr(sock.to_string()),
            );
            vec![sock]
        } else {
            progress.info(
                SshConnectStage::DnsResolve,
                format!("Resolving hostname {}:{}...", config.host, config.port),
            );
            let dns_started = Instant::now();
            let resolved: Vec<SocketAddr> = tokio::time::timeout(
                connect_timeout,
                tokio::net::lookup_host((config.host.as_str(), config.port)),
            )
            .await
            .map_err(|_| {
                progress.error(
                    SshConnectStage::DnsResolve,
                    format!(
                        "DNS resolution timed out after {}s",
                        connect_timeout.as_secs()
                    ),
                );
                SshError::Timeout(connect_timeout)
            })?
            .map_err(|err| {
                progress.error(
                    SshConnectStage::DnsResolve,
                    format!("DNS resolution failed for {}: {err}", config.host),
                );
                SshError::Io(err)
            })?
            .collect();
            if resolved.is_empty() {
                let err = std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("no IP addresses resolved for {}", config.host),
                );
                progress.error(SshConnectStage::DnsResolve, err.to_string());
                return Err(SshError::Io(err));
            }
            let dns_ms = dns_started.elapsed().as_millis();
            let first = resolved[0];
            progress.emit(
                SshProgressEvent::new(
                    SshConnectStage::DnsResolve,
                    SshProgressLevel::Success,
                    format!(
                        "Resolved {} -> {first} ({} addr(s), {dns_ms} ms)",
                        config.host,
                        resolved.len()
                    ),
                    progress.elapsed_ms(),
                )
                .with_remote_addr(first.to_string()),
            );
            resolved
        };

        let remaining = connect_timeout.saturating_sub(dial_started.elapsed());
        if remaining.is_zero() {
            progress.error(
                SshConnectStage::TcpConnect,
                format!("Connection timed out after {}s", connect_timeout.as_secs()),
            );
            return Err(SshError::Timeout(connect_timeout));
        }

        let target_label = addrs
            .first()
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("{}:{}", config.host, config.port));
        progress.info(
            SshConnectStage::TcpConnect,
            format!(
                "Dialing TCP {target_label} (timeout {}s)...",
                connect_timeout.as_secs()
            ),
        );

        let tcp_started = Instant::now();
        let tcp = tokio::time::timeout(remaining, tokio::net::TcpStream::connect(&addrs[..]))
            .await
            .map_err(|_| {
                progress.error(
                    SshConnectStage::TcpConnect,
                    format!(
                        "TCP connect to {target_label} timed out after {}s",
                        connect_timeout.as_secs()
                    ),
                );
                SshError::Timeout(connect_timeout)
            })?
            .map_err(|err| {
                progress.error(
                    SshConnectStage::TcpConnect,
                    format!("TCP connect to {target_label} failed: {err}"),
                );
                SshError::Io(err)
            })?;
        let tcp_ms = tcp_started.elapsed().as_millis();
        let peer_str = tcp
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or(target_label);
        if config.nodelay {
            let _ = tcp.set_nodelay(true);
        }
        progress.emit(
            SshProgressEvent::new(
                SshConnectStage::TcpConnect,
                SshProgressLevel::Success,
                format!("TCP connected to {peer_str} ({tcp_ms} ms)"),
                progress.elapsed_ms(),
            )
            .with_remote_addr(peer_str),
        );

        Self::connect_over_stream_with_progress(config, tcp, jump_sessions, progress).await
    }

    /// Connect and authenticate over any async byte stream (TCP socket or ProxyJump `ChannelStream`).
    pub async fn connect_over_stream<S>(
        config: SshConnectConfig,
        stream: S,
        jump_sessions: Vec<SshSession>,
    ) -> SshResult<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let progress = ProgressEmitter::new(config.progress_sink.clone(), Instant::now());
        Self::connect_over_stream_with_progress(config, stream, jump_sessions, progress).await
    }

    async fn connect_over_stream_with_progress<S>(
        config: SshConnectConfig,
        stream: S,
        jump_sessions: Vec<SshSession>,
        progress: ProgressEmitter,
    ) -> SshResult<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let connected = Arc::new(AtomicBool::new(false));
        let (events_tx, _) = broadcast::channel(32);
        let forwarded_router = Arc::new(Mutex::new(ForwardedTcpipRouter::default()));

        let handler = SshClientHandler {
            host: config.host.clone(),
            port: config.port,
            known_hosts: config.known_hosts.clone(),
            host_key_verifier: config.host_key_verifier.clone(),
            connected: Arc::clone(&connected),
            events_tx: events_tx.clone(),
            forwarded_router: Arc::clone(&forwarded_router),
            progress: Some(progress.clone()),
        };

        let russh_cfg = config.to_russh_config();
        let connect_timeout = config.connect_timeout;

        progress.info(
            SshConnectStage::Handshake,
            "Negotiating SSH-2.0 transport protocol and key exchange...",
        );
        let kex_started = Instant::now();
        let mut handle = tokio::time::timeout(
            connect_timeout,
            client::connect_stream(russh_cfg, stream, handler),
        )
        .await
        .map_err(|_| {
            progress.error(
                SshConnectStage::Handshake,
                format!(
                    "SSH transport handshake timed out after {}s",
                    connect_timeout.as_secs()
                ),
            );
            SshError::Timeout(connect_timeout)
        })?
        .map_err(|err| {
            // Host-key errors already emitted a HostKeyVerify error line.
            if !matches!(
                err,
                SshError::HostKeyRejected { .. } | SshError::HostKeyMismatch { .. }
            ) {
                progress.error(
                    SshConnectStage::Handshake,
                    format!("SSH handshake failed: {err}"),
                );
            }
            err
        })?;
        let kex_ms = kex_started.elapsed().as_millis();
        progress.success(
            SshConnectStage::Handshake,
            format!("SSH-2.0 transport encrypted ({kex_ms} ms)"),
        );

        let outcome = tokio::time::timeout(
            connect_timeout,
            authenticate_pipeline(
                &mut handle,
                &config.host,
                &config.username,
                &config.auth,
                config.secret_store.as_ref(),
                &config.auth_callbacks,
                config.agent_socket_override.as_deref(),
                Some(&progress),
            ),
        )
        .await
        .map_err(|_| {
            progress.error(
                SshConnectStage::Authenticate,
                format!(
                    "SSH authentication timed out after {}s",
                    connect_timeout.as_secs()
                ),
            );
            SshError::Timeout(connect_timeout)
        })??;

        connected.store(true, Ordering::Release);

        tracing::info!(
            host = %config.host,
            port = config.port,
            user = %config.username,
            auth_method = outcome.method,
            jump_hops = jump_sessions.len(),
            "ssh session connected"
        );

        Ok(Self {
            inner: Arc::new(SshSessionInner {
                handle: Arc::new(handle),
                connected,
                events_tx,
                forwarded_router,
                remote_host: config.host,
                remote_port: config.port,
                username: config.username,
                auth_method: outcome.method,
                jump_sessions,
            }),
        })
    }

    pub fn remote_host(&self) -> &str {
        &self.inner.remote_host
    }

    pub fn remote_port(&self) -> u16 {
        self.inner.remote_port
    }

    pub fn username(&self) -> &str {
        &self.inner.username
    }

    pub fn auth_method(&self) -> &'static str {
        self.inner.auth_method
    }

    /// Borrow the underlying `russh::client::Handle` wrapped in `Arc`.
    pub fn handle(&self) -> &Arc<Handle<SshClientHandler>> {
        &self.inner.handle
    }

    /// Returns true if the session is currently connected and its transport is open.
    pub fn is_connected(&self) -> bool {
        self.inner.connected.load(Ordering::Acquire) && !self.inner.handle.is_closed()
    }

    /// Returns true if both handles reference the exact same underlying SSH transport session.
    pub fn same_connection(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Subscribe to session lifecycle events (disconnect notices and auth banners).
    pub fn subscribe_events(&self) -> broadcast::Receiver<SessionEvent> {
        self.inner.events_tx.subscribe()
    }

    /// Gracefully disconnect this session (and any parent ProxyJump sessions).
    pub async fn disconnect(&self) -> SshResult<()> {
        let mut stack = vec![self.clone()];
        while let Some(session) = stack.pop() {
            let was_connected = session.inner.connected.swap(false, Ordering::AcqRel);
            if !session.inner.handle.is_closed() {
                let _ = session
                    .inner
                    .handle
                    .disconnect(Disconnect::ByApplication, "client disconnect", "en")
                    .await;
            }
            if was_connected {
                let _ = session.inner.events_tx.send(SessionEvent::Disconnected {
                    reason: "client disconnect".to_string(),
                });
            }
            // Push jump sessions so the innermost jump closes first, outermost last.
            for jump in &session.inner.jump_sessions {
                stack.push(jump.clone());
            }
        }
        Ok(())
    }

    /// Open an interactive PTY shell channel with a bounded output event stream.
    pub async fn open_shell(&self, cols: u32, rows: u32, term: &str) -> SshResult<SshShellChannel> {
        self.ensure_connected()?;
        let mut channel = self.inner.handle.channel_open_session().await?;

        channel
            .request_pty(true, term, cols, rows, 0, 0, &[])
            .await?;
        let mut early_events = Vec::new();
        wait_channel_request_reply(&mut channel, &mut early_events, "pty-req").await?;

        channel.request_shell(true).await?;
        wait_channel_request_reply(&mut channel, &mut early_events, "shell").await?;

        let (mut read_half, write_half) = channel.split();
        let (tx, rx) = mpsc::channel(DEFAULT_SHELL_EVENT_CAPACITY);

        for ev in early_events {
            if tx.send(ev).await.is_err() {
                break;
            }
        }

        tokio::spawn(async move {
            while let Some(msg) = read_half.wait().await {
                let maybe_ev = match msg {
                    ChannelMsg::Data { data } => Some(SshShellEvent::Data(data.to_vec())),
                    ChannelMsg::ExtendedData { data, ext } => Some(SshShellEvent::ExtendedData {
                        ext,
                        data: data.to_vec(),
                    }),
                    ChannelMsg::ExitStatus { exit_status } => {
                        Some(SshShellEvent::ExitStatus(exit_status))
                    }
                    ChannelMsg::ExitSignal {
                        signal_name,
                        core_dumped,
                        error_message,
                        ..
                    } => Some(SshShellEvent::ExitSignal {
                        signal: format!("{signal_name:?}"),
                        core_dumped,
                        message: error_message,
                    }),
                    ChannelMsg::Eof => Some(SshShellEvent::Eof),
                    ChannelMsg::Close => {
                        let _ = tx.send(SshShellEvent::Closed).await;
                        return;
                    }
                    _ => None,
                };
                if let Some(ev) = maybe_ev
                    && tx.send(ev).await.is_err()
                {
                    return;
                }
            }
            let _ = tx.send(SshShellEvent::Closed).await;
        });

        Ok(SshShellChannel {
            writer: SshShellWriter {
                write_half: Arc::new(write_half),
            },
            events_rx: Some(rx),
        })
    }

    /// Open a multiplexed session channel with the `sftp` subsystem started.
    pub async fn open_sftp_channel(&self) -> SshResult<Channel<Msg>> {
        self.ensure_connected()?;
        let mut channel = self.inner.handle.channel_open_session().await?;
        channel.request_subsystem(true, "sftp").await?;

        loop {
            match channel.wait().await {
                Some(ChannelMsg::Success) => return Ok(channel),
                Some(ChannelMsg::Failure) => {
                    return Err(SshError::RequestDenied(
                        "remote server rejected sftp subsystem".to_string(),
                    ));
                }
                Some(ChannelMsg::Close) | None => {
                    return Err(SshError::ChannelClosed(
                        "channel closed while starting sftp subsystem".to_string(),
                    ));
                }
                Some(_) => continue,
            }
        }
    }

    /// Open a `direct-tcpip` forwarding stream (`-L` / `-D` / ProxyJump).
    pub async fn open_direct_tcpip(
        &self,
        host: &str,
        port: u32,
        origin_ip: &str,
        origin_port: u32,
    ) -> SshResult<ChannelStream<Msg>> {
        self.ensure_connected()?;
        let channel = self
            .inner
            .handle
            .channel_open_direct_tcpip(host, port, origin_ip, origin_port)
            .await?;
        Ok(channel.into_stream())
    }

    /// Request the server to bind a remote TCP/IP forward (`-R`).
    ///
    /// Returns the actual bound remote port (including when `port == 0` requests an ephemeral port).
    pub async fn request_tcpip_forward(&self, address: &str, port: u32) -> SshResult<u32> {
        self.ensure_connected()?;
        let returned = self.inner.handle.tcpip_forward(address, port).await?;
        let bound_port = if port == 0 || returned != 0 {
            returned
        } else {
            port
        };
        Ok(bound_port)
    }

    /// Cancel a previously requested remote TCP/IP forward and remove its local router entry.
    pub async fn cancel_tcpip_forward(&self, address: &str, port: u32) -> SshResult<()> {
        {
            let mut router = self.inner.forwarded_router.lock().await;
            router.unregister_bind(address, port);
        }
        if self.is_connected() {
            self.inner
                .handle
                .cancel_tcpip_forward(address, port)
                .await?;
        }
        Ok(())
    }

    /// Subscribe to incoming remote-forwarded TCP/IP connections bound to `(address, port)`.
    pub async fn subscribe_forwarded_tcpip(
        &self,
        address: &str,
        port: u32,
    ) -> mpsc::Receiver<ForwardedTcpipConnection> {
        let mut router = self.inner.forwarded_router.lock().await;
        router.register_bind(address, port)
    }

    /// Convenience helper combining `request_tcpip_forward` + `subscribe_forwarded_tcpip`.
    ///
    /// When `port != 0`, registers the receiver before sending `tcpip-forward` so no early
    /// incoming connection can be dropped.
    pub async fn request_tcpip_forward_with_receiver(
        &self,
        address: &str,
        port: u32,
    ) -> SshResult<(u32, mpsc::Receiver<ForwardedTcpipConnection>)> {
        if port != 0 {
            let rx = self.subscribe_forwarded_tcpip(address, port).await;
            match self.request_tcpip_forward(address, port).await {
                Ok(bound) => Ok((bound, rx)),
                Err(err) => {
                    let mut router = self.inner.forwarded_router.lock().await;
                    router.unregister_bind(address, port);
                    Err(err)
                }
            }
        } else {
            let bound = self.request_tcpip_forward(address, 0).await?;
            let rx = self.subscribe_forwarded_tcpip(address, bound).await;
            Ok((bound, rx))
        }
    }

    /// Subscribe to all incoming remote-forwarded TCP/IP connections on this session
    /// that are not claimed by a specific `(address, port)` route.
    pub async fn subscribe_all_forwarded_tcpip(&self) -> mpsc::Receiver<ForwardedTcpipConnection> {
        let mut router = self.inner.forwarded_router.lock().await;
        router.register_catch_all()
    }

    /// Execute a single non-interactive command over a fresh multiplexed session channel
    /// with a strict upper-bound timeout.
    pub async fn exec_command(&self, command: &str, timeout: Duration) -> SshResult<ExecOutput> {
        self.ensure_connected()?;
        tokio::time::timeout(timeout, self.exec_command_inner(command))
            .await
            .map_err(|_| SshError::Timeout(timeout))?
    }

    async fn exec_command_inner(&self, command: &str) -> SshResult<ExecOutput> {
        let mut channel = self.inner.handle.channel_open_session().await?;
        channel.exec(true, command.as_bytes()).await?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_status = None;

        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Success => {}
                ChannelMsg::Failure => {
                    return Err(SshError::RequestDenied(format!(
                        "remote server rejected exec request: {command}"
                    )));
                }
                ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext: 1 } => {
                    stderr.extend_from_slice(&data);
                }
                ChannelMsg::ExitStatus { exit_status: code } => {
                    exit_status = Some(code);
                }
                ChannelMsg::Close => break,
                _ => {}
            }
        }

        Ok(ExecOutput {
            stdout,
            stderr,
            exit_status,
        })
    }

    fn ensure_connected(&self) -> SshResult<()> {
        if !self.is_connected() {
            return Err(SshError::Disconnected(format!(
                "{}:{} is not connected",
                self.inner.remote_host, self.inner.remote_port
            )));
        }
        Ok(())
    }
}

async fn wait_channel_request_reply(
    channel: &mut Channel<Msg>,
    early_events: &mut Vec<SshShellEvent>,
    req_name: &str,
) -> SshResult<()> {
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => return Ok(()),
            Some(ChannelMsg::Failure) => {
                return Err(SshError::RequestDenied(format!(
                    "remote server rejected {req_name} request"
                )));
            }
            Some(ChannelMsg::Data { data }) => {
                early_events.push(SshShellEvent::Data(data.to_vec()));
            }
            Some(ChannelMsg::ExtendedData { data, ext }) => {
                early_events.push(SshShellEvent::ExtendedData {
                    ext,
                    data: data.to_vec(),
                });
            }
            Some(ChannelMsg::Close) | None => {
                return Err(SshError::ChannelClosed(format!(
                    "channel closed while waiting for {req_name} reply"
                )));
            }
            Some(_) => continue,
        }
    }
}

/// Cloneable writer half of an interactive [`SshShellChannel`].
#[derive(Clone, Debug)]
pub struct SshShellWriter {
    write_half: Arc<ChannelWriteHalf<Msg>>,
}

impl SshShellWriter {
    /// Write input bytes (keystrokes or pasted text) to the remote shell.
    pub async fn write(&self, data: &[u8]) -> SshResult<()> {
        self.write_half
            .data_bytes(data.to_vec())
            .await
            .map_err(SshError::Protocol)
    }

    /// Notify the remote PTY of a new terminal grid size in columns and rows.
    pub async fn resize(&self, cols: u32, rows: u32) -> SshResult<()> {
        self.write_half
            .window_change(cols, rows, 0, 0)
            .await
            .map_err(SshError::Protocol)
    }

    /// Send EOF on the shell stdin stream.
    pub async fn send_eof(&self) -> SshResult<()> {
        self.write_half.eof().await.map_err(SshError::Protocol)
    }

    /// Close the remote shell channel.
    pub async fn close(&self) -> SshResult<()> {
        self.write_half.close().await.map_err(SshError::Protocol)
    }
}

/// Interactive remote PTY shell channel with write/resize/close controls and a bounded
/// [`mpsc::Receiver<SshShellEvent>`] output stream.
pub struct SshShellChannel {
    writer: SshShellWriter,
    events_rx: Option<mpsc::Receiver<SshShellEvent>>,
}

impl std::fmt::Debug for SshShellChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshShellChannel")
            .field("writer", &self.writer)
            .field("has_receiver", &self.events_rx.is_some())
            .finish()
    }
}

impl SshShellChannel {
    pub async fn write(&self, data: &[u8]) -> SshResult<()> {
        self.writer.write(data).await
    }

    pub async fn resize(&self, cols: u32, rows: u32) -> SshResult<()> {
        self.writer.resize(cols, rows).await
    }

    pub async fn send_eof(&self) -> SshResult<()> {
        self.writer.send_eof().await
    }

    pub async fn close(&self) -> SshResult<()> {
        self.writer.close().await
    }

    /// Receive the next event from the bounded shell output channel.
    pub async fn recv(&mut self) -> Option<SshShellEvent> {
        match &mut self.events_rx {
            Some(rx) => rx.recv().await,
            None => None,
        }
    }

    /// Take ownership of the bounded `mpsc::Receiver<SshShellEvent>` (e.g. for a UI reader task).
    pub fn take_receiver(&mut self) -> Option<mpsc::Receiver<SshShellEvent>> {
        self.events_rx.take()
    }

    /// Split into a cloneable [`SshShellWriter`] and the bounded event receiver.
    pub fn split(self) -> (SshShellWriter, mpsc::Receiver<SshShellEvent>) {
        (
            self.writer,
            self.events_rx.expect("shell receiver already taken"),
        )
    }

    pub fn writer(&self) -> SshShellWriter {
        self.writer.clone()
    }
}
