use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use terratty_core::{ForwardKind, ForwardRule};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::error::{ForwardError, ForwardResult};
use crate::socks5::{
    REP_CONNECTION_REFUSED, REP_GENERAL_FAILURE, REP_SUCCEEDED, negotiate_socks5,
    relay_bidirectional, send_socks5_reply,
};
use crate::stats::{
    BackoffPolicy, CancellationToken, ForwardMetrics, ForwardMetricsSnapshot, ForwardState,
};
use crate::transport::{StaticTransportProvider, TransportProvider, TunnelTransport};

/// Runtime status snapshot of a single managed forwarding rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForwardStatus {
    pub rule: ForwardRule,
    pub state: ForwardState,
    pub bound_addr: Option<String>,
    pub bound_port: Option<u16>,
    pub metrics: ForwardMetricsSnapshot,
}

#[derive(Debug, Clone, Default)]
struct BoundEndpoint {
    addr: Option<String>,
    port: Option<u16>,
}

struct ManagedForward {
    rule: ForwardRule,
    state_tx: watch::Sender<ForwardState>,
    bound: Arc<RwLock<BoundEndpoint>>,
    metrics: Arc<ForwardMetrics>,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

/// Lightweight handle returned when starting a forward rule.
#[derive(Clone)]
pub struct ForwardHandle {
    rule_id: Uuid,
    state_rx: watch::Receiver<ForwardState>,
    bound: Arc<RwLock<BoundEndpoint>>,
    metrics: Arc<ForwardMetrics>,
    cancel: CancellationToken,
}

impl ForwardHandle {
    /// ID of the underlying `ForwardRule`.
    pub fn rule_id(&self) -> Uuid {
        self.rule_id
    }

    /// Current lifecycle state.
    pub fn state(&self) -> ForwardState {
        self.state_rx.borrow().clone()
    }

    /// Watch receiver for state transitions.
    pub fn subscribe_state(&self) -> watch::Receiver<ForwardState> {
        self.state_rx.clone()
    }

    /// Bound port (actual OS/remote port once active, including ephemeral port `0`).
    pub fn bound_port(&self) -> Option<u16> {
        self.bound.read().ok().and_then(|b| b.port)
    }

    /// Bound address string once active.
    pub fn bound_addr(&self) -> Option<String> {
        self.bound.read().ok().and_then(|b| b.addr.clone())
    }

    /// Shared atomic traffic metrics.
    pub fn metrics(&self) -> Arc<ForwardMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Request cooperative cancellation of this rule without awaiting teardown.
    pub fn request_stop(&self) {
        self.cancel.cancel();
    }

    /// Wait until the rule enters `ForwardState::Active` or fails/times out.
    pub async fn wait_active(&self, timeout: Duration) -> ForwardResult<u16> {
        let mut rx = self.state_rx.clone();
        let wait_fut = async {
            loop {
                let current = rx.borrow_and_update().clone();
                match current {
                    ForwardState::Active => {
                        if let Some(port) = self.bound_port() {
                            return Ok(port);
                        }
                    }
                    ForwardState::Error(msg) => return Err(ForwardError::Transport(msg)),
                    ForwardState::Stopped => return Err(ForwardError::Cancelled),
                    ForwardState::Starting | ForwardState::Reconnecting { .. } => {}
                }
                if rx.changed().await.is_err() {
                    return Err(ForwardError::Cancelled);
                }
            }
        };

        tokio::time::timeout(timeout, wait_fut).await.map_err(|_| {
            ForwardError::Transport("timed out waiting for forward activation".into())
        })?
    }
}

const DEFAULT_FORWARD_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout bounds applied to per-connection dials and SOCKS5 handshakes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardTimeouts {
    pub connect: Duration,
    pub socks5_handshake: Duration,
}

impl Default for ForwardTimeouts {
    fn default() -> Self {
        Self {
            connect: DEFAULT_FORWARD_CONNECT_TIMEOUT,
            socks5_handshake: DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT,
        }
    }
}

/// Manages active Local (`-L`), Remote (`-R`), and Dynamic SOCKS5 (`-D`) port
/// forwarding rules with atomic metrics, clean teardown, and bounded backoff
/// auto-reconnect.
pub struct ForwardManager {
    entries: Arc<RwLock<HashMap<Uuid, ManagedForward>>>,
    backoff: BackoffPolicy,
    timeouts: ForwardTimeouts,
}

impl Default for ForwardManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ForwardManager {
    /// Create a manager with the default `1s -> 2s -> ... -> 30s` backoff policy.
    pub fn new() -> Self {
        Self::with_backoff(BackoffPolicy::default())
    }

    /// Create a manager with a custom [`BackoffPolicy`].
    pub fn with_backoff(backoff: BackoffPolicy) -> Self {
        Self {
            entries: Arc::new(RwLock::new(HashMap::new())),
            backoff,
            timeouts: ForwardTimeouts::default(),
        }
    }

    /// Override per-connection dial and SOCKS5 handshake timeouts.
    pub fn with_timeouts(mut self, timeouts: ForwardTimeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    /// Return the configured reconnect backoff policy.
    pub fn backoff_policy(&self) -> BackoffPolicy {
        self.backoff
    }

    /// Return the configured per-connection timeout policy.
    pub fn timeouts(&self) -> ForwardTimeouts {
        self.timeouts
    }

    /// Start a forwarding rule backed by a pre-established [`TunnelTransport`].
    pub fn start_rule(
        &self,
        rule: ForwardRule,
        transport: Arc<dyn TunnelTransport>,
    ) -> ForwardResult<ForwardHandle> {
        let provider: Arc<dyn TransportProvider> =
            Arc::new(StaticTransportProvider::new(transport));
        self.start_rule_with_provider(rule, provider)
    }

    /// Start a forwarding rule backed by a [`TransportProvider`] invoked on
    /// startup and on every auto-reconnect attempt.
    pub fn start_rule_with_provider(
        &self,
        rule: ForwardRule,
        provider: Arc<dyn TransportProvider>,
    ) -> ForwardResult<ForwardHandle> {
        validate_rule(&rule)?;

        let rule_id = rule.id;
        let mut map = self.entries.write().expect("forward manager lock poisoned");

        if let Some(existing) = map.get(&rule_id)
            && existing.state_tx.borrow().is_running()
        {
            return Err(ForwardError::AlreadyRunning(rule_id));
        }

        let (state_tx, state_rx) = watch::channel(ForwardState::Starting);
        let bound = Arc::new(RwLock::new(BoundEndpoint::default()));
        let metrics = Arc::new(ForwardMetrics::new());
        let cancel = CancellationToken::new();

        let task_rule = rule.clone();
        let task_state_tx = state_tx.clone();
        let task_bound = Arc::clone(&bound);
        let task_metrics = Arc::clone(&metrics);
        let task_cancel = cancel.clone();
        let policy = SupervisorPolicy {
            backoff: self.backoff,
            timeouts: self.timeouts,
        };

        let task = tokio::spawn(async move {
            run_supervisor(
                task_rule,
                provider,
                policy,
                task_state_tx,
                task_bound,
                task_metrics,
                task_cancel,
            )
            .await;
        });

        map.insert(
            rule_id,
            ManagedForward {
                rule,
                state_tx,
                bound: Arc::clone(&bound),
                metrics: Arc::clone(&metrics),
                cancel: cancel.clone(),
                task: Some(task),
            },
        );

        Ok(ForwardHandle {
            rule_id,
            state_rx,
            bound,
            metrics,
            cancel,
        })
    }

    /// Stop a single rule, release its bound port / remote listener, and await
    /// full teardown.
    pub async fn stop_rule(&self, rule_id: Uuid) -> ForwardResult<()> {
        let (cancel, task, state_tx, bound) = {
            let mut map = self.entries.write().expect("forward manager lock poisoned");
            let entry = map
                .get_mut(&rule_id)
                .ok_or(ForwardError::NotFound(rule_id))?;
            (
                entry.cancel.clone(),
                entry.task.take(),
                entry.state_tx.clone(),
                Arc::clone(&entry.bound),
            )
        };

        cancel.cancel();
        if let Some(handle) = task {
            let _ = handle.await;
        }
        if let Ok(mut b) = bound.write() {
            b.addr = None;
            b.port = None;
        }
        let _ = state_tx.send_replace(ForwardState::Stopped);
        Ok(())
    }

    /// Stop and remove a rule from the manager registry.
    pub async fn remove_rule(&self, rule_id: Uuid) -> ForwardResult<()> {
        self.stop_rule(rule_id).await?;
        let mut map = self.entries.write().expect("forward manager lock poisoned");
        map.remove(&rule_id);
        Ok(())
    }

    /// Stop and remove all managed forwarding rules belonging to `host_id`, awaiting
    /// full listener shutdown and port release before returning.
    pub async fn remove_rules_for_host(&self, host_id: Uuid) -> Vec<Uuid> {
        struct StopTarget {
            rule_id: Uuid,
            cancel: CancellationToken,
            task: Option<JoinHandle<()>>,
            state_tx: watch::Sender<ForwardState>,
            bound: Arc<RwLock<BoundEndpoint>>,
        }

        let to_stop: Vec<StopTarget> = {
            let mut map = self.entries.write().expect("forward manager lock poisoned");
            let matching_ids: Vec<Uuid> = map
                .iter()
                .filter(|(_, entry)| entry.rule.host_id == host_id)
                .map(|(id, _)| *id)
                .collect();

            let mut extracted = Vec::with_capacity(matching_ids.len());
            for id in matching_ids {
                if let Some(entry) = map.get_mut(&id) {
                    entry.cancel.cancel();
                    extracted.push(StopTarget {
                        rule_id: id,
                        cancel: entry.cancel.clone(),
                        task: entry.task.take(),
                        state_tx: entry.state_tx.clone(),
                        bound: Arc::clone(&entry.bound),
                    });
                }
            }
            extracted
        };

        let mut removed_ids = Vec::with_capacity(to_stop.len());
        for target in to_stop {
            target.cancel.cancel();
            if let Some(handle) = target.task {
                let _ = handle.await;
            }
            if let Ok(mut b) = target.bound.write() {
                b.addr = None;
                b.port = None;
            }
            let _ = target.state_tx.send_replace(ForwardState::Stopped);
            removed_ids.push(target.rule_id);
        }

        if !removed_ids.is_empty() {
            let mut map = self.entries.write().expect("forward manager lock poisoned");
            for rule_id in &removed_ids {
                map.remove(rule_id);
            }
        }
        removed_ids
    }

    /// Return all managed rule IDs currently registered for `host_id`.
    pub fn rule_ids_for_host(&self, host_id: Uuid) -> Vec<Uuid> {
        let map = self.entries.read().expect("forward manager lock poisoned");
        map.iter()
            .filter(|(_, entry)| entry.rule.host_id == host_id)
            .map(|(id, _)| *id)
            .collect()
    }

    /// Stop every managed rule and await full port release / remote cancellation.
    pub async fn stop_all(&self) {
        let ids: Vec<Uuid> = {
            let map = self.entries.read().expect("forward manager lock poisoned");
            map.keys().copied().collect()
        };

        for id in ids {
            let _ = self.stop_rule(id).await;
        }
    }

    /// Read the current status snapshot for a rule.
    pub fn status(&self, rule_id: Uuid) -> Option<ForwardStatus> {
        let map = self.entries.read().expect("forward manager lock poisoned");
        map.get(&rule_id).map(entry_to_status)
    }

    /// List status snapshots for all registered rules.
    pub fn list_statuses(&self) -> Vec<ForwardStatus> {
        let map = self.entries.read().expect("forward manager lock poisoned");
        map.values().map(entry_to_status).collect()
    }

    /// Return the shared atomic metrics handle for a rule, if present.
    pub fn metrics(&self, rule_id: Uuid) -> Option<Arc<ForwardMetrics>> {
        let map = self.entries.read().expect("forward manager lock poisoned");
        map.get(&rule_id).map(|entry| Arc::clone(&entry.metrics))
    }
}

impl Drop for ForwardManager {
    fn drop(&mut self) {
        if let Ok(map) = self.entries.read() {
            for entry in map.values() {
                entry.cancel.cancel();
            }
        }
    }
}

fn entry_to_status(entry: &ManagedForward) -> ForwardStatus {
    let (bound_addr, bound_port) = entry
        .bound
        .read()
        .map(|b| (b.addr.clone(), b.port))
        .unwrap_or((None, None));
    ForwardStatus {
        rule: entry.rule.clone(),
        state: entry.state_tx.borrow().clone(),
        bound_addr,
        bound_port,
        metrics: entry.metrics.snapshot(),
    }
}

fn validate_rule(rule: &ForwardRule) -> ForwardResult<()> {
    if rule.bind_host.trim().is_empty() {
        return Err(ForwardError::InvalidRule(
            "bind_host must not be empty".to_string(),
        ));
    }

    match rule.kind {
        ForwardKind::Local | ForwardKind::Remote => {
            let target_host = rule
                .target_host
                .as_deref()
                .map(str::trim)
                .unwrap_or_default();
            if target_host.is_empty() {
                return Err(ForwardError::InvalidRule(
                    "target_host is required for local/remote forwards".to_string(),
                ));
            }
            match rule.target_port {
                Some(port) if port > 0 => {}
                _ => {
                    return Err(ForwardError::InvalidRule(
                        "target_port must be > 0 for local/remote forwards".to_string(),
                    ));
                }
            }
        }
        ForwardKind::DynamicSocks5 => {}
    }

    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct SupervisorPolicy {
    backoff: BackoffPolicy,
    timeouts: ForwardTimeouts,
}

async fn run_supervisor(
    rule: ForwardRule,
    provider: Arc<dyn TransportProvider>,
    policy: SupervisorPolicy,
    state_tx: watch::Sender<ForwardState>,
    bound: Arc<RwLock<BoundEndpoint>>,
    metrics: Arc<ForwardMetrics>,
    cancel: CancellationToken,
) {
    let mut tracker = policy.backoff.tracker();
    let timeouts = policy.timeouts;

    loop {
        if cancel.is_cancelled() {
            let _ = state_tx.send_replace(ForwardState::Stopped);
            return;
        }

        let _ = state_tx.send_replace(ForwardState::Starting);

        let transport_result = tokio::select! {
            _ = cancel.cancelled() => {
                let _ = state_tx.send_replace(ForwardState::Stopped);
                return;
            }
            res = provider.acquire() => res,
        };

        let run_result = match transport_result {
            Ok(transport) => {
                let on_active = {
                    let state_tx = state_tx.clone();
                    let bound = Arc::clone(&bound);
                    move |addr: String, port: u16| {
                        if let Ok(mut b) = bound.write() {
                            b.addr = Some(addr);
                            b.port = Some(port);
                        }
                        let _ = state_tx.send_replace(ForwardState::Active);
                    }
                };

                match rule.kind {
                    ForwardKind::Local => {
                        run_local_forward(
                            &rule,
                            transport,
                            timeouts,
                            &metrics,
                            &cancel,
                            &mut tracker,
                            on_active,
                        )
                        .await
                    }
                    ForwardKind::DynamicSocks5 => {
                        run_socks5_forward(
                            &rule,
                            transport,
                            timeouts,
                            &metrics,
                            &cancel,
                            &mut tracker,
                            on_active,
                        )
                        .await
                    }
                    ForwardKind::Remote => {
                        run_remote_forward(
                            &rule,
                            transport,
                            timeouts,
                            &metrics,
                            &cancel,
                            &mut tracker,
                            on_active,
                        )
                        .await
                    }
                }
            }
            Err(err) => Err(err),
        };

        if let Ok(mut b) = bound.write() {
            b.addr = None;
            b.port = None;
        }

        if cancel.is_cancelled() {
            let _ = state_tx.send_replace(ForwardState::Stopped);
            return;
        }

        let err_msg = match run_result {
            Ok(()) => "tunnel transport disconnected".to_string(),
            Err(ForwardError::Cancelled) => {
                let _ = state_tx.send_replace(ForwardState::Stopped);
                return;
            }
            Err(err) => err.to_string(),
        };

        if !rule.auto_reconnect {
            warn!(rule_id = %rule.id, rule_name = %rule.name, error = %err_msg, "forward rule stopped with error");
            let _ = state_tx.send_replace(ForwardState::Error(err_msg));
            return;
        }

        let (attempt, delay) = tracker.next_delay();
        let next_retry_ms = delay.as_millis().min(u64::MAX as u128) as u64;
        warn!(
            rule_id = %rule.id,
            rule_name = %rule.name,
            attempt,
            next_retry_ms,
            error = %err_msg,
            "forward rule reconnecting after backoff"
        );
        let _ = state_tx.send_replace(ForwardState::Reconnecting {
            attempt,
            next_retry_ms,
        });

        tokio::select! {
            _ = cancel.cancelled() => {
                let _ = state_tx.send_replace(ForwardState::Stopped);
                return;
            }
            _ = tokio::time::sleep(delay) => {}
        }
    }
}

async fn bind_local_listener(
    bind_host: &str,
    bind_port: u16,
) -> ForwardResult<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind((bind_host, bind_port))
        .await
        .map_err(|source| ForwardError::BindFailed {
            addr: format!("{bind_host}:{bind_port}"),
            source,
        })?;
    let local_addr = listener.local_addr()?;
    Ok((listener, local_addr))
}

async fn drain_connections(conns: &mut JoinSet<()>) {
    while conns.join_next().await.is_some() {}
}

fn reap_finished(conns: &mut JoinSet<()>) {
    while conns.try_join_next().is_some() {}
}

async fn run_local_forward<F>(
    rule: &ForwardRule,
    transport: Arc<dyn TunnelTransport>,
    timeouts: ForwardTimeouts,
    metrics: &Arc<ForwardMetrics>,
    cancel: &CancellationToken,
    tracker: &mut crate::stats::BackoffTracker,
    on_active: F,
) -> ForwardResult<()>
where
    F: FnOnce(String, u16),
{
    let target_host = rule
        .target_host
        .clone()
        .ok_or_else(|| ForwardError::InvalidRule("missing target_host".into()))?;
    let target_port = rule
        .target_port
        .ok_or_else(|| ForwardError::InvalidRule("missing target_port".into()))?;

    let (listener, local_addr) = bind_local_listener(&rule.bind_host, rule.bind_port).await?;
    tracker.reset();
    info!(
        rule_id = %rule.id,
        bind = %local_addr,
        target = %format!("{target_host}:{target_port}"),
        "local port forward active"
    );
    on_active(local_addr.ip().to_string(), local_addr.port());

    let conn_cancel = CancellationToken::new();
    let mut conns = JoinSet::new();

    let result = loop {
        reap_finished(&mut conns);
        tokio::select! {
            _ = cancel.cancelled() => {
                break Err(ForwardError::Cancelled);
            }
            _ = transport.wait_closed() => {
                break Ok(());
            }
            accepted = listener.accept() => {
                let (mut client_stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => break Err(ForwardError::Io(err)),
                };
                let _ = client_stream.set_nodelay(true);

                let transport = Arc::clone(&transport);
                let metrics = Arc::clone(metrics);
                let target_host = target_host.clone();
                let conn_cancel = conn_cancel.clone();

                conns.spawn(async move {
                    let _guard = metrics.track_connection();
                    let origin_ip = peer_addr.ip().to_string();
                    let open_res = tokio::select! {
                        _ = conn_cancel.cancelled() => return,
                        res = tokio::time::timeout(
                            timeouts.connect,
                            transport.open_direct_tcpip(
                                &target_host,
                                target_port,
                                &origin_ip,
                                peer_addr.port(),
                            ),
                        ) => res,
                    };
                    let mut upstream = match open_res {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(err)) => {
                            debug!(error = %err, "local forward upstream open failed");
                            return;
                        }
                        Err(_) => {
                            warn!(
                                target = %format!("{target_host}:{target_port}"),
                                timeout_ms = timeouts.connect.as_millis() as u64,
                                "local forward upstream connect timed out"
                            );
                            return;
                        }
                    };

                    tokio::select! {
                        _ = conn_cancel.cancelled() => {}
                        relay_res = relay_bidirectional(&mut client_stream, &mut upstream, &metrics) => {
                            if let Err(err) = relay_res {
                                debug!(error = %err, "local forward relay ended with error");
                            }
                        }
                    }
                });
            }
        }
    };

    drop(listener);
    conn_cancel.cancel();
    drain_connections(&mut conns).await;
    result
}

async fn run_socks5_forward<F>(
    rule: &ForwardRule,
    transport: Arc<dyn TunnelTransport>,
    timeouts: ForwardTimeouts,
    metrics: &Arc<ForwardMetrics>,
    cancel: &CancellationToken,
    tracker: &mut crate::stats::BackoffTracker,
    on_active: F,
) -> ForwardResult<()>
where
    F: FnOnce(String, u16),
{
    let (listener, local_addr) = bind_local_listener(&rule.bind_host, rule.bind_port).await?;
    tracker.reset();
    info!(
        rule_id = %rule.id,
        bind = %local_addr,
        "dynamic SOCKS5 forward active"
    );
    on_active(local_addr.ip().to_string(), local_addr.port());

    let conn_cancel = CancellationToken::new();
    let mut conns = JoinSet::new();

    let result = loop {
        reap_finished(&mut conns);
        tokio::select! {
            _ = cancel.cancelled() => {
                break Err(ForwardError::Cancelled);
            }
            _ = transport.wait_closed() => {
                break Ok(());
            }
            accepted = listener.accept() => {
                let (mut client_stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => break Err(ForwardError::Io(err)),
                };
                let _ = client_stream.set_nodelay(true);

                let transport = Arc::clone(&transport);
                let metrics = Arc::clone(metrics);
                let conn_cancel = conn_cancel.clone();

                conns.spawn(async move {
                    let _guard = metrics.track_connection();
                    let target = tokio::select! {
                        _ = conn_cancel.cancelled() => return,
                        res = tokio::time::timeout(
                            timeouts.socks5_handshake,
                            negotiate_socks5(&mut client_stream),
                        ) => res,
                    };
                    let (target_host, target_port) = match target {
                        Ok(Ok(pair)) => pair,
                        Ok(Err(err)) => {
                            debug!(error = %err, "socks5 handshake failed");
                            return;
                        }
                        Err(_) => {
                            warn!(
                                peer = %peer_addr,
                                timeout_ms = timeouts.socks5_handshake.as_millis() as u64,
                                "socks5 handshake timed out"
                            );
                            return;
                        }
                    };

                    let origin_ip = peer_addr.ip().to_string();
                    let open_res = tokio::select! {
                        _ = conn_cancel.cancelled() => return,
                        res = tokio::time::timeout(
                            timeouts.connect,
                            transport.open_direct_tcpip(
                                &target_host,
                                target_port,
                                &origin_ip,
                                peer_addr.port(),
                            ),
                        ) => res,
                    };

                    let mut upstream = match open_res {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(err)) => {
                            debug!(
                                target = %format!("{target_host}:{target_port}"),
                                error = %err,
                                "socks5 upstream dial failed"
                            );
                            let code = match err {
                                ForwardError::Io(ref io_err)
                                    if io_err.kind() == std::io::ErrorKind::ConnectionRefused =>
                                {
                                    REP_CONNECTION_REFUSED
                                }
                                _ => REP_GENERAL_FAILURE,
                            };
                            let _ = send_socks5_reply(&mut client_stream, code, local_addr).await;
                            return;
                        }
                        Err(_) => {
                            warn!(
                                target = %format!("{target_host}:{target_port}"),
                                timeout_ms = timeouts.connect.as_millis() as u64,
                                "socks5 upstream connect timed out"
                            );
                            let _ = send_socks5_reply(
                                &mut client_stream,
                                REP_GENERAL_FAILURE,
                                local_addr,
                            )
                            .await;
                            return;
                        }
                    };

                    if let Err(err) =
                        send_socks5_reply(&mut client_stream, REP_SUCCEEDED, local_addr).await
                    {
                        debug!(error = %err, "failed to send socks5 success reply");
                        return;
                    }

                    tokio::select! {
                        _ = conn_cancel.cancelled() => {}
                        relay_res = relay_bidirectional(&mut client_stream, &mut upstream, &metrics) => {
                            if let Err(err) = relay_res {
                                debug!(error = %err, "socks5 relay ended with error");
                            }
                        }
                    }
                });
            }
        }
    };

    drop(listener);
    conn_cancel.cancel();
    drain_connections(&mut conns).await;
    result
}

async fn run_remote_forward<F>(
    rule: &ForwardRule,
    transport: Arc<dyn TunnelTransport>,
    timeouts: ForwardTimeouts,
    metrics: &Arc<ForwardMetrics>,
    cancel: &CancellationToken,
    tracker: &mut crate::stats::BackoffTracker,
    on_active: F,
) -> ForwardResult<()>
where
    F: FnOnce(String, u16),
{
    let target_host = rule
        .target_host
        .clone()
        .ok_or_else(|| ForwardError::InvalidRule("missing target_host".into()))?;
    let target_port = rule
        .target_port
        .ok_or_else(|| ForwardError::InvalidRule("missing target_port".into()))?;

    let bound_port = transport
        .request_tcpip_forward(&rule.bind_host, rule.bind_port)
        .await?;
    tracker.reset();
    info!(
        rule_id = %rule.id,
        remote_bind = %format!("{}:{bound_port}", rule.bind_host),
        local_target = %format!("{target_host}:{target_port}"),
        "remote port forward active"
    );
    on_active(rule.bind_host.clone(), bound_port);

    let conn_cancel = CancellationToken::new();
    let mut conns = JoinSet::new();

    let result = loop {
        reap_finished(&mut conns);
        tokio::select! {
            _ = cancel.cancelled() => {
                break Err(ForwardError::Cancelled);
            }
            _ = transport.wait_closed() => {
                break Ok(());
            }
            incoming = transport.accept_forwarded_tcpip(&rule.bind_host, bound_port) => {
                let mut forwarded = match incoming {
                    Ok(conn) => conn,
                    Err(err) => break Err(err),
                };

                let metrics = Arc::clone(metrics);
                let target_host = target_host.clone();
                let conn_cancel = conn_cancel.clone();

                conns.spawn(async move {
                    let _guard = metrics.track_connection();
                    let dial_res = tokio::select! {
                        _ = conn_cancel.cancelled() => return,
                        res = tokio::time::timeout(
                            timeouts.connect,
                            TcpStream::connect((target_host.as_str(), target_port)),
                        ) => res,
                    };
                    let mut local_stream = match dial_res {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(err)) => {
                            debug!(
                                target = %format!("{target_host}:{target_port}"),
                                error = %err,
                                "remote forward local dial failed"
                            );
                            return;
                        }
                        Err(_) => {
                            warn!(
                                target = %format!("{target_host}:{target_port}"),
                                timeout_ms = timeouts.connect.as_millis() as u64,
                                "remote forward local dial timed out"
                            );
                            return;
                        }
                    };
                    let _ = local_stream.set_nodelay(true);

                    tokio::select! {
                        _ = conn_cancel.cancelled() => {}
                        relay_res = relay_bidirectional(&mut local_stream, &mut forwarded.stream, &metrics) => {
                            if let Err(err) = relay_res {
                                debug!(error = %err, "remote forward relay ended with error");
                            }
                        }
                    }
                });
            }
        }
    };

    conn_cancel.cancel();
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        transport.cancel_tcpip_forward(&rule.bind_host, bound_port),
    )
    .await;
    drain_connections(&mut conns).await;
    result
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::time::Instant;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc};

    use super::*;
    use crate::socks5::{ATYP_DOMAIN, ATYP_IPV4, AUTH_NO_ACCEPTABLE, SOCKS_VERSION};
    use crate::transport::{BoxFuture, BoxedStream, ForwardedConnection, box_stream};

    /// Spawn a real TCP echo server on `127.0.0.1:0` and return its bound address.
    async fn spawn_echo_server() -> (SocketAddr, CancellationToken) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = loop_cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((mut stream, _)) = res else { break };
                        tokio::spawn(async move {
                            let mut buf = [0u8; 4096];
                            loop {
                                match stream.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if stream.write_all(&buf[..n]).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });

        (addr, cancel)
    }

    type RemoteListenerEntry = (
        CancellationToken,
        Arc<AsyncMutex<mpsc::Receiver<ForwardedConnection>>>,
    );

    /// Real loopback TCP transport implementing `TunnelTransport` without needing
    /// an external SSH daemon.
    struct LoopbackTransport {
        remote_listeners: AsyncMutex<HashMap<(String, u16), RemoteListenerEntry>>,
        cancelled_remotes: AsyncMutex<Vec<(String, u16)>>,
        closed: AtomicBool,
        closed_notify: Notify,
    }

    impl LoopbackTransport {
        fn new() -> Self {
            Self {
                remote_listeners: AsyncMutex::new(HashMap::new()),
                cancelled_remotes: AsyncMutex::new(Vec::new()),
                closed: AtomicBool::new(false),
                closed_notify: Notify::new(),
            }
        }

        fn trigger_disconnect(&self) {
            self.closed.store(true, Ordering::SeqCst);
            self.closed_notify.notify_waiters();
        }

        fn reset_connection(&self) {
            self.closed.store(false, Ordering::SeqCst);
        }
    }

    impl TunnelTransport for LoopbackTransport {
        fn open_direct_tcpip<'a>(
            &'a self,
            target_host: &'a str,
            target_port: u16,
            _origin_ip: &'a str,
            _origin_port: u16,
        ) -> BoxFuture<'a, ForwardResult<BoxedStream>> {
            let host = target_host.to_string();
            Box::pin(async move {
                let resolved_host = if host == "echo.local" {
                    "127.0.0.1".to_string()
                } else {
                    host
                };
                let stream = TcpStream::connect((resolved_host.as_str(), target_port)).await?;
                let _ = stream.set_nodelay(true);
                Ok(box_stream(stream))
            })
        }

        fn request_tcpip_forward<'a>(
            &'a self,
            bind_address: &'a str,
            bind_port: u16,
        ) -> BoxFuture<'a, ForwardResult<u16>> {
            let bind_addr = bind_address.to_string();
            Box::pin(async move {
                let listener = TcpListener::bind((bind_addr.as_str(), bind_port))
                    .await
                    .map_err(|source| ForwardError::BindFailed {
                        addr: format!("{bind_addr}:{bind_port}"),
                        source,
                    })?;
                let actual_port = listener.local_addr()?.port();
                let (tx, rx) = mpsc::channel(32);
                let stop = CancellationToken::new();
                let task_stop = stop.clone();
                let task_addr = bind_addr.clone();

                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = task_stop.cancelled() => break,
                            res = listener.accept() => {
                                let Ok((stream, peer)) = res else { break };
                                let conn = ForwardedConnection {
                                    connected_address: task_addr.clone(),
                                    connected_port: actual_port,
                                    origin_address: peer.ip().to_string(),
                                    origin_port: peer.port(),
                                    stream: box_stream(stream),
                                };
                                if tx.send(conn).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });

                self.remote_listeners.lock().await.insert(
                    (bind_addr, actual_port),
                    (stop, Arc::new(AsyncMutex::new(rx))),
                );
                Ok(actual_port)
            })
        }

        fn cancel_tcpip_forward<'a>(
            &'a self,
            bind_address: &'a str,
            bind_port: u16,
        ) -> BoxFuture<'a, ForwardResult<()>> {
            let key = (bind_address.to_string(), bind_port);
            Box::pin(async move {
                if let Some((stop, _)) = self.remote_listeners.lock().await.remove(&key) {
                    stop.cancel();
                }
                self.cancelled_remotes.lock().await.push(key);
                Ok(())
            })
        }

        fn accept_forwarded_tcpip<'a>(
            &'a self,
            bind_address: &'a str,
            bind_port: u16,
        ) -> BoxFuture<'a, ForwardResult<ForwardedConnection>> {
            let key = (bind_address.to_string(), bind_port);
            Box::pin(async move {
                let rx_handle = {
                    let map = self.remote_listeners.lock().await;
                    map.get(&key).map(|(_, rx)| Arc::clone(rx))
                };
                let Some(rx_handle) = rx_handle else {
                    return Err(ForwardError::Transport(format!(
                        "no remote forward listener bound on {}:{}",
                        key.0, key.1
                    )));
                };
                let mut rx = rx_handle.lock().await;
                rx.recv()
                    .await
                    .ok_or_else(|| ForwardError::Transport("remote forward listener closed".into()))
            })
        }

        fn wait_closed(&self) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                if self.closed.load(Ordering::SeqCst) {
                    return;
                }
                self.closed_notify.notified().await;
            })
        }
    }

    #[tokio::test]
    async fn local_forward_echo_byte_accounting_and_port_release() {
        let (echo_addr, echo_stop) = spawn_echo_server().await;
        let transport = Arc::new(LoopbackTransport::new());
        let manager = ForwardManager::new();

        let rule = ForwardRule::new_local(
            Uuid::new_v4(),
            "Local Echo",
            "127.0.0.1",
            0,
            "127.0.0.1",
            echo_addr.port(),
        );
        let rule_id = rule.id;

        let handle = manager.start_rule(rule, transport).unwrap();
        let bound_port = handle.wait_active(Duration::from_secs(2)).await.unwrap();

        let payload = b"hello local forward 1234567890!";
        let mut client = TcpStream::connect(("127.0.0.1", bound_port)).await.unwrap();
        client.write_all(payload).await.unwrap();

        let mut response = vec![0u8; payload.len()];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(response, payload);
        drop(client);

        // Give the connection task a moment to finish draining EOF.
        tokio::time::sleep(Duration::from_millis(40)).await;
        let snap = handle.metrics().snapshot();
        assert_eq!(snap.bytes_tx, payload.len() as u64);
        assert_eq!(snap.bytes_rx, payload.len() as u64);
        assert_eq!(snap.total_connections, 1);
        assert_eq!(snap.active_connections, 0);

        // Stop rule and verify the OS port is cleanly released.
        manager.stop_rule(rule_id).await.unwrap();
        assert_eq!(
            manager.status(rule_id).unwrap().state,
            ForwardState::Stopped
        );

        let rebind = TcpListener::bind(("127.0.0.1", bound_port)).await;
        assert!(
            rebind.is_ok(),
            "local port {bound_port} was not released after stop_rule"
        );
        drop(rebind);
        echo_stop.cancel();
    }

    #[tokio::test]
    async fn dynamic_socks5_ipv4_domain_and_invalid_auth_rejection() {
        let (echo_addr, echo_stop) = spawn_echo_server().await;
        let transport = Arc::new(LoopbackTransport::new());
        let manager = ForwardManager::new();

        let rule = ForwardRule::new_socks5(Uuid::new_v4(), "SOCKS5 Proxy", "127.0.0.1", 0);
        let rule_id = rule.id;

        let handle = manager.start_rule(rule, transport).unwrap();
        let socks_port = handle.wait_active(Duration::from_secs(2)).await.unwrap();

        // 1. IPv4 CONNECT
        {
            let mut client = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
            client.write_all(&[SOCKS_VERSION, 1, 0x00]).await.unwrap();
            let mut auth_rep = [0u8; 2];
            client.read_exact(&mut auth_rep).await.unwrap();
            assert_eq!(auth_rep, [SOCKS_VERSION, 0x00]);

            let port_bytes = echo_addr.port().to_be_bytes();
            client
                .write_all(&[
                    SOCKS_VERSION,
                    0x01,
                    0x00,
                    ATYP_IPV4,
                    127,
                    0,
                    0,
                    1,
                    port_bytes[0],
                    port_bytes[1],
                ])
                .await
                .unwrap();

            let mut rep = [0u8; 10];
            client.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], REP_SUCCEEDED);

            let msg = b"socks5-ipv4-payload";
            client.write_all(msg).await.unwrap();
            let mut echoed = vec![0u8; msg.len()];
            client.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, msg);
        }

        // 2. Domain Name CONNECT ("echo.local" resolved by loopback transport to 127.0.0.1)
        {
            let mut client = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
            client.write_all(&[SOCKS_VERSION, 1, 0x00]).await.unwrap();
            let mut auth_rep = [0u8; 2];
            client.read_exact(&mut auth_rep).await.unwrap();
            assert_eq!(auth_rep, [SOCKS_VERSION, 0x00]);

            let domain = b"echo.local";
            let mut req = vec![SOCKS_VERSION, 0x01, 0x00, ATYP_DOMAIN, domain.len() as u8];
            req.extend_from_slice(domain);
            req.extend_from_slice(&echo_addr.port().to_be_bytes());
            client.write_all(&req).await.unwrap();

            let mut rep = [0u8; 10];
            client.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], REP_SUCCEEDED);

            let msg = b"socks5-domain-payload";
            client.write_all(msg).await.unwrap();
            let mut echoed = vec![0u8; msg.len()];
            client.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, msg);
        }

        // 3. Invalid auth rejection (only USERNAME/PASSWORD 0x02 offered)
        {
            let mut client = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
            client.write_all(&[SOCKS_VERSION, 1, 0x02]).await.unwrap();
            let mut auth_rep = [0u8; 2];
            client.read_exact(&mut auth_rep).await.unwrap();
            assert_eq!(auth_rep, [SOCKS_VERSION, AUTH_NO_ACCEPTABLE]);
        }

        tokio::time::sleep(Duration::from_millis(40)).await;
        let snap = handle.metrics().snapshot();
        assert_eq!(
            snap.bytes_tx,
            (b"socks5-ipv4-payload".len() + b"socks5-domain-payload".len()) as u64
        );
        assert_eq!(snap.bytes_rx, snap.bytes_tx);
        assert_eq!(snap.total_connections, 3);
        assert_eq!(snap.active_connections, 0);

        manager.stop_rule(rule_id).await.unwrap();
        echo_stop.cancel();
    }

    #[tokio::test]
    async fn remote_forward_echo_and_clean_cancel() {
        let (echo_addr, echo_stop) = spawn_echo_server().await;
        let transport = Arc::new(LoopbackTransport::new());
        let manager = ForwardManager::new();

        let rule = ForwardRule::new_remote(
            Uuid::new_v4(),
            "Remote Echo",
            "127.0.0.1",
            0,
            "127.0.0.1",
            echo_addr.port(),
        );
        let rule_id = rule.id;

        let handle = manager
            .start_rule(rule, Arc::clone(&transport) as Arc<dyn TunnelTransport>)
            .unwrap();
        let remote_port = handle.wait_active(Duration::from_secs(2)).await.unwrap();

        let mut remote_client = TcpStream::connect(("127.0.0.1", remote_port))
            .await
            .unwrap();
        let payload = b"remote-forwarded-bytes";
        remote_client.write_all(payload).await.unwrap();

        let mut echoed = vec![0u8; payload.len()];
        remote_client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        drop(remote_client);

        tokio::time::sleep(Duration::from_millis(40)).await;
        let snap = handle.metrics().snapshot();
        assert_eq!(snap.bytes_tx, payload.len() as u64);
        assert_eq!(snap.bytes_rx, payload.len() as u64);
        assert_eq!(snap.total_connections, 1);

        manager.stop_rule(rule_id).await.unwrap();

        let cancelled = transport.cancelled_remotes.lock().await;
        assert!(
            cancelled.contains(&("127.0.0.1".to_string(), remote_port)),
            "expected cancel_tcpip_forward to be invoked on stop"
        );
        echo_stop.cancel();
    }

    struct FlakyTransportProvider {
        calls: AtomicU32,
        fail_first: u32,
        inner: Arc<LoopbackTransport>,
    }

    impl TransportProvider for FlakyTransportProvider {
        fn acquire(&self) -> BoxFuture<'_, ForwardResult<Arc<dyn TunnelTransport>>> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let fail_first = self.fail_first;
            let inner = Arc::clone(&self.inner);
            Box::pin(async move {
                if n <= fail_first {
                    Err(ForwardError::Transport(format!("transient failure #{n}")))
                } else {
                    inner.reset_connection();
                    Ok(inner as Arc<dyn TunnelTransport>)
                }
            })
        }
    }

    #[tokio::test]
    async fn auto_reconnect_applies_exponential_backoff_and_recovers() {
        let (echo_addr, echo_stop) = spawn_echo_server().await;
        let inner = Arc::new(LoopbackTransport::new());
        let provider = Arc::new(FlakyTransportProvider {
            calls: AtomicU32::new(0),
            fail_first: 2,
            inner: Arc::clone(&inner),
        });

        let backoff = BackoffPolicy::new(Duration::from_millis(30), Duration::from_millis(120));
        let manager = ForwardManager::with_backoff(backoff);

        let mut rule = ForwardRule::new_local(
            Uuid::new_v4(),
            "Reconnectable",
            "127.0.0.1",
            0,
            "127.0.0.1",
            echo_addr.port(),
        );
        rule.auto_reconnect = true;
        let rule_id = rule.id;

        let started = Instant::now();
        let handle = manager
            .start_rule_with_provider(rule, provider.clone())
            .unwrap();

        // Watch state transitions to observe Reconnecting { attempt: 1 } and { attempt: 2 }.
        let mut rx = handle.subscribe_state();
        let mut seen_attempts = Vec::new();
        loop {
            let st = rx.borrow_and_update().clone();
            if let ForwardState::Reconnecting {
                attempt,
                next_retry_ms,
            } = st
            {
                seen_attempts.push((attempt, next_retry_ms));
            } else if st == ForwardState::Active {
                break;
            }
            rx.changed().await.unwrap();
        }

        let elapsed = started.elapsed();
        // Two failures => 30ms + 60ms = 90ms minimum total backoff.
        assert!(
            elapsed >= Duration::from_millis(80),
            "expected backoff >= 80ms, got {elapsed:?}"
        );
        assert!(seen_attempts.contains(&(1, 30)));
        assert!(seen_attempts.contains(&(2, 60)));
        assert_eq!(provider.calls.load(Ordering::SeqCst), 3);

        // Now trigger a mid-flight disconnect and ensure it re-acquires cleanly and still forwards traffic.
        inner.trigger_disconnect();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(provider.calls.load(Ordering::SeqCst) >= 4);
        let recovered_port = handle.wait_active(Duration::from_secs(2)).await.unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", recovered_port))
            .await
            .unwrap();
        client.write_all(b"after-reconnect").await.unwrap();
        let mut buf = [0u8; 15];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"after-reconnect");

        manager.stop_rule(rule_id).await.unwrap();
        echo_stop.cancel();
    }

    #[tokio::test]
    async fn ssh_session_end_to_end_local_socks5_and_remote_forwards() {
        use terratty_core::SecretString;
        use terratty_ssh::test_harness::{TestServerConfig, TestSshServer};
        use terratty_ssh::{
            HostKeyDecision, KnownHostsStore, SshAuthMethod, SshConnectConfig, SshSession,
        };

        use crate::transport::SshTunnelTransport;

        let server = TestSshServer::start(TestServerConfig::new().with_password("tester", "pass"))
            .await
            .expect("start test ssh server");

        let accept_once: terratty_ssh::HostKeyVerifierFn =
            Arc::new(|_challenge| Box::pin(async { HostKeyDecision::AcceptOnce }));
        let cfg = SshConnectConfig::new(server.host(), server.port(), "tester")
            .with_auth(vec![SshAuthMethod::Password(SecretString::new("pass"))])
            .with_known_hosts(KnownHostsStore::empty())
            .with_host_key_verifier(accept_once);

        let session = SshSession::connect(cfg).await.expect("ssh connect");
        let transport: Arc<dyn TunnelTransport> =
            Arc::new(SshTunnelTransport::new(session.clone()));

        let (echo_addr, echo_stop) = spawn_echo_server().await;
        let manager = ForwardManager::new();

        // 1. LocalForward (-L) over real SSH direct-tcpip
        let local_rule = ForwardRule::new_local(
            Uuid::new_v4(),
            "SSH Local",
            "127.0.0.1",
            0,
            "127.0.0.1",
            echo_addr.port(),
        );
        let local_handle = manager
            .start_rule(local_rule, Arc::clone(&transport))
            .unwrap();
        let local_port = local_handle
            .wait_active(Duration::from_secs(3))
            .await
            .unwrap();
        {
            let mut client = TcpStream::connect(("127.0.0.1", local_port)).await.unwrap();
            let msg = b"ssh-local-forward-ok";
            client.write_all(msg).await.unwrap();
            let mut buf = vec![0u8; msg.len()];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, msg);
        }

        // 2. DynamicSocks5 (-D) over real SSH direct-tcpip
        let socks_rule = ForwardRule::new_socks5(Uuid::new_v4(), "SSH SOCKS5", "127.0.0.1", 0);
        let socks_handle = manager
            .start_rule(socks_rule, Arc::clone(&transport))
            .unwrap();
        let socks_port = socks_handle
            .wait_active(Duration::from_secs(3))
            .await
            .unwrap();
        {
            let mut client = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
            client.write_all(&[SOCKS_VERSION, 1, 0x00]).await.unwrap();
            let mut auth_rep = [0u8; 2];
            client.read_exact(&mut auth_rep).await.unwrap();
            assert_eq!(auth_rep, [SOCKS_VERSION, 0x00]);

            let p = echo_addr.port().to_be_bytes();
            client
                .write_all(&[
                    SOCKS_VERSION,
                    0x01,
                    0x00,
                    ATYP_IPV4,
                    127,
                    0,
                    0,
                    1,
                    p[0],
                    p[1],
                ])
                .await
                .unwrap();
            let mut rep = [0u8; 10];
            client.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], REP_SUCCEEDED);

            let msg = b"ssh-socks5-forward-ok";
            client.write_all(msg).await.unwrap();
            let mut buf = vec![0u8; msg.len()];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, msg);
        }

        // 3. RemoteForward (-R) over real SSH tcpip-forward + forwarded-tcpip
        let remote_rule = ForwardRule::new_remote(
            Uuid::new_v4(),
            "SSH Remote",
            "127.0.0.1",
            0,
            "127.0.0.1",
            echo_addr.port(),
        );
        let remote_handle = manager
            .start_rule(remote_rule, Arc::clone(&transport))
            .unwrap();
        let remote_port = remote_handle
            .wait_active(Duration::from_secs(3))
            .await
            .unwrap();
        {
            let mut client = TcpStream::connect(("127.0.0.1", remote_port))
                .await
                .unwrap();
            let msg = b"ssh-remote-forward-ok";
            client.write_all(msg).await.unwrap();
            let mut buf = vec![0u8; msg.len()];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, msg);
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(local_handle.metrics().bytes_tx(), 20);
        assert_eq!(local_handle.metrics().bytes_rx(), 20);
        assert_eq!(socks_handle.metrics().bytes_tx(), 21);
        assert_eq!(socks_handle.metrics().bytes_rx(), 21);
        assert_eq!(remote_handle.metrics().bytes_tx(), 21);
        assert_eq!(remote_handle.metrics().bytes_rx(), 21);

        manager.stop_all().await;
        session.disconnect().await.unwrap();
        echo_stop.cancel();
    }

    #[tokio::test]
    async fn remove_rules_for_host_stops_only_target_host_and_releases_ports() {
        let (echo_addr, echo_stop) = spawn_echo_server().await;
        let transport = Arc::new(LoopbackTransport::new());
        let manager = ForwardManager::new();

        let host_a = Uuid::new_v4();
        let host_b = Uuid::new_v4();

        let rule_a1 = ForwardRule::new_local(
            host_a,
            "Host A Tunnel 1",
            "127.0.0.1",
            0,
            "127.0.0.1",
            echo_addr.port(),
        );
        let rule_a2 = ForwardRule::new_local(
            host_a,
            "Host A Tunnel 2",
            "127.0.0.1",
            0,
            "127.0.0.1",
            echo_addr.port(),
        );
        let rule_b = ForwardRule::new_local(
            host_b,
            "Host B Tunnel",
            "127.0.0.1",
            0,
            "127.0.0.1",
            echo_addr.port(),
        );
        let id_a1 = rule_a1.id;
        let id_a2 = rule_a2.id;
        let id_b = rule_b.id;

        let handle_a1 = manager
            .start_rule(rule_a1, Arc::clone(&transport) as Arc<dyn TunnelTransport>)
            .unwrap();
        let handle_a2 = manager
            .start_rule(rule_a2, Arc::clone(&transport) as Arc<dyn TunnelTransport>)
            .unwrap();
        let handle_b = manager
            .start_rule(rule_b, Arc::clone(&transport) as Arc<dyn TunnelTransport>)
            .unwrap();

        let port_a1 = handle_a1.wait_active(Duration::from_secs(2)).await.unwrap();
        let port_a2 = handle_a2.wait_active(Duration::from_secs(2)).await.unwrap();
        let port_b = handle_b.wait_active(Duration::from_secs(2)).await.unwrap();

        // Confirm ports are actively bound before removing host A's rules.
        assert!(TcpListener::bind(("127.0.0.1", port_a1)).await.is_err());
        assert!(TcpListener::bind(("127.0.0.1", port_a2)).await.is_err());
        assert!(TcpListener::bind(("127.0.0.1", port_b)).await.is_err());

        let removed = manager.remove_rules_for_host(host_a).await;
        assert_eq!(removed.len(), 2);
        assert!(removed.contains(&id_a1));
        assert!(removed.contains(&id_a2));
        assert!(manager.status(id_a1).is_none());
        assert!(manager.status(id_a2).is_none());

        // Host A ports must be immediately released and bindable.
        let rebind_a1 = TcpListener::bind(("127.0.0.1", port_a1)).await;
        let rebind_a2 = TcpListener::bind(("127.0.0.1", port_a2)).await;
        assert!(
            rebind_a1.is_ok(),
            "port {port_a1} still bound after remove_rules_for_host"
        );
        assert!(
            rebind_a2.is_ok(),
            "port {port_a2} still bound after remove_rules_for_host"
        );
        drop(rebind_a1);
        drop(rebind_a2);

        // Host B's forward must remain unaffected and pass traffic.
        assert_eq!(manager.status(id_b).unwrap().state, ForwardState::Active);
        let mut client_b = TcpStream::connect(("127.0.0.1", port_b)).await.unwrap();
        client_b.write_all(b"host-b-alive").await.unwrap();
        let mut buf = [0u8; 12];
        client_b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"host-b-alive");
        drop(client_b);

        manager.stop_all().await;
        echo_stop.cancel();
    }

    #[tokio::test]
    async fn ssh_transport_provider_reestablishes_dropped_ssh_session_and_forwards_traffic() {
        use std::sync::RwLock as StdRwLock;

        use terratty_core::SecretString;
        use terratty_ssh::test_harness::{TestServerConfig, TestSshServer};
        use terratty_ssh::{
            HostKeyDecision, KnownHostsStore, SshAuthMethod, SshConnectConfig, SshSession,
        };

        use crate::transport::SshTransportProvider;

        let server = TestSshServer::start(TestServerConfig::new().with_password("tester", "pass"))
            .await
            .expect("start test ssh server");
        let (echo_addr, echo_stop) = spawn_echo_server().await;

        let server_host = server.host().to_string();
        let server_port = server.port();
        let make_cfg = move || {
            let accept_once: terratty_ssh::HostKeyVerifierFn =
                Arc::new(|_challenge| Box::pin(async { HostKeyDecision::AcceptOnce }));
            Ok(
                SshConnectConfig::new(server_host.clone(), server_port, "tester")
                    .with_auth(vec![SshAuthMethod::Password(SecretString::new("pass"))])
                    .with_known_hosts(KnownHostsStore::empty())
                    .with_host_key_verifier(accept_once),
            )
        };

        // Pre-establish initial SSH session, mirroring desktop reuse of an active host session.
        let initial_session = SshSession::connect(make_cfg().unwrap())
            .await
            .expect("initial ssh connect");
        let shared_session: Arc<StdRwLock<Option<SshSession>>> =
            Arc::new(StdRwLock::new(Some(initial_session.clone())));
        let reconnect_count = Arc::new(AtomicU32::new(0));

        let lookup_slot = Arc::clone(&shared_session);
        let update_slot = Arc::clone(&shared_session);
        let counter = Arc::clone(&reconnect_count);

        let provider: Arc<dyn TransportProvider> = Arc::new(
            SshTransportProvider::new(Arc::new(make_cfg))
                .with_live_session_lookup(Arc::new(move || {
                    lookup_slot
                        .read()
                        .ok()
                        .and_then(|g| g.clone())
                        .filter(SshSession::is_connected)
                }))
                .with_on_connected(Arc::new(move |new_session| {
                    if let Ok(mut g) = update_slot.write() {
                        *g = Some(new_session);
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                })),
        );

        // Reserve a free explicit local port so the same endpoint is used before and after reconnect.
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fixed_port = probe.local_addr().unwrap().port();
        drop(probe);

        let manager = ForwardManager::with_backoff(BackoffPolicy::new(
            Duration::from_millis(25),
            Duration::from_millis(100),
        ));
        let mut rule = ForwardRule::new_local(
            Uuid::new_v4(),
            "SSH Reconnect Local",
            "127.0.0.1",
            fixed_port,
            "127.0.0.1",
            echo_addr.port(),
        );
        rule.auto_reconnect = true;

        let handle = manager.start_rule_with_provider(rule, provider).unwrap();
        let bound_port = handle.wait_active(Duration::from_secs(3)).await.unwrap();
        assert_eq!(bound_port, fixed_port);
        assert_eq!(reconnect_count.load(Ordering::SeqCst), 0);

        // 1. First transfer over original SSH session succeeds.
        {
            let mut client = TcpStream::connect(("127.0.0.1", fixed_port)).await.unwrap();
            let msg = b"before-ssh-drop";
            client.write_all(msg).await.unwrap();
            let mut buf = vec![0u8; msg.len()];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, msg);
        }

        // 2. Kill the original SSH session.
        initial_session.disconnect().await.unwrap();
        assert!(!initial_session.is_connected());

        // Wait for provider to dial a fresh session and rule to return to Active.
        let deadline = Instant::now() + Duration::from_secs(5);
        while reconnect_count.load(Ordering::SeqCst) == 0 {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for SshTransportProvider to reconnect"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let recovered_port = handle.wait_active(Duration::from_secs(3)).await.unwrap();
        assert_eq!(recovered_port, fixed_port);

        // 3. Subsequent transfer through the exact same rule succeeds over the new session.
        {
            let mut client = TcpStream::connect(("127.0.0.1", fixed_port)).await.unwrap();
            let msg = b"after-ssh-reconnect-ok";
            client.write_all(msg).await.unwrap();
            let mut buf = vec![0u8; msg.len()];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, msg);
        }

        manager.stop_all().await;
        if let Some(sess) = shared_session.read().ok().and_then(|g| g.clone()) {
            let _ = sess.disconnect().await;
        }
        echo_stop.cancel();
    }

    struct HangingDialTransport {
        closed: Notify,
    }

    impl HangingDialTransport {
        fn new() -> Self {
            Self {
                closed: Notify::new(),
            }
        }
    }

    impl TunnelTransport for HangingDialTransport {
        fn open_direct_tcpip<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
            _originator_ip: &'a str,
            _originator_port: u16,
        ) -> BoxFuture<'a, ForwardResult<BoxedStream>> {
            Box::pin(async {
                std::future::pending::<()>().await;
                unreachable!()
            })
        }

        fn request_tcpip_forward<'a>(
            &'a self,
            _bind_host: &'a str,
            _bind_port: u16,
        ) -> BoxFuture<'a, ForwardResult<u16>> {
            Box::pin(async { Ok(0) })
        }

        fn accept_forwarded_tcpip<'a>(
            &'a self,
            _bind_host: &'a str,
            _bind_port: u16,
        ) -> BoxFuture<'a, ForwardResult<ForwardedConnection>> {
            Box::pin(async {
                std::future::pending::<()>().await;
                unreachable!()
            })
        }

        fn cancel_tcpip_forward<'a>(
            &'a self,
            _bind_host: &'a str,
            _bind_port: u16,
        ) -> BoxFuture<'a, ForwardResult<()>> {
            Box::pin(async { Ok(()) })
        }

        fn wait_closed(&self) -> BoxFuture<'_, ()> {
            Box::pin(async { self.closed.notified().await })
        }
    }

    #[tokio::test]
    async fn local_forward_upstream_open_times_out_and_releases_connection() {
        let manager = ForwardManager::new().with_timeouts(ForwardTimeouts {
            connect: Duration::from_millis(80),
            socks5_handshake: Duration::from_millis(80),
        });
        let transport: Arc<dyn TunnelTransport> = Arc::new(HangingDialTransport::new());
        let rule = ForwardRule::new_local(
            Uuid::new_v4(),
            "Local Timeout Guard",
            "127.0.0.1",
            0,
            "127.0.0.1",
            9999,
        );
        let handle = manager.start_rule(rule, transport).unwrap();
        let port = handle.wait_active(Duration::from_secs(2)).await.unwrap();

        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut buf = [0u8; 16];
        let read_res = tokio::time::timeout(Duration::from_secs(1), client.read(&mut buf))
            .await
            .expect("client must observe EOF after upstream connect timeout")
            .unwrap();
        assert_eq!(read_res, 0);

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(handle.metrics().snapshot().active_connections, 0);
        manager.stop_all().await;
    }

    #[tokio::test]
    async fn socks5_stalled_handshake_times_out_and_releases_connection() {
        let manager = ForwardManager::new().with_timeouts(ForwardTimeouts {
            connect: Duration::from_millis(80),
            socks5_handshake: Duration::from_millis(80),
        });
        let transport: Arc<dyn TunnelTransport> = Arc::new(HangingDialTransport::new());
        let rule = ForwardRule::new_socks5(Uuid::new_v4(), "SOCKS5 Timeout Guard", "127.0.0.1", 0);
        let handle = manager.start_rule(rule, transport).unwrap();
        let port = handle.wait_active(Duration::from_secs(2)).await.unwrap();

        // Connect and stall without sending the SOCKS5 greeting.
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut buf = [0u8; 16];
        let read_res = tokio::time::timeout(Duration::from_secs(1), client.read(&mut buf))
            .await
            .expect("stalled SOCKS5 client must be closed after handshake timeout")
            .unwrap();
        assert_eq!(read_res, 0);

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(handle.metrics().snapshot().active_connections, 0);
        manager.stop_all().await;
    }
}
