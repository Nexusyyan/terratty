use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};

/// Discrete stage within an SSH connection establishment and channel-open pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshConnectStage {
    Preparing,
    ProxyJump,
    DnsResolve,
    TcpConnect,
    Handshake,
    HostKeyVerify,
    Authenticate,
    OpenChannel,
    Connected,
    Failed,
    Cancelled,
}

/// Severity level of an emitted SSH connection progress log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshProgressLevel {
    Info,
    Success,
    Warn,
    Error,
}

/// Structured telemetry event emitted during `SshSession::connect` and channel initialization.
///
/// Secrets (passwords, key passphrases, private key material) are never included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshProgressEvent {
    pub stage: SshConnectStage,
    pub level: SshProgressLevel,
    pub message: String,
    pub waiting_for_user: bool,
    pub hop_index: Option<usize>,
    pub hop_total: usize,
    pub remote_addr: Option<String>,
    pub key_type: Option<String>,
    pub fingerprint: Option<String>,
    pub auth_method: Option<String>,
    pub elapsed_ms: u64,
}

impl SshProgressEvent {
    pub fn new(
        stage: SshConnectStage,
        level: SshProgressLevel,
        message: impl Into<String>,
        elapsed_ms: u64,
    ) -> Self {
        Self {
            stage,
            level,
            message: message.into(),
            waiting_for_user: false,
            hop_index: None,
            hop_total: 0,
            remote_addr: None,
            key_type: None,
            fingerprint: None,
            auth_method: None,
            elapsed_ms,
        }
    }

    pub fn with_waiting_for_user(mut self, waiting: bool) -> Self {
        self.waiting_for_user = waiting;
        self
    }

    pub fn with_hop(mut self, hop_index: Option<usize>, hop_total: usize) -> Self {
        self.hop_index = hop_index;
        self.hop_total = hop_total;
        self
    }

    pub fn with_remote_addr(mut self, addr: impl Into<String>) -> Self {
        self.remote_addr = Some(addr.into());
        self
    }

    pub fn with_host_key(
        mut self,
        key_type: impl Into<String>,
        fingerprint: impl Into<String>,
    ) -> Self {
        self.key_type = Some(key_type.into());
        self.fingerprint = Some(fingerprint.into());
        self
    }

    pub fn with_auth_method(mut self, method: impl Into<String>) -> Self {
        self.auth_method = Some(method.into());
        self
    }
}

/// Callback receiving structured live SSH connection progress events.
pub type SshProgressSink = Arc<dyn Fn(SshProgressEvent) + Send + Sync>;

/// Lightweight helper wrapping an optional [`SshProgressSink`] and connection start timestamp.
#[derive(Clone)]
pub(crate) struct ProgressEmitter {
    sink: Option<SshProgressSink>,
    started_at: Instant,
    hop_index: Option<usize>,
    hop_total: usize,
}

impl ProgressEmitter {
    pub(crate) fn new(sink: Option<SshProgressSink>, started_at: Instant) -> Self {
        Self {
            sink,
            started_at,
            hop_index: None,
            hop_total: 0,
        }
    }

    pub(crate) fn for_hop(&self, hop_index: usize, hop_total: usize) -> Self {
        Self {
            sink: self.sink.clone(),
            started_at: self.started_at,
            hop_index: Some(hop_index),
            hop_total,
        }
    }

    pub(crate) fn elapsed_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    pub(crate) fn emit(&self, mut event: SshProgressEvent) {
        if let Some(ref sink) = self.sink {
            if event.hop_index.is_none() && self.hop_index.is_some() {
                event.hop_index = self.hop_index;
                event.hop_total = self.hop_total;
            }
            if event.elapsed_ms == 0 {
                event.elapsed_ms = self.elapsed_ms();
            }
            sink(event);
        }
    }

    pub(crate) fn info(&self, stage: SshConnectStage, message: impl Into<String>) {
        self.emit(SshProgressEvent::new(
            stage,
            SshProgressLevel::Info,
            message,
            self.elapsed_ms(),
        ));
    }

    pub(crate) fn success(&self, stage: SshConnectStage, message: impl Into<String>) {
        self.emit(SshProgressEvent::new(
            stage,
            SshProgressLevel::Success,
            message,
            self.elapsed_ms(),
        ));
    }

    pub(crate) fn warn(&self, stage: SshConnectStage, message: impl Into<String>) {
        self.emit(SshProgressEvent::new(
            stage,
            SshProgressLevel::Warn,
            message,
            self.elapsed_ms(),
        ));
    }

    pub(crate) fn error(&self, stage: SshConnectStage, message: impl Into<String>) {
        self.emit(SshProgressEvent::new(
            stage,
            SshProgressLevel::Error,
            message,
            self.elapsed_ms(),
        ));
    }

    /// Build a child sink that stamps hop metadata and shares the outer start clock.
    pub(crate) fn hop_sink(&self, hop_index: usize, hop_total: usize) -> Option<SshProgressSink> {
        let outer = self.sink.clone()?;
        let started_at = self.started_at;
        Some(Arc::new(move |mut ev: SshProgressEvent| {
            ev.hop_index = Some(hop_index);
            ev.hop_total = hop_total;
            ev.elapsed_ms = started_at.elapsed().as_millis() as u64;
            outer(ev);
        }))
    }
}
