use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use gpui_kit::assets::IconName;
use terratty_core::{AuthMethod, HostOs, HostProfile, TagColor};
use terratty_ssh::{SshConnectStage, SshProgressEvent, SshProgressLevel, SshProgressSink};
use tokio::sync::watch;
use uuid::Uuid;

const MAX_TRACKED_ATTEMPTS: usize = 32;
const MAX_LOGS_PER_ATTEMPT: usize = 120;

/// Subsystem that initiated an SSH connection attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SshAttemptOrigin {
    Terminal,
    Sftp,
    Monitor,
    Forward,
}

impl SshAttemptOrigin {
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Terminal => "ssh_progress.origin.terminal",
            Self::Sftp => "ssh_progress.origin.sftp",
            Self::Monitor => "ssh_progress.origin.monitor",
            Self::Forward => "ssh_progress.origin.forward",
        }
    }

    pub const fn icon(self) -> IconName {
        match self {
            Self::Terminal => IconName::SquareTerminal,
            Self::Sftp => IconName::Folder,
            Self::Monitor => IconName::Gauge,
            Self::Forward => IconName::Plug,
        }
    }

    pub const fn tag_color(self) -> TagColor {
        match self {
            Self::Terminal => TagColor::Sand,
            Self::Sftp => TagColor::Sky,
            Self::Monitor => TagColor::Sage,
            Self::Forward => TagColor::Peach,
        }
    }
}

/// Overall lifecycle state of a tracked SSH connection attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SshAttemptStatus {
    Connecting,
    WaitingPrompt,
    Connected,
    Failed,
    Cancelled,
}

impl SshAttemptStatus {
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Connecting | Self::WaitingPrompt)
    }

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Connecting => "ssh_progress.status.connecting",
            Self::WaitingPrompt => "ssh_progress.status.waiting_prompt",
            Self::Connected => "ssh_progress.status.connected",
            Self::Failed => "ssh_progress.status.failed",
            Self::Cancelled => "ssh_progress.status.cancelled",
        }
    }
}

/// Five-step visual pipeline representing an SSH connection lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PipelineStepKind {
    Resolve,
    Transport,
    HostKey,
    Auth,
    Channel,
}

impl PipelineStepKind {
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Resolve => "ssh_progress.step.resolve",
            Self::Transport => "ssh_progress.step.transport",
            Self::HostKey => "ssh_progress.step.host_key",
            Self::Auth => "ssh_progress.step.auth",
            Self::Channel => "ssh_progress.step.channel",
        }
    }
}

/// Visual state of a single step in the 5-step SSH handshake pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PipelineStepState {
    Pending,
    Active,
    WaitingUser,
    Done,
    Failed,
    Skipped,
}

/// Runtime timing and status for one stage of an SSH connection attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineStep {
    pub kind: PipelineStepKind,
    pub state: PipelineStepState,
    pub started_offset_ms: Option<u64>,
    pub duration_ms: Option<u64>,
    pub detail: Option<String>,
}

impl PipelineStep {
    fn pending(kind: PipelineStepKind) -> Self {
        Self {
            kind,
            state: PipelineStepState::Pending,
            started_offset_ms: None,
            duration_ms: None,
            detail: None,
        }
    }
}

/// Localized troubleshooting hint derived from an SSH failure stage and error message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SshDiagnosticHint {
    TimeoutReachability,
    TimeoutPortCheck,
    ConnectionRefused,
    DnsLookupFailed,
    AuthAgentEmpty,
    AuthCredentials,
    HostKeyMismatch,
    HostKeyRejected,
    ProxyJumpFailed,
    ChannelDenied,
}

impl SshDiagnosticHint {
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::TimeoutReachability => "ssh_progress.hint.timeout_reachability",
            Self::TimeoutPortCheck => "ssh_progress.hint.timeout_port_check",
            Self::ConnectionRefused => "ssh_progress.hint.connection_refused",
            Self::DnsLookupFailed => "ssh_progress.hint.dns_lookup_failed",
            Self::AuthAgentEmpty => "ssh_progress.hint.auth_agent_empty",
            Self::AuthCredentials => "ssh_progress.hint.auth_credentials",
            Self::HostKeyMismatch => "ssh_progress.hint.host_key_mismatch",
            Self::HostKeyRejected => "ssh_progress.hint.host_key_rejected",
            Self::ProxyJumpFailed => "ssh_progress.hint.proxy_jump_failed",
            Self::ChannelDenied => "ssh_progress.hint.channel_denied",
        }
    }
}

/// One timestamped handshake log entry stored inside an [`SshConnectionAttempt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshLogEntry {
    pub offset_ms: u64,
    pub stage: SshConnectStage,
    pub level: SshProgressLevel,
    pub message: String,
}

/// Aggregate counts shown in the top chrome badge and standalone SSH Progress window header.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SshProgressCounts {
    pub active: usize,
    pub connected: usize,
    pub failed: usize,
    pub total: usize,
}

/// Complete snapshot of one SSH connection attempt (live or finished).
#[derive(Debug, Clone)]
pub struct SshConnectionAttempt {
    pub id: Uuid,
    pub host_id: Option<Uuid>,
    pub host_name: String,
    pub username: String,
    pub hostname: String,
    pub port: u16,
    pub host_os: HostOs,
    pub tag_color: TagColor,
    pub origin: SshAttemptOrigin,
    pub proxy_jump: Vec<String>,
    pub auth_method_label: String,
    pub reused_multiplexed: bool,
    pub timeout_secs: u64,
    pub started_at: Instant,
    pub started_wall: DateTime<Utc>,
    pub finished_at: Option<Instant>,
    pub status: SshAttemptStatus,
    pub current_stage: SshConnectStage,
    pub steps: [PipelineStep; 5],
    pub resolved_addr: Option<String>,
    pub key_type: Option<String>,
    pub fingerprint: Option<String>,
    pub auth_method_used: Option<String>,
    pub error_summary: Option<String>,
    pub diagnostic_hints: Vec<SshDiagnosticHint>,
    pub logs: VecDeque<SshLogEntry>,
}

impl SshConnectionAttempt {
    pub fn endpoint_display(&self) -> String {
        if self.port == 22 {
            format!("{}@{}", self.username, self.hostname)
        } else {
            format!("{}@{}:{}", self.username, self.hostname, self.port)
        }
    }

    pub fn elapsed_ms(&self) -> u64 {
        let dur = match self.finished_at {
            Some(end) => end.saturating_duration_since(self.started_at),
            None => self.started_at.elapsed(),
        };
        dur.as_millis() as u64
    }

    /// Normalized `0.0..=1.0` visual progress across the 5 handshake stages.
    pub fn progress_fraction(&self) -> f32 {
        match self.status {
            SshAttemptStatus::Connected => 1.0,
            SshAttemptStatus::Failed | SshAttemptStatus::Cancelled => {
                let done = self
                    .steps
                    .iter()
                    .filter(|s| {
                        matches!(
                            s.state,
                            PipelineStepState::Done | PipelineStepState::Skipped
                        )
                    })
                    .count();
                ((done as f32) + 0.5) / 5.0
            }
            SshAttemptStatus::Connecting | SshAttemptStatus::WaitingPrompt => {
                let mut completed = 0.0f32;
                let mut has_active = false;
                for step in &self.steps {
                    match step.state {
                        PipelineStepState::Done | PipelineStepState::Skipped => completed += 1.0,
                        PipelineStepState::Active | PipelineStepState::WaitingUser => {
                            has_active = true;
                        }
                        PipelineStepState::Pending | PipelineStepState::Failed => {}
                    }
                }
                let intra = if has_active {
                    let timeout_ms = (self.timeout_secs.max(1) * 1000) as f32;
                    (self.elapsed_ms() as f32 / timeout_ms).clamp(0.12, 0.88)
                } else {
                    0.12
                };
                ((completed + intra) / 5.0).clamp(0.05, 0.96)
            }
        }
    }

    pub fn active_step_kind(&self) -> PipelineStepKind {
        for step in &self.steps {
            if matches!(
                step.state,
                PipelineStepState::Active
                    | PipelineStepState::WaitingUser
                    | PipelineStepState::Failed
            ) {
                return step.kind;
            }
        }
        match self.status {
            SshAttemptStatus::Connected => PipelineStepKind::Channel,
            _ => PipelineStepKind::Resolve,
        }
    }

    /// Format a clean, secret-free plain-text diagnostic report suitable for clipboard export.
    pub fn format_diagnostic_report(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "TerraTTY SSH Connection Report\nHost: {} ({})\nOrigin: {:?}\nStatus: {:?}\nStarted: {}\nDuration: {}\n",
            self.host_name,
            self.endpoint_display(),
            self.origin,
            self.status,
            self.started_wall.format("%Y-%m-%d %H:%M:%S UTC"),
            format_duration_compact(self.elapsed_ms()),
        ));
        if !self.proxy_jump.is_empty() {
            out.push_str(&format!("ProxyJump: {}\n", self.proxy_jump.join(" -> ")));
        }
        if let Some(ref addr) = self.resolved_addr {
            out.push_str(&format!("Resolved Address: {addr}\n"));
        }
        if let Some(ref auth) = self.auth_method_used {
            out.push_str(&format!("Auth Used: {auth}\n"));
        } else {
            out.push_str(&format!("Auth Configured: {}\n", self.auth_method_label));
        }
        if let Some(ref fp) = self.fingerprint {
            let kt = self.key_type.as_deref().unwrap_or("ssh");
            out.push_str(&format!("Host Key: {kt} {fp}\n"));
        }
        if let Some(ref err) = self.error_summary {
            out.push_str(&format!("Error: {err}\n"));
        }
        out.push_str("\nSteps:\n");
        for step in &self.steps {
            let dur = step
                .duration_ms
                .map(|ms| format!(" ({})", format_duration_compact(ms)))
                .unwrap_or_default();
            out.push_str(&format!("  - {:?}: {:?}{dur}\n", step.kind, step.state));
        }
        out.push_str("\nHandshake Log:\n");
        for entry in &self.logs {
            out.push_str(&format!(
                "  [{}] [{:?}] {}\n",
                format_offset_ms(entry.offset_ms),
                entry.level,
                entry.message
            ));
        }
        out
    }

    fn push_log(
        &mut self,
        offset_ms: u64,
        stage: SshConnectStage,
        level: SshProgressLevel,
        message: String,
    ) {
        if self.logs.len() >= MAX_LOGS_PER_ATTEMPT {
            self.logs.pop_front();
        }
        self.logs.push_back(SshLogEntry {
            offset_ms,
            stage,
            level,
            message,
        });
    }

    fn activate_step(&mut self, idx: usize, offset_ms: u64, waiting: bool, detail: Option<String>) {
        // Complete any earlier active/waiting steps cleanly.
        for prior in self.steps.iter_mut().take(idx) {
            if matches!(
                prior.state,
                PipelineStepState::Active
                    | PipelineStepState::WaitingUser
                    | PipelineStepState::Pending
            ) {
                if prior.state == PipelineStepState::Pending {
                    prior.state = PipelineStepState::Skipped;
                } else {
                    prior.state = PipelineStepState::Done;
                    if let Some(start) = prior.started_offset_ms {
                        prior.duration_ms = Some(offset_ms.saturating_sub(start));
                    }
                }
            }
        }
        let step = &mut self.steps[idx];
        if step.started_offset_ms.is_none() {
            step.started_offset_ms = Some(offset_ms);
        }
        step.state = if waiting {
            PipelineStepState::WaitingUser
        } else {
            PipelineStepState::Active
        };
        if detail.is_some() {
            step.detail = detail;
        }
    }

    fn complete_step(&mut self, idx: usize, offset_ms: u64, detail: Option<String>) {
        for prior in self.steps.iter_mut().take(idx) {
            if matches!(
                prior.state,
                PipelineStepState::Active | PipelineStepState::WaitingUser
            ) {
                prior.state = PipelineStepState::Done;
                if let Some(start) = prior.started_offset_ms {
                    prior.duration_ms = Some(offset_ms.saturating_sub(start));
                }
            } else if prior.state == PipelineStepState::Pending {
                prior.state = PipelineStepState::Skipped;
            }
        }
        let step = &mut self.steps[idx];
        let start = step.started_offset_ms.unwrap_or(offset_ms);
        step.started_offset_ms = Some(start);
        step.duration_ms = Some(offset_ms.saturating_sub(start));
        step.state = PipelineStepState::Done;
        if detail.is_some() {
            step.detail = detail;
        }
    }

    fn fail_step(&mut self, idx: usize, offset_ms: u64, detail: Option<String>) {
        let step = &mut self.steps[idx];
        let start = step.started_offset_ms.unwrap_or(offset_ms);
        step.started_offset_ms = Some(start);
        step.duration_ms = Some(offset_ms.saturating_sub(start));
        step.state = PipelineStepState::Failed;
        if detail.is_some() {
            step.detail = detail;
        }
    }
}

type CancelHook = Arc<dyn Fn() + Send + Sync>;

struct SshProgressStoreInner {
    attempts: VecDeque<SshConnectionAttempt>,
    cancel_hooks: HashMap<Uuid, CancelHook>,
    revision: u64,
}

/// Thread-safe, bounded, zero-polling registry tracking live and recent SSH handshakes
/// across Terminal, SFTP, Monitor, and Port Forwarding.
#[derive(Clone)]
pub struct SshProgressStore {
    inner: Arc<StdMutex<SshProgressStoreInner>>,
    rev_tx: watch::Sender<u64>,
}

impl Default for SshProgressStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SshProgressStore {
    pub fn new() -> Self {
        let (rev_tx, _) = watch::channel(0u64);
        Self {
            inner: Arc::new(StdMutex::new(SshProgressStoreInner {
                attempts: VecDeque::new(),
                cancel_hooks: HashMap::new(),
                revision: 0,
            })),
            rev_tx,
        }
    }

    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.rev_tx.subscribe()
    }

    #[allow(dead_code)]
    pub fn revision(&self) -> u64 {
        self.inner.lock().map(|g| g.revision).unwrap_or(0)
    }

    fn bump(&self, inner: &mut SshProgressStoreInner) {
        inner.revision = inner.revision.wrapping_add(1);
        let _ = self.rev_tx.send(inner.revision);
    }

    /// Start tracking a new SSH connection attempt and return its unique ID.
    pub fn begin_attempt(
        &self,
        host: &HostProfile,
        origin: SshAttemptOrigin,
        timeout_secs: u64,
        reused_multiplexed: bool,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let now = Instant::now();
        let mut steps = [
            PipelineStep::pending(PipelineStepKind::Resolve),
            PipelineStep::pending(PipelineStepKind::Transport),
            PipelineStep::pending(PipelineStepKind::HostKey),
            PipelineStep::pending(PipelineStepKind::Auth),
            PipelineStep::pending(PipelineStepKind::Channel),
        ];

        let mut logs = VecDeque::with_capacity(16);
        let current_stage = if reused_multiplexed {
            for step in &mut steps[0..4] {
                step.state = PipelineStepState::Skipped;
            }
            steps[4].state = PipelineStepState::Active;
            steps[4].started_offset_ms = Some(0);
            logs.push_back(SshLogEntry {
                offset_ms: 0,
                stage: SshConnectStage::OpenChannel,
                level: SshProgressLevel::Info,
                message: format!(
                    "Reusing live multiplexed SSH session to {}",
                    host.endpoint_display()
                ),
            });
            SshConnectStage::OpenChannel
        } else {
            steps[0].state = PipelineStepState::Active;
            steps[0].started_offset_ms = Some(0);
            let route_note = if host.proxy_jump.is_empty() {
                format!("Starting SSH connection to {}", host.endpoint_display())
            } else {
                format!(
                    "Starting SSH connection to {} via ProxyJump ({})",
                    host.endpoint_display(),
                    host.proxy_jump.join(" -> ")
                )
            };
            logs.push_back(SshLogEntry {
                offset_ms: 0,
                stage: SshConnectStage::Preparing,
                level: SshProgressLevel::Info,
                message: route_note,
            });
            SshConnectStage::Preparing
        };

        let attempt = SshConnectionAttempt {
            id,
            host_id: Some(host.id),
            host_name: host.name.clone(),
            username: host.username.clone(),
            hostname: host.hostname.clone(),
            port: host.port,
            host_os: host.os,
            tag_color: host.tag_color,
            origin,
            proxy_jump: host.proxy_jump.clone(),
            auth_method_label: auth_method_display(&host.auth).to_string(),
            reused_multiplexed,
            timeout_secs: timeout_secs.max(1),
            started_at: now,
            started_wall: Utc::now(),
            finished_at: None,
            status: SshAttemptStatus::Connecting,
            current_stage,
            steps,
            resolved_addr: None,
            key_type: None,
            fingerprint: None,
            auth_method_used: None,
            error_summary: None,
            diagnostic_hints: Vec::new(),
            logs,
        };

        if let Ok(mut inner) = self.inner.lock() {
            inner.attempts.push_front(attempt);
            while inner.attempts.len() > MAX_TRACKED_ATTEMPTS {
                if let Some(evicted) = inner.attempts.pop_back() {
                    inner.cancel_hooks.remove(&evicted.id);
                }
            }
            self.bump(&mut inner);
        }
        id
    }

    /// Attach a cancel hook invoked if the user cancels this in-flight attempt from any window.
    pub fn register_cancel_hook(&self, id: Uuid, hook: CancelHook) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.cancel_hooks.insert(id, hook);
        }
    }

    /// Cancel an in-flight connection attempt and trigger its abort callback.
    pub fn cancel_attempt(&self, id: Uuid) -> bool {
        let hook = {
            let Ok(mut inner) = self.inner.lock() else {
                return false;
            };
            let is_active = inner
                .attempts
                .iter()
                .find(|a| a.id == id)
                .is_some_and(|a| a.status.is_active());
            if !is_active {
                return false;
            }
            let hook = inner.cancel_hooks.remove(&id);
            if let Some(attempt) = inner.attempts.iter_mut().find(|a| a.id == id) {
                let offset = attempt.elapsed_ms();
                for step in &mut attempt.steps {
                    if matches!(
                        step.state,
                        PipelineStepState::Active | PipelineStepState::WaitingUser
                    ) {
                        step.state = PipelineStepState::Skipped;
                        if let Some(start) = step.started_offset_ms {
                            step.duration_ms = Some(offset.saturating_sub(start));
                        }
                    }
                }
                attempt.status = SshAttemptStatus::Cancelled;
                attempt.current_stage = SshConnectStage::Cancelled;
                attempt.finished_at = Some(Instant::now());
                attempt.push_log(
                    offset,
                    SshConnectStage::Cancelled,
                    SshProgressLevel::Warn,
                    "Connection cancelled by user".to_string(),
                );
            }
            self.bump(&mut inner);
            hook
        };
        if let Some(cb) = hook {
            cb();
        }
        true
    }

    /// Build a thread-safe [`SshProgressSink`] feeding live `terratty-ssh` events into `id`.
    pub fn sink_for(&self, id: Uuid) -> SshProgressSink {
        let store = self.clone();
        Arc::new(move |event: SshProgressEvent| {
            store.record_event(id, event);
        })
    }

    /// Apply a live `SshProgressEvent` emitted by `terratty-ssh`.
    pub fn record_event(&self, id: Uuid, event: SshProgressEvent) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let Some(attempt) = inner.attempts.iter_mut().find(|a| a.id == id) else {
            return;
        };
        if !attempt.status.is_active() {
            return;
        }

        let offset_ms = event.elapsed_ms.max(attempt.elapsed_ms());
        attempt.current_stage = event.stage;

        if let Some(ref addr) = event.remote_addr {
            attempt.resolved_addr = Some(addr.clone());
        }
        if let Some(ref kt) = event.key_type {
            attempt.key_type = Some(kt.clone());
        }
        if let Some(ref fp) = event.fingerprint {
            attempt.fingerprint = Some(fp.clone());
        }
        if let Some(ref method) = event.auth_method {
            attempt.auth_method_used = Some(method.clone());
        }

        let is_outer_hop = event.hop_index.is_some();
        let hop_prefix = match (event.hop_index, event.hop_total) {
            (Some(idx), total) if total > 0 => format!("[Hop {}/{total}] ", idx + 1),
            _ => String::new(),
        };
        let formatted_msg = format!("{hop_prefix}{}", event.message);

        if event.waiting_for_user {
            attempt.status = SshAttemptStatus::WaitingPrompt;
        } else if attempt.status == SshAttemptStatus::WaitingPrompt {
            attempt.status = SshAttemptStatus::Connecting;
        }

        match event.stage {
            SshConnectStage::Preparing => {
                attempt.activate_step(0, offset_ms, false, None);
            }
            SshConnectStage::ProxyJump => {
                if event.level == SshProgressLevel::Error {
                    attempt.fail_step(1, offset_ms, Some(formatted_msg.clone()));
                } else {
                    attempt.complete_step(0, offset_ms, None);
                    attempt.activate_step(1, offset_ms, event.waiting_for_user, None);
                }
            }
            SshConnectStage::DnsResolve => {
                if !is_outer_hop {
                    match event.level {
                        SshProgressLevel::Success => {
                            attempt.complete_step(0, offset_ms, event.remote_addr.clone());
                        }
                        SshProgressLevel::Error => {
                            attempt.fail_step(0, offset_ms, Some(event.message.clone()));
                        }
                        _ => {
                            attempt.activate_step(0, offset_ms, false, None);
                        }
                    }
                }
            }
            SshConnectStage::TcpConnect => {
                if !is_outer_hop {
                    match event.level {
                        SshProgressLevel::Error => {
                            attempt.fail_step(1, offset_ms, Some(event.message.clone()));
                        }
                        _ => {
                            attempt.activate_step(1, offset_ms, false, event.remote_addr.clone());
                        }
                    }
                }
            }
            SshConnectStage::Handshake => {
                if !is_outer_hop {
                    match event.level {
                        SshProgressLevel::Success => {
                            attempt.complete_step(1, offset_ms, None);
                        }
                        SshProgressLevel::Error => {
                            attempt.fail_step(1, offset_ms, Some(event.message.clone()));
                        }
                        _ => {
                            attempt.activate_step(1, offset_ms, false, None);
                        }
                    }
                }
            }
            SshConnectStage::HostKeyVerify => {
                if !is_outer_hop {
                    match event.level {
                        SshProgressLevel::Success => {
                            attempt.complete_step(2, offset_ms, event.key_type.clone());
                        }
                        SshProgressLevel::Error => {
                            attempt.fail_step(2, offset_ms, Some(event.message.clone()));
                        }
                        _ => {
                            attempt.activate_step(
                                2,
                                offset_ms,
                                event.waiting_for_user,
                                event.key_type.clone(),
                            );
                        }
                    }
                }
            }
            SshConnectStage::Authenticate => {
                if !is_outer_hop {
                    match event.level {
                        SshProgressLevel::Success => {
                            attempt.complete_step(3, offset_ms, event.auth_method.clone());
                        }
                        SshProgressLevel::Error => {
                            attempt.fail_step(3, offset_ms, Some(event.message.clone()));
                        }
                        _ => {
                            attempt.activate_step(3, offset_ms, event.waiting_for_user, None);
                        }
                    }
                }
            }
            SshConnectStage::OpenChannel => match event.level {
                SshProgressLevel::Success => attempt.complete_step(4, offset_ms, None),
                SshProgressLevel::Error => {
                    attempt.fail_step(4, offset_ms, Some(event.message.clone()));
                }
                _ => attempt.activate_step(4, offset_ms, false, None),
            },
            SshConnectStage::Connected | SshConnectStage::Failed | SshConnectStage::Cancelled => {}
        }

        attempt.push_log(offset_ms, event.stage, event.level, formatted_msg);
        self.bump(&mut inner);
    }

    /// Advance the attempt into Step 5 (`Channel`) while opening PTY shell, SFTP, or tunnel.
    pub fn begin_channel_open(&self, id: Uuid, message: impl Into<String>) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let Some(attempt) = inner.attempts.iter_mut().find(|a| a.id == id) else {
            return;
        };
        if !attempt.status.is_active() {
            return;
        }
        let offset = attempt.elapsed_ms();
        attempt.status = SshAttemptStatus::Connecting;
        attempt.current_stage = SshConnectStage::OpenChannel;
        attempt.activate_step(4, offset, false, None);
        attempt.push_log(
            offset,
            SshConnectStage::OpenChannel,
            SshProgressLevel::Info,
            message.into(),
        );
        self.bump(&mut inner);
    }

    /// Mark an attempt as fully connected and ready.
    pub fn mark_connected(&self, id: Uuid, auth_method: Option<&str>, summary: impl Into<String>) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        inner.cancel_hooks.remove(&id);
        let Some(attempt) = inner.attempts.iter_mut().find(|a| a.id == id) else {
            return;
        };
        if !attempt.status.is_active() {
            return;
        }
        let offset = attempt.elapsed_ms();
        if let Some(m) = auth_method {
            attempt.auth_method_used = Some(m.to_string());
        }
        attempt.complete_step(4, offset, None);
        attempt.status = SshAttemptStatus::Connected;
        attempt.current_stage = SshConnectStage::Connected;
        attempt.finished_at = Some(Instant::now());
        attempt.error_summary = None;
        attempt.diagnostic_hints.clear();
        attempt.push_log(
            offset,
            SshConnectStage::Connected,
            SshProgressLevel::Success,
            summary.into(),
        );
        self.bump(&mut inner);
    }

    /// Mark an attempt as failed with an error summary and derived diagnostic hints.
    pub fn mark_failed(&self, id: Uuid, error: impl Into<String>) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        inner.cancel_hooks.remove(&id);
        let Some(attempt) = inner.attempts.iter_mut().find(|a| a.id == id) else {
            return;
        };
        if !attempt.status.is_active() {
            return;
        }
        let error_text = error.into();
        let offset = attempt.elapsed_ms();
        let active_idx = attempt
            .steps
            .iter()
            .position(|s| {
                matches!(
                    s.state,
                    PipelineStepState::Failed
                        | PipelineStepState::Active
                        | PipelineStepState::WaitingUser
                )
            })
            .unwrap_or_else(|| {
                attempt
                    .steps
                    .iter()
                    .position(|s| s.state == PipelineStepState::Pending)
                    .unwrap_or(1)
            });

        if attempt.steps[active_idx].state != PipelineStepState::Failed {
            attempt.fail_step(active_idx, offset, Some(error_text.clone()));
        }

        let failed_step = attempt.steps[active_idx].kind;
        attempt.diagnostic_hints =
            derive_diagnostic_hints(failed_step, &error_text, !attempt.proxy_jump.is_empty());
        attempt.status = SshAttemptStatus::Failed;
        attempt.current_stage = SshConnectStage::Failed;
        attempt.finished_at = Some(Instant::now());
        attempt.error_summary = Some(error_text.clone());

        let already_logged = attempt
            .logs
            .back()
            .is_some_and(|l| l.level == SshProgressLevel::Error && l.message.contains(&error_text));
        if !already_logged {
            attempt.push_log(
                offset,
                SshConnectStage::Failed,
                SshProgressLevel::Error,
                error_text,
            );
        }
        self.bump(&mut inner);
    }

    pub fn get(&self, id: Uuid) -> Option<SshConnectionAttempt> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.attempts.iter().find(|a| a.id == id).cloned())
    }

    pub fn list(&self) -> Vec<SshConnectionAttempt> {
        self.inner
            .lock()
            .map(|g| g.attempts.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn summary_counts(&self) -> SshProgressCounts {
        let Ok(inner) = self.inner.lock() else {
            return SshProgressCounts::default();
        };
        let mut counts = SshProgressCounts {
            total: inner.attempts.len(),
            ..SshProgressCounts::default()
        };
        for a in &inner.attempts {
            match a.status {
                SshAttemptStatus::Connecting | SshAttemptStatus::WaitingPrompt => {
                    counts.active += 1;
                }
                SshAttemptStatus::Connected => counts.connected += 1,
                SshAttemptStatus::Failed => counts.failed += 1,
                SshAttemptStatus::Cancelled => {}
            }
        }
        counts
    }

    pub fn has_active(&self) -> bool {
        self.inner
            .lock()
            .map(|g| g.attempts.iter().any(|a| a.status.is_active()))
            .unwrap_or(false)
    }

    /// Remove all completed, failed, and cancelled attempts while keeping active dials intact.
    pub fn clear_finished(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.attempts.retain(|a| a.status.is_active());
            self.bump(&mut inner);
        }
    }

    /// Populate realistic synthetic attempts when running with `--demo-workspace` for visual audits.
    /// Uses only RFC 5737 documentation IP addresses (`198.51.100.x` / `203.0.113.x`).
    pub fn seed_demo_attempts(&self, hosts: &[HostProfile]) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if !inner.attempts.is_empty() {
            return;
        }

        let now = Instant::now();
        let wall_now = Utc::now();

        let primary = hosts
            .iter()
            .find(|h| h.name == "prod-api-01")
            .or_else(|| hosts.first());
        let secondary = hosts
            .iter()
            .find(|h| h.name == "edge-cdn-hk")
            .or_else(|| hosts.get(1));
        let tertiary = hosts
            .iter()
            .find(|h| h.name == "prod-pg-primary")
            .or_else(|| hosts.get(2));

        let fail_host_name = secondary
            .map(|h| h.name.clone())
            .unwrap_or_else(|| "win-workstation".to_string());
        let fail_user = secondary
            .map(|h| h.username.clone())
            .unwrap_or_else(|| "admin".to_string());
        let fail_hostname = secondary
            .map(|h| h.hostname.clone())
            .unwrap_or_else(|| "198.51.100.42".to_string());
        let fail_port = secondary.map(|h| h.port).unwrap_or(22);
        let fail_os = secondary.map(|h| h.os).unwrap_or(HostOs::Windows);
        let fail_tag = secondary.map(|h| h.tag_color).unwrap_or(TagColor::Butter);
        let fail_endpoint = if fail_port == 22 {
            format!("{fail_user}@{fail_hostname}")
        } else {
            format!("{fail_user}@{fail_hostname}:{fail_port}")
        };
        let fail_addr = format!("{fail_hostname}:{fail_port}");

        // 1. Recent failed timeout attempt (matches the user's real-world pain point).
        let fail_id = Uuid::new_v4();
        let mut fail_logs = VecDeque::new();
        fail_logs.push_back(SshLogEntry {
            offset_ms: 0,
            stage: SshConnectStage::Preparing,
            level: SshProgressLevel::Info,
            message: format!("Starting SSH connection to {fail_endpoint}"),
        });
        fail_logs.push_back(SshLogEntry {
            offset_ms: 2,
            stage: SshConnectStage::DnsResolve,
            level: SshProgressLevel::Success,
            message: format!("Direct IP target {fail_addr}"),
        });
        fail_logs.push_back(SshLogEntry {
            offset_ms: 4,
            stage: SshConnectStage::TcpConnect,
            level: SshProgressLevel::Info,
            message: format!("Dialing TCP {fail_addr} (timeout 15s)..."),
        });
        fail_logs.push_back(SshLogEntry {
            offset_ms: 15_002,
            stage: SshConnectStage::TcpConnect,
            level: SshProgressLevel::Error,
            message: format!("TCP connect to {fail_addr} timed out after 15s"),
        });
        let fail_start = now.checked_sub(Duration::from_secs(18)).unwrap_or(now);
        let fail_end = fail_start + Duration::from_millis(15_002);
        let fail_attempt = SshConnectionAttempt {
            id: fail_id,
            host_id: secondary.map(|h| h.id),
            host_name: fail_host_name,
            username: fail_user,
            hostname: fail_hostname,
            port: fail_port,
            host_os: fail_os,
            tag_color: fail_tag,
            origin: SshAttemptOrigin::Terminal,
            proxy_jump: Vec::new(),
            auth_method_label: "SSH Agent".to_string(),
            reused_multiplexed: false,
            timeout_secs: 15,
            started_at: fail_start,
            started_wall: wall_now - chrono::Duration::seconds(18),
            finished_at: Some(fail_end),
            status: SshAttemptStatus::Failed,
            current_stage: SshConnectStage::Failed,
            steps: [
                PipelineStep {
                    kind: PipelineStepKind::Resolve,
                    state: PipelineStepState::Done,
                    started_offset_ms: Some(0),
                    duration_ms: Some(2),
                    detail: Some(fail_addr.clone()),
                },
                PipelineStep {
                    kind: PipelineStepKind::Transport,
                    state: PipelineStepState::Failed,
                    started_offset_ms: Some(4),
                    duration_ms: Some(14_998),
                    detail: Some("TCP timeout".to_string()),
                },
                PipelineStep::pending(PipelineStepKind::HostKey),
                PipelineStep::pending(PipelineStepKind::Auth),
                PipelineStep::pending(PipelineStepKind::Channel),
            ],
            resolved_addr: Some(fail_addr),
            key_type: None,
            fingerprint: None,
            auth_method_used: None,
            error_summary: Some(
                "SSH connection failed: ssh operation timed out after 15s".to_string(),
            ),
            diagnostic_hints: vec![
                SshDiagnosticHint::TimeoutReachability,
                SshDiagnosticHint::TimeoutPortCheck,
            ],
            logs: fail_logs,
        };

        // 2. Clean connected terminal session with full handshake stages & fingerprint.
        let ok_id = Uuid::new_v4();
        let mut ok_logs = VecDeque::new();
        ok_logs.push_back(SshLogEntry {
            offset_ms: 0,
            stage: SshConnectStage::Preparing,
            level: SshProgressLevel::Info,
            message: "Starting SSH connection to ops@prod-api.example.com".to_string(),
        });
        ok_logs.push_back(SshLogEntry {
            offset_ms: 14,
            stage: SshConnectStage::DnsResolve,
            level: SshProgressLevel::Success,
            message: "Resolved prod-api.example.com -> 203.0.113.10:22 (1 addr(s), 14 ms)"
                .to_string(),
        });
        ok_logs.push_back(SshLogEntry {
            offset_ms: 52,
            stage: SshConnectStage::TcpConnect,
            level: SshProgressLevel::Success,
            message: "TCP connected to 203.0.113.10:22 (38 ms)".to_string(),
        });
        ok_logs.push_back(SshLogEntry {
            offset_ms: 118,
            stage: SshConnectStage::HostKeyVerify,
            level: SshProgressLevel::Success,
            message: "Host key verified against trusted known_hosts (ssh-ed25519)".to_string(),
        });
        ok_logs.push_back(SshLogEntry {
            offset_ms: 124,
            stage: SshConnectStage::Handshake,
            level: SshProgressLevel::Success,
            message: "SSH-2.0 transport encrypted (72 ms)".to_string(),
        });
        ok_logs.push_back(SshLogEntry {
            offset_ms: 162,
            stage: SshConnectStage::Authenticate,
            level: SshProgressLevel::Success,
            message: "Authenticated via SSH Agent".to_string(),
        });
        ok_logs.push_back(SshLogEntry {
            offset_ms: 194,
            stage: SshConnectStage::Connected,
            level: SshProgressLevel::Success,
            message: "Interactive PTY shell ready (120x36)".to_string(),
        });
        let ok_start = now.checked_sub(Duration::from_secs(45)).unwrap_or(now);
        let ok_end = ok_start + Duration::from_millis(194);
        let ok_attempt = SshConnectionAttempt {
            id: ok_id,
            host_id: primary.map(|h| h.id),
            host_name: primary
                .map(|h| h.name.clone())
                .unwrap_or_else(|| "prod-api-01".to_string()),
            username: "ops".to_string(),
            hostname: "prod-api.example.com".to_string(),
            port: 22,
            host_os: HostOs::Ubuntu,
            tag_color: TagColor::Rose,
            origin: SshAttemptOrigin::Terminal,
            proxy_jump: Vec::new(),
            auth_method_label: "SSH Agent".to_string(),
            reused_multiplexed: false,
            timeout_secs: 15,
            started_at: ok_start,
            started_wall: wall_now - chrono::Duration::seconds(45),
            finished_at: Some(ok_end),
            status: SshAttemptStatus::Connected,
            current_stage: SshConnectStage::Connected,
            steps: [
                PipelineStep {
                    kind: PipelineStepKind::Resolve,
                    state: PipelineStepState::Done,
                    started_offset_ms: Some(0),
                    duration_ms: Some(14),
                    detail: Some("203.0.113.10:22".to_string()),
                },
                PipelineStep {
                    kind: PipelineStepKind::Transport,
                    state: PipelineStepState::Done,
                    started_offset_ms: Some(14),
                    duration_ms: Some(110),
                    detail: Some("203.0.113.10:22".to_string()),
                },
                PipelineStep {
                    kind: PipelineStepKind::HostKey,
                    state: PipelineStepState::Done,
                    started_offset_ms: Some(92),
                    duration_ms: Some(26),
                    detail: Some("ssh-ed25519".to_string()),
                },
                PipelineStep {
                    kind: PipelineStepKind::Auth,
                    state: PipelineStepState::Done,
                    started_offset_ms: Some(124),
                    duration_ms: Some(38),
                    detail: Some("agent".to_string()),
                },
                PipelineStep {
                    kind: PipelineStepKind::Channel,
                    state: PipelineStepState::Done,
                    started_offset_ms: Some(162),
                    duration_ms: Some(32),
                    detail: None,
                },
            ],
            resolved_addr: Some("203.0.113.10:22".to_string()),
            key_type: Some("ssh-ed25519".to_string()),
            fingerprint: Some("SHA256:demoFingerprintExample4k9X2pLq7vR8mN1z".to_string()),
            auth_method_used: Some("agent".to_string()),
            error_summary: None,
            diagnostic_hints: Vec::new(),
            logs: ok_logs,
        };

        // 3. Connected SFTP session over ProxyJump bastion.
        let sftp_id = Uuid::new_v4();
        let mut sftp_logs = VecDeque::new();
        sftp_logs.push_back(SshLogEntry {
            offset_ms: 0,
            stage: SshConnectStage::ProxyJump,
            level: SshProgressLevel::Info,
            message: "Preparing ProxyJump route (1 jump hop(s)) -> db-internal.example.com:22"
                .to_string(),
        });
        sftp_logs.push_back(SshLogEntry {
            offset_ms: 145,
            stage: SshConnectStage::ProxyJump,
            level: SshProgressLevel::Success,
            message: "[Hop 1/1] Jump hop 1/1 (bastion.example.com:22) ready".to_string(),
        });
        sftp_logs.push_back(SshLogEntry {
            offset_ms: 210,
            stage: SshConnectStage::HostKeyVerify,
            level: SshProgressLevel::Success,
            message: "Host key verified against trusted known_hosts (ssh-ed25519)".to_string(),
        });
        sftp_logs.push_back(SshLogEntry {
            offset_ms: 255,
            stage: SshConnectStage::Authenticate,
            level: SshProgressLevel::Success,
            message: "Authenticated via private key (ssh-ed25519)".to_string(),
        });
        sftp_logs.push_back(SshLogEntry {
            offset_ms: 288,
            stage: SshConnectStage::Connected,
            level: SshProgressLevel::Success,
            message: "SFTP v3 subsystem attached".to_string(),
        });
        let sftp_start = now.checked_sub(Duration::from_secs(90)).unwrap_or(now);
        let sftp_end = sftp_start + Duration::from_millis(288);
        let sftp_attempt = SshConnectionAttempt {
            id: sftp_id,
            host_id: tertiary.map(|h| h.id),
            host_name: tertiary
                .map(|h| h.name.clone())
                .unwrap_or_else(|| "db-replica-02".to_string()),
            username: "dba".to_string(),
            hostname: "db-internal.example.com".to_string(),
            port: 22,
            host_os: HostOs::Debian,
            tag_color: TagColor::Teal,
            origin: SshAttemptOrigin::Sftp,
            proxy_jump: vec!["bastion.example.com".to_string()],
            auth_method_label: "Private Key".to_string(),
            reused_multiplexed: false,
            timeout_secs: 15,
            started_at: sftp_start,
            started_wall: wall_now - chrono::Duration::seconds(90),
            finished_at: Some(sftp_end),
            status: SshAttemptStatus::Connected,
            current_stage: SshConnectStage::Connected,
            steps: [
                PipelineStep {
                    kind: PipelineStepKind::Resolve,
                    state: PipelineStepState::Done,
                    started_offset_ms: Some(0),
                    duration_ms: Some(12),
                    detail: Some("bastion.example.com".to_string()),
                },
                PipelineStep {
                    kind: PipelineStepKind::Transport,
                    state: PipelineStepState::Done,
                    started_offset_ms: Some(12),
                    duration_ms: Some(168),
                    detail: Some("ProxyJump (1 hop)".to_string()),
                },
                PipelineStep {
                    kind: PipelineStepKind::HostKey,
                    state: PipelineStepState::Done,
                    started_offset_ms: Some(180),
                    duration_ms: Some(30),
                    detail: Some("ssh-ed25519".to_string()),
                },
                PipelineStep {
                    kind: PipelineStepKind::Auth,
                    state: PipelineStepState::Done,
                    started_offset_ms: Some(210),
                    duration_ms: Some(45),
                    detail: Some("private_key".to_string()),
                },
                PipelineStep {
                    kind: PipelineStepKind::Channel,
                    state: PipelineStepState::Done,
                    started_offset_ms: Some(255),
                    duration_ms: Some(33),
                    detail: None,
                },
            ],
            resolved_addr: Some("203.0.113.24:22".to_string()),
            key_type: Some("ssh-ed25519".to_string()),
            fingerprint: Some("SHA256:demoBastionTarget8zW3qL1nP4vK9xM2a".to_string()),
            auth_method_used: Some("private_key".to_string()),
            error_summary: None,
            diagnostic_hints: Vec::new(),
            logs: sftp_logs,
        };

        inner.attempts.push_back(fail_attempt);
        inner.attempts.push_back(ok_attempt);
        inner.attempts.push_back(sftp_attempt);
        self.bump(&mut inner);
    }
}

pub fn auth_method_display(auth: &AuthMethod) -> &'static str {
    match auth {
        AuthMethod::Agent => "SSH Agent",
        AuthMethod::PrivateKey { .. } => "Private Key",
        AuthMethod::Password { .. } => "Password",
        AuthMethod::KeyboardInteractive => "Keyboard Interactive",
    }
}

pub fn derive_diagnostic_hints(
    failed_step: PipelineStepKind,
    error_text: &str,
    has_proxy_jump: bool,
) -> Vec<SshDiagnosticHint> {
    let lower = error_text.to_ascii_lowercase();
    let mut hints = Vec::new();

    if lower.contains("proxy jump")
        || (has_proxy_jump && failed_step == PipelineStepKind::Transport)
    {
        hints.push(SshDiagnosticHint::ProxyJumpFailed);
    }
    if lower.contains("timed out") || lower.contains("timeout") {
        hints.push(SshDiagnosticHint::TimeoutReachability);
        hints.push(SshDiagnosticHint::TimeoutPortCheck);
    } else if lower.contains("connection refused") || lower.contains("refused") {
        hints.push(SshDiagnosticHint::ConnectionRefused);
    } else if lower.contains("failed to lookup")
        || lower.contains("dns")
        || lower.contains("nodename nor servname")
        || lower.contains("no such host")
        || lower.contains("no ip addresses")
    {
        hints.push(SshDiagnosticHint::DnsLookupFailed);
    } else if lower.contains("mismatch") {
        hints.push(SshDiagnosticHint::HostKeyMismatch);
    } else if lower.contains("host key") || lower.contains("revoked") {
        hints.push(SshDiagnosticHint::HostKeyRejected);
    } else if lower.contains("authentication failed")
        || lower.contains("agent")
        || lower.contains("key is encrypted")
        || failed_step == PipelineStepKind::Auth
    {
        if lower.contains("agent") {
            hints.push(SshDiagnosticHint::AuthAgentEmpty);
        }
        hints.push(SshDiagnosticHint::AuthCredentials);
    } else if failed_step == PipelineStepKind::Channel
        || lower.contains("pty")
        || lower.contains("shell")
        || lower.contains("sftp")
    {
        hints.push(SshDiagnosticHint::ChannelDenied);
    }

    if hints.is_empty() {
        match failed_step {
            PipelineStepKind::Resolve => hints.push(SshDiagnosticHint::DnsLookupFailed),
            PipelineStepKind::Transport => {
                hints.push(SshDiagnosticHint::TimeoutReachability);
                hints.push(SshDiagnosticHint::TimeoutPortCheck);
            }
            PipelineStepKind::HostKey => hints.push(SshDiagnosticHint::HostKeyRejected),
            PipelineStepKind::Auth => hints.push(SshDiagnosticHint::AuthCredentials),
            PipelineStepKind::Channel => hints.push(SshDiagnosticHint::ChannelDenied),
        }
    }
    hints
}

/// Format an elapsed duration compactly for tabular-nums badges (`42 ms`, `4.2s`, `1m 05s`).
pub fn format_duration_compact(ms: u64) -> String {
    if ms < 1_000 {
        format!("{ms} ms")
    } else if ms < 60_000 {
        format!("{:.1}s", (ms as f64) / 1000.0)
    } else {
        let secs = ms / 1000;
        format!("{}m {:02}s", secs / 60, secs % 60)
    }
}

/// Format a relative log timestamp with millisecond precision under 10s (`+0.002s`, `+15.00s`).
pub fn format_offset_ms(ms: u64) -> String {
    let secs = (ms as f64) / 1000.0;
    if ms < 10_000 {
        format!("+{secs:.3}s")
    } else {
        format!("+{secs:.2}s")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    fn sample_host() -> HostProfile {
        HostProfile::new("demo-box", "198.51.100.10", "demo")
    }

    #[test]
    fn tracks_full_handshake_lifecycle_and_durations() {
        let store = SshProgressStore::new();
        let host = sample_host();
        let id = store.begin_attempt(&host, SshAttemptOrigin::Terminal, 15, false);

        let sink = store.sink_for(id);
        sink(
            SshProgressEvent::new(
                SshConnectStage::DnsResolve,
                SshProgressLevel::Success,
                "Direct IP target 198.51.100.10:22",
                5,
            )
            .with_remote_addr("198.51.100.10:22"),
        );
        sink(
            SshProgressEvent::new(
                SshConnectStage::TcpConnect,
                SshProgressLevel::Success,
                "TCP connected to 198.51.100.10:22 (20 ms)",
                25,
            )
            .with_remote_addr("198.51.100.10:22"),
        );
        sink(
            SshProgressEvent::new(
                SshConnectStage::HostKeyVerify,
                SshProgressLevel::Warn,
                "Unknown host key; waiting for user confirmation",
                40,
            )
            .with_waiting_for_user(true)
            .with_host_key("ssh-ed25519", "SHA256:testfp"),
        );

        let mid = store.get(id).expect("attempt");
        assert_eq!(mid.status, SshAttemptStatus::WaitingPrompt);
        assert_eq!(mid.steps[2].state, PipelineStepState::WaitingUser);
        assert_eq!(mid.fingerprint.as_deref(), Some("SHA256:testfp"));

        sink(
            SshProgressEvent::new(
                SshConnectStage::HostKeyVerify,
                SshProgressLevel::Success,
                "Host key trusted",
                80,
            )
            .with_host_key("ssh-ed25519", "SHA256:testfp"),
        );
        sink(SshProgressEvent::new(
            SshConnectStage::Handshake,
            SshProgressLevel::Success,
            "SSH-2.0 transport encrypted",
            85,
        ));
        sink(
            SshProgressEvent::new(
                SshConnectStage::Authenticate,
                SshProgressLevel::Success,
                "Authenticated via SSH Agent",
                120,
            )
            .with_auth_method("agent"),
        );
        store.begin_channel_open(id, "Opening PTY shell...");
        store.mark_connected(id, Some("agent"), "PTY shell attached");

        let done = store.get(id).expect("done attempt");
        assert_eq!(done.status, SshAttemptStatus::Connected);
        assert_eq!(done.auth_method_used.as_deref(), Some("agent"));
        for step in &done.steps {
            assert_eq!(step.state, PipelineStepState::Done);
        }
        let report = done.format_diagnostic_report();
        assert!(report.contains("SHA256:testfp"));
        assert!(report.contains("PTY shell attached"));
    }

    #[test]
    fn failure_derives_actionable_diagnostics_and_cancel_fires_hook() {
        let store = SshProgressStore::new();
        let host = sample_host();

        let id_fail = store.begin_attempt(&host, SshAttemptOrigin::Terminal, 15, false);
        store.mark_failed(
            id_fail,
            "SSH connection failed: ssh operation timed out after 15s",
        );
        let failed = store.get(id_fail).expect("failed");
        assert_eq!(failed.status, SshAttemptStatus::Failed);
        assert!(
            failed
                .diagnostic_hints
                .contains(&SshDiagnosticHint::TimeoutReachability)
        );

        let id_cancel = store.begin_attempt(&host, SshAttemptOrigin::Sftp, 15, false);
        let cancelled_flag = Arc::new(AtomicBool::new(false));
        let flag_clone = Arc::clone(&cancelled_flag);
        store.register_cancel_hook(
            id_cancel,
            Arc::new(move || {
                flag_clone.store(true, Ordering::SeqCst);
            }),
        );
        assert!(store.cancel_attempt(id_cancel));
        assert!(cancelled_flag.load(Ordering::SeqCst));
        assert_eq!(
            store.get(id_cancel).unwrap().status,
            SshAttemptStatus::Cancelled
        );

        store.clear_finished();
        assert!(store.list().is_empty());
    }
}
