use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use terratty_core::HostOs;
use terratty_ssh::{SshError, SshSession};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::error::{MonitorError, MonitorResult};
use crate::model::{HostTelemetrySample, MonitorPlatform};
use crate::parser::{
    MARKER_STAT, MONITOR_CMD_LINUX, MONITOR_CMD_MACOS, MONITOR_CMD_WINDOWS_PS, PrevRawCounters,
    monitor_cmd_windows_cmd, parse_linux_probe, parse_macos_probe, parse_windows_probe,
    sanitize_probe_stderr,
};
use crate::ring::{DEFAULT_RING_CAPACITY, TelemetryRing};

/// Dyn-compatible boxed future helper for [`CommandExecutor`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Default interval between host telemetry probes when visible and focused.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Default timeout for a single remote telemetry probe command.
///
/// Sized at 8 seconds so cold Windows WMI performance provider initialization
/// completes cleanly on the first probe without spurious timeouts.
pub const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(8);

/// Result of executing a lightweight remote telemetry probe command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_status: Option<u32>,
}

/// Abstract remote command runner used by [`HostMonitorSession`].
///
/// Production sessions plug in `SshCommandExecutor` backed by `terratty_ssh::SshSession`;
/// tests supply an in-memory mock executor.
pub trait CommandExecutor: Send + Sync {
    fn exec<'a>(
        &'a self,
        command: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, MonitorResult<ExecResult>>;
}

/// Production [`CommandExecutor`] adapter running probes over a multiplexed [`terratty_ssh::SshSession`].
#[derive(Debug, Clone)]
pub struct SshCommandExecutor {
    session: SshSession,
}

impl SshCommandExecutor {
    /// Wrap an active [`SshSession`] for lightweight multiplexed telemetry exec probes.
    pub fn new(session: SshSession) -> Self {
        Self { session }
    }

    /// Borrow the underlying [`SshSession`].
    pub fn session(&self) -> &SshSession {
        &self.session
    }
}

impl CommandExecutor for SshCommandExecutor {
    fn exec<'a>(
        &'a self,
        command: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, MonitorResult<ExecResult>> {
        let session = self.session.clone();
        let cmd = command.to_string();
        Box::pin(async move {
            let output = session.exec_command(&cmd, timeout).await.map_err(|err| {
                if matches!(err, SshError::Timeout(_)) {
                    MonitorError::Timeout
                } else {
                    MonitorError::Ssh(err)
                }
            })?;
            Ok(ExecResult {
                stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
                exit_status: output.exit_status,
            })
        })
    }
}

/// Configuration for [`HostMonitorSession`].
#[derive(Debug, Clone, Copy)]
pub struct MonitorConfig {
    pub poll_interval: Duration,
    pub command_timeout: Duration,
    pub platform: MonitorPlatform,
    pub initial_visible: bool,
    pub initial_focused: bool,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            poll_interval: DEFAULT_POLL_INTERVAL,
            command_timeout: DEFAULT_COMMAND_TIMEOUT,
            platform: MonitorPlatform::Auto,
            initial_visible: false,
            initial_focused: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LifecycleState {
    visible: bool,
    focused: bool,
    stopped: bool,
    poll_interval: Duration,
}

impl LifecycleState {
    fn is_active(self) -> bool {
        self.visible && self.focused && !self.stopped
    }
}

/// Background host telemetry collector with a strict zero-idle-wakeup lifecycle.
///
/// When either `visible == false` (monitor drawer closed or tab inactive) or
/// `focused == false` (application window unfocused), the background task parks
/// on a `watch::Receiver::changed()` future with NO active timer and executes
/// ZERO remote commands.
pub struct HostMonitorSession {
    executor: Arc<dyn CommandExecutor>,
    command_timeout: Duration,
    platform: Arc<RwLock<MonitorPlatform>>,
    windows_use_cmd: Arc<RwLock<bool>>,
    prev_counters: Arc<RwLock<Option<PrevRawCounters>>>,
    ring: Arc<RwLock<TelemetryRing<DEFAULT_RING_CAPACITY>>>,
    last_error: Arc<RwLock<Option<String>>>,
    lifecycle_tx: watch::Sender<LifecycleState>,
    sample_tx: watch::Sender<Option<HostTelemetrySample>>,
    update_tx: watch::Sender<u64>,
    poll_count: Arc<AtomicU64>,
    task: Option<JoinHandle<()>>,
}

impl HostMonitorSession {
    /// Start a new [`HostMonitorSession`] directly over a multiplexed [`SshSession`].
    pub fn from_ssh(session: SshSession, config: MonitorConfig) -> Self {
        Self::start(Arc::new(SshCommandExecutor::new(session)), config)
    }

    /// Start a new [`HostMonitorSession`] with the provided executor and config.
    pub fn start(executor: Arc<dyn CommandExecutor>, config: MonitorConfig) -> Self {
        let initial_state = LifecycleState {
            visible: config.initial_visible,
            focused: config.initial_focused,
            stopped: false,
            poll_interval: config.poll_interval.max(Duration::from_millis(50)),
        };

        let (lifecycle_tx, lifecycle_rx) = watch::channel(initial_state);
        let (sample_tx, _sample_rx) = watch::channel(None);
        let (update_tx, _update_rx) = watch::channel(0u64);

        let platform = Arc::new(RwLock::new(config.platform));
        let windows_use_cmd = Arc::new(RwLock::new(false));
        let prev_counters = Arc::new(RwLock::new(None));
        let ring = Arc::new(RwLock::new(TelemetryRing::new()));
        let last_error = Arc::new(RwLock::new(None));
        let poll_count = Arc::new(AtomicU64::new(0));

        let task_executor = Arc::clone(&executor);
        let task_platform = Arc::clone(&platform);
        let task_win_cmd = Arc::clone(&windows_use_cmd);
        let task_prev = Arc::clone(&prev_counters);
        let task_ring = Arc::clone(&ring);
        let task_err = Arc::clone(&last_error);
        let task_sample_tx = sample_tx.clone();
        let task_update_tx = update_tx.clone();
        let task_poll_count = Arc::clone(&poll_count);
        let command_timeout = config.command_timeout;

        let task = tokio::spawn(async move {
            collector_loop(
                task_executor,
                command_timeout,
                task_platform,
                task_win_cmd,
                task_prev,
                task_ring,
                task_err,
                lifecycle_rx,
                task_sample_tx,
                task_update_tx,
                task_poll_count,
            )
            .await;
        });

        Self {
            executor,
            command_timeout,
            platform,
            windows_use_cmd,
            prev_counters,
            ring,
            last_error,
            lifecycle_tx,
            sample_tx,
            update_tx,
            poll_count,
            task: Some(task),
        }
    }

    /// Update whether the host monitor drawer and its owning tab are visible.
    ///
    /// Setting `visible = false` immediately pauses the poll timer (zero wakeups).
    pub fn set_visible(&self, visible: bool) {
        self.lifecycle_tx.send_if_modified(|state| {
            if state.visible == visible {
                false
            } else {
                state.visible = visible;
                true
            }
        });
    }

    /// Update whether the desktop window is currently focused.
    ///
    /// Setting `focused = false` immediately pauses the poll timer (zero wakeups).
    pub fn set_focused(&self, focused: bool) {
        self.lifecycle_tx.send_if_modified(|state| {
            if state.focused == focused {
                false
            } else {
                state.focused = focused;
                true
            }
        });
    }

    /// Update the active polling interval (minimum 50ms).
    pub fn set_poll_interval(&self, interval: Duration) {
        let bounded = interval.max(Duration::from_millis(50));
        self.lifecycle_tx.send_if_modified(|state| {
            if state.poll_interval == bounded {
                false
            } else {
                state.poll_interval = bounded;
                true
            }
        });
    }

    /// Returns true when the session is actively polling (`visible && focused && !stopped`).
    pub fn is_polling(&self) -> bool {
        self.lifecycle_tx.borrow().is_active()
    }

    /// Subscribe to latest telemetry samples as they arrive.
    pub fn subscribe(&self) -> watch::Receiver<Option<HostTelemetrySample>> {
        self.sample_tx.subscribe()
    }

    /// Subscribe to all monitor UI state updates (both new samples and probe errors).
    pub fn subscribe_updates(&self) -> watch::Receiver<u64> {
        self.update_tx.subscribe()
    }

    /// Return the currently active or auto-detected target platform.
    pub fn detected_platform(&self) -> MonitorPlatform {
        *self.platform.read().expect("platform lock poisoned")
    }

    /// Return the most recent telemetry sample, if any.
    pub fn latest(&self) -> Option<HostTelemetrySample> {
        self.ring
            .read()
            .ok()
            .and_then(|ring| ring.latest().cloned())
    }

    /// Run a read-only closure against the fixed-capacity `TelemetryRing<60>`.
    pub fn with_ring<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&TelemetryRing<DEFAULT_RING_CAPACITY>) -> R,
    {
        let ring = self.ring.read().expect("monitor ring lock poisoned");
        f(&ring)
    }

    /// Return a chronological copy of all samples currently stored in the ring.
    pub fn snapshot_ring(&self) -> Vec<HostTelemetrySample> {
        self.with_ring(|ring| ring.iter_chronological().cloned().collect())
    }

    /// Last probe error message, cleared automatically once a probe succeeds.
    pub fn last_error(&self) -> Option<String> {
        self.last_error.read().ok().and_then(|e| e.clone())
    }

    /// Total number of probe executions initiated by this session.
    pub fn poll_count(&self) -> u64 {
        self.poll_count.load(Ordering::Relaxed)
    }

    /// Trigger a single immediate on-demand probe outside the background timer.
    pub async fn poll_now(&self) -> MonitorResult<HostTelemetrySample> {
        let mut platform = *self.platform.read().expect("platform lock poisoned");
        let mut win_cmd = *self
            .windows_use_cmd
            .read()
            .expect("windows_use_cmd lock poisoned");
        let prev = *self.prev_counters.read().expect("counters lock poisoned");
        self.poll_count.fetch_add(1, Ordering::Relaxed);
        let (sample, next_prev) = execute_probe(
            &self.executor,
            &mut platform,
            &mut win_cmd,
            prev,
            self.command_timeout,
        )
        .await?;

        *self.platform.write().expect("platform lock poisoned") = platform;
        *self
            .windows_use_cmd
            .write()
            .expect("windows_use_cmd lock poisoned") = win_cmd;
        *self.prev_counters.write().expect("counters lock poisoned") = Some(next_prev);
        self.ring
            .write()
            .expect("monitor ring lock poisoned")
            .push(sample.clone());
        *self.last_error.write().expect("last_error lock poisoned") = None;
        let _ = self.sample_tx.send_replace(Some(sample.clone()));
        self.update_tx.send_modify(|rev| *rev = rev.wrapping_add(1));
        Ok(sample)
    }

    /// Stop the background collector task cleanly and await its exit.
    pub async fn stop(mut self) {
        self.signal_stop();
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }

    fn signal_stop(&self) {
        self.lifecycle_tx.send_if_modified(|state| {
            if state.stopped {
                false
            } else {
                state.stopped = true;
                true
            }
        });
    }
}

impl Drop for HostMonitorSession {
    fn drop(&mut self) {
        self.signal_stop();
    }
}

#[allow(clippy::too_many_arguments)]
async fn collector_loop(
    executor: Arc<dyn CommandExecutor>,
    command_timeout: Duration,
    platform_lock: Arc<RwLock<MonitorPlatform>>,
    win_cmd_lock: Arc<RwLock<bool>>,
    prev_lock: Arc<RwLock<Option<PrevRawCounters>>>,
    ring_lock: Arc<RwLock<TelemetryRing<DEFAULT_RING_CAPACITY>>>,
    err_lock: Arc<RwLock<Option<String>>>,
    mut lifecycle_rx: watch::Receiver<LifecycleState>,
    sample_tx: watch::Sender<Option<HostTelemetrySample>>,
    update_tx: watch::Sender<u64>,
    poll_count: Arc<AtomicU64>,
) {
    loop {
        let state = *lifecycle_rx.borrow_and_update();
        if state.stopped {
            return;
        }

        // Strict zero-idle-wakeup gate: when hidden or unfocused, park purely on
        // the lifecycle watch channel with NO active sleep/interval timers.
        if !state.is_active() {
            if lifecycle_rx.changed().await.is_err() {
                return;
            }
            continue;
        }

        let mut platform = *platform_lock.read().expect("platform lock poisoned");
        let mut win_cmd = *win_cmd_lock.read().expect("windows_use_cmd lock poisoned");
        let prev = *prev_lock.read().expect("counters lock poisoned");
        poll_count.fetch_add(1, Ordering::Relaxed);

        let probe_outcome = tokio::select! {
            res = execute_probe(&executor, &mut platform, &mut win_cmd, prev, command_timeout) => Some(res),
            changed = lifecycle_rx.changed() => {
                if changed.is_err() || lifecycle_rx.borrow().stopped {
                    return;
                }
                None
            }
        };

        if let Some(outcome) = probe_outcome {
            match outcome {
                Ok((sample, next_prev)) => {
                    *platform_lock.write().expect("platform lock poisoned") = platform;
                    *win_cmd_lock.write().expect("windows_use_cmd lock poisoned") = win_cmd;
                    *prev_lock.write().expect("counters lock poisoned") = Some(next_prev);
                    ring_lock
                        .write()
                        .expect("monitor ring lock poisoned")
                        .push(sample.clone());
                    *err_lock.write().expect("last_error lock poisoned") = None;
                    let _ = sample_tx.send_replace(Some(sample));
                    update_tx.send_modify(|rev| *rev = rev.wrapping_add(1));
                }
                Err(err) => {
                    warn!(error = %err, "host telemetry probe failed");
                    *err_lock.write().expect("last_error lock poisoned") = Some(err.to_string());
                    update_tx.send_modify(|rev| *rev = rev.wrapping_add(1));
                }
            }
        } else {
            // Lifecycle state changed mid-probe (e.g., paused or hidden); re-evaluate immediately.
            continue;
        }

        let current_state = *lifecycle_rx.borrow_and_update();
        if current_state.stopped {
            return;
        }
        if !current_state.is_active() {
            continue;
        }

        // Sleep only while active; immediately aborted if hidden, unfocused, or stopped.
        tokio::select! {
            _ = tokio::time::sleep(current_state.poll_interval) => {}
            changed = lifecycle_rx.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
    }
}

async fn execute_probe(
    executor: &Arc<dyn CommandExecutor>,
    platform: &mut MonitorPlatform,
    windows_use_cmd: &mut bool,
    prev: Option<PrevRawCounters>,
    timeout: Duration,
) -> MonitorResult<(HostTelemetrySample, PrevRawCounters)> {
    let now_ms = current_unix_ms();

    match *platform {
        MonitorPlatform::Linux => {
            let res = run_checked(executor, MONITOR_CMD_LINUX, timeout).await?;
            parse_linux_probe(&res.stdout, now_ms, prev)
        }
        MonitorPlatform::MacOs => {
            let res = run_checked(executor, MONITOR_CMD_MACOS, timeout).await?;
            parse_macos_probe(&res.stdout, now_ms, prev)
        }
        MonitorPlatform::Windows => {
            execute_windows_probe(executor, windows_use_cmd, now_ms, prev, timeout).await
        }
        MonitorPlatform::Auto => {
            let linux_res = executor.exec(MONITOR_CMD_LINUX, timeout).await?;
            if let Ok(parsed) = parse_linux_probe(&linux_res.stdout, now_ms, prev) {
                *platform = MonitorPlatform::Linux;
                return Ok(parsed);
            }

            let is_posix_shell = linux_res.stdout.contains(MARKER_STAT);
            if is_posix_shell {
                debug!("linux /proc probe unavailable on POSIX host; falling back to macOS/BSD");
                let mac_res = executor.exec(MONITOR_CMD_MACOS, timeout).await?;
                if let Ok(parsed) = parse_macos_probe(&mac_res.stdout, now_ms, prev) {
                    *platform = MonitorPlatform::MacOs;
                    return Ok(parsed);
                }
            }

            debug!("trying Windows PowerShell/CMD telemetry probe");
            match execute_windows_probe(executor, windows_use_cmd, now_ms, prev, timeout).await {
                Ok(parsed) => {
                    *platform = MonitorPlatform::Windows;
                    Ok(parsed)
                }
                Err(MonitorError::Ssh(e)) => Err(MonitorError::Ssh(e)),
                Err(MonitorError::Timeout) => Err(MonitorError::Timeout),
                Err(win_err) => {
                    debug!(error = %win_err, "windows probe did not match target host");
                    if !is_posix_shell {
                        let mac_res = executor.exec(MONITOR_CMD_MACOS, timeout).await?;
                        if let Ok(parsed) = parse_macos_probe(&mac_res.stdout, now_ms, prev) {
                            *platform = MonitorPlatform::MacOs;
                            return Ok(parsed);
                        }
                    }
                    Err(win_err)
                }
            }
        }
    }
}

async fn execute_windows_probe(
    executor: &Arc<dyn CommandExecutor>,
    windows_use_cmd: &mut bool,
    now_ms: u64,
    prev: Option<PrevRawCounters>,
    timeout: Duration,
) -> MonitorResult<(HostTelemetrySample, PrevRawCounters)> {
    let primary_cmd = if *windows_use_cmd {
        monitor_cmd_windows_cmd()
    } else {
        MONITOR_CMD_WINDOWS_PS
    };

    let primary_res = executor.exec(primary_cmd, timeout).await?;
    if let Ok(parsed) = parse_windows_probe(&primary_res.stdout, now_ms, prev) {
        return Ok(parsed);
    }

    // Fall back between inline PowerShell (pwsh/powershell default shell) and
    // EncodedCommand wrapper (stock Windows OpenSSH cmd.exe default shell).
    let fallback_use_cmd = !*windows_use_cmd;
    let fallback_cmd = if fallback_use_cmd {
        monitor_cmd_windows_cmd()
    } else {
        MONITOR_CMD_WINDOWS_PS
    };
    let fallback_res = executor.exec(fallback_cmd, timeout).await?;
    match parse_windows_probe(&fallback_res.stdout, now_ms, prev) {
        Ok(parsed) => {
            *windows_use_cmd = fallback_use_cmd;
            Ok(parsed)
        }
        Err(parse_err) => {
            if fallback_res.stdout.trim().is_empty()
                && let Some(code) = fallback_res.exit_status
                && code != 0
            {
                return Err(MonitorError::CommandFailed {
                    command: "windows-probe".to_string(),
                    exit_status: Some(code),
                    stderr: sanitize_probe_stderr(&fallback_res.stderr),
                });
            }
            Err(parse_err)
        }
    }
}

async fn run_checked(
    executor: &Arc<dyn CommandExecutor>,
    command: &str,
    timeout: Duration,
) -> MonitorResult<ExecResult> {
    let res = executor.exec(command, timeout).await?;
    if res.stdout.trim().is_empty()
        && let Some(code) = res.exit_status
        && code != 0
    {
        return Err(MonitorError::CommandFailed {
            command: command.to_string(),
            exit_status: Some(code),
            stderr: sanitize_probe_stderr(&res.stderr),
        });
    }
    Ok(res)
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

/// Lightweight one-shot remote OS identification over an existing multiplexed [`SshSession`].
///
/// Inspects `/etc/os-release` + `uname -s` on POSIX hosts (identifying Ubuntu, Debian,
/// OpenWrt, Alpine, Arch, Fedora, RHEL/Rocky/CentOS, macOS, FreeBSD, or generic Linux)
/// and falls back cleanly to Windows detection when POSIX commands are rejected.
pub async fn detect_remote_os(session: &SshSession) -> Option<HostOs> {
    let timeout = Duration::from_secs(4);
    if let Ok(output) = session
        .exec_command(
            "cat /etc/os-release 2>/dev/null; uname -s 2>/dev/null",
            timeout,
        )
        .await
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        if let Some(os) = HostOs::from_probe_output(&stdout) {
            return Some(os);
        }
        let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
        if stderr.contains("cmdlet")
            || stderr.contains("c:\\dev\\null")
            || stderr.contains("not recognized as an internal or external command")
        {
            return Some(HostOs::Windows);
        }
    }

    if let Ok(output) = session
        .exec_command("[Environment]::OSVersion.VersionString", timeout)
        .await
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        if let Some(os) = HostOs::from_probe_output(&stdout) {
            return Some(os);
        }
    }

    if let Ok(output) = session.exec_command("ver", timeout).await {
        let stdout = String::from_utf8_lossy(&output.stdout);
        if let Some(os) = HostOs::from_probe_output(&stdout) {
            return Some(os);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockExecutor {
        exec_calls: AtomicU64,
        step: AtomicU64,
        is_macos: bool,
    }

    impl MockExecutor {
        fn linux() -> Self {
            Self {
                exec_calls: AtomicU64::new(0),
                step: AtomicU64::new(0),
                is_macos: false,
            }
        }

        fn macos() -> Self {
            Self {
                exec_calls: AtomicU64::new(0),
                step: AtomicU64::new(0),
                is_macos: true,
            }
        }

        fn calls(&self) -> u64 {
            self.exec_calls.load(Ordering::SeqCst)
        }
    }

    impl CommandExecutor for MockExecutor {
        fn exec<'a>(
            &'a self,
            command: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, MonitorResult<ExecResult>> {
            self.exec_calls.fetch_add(1, Ordering::SeqCst);
            let n = self.step.fetch_add(1, Ordering::SeqCst) + 1;
            let is_macos = self.is_macos;
            let cmd = command.to_string();

            Box::pin(async move {
                if is_macos && cmd.contains("/proc/stat") {
                    // Simulate macOS host where /proc does not exist.
                    return Ok(ExecResult {
                        stdout: "===TT_STAT===\n===TT_MEMINFO===\n===TT_LOADAVG===\n===TT_UPTIME===\n===TT_NETDEV===\n===TT_DF===\n".to_string(),
                        stderr: String::new(),
                        exit_status: Some(0),
                    });
                }

                if is_macos {
                    let stdout = format!(
                        "===TT_SYSCTL===\n\
                         vm.loadavg: {{ 1.10 0.90 0.80 }}\n\
                         hw.memsize: 8589934592\n\
                         kern.boottime: {{ sec = 1699990000, usec = 0 }}\n\
                         vm.swapusage: total = 1024.00M  used = 128.00M  free = 896.00M\n\
                         ===TT_VMSTAT===\n\
                         Mach Virtual Memory Statistics: (page size of 16384 bytes)\n\
                         Pages active: 100000.\n\
                         Pages wired down: 50000.\n\
                         Pages occupied by compressor: 10000.\n\
                         ===TT_TOP_CPU===\n\
                         CPU usage: 15.0% user, 5.0% sys, 80.0% idle\n\
                         ===TT_NETSTAT===\n\
                         Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll\n\
                         en0 1500 <Link#6> aa:bb:cc:dd:ee:ff 100 0 {} 100 0 {} 0\n\
                         ===TT_DF===\n\
                         Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                         /dev/disk3s1 1000000 500000 500000 50% /\n",
                        n * 1000,
                        n * 500
                    );
                    return Ok(ExecResult {
                        stdout,
                        stderr: String::new(),
                        exit_status: Some(0),
                    });
                }

                let busy = n * 200;
                let idle = n * 800;
                let stdout = format!(
                    "===TT_STAT===\n\
                     cpu {busy} 0 0 {idle} 0 0 0 0\n\
                     ===TT_MEMINFO===\n\
                     MemTotal: 8000000 kB\n\
                     MemAvailable: 4000000 kB\n\
                     ===TT_LOADAVG===\n\
                     0.50 0.40 0.30 1/100 1000\n\
                     ===TT_UPTIME===\n\
                     1234.5 2345.6\n\
                     ===TT_NETDEV===\n\
                     eth0: {} 10 0 0 0 0 0 0 {} 10 0 0 0 0 0 0\n\
                     ===TT_DF===\n\
                     Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                     /dev/vda1 1000000 250000 750000 25% /\n",
                    n * 10_000,
                    n * 5_000
                );
                Ok(ExecResult {
                    stdout,
                    stderr: String::new(),
                    exit_status: Some(0),
                })
            })
        }
    }

    #[tokio::test]
    async fn pause_when_hidden_or_unfocused_causes_zero_commands() {
        let executor = Arc::new(MockExecutor::linux());
        let session = HostMonitorSession::start(
            Arc::clone(&executor) as Arc<dyn CommandExecutor>,
            MonitorConfig {
                poll_interval: Duration::from_millis(50),
                command_timeout: Duration::from_secs(2),
                platform: MonitorPlatform::Linux,
                initial_visible: false,
                initial_focused: true,
            },
        );

        // Hidden at startup: ZERO commands executed even after multiple poll intervals.
        tokio::time::sleep(Duration::from_millis(160)).await;
        assert!(!session.is_polling());
        assert_eq!(executor.calls(), 0);
        assert!(session.latest().is_none());

        // Make visible while focused: should immediately poll and produce samples.
        let mut rx = session.subscribe();
        session.set_visible(true);
        assert!(session.is_polling());
        rx.changed().await.unwrap();
        assert!(session.latest().is_some());

        // Let at least one more poll run so delta CPU is computed.
        tokio::time::sleep(Duration::from_millis(90)).await;
        assert!(executor.calls() >= 2);
        assert!(session.snapshot_ring().len() >= 2);

        // Unfocus window: polling must stop completely (zero additional commands).
        session.set_focused(false);
        assert!(!session.is_polling());
        tokio::time::sleep(Duration::from_millis(30)).await;
        let count_after_unfocus = executor.calls();
        tokio::time::sleep(Duration::from_millis(180)).await;
        assert_eq!(
            executor.calls(),
            count_after_unfocus,
            "expected zero commands while window is unfocused"
        );

        // Refocus window, then hide drawer: resumes briefly, then stops again.
        session.set_focused(true);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(executor.calls() > count_after_unfocus);

        session.set_visible(false);
        tokio::time::sleep(Duration::from_millis(30)).await;
        let count_after_hide = executor.calls();
        tokio::time::sleep(Duration::from_millis(180)).await;
        assert_eq!(
            executor.calls(),
            count_after_hide,
            "expected zero commands while monitor drawer is hidden"
        );

        session.stop().await;
    }

    #[tokio::test]
    async fn auto_platform_falls_back_cleanly_to_macos() {
        let executor = Arc::new(MockExecutor::macos());
        let session = HostMonitorSession::start(
            Arc::clone(&executor) as Arc<dyn CommandExecutor>,
            MonitorConfig {
                poll_interval: Duration::from_secs(10),
                command_timeout: Duration::from_secs(2),
                platform: MonitorPlatform::Auto,
                initial_visible: false,
                initial_focused: true,
            },
        );

        let sample = session.poll_now().await.unwrap();
        assert!((sample.cpu_pct - 20.0).abs() < 0.01);
        assert_eq!(sample.mem_total_bytes, 8_589_934_592);
        assert_eq!(sample.disks.len(), 1);
        // First poll ran Linux probe (empty) + macOS fallback = 2 calls.
        assert_eq!(executor.calls(), 2);

        // Second poll remembers macOS directly = only 1 additional call!
        let _ = session.poll_now().await.unwrap();
        assert_eq!(executor.calls(), 3);

        session.stop().await;
    }

    #[tokio::test]
    async fn ssh_command_executor_collects_real_telemetry_over_loopback_ssh() {
        use terratty_core::SecretString;
        use terratty_ssh::test_harness::{TestServerConfig, TestSshServer};
        use terratty_ssh::{
            HostKeyDecision, KnownHostsStore, SshAuthMethod, SshConnectConfig, SshSession,
        };

        let tick = Arc::new(AtomicU64::new(0));
        let handler_tick = Arc::clone(&tick);
        let exec_handler = Arc::new(move |_cmd: &str| {
            let n = handler_tick.fetch_add(1, Ordering::SeqCst) + 1;
            let busy = n * 300;
            let idle = n * 700;
            let out = format!(
                "===TT_STAT===\n\
                 cpu {busy} 0 0 {idle} 0 0 0 0\n\
                 ===TT_MEMINFO===\n\
                 MemTotal: 16000000 kB\n\
                 MemAvailable: 8000000 kB\n\
                 SwapTotal: 0 kB\n\
                 ===TT_LOADAVG===\n\
                 0.75 0.60 0.50 1/120 4321\n\
                 ===TT_UPTIME===\n\
                 42000.0 84000.0\n\
                 ===TT_NETDEV===\n\
                 eth0: {} 10 0 0 0 0 0 0 {} 10 0 0 0 0 0 0\n\
                 ===TT_DF===\n\
                 Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                 tmpfs 1000000 1000 999000 1% /run\n\
                 /dev/nvme0n1p1 100000000 30000000 70000000 30% /\n",
                n * 50_000,
                n * 25_000
            );
            (out.into_bytes(), Vec::new(), 0u32)
        });

        let server = TestSshServer::start(
            TestServerConfig::new()
                .with_password("mon", "secret")
                .with_exec_handler(exec_handler),
        )
        .await
        .expect("start test ssh server");

        let accept_once: terratty_ssh::HostKeyVerifierFn =
            Arc::new(|_challenge| Box::pin(async { HostKeyDecision::AcceptOnce }));
        let cfg = SshConnectConfig::new(server.host(), server.port(), "mon")
            .with_auth(vec![SshAuthMethod::Password(SecretString::new("secret"))])
            .with_known_hosts(KnownHostsStore::empty())
            .with_host_key_verifier(accept_once);

        let ssh_session = SshSession::connect(cfg).await.expect("ssh connect");
        let monitor = HostMonitorSession::from_ssh(
            ssh_session.clone(),
            MonitorConfig {
                poll_interval: Duration::from_millis(60),
                command_timeout: Duration::from_secs(3),
                platform: MonitorPlatform::Auto,
                initial_visible: false,
                initial_focused: true,
            },
        );

        // Still hidden => zero SSH execs.
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(server.executed_commands().await.len(), 0);

        // Open drawer => probes run over real multiplexed SSH exec channels.
        let mut rx = monitor.subscribe();
        monitor.set_visible(true);
        tokio::time::timeout(Duration::from_secs(3), rx.changed())
            .await
            .expect("first sample timeout")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), rx.changed())
            .await
            .expect("second sample timeout")
            .unwrap();

        let latest = monitor.latest().expect("latest sample");
        assert!(
            (latest.cpu_pct - 30.0).abs() < 0.5,
            "cpu={}",
            latest.cpu_pct
        );
        assert!((latest.mem_usage_pct() - 50.0).abs() < 0.1);
        assert_eq!(latest.disks.len(), 1);
        assert_eq!(latest.disks[0].mount, "/");
        assert!(monitor.snapshot_ring().len() >= 2);

        let cmds = server.executed_commands().await;
        assert!(cmds.len() >= 2);
        assert_eq!(cmds[0], MONITOR_CMD_LINUX);

        monitor.stop().await;
        ssh_session.disconnect().await.unwrap();
    }

    struct WindowsMockExecutor {
        exec_calls: AtomicU64,
        step: AtomicU64,
        cmd_only: bool,
    }

    impl WindowsMockExecutor {
        fn new(cmd_only: bool) -> Self {
            Self {
                exec_calls: AtomicU64::new(0),
                step: AtomicU64::new(0),
                cmd_only,
            }
        }

        fn calls(&self) -> u64 {
            self.exec_calls.load(Ordering::SeqCst)
        }
    }

    impl CommandExecutor for WindowsMockExecutor {
        fn exec<'a>(
            &'a self,
            command: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, MonitorResult<ExecResult>> {
            self.exec_calls.fetch_add(1, Ordering::SeqCst);
            let cmd = command.to_string();
            let cmd_only = self.cmd_only;
            let n = self.step.fetch_add(1, Ordering::SeqCst) + 1;

            Box::pin(async move {
                if cmd.contains("/proc/stat") {
                    return Ok(ExecResult {
                        stdout: String::new(),
                        stderr: "\x1b[31;1mprintf: The term 'printf' is not recognized.\x1b[0m"
                            .to_string(),
                        exit_status: Some(1),
                    });
                }

                let is_encoded = cmd.starts_with("powershell.exe -NoProfile");
                if cmd_only && !is_encoded {
                    return Ok(ExecResult {
                        stdout: String::new(),
                        stderr: "'$ProgressPreference' is not recognized.".to_string(),
                        exit_status: Some(1),
                    });
                }

                let ts = 100_000_000 + n * 20_000_000;
                let idle = 50_000_000 + n * 16_000_000; // 20% busy
                let stdout = format!(
                    "===TT_WIN_CPU===\n\
                     {ts} {idle} 1\n\
                     ===TT_WIN_MEM===\n\
                     33554432 16777216 4194304 4096000\n\
                     ===TT_WIN_UPTIME===\n\
                     7200\n\
                     ===TT_WIN_NET===\n\
                     {} {}\n\
                     ===TT_WIN_DISK===\n\
                     536870912000\t268435456000\tNTFS\tC:\\\n",
                    n * 20_000,
                    n * 10_000
                );
                Ok(ExecResult {
                    stdout,
                    stderr: String::new(),
                    exit_status: Some(0),
                })
            })
        }
    }

    #[tokio::test]
    async fn auto_platform_falls_back_cleanly_to_windows_powershell() {
        let executor = Arc::new(WindowsMockExecutor::new(false));
        let session = HostMonitorSession::start(
            Arc::clone(&executor) as Arc<dyn CommandExecutor>,
            MonitorConfig {
                poll_interval: Duration::from_secs(10),
                command_timeout: Duration::from_secs(2),
                platform: MonitorPlatform::Auto,
                initial_visible: false,
                initial_focused: true,
            },
        );

        let s1 = session.poll_now().await.unwrap();
        assert_eq!(session.detected_platform(), MonitorPlatform::Windows);
        assert_eq!(s1.mem_total_bytes, 33_554_432 * 1024);
        assert_eq!(s1.disks.len(), 1);
        assert_eq!(s1.disks[0].mount, "C:\\");
        // First poll: Linux failed (1) + inline PowerShell succeeded (2).
        assert_eq!(executor.calls(), 2);

        // Second poll goes straight to cached inline PowerShell = only 1 call!
        let s2 = session.poll_now().await.unwrap();
        assert!((s2.cpu_pct - 20.0).abs() < 0.1, "cpu={}", s2.cpu_pct);
        assert_eq!(executor.calls(), 3);

        session.stop().await;
    }

    #[tokio::test]
    async fn auto_platform_falls_back_cleanly_to_windows_cmd_encoded() {
        let executor = Arc::new(WindowsMockExecutor::new(true));
        let session = HostMonitorSession::start(
            Arc::clone(&executor) as Arc<dyn CommandExecutor>,
            MonitorConfig {
                poll_interval: Duration::from_secs(10),
                command_timeout: Duration::from_secs(2),
                platform: MonitorPlatform::Auto,
                initial_visible: false,
                initial_focused: true,
            },
        );

        let s1 = session.poll_now().await.unwrap();
        assert_eq!(session.detected_platform(), MonitorPlatform::Windows);
        assert_eq!(s1.uptime_secs, 7200);
        // First poll: Linux failed (1) + inline PS failed (2) + EncodedCommand succeeded (3).
        assert_eq!(executor.calls(), 3);

        // Second poll goes straight to cached EncodedCommand = only 1 call!
        let s2 = session.poll_now().await.unwrap();
        assert!((s2.cpu_pct - 20.0).abs() < 0.1, "cpu={}", s2.cpu_pct);
        assert_eq!(executor.calls(), 4);

        session.stop().await;
    }
}
