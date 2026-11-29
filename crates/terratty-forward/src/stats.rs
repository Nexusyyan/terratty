use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;

/// Lifecycle state of an active or managed port-forwarding rule.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ForwardState {
    #[default]
    Stopped,
    Starting,
    Active,
    Reconnecting {
        attempt: u32,
        next_retry_ms: u64,
    },
    Error(String),
}

impl ForwardState {
    /// Returns true when the tunnel is actively forwarding traffic.
    pub fn is_active(&self) -> bool {
        matches!(self, ForwardState::Active)
    }

    /// Returns true when the tunnel is in any non-terminal running state.
    pub fn is_running(&self) -> bool {
        matches!(
            self,
            ForwardState::Starting | ForwardState::Active | ForwardState::Reconnecting { .. }
        )
    }
}

/// Immutable snapshot of traffic counters for UI display and serialization.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardMetricsSnapshot {
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub active_connections: u64,
    pub total_connections: u64,
}

/// Lock-free atomic traffic and connection counters shared across tunnel tasks.
#[derive(Debug, Default)]
pub struct ForwardMetrics {
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
    active_connections: AtomicU64,
    total_connections: AtomicU64,
}

impl ForwardMetrics {
    /// Create a zeroed metrics collector.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record outbound bytes sent into the tunnel.
    pub fn add_tx(&self, bytes: u64) {
        self.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Record inbound bytes received from the tunnel.
    pub fn add_rx(&self, bytes: u64) {
        self.bytes_rx.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Increment active and total connection counters, returning an RAII guard
    /// that decrements `active_connections` when dropped.
    pub fn track_connection(self: &Arc<Self>) -> ActiveConnectionGuard {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
        self.total_connections.fetch_add(1, Ordering::Relaxed);
        ActiveConnectionGuard {
            metrics: Arc::clone(self),
        }
    }

    /// Total outbound bytes transferred.
    pub fn bytes_tx(&self) -> u64 {
        self.bytes_tx.load(Ordering::Relaxed)
    }

    /// Total inbound bytes transferred.
    pub fn bytes_rx(&self) -> u64 {
        self.bytes_rx.load(Ordering::Relaxed)
    }

    /// Currently active proxied connections.
    pub fn active_connections(&self) -> u64 {
        self.active_connections.load(Ordering::Relaxed)
    }

    /// Cumulative proxied connections handled since start.
    pub fn total_connections(&self) -> u64 {
        self.total_connections.load(Ordering::Relaxed)
    }

    /// Capture a point-in-time snapshot of all counters.
    pub fn snapshot(&self) -> ForwardMetricsSnapshot {
        ForwardMetricsSnapshot {
            bytes_tx: self.bytes_tx(),
            bytes_rx: self.bytes_rx(),
            active_connections: self.active_connections(),
            total_connections: self.total_connections(),
        }
    }

    /// Reset all counters to zero.
    pub fn reset(&self) {
        self.bytes_tx.store(0, Ordering::Relaxed);
        self.bytes_rx.store(0, Ordering::Relaxed);
        self.active_connections.store(0, Ordering::Relaxed);
        self.total_connections.store(0, Ordering::Relaxed);
    }
}

/// RAII guard that decrements `active_connections` when a proxied stream ends.
#[derive(Debug)]
pub struct ActiveConnectionGuard {
    metrics: Arc<ForwardMetrics>,
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        let _ = self.metrics.active_connections.try_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |current| Some(current.saturating_sub(1)),
        );
    }
}

/// Bounded exponential backoff schedule (`1s -> 2s -> 4s -> 8s -> 16s -> 30s`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackoffPolicy {
    pub initial_delay: Duration,
    pub max_delay: Duration,
    pub multiplier: u32,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            initial_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
            multiplier: 2,
        }
    }
}

impl BackoffPolicy {
    /// Construct a custom bounded exponential backoff policy.
    pub fn new(initial_delay: Duration, max_delay: Duration) -> Self {
        let effective_max = max_delay.max(initial_delay);
        Self {
            initial_delay,
            max_delay: effective_max,
            multiplier: 2,
        }
    }

    /// Compute the bounded delay for a 1-based reconnect attempt number.
    ///
    /// Attempt `1` yields `initial_delay`, attempt `2` yields `initial_delay * 2`,
    /// continuing exponentially up to `max_delay`. Passing `0` yields `initial_delay`.
    pub fn delay_for_attempt(&self, attempt: u32) -> Duration {
        let exp = attempt.saturating_sub(1);
        let mult = self.multiplier.max(1);
        let Some(factor) = mult.checked_pow(exp) else {
            return self.max_delay;
        };
        match self.initial_delay.checked_mul(factor) {
            Some(delay) => delay.min(self.max_delay),
            None => self.max_delay,
        }
    }

    /// Create a stateful counter that tracks successive attempts.
    pub fn tracker(&self) -> BackoffTracker {
        BackoffTracker {
            policy: *self,
            attempt: 0,
        }
    }
}

/// Stateful helper tracking reconnect attempts for a single forward rule.
#[derive(Debug, Clone, Copy)]
pub struct BackoffTracker {
    policy: BackoffPolicy,
    attempt: u32,
}

impl BackoffTracker {
    /// Advance to the next attempt and return `(attempt_number, delay)`.
    pub fn next_delay(&mut self) -> (u32, Duration) {
        self.attempt = self.attempt.saturating_add(1);
        let delay = self.policy.delay_for_attempt(self.attempt);
        (self.attempt, delay)
    }

    /// Reset attempt count after a tunnel becomes active again.
    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    /// Current attempt counter (`0` when healthy).
    pub fn current_attempt(&self) -> u32 {
        self.attempt
    }
}

/// Lightweight, cancel-safe cooperative cancellation token backed by `tokio::sync::watch`.
#[derive(Clone, Debug)]
pub struct CancellationToken {
    tx: Arc<watch::Sender<bool>>,
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancellationToken {
    /// Create a new uncancelled token.
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self { tx: Arc::new(tx) }
    }

    /// Signal cancellation to all current and future waiters.
    pub fn cancel(&self) {
        let _ = self.tx.send_replace(true);
    }

    /// Returns true if `cancel()` has been called.
    pub fn is_cancelled(&self) -> bool {
        *self.tx.borrow()
    }

    /// Wait asynchronously until `cancel()` is invoked.
    ///
    /// Cancel-safe for use inside `tokio::select!`.
    pub async fn cancelled(&self) {
        let mut rx = self.tx.subscribe();
        if *rx.borrow_and_update() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow_and_update() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_backoff_schedule_matches_1s_to_30s_cap() {
        let policy = BackoffPolicy::default();
        assert_eq!(policy.delay_for_attempt(0), Duration::from_secs(1));
        assert_eq!(policy.delay_for_attempt(1), Duration::from_secs(1));
        assert_eq!(policy.delay_for_attempt(2), Duration::from_secs(2));
        assert_eq!(policy.delay_for_attempt(3), Duration::from_secs(4));
        assert_eq!(policy.delay_for_attempt(4), Duration::from_secs(8));
        assert_eq!(policy.delay_for_attempt(5), Duration::from_secs(16));
        assert_eq!(policy.delay_for_attempt(6), Duration::from_secs(30));
        assert_eq!(policy.delay_for_attempt(7), Duration::from_secs(30));
        assert_eq!(policy.delay_for_attempt(100), Duration::from_secs(30));
    }

    #[test]
    fn backoff_tracker_resets_cleanly() {
        let policy = BackoffPolicy::new(Duration::from_millis(25), Duration::from_millis(80));
        let mut tracker = policy.tracker();
        assert_eq!(tracker.next_delay(), (1, Duration::from_millis(25)));
        assert_eq!(tracker.next_delay(), (2, Duration::from_millis(50)));
        assert_eq!(tracker.next_delay(), (3, Duration::from_millis(80)));
        assert_eq!(tracker.next_delay(), (4, Duration::from_millis(80)));

        tracker.reset();
        assert_eq!(tracker.current_attempt(), 0);
        assert_eq!(tracker.next_delay(), (1, Duration::from_millis(25)));
    }

    #[test]
    fn metrics_connection_guard_decrements_on_drop() {
        let metrics = Arc::new(ForwardMetrics::new());
        {
            let _g1 = metrics.track_connection();
            let _g2 = metrics.track_connection();
            metrics.add_tx(120);
            metrics.add_rx(340);
            let snap = metrics.snapshot();
            assert_eq!(snap.active_connections, 2);
            assert_eq!(snap.total_connections, 2);
            assert_eq!(snap.bytes_tx, 120);
            assert_eq!(snap.bytes_rx, 340);
        }
        let snap = metrics.snapshot();
        assert_eq!(snap.active_connections, 0);
        assert_eq!(snap.total_connections, 2);
    }

    #[tokio::test]
    async fn cancellation_token_wakes_waiters_and_handles_precancel() {
        let token = CancellationToken::new();
        assert!(!token.is_cancelled());

        let cloned = token.clone();
        let waiter = tokio::spawn(async move {
            cloned.cancelled().await;
        });

        token.cancel();
        assert!(token.is_cancelled());
        waiter.await.expect("waiter task panicked");

        // Already cancelled returns immediately.
        token.cancelled().await;
    }
}
