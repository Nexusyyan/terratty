use std::time::{Duration, Instant};

/// Minimum interval between consecutive UI wakeups (4ms -> max 250 Hz).
pub const DEFAULT_COALESCE_MIN_MS: u64 = 4;

/// Maximum wait before flushing pending terminal bytes (8ms -> >= 125 Hz responsiveness).
pub const DEFAULT_COALESCE_MAX_MS: u64 = 8;

/// Maximum bytes buffered before forcing an immediate batch flush (256 KiB cap).
pub const DEFAULT_MAX_BATCH_BYTES: usize = 256 * 1024;

/// Target UI frame interval during sustained terminal output (~60 Hz).
pub const DEFAULT_UI_FRAME_INTERVAL_MS: u64 = 16;

/// Maximum bytes applied to `TerminalEngine::feed_bytes` per lock hold on the background reader.
pub const DEFAULT_ENGINE_FEED_CHUNK_BYTES: usize = 64 * 1024;

/// Configuration for `FrameCoalescer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoalescerConfig {
    pub min_interval: Duration,
    pub max_latency: Duration,
    pub max_batch_bytes: usize,
}

impl Default for CoalescerConfig {
    fn default() -> Self {
        Self {
            min_interval: Duration::from_millis(DEFAULT_COALESCE_MIN_MS),
            max_latency: Duration::from_millis(DEFAULT_COALESCE_MAX_MS),
            max_batch_bytes: DEFAULT_MAX_BATCH_BYTES,
        }
    }
}

/// Cumulative metrics for observability and flood testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CoalescerStats {
    pub bytes_in: u64,
    pub chunks_in: u64,
    pub batches_flushed: u64,
}

/// Frame-coalescing byte batcher (`4ms`-`8ms` window) bridging high-throughput
/// PTY / SSH output streams to GPUI `cx.notify()` updates without starving the UI thread.
#[derive(Debug)]
pub struct FrameCoalescer {
    config: CoalescerConfig,
    buffer: Vec<u8>,
    first_pending_at: Option<Instant>,
    last_flush_at: Option<Instant>,
    stats: CoalescerStats,
}

impl Default for FrameCoalescer {
    fn default() -> Self {
        Self::new(CoalescerConfig::default())
    }
}

impl FrameCoalescer {
    pub fn new(mut config: CoalescerConfig) -> Self {
        if config.max_latency < config.min_interval {
            config.max_latency = config.min_interval;
        }
        config.max_batch_bytes = config.max_batch_bytes.max(1024);
        Self {
            config,
            buffer: Vec::new(),
            first_pending_at: None,
            last_flush_at: None,
            stats: CoalescerStats::default(),
        }
    }

    pub const fn config(&self) -> CoalescerConfig {
        self.config
    }

    pub const fn stats(&self) -> CoalescerStats {
        self.stats
    }

    pub fn pending_bytes(&self) -> usize {
        self.buffer.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }

    /// Returns `true` when buffered bytes have reached `max_batch_bytes`.
    pub fn is_batch_full(&self) -> bool {
        self.buffer.len() >= self.config.max_batch_bytes
    }

    /// Append bytes during a channel drain loop. Returns `true` only when the batch byte
    /// ceiling (`max_batch_bytes`) is reached, unlike [`Self::push`] which also returns `true`
    /// once `min_interval` has elapsed.
    pub fn push_until_full(&mut self, bytes: &[u8]) -> bool {
        let _ = self.push_at(bytes, Instant::now());
        self.is_batch_full()
    }

    /// Append bytes using `Instant::now()`. Returns `true` if a flush is ready now.
    pub fn push(&mut self, bytes: &[u8]) -> bool {
        self.push_at(bytes, Instant::now())
    }

    /// Deterministic clock-injected variant of `push`.
    pub fn push_at(&mut self, bytes: &[u8], now: Instant) -> bool {
        if bytes.is_empty() {
            return self.should_flush_at(now);
        }
        if self.first_pending_at.is_none() {
            self.first_pending_at = Some(now);
        }
        self.buffer.extend_from_slice(bytes);
        self.stats.bytes_in = self.stats.bytes_in.saturating_add(bytes.len() as u64);
        self.stats.chunks_in = self.stats.chunks_in.saturating_add(1);
        self.should_flush_at(now)
    }

    /// Returns `true` when buffered bytes should be applied to `TerminalEngine` and painted.
    pub fn should_flush(&self) -> bool {
        self.should_flush_at(Instant::now())
    }

    /// Deterministic clock-injected variant of `should_flush`.
    pub fn should_flush_at(&self, now: Instant) -> bool {
        if self.buffer.is_empty() {
            return false;
        }

        // Backpressure safety valve: never allow unbounded accumulation under floods.
        if self.buffer.len() >= self.config.max_batch_bytes {
            return true;
        }

        let Some(first_pending) = self.first_pending_at else {
            return false;
        };

        // Respect hard latency ceiling (default 8ms).
        if now.saturating_duration_since(first_pending) >= self.config.max_latency {
            return true;
        }

        // After idle (> min_interval since last flush) or once min_interval elapsed,
        // flush promptly for snappy interactive keystroke echo.
        match self.last_flush_at {
            None => true,
            Some(last_flush) => {
                now.saturating_duration_since(last_flush) >= self.config.min_interval
            }
        }
    }

    /// Earliest instant at which pending bytes will become ready to flush.
    pub fn next_deadline(&self) -> Option<Instant> {
        let first_pending = self.first_pending_at?;
        if self.buffer.len() >= self.config.max_batch_bytes {
            return Some(first_pending);
        }
        let max_deadline = first_pending + self.config.max_latency;
        match self.last_flush_at {
            None => Some(first_pending),
            Some(last_flush) => {
                let min_deadline = last_flush + self.config.min_interval;
                Some(min_deadline.min(max_deadline))
            }
        }
    }

    /// Take the coalesced batch if ready (or force-flush if `force` is true).
    pub fn take_batch(&mut self, force: bool) -> Option<Vec<u8>> {
        self.take_batch_at(Instant::now(), force)
    }

    /// Deterministic clock-injected variant of `take_batch`.
    pub fn take_batch_at(&mut self, now: Instant, force: bool) -> Option<Vec<u8>> {
        if self.buffer.is_empty() {
            return None;
        }
        if !force && !self.should_flush_at(now) {
            return None;
        }

        let out = std::mem::take(&mut self.buffer);
        self.first_pending_at = None;
        self.last_flush_at = Some(now);
        self.stats.batches_flushed = self.stats.batches_flushed.saturating_add(1);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_rapid_bursts_within_4ms_to_8ms_window() {
        let mut coalescer = FrameCoalescer::default();
        let t0 = Instant::now();

        // First interactive echo after idle flushes immediately.
        assert!(coalescer.push_at(b"a", t0));
        assert_eq!(coalescer.take_batch_at(t0, false), Some(b"a".to_vec()));

        // Rapid burst within 1ms-3ms is coalesced instead of triggering per-chunk paints.
        assert!(!coalescer.push_at(b"line1\n", t0 + Duration::from_millis(1)));
        assert!(!coalescer.push_at(b"line2\n", t0 + Duration::from_millis(2)));
        assert!(!coalescer.push_at(b"line3\n", t0 + Duration::from_millis(3)));
        assert_eq!(
            coalescer.take_batch_at(t0 + Duration::from_millis(3), false),
            None
        );

        // At +4ms (min_interval since last flush), the combined batch flushes in one frame!
        let batch = coalescer
            .take_batch_at(t0 + Duration::from_millis(4), false)
            .expect("batch ready at 4ms");
        assert_eq!(batch, b"line1\nline2\nline3\n");
        assert_eq!(coalescer.stats().chunks_in, 4);
        assert_eq!(coalescer.stats().batches_flushed, 2);
    }

    #[test]
    fn flushes_immediately_when_max_batch_bytes_hit() {
        let cfg = CoalescerConfig {
            min_interval: Duration::from_millis(4),
            max_latency: Duration::from_millis(8),
            max_batch_bytes: 2048,
        };
        let mut coalescer = FrameCoalescer::new(cfg);
        let t0 = Instant::now();

        // Prime last_flush_at.
        coalescer.push_at(b"x", t0);
        let _ = coalescer.take_batch_at(t0, false);

        // Flood 2048 bytes only 1ms later -> forces immediate flush to bound memory.
        let flood = vec![b'A'; 2048];
        assert!(coalescer.push_at(&flood, t0 + Duration::from_millis(1)));
        let batch = coalescer
            .take_batch_at(t0 + Duration::from_millis(1), false)
            .unwrap();
        assert_eq!(batch.len(), 2048);
    }

    #[test]
    fn push_until_full_drains_past_min_interval_until_byte_cap() {
        let cfg = CoalescerConfig {
            min_interval: Duration::from_millis(4),
            max_latency: Duration::from_millis(8),
            max_batch_bytes: 1024,
        };
        let mut coalescer = FrameCoalescer::new(cfg);

        // Even on the very first chunk or after waiting > min_interval, `push_until_full`
        // must keep draining until `max_batch_bytes` is reached.
        let mut drained_chunks = 0usize;
        for _ in 0..100 {
            drained_chunks += 1;
            if coalescer.push_until_full(&[b'x'; 64]) {
                break;
            }
        }
        assert_eq!(drained_chunks, 16);
        assert_eq!(coalescer.pending_bytes(), 1024);
        assert!(coalescer.is_batch_full());
    }
}
