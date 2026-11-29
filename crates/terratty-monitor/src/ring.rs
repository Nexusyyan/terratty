use crate::model::{HostTelemetrySample, NetThroughput};

/// Default fixed ring capacity (60 samples = 2 minutes at a 2-second poll interval).
pub const DEFAULT_RING_CAPACITY: usize = 60;

/// Fixed-capacity ring buffer of [`HostTelemetrySample`] entries.
///
/// Backed by a fixed-size inline array so continuous 24-hour monitoring cannot
/// cause unbounded heap growth.
#[derive(Debug, Clone)]
pub struct TelemetryRing<const N: usize = DEFAULT_RING_CAPACITY> {
    slots: [Option<HostTelemetrySample>; N],
    next_write: usize,
    len: usize,
}

impl<const N: usize> Default for TelemetryRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> TelemetryRing<N> {
    /// Create an empty fixed-capacity telemetry ring buffer.
    pub fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| None),
            next_write: 0,
            len: 0,
        }
    }

    /// Maximum number of samples retained in this ring.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Number of samples currently stored (`<= N`).
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns true if no samples have been pushed yet.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Clear all stored samples and reset write cursors.
    pub fn clear(&mut self) {
        self.slots.fill(None);
        self.next_write = 0;
        self.len = 0;
    }

    /// Push a new telemetry sample, overwriting the oldest entry when full.
    pub fn push(&mut self, sample: HostTelemetrySample) {
        if N == 0 {
            return;
        }
        self.slots[self.next_write] = Some(sample);
        self.next_write = (self.next_write + 1) % N;
        if self.len < N {
            self.len += 1;
        }
    }

    /// Return the most recently pushed sample, if any.
    pub fn latest(&self) -> Option<&HostTelemetrySample> {
        if self.len == 0 || N == 0 {
            return None;
        }
        let idx = (self.next_write + N - 1) % N;
        self.slots[idx].as_ref()
    }

    /// Iterate over stored samples in chronological order (oldest to newest).
    pub fn iter_chronological(&self) -> impl Iterator<Item = &HostTelemetrySample> {
        let start = if self.len < N { 0 } else { self.next_write };
        let count = self.len;
        (0..count).filter_map(move |offset| {
            let idx = (start + offset) % N;
            self.slots[idx].as_ref()
        })
    }

    /// Chronological series of CPU utilization percentages (`0.0..=100.0`).
    pub fn cpu_series(&self) -> Vec<f32> {
        self.iter_chronological().map(|s| s.cpu_pct).collect()
    }

    /// Chronological series of memory utilization percentages (`0.0..=100.0`).
    pub fn mem_series(&self) -> Vec<f32> {
        self.iter_chronological()
            .map(HostTelemetrySample::mem_usage_pct)
            .collect()
    }

    /// Chronological series of network throughput rates (RX/TX bytes/sec).
    pub fn net_series(&self) -> Vec<NetThroughput> {
        self.iter_chronological()
            .map(HostTelemetrySample::net_throughput)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_sample(
        ts: u64,
        cpu: f32,
        mem_used: u64,
        mem_total: u64,
        rx: f64,
        tx: f64,
    ) -> HostTelemetrySample {
        HostTelemetrySample {
            timestamp_unix: ts,
            cpu_pct: cpu,
            mem_used_bytes: mem_used,
            mem_total_bytes: mem_total,
            net_rx_bps: rx,
            net_tx_bps: tx,
            ..Default::default()
        }
    }

    #[test]
    fn ring_60_wraparound_preserves_order_and_caps_size() {
        let mut ring = TelemetryRing::<60>::new();
        assert!(ring.is_empty());
        assert_eq!(ring.capacity(), 60);
        assert!(ring.latest().is_none());

        // Simulate 24 hours of samples at 2-second intervals (43,200 pushes).
        for i in 1u64..=43_200 {
            ring.push(make_sample(
                i,
                (i % 100) as f32,
                500,
                1000,
                (i * 10) as f64,
                (i * 20) as f64,
            ));
        }

        assert_eq!(ring.len(), 60);
        assert_eq!(ring.latest().unwrap().timestamp_unix, 43_200);

        let timestamps: Vec<u64> = ring
            .iter_chronological()
            .map(|s| s.timestamp_unix)
            .collect();
        let expected: Vec<u64> = (43_141..=43_200).collect();
        assert_eq!(timestamps, expected);

        let cpu = ring.cpu_series();
        assert_eq!(cpu.len(), 60);
        assert_eq!(cpu[0], (43_141 % 100) as f32);
        assert_eq!(cpu[59], (43_200 % 100) as f32);

        let mem = ring.mem_series();
        assert_eq!(mem.len(), 60);
        assert!((mem[0] - 50.0).abs() < 0.01);

        let net = ring.net_series();
        assert_eq!(net.len(), 60);
        assert_eq!(net[0].rx_bytes_per_sec, 431_410.0);
        assert_eq!(net[59].tx_bytes_per_sec, 864_000.0);

        ring.clear();
        assert!(ring.is_empty());
        assert!(ring.latest().is_none());
    }

    #[test]
    fn small_ring_partial_and_exact_fill() {
        let mut ring = TelemetryRing::<3>::new();
        ring.push(make_sample(10, 10.0, 1, 4, 1.0, 2.0));
        ring.push(make_sample(20, 20.0, 2, 4, 3.0, 4.0));
        assert_eq!(ring.len(), 2);
        assert_eq!(ring.latest().unwrap().timestamp_unix, 20);
        assert_eq!(ring.cpu_series(), vec![10.0, 20.0]);
        assert_eq!(ring.mem_series(), vec![25.0, 50.0]);

        ring.push(make_sample(30, 30.0, 3, 4, 5.0, 6.0));
        assert_eq!(ring.cpu_series(), vec![10.0, 20.0, 30.0]);

        ring.push(make_sample(40, 40.0, 4, 4, 7.0, 8.0));
        assert_eq!(ring.cpu_series(), vec![20.0, 30.0, 40.0]);
        assert_eq!(ring.latest().unwrap().timestamp_unix, 40);
    }
}
