use serde::{Deserialize, Serialize};

/// Filesystem capacity snapshot parsed from POSIX `df -Pk`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskUsage {
    pub mount: String,
    pub filesystem: String,
    pub used_bytes: u64,
    pub total_bytes: u64,
    pub usage_pct: f32,
}

/// Network throughput sample computed from counter deltas across probes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct NetThroughput {
    pub rx_bytes_per_sec: f64,
    pub tx_bytes_per_sec: f64,
}

/// Target operating system selection for host telemetry probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitorPlatform {
    #[default]
    Auto,
    Linux,
    MacOs,
    Windows,
}

/// Point-in-time system telemetry snapshot for a monitored remote host.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HostTelemetrySample {
    pub timestamp_unix: u64,
    pub cpu_pct: f32,
    pub load_1m: f32,
    pub load_5m: f32,
    pub load_15m: f32,
    pub mem_used_bytes: u64,
    pub mem_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_total_bytes: u64,
    pub uptime_secs: u64,
    pub net_rx_bps: f64,
    pub net_tx_bps: f64,
    pub disks: Vec<DiskUsage>,
}

impl HostTelemetrySample {
    /// Memory usage percentage clamped to `0.0..=100.0`.
    pub fn mem_usage_pct(&self) -> f32 {
        if self.mem_total_bytes == 0 {
            return 0.0;
        }
        let pct = (self.mem_used_bytes as f64 / self.mem_total_bytes as f64) * 100.0;
        pct.clamp(0.0, 100.0) as f32
    }

    /// Swap usage percentage clamped to `0.0..=100.0`, returning `0.0` when swap is absent.
    pub fn swap_usage_pct(&self) -> f32 {
        if self.swap_total_bytes == 0 {
            return 0.0;
        }
        let pct = (self.swap_used_bytes as f64 / self.swap_total_bytes as f64) * 100.0;
        pct.clamp(0.0, 100.0) as f32
    }

    /// Convenience accessor for network throughput rates.
    pub fn net_throughput(&self) -> NetThroughput {
        NetThroughput {
            rx_bytes_per_sec: self.net_rx_bps,
            tx_bytes_per_sec: self.net_tx_bps,
        }
    }
}
