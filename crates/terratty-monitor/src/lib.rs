pub mod collector;
pub mod error;
pub mod model;
pub mod parser;
pub mod ring;

pub use collector::{
    BoxFuture, CommandExecutor, DEFAULT_COMMAND_TIMEOUT, DEFAULT_POLL_INTERVAL, ExecResult,
    HostMonitorSession, MonitorConfig, SshCommandExecutor,
};
pub use error::{MonitorError, MonitorResult};
pub use model::{DiskUsage, HostTelemetrySample, MonitorPlatform, NetThroughput};
pub use parser::{
    MARKER_DF, MARKER_LOADAVG, MARKER_MEMINFO, MARKER_NETDEV, MARKER_NETSTAT, MARKER_STAT,
    MARKER_SYSCTL, MARKER_TOP_CPU, MARKER_UPTIME, MARKER_VMSTAT, MONITOR_CMD_LINUX,
    MONITOR_CMD_MACOS, PrevRawCounters, compute_cpu_pct, compute_net_bps, is_pseudo_filesystem,
    parse_df_pk, parse_linux_probe, parse_macos_probe, parse_proc_net_dev, parse_proc_stat_cpu,
    split_sections,
};
pub use ring::{DEFAULT_RING_CAPACITY, TelemetryRing};

/// Smoke check confirming `terratty-monitor` links cleanly against `terratty-ssh`.
pub fn crate_ready() -> bool {
    terratty_ssh::crate_ready()
}
