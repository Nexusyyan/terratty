pub mod collector;
pub mod error;
pub mod model;
pub mod parser;
pub mod ring;

pub use collector::{
    BoxFuture, CommandExecutor, DEFAULT_COMMAND_TIMEOUT, DEFAULT_POLL_INTERVAL, ExecResult,
    HostMonitorSession, MonitorConfig, SshCommandExecutor, detect_remote_os,
};
pub use error::{MonitorError, MonitorResult};
pub use model::{DiskUsage, HostTelemetrySample, MonitorPlatform, NetThroughput};
pub use parser::{
    MARKER_DF, MARKER_LOADAVG, MARKER_MEMINFO, MARKER_NETDEV, MARKER_NETSTAT, MARKER_STAT,
    MARKER_SYSCTL, MARKER_TOP_CPU, MARKER_UPTIME, MARKER_VMSTAT, MARKER_WIN_CPU, MARKER_WIN_DISK,
    MARKER_WIN_MEM, MARKER_WIN_NET, MARKER_WIN_UPTIME, MONITOR_CMD_LINUX, MONITOR_CMD_MACOS,
    MONITOR_CMD_WINDOWS_PS, PrevRawCounters, compute_cpu_pct, compute_net_bps,
    is_pseudo_filesystem, monitor_cmd_windows_cmd, parse_df_pk, parse_linux_probe,
    parse_macos_probe, parse_proc_net_dev, parse_proc_stat_cpu, parse_windows_probe,
    sanitize_probe_stderr, split_sections,
};
pub use ring::{DEFAULT_RING_CAPACITY, TelemetryRing};

/// Smoke check confirming `terratty-monitor` links cleanly against `terratty-ssh`.
pub fn crate_ready() -> bool {
    terratty_ssh::crate_ready()
}
