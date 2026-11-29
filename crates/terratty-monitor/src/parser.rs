use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};

use crate::error::{MonitorError, MonitorResult};
use crate::model::{DiskUsage, HostTelemetrySample};

/// Sentinel markers separating sections in compound SSH monitor commands.
pub const MARKER_STAT: &str = "===TT_STAT===";
pub const MARKER_MEMINFO: &str = "===TT_MEMINFO===";
pub const MARKER_LOADAVG: &str = "===TT_LOADAVG===";
pub const MARKER_UPTIME: &str = "===TT_UPTIME===";
pub const MARKER_NETDEV: &str = "===TT_NETDEV===";
pub const MARKER_DF: &str = "===TT_DF===";

pub const MARKER_SYSCTL: &str = "===TT_SYSCTL===";
pub const MARKER_VMSTAT: &str = "===TT_VMSTAT===";
pub const MARKER_TOP_CPU: &str = "===TT_TOP_CPU===";
pub const MARKER_NETSTAT: &str = "===TT_NETSTAT===";

pub const MARKER_WIN_CPU: &str = "===TT_WIN_CPU===";
pub const MARKER_WIN_MEM: &str = "===TT_WIN_MEM===";
pub const MARKER_WIN_UPTIME: &str = "===TT_WIN_UPTIME===";
pub const MARKER_WIN_NET: &str = "===TT_WIN_NET===";
pub const MARKER_WIN_DISK: &str = "===TT_WIN_DISK===";

/// Single lightweight POSIX shell command capturing Linux `/proc` telemetry and
/// POSIX `df -Pk` in one multiplexed SSH exec channel.
pub const MONITOR_CMD_LINUX: &str = "printf '===TT_STAT===\\n'; head -n 1 /proc/stat 2>/dev/null; printf '===TT_MEMINFO===\\n'; cat /proc/meminfo 2>/dev/null; printf '===TT_LOADAVG===\\n'; cat /proc/loadavg 2>/dev/null; printf '===TT_UPTIME===\\n'; cat /proc/uptime 2>/dev/null; printf '===TT_NETDEV===\\n'; cat /proc/net/dev 2>/dev/null; printf '===TT_DF===\\n'; df -Pk 2>/dev/null";

/// Single lightweight fallback probe command for macOS and BSD targets.
pub const MONITOR_CMD_MACOS: &str = "printf '===TT_SYSCTL===\\n'; sysctl vm.loadavg hw.memsize kern.boottime vm.swapusage 2>/dev/null; printf '===TT_VMSTAT===\\n'; vm_stat 2>/dev/null; printf '===TT_TOP_CPU===\\n'; top -l 1 -n 0 -s 0 2>/dev/null | grep -i 'CPU usage' || true; printf '===TT_NETSTAT===\\n'; netstat -ibn 2>/dev/null; printf '===TT_DF===\\n'; df -Pk 2>/dev/null";

/// Single zero-double-quote PowerShell probe command compatible with both
/// Windows PowerShell 5.1 and PowerShell 7 (`pwsh`).
///
/// Uses locale-independent CIM raw counters (`Win32_PerfRawData_PerfOS_Processor`
/// for cumulative 100ns CPU deltas, `Win32_OperatingSystem` for memory/pagefile/boot
/// time) plus direct .NET `NetworkInterface` (filtered to adapters with unicast
/// addresses to exclude NDIS lightweight filter duplicates) and `DriveInfo`.
pub const MONITOR_CMD_WINDOWS_PS: &str = "$ProgressPreference='SilentlyContinue';$ErrorActionPreference='SilentlyContinue';$os=Get-CimInstance Win32_OperatingSystem -Property TotalVisibleMemorySize,FreePhysicalMemory,SizeStoredInPagingFiles,FreeSpaceInPagingFiles,LastBootUpTime;$c=Get-CimInstance Win32_PerfRawData_PerfOS_Processor -Filter 'Name=''_Total''' -Property PercentProcessorTime,Timestamp_Sys100NS;$q=Get-CimInstance Win32_PerfRawData_PerfOS_System -Property ProcessorQueueLength;$up=if($os.LastBootUpTime){[long]((Get-Date)-$os.LastBootUpTime).TotalSeconds}else{0};$rx=[long]0;$tx=[long]0;foreach($n in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()){if($n.OperationalStatus -eq 'Up' -and $n.NetworkInterfaceType -ne 'Loopback' -and $n.GetIPProperties().UnicastAddresses.Count -gt 0){$s=$n.GetIPStatistics();$rx+=$s.BytesReceived;$tx+=$s.BytesSent}};Write-Output '===TT_WIN_CPU===';Write-Output (@([uint64]$c.Timestamp_Sys100NS,[uint64]$c.PercentProcessorTime,[uint64]$q.ProcessorQueueLength) -join ' ');Write-Output '===TT_WIN_MEM===';Write-Output (@([uint64]$os.TotalVisibleMemorySize,[uint64]$os.FreePhysicalMemory,[uint64]$os.SizeStoredInPagingFiles,[uint64]$os.FreeSpaceInPagingFiles) -join ' ');Write-Output '===TT_WIN_UPTIME===';Write-Output $up;Write-Output '===TT_WIN_NET===';Write-Output (@($rx,$tx) -join ' ');Write-Output '===TT_WIN_DISK===';foreach($d in [IO.DriveInfo]::GetDrives()){if($d.DriveType -eq 'Fixed' -and $d.IsReady){Write-Output (@($d.TotalSize,$d.TotalFreeSpace,$d.DriveFormat,$d.Name) -join [char]9)}}";

/// Shell-agnostic Windows probe wrapper using `-EncodedCommand` (UTF-16LE Base64)
/// so it executes cleanly under stock Windows OpenSSH `cmd.exe` as well as PowerShell.
pub fn monitor_cmd_windows_cmd() -> &'static str {
    static ENCODED: OnceLock<String> = OnceLock::new();
    ENCODED.get_or_init(|| {
        let mut utf16le = Vec::with_capacity(MONITOR_CMD_WINDOWS_PS.len() * 2);
        for unit in MONITOR_CMD_WINDOWS_PS.encode_utf16() {
            utf16le.extend_from_slice(&unit.to_le_bytes());
        }
        let b64 = BASE64.encode(&utf16le);
        format!(
            "powershell.exe -NoProfile -NonInteractive -OutputFormat Text -ExecutionPolicy Bypass -EncodedCommand {b64}"
        )
    })
}

/// Previous raw cumulative counters retained between consecutive probes to
/// compute CPU utilization and network throughput deltas.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrevRawCounters {
    pub timestamp_ms: u64,
    pub cpu_total_jiffies: u64,
    pub cpu_idle_jiffies: u64,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
}

/// Split compound command output into named sections keyed by sentinel lines.
pub fn split_sections(output: &str) -> HashMap<&str, String> {
    let mut sections: HashMap<&str, String> = HashMap::new();
    let mut current: Option<&str> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.starts_with("===TT_") && trimmed.ends_with("===") {
            current = Some(trimmed);
            sections.entry(trimmed).or_default();
            continue;
        }
        if let Some(key) = current {
            let entry = sections.entry(key).or_default();
            if !entry.is_empty() {
                entry.push('\n');
            }
            entry.push_str(line);
        }
    }

    sections
}

/// Parse the output of [`MONITOR_CMD_LINUX`] into a [`HostTelemetrySample`] and
/// updated [`PrevRawCounters`].
pub fn parse_linux_probe(
    output: &str,
    now_ms: u64,
    prev: Option<PrevRawCounters>,
) -> MonitorResult<(HostTelemetrySample, PrevRawCounters)> {
    let sections = split_sections(output);

    let stat_str = sections.get(MARKER_STAT).map(String::as_str).unwrap_or("");
    let mem_str = sections
        .get(MARKER_MEMINFO)
        .map(String::as_str)
        .unwrap_or("");
    let load_str = sections
        .get(MARKER_LOADAVG)
        .map(String::as_str)
        .unwrap_or("");
    let uptime_str = sections
        .get(MARKER_UPTIME)
        .map(String::as_str)
        .unwrap_or("");
    let net_str = sections
        .get(MARKER_NETDEV)
        .map(String::as_str)
        .unwrap_or("");
    let df_str = sections.get(MARKER_DF).map(String::as_str).unwrap_or("");

    let cpu_jiffies = parse_proc_stat_cpu(stat_str);
    let mem = parse_proc_meminfo(mem_str);

    if cpu_jiffies.is_none() && mem.mem_total_bytes == 0 {
        return Err(MonitorError::ParseError(
            "linux /proc/stat and /proc/meminfo sections are both empty".to_string(),
        ));
    }

    let (cpu_total, cpu_idle) = cpu_jiffies.unwrap_or((0, 0));
    let cpu_pct = compute_cpu_pct(cpu_total, cpu_idle, prev);

    let (load_1m, load_5m, load_15m) = parse_proc_loadavg(load_str);
    let uptime_secs = parse_proc_uptime(uptime_str);
    let (net_rx_total, net_tx_total) = parse_proc_net_dev(net_str);
    let (net_rx_bps, net_tx_bps) = compute_net_bps(net_rx_total, net_tx_total, now_ms, prev);
    let disks = parse_df_pk(df_str);

    let next_counters = PrevRawCounters {
        timestamp_ms: now_ms,
        cpu_total_jiffies: cpu_total,
        cpu_idle_jiffies: cpu_idle,
        net_rx_bytes: net_rx_total,
        net_tx_bytes: net_tx_total,
    };

    let sample = HostTelemetrySample {
        timestamp_unix: now_ms / 1000,
        cpu_pct,
        load_1m,
        load_5m,
        load_15m,
        mem_used_bytes: mem.mem_used_bytes,
        mem_total_bytes: mem.mem_total_bytes,
        swap_used_bytes: mem.swap_used_bytes,
        swap_total_bytes: mem.swap_total_bytes,
        uptime_secs,
        net_rx_bps,
        net_tx_bps,
        disks,
    };

    Ok((sample, next_counters))
}

/// Parse the output of [`MONITOR_CMD_MACOS`] into a [`HostTelemetrySample`] and
/// updated [`PrevRawCounters`].
pub fn parse_macos_probe(
    output: &str,
    now_ms: u64,
    prev: Option<PrevRawCounters>,
) -> MonitorResult<(HostTelemetrySample, PrevRawCounters)> {
    let sections = split_sections(output);

    let sysctl_str = sections
        .get(MARKER_SYSCTL)
        .map(String::as_str)
        .unwrap_or("");
    let vmstat_str = sections
        .get(MARKER_VMSTAT)
        .map(String::as_str)
        .unwrap_or("");
    let top_cpu_str = sections
        .get(MARKER_TOP_CPU)
        .map(String::as_str)
        .unwrap_or("");
    let netstat_str = sections
        .get(MARKER_NETSTAT)
        .map(String::as_str)
        .unwrap_or("");
    let df_str = sections.get(MARKER_DF).map(String::as_str).unwrap_or("");

    let sysctl = parse_macos_sysctl(sysctl_str, now_ms / 1000);
    let vm_used = parse_macos_vm_stat(vmstat_str);

    if sysctl.mem_total_bytes == 0 && vm_used == 0 && df_str.trim().is_empty() {
        return Err(MonitorError::ParseError(
            "macOS/BSD probe produced no usable sysctl, vm_stat, or df data".to_string(),
        ));
    }

    let mem_used_bytes = if sysctl.mem_total_bytes > 0 {
        vm_used.min(sysctl.mem_total_bytes)
    } else {
        vm_used
    };

    let cpu_pct = parse_macos_top_cpu(top_cpu_str).unwrap_or(0.0);
    let (net_rx_total, net_tx_total) = parse_macos_netstat_ibn(netstat_str);
    let (net_rx_bps, net_tx_bps) = compute_net_bps(net_rx_total, net_tx_total, now_ms, prev);
    let disks = parse_df_pk(df_str);

    let next_counters = PrevRawCounters {
        timestamp_ms: now_ms,
        cpu_total_jiffies: 0,
        cpu_idle_jiffies: 0,
        net_rx_bytes: net_rx_total,
        net_tx_bytes: net_tx_total,
    };

    let sample = HostTelemetrySample {
        timestamp_unix: now_ms / 1000,
        cpu_pct,
        load_1m: sysctl.load_1m,
        load_5m: sysctl.load_5m,
        load_15m: sysctl.load_15m,
        mem_used_bytes,
        mem_total_bytes: sysctl.mem_total_bytes,
        swap_used_bytes: sysctl.swap_used_bytes,
        swap_total_bytes: sysctl.swap_total_bytes,
        uptime_secs: sysctl.uptime_secs,
        net_rx_bps,
        net_tx_bps,
        disks,
    };

    Ok((sample, next_counters))
}

/// Parse the output of [`MONITOR_CMD_WINDOWS_PS`] or [`monitor_cmd_windows_cmd`]
/// into a [`HostTelemetrySample`] and updated [`PrevRawCounters`].
pub fn parse_windows_probe(
    output: &str,
    now_ms: u64,
    prev: Option<PrevRawCounters>,
) -> MonitorResult<(HostTelemetrySample, PrevRawCounters)> {
    let sections = split_sections(output);

    let cpu_str = sections
        .get(MARKER_WIN_CPU)
        .map(String::as_str)
        .unwrap_or("");
    let mem_str = sections
        .get(MARKER_WIN_MEM)
        .map(String::as_str)
        .unwrap_or("");
    let uptime_str = sections
        .get(MARKER_WIN_UPTIME)
        .map(String::as_str)
        .unwrap_or("");
    let net_str = sections
        .get(MARKER_WIN_NET)
        .map(String::as_str)
        .unwrap_or("");
    let disk_str = sections
        .get(MARKER_WIN_DISK)
        .map(String::as_str)
        .unwrap_or("");

    let win_cpu = parse_windows_cpu(cpu_str);
    let mem = parse_windows_mem(mem_str);

    if win_cpu.is_none() && mem.mem_total_bytes == 0 {
        return Err(MonitorError::ParseError(
            "windows CIM CPU and memory sections are both empty".to_string(),
        ));
    }

    let (cpu_total, cpu_idle, queue_len) = win_cpu.unwrap_or((0, 0, 0));
    let cpu_pct = compute_cpu_pct(cpu_total, cpu_idle, prev);
    let uptime_secs = parse_windows_uptime(uptime_str);
    let (net_rx_total, net_tx_total) = parse_windows_net(net_str);
    let (net_rx_bps, net_tx_bps) = compute_net_bps(net_rx_total, net_tx_total, now_ms, prev);
    let disks = parse_windows_disks(disk_str);

    let next_counters = PrevRawCounters {
        timestamp_ms: now_ms,
        cpu_total_jiffies: cpu_total,
        cpu_idle_jiffies: cpu_idle,
        net_rx_bytes: net_rx_total,
        net_tx_bytes: net_tx_total,
    };

    let sample = HostTelemetrySample {
        timestamp_unix: now_ms / 1000,
        cpu_pct,
        load_1m: queue_len as f32,
        load_5m: 0.0,
        load_15m: 0.0,
        mem_used_bytes: mem.mem_used_bytes,
        mem_total_bytes: mem.mem_total_bytes,
        swap_used_bytes: mem.swap_used_bytes,
        swap_total_bytes: mem.swap_total_bytes,
        uptime_secs,
        net_rx_bps,
        net_tx_bps,
        disks,
    };

    Ok((sample, next_counters))
}

/// Strip ANSI escape sequences and condense noisy remote stderr output into a
/// short, readable diagnostic summary suitable for UI display.
pub fn sanitize_probe_stderr(raw: &str) -> String {
    let stripped = strip_ansi_escapes(raw);
    let mut lines: Vec<&str> = Vec::new();
    for line in stripped.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if lines.last().copied() == Some(trimmed) {
            continue;
        }
        lines.push(trimmed);
        if lines.len() >= 3 {
            break;
        }
    }
    let joined = lines.join(" | ");
    const MAX_CHARS: usize = 260;
    if joined.chars().count() > MAX_CHARS {
        let mut out: String = joined.chars().take(MAX_CHARS).collect();
        out.push_str("...");
        out
    } else {
        joined
    }
}

fn strip_ansi_escapes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1B {
            i += 1;
            if i < bytes.len() && bytes[i] == b'[' {
                // CSI sequence: ESC [ <params/intermediates> <final byte 0x40..=0x7E>
                i += 1;
                while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            } else if i < bytes.len() && bytes[i] == b']' {
                // OSC sequence terminated by BEL (0x07) or ST (ESC \).
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            } else if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        let len = ch.len_utf8();
        if ch == '\n' || ch == '\t' || !ch.is_control() {
            out.push(ch);
        }
        i += len;
    }
    out
}

/// Compute aggregate CPU utilization percentage from `/proc/stat` jiffies deltas.
///
/// Handles counter wraparound / reset gracefully by returning `0.0`.
pub fn compute_cpu_pct(cpu_total: u64, cpu_idle: u64, prev: Option<PrevRawCounters>) -> f32 {
    let Some(p) = prev else {
        return 0.0;
    };
    if cpu_total <= p.cpu_total_jiffies || cpu_idle < p.cpu_idle_jiffies {
        return 0.0;
    }
    let delta_total = cpu_total - p.cpu_total_jiffies;
    let delta_idle = cpu_idle - p.cpu_idle_jiffies;
    if delta_total == 0 {
        return 0.0;
    }
    let busy = delta_total.saturating_sub(delta_idle);
    let pct = (busy as f64 / delta_total as f64) * 100.0;
    pct.clamp(0.0, 100.0) as f32
}

/// Compute RX/TX bytes per second from cumulative byte counters and millisecond timestamps.
///
/// Handles counter wraparound, interface resets, and zero/reversed time deltas safely.
pub fn compute_net_bps(
    rx_total: u64,
    tx_total: u64,
    now_ms: u64,
    prev: Option<PrevRawCounters>,
) -> (f64, f64) {
    let Some(p) = prev else {
        return (0.0, 0.0);
    };
    if now_ms <= p.timestamp_ms {
        return (0.0, 0.0);
    }
    let elapsed_secs = (now_ms - p.timestamp_ms) as f64 / 1000.0;
    if elapsed_secs <= 0.0 || !elapsed_secs.is_finite() {
        return (0.0, 0.0);
    }

    let rx_bps = if rx_total >= p.net_rx_bytes {
        (rx_total - p.net_rx_bytes) as f64 / elapsed_secs
    } else {
        0.0
    };
    let tx_bps = if tx_total >= p.net_tx_bytes {
        (tx_total - p.net_tx_bytes) as f64 / elapsed_secs
    } else {
        0.0
    };

    let rx_clean = if rx_bps.is_finite() && rx_bps >= 0.0 {
        rx_bps
    } else {
        0.0
    };
    let tx_clean = if tx_bps.is_finite() && tx_bps >= 0.0 {
        tx_bps
    } else {
        0.0
    };
    (rx_clean, tx_clean)
}

/// Parse the aggregate `cpu` line of `/proc/stat`, returning `(total_jiffies, idle_jiffies)`.
///
/// Sums the first 8 columns (`user`, `nice`, `system`, `idle`, `iowait`, `irq`,
/// `softirq`, `steal`). `guest` and `guest_nice` are excluded because the Linux
/// kernel already includes them in `user` and `nice`. Partial container lines
/// with fewer than 8 columns default missing fields to `0`.
pub fn parse_proc_stat_cpu(section: &str) -> Option<(u64, u64)> {
    for line in section.lines() {
        let mut parts = line.split_whitespace();
        let Some(label) = parts.next() else {
            continue;
        };
        if label != "cpu" {
            continue;
        }
        let mut cols = [0u64; 8];
        let mut parsed = 0usize;
        for slot in &mut cols {
            if let Some(tok) = parts.next()
                && let Ok(val) = tok.parse::<u64>()
            {
                *slot = val;
                parsed += 1;
            }
        }
        if parsed < 4 {
            return None;
        }
        let total = cols.iter().copied().fold(0u64, u64::saturating_add);
        let idle = cols[3].saturating_add(cols[4]); // idle + iowait
        return Some((total, idle));
    }
    None
}

#[derive(Debug, Default)]
struct MemBreakdown {
    mem_total_bytes: u64,
    mem_used_bytes: u64,
    swap_total_bytes: u64,
    swap_used_bytes: u64,
}

fn parse_proc_meminfo(section: &str) -> MemBreakdown {
    let mut kv: HashMap<&str, u64> = HashMap::new();
    for line in section.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let mut tokens = rest.split_whitespace();
        let Some(num_str) = tokens.next() else {
            continue;
        };
        let Ok(val) = num_str.parse::<u64>() else {
            continue;
        };
        let unit = tokens.next().unwrap_or("kB");
        let bytes = match unit {
            "kB" | "KB" | "KiB" => val.saturating_mul(1024),
            "MB" | "MiB" => val.saturating_mul(1024 * 1024),
            "GB" | "GiB" => val.saturating_mul(1024 * 1024 * 1024),
            "B" => val,
            _ => val.saturating_mul(1024),
        };
        kv.insert(key.trim(), bytes);
    }

    let mem_total = kv.get("MemTotal").copied().unwrap_or(0);
    let mem_used = if let Some(&avail) = kv.get("MemAvailable") {
        mem_total.saturating_sub(avail)
    } else {
        let free = kv.get("MemFree").copied().unwrap_or(0);
        let buffers = kv.get("Buffers").copied().unwrap_or(0);
        let cached = kv.get("Cached").copied().unwrap_or(0);
        let reclaimable = kv.get("SReclaimable").copied().unwrap_or(0);
        let shmem = kv.get("Shmem").copied().unwrap_or(0);
        let est_avail = free
            .saturating_add(buffers)
            .saturating_add(cached)
            .saturating_add(reclaimable)
            .saturating_sub(shmem);
        mem_total.saturating_sub(est_avail)
    };

    let swap_total = kv.get("SwapTotal").copied().unwrap_or(0);
    let swap_used = if swap_total == 0 {
        0
    } else {
        let swap_free = kv.get("SwapFree").copied().unwrap_or(0);
        swap_total.saturating_sub(swap_free)
    };

    MemBreakdown {
        mem_total_bytes: mem_total,
        mem_used_bytes: mem_used.min(mem_total),
        swap_total_bytes: swap_total,
        swap_used_bytes: swap_used.min(swap_total),
    }
}

fn parse_proc_loadavg(section: &str) -> (f32, f32, f32) {
    let mut parts = section.split_whitespace();
    let l1 = parts
        .next()
        .and_then(|s| s.parse::<f32>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0);
    let l5 = parts
        .next()
        .and_then(|s| s.parse::<f32>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0);
    let l15 = parts
        .next()
        .and_then(|s| s.parse::<f32>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0);
    (l1, l5, l15)
}

fn parse_proc_uptime(section: &str) -> u64 {
    section
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| v as u64)
        .unwrap_or(0)
}

/// Parse `/proc/net/dev` summing RX and TX bytes across all non-loopback interfaces.
pub fn parse_proc_net_dev(section: &str) -> (u64, u64) {
    let mut total_rx = 0u64;
    let mut total_tx = 0u64;

    for line in section.lines() {
        let Some((iface_raw, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface_raw.trim();
        if iface.is_empty() || iface == "lo" || iface == "lo0" {
            continue;
        }
        let cols: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|tok| tok.parse::<u64>().ok())
            .collect();
        if cols.len() < 9 {
            continue;
        }
        total_rx = total_rx.saturating_add(cols[0]);
        total_tx = total_tx.saturating_add(cols[8]);
    }

    (total_rx, total_tx)
}

/// Parse POSIX `df -Pk` output into filtered physical/real [`DiskUsage`] entries.
///
/// Filters out pseudo-filesystems (`tmpfs`, `devtmpfs`, `devfs`, `squashfs`,
/// `overlay`, `proc`, `sysfs`, `cgroup*`, `udev`, `none`, `map ...`,
/// `/dev/loop*`, `/snap/*`, etc.) and preserves mount paths containing spaces.
pub fn parse_df_pk(section: &str) -> Vec<DiskUsage> {
    let mut disks = Vec::new();
    let mut seen_mounts: HashSet<String> = HashSet::new();
    let mut pending_fs: Option<String> = None;

    for raw_line in section.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("Filesystem") {
            pending_fs = None;
            continue;
        }

        let combined;
        let work_line = if let Some(fs) = pending_fs.take() {
            combined = format!("{fs} {line}");
            combined.as_str()
        } else {
            // Handle rare wrapped filesystem lines with only 1 token.
            if line.split_whitespace().count() == 1 {
                pending_fs = Some(line.to_string());
                continue;
            }
            line
        };

        let Some(entry) = parse_single_df_line(work_line) else {
            continue;
        };

        if entry.total_bytes == 0 || is_pseudo_filesystem(&entry.filesystem, &entry.mount) {
            continue;
        }

        if seen_mounts.insert(entry.mount.clone()) {
            disks.push(entry);
        }
    }

    disks
}

fn parse_single_df_line(line: &str) -> Option<DiskUsage> {
    // Handle filesystem names containing a space like macOS "map auto_home" by
    // locating the 4 numeric/percent columns (1024-blocks, Used, Available, Capacity%).
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 6 {
        return None;
    }

    // Find the first index `i >= 1` where tokens[i..i+3] are u64 and tokens[i+3] ends with '%'.
    let mut stats_idx = None;
    for i in 1..=(tokens.len() - 5) {
        if tokens[i].parse::<u64>().is_ok()
            && tokens[i + 1].parse::<u64>().is_ok()
            && tokens[i + 2].parse::<u64>().is_ok()
            && (tokens[i + 3].ends_with('%') || tokens[i + 3] == "-")
        {
            stats_idx = Some(i);
            break;
        }
    }
    let idx = stats_idx?;

    let filesystem = tokens[..idx].join(" ");
    let blocks_1k = tokens[idx].parse::<u64>().ok()?;
    let used_1k = tokens[idx + 1].parse::<u64>().ok()?;
    let pct_str = tokens[idx + 3].trim_end_matches('%');
    let mount = tokens[idx + 4..].join(" ");

    let total_bytes = blocks_1k.saturating_mul(1024);
    let used_bytes = used_1k.saturating_mul(1024);
    let usage_pct = if total_bytes > 0 {
        ((used_bytes as f64 / total_bytes as f64) * 100.0).clamp(0.0, 100.0) as f32
    } else {
        pct_str
            .parse::<f32>()
            .ok()
            .filter(|v| v.is_finite())
            .unwrap_or(0.0)
            .clamp(0.0, 100.0)
    };

    Some(DiskUsage {
        mount,
        filesystem,
        used_bytes,
        total_bytes,
        usage_pct,
    })
}

/// Determine whether a filesystem/mount pair represents a virtual/pseudo filesystem.
pub fn is_pseudo_filesystem(filesystem: &str, mount: &str) -> bool {
    let fs = filesystem.trim().to_ascii_lowercase();
    let m = mount.trim();

    // Keep container root "/" on overlayfs while filtering nested container layer mounts.
    if fs == "overlay" {
        return m != "/";
    }

    const EXACT_PSEUDO_FS: &[&str] = &[
        "tmpfs",
        "devtmpfs",
        "devfs",
        "squashfs",
        "proc",
        "sysfs",
        "cgroup",
        "cgroup2",
        "mqueue",
        "hugetlbfs",
        "debugfs",
        "tracefs",
        "securityfs",
        "pstore",
        "bpf",
        "configfs",
        "fusectl",
        "efivarfs",
        "autofs",
        "nsfs",
        "ramfs",
        "udev",
        "none",
        "shm",
        "rpc_pipefs",
        "fuse.lxcfs",
        "fuse.gvfsd-fuse",
        "fuse.portal",
    ];

    if EXACT_PSEUDO_FS.contains(&fs.as_str())
        || fs.starts_with("map ")
        || fs.starts_with("/dev/loop")
        || fs.starts_with("tmpfs")
        || fs.starts_with("cgroup")
    {
        return true;
    }

    if m == "/dev"
        || m.starts_with("/dev/")
        || m == "/proc"
        || m.starts_with("/proc/")
        || m == "/sys"
        || m.starts_with("/sys/")
        || m == "/run"
        || m.starts_with("/run/")
        || m.starts_with("/snap/")
        || m.starts_with("/var/lib/docker/overlay2")
        || m.starts_with("/var/lib/containerd/")
        || m.starts_with("/System/Volumes/VM")
        || m.starts_with("/System/Volumes/Preboot")
        || m.starts_with("/System/Volumes/Update")
        || m.starts_with("/System/Volumes/xarts")
        || m.starts_with("/System/Volumes/iSCPreboot")
        || m.starts_with("/System/Volumes/Hardware")
    {
        return true;
    }

    false
}

#[derive(Debug, Default)]
struct MacOsSysctl {
    load_1m: f32,
    load_5m: f32,
    load_15m: f32,
    mem_total_bytes: u64,
    swap_total_bytes: u64,
    swap_used_bytes: u64,
    uptime_secs: u64,
}

fn parse_macos_sysctl(section: &str, now_unix: u64) -> MacOsSysctl {
    let mut out = MacOsSysctl::default();

    for line in section.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("vm.loadavg:") {
            let cleaned = rest.replace(['{', '}'], " ");
            let (l1, l5, l15) = parse_proc_loadavg(&cleaned);
            out.load_1m = l1;
            out.load_5m = l5;
            out.load_15m = l15;
        } else if let Some(rest) = trimmed
            .strip_prefix("hw.memsize:")
            .or_else(|| trimmed.strip_prefix("hw.physmem:"))
        {
            if let Ok(bytes) = rest.trim().parse::<u64>() {
                out.mem_total_bytes = bytes;
            }
        } else if let Some(rest) = trimmed.strip_prefix("kern.boottime:") {
            // Format: { sec = 1700000000, usec = 0 } ...
            if let Some(sec_part) = rest.split("sec").nth(1) {
                let digits: String = sec_part
                    .chars()
                    .skip_while(|c| !c.is_ascii_digit())
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(boot_sec) = digits.parse::<u64>() {
                    out.uptime_secs = now_unix.saturating_sub(boot_sec);
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("vm.swapusage:") {
            // Format: total = 2048.00M  used = 512.00M  free = 1536.00M  (encrypted)
            out.swap_total_bytes = extract_swap_field_bytes(rest, "total").unwrap_or(0);
            out.swap_used_bytes = extract_swap_field_bytes(rest, "used").unwrap_or(0);
        }
    }

    out
}

fn extract_swap_field_bytes(text: &str, field: &str) -> Option<u64> {
    let idx = text.find(field)?;
    let after = &text[idx + field.len()..];
    let eq_idx = after.find('=')?;
    let token = after[eq_idx + 1..].split_whitespace().next()?;
    parse_human_size_token(token)
}

fn parse_human_size_token(token: &str) -> Option<u64> {
    let t = token.trim().trim_end_matches([',', ';']);
    if t.is_empty() {
        return None;
    }
    let last = t.chars().last()?;
    let (num_str, mult) = match last.to_ascii_uppercase() {
        'K' => (&t[..t.len() - 1], 1024.0_f64),
        'M' => (&t[..t.len() - 1], 1024.0_f64 * 1024.0),
        'G' => (&t[..t.len() - 1], 1024.0_f64 * 1024.0 * 1024.0),
        'T' => (&t[..t.len() - 1], 1024.0_f64 * 1024.0 * 1024.0 * 1024.0),
        'B' => (&t[..t.len() - 1], 1.0_f64),
        _ => (t, 1.0_f64),
    };
    let val = num_str.parse::<f64>().ok()?;
    if !val.is_finite() || val < 0.0 {
        return None;
    }
    Some((val * mult) as u64)
}

fn parse_macos_vm_stat(section: &str) -> u64 {
    let mut page_size: u64 = 4096;
    let mut active: u64 = 0;
    let mut wired: u64 = 0;
    let mut compressor: u64 = 0;

    for line in section.lines() {
        let trimmed = line.trim();
        if trimmed.contains("page size of") {
            if let Some(after) = trimmed.split("page size of").nth(1) {
                let digits: String = after
                    .chars()
                    .skip_while(|c| !c.is_ascii_digit())
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(ps) = digits.parse::<u64>()
                    && ps > 0
                {
                    page_size = ps;
                }
            }
            continue;
        }
        let Some((key, val_raw)) = trimmed.split_once(':') else {
            continue;
        };
        let digits: String = val_raw
            .trim()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        let Ok(pages) = digits.parse::<u64>() else {
            continue;
        };
        match key.trim() {
            "Pages active" => active = pages,
            "Pages wired down" => wired = pages,
            "Pages occupied by compressor" => compressor = pages,
            _ => {}
        }
    }

    active
        .saturating_add(wired)
        .saturating_add(compressor)
        .saturating_mul(page_size)
}

fn parse_macos_top_cpu(section: &str) -> Option<f32> {
    // Example: "CPU usage: 12.34% user, 5.67% sys, 81.99% idle"
    for line in section.lines() {
        let lower = line.to_ascii_lowercase();
        if !lower.contains("cpu usage") {
            continue;
        }
        let mut user = None;
        let mut sys = None;
        let mut idle = None;

        for part in line.split(',') {
            let p = part.trim();
            let pct = p
                .split_whitespace()
                .find(|tok| tok.ends_with('%'))
                .and_then(|tok| tok.trim_end_matches('%').parse::<f32>().ok());
            if let Some(v) = pct {
                let pl = p.to_ascii_lowercase();
                if pl.contains("user") {
                    user = Some(v);
                } else if pl.contains("sys") {
                    sys = Some(v);
                } else if pl.contains("idle") {
                    idle = Some(v);
                }
            }
        }

        if let (Some(u), Some(s)) = (user, sys) {
            return Some((u + s).clamp(0.0, 100.0));
        }
        if let Some(i) = idle {
            return Some((100.0 - i).clamp(0.0, 100.0));
        }
    }
    None
}

fn parse_macos_netstat_ibn(section: &str) -> (u64, u64) {
    // Example row:
    // en0   1500  <Link#6>    aa:bb:cc:dd:ee:ff  12345  0  98765432  54321  0  12345678  0
    // Rows without MAC address have 10 cols instead of 11, so index from the end
    // after matching "<Link#".
    let mut rx = 0u64;
    let mut tx = 0u64;

    for line in section.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let iface = cols[0];
        if iface == "Name" || iface == "lo0" || iface == "lo" {
            continue;
        }
        if !cols[2].starts_with("<Link#") {
            continue;
        }
        // Standard columns from the right:
        // [..., Ipkts, Ierrs, Ibytes, Opkts, Oerrs, Obytes, Coll]
        let n = cols.len();
        if let (Ok(ibytes), Ok(obytes)) = (cols[n - 5].parse::<u64>(), cols[n - 2].parse::<u64>()) {
            rx = rx.saturating_add(ibytes);
            tx = tx.saturating_add(obytes);
        }
    }

    (rx, tx)
}

/// Parse `===TT_WIN_CPU===`: `<Timestamp_Sys100NS> <PercentProcessorTime_idle> [ProcessorQueueLength]`.
///
/// In WMI `Win32_PerfRawData_PerfOS_Processor` (`PERF_100NSEC_TIMER_INV`),
/// `PercentProcessorTime` tracks cumulative idle ticks in 100ns units while
/// `Timestamp_Sys100NS` tracks cumulative wall ticks in 100ns units.
fn parse_windows_cpu(section: &str) -> Option<(u64, u64, u64)> {
    for line in section.lines() {
        let mut parts = line.split_whitespace();
        let Some(ts_str) = parts.next() else {
            continue;
        };
        let Some(idle_str) = parts.next() else {
            continue;
        };
        let Ok(ts) = ts_str.parse::<u64>() else {
            continue;
        };
        let Ok(idle) = idle_str.parse::<u64>() else {
            continue;
        };
        if ts == 0 {
            continue;
        }
        let queue = parts
            .next()
            .and_then(|tok| tok.parse::<u64>().ok())
            .unwrap_or(0);
        return Some((ts, idle, queue));
    }
    None
}

/// Parse `===TT_WIN_MEM===`: `<TotalVisibleKiB> <FreePhysicalKiB> <PageTotalKiB> <PageFreeKiB>`.
fn parse_windows_mem(section: &str) -> MemBreakdown {
    for line in section.lines() {
        let cols: Vec<u64> = line
            .split_whitespace()
            .filter_map(|tok| tok.parse::<u64>().ok())
            .collect();
        if cols.len() < 2 {
            continue;
        }
        let mem_total = cols[0].saturating_mul(1024);
        let mem_free = cols[1].saturating_mul(1024);
        let mem_used = mem_total.saturating_sub(mem_free);
        let swap_total = cols.get(2).copied().unwrap_or(0).saturating_mul(1024);
        let swap_free = cols.get(3).copied().unwrap_or(0).saturating_mul(1024);
        let swap_used = swap_total.saturating_sub(swap_free);
        return MemBreakdown {
            mem_total_bytes: mem_total,
            mem_used_bytes: mem_used.min(mem_total),
            swap_total_bytes: swap_total,
            swap_used_bytes: swap_used.min(swap_total),
        };
    }
    MemBreakdown::default()
}

fn parse_windows_uptime(section: &str) -> u64 {
    section
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

fn parse_windows_net(section: &str) -> (u64, u64) {
    for line in section.lines() {
        let mut parts = line.split_whitespace();
        let Some(rx_s) = parts.next() else {
            continue;
        };
        let Some(tx_s) = parts.next() else {
            continue;
        };
        if let (Ok(rx), Ok(tx)) = (rx_s.parse::<u64>(), tx_s.parse::<u64>()) {
            return (rx, tx);
        }
    }
    (0, 0)
}

/// Parse `===TT_WIN_DISK===` tab-separated lines: `<TotalBytes>\t<FreeBytes>\t<DriveFormat>\t<DriveName>`.
fn parse_windows_disks(section: &str) -> Vec<DiskUsage> {
    let mut disks = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for raw_line in section.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 4 {
            continue;
        }
        let Ok(total_bytes) = parts[0].trim().parse::<u64>() else {
            continue;
        };
        let Ok(free_bytes) = parts[1].trim().parse::<u64>() else {
            continue;
        };
        if total_bytes == 0 {
            continue;
        }
        let filesystem = parts[2].trim().to_string();
        let mount = parts[3].trim().to_string();
        if mount.is_empty() || !seen.insert(mount.clone()) {
            continue;
        }
        let used_bytes = total_bytes.saturating_sub(free_bytes);
        let usage_pct = ((used_bytes as f64 / total_bytes as f64) * 100.0).clamp(0.0, 100.0) as f32;
        disks.push(DiskUsage {
            mount,
            filesystem,
            used_bytes,
            total_bytes,
            usage_pct,
        });
    }

    disks
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINUX_FIXTURE_T1: &str = "\
===TT_STAT===
cpu  1000 100 500 8000 200 50 50 100 0 0
cpu0 500 50 250 4000 100 25 25 50 0 0
===TT_MEMINFO===
MemTotal:       16384000 kB
MemFree:         2048000 kB
MemAvailable:    8192000 kB
Buffers:          512000 kB
Cached:          4096000 kB
SwapTotal:       4096000 kB
SwapFree:        3072000 kB
===TT_LOADAVG===
0.42 0.31 0.25 1/234 5678
===TT_UPTIME===
86400.75 172800.50
===TT_NETDEV===
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 99999999  1000    0    0    0     0          0         0 99999999  1000    0    0    0     0       0          0
  eth0:1000000000  5000    0    0    0     0          0         0 200000000  2000    0    0    0     0       0          0
  wt0:   5000000   500    0    0    0     0          0         0   1000000   400    0    0    0     0       0          0
===TT_DF===
Filesystem     1024-blocks      Used Available Capacity Mounted on
udev               8100000         0   8100000       0% /dev
tmpfs              1638400      2048   1636352       1% /run
/dev/nvme0n1p2   100000000  40000000  60000000      40% /
tmpfs              8192000         0   8192000       0% /dev/shm
/dev/loop0          128000    128000         0     100% /snap/core22/1000
squashfs             64000     64000         0     100% /snap/lxd/2000
/dev/sda1        500000000 250000000 250000000      50% /mnt/data volume
";

    const LINUX_FIXTURE_T2: &str = "\
===TT_STAT===
cpu  1250 100 650 8500 300 50 50 100 0 0
===TT_MEMINFO===
MemTotal:       16384000 kB
MemFree:         2048000 kB
MemAvailable:    6144000 kB
SwapTotal:       4096000 kB
SwapFree:        3072000 kB
===TT_LOADAVG===
1.20 0.85 0.50 2/240 6000
===TT_UPTIME===
86402.75 172804.50
===TT_NETDEV===
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 99999999  1000    0    0    0     0          0         0 99999999  1000    0    0    0     0       0          0
  eth0:1002000000  5100    0    0    0     0          0         0 200500000  2100    0    0    0     0       0          0
  wt0:   5500000   520    0    0    0     0          0         0   1500000   420    0    0    0     0       0          0
===TT_DF===
Filesystem     1024-blocks      Used Available Capacity Mounted on
/dev/nvme0n1p2   100000000  40000000  60000000      40% /
";

    #[test]
    fn linux_probe_parses_deltas_memory_disks_and_filters_pseudofs() {
        let (s1, prev1) = parse_linux_probe(LINUX_FIXTURE_T1, 1_700_000_000_000, None).unwrap();
        assert_eq!(s1.timestamp_unix, 1_700_000_000);
        assert_eq!(s1.cpu_pct, 0.0); // First sample has no prior counter.
        assert!((s1.load_1m - 0.42).abs() < 0.001);
        assert!((s1.load_5m - 0.31).abs() < 0.001);
        assert!((s1.load_15m - 0.25).abs() < 0.001);
        assert_eq!(s1.uptime_secs, 86_400);
        assert_eq!(s1.mem_total_bytes, 16_384_000 * 1024);
        assert_eq!(s1.mem_used_bytes, 8_192_000 * 1024);
        assert!((s1.mem_usage_pct() - 50.0).abs() < 0.01);
        assert_eq!(s1.swap_total_bytes, 4_096_000 * 1024);
        assert_eq!(s1.swap_used_bytes, 1_024_000 * 1024);
        assert_eq!(s1.net_rx_bps, 0.0);
        assert_eq!(s1.net_tx_bps, 0.0);

        // Pseudo-filesystems (udev, tmpfs, /dev/loop0, squashfs) filtered out; spaces in mount preserved.
        assert_eq!(s1.disks.len(), 2);
        assert_eq!(s1.disks[0].mount, "/");
        assert!((s1.disks[0].usage_pct - 40.0).abs() < 0.01);
        assert_eq!(s1.disks[1].mount, "/mnt/data volume");
        assert!((s1.disks[1].usage_pct - 50.0).abs() < 0.01);

        // Second sample 2 seconds later:
        // CPU T1: total = 10000, idle = 8200
        // CPU T2: total = 11000 (+1000), idle = 8800 (+600) => busy = 400 => 40.0%
        // Net RX delta: (2_000_000 + 500_000) / 2s = 1_250_000 B/s
        // Net TX delta: (500_000 + 500_000) / 2s = 500_000 B/s
        let (s2, _prev2) =
            parse_linux_probe(LINUX_FIXTURE_T2, 1_700_000_002_000, Some(prev1)).unwrap();
        assert!(
            (s2.cpu_pct - 40.0).abs() < 0.01,
            "got cpu_pct={}",
            s2.cpu_pct
        );
        assert!((s2.net_rx_bps - 1_250_000.0).abs() < 0.01);
        assert!((s2.net_tx_bps - 500_000.0).abs() < 0.01);
        assert!((s2.mem_usage_pct() - 62.5).abs() < 0.01);
    }

    #[test]
    fn linux_handles_container_partial_fields_missing_swap_and_wraparound() {
        let minimal_container = "\
===TT_STAT===
cpu 100 0 50 850
===TT_MEMINFO===
MemTotal:        2000000 kB
MemFree:          500000 kB
Buffers:          100000 kB
Cached:           400000 kB
===TT_LOADAVG===
0.10 0.20 0.30
===TT_UPTIME===
3600.0
===TT_NETDEV===
  eth0: 500 10 0 0 0 0 0 0 250 5 0 0 0 0 0 0
===TT_DF===
";
        let prev = PrevRawCounters {
            timestamp_ms: 10_000,
            cpu_total_jiffies: 99_999, // larger than current -> wraparound/reset
            cpu_idle_jiffies: 88_888,
            net_rx_bytes: 999_999, // larger than current -> counter wraparound/reset
            net_tx_bytes: 999_999,
        };

        let (sample, _) = parse_linux_probe(minimal_container, 12_000, Some(prev)).unwrap();
        assert_eq!(sample.cpu_pct, 0.0);
        assert_eq!(sample.net_rx_bps, 0.0);
        assert_eq!(sample.net_tx_bps, 0.0);
        assert_eq!(sample.swap_total_bytes, 0);
        assert_eq!(sample.swap_used_bytes, 0);
        assert_eq!(sample.swap_usage_pct(), 0.0);
        // Fallback MemUsed = 2_000_000 - (500_000 + 100_000 + 400_000) = 1_000_000 KiB
        assert_eq!(sample.mem_used_bytes, 1_000_000 * 1024);
    }

    #[test]
    fn macos_probe_parses_sysctl_vmstat_top_netstat_and_df() {
        let fixture_t1 = "\
===TT_SYSCTL===
vm.loadavg: { 1.42 1.18 0.95 }
hw.memsize: 17179869184
kern.boottime: { sec = 1699990000, usec = 0 } Tue Nov 14 00:00:00 2023
vm.swapusage: total = 2048.00M  used = 512.00M  free = 1536.00M  (encrypted)
===TT_VMSTAT===
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               100000.
Pages active:                             300000.
Pages inactive:                           200000.
Pages wired down:                         150000.
Pages occupied by compressor:              50000.
===TT_TOP_CPU===
CPU usage: 12.50% user, 7.50% sys, 80.00% idle
===TT_NETSTAT===
Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll
lo0        16384 <Link#1>                         99999     0   99999999    99999     0   99999999     0
en0        1500  <Link#6>    aa:bb:cc:dd:ee:ff    10000     0   10000000     8000     0    4000000     0
en0        1500  192.168.1     192.168.1.42       10000     0   10000000     8000     0    4000000     0
===TT_DF===
Filesystem    1024-blocks       Used Available Capacity  Mounted on
/dev/disk3s1s1  482797652   10240000 200000000       5%  /
devfs                 200        200         0     100%  /dev
/dev/disk3s5    482797652  241398826 200000000      50%  /System/Volumes/Data
/dev/disk3s6    482797652    1048576 200000000       1%  /System/Volumes/VM
map auto_home           0          0         0     100%  /System/Volumes/Data/home
";

        let fixture_t2 = fixture_t1
            .replace("10000000", "12000000")
            .replace("4000000", "5000000");

        let (s1, prev1) = parse_macos_probe(fixture_t1, 1_700_000_000_000, None).unwrap();
        assert!((s1.cpu_pct - 20.0).abs() < 0.01);
        assert!((s1.load_1m - 1.42).abs() < 0.001);
        assert!((s1.load_5m - 1.18).abs() < 0.001);
        assert!((s1.load_15m - 0.95).abs() < 0.001);
        assert_eq!(s1.uptime_secs, 10_000);
        assert_eq!(s1.mem_total_bytes, 17_179_869_184);
        // (300000 + 150000 + 50000) * 16384 = 8_192_000_000
        assert_eq!(s1.mem_used_bytes, 500_000 * 16_384);
        assert_eq!(s1.swap_total_bytes, 2048 * 1024 * 1024);
        assert_eq!(s1.swap_used_bytes, 512 * 1024 * 1024);
        // devfs, VM, and map auto_home filtered; / and /System/Volumes/Data kept.
        assert_eq!(s1.disks.len(), 2);
        assert_eq!(s1.disks[0].mount, "/");
        assert_eq!(s1.disks[1].mount, "/System/Volumes/Data");

        // Second probe 2s later: en0 <Link#6> RX +2_000_000, TX +1_000_000 (IPv4 row ignored).
        let (s2, _) = parse_macos_probe(&fixture_t2, 1_700_000_002_000, Some(prev1)).unwrap();
        assert!((s2.net_rx_bps - 1_000_000.0).abs() < 0.01);
        assert!((s2.net_tx_bps - 500_000.0).abs() < 0.01);
    }

    #[test]
    fn windows_probe_parses_cpu_deltas_mem_pagefile_net_and_disks() {
        let win_t1 = "\
===TT_WIN_CPU===
134404421376930000 307988525000 2
===TT_WIN_MEM===
49446472 27812724 58720256 58502836
===TT_WIN_UPTIME===
40807
===TT_WIN_NET===
4427344258 3280008922
===TT_WIN_DISK===
536873005056\t167035236352\tNTFS\tC:\\
1463192457216\t485268762624\tNTFS\tD:\\
";
        // 2 seconds later: delta_ts = 20_000_000 (2s), delta_idle = 15_000_000 -> 25% CPU busy.
        let win_t2 = "\
===TT_WIN_CPU===
134404421396930000 308003525000 1
===TT_WIN_MEM===
49446472 24723236 58720256 58502836
===TT_WIN_UPTIME===
40809
===TT_WIN_NET===
4429344258 3281008922
===TT_WIN_DISK===
536873005056\t167035236352\tNTFS\tC:\\
";

        let (s1, prev1) = parse_windows_probe(win_t1, 1_700_000_000_000, None).unwrap();
        assert_eq!(s1.cpu_pct, 0.0);
        assert!((s1.load_1m - 2.0).abs() < 0.01);
        assert_eq!(s1.uptime_secs, 40_807);
        assert_eq!(s1.mem_total_bytes, 49_446_472 * 1024);
        assert_eq!(s1.mem_used_bytes, (49_446_472 - 27_812_724) * 1024);
        assert_eq!(s1.swap_total_bytes, 58_720_256 * 1024);
        assert_eq!(s1.swap_used_bytes, (58_720_256 - 58_502_836) * 1024);
        assert_eq!(s1.disks.len(), 2);
        assert_eq!(s1.disks[0].mount, "C:\\");
        assert_eq!(s1.disks[0].filesystem, "NTFS");
        assert_eq!(s1.disks[1].mount, "D:\\");

        let (s2, _) = parse_windows_probe(win_t2, 1_700_000_002_000, Some(prev1)).unwrap();
        assert!((s2.cpu_pct - 25.0).abs() < 0.01, "cpu={}", s2.cpu_pct);
        assert!((s2.load_1m - 1.0).abs() < 0.01);
        assert!((s2.mem_usage_pct() - 50.0).abs() < 0.01);
        assert!((s2.net_rx_bps - 1_000_000.0).abs() < 0.01);
        assert!((s2.net_tx_bps - 500_000.0).abs() < 0.01);
    }

    #[test]
    fn windows_cmd_encoding_roundtrips_cleanly_and_avoids_double_quotes() {
        assert!(!MONITOR_CMD_WINDOWS_PS.contains('"'));
        let wrapped = monitor_cmd_windows_cmd();
        assert!(wrapped.starts_with("powershell.exe -NoProfile -NonInteractive"));
        let b64 = wrapped.rsplit(' ').next().unwrap();
        let bytes = BASE64.decode(b64).unwrap();
        assert_eq!(bytes.len() % 2, 0);
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let decoded = String::from_utf16(&units).unwrap();
        assert_eq!(decoded, MONITOR_CMD_WINDOWS_PS);
    }

    #[test]
    fn sanitize_probe_stderr_strips_ansi_and_caps_noise() {
        let noisy = "\x1b[31;1mprintf: \x1b[31;1mThe term 'printf' is not recognized.\x1b[0m\n\
                     \x1b[31;1mCheck the spelling of the name.\x1b[0m\n\
                     \x1b[31;1mOut-File: Could not find a part of the path 'C:\\dev\\null'.\x1b[0m\n\
                     \x1b[31;1mLine 4 should be dropped.\x1b[0m\n";
        let clean = sanitize_probe_stderr(noisy);
        assert!(!clean.contains("\x1b"));
        assert!(!clean.contains("[31;1m"));
        assert!(!clean.contains("Line 4"));
        assert!(clean.contains("The term 'printf' is not recognized."));
    }
}
