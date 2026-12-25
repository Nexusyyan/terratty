mod elevated;
mod wsl;

use std::io::{Read, Write};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

pub use elevated::{
    ElevatedPty, ElevatedPtySpec, is_current_process_elevated, run_elevated_pty_helper,
};
use portable_pty::{Child, ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system};
use thiserror::Error;
use tokio::sync::mpsc;
pub use wsl::{
    WslDistro, build_wsl_pty_config, detect_wsl_distros, is_ignored_wsl_distro, wsl_exe_path,
};

/// Default bounded output channel capacity (in read chunks) for backpressure.
pub const DEFAULT_OUTPUT_CHANNEL_CAPACITY: usize = 256;

/// Default per-read chunk size in bytes.
pub const DEFAULT_READ_CHUNK_SIZE: usize = 8192;

/// Maximum bytes written per PTY `write_all` slice so large pastes check teardown promptly.
const PTY_WRITE_SLICE_BYTES: usize = 4096;

/// Unified error type for `terratty-pty`.
#[derive(Debug, Error)]
pub enum PtyError {
    #[error("failed to open pty: {0}")]
    Open(String),

    #[error("failed to spawn shell '{shell}': {reason}")]
    Spawn { shell: String, reason: String },

    #[error("failed to resize pty: {0}")]
    Resize(String),

    #[error("pty io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("pty session is already closed")]
    Closed,

    #[error("internal pty lock poisoned")]
    LockPoisoned,
}

/// Convenience result alias for `terratty-pty`.
pub type PtyResult<T> = Result<T, PtyError>;

/// Launch configuration for a local pseudo-terminal shell session.
#[derive(Debug, Clone)]
pub struct PtyConfig {
    /// Shell executable override. When `None`, `detect_default_shell()` is used.
    pub shell: Option<String>,
    /// Optional command arguments passed to the shell.
    pub args: Vec<String>,
    /// Optional initial working directory.
    pub cwd: Option<PathBuf>,
    /// Initial terminal width in columns.
    pub cols: u16,
    /// Initial terminal height in rows.
    pub rows: u16,
    /// Extra environment variables merged on top of default terminal env vars.
    pub env: Vec<(String, String)>,
    /// Bounded channel capacity for output chunks (prevents unbounded RAM growth).
    pub output_channel_capacity: usize,
    /// Buffer size per PTY read call in bytes.
    pub read_chunk_size: usize,
}

impl Default for PtyConfig {
    fn default() -> Self {
        Self {
            shell: None,
            args: Vec::new(),
            cwd: None,
            cols: 80,
            rows: 24,
            env: Vec::new(),
            output_channel_capacity: DEFAULT_OUTPUT_CHANNEL_CAPACITY,
            read_chunk_size: DEFAULT_READ_CHUNK_SIZE,
        }
    }
}

/// Events emitted by a running `LocalPty` over its bounded receiver channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtyEvent {
    Output(Vec<u8>),
    Exit(Option<u32>),
    Error(String),
}

/// Detect the platform's preferred interactive local shell.
///
/// - Unix/macOS: `$SHELL` (if present on disk), then `/bin/zsh`, `/bin/bash`, `/bin/sh`.
/// - Windows: `pwsh.exe`, then `powershell.exe`, then `%COMSPEC%` / `cmd.exe`.
pub fn detect_default_shell() -> String {
    #[cfg(unix)]
    {
        if let Ok(shell) = std::env::var("SHELL") {
            let trimmed = shell.trim();
            if !trimmed.is_empty() && Path::new(trimmed).exists() {
                return trimmed.to_string();
            }
        }
        for candidate in ["/bin/zsh", "/bin/bash", "/bin/sh"] {
            if Path::new(candidate).exists() {
                return candidate.to_string();
            }
        }
        "/bin/sh".to_string()
    }

    #[cfg(windows)]
    {
        for candidate in ["pwsh.exe", "powershell.exe"] {
            if find_on_path(candidate) {
                return candidate.to_string();
            }
        }
        std::env::var("COMSPEC")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "cmd.exe".to_string())
    }
}

#[cfg(windows)]
fn find_on_path(binary: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(binary).is_file())
}

/// Handle to a live local shell PTY session.
///
/// Dropping `LocalPty` immediately closes the PTY writer, terminates any running
/// child process, and reaps it so no zombie processes remain.
pub struct LocalPty {
    master: Mutex<Option<Box<dyn MasterPty + Send>>>,
    writer: Mutex<Option<Box<dyn Write + Send>>>,
    child: Arc<Mutex<Box<dyn Child + Send + Sync>>>,
    killer: Mutex<Box<dyn ChildKiller + Send + Sync>>,
    size: Mutex<(u16, u16)>,
    closed: Arc<AtomicBool>,
    pid: Option<u32>,
    shell: String,
}

impl LocalPty {
    /// Spawn a new local shell in a native PTY and return the control handle plus
    /// a bounded channel receiver streaming `PtyEvent`s.
    pub fn spawn(config: PtyConfig) -> PtyResult<(Self, mpsc::Receiver<PtyEvent>)> {
        let cols = config.cols.max(1);
        let rows = config.rows.max(1);
        let channel_cap = config.output_channel_capacity.max(1);
        let chunk_size = config.read_chunk_size.max(256);

        let shell = config.shell.unwrap_or_else(detect_default_shell);

        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|err| PtyError::Open(err.to_string()))?;

        let mut cmd = CommandBuilder::new(&shell);
        for arg in &config.args {
            cmd.arg(arg);
        }
        if let Some(cwd) = &config.cwd {
            cmd.cwd(cwd);
        }

        // Standard terminal environment defaults (overridable via `config.env`).
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        if std::env::var_os("LANG").is_none() {
            cmd.env("LANG", "en_US.UTF-8");
        }
        for (key, value) in &config.env {
            cmd.env(key, value);
        }

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|err| PtyError::Spawn {
                shell: shell.clone(),
                reason: err.to_string(),
            })?;

        // Drop slave immediately in parent so master receives EOF when child exits.
        drop(pair.slave);

        let pid = child.process_id();
        tracing::debug!(shell = %shell, pid = ?pid, cols, rows, "spawned local pty");
        let killer = child.clone_killer();
        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|err| PtyError::Open(err.to_string()))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|err| PtyError::Open(err.to_string()))?;

        let child = Arc::new(Mutex::new(child));
        let closed = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel(channel_cap);

        let reader_child = Arc::clone(&child);
        let reader_closed = Arc::clone(&closed);

        thread::Builder::new()
            .name("terratty-pty-reader".to_string())
            .spawn(move || {
                let send_or_abort = |mut event: PtyEvent| -> bool {
                    loop {
                        if reader_closed.load(Ordering::Acquire) {
                            return false;
                        }
                        match tx.try_send(event) {
                            Ok(()) => return true,
                            Err(mpsc::error::TrySendError::Closed(_)) => return false,
                            Err(mpsc::error::TrySendError::Full(unsent)) => {
                                event = unsent;
                                thread::sleep(std::time::Duration::from_millis(1));
                            }
                        }
                    }
                };

                let mut buf = vec![0u8; chunk_size];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if !send_or_abort(PtyEvent::Output(buf[..n].to_vec())) {
                                break;
                            }
                        }
                        Err(err) => {
                            if !reader_closed.load(Ordering::Acquire) {
                                let _ = send_or_abort(PtyEvent::Error(err.to_string()));
                            }
                            break;
                        }
                    }
                }

                // Explicitly drop the duplicated master PTY reader fd BEFORE acquiring
                // locks or notifying exit so macOS XNU `tty_drain` never deadlocks an
                // exiting child waiting for all master fds to close.
                drop(reader);

                if !reader_closed.load(Ordering::Acquire) {
                    let exit_code = reader_child
                        .lock()
                        .ok()
                        .and_then(|mut guard| guard.try_wait().ok().flatten())
                        .map(|status| status.exit_code());
                    let _ = tx.try_send(PtyEvent::Exit(exit_code));
                }
            })
            .map_err(PtyError::Io)?;

        Ok((
            Self {
                master: Mutex::new(Some(pair.master)),
                writer: Mutex::new(Some(writer)),
                child,
                killer: Mutex::new(killer),
                size: Mutex::new((cols, rows)),
                closed,
                pid,
                shell,
            },
            rx,
        ))
    }

    /// Write raw bytes (e.g. keyboard input or pasted text) to the PTY stdin.
    pub fn write(&self, data: &[u8]) -> PtyResult<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(PtyError::Closed);
        }
        let mut guard = self.writer.lock().map_err(|_| PtyError::LockPoisoned)?;
        let writer = guard.as_mut().ok_or(PtyError::Closed)?;
        for chunk in data.chunks(PTY_WRITE_SLICE_BYTES) {
            if self.closed.load(Ordering::Acquire) {
                guard.take();
                return Err(PtyError::Closed);
            }
            if let Err(err) = writer.write_all(chunk) {
                if self.closed.load(Ordering::Acquire) {
                    guard.take();
                    return Err(PtyError::Closed);
                }
                return Err(PtyError::Io(err));
            }
        }
        writer.flush()?;
        if self.closed.load(Ordering::Acquire) {
            guard.take();
            return Err(PtyError::Closed);
        }
        Ok(())
    }

    /// Resize the PTY grid dimensions (clamped to at least 1x1).
    pub fn resize(&self, cols: u16, rows: u16) -> PtyResult<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(PtyError::Closed);
        }
        let cols = cols.max(1);
        let rows = rows.max(1);

        let guard = self.master.lock().map_err(|_| PtyError::LockPoisoned)?;
        let master = guard.as_ref().ok_or(PtyError::Closed)?;
        master
            .resize(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|err| PtyError::Resize(err.to_string()))?;

        let mut size_guard = self.size.lock().map_err(|_| PtyError::LockPoisoned)?;
        *size_guard = (cols, rows);
        Ok(())
    }

    /// Current PTY `(cols, rows)` dimensions.
    pub fn size(&self) -> (u16, u16) {
        self.size.lock().map(|g| *g).unwrap_or((80, 24))
    }

    /// OS process ID of the spawned shell child, if available.
    pub fn process_id(&self) -> Option<u32> {
        self.pid
    }

    /// Best-effort OS query for the live child shell's working directory.
    ///
    /// Used as a fallback when a local shell has not emitted OSC 7 / 9;9 / 777;cwd.
    pub fn current_working_dir(&self) -> Option<PathBuf> {
        let pid = self.pid?;
        #[cfg(target_os = "linux")]
        {
            std::fs::read_link(format!("/proc/{pid}/cwd")).ok()
        }
        #[cfg(target_os = "macos")]
        {
            use std::ffi::OsStr;
            use std::mem::{MaybeUninit, size_of, size_of_val};
            use std::os::unix::ffi::OsStrExt;

            let mut info = MaybeUninit::<libc::proc_vnodepathinfo>::zeroed();
            let buf_size = size_of::<libc::proc_vnodepathinfo>() as libc::c_int;
            // SAFETY: `info` is valid zeroed storage sized for `PROC_PIDVNODEPATHINFO`.
            let ret = unsafe {
                libc::proc_pidinfo(
                    pid as libc::c_int,
                    libc::PROC_PIDVNODEPATHINFO,
                    0,
                    info.as_mut_ptr().cast::<libc::c_void>(),
                    buf_size,
                )
            };
            if ret <= 0 || (ret as usize) < size_of::<libc::proc_vnodepathinfo>() {
                return None;
            }
            // SAFETY: `proc_pidinfo` populated the full `proc_vnodepathinfo` struct;
            // reading the bounded `vip_path` byte array up to the first NUL byte never overreads.
            let info = unsafe { info.assume_init() };
            let raw_bytes = unsafe {
                std::slice::from_raw_parts(
                    info.pvi_cdir.vip_path.as_ptr().cast::<u8>(),
                    size_of_val(&info.pvi_cdir.vip_path),
                )
            };
            let path_bytes = raw_bytes.split(|&b| b == 0).next().unwrap_or(&[]);
            if path_bytes.is_empty() {
                return None;
            }
            Some(PathBuf::from(OsStr::from_bytes(path_bytes)))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = pid;
            None
        }
    }

    /// Shell path/name used to launch this PTY.
    pub fn shell(&self) -> &str {
        &self.shell
    }

    /// Returns `true` if the child process has not yet exited.
    pub fn is_alive(&self) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        self.child
            .lock()
            .ok()
            .and_then(|mut guard| guard.try_wait().ok())
            .is_some_and(|status| status.is_none())
    }

    /// Cleanly terminate and reap the child process and close PTY handles.
    pub fn kill(&self) -> PtyResult<()> {
        self.shutdown_internal();
        Ok(())
    }

    fn shutdown_internal(&self) {
        self.closed.store(true, Ordering::Release);

        // Drop writer and master first to signal EOF/hangup on the PTY side immediately.
        // Use `try_lock` on writer so a background writer currently blocked in kernel `write()`
        // never stalls shutdown; terminating the child below closes the slave end and unblocks it.
        let mut writer_dropped = false;
        if let Ok(mut guard) = self.writer.try_lock() {
            guard.take();
            writer_dropped = true;
        }
        if let Ok(mut master) = self.master.lock() {
            master.take();
        }

        // Request graceful termination (`SIGHUP` on Unix, `TerminateProcess` on Windows).
        if let Ok(mut killer) = self.killer.lock() {
            let _ = killer.kill();
        }

        // Reap child without hanging forever if the process ignores `SIGHUP`: poll briefly,
        // then escalate to `child.kill()` (`SIGKILL` on Unix) before final `wait()`.
        if let Ok(mut child) = self.child.lock() {
            let mut reaped = false;
            for _ in 0..10 {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => {
                        reaped = true;
                        break;
                    }
                    Ok(None) => thread::sleep(std::time::Duration::from_millis(5)),
                }
            }
            if !reaped {
                let _ = child.kill();
                let _ = child.wait();
            }
        }

        if !writer_dropped && let Ok(mut guard) = self.writer.try_lock() {
            guard.take();
        }
    }
}

impl Drop for LocalPty {
    fn drop(&mut self) {
        self.shutdown_internal();
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    fn collect_until_contains(
        pty: &LocalPty,
        rx: &mut mpsc::Receiver<PtyEvent>,
        needle: &str,
        timeout: Duration,
    ) -> String {
        let deadline = Instant::now() + timeout;
        let mut collected = String::new();
        let mut dsr_cursor = 0usize;
        while Instant::now() < deadline {
            match rx.try_recv() {
                Ok(PtyEvent::Output(bytes)) => {
                    collected.push_str(&String::from_utf8_lossy(&bytes));
                    // Windows ConPTY emits DSR cursor position query (`ESC [ 6 n`) on startup
                    // and blocks child output until the terminal replies with `ESC [ 1 ; 1 R`.
                    while let Some(rel) = collected[dsr_cursor..].find("\x1b[6n") {
                        dsr_cursor += rel + 4;
                        let _ = pty.write(b"\x1b[1;1R");
                    }
                    if collected.contains(needle) || strip_ansi_csi(&collected).contains(needle) {
                        return collected;
                    }
                }
                Ok(PtyEvent::Exit(_)) => break,
                Ok(PtyEvent::Error(_)) => break,
                Err(mpsc::error::TryRecvError::Empty) => {
                    thread::sleep(Duration::from_millis(15));
                }
                Err(mpsc::error::TryRecvError::Disconnected) => break,
            }
        }
        collected
    }

    fn strip_ansi_csi(input: &str) -> String {
        let bytes = input.as_bytes();
        let mut out = String::with_capacity(input.len());
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                i += 2;
                while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            }
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    #[test]
    fn detects_default_shell() {
        let shell = detect_default_shell();
        assert!(!shell.trim().is_empty());
    }

    #[test]
    fn spawns_real_shell_runs_echo_and_resizes() {
        #[cfg(unix)]
        let config = PtyConfig {
            shell: Some("/bin/sh".to_string()),
            cols: 80,
            rows: 24,
            ..PtyConfig::default()
        };

        #[cfg(windows)]
        let config = PtyConfig {
            shell: Some("cmd.exe".to_string()),
            cols: 80,
            rows: 24,
            ..PtyConfig::default()
        };

        let (pty, mut rx) = LocalPty::spawn(config).expect("spawn local shell");
        assert!(pty.process_id().is_some());
        assert_eq!(pty.size(), (80, 24));

        // Answer any initial Windows ConPTY DSR handshake before sending shell commands.
        let _ = collect_until_contains(&pty, &mut rx, "TT_INIT_WAIT", Duration::from_millis(250));

        pty.write(b"echo TT_PTY_ECHO_OK_98765\r\n")
            .expect("write echo command");
        let output = collect_until_contains(
            &pty,
            &mut rx,
            "TT_PTY_ECHO_OK_98765",
            Duration::from_secs(10),
        );
        assert!(
            output.contains("TT_PTY_ECHO_OK_98765")
                || strip_ansi_csi(&output).contains("TT_PTY_ECHO_OK_98765"),
            "expected echo marker in PTY output, got: {output:?}"
        );

        pty.resize(120, 40).expect("resize pty");
        assert_eq!(pty.size(), (120, 40));

        pty.write(b"echo TT_PTY_AFTER_RESIZE_54321\r\n")
            .expect("write post-resize echo");
        let after = collect_until_contains(
            &pty,
            &mut rx,
            "TT_PTY_AFTER_RESIZE_54321",
            Duration::from_secs(10),
        );
        assert!(
            after.contains("TT_PTY_AFTER_RESIZE_54321")
                || strip_ansi_csi(&after).contains("TT_PTY_AFTER_RESIZE_54321"),
            "expected post-resize marker, got: {after:?}"
        );

        pty.kill().expect("kill pty");
        assert!(!pty.is_alive());
    }

    #[test]
    fn large_paste_write_and_echo_does_not_deadlock_or_drop_bytes() {
        #[cfg(unix)]
        let config = PtyConfig {
            shell: Some("/bin/sh".to_string()),
            cols: 120,
            rows: 30,
            ..PtyConfig::default()
        };

        #[cfg(windows)]
        let config = PtyConfig {
            shell: Some("cmd.exe".to_string()),
            cols: 120,
            rows: 30,
            ..PtyConfig::default()
        };

        let (pty, mut rx) = LocalPty::spawn(config).expect("spawn shell for paste test");
        let pty = Arc::new(pty);
        let _ = collect_until_contains(&pty, &mut rx, "TT_INIT_WAIT", Duration::from_millis(200));

        // Build a >24 KiB multi-line paste payload (exceeding macOS TTYHOG / Linux 4 KiB /
        // Windows ConPTY pipe buffers) and write from a separate thread while draining output.
        let mut payload = String::new();
        #[cfg(unix)]
        let mut expected_body_bytes = 0usize;
        #[cfg(unix)]
        {
            payload.push_str("cat <<'TT_PASTE_EOF' | wc -c\n");
            for i in 0..500 {
                let line = format!("paste-line-{i:04}-0123456789abcdef0123456789abcdef\n");
                expected_body_bytes += line.len();
                payload.push_str(&line);
            }
            payload.push_str("TT_PASTE_EOF\n");
            payload.push_str("echo TT_LARGE_PASTE_DONE\n");
        }
        #[cfg(windows)]
        {
            for i in 0..360 {
                payload.push_str(&format!(
                    "rem paste-line-{i:04}-0123456789abcdef0123456789abcdef0123456789abcdef\r\n"
                ));
            }
            payload.push_str("echo TT_LARGE_PASTE_DONE\r\n");
        }
        assert!(payload.len() > 24_000);

        let writer_pty = Arc::clone(&pty);
        let writer_bytes = payload.into_bytes();
        let writer_thread = thread::spawn(move || writer_pty.write(&writer_bytes));

        let output = collect_until_contains(
            &pty,
            &mut rx,
            "TT_LARGE_PASTE_DONE",
            Duration::from_secs(15),
        );
        writer_thread
            .join()
            .expect("writer thread panicked")
            .expect("large paste write succeeded");
        let clean = strip_ansi_csi(&output);
        assert!(
            output.contains("TT_LARGE_PASTE_DONE") || clean.contains("TT_LARGE_PASTE_DONE"),
            "expected completion marker after large paste"
        );
        #[cfg(unix)]
        {
            let expected_str = expected_body_bytes.to_string();
            assert!(
                clean.contains(&expected_str),
                "expected exact pasted byte count {expected_str} from wc -c, got tail: {:?}",
                clean
                    .chars()
                    .rev()
                    .take(200)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect::<String>()
            );
        }

        pty.kill().expect("kill pty");
        assert!(!pty.is_alive());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn current_working_dir_tracks_cd_in_live_shell() {
        let target_dir =
            std::env::temp_dir().join(format!("terratty-pty-cwd-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&target_dir).expect("create temp cwd dir");
        let canonical_target =
            std::fs::canonicalize(&target_dir).expect("canonicalize temp cwd dir");

        let config = PtyConfig {
            shell: Some("/bin/sh".to_string()),
            cols: 80,
            rows: 24,
            ..PtyConfig::default()
        };
        let (pty, mut rx) = LocalPty::spawn(config).expect("spawn sh for cwd test");

        // Split the marker in the command text so PTY input echo never satisfies
        // `collect_until_contains` before `/bin/sh` actually executes `cd`.
        let cmd = format!(
            "cd '{}' && printf 'TT_CWD_%s\\n' READY\n",
            canonical_target.to_string_lossy().replace('\'', "'\\''")
        );
        pty.write(cmd.as_bytes()).expect("write cd command");
        let out = collect_until_contains(&pty, &mut rx, "TT_CWD_READY", Duration::from_secs(10));
        assert!(
            out.contains("TT_CWD_READY"),
            "shell did not finish cd, output: {out:?}"
        );

        let observed = pty
            .current_working_dir()
            .and_then(|p| std::fs::canonicalize(p).ok());
        assert_eq!(observed.as_deref(), Some(canonical_target.as_path()));

        let _ = pty.kill();
        let _ = std::fs::remove_dir_all(&target_dir);
    }

    #[test]
    fn spawns_real_shell_in_requested_working_directory() {
        let target_dir =
            std::env::temp_dir().join(format!("terratty pty cwd {}", std::process::id()));
        std::fs::create_dir_all(&target_dir).expect("create temp target dir");
        let dir_leaf = target_dir
            .file_name()
            .expect("leaf name")
            .to_string_lossy()
            .into_owned();

        #[cfg(unix)]
        let config = PtyConfig {
            shell: Some("/bin/sh".to_string()),
            cwd: Some(target_dir.clone()),
            cols: 100,
            rows: 24,
            ..PtyConfig::default()
        };

        #[cfg(windows)]
        let config = PtyConfig {
            shell: Some("cmd.exe".to_string()),
            cwd: Some(target_dir.clone()),
            cols: 100,
            rows: 24,
            ..PtyConfig::default()
        };

        let (pty, mut rx) = LocalPty::spawn(config).expect("spawn shell in cwd");
        let _ = collect_until_contains(
            &pty,
            &mut rx,
            "TT_CWD_INIT_WAIT",
            Duration::from_millis(250),
        );

        #[cfg(unix)]
        pty.write(b"pwd\r\n").expect("write pwd");
        #[cfg(windows)]
        pty.write(b"cd\r\n").expect("write cd");

        let output = collect_until_contains(&pty, &mut rx, &dir_leaf, Duration::from_secs(10));
        assert!(
            output.contains(&dir_leaf) || strip_ansi_csi(&output).contains(&dir_leaf),
            "expected spawned shell CWD to contain {dir_leaf:?}, got: {output:?}"
        );

        pty.kill().expect("kill pty");
        let _ = std::fs::remove_dir_all(&target_dir);
    }

    #[test]
    fn clean_drop_kills_and_reaps_child_process() {
        #[cfg(unix)]
        let config = PtyConfig {
            shell: Some("/bin/sh".to_string()),
            args: vec!["-c".to_string(), "sleep 60".to_string()],
            ..PtyConfig::default()
        };

        #[cfg(windows)]
        let config = PtyConfig {
            shell: Some("cmd.exe".to_string()),
            args: vec!["/C".to_string(), "ping -n 60 127.0.0.1 >nul".to_string()],
            ..PtyConfig::default()
        };

        let (pty, _rx) = LocalPty::spawn(config).expect("spawn sleeping shell");
        #[cfg_attr(not(unix), allow(unused_variables))]
        let pid = pty.process_id().expect("child pid should be present");
        assert!(pty.is_alive());

        let start = Instant::now();
        drop(pty);
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "dropping LocalPty took too long"
        );

        #[cfg(unix)]
        {
            // Give the kernel a brief window to finalize process table cleanup.
            let mut gone = false;
            for _ in 0..20 {
                // SAFETY: `kill(pid, 0)` only checks process existence.
                let rc = unsafe {
                    unsafe extern "C" {
                        fn kill(pid: i32, sig: i32) -> i32;
                    }
                    kill(pid as i32, 0)
                };
                if rc != 0 {
                    gone = true;
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            assert!(gone, "child pid {pid} still alive after LocalPty drop");
        }
    }
}
