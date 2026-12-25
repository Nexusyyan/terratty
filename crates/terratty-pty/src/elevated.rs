use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::{LocalPty, PtyConfig, PtyError, PtyEvent, PtyResult, detect_default_shell};

const PROTOCOL_MAGIC: &[u8; 5] = b"TTYP1";
const TOKEN_BYTES: usize = 32;
const MAX_FRAME_LEN: usize = 1024 * 1024;
const ELEVATED_INPUT_CHUNK_BYTES: usize = 64 * 1024;
#[cfg(target_os = "windows")]
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

const TAG_INPUT: u8 = 1;
const TAG_RESIZE: u8 = 2;
const TAG_CLOSE: u8 = 3;
const TAG_READY: u8 = 4;
const TAG_OUTPUT: u8 = 5;
const TAG_EXIT: u8 = 6;
const TAG_ERROR: u8 = 7;

/// Serialized launch specification passed through a short-lived temp file so
/// the one-time authentication token never appears in process command lines.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElevatedPtySpec {
    pub port: u16,
    pub token_hex: String,
    pub shell: Option<String>,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub cols: u16,
    pub rows: u16,
}

/// Check whether the current process already holds Administrator (Windows) or root (Unix) privileges.
pub fn is_current_process_elevated() -> bool {
    #[cfg(target_os = "windows")]
    {
        windows_is_elevated()
    }
    #[cfg(unix)]
    {
        unsafe {
            unsafe extern "C" {
                fn geteuid() -> u32;
            }
            geteuid() == 0
        }
    }
    #[cfg(not(any(target_os = "windows", unix)))]
    {
        false
    }
}

/// Handle to a live elevated local shell bridged over an authenticated loopback socket.
///
/// Dropping `ElevatedPty` sends a close frame and shuts down the bridge socket so the
/// elevated helper immediately terminates and reaps its child shell process.
pub struct ElevatedPty {
    writer: Mutex<Option<TcpStream>>,
    size: Mutex<(u16, u16)>,
    closed: Arc<AtomicBool>,
    shell: String,
}

impl ElevatedPty {
    /// Spawn a Windows UAC-elevated local shell via `ShellExecuteExW("runas")` pointing
    /// back at the current `terratty` executable's headless `elevated-pty` subcommand.
    ///
    /// This function blocks until the user approves/cancels UAC and the elevated helper
    /// authenticates, so callers on a UI thread MUST invoke it on a background thread.
    #[cfg(target_os = "windows")]
    pub fn spawn_windows_elevated(
        helper_exe: &Path,
        config: PtyConfig,
    ) -> PtyResult<(Self, mpsc::Receiver<PtyEvent>)> {
        let launcher = move |spec_path: &Path| spawn_windows_runas_helper(helper_exe, spec_path);
        Self::spawn_with_launcher(config, HANDSHAKE_TIMEOUT, launcher)
    }

    /// Spawn an elevated PTY bridge using a caller-supplied launcher closure.
    ///
    /// Separated from `ShellExecuteExW` so end-to-end handshake, authentication, I/O,
    /// resize, and teardown can be deterministically verified in automated tests.
    pub fn spawn_with_launcher<F>(
        config: PtyConfig,
        handshake_timeout: Duration,
        launcher: F,
    ) -> PtyResult<(Self, mpsc::Receiver<PtyEvent>)>
    where
        F: FnOnce(&Path) -> PtyResult<()>,
    {
        let cols = config.cols.max(1);
        let rows = config.rows.max(1);
        let channel_cap = config.output_channel_capacity.max(1);
        let shell_name = config.shell.clone().unwrap_or_else(detect_default_shell);

        let listener = TcpListener::bind(("127.0.0.1", 0))
            .map_err(|err| PtyError::Open(format!("failed to bind loopback bridge: {err}")))?;
        let port = listener
            .local_addr()
            .map_err(|err| PtyError::Open(format!("failed to query bridge port: {err}")))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|err| PtyError::Open(format!("failed to configure bridge socket: {err}")))?;

        let mut token = [0u8; TOKEN_BYTES];
        SystemRandom::new()
            .fill(&mut token)
            .map_err(|_| PtyError::Open("failed to generate random bridge token".to_string()))?;

        let spec = ElevatedPtySpec {
            port,
            token_hex: hex_encode(&token),
            shell: Some(shell_name.clone()),
            args: config.args.clone(),
            cwd: config.cwd.clone(),
            cols,
            rows,
        };

        let spec_path =
            std::env::temp_dir().join(format!("terratty-elev-pty-{}.json", Uuid::new_v4()));
        let spec_json = serde_json::to_vec(&spec)
            .map_err(|err| PtyError::Open(format!("failed to serialize spec: {err}")))?;
        fs::write(&spec_path, spec_json)
            .map_err(|err| PtyError::Open(format!("failed to write elevation spec: {err}")))?;

        let _spec_cleanup = TempFileGuard(spec_path.clone());

        launcher(&spec_path)?;

        let stream = accept_authenticated_helper(&listener, &token, handshake_timeout)?;
        let mut reader = stream
            .try_clone()
            .map_err(|err| PtyError::Open(format!("failed to clone bridge stream: {err}")))?;

        // Wait briefly for initial READY or ERROR frame from helper before exposing handle.
        reader
            .set_read_timeout(Some(Duration::from_secs(15)))
            .map_err(|err| PtyError::Open(err.to_string()))?;
        let resolved_shell = match read_frame(&mut reader)? {
            Some((TAG_READY, payload)) => {
                let reported = String::from_utf8_lossy(&payload).trim().to_string();
                if reported.is_empty() {
                    shell_name
                } else {
                    reported
                }
            }
            Some((TAG_ERROR, payload)) => {
                let reason = String::from_utf8_lossy(&payload).to_string();
                return Err(PtyError::Spawn {
                    shell: shell_name,
                    reason,
                });
            }
            other => {
                return Err(PtyError::Open(format!(
                    "unexpected initial frame from elevated helper: {other:?}"
                )));
            }
        };
        reader
            .set_read_timeout(None)
            .map_err(|err| PtyError::Open(err.to_string()))?;

        let closed = Arc::new(AtomicBool::new(false));
        let reader_closed = Arc::clone(&closed);
        let (tx, rx) = mpsc::channel(channel_cap);

        thread::Builder::new()
            .name("terratty-elev-pty-reader".to_string())
            .spawn(move || {
                let mut exit_sent = false;
                loop {
                    match read_frame(&mut reader) {
                        Ok(Some((TAG_OUTPUT, bytes))) => {
                            if tx.blocking_send(PtyEvent::Output(bytes)).is_err() {
                                break;
                            }
                        }
                        Ok(Some((TAG_EXIT, payload))) => {
                            let code = if payload.len() == 4 {
                                Some(u32::from_be_bytes([
                                    payload[0], payload[1], payload[2], payload[3],
                                ]))
                            } else {
                                None
                            };
                            let _ = tx.blocking_send(PtyEvent::Exit(code));
                            exit_sent = true;
                            break;
                        }
                        Ok(Some((TAG_ERROR, payload))) => {
                            if !reader_closed.load(Ordering::Acquire) {
                                let msg = String::from_utf8_lossy(&payload).to_string();
                                let _ = tx.blocking_send(PtyEvent::Error(msg));
                            }
                            break;
                        }
                        Ok(Some(_)) => {}
                        Ok(None) => break,
                        Err(err) => {
                            if !reader_closed.load(Ordering::Acquire) {
                                let _ = tx.blocking_send(PtyEvent::Error(err.to_string()));
                            }
                            break;
                        }
                    }
                }
                if !exit_sent {
                    let _ = tx.blocking_send(PtyEvent::Exit(None));
                }
            })
            .map_err(PtyError::Io)?;

        Ok((
            Self {
                writer: Mutex::new(Some(stream)),
                size: Mutex::new((cols, rows)),
                closed,
                shell: resolved_shell,
            },
            rx,
        ))
    }

    /// Write raw keyboard/paste bytes to the elevated PTY stdin.
    pub fn write(&self, data: &[u8]) -> PtyResult<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(PtyError::Closed);
        }
        let mut guard = self.writer.lock().map_err(|_| PtyError::LockPoisoned)?;
        let stream = guard.as_mut().ok_or(PtyError::Closed)?;
        for chunk in data.chunks(ELEVATED_INPUT_CHUNK_BYTES) {
            if self.closed.load(Ordering::Acquire) {
                return Err(PtyError::Closed);
            }
            write_frame(stream, TAG_INPUT, chunk)?;
        }
        stream.flush()?;
        Ok(())
    }

    /// Resize the elevated PTY grid dimensions.
    pub fn resize(&self, cols: u16, rows: u16) -> PtyResult<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(PtyError::Closed);
        }
        let cols = cols.max(1);
        let rows = rows.max(1);
        let mut payload = [0u8; 4];
        payload[0..2].copy_from_slice(&cols.to_be_bytes());
        payload[2..4].copy_from_slice(&rows.to_be_bytes());

        let mut guard = self.writer.lock().map_err(|_| PtyError::LockPoisoned)?;
        let stream = guard.as_mut().ok_or(PtyError::Closed)?;
        write_frame(stream, TAG_RESIZE, &payload)?;
        stream.flush()?;

        let mut size_guard = self.size.lock().map_err(|_| PtyError::LockPoisoned)?;
        *size_guard = (cols, rows);
        Ok(())
    }

    /// Current PTY `(cols, rows)` dimensions.
    pub fn size(&self) -> (u16, u16) {
        self.size.lock().map(|g| *g).unwrap_or((80, 24))
    }

    /// Shell path/name running inside the elevated PTY.
    pub fn shell(&self) -> &str {
        &self.shell
    }

    /// Terminate the elevated PTY helper and close the bridge socket.
    pub fn kill(&self) -> PtyResult<()> {
        self.shutdown_internal();
        Ok(())
    }

    fn shutdown_internal(&self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(mut guard) = self.writer.try_lock()
            && let Some(mut stream) = guard.take()
        {
            let _ = write_frame(&mut stream, TAG_CLOSE, &[]);
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

impl Drop for ElevatedPty {
    fn drop(&mut self) {
        self.shutdown_internal();
    }
}

/// Entry point for the headless elevated helper subcommand (`terratty elevated-pty --spec <path>`).
///
/// Immediately reads and deletes the one-time spec file, authenticates against the parent
/// loopback bridge, spawns a local ConPTY/PTY shell inside this elevated process, and
/// forwards bidirectional I/O until the shell exits or the parent closes the tab.
pub fn run_elevated_pty_helper(spec_path: &Path) -> PtyResult<()> {
    let raw = fs::read(spec_path)
        .map_err(|err| PtyError::Open(format!("failed to read elevation spec: {err}")))?;
    let _ = fs::remove_file(spec_path);

    let spec: ElevatedPtySpec = serde_json::from_slice(&raw)
        .map_err(|err| PtyError::Open(format!("invalid elevation spec: {err}")))?;
    let token = hex_decode(&spec.token_hex)
        .filter(|bytes| bytes.len() == TOKEN_BYTES)
        .ok_or_else(|| PtyError::Open("invalid bridge authentication token".to_string()))?;

    let bridge_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, spec.port));
    let mut stream = TcpStream::connect_timeout(&bridge_addr, Duration::from_secs(10))
        .map_err(|err| PtyError::Open(format!("failed to connect to parent bridge: {err}")))?;
    let _ = stream.set_nodelay(true);
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(PtyError::Io)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(PtyError::Io)?;

    stream.write_all(PROTOCOL_MAGIC)?;
    stream.write_all(&token)?;
    stream.flush()?;

    let mut ack = [0u8; 1];
    stream.read_exact(&mut ack)?;
    if ack[0] != 1 {
        return Err(PtyError::Open(
            "parent rejected bridge handshake".to_string(),
        ));
    }
    stream.set_read_timeout(None).map_err(PtyError::Io)?;
    stream.set_write_timeout(None).map_err(PtyError::Io)?;

    let pty_cfg = PtyConfig {
        shell: spec.shell,
        args: spec.args,
        cwd: spec.cwd.filter(|p| p.is_dir()),
        cols: spec.cols,
        rows: spec.rows,
        ..PtyConfig::default()
    };

    let (pty, mut rx) = match LocalPty::spawn(pty_cfg) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = write_frame(&mut stream, TAG_ERROR, err.to_string().as_bytes());
            let _ = stream.flush();
            return Err(err);
        }
    };

    write_frame(&mut stream, TAG_READY, pty.shell().as_bytes())?;
    stream.flush()?;

    let pty = Arc::new(pty);
    let pty_for_input = Arc::clone(&pty);
    let mut input_stream = stream.try_clone()?;

    let input_thread = thread::Builder::new()
        .name("terratty-elev-helper-in".to_string())
        .spawn(move || {
            loop {
                match read_frame(&mut input_stream) {
                    Ok(Some((TAG_INPUT, bytes))) => {
                        if pty_for_input.write(&bytes).is_err() {
                            break;
                        }
                    }
                    Ok(Some((TAG_RESIZE, payload))) if payload.len() == 4 => {
                        let cols = u16::from_be_bytes([payload[0], payload[1]]);
                        let rows = u16::from_be_bytes([payload[2], payload[3]]);
                        let _ = pty_for_input.resize(cols, rows);
                    }
                    Ok(Some((TAG_CLOSE, _))) | Ok(None) | Err(_) => {
                        let _ = pty_for_input.kill();
                        break;
                    }
                    Ok(Some(_)) => {}
                }
            }
        })
        .map_err(PtyError::Io)?;

    while let Some(ev) = rx.blocking_recv() {
        match ev {
            PtyEvent::Output(bytes) => {
                if write_frame(&mut stream, TAG_OUTPUT, &bytes).is_err() || stream.flush().is_err()
                {
                    break;
                }
            }
            PtyEvent::Exit(code) => {
                let payload = code.map(u32::to_be_bytes);
                let slice: &[u8] = match &payload {
                    Some(buf) => buf.as_slice(),
                    None => &[],
                };
                let _ = write_frame(&mut stream, TAG_EXIT, slice);
                let _ = stream.flush();
                break;
            }
            PtyEvent::Error(msg) => {
                let _ = write_frame(&mut stream, TAG_ERROR, msg.as_bytes());
                let _ = stream.flush();
                break;
            }
        }
    }

    let _ = pty.kill();
    let _ = stream.shutdown(Shutdown::Both);
    let _ = input_thread.join();
    Ok(())
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn accept_authenticated_helper(
    listener: &TcpListener,
    expected_token: &[u8; TOKEN_BYTES],
    timeout: Duration,
) -> PtyResult<TcpStream> {
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((mut stream, _addr)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_nodelay(true);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));

                let mut handshake = [0u8; PROTOCOL_MAGIC.len() + TOKEN_BYTES];
                if stream.read_exact(&mut handshake).is_ok()
                    && &handshake[..PROTOCOL_MAGIC.len()] == PROTOCOL_MAGIC
                    && constant_time_eq(&handshake[PROTOCOL_MAGIC.len()..], expected_token)
                {
                    if stream.write_all(&[1u8]).is_ok() && stream.flush().is_ok() {
                        let _ = stream.set_read_timeout(None);
                        return Ok(stream);
                    }
                } else {
                    let _ = stream.write_all(&[0u8]);
                    let _ = stream.shutdown(Shutdown::Both);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(PtyError::Open(
                        "timed out waiting for elevated helper to connect".to_string(),
                    ));
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(err) => {
                return Err(PtyError::Open(format!(
                    "elevated bridge accept failed: {err}"
                )));
            }
        }
    }
}

fn write_frame(stream: &mut TcpStream, tag: u8, payload: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(payload.len()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "bridge frame too large")
    })?;
    let mut header = [0u8; 5];
    header[0] = tag;
    header[1..5].copy_from_slice(&len.to_be_bytes());
    stream.write_all(&header)?;
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    Ok(())
}

fn read_frame(stream: &mut TcpStream) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut header = [0u8; 5];
    match stream.read_exact(&mut header) {
        Ok(()) => {}
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
            ) =>
        {
            return Ok(None);
        }
        Err(err) => return Err(err),
    }

    let tag = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_FRAME_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("bridge frame size {len} exceeds {MAX_FRAME_LEN}"),
        ));
    }

    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut payload)?;
    }
    Ok(Some((tag, payload)))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(raw: &str) -> Option<Vec<u8>> {
    let bytes = raw.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = from_hex_digit(pair[0])?;
        let lo = from_hex_digit(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(target_os = "windows")]
fn windows_is_elevated() -> bool {
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;

    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut std::ffi::c_void,
            desired_access: u32,
            token_handle: *mut *mut std::ffi::c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut std::ffi::c_void,
            token_information_class: u32,
            token_information: *mut std::ffi::c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    unsafe {
        let mut token: *mut std::ffi::c_void = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return false;
        }
        let mut elevation = TokenElevation {
            token_is_elevated: 0,
        };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            (&mut elevation as *mut TokenElevation).cast(),
            std::mem::size_of::<TokenElevation>() as u32,
            &mut ret_len,
        );
        let _ = CloseHandle(token);
        ok != 0 && elevation.token_is_elevated != 0
    }
}

#[cfg(target_os = "windows")]
fn to_wide_null(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(target_os = "windows")]
fn spawn_windows_runas_helper(helper_exe: &Path, spec_path: &Path) -> PtyResult<()> {
    const SEE_MASK_NOASYNC: u32 = 0x0000_0100;
    const SEE_MASK_FLAG_NO_UI: u32 = 0x0000_0400;
    const SW_HIDE: i32 = 0;
    const ERROR_CANCELLED: i32 = 1223;

    #[repr(C)]
    struct ShellExecuteInfoW {
        cb_size: u32,
        f_mask: u32,
        hwnd: *mut std::ffi::c_void,
        lp_verb: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show: i32,
        h_inst_app: *mut std::ffi::c_void,
        lp_id_list: *mut std::ffi::c_void,
        lp_class: *const u16,
        hkey_class: *mut std::ffi::c_void,
        dw_hot_key: u32,
        h_monitor: *mut std::ffi::c_void,
        h_process: *mut std::ffi::c_void,
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteExW(p_exec_info: *mut ShellExecuteInfoW) -> i32;
    }

    let verb = to_wide_null("runas");
    let file = to_wide_null(&helper_exe.to_string_lossy());
    let params_str = format!("elevated-pty --spec \"{}\"", spec_path.to_string_lossy());
    let params = to_wide_null(&params_str);

    let mut info = ShellExecuteInfoW {
        cb_size: std::mem::size_of::<ShellExecuteInfoW>() as u32,
        f_mask: SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        hwnd: std::ptr::null_mut(),
        lp_verb: verb.as_ptr(),
        lp_file: file.as_ptr(),
        lp_parameters: params.as_ptr(),
        lp_directory: std::ptr::null(),
        n_show: SW_HIDE,
        h_inst_app: std::ptr::null_mut(),
        lp_id_list: std::ptr::null_mut(),
        lp_class: std::ptr::null(),
        hkey_class: std::ptr::null_mut(),
        dw_hot_key: 0,
        h_monitor: std::ptr::null_mut(),
        h_process: std::ptr::null_mut(),
    };

    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        let os_err = std::io::Error::last_os_error();
        if os_err.raw_os_error() == Some(ERROR_CANCELLED) {
            return Err(PtyError::Open(
                "Administrator elevation cancelled by user".to_string(),
            ));
        }
        return Err(PtyError::Open(format!(
            "failed to launch elevated helper via UAC: {os_err}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect_until(
        pty: &ElevatedPty,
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
                    while let Some(rel) = collected[dsr_cursor..].find("\x1b[6n") {
                        dsr_cursor += rel + 4;
                        let _ = pty.write(b"\x1b[1;1R");
                    }
                    if collected.contains(needle) {
                        return collected;
                    }
                }
                Ok(PtyEvent::Exit(_)) | Ok(PtyEvent::Error(_)) => break,
                Err(mpsc::error::TryRecvError::Empty) => {
                    thread::sleep(Duration::from_millis(15));
                }
                Err(mpsc::error::TryRecvError::Disconnected) => break,
            }
        }
        collected
    }

    #[test]
    fn elevated_bridge_authenticates_runs_real_shell_resizes_and_cleans_spec() {
        #[cfg(windows)]
        let config = PtyConfig {
            shell: Some("cmd.exe".to_string()),
            cols: 80,
            rows: 24,
            ..PtyConfig::default()
        };
        #[cfg(unix)]
        let config = PtyConfig {
            shell: Some("/bin/sh".to_string()),
            cols: 80,
            rows: 24,
            ..PtyConfig::default()
        };

        let captured_spec_path: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));
        let path_slot = Arc::clone(&captured_spec_path);

        let (pty, mut rx) =
            ElevatedPty::spawn_with_launcher(config, Duration::from_secs(10), move |spec_path| {
                *path_slot.lock().expect("lock path") = Some(spec_path.to_path_buf());
                let spec_owned = spec_path.to_path_buf();
                thread::spawn(move || {
                    let _ = run_elevated_pty_helper(&spec_owned);
                });
                Ok(())
            })
            .expect("spawn elevated bridge");

        let spec_path = captured_spec_path
            .lock()
            .expect("lock path")
            .clone()
            .expect("spec path captured");
        assert!(
            !spec_path.exists(),
            "one-time token spec file must be deleted immediately after helper reads it"
        );

        let _ = collect_until(
            &pty,
            &mut rx,
            "TT_BRIDGE_WARMUP",
            Duration::from_millis(250),
        );
        pty.write(b"echo TT_ELEV_BRIDGE_OK_7711\r\n")
            .expect("write echo through bridge");
        let output = collect_until(
            &pty,
            &mut rx,
            "TT_ELEV_BRIDGE_OK_7711",
            Duration::from_secs(10),
        );
        assert!(
            output.contains("TT_ELEV_BRIDGE_OK_7711"),
            "expected bridge echo marker, got: {output:?}"
        );

        pty.resize(110, 34).expect("resize over bridge");
        assert_eq!(pty.size(), (110, 34));

        pty.kill().expect("kill bridge");
    }

    #[test]
    fn elevated_bridge_preserves_requested_working_directory() {
        let target_dir = std::env::temp_dir().join(format!("terratty-elev-cwd-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&target_dir).expect("create target dir");
        let dir_leaf = target_dir
            .file_name()
            .expect("leaf name")
            .to_string_lossy()
            .into_owned();

        #[cfg(windows)]
        let config = PtyConfig {
            shell: Some("cmd.exe".to_string()),
            cwd: Some(target_dir.clone()),
            cols: 100,
            rows: 24,
            ..PtyConfig::default()
        };
        #[cfg(unix)]
        let config = PtyConfig {
            shell: Some("/bin/sh".to_string()),
            cwd: Some(target_dir.clone()),
            cols: 100,
            rows: 24,
            ..PtyConfig::default()
        };

        let (pty, mut rx) =
            ElevatedPty::spawn_with_launcher(config, Duration::from_secs(10), |spec_path| {
                let spec_owned = spec_path.to_path_buf();
                thread::spawn(move || {
                    let _ = run_elevated_pty_helper(&spec_owned);
                });
                Ok(())
            })
            .expect("spawn elevated bridge with cwd");

        let _ = collect_until(
            &pty,
            &mut rx,
            "TT_ELEV_CWD_WAIT",
            Duration::from_millis(250),
        );
        #[cfg(windows)]
        pty.write(b"cd\r\n").expect("write cd");
        #[cfg(unix)]
        pty.write(b"pwd\r\n").expect("write pwd");

        let output = collect_until(&pty, &mut rx, &dir_leaf, Duration::from_secs(10));
        assert!(
            output.contains(&dir_leaf),
            "expected elevated shell CWD to contain {dir_leaf:?}, got: {output:?}"
        );

        pty.kill().expect("kill bridge");
        let _ = std::fs::remove_dir_all(&target_dir);
    }

    #[test]
    fn elevated_bridge_rejects_wrong_token_before_accepting_valid_helper() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind test listener");
        let port = listener.local_addr().expect("local addr").port();
        listener.set_nonblocking(true).expect("nonblocking");

        let expected = [0x42u8; TOKEN_BYTES];
        let intruder = thread::spawn(move || {
            let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect rogue");
            let mut bad = Vec::new();
            bad.extend_from_slice(PROTOCOL_MAGIC);
            bad.extend_from_slice(&[0x99u8; TOKEN_BYTES]);
            s.write_all(&bad).expect("write bad token");
            let mut ack = [2u8; 1];
            let _ = s.read_exact(&mut ack);
            ack[0]
        });

        let legitimate = thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect valid");
            let mut good = Vec::new();
            good.extend_from_slice(PROTOCOL_MAGIC);
            good.extend_from_slice(&expected);
            s.write_all(&good).expect("write good token");
            let mut ack = [0u8; 1];
            s.read_exact(&mut ack).expect("read ack");
            ack[0]
        });

        let stream = accept_authenticated_helper(&listener, &expected, Duration::from_secs(5))
            .expect("accept legitimate helper");
        let _ = stream.shutdown(Shutdown::Both);
        assert_eq!(intruder.join().expect("join rogue"), 0);
        assert_eq!(legitimate.join().expect("join valid"), 1);
    }

    #[test]
    fn hex_roundtrip_and_elevation_probe_do_not_panic() {
        let sample = [0x00, 0x0a, 0x7f, 0xfe, 0xff];
        let encoded = hex_encode(&sample);
        assert_eq!(encoded, "000a7ffeff");
        assert_eq!(hex_decode(&encoded), Some(sample.to_vec()));
        assert_eq!(hex_decode("abc"), None);
        let _ = is_current_process_elevated();
    }
}
