use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use terratty_core::SharedRuntime;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::state::LaunchIntent;

const IPC_PROTOCOL_VERSION: u32 = 1;
const MAX_IPC_LINE_BYTES: usize = 64 * 1024;
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(2);
const IPC_CHANNEL_CAPACITY: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct IpcLaunchMessage {
    version: u32,
    intent: LaunchIntent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct IpcLaunchAck {
    ok: bool,
    pid: u32,
}

/// Active local IPC listener owned by the primary GUI instance for a `data_dir`.
///
/// Uses Windows Named Pipes (`first_pipe_instance` + `reject_remote_clients`) on Windows
/// and a user-private Unix domain socket (`0o600`) on macOS/Linux, awaiting connections
/// asynchronously on `SharedRuntime` with zero polling and zero idle wakeups.
pub struct SingleInstanceServer {
    shutdown_tx: Option<watch::Sender<bool>>,
    task: Option<JoinHandle<()>>,
    #[cfg(unix)]
    socket_path: Option<PathBuf>,
}

impl SingleInstanceServer {
    /// Bind the per-`data_dir` single-instance IPC endpoint and return the server handle
    /// alongside a bounded receiver delivering incoming [`LaunchIntent`] requests.
    ///
    /// Returns `None` when another live instance already owns the endpoint or if binding fails.
    pub fn bind(data_dir: &Path) -> Option<(Self, mpsc::Receiver<LaunchIntent>)> {
        if let Err(err) = std::fs::create_dir_all(data_dir) {
            tracing::warn!(
                data_dir = %data_dir.display(),
                error = %err,
                "failed to create data directory for single-instance IPC"
            );
            return None;
        }
        #[cfg(windows)]
        {
            bind_windows(data_dir)
        }
        #[cfg(unix)]
        {
            bind_unix(data_dir)
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = data_dir;
            None
        }
    }

    /// Stop accepting new IPC connections and release the OS endpoint immediately.
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
        #[cfg(unix)]
        if let Some(path) = self.socket_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for SingleInstanceServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Attempt to forward a [`LaunchIntent`] to an already-running TerraTTY instance sharing `data_dir`.
///
/// Returns `true` only after the running instance has received and acknowledged the request.
pub fn try_send_to_running_instance(data_dir: &Path, intent: &LaunchIntent) -> bool {
    let dir = data_dir.to_path_buf();
    let intent = intent.clone();
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::spawn(move || SharedRuntime::global().block_on(try_send_async(&dir, &intent)))
            .join()
            .unwrap_or(false)
    } else {
        SharedRuntime::global().block_on(try_send_async(&dir, &intent))
    }
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let abs = if path.is_relative() {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    let mut missing_tail = Vec::new();
    let mut cursor = abs.as_path();
    while let Some(parent) = cursor.parent() {
        if let Some(name) = cursor.file_name() {
            missing_tail.push(name.to_os_string());
        }
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            let mut out = canon_parent;
            for part in missing_tail.into_iter().rev() {
                out.push(part);
            }
            return out;
        }
        cursor = parent;
    }
    abs
}

fn normalized_endpoint_identity(data_dir: &Path) -> String {
    let resolved = canonicalize_best_effort(data_dir);
    let mut path_str = resolved.to_string_lossy().into_owned();
    if let Some(unc_tail) = path_str.strip_prefix(r"\\?\UNC\") {
        path_str = format!(r"\\{unc_tail}");
    } else if let Some(verbatim_tail) = path_str.strip_prefix(r"\\?\") {
        path_str = verbatim_tail.to_string();
    }
    #[cfg(windows)]
    {
        path_str = path_str.to_ascii_lowercase();
    }
    while path_str.len() > 1 && (path_str.ends_with('/') || path_str.ends_with('\\')) {
        #[cfg(windows)]
        if path_str.len() == 3 && path_str.as_bytes()[1] == b':' {
            break;
        }
        path_str.pop();
    }

    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_default()
        .to_ascii_lowercase();
    format!("v{IPC_PROTOCOL_VERSION}:{user}:{path_str}")
}

fn endpoint_hash(data_dir: &Path) -> String {
    let identity = normalized_endpoint_identity(data_dir);
    let digest = Sha256::digest(identity.as_bytes());
    let mut hex = String::with_capacity(24);
    for byte in &digest[..12] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

#[cfg(windows)]
fn windows_pipe_name(data_dir: &Path) -> String {
    format!(r"\\.\pipe\terratty-ipc-{}", endpoint_hash(data_dir))
}

#[cfg(unix)]
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 96;

#[cfg(unix)]
fn current_unix_euid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}

#[cfg(unix)]
fn unix_socket_location(data_dir: &Path) -> (PathBuf, PathBuf) {
    let profile_run_dir = data_dir.join("run");
    let profile_socket = profile_run_dir.join("ipc.sock");
    if profile_socket.as_os_str().len() <= MAX_UNIX_SOCKET_PATH_BYTES {
        return (profile_run_dir, profile_socket);
    }
    let private_tmp_dir =
        std::env::temp_dir().join(format!("terratty-ipc-u{}", current_unix_euid()));
    let fallback_socket = private_tmp_dir.join(format!("{}.sock", endpoint_hash(data_dir)));
    (private_tmp_dir, fallback_socket)
}

#[cfg(unix)]
fn ensure_private_unix_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    if let Some(parent) = dir.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    match builder.create(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err),
    }

    let meta = std::fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing non-directory or symlink IPC runtime dir: {}",
                dir.display()
            ),
        ));
    }
    let expected_uid = current_unix_euid();
    if meta.uid() != expected_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "IPC runtime dir {} is owned by uid {}, expected {}",
                dir.display(),
                meta.uid(),
                expected_uid
            ),
        ));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(unix)]
fn unix_socket_path(data_dir: &Path) -> PathBuf {
    unix_socket_location(data_dir).1
}

#[cfg(windows)]
fn allow_foreground_activation() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{ASFW_ANY, AllowSetForegroundWindow};
    // Grant the existing TerraTTY process permission to raise its window to the foreground
    // while this short-lived handoff process still holds foreground activation rights.
    unsafe {
        let _ = AllowSetForegroundWindow(ASFW_ANY);
    }
}

async fn send_request_over_stream<S>(stream: S, intent: &LaunchIntent) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let msg = IpcLaunchMessage {
        version: IPC_PROTOCOL_VERSION,
        intent: intent.clone(),
    };
    let Ok(mut payload) = serde_json::to_string(&msg) else {
        return false;
    };
    payload.push('\n');

    let exchange = async {
        let (reader, mut writer) = tokio::io::split(stream);
        if writer.write_all(payload.as_bytes()).await.is_err() {
            return false;
        }
        if writer.flush().await.is_err() {
            return false;
        }

        let mut line = String::new();
        let mut limited = BufReader::new(reader.take(4096));
        if limited.read_line(&mut line).await.is_err() {
            return false;
        }
        serde_json::from_str::<IpcLaunchAck>(line.trim())
            .map(|ack| ack.ok)
            .unwrap_or(false)
    };

    tokio::time::timeout(IPC_IO_TIMEOUT, exchange)
        .await
        .unwrap_or(false)
}

async fn handle_client_stream<S>(stream: S, tx: &mpsc::Sender<LaunchIntent>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let work = async {
        let (reader, mut writer) = tokio::io::split(stream);
        let mut line = String::new();
        let mut limited = BufReader::new(reader.take(MAX_IPC_LINE_BYTES as u64));
        let Ok(bytes_read) = limited.read_line(&mut line).await else {
            return;
        };
        if bytes_read == 0 {
            return;
        }
        let Ok(msg) = serde_json::from_str::<IpcLaunchMessage>(line.trim()) else {
            return;
        };
        if msg.version != IPC_PROTOCOL_VERSION {
            return;
        }
        let ok = tx.send(msg.intent).await.is_ok();
        let ack = IpcLaunchAck {
            ok,
            pid: std::process::id(),
        };
        if let Ok(mut encoded) = serde_json::to_string(&ack) {
            encoded.push('\n');
            let _ = writer.write_all(encoded.as_bytes()).await;
            let _ = writer.flush().await;
        }
    };

    let _ = tokio::time::timeout(IPC_IO_TIMEOUT, work).await;
}

#[cfg(windows)]
async fn try_send_async(data_dir: &Path, intent: &LaunchIntent) -> bool {
    use tokio::net::windows::named_pipe::ClientOptions;

    const ERROR_PIPE_BUSY: i32 = 231;
    let pipe = windows_pipe_name(data_dir);

    for _ in 0..20 {
        match ClientOptions::new().open(&pipe) {
            Ok(client) => {
                allow_foreground_activation();
                return send_request_over_stream(client, intent).await;
            }
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            Err(_) => return false,
        }
    }
    false
}

#[cfg(windows)]
fn bind_windows(data_dir: &Path) -> Option<(SingleInstanceServer, mpsc::Receiver<LaunchIntent>)> {
    use tokio::net::windows::named_pipe::ServerOptions;

    let pipe = windows_pipe_name(data_dir);
    let _guard = SharedRuntime::global().handle().enter();
    let first_server = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(&pipe)
        .ok()?;

    let (tx, rx) = mpsc::channel(IPC_CHANNEL_CAPACITY);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let task = SharedRuntime::global().spawn(async move {
        let mut server = first_server;
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                res = server.connect() => {
                    if res.is_err() {
                        break;
                    }
                    let connected = server;
                    let next_server = ServerOptions::new()
                        .reject_remote_clients(true)
                        .create(&pipe);
                    let tx_clone = tx.clone();
                    tokio::spawn(async move {
                        handle_client_stream(connected, &tx_clone).await;
                    });
                    match next_server {
                        Ok(next) => server = next,
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                "failed to recreate terratty single-instance named pipe"
                            );
                            break;
                        }
                    }
                }
            }
        }
    });

    Some((
        SingleInstanceServer {
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        },
        rx,
    ))
}

#[cfg(unix)]
async fn try_send_async(data_dir: &Path, intent: &LaunchIntent) -> bool {
    let path = unix_socket_path(data_dir);
    let Ok(Ok(stream)) =
        tokio::time::timeout(IPC_IO_TIMEOUT, tokio::net::UnixStream::connect(&path)).await
    else {
        return false;
    };
    send_request_over_stream(stream, intent).await
}

#[cfg(unix)]
fn bind_unix(data_dir: &Path) -> Option<(SingleInstanceServer, mpsc::Receiver<LaunchIntent>)> {
    use std::os::unix::fs::PermissionsExt;

    let (parent_dir, path) = unix_socket_location(data_dir);
    if let Err(err) = ensure_private_unix_dir(&parent_dir) {
        tracing::warn!(
            dir = %parent_dir.display(),
            error = %err,
            "failed to prepare 0700 private Unix IPC runtime directory"
        );
        return None;
    }

    if path.exists() {
        if std::os::unix::net::UnixStream::connect(&path).is_ok() {
            return None;
        }
        if let Err(err) = std::fs::remove_file(&path) {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "failed to remove stale Unix IPC socket"
            );
            return None;
        }
    }

    let _guard = SharedRuntime::global().handle().enter();
    let listener = match tokio::net::UnixListener::bind(&path) {
        Ok(listener) => listener,
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "failed to bind Unix IPC socket"
            );
            return None;
        }
    };
    if let Err(err) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)) {
        tracing::warn!(
            path = %path.display(),
            error = %err,
            "failed to restrict Unix IPC socket permissions to 0600"
        );
        drop(listener);
        if let Err(rm_err) = std::fs::remove_file(&path) {
            tracing::warn!(
                path = %path.display(),
                error = %rm_err,
                "failed to clean up Unix IPC socket after permission error"
            );
        }
        return None;
    }

    let (tx, rx) = mpsc::channel(IPC_CHANNEL_CAPACITY);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let task = SharedRuntime::global().spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                res = listener.accept() => {
                    let Ok((stream, _)) = res else {
                        break;
                    };
                    let tx_clone = tx.clone();
                    tokio::spawn(async move {
                        handle_client_stream(stream, &tx_clone).await;
                    });
                }
            }
        }
    });

    Some((
        SingleInstanceServer {
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
            socket_path: Some(path),
        },
        rx,
    ))
}

#[cfg(not(any(windows, unix)))]
async fn try_send_async(_data_dir: &Path, _intent: &LaunchIntent) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use uuid::Uuid;

    use super::*;
    use crate::state::StartupPanel;

    #[tokio::test]
    async fn single_instance_ipc_roundtrips_multiple_launch_intents_and_cleans_up() {
        let dir = std::env::temp_dir().join(format!("terratty-ipc-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create test data dir");

        // Before any server binds, sending must fail immediately and cleanly.
        assert!(!try_send_to_running_instance(
            &dir,
            &LaunchIntent::FocusOnly
        ));

        let (mut server, mut rx) =
            SingleInstanceServer::bind(&dir).expect("bind single-instance IPC server");

        // A second server binding the same data_dir must decline ownership cleanly.
        assert!(SingleInstanceServer::bind(&dir).is_none());

        let first = LaunchIntent::OpenNewTerminal {
            cwd: Some(dir.to_string_lossy().into_owned()),
            elevated: false,
            wsl: false,
            wsl_distro: None,
            open_scripts_drawer: false,
        };
        assert!(try_send_to_running_instance(&dir, &first));
        let received_first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("receive first intent in time")
            .expect("channel open");
        assert_eq!(received_first, first);

        let admin = LaunchIntent::OpenNewTerminal {
            cwd: Some(dir.to_string_lossy().into_owned()),
            elevated: true,
            wsl: false,
            wsl_distro: None,
            open_scripts_drawer: false,
        };
        assert!(try_send_to_running_instance(&dir, &admin));
        let received_admin = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("receive admin intent in time")
            .expect("channel open");
        assert_eq!(received_admin, admin);

        let wsl = LaunchIntent::OpenNewTerminal {
            cwd: Some(dir.to_string_lossy().into_owned()),
            elevated: false,
            wsl: true,
            wsl_distro: Some("Ubuntu".to_string()),
            open_scripts_drawer: false,
        };
        assert!(try_send_to_running_instance(&dir, &wsl));
        let received_wsl = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("receive wsl intent in time")
            .expect("channel open");
        assert_eq!(received_wsl, wsl);

        let second = LaunchIntent::OpenPanel {
            panel: StartupPanel::Sftp,
            cwd: None,
            elevated: false,
            wsl: false,
            wsl_distro: None,
        };
        assert!(try_send_to_running_instance(&dir, &second));
        let received_second = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("receive second intent in time")
            .expect("channel open");
        assert_eq!(received_second, second);

        // Shutting down releases the endpoint so future launches fail to connect and can re-bind.
        server.shutdown();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(!try_send_to_running_instance(
            &dir,
            &LaunchIntent::FocusOnly
        ));

        let (rebound, _rx2) = SingleInstanceServer::bind(&dir).expect("re-bind IPC after shutdown");
        drop(rebound);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_ipc_socket_lives_in_private_0700_dir_with_0600_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("tt-ipc-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).expect("create test dir");

        let (mut server, _rx) = SingleInstanceServer::bind(&dir).expect("bind unix IPC");
        let (parent_dir, sock_path) = unix_socket_location(&dir);
        let parent_mode = std::fs::metadata(&parent_dir)
            .expect("parent dir metadata")
            .permissions()
            .mode()
            & 0o777;
        let sock_mode = std::fs::metadata(&sock_path)
            .expect("socket metadata")
            .permissions()
            .mode()
            & 0o777;

        assert_eq!(parent_mode, 0o700, "parent IPC dir must be 0700");
        assert_eq!(sock_mode, 0o600, "IPC socket must be 0600");

        server.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
