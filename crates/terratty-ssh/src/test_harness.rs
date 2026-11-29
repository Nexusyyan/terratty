use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use russh::keys::{Algorithm, PrivateKey, PublicKey, key::safe_rng};
use russh::server::{
    self, Auth, ChannelOpenHandle, Config, Msg, Response, RunningServerHandle, Server as _,
    Session, VerifiedPublicKey,
};
use russh::{Channel, ChannelId, ChannelOpenFailure};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, oneshot};

use crate::error::SshResult;
use crate::known_hosts::public_key_fingerprint_sha256;

/// Custom command executor callback for [`TestSshServer`].
///
/// Returns `(stdout, stderr, exit_status)`.
pub type ExecHandlerFn = Arc<dyn Fn(&str) -> (Vec<u8>, Vec<u8>, u32) + Send + Sync>;

/// Custom subsystem handler callback for [`TestSshServer`] (e.g. attaching `russh_sftp::server`).
pub type SubsystemHandlerFn = Arc<dyn Fn(Channel<Msg>) + Send + Sync>;

/// Configuration for the reusable loopback [`TestSshServer`].
#[derive(Clone)]
pub struct TestServerConfig {
    pub host_key: PrivateKey,
    pub allowed_passwords: HashMap<String, String>,
    pub allowed_public_keys: HashMap<String, Vec<PublicKey>>,
    /// Optional `(username, expected_otp)` pair for keyboard-interactive testing.
    pub keyboard_interactive: Option<(String, String)>,
    pub banner: Option<String>,
    pub allow_direct_tcpip: bool,
    pub allow_tcpip_forward: bool,
    pub exec_handler: Option<ExecHandlerFn>,
    pub subsystem_handlers: HashMap<String, SubsystemHandlerFn>,
}

impl Default for TestServerConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl TestServerConfig {
    /// Create a default loopback test server config with a fresh Ed25519 host key.
    pub fn new() -> Self {
        let host_key =
            PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).expect("ed25519 keygen");
        Self {
            host_key,
            allowed_passwords: HashMap::new(),
            allowed_public_keys: HashMap::new(),
            keyboard_interactive: None,
            banner: None,
            allow_direct_tcpip: true,
            allow_tcpip_forward: true,
            exec_handler: None,
            subsystem_handlers: HashMap::new(),
        }
    }

    pub fn with_password(mut self, user: impl Into<String>, password: impl Into<String>) -> Self {
        self.allowed_passwords.insert(user.into(), password.into());
        self
    }

    pub fn with_public_key(mut self, user: impl Into<String>, key: PublicKey) -> Self {
        self.allowed_public_keys
            .entry(user.into())
            .or_default()
            .push(key);
        self
    }

    pub fn with_keyboard_interactive(
        mut self,
        user: impl Into<String>,
        expected_code: impl Into<String>,
    ) -> Self {
        self.keyboard_interactive = Some((user.into(), expected_code.into()));
        self
    }

    pub fn with_banner(mut self, banner: impl Into<String>) -> Self {
        self.banner = Some(banner.into());
        self
    }

    pub fn with_exec_handler(mut self, handler: ExecHandlerFn) -> Self {
        self.exec_handler = Some(handler);
        self
    }

    pub fn with_subsystem(mut self, name: impl Into<String>, handler: SubsystemHandlerFn) -> Self {
        self.subsystem_handlers.insert(name.into(), handler);
        self
    }
}

/// Shared observable server state for test assertions (e.g. PTY resize verification).
#[derive(Debug, Default)]
pub struct TestServerState {
    pub pty_sizes: Vec<(u32, u32)>,
    pub executed_commands: Vec<String>,
}

/// Running loopback `russh::server` bound on `127.0.0.1:0`.
///
/// Automatically shuts down when dropped.
pub struct TestSshServer {
    addr: SocketAddr,
    host_public_key: PublicKey,
    host_fingerprint_sha256: String,
    state: Arc<Mutex<TestServerState>>,
    shutdown: RunningServerHandle,
}

impl TestSshServer {
    /// Start a real loopback SSH server on `127.0.0.1:0`.
    pub async fn start(config: TestServerConfig) -> SshResult<Self> {
        let host_public_key = config.host_key.public_key().clone();
        let host_fingerprint_sha256 = public_key_fingerprint_sha256(&host_public_key);

        let russh_cfg = Arc::new(Config {
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            inactivity_timeout: Some(Duration::from_secs(60)),
            keys: vec![config.host_key.clone()],
            ..Config::default()
        });

        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let addr = listener.local_addr()?;

        let state = Arc::new(Mutex::new(TestServerState::default()));
        let mut factory = TestServerFactory {
            config: Arc::new(config),
            state: Arc::clone(&state),
        };

        let (handle_tx, handle_rx) = oneshot::channel();
        tokio::spawn(async move {
            let running = factory.run_on_socket(russh_cfg, &listener);
            let _ = handle_tx.send(running.handle());
            let _ = running.await;
        });

        let shutdown = handle_rx.await.map_err(|_| {
            crate::error::SshError::Disconnected("test ssh server failed to start".to_string())
        })?;

        Ok(Self {
            addr,
            host_public_key,
            host_fingerprint_sha256,
            state,
            shutdown,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn host(&self) -> &'static str {
        "127.0.0.1"
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn host_public_key(&self) -> &PublicKey {
        &self.host_public_key
    }

    pub fn host_fingerprint_sha256(&self) -> &str {
        &self.host_fingerprint_sha256
    }

    pub async fn pty_sizes(&self) -> Vec<(u32, u32)> {
        self.state.lock().await.pty_sizes.clone()
    }

    pub async fn executed_commands(&self) -> Vec<String> {
        self.state.lock().await.executed_commands.clone()
    }

    pub fn shutdown(&self) {
        self.shutdown.shutdown("test server shutdown".to_string());
    }
}

impl Drop for TestSshServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct TestServerFactory {
    config: Arc<TestServerConfig>,
    state: Arc<Mutex<TestServerState>>,
}

impl server::Server for TestServerFactory {
    type Handler = TestClientSession;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        TestClientSession {
            config: Arc::clone(&self.config),
            state: Arc::clone(&self.state),
            channels: HashMap::new(),
            shell_channels: HashSet::new(),
            current_pty: (80, 24),
            remote_forwards: HashMap::new(),
        }
    }
}

struct TestClientSession {
    config: Arc<TestServerConfig>,
    state: Arc<Mutex<TestServerState>>,
    channels: HashMap<ChannelId, Channel<Msg>>,
    shell_channels: HashSet<ChannelId>,
    current_pty: (u32, u32),
    remote_forwards: HashMap<(String, u32), oneshot::Sender<()>>,
}

impl server::Handler for TestClientSession {
    type Error = russh::Error;

    async fn authentication_banner(&mut self) -> Result<Option<String>, Self::Error> {
        Ok(self.config.banner.clone())
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if let Some(expected) = self.config.allowed_passwords.get(user)
            && expected == password
        {
            return Ok(Auth::Accept);
        }
        Ok(Auth::reject())
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if let Some(keys) = self.config.allowed_public_keys.get(user)
            && keys.iter().any(|k| k == key.public_key)
        {
            return Ok(Auth::Accept);
        }
        Ok(Auth::reject())
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let Some((expected_user, expected_code)) = &self.config.keyboard_interactive else {
            return Ok(Auth::reject());
        };
        if user != expected_user {
            return Ok(Auth::reject());
        }

        match response {
            None => Ok(Auth::Partial {
                name: Cow::Borrowed("2FA Verification"),
                instructions: Cow::Borrowed("Enter one-time verification code"),
                prompts: Cow::Owned(vec![(Cow::Borrowed("Code: "), false)]),
            }),
            Some(mut resp) => {
                if let Some(bytes) = resp.next()
                    && bytes.as_ref() == expected_code.as_bytes()
                {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.config.allow_direct_tcpip {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }

        let target = format!("{host_to_connect}:{port_to_connect}");
        match TcpStream::connect(&target).await {
            Ok(mut upstream) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut ssh_stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut ssh_stream, &mut upstream).await;
                });
            }
            Err(_) => {
                reply.reject(ChannelOpenFailure::ConnectFailed).await;
            }
        }
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.current_pty = (col_width, row_height);
        self.state
            .lock()
            .await
            .pty_sizes
            .push((col_width, row_height));
        session.channel_success(channel)?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.current_pty = (col_width, row_height);
        self.state
            .lock()
            .await
            .pty_sizes
            .push((col_width, row_height));
        let _ = session.channel_success(channel);
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Drop stored channel handle so Handler::data processes shell input directly.
        self.channels.remove(&channel);
        self.shell_channels.insert(channel);
        session.channel_success(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.shell_channels.contains(&channel) {
            if data == b"__SIZE__\n" {
                let (cols, rows) = self.current_pty;
                let msg = format!("SIZE={cols}x{rows}\n");
                session.data(channel, msg.into_bytes())?;
            } else {
                session.data(channel, data.to_vec())?;
            }
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        let cmd = String::from_utf8_lossy(data).to_string();
        self.state.lock().await.executed_commands.push(cmd.clone());

        session.channel_success(channel)?;

        let (stdout, stderr, exit_status) = if let Some(handler) = &self.config.exec_handler {
            handler(&cmd)
        } else {
            default_exec_response(&cmd)
        };

        if !stdout.is_empty() {
            session.data(channel, stdout)?;
        }
        if !stderr.is_empty() {
            session.extended_data(channel, 1, stderr)?;
        }
        session.exit_status_request(channel, exit_status)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(handler) = self.config.subsystem_handlers.get(name)
            && let Some(channel) = self.channels.remove(&channel_id)
        {
            session.channel_success(channel_id)?;
            handler(channel);
            return Ok(());
        }
        session.channel_failure(channel_id)?;
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        if !self.config.allow_tcpip_forward {
            return Ok(false);
        }

        let bind_addr = if address.is_empty() || address == "localhost" {
            "127.0.0.1"
        } else {
            address
        };

        let Ok(listener) = TcpListener::bind((bind_addr, *port as u16)).await else {
            return Ok(false);
        };
        let actual_port = u32::from(listener.local_addr()?.port());
        *port = actual_port;

        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        self.remote_forwards
            .insert((address.to_string(), actual_port), stop_tx);

        let handle = session.handle();
        let connected_addr = address.to_string();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut tcp, peer)) = accepted else {
                            break;
                        };
                        let handle = handle.clone();
                        let connected_addr = connected_addr.clone();
                        tokio::spawn(async move {
                            if let Ok(channel) = handle
                                .channel_open_forwarded_tcpip(
                                    connected_addr,
                                    actual_port,
                                    peer.ip().to_string(),
                                    u32::from(peer.port()),
                                )
                                .await
                            {
                                let mut ssh_stream = channel.into_stream();
                                let _ = tokio::io::copy_bidirectional(&mut tcp, &mut ssh_stream).await;
                            }
                        });
                    }
                }
            }
        });

        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        if let Some(stop_tx) = self.remote_forwards.remove(&(address.to_string(), port)) {
            let _ = stop_tx.send(());
            return Ok(true);
        }
        Ok(false)
    }
}

fn default_exec_response(cmd: &str) -> (Vec<u8>, Vec<u8>, u32) {
    let trimmed = cmd.trim();
    if let Some(rest) = trimmed.strip_prefix("echo ") {
        return (format!("{rest}\n").into_bytes(), Vec::new(), 0);
    }
    if let Some(rest) = trimmed.strip_prefix("stderr ") {
        return (Vec::new(), format!("{rest}\n").into_bytes(), 0);
    }
    if let Some(code_str) = trimmed.strip_prefix("exit ")
        && let Ok(code) = code_str.trim().parse::<u32>()
    {
        return (Vec::new(), Vec::new(), code);
    }
    match trimmed {
        "uname" => (b"Linux\n".to_vec(), Vec::new(), 0),
        "whoami" => (b"testuser\n".to_vec(), Vec::new(), 0),
        _ => (format!("exec:{trimmed}\n").into_bytes(), Vec::new(), 0),
    }
}
