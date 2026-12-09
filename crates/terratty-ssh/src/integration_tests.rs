use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use russh::keys::{Algorithm, PrivateKey, key::safe_rng, ssh_key::LineEnding};
use terratty_core::{MemorySecretStore, SecretStore, SecretString};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::auth::{AuthCallbacks, SshAuthMethod};
use crate::client::{SessionEvent, SshConnectConfig, SshSession, SshShellEvent};
use crate::error::SshError;
use crate::known_hosts::{
    HostKeyDecision, HostKeyPromptRequest, KnownHostsStore, host_key_verifier_from_channel,
    public_key_fingerprint_sha256,
};
use crate::test_harness::{TestServerConfig, TestSshServer};

fn temp_dir_for(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "terratty_ssh_it_{}_{}_{}",
        label,
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn accept_once_verifier() -> crate::known_hosts::HostKeyVerifierFn {
    Arc::new(|_challenge| Box::pin(async { HostKeyDecision::AcceptOnce }))
}

#[tokio::test]
async fn password_auth_direct_secret_store_and_rejection() {
    let server = TestSshServer::start(
        TestServerConfig::new()
            .with_password("alice", "s3cr3t-pass")
            .with_banner("Welcome to loopback test server"),
    )
    .await
    .expect("start server");

    // 1. Direct SecretString password auth succeeds.
    let cfg = SshConnectConfig::new(server.host(), server.port(), "alice")
        .with_auth(vec![SshAuthMethod::Password(SecretString::new(
            "s3cr3t-pass",
        ))])
        .with_known_hosts(KnownHostsStore::empty())
        .with_host_key_verifier(accept_once_verifier());

    let session = SshSession::connect(cfg).await.expect("password connect");
    assert!(session.is_connected());
    assert_eq!(session.auth_method(), "password");

    let mut events = session.subscribe_events();
    session.disconnect().await.expect("disconnect");
    assert!(!session.is_connected());
    let ev = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .expect("disconnect event timeout")
        .expect("disconnect event");
    assert!(matches!(ev, SessionEvent::Disconnected { .. }));

    // 2. Password lookup via MemorySecretStore succeeds.
    let store = Arc::new(MemorySecretStore::new());
    store
        .set_secret("host:alice:password", &SecretString::new("s3cr3t-pass"))
        .unwrap();
    let cfg_store = SshConnectConfig::new(server.host(), server.port(), "alice")
        .with_auth(vec![SshAuthMethod::PasswordSecretKey {
            secret_key: "host:alice:password".to_string(),
        }])
        .with_secret_store(store)
        .with_known_hosts(KnownHostsStore::empty())
        .with_host_key_verifier(accept_once_verifier());
    let session2 = SshSession::connect(cfg_store)
        .await
        .expect("secret store password connect");
    assert!(session2.is_connected());
    session2.disconnect().await.unwrap();

    // 3. Wrong password fails cleanly with AuthFailed.
    let cfg_bad = SshConnectConfig::new(server.host(), server.port(), "alice")
        .with_auth(vec![SshAuthMethod::Password(SecretString::new("wrong"))])
        .with_known_hosts(KnownHostsStore::empty())
        .with_host_key_verifier(accept_once_verifier());
    let err = SshSession::connect(cfg_bad)
        .await
        .expect_err("wrong password must fail");
    assert!(matches!(err, SshError::AuthFailed { .. }), "got {err:?}");
}

#[tokio::test]
async fn ed25519_key_auth_from_file_and_encrypted_passphrase_store() {
    let dir = temp_dir_for("ed25519_key");
    let client_key =
        PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).expect("client ed25519");
    let client_pub = client_key.public_key().clone();

    let server = TestSshServer::start(TestServerConfig::new().with_public_key("bob", client_pub))
        .await
        .expect("start server");

    // Write unencrypted OpenSSH private key file.
    let key_path = dir.join("id_ed25519");
    let pem = client_key
        .to_openssh(LineEnding::LF)
        .expect("encode openssh key");
    fs::write(&key_path, pem.as_bytes()).expect("write key file");

    let cfg = SshConnectConfig::new(server.host(), server.port(), "bob")
        .with_auth(vec![SshAuthMethod::PrivateKeyFile {
            key_path: key_path.clone(),
            passphrase: None,
            passphrase_secret_key: None,
        }])
        .with_known_hosts(KnownHostsStore::empty())
        .with_host_key_verifier(accept_once_verifier());

    let session = SshSession::connect(cfg)
        .await
        .expect("ed25519 key file auth");
    assert_eq!(session.auth_method(), "private_key");
    session.disconnect().await.unwrap();

    // Write encrypted OpenSSH private key file and unlock via SecretStore.
    let enc_key = client_key
        .encrypt(&mut safe_rng(), "key-pass-42")
        .expect("encrypt key");
    let enc_path = dir.join("id_ed25519_enc");
    fs::write(
        &enc_path,
        enc_key
            .to_openssh(LineEnding::LF)
            .expect("encode enc key")
            .as_bytes(),
    )
    .expect("write enc key");

    let store = Arc::new(MemorySecretStore::new());
    store
        .set_secret("host:bob:passphrase", &SecretString::new("key-pass-42"))
        .unwrap();

    let cfg_enc = SshConnectConfig::new(server.host(), server.port(), "bob")
        .with_auth(vec![SshAuthMethod::PrivateKeyFile {
            key_path: enc_path,
            passphrase: None,
            passphrase_secret_key: Some("host:bob:passphrase".to_string()),
        }])
        .with_secret_store(store)
        .with_known_hosts(KnownHostsStore::empty())
        .with_host_key_verifier(accept_once_verifier());

    let session_enc = SshSession::connect(cfg_enc)
        .await
        .expect("encrypted ed25519 key auth via SecretStore");
    assert_eq!(session_enc.auth_method(), "private_key");
    session_enc.disconnect().await.unwrap();

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn keyboard_interactive_2fa_auth() {
    let server =
        TestSshServer::start(TestServerConfig::new().with_keyboard_interactive("carol", "987654"))
            .await
            .expect("start server");

    let callbacks = AuthCallbacks {
        keyboard_interactive: Some(Arc::new(|challenge| {
            Box::pin(async move {
                assert_eq!(challenge.prompts.len(), 1);
                assert!(!challenge.prompts[0].echo);
                Some(vec![SecretString::new("987654")])
            })
        })),
        ..AuthCallbacks::default()
    };

    let cfg = SshConnectConfig::new(server.host(), server.port(), "carol")
        .with_auth(vec![SshAuthMethod::KeyboardInteractive])
        .with_auth_callbacks(callbacks)
        .with_known_hosts(KnownHostsStore::empty())
        .with_host_key_verifier(accept_once_verifier());

    let session = SshSession::connect(cfg)
        .await
        .expect("keyboard-interactive auth");
    assert_eq!(session.auth_method(), "keyboard_interactive");
    session.disconnect().await.unwrap();
}

#[tokio::test]
async fn strict_host_key_trust_and_mismatch_rejection() {
    let dir = temp_dir_for("host_key");
    let kh_path = dir.join("known_hosts");

    let server_a = TestSshServer::start(TestServerConfig::new().with_password("u", "p"))
        .await
        .expect("start server a");
    let expected_fp_a = server_a.host_fingerprint_sha256().to_string();

    // 1. Without a verifier, unknown host key MUST be rejected (never silently accepted).
    let cfg_no_verifier = SshConnectConfig::new(server_a.host(), server_a.port(), "u")
        .with_auth(vec![SshAuthMethod::Password(SecretString::new("p"))])
        .with_known_hosts(KnownHostsStore::from_path(&kh_path));
    let err = SshSession::connect(cfg_no_verifier)
        .await
        .expect_err("unknown host key must be rejected without verifier");
    assert!(
        matches!(err, SshError::HostKeyRejected { .. }),
        "expected HostKeyRejected, got {err:?}"
    );

    // 2. Prompt via channel/oneshot -> TrustAndSave persists to known_hosts.
    let (prompt_tx, mut prompt_rx) = mpsc::channel::<HostKeyPromptRequest>(4);
    let prompt_task = tokio::spawn(async move {
        let req = prompt_rx.recv().await.expect("receive challenge");
        assert_eq!(req.challenge.mismatch_previous, None);
        assert_eq!(req.challenge.fingerprint_sha256, expected_fp_a);
        let _ = req.responder.send(HostKeyDecision::TrustAndSave);
    });

    let cfg_trust = SshConnectConfig::new(server_a.host(), server_a.port(), "u")
        .with_auth(vec![SshAuthMethod::Password(SecretString::new("p"))])
        .with_known_hosts(KnownHostsStore::from_path(&kh_path))
        .with_host_key_verifier(host_key_verifier_from_channel(prompt_tx));
    let session = SshSession::connect(cfg_trust)
        .await
        .expect("connect after TrustAndSave");
    prompt_task.await.unwrap();
    session.disconnect().await.unwrap();

    // 3. Second connection to same server succeeds with ZERO prompts.
    let prompt_count = Arc::new(AtomicUsize::new(0));
    let pc = Arc::clone(&prompt_count);
    let cfg_second = SshConnectConfig::new(server_a.host(), server_a.port(), "u")
        .with_auth(vec![SshAuthMethod::Password(SecretString::new("p"))])
        .with_known_hosts(KnownHostsStore::from_path(&kh_path))
        .with_host_key_verifier(Arc::new(move |_| {
            pc.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { HostKeyDecision::Reject })
        }));
    let session2 = SshSession::connect(cfg_second)
        .await
        .expect("trusted host connects without prompt");
    assert_eq!(prompt_count.load(Ordering::SeqCst), 0);
    session2.disconnect().await.unwrap();

    // 4. Simulate MITM / key rotation: overwrite known_hosts with a different key for this host:port.
    let fake_key = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519)
        .unwrap()
        .public_key()
        .clone();
    let fake_fp = public_key_fingerprint_sha256(&fake_key);
    let kh_store = KnownHostsStore::from_path(&kh_path);
    kh_store
        .save_key(server_a.host(), server_a.port(), &fake_key)
        .unwrap();

    let (mismatch_tx, mut mismatch_rx) = mpsc::channel::<HostKeyPromptRequest>(4);
    let expected_actual_fp = server_a.host_fingerprint_sha256().to_string();
    let mismatch_task = tokio::spawn(async move {
        let req = mismatch_rx
            .recv()
            .await
            .expect("receive mismatch challenge");
        assert_eq!(
            req.challenge.mismatch_previous.as_deref(),
            Some(fake_fp.as_str())
        );
        assert_eq!(req.challenge.fingerprint_sha256, expected_actual_fp);
        let _ = req.responder.send(HostKeyDecision::Reject);
    });

    let cfg_mismatch = SshConnectConfig::new(server_a.host(), server_a.port(), "u")
        .with_auth(vec![SshAuthMethod::Password(SecretString::new("p"))])
        .with_known_hosts(KnownHostsStore::from_path(&kh_path))
        .with_host_key_verifier(host_key_verifier_from_channel(mismatch_tx));
    let err = SshSession::connect(cfg_mismatch)
        .await
        .expect_err("mismatched host key must be rejected");
    mismatch_task.await.unwrap();
    assert!(
        matches!(err, SshError::HostKeyMismatch { .. }),
        "expected HostKeyMismatch, got {err:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn two_hop_proxy_jump_client_bastion_target() {
    let bastion_key = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap();
    let target_key = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap();

    let bastion = TestSshServer::start(
        TestServerConfig::new()
            .with_public_key("jumpuser", bastion_key.public_key().clone())
            .with_exec_handler(Arc::new(|_| (b"from-bastion\n".to_vec(), Vec::new(), 0))),
    )
    .await
    .expect("start bastion");

    let target = TestSshServer::start(
        TestServerConfig::new()
            .with_public_key("targetuser", target_key.public_key().clone())
            .with_exec_handler(Arc::new(|cmd| {
                (format!("target-ran:{cmd}\n").into_bytes(), Vec::new(), 0)
            })),
    )
    .await
    .expect("start target");

    let bastion_cfg = SshConnectConfig::new(bastion.host(), bastion.port(), "jumpuser")
        .with_auth(vec![SshAuthMethod::PrivateKeyInMemory {
            key: Arc::new(bastion_key),
        }])
        .with_known_hosts(KnownHostsStore::empty())
        .with_host_key_verifier(accept_once_verifier());

    let target_cfg = SshConnectConfig::new(target.host(), target.port(), "targetuser")
        .with_auth(vec![SshAuthMethod::PrivateKeyInMemory {
            key: Arc::new(target_key),
        }])
        .with_jump_chain(vec![bastion_cfg])
        .with_known_hosts(KnownHostsStore::empty())
        .with_host_key_verifier(accept_once_verifier());

    let session = SshSession::connect(target_cfg)
        .await
        .expect("2-hop ProxyJump connect");
    assert!(session.is_connected());

    let output = session
        .exec_command("hostname", Duration::from_secs(5))
        .await
        .expect("exec on target via bastion");
    assert_eq!(output.exit_status, Some(0));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "target-ran:hostname\n"
    );

    // Confirm target server received the command, not bastion.
    assert_eq!(
        target.executed_commands().await,
        vec!["hostname".to_string()]
    );
    assert!(bastion.executed_commands().await.is_empty());

    session.disconnect().await.unwrap();
}

#[tokio::test]
async fn interactive_shell_echo_and_pty_resize() {
    let server = TestSshServer::start(TestServerConfig::new().with_password("dev", "pw"))
        .await
        .expect("start server");

    let cfg = SshConnectConfig::new(server.host(), server.port(), "dev")
        .with_auth(vec![SshAuthMethod::Password(SecretString::new("pw"))])
        .with_known_hosts(KnownHostsStore::empty())
        .with_host_key_verifier(accept_once_verifier());

    let session = SshSession::connect(cfg).await.expect("connect");
    let mut shell = session
        .open_shell(80, 24, "xterm-256color")
        .await
        .expect("open_shell");

    // Echo test.
    shell.write(b"hello terratty\n").await.expect("write");
    let ev = tokio::time::timeout(Duration::from_secs(3), shell.recv())
        .await
        .expect("shell echo timeout")
        .expect("shell event");
    assert_eq!(ev, SshShellEvent::Data(b"hello terratty\n".to_vec()));

    // Resize PTY and verify server observed the new dimensions.
    shell.resize(132, 43).await.expect("resize");
    shell.write(b"__SIZE__\n").await.expect("query size");
    let size_ev = tokio::time::timeout(Duration::from_secs(3), shell.recv())
        .await
        .expect("size response timeout")
        .expect("size event");
    assert_eq!(size_ev, SshShellEvent::Data(b"SIZE=132x43\n".to_vec()));

    let recorded = server.pty_sizes().await;
    assert_eq!(recorded, vec![(80, 24), (132, 43)]);

    shell.close().await.expect("close shell");
    session.disconnect().await.unwrap();
}

#[tokio::test]
async fn multiplexed_exec_command_stdout_stderr_and_exit_status() {
    let server = TestSshServer::start(TestServerConfig::new().with_password("ops", "pw"))
        .await
        .expect("start server");

    let cfg = SshConnectConfig::new(server.host(), server.port(), "ops")
        .with_auth(vec![SshAuthMethod::Password(SecretString::new("pw"))])
        .with_known_hosts(KnownHostsStore::empty())
        .with_host_key_verifier(accept_once_verifier());

    let session = SshSession::connect(cfg).await.expect("connect");

    let (out1, out2, out3) = tokio::try_join!(
        session.exec_command("echo alpha", Duration::from_secs(5)),
        session.exec_command("stderr boom", Duration::from_secs(5)),
        session.exec_command("exit 7", Duration::from_secs(5)),
    )
    .expect("concurrent multiplexed execs");

    assert_eq!(out1.stdout, b"alpha\n");
    assert!(out1.stderr.is_empty());
    assert_eq!(out1.exit_status, Some(0));

    assert!(out2.stdout.is_empty());
    assert_eq!(out2.stderr, b"boom\n");
    assert_eq!(out2.exit_status, Some(0));

    assert_eq!(out3.exit_status, Some(7));

    session.disconnect().await.unwrap();
}

#[tokio::test]
async fn remote_tcpip_forward_roundtrip_and_cancel() {
    let server = TestSshServer::start(TestServerConfig::new().with_password("fwd", "pw"))
        .await
        .expect("start server");

    let cfg = SshConnectConfig::new(server.host(), server.port(), "fwd")
        .with_auth(vec![SshAuthMethod::Password(SecretString::new("pw"))])
        .with_known_hosts(KnownHostsStore::empty())
        .with_host_key_verifier(accept_once_verifier());

    let session = SshSession::connect(cfg).await.expect("connect");
    let (bound_port, mut incoming_rx) = session
        .request_tcpip_forward_with_receiver("127.0.0.1", 0)
        .await
        .expect("request remote forward");
    assert_ne!(bound_port, 0);

    // Spawn a client-side handler echoing data on incoming forwarded-tcpip streams.
    let handler_task = tokio::spawn(async move {
        let mut conn = incoming_rx
            .recv()
            .await
            .expect("receive forwarded connection");
        let mut buf = [0u8; 32];
        let n = conn.stream.read(&mut buf).await.expect("read stream");
        conn.stream.write_all(&buf[..n]).await.expect("write echo");
        conn.stream.shutdown().await.expect("shutdown stream");
    });

    let mut tcp = TcpStream::connect(("127.0.0.1", bound_port as u16))
        .await
        .expect("connect remote forwarded port");
    tcp.write_all(b"ping-reverse").await.unwrap();
    tcp.shutdown().await.unwrap();

    let mut echoed = Vec::new();
    tcp.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"ping-reverse");

    handler_task.await.unwrap();
    session
        .cancel_tcpip_forward("127.0.0.1", bound_port)
        .await
        .expect("cancel forward");
    session.disconnect().await.unwrap();
}

#[tokio::test]
async fn progress_sink_emits_ordered_handshake_stages_without_leaking_secrets() {
    use std::sync::Mutex;

    use crate::progress::{SshConnectStage, SshProgressEvent, SshProgressLevel};

    let secret_pw = "ultra-secret-pass-987123";
    let server = TestSshServer::start(
        TestServerConfig::new()
            .with_password("alice", secret_pw)
            .with_banner("Welcome banner"),
    )
    .await
    .expect("start server");

    let captured: Arc<Mutex<Vec<SshProgressEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_cb = Arc::clone(&captured);

    let cfg = SshConnectConfig::new(server.host(), server.port(), "alice")
        .with_auth(vec![SshAuthMethod::Password(SecretString::new(secret_pw))])
        .with_known_hosts(KnownHostsStore::empty())
        .with_host_key_verifier(accept_once_verifier())
        .with_progress_sink(Arc::new(move |ev| {
            captured_cb.lock().expect("lock").push(ev);
        }));

    let session = SshSession::connect(cfg)
        .await
        .expect("connect with progress");
    session.disconnect().await.unwrap();

    let events = captured.lock().expect("lock").clone();
    let stages: Vec<SshConnectStage> = events.iter().map(|e| e.stage).collect();
    assert!(
        stages.contains(&SshConnectStage::DnsResolve),
        "stages={stages:?}"
    );
    assert!(
        stages.contains(&SshConnectStage::TcpConnect),
        "stages={stages:?}"
    );
    assert!(
        stages.contains(&SshConnectStage::Handshake),
        "stages={stages:?}"
    );
    assert!(
        stages.contains(&SshConnectStage::HostKeyVerify),
        "stages={stages:?}"
    );
    assert!(
        stages.contains(&SshConnectStage::Authenticate),
        "stages={stages:?}"
    );

    assert!(
        events
            .iter()
            .any(|e| e.fingerprint.as_deref() == Some(server.host_fingerprint_sha256())),
        "expected server fingerprint in progress events"
    );
    assert!(
        events.iter().any(|e| {
            e.stage == SshConnectStage::Authenticate
                && e.level == SshProgressLevel::Success
                && e.auth_method.as_deref() == Some("password")
        }),
        "expected password auth success event"
    );
    for ev in &events {
        assert!(
            !ev.message.contains(secret_pw),
            "progress log leaked secret password: {}",
            ev.message
        );
    }

    // Verify failure emits an error event on Authenticate without leaking the wrong password.
    let bad_captured: Arc<Mutex<Vec<SshProgressEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let bad_cb = Arc::clone(&bad_captured);
    let bad_pw = "wrong-secret-456";
    let bad_cfg = SshConnectConfig::new(server.host(), server.port(), "alice")
        .with_auth(vec![SshAuthMethod::Password(SecretString::new(bad_pw))])
        .with_known_hosts(KnownHostsStore::empty())
        .with_host_key_verifier(accept_once_verifier())
        .with_progress_sink(Arc::new(move |ev| {
            bad_cb.lock().expect("lock").push(ev);
        }));
    let _ = SshSession::connect(bad_cfg)
        .await
        .expect_err("wrong password must fail");
    let bad_events = bad_captured.lock().expect("lock").clone();
    assert!(
        bad_events
            .iter()
            .any(|e| e.stage == SshConnectStage::Authenticate && e.level == SshProgressLevel::Error),
        "expected auth error progress event"
    );
    for ev in &bad_events {
        assert!(!ev.message.contains(bad_pw));
    }
}
