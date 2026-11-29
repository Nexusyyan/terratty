use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use russh::client::{AuthResult, Handle, Handler, KeyboardInteractiveAuthResponse};
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::{AgentClient, AgentStream};
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, load_secret_key};
use terratty_core::{AuthMethod, SecretStore, SecretString};

use crate::error::{SshError, SshResult};
use crate::known_hosts::user_home_dir;

/// Single prompt inside a Keyboard-Interactive (PAM / 2FA / TOTP) authentication round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyboardInteractivePrompt {
    pub prompt: String,
    pub echo: bool,
}

/// Challenge sent to the UI when the SSH server requests Keyboard-Interactive responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyboardInteractiveChallenge {
    pub name: String,
    pub instructions: String,
    pub prompts: Vec<KeyboardInteractivePrompt>,
}

/// Callback returning a secret passphrase for an encrypted private key file.
pub type PassphraseCallback = Arc<
    dyn Fn(PathBuf) -> Pin<Box<dyn Future<Output = Option<SecretString>> + Send>> + Send + Sync,
>;

/// Callback returning a password when password auth has no pre-populated secret.
pub type PasswordCallback = Arc<
    dyn Fn(String, String) -> Pin<Box<dyn Future<Output = Option<SecretString>> + Send>>
        + Send
        + Sync,
>;

/// Callback answering a Keyboard-Interactive challenge (2FA/TOTP/PAM).
pub type KeyboardInteractiveCallback = Arc<
    dyn Fn(
            KeyboardInteractiveChallenge,
        ) -> Pin<Box<dyn Future<Output = Option<Vec<SecretString>>> + Send>>
        + Send
        + Sync,
>;

/// Optional interactive callbacks invoked during authentication.
#[derive(Clone, Default)]
pub struct AuthCallbacks {
    pub passphrase: Option<PassphraseCallback>,
    pub password: Option<PasswordCallback>,
    pub keyboard_interactive: Option<KeyboardInteractiveCallback>,
}

impl std::fmt::Debug for AuthCallbacks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthCallbacks")
            .field("has_passphrase", &self.passphrase.is_some())
            .field("has_password", &self.password.is_some())
            .field(
                "has_keyboard_interactive",
                &self.keyboard_interactive.is_some(),
            )
            .finish()
    }
}

/// Concrete authentication method attempted during SSH connection establishment.
#[derive(Clone)]
pub enum SshAuthMethod {
    /// Authenticate via local SSH Agent (`SSH_AUTH_SOCK` on Unix, OpenSSH agent pipe on Windows).
    Agent,
    /// Authenticate via an OpenSSH private key file (`ed25519`, `rsa`, `ecdsa`).
    PrivateKeyFile {
        key_path: PathBuf,
        passphrase: Option<SecretString>,
        passphrase_secret_key: Option<String>,
    },
    /// Authenticate via an already-loaded in-memory private key.
    PrivateKeyInMemory { key: Arc<PrivateKey> },
    /// Authenticate via an explicit zeroizing password.
    Password(SecretString),
    /// Authenticate via a password stored in [`SecretStore`].
    PasswordSecretKey { secret_key: String },
    /// Authenticate via SSH Keyboard-Interactive (2FA/TOTP/PAM).
    KeyboardInteractive,
}

impl std::fmt::Debug for SshAuthMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SshAuthMethod::Agent => f.write_str("SshAuthMethod::Agent"),
            SshAuthMethod::PrivateKeyFile {
                key_path,
                passphrase,
                passphrase_secret_key,
            } => f
                .debug_struct("SshAuthMethod::PrivateKeyFile")
                .field("key_path", key_path)
                .field("has_passphrase", &passphrase.is_some())
                .field("passphrase_secret_key", passphrase_secret_key)
                .finish(),
            SshAuthMethod::PrivateKeyInMemory { .. } => {
                f.write_str("SshAuthMethod::PrivateKeyInMemory([REDACTED])")
            }
            SshAuthMethod::Password(_) => f.write_str("SshAuthMethod::Password([REDACTED])"),
            SshAuthMethod::PasswordSecretKey { secret_key } => f
                .debug_struct("SshAuthMethod::PasswordSecretKey")
                .field("secret_key", secret_key)
                .finish(),
            SshAuthMethod::KeyboardInteractive => f.write_str("SshAuthMethod::KeyboardInteractive"),
        }
    }
}

impl SshAuthMethod {
    /// Convert a persisted `terratty_core::AuthMethod` into an [`SshAuthMethod`].
    pub fn from_core(auth: &AuthMethod) -> Self {
        match auth {
            AuthMethod::Agent => SshAuthMethod::Agent,
            AuthMethod::PrivateKey {
                key_path,
                passphrase_secret_key,
            } => SshAuthMethod::PrivateKeyFile {
                key_path: expand_tilde(key_path),
                passphrase: None,
                passphrase_secret_key: passphrase_secret_key.clone(),
            },
            AuthMethod::Password { secret_key } => SshAuthMethod::PasswordSecretKey {
                secret_key: secret_key.clone(),
            },
            AuthMethod::KeyboardInteractive => SshAuthMethod::KeyboardInteractive,
        }
    }
}

/// Summary of which authentication method succeeded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthOutcome {
    pub method: &'static str,
}

/// Expand leading `~/` or `~\` to the current user's home directory.
pub fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\"))
        && let Some(home) = user_home_dir()
    {
        return home.join(rest);
    }
    if path == "~"
        && let Some(home) = user_home_dir()
    {
        return home;
    }
    PathBuf::from(path)
}

/// Run the ordered authentication pipeline until one method succeeds or all fail.
pub(crate) async fn authenticate_pipeline<H: Handler>(
    handle: &mut Handle<H>,
    host: &str,
    username: &str,
    methods: &[SshAuthMethod],
    secret_store: Option<&Arc<dyn SecretStore>>,
    callbacks: &AuthCallbacks,
    agent_socket_override: Option<&Path>,
) -> SshResult<AuthOutcome> {
    if methods.is_empty() {
        return Err(SshError::InvalidConfig(
            "at least one authentication method must be configured".to_string(),
        ));
    }

    let mut errors = Vec::new();
    let mut cached_rsa_hash: Option<Option<HashAlg>> = None;

    for method in methods {
        match method {
            SshAuthMethod::Agent => {
                match authenticate_via_agent(
                    handle,
                    username,
                    agent_socket_override,
                    &mut cached_rsa_hash,
                )
                .await
                {
                    Ok(true) => return Ok(AuthOutcome { method: "agent" }),
                    Ok(false) => errors.push("agent: no identity accepted".to_string()),
                    Err(err) => {
                        tracing::debug!(error = %err, "ssh agent authentication unavailable or failed");
                        errors.push(format!("agent: {err}"));
                    }
                }
            }
            SshAuthMethod::PrivateKeyFile {
                key_path,
                passphrase,
                passphrase_secret_key,
            } => {
                let expanded = expand_tilde(&key_path.to_string_lossy());
                match load_private_key_with_passphrase(
                    &expanded,
                    passphrase.as_ref(),
                    passphrase_secret_key.as_deref(),
                    secret_store,
                    callbacks,
                )
                .await
                {
                    Ok(key) => {
                        let accepted = authenticate_with_private_key(
                            handle,
                            username,
                            Arc::new(key),
                            &mut cached_rsa_hash,
                        )
                        .await?;
                        if accepted {
                            return Ok(AuthOutcome {
                                method: "private_key",
                            });
                        }
                        errors.push(format!("private_key({}): rejected", expanded.display()));
                    }
                    Err(err) => {
                        errors.push(format!("private_key({}): {err}", expanded.display()));
                    }
                }
            }
            SshAuthMethod::PrivateKeyInMemory { key } => {
                let accepted = authenticate_with_private_key(
                    handle,
                    username,
                    Arc::clone(key),
                    &mut cached_rsa_hash,
                )
                .await?;
                if accepted {
                    return Ok(AuthOutcome {
                        method: "private_key",
                    });
                }
                errors.push("private_key(in_memory): rejected".to_string());
            }
            SshAuthMethod::Password(secret) => {
                let result = handle
                    .authenticate_password(username, secret.expose_secret())
                    .await?;
                if matches!(result, AuthResult::Success) {
                    return Ok(AuthOutcome { method: "password" });
                }
                errors.push("password: rejected".to_string());
            }
            SshAuthMethod::PasswordSecretKey { secret_key } => {
                let resolved =
                    resolve_password(host, username, secret_key, secret_store, callbacks).await?;
                let Some(secret) = resolved else {
                    errors.push(format!("password({secret_key}): not provided"));
                    continue;
                };
                let result = handle
                    .authenticate_password(username, secret.expose_secret())
                    .await?;
                if matches!(result, AuthResult::Success) {
                    return Ok(AuthOutcome { method: "password" });
                }
                errors.push("password: rejected".to_string());
            }
            SshAuthMethod::KeyboardInteractive => {
                match authenticate_keyboard_interactive(handle, username, callbacks).await {
                    Ok(true) => {
                        return Ok(AuthOutcome {
                            method: "keyboard_interactive",
                        });
                    }
                    Ok(false) => errors.push("keyboard_interactive: rejected".to_string()),
                    Err(err) => errors.push(format!("keyboard_interactive: {err}")),
                }
            }
        }
    }

    Err(SshError::AuthFailed {
        user: username.to_string(),
        reason: errors.join("; "),
    })
}

async fn resolve_rsa_hash<H: Handler>(
    handle: &Handle<H>,
    cache: &mut Option<Option<HashAlg>>,
) -> SshResult<Option<HashAlg>> {
    if let Some(cached) = *cache {
        return Ok(cached);
    }
    let negotiated = handle.best_supported_rsa_hash().await?;
    // If server advertised server-sig-algs, obey it; otherwise prefer SHA-256 over legacy SHA-1.
    let chosen = negotiated.unwrap_or(Some(HashAlg::Sha256));
    *cache = Some(chosen);
    Ok(chosen)
}

async fn authenticate_with_private_key<H: Handler>(
    handle: &mut Handle<H>,
    username: &str,
    key: Arc<PrivateKey>,
    rsa_hash_cache: &mut Option<Option<HashAlg>>,
) -> SshResult<bool> {
    let hash_alg = if key.algorithm().is_rsa() {
        resolve_rsa_hash(handle, rsa_hash_cache).await?
    } else {
        None
    };

    let key_with_alg = PrivateKeyWithHashAlg::new(key, hash_alg);
    let result = handle
        .authenticate_publickey(username, key_with_alg)
        .await?;
    Ok(matches!(result, AuthResult::Success))
}

async fn load_private_key_with_passphrase(
    path: &Path,
    direct_passphrase: Option<&SecretString>,
    passphrase_secret_key: Option<&str>,
    secret_store: Option<&Arc<dyn SecretStore>>,
    callbacks: &AuthCallbacks,
) -> SshResult<PrivateKey> {
    if let Some(pass) = direct_passphrase {
        return Ok(load_secret_key(path, Some(pass.expose_secret()))?);
    }

    match load_secret_key(path, None) {
        Ok(key) => Ok(key),
        Err(russh::keys::Error::KeyIsEncrypted) | Err(russh::keys::Error::SshKey(_)) => {
            if let (Some(store), Some(secret_key)) = (secret_store, passphrase_secret_key)
                && let Some(stored) = store.get_secret(secret_key)?
            {
                return Ok(load_secret_key(path, Some(stored.expose_secret()))?);
            }

            if let Some(cb) = &callbacks.passphrase
                && let Some(prompted) = cb(path.to_path_buf()).await
            {
                return Ok(load_secret_key(path, Some(prompted.expose_secret()))?);
            }

            Err(SshError::Key(russh::keys::Error::KeyIsEncrypted))
        }
        Err(err) => Err(SshError::Key(err)),
    }
}

async fn resolve_password(
    host: &str,
    username: &str,
    secret_key: &str,
    secret_store: Option<&Arc<dyn SecretStore>>,
    callbacks: &AuthCallbacks,
) -> SshResult<Option<SecretString>> {
    if let Some(store) = secret_store
        && let Some(secret) = store.get_secret(secret_key)?
    {
        return Ok(Some(secret));
    }
    if let Some(cb) = &callbacks.password {
        return Ok(cb(host.to_string(), username.to_string()).await);
    }
    Ok(None)
}

async fn authenticate_keyboard_interactive<H: Handler>(
    handle: &mut Handle<H>,
    username: &str,
    callbacks: &AuthCallbacks,
) -> SshResult<bool> {
    let mut response = handle
        .authenticate_keyboard_interactive_start(username, None)
        .await?;

    loop {
        match response {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            } => {
                if prompts.is_empty() {
                    response = handle
                        .authenticate_keyboard_interactive_respond(Vec::new())
                        .await?;
                    continue;
                }

                let Some(cb) = &callbacks.keyboard_interactive else {
                    return Err(SshError::AuthFailed {
                        user: username.to_string(),
                        reason: "keyboard-interactive callback not configured".to_string(),
                    });
                };

                let challenge = KeyboardInteractiveChallenge {
                    name,
                    instructions,
                    prompts: prompts
                        .into_iter()
                        .map(|p| KeyboardInteractivePrompt {
                            prompt: p.prompt,
                            echo: p.echo,
                        })
                        .collect(),
                };

                let Some(answers) = cb(challenge).await else {
                    return Err(SshError::AuthFailed {
                        user: username.to_string(),
                        reason: "keyboard-interactive prompt cancelled".to_string(),
                    });
                };

                let plain_answers: Vec<String> = answers
                    .iter()
                    .map(|secret| secret.expose_secret().to_string())
                    .collect();

                response = handle
                    .authenticate_keyboard_interactive_respond(plain_answers)
                    .await?;
            }
        }
    }
}

async fn authenticate_via_agent<H: Handler>(
    handle: &mut Handle<H>,
    username: &str,
    agent_socket_override: Option<&Path>,
    rsa_hash_cache: &mut Option<Option<HashAlg>>,
) -> SshResult<bool> {
    let mut agent = connect_local_agent(agent_socket_override).await?;

    if let Some(binding) = handle.agent_session_binding() {
        // Best-effort session binding (OpenSSH 8.9+); ignore failure for older agents.
        let _ = agent.bind_session(binding, false).await;
    }

    let identities = agent
        .request_identities()
        .await
        .map_err(|err| SshError::AgentUnavailable(err.to_string()))?;

    for identity in identities {
        match identity {
            AgentIdentity::PublicKey { key, .. } => {
                let hash_alg = if key.algorithm().is_rsa() {
                    resolve_rsa_hash(handle, rsa_hash_cache).await?
                } else {
                    None
                };
                match handle
                    .authenticate_publickey_with(username, key, hash_alg, &mut agent)
                    .await
                {
                    Ok(AuthResult::Success) => return Ok(true),
                    Ok(AuthResult::Failure { .. }) => continue,
                    Err(err) => {
                        tracing::debug!(error = %err, "agent publickey attempt failed; trying next");
                    }
                }
            }
            AgentIdentity::Certificate { certificate, .. } => {
                let hash_alg = if certificate.public_key().algorithm().is_rsa() {
                    resolve_rsa_hash(handle, rsa_hash_cache).await?
                } else {
                    None
                };
                match handle
                    .authenticate_certificate_with(username, certificate, hash_alg, &mut agent)
                    .await
                {
                    Ok(AuthResult::Success) => return Ok(true),
                    Ok(AuthResult::Failure { .. }) => continue,
                    Err(err) => {
                        tracing::debug!(error = %err, "agent certificate attempt failed; trying next");
                    }
                }
            }
        }
    }

    Ok(false)
}

#[cfg(unix)]
async fn connect_local_agent(
    socket_override: Option<&Path>,
) -> SshResult<AgentClient<Box<dyn AgentStream + Send + Unpin + 'static>>> {
    let client = match socket_override {
        Some(path) => AgentClient::connect_uds(path)
            .await
            .map_err(|err| SshError::AgentUnavailable(err.to_string()))?,
        None => AgentClient::connect_env()
            .await
            .map_err(|err| SshError::AgentUnavailable(err.to_string()))?,
    };
    Ok(client.dynamic())
}

#[cfg(windows)]
async fn connect_local_agent(
    socket_override: Option<&Path>,
) -> SshResult<AgentClient<Box<dyn AgentStream + Send + Unpin + 'static>>> {
    let pipe = socket_override
        .map(|p| p.as_os_str().to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from(r"\\.\pipe\openssh-ssh-agent"));

    match AgentClient::connect_named_pipe(&pipe).await {
        Ok(client) => Ok(client.dynamic()),
        Err(pipe_err) => match AgentClient::connect_pageant().await {
            Ok(client) => Ok(client.dynamic()),
            Err(pageant_err) => Err(SshError::AgentUnavailable(format!(
                "named pipe failed ({pipe_err}); pageant failed ({pageant_err})"
            ))),
        },
    }
}

#[cfg(not(any(unix, windows)))]
async fn connect_local_agent(
    _socket_override: Option<&Path>,
) -> SshResult<AgentClient<Box<dyn AgentStream + Send + Unpin + 'static>>> {
    Err(SshError::AgentUnavailable(
        "ssh agent is not supported on this platform".to_string(),
    ))
}
