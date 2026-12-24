use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use chrono::Utc;
use russh::keys::{HashAlg, PublicKey, PublicKeyBase64, parse_public_key_base64};
use serde::{Deserialize, Serialize};
use terratty_core::{KnownHostEntry, Vault};
use tokio::sync::{mpsc, oneshot};

use crate::error::{SshError, SshResult};
use crate::progress::{ProgressEmitter, SshConnectStage, SshProgressEvent, SshProgressLevel};

/// Interactive host key verification challenge emitted before completing an SSH handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostKeyChallenge {
    pub host: String,
    pub port: u16,
    pub host_pattern: String,
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub public_key_base64: String,
    pub mismatch_previous: Option<String>,
}

/// Decision returned by the user/UI for an unknown or mismatched SSH host key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostKeyDecision {
    /// Reject the server key and abort the handshake.
    Reject,
    /// Accept the key for this session only without persisting it.
    AcceptOnce,
    /// Accept the key and persist it to `known_hosts` and/or the app vault.
    TrustAndSave,
}

/// Outcome of checking a presented server public key against local trust stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyStatus {
    /// Key matches an existing trusted record.
    Trusted,
    /// Host has no prior record; user confirmation is required.
    Unknown { challenge: HostKeyChallenge },
    /// Host has a prior record with a different key; strong warning required.
    Mismatch { challenge: HostKeyChallenge },
    /// Host key is explicitly marked `@revoked` in `known_hosts`.
    Revoked {
        host_pattern: String,
        fingerprint_sha256: String,
    },
}

/// Async callback used to ask the UI/caller for a [`HostKeyDecision`].
pub type HostKeyVerifierFn = Arc<
    dyn Fn(HostKeyChallenge) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send>> + Send + Sync,
>;

/// Request sent across an async channel when integrating host-key prompts with a UI loop.
#[derive(Debug)]
pub struct HostKeyPromptRequest {
    pub challenge: HostKeyChallenge,
    pub responder: oneshot::Sender<HostKeyDecision>,
}

/// Build a [`HostKeyVerifierFn`] backed by an `mpsc` channel + `oneshot` reply.
///
/// If the receiver is dropped or does not reply, this defaults strictly to [`HostKeyDecision::Reject`].
pub fn host_key_verifier_from_channel(tx: mpsc::Sender<HostKeyPromptRequest>) -> HostKeyVerifierFn {
    Arc::new(move |challenge: HostKeyChallenge| {
        let tx = tx.clone();
        Box::pin(async move {
            let (resp_tx, resp_rx) = oneshot::channel();
            if tx
                .send(HostKeyPromptRequest {
                    challenge,
                    responder: resp_tx,
                })
                .await
                .is_err()
            {
                return HostKeyDecision::Reject;
            }
            resp_rx.await.unwrap_or(HostKeyDecision::Reject)
        })
    })
}

/// Strict fallback verifier that always rejects unknown or mismatched keys.
pub fn reject_all_verifier() -> HostKeyVerifierFn {
    Arc::new(|_challenge| Box::pin(async { HostKeyDecision::Reject }))
}

/// Format `(host, port)` into canonical OpenSSH `known_hosts` notation.
///
/// Standard port 22 uses `host`; non-22 ports use `[host]:port`.
pub fn format_host_pattern(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if port == 22 {
        trimmed.to_string()
    } else {
        format!("[{trimmed}]:{port}")
    }
}

/// Resolve the default user `~/.ssh/known_hosts` path across Unix and Windows.
pub fn default_known_hosts_path() -> Option<PathBuf> {
    user_home_dir().map(|home| home.join(".ssh").join("known_hosts"))
}

pub(crate) fn user_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

/// Compute the canonical OpenSSH `SHA256:...` fingerprint of a public key.
pub fn public_key_fingerprint_sha256(pubkey: &PublicKey) -> String {
    pubkey.fingerprint(HashAlg::Sha256).to_string()
}

/// Parsed line from an OpenSSH `known_hosts` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedKnownHostLine {
    pub line_number: usize,
    pub marker: Option<String>,
    pub patterns: Vec<String>,
    pub key_type: String,
    pub public_key_base64: String,
    pub public_key: PublicKey,
}

/// Strict store that validates SSH server keys against `~/.ssh/known_hosts`
/// and optional app-vault extra host key records.
#[derive(Clone, Default)]
pub struct KnownHostsStore {
    known_hosts_path: Option<PathBuf>,
    vault: Option<Arc<Vault>>,
    extra_entries: Vec<KnownHostEntry>,
}

impl std::fmt::Debug for KnownHostsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KnownHostsStore")
            .field("known_hosts_path", &self.known_hosts_path)
            .field("has_vault", &self.vault.is_some())
            .field("extra_entries_len", &self.extra_entries.len())
            .finish()
    }
}

impl KnownHostsStore {
    /// Create a store pointing at the system `~/.ssh/known_hosts` file.
    pub fn system() -> Self {
        Self {
            known_hosts_path: default_known_hosts_path(),
            vault: None,
            extra_entries: Vec::new(),
        }
    }

    /// Create a store backed by a specific `known_hosts` file path.
    pub fn from_path(path: impl Into<PathBuf>) -> Self {
        Self {
            known_hosts_path: Some(path.into()),
            vault: None,
            extra_entries: Vec::new(),
        }
    }

    /// Create an empty in-memory store (no filesystem `known_hosts` file).
    pub fn empty() -> Self {
        Self::default()
    }

    /// Attach a `terratty_core::Vault` to consult and persist `known_hosts_extra` records.
    pub fn with_vault(mut self, vault: Arc<Vault>) -> Self {
        self.vault = Some(vault);
        self
    }

    /// Add static in-memory `KnownHostEntry` records (e.g. from a vault snapshot or test fixture).
    pub fn with_extra_entries(mut self, entries: Vec<KnownHostEntry>) -> Self {
        self.extra_entries = entries;
        self
    }

    pub fn known_hosts_path(&self) -> Option<&Path> {
        self.known_hosts_path.as_deref()
    }

    /// Verify a server's presented public key strictly against `known_hosts` and vault records.
    pub fn verify_key(
        &self,
        host: &str,
        port: u16,
        pubkey: &PublicKey,
    ) -> SshResult<HostKeyStatus> {
        let host_pattern = format_host_pattern(host, port);
        let key_type = pubkey.algorithm().as_str().to_string();
        let fingerprint_sha256 = public_key_fingerprint_sha256(pubkey);
        let public_key_base64 = pubkey.public_key_base64();

        let mut matched = false;
        let mut same_type_mismatch_fp: Option<String> = None;
        let mut any_mismatch_fp: Option<String> = None;

        // 1. Check ~/.ssh/known_hosts file (plain, wildcard, negated, @revoked, and |1| hashed).
        if let Some(path) = &self.known_hosts_path
            && path.exists()
        {
            let content = fs::read_to_string(path)?;
            let mut has_hashed_entries = false;

            for parsed in parse_known_hosts_str(&content) {
                if parsed.patterns.iter().any(|p| p.starts_with("|1|")) {
                    has_hashed_entries = true;
                }
                if !patterns_match(&host_pattern, &parsed.patterns) {
                    continue;
                }

                if parsed.marker.as_deref() == Some("@revoked") {
                    if &parsed.public_key == pubkey {
                        return Ok(HostKeyStatus::Revoked {
                            host_pattern,
                            fingerprint_sha256,
                        });
                    }
                    continue;
                }

                if parsed.marker.as_deref() == Some("@cert-authority") {
                    continue;
                }

                if &parsed.public_key == pubkey {
                    matched = true;
                } else {
                    let recorded_fp = public_key_fingerprint_sha256(&parsed.public_key);
                    if parsed.key_type == key_type && same_type_mismatch_fp.is_none() {
                        same_type_mismatch_fp = Some(recorded_fp.clone());
                    }
                    if any_mismatch_fp.is_none() {
                        any_mismatch_fp = Some(recorded_fp);
                    }
                }
            }

            // Delegate hashed `|1|salt|hmac` hostnames to russh's HMAC-SHA1 matcher.
            if has_hashed_entries
                && let Ok(hashed_matches) =
                    russh::keys::known_hosts::known_host_keys_path(host, port, path)
            {
                for (_line, recorded) in hashed_matches {
                    if &recorded == pubkey {
                        matched = true;
                    } else {
                        let recorded_fp = public_key_fingerprint_sha256(&recorded);
                        if recorded.algorithm().as_str() == key_type
                            && same_type_mismatch_fp.is_none()
                        {
                            same_type_mismatch_fp = Some(recorded_fp.clone());
                        }
                        if any_mismatch_fp.is_none() {
                            any_mismatch_fp = Some(recorded_fp);
                        }
                    }
                }
            }
        }

        // 2. Check app-vault `known_hosts_extra` records and static extra entries.
        let mut vault_entries = self.extra_entries.clone();
        if let Some(vault) = &self.vault {
            vault_entries.extend(vault.list_known_hosts()?);
        }

        for entry in &vault_entries {
            let entry_patterns: Vec<String> = entry
                .host_pattern
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !patterns_match(&host_pattern, &entry_patterns) {
                continue;
            }

            let entry_matches = if !entry.public_key_base64.is_empty() {
                entry.public_key_base64 == public_key_base64
                    || parse_public_key_base64(&entry.public_key_base64).is_ok_and(|k| &k == pubkey)
            } else {
                entry.fingerprint_sha256 == fingerprint_sha256
            };

            if entry_matches {
                matched = true;
            } else {
                let recorded_fp = entry.fingerprint_sha256.clone();
                if entry.key_type == key_type && same_type_mismatch_fp.is_none() {
                    same_type_mismatch_fp = Some(recorded_fp.clone());
                }
                if any_mismatch_fp.is_none() {
                    any_mismatch_fp = Some(recorded_fp);
                }
            }
        }

        if matched {
            return Ok(HostKeyStatus::Trusted);
        }

        if let Some(previous) = same_type_mismatch_fp.or(any_mismatch_fp) {
            return Ok(HostKeyStatus::Mismatch {
                challenge: HostKeyChallenge {
                    host: host.to_string(),
                    port,
                    host_pattern,
                    key_type,
                    fingerprint_sha256,
                    public_key_base64,
                    mismatch_previous: Some(previous),
                },
            });
        }

        Ok(HostKeyStatus::Unknown {
            challenge: HostKeyChallenge {
                host: host.to_string(),
                port,
                host_pattern,
                key_type,
                fingerprint_sha256,
                public_key_base64,
                mismatch_previous: None,
            },
        })
    }

    /// Persist a newly trusted server key to `known_hosts` and/or the attached app `Vault`.
    ///
    /// If a stale plain entry exists for the same `(host_pattern, key_type)`, it is replaced
    /// so subsequent connections succeed cleanly after an intentional key rotation.
    pub fn save_key(&self, host: &str, port: u16, pubkey: &PublicKey) -> SshResult<()> {
        let host_pattern = format_host_pattern(host, port);
        let key_type = pubkey.algorithm().as_str().to_string();
        let fingerprint_sha256 = public_key_fingerprint_sha256(pubkey);
        let public_key_base64 = pubkey.public_key_base64();

        if let Some(path) = &self.known_hosts_path {
            upsert_known_hosts_file(path, &host_pattern, &key_type, &public_key_base64)?;
        }

        if let Some(vault) = &self.vault {
            let entry = KnownHostEntry {
                host_pattern,
                key_type,
                fingerprint_sha256,
                public_key_base64,
                trusted_at: Utc::now(),
            };
            vault.upsert_known_host(&entry)?;
        }

        Ok(())
    }

    /// Remove exact entries for `(host, port)` from the configured `known_hosts` file.
    pub fn remove_host(&self, host: &str, port: u16) -> SshResult<usize> {
        let Some(path) = &self.known_hosts_path else {
            return Ok(0);
        };
        if !path.exists() {
            return Ok(0);
        }

        let target = format_host_pattern(host, port);
        let content = fs::read_to_string(path)?;
        let mut kept_lines = Vec::new();
        let mut removed = 0usize;

        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                kept_lines.push(raw_line.to_string());
                continue;
            }
            if let Some(parsed) = parse_known_hosts_line(0, trimmed)
                && parsed.marker.is_none()
                && parsed.patterns.len() == 1
                && parsed.patterns[0] == target
            {
                removed += 1;
                continue;
            }
            kept_lines.push(raw_line.to_string());
        }

        let mut output = kept_lines.join("\n");
        if !output.is_empty() {
            output.push('\n');
        }
        fs::write(path, output)?;
        Ok(removed)
    }
}

/// Parse all valid non-comment entries in a `known_hosts` string.
pub fn parse_known_hosts_str(content: &str) -> Vec<ParsedKnownHostLine> {
    let mut entries = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(entry) = parse_known_hosts_line(idx + 1, trimmed) {
            entries.push(entry);
        }
    }
    entries
}

fn parse_known_hosts_line(line_number: usize, line: &str) -> Option<ParsedKnownHostLine> {
    let mut tokens = line.split_whitespace();
    let first = tokens.next()?;

    let (marker, hosts_token) = if first.starts_with('@') {
        let hosts = tokens.next()?;
        (Some(first.to_string()), hosts)
    } else {
        (None, first)
    };

    let key_type = tokens.next()?.to_string();
    let key_b64 = tokens.next()?.to_string();

    let public_key = parse_public_key_base64(&key_b64).ok()?;
    let patterns: Vec<String> = hosts_token
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    if patterns.is_empty() {
        return None;
    }

    Some(ParsedKnownHostLine {
        line_number,
        marker,
        patterns,
        key_type,
        public_key_base64: key_b64,
        public_key,
    })
}

fn upsert_known_hosts_file(
    path: &Path,
    host_pattern: &str,
    key_type: &str,
    public_key_base64: &str,
) -> SshResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let new_line = format!("{host_pattern} {key_type} {public_key_base64}");

    if path.exists() {
        let content = fs::read_to_string(path)?;
        let mut lines = Vec::new();
        let mut replaced = false;

        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if let Some(parsed) = parse_known_hosts_line(0, trimmed)
                && parsed.marker.is_none()
                && parsed.patterns.len() == 1
                && parsed.patterns[0] == host_pattern
                && parsed.key_type == key_type
            {
                if !replaced {
                    lines.push(new_line.clone());
                    replaced = true;
                }
                continue;
            }
            lines.push(raw_line.to_string());
        }

        if !replaced {
            lines.push(new_line);
        }

        let mut output = lines.join("\n");
        output.push('\n');
        fs::write(path, output)?;
        return Ok(());
    }

    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)?;
    writeln!(file, "{new_line}")?;
    set_private_file_permissions(path)?;
    Ok(())
}

#[cfg(unix)]
fn set_private_file_permissions(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if let Err(err) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
        tracing::warn!(
            path = %path.display(),
            error = %err,
            "failed to set 0600 permissions on known_hosts file"
        );
        return Err(err);
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_private_file_permissions(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Match a canonical host pattern (e.g. `example.com` or `[127.0.0.1]:2222`)
/// against a comma-separated list of OpenSSH host patterns (`*`, `?`, and `!negation`).
fn patterns_match(host_pattern: &str, patterns: &[String]) -> bool {
    let mut matched = false;
    for pattern in patterns {
        if pattern.starts_with("|1|") {
            // Hashed entries are handled by `known_host_keys_path`.
            continue;
        }
        if let Some(negated) = pattern.strip_prefix('!') {
            if wildcard_match(negated, host_pattern) {
                return false;
            }
        } else if wildcard_match(pattern, host_pattern) {
            matched = true;
        }
    }
    matched
}

fn wildcard_match(pattern: &str, candidate: &str) -> bool {
    let p = pattern.as_bytes();
    let c = candidate.as_bytes();
    let (mut pi, mut ci) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ci < c.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi].eq_ignore_ascii_case(&c[ci])) {
            pi += 1;
            ci += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ci;
            pi += 1;
        } else if let Some(star) = star_idx {
            pi = star + 1;
            match_idx += 1;
            ci = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }

    pi == p.len()
}

/// Evaluate a server key against `store` and invoke `verifier` if unknown or mismatched.
///
/// Never silently auto-accepts unknown or mismatched keys.
pub(crate) async fn verify_server_key_strict(
    host: &str,
    port: u16,
    pubkey: &PublicKey,
    store: &KnownHostsStore,
    verifier: Option<&HostKeyVerifierFn>,
    progress: Option<&ProgressEmitter>,
) -> SshResult<()> {
    let key_type = pubkey.algorithm().as_str().to_string();
    let fingerprint = public_key_fingerprint_sha256(pubkey);
    if let Some(p) = progress {
        p.emit(
            SshProgressEvent::new(
                SshConnectStage::HostKeyVerify,
                SshProgressLevel::Info,
                format!("Server presented {key_type} key ({fingerprint})"),
                p.elapsed_ms(),
            )
            .with_host_key(key_type.clone(), fingerprint.clone()),
        );
    }

    match store.verify_key(host, port, pubkey)? {
        HostKeyStatus::Trusted => {
            if let Some(p) = progress {
                p.emit(
                    SshProgressEvent::new(
                        SshConnectStage::HostKeyVerify,
                        SshProgressLevel::Success,
                        format!("Host key verified against trusted known_hosts ({key_type})"),
                        p.elapsed_ms(),
                    )
                    .with_host_key(key_type, fingerprint),
                );
            }
            Ok(())
        }
        HostKeyStatus::Revoked {
            host_pattern,
            fingerprint_sha256,
        } => {
            if let Some(p) = progress {
                p.emit(
                    SshProgressEvent::new(
                        SshConnectStage::HostKeyVerify,
                        SshProgressLevel::Error,
                        format!("Host key {fingerprint_sha256} is marked @revoked"),
                        p.elapsed_ms(),
                    )
                    .with_host_key(key_type, fingerprint_sha256.clone()),
                );
            }
            Err(SshError::HostKeyRejected {
                host: host_pattern,
                port,
                reason: format!("host key {fingerprint_sha256} is marked @revoked"),
            })
        }
        HostKeyStatus::Unknown { challenge } => {
            if let Some(p) = progress {
                p.emit(
                    SshProgressEvent::new(
                        SshConnectStage::HostKeyVerify,
                        SshProgressLevel::Warn,
                        format!(
                            "Unknown host key for {} ({}); waiting for user confirmation",
                            challenge.host_pattern, challenge.key_type
                        ),
                        p.elapsed_ms(),
                    )
                    .with_waiting_for_user(true)
                    .with_host_key(
                        challenge.key_type.clone(),
                        challenge.fingerprint_sha256.clone(),
                    ),
                );
            }
            let decision = match verifier {
                Some(cb) => cb(challenge.clone()).await,
                None => HostKeyDecision::Reject,
            };
            match decision {
                HostKeyDecision::Reject => {
                    if let Some(p) = progress {
                        p.emit(
                            SshProgressEvent::new(
                                SshConnectStage::HostKeyVerify,
                                SshProgressLevel::Error,
                                format!("Unknown host key rejected ({})", challenge.key_type),
                                p.elapsed_ms(),
                            )
                            .with_host_key(
                                challenge.key_type.clone(),
                                challenge.fingerprint_sha256.clone(),
                            ),
                        );
                    }
                    Err(SshError::HostKeyRejected {
                        host: host.to_string(),
                        port,
                        reason: format!(
                            "unknown host key {} ({}) rejected",
                            challenge.key_type, challenge.fingerprint_sha256
                        ),
                    })
                }
                HostKeyDecision::AcceptOnce => {
                    if let Some(p) = progress {
                        p.emit(
                            SshProgressEvent::new(
                                SshConnectStage::HostKeyVerify,
                                SshProgressLevel::Success,
                                "Host key accepted for this session only",
                                p.elapsed_ms(),
                            )
                            .with_host_key(challenge.key_type, challenge.fingerprint_sha256),
                        );
                    }
                    Ok(())
                }
                HostKeyDecision::TrustAndSave => {
                    store.save_key(host, port, pubkey)?;
                    if let Some(p) = progress {
                        p.emit(
                            SshProgressEvent::new(
                                SshConnectStage::HostKeyVerify,
                                SshProgressLevel::Success,
                                "Host key trusted and saved to known_hosts",
                                p.elapsed_ms(),
                            )
                            .with_host_key(challenge.key_type, challenge.fingerprint_sha256),
                        );
                    }
                    Ok(())
                }
            }
        }
        HostKeyStatus::Mismatch { challenge } => {
            let expected = challenge
                .mismatch_previous
                .clone()
                .unwrap_or_else(|| "unknown".to_string());
            let actual = challenge.fingerprint_sha256.clone();
            if let Some(p) = progress {
                p.emit(
                    SshProgressEvent::new(
                        SshConnectStage::HostKeyVerify,
                        SshProgressLevel::Warn,
                        format!(
                            "Host key mismatch for {} (previous {expected}); waiting for user decision",
                            challenge.host_pattern
                        ),
                        p.elapsed_ms(),
                    )
                    .with_waiting_for_user(true)
                    .with_host_key(challenge.key_type.clone(), actual.clone()),
                );
            }
            let decision = match verifier {
                Some(cb) => cb(challenge.clone()).await,
                None => HostKeyDecision::Reject,
            };
            match decision {
                HostKeyDecision::Reject => {
                    if let Some(p) = progress {
                        p.emit(
                            SshProgressEvent::new(
                                SshConnectStage::HostKeyVerify,
                                SshProgressLevel::Error,
                                "Mismatched host key rejected",
                                p.elapsed_ms(),
                            )
                            .with_host_key(challenge.key_type, actual.clone()),
                        );
                    }
                    Err(SshError::HostKeyMismatch {
                        host: host.to_string(),
                        port,
                        expected,
                        actual,
                    })
                }
                HostKeyDecision::AcceptOnce => {
                    if let Some(p) = progress {
                        p.emit(
                            SshProgressEvent::new(
                                SshConnectStage::HostKeyVerify,
                                SshProgressLevel::Warn,
                                "Mismatched host key accepted for this session only",
                                p.elapsed_ms(),
                            )
                            .with_host_key(challenge.key_type, actual),
                        );
                    }
                    Ok(())
                }
                HostKeyDecision::TrustAndSave => {
                    store.save_key(host, port, pubkey)?;
                    if let Some(p) = progress {
                        p.emit(
                            SshProgressEvent::new(
                                SshConnectStage::HostKeyVerify,
                                SshProgressLevel::Success,
                                "Updated host key trusted and saved to known_hosts",
                                p.elapsed_ms(),
                            )
                            .with_host_key(challenge.key_type, actual),
                        );
                    }
                    Ok(())
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::{Algorithm, PrivateKey, key::safe_rng};

    fn gen_ed25519_pubkey() -> PublicKey {
        PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519)
            .expect("ed25519 keygen")
            .public_key()
            .clone()
    }

    #[test]
    fn parse_verify_save_and_mismatch_flow() {
        let dir = std::env::temp_dir().join(format!("terratty_ssh_kh_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let kh_path = dir.join("known_hosts");

        let key_a = gen_ed25519_pubkey();
        let key_b = gen_ed25519_pubkey();
        let fp_a = public_key_fingerprint_sha256(&key_a);
        let fp_b = public_key_fingerprint_sha256(&key_b);
        assert_ne!(fp_a, fp_b);

        let store = KnownHostsStore::from_path(&kh_path);

        // Initially unknown.
        match store.verify_key("127.0.0.1", 2222, &key_a).unwrap() {
            HostKeyStatus::Unknown { challenge } => {
                assert_eq!(challenge.host, "127.0.0.1");
                assert_eq!(challenge.port, 2222);
                assert_eq!(challenge.host_pattern, "[127.0.0.1]:2222");
                assert_eq!(challenge.fingerprint_sha256, fp_a);
                assert_eq!(challenge.mismatch_previous, None);
            }
            other => panic!("expected Unknown, got {other:?}"),
        }

        // Save and verify trusted.
        store.save_key("127.0.0.1", 2222, &key_a).unwrap();
        assert_eq!(
            store.verify_key("127.0.0.1", 2222, &key_a).unwrap(),
            HostKeyStatus::Trusted
        );

        // Presenting key_b triggers Mismatch with previous fingerprint.
        match store.verify_key("127.0.0.1", 2222, &key_b).unwrap() {
            HostKeyStatus::Mismatch { challenge } => {
                assert_eq!(challenge.fingerprint_sha256, fp_b);
                assert_eq!(challenge.mismatch_previous.as_deref(), Some(fp_a.as_str()));
            }
            other => panic!("expected Mismatch, got {other:?}"),
        }

        // Saving key_b replaces stale entry cleanly.
        store.save_key("127.0.0.1", 2222, &key_b).unwrap();
        assert_eq!(
            store.verify_key("127.0.0.1", 2222, &key_b).unwrap(),
            HostKeyStatus::Trusted
        );

        // Removing host resets to Unknown.
        assert_eq!(store.remove_host("127.0.0.1", 2222).unwrap(), 1);
        assert!(matches!(
            store.verify_key("127.0.0.1", 2222, &key_b).unwrap(),
            HostKeyStatus::Unknown { .. }
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_extra_known_hosts_and_wildcards_and_revoked() {
        let vault = Arc::new(Vault::open_in_memory().unwrap());
        let key_a = gen_ed25519_pubkey();
        let key_b = gen_ed25519_pubkey();

        let store = KnownHostsStore::empty().with_vault(vault.clone());
        store.save_key("prod.internal", 22, &key_a).unwrap();

        assert_eq!(
            store.verify_key("prod.internal", 22, &key_a).unwrap(),
            HostKeyStatus::Trusted
        );
        assert!(matches!(
            store.verify_key("prod.internal", 22, &key_b).unwrap(),
            HostKeyStatus::Mismatch { .. }
        ));

        // Wildcard and negation matching.
        assert!(patterns_match(
            "web-1.example.com",
            &[
                "*.example.com".to_string(),
                "!bastion.example.com".to_string()
            ]
        ));
        assert!(!patterns_match(
            "bastion.example.com",
            &[
                "*.example.com".to_string(),
                "!bastion.example.com".to_string()
            ]
        ));

        // @revoked handling.
        let dir = std::env::temp_dir().join(format!("terratty_ssh_kh_rev_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let kh_path = dir.join("known_hosts");
        let line = format!(
            "@revoked rev.example.com {} {}\n",
            key_a.algorithm().as_str(),
            key_a.public_key_base64()
        );
        fs::write(&kh_path, line).unwrap();

        let rev_store = KnownHostsStore::from_path(&kh_path);
        assert!(matches!(
            rev_store.verify_key("rev.example.com", 22, &key_a).unwrap(),
            HostKeyStatus::Revoked { .. }
        ));

        // Hashed `|1|salt|hmac` known_hosts entry verification (standard OpenSSH vector).
        let hashed_kh_path = dir.join("hashed_known_hosts");
        let hashed_b64 = "AAAAC3NzaC1lZDI1NTE5AAAAILIG2T/B0l0gaqj3puu510tu9N1OkQ4znY3LYuEm5zCF";
        fs::write(
            &hashed_kh_path,
            format!("|1|O33ESRMWPVkMYIwJ1Uw+n877jTo=|nuuC5vEqXlEZ/8BXQR7m619W6Ak= ssh-ed25519 {hashed_b64}\n"),
        )
        .unwrap();
        let hashed_key = parse_public_key_base64(hashed_b64).unwrap();
        let hashed_store = KnownHostsStore::from_path(&hashed_kh_path);
        assert_eq!(
            hashed_store
                .verify_key("example.com", 22, &hashed_key)
                .unwrap(),
            HostKeyStatus::Trusted
        );
        assert!(matches!(
            hashed_store.verify_key("example.com", 22, &key_a).unwrap(),
            HostKeyStatus::Mismatch { .. }
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
