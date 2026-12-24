//! Structured daily rolling JSONL logging, profile directory resolution, and redaction helpers.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{
    EnvFilter, Layer, filter::LevelFilter, fmt, layer::SubscriberExt, util::SubscriberInitExt,
};

use crate::vault::default_vault_data_dir;

/// Environment variable selecting an isolated TerraTTY profile directory.
pub const PROFILE_ENV_VAR: &str = "TERRATTY_PROFILE";

/// Environment variable controlling structured JSONL file log filtering (default: `info`).
pub const LOG_ENV_VAR: &str = "TERRATTY_LOG";

/// Rolling log file prefix (`app.jsonl.YYYY-MM-DD`).
pub const LOG_FILE_PREFIX: &str = "app.jsonl";

const LOG_RETENTION_DAYS: u64 = 14;

/// Resolve the active profile directory from explicit CLI override, `TERRATTY_PROFILE`,
/// or the platform-standard application data directory.
pub fn resolve_profile_dir(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = explicit
        && !dir.as_os_str().is_empty()
    {
        return dir;
    }
    if let Some(env_dir) = std::env::var_os(PROFILE_ENV_VAR)
        && !env_dir.is_empty()
    {
        return PathBuf::from(env_dir);
    }
    default_vault_data_dir()
}

/// Return the structured log directory inside a profile (`<profile>/logs`).
pub fn profile_log_dir(profile: &Path) -> PathBuf {
    profile.join("logs")
}

/// Initialize daily rolling JSONL logging under `log_dir` (`app.jsonl.YYYY-MM-DD`) plus
/// human-readable WARN+ output on `stderr`. Never writes log lines to `stdout`.
///
/// The caller MUST keep the returned [`WorkerGuard`] alive until shutdown and drop it
/// before process exit so buffered JSONL records (including `audit` events) flush cleanly.
pub fn init_logging(log_dir: &Path) -> std::io::Result<WorkerGuard> {
    fs::create_dir_all(log_dir)?;
    prune_old_log_files(log_dir, LOG_RETENTION_DAYS);

    let file_appender = tracing_appender::rolling::daily(log_dir, LOG_FILE_PREFIX);
    let (file_writer, guard) = tracing_appender::non_blocking(file_appender);

    let file_filter =
        EnvFilter::try_from_env(LOG_ENV_VAR).unwrap_or_else(|_| EnvFilter::new("info"));

    let _ = tracing_subscriber::registry()
        .with(
            fmt::layer()
                .json()
                .with_writer(file_writer)
                .with_filter(file_filter),
        )
        .with(
            fmt::layer()
                .with_writer(std::io::stderr)
                .with_filter(LevelFilter::WARN),
        )
        .try_init();

    Ok(guard)
}

fn prune_old_log_files(log_dir: &Path, retention_days: u64) {
    let Ok(entries) = fs::read_dir(log_dir) else {
        return;
    };
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(retention_days * 24 * 60 * 60))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(LOG_FILE_PREFIX) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_file() && meta.modified().map(|m| m < cutoff).unwrap_or(false) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Redact user home directory prefixes and known secret token patterns before
/// writing text into shareable diagnostics or debug bundles.
pub fn redact_sensitive_text(input: &str) -> String {
    let mut out = input.to_string();

    for env_key in ["HOME", "USERPROFILE"] {
        if let Some(home) = std::env::var_os(env_key) {
            let home_str = home.to_string_lossy();
            if home_str.len() > 2 {
                out = out.replace(home_str.as_ref(), "~");
            }
        }
    }

    for marker in [
        concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----"),
        concat!("-----BEGIN ", "RSA PRIVATE KEY-----"),
        concat!("-----BEGIN ", "EC PRIVATE KEY-----"),
        concat!("-----BEGIN ", "PRIVATE KEY-----"),
    ] {
        if out.contains(marker) {
            out = out.replace(marker, "[REDACTED-PRIVATE-KEY]");
        }
    }

    for prefix in ["ghp_", "github_pat_", "gho_", "ghs_", "sk-", "AKIA"] {
        out = redact_token_prefix(&out, prefix);
    }

    out
}

fn redact_token_prefix(input: &str, prefix: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(prefix) {
        result.push_str(&rest[..idx]);
        let after = &rest[idx + prefix.len()..];
        let token_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            .count();
        if token_len >= 12 {
            result.push_str("[REDACTED-TOKEN]");
            rest = &after[token_len..];
        } else {
            result.push_str(prefix);
            rest = after;
        }
    }
    result.push_str(rest);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens_and_private_key_markers() {
        let fake_tok = concat!("ghp_", "1234567890abcdefghij123456");
        let fake_pem = concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----");
        let sample = format!("token={fake_tok} key={fake_pem}");
        let clean = redact_sensitive_text(&sample);
        assert!(!clean.contains(fake_tok));
        assert!(!clean.contains(fake_pem));
        assert!(clean.contains("[REDACTED-TOKEN]"));
        assert!(clean.contains("[REDACTED-PRIVATE-KEY]"));
    }

    #[test]
    fn resolve_profile_dir_prefers_explicit_path() {
        let explicit = PathBuf::from("/tmp/terratty-explicit-profile");
        assert_eq!(resolve_profile_dir(Some(explicit.clone())), explicit);
    }
}
