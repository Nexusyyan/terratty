//! Shared AI-First core: every operational and diagnostic capability is defined once
//! with `clap::Args` + `serde::Deserialize` + `schemars::JsonSchema` types and exposed
//! identically through the CLI (`--json`) and the official `rmcp` MCP server.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::Utc;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::error::{CoreError, CoreResult};
use crate::logging::{LOG_FILE_PREFIX, profile_log_dir, redact_sensitive_text};
use crate::model::{
    AuthMethod, ForwardKind, ForwardRule, HostGroup, HostOs, HostProfile, QuickScript, ScriptParam,
    TagColor,
};
use crate::shortcuts::{
    ShortcutAction, ShortcutBinding, ShortcutPlatform, customized_shortcut_count,
    find_shortcut_conflict, reset_all_shortcut_overrides, reset_shortcut_override,
    resolve_action_binding, resolve_all_shortcuts, set_shortcut_override, swap_shortcut_bindings,
};
use crate::updater::{
    DEFAULT_RELEASES_API_URL, current_exe_translocated, current_platform_key, validate_download_url,
};
use crate::vault::{SQLITE_CACHE_SIZE_KIB, VAULT_SCHEMA_VERSION, Vault};

/// Machine-readable error envelope shared by CLI (`--json`) and MCP (`structured_error`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppError {
    pub code: &'static str,
    pub message: String,
    /// Concrete next step an agent (or human) should take to recover.
    pub hint: String,
}

impl AppError {
    pub fn new(code: &'static str, message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: hint.into(),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({ "ok": false, "error": self })
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {} (hint: {})", self.code, self.message, self.hint)
    }
}

impl std::error::Error for AppError {}

impl From<CoreError> for AppError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::InvalidInput(msg) => AppError::new(
                "INVALID_ARGUMENT",
                msg,
                "Check required fields and value ranges, or call `doctor`.",
            ),
            CoreError::Database(db_err) => AppError::new(
                "STORAGE_ERROR",
                db_err.to_string(),
                "Run `doctor` to inspect SQLite vault integrity and profile permissions.",
            ),
            CoreError::Migration(msg) => AppError::new(
                "STORAGE_CORRUPT",
                msg,
                "Upgrade TerraTTY to a version supporting this vault schema or use another --profile.",
            ),
            CoreError::Io(io_err) => AppError::new(
                "IO_ERROR",
                io_err.to_string(),
                "Verify directory permissions or pass a writable --profile <DIR>.",
            ),
            other => AppError::new(
                "INTERNAL",
                other.to_string(),
                "Run `doctor` and attach `debug-bundle --out <zip>` when reporting this issue.",
            ),
        }
    }
}

/// Convenience result alias returning a JSON payload or structured [`AppError`].
pub type AppResult = Result<Value, AppError>;

/// Which surface triggered a mutation (written to the `audit` JSONL target).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionSource {
    Cli,
    Mcp,
    Gui,
}

impl ActionSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            ActionSource::Cli => "cli",
            ActionSource::Mcp => "mcp",
            ActionSource::Gui => "gui",
        }
    }
}

// -----------------------------------------------------------------------------
// Shared Parameter Structs (Single Source of Truth for CLI + MCP Schemas)
// -----------------------------------------------------------------------------

fn default_tail_lines() -> usize {
    50
}

#[derive(Debug, Clone, clap::Args, Deserialize, JsonSchema)]
pub struct TailLogsArgs {
    /// Number of most recent structured log lines to return (1-500).
    #[arg(long, default_value_t = 50)]
    #[serde(default = "default_tail_lines")]
    pub lines: usize,
}

#[derive(Debug, Clone, clap::Args, Deserialize, JsonSchema)]
pub struct DebugBundleArgs {
    /// Destination ZIP file path for the redacted diagnostic bundle.
    #[arg(long)]
    pub out: PathBuf,
}

#[derive(Debug, Clone, Default, clap::Args, Deserialize, JsonSchema)]
pub struct ListHostsArgs {
    /// Optional case-insensitive filter matching name, hostname, username, group, or OS.
    #[arg(long)]
    #[serde(default)]
    pub query: Option<String>,
}

#[derive(Debug, Clone, clap::Args, Deserialize, JsonSchema)]
pub struct UpsertHostArgs {
    /// Optional existing host UUID.
    #[arg(long)]
    #[serde(default)]
    pub id: Option<String>,
    /// Display alias name (e.g. prod-api-01).
    #[arg(long)]
    pub name: String,
    /// DNS hostname or IP address.
    #[arg(long, alias = "host")]
    pub hostname: String,
    /// SSH TCP port (1-65535, default 22).
    #[arg(long)]
    #[serde(default)]
    pub port: Option<u16>,
    /// SSH login username (default root).
    #[arg(long, alias = "user")]
    #[serde(default)]
    pub username: Option<String>,
    /// Optional group label.
    #[arg(long = "group", alias = "group-name")]
    #[serde(default)]
    pub group_name: Option<String>,
    /// Operating system identifier (auto, ubuntu, debian, windows, macos, openwrt, alpine, arch, fedora, rhel, freebsd, linux).
    #[arg(long)]
    #[serde(default)]
    pub os: Option<String>,
    /// Pastel tag color (rose, peach, butter, sage, teal, sky, lilac, sand, gray).
    #[arg(long = "tag-color")]
    #[serde(default)]
    pub tag_color: Option<String>,
    /// Optional server tags (comma-separated in CLI).
    #[arg(long, value_delimiter = ',')]
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    /// Authentication method (agent, private_key, keyboard_interactive). Plaintext passwords are never accepted.
    #[arg(long = "auth-kind")]
    #[serde(default)]
    pub auth_kind: Option<String>,
    /// Private key file path when auth_kind is private_key.
    #[arg(long = "key-path")]
    #[serde(default)]
    pub key_path: Option<String>,
    /// Ordered ProxyJump bastion hops (comma-separated in CLI).
    #[arg(long = "proxy-jump", value_delimiter = ',')]
    #[serde(default)]
    pub proxy_jump: Option<Vec<String>>,
    /// Enable SSH agent forwarding.
    #[arg(long = "forward-agent", num_args = 0..=1, default_missing_value = "true")]
    #[serde(default)]
    pub forward_agent: Option<bool>,
    /// SSH keepalive interval in seconds (0-3600).
    #[arg(long = "keepalive")]
    #[serde(default)]
    pub keepalive_secs: Option<u32>,
    /// Optional operator notes.
    #[arg(long)]
    #[serde(default)]
    pub notes: Option<String>,
    /// Preview the change without writing to the vault.
    #[arg(long = "dry-run")]
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, clap::Args, Deserialize, JsonSchema)]
pub struct DeleteHostArgs {
    /// Host UUID or exact host alias name to delete.
    pub host: String,
    /// Preview the deletion without modifying the vault.
    #[arg(long = "dry-run")]
    #[serde(default)]
    pub dry_run: bool,
    /// Explicit safety confirmation required for destructive deletion.
    #[arg(long)]
    #[serde(default)]
    pub confirm: bool,
}

#[derive(Debug, Clone, clap::Args, Deserialize, JsonSchema)]
pub struct UpsertGroupArgs {
    /// Optional existing group UUID.
    #[arg(long)]
    #[serde(default)]
    pub id: Option<String>,
    /// Host group name.
    #[arg(long)]
    pub name: String,
    /// Pastel tag color (rose, peach, butter, sage, teal, sky, lilac, sand, gray).
    #[arg(long)]
    #[serde(default)]
    pub color: Option<String>,
    /// Sort order integer.
    #[arg(long = "sort-order")]
    #[serde(default)]
    pub sort_order: Option<i32>,
    /// Preview the change without writing to the vault.
    #[arg(long = "dry-run")]
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Default, clap::Args, Deserialize, JsonSchema)]
pub struct ListScriptsArgs {
    /// Optional exact category filter.
    #[arg(long)]
    #[serde(default)]
    pub category: Option<String>,
    /// Optional substring filter matching name, category, or command body.
    #[arg(long)]
    #[serde(default)]
    pub query: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ScriptParamInput {
    pub name: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub default_value: Option<String>,
    #[serde(default)]
    pub required: Option<bool>,
}

#[derive(Debug, Clone, clap::Args, Deserialize, JsonSchema)]
pub struct UpsertScriptArgs {
    /// Optional existing script UUID.
    #[arg(long)]
    #[serde(default)]
    pub id: Option<String>,
    /// Unique display name for the quick script.
    #[arg(long)]
    pub name: String,
    /// Category tab (e.g. Docker, Systemd, Network, Diagnostics; default General).
    #[arg(long)]
    #[serde(default)]
    pub category: Option<String>,
    /// Shell command template; supports {{var}} placeholders.
    #[arg(long, alias = "cmd")]
    pub body: String,
    /// Whether clicking Run immediately sends Enter.
    #[arg(long = "auto-run", num_args = 0..=1, default_missing_value = "true")]
    #[serde(default)]
    pub auto_run: Option<bool>,
    /// Optional explicit parameter metadata; auto-derived from {{var}} in body if omitted.
    #[arg(skip)]
    #[serde(default)]
    pub params: Option<Vec<ScriptParamInput>>,
    /// Preview the change without writing to the vault.
    #[arg(long = "dry-run")]
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, clap::Args, Deserialize, JsonSchema)]
pub struct DeleteScriptArgs {
    /// Script UUID or exact script name to delete.
    pub script: String,
    /// Preview the deletion without modifying the vault.
    #[arg(long = "dry-run")]
    #[serde(default)]
    pub dry_run: bool,
    /// Explicit safety confirmation required for destructive deletion.
    #[arg(long)]
    #[serde(default)]
    pub confirm: bool,
}

#[derive(Debug, Clone, Default, clap::Args, Deserialize, JsonSchema)]
pub struct ListForwardsArgs {
    /// Optional host UUID or host alias name filter.
    #[arg(long)]
    #[serde(default)]
    pub host: Option<String>,
}

#[derive(Debug, Clone, clap::Args, Deserialize, JsonSchema)]
pub struct UpsertForwardArgs {
    /// Optional existing forward rule UUID.
    #[arg(long)]
    #[serde(default)]
    pub id: Option<String>,
    /// Saved host UUID or exact host alias name.
    #[arg(long)]
    pub host: String,
    /// Display name for the tunnel rule.
    #[arg(long)]
    pub name: String,
    /// Forward kind: local, remote, socks5, or dynamic_socks5.
    #[arg(long)]
    pub kind: String,
    /// Local or remote bind host (default 127.0.0.1).
    #[arg(long = "bind-host")]
    #[serde(default)]
    pub bind_host: Option<String>,
    /// Bind port (1-65535).
    #[arg(long = "bind-port")]
    pub bind_port: u16,
    /// Target host for local and remote forwards (default 127.0.0.1).
    #[arg(long = "target-host")]
    #[serde(default)]
    pub target_host: Option<String>,
    /// Target port for local and remote forwards (1-65535).
    #[arg(long = "target-port")]
    #[serde(default)]
    pub target_port: Option<u16>,
    /// Automatically start the tunnel when connecting.
    #[arg(long = "auto-start", num_args = 0..=1, default_missing_value = "true")]
    #[serde(default)]
    pub auto_start: Option<bool>,
    /// Automatically reconnect tunnel on drop (default true).
    #[arg(long = "auto-reconnect", num_args = 0..=1, default_missing_value = "true")]
    #[serde(default)]
    pub auto_reconnect: Option<bool>,
    /// Preview the change without writing to the vault.
    #[arg(long = "dry-run")]
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, clap::Args, Deserialize, JsonSchema)]
pub struct DeleteForwardArgs {
    /// Forward rule UUID or exact rule name to delete.
    pub forward: String,
    /// Optional host UUID or name when deleting by rule name.
    #[arg(long)]
    #[serde(default)]
    pub host: Option<String>,
    /// Preview the deletion without modifying the vault.
    #[arg(long = "dry-run")]
    #[serde(default)]
    pub dry_run: bool,
    /// Explicit safety confirmation required for destructive deletion.
    #[arg(long)]
    #[serde(default)]
    pub confirm: bool,
}

#[derive(Debug, Clone, Default, clap::Args, Deserialize, JsonSchema)]
pub struct ListShortcutsArgs {
    /// Optional category filter (`navigation` or `terminal`).
    #[arg(long)]
    #[serde(default)]
    pub category: Option<String>,
    /// Show only shortcuts customized from their platform defaults.
    #[arg(long = "custom-only")]
    #[serde(default)]
    pub custom_only: bool,
    /// Include platform-specific actions from other operating systems.
    #[arg(long = "all-platforms")]
    #[serde(default)]
    pub all_platforms: bool,
}

#[derive(Debug, Clone, clap::Args, Deserialize, JsonSchema)]
pub struct SetShortcutArgs {
    /// Shortcut action id (e.g. `terminal.clear`, `global.command_palette`, or alias `clear`).
    #[arg(long)]
    pub action: String,
    /// New shortcut chord (e.g. `cmd-k`, `ctrl-shift-backspace`), or empty / `none` to unbind.
    #[arg(long)]
    pub key: String,
    /// Swap bindings if another action already uses this chord.
    #[arg(long)]
    #[serde(default)]
    pub swap: bool,
    /// Force override by unbinding any conflicting action.
    #[arg(long)]
    #[serde(default)]
    pub force: bool,
    /// Preview the change without writing to the vault.
    #[arg(long = "dry-run")]
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Default, clap::Args, Deserialize, JsonSchema)]
pub struct ResetShortcutsArgs {
    /// Optional single action id to reset; omit to reset all shortcuts to defaults.
    #[arg(long)]
    #[serde(default)]
    pub action: Option<String>,
    /// Preview the reset without writing to the vault.
    #[arg(long = "dry-run")]
    #[serde(default)]
    pub dry_run: bool,
}

// -----------------------------------------------------------------------------
// Core Domain Engine (`AiCore`)
// -----------------------------------------------------------------------------

/// Profile-scoped core engine backing CLI subcommands and the `rmcp` MCP server.
#[derive(Debug, Clone)]
pub struct AiCore {
    profile: PathBuf,
}

impl AiCore {
    /// Open or initialize a profile directory (never touches outside `profile`).
    pub fn open(profile: impl AsRef<Path>) -> Result<Self, AppError> {
        let profile = profile.as_ref().to_path_buf();
        fs::create_dir_all(&profile).map_err(|err| {
            AppError::new(
                "PROFILE_UNAVAILABLE",
                format!("cannot create profile dir {}: {err}", profile.display()),
                "Pass a writable directory via --profile <DIR> or TERRATTY_PROFILE.",
            )
        })?;
        Ok(Self { profile })
    }

    pub fn profile(&self) -> &Path {
        &self.profile
    }

    pub fn log_dir(&self) -> PathBuf {
        profile_log_dir(&self.profile)
    }

    pub fn vault_path(&self) -> PathBuf {
        self.profile.join("vault.db")
    }

    fn open_vault(&self) -> Result<Vault, AppError> {
        Vault::open(self.vault_path()).map_err(AppError::from)
    }

    /// Read-only self-diagnostics; every check carries a remediation hint.
    pub fn doctor(&self) -> AppResult {
        let mut checks = Vec::new();

        // 1. Profile directory writability
        let probe = self
            .profile
            .join(format!(".doctor-probe-{}", Uuid::new_v4()));
        let profile_writable = fs::write(&probe, b"ok").and_then(|_| fs::remove_file(&probe));
        checks.push(json!({
            "id": "profile_writable",
            "ok": profile_writable.is_ok(),
            "detail": match &profile_writable {
                Ok(()) => self.profile.display().to_string(),
                Err(e) => e.to_string(),
            },
            "hint": "Fix directory permissions or choose another --profile <DIR>.",
        }));

        // 2. Log directory writability
        let log_dir = self.log_dir();
        let log_writable = fs::create_dir_all(&log_dir).and_then(|_| {
            let lp = log_dir.join(format!(".doctor-log-probe-{}", Uuid::new_v4()));
            fs::write(&lp, b"ok").and_then(|_| fs::remove_file(&lp))
        });
        checks.push(json!({
            "id": "log_dir_writable",
            "ok": log_writable.is_ok(),
            "detail": match &log_writable {
                Ok(()) => log_dir.display().to_string(),
                Err(e) => e.to_string(),
            },
            "hint": "Ensure <profile>/logs is writable for daily JSONL logs.",
        }));

        // 3. SQLite WAL vault readability, cache cap, and settings validity
        let vault_res = self.open_vault();
        let (vault_ok, vault_detail, settings_ok, settings_detail) = match vault_res {
            Ok(vault) => {
                let journal = vault.pragma_journal_mode().unwrap_or_default();
                let cache = vault.pragma_cache_size().unwrap_or_default();
                let v_detail = format!(
                    "schema=v{VAULT_SCHEMA_VERSION}, journal={journal}, cache_size={cache} (target {SQLITE_CACHE_SIZE_KIB})"
                );
                match vault.load_settings() {
                    Ok(_) => (true, v_detail, true, "ok".to_string()),
                    Err(e) => (true, v_detail, false, e.to_string()),
                }
            }
            Err(e) => (
                false,
                e.message,
                false,
                "skipped because vault failed to open".to_string(),
            ),
        };
        checks.push(json!({
            "id": "vault_sqlite",
            "ok": vault_ok,
            "detail": vault_detail,
            "hint": "Restore vault.db from an encrypted backup or use a fresh --profile <DIR>.",
        }));
        checks.push(json!({
            "id": "settings_valid",
            "ok": settings_ok,
            "detail": settings_detail,
            "hint": "Reset corrupted settings in vault.db or re-import an encrypted backup.",
        }));

        // 4. Updater HTTPS channel sanity + macOS App Translocation check
        let url_ok = validate_download_url(DEFAULT_RELEASES_API_URL, false).is_ok();
        let translocated = current_exe_translocated();
        let updater_ok = url_ok && !translocated;
        let updater_detail = if translocated {
            "running inside macOS AppTranslocation".to_string()
        } else {
            format!(
                "platform={}, sha256sums_https={}",
                current_platform_key(),
                url_ok
            )
        };
        checks.push(json!({
            "id": "updater_channel",
            "ok": updater_ok,
            "detail": updater_detail,
            "hint": if translocated {
                "Move TerraTTY.app to /Applications to enable in-app updates."
            } else {
                "Verify GitHub Releases API HTTPS channel and SHA256SUMS.txt."
            },
        }));

        let healthy = checks.iter().all(|c| c["ok"] == true);
        let ssh_agent_configured = std::env::var_os("SSH_AUTH_SOCK")
            .map(|v| !v.is_empty())
            .unwrap_or(false);

        Ok(json!({
            "healthy": healthy,
            "version": env!("CARGO_PKG_VERSION"),
            "platform": current_platform_key(),
            "profile": self.profile.display().to_string(),
            "checks": checks,
            "environment": {
                "ssh_agent_configured": ssh_agent_configured,
                "translocated": translocated,
                "mcp_enabled": cfg!(feature = "mcp"),
            }
        }))
    }

    /// Read-only runtime snapshot (redacted; never contains secrets).
    pub fn status(&self) -> AppResult {
        let vault = self.open_vault()?;
        let hosts = vault.list_hosts()?;
        let groups = vault.list_groups()?;
        let scripts = vault.list_scripts()?;
        let forwards = vault.list_forwards()?;
        let known_hosts = vault.list_known_hosts()?;
        let settings = vault.load_settings()?;

        let session_path = self.profile.join("session_state.json");
        let session_summary = fs::read_to_string(&session_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .map(|val| {
                let tab_count = val
                    .get("terminal_tabs")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);
                let window_mode = val
                    .get("window")
                    .and_then(|w| w.get("mode"))
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                json!({
                    "present": true,
                    "active_surface": val.get("active_surface").cloned().unwrap_or(Value::Null),
                    "vault_section": val.get("vault_section").cloned().unwrap_or(Value::Null),
                    "terminal_tab_count": tab_count,
                    "window_mode": window_mode,
                })
            })
            .unwrap_or_else(|| json!({ "present": false }));

        let last_error = self.find_last_error_log();

        Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "platform": current_platform_key(),
            "schema_version": VAULT_SCHEMA_VERSION,
            "profile": self.profile.display().to_string(),
            "vault_path": self.vault_path().display().to_string(),
            "log_dir": self.log_dir().display().to_string(),
            "data_version": vault.data_version().unwrap_or(0),
            "counts": {
                "hosts": hosts.len(),
                "groups": groups.len(),
                "scripts": scripts.len(),
                "forwards": forwards.len(),
                "known_hosts": known_hosts.len(),
            },
            "settings": {
                "theme": settings.theme,
                "locale": settings.locale,
                "always_dark_terminal": settings.always_dark_terminal,
                "terminal_font_family": settings.terminal_font_family,
                "terminal_font_size": settings.terminal_font_size,
                "scrollback_lines": settings.scrollback_lines,
                "default_keepalive_secs": settings.default_keepalive_secs,
                "auto_check_updates": settings.auto_check_updates,
                "restore_session": settings.restore_session,
                "custom_shortcuts_count": customized_shortcut_count(&settings.keybindings, ShortcutPlatform::current()),
                "keybindings": settings.keybindings,
            },
            "session": session_summary,
            "last_error": last_error,
        }))
    }

    fn sorted_log_files(&self) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = fs::read_dir(self.log_dir())
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .map(|e| e.path())
                    .filter(|p| {
                        p.is_file()
                            && p.file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(|n| n.starts_with(LOG_FILE_PREFIX))
                    })
                    .collect()
            })
            .unwrap_or_default();
        files.sort();
        files
    }

    fn find_last_error_log(&self) -> Value {
        let files = self.sorted_log_files();
        for file in files.iter().rev() {
            let Ok(text) = fs::read_to_string(file) else {
                continue;
            };
            for line in text.lines().rev() {
                if let Ok(parsed) = serde_json::from_str::<Value>(line) {
                    let lvl = parsed
                        .get("level")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if lvl.eq_ignore_ascii_case("ERROR") || lvl.eq_ignore_ascii_case("WARN") {
                        return parsed;
                    }
                }
            }
        }
        Value::Null
    }

    /// Return the most recent structured JSONL log lines from `<profile>/logs`.
    pub fn tail_logs(&self, req: &TailLogsArgs) -> AppResult {
        let n = req.lines.clamp(1, 500);
        let files = self.sorted_log_files();
        let mut lines: Vec<Value> = Vec::new();
        for file in files.iter().rev() {
            let text = fs::read_to_string(file).unwrap_or_default();
            for line in text.lines().rev() {
                if lines.len() >= n {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                lines.push(
                    serde_json::from_str(trimmed).unwrap_or_else(|_| json!({ "raw": trimmed })),
                );
            }
            if lines.len() >= n {
                break;
            }
        }
        lines.reverse();
        Ok(json!({
            "log_dir": self.log_dir().display().to_string(),
            "count": lines.len(),
            "lines": lines,
        }))
    }

    /// Create a redacted offline diagnostic ZIP containing version, doctor, status,
    /// redacted config/vault summary, and recent JSONL logs.
    pub fn debug_bundle(&self, req: &DebugBundleArgs, source: ActionSource) -> AppResult {
        if req.out.as_os_str().is_empty() {
            return Err(AppError::new(
                "INVALID_ARGUMENT",
                "output path --out must not be empty",
                "Pass a writable .zip file path via --out <PATH>.",
            ));
        }
        if let Some(parent) = req.out.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                AppError::new(
                    "IO_ERROR",
                    format!("failed to create parent dir {}: {e}", parent.display()),
                    "Choose a writable destination path for --out.",
                )
            })?;
        }

        let doctor = self.doctor()?;
        let status = self.status()?;
        let vault = self.open_vault()?;
        let settings = vault.load_settings()?;
        let redacted_hosts: Vec<Value> = vault
            .list_hosts()?
            .into_iter()
            .map(|h| {
                let auth_kind = match &h.auth {
                    AuthMethod::Agent => "agent",
                    AuthMethod::PrivateKey { .. } => "private_key",
                    AuthMethod::Password { .. } => "password",
                    AuthMethod::KeyboardInteractive => "keyboard_interactive",
                };
                json!({
                    "id": h.id,
                    "name": h.name,
                    "port": h.port,
                    "os": h.os.as_str(),
                    "tag_color": h.tag_color.as_str(),
                    "auth_kind": auth_kind,
                    "forward_agent": h.forward_agent,
                    "keepalive_secs": h.keepalive_secs,
                    "proxy_jump_count": h.proxy_jump.len(),
                })
            })
            .collect();

        let version_json = json!({
            "app": "terratty",
            "version": env!("CARGO_PKG_VERSION"),
            "platform": current_platform_key(),
            "schema_version": VAULT_SCHEMA_VERSION,
            "generated_at": Utc::now().to_rfc3339(),
        });
        let config_redacted = json!({
            "settings": settings,
            "hosts_summary": redacted_hosts,
            "redacted": true,
        });

        let file = fs::File::create(&req.out).map_err(|e| {
            AppError::new(
                "IO_ERROR",
                format!("failed to create debug bundle {}: {e}", req.out.display()),
                "Verify write permissions for the --out destination.",
            )
        })?;
        let mut zip_writer = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);

        let mut entries = Vec::new();
        let mut write_json_entry = |name: &str, value: &Value| -> Result<(), AppError> {
            let pretty = serde_json::to_string_pretty(value)
                .map_err(|e| AppError::new("INTERNAL", e.to_string(), "Retry debug-bundle."))?;
            let redacted = redact_sensitive_text(&pretty);
            zip_writer.start_file(name, opts).map_err(|e| {
                AppError::new(
                    "IO_ERROR",
                    e.to_string(),
                    "Verify disk space and permissions.",
                )
            })?;
            zip_writer.write_all(redacted.as_bytes()).map_err(|e| {
                AppError::new(
                    "IO_ERROR",
                    e.to_string(),
                    "Verify disk space and permissions.",
                )
            })?;
            entries.push(name.to_string());
            Ok(())
        };

        write_json_entry("version.json", &version_json)?;
        write_json_entry("doctor.json", &doctor)?;
        write_json_entry("status.json", &status)?;
        write_json_entry("config_redacted.json", &config_redacted)?;

        for log_file in self.sorted_log_files().into_iter().rev().take(7) {
            let Some(fname) = log_file.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let raw = fs::read_to_string(&log_file).unwrap_or_default();
            let redacted = redact_sensitive_text(&raw);
            let entry_name = format!("logs/{fname}");
            zip_writer.start_file(&entry_name, opts).map_err(|e| {
                AppError::new(
                    "IO_ERROR",
                    e.to_string(),
                    "Verify disk space and permissions.",
                )
            })?;
            zip_writer.write_all(redacted.as_bytes()).map_err(|e| {
                AppError::new(
                    "IO_ERROR",
                    e.to_string(),
                    "Verify disk space and permissions.",
                )
            })?;
            entries.push(entry_name);
        }

        zip_writer.finish().map_err(|e| {
            AppError::new(
                "IO_ERROR",
                e.to_string(),
                "Verify disk space and permissions.",
            )
        })?;
        let bytes = fs::metadata(&req.out).map(|m| m.len()).unwrap_or(0);

        tracing::info!(
            target: "audit",
            source = source.as_str(),
            action = "debug_bundle",
            object_id = %req.out.display(),
            entries = entries.len(),
            bytes
        );

        Ok(json!({
            "out": req.out.display().to_string(),
            "bytes": bytes,
            "entries": entries,
        }))
    }

    pub fn vault_info(&self) -> AppResult {
        let vault = self.open_vault()?;
        let hosts = vault.list_hosts()?;
        let groups = vault.list_groups()?;
        let scripts = vault.list_scripts()?;
        let forwards = vault.list_forwards()?;
        let known_hosts = vault.list_known_hosts()?;
        Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "schema_version": VAULT_SCHEMA_VERSION,
            "data_dir": self.profile.to_string_lossy(),
            "vault_path": self.vault_path().to_string_lossy(),
            "data_version": vault.data_version().unwrap_or(0),
            "counts": {
                "hosts": hosts.len(),
                "groups": groups.len(),
                "scripts": scripts.len(),
                "forwards": forwards.len(),
                "known_hosts": known_hosts.len()
            }
        }))
    }

    pub fn list_hosts(&self, req: &ListHostsArgs) -> AppResult {
        let vault = self.open_vault()?;
        let query = non_empty(req.query.as_deref()).map(|q| q.to_ascii_lowercase());
        let hosts: Vec<Value> = vault
            .list_hosts()?
            .into_iter()
            .filter(|h| {
                let Some(ref q) = query else {
                    return true;
                };
                h.name.to_ascii_lowercase().contains(q)
                    || h.hostname.to_ascii_lowercase().contains(q)
                    || h.username.to_ascii_lowercase().contains(q)
                    || h.effective_os().as_str().contains(q)
                    || h.group_name
                        .as_deref()
                        .unwrap_or_default()
                        .to_ascii_lowercase()
                        .contains(q)
            })
            .map(|h| host_to_safe_json(&h))
            .collect();
        Ok(json!({ "count": hosts.len(), "hosts": hosts }))
    }

    pub fn upsert_host(&self, req: &UpsertHostArgs, source: ActionSource) -> AppResult {
        let name = req.name.trim();
        if name.is_empty() {
            return Err(AppError::new(
                "INVALID_ARGUMENT",
                "host name must not be empty",
                "Provide a non-empty --name / name value (e.g. prod-api-01).",
            ));
        }
        let hostname = req.hostname.trim();
        if hostname.is_empty() {
            return Err(AppError::new(
                "INVALID_ARGUMENT",
                "hostname must not be empty",
                "Provide a valid DNS hostname or IP address via --hostname / hostname.",
            ));
        }
        if let Some(port) = req.port
            && port == 0
        {
            return Err(AppError::new(
                "INVALID_ARGUMENT",
                "port must be between 1 and 65535",
                "Pass a valid TCP port (default 22).",
            ));
        }
        if let Some(ka) = req.keepalive_secs
            && ka > 3600
        {
            return Err(AppError::new(
                "INVALID_ARGUMENT",
                "keepalive_secs must be between 0 and 3600",
                "Pass a keepalive interval in 0..=3600 seconds.",
            ));
        }

        let vault = self.open_vault()?;
        let existing = find_host_opt(&vault, non_empty(req.id.as_deref()), Some(name))?;

        let now = Utc::now();
        let mut profile = existing.clone().unwrap_or_else(|| {
            HostProfile::new(
                name.to_string(),
                hostname.to_string(),
                non_empty(req.username.as_deref())
                    .unwrap_or("root")
                    .to_string(),
            )
        });

        profile.name = name.to_string();
        profile.hostname = hostname.to_string();
        if let Some(port) = req.port {
            profile.port = port;
        }
        if let Some(username) = non_empty(req.username.as_deref()) {
            profile.username = username.to_string();
        }
        if req.group_name.is_some() {
            profile.group_name = non_empty(req.group_name.as_deref()).map(str::to_string);
        }
        if let Some(os_raw) = non_empty(req.os.as_deref()) {
            profile.os = HostOs::from_str_lossy(os_raw);
        }
        if let Some(color_raw) = non_empty(req.tag_color.as_deref()) {
            profile.tag_color = TagColor::from_str_lossy(color_raw);
        }
        if let Some(ref tags) = req.tags {
            profile.tags = tags
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
        }
        if let Some(auth_kind) = non_empty(req.auth_kind.as_deref()) {
            match auth_kind.to_ascii_lowercase().as_str() {
                "agent" => profile.auth = AuthMethod::Agent,
                "private_key" | "key" => {
                    let key_path = non_empty(req.key_path.as_deref())
                        .map(str::to_string)
                        .unwrap_or_else(|| match &profile.auth {
                            AuthMethod::PrivateKey { key_path, .. } => key_path.clone(),
                            _ => "~/.ssh/id_ed25519".to_string(),
                        });
                    let existing_pass = match &profile.auth {
                        AuthMethod::PrivateKey {
                            passphrase_secret_key,
                            ..
                        } => passphrase_secret_key.clone(),
                        _ => None,
                    };
                    profile.auth = AuthMethod::PrivateKey {
                        key_path,
                        passphrase_secret_key: existing_pass,
                    };
                }
                "keyboard_interactive" | "kbd" => profile.auth = AuthMethod::KeyboardInteractive,
                other => {
                    return Err(AppError::new(
                        "INVALID_ARGUMENT",
                        format!("unsupported auth_kind '{other}'"),
                        "Use auth_kind: agent, private_key, or keyboard_interactive (plaintext passwords are not accepted via CLI/MCP).",
                    ));
                }
            }
        } else if let Some(key_path) = non_empty(req.key_path.as_deref()) {
            profile.auth = AuthMethod::PrivateKey {
                key_path: key_path.to_string(),
                passphrase_secret_key: None,
            };
        }
        if let Some(ref hops) = req.proxy_jump {
            profile.proxy_jump = hops
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
        }
        if let Some(fwd) = req.forward_agent {
            profile.forward_agent = fwd;
        }
        if let Some(ka) = req.keepalive_secs {
            profile.keepalive_secs = Some(ka);
        }
        if let Some(ref notes) = req.notes {
            profile.notes = notes.clone();
        }
        profile.updated_at = now;

        let action = if existing.is_some() {
            "updated"
        } else {
            "created"
        };
        if req.dry_run {
            return Ok(json!({
                "dry_run": true,
                "action": if existing.is_some() { "would_update" } else { "would_create" },
                "host": host_to_safe_json(&profile),
            }));
        }

        vault.upsert_host(&profile)?;
        tracing::info!(
            target: "audit",
            source = source.as_str(),
            action = "upsert_host",
            outcome = action,
            object_id = %profile.id,
            name = %profile.name
        );

        Ok(json!({
            "action": action,
            "host": host_to_safe_json(&profile),
        }))
    }

    pub fn delete_host(&self, req: &DeleteHostArgs, source: ActionSource) -> AppResult {
        let selector = req.host.trim();
        if selector.is_empty() {
            return Err(AppError::new(
                "INVALID_ARGUMENT",
                "host selector must not be empty",
                "Call list_hosts to find a valid host UUID or exact name.",
            ));
        }
        let vault = self.open_vault()?;
        let host = resolve_host(&vault, selector)?;
        let cascade_forwards = vault.list_forwards_for_host(host.id)?.len();

        if req.dry_run {
            return Ok(json!({
                "dry_run": true,
                "would_delete": true,
                "id": host.id,
                "name": host.name,
                "cascading_forwards": cascade_forwards,
            }));
        }
        if !req.confirm {
            return Err(AppError::new(
                "CONFIRMATION_REQUIRED",
                format!(
                    "deleting host '{}' (and {} cascading forward rule(s)) is destructive and requires explicit confirmation",
                    host.name, cascade_forwards
                ),
                "Re-run with confirm=true (MCP) or --confirm (CLI), or pass dry_run=true to preview.",
            ));
        }

        let deleted = vault.delete_host(host.id)?;
        tracing::info!(
            target: "audit",
            source = source.as_str(),
            action = "delete_host",
            object_id = %host.id,
            name = %host.name,
            deleted
        );

        Ok(json!({
            "deleted": deleted,
            "id": host.id,
            "name": host.name,
        }))
    }

    pub fn list_groups(&self) -> AppResult {
        let vault = self.open_vault()?;
        let groups = vault.list_groups()?;
        Ok(json!({ "count": groups.len(), "groups": groups }))
    }

    pub fn upsert_group(&self, req: &UpsertGroupArgs, source: ActionSource) -> AppResult {
        let name = req.name.trim();
        if name.is_empty() {
            return Err(AppError::new(
                "INVALID_ARGUMENT",
                "group name must not be empty",
                "Provide a non-empty --name / name value.",
            ));
        }
        let vault = self.open_vault()?;
        let existing_groups = vault.list_groups()?;
        let existing = if let Some(id_raw) = non_empty(req.id.as_deref()) {
            let id = Uuid::parse_str(id_raw).map_err(|e| {
                AppError::new(
                    "INVALID_ARGUMENT",
                    format!("invalid group id: {e}"),
                    "Call list_groups to find valid group UUIDs.",
                )
            })?;
            existing_groups.into_iter().find(|g| g.id == id)
        } else {
            existing_groups
                .into_iter()
                .find(|g| g.name.eq_ignore_ascii_case(name))
        };

        let mut group = existing
            .clone()
            .unwrap_or_else(|| HostGroup::new(name.to_string(), TagColor::Sand));
        group.name = name.to_string();
        if let Some(color) = non_empty(req.color.as_deref()) {
            group.color = TagColor::from_str_lossy(color);
        }
        if let Some(order) = req.sort_order {
            group.sort_order = order;
        }

        let action = if existing.is_some() {
            "updated"
        } else {
            "created"
        };
        if req.dry_run {
            return Ok(json!({
                "dry_run": true,
                "action": if existing.is_some() { "would_update" } else { "would_create" },
                "group": group,
            }));
        }

        vault.upsert_group(&group)?;
        tracing::info!(
            target: "audit",
            source = source.as_str(),
            action = "upsert_group",
            outcome = action,
            object_id = %group.id,
            name = %group.name
        );

        Ok(json!({
            "action": action,
            "group": group,
        }))
    }

    pub fn list_scripts(&self, req: &ListScriptsArgs) -> AppResult {
        let vault = self.open_vault()?;
        let category = non_empty(req.category.as_deref()).map(|c| c.to_ascii_lowercase());
        let query = non_empty(req.query.as_deref()).map(|q| q.to_ascii_lowercase());
        let scripts: Vec<QuickScript> = vault
            .list_scripts()?
            .into_iter()
            .filter(|s| {
                if let Some(ref cat) = category
                    && !s.category.eq_ignore_ascii_case(cat)
                {
                    return false;
                }
                if let Some(ref q) = query {
                    return s.name.to_ascii_lowercase().contains(q)
                        || s.category.to_ascii_lowercase().contains(q)
                        || s.body.to_ascii_lowercase().contains(q);
                }
                true
            })
            .collect();
        Ok(json!({ "count": scripts.len(), "scripts": scripts }))
    }

    pub fn upsert_script(&self, req: &UpsertScriptArgs, source: ActionSource) -> AppResult {
        let name = req.name.trim();
        if name.is_empty() {
            return Err(AppError::new(
                "INVALID_ARGUMENT",
                "script name must not be empty",
                "Provide a non-empty --name / name value.",
            ));
        }
        let body = req.body.trim();
        if body.is_empty() {
            return Err(AppError::new(
                "INVALID_ARGUMENT",
                "script body must not be empty",
                "Provide a non-empty shell command template via --body / body.",
            ));
        }

        let vault = self.open_vault()?;
        let all_scripts = vault.list_scripts()?;
        let existing = if let Some(id_raw) = non_empty(req.id.as_deref()) {
            let id = Uuid::parse_str(id_raw).map_err(|e| {
                AppError::new(
                    "INVALID_ARGUMENT",
                    format!("invalid script id: {e}"),
                    "Call list_scripts to find valid script UUIDs.",
                )
            })?;
            all_scripts.into_iter().find(|s| s.id == id)
        } else {
            all_scripts
                .into_iter()
                .find(|s| s.name.eq_ignore_ascii_case(name))
        };

        let now = Utc::now();
        let mut script = existing
            .clone()
            .unwrap_or_else(|| QuickScript::new(name.to_string(), "General", body.to_string()));
        script.name = name.to_string();
        script.body = body.to_string();
        if let Some(cat) = non_empty(req.category.as_deref()) {
            script.category = cat.to_string();
        }
        if let Some(auto_run) = req.auto_run {
            script.auto_run = auto_run;
        }

        if let Some(ref raw_params) = req.params {
            let mut parsed = Vec::with_capacity(raw_params.len());
            for item in raw_params {
                let p_name = item.name.trim();
                if p_name.is_empty() {
                    return Err(AppError::new(
                        "INVALID_ARGUMENT",
                        "script param name must not be empty",
                        "Provide a valid parameter name matching {{var}}.",
                    ));
                }
                let p_label = non_empty(item.label.as_deref())
                    .unwrap_or(p_name)
                    .to_string();
                parsed.push(ScriptParam {
                    name: p_name.to_string(),
                    label: p_label,
                    default_value: item.default_value.clone(),
                    required: item.required.unwrap_or(true),
                });
            }
            script.params = parsed;
        } else {
            script.params = QuickScript::extract_param_names(&script.body)
                .into_iter()
                .map(|p_name| ScriptParam {
                    label: p_name.clone(),
                    name: p_name,
                    default_value: None,
                    required: true,
                })
                .collect();
        }
        script.updated_at = now;

        let action = if existing.is_some() {
            "updated"
        } else {
            "created"
        };
        if req.dry_run {
            return Ok(json!({
                "dry_run": true,
                "action": if existing.is_some() { "would_update" } else { "would_create" },
                "script": script,
            }));
        }

        vault.upsert_script(&script)?;
        tracing::info!(
            target: "audit",
            source = source.as_str(),
            action = "upsert_script",
            outcome = action,
            object_id = %script.id,
            name = %script.name
        );

        Ok(json!({
            "action": action,
            "script": script,
        }))
    }

    pub fn delete_script(&self, req: &DeleteScriptArgs, source: ActionSource) -> AppResult {
        let selector = req.script.trim();
        if selector.is_empty() {
            return Err(AppError::new(
                "INVALID_ARGUMENT",
                "script selector must not be empty",
                "Call list_scripts to find a valid script UUID or exact name.",
            ));
        }
        let vault = self.open_vault()?;
        let scripts = vault.list_scripts()?;
        let target = if let Ok(id) = Uuid::parse_str(selector) {
            scripts.into_iter().find(|s| s.id == id)
        } else {
            scripts
                .into_iter()
                .find(|s| s.name.eq_ignore_ascii_case(selector))
        }
        .ok_or_else(|| {
            AppError::new(
                "NOT_FOUND",
                format!("script not found: {selector}"),
                "Call list_scripts to inspect existing quick scripts.",
            )
        })?;

        if req.dry_run {
            return Ok(json!({
                "dry_run": true,
                "would_delete": true,
                "id": target.id,
                "name": target.name,
            }));
        }
        if !req.confirm {
            return Err(AppError::new(
                "CONFIRMATION_REQUIRED",
                format!(
                    "deleting script '{}' is destructive and requires explicit confirmation",
                    target.name
                ),
                "Re-run with confirm=true (MCP) or --confirm (CLI), or pass dry_run=true to preview.",
            ));
        }

        let deleted = vault.delete_script(target.id)?;
        tracing::info!(
            target: "audit",
            source = source.as_str(),
            action = "delete_script",
            object_id = %target.id,
            name = %target.name,
            deleted
        );

        Ok(json!({
            "deleted": deleted,
            "id": target.id,
            "name": target.name,
        }))
    }

    pub fn list_forwards(&self, req: &ListForwardsArgs) -> AppResult {
        let vault = self.open_vault()?;
        let hosts = vault.list_hosts()?;
        let host_filter_id = if let Some(selector) = non_empty(req.host.as_deref()) {
            Some(resolve_host(&vault, selector)?.id)
        } else {
            None
        };

        let forwards = match host_filter_id {
            Some(hid) => vault.list_forwards_for_host(hid)?,
            None => vault.list_forwards()?,
        };

        let enriched: Vec<Value> = forwards
            .into_iter()
            .map(|f| {
                let host_name = hosts
                    .iter()
                    .find(|h| h.id == f.host_id)
                    .map(|h| h.name.clone())
                    .unwrap_or_default();
                json!({
                    "id": f.id,
                    "host_id": f.host_id,
                    "host_name": host_name,
                    "name": f.name,
                    "kind": f.kind.as_str(),
                    "bind_host": f.bind_host,
                    "bind_port": f.bind_port,
                    "target_host": f.target_host,
                    "target_port": f.target_port,
                    "auto_start": f.auto_start,
                    "auto_reconnect": f.auto_reconnect,
                    "created_at": f.created_at.to_rfc3339()
                })
            })
            .collect();
        Ok(json!({ "count": enriched.len(), "forwards": enriched }))
    }

    pub fn upsert_forward(&self, req: &UpsertForwardArgs, source: ActionSource) -> AppResult {
        let host_selector = req.host.trim();
        if host_selector.is_empty() {
            return Err(AppError::new(
                "INVALID_ARGUMENT",
                "host selector must not be empty",
                "Call list_hosts to choose a valid saved host UUID or alias name.",
            ));
        }
        let name = req.name.trim();
        if name.is_empty() {
            return Err(AppError::new(
                "INVALID_ARGUMENT",
                "forward name must not be empty",
                "Provide a non-empty tunnel rule name via --name / name.",
            ));
        }
        if req.bind_port == 0 {
            return Err(AppError::new(
                "INVALID_ARGUMENT",
                "bind_port must be between 1 and 65535",
                "Provide a valid bind_port in 1..=65535.",
            ));
        }
        let kind = ForwardKind::parse(&req.kind).ok_or_else(|| {
            AppError::new(
                "INVALID_ARGUMENT",
                format!("invalid forward kind '{}'", req.kind),
                "Use kind: local, remote, socks5, or dynamic_socks5.",
            )
        })?;

        let (target_host, target_port) = match kind {
            ForwardKind::DynamicSocks5 => (None, None),
            ForwardKind::Local | ForwardKind::Remote => {
                let th = non_empty(req.target_host.as_deref())
                    .unwrap_or("127.0.0.1")
                    .to_string();
                let tp = req.target_port.filter(|&p| p > 0).ok_or_else(|| {
                    AppError::new(
                        "INVALID_ARGUMENT",
                        "target_port (1-65535) is required for local and remote forwards",
                        "Pass --target-port / target_port with a port between 1 and 65535.",
                    )
                })?;
                (Some(th), Some(tp))
            }
        };

        let vault = self.open_vault()?;
        let host = resolve_host(&vault, host_selector)?;
        let bind_host = non_empty(req.bind_host.as_deref())
            .unwrap_or("127.0.0.1")
            .to_string();

        let all_forwards = vault.list_forwards()?;
        let existing = if let Some(id_raw) = non_empty(req.id.as_deref()) {
            let id = Uuid::parse_str(id_raw).map_err(|e| {
                AppError::new(
                    "INVALID_ARGUMENT",
                    format!("invalid forward id: {e}"),
                    "Call list_forwards to find valid forward UUIDs.",
                )
            })?;
            all_forwards.into_iter().find(|f| f.id == id)
        } else {
            all_forwards
                .into_iter()
                .find(|f| f.host_id == host.id && f.name.eq_ignore_ascii_case(name))
        };

        let auto_start = req
            .auto_start
            .unwrap_or_else(|| existing.as_ref().is_some_and(|e| e.auto_start));
        let auto_reconnect = req
            .auto_reconnect
            .unwrap_or_else(|| existing.as_ref().is_none_or(|e| e.auto_reconnect));

        let rule = ForwardRule {
            id: existing.as_ref().map(|e| e.id).unwrap_or_else(Uuid::new_v4),
            host_id: host.id,
            name: name.to_string(),
            kind,
            bind_host,
            bind_port: req.bind_port,
            target_host,
            target_port,
            auto_start,
            auto_reconnect,
            created_at: existing
                .as_ref()
                .map(|e| e.created_at)
                .unwrap_or_else(Utc::now),
        };

        let action = if existing.is_some() {
            "updated"
        } else {
            "created"
        };
        if req.dry_run {
            return Ok(json!({
                "dry_run": true,
                "action": if existing.is_some() { "would_update" } else { "would_create" },
                "host_name": host.name,
                "forward": rule,
            }));
        }

        vault.upsert_forward(&rule)?;
        tracing::info!(
            target: "audit",
            source = source.as_str(),
            action = "upsert_forward",
            outcome = action,
            object_id = %rule.id,
            name = %rule.name,
            host_id = %host.id
        );

        Ok(json!({
            "action": action,
            "host_name": host.name,
            "forward": rule,
        }))
    }

    pub fn delete_forward(&self, req: &DeleteForwardArgs, source: ActionSource) -> AppResult {
        let selector = req.forward.trim();
        if selector.is_empty() {
            return Err(AppError::new(
                "INVALID_ARGUMENT",
                "forward selector must not be empty",
                "Call list_forwards to find a valid forward UUID or rule name.",
            ));
        }
        let vault = self.open_vault()?;
        let host_filter_id = if let Some(host_sel) = non_empty(req.host.as_deref()) {
            Some(resolve_host(&vault, host_sel)?.id)
        } else {
            None
        };

        let forwards = vault.list_forwards()?;
        let target = if let Ok(id) = Uuid::parse_str(selector) {
            forwards.into_iter().find(|f| f.id == id)
        } else {
            forwards.into_iter().find(|f| {
                f.name.eq_ignore_ascii_case(selector)
                    && host_filter_id.is_none_or(|hid| f.host_id == hid)
            })
        }
        .ok_or_else(|| {
            AppError::new(
                "NOT_FOUND",
                format!("forward rule not found: {selector}"),
                "Call list_forwards to inspect existing port forwarding rules.",
            )
        })?;

        if req.dry_run {
            return Ok(json!({
                "dry_run": true,
                "would_delete": true,
                "id": target.id,
                "name": target.name,
            }));
        }
        if !req.confirm {
            return Err(AppError::new(
                "CONFIRMATION_REQUIRED",
                format!(
                    "deleting forward rule '{}' is destructive and requires explicit confirmation",
                    target.name
                ),
                "Re-run with confirm=true (MCP) or --confirm (CLI), or pass dry_run=true to preview.",
            ));
        }

        let deleted = vault.delete_forward(target.id)?;
        tracing::info!(
            target: "audit",
            source = source.as_str(),
            action = "delete_forward",
            object_id = %target.id,
            name = %target.name,
            deleted
        );

        Ok(json!({
            "deleted": deleted,
            "id": target.id,
            "name": target.name,
        }))
    }

    pub fn list_known_hosts(&self) -> AppResult {
        let vault = self.open_vault()?;
        let entries = vault.list_known_hosts()?;
        Ok(json!({ "count": entries.len(), "known_hosts": entries }))
    }

    pub fn list_shortcuts(&self, req: &ListShortcutsArgs) -> AppResult {
        let vault = self.open_vault()?;
        let settings = vault.load_settings()?;
        let platform = ShortcutPlatform::current();
        let cat_filter = req
            .category
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase());

        let items: Vec<Value> = resolve_all_shortcuts(
            &settings.keybindings,
            platform,
            req.all_platforms,
        )
        .into_iter()
        .filter(|r| {
            cat_filter
                .as_deref()
                .is_none_or(|c| c.is_empty() || r.action.category().id() == c)
        })
        .filter(|r| !req.custom_only || r.is_custom)
        .map(|r| {
            json!({
                "action": r.action.id(),
                "category": r.action.category().id(),
                "scope": r.action.scope(),
                "key": r.binding.as_ref().map(|b| b.canonical()),
                "display": r.binding.as_ref().map(|b| b.display_label(platform)),
                "default_key": r.default_binding.as_ref().map(|b| b.canonical()),
                "default_display": r.default_binding.as_ref().map(|b| b.display_label(platform)),
                "is_custom": r.is_custom,
            })
        })
        .collect();

        Ok(json!({
            "platform": if platform.is_macos() { "macos" } else { "other" },
            "count": items.len(),
            "customized_count": customized_shortcut_count(&settings.keybindings, platform),
            "shortcuts": items,
        }))
    }

    pub fn set_shortcut(&self, req: &SetShortcutArgs, source: ActionSource) -> AppResult {
        let action = ShortcutAction::from_id(&req.action).ok_or_else(|| {
            AppError::new(
                "INVALID_ARGUMENT",
                format!("unknown shortcut action: '{}'", req.action),
                "Run `terratty shortcuts list --json` (or MCP `list_shortcuts`) to inspect valid action IDs.",
            )
        })?;
        let platform = ShortcutPlatform::current();
        let key_trim = req.key.trim();
        let unbind = key_trim.is_empty()
            || key_trim.eq_ignore_ascii_case("none")
            || key_trim.eq_ignore_ascii_case("unbind");

        let parsed = if unbind {
            None
        } else {
            Some(
                ShortcutBinding::parse_for_platform(key_trim, platform).map_err(|err| {
                    AppError::new(
                        "INVALID_ARGUMENT",
                        format!("invalid shortcut '{}': {err}", req.key),
                        "Use modifiers plus a key such as `cmd-l`, `cmd-shift-k`, or `ctrl-shift-backspace`, or pass `none` to unbind.",
                    )
                })?,
            )
        };

        let vault = self.open_vault()?;
        let mut settings = vault.load_settings()?;
        let conflict = parsed
            .as_ref()
            .and_then(|b| find_shortcut_conflict(&settings.keybindings, action, b, platform));

        if let Some(conflict_action) = conflict
            && !req.swap
            && !req.force
        {
            let chord = parsed.as_ref().map(|b| b.canonical()).unwrap_or_default();
            return Err(AppError::new(
                "CONFLICT",
                format!(
                    "shortcut '{chord}' is already assigned to '{}'",
                    conflict_action.id()
                ),
                "Re-run with --swap (swap=true) to exchange bindings, or --force (force=true) to unbind the existing action.",
            ));
        }

        let mut next_overrides = settings.keybindings.clone();
        let resolution = match (conflict, req.swap, req.force) {
            (Some(conflict_action), true, _) => {
                swap_shortcut_bindings(&mut next_overrides, action, conflict_action, platform);
                Some("swapped")
            }
            (Some(conflict_action), false, true) => {
                set_shortcut_override(&mut next_overrides, conflict_action, None, platform);
                set_shortcut_override(&mut next_overrides, action, parsed.as_ref(), platform);
                Some("replaced")
            }
            _ => {
                set_shortcut_override(&mut next_overrides, action, parsed.as_ref(), platform);
                None
            }
        };

        let resolved = resolve_action_binding(&next_overrides, action, platform);
        let payload = json!({
            "dry_run": req.dry_run,
            "action": action.id(),
            "key": resolved.binding.as_ref().map(|b| b.canonical()),
            "display": resolved.binding.as_ref().map(|b| b.display_label(platform)),
            "is_custom": resolved.is_custom,
            "conflict_action": conflict.map(|c| c.id()),
            "conflict_resolution": resolution,
            "customized_count": customized_shortcut_count(&next_overrides, platform),
        });

        if req.dry_run {
            return Ok(payload);
        }

        settings.keybindings = next_overrides;
        vault.save_settings(&settings)?;
        tracing::info!(
            target: "audit",
            source = source.as_str(),
            action = "set_shortcut",
            shortcut_action = action.id(),
            key = resolved.binding.as_ref().map(|b| b.canonical()).unwrap_or_default(),
            conflict_resolution = resolution.unwrap_or("none")
        );

        Ok(payload)
    }

    pub fn reset_shortcuts(&self, req: &ResetShortcutsArgs, source: ActionSource) -> AppResult {
        let target = match non_empty(req.action.as_deref()) {
            Some(raw) => Some(ShortcutAction::from_id(raw).ok_or_else(|| {
                AppError::new(
                    "INVALID_ARGUMENT",
                    format!("unknown shortcut action: '{raw}'"),
                    "Run `terratty shortcuts list --json` (or MCP `list_shortcuts`) to inspect valid action IDs.",
                )
            })?),
            None => None,
        };

        let vault = self.open_vault()?;
        let mut settings = vault.load_settings()?;
        let platform = ShortcutPlatform::current();
        let before_count = customized_shortcut_count(&settings.keybindings, platform);

        let mut next_overrides = settings.keybindings.clone();
        match target {
            Some(action) => reset_shortcut_override(&mut next_overrides, action),
            None => reset_all_shortcut_overrides(&mut next_overrides),
        }
        let after_count = customized_shortcut_count(&next_overrides, platform);

        let payload = json!({
            "dry_run": req.dry_run,
            "scope": target.map(|a| a.id()).unwrap_or("all"),
            "previous_customized_count": before_count,
            "customized_count": after_count,
        });

        if req.dry_run {
            return Ok(payload);
        }

        settings.keybindings = next_overrides;
        vault.save_settings(&settings)?;
        tracing::info!(
            target: "audit",
            source = source.as_str(),
            action = "reset_shortcuts",
            scope = target.map(|a| a.id()).unwrap_or("all"),
            previous_customized_count = before_count,
            customized_count = after_count
        );

        Ok(payload)
    }
}

fn non_empty(val: Option<&str>) -> Option<&str> {
    val.map(str::trim).filter(|s| !s.is_empty())
}

fn host_to_safe_json(host: &HostProfile) -> Value {
    let (auth_kind, key_path) = match &host.auth {
        AuthMethod::Agent => ("agent", None),
        AuthMethod::PrivateKey { key_path, .. } => ("private_key", Some(key_path.clone())),
        AuthMethod::Password { .. } => ("password", None),
        AuthMethod::KeyboardInteractive => ("keyboard_interactive", None),
    };
    json!({
        "id": host.id,
        "name": host.name,
        "hostname": host.hostname,
        "port": host.port,
        "username": host.username,
        "group_name": host.group_name,
        "os": host.os.as_str(),
        "effective_os": host.effective_os().as_str(),
        "tag_color": host.tag_color.as_str(),
        "tags": host.tags,
        "auth_kind": auth_kind,
        "key_path": key_path,
        "proxy_jump": host.proxy_jump,
        "forward_agent": host.forward_agent,
        "keepalive_secs": host.keepalive_secs,
        "notes": host.notes,
        "updated_at": host.updated_at.to_rfc3339()
    })
}

fn find_host_opt(
    vault: &Vault,
    id_opt: Option<&str>,
    name_opt: Option<&str>,
) -> Result<Option<HostProfile>, AppError> {
    if let Some(id_raw) = id_opt {
        let id = Uuid::parse_str(id_raw).map_err(|e| {
            AppError::new(
                "INVALID_ARGUMENT",
                format!("invalid host id: {e}"),
                "Call list_hosts to find valid host UUIDs.",
            )
        })?;
        return Ok(vault.get_host(id)?);
    }
    if let Some(name) = name_opt {
        return Ok(vault
            .list_hosts()?
            .into_iter()
            .find(|h| h.name.eq_ignore_ascii_case(name)));
    }
    Ok(None)
}

fn resolve_host(vault: &Vault, selector: &str) -> Result<HostProfile, AppError> {
    if let Ok(id) = Uuid::parse_str(selector)
        && let Some(host) = vault.get_host(id)?
    {
        return Ok(host);
    }
    let hosts = vault.list_hosts()?;
    if let Some(exact) = hosts.iter().find(|h| h.name.eq_ignore_ascii_case(selector)) {
        return Ok(exact.clone());
    }
    if let Some(by_hostname) = hosts
        .iter()
        .find(|h| h.hostname.eq_ignore_ascii_case(selector))
    {
        return Ok(by_hostname.clone());
    }
    Err(AppError::new(
        "NOT_FOUND",
        format!("host not found: {selector}"),
        "Call list_hosts to inspect saved hosts or add one with upsert_host.",
    ))
}

// -----------------------------------------------------------------------------
// MCP Config Snippet & Stdio Runner
// -----------------------------------------------------------------------------

/// Generate a ready-to-paste MCP client JSON snippet pointing at this TerraTTY executable.
pub fn mcp_config_snippet(executable: &Path) -> String {
    let snippet = json!({
        "mcpServers": {
            "terratty": {
                "command": executable.to_string_lossy(),
                "args": ["mcp"]
            }
        }
    });
    serde_json::to_string_pretty(&snippet).unwrap_or_else(|_| "{}".to_string())
}

/// Run the official `rmcp` 3.x MCP server over process stdin/stdout bound to `profile_dir`.
#[cfg(feature = "mcp")]
pub fn run_mcp_stdio(profile_dir: PathBuf) -> CoreResult<()> {
    let core = std::sync::Arc::new(
        AiCore::open(profile_dir).map_err(|e| CoreError::Runtime(e.to_string()))?,
    );
    crate::runtime::SharedRuntime::global()
        .block_on(crate::mcp::serve_stdio(core))
        .map_err(|e| CoreError::Runtime(e.to_string()))
}

// -----------------------------------------------------------------------------
// Backward-Compatible Headless CLI Adapter (`terratty cli ...`)
// -----------------------------------------------------------------------------

const CLI_HELP: &str = "\
TerraTTY Headless CLI & MCP Server

USAGE:
  terratty [--profile <dir>] [--json] <doctor|status|logs|debug-bundle|mcp|host|group|script|forward|known-hosts|shortcuts> ...
  terratty mcp [--profile <dir>] [--print-config]
  terratty cli [--profile <dir>|--data-dir <dir>] [--json] <resource> <action> [options]

RESOURCES & ACTIONS:
  doctor
  status
  logs [--lines <50>]
  debug-bundle --out <zip>
  info
  mcp-config
  host list [--query <text>]
  host upsert --name <alias> --hostname <host> [--username <user>] [--port <22>]
              [--group <name>] [--os <ubuntu|debian|windows|macos|openwrt|...>]
              [--tag-color <color>] [--tags <a,b>] [--auth-kind <agent|private_key|keyboard_interactive>]
              [--key-path <path>] [--proxy-jump <a,b>] [--forward-agent] [--keepalive <secs>]
              [--notes <text>] [--dry-run]
  host delete <id-or-name> [--confirm] [--dry-run]
  group list
  group upsert --name <name> [--color <color>] [--sort-order <n>] [--dry-run]
  script list [--category <cat>] [--query <text>]
  script upsert --name <name> --body <cmd> [--category <cat>] [--auto-run] [--dry-run]
  script delete <id-or-name> [--confirm] [--dry-run]
  forward list [--host <id-or-name>]
  forward upsert --host <id-or-name> --name <name> --kind <local|remote|socks5>
                 --bind-port <port> [--bind-host <127.0.0.1>]
                 [--target-host <127.0.0.1>] [--target-port <port>]
                 [--auto-start] [--no-auto-reconnect] [--dry-run]
  forward delete <id-or-name> [--host <id-or-name>] [--confirm] [--dry-run]
  known-hosts list
";

/// Execute a legacy `terratty cli ...` invocation, returning formatted JSON or help text.
pub fn run_cli(args: &[String], default_data_dir: PathBuf) -> CoreResult<String> {
    let mut json_envelope = false;
    match run_cli_structured(args, default_data_dir, &mut json_envelope) {
        Ok(CliStructuredOutput::Text(text)) => Ok(text),
        Ok(CliStructuredOutput::Data(data)) => {
            let out = if json_envelope {
                json!({ "ok": true, "data": data })
            } else {
                data
            };
            Ok(serde_json::to_string_pretty(&out)?)
        }
        Err(err) => Err(CoreError::InvalidInput(err.to_string())),
    }
}

/// Output from [`run_cli_structured`], distinguishing raw text (`--help`, `mcp-config`)
/// from structured JSON values that may be wrapped in `{"ok":true,"data":...}`.
pub enum CliStructuredOutput {
    Text(String),
    Data(Value),
}

/// Execute a `terratty cli ...` command against [`AiCore`] with structured [`AppError`] reporting.
pub fn run_cli_structured(
    args: &[String],
    default_data_dir: PathBuf,
    json_flag_seen: &mut bool,
) -> Result<CliStructuredOutput, AppError> {
    let mut data_dir = default_data_dir;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" | "--profile" | "--audit-data-dir" => {
                let Some(val) = args.get(i + 1) else {
                    return Err(AppError::new(
                        "INVALID_ARGUMENT",
                        format!("{} requires a path argument", args[i]),
                        "Pass a directory path after --profile / --data-dir.",
                    ));
                };
                data_dir = PathBuf::from(val);
                i += 2;
            }
            "--json" => {
                *json_flag_seen = true;
                i += 1;
            }
            other => {
                if let Some(p) = other
                    .strip_prefix("--profile=")
                    .or_else(|| other.strip_prefix("--data-dir="))
                    .or_else(|| other.strip_prefix("--audit-data-dir="))
                {
                    data_dir = PathBuf::from(p);
                } else {
                    positional.push(other.to_string());
                }
                i += 1;
            }
        }
    }

    if positional.is_empty()
        || matches!(positional[0].as_str(), "help" | "--help" | "-h")
        || positional.iter().any(|a| a == "--help" || a == "-h")
    {
        return Ok(CliStructuredOutput::Text(CLI_HELP.to_string()));
    }

    if positional[0] == "mcp-config" {
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("terratty"));
        return Ok(CliStructuredOutput::Text(mcp_config_snippet(&exe)));
    }

    let core = AiCore::open(&data_dir)?;
    let payload = match positional[0].as_str() {
        "doctor" => core.doctor()?,
        "status" => core.status()?,
        "logs" => {
            let mut lines = 50usize;
            let mut j = 1;
            while j < positional.len() {
                if positional[j] == "--lines" {
                    lines = parse_usize_flag("--lines", &next_val(&positional, &mut j)?)?;
                } else {
                    return Err(AppError::new(
                        "INVALID_ARGUMENT",
                        format!("unexpected logs flag: {}", positional[j]),
                        "Use: logs [--lines <N>]",
                    ));
                }
            }
            core.tail_logs(&TailLogsArgs { lines })?
        }
        "debug-bundle" => {
            let mut out: Option<PathBuf> = None;
            let mut j = 1;
            while j < positional.len() {
                if positional[j] == "--out" {
                    out = Some(PathBuf::from(next_val(&positional, &mut j)?));
                } else {
                    return Err(AppError::new(
                        "INVALID_ARGUMENT",
                        format!("unexpected debug-bundle flag: {}", positional[j]),
                        "Use: debug-bundle --out <zip>",
                    ));
                }
            }
            let out = out.ok_or_else(|| {
                AppError::new(
                    "INVALID_ARGUMENT",
                    "debug-bundle requires --out <zip>",
                    "Pass --out /path/to/bundle.zip.",
                )
            })?;
            core.debug_bundle(&DebugBundleArgs { out }, ActionSource::Cli)?
        }
        "info" => core.vault_info()?,
        "host" | "hosts" => dispatch_legacy_host(&core, &positional[1..])?,
        "group" | "groups" => dispatch_legacy_group(&core, &positional[1..])?,
        "script" | "scripts" => dispatch_legacy_script(&core, &positional[1..])?,
        "forward" | "forwards" | "tunnel" | "tunnels" => {
            dispatch_legacy_forward(&core, &positional[1..])?
        }
        "known-hosts" | "known_hosts" => {
            if positional.get(1).is_none_or(|s| s == "list") {
                core.list_known_hosts()?
            } else {
                return Err(AppError::new(
                    "INVALID_ARGUMENT",
                    "known-hosts supports only 'list'",
                    "Run `terratty known-hosts list`.",
                ));
            }
        }
        other => {
            return Err(AppError::new(
                "INVALID_ARGUMENT",
                format!("unknown cli resource '{other}'"),
                "Run `terratty cli --help` to list supported resources.",
            ));
        }
    };

    Ok(CliStructuredOutput::Data(payload))
}

fn dispatch_legacy_host(core: &AiCore, args: &[String]) -> AppResult {
    let action = args.first().map(String::as_str).unwrap_or("list");
    match action {
        "list" => {
            let mut query = None;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--query" {
                    query = Some(next_val(args, &mut i)?);
                } else {
                    return Err(AppError::new(
                        "INVALID_ARGUMENT",
                        format!("unexpected argument: {}", args[i]),
                        "Use: host list [--query <text>]",
                    ));
                }
            }
            core.list_hosts(&ListHostsArgs { query })
        }
        "upsert" | "add" | "set" => {
            let mut id = None;
            let mut name = String::new();
            let mut hostname = String::new();
            let mut port = None;
            let mut username = None;
            let mut group_name = None;
            let mut os = None;
            let mut tag_color = None;
            let mut tags = None;
            let mut auth_kind = None;
            let mut key_path = None;
            let mut proxy_jump = None;
            let mut forward_agent = None;
            let mut keepalive_secs = None;
            let mut notes = None;
            let mut dry_run = false;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--id" => id = Some(next_val(args, &mut i)?),
                    "--name" => name = next_val(args, &mut i)?,
                    "--hostname" | "--host" => hostname = next_val(args, &mut i)?,
                    "--port" => port = Some(parse_u16_flag("--port", &next_val(args, &mut i)?)?),
                    "--username" | "--user" => username = Some(next_val(args, &mut i)?),
                    "--group" | "--group-name" => group_name = Some(next_val(args, &mut i)?),
                    "--os" => os = Some(next_val(args, &mut i)?),
                    "--tag-color" => tag_color = Some(next_val(args, &mut i)?),
                    "--tags" => {
                        tags = Some(
                            next_val(args, &mut i)?
                                .split(',')
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                                .collect(),
                        );
                    }
                    "--auth-kind" => auth_kind = Some(next_val(args, &mut i)?),
                    "--key-path" => key_path = Some(next_val(args, &mut i)?),
                    "--proxy-jump" => {
                        proxy_jump = Some(
                            next_val(args, &mut i)?
                                .split(',')
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                                .collect(),
                        );
                    }
                    "--forward-agent" => {
                        forward_agent = Some(true);
                        i += 1;
                    }
                    "--keepalive" => {
                        keepalive_secs =
                            Some(parse_u32_flag("--keepalive", &next_val(args, &mut i)?)?);
                    }
                    "--notes" => notes = Some(next_val(args, &mut i)?),
                    "--dry-run" => {
                        dry_run = true;
                        i += 1;
                    }
                    other => {
                        return Err(AppError::new(
                            "INVALID_ARGUMENT",
                            format!("unexpected host upsert flag: {other}"),
                            "Run `terratty cli --help` to see valid host upsert flags.",
                        ));
                    }
                }
            }
            core.upsert_host(
                &UpsertHostArgs {
                    id,
                    name,
                    hostname,
                    port,
                    username,
                    group_name,
                    os,
                    tag_color,
                    tags,
                    auth_kind,
                    key_path,
                    proxy_jump,
                    forward_agent,
                    keepalive_secs,
                    notes,
                    dry_run,
                },
                ActionSource::Cli,
            )
        }
        "delete" | "rm" => {
            let target = args.get(1).ok_or_else(|| {
                AppError::new(
                    "INVALID_ARGUMENT",
                    "host delete requires <id-or-name>",
                    "Use: host delete <id-or-name> --confirm",
                )
            })?;
            let mut confirm = false;
            let mut dry_run = false;
            for flag in &args[2..] {
                match flag.as_str() {
                    "--confirm" => confirm = true,
                    "--dry-run" => dry_run = true,
                    other => {
                        return Err(AppError::new(
                            "INVALID_ARGUMENT",
                            format!("unexpected host delete flag: {other}"),
                            "Use: host delete <id-or-name> [--confirm] [--dry-run]",
                        ));
                    }
                }
            }
            core.delete_host(
                &DeleteHostArgs {
                    host: target.clone(),
                    dry_run,
                    confirm,
                },
                ActionSource::Cli,
            )
        }
        other => Err(AppError::new(
            "INVALID_ARGUMENT",
            format!("unknown host action '{other}'"),
            "Expected list, upsert, or delete.",
        )),
    }
}

fn dispatch_legacy_group(core: &AiCore, args: &[String]) -> AppResult {
    let action = args.first().map(String::as_str).unwrap_or("list");
    match action {
        "list" => core.list_groups(),
        "upsert" | "add" => {
            let mut id = None;
            let mut name = String::new();
            let mut color = None;
            let mut sort_order = None;
            let mut dry_run = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--id" => id = Some(next_val(args, &mut i)?),
                    "--name" => name = next_val(args, &mut i)?,
                    "--color" => color = Some(next_val(args, &mut i)?),
                    "--sort-order" => {
                        sort_order = Some(next_val(args, &mut i)?.parse::<i32>().map_err(|e| {
                            AppError::new(
                                "INVALID_ARGUMENT",
                                format!("invalid --sort-order: {e}"),
                                "Pass a 32-bit integer for --sort-order.",
                            )
                        })?);
                    }
                    "--dry-run" => {
                        dry_run = true;
                        i += 1;
                    }
                    other => {
                        return Err(AppError::new(
                            "INVALID_ARGUMENT",
                            format!("unexpected group flag: {other}"),
                            "Use: group upsert --name <name> [--color <color>] [--sort-order <n>] [--dry-run]",
                        ));
                    }
                }
            }
            core.upsert_group(
                &UpsertGroupArgs {
                    id,
                    name,
                    color,
                    sort_order,
                    dry_run,
                },
                ActionSource::Cli,
            )
        }
        other => Err(AppError::new(
            "INVALID_ARGUMENT",
            format!("unknown group action '{other}'"),
            "Expected list or upsert.",
        )),
    }
}

fn dispatch_legacy_script(core: &AiCore, args: &[String]) -> AppResult {
    let action = args.first().map(String::as_str).unwrap_or("list");
    match action {
        "list" => {
            let mut category = None;
            let mut query = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--category" => category = Some(next_val(args, &mut i)?),
                    "--query" => query = Some(next_val(args, &mut i)?),
                    other => {
                        return Err(AppError::new(
                            "INVALID_ARGUMENT",
                            format!("unexpected script list flag: {other}"),
                            "Use: script list [--category <cat>] [--query <text>]",
                        ));
                    }
                }
            }
            core.list_scripts(&ListScriptsArgs { category, query })
        }
        "upsert" | "add" | "set" => {
            let mut id = None;
            let mut name = String::new();
            let mut category = None;
            let mut body = String::new();
            let mut auto_run = None;
            let mut dry_run = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--id" => id = Some(next_val(args, &mut i)?),
                    "--name" => name = next_val(args, &mut i)?,
                    "--category" => category = Some(next_val(args, &mut i)?),
                    "--body" | "--cmd" => body = next_val(args, &mut i)?,
                    "--auto-run" => {
                        auto_run = Some(true);
                        i += 1;
                    }
                    "--dry-run" => {
                        dry_run = true;
                        i += 1;
                    }
                    other => {
                        return Err(AppError::new(
                            "INVALID_ARGUMENT",
                            format!("unexpected script upsert flag: {other}"),
                            "Run `terratty cli --help` to see valid script upsert flags.",
                        ));
                    }
                }
            }
            core.upsert_script(
                &UpsertScriptArgs {
                    id,
                    name,
                    category,
                    body,
                    auto_run,
                    params: None,
                    dry_run,
                },
                ActionSource::Cli,
            )
        }
        "delete" | "rm" => {
            let target = args.get(1).ok_or_else(|| {
                AppError::new(
                    "INVALID_ARGUMENT",
                    "script delete requires <id-or-name>",
                    "Use: script delete <id-or-name> --confirm",
                )
            })?;
            let mut confirm = false;
            let mut dry_run = false;
            for flag in &args[2..] {
                match flag.as_str() {
                    "--confirm" => confirm = true,
                    "--dry-run" => dry_run = true,
                    other => {
                        return Err(AppError::new(
                            "INVALID_ARGUMENT",
                            format!("unexpected script delete flag: {other}"),
                            "Use: script delete <id-or-name> [--confirm] [--dry-run]",
                        ));
                    }
                }
            }
            core.delete_script(
                &DeleteScriptArgs {
                    script: target.clone(),
                    dry_run,
                    confirm,
                },
                ActionSource::Cli,
            )
        }
        other => Err(AppError::new(
            "INVALID_ARGUMENT",
            format!("unknown script action '{other}'"),
            "Expected list, upsert, or delete.",
        )),
    }
}

fn dispatch_legacy_forward(core: &AiCore, args: &[String]) -> AppResult {
    let action = args.first().map(String::as_str).unwrap_or("list");
    match action {
        "list" => {
            let mut host = None;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--host" {
                    host = Some(next_val(args, &mut i)?);
                } else {
                    return Err(AppError::new(
                        "INVALID_ARGUMENT",
                        format!("unexpected forward list flag: {}", args[i]),
                        "Use: forward list [--host <id-or-name>]",
                    ));
                }
            }
            core.list_forwards(&ListForwardsArgs { host })
        }
        "upsert" | "add" | "set" => {
            let mut id = None;
            let mut host = String::new();
            let mut name = String::new();
            let mut kind = String::new();
            let mut bind_host = None;
            let mut bind_port: Option<u16> = None;
            let mut target_host = None;
            let mut target_port = None;
            let mut auto_start = None;
            let mut auto_reconnect = None;
            let mut dry_run = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--id" => id = Some(next_val(args, &mut i)?),
                    "--host" => host = next_val(args, &mut i)?,
                    "--name" => name = next_val(args, &mut i)?,
                    "--kind" => kind = next_val(args, &mut i)?,
                    "--bind-host" => bind_host = Some(next_val(args, &mut i)?),
                    "--bind-port" => {
                        bind_port = Some(parse_u16_flag("--bind-port", &next_val(args, &mut i)?)?);
                    }
                    "--target-host" => target_host = Some(next_val(args, &mut i)?),
                    "--target-port" => {
                        target_port =
                            Some(parse_u16_flag("--target-port", &next_val(args, &mut i)?)?);
                    }
                    "--auto-start" => {
                        auto_start = Some(true);
                        i += 1;
                    }
                    "--no-auto-reconnect" => {
                        auto_reconnect = Some(false);
                        i += 1;
                    }
                    "--dry-run" => {
                        dry_run = true;
                        i += 1;
                    }
                    other => {
                        return Err(AppError::new(
                            "INVALID_ARGUMENT",
                            format!("unexpected forward upsert flag: {other}"),
                            "Run `terratty cli --help` to see valid forward upsert flags.",
                        ));
                    }
                }
            }
            let bind_port = bind_port.ok_or_else(|| {
                AppError::new(
                    "INVALID_ARGUMENT",
                    "missing required --bind-port",
                    "Pass --bind-port <1-65535>.",
                )
            })?;
            core.upsert_forward(
                &UpsertForwardArgs {
                    id,
                    host,
                    name,
                    kind,
                    bind_host,
                    bind_port,
                    target_host,
                    target_port,
                    auto_start,
                    auto_reconnect,
                    dry_run,
                },
                ActionSource::Cli,
            )
        }
        "delete" | "rm" => {
            let target = args.get(1).ok_or_else(|| {
                AppError::new(
                    "INVALID_ARGUMENT",
                    "forward delete requires <id-or-name>",
                    "Use: forward delete <id-or-name> [--host <host>] --confirm",
                )
            })?;
            let mut host = None;
            let mut confirm = false;
            let mut dry_run = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--host" => host = Some(next_val(args, &mut i)?),
                    "--confirm" => {
                        confirm = true;
                        i += 1;
                    }
                    "--dry-run" => {
                        dry_run = true;
                        i += 1;
                    }
                    other => {
                        return Err(AppError::new(
                            "INVALID_ARGUMENT",
                            format!("unexpected forward delete flag: {other}"),
                            "Use: forward delete <id-or-name> [--host <host>] [--confirm] [--dry-run]",
                        ));
                    }
                }
            }
            core.delete_forward(
                &DeleteForwardArgs {
                    forward: target.clone(),
                    host,
                    dry_run,
                    confirm,
                },
                ActionSource::Cli,
            )
        }
        other => Err(AppError::new(
            "INVALID_ARGUMENT",
            format!("unknown forward action '{other}'"),
            "Expected list, upsert, or delete.",
        )),
    }
}

fn next_val(args: &[String], idx: &mut usize) -> Result<String, AppError> {
    let flag = &args[*idx];
    let Some(val) = args.get(*idx + 1) else {
        return Err(AppError::new(
            "INVALID_ARGUMENT",
            format!("flag '{flag}' requires a value"),
            format!("Provide a value after {flag}."),
        ));
    };
    *idx += 2;
    Ok(val.clone())
}

fn parse_u16_flag(flag: &str, raw: &str) -> Result<u16, AppError> {
    let val = raw.trim().parse::<u16>().map_err(|e| {
        AppError::new(
            "INVALID_ARGUMENT",
            format!("invalid port for '{flag}': {e}"),
            format!("Pass a valid port number (1-65535) for {flag}."),
        )
    })?;
    if val == 0 {
        return Err(AppError::new(
            "INVALID_ARGUMENT",
            format!("port '{flag}' must be between 1 and 65535"),
            format!("Pass a non-zero port number for {flag}."),
        ));
    }
    Ok(val)
}

fn parse_u32_flag(flag: &str, raw: &str) -> Result<u32, AppError> {
    raw.trim().parse::<u32>().map_err(|e| {
        AppError::new(
            "INVALID_ARGUMENT",
            format!("invalid numeric value for '{flag}': {e}"),
            format!("Pass a non-negative integer for {flag}."),
        )
    })
}

fn parse_usize_flag(flag: &str, raw: &str) -> Result<usize, AppError> {
    raw.trim().parse::<usize>().map_err(|e| {
        AppError::new(
            "INVALID_ARGUMENT",
            format!("invalid numeric value for '{flag}': {e}"),
            format!("Pass a positive integer for {flag}."),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempTestDir {
        path: PathBuf,
    }

    impl TempTestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("terratty-agent-test-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn cli_manages_scripts_hosts_and_forwards_cleanly() {
        let dir = TempTestDir::new();
        let base = dir.path().to_path_buf();

        let add_host = run_cli(
            &[
                "host".into(),
                "upsert".into(),
                "--name".into(),
                "edge-box".into(),
                "--hostname".into(),
                "198.51.100.20".into(),
                "--username".into(),
                "root".into(),
                "--os".into(),
                "openwrt".into(),
            ],
            base.clone(),
        )
        .expect("cli host upsert");
        let host_json: Value = serde_json::from_str(&add_host).expect("host json");
        assert_eq!(host_json["host"]["os"], "openwrt");

        let add_script = run_cli(
            &[
                "script".into(),
                "upsert".into(),
                "--name".into(),
                "Tail Logs".into(),
                "--category".into(),
                "Logs".into(),
                "--body".into(),
                "journalctl -u {{unit}} -n 100 -f".into(),
            ],
            base.clone(),
        )
        .expect("cli script upsert");
        let script_json: Value = serde_json::from_str(&add_script).expect("script json");
        assert_eq!(script_json["script"]["params"][0]["name"], "unit");

        let add_fwd = run_cli(
            &[
                "forward".into(),
                "upsert".into(),
                "--host".into(),
                "edge-box".into(),
                "--name".into(),
                "SOCKS5 Edge".into(),
                "--kind".into(),
                "socks5".into(),
                "--bind-port".into(),
                "10808".into(),
            ],
            base.clone(),
        )
        .expect("cli forward upsert");
        let fwd_json: Value = serde_json::from_str(&add_fwd).expect("fwd json");
        assert_eq!(fwd_json["forward"]["kind"], "dynamic_socks5");
        assert_eq!(fwd_json["forward"]["bind_port"], 10808);

        let info = run_cli(&["info".into()], base.clone()).expect("cli info");
        let info_json: Value = serde_json::from_str(&info).expect("info json");
        assert_eq!(info_json["counts"]["hosts"], 1);
        assert_eq!(info_json["counts"]["scripts"], 1);
        assert_eq!(info_json["counts"]["forwards"], 1);

        let doctor = run_cli(&["--json".into(), "doctor".into()], base).expect("cli doctor");
        let doctor_json: Value = serde_json::from_str(&doctor).expect("doctor json");
        assert_eq!(doctor_json["ok"], true);
        assert_eq!(doctor_json["data"]["healthy"], true);
    }

    #[test]
    fn debug_bundle_creates_redacted_zip_with_expected_entries() {
        let dir = TempTestDir::new();
        let core = AiCore::open(dir.path()).expect("open AiCore");
        fs::create_dir_all(core.log_dir()).unwrap();
        let fake_tok = concat!("ghp_", "1234567890abcdefghij123456");
        fs::write(
            core.log_dir().join("app.jsonl.2026-12-24"),
            format!(
                "{{\"level\":\"INFO\",\"target\":\"audit\",\"fields\":{{\"token\":\"{fake_tok}\"}}}}\n"
            ),
        )
        .unwrap();

        let zip_out = dir.path().join("bundle.zip");
        let res = core
            .debug_bundle(
                &DebugBundleArgs {
                    out: zip_out.clone(),
                },
                ActionSource::Cli,
            )
            .expect("debug_bundle");
        assert!(zip_out.is_file());
        assert!(res["bytes"].as_u64().unwrap_or(0) > 0);

        let file = fs::File::open(&zip_out).unwrap();
        let mut archive = zip::ZipArchive::new(file).unwrap();
        let mut names = Vec::new();
        for i in 0..archive.len() {
            names.push(archive.by_index(i).unwrap().name().to_string());
        }
        assert!(names.contains(&"version.json".to_string()));
        assert!(names.contains(&"doctor.json".to_string()));
        assert!(names.contains(&"status.json".to_string()));
        assert!(names.contains(&"config_redacted.json".to_string()));
        assert!(names.iter().any(|n| n.starts_with("logs/app.jsonl")));

        let mut log_entry = archive.by_name("logs/app.jsonl.2026-12-24").unwrap();
        let mut log_text = String::new();
        std::io::Read::read_to_string(&mut log_entry, &mut log_text).unwrap();
        assert!(!log_text.contains(fake_tok));
        assert!(log_text.contains("[REDACTED-TOKEN]"));
    }

    #[test]
    fn mcp_config_snippet_formats_valid_json() {
        let raw = mcp_config_snippet(Path::new(
            "/Applications/TerraTTY.app/Contents/MacOS/terratty",
        ));
        let parsed: Value = serde_json::from_str(&raw).expect("valid snippet json");
        assert_eq!(
            parsed["mcpServers"]["terratty"]["command"],
            "/Applications/TerraTTY.app/Contents/MacOS/terratty"
        );
        assert_eq!(parsed["mcpServers"]["terratty"]["args"][0], "mcp");
    }
}
