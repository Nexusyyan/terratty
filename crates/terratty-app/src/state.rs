use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use terratty_core::{
    AppSettings, AuthMethod, AvailableUpdate, CoreResult, ForwardRule, HostGroup, HostOs,
    HostProfile, I18n, KeyringSecretStore, KnownHostEntry, Locale, MemorySecretStore,
    MemorySnapshot, QuickScript, ScriptParam, SecretStore, SecretString, SharedRuntime,
    ShortcutBinding, ShortcutValidationError, StagedUpdate, TagColor, ThemeMode, Vault,
    current_memory_snapshot,
};
use terratty_forward::{
    ForwardError, ForwardHandle, ForwardManager, ForwardResult, SshSessionConnectedCallback,
    SshTransportProvider, TransportProvider,
};
use terratty_pty::{WslDistro, detect_wsl_distros};
use terratty_ssh::{
    AuthCallbacks, HostKeyPromptRequest, KeyboardInteractiveChallenge, KnownHostsStore,
    SshAuthMethod, SshConnectConfig, SshSession, default_known_hosts_path,
    host_key_verifier_from_channel, parse_known_hosts_str, public_key_fingerprint_sha256,
};
use terratty_term::WarmTermPalette;
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};
use uuid::Uuid;

use crate::ssh_progress::{SshAttemptOrigin, SshProgressStore};
use crate::theme::{WarmPalette, resolve_is_dark};

/// Source location for an entry displayed in the Known Hosts manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownHostSource {
    SystemFile,
    Vault,
}

/// Unified known-host display row merged from `~/.ssh/known_hosts` and the TerraTTY SQLite vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHostRecord {
    pub host_pattern: String,
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub source: KnownHostSource,
    pub line_number: Option<usize>,
}

/// Panel or modal that can be opened automatically on launch via `--open-panel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupPanel {
    Sftp,
    Forwards,
    Scripts,
    Monitor,
    KnownHosts,
    Terminal,
    TerminalScripts,
    TerminalSshProgress,
    SshProgress,
    Settings,
    SettingsTerminal,
    SettingsShortcuts,
    SettingsVault,
    SettingsAutomation,
    SettingsUpdates,
    Palette,
}

/// Convert a GPUI [`gpui_kit::Keystroke`] into a canonical [`ShortcutBinding`] for matching
/// or recording custom shortcuts.
pub fn keystroke_to_shortcut_binding(
    ks: &gpui_kit::Keystroke,
) -> Result<ShortcutBinding, ShortcutValidationError> {
    ShortcutBinding::from_parts(
        ks.modifiers.control,
        ks.modifiers.alt,
        ks.modifiers.shift,
        ks.modifiers.platform,
        &ks.key,
    )
}

impl StartupPanel {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sftp" => Some(Self::Sftp),
            "forwards" | "forward" | "tunnels" => Some(Self::Forwards),
            "scripts" | "script" => Some(Self::Scripts),
            "monitor" => Some(Self::Monitor),
            "known-hosts" | "known_hosts" | "knownhosts" => Some(Self::KnownHosts),
            "terminal" | "shell" | "new-terminal" | "new_terminal" | "new-tab" | "new_tab"
            | "admin-terminal" | "admin_terminal" | "admin" | "wsl" | "wsl-terminal"
            | "wsl_terminal" => Some(Self::Terminal),
            "terminal-scripts" | "term-scripts" => Some(Self::TerminalScripts),
            "terminal-ssh-progress" | "ssh-card" => Some(Self::TerminalSshProgress),
            "ssh-progress" | "ssh_progress" | "progress" => Some(Self::SshProgress),
            "settings" | "settings-appearance" => Some(Self::Settings),
            "settings-terminal" => Some(Self::SettingsTerminal),
            "settings-shortcuts" | "shortcuts" | "keybindings" => Some(Self::SettingsShortcuts),
            "settings-vault" => Some(Self::SettingsVault),
            "settings-ai" | "settings-mcp" | "settings-automation" => {
                Some(Self::SettingsAutomation)
            }
            "settings-updates" | "settings-about" => Some(Self::SettingsUpdates),
            "palette" | "command-palette" => Some(Self::Palette),
            _ => None,
        }
    }
}

/// Resolved launch action derived from CLI options and the caller's working directory.
///
/// Shared identically between cold-start initialization and warm single-instance IPC handoff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LaunchIntent {
    /// Focus the existing window (warm IPC) or restore the saved workspace surface (cold start).
    FocusOnly,
    /// Always open a brand-new local, elevated, or WSL terminal tab at `cwd` and focus it.
    OpenNewTerminal {
        cwd: Option<String>,
        #[serde(default)]
        elevated: bool,
        #[serde(default)]
        wsl: bool,
        #[serde(default)]
        wsl_distro: Option<String>,
        #[serde(default)]
        open_scripts_drawer: bool,
    },
    /// Open a specific workspace panel or modal, optionally spawning a background terminal at `cwd`.
    OpenPanel {
        panel: StartupPanel,
        cwd: Option<String>,
        #[serde(default)]
        elevated: bool,
        #[serde(default)]
        wsl: bool,
        #[serde(default)]
        wsl_distro: Option<String>,
    },
}

/// Interactive authentication prompt sent from async `terratty-ssh` handshakes to the UI layer.
#[derive(Debug)]
pub enum SshAuthPromptRequest {
    Passphrase {
        key_path: PathBuf,
        responder: oneshot::Sender<Option<SecretString>>,
    },
    Password {
        username: String,
        host: String,
        responder: oneshot::Sender<Option<SecretString>>,
    },
    KeyboardInteractive {
        challenge: KeyboardInteractiveChallenge,
        responder: oneshot::Sender<Option<Vec<SecretString>>>,
    },
}

/// Unified queue item for interactive SSH security modals (Host Key verification or Auth).
#[derive(Debug)]
pub enum SshUiPrompt {
    HostKey(HostKeyPromptRequest),
    Auth(SshAuthPromptRequest),
}

/// Live state machine for the native signed macOS/Windows auto-updater.
#[derive(Debug, Clone, Default)]
pub enum UpdateStatus {
    #[default]
    Idle,
    Checking,
    UpToDate {
        latest_version: String,
    },
    Available(AvailableUpdate),
    Downloading {
        update: AvailableUpdate,
        downloaded_bytes: u64,
        total_bytes: Option<u64>,
    },
    ReadyToInstall(StagedUpdate),
    Error(String),
}

/// Command-line overrides supporting working-directory launches, shell integration,
/// and reproducible visual verification.
#[derive(Debug, Clone, Default)]
pub struct CliOptions {
    pub audit_data_dir: Option<PathBuf>,
    pub theme_override: Option<ThemeMode>,
    pub locale_override: Option<Locale>,
    pub demo_workspace: bool,
    pub open_panel: Option<StartupPanel>,
    pub cwd: Option<PathBuf>,
    pub admin: bool,
    pub wsl: bool,
    pub wsl_distro: Option<String>,
    pub new_tab: bool,
    pub new_window: bool,
}

impl CliOptions {
    pub fn resolved_data_dir(&self) -> PathBuf {
        terratty_core::resolve_profile_dir(self.audit_data_dir.clone())
    }

    fn parse_theme(val: &str) -> Option<ThemeMode> {
        match val.trim().to_ascii_lowercase().as_str() {
            "light" => Some(ThemeMode::Light),
            "dark" => Some(ThemeMode::Dark),
            "system" => Some(ThemeMode::System),
            _ => None,
        }
    }

    fn apply_open_panel(&mut self, val: &str) {
        let lower = val.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "new-terminal" | "new_terminal" | "new-tab" | "new_tab"
        ) {
            self.new_tab = true;
        }
        if matches!(
            lower.as_str(),
            "admin-terminal" | "admin_terminal" | "admin"
        ) {
            self.admin = true;
            self.new_tab = true;
        }
        if matches!(lower.as_str(), "wsl" | "wsl-terminal" | "wsl_terminal") {
            self.wsl = true;
            self.new_tab = true;
        }
        self.open_panel = StartupPanel::parse(&lower);
    }

    pub fn parse_iter<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut opts = Self::default();
        let mut iter = args.into_iter().map(Into::into);
        while let Some(arg) = iter.next() {
            if let Some(path) = arg
                .strip_prefix("--profile=")
                .or_else(|| arg.strip_prefix("--data-dir="))
                .or_else(|| arg.strip_prefix("--audit-data-dir="))
            {
                if !path.trim().is_empty() {
                    opts.audit_data_dir = Some(PathBuf::from(path));
                }
                continue;
            }
            if let Some(val) = arg.strip_prefix("--theme=") {
                opts.theme_override = Self::parse_theme(val);
                continue;
            }
            if let Some(val) = arg.strip_prefix("--locale=") {
                if !val.trim().is_empty() {
                    opts.locale_override = Some(Locale::from_tag(val));
                }
                continue;
            }
            if let Some(val) = arg.strip_prefix("--open-panel=") {
                opts.apply_open_panel(val);
                continue;
            }
            if let Some(path) = arg
                .strip_prefix("--cwd=")
                .or_else(|| arg.strip_prefix("--working-directory="))
            {
                if !path.trim().is_empty() {
                    opts.cwd = Some(PathBuf::from(path));
                }
                continue;
            }
            if let Some(distro) = arg
                .strip_prefix("--wsl=")
                .or_else(|| arg.strip_prefix("--wsl-distro="))
            {
                opts.wsl = true;
                let trimmed = distro.trim();
                if !trimmed.is_empty() {
                    opts.wsl_distro = Some(trimmed.to_string());
                }
                continue;
            }

            match arg.as_str() {
                "--profile" | "--data-dir" | "--audit-data-dir" => {
                    if let Some(path) = iter.next() {
                        opts.audit_data_dir = Some(PathBuf::from(path));
                    }
                }
                "--theme" => {
                    if let Some(val) = iter.next() {
                        opts.theme_override = Self::parse_theme(&val);
                    }
                }
                "--locale" => {
                    if let Some(val) = iter.next() {
                        opts.locale_override = Some(Locale::from_tag(&val));
                    }
                }
                "--demo-workspace" => {
                    opts.demo_workspace = true;
                }
                "--open-panel" => {
                    if let Some(val) = iter.next() {
                        opts.apply_open_panel(&val);
                    }
                }
                "--cwd" | "--working-directory" => {
                    if let Some(path) = iter.next()
                        && !path.trim().is_empty()
                    {
                        opts.cwd = Some(PathBuf::from(path));
                    }
                }
                "--new-tab" | "--new-terminal" => {
                    opts.new_tab = true;
                }
                "--admin" | "--elevated" => {
                    opts.admin = true;
                }
                "--wsl" => {
                    opts.wsl = true;
                }
                "--wsl-distro" => {
                    opts.wsl = true;
                    if let Some(distro) = iter.next() {
                        let trimmed = distro.trim();
                        if !trimmed.is_empty() {
                            opts.wsl_distro = Some(trimmed.to_string());
                        }
                    }
                }
                "--new-window" => {
                    opts.new_window = true;
                }
                _ => {}
            }
        }
        opts
    }
}

/// Clean a raw CLI path string before filesystem lookup:
/// - strips stray quotes produced by Windows Explorer `"D:\"` drive-root escaping (`D:"` -> `D:\`)
/// - strips Windows verbatim prefixes (`\\?\C:\...` -> `C:\...`, `\\?\UNC\...` -> `\\...`)
/// - expands a leading `~` to the user home directory.
pub fn sanitize_cli_path_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut cleaned = if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        trimmed[1..trimmed.len() - 1].trim().to_string()
    } else if let Some(without_trailing_quote) = trimmed.strip_suffix('"') {
        without_trailing_quote.trim().to_string()
    } else {
        trimmed.to_string()
    };

    if cleaned.is_empty() {
        return None;
    }

    if let Some(unc_tail) = cleaned.strip_prefix(r"\\?\UNC\") {
        cleaned = format!(r"\\{unc_tail}");
    } else if let Some(verbatim_tail) = cleaned.strip_prefix(r"\\?\") {
        cleaned = verbatim_tail.to_string();
    }

    // Restore a Windows drive root when Explorer quoting (`"D:\"`) stripped the trailing `\`.
    let bytes = cleaned.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        cleaned.push('\\');
    }

    if cleaned == "~"
        && let Some(home) = user_home_dir()
    {
        return Some(home.to_string_lossy().into_owned());
    }
    if let Some(rest) = cleaned
        .strip_prefix("~/")
        .or_else(|| cleaned.strip_prefix(r"~\"))
        && let Some(home) = user_home_dir()
    {
        return Some(home.join(rest).to_string_lossy().into_owned());
    }

    Some(cleaned)
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Lexically normalize `.` and `..` components without introducing Windows `\\?\` prefixes.
fn lexical_normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    let mut has_root = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => {
                normalized.push(comp.as_os_str());
                has_root = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                let can_pop = matches!(
                    normalized.components().next_back(),
                    Some(Component::Normal(_))
                );
                if can_pop {
                    normalized.pop();
                } else if !has_root {
                    normalized.push(comp.as_os_str());
                }
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    normalized
}

/// Resolve a caller-provided working directory (or file path, taking its parent directory)
/// against `base_dir` and verify it exists on disk.
#[cfg(test)]
pub fn resolve_local_cwd_input(raw: &Path, base_dir: Option<&Path>) -> Option<String> {
    resolve_local_cwd_input_with_flags(raw, base_dir, false, false)
}

fn resolve_local_cwd_input_with_flags(
    raw: &Path,
    base_dir: Option<&Path>,
    allow_permission_denied: bool,
    allow_posix_wsl: bool,
) -> Option<String> {
    let raw_lossy = raw.to_string_lossy();
    let raw_trimmed = raw_lossy.trim();
    if allow_posix_wsl {
        let unquoted =
            if raw_trimmed.len() >= 2 && raw_trimmed.starts_with('"') && raw_trimmed.ends_with('"')
            {
                raw_trimmed[1..raw_trimmed.len() - 1].trim()
            } else {
                raw_trimmed
            };
        if unquoted == "~" || unquoted.starts_with("~/") || unquoted.starts_with('/') {
            return Some(unquoted.to_string());
        }
    }

    let cleaned = sanitize_cli_path_string(raw_trimmed)?;
    let candidate = PathBuf::from(&cleaned);
    let absolute = if candidate.is_relative() {
        match base_dir {
            Some(base) => base.join(candidate),
            None => std::env::current_dir()
                .map(|cwd| cwd.join(&candidate))
                .unwrap_or(candidate),
        }
    } else {
        candidate
    };
    let normalized = lexical_normalize_path(&absolute);

    match std::fs::metadata(&normalized) {
        Ok(meta) if meta.is_dir() => return Some(normalized.to_string_lossy().into_owned()),
        Ok(meta) if meta.is_file() => {
            if let Some(parent) = normalized.parent()
                && parent.is_dir()
            {
                return Some(parent.to_string_lossy().into_owned());
            }
        }
        Err(err)
            if allow_permission_denied && err.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            // Keep ACL-restricted paths so the elevated helper can verify and enter them.
            return Some(normalized.to_string_lossy().into_owned());
        }
        _ => {}
    }
    None
}

/// Infer the best matching embedded vector [`HostOs`] icon for a WSL distribution name.
pub fn infer_wsl_host_os(distro_name: &str) -> HostOs {
    let lower = distro_name.trim().to_ascii_lowercase();
    if lower.contains("ubuntu") {
        HostOs::Ubuntu
    } else if lower.contains("debian") || lower.contains("kali") {
        HostOs::Debian
    } else if lower.contains("alpine") {
        HostOs::Alpine
    } else if lower.contains("arch") || lower.contains("manjaro") || lower.contains("endeavour") {
        HostOs::Arch
    } else if lower.contains("fedora") {
        HostOs::Fedora
    } else if lower.contains("rhel")
        || lower.contains("rocky")
        || lower.contains("alma")
        || lower.contains("centos")
        || lower.contains("oracle")
    {
        HostOs::Rhel
    } else {
        HostOs::Linux
    }
}

/// Compute the deterministic [`LaunchIntent`] from parsed CLI flags and the caller's process CWD.
pub fn resolve_launch_intent(cli: &CliOptions, caller_cwd: Option<&Path>) -> LaunchIntent {
    let is_wsl = cli.wsl || cli.wsl_distro.is_some();
    let explicit_cwd = cli.cwd.as_deref().and_then(|raw| {
        let resolved =
            resolve_local_cwd_input_with_flags(raw, caller_cwd, cli.admin && !is_wsl, is_wsl);
        if resolved.is_none() {
            tracing::warn!(
                requested_cwd = %raw.display(),
                "ignoring non-existent --cwd path; falling back to default shell directory"
            );
        }
        resolved
    });
    let inherited_cwd = caller_cwd
        .and_then(|p| resolve_local_cwd_input_with_flags(p, None, cli.admin && !is_wsl, false));

    if cli.cwd.is_some() || cli.new_tab || cli.admin || is_wsl {
        let effective_cwd = if cli.cwd.is_some() {
            explicit_cwd
        } else {
            inherited_cwd
        };
        let elevated = cli.admin && !is_wsl;
        let wsl_distro = cli.wsl_distro.clone();
        return match cli.open_panel {
            None | Some(StartupPanel::Terminal) => LaunchIntent::OpenNewTerminal {
                cwd: effective_cwd,
                elevated,
                wsl: is_wsl,
                wsl_distro,
                open_scripts_drawer: false,
            },
            Some(StartupPanel::TerminalScripts) => LaunchIntent::OpenNewTerminal {
                cwd: effective_cwd,
                elevated,
                wsl: is_wsl,
                wsl_distro,
                open_scripts_drawer: true,
            },
            Some(other_panel) => LaunchIntent::OpenPanel {
                panel: other_panel,
                cwd: effective_cwd,
                elevated,
                wsl: is_wsl,
                wsl_distro,
            },
        };
    }

    match cli.open_panel {
        Some(StartupPanel::Terminal) => {
            if cli.demo_workspace {
                LaunchIntent::OpenPanel {
                    panel: StartupPanel::Terminal,
                    cwd: None,
                    elevated: false,
                    wsl: false,
                    wsl_distro: None,
                }
            } else {
                LaunchIntent::OpenNewTerminal {
                    cwd: inherited_cwd,
                    elevated: false,
                    wsl: false,
                    wsl_distro: None,
                    open_scripts_drawer: false,
                }
            }
        }
        Some(StartupPanel::TerminalScripts) => {
            if cli.demo_workspace {
                LaunchIntent::OpenPanel {
                    panel: StartupPanel::TerminalScripts,
                    cwd: None,
                    elevated: false,
                    wsl: false,
                    wsl_distro: None,
                }
            } else {
                LaunchIntent::OpenNewTerminal {
                    cwd: inherited_cwd,
                    elevated: false,
                    wsl: false,
                    wsl_distro: None,
                    open_scripts_drawer: true,
                }
            }
        }
        Some(panel) => LaunchIntent::OpenPanel {
            panel,
            cwd: None,
            elevated: false,
            wsl: false,
            wsl_distro: None,
        },
        None => LaunchIntent::FocusOnly,
    }
}

/// Shared application state backed by `terratty_core::Vault`, `SecretStore`, `I18n`,
/// multiplexed `terratty_ssh::SshSession` handles, and `terratty_forward::ForwardManager`.
pub struct AppState {
    pub vault: Arc<Vault>,
    pub secrets: Arc<dyn SecretStore>,
    pub settings: AppSettings,
    pub i18n: I18n,
    pub hosts: Vec<HostProfile>,
    pub groups: Vec<HostGroup>,
    pub forwards: Vec<ForwardRule>,
    pub scripts: Vec<QuickScript>,
    pub wsl_distros: Vec<WslDistro>,
    pub rss_snapshot: Option<MemorySnapshot>,
    pub audit_mode: bool,
    pub demo_workspace: bool,
    pub startup_intent: LaunchIntent,
    pub data_dir: PathBuf,
    /// Multiplexed live SSH sessions indexed by `HostProfile::id` (shared with reconnect providers).
    shared_ssh_sessions: Arc<StdRwLock<HashMap<Uuid, SshSession>>>,
    /// Per-host async connect locks preventing duplicate handshakes during simultaneous reconnects.
    ssh_connect_locks: Arc<StdMutex<HashMap<Uuid, Arc<AsyncMutex<()>>>>>,
    /// Currently focused/active SSH host for Monitor and SFTP auto-binding.
    pub active_ssh_host_id: Option<Uuid>,
    /// Shared port-forwarding supervisor (`-L`, `-R`, `-D` SOCKS5).
    pub forward_manager: Arc<ForwardManager>,
    /// Unified live SSH handshake progress registry shared across tabs and the progress window.
    pub ssh_progress: SshProgressStore,
    /// Live cross-platform auto-updater state shared by top chrome and Settings modal.
    pub update_status: UpdateStatus,
    /// Last observed SQLite `PRAGMA data_version` for cross-process CLI/MCP hot-reload.
    pub last_vault_data_version: i64,
    host_key_tx: mpsc::Sender<HostKeyPromptRequest>,
    host_key_rx: Option<mpsc::Receiver<HostKeyPromptRequest>>,
    auth_prompt_tx: mpsc::Sender<SshAuthPromptRequest>,
    auth_prompt_rx: Option<mpsc::Receiver<SshAuthPromptRequest>>,
}

/// Reusable builder capturing vault, secrets, host-key verification, and interactive auth channels
/// so both initial desktop connections and background port-forward reconnects share one code path.
#[derive(Clone)]
struct SshConfigBuilder {
    vault: Arc<Vault>,
    secrets: Arc<dyn SecretStore>,
    audit_mode: bool,
    default_keepalive_secs: u32,
    host_key_tx: mpsc::Sender<HostKeyPromptRequest>,
    auth_prompt_tx: mpsc::Sender<SshAuthPromptRequest>,
}

impl SshConfigBuilder {
    fn build_for_profile(
        &self,
        profile: &HostProfile,
        all_hosts: &[HostProfile],
    ) -> SshConnectConfig {
        let mut visited = HashSet::new();
        visited.insert(profile.name.to_ascii_lowercase());
        visited.insert(profile.hostname.to_ascii_lowercase());
        self.build_recursive(profile, all_hosts, &mut visited)
    }

    fn build_for_host_id(&self, host_id: Uuid) -> ForwardResult<(HostProfile, SshConnectConfig)> {
        let hosts = self.vault.list_hosts().map_err(|err| {
            ForwardError::Transport(format!("failed to load hosts from vault: {err}"))
        })?;
        let profile = hosts.iter().find(|h| h.id == host_id).ok_or_else(|| {
            ForwardError::Transport("target SSH host no longer exists in vault".to_string())
        })?;
        Ok((profile.clone(), self.build_for_profile(profile, &hosts)))
    }

    fn build_recursive(
        &self,
        profile: &HostProfile,
        all_hosts: &[HostProfile],
        visited: &mut HashSet<String>,
    ) -> SshConnectConfig {
        let known_hosts = if self.audit_mode {
            KnownHostsStore::empty().with_vault(Arc::clone(&self.vault))
        } else {
            KnownHostsStore::system().with_vault(Arc::clone(&self.vault))
        };
        let verifier = host_key_verifier_from_channel(self.host_key_tx.clone());
        let auth_callbacks = build_auth_callbacks_from_tx(&self.auth_prompt_tx);

        let keepalive_secs = profile
            .keepalive_secs
            .unwrap_or(self.default_keepalive_secs);
        let keepalive = if keepalive_secs == 0 {
            None
        } else {
            Some(Duration::from_secs(u64::from(keepalive_secs)))
        };

        let mut jump_chain = Vec::new();
        for hop_spec in &profile.proxy_jump {
            let trimmed = hop_spec.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = trimmed.to_ascii_lowercase();
            if !visited.insert(norm) {
                tracing::warn!(hop = %trimmed, "skipping cyclic ProxyJump hop");
                continue;
            }

            if let Some(hop_profile) = all_hosts.iter().find(|h| {
                h.name.eq_ignore_ascii_case(trimmed) || h.hostname.eq_ignore_ascii_case(trimmed)
            }) {
                let mut hop_cfg = self.build_recursive(hop_profile, all_hosts, visited);
                // Flatten nested hops outer-to-inner so SshSession traverses sequentially.
                let nested = std::mem::take(&mut hop_cfg.jump_chain);
                jump_chain.extend(nested);
                jump_chain.push(hop_cfg);
            } else {
                let (user, host, port) = parse_jump_spec(trimmed, &profile.username);
                let hop_cfg = SshConnectConfig::new(host, port, user)
                    .with_auth(vec![
                        SshAuthMethod::Agent,
                        SshAuthMethod::KeyboardInteractive,
                    ])
                    .with_known_hosts(known_hosts.clone())
                    .with_host_key_verifier(verifier.clone())
                    .with_secret_store(Arc::clone(&self.secrets))
                    .with_auth_callbacks(auth_callbacks.clone())
                    .with_keepalive(keepalive, terratty_ssh::DEFAULT_KEEPALIVE_MAX);
                jump_chain.push(hop_cfg);
            }
        }

        let mut cfg = SshConnectConfig::from_host_profile(profile)
            .with_jump_chain(jump_chain)
            .with_known_hosts(known_hosts)
            .with_host_key_verifier(verifier)
            .with_secret_store(Arc::clone(&self.secrets))
            .with_auth_callbacks(auth_callbacks)
            .with_keepalive(keepalive, terratty_ssh::DEFAULT_KEEPALIVE_MAX);

        // If configured auth is Agent or PrivateKey, keep KeyboardInteractive as fallback
        // only when explicitly configured; Password profiles already prompt via PasswordCallback.
        if cfg.auth.is_empty() {
            cfg.auth.push(SshAuthMethod::Agent);
        }
        cfg
    }
}

fn build_auth_callbacks_from_tx(
    auth_prompt_tx: &mpsc::Sender<SshAuthPromptRequest>,
) -> AuthCallbacks {
    let tx_passphrase = auth_prompt_tx.clone();
    let tx_password = auth_prompt_tx.clone();
    let tx_kbd = auth_prompt_tx.clone();

    AuthCallbacks {
        passphrase: Some(Arc::new(move |key_path: PathBuf| {
            let tx = tx_passphrase.clone();
            Box::pin(async move {
                let (resp_tx, resp_rx) = oneshot::channel();
                if tx
                    .send(SshAuthPromptRequest::Passphrase {
                        key_path,
                        responder: resp_tx,
                    })
                    .await
                    .is_err()
                {
                    return None;
                }
                resp_rx.await.ok().flatten()
            })
        })),
        password: Some(Arc::new(move |username: String, host: String| {
            let tx = tx_password.clone();
            Box::pin(async move {
                let (resp_tx, resp_rx) = oneshot::channel();
                if tx
                    .send(SshAuthPromptRequest::Password {
                        username,
                        host,
                        responder: resp_tx,
                    })
                    .await
                    .is_err()
                {
                    return None;
                }
                resp_rx.await.ok().flatten()
            })
        })),
        keyboard_interactive: Some(Arc::new(move |challenge: KeyboardInteractiveChallenge| {
            let tx = tx_kbd.clone();
            Box::pin(async move {
                let (resp_tx, resp_rx) = oneshot::channel();
                if tx
                    .send(SshAuthPromptRequest::KeyboardInteractive {
                        challenge,
                        responder: resp_tx,
                    })
                    .await
                    .is_err()
                {
                    return None;
                }
                resp_rx.await.ok().flatten()
            })
        })),
    }
}

/// Run an async task to completion on `SharedRuntime::global()` safely from either a plain thread
/// (e.g. GPUI main thread) or a thread that already has a Tokio runtime entered (e.g. `#[tokio::test]`).
fn run_on_shared_runtime_blocking<F, T>(future: F) -> T
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::spawn(move || SharedRuntime::global().block_on(future))
            .join()
            .expect("shared runtime blocking helper thread panicked")
    } else {
        SharedRuntime::global().block_on(future)
    }
}

impl AppState {
    /// Initialize application state, opening the SQLite WAL vault under the platform
    /// app-data directory or `--audit-data-dir` sandbox when provided.
    #[cfg(test)]
    pub fn initialize(cli: &CliOptions) -> CoreResult<Self> {
        let caller_cwd = std::env::current_dir().ok();
        let intent = resolve_launch_intent(cli, caller_cwd.as_deref());
        Self::initialize_with_intent(cli, intent)
    }

    /// Initialize application state using a pre-resolved [`LaunchIntent`].
    pub fn initialize_with_intent(
        cli: &CliOptions,
        startup_intent: LaunchIntent,
    ) -> CoreResult<Self> {
        let env_profile_set =
            std::env::var_os(terratty_core::PROFILE_ENV_VAR).is_some_and(|v| !v.is_empty());
        let audit_mode = cli.audit_data_dir.is_some() || env_profile_set;
        let data_dir = cli.resolved_data_dir();
        let db_path = data_dir.join("vault.db");

        let vault = Arc::new(Vault::open(&db_path)?);
        let secrets: Arc<dyn SecretStore> = if audit_mode {
            Arc::new(MemorySecretStore::new())
        } else {
            Arc::new(KeyringSecretStore::default())
        };

        let mut settings = vault.load_settings()?;
        if !audit_mode
            && vault.list_hosts()?.is_empty()
            && settings.locale == Locale::En
            && cli.locale_override.is_none()
        {
            settings.locale = I18n::detect_system_locale();
        }
        if let Some(theme) = cli.theme_override {
            settings.theme = theme;
        }
        if let Some(locale) = cli.locale_override {
            settings.locale = locale;
        }
        let i18n = I18n::new(settings.locale);

        let (host_key_tx, host_key_rx) = mpsc::channel(16);
        let (auth_prompt_tx, auth_prompt_rx) = mpsc::channel(16);

        let initial_data_version = vault.data_version().unwrap_or(0);
        let mut state = Self {
            vault,
            secrets,
            settings,
            i18n,
            hosts: Vec::new(),
            groups: Vec::new(),
            forwards: Vec::new(),
            scripts: Vec::new(),
            wsl_distros: detect_wsl_distros(),
            rss_snapshot: current_memory_snapshot(),
            audit_mode,
            demo_workspace: cli.demo_workspace,
            startup_intent,
            data_dir,
            shared_ssh_sessions: Arc::new(StdRwLock::new(HashMap::new())),
            ssh_connect_locks: Arc::new(StdMutex::new(HashMap::new())),
            active_ssh_host_id: None,
            forward_manager: Arc::new(ForwardManager::new()),
            ssh_progress: SshProgressStore::new(),
            update_status: UpdateStatus::Idle,
            last_vault_data_version: initial_data_version,
            host_key_tx,
            host_key_rx: Some(host_key_rx),
            auth_prompt_tx,
            auth_prompt_rx: Some(auth_prompt_rx),
        };

        if cli.demo_workspace {
            state.seed_demo_data_if_empty()?;
        }
        state.reload_all()?;
        if cli.demo_workspace {
            state.ssh_progress.seed_demo_attempts(&state.hosts);
        }
        tracing::info!(
            audit_mode = state.audit_mode,
            data_dir = %state.data_dir.display(),
            hosts = state.hosts.len(),
            "initialized terratty app state"
        );
        Ok(state)
    }

    /// Take the interactive SSH prompt receivers once when mounting `WorkspaceView`.
    pub fn take_prompt_receivers(
        &mut self,
    ) -> Option<(
        mpsc::Receiver<HostKeyPromptRequest>,
        mpsc::Receiver<SshAuthPromptRequest>,
    )> {
        let hk = self.host_key_rx.take()?;
        let auth = self.auth_prompt_rx.take()?;
        Some((hk, auth))
    }

    /// Return whether `host_id` currently has a connected SSH session.
    pub fn is_host_connected(&self, host_id: Uuid) -> bool {
        self.shared_ssh_sessions
            .read()
            .ok()
            .and_then(|map| map.get(&host_id).map(SshSession::is_connected))
            .unwrap_or(false)
    }

    /// Return an existing connected SSH session for `host_id` for channel multiplexing.
    pub fn get_live_ssh_session(&self, host_id: Uuid) -> Option<SshSession> {
        self.shared_ssh_sessions
            .read()
            .ok()
            .and_then(|map| map.get(&host_id).filter(|s| s.is_connected()).cloned())
    }

    /// Register or refresh a live multiplexed SSH session and mark it active.
    pub fn register_ssh_session(&mut self, host_id: Uuid, session: SshSession) {
        if let Ok(mut map) = self.shared_ssh_sessions.write() {
            map.insert(host_id, session);
        }
        self.active_ssh_host_id = Some(host_id);
    }

    /// Remove an SSH session from the registry.
    pub fn remove_ssh_session(&mut self, host_id: Uuid) {
        if let Ok(mut map) = self.shared_ssh_sessions.write() {
            map.remove(&host_id);
            if self.active_ssh_host_id == Some(host_id) {
                self.active_ssh_host_id = map
                    .iter()
                    .find(|(_, s)| s.is_connected())
                    .map(|(id, _)| *id);
            }
        } else if self.active_ssh_host_id == Some(host_id) {
            self.active_ssh_host_id = None;
        }
    }

    /// Remove the registry entry for `host_id` only if its stored session is no longer connected.
    pub fn remove_ssh_session_if_disconnected(&mut self, host_id: Uuid) {
        let should_remove = self
            .shared_ssh_sessions
            .read()
            .ok()
            .and_then(|map| map.get(&host_id).map(|s| !s.is_connected()))
            .unwrap_or(false);
        if should_remove {
            self.remove_ssh_session(host_id);
        }
    }

    /// Return the currently focused connected SSH session, or any live session if present.
    pub fn active_ssh_session(&self) -> Option<(Uuid, SshSession)> {
        if let Some(id) = self.active_ssh_host_id
            && let Some(session) = self.get_live_ssh_session(id)
        {
            return Some((id, session));
        }
        self.shared_ssh_sessions.read().ok().and_then(|map| {
            map.iter()
                .find(|(_, s)| s.is_connected())
                .map(|(id, s)| (*id, s.clone()))
        })
    }

    /// Lookup a display label for a host ID in the vault.
    pub fn host_name_for(&self, host_id: Uuid) -> Option<String> {
        self.hosts
            .iter()
            .find(|h| h.id == host_id)
            .map(|h| h.name.clone())
    }

    fn ssh_config_builder(&self) -> SshConfigBuilder {
        SshConfigBuilder {
            vault: Arc::clone(&self.vault),
            secrets: Arc::clone(&self.secrets),
            audit_mode: self.audit_mode,
            default_keepalive_secs: self.settings.default_keepalive_secs,
            host_key_tx: self.host_key_tx.clone(),
            auth_prompt_tx: self.auth_prompt_tx.clone(),
        }
    }

    fn connect_lock_for(&self, host_id: Uuid) -> Arc<AsyncMutex<()>> {
        let mut locks = self
            .ssh_connect_locks
            .lock()
            .expect("ssh connect locks poisoned");
        Arc::clone(
            locks
                .entry(host_id)
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }

    /// Build a complete `SshConnectConfig` with strict host-key verification,
    /// `SecretStore` lookup, interactive auth callbacks, and recursive `ProxyJump` resolution.
    pub fn build_ssh_connect_config(&self, profile: &HostProfile) -> SshConnectConfig {
        self.ssh_config_builder()
            .build_for_profile(profile, &self.hosts)
    }

    /// Build a complete `SshConnectConfig` wired to emit live handshake progress into `attempt_id`.
    pub fn build_ssh_connect_config_with_progress(
        &self,
        profile: &HostProfile,
        attempt_id: Uuid,
    ) -> SshConnectConfig {
        self.build_ssh_connect_config(profile)
            .with_progress_sink(self.ssh_progress.sink_for(attempt_id))
    }

    /// Build a reconnecting [`TransportProvider`] for desktop-initiated port forwards.
    ///
    /// Reuses an existing healthy SSH session when present, and dials a fresh session through
    /// the standard host-key verification, `SecretStore`, interactive auth, and `ProxyJump`
    /// pipeline whenever the prior SSH session drops.
    pub fn build_forward_transport_provider(
        &self,
        host_id: Uuid,
        on_connected: Option<SshSessionConnectedCallback>,
    ) -> Option<Arc<dyn TransportProvider>> {
        let host_exists = self.hosts.iter().any(|h| h.id == host_id)
            || self.vault.get_host(host_id).ok().flatten().is_some();
        if !host_exists {
            return None;
        }

        let builder = self.ssh_config_builder();
        let sessions_for_lookup = Arc::clone(&self.shared_ssh_sessions);
        let sessions_for_store = Arc::clone(&self.shared_ssh_sessions);
        let connect_lock = self.connect_lock_for(host_id);
        let progress_for_cfg = self.ssh_progress.clone();
        let progress_for_ok = self.ssh_progress.clone();
        let progress_for_err = self.ssh_progress.clone();
        let active_attempt: Arc<StdMutex<Option<Uuid>>> = Arc::new(StdMutex::new(None));
        let attempt_for_cfg = Arc::clone(&active_attempt);
        let attempt_for_ok = Arc::clone(&active_attempt);
        let attempt_for_err = Arc::clone(&active_attempt);

        let provider = SshTransportProvider::new(Arc::new(move || {
            let (profile, cfg) = builder.build_for_host_id(host_id)?;
            let timeout_secs = cfg.connect_timeout.as_secs().max(1);
            let attempt_id = progress_for_cfg.begin_attempt(
                &profile,
                SshAttemptOrigin::Forward,
                timeout_secs,
                false,
            );
            if let Ok(mut slot) = attempt_for_cfg.lock() {
                *slot = Some(attempt_id);
            }
            Ok(cfg.with_progress_sink(progress_for_cfg.sink_for(attempt_id)))
        }))
        .with_live_session_lookup(Arc::new(move || {
            sessions_for_lookup
                .read()
                .ok()
                .and_then(|map| map.get(&host_id).filter(|s| s.is_connected()).cloned())
        }))
        .with_on_connected(Arc::new(move |session| {
            if let Ok(mut map) = sessions_for_store.write() {
                map.insert(host_id, session.clone());
            }
            if let Ok(mut slot) = attempt_for_ok.lock()
                && let Some(attempt_id) = slot.take()
            {
                progress_for_ok.mark_connected(
                    attempt_id,
                    Some(session.auth_method()),
                    "SSH transport ready for port forwarding",
                );
            }
            if let Some(ref cb) = on_connected {
                cb(session);
            }
        }))
        .with_on_failed(Arc::new(move |err_msg| {
            if let Ok(mut slot) = attempt_for_err.lock()
                && let Some(attempt_id) = slot.take()
            {
                progress_for_err
                    .mark_failed(attempt_id, format!("SSH tunnel connect failed: {err_msg}"));
            }
        }))
        .with_connect_lock(connect_lock);

        Some(Arc::new(provider))
    }

    /// Start a desktop port-forwarding rule backed by a reconnecting SSH session provider.
    pub fn start_forward_rule(
        &self,
        rule: ForwardRule,
        on_connected: Option<SshSessionConnectedCallback>,
    ) -> Result<ForwardHandle, String> {
        let provider = self
            .build_forward_transport_provider(rule.host_id, on_connected)
            .ok_or_else(|| "Target SSH host no longer exists in vault".to_string())?;
        let _guard = SharedRuntime::global().handle().enter();
        self.forward_manager
            .start_rule_with_provider(rule, provider)
            .map_err(|err| format!("Failed to start tunnel: {err}"))
    }

    /// Cleanly stop all active port-forwarding tunnels during application shutdown.
    pub fn stop_all_forwards_blocking(&self) {
        let manager = Arc::clone(&self.forward_manager);
        run_on_shared_runtime_blocking(async move {
            let _ = tokio::time::timeout(Duration::from_secs(2), manager.stop_all()).await;
        });
    }

    pub fn reload_all(&mut self) -> CoreResult<()> {
        self.groups = self.vault.list_groups()?;
        self.hosts = self.vault.list_hosts()?;
        self.forwards = self.vault.list_forwards()?;
        self.scripts = self.vault.list_scripts()?;
        if let Ok(ver) = self.vault.data_version() {
            self.last_vault_data_version = ver;
        }
        Ok(())
    }

    /// Reload persisted settings and locale from SQLite (used for external CLI/MCP hot-reload
    /// and encrypted vault imports without clobbering startup CLI overrides).
    pub fn reload_settings_from_vault(&mut self) -> CoreResult<()> {
        self.settings = self.vault.load_settings()?;
        self.i18n = I18n::new(self.settings.locale);
        Ok(())
    }

    /// Detect commits written by external `terratty cli` / `terratty mcp` processes
    /// via SQLite `PRAGMA data_version` and hot-reload vault collections into memory.
    pub fn sync_external_vault_changes(&mut self) -> bool {
        let Ok(current) = self.vault.data_version() else {
            return false;
        };
        if current == self.last_vault_data_version {
            return false;
        }
        self.last_vault_data_version = current;
        if self.reload_all().is_err() {
            return false;
        }
        let _ = self.reload_settings_from_vault();
        // Stop any running forwards whose host or rule was deleted externally via CLI/MCP.
        let live_host_ids: HashSet<Uuid> = self.hosts.iter().map(|h| h.id).collect();
        let live_rule_ids: HashSet<Uuid> = self.forwards.iter().map(|f| f.id).collect();
        let orphan_rules: Vec<Uuid> = self
            .forward_manager
            .list_statuses()
            .into_iter()
            .filter(|st| {
                !live_host_ids.contains(&st.rule.host_id) || !live_rule_ids.contains(&st.rule.id)
            })
            .map(|st| st.rule.id)
            .collect();
        if !orphan_rules.is_empty() {
            let manager = Arc::clone(&self.forward_manager);
            run_on_shared_runtime_blocking(async move {
                for rule_id in orphan_rules {
                    let _ = manager.remove_rule(rule_id).await;
                }
            });
        }
        true
    }

    /// Persist a detected remote OS for a host whose OS is still `HostOs::Auto`.
    pub fn set_host_os_if_auto(&mut self, host_id: Uuid, detected: HostOs) -> bool {
        if detected == HostOs::Auto {
            return false;
        }
        let Some(host) = self.hosts.iter_mut().find(|h| h.id == host_id) else {
            return false;
        };
        if host.os != HostOs::Auto {
            return false;
        }
        if self
            .vault
            .update_host_os(host_id, detected)
            .unwrap_or(false)
        {
            host.os = detected;
            true
        } else {
            false
        }
    }

    pub fn save_settings(&mut self) -> CoreResult<()> {
        self.i18n.set_locale(self.settings.locale);
        self.vault.save_settings(&self.settings)?;
        tracing::info!(
            target: "audit",
            source = "gui",
            action = "save_settings",
            object_id = "app_settings"
        );
        Ok(())
    }

    pub fn upsert_host(&mut self, host: HostProfile) -> CoreResult<()> {
        let host_id = host.id;
        let host_name = host.name.clone();
        self.vault.upsert_host(&host)?;
        self.hosts = self.vault.list_hosts()?;
        tracing::info!(
            target: "audit",
            source = "gui",
            action = "upsert_host",
            object_id = %host_id,
            name = %host_name
        );
        Ok(())
    }

    /// Upsert an imported `~/.ssh/config` host, reusing the existing profile ID if an alias
    /// with the same name already exists so re-imports update stale endpoints without duplicates.
    pub fn upsert_imported_host(&mut self, mut host: HostProfile) -> CoreResult<Uuid> {
        if let Some(existing) = self
            .hosts
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(&host.name))
        {
            host.id = existing.id;
            host.created_at = existing.created_at;
            if host.os == HostOs::Auto {
                host.os = existing.os;
            }
        }
        let id = host.id;
        let host_name = host.name.clone();
        self.vault.upsert_host(&host)?;
        self.hosts = self.vault.list_hosts()?;
        tracing::info!(
            target: "audit",
            source = "gui",
            action = "upsert_imported_host",
            object_id = %id,
            name = %host_name
        );
        Ok(id)
    }

    /// List all trusted SSH host keys from the TerraTTY vault and `~/.ssh/known_hosts`
    /// (system file skipped when running in sandboxed `--audit-data-dir` mode).
    pub fn list_all_known_hosts(&self) -> Vec<KnownHostRecord> {
        let mut records = Vec::new();
        if let Ok(vault_entries) = self.vault.list_known_hosts() {
            for entry in vault_entries {
                records.push(KnownHostRecord {
                    host_pattern: entry.host_pattern,
                    key_type: entry.key_type,
                    fingerprint_sha256: entry.fingerprint_sha256,
                    source: KnownHostSource::Vault,
                    line_number: None,
                });
            }
        }
        if !self.audit_mode
            && let Some(path) = default_known_hosts_path()
            && let Ok(content) = std::fs::read_to_string(path)
        {
            for parsed in parse_known_hosts_str(&content) {
                let fp = public_key_fingerprint_sha256(&parsed.public_key);
                let host_pattern = parsed.patterns.join(",");
                records.push(KnownHostRecord {
                    host_pattern,
                    key_type: parsed.key_type,
                    fingerprint_sha256: fp,
                    source: KnownHostSource::SystemFile,
                    line_number: Some(parsed.line_number),
                });
            }
        }
        records
    }

    /// Remove a trusted host key record from either the TerraTTY vault or `~/.ssh/known_hosts`.
    pub fn delete_known_host_record(&mut self, record: &KnownHostRecord) -> CoreResult<bool> {
        let removed = match record.source {
            KnownHostSource::Vault => self
                .vault
                .delete_known_host(&record.host_pattern, &record.key_type)?,
            KnownHostSource::SystemFile => {
                let Some(line_no) = record.line_number else {
                    return Ok(false);
                };
                if self.audit_mode {
                    return Ok(false);
                }
                let Some(path) = default_known_hosts_path() else {
                    return Ok(false);
                };
                let content = std::fs::read_to_string(&path)?;
                let mut kept = Vec::new();
                let mut removed = false;
                for (idx, line) in content.lines().enumerate() {
                    if idx + 1 == line_no {
                        removed = true;
                        continue;
                    }
                    kept.push(line);
                }
                if removed {
                    let mut out = kept.join("\n");
                    if !out.is_empty() {
                        out.push('\n');
                    }
                    std::fs::write(&path, out)?;
                }
                removed
            }
        };
        if removed {
            tracing::info!(
                target: "audit",
                source = "gui",
                action = "delete_known_host",
                object_id = %record.host_pattern,
                key_type = %record.key_type
            );
        }
        Ok(removed)
    }

    pub fn delete_host(&mut self, id: Uuid) -> CoreResult<()> {
        // 1. Find and stop every active forward belonging to this host, waiting until all
        //    local/remote listeners have shut down and released their ports before deletion.
        let mut rule_ids: Vec<Uuid> = self
            .vault
            .list_forwards_for_host(id)
            .unwrap_or_default()
            .into_iter()
            .map(|r| r.id)
            .collect();
        for rule in &self.forwards {
            if rule.host_id == id && !rule_ids.contains(&rule.id) {
                rule_ids.push(rule.id);
            }
        }

        let manager = Arc::clone(&self.forward_manager);
        run_on_shared_runtime_blocking(async move {
            manager.remove_rules_for_host(id).await;
            for rule_id in rule_ids {
                let _ = manager.remove_rule(rule_id).await;
            }
        });

        // 2. Clean up secrets, live SSH registry entry, connect lock, and cascade-delete in vault.
        if let Some(existing) = self.hosts.iter().find(|h| h.id == id) {
            let _ = self.secrets.delete_secret(&existing.password_secret_key());
            let _ = self
                .secrets
                .delete_secret(&existing.passphrase_secret_key());
        }
        self.remove_ssh_session(id);
        if let Ok(mut locks) = self.ssh_connect_locks.lock() {
            locks.remove(&id);
        }
        self.vault.delete_host(id)?;
        self.hosts = self.vault.list_hosts()?;
        self.forwards = self.vault.list_forwards()?;
        tracing::info!(
            target: "audit",
            source = "gui",
            action = "delete_host",
            object_id = %id
        );
        Ok(())
    }

    pub fn upsert_forward(&mut self, rule: ForwardRule) -> CoreResult<()> {
        let rule_id = rule.id;
        let rule_name = rule.name.clone();
        self.vault.upsert_forward(&rule)?;
        self.forwards = self.vault.list_forwards()?;
        tracing::info!(
            target: "audit",
            source = "gui",
            action = "upsert_forward",
            object_id = %rule_id,
            name = %rule_name
        );
        Ok(())
    }

    pub fn delete_forward(&mut self, id: Uuid) -> CoreResult<()> {
        let manager = Arc::clone(&self.forward_manager);
        run_on_shared_runtime_blocking(async move {
            let _ = manager.remove_rule(id).await;
        });
        self.vault.delete_forward(id)?;
        self.forwards = self.vault.list_forwards()?;
        tracing::info!(
            target: "audit",
            source = "gui",
            action = "delete_forward",
            object_id = %id
        );
        Ok(())
    }

    pub fn upsert_script(&mut self, script: QuickScript) -> CoreResult<()> {
        let script_id = script.id;
        let script_name = script.name.clone();
        self.vault.upsert_script(&script)?;
        self.scripts = self.vault.list_scripts()?;
        tracing::info!(
            target: "audit",
            source = "gui",
            action = "upsert_script",
            object_id = %script_id,
            name = %script_name
        );
        Ok(())
    }

    pub fn delete_script(&mut self, id: Uuid) -> CoreResult<()> {
        self.vault.delete_script(id)?;
        self.scripts = self.vault.list_scripts()?;
        tracing::info!(
            target: "audit",
            source = "gui",
            action = "delete_script",
            object_id = %id
        );
        Ok(())
    }

    /// Refresh the process private memory snapshot; returns `true` only when the
    /// formatted badge readout actually changes so idle timers avoid redundant repaints.
    pub fn refresh_memory(&mut self) -> bool {
        let prev = self.rss_compact();
        self.rss_snapshot = current_memory_snapshot();
        self.rss_compact() != prev
    }

    /// Re-scan installed WSL distributions from the Windows Registry (<1 ms, zero subprocesses).
    pub fn refresh_wsl_distros(&mut self) {
        self.wsl_distros = detect_wsl_distros();
    }

    /// Default installed WSL distribution name (if WSL is available on this machine).
    pub fn default_wsl_distro_name(&self) -> Option<String> {
        self.wsl_distros
            .iter()
            .find(|d| d.is_default)
            .or_else(|| self.wsl_distros.first())
            .map(|d| d.name.clone())
    }

    pub fn rss_compact(&self) -> String {
        self.rss_snapshot
            .map(|snap| snap.format_compact())
            .unwrap_or_else(|| "-- MB".to_string())
    }

    pub fn effective_dark(&self, system_is_dark: bool) -> bool {
        resolve_is_dark(self.settings.theme, system_is_dark)
    }

    pub fn palette(&self, system_is_dark: bool) -> WarmPalette {
        WarmPalette::for_dark(self.effective_dark(system_is_dark))
    }

    pub fn term_palette(&self, system_is_dark: bool) -> WarmTermPalette {
        WarmTermPalette::for_theme(
            self.settings.theme,
            system_is_dark,
            self.settings.always_dark_terminal,
        )
    }

    /// Seed non-sensitive realistic demo entries when `--demo-workspace` is requested
    /// on an empty vault (useful for isolated visual inspection & QA).
    fn seed_demo_data_if_empty(&mut self) -> CoreResult<()> {
        if !self.vault.list_hosts()?.is_empty() {
            return Ok(());
        }

        let g_prod = HostGroup::new("Production", TagColor::Rose);
        let g_lab = HostGroup::new("Homelab", TagColor::Sage);
        let g_edge = HostGroup::new("Edge & Bastion", TagColor::Sky);
        self.vault.upsert_group(&g_prod)?;
        self.vault.upsert_group(&g_lab)?;
        self.vault.upsert_group(&g_edge)?;

        let mut h_prod = HostProfile::new("prod-api-01", "10.24.0.11", "deploy");
        h_prod.group_id = Some(g_prod.id);
        h_prod.group_name = Some("Production".to_string());
        h_prod.tag_color = TagColor::Rose;
        h_prod.os = HostOs::Ubuntu;
        h_prod.tags = vec!["prod".to_string(), "api".to_string()];
        h_prod.proxy_jump = vec!["bastion-edge".to_string()];
        h_prod.auth = AuthMethod::PrivateKey {
            key_path: "~/.ssh/id_ed25519".to_string(),
            passphrase_secret_key: None,
        };
        h_prod.keepalive_secs = Some(30);

        let mut h_db = HostProfile::new("prod-pg-primary", "10.24.2.50", "postgres");
        h_db.group_id = Some(g_prod.id);
        h_db.group_name = Some("Production".to_string());
        h_db.tag_color = TagColor::Teal;
        h_db.os = HostOs::Debian;
        h_db.tags = vec!["db".to_string(), "prod".to_string()];
        h_db.proxy_jump = vec!["bastion-edge".to_string()];

        let mut h_bastion = HostProfile::new("bastion-edge", "203.0.113.10", "ops");
        h_bastion.port = 2222;
        h_bastion.group_id = Some(g_edge.id);
        h_bastion.group_name = Some("Edge & Bastion".to_string());
        h_bastion.tag_color = TagColor::Lilac;
        h_bastion.os = HostOs::Alpine;
        h_bastion.tags = vec!["bastion".to_string()];
        h_bastion.forward_agent = true;

        let mut h_lab = HostProfile::new("homelab-pve", "192.168.10.5", "root");
        h_lab.group_id = Some(g_lab.id);
        h_lab.group_name = Some("Homelab".to_string());
        h_lab.tag_color = TagColor::Sage;
        h_lab.os = HostOs::OpenWrt;
        h_lab.tags = vec!["homelab".to_string()];

        let mut h_stage = HostProfile::new("staging-worker", "10.24.8.21", "deploy");
        h_stage.group_id = Some(g_prod.id);
        h_stage.group_name = Some("Production".to_string());
        h_stage.tag_color = TagColor::Butter;
        h_stage.os = HostOs::Rhel;
        h_stage.tags = vec!["staging".to_string()];

        let mut h_edge = HostProfile::new("edge-cdn-hk", "198.51.100.24", "ubuntu");
        h_edge.group_id = Some(g_edge.id);
        h_edge.group_name = Some("Edge & Bastion".to_string());
        h_edge.tag_color = TagColor::Sky;
        h_edge.os = HostOs::Windows;
        h_edge.tags = vec!["edge".to_string()];

        let mut h_work = HostProfile::new("dev-workstation", "192.168.10.42", "dev");
        h_work.group_id = Some(g_lab.id);
        h_work.group_name = Some("Homelab".to_string());
        h_work.tag_color = TagColor::Sand;
        h_work.os = HostOs::MacOs;
        h_work.tags = vec!["local".to_string()];

        let mut h_relay = HostProfile::new("relay-tunnel-01", "203.0.113.45", "ubuntu");
        h_relay.group_id = Some(g_edge.id);
        h_relay.group_name = Some("Edge & Bastion".to_string());
        h_relay.tag_color = TagColor::Peach;
        h_relay.os = HostOs::Linux;
        h_relay.tags = vec!["tunnel".to_string()];

        for host in [
            &h_prod, &h_db, &h_bastion, &h_lab, &h_stage, &h_edge, &h_work, &h_relay,
        ] {
            self.vault.upsert_host(host)?;
        }

        let now = chrono::Utc::now();
        let _ = self.vault.upsert_known_host(&KnownHostEntry {
            host_pattern: "[203.0.113.10]:2222".to_string(),
            key_type: "ssh-ed25519".to_string(),
            fingerprint_sha256: "SHA256:4kP9nM2xQ7vL8rT1wY6zB3cF5hJ0dK9eN2sU7aW4gP8".to_string(),
            public_key_base64: "AAAAC3NzaC1lZDI1NTE5AAAAIDemoBastionKeyForAuditOnly000001"
                .to_string(),
            trusted_at: now,
        });
        let _ = self.vault.upsert_known_host(&KnownHostEntry {
            host_pattern: "10.24.0.11".to_string(),
            key_type: "ssh-ed25519".to_string(),
            fingerprint_sha256: "SHA256:9mR2tV5yB8nC1xZ4pL7qW0fH3jK6dS9eA2uG5iO8cX1".to_string(),
            public_key_base64: "AAAAC3NzaC1lZDI1NTE5AAAAIDemoProdApiKeyForAuditOnly000002"
                .to_string(),
            trusted_at: now,
        });

        let fwd_pg = ForwardRule::new_local(
            h_db.id,
            "Postgres Local Tunnel",
            "127.0.0.1",
            15432,
            "127.0.0.1",
            5432,
        );
        let fwd_socks = ForwardRule::new_socks5(h_bastion.id, "Edge SOCKS5", "127.0.0.1", 1080);
        let fwd_webhook = ForwardRule::new_remote(
            h_stage.id,
            "Dev Webhook Reverse",
            "127.0.0.1",
            9000,
            "127.0.0.1",
            3000,
        );
        self.vault.upsert_forward(&fwd_pg)?;
        self.vault.upsert_forward(&fwd_socks)?;
        self.vault.upsert_forward(&fwd_webhook)?;

        let mut s_logs = QuickScript::new(
            "Tail Service Logs",
            "systemd",
            "journalctl -u {{service}} -n {{lines}} -f",
        );
        s_logs.params = vec![
            ScriptParam {
                name: "service".to_string(),
                label: "Service".to_string(),
                default_value: Some("nginx".to_string()),
                required: true,
            },
            ScriptParam {
                name: "lines".to_string(),
                label: "Lines".to_string(),
                default_value: Some("100".to_string()),
                required: false,
            },
        ];

        let s_disk = QuickScript::new("Disk & Inodes", "ops", "df -hT && df -i");
        let s_ports = QuickScript::new("Listening Sockets", "network", "ss -tulnp | head -n 40");

        self.vault.upsert_script(&s_logs)?;
        self.vault.upsert_script(&s_disk)?;
        self.vault.upsert_script(&s_ports)?;
        Ok(())
    }
}

/// Parse an OpenSSH quick-connect string such as `ssh -p 2222 user@host`,
/// `ssh user@host`, or `user@host[:port]` into a transient `HostProfile`.
pub fn parse_quick_connect_ssh(raw: &str) -> Option<HostProfile> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let has_ssh_prefix = tokens
        .first()
        .is_some_and(|first| first.eq_ignore_ascii_case("ssh"));

    let mut port_override: Option<u16> = None;
    let mut target: Option<&str> = None;
    let mut idx = if has_ssh_prefix { 1 } else { 0 };
    while idx < tokens.len() {
        let tok = tokens[idx];
        if tok == "-p" {
            if let Some(port_tok) = tokens.get(idx + 1)
                && let Ok(p) = port_tok.parse::<u16>()
            {
                port_override = Some(p);
                idx += 2;
                continue;
            }
            return None;
        } else if let Some(rest) = tok.strip_prefix("-p")
            && !rest.is_empty()
            && let Ok(p) = rest.parse::<u16>()
        {
            port_override = Some(p);
            idx += 1;
            continue;
        } else if tok.starts_with('-') {
            idx += 1;
            continue;
        } else {
            target = Some(tok);
            idx += 1;
        }
    }

    let target = target?;
    if !has_ssh_prefix && !target.contains('@') {
        return None;
    }

    let default_user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "root".to_string());
    let (user, host, parsed_port) = parse_jump_spec(target, &default_user);
    if host.is_empty() {
        return None;
    }
    let mut profile = HostProfile::new(host.clone(), host, user);
    profile.port = port_override.unwrap_or(parsed_port);
    profile.tag_color = TagColor::Peach;
    Some(profile)
}

/// Parse an OpenSSH `ProxyJump` hop spec (`[user@]host[:port]` or `[user@][ipv6]:port`).
pub fn parse_jump_spec(spec: &str, default_user: &str) -> (String, String, u16) {
    let trimmed = spec.trim();
    let (user, rest) = match trimmed.split_once('@') {
        Some((u, r)) if !u.is_empty() => (u.to_string(), r),
        _ => (default_user.to_string(), trimmed),
    };

    if let Some(bracketed) = rest.strip_prefix('[')
        && let Some((ipv6, tail)) = bracketed.split_once(']')
    {
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(22);
        return (user, ipv6.to_string(), port);
    }

    if let Some((h, p)) = rest.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (user, h.to_string(), port);
    }

    (user, rest.to_string(), 22)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_options_parses_audit_and_open_panel_flags() {
        let cli = CliOptions::parse_iter([
            "--audit-data-dir",
            "/tmp/terratty-audit",
            "--theme",
            "dark",
            "--locale",
            "zh-CN",
            "--demo-workspace",
            "--open-panel",
            "monitor",
        ]);
        assert_eq!(
            cli.audit_data_dir,
            Some(PathBuf::from("/tmp/terratty-audit"))
        );
        assert_eq!(cli.theme_override, Some(ThemeMode::Dark));
        assert_eq!(cli.locale_override, Some(Locale::ZhCn));
        assert!(cli.demo_workspace);
        assert_eq!(cli.open_panel, Some(StartupPanel::Monitor));

        assert_eq!(StartupPanel::parse("sftp"), Some(StartupPanel::Sftp));
        assert_eq!(
            StartupPanel::parse("forwards"),
            Some(StartupPanel::Forwards)
        );
        assert_eq!(StartupPanel::parse("scripts"), Some(StartupPanel::Scripts));
        assert_eq!(
            StartupPanel::parse("settings"),
            Some(StartupPanel::Settings)
        );
        assert_eq!(StartupPanel::parse("palette"), Some(StartupPanel::Palette));
    }

    #[test]
    fn cli_options_parses_cwd_working_directory_and_window_flags() {
        let cli = CliOptions::parse_iter([
            "--cwd",
            r"D:\Projects\terratty",
            "--admin",
            "--new-tab",
            "--new-window",
            "--open-panel=terminal-scripts",
        ]);
        assert_eq!(cli.cwd, Some(PathBuf::from(r"D:\Projects\terratty")));
        assert!(cli.admin);
        assert!(cli.new_tab);
        assert!(cli.new_window);
        assert_eq!(cli.open_panel, Some(StartupPanel::TerminalScripts));

        let cli_eq = CliOptions::parse_iter([
            "--working-directory=/var/log",
            "--open-panel",
            "new-terminal",
        ]);
        assert_eq!(cli_eq.cwd, Some(PathBuf::from("/var/log")));
        assert!(!cli_eq.admin);
        assert!(cli_eq.new_tab);
        assert_eq!(cli_eq.open_panel, Some(StartupPanel::Terminal));

        let cli_admin_panel = CliOptions::parse_iter(["--open-panel", "admin-terminal"]);
        assert!(cli_admin_panel.admin);
        assert!(cli_admin_panel.new_tab);
        assert_eq!(cli_admin_panel.open_panel, Some(StartupPanel::Terminal));

        let cli_elevated = CliOptions::parse_iter(["--elevated", "--cwd=C:\\Users\\demo"]);
        assert!(cli_elevated.admin);
        assert_eq!(cli_elevated.cwd, Some(PathBuf::from(r"C:\Users\demo")));

        let cli_wsl = CliOptions::parse_iter(["--wsl", "--cwd", r"D:\Projects\app"]);
        assert!(cli_wsl.wsl);
        assert_eq!(cli_wsl.wsl_distro, None);
        assert_eq!(cli_wsl.cwd, Some(PathBuf::from(r"D:\Projects\app")));

        let cli_wsl_eq = CliOptions::parse_iter(["--wsl=Ubuntu-24.04"]);
        assert!(cli_wsl_eq.wsl);
        assert_eq!(cli_wsl_eq.wsl_distro.as_deref(), Some("Ubuntu-24.04"));

        let cli_wsl_distro =
            CliOptions::parse_iter(["--wsl-distro", "Debian", "--open-panel", "wsl"]);
        assert!(cli_wsl_distro.wsl);
        assert!(cli_wsl_distro.new_tab);
        assert_eq!(cli_wsl_distro.wsl_distro.as_deref(), Some("Debian"));

        assert_eq!(infer_wsl_host_os("Ubuntu-24.04"), HostOs::Ubuntu);
        assert_eq!(infer_wsl_host_os("Debian"), HostOs::Debian);
        assert_eq!(infer_wsl_host_os("Arch"), HostOs::Arch);
        assert_eq!(infer_wsl_host_os("FedoraLinux-42"), HostOs::Fedora);
        assert_eq!(infer_wsl_host_os("Alpine"), HostOs::Alpine);
        assert_eq!(infer_wsl_host_os("custom-distro"), HostOs::Linux);
    }

    #[test]
    fn sanitize_cli_path_handles_windows_quotes_drive_roots_and_verbatim_prefixes() {
        assert_eq!(sanitize_cli_path_string(r#"D:""#), Some(r"D:\".to_string()));
        assert_eq!(
            sanitize_cli_path_string(r#""D:\Projects\app""#),
            Some(r"D:\Projects\app".to_string())
        );
        assert_eq!(
            sanitize_cli_path_string(r#"\\?\C:\Users\dev"#),
            Some(r"C:\Users\dev".to_string())
        );
        assert_eq!(
            sanitize_cli_path_string(r#"\\?\UNC\fileserver\share\dir"#),
            Some(r"\\fileserver\share\dir".to_string())
        );
        assert_eq!(sanitize_cli_path_string("   "), None);
    }

    #[test]
    fn resolve_local_cwd_resolves_dirs_relative_paths_and_files() {
        let base = std::env::temp_dir().join(format!("terratty-cwd-test-{}", Uuid::new_v4()));
        let sub = base.join("nested").join("workspace");
        std::fs::create_dir_all(&sub).expect("create test dirs");
        let file = sub.join("note.txt");
        std::fs::write(&file, b"hello").expect("write test file");

        let direct = resolve_local_cwd_input(&sub, None).expect("resolve direct dir");
        assert_eq!(PathBuf::from(&direct), lexical_normalize_path(&sub));

        let relative = resolve_local_cwd_input(Path::new("nested/./workspace"), Some(&base))
            .expect("resolve relative dir");
        assert_eq!(PathBuf::from(&relative), lexical_normalize_path(&sub));

        let from_file = resolve_local_cwd_input(&file, None).expect("resolve file to parent dir");
        assert_eq!(PathBuf::from(&from_file), lexical_normalize_path(&sub));

        let missing = resolve_local_cwd_input(&base.join("does-not-exist"), None);
        assert_eq!(missing, None);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_launch_intent_covers_cwd_open_panel_demo_and_focus_modes() {
        let root = std::env::temp_dir().join(format!("terratty-intent-{}", Uuid::new_v4()));
        let target = root.join("project-a");
        let caller = root.join("caller-dir");
        std::fs::create_dir_all(&target).expect("create target dir");
        std::fs::create_dir_all(&caller).expect("create caller dir");
        let target_norm = lexical_normalize_path(&target)
            .to_string_lossy()
            .into_owned();
        let caller_norm = lexical_normalize_path(&caller)
            .to_string_lossy()
            .into_owned();

        // Bare launch -> FocusOnly (restores saved workspace on cold start).
        let bare = CliOptions::default();
        assert_eq!(
            resolve_launch_intent(&bare, Some(&caller)),
            LaunchIntent::FocusOnly
        );

        // `--cwd <dir>` alone always opens a brand-new terminal tab at <dir>.
        let cwd_only = CliOptions::parse_iter(["--cwd", &target_norm]);
        assert_eq!(
            resolve_launch_intent(&cwd_only, Some(&caller)),
            LaunchIntent::OpenNewTerminal {
                cwd: Some(target_norm.clone()),
                elevated: false,
                wsl: false,
                wsl_distro: None,
                open_scripts_drawer: false,
            }
        );

        // `--admin --cwd <dir>` opens a brand-new elevated Admin terminal tab at <dir>.
        let admin_cwd = CliOptions::parse_iter(["--admin", "--cwd", &target_norm]);
        assert_eq!(
            resolve_launch_intent(&admin_cwd, Some(&caller)),
            LaunchIntent::OpenNewTerminal {
                cwd: Some(target_norm.clone()),
                elevated: true,
                wsl: false,
                wsl_distro: None,
                open_scripts_drawer: false,
            }
        );

        // `--admin` alone inherits caller's CWD into an elevated Admin terminal tab.
        let admin_only = CliOptions::parse_iter(["--admin"]);
        assert_eq!(
            resolve_launch_intent(&admin_only, Some(&caller)),
            LaunchIntent::OpenNewTerminal {
                cwd: Some(caller_norm.clone()),
                elevated: true,
                wsl: false,
                wsl_distro: None,
                open_scripts_drawer: false,
            }
        );

        // `--wsl --cwd <dir>` opens a new WSL terminal tab in <dir>.
        let wsl_cwd = CliOptions::parse_iter(["--wsl", "--cwd", &target_norm]);
        assert_eq!(
            resolve_launch_intent(&wsl_cwd, Some(&caller)),
            LaunchIntent::OpenNewTerminal {
                cwd: Some(target_norm.clone()),
                elevated: false,
                wsl: true,
                wsl_distro: None,
                open_scripts_drawer: false,
            }
        );

        // `--wsl=Ubuntu --cwd ~/projects` preserves Linux POSIX `~` paths verbatim.
        let wsl_posix = CliOptions::parse_iter(["--wsl=Ubuntu", "--cwd", "~/projects"]);
        assert_eq!(
            resolve_launch_intent(&wsl_posix, Some(&caller)),
            LaunchIntent::OpenNewTerminal {
                cwd: Some("~/projects".to_string()),
                elevated: false,
                wsl: true,
                wsl_distro: Some("Ubuntu".to_string()),
                open_scripts_drawer: false,
            }
        );

        // `--cwd <dir> --open-panel terminal` opens a brand-new terminal tab at <dir>.
        let cwd_and_panel =
            CliOptions::parse_iter(["--cwd", &target_norm, "--open-panel", "terminal"]);
        assert_eq!(
            resolve_launch_intent(&cwd_and_panel, Some(&caller)),
            LaunchIntent::OpenNewTerminal {
                cwd: Some(target_norm.clone()),
                elevated: false,
                wsl: false,
                wsl_distro: None,
                open_scripts_drawer: false,
            }
        );

        // `--cwd <dir> --open-panel terminal-scripts` opens a new tab at <dir> with scripts drawer.
        let cwd_scripts =
            CliOptions::parse_iter(["--cwd", &target_norm, "--open-panel", "terminal-scripts"]);
        assert_eq!(
            resolve_launch_intent(&cwd_scripts, Some(&caller)),
            LaunchIntent::OpenNewTerminal {
                cwd: Some(target_norm.clone()),
                elevated: false,
                wsl: false,
                wsl_distro: None,
                open_scripts_drawer: true,
            }
        );

        // `--open-panel terminal` without `--demo-workspace` opens a new tab in caller's CWD.
        let panel_terminal = CliOptions::parse_iter(["--open-panel", "terminal"]);
        assert_eq!(
            resolve_launch_intent(&panel_terminal, Some(&caller)),
            LaunchIntent::OpenNewTerminal {
                cwd: Some(caller_norm.clone()),
                elevated: false,
                wsl: false,
                wsl_distro: None,
                open_scripts_drawer: false,
            }
        );

        // `--demo-workspace --open-panel terminal` keeps audit behavior (switches to demo tab).
        let demo_terminal =
            CliOptions::parse_iter(["--demo-workspace", "--open-panel", "terminal"]);
        assert_eq!(
            resolve_launch_intent(&demo_terminal, Some(&caller)),
            LaunchIntent::OpenPanel {
                panel: StartupPanel::Terminal,
                cwd: None,
                elevated: false,
                wsl: false,
                wsl_distro: None,
            }
        );

        // `--new-tab` inherits caller's CWD.
        let new_tab = CliOptions::parse_iter(["--new-tab"]);
        assert_eq!(
            resolve_launch_intent(&new_tab, Some(&caller)),
            LaunchIntent::OpenNewTerminal {
                cwd: Some(caller_norm.clone()),
                elevated: false,
                wsl: false,
                wsl_distro: None,
                open_scripts_drawer: false,
            }
        );

        // `--cwd <dir> --open-panel sftp` preserves both flags.
        let cwd_sftp = CliOptions::parse_iter(["--cwd", &target_norm, "--open-panel", "sftp"]);
        assert_eq!(
            resolve_launch_intent(&cwd_sftp, Some(&caller)),
            LaunchIntent::OpenPanel {
                panel: StartupPanel::Sftp,
                cwd: Some(target_norm),
                elevated: false,
                wsl: false,
                wsl_distro: None,
            }
        );

        // Non-existent `--cwd` still opens a new terminal tab gracefully (default CWD fallback).
        let bad_cwd = CliOptions::parse_iter(["--cwd", &root.join("missing").to_string_lossy()]);
        assert_eq!(
            resolve_launch_intent(&bad_cwd, Some(&caller)),
            LaunchIntent::OpenNewTerminal {
                cwd: None,
                elevated: false,
                wsl: false,
                wsl_distro: None,
                open_scripts_drawer: false,
            }
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn initializes_sandboxed_demo_state_and_resolves_proxy_jump() {
        let dir = std::env::temp_dir().join(format!("terratty-app-state-{}", Uuid::new_v4()));
        let cli = CliOptions {
            audit_data_dir: Some(dir.clone()),
            theme_override: Some(ThemeMode::Light),
            locale_override: Some(Locale::En),
            demo_workspace: true,
            open_panel: Some(StartupPanel::Sftp),
            ..CliOptions::default()
        };
        let state = AppState::initialize(&cli).expect("init sandboxed app state");
        assert!(state.audit_mode);
        assert_eq!(state.hosts.len(), 8);
        assert_eq!(state.forwards.len(), 3);
        assert_eq!(state.scripts.len(), 3);
        assert_eq!(state.list_all_known_hosts().len(), 2);

        let prod = state
            .hosts
            .iter()
            .find(|h| h.name == "prod-api-01")
            .expect("prod-api-01 present");
        let cfg = state.build_ssh_connect_config(prod);
        assert_eq!(cfg.host, "10.24.0.11");
        assert_eq!(cfg.jump_chain.len(), 1);
        assert_eq!(cfg.jump_chain[0].host, "203.0.113.10");
        assert_eq!(cfg.jump_chain[0].port, 2222);
        assert_eq!(cfg.jump_chain[0].username, "ops");
        assert!(cfg.host_key_verifier.is_some());
        assert!(cfg.secret_store.is_some());

        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_jump_spec_handles_user_port_and_ipv6() {
        assert_eq!(
            parse_jump_spec("ops@bastion.internal:2222", "deploy"),
            ("ops".to_string(), "bastion.internal".to_string(), 2222)
        );
        assert_eq!(
            parse_jump_spec("jump.local", "deploy"),
            ("deploy".to_string(), "jump.local".to_string(), 22)
        );
        assert_eq!(
            parse_jump_spec("admin@[2001:db8::1]:2200", "deploy"),
            ("admin".to_string(), "2001:db8::1".to_string(), 2200)
        );
    }

    #[test]
    fn parse_quick_connect_ssh_handles_cli_and_user_host() {
        let p1 = parse_quick_connect_ssh("ssh -p 2222 ops@203.0.113.10").unwrap();
        assert_eq!(p1.username, "ops");
        assert_eq!(p1.hostname, "203.0.113.10");
        assert_eq!(p1.port, 2222);

        let p2 = parse_quick_connect_ssh("ubuntu@198.51.100.7:2200").unwrap();
        assert_eq!(p2.username, "ubuntu");
        assert_eq!(p2.hostname, "198.51.100.7");
        assert_eq!(p2.port, 2200);

        let p3 = parse_quick_connect_ssh("ssh 198.51.100.8").unwrap();
        assert_eq!(p3.hostname, "198.51.100.8");
        assert_eq!(p3.port, 22);

        assert!(parse_quick_connect_ssh("cloud-node-01").is_none());
    }

    async fn spawn_loopback_echo_server()
    -> (std::net::SocketAddr, terratty_forward::CancellationToken) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = terratty_forward::CancellationToken::new();
        let loop_cancel = cancel.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = loop_cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((mut stream, _)) = res else { break };
                        tokio::spawn(async move {
                            let mut buf = [0u8; 4096];
                            loop {
                                match stream.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if stream.write_all(&buf[..n]).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });
        (addr, cancel)
    }

    async fn reserve_free_loopback_port() -> u16 {
        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        probe.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn delete_host_stops_active_port_forwards_and_releases_loopback_port() {
        use terratty_ssh::HostKeyDecision;
        use terratty_ssh::test_harness::{TestServerConfig, TestSshServer};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let server = TestSshServer::start(TestServerConfig::new().with_password("ops", "secret"))
            .await
            .expect("start loopback ssh server");
        let (echo_addr, echo_stop) = spawn_loopback_echo_server().await;

        let dir = std::env::temp_dir().join(format!("terratty-del-host-{}", Uuid::new_v4()));
        let cli = CliOptions {
            audit_data_dir: Some(dir.clone()),
            theme_override: Some(ThemeMode::Light),
            locale_override: Some(Locale::En),
            demo_workspace: false,
            open_panel: None,
            ..CliOptions::default()
        };
        let mut state = AppState::initialize(&cli).expect("init app state");

        let (mut hk_rx, _auth_rx) = state
            .take_prompt_receivers()
            .expect("take ssh prompt receivers");
        let hk_task = tokio::spawn(async move {
            while let Some(req) = hk_rx.recv().await {
                let _ = req.responder.send(HostKeyDecision::TrustAndSave);
            }
        });

        let mut host = HostProfile::new("delete-target", server.host(), "ops");
        host.port = server.port();
        let secret_key = host.password_secret_key();
        host.auth = AuthMethod::Password {
            secret_key: secret_key.clone(),
        };
        state
            .secrets
            .set_secret(&secret_key, &SecretString::new("secret"))
            .unwrap();
        state.upsert_host(host.clone()).unwrap();

        let fixed_port = reserve_free_loopback_port().await;
        let rule = ForwardRule::new_local(
            host.id,
            "Delete Host Tunnel",
            "127.0.0.1",
            fixed_port,
            "127.0.0.1",
            echo_addr.port(),
        );
        let rule_id = rule.id;
        state.upsert_forward(rule.clone()).unwrap();

        let handle = state
            .start_forward_rule(rule, None)
            .expect("start forward via desktop entry point");
        let bound_port = handle.wait_active(Duration::from_secs(5)).await.unwrap();
        assert_eq!(bound_port, fixed_port);

        // Port must be bound and forwarding traffic before host deletion.
        assert!(
            TcpListener::bind(("127.0.0.1", fixed_port)).await.is_err(),
            "expected loopback port {fixed_port} to be occupied before delete_host"
        );
        {
            let mut client = TcpStream::connect(("127.0.0.1", fixed_port)).await.unwrap();
            let msg = b"before-host-delete";
            client.write_all(msg).await.unwrap();
            let mut buf = vec![0u8; msg.len()];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, msg);
        }

        // Delete the host and verify listener is stopped and port is immediately available.
        state.delete_host(host.id).expect("delete host");
        assert!(state.hosts.is_empty());
        assert!(state.forwards.is_empty());
        assert!(state.vault.list_forwards().unwrap().is_empty());
        assert!(state.forward_manager.status(rule_id).is_none());

        let rebind = TcpListener::bind(("127.0.0.1", fixed_port)).await;
        assert!(
            rebind.is_ok(),
            "loopback port {fixed_port} must be released after delete_host"
        );
        drop(rebind);

        hk_task.abort();
        echo_stop.cancel();
        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn desktop_forward_reconnects_after_ssh_session_dies_and_completes_transfer() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use terratty_forward::BackoffPolicy;
        use terratty_ssh::HostKeyDecision;
        use terratty_ssh::test_harness::{TestServerConfig, TestSshServer};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let server = TestSshServer::start(TestServerConfig::new().with_password("ops", "secret"))
            .await
            .expect("start loopback ssh server");
        let (echo_addr, echo_stop) = spawn_loopback_echo_server().await;

        let dir = std::env::temp_dir().join(format!("terratty-fwd-reconn-{}", Uuid::new_v4()));
        let cli = CliOptions {
            audit_data_dir: Some(dir.clone()),
            theme_override: Some(ThemeMode::Light),
            locale_override: Some(Locale::En),
            demo_workspace: false,
            open_panel: None,
            ..CliOptions::default()
        };
        let mut state = AppState::initialize(&cli).expect("init app state");
        state.forward_manager = Arc::new(ForwardManager::with_backoff(BackoffPolicy::new(
            Duration::from_millis(25),
            Duration::from_millis(100),
        )));

        let prompt_count = Arc::new(AtomicUsize::new(0));
        let prompt_counter = Arc::clone(&prompt_count);
        let (mut hk_rx, _auth_rx) = state
            .take_prompt_receivers()
            .expect("take ssh prompt receivers");
        let hk_task = tokio::spawn(async move {
            while let Some(req) = hk_rx.recv().await {
                prompt_counter.fetch_add(1, Ordering::SeqCst);
                let _ = req.responder.send(HostKeyDecision::TrustAndSave);
            }
        });

        let mut host = HostProfile::new("reconnect-host", server.host(), "ops");
        host.port = server.port();
        let secret_key = host.password_secret_key();
        host.auth = AuthMethod::Password {
            secret_key: secret_key.clone(),
        };
        state
            .secrets
            .set_secret(&secret_key, &SecretString::new("secret"))
            .unwrap();
        state.upsert_host(host.clone()).unwrap();

        // Pre-connect and register an initial live SSH session to test the existing-session entry path too.
        let initial_cfg = state.build_ssh_connect_config(&host);
        let initial_session = SharedRuntime::global()
            .spawn(async move { SshSession::connect(initial_cfg).await })
            .await
            .unwrap()
            .expect("initial desktop ssh connect");
        assert_eq!(prompt_count.load(Ordering::SeqCst), 1);
        state.register_ssh_session(host.id, initial_session.clone());

        let fixed_port = reserve_free_loopback_port().await;
        let mut rule = ForwardRule::new_local(
            host.id,
            "Desktop Reconnect Tunnel",
            "127.0.0.1",
            fixed_port,
            "127.0.0.1",
            echo_addr.port(),
        );
        rule.auto_reconnect = true;
        state.upsert_forward(rule.clone()).unwrap();

        let reconnected_count = Arc::new(AtomicUsize::new(0));
        let reconnected_counter = Arc::clone(&reconnected_count);
        let handle = state
            .start_forward_rule(
                rule,
                Some(Arc::new(move |_session| {
                    reconnected_counter.fetch_add(1, Ordering::SeqCst);
                })),
            )
            .expect("start desktop forward rule");
        let bound_port = handle.wait_active(Duration::from_secs(5)).await.unwrap();
        assert_eq!(bound_port, fixed_port);
        assert_eq!(reconnected_count.load(Ordering::SeqCst), 0);

        // 1. Transfer over the original SSH session succeeds.
        {
            let mut client = TcpStream::connect(("127.0.0.1", fixed_port)).await.unwrap();
            let msg = b"desktop-before-ssh-drop";
            client.write_all(msg).await.unwrap();
            let mut buf = vec![0u8; msg.len()];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, msg);
        }

        // 2. Kill the original SSH session.
        initial_session.disconnect().await.unwrap();
        assert!(!initial_session.is_connected());

        // 3. Wait for desktop transport provider to establish a fresh session via vault verification + secret auth.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while reconnected_count.load(Ordering::SeqCst) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for desktop forward provider to reconnect SSH session"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let recovered_port = handle.wait_active(Duration::from_secs(5)).await.unwrap();
        assert_eq!(recovered_port, fixed_port);

        // A live replacement session is registered in AppState and vault known_hosts avoided a second prompt.
        let new_session = state
            .get_live_ssh_session(host.id)
            .expect("fresh live SSH session should be registered after reconnect");
        assert!(new_session.is_connected());
        assert_eq!(
            prompt_count.load(Ordering::SeqCst),
            1,
            "reconnect should reuse saved vault known_hosts verification"
        );

        // 4. Subsequent transfer through the original rule succeeds over the re-established SSH session.
        {
            let mut client = TcpStream::connect(("127.0.0.1", fixed_port)).await.unwrap();
            let msg = b"desktop-after-ssh-reconnect-ok";
            client.write_all(msg).await.unwrap();
            let mut buf = vec![0u8; msg.len()];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, msg);
        }

        state.stop_all_forwards_blocking();
        let _ = new_session.disconnect().await;
        hk_task.abort();
        echo_stop.cancel();
        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
