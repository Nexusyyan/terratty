use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use terratty_core::{
    AppSettings, AuthMethod, AvailableUpdate, CoreResult, ForwardRule, HostGroup, HostOs,
    HostProfile, I18n, KeyringSecretStore, KnownHostEntry, Locale, MemorySecretStore,
    MemorySnapshot, QuickScript, ScriptParam, SecretStore, SecretString, SharedRuntime,
    StagedUpdate, TagColor, ThemeMode, Vault, current_memory_snapshot, default_vault_data_dir,
};
use terratty_forward::ForwardManager;
use terratty_ssh::{
    AuthCallbacks, HostKeyPromptRequest, KeyboardInteractiveChallenge, KnownHostsStore,
    SshAuthMethod, SshConnectConfig, SshSession, default_known_hosts_path,
    host_key_verifier_from_channel, parse_known_hosts_str, public_key_fingerprint_sha256,
};
use terratty_term::WarmTermPalette;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupPanel {
    Sftp,
    Forwards,
    Scripts,
    Monitor,
    KnownHosts,
    Terminal,
    TerminalScripts,
    Settings,
    SettingsTerminal,
    SettingsVault,
    SettingsAutomation,
    SettingsUpdates,
    Palette,
}

impl StartupPanel {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sftp" => Some(Self::Sftp),
            "forwards" | "forward" | "tunnels" => Some(Self::Forwards),
            "scripts" | "script" => Some(Self::Scripts),
            "monitor" => Some(Self::Monitor),
            "known-hosts" | "known_hosts" | "knownhosts" => Some(Self::KnownHosts),
            "terminal" | "shell" => Some(Self::Terminal),
            "terminal-scripts" | "term-scripts" => Some(Self::TerminalScripts),
            "settings" | "settings-appearance" => Some(Self::Settings),
            "settings-terminal" => Some(Self::SettingsTerminal),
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

/// Command-line overrides supporting reproducible audits and visual verification.
#[derive(Debug, Clone, Default)]
pub struct CliOptions {
    pub audit_data_dir: Option<PathBuf>,
    pub theme_override: Option<ThemeMode>,
    pub locale_override: Option<Locale>,
    pub demo_workspace: bool,
    pub open_panel: Option<StartupPanel>,
}

impl CliOptions {
    pub fn parse_from_env() -> Self {
        Self::parse_iter(std::env::args().skip(1))
    }

    pub fn parse_iter<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut opts = Self::default();
        let mut iter = args.into_iter().map(Into::into);
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--audit-data-dir" => {
                    if let Some(path) = iter.next() {
                        opts.audit_data_dir = Some(PathBuf::from(path));
                    }
                }
                "--theme" => {
                    if let Some(val) = iter.next() {
                        opts.theme_override = match val.trim().to_ascii_lowercase().as_str() {
                            "light" => Some(ThemeMode::Light),
                            "dark" => Some(ThemeMode::Dark),
                            "system" => Some(ThemeMode::System),
                            _ => None,
                        };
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
                        opts.open_panel = StartupPanel::parse(&val);
                    }
                }
                _ => {}
            }
        }
        opts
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
    pub rss_snapshot: Option<MemorySnapshot>,
    pub audit_mode: bool,
    pub demo_workspace: bool,
    pub startup_panel: Option<StartupPanel>,
    pub data_dir: PathBuf,
    /// Multiplexed live SSH sessions indexed by `HostProfile::id`.
    pub active_ssh_sessions: HashMap<Uuid, SshSession>,
    /// Currently focused/active SSH host for Monitor and SFTP auto-binding.
    pub active_ssh_host_id: Option<Uuid>,
    /// Shared port-forwarding supervisor (`-L`, `-R`, `-D` SOCKS5).
    pub forward_manager: Arc<ForwardManager>,
    /// Live cross-platform auto-updater state shared by top chrome and Settings modal.
    pub update_status: UpdateStatus,
    /// Last observed SQLite `PRAGMA data_version` for cross-process CLI/MCP hot-reload.
    pub last_vault_data_version: i64,
    host_key_tx: mpsc::Sender<HostKeyPromptRequest>,
    host_key_rx: Option<mpsc::Receiver<HostKeyPromptRequest>>,
    auth_prompt_tx: mpsc::Sender<SshAuthPromptRequest>,
    auth_prompt_rx: Option<mpsc::Receiver<SshAuthPromptRequest>>,
}

impl AppState {
    /// Initialize application state, opening the SQLite WAL vault under the platform
    /// app-data directory or `--audit-data-dir` sandbox when provided.
    pub fn initialize(cli: &CliOptions) -> CoreResult<Self> {
        let audit_mode = cli.audit_data_dir.is_some();
        let data_dir = cli
            .audit_data_dir
            .clone()
            .unwrap_or_else(default_app_data_dir);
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
            rss_snapshot: current_memory_snapshot(),
            audit_mode,
            demo_workspace: cli.demo_workspace,
            startup_panel: cli.open_panel,
            data_dir,
            active_ssh_sessions: HashMap::new(),
            active_ssh_host_id: None,
            forward_manager: Arc::new(ForwardManager::new()),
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

    /// Return an existing connected SSH session for `host_id` for channel multiplexing.
    pub fn get_live_ssh_session(&self, host_id: Uuid) -> Option<SshSession> {
        self.active_ssh_sessions
            .get(&host_id)
            .filter(|s| s.is_connected())
            .cloned()
    }

    /// Register or refresh a live multiplexed SSH session and mark it active.
    pub fn register_ssh_session(&mut self, host_id: Uuid, session: SshSession) {
        self.active_ssh_sessions.insert(host_id, session);
        self.active_ssh_host_id = Some(host_id);
    }

    /// Remove a disconnected SSH session from the registry.
    pub fn remove_ssh_session(&mut self, host_id: Uuid) {
        self.active_ssh_sessions.remove(&host_id);
        if self.active_ssh_host_id == Some(host_id) {
            self.active_ssh_host_id = self
                .active_ssh_sessions
                .iter()
                .find(|(_, s)| s.is_connected())
                .map(|(id, _)| *id);
        }
    }

    /// Return the currently focused connected SSH session, or any live session if present.
    pub fn active_ssh_session(&self) -> Option<(Uuid, SshSession)> {
        if let Some(id) = self.active_ssh_host_id
            && let Some(session) = self.get_live_ssh_session(id)
        {
            return Some((id, session));
        }
        self.active_ssh_sessions
            .iter()
            .find(|(_, s)| s.is_connected())
            .map(|(id, s)| (*id, s.clone()))
    }

    /// Lookup a display label for a host ID in the vault.
    pub fn host_name_for(&self, host_id: Uuid) -> Option<String> {
        self.hosts
            .iter()
            .find(|h| h.id == host_id)
            .map(|h| h.name.clone())
    }

    /// Build a complete `SshConnectConfig` with strict host-key verification,
    /// `SecretStore` lookup, interactive auth callbacks, and recursive `ProxyJump` resolution.
    pub fn build_ssh_connect_config(&self, profile: &HostProfile) -> SshConnectConfig {
        let mut visited = HashSet::new();
        visited.insert(profile.name.to_ascii_lowercase());
        visited.insert(profile.hostname.to_ascii_lowercase());
        self.build_ssh_config_recursive(profile, &mut visited)
    }

    fn build_ssh_config_recursive(
        &self,
        profile: &HostProfile,
        visited: &mut HashSet<String>,
    ) -> SshConnectConfig {
        let known_hosts = if self.audit_mode {
            KnownHostsStore::empty().with_vault(Arc::clone(&self.vault))
        } else {
            KnownHostsStore::system().with_vault(Arc::clone(&self.vault))
        };
        let verifier = host_key_verifier_from_channel(self.host_key_tx.clone());
        let auth_callbacks = self.build_auth_callbacks();

        let keepalive_secs = profile
            .keepalive_secs
            .unwrap_or(self.settings.default_keepalive_secs);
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
            if !visited.insert(norm.clone()) {
                tracing::warn!(hop = %trimmed, "skipping cyclic ProxyJump hop");
                continue;
            }

            if let Some(hop_profile) = self.hosts.iter().find(|h| {
                h.name.eq_ignore_ascii_case(trimmed) || h.hostname.eq_ignore_ascii_case(trimmed)
            }) {
                let mut hop_cfg = self.build_ssh_config_recursive(hop_profile, visited);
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

    fn build_auth_callbacks(&self) -> AuthCallbacks {
        let tx_passphrase = self.auth_prompt_tx.clone();
        let tx_password = self.auth_prompt_tx.clone();
        let tx_kbd = self.auth_prompt_tx.clone();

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

    /// Cleanly stop all active port-forwarding tunnels during application shutdown.
    pub fn stop_all_forwards_blocking(&self) {
        let manager = Arc::clone(&self.forward_manager);
        SharedRuntime::global().block_on(async move {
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
        self.reload_all().is_ok()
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
        self.vault.save_settings(&self.settings)
    }

    pub fn upsert_host(&mut self, host: HostProfile) -> CoreResult<()> {
        self.vault.upsert_host(&host)?;
        self.hosts = self.vault.list_hosts()?;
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
        self.vault.upsert_host(&host)?;
        self.hosts = self.vault.list_hosts()?;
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
        match record.source {
            KnownHostSource::Vault => self
                .vault
                .delete_known_host(&record.host_pattern, &record.key_type),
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
                Ok(removed)
            }
        }
    }

    pub fn delete_host(&mut self, id: Uuid) -> CoreResult<()> {
        if let Some(existing) = self.hosts.iter().find(|h| h.id == id) {
            let _ = self.secrets.delete_secret(&existing.password_secret_key());
            let _ = self
                .secrets
                .delete_secret(&existing.passphrase_secret_key());
        }
        self.remove_ssh_session(id);
        self.vault.delete_host(id)?;
        self.hosts = self.vault.list_hosts()?;
        self.forwards = self.vault.list_forwards()?;
        Ok(())
    }

    pub fn upsert_forward(&mut self, rule: ForwardRule) -> CoreResult<()> {
        self.vault.upsert_forward(&rule)?;
        self.forwards = self.vault.list_forwards()?;
        Ok(())
    }

    pub fn delete_forward(&mut self, id: Uuid) -> CoreResult<()> {
        let manager = Arc::clone(&self.forward_manager);
        SharedRuntime::global().spawn(async move {
            let _ = manager.remove_rule(id).await;
        });
        self.vault.delete_forward(id)?;
        self.forwards = self.vault.list_forwards()?;
        Ok(())
    }

    pub fn upsert_script(&mut self, script: QuickScript) -> CoreResult<()> {
        self.vault.upsert_script(&script)?;
        self.scripts = self.vault.list_scripts()?;
        Ok(())
    }

    pub fn delete_script(&mut self, id: Uuid) -> CoreResult<()> {
        self.vault.delete_script(id)?;
        self.scripts = self.vault.list_scripts()?;
        Ok(())
    }

    pub fn refresh_memory(&mut self) {
        self.rss_snapshot = current_memory_snapshot();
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

/// Platform-standard application data directory for storing the SQLite vault.
pub fn default_app_data_dir() -> PathBuf {
    default_vault_data_dir()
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
    fn initializes_sandboxed_demo_state_and_resolves_proxy_jump() {
        let dir = std::env::temp_dir().join(format!("terratty-app-state-{}", Uuid::new_v4()));
        let cli = CliOptions {
            audit_data_dir: Some(dir.clone()),
            theme_override: Some(ThemeMode::Light),
            locale_override: Some(Locale::En),
            demo_workspace: true,
            open_panel: Some(StartupPanel::Sftp),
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
}
