use std::collections::{BTreeMap, HashMap};
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Nine calibrated pastel server tag keys from the locked `04-notion-arc-warm` palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TagColor {
    Sand,
    Sage,
    Sky,
    Lilac,
    Butter,
    Rose,
    Teal,
    Peach,
    #[default]
    Gray,
}

impl TagColor {
    /// All nine supported tag colors in canonical preset order.
    pub const ALL: [TagColor; 9] = [
        TagColor::Sand,
        TagColor::Sage,
        TagColor::Sky,
        TagColor::Lilac,
        TagColor::Butter,
        TagColor::Rose,
        TagColor::Teal,
        TagColor::Peach,
        TagColor::Gray,
    ];

    /// Stable snake_case database and JSON identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            TagColor::Sand => "sand",
            TagColor::Sage => "sage",
            TagColor::Sky => "sky",
            TagColor::Lilac => "lilac",
            TagColor::Butter => "butter",
            TagColor::Rose => "rose",
            TagColor::Teal => "teal",
            TagColor::Peach => "peach",
            TagColor::Gray => "gray",
        }
    }

    /// Parse a tag color identifier, defaulting to `TagColor::Gray` for unknown values.
    pub fn from_str_lossy(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "sand" => TagColor::Sand,
            "sage" => TagColor::Sage,
            "sky" => TagColor::Sky,
            "lilac" => TagColor::Lilac,
            "butter" => TagColor::Butter,
            "rose" => TagColor::Rose,
            "teal" => TagColor::Teal,
            "peach" => TagColor::Peach,
            _ => TagColor::Gray,
        }
    }

    /// Default server category associated with this color in `DESIGN.md`.
    pub const fn default_category(self) -> &'static str {
        match self {
            TagColor::Rose => "prod",
            TagColor::Butter => "staging",
            TagColor::Sage => "homelab",
            TagColor::Sky => "edge",
            TagColor::Lilac => "bastion",
            TagColor::Teal => "db",
            TagColor::Sand => "local",
            TagColor::Peach => "tunnel",
            TagColor::Gray => "other",
        }
    }

    /// Map a common server environment/category name to its canonical pastel color.
    pub fn for_category(category: &str) -> Self {
        match category.trim().to_ascii_lowercase().as_str() {
            "prod" | "production" => TagColor::Rose,
            "staging" | "stage" | "qa" => TagColor::Butter,
            "homelab" | "home" | "lab" => TagColor::Sage,
            "edge" | "cdn" | "proxy" => TagColor::Sky,
            "bastion" | "jump" | "jumpbox" => TagColor::Lilac,
            "db" | "database" | "storage" => TagColor::Teal,
            "local" | "dev" | "workstation" => TagColor::Sand,
            "tunnel" | "vpn" | "relay" => TagColor::Peach,
            _ => TagColor::Gray,
        }
    }
}

impl fmt::Display for TagColor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Operating system identity for host icon rendering and display badges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostOs {
    #[default]
    Auto,
    Ubuntu,
    Debian,
    Windows,
    MacOs,
    OpenWrt,
    Alpine,
    Arch,
    Fedora,
    Rhel,
    FreeBsd,
    Linux,
}

impl HostOs {
    /// All selectable OS options in canonical display order.
    pub const ALL: [HostOs; 12] = [
        HostOs::Auto,
        HostOs::Ubuntu,
        HostOs::Debian,
        HostOs::Windows,
        HostOs::MacOs,
        HostOs::OpenWrt,
        HostOs::Linux,
        HostOs::Alpine,
        HostOs::Arch,
        HostOs::Fedora,
        HostOs::Rhel,
        HostOs::FreeBsd,
    ];

    /// Stable snake_case identifier persisted in SQLite and JSON.
    pub const fn as_str(self) -> &'static str {
        match self {
            HostOs::Auto => "auto",
            HostOs::Ubuntu => "ubuntu",
            HostOs::Debian => "debian",
            HostOs::Windows => "windows",
            HostOs::MacOs => "macos",
            HostOs::OpenWrt => "openwrt",
            HostOs::Alpine => "alpine",
            HostOs::Arch => "arch",
            HostOs::Fedora => "fedora",
            HostOs::Rhel => "rhel",
            HostOs::FreeBsd => "freebsd",
            HostOs::Linux => "linux",
        }
    }

    /// Human-readable OS label used in pills and pickers.
    pub const fn display_name(self) -> &'static str {
        match self {
            HostOs::Auto => "Auto",
            HostOs::Ubuntu => "Ubuntu",
            HostOs::Debian => "Debian",
            HostOs::Windows => "Windows",
            HostOs::MacOs => "macOS",
            HostOs::OpenWrt => "OpenWrt",
            HostOs::Alpine => "Alpine",
            HostOs::Arch => "Arch",
            HostOs::Fedora => "Fedora",
            HostOs::Rhel => "RHEL",
            HostOs::FreeBsd => "FreeBSD",
            HostOs::Linux => "Linux",
        }
    }

    /// Parse an OS identifier lossily, falling back to `HostOs::Auto`.
    pub fn from_str_lossy(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "ubuntu" => HostOs::Ubuntu,
            "debian" | "raspbian" | "kali" | "proxmox" | "pve" => HostOs::Debian,
            "windows" | "win" | "win32" | "win64" => HostOs::Windows,
            "macos" | "darwin" | "osx" | "mac" => HostOs::MacOs,
            "openwrt" | "lede" | "immortalwrt" | "router" => HostOs::OpenWrt,
            "alpine" => HostOs::Alpine,
            "arch" | "archlinux" | "manjaro" | "endeavouros" => HostOs::Arch,
            "fedora" => HostOs::Fedora,
            "rhel" | "centos" | "rocky" | "almalinux" | "alma" | "ol" | "oraclelinux" => {
                HostOs::Rhel
            }
            "freebsd" | "openbsd" | "netbsd" | "bsd" => HostOs::FreeBsd,
            "linux" | "nixos" | "opensuse" | "sles" | "gentoo" => HostOs::Linux,
            _ => HostOs::Auto,
        }
    }

    /// Harmonized warm pastel tile color used when a host has no explicit tag color.
    pub const fn accent_tag_color(self) -> TagColor {
        match self {
            HostOs::Ubuntu => TagColor::Peach,
            HostOs::Debian | HostOs::Rhel | HostOs::FreeBsd => TagColor::Rose,
            HostOs::Windows | HostOs::Alpine | HostOs::Arch => TagColor::Sky,
            HostOs::MacOs => TagColor::Sand,
            HostOs::OpenWrt => TagColor::Teal,
            HostOs::Fedora => TagColor::Lilac,
            HostOs::Linux => TagColor::Butter,
            HostOs::Auto => TagColor::Gray,
        }
    }

    /// Non-destructive best-effort OS inference from SSH alias, username, and hostname
    /// used before a live SSH OS probe has run.
    pub fn infer_from_profile(name: &str, username: &str, hostname: &str) -> Self {
        let n = name.trim().to_ascii_lowercase();
        let u = username.trim().to_ascii_lowercase();
        let h = hostname.trim().to_ascii_lowercase();

        if u == "ubuntu" || n.contains("ubuntu") {
            return HostOs::Ubuntu;
        }
        if u == "debian" || n.contains("debian") || n.contains("pve") || n.contains("proxmox") {
            return HostOs::Debian;
        }
        if u == "administrator"
            || n.contains("win")
            || n.ends_with("-pc")
            || n.contains("-pc-")
            || n.contains("laptop")
            || n.contains("desktop")
            || n.contains("surface")
        {
            return HostOs::Windows;
        }
        if n.contains("macbook")
            || n.contains("macos")
            || n.contains("imac")
            || n.contains("darwin")
            || n.ends_with("-mac")
        {
            return HostOs::MacOs;
        }
        if n.contains("openwrt")
            || n.contains("router")
            || n.contains("lede")
            || matches!(n.as_str(), "r2s" | "r3s" | "r4s" | "r5s" | "r6s")
            || n.starts_with("r2s-")
            || n.starts_with("r3s-")
            || n.starts_with("r4s-")
            || n.starts_with("r5s-")
        {
            return HostOs::OpenWrt;
        }
        if u == "alpine" || n.contains("alpine") {
            return HostOs::Alpine;
        }
        if u == "arch" || n.contains("arch") {
            return HostOs::Arch;
        }
        if u == "fedora" || n.contains("fedora") {
            return HostOs::Fedora;
        }
        if u == "ec2-user"
            || u == "rocky"
            || u == "centos"
            || n.contains("centos")
            || n.contains("rocky")
            || n.contains("alma")
            || n.contains("rhel")
        {
            return HostOs::Rhel;
        }
        if u == "freebsd" || n.contains("freebsd") || n.contains("bsd") {
            return HostOs::FreeBsd;
        }
        if u == "root"
            || u == "deploy"
            || u == "ops"
            || u == "admin"
            || n.contains("linux")
            || n.contains("vps")
            || n.contains("oracle")
            || n.contains("gcp")
            || n.contains("aws")
            || h.contains("amazonaws")
        {
            return HostOs::Linux;
        }
        HostOs::Auto
    }

    /// Parse `/etc/os-release`, `uname -s`, or Windows system identification output.
    pub fn from_probe_output(output: &str) -> Option<Self> {
        let mut id_val: Option<String> = None;
        let mut id_like: Option<String> = None;
        let mut saw_linux = false;

        for raw_line in output.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let lower = line.to_ascii_lowercase();
            if lower.contains("microsoft windows")
                || lower.starts_with("windows_nt")
                || lower == "windows"
            {
                return Some(HostOs::Windows);
            }
            if lower == "darwin" || lower.contains("macos") {
                return Some(HostOs::MacOs);
            }
            if lower == "freebsd" || lower == "openbsd" || lower == "netbsd" {
                return Some(HostOs::FreeBsd);
            }
            if lower == "linux" {
                saw_linux = true;
            }
            if let Some(rest) = line.strip_prefix("ID=") {
                id_val = Some(rest.trim().trim_matches('"').trim_matches('\'').to_string());
            } else if let Some(rest) = line.strip_prefix("ID_LIKE=") {
                id_like = Some(rest.trim().trim_matches('"').trim_matches('\'').to_string());
            }
        }

        if let Some(id) = id_val {
            let parsed = Self::from_str_lossy(&id);
            if parsed != HostOs::Auto {
                return Some(parsed);
            }
        }
        if let Some(like) = id_like {
            for token in like.split_whitespace() {
                let parsed = Self::from_str_lossy(token);
                if parsed != HostOs::Auto {
                    return Some(parsed);
                }
            }
        }
        if saw_linux { Some(HostOs::Linux) } else { None }
    }
}

impl fmt::Display for HostOs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// SSH authentication method configured for a host profile.
///
/// Passwords and passphrases are never stored directly here; only their opaque
/// keychain lookup keys are persisted.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthMethod {
    #[default]
    Agent,
    PrivateKey {
        key_path: String,
        #[serde(default)]
        passphrase_secret_key: Option<String>,
    },
    Password {
        secret_key: String,
    },
    KeyboardInteractive,
}

/// Logical folder/group for organizing hosts in the sidebar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostGroup {
    pub id: Uuid,
    pub name: String,
    pub color: TagColor,
    pub sort_order: i32,
}

impl HostGroup {
    pub fn new(name: impl Into<String>, color: TagColor) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            color,
            sort_order: 0,
        }
    }
}

/// Persisted SSH host profile stored in the local vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostProfile {
    pub id: Uuid,
    pub name: String,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub group_id: Option<Uuid>,
    pub group_name: Option<String>,
    pub tag_color: TagColor,
    #[serde(default)]
    pub os: HostOs,
    pub tags: Vec<String>,
    pub auth: AuthMethod,
    pub proxy_jump: Vec<String>,
    pub forward_agent: bool,
    pub keepalive_secs: Option<u32>,
    pub notes: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl HostProfile {
    /// Construct a new SSH host profile with standard defaults (port 22, SSH Agent auth).
    pub fn new(
        name: impl Into<String>,
        hostname: impl Into<String>,
        username: impl Into<String>,
    ) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            hostname: hostname.into(),
            port: 22,
            username: username.into(),
            group_id: None,
            group_name: None,
            tag_color: TagColor::Gray,
            os: HostOs::Auto,
            tags: Vec::new(),
            auth: AuthMethod::Agent,
            proxy_jump: Vec::new(),
            forward_agent: false,
            keepalive_secs: None,
            notes: String::new(),
            created_at: now,
            updated_at: now,
        }
    }

    /// Resolve the best display OS (explicit/detected OS, falling back to profile heuristics).
    pub fn effective_os(&self) -> HostOs {
        if self.os != HostOs::Auto {
            self.os
        } else {
            HostOs::infer_from_profile(&self.name, &self.username, &self.hostname)
        }
    }

    /// Canonical OS keychain entry key for this host's password.
    pub fn password_secret_key(&self) -> String {
        format!("host:{}:password", self.id)
    }

    /// Canonical OS keychain entry key for this host's private key passphrase.
    pub fn passphrase_secret_key(&self) -> String {
        format!("host:{}:passphrase", self.id)
    }

    /// Format as `user@hostname:port` for display and quick connect previews.
    pub fn endpoint_display(&self) -> String {
        if self.port == 22 {
            format!("{}@{}", self.username, self.hostname)
        } else {
            format!("{}@{}:{}", self.username, self.hostname, self.port)
        }
    }
}

/// Port forwarding mode supported by `terratty-forward`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardKind {
    Local,
    Remote,
    DynamicSocks5,
}

impl ForwardKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            ForwardKind::Local => "local",
            ForwardKind::Remote => "remote",
            ForwardKind::DynamicSocks5 => "dynamic_socks5",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "local" => Some(ForwardKind::Local),
            "remote" => Some(ForwardKind::Remote),
            "dynamic_socks5" | "dynamic" | "socks5" => Some(ForwardKind::DynamicSocks5),
            _ => None,
        }
    }
}

/// Persisted port forwarding rule bound to an SSH host profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardRule {
    pub id: Uuid,
    pub host_id: Uuid,
    pub name: String,
    pub kind: ForwardKind,
    pub bind_host: String,
    pub bind_port: u16,
    pub target_host: Option<String>,
    pub target_port: Option<u16>,
    pub auto_start: bool,
    pub auto_reconnect: bool,
    pub created_at: DateTime<Utc>,
}

impl ForwardRule {
    pub fn new_local(
        host_id: Uuid,
        name: impl Into<String>,
        bind_host: impl Into<String>,
        bind_port: u16,
        target_host: impl Into<String>,
        target_port: u16,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            host_id,
            name: name.into(),
            kind: ForwardKind::Local,
            bind_host: bind_host.into(),
            bind_port,
            target_host: Some(target_host.into()),
            target_port: Some(target_port),
            auto_start: false,
            auto_reconnect: true,
            created_at: Utc::now(),
        }
    }

    pub fn new_remote(
        host_id: Uuid,
        name: impl Into<String>,
        bind_host: impl Into<String>,
        bind_port: u16,
        target_host: impl Into<String>,
        target_port: u16,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            host_id,
            name: name.into(),
            kind: ForwardKind::Remote,
            bind_host: bind_host.into(),
            bind_port,
            target_host: Some(target_host.into()),
            target_port: Some(target_port),
            auto_start: false,
            auto_reconnect: true,
            created_at: Utc::now(),
        }
    }

    pub fn new_socks5(
        host_id: Uuid,
        name: impl Into<String>,
        bind_host: impl Into<String>,
        bind_port: u16,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            host_id,
            name: name.into(),
            kind: ForwardKind::DynamicSocks5,
            bind_host: bind_host.into(),
            bind_port,
            target_host: None,
            target_port: None,
            auto_start: false,
            auto_reconnect: true,
            created_at: Utc::now(),
        }
    }
}

/// Named template parameter inside a `QuickScript` (`{{param_name}}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptParam {
    pub name: String,
    pub label: String,
    pub default_value: Option<String>,
    pub required: bool,
}

/// Reusable command snippet with optional `{{var}}` placeholder parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickScript {
    pub id: Uuid,
    pub name: String,
    pub category: String,
    pub body: String,
    pub params: Vec<ScriptParam>,
    pub auto_run: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl QuickScript {
    pub fn new(
        name: impl Into<String>,
        category: impl Into<String>,
        body: impl Into<String>,
    ) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            category: category.into(),
            body: body.into(),
            params: Vec::new(),
            auto_run: false,
            created_at: now,
            updated_at: now,
        }
    }

    /// Extract unique `{{param}}` names in order of first appearance.
    pub fn extract_param_names(template: &str) -> Vec<String> {
        let mut names = Vec::new();
        let mut rest = template;
        while let Some(start) = rest.find("{{") {
            let after_open = &rest[start + 2..];
            let Some(end) = after_open.find("}}") else {
                break;
            };
            let candidate = after_open[..end].trim();
            if !candidate.is_empty()
                && candidate
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
                && !names.iter().any(|existing| existing == candidate)
            {
                names.push(candidate.to_string());
            }
            rest = &after_open[end + 2..];
        }
        names
    }

    /// Render the script template by substituting `{{param}}` placeholders.
    pub fn render(&self, values: &HashMap<String, String>) -> String {
        let mut out = self.body.clone();
        for param in &self.params {
            let replacement = values
                .get(&param.name)
                .map(String::as_str)
                .or(param.default_value.as_deref())
                .unwrap_or("");
            let needle = format!("{{{{{}}}}}", param.name);
            out = out.replace(&needle, replacement);
        }
        for (key, value) in values {
            let needle = format!("{{{{{key}}}}}");
            out = out.replace(&needle, value);
        }
        out
    }
}

/// App-trusted SSH host key entry stored alongside `~/.ssh/known_hosts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownHostEntry {
    pub host_pattern: String,
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub public_key_base64: String,
    pub trusted_at: DateTime<Utc>,
}

/// Application color theme preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

/// Supported UI locales.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Locale {
    #[default]
    En,
    ZhCn,
}

impl Locale {
    pub const fn code(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::ZhCn => "zh-CN",
        }
    }

    pub fn from_tag(tag: &str) -> Self {
        let normalized = tag.trim().to_ascii_lowercase();
        if normalized.starts_with("zh") {
            Locale::ZhCn
        } else {
            Locale::En
        }
    }
}

fn default_auto_check_updates() -> bool {
    true
}

fn default_restore_session() -> bool {
    true
}

/// User-configurable application settings persisted in SQLite.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppSettings {
    pub theme: ThemeMode,
    pub locale: Locale,
    pub always_dark_terminal: bool,
    pub terminal_font_family: String,
    pub terminal_font_size: f32,
    pub scrollback_lines: u32,
    pub default_keepalive_secs: u32,
    pub sidebar_collapsed: bool,
    #[serde(default = "default_auto_check_updates")]
    pub auto_check_updates: bool,
    #[serde(default = "default_restore_session")]
    pub restore_session: bool,
    /// Custom keyboard shortcut overrides keyed by [`crate::ShortcutAction::id`].
    /// Absent -> platform default; `""` -> explicitly unbound; non-empty -> canonical chord.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub keybindings: BTreeMap<String, String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: ThemeMode::System,
            locale: Locale::En,
            always_dark_terminal: false,
            terminal_font_family: "JetBrains Mono".to_string(),
            terminal_font_size: 14.0,
            scrollback_lines: 5_000,
            default_keepalive_secs: 30,
            sidebar_collapsed: false,
            auto_check_updates: true,
            restore_session: true,
            keybindings: BTreeMap::new(),
        }
    }
}

impl AppSettings {
    /// Resolve the effective keyboard shortcut for `action` on the current platform.
    pub fn resolve_shortcut(&self, action: crate::ShortcutAction) -> crate::ResolvedShortcut {
        crate::resolve_action_binding(
            &self.keybindings,
            action,
            crate::ShortcutPlatform::current(),
        )
    }

    /// Return the formatted shortcut label for `action` on the current platform, or `None` if unbound.
    pub fn shortcut_label(&self, action: crate::ShortcutAction) -> Option<String> {
        crate::shortcut_display_label(
            &self.keybindings,
            action,
            crate::ShortcutPlatform::current(),
        )
    }

    /// Match an incoming chord against all active shortcuts on the current platform.
    pub fn match_shortcut(
        &self,
        binding: &crate::ShortcutBinding,
    ) -> Option<crate::ShortcutAction> {
        crate::match_shortcut_action(
            &self.keybindings,
            binding,
            crate::ShortcutPlatform::current(),
        )
    }

    /// Whether a matched global shortcut should preempt terminal PTY input when focused.
    pub fn should_yield_terminal_shortcut(
        &self,
        action: crate::ShortcutAction,
        binding: &crate::ShortcutBinding,
    ) -> bool {
        crate::should_yield_terminal_to_workspace(
            &self.keybindings,
            action,
            binding,
            crate::ShortcutPlatform::current(),
        )
    }
}

/// Full portable snapshot of vault contents used for encrypted JSON export/import.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VaultSnapshot {
    pub schema_version: u32,
    pub exported_at: DateTime<Utc>,
    pub groups: Vec<HostGroup>,
    pub hosts: Vec<HostProfile>,
    pub forwards: Vec<ForwardRule>,
    pub scripts: Vec<QuickScript>,
    pub known_hosts: Vec<KnownHostEntry>,
    pub settings: AppSettings,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_color_roundtrip_and_categories() {
        assert_eq!(TagColor::ALL.len(), 9);
        for color in TagColor::ALL {
            assert_eq!(TagColor::from_str_lossy(color.as_str()), color);
            assert_eq!(TagColor::for_category(color.default_category()), color);
        }
        assert_eq!(TagColor::from_str_lossy("unknown"), TagColor::Gray);
    }

    #[test]
    fn quick_script_extracts_and_renders_params() {
        let mut script = QuickScript::new(
            "Tail Service Logs",
            "systemd",
            "journalctl -u {{service}} -n {{lines}} -f",
        );
        script.params = vec![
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

        assert_eq!(
            QuickScript::extract_param_names(&script.body),
            vec!["service".to_string(), "lines".to_string()]
        );

        let mut values = HashMap::new();
        values.insert("service".to_string(), "sshd".to_string());
        assert_eq!(script.render(&values), "journalctl -u sshd -n 100 -f");
    }

    #[test]
    fn host_os_roundtrip_inference_and_probe_parsing() {
        for os in HostOs::ALL {
            assert_eq!(HostOs::from_str_lossy(os.as_str()), os);
        }
        assert_eq!(
            HostOs::infer_from_profile("cloud-01", "ubuntu", "198.51.100.1"),
            HostOs::Ubuntu
        );
        assert_eq!(
            HostOs::infer_from_profile("dev-pc", "Administrator", "198.51.100.2"),
            HostOs::Windows
        );
        assert_eq!(
            HostOs::infer_from_profile("openwrt-gw", "root", "198.51.100.3"),
            HostOs::OpenWrt
        );
        assert_eq!(
            HostOs::from_probe_output("NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n"),
            Some(HostOs::Ubuntu)
        );
        assert_eq!(
            HostOs::from_probe_output("ID=\"openwrt\"\n"),
            Some(HostOs::OpenWrt)
        );
        assert_eq!(HostOs::from_probe_output("Darwin\n"), Some(HostOs::MacOs));
        assert_eq!(
            HostOs::from_probe_output("Microsoft Windows NT 10.0.26200.0\n"),
            Some(HostOs::Windows)
        );
    }
}
