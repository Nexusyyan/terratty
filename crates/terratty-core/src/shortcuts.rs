//! Cross-platform customizable keyboard shortcut registry, parser, validator, and formatter.
//!
//! Custom overrides are persisted inside [`crate::AppSettings::keybindings`] keyed by
//! [`ShortcutAction::id`]:
//! - Absent key -> platform default binding.
//! - Empty string `""` -> explicitly unbound (disabled).
//! - Non-empty canonical string (e.g. `"cmd-l"`, `"ctrl-shift-backspace"`) -> user override.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Target operating system family used to select platform defaults and keycap glyphs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShortcutPlatform {
    MacOs,
    Other,
}

impl ShortcutPlatform {
    /// Detect the compile-time host platform family.
    pub const fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Other
        }
    }

    pub const fn is_macos(self) -> bool {
        matches!(self, Self::MacOs)
    }
}

/// Visual grouping for the Shortcuts settings tab and CLI/MCP listings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShortcutCategory {
    Navigation,
    Terminal,
}

impl ShortcutCategory {
    pub const ALL: [Self; 2] = [Self::Navigation, Self::Terminal];

    pub const fn id(self) -> &'static str {
        match self {
            Self::Navigation => "navigation",
            Self::Terminal => "terminal",
        }
    }

    pub const fn title_key(self) -> &'static str {
        match self {
            Self::Navigation => "shortcuts.category.navigation",
            Self::Terminal => "shortcuts.category.terminal",
        }
    }
}

/// Dispatch scope determining whether a shortcut is handled by `TerminalView` or `WorkspaceView`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShortcutScope {
    Global,
    Terminal,
}

/// Every user-customizable keyboard shortcut action in TerraTTY.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShortcutAction {
    CommandPalette,
    NewLocalTab,
    NewAdminTab,
    NewWslTab,
    CloseTab,
    TabVaults,
    TabSftp,
    NewHost,
    ImportSshConfig,
    OpenSettings,
    OpenShortcuts,
    TerminalClear,
    TerminalFind,
    TerminalCopy,
    TerminalPaste,
    TerminalSelectAll,
    ToggleScriptsDrawer,
    SplitHorizontal,
    SplitVertical,
    TerminalScrollPageUp,
    TerminalScrollPageDown,
}

impl ShortcutAction {
    /// Complete deterministic catalog order used by Settings UI, CLI, and MCP.
    pub const ALL: [Self; 21] = [
        Self::CommandPalette,
        Self::NewLocalTab,
        Self::NewAdminTab,
        Self::NewWslTab,
        Self::CloseTab,
        Self::TabVaults,
        Self::TabSftp,
        Self::NewHost,
        Self::ImportSshConfig,
        Self::OpenSettings,
        Self::OpenShortcuts,
        Self::TerminalClear,
        Self::TerminalFind,
        Self::TerminalCopy,
        Self::TerminalPaste,
        Self::TerminalSelectAll,
        Self::ToggleScriptsDrawer,
        Self::SplitHorizontal,
        Self::SplitVertical,
        Self::TerminalScrollPageUp,
        Self::TerminalScrollPageDown,
    ];

    /// Stable dotted action identifier persisted in `AppSettings::keybindings` and CLI/MCP.
    pub const fn id(self) -> &'static str {
        match self {
            Self::CommandPalette => "global.command_palette",
            Self::NewLocalTab => "global.new_local_tab",
            Self::NewAdminTab => "global.new_admin_tab",
            Self::NewWslTab => "global.new_wsl_tab",
            Self::CloseTab => "global.close_tab",
            Self::TabVaults => "global.tab_vaults",
            Self::TabSftp => "global.tab_sftp",
            Self::NewHost => "global.new_host",
            Self::ImportSshConfig => "global.import_ssh_config",
            Self::OpenSettings => "global.open_settings",
            Self::OpenShortcuts => "global.open_shortcuts",
            Self::TerminalClear => "terminal.clear",
            Self::TerminalFind => "terminal.find",
            Self::TerminalCopy => "terminal.copy",
            Self::TerminalPaste => "terminal.paste",
            Self::TerminalSelectAll => "terminal.select_all",
            Self::ToggleScriptsDrawer => "terminal.toggle_scripts",
            Self::SplitHorizontal => "terminal.split_horizontal",
            Self::SplitVertical => "terminal.split_vertical",
            Self::TerminalScrollPageUp => "terminal.scroll_page_up",
            Self::TerminalScrollPageDown => "terminal.scroll_page_down",
        }
    }

    /// Parse an action by its canonical dotted id or short alias.
    pub fn from_id(raw: &str) -> Option<Self> {
        let norm = raw.trim().to_ascii_lowercase();
        for action in Self::ALL {
            if action.id() == norm {
                return Some(action);
            }
        }
        match norm.as_str() {
            "command_palette" | "palette" => Some(Self::CommandPalette),
            "new_local_tab" | "new_tab" => Some(Self::NewLocalTab),
            "new_admin_tab" | "admin_tab" => Some(Self::NewAdminTab),
            "new_wsl_tab" | "wsl_tab" => Some(Self::NewWslTab),
            "close_tab" => Some(Self::CloseTab),
            "tab_vaults" | "vaults" => Some(Self::TabVaults),
            "tab_sftp" | "sftp" => Some(Self::TabSftp),
            "new_host" => Some(Self::NewHost),
            "import_ssh_config" | "import_ssh" => Some(Self::ImportSshConfig),
            "open_settings" | "settings" => Some(Self::OpenSettings),
            "open_shortcuts" | "shortcuts" => Some(Self::OpenShortcuts),
            "clear" | "clear_terminal" | "terminal_clear" => Some(Self::TerminalClear),
            "find" | "search" | "terminal_find" => Some(Self::TerminalFind),
            "copy" | "terminal_copy" => Some(Self::TerminalCopy),
            "paste" | "terminal_paste" => Some(Self::TerminalPaste),
            "select_all" | "terminal_select_all" => Some(Self::TerminalSelectAll),
            "toggle_scripts" | "scripts_drawer" => Some(Self::ToggleScriptsDrawer),
            "split_horizontal" | "split_right" => Some(Self::SplitHorizontal),
            "split_vertical" | "split_down" => Some(Self::SplitVertical),
            "scroll_page_up" => Some(Self::TerminalScrollPageUp),
            "scroll_page_down" => Some(Self::TerminalScrollPageDown),
            _ => None,
        }
    }

    pub const fn category(self) -> ShortcutCategory {
        match self {
            Self::CommandPalette
            | Self::NewLocalTab
            | Self::NewAdminTab
            | Self::NewWslTab
            | Self::CloseTab
            | Self::TabVaults
            | Self::TabSftp
            | Self::NewHost
            | Self::ImportSshConfig
            | Self::OpenSettings
            | Self::OpenShortcuts => ShortcutCategory::Navigation,
            Self::TerminalClear
            | Self::TerminalFind
            | Self::TerminalCopy
            | Self::TerminalPaste
            | Self::TerminalSelectAll
            | Self::ToggleScriptsDrawer
            | Self::SplitHorizontal
            | Self::SplitVertical
            | Self::TerminalScrollPageUp
            | Self::TerminalScrollPageDown => ShortcutCategory::Terminal,
        }
    }

    /// Whether this action executes directly inside a focused `TerminalView`.
    pub const fn scope(self) -> ShortcutScope {
        match self {
            Self::TerminalClear
            | Self::TerminalFind
            | Self::TerminalCopy
            | Self::TerminalPaste
            | Self::TerminalSelectAll
            | Self::TerminalScrollPageUp
            | Self::TerminalScrollPageDown => ShortcutScope::Terminal,
            _ => ShortcutScope::Global,
        }
    }

    /// Whether this action is shown in the desktop UI for `platform`.
    pub const fn is_relevant_for_platform(self, platform: ShortcutPlatform) -> bool {
        match self {
            Self::NewAdminTab | Self::NewWslTab => !platform.is_macos(),
            _ => true,
        }
    }

    /// Localization key for the human-readable action title.
    pub const fn title_key(self) -> &'static str {
        match self {
            Self::CommandPalette => "shortcuts.action.command_palette",
            Self::NewLocalTab => "shortcuts.action.new_local_tab",
            Self::NewAdminTab => "shortcuts.action.new_admin_tab",
            Self::NewWslTab => "shortcuts.action.new_wsl_tab",
            Self::CloseTab => "shortcuts.action.close_tab",
            Self::TabVaults => "shortcuts.action.tab_vaults",
            Self::TabSftp => "shortcuts.action.tab_sftp",
            Self::NewHost => "shortcuts.action.new_host",
            Self::ImportSshConfig => "shortcuts.action.import_ssh_config",
            Self::OpenSettings => "shortcuts.action.open_settings",
            Self::OpenShortcuts => "shortcuts.action.open_shortcuts",
            Self::TerminalClear => "shortcuts.action.terminal_clear",
            Self::TerminalFind => "shortcuts.action.terminal_find",
            Self::TerminalCopy => "shortcuts.action.terminal_copy",
            Self::TerminalPaste => "shortcuts.action.terminal_paste",
            Self::TerminalSelectAll => "shortcuts.action.terminal_select_all",
            Self::ToggleScriptsDrawer => "shortcuts.action.toggle_scripts",
            Self::SplitHorizontal => "shortcuts.action.split_horizontal",
            Self::SplitVertical => "shortcuts.action.split_vertical",
            Self::TerminalScrollPageUp => "shortcuts.action.scroll_page_up",
            Self::TerminalScrollPageDown => "shortcuts.action.scroll_page_down",
        }
    }

    /// Localization key for the concise action description shown under the title.
    pub const fn desc_key(self) -> &'static str {
        match self {
            Self::CommandPalette => "shortcuts.desc.command_palette",
            Self::NewLocalTab => "shortcuts.desc.new_local_tab",
            Self::NewAdminTab => "shortcuts.desc.new_admin_tab",
            Self::NewWslTab => "shortcuts.desc.new_wsl_tab",
            Self::CloseTab => "shortcuts.desc.close_tab",
            Self::TabVaults => "shortcuts.desc.tab_vaults",
            Self::TabSftp => "shortcuts.desc.tab_sftp",
            Self::NewHost => "shortcuts.desc.new_host",
            Self::ImportSshConfig => "shortcuts.desc.import_ssh_config",
            Self::OpenSettings => "shortcuts.desc.open_settings",
            Self::OpenShortcuts => "shortcuts.desc.open_shortcuts",
            Self::TerminalClear => "shortcuts.desc.terminal_clear",
            Self::TerminalFind => "shortcuts.desc.terminal_find",
            Self::TerminalCopy => "shortcuts.desc.terminal_copy",
            Self::TerminalPaste => "shortcuts.desc.terminal_paste",
            Self::TerminalSelectAll => "shortcuts.desc.terminal_select_all",
            Self::ToggleScriptsDrawer => "shortcuts.desc.toggle_scripts",
            Self::SplitHorizontal => "shortcuts.desc.split_horizontal",
            Self::SplitVertical => "shortcuts.desc.split_vertical",
            Self::TerminalScrollPageUp => "shortcuts.desc.scroll_page_up",
            Self::TerminalScrollPageDown => "shortcuts.desc.scroll_page_down",
        }
    }

    /// Canonical default shortcut string for `platform`, or `None` when unbound by default.
    pub const fn default_spec(self, platform: ShortcutPlatform) -> Option<&'static str> {
        match (self, platform) {
            (Self::CommandPalette, ShortcutPlatform::MacOs) => Some("cmd-k"),
            (Self::CommandPalette, ShortcutPlatform::Other) => Some("ctrl-shift-k"),
            (Self::NewLocalTab, ShortcutPlatform::MacOs) => Some("cmd-t"),
            (Self::NewLocalTab, ShortcutPlatform::Other) => Some("ctrl-t"),
            (Self::NewAdminTab, ShortcutPlatform::MacOs) => None,
            (Self::NewAdminTab, ShortcutPlatform::Other) => Some("ctrl-shift-t"),
            (Self::NewWslTab, ShortcutPlatform::MacOs) => None,
            (Self::NewWslTab, ShortcutPlatform::Other) => Some("ctrl-shift-l"),
            (Self::CloseTab, ShortcutPlatform::MacOs) => Some("cmd-w"),
            (Self::CloseTab, ShortcutPlatform::Other) => Some("ctrl-w"),
            (Self::TabVaults, ShortcutPlatform::MacOs) => Some("cmd-1"),
            (Self::TabVaults, ShortcutPlatform::Other) => Some("ctrl-1"),
            (Self::TabSftp, ShortcutPlatform::MacOs) => Some("cmd-2"),
            (Self::TabSftp, ShortcutPlatform::Other) => Some("ctrl-2"),
            (Self::NewHost, ShortcutPlatform::MacOs) => Some("cmd-n"),
            (Self::NewHost, ShortcutPlatform::Other) => Some("ctrl-n"),
            (Self::ImportSshConfig, ShortcutPlatform::MacOs) => Some("cmd-i"),
            (Self::ImportSshConfig, ShortcutPlatform::Other) => Some("ctrl-i"),
            (Self::OpenSettings, ShortcutPlatform::MacOs) => Some("cmd-,"),
            (Self::OpenSettings, ShortcutPlatform::Other) => Some("ctrl-,"),
            (Self::OpenShortcuts, ShortcutPlatform::MacOs) => Some("cmd-/"),
            (Self::OpenShortcuts, ShortcutPlatform::Other) => Some("ctrl-/"),
            (Self::TerminalClear, ShortcutPlatform::MacOs) => Some("cmd-l"),
            (Self::TerminalClear, ShortcutPlatform::Other) => Some("ctrl-shift-backspace"),
            (Self::TerminalFind, ShortcutPlatform::MacOs) => Some("cmd-f"),
            (Self::TerminalFind, ShortcutPlatform::Other) => Some("ctrl-shift-f"),
            (Self::TerminalCopy, ShortcutPlatform::MacOs) => Some("cmd-c"),
            (Self::TerminalCopy, ShortcutPlatform::Other) => Some("ctrl-shift-c"),
            (Self::TerminalPaste, ShortcutPlatform::MacOs) => Some("cmd-v"),
            (Self::TerminalPaste, ShortcutPlatform::Other) => Some("ctrl-shift-v"),
            (Self::TerminalSelectAll, ShortcutPlatform::MacOs) => Some("cmd-a"),
            (Self::TerminalSelectAll, ShortcutPlatform::Other) => Some("ctrl-shift-a"),
            (Self::ToggleScriptsDrawer, ShortcutPlatform::MacOs) => Some("cmd-shift-s"),
            (Self::ToggleScriptsDrawer, ShortcutPlatform::Other) => Some("ctrl-shift-s"),
            (Self::SplitHorizontal, ShortcutPlatform::MacOs) => Some("cmd-d"),
            (Self::SplitHorizontal, ShortcutPlatform::Other) => Some("ctrl-shift-d"),
            (Self::SplitVertical, ShortcutPlatform::MacOs) => Some("cmd-shift-d"),
            (Self::SplitVertical, ShortcutPlatform::Other) => Some("ctrl-shift-e"),
            (Self::TerminalScrollPageUp, _) => Some("shift-pageup"),
            (Self::TerminalScrollPageDown, _) => Some("shift-pagedown"),
        }
    }

    /// Parsed default binding for `platform`.
    pub fn default_binding(self, platform: ShortcutPlatform) -> Option<ShortcutBinding> {
        self.default_spec(platform)
            .and_then(|s| ShortcutBinding::parse_for_platform(s, platform).ok())
    }
}

/// Validation failure returned when parsing or recording a shortcut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShortcutValidationError {
    Empty,
    ModifierOnly,
    MissingModifier,
    ReservedKey(&'static str),
    UnsupportedKey(String),
}

impl ShortcutValidationError {
    /// Localization key describing this validation failure for GUI banners.
    pub fn i18n_key(&self) -> &'static str {
        match self {
            Self::Empty | Self::ModifierOnly => "shortcuts.error.invalid_key",
            Self::MissingModifier => "shortcuts.error.need_modifier",
            Self::ReservedKey("cmd-q") => "shortcuts.error.reserved_quit",
            Self::ReservedKey(_) => "shortcuts.error.reserved_escape",
            Self::UnsupportedKey(_) => "shortcuts.error.invalid_key",
        }
    }
}

impl fmt::Display for ShortcutValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "shortcut cannot be empty"),
            Self::ModifierOnly => write!(f, "press a non-modifier key together with modifiers"),
            Self::MissingModifier => write!(
                f,
                "include at least one modifier (Cmd, Ctrl, Alt) or use a function key (F1-F12)"
            ),
            Self::ReservedKey("cmd-q") => {
                write!(f, "Cmd+Q is reserved by macOS to quit the application")
            }
            Self::ReservedKey(k) => write!(f, "'{k}' is reserved by the application"),
            Self::UnsupportedKey(k) => write!(f, "unsupported shortcut key '{k}'"),
        }
    }
}

impl std::error::Error for ShortcutValidationError {}

/// Normalized, platform-independent keyboard shortcut chord.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ShortcutBinding {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub cmd: bool,
    pub key: String,
}

impl ShortcutBinding {
    /// Construct a canonicalized shortcut binding from raw modifier flags and a GPUI key name.
    pub fn from_parts(
        ctrl: bool,
        alt: bool,
        shift: bool,
        cmd: bool,
        raw_key: &str,
    ) -> Result<Self, ShortcutValidationError> {
        let key = normalize_key_name(raw_key)?;
        Ok(Self {
            ctrl,
            alt,
            shift,
            cmd,
            key,
        })
    }

    /// Parse a user-supplied shortcut specification such as `"Cmd+Shift+K"`, `"cmd-l"`,
    /// `"ctrl-shift-backspace"`, `"cmd--"`, or `"mod+/"`.
    pub fn parse_for_platform(
        raw: &str,
        platform: ShortcutPlatform,
    ) -> Result<Self, ShortcutValidationError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ShortcutValidationError::Empty);
        }

        let mut ctrl = false;
        let mut alt = false;
        let mut shift = false;
        let mut cmd = false;

        let mut rest = trimmed;
        while let Some((prefix, after)) = split_modifier_prefix(rest) {
            match prefix.to_ascii_lowercase().as_str() {
                "ctrl" | "control" => ctrl = true,
                "alt" | "opt" | "option" => alt = true,
                "shift" => shift = true,
                "cmd" | "command" | "meta" | "super" | "win" | "platform" => cmd = true,
                "mod" | "primary" | "secondary" => {
                    if platform.is_macos() {
                        cmd = true;
                    } else {
                        ctrl = true;
                    }
                }
                _ => break,
            }
            rest = after;
        }

        let binding = Self::from_parts(ctrl, alt, shift, cmd, rest)?;
        binding.validate(platform)?;
        Ok(binding)
    }

    /// Validate that this chord is safe to bind on `platform`.
    pub fn validate(&self, platform: ShortcutPlatform) -> Result<(), ShortcutValidationError> {
        if self.key.is_empty() {
            return Err(ShortcutValidationError::Empty);
        }
        if is_modifier_name(&self.key) {
            return Err(ShortcutValidationError::ModifierOnly);
        }
        if self.key == "escape" && !self.ctrl && !self.alt && !self.shift && !self.cmd {
            return Err(ShortcutValidationError::ReservedKey("escape"));
        }
        if platform.is_macos()
            && self.cmd
            && !self.ctrl
            && !self.alt
            && !self.shift
            && self.key == "q"
        {
            return Err(ShortcutValidationError::ReservedKey("cmd-q"));
        }

        let has_primary_mod = self.ctrl || self.alt || self.cmd;
        let is_function_key = is_function_key(&self.key);
        let is_shift_nav_key = self.shift && is_navigation_key(&self.key);

        if !has_primary_mod && !is_function_key && !is_shift_nav_key {
            return Err(ShortcutValidationError::MissingModifier);
        }

        Ok(())
    }

    /// Canonical storage string (deterministic modifier order: `ctrl-alt-cmd-shift-<key>`).
    pub fn canonical(&self) -> String {
        let mut parts: Vec<&str> = Vec::with_capacity(5);
        if self.ctrl {
            parts.push("ctrl");
        }
        if self.alt {
            parts.push("alt");
        }
        if self.cmd {
            parts.push("cmd");
        }
        if self.shift {
            parts.push("shift");
        }
        parts.push(&self.key);
        parts.join("-")
    }

    /// Whether this chord is a bare `Ctrl+<ascii letter>` (POSIX control code such as `Ctrl+C`,
    /// `Ctrl+W`, `Ctrl+T`, `Ctrl+N`, `Ctrl+I`) that terminal shells depend on.
    pub fn is_bare_ctrl_letter(&self) -> bool {
        self.ctrl
            && !self.alt
            && !self.shift
            && !self.cmd
            && self.key.len() == 1
            && self.key.as_bytes()[0].is_ascii_alphabetic()
    }

    /// Individual keycap labels suitable for rendering `<kbd>` chips.
    pub fn display_tokens(&self, platform: ShortcutPlatform) -> Vec<String> {
        let mut tokens = Vec::with_capacity(5);
        if platform.is_macos() {
            if self.ctrl {
                tokens.push("\u{2303}".to_string());
            }
            if self.alt {
                tokens.push("\u{2325}".to_string());
            }
            if self.shift {
                tokens.push("\u{21E7}".to_string());
            }
            if self.cmd {
                tokens.push("\u{2318}".to_string());
            }
        } else {
            if self.ctrl {
                tokens.push("Ctrl".to_string());
            }
            if self.alt {
                tokens.push("Alt".to_string());
            }
            if self.shift {
                tokens.push("Shift".to_string());
            }
            if self.cmd {
                tokens.push("Win".to_string());
            }
        }
        tokens.push(format_key_token(&self.key, platform));
        tokens
    }

    /// Compact inline label suitable for Command Palette rows and status bar hints.
    pub fn display_label(&self, platform: ShortcutPlatform) -> String {
        let tokens = self.display_tokens(platform);
        if platform.is_macos() {
            tokens.concat()
        } else {
            tokens.join("+")
        }
    }
}

impl fmt::Display for ShortcutBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical())
    }
}

/// Resolved effective state of a single [`ShortcutAction`] for a given platform and overrides map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedShortcut {
    pub action: ShortcutAction,
    pub binding: Option<ShortcutBinding>,
    pub default_binding: Option<ShortcutBinding>,
    pub is_custom: bool,
}

/// Resolve the effective binding for `action` given `overrides` on `platform`.
pub fn resolve_action_binding(
    overrides: &BTreeMap<String, String>,
    action: ShortcutAction,
    platform: ShortcutPlatform,
) -> ResolvedShortcut {
    let default_binding = action.default_binding(platform);
    match overrides.get(action.id()) {
        None => ResolvedShortcut {
            action,
            binding: default_binding.clone(),
            default_binding,
            is_custom: false,
        },
        Some(raw) if raw.trim().is_empty() => ResolvedShortcut {
            action,
            binding: None,
            is_custom: default_binding.is_some(),
            default_binding,
        },
        Some(raw) => match ShortcutBinding::parse_for_platform(raw, platform) {
            Ok(parsed) => {
                let is_custom = default_binding.as_ref() != Some(&parsed);
                ResolvedShortcut {
                    action,
                    binding: Some(parsed),
                    default_binding,
                    is_custom,
                }
            }
            Err(_) => ResolvedShortcut {
                action,
                binding: default_binding.clone(),
                default_binding,
                is_custom: false,
            },
        },
    }
}

/// Return all resolved shortcuts for `platform`.
pub fn resolve_all_shortcuts(
    overrides: &BTreeMap<String, String>,
    platform: ShortcutPlatform,
    include_other_platforms: bool,
) -> Vec<ResolvedShortcut> {
    ShortcutAction::ALL
        .into_iter()
        .filter(|a| include_other_platforms || a.is_relevant_for_platform(platform))
        .map(|a| resolve_action_binding(overrides, a, platform))
        .collect()
}

/// Count how many shortcuts visible on `platform` differ from their defaults.
pub fn customized_shortcut_count(
    overrides: &BTreeMap<String, String>,
    platform: ShortcutPlatform,
) -> usize {
    ShortcutAction::ALL
        .into_iter()
        .filter(|a| a.is_relevant_for_platform(platform))
        .filter(|a| resolve_action_binding(overrides, *a, platform).is_custom)
        .count()
}

/// Find the action bound to `binding` on `platform` (if any).
pub fn match_shortcut_action(
    overrides: &BTreeMap<String, String>,
    binding: &ShortcutBinding,
    platform: ShortcutPlatform,
) -> Option<ShortcutAction> {
    for action in ShortcutAction::ALL {
        if !action.is_relevant_for_platform(platform) {
            continue;
        }
        let resolved = resolve_action_binding(overrides, action, platform);
        if resolved.binding.as_ref() == Some(binding) {
            return Some(action);
        }
    }
    None
}

/// Find a conflicting action (other than `target`) that currently uses `binding` on `platform`.
pub fn find_shortcut_conflict(
    overrides: &BTreeMap<String, String>,
    target: ShortcutAction,
    binding: &ShortcutBinding,
    platform: ShortcutPlatform,
) -> Option<ShortcutAction> {
    for action in ShortcutAction::ALL {
        if action == target || !action.is_relevant_for_platform(platform) {
            continue;
        }
        let resolved = resolve_action_binding(overrides, action, platform);
        if resolved.binding.as_ref() == Some(binding) {
            return Some(action);
        }
    }
    None
}

/// Decide whether a matched workspace/global shortcut should preempt PTY input when a terminal
/// pane has keyboard focus.
///
/// On macOS, `Cmd+...` never collides with POSIX terminal control codes. On Windows/Linux,
/// default bare `Ctrl+[a-z]` bindings (such as `Ctrl+W`, `Ctrl+T`, `Ctrl+N`, `Ctrl+I`) yield to
/// the running shell inside a focused terminal unless the user explicitly customized that action.
pub fn should_yield_terminal_to_workspace(
    overrides: &BTreeMap<String, String>,
    action: ShortcutAction,
    binding: &ShortcutBinding,
    platform: ShortcutPlatform,
) -> bool {
    if action.scope() != ShortcutScope::Global {
        return false;
    }
    if !binding.is_bare_ctrl_letter() {
        return true;
    }
    resolve_action_binding(overrides, action, platform).is_custom
}

/// Apply a binding override (or `None` to explicitly unbind) to `overrides`, keeping the map clean
/// by removing entries that match the platform default.
pub fn set_shortcut_override(
    overrides: &mut BTreeMap<String, String>,
    action: ShortcutAction,
    binding: Option<&ShortcutBinding>,
    platform: ShortcutPlatform,
) {
    let default = action.default_binding(platform);
    match binding {
        Some(b) => {
            if default.as_ref() == Some(b) {
                overrides.remove(action.id());
            } else {
                overrides.insert(action.id().to_string(), b.canonical());
            }
        }
        None => {
            if default.is_none() {
                overrides.remove(action.id());
            } else {
                overrides.insert(action.id().to_string(), String::new());
            }
        }
    }
}

/// Swap the effective bindings of `first` and `second` on `platform`.
pub fn swap_shortcut_bindings(
    overrides: &mut BTreeMap<String, String>,
    first: ShortcutAction,
    second: ShortcutAction,
    platform: ShortcutPlatform,
) {
    if first == second {
        return;
    }
    let first_binding = resolve_action_binding(overrides, first, platform).binding;
    let second_binding = resolve_action_binding(overrides, second, platform).binding;
    set_shortcut_override(overrides, first, second_binding.as_ref(), platform);
    set_shortcut_override(overrides, second, first_binding.as_ref(), platform);
}

/// Reset a single shortcut action back to its platform default.
pub fn reset_shortcut_override(overrides: &mut BTreeMap<String, String>, action: ShortcutAction) {
    overrides.remove(action.id());
}

/// Reset all customized shortcuts back to platform defaults.
pub fn reset_all_shortcut_overrides(overrides: &mut BTreeMap<String, String>) {
    overrides.clear();
}

/// Format an action's effective shortcut for display, or `None` if unbound.
pub fn shortcut_display_label(
    overrides: &BTreeMap<String, String>,
    action: ShortcutAction,
    platform: ShortcutPlatform,
) -> Option<String> {
    resolve_action_binding(overrides, action, platform)
        .binding
        .map(|b| b.display_label(platform))
}

fn split_modifier_prefix(input: &str) -> Option<(&str, &str)> {
    let sep_idx = input.find(['-', '+'])?;
    if sep_idx == 0 {
        return None;
    }
    let candidate = &input[..sep_idx];
    let after = &input[sep_idx + 1..];
    if after.is_empty() {
        return None;
    }
    let is_mod = matches!(
        candidate.to_ascii_lowercase().as_str(),
        "ctrl"
            | "control"
            | "alt"
            | "opt"
            | "option"
            | "shift"
            | "cmd"
            | "command"
            | "meta"
            | "super"
            | "win"
            | "platform"
            | "mod"
            | "primary"
            | "secondary"
    );
    if is_mod {
        Some((candidate, after))
    } else {
        None
    }
}

fn is_modifier_name(key: &str) -> bool {
    matches!(
        key,
        "shift"
            | "ctrl"
            | "control"
            | "alt"
            | "opt"
            | "option"
            | "cmd"
            | "command"
            | "meta"
            | "super"
            | "win"
            | "platform"
            | "fn"
            | "function"
            | "capslock"
    )
}

fn is_function_key(key: &str) -> bool {
    matches!(
        key,
        "f1" | "f2" | "f3" | "f4" | "f5" | "f6" | "f7" | "f8" | "f9" | "f10" | "f11" | "f12"
    )
}

fn is_navigation_key(key: &str) -> bool {
    matches!(
        key,
        "pageup" | "pagedown" | "home" | "end" | "up" | "down" | "left" | "right" | "insert"
    )
}

fn normalize_key_name(raw: &str) -> Result<String, ShortcutValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ShortcutValidationError::Empty);
    }
    let lower = trimmed.to_ascii_lowercase();
    if is_modifier_name(&lower) {
        return Err(ShortcutValidationError::ModifierOnly);
    }
    let canonical = match lower.as_str() {
        "return" | "enter" => "enter",
        "esc" | "escape" => "escape",
        "bs" | "backspace" => "backspace",
        "del" | "delete" => "delete",
        "tab" => "tab",
        "space" | "spacebar" | " " => "space",
        "pgup" | "page_up" | "pageup" => "pageup",
        "pgdn" | "pgdown" | "page_down" | "pagedown" => "pagedown",
        "home" => "home",
        "end" => "end",
        "up" | "arrowup" => "up",
        "down" | "arrowdown" => "down",
        "left" | "arrowleft" => "left",
        "right" | "arrowright" => "right",
        "insert" | "ins" => "insert",
        "comma" => ",",
        "period" | "dot" => ".",
        "slash" => "/",
        "backslash" => "\\",
        "minus" | "dash" => "-",
        "equal" | "equals" | "plus" => "=",
        "semicolon" => ";",
        "quote" | "apostrophe" => "'",
        "backquote" | "grave" | "backtick" => "`",
        "bracketleft" | "leftbracket" => "[",
        "bracketright" | "rightbracket" => "]",
        k if is_function_key(k) => return Ok(k.to_string()),
        k if k.len() == 1 => {
            let b = k.as_bytes()[0];
            if b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b',' | b'.'
                        | b'/'
                        | b'\\'
                        | b'-'
                        | b'='
                        | b'['
                        | b']'
                        | b';'
                        | b'\''
                        | b'`'
                        | b'?'
                        | b'!'
                        | b'@'
                        | b'#'
                        | b'$'
                        | b'%'
                        | b'^'
                        | b'&'
                        | b'*'
                        | b'('
                        | b')'
                        | b'_'
                        | b'+'
                        | b'{'
                        | b'}'
                        | b'|'
                        | b':'
                        | b'"'
                        | b'<'
                        | b'>'
                        | b'~'
                )
            {
                return Ok(k.to_string());
            }
            return Err(ShortcutValidationError::UnsupportedKey(trimmed.to_string()));
        }
        _ => return Err(ShortcutValidationError::UnsupportedKey(trimmed.to_string())),
    };
    Ok(canonical.to_string())
}

fn format_key_token(key: &str, platform: ShortcutPlatform) -> String {
    match key {
        "backspace" => {
            if platform.is_macos() {
                "\u{232B}".to_string()
            } else {
                "Backspace".to_string()
            }
        }
        "delete" => {
            if platform.is_macos() {
                "\u{2326}".to_string()
            } else {
                "Del".to_string()
            }
        }
        "enter" => {
            if platform.is_macos() {
                "\u{21B5}".to_string()
            } else {
                "Enter".to_string()
            }
        }
        "tab" => {
            if platform.is_macos() {
                "\u{21E5}".to_string()
            } else {
                "Tab".to_string()
            }
        }
        "space" => "Space".to_string(),
        "escape" => "Esc".to_string(),
        "pageup" => {
            if platform.is_macos() {
                "\u{21DE}".to_string()
            } else {
                "PgUp".to_string()
            }
        }
        "pagedown" => {
            if platform.is_macos() {
                "\u{21DF}".to_string()
            } else {
                "PgDn".to_string()
            }
        }
        "home" => "Home".to_string(),
        "end" => "End".to_string(),
        "up" => "\u{2191}".to_string(),
        "down" => "\u{2193}".to_string(),
        "left" => "\u{2190}".to_string(),
        "right" => "\u{2192}".to_string(),
        k if is_function_key(k) => k.to_ascii_uppercase(),
        k if k.len() == 1 && k.as_bytes()[0].is_ascii_alphabetic() => k.to_ascii_uppercase(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn default_shortcuts_are_valid_and_collision_free_on_both_platforms() {
        for platform in [ShortcutPlatform::MacOs, ShortcutPlatform::Other] {
            let mut seen = HashSet::new();
            for action in ShortcutAction::ALL {
                if !action.is_relevant_for_platform(platform) {
                    continue;
                }
                let spec = action
                    .default_spec(platform)
                    .unwrap_or_else(|| panic!("missing default for {action:?} on {platform:?}"));
                let parsed = ShortcutBinding::parse_for_platform(spec, platform)
                    .unwrap_or_else(|e| panic!("invalid default '{spec}' for {action:?}: {e}"));
                assert_eq!(parsed.canonical(), spec);
                assert!(
                    seen.insert(parsed.clone()),
                    "duplicate default shortcut '{parsed}' on {platform:?} for {action:?}"
                );
            }
        }
    }

    #[test]
    fn parser_handles_aliases_punctuation_and_validation() {
        let minus = ShortcutBinding::parse_for_platform("Cmd+-", ShortcutPlatform::MacOs).unwrap();
        assert_eq!(minus.canonical(), "cmd--");

        let comma =
            ShortcutBinding::parse_for_platform("primary+comma", ShortcutPlatform::MacOs).unwrap();
        assert_eq!(comma.canonical(), "cmd-,");

        let slash = ShortcutBinding::parse_for_platform("mod+/", ShortcutPlatform::Other).unwrap();
        assert_eq!(slash.canonical(), "ctrl-/");

        let clear_win =
            ShortcutBinding::parse_for_platform("Ctrl+Shift+Backspace", ShortcutPlatform::Other)
                .unwrap();
        assert_eq!(clear_win.canonical(), "ctrl-shift-backspace");
        assert_eq!(
            clear_win.display_label(ShortcutPlatform::Other),
            "Ctrl+Shift+Backspace"
        );

        let f5 = ShortcutBinding::parse_for_platform("F5", ShortcutPlatform::MacOs).unwrap();
        assert_eq!(f5.canonical(), "f5");
        assert_eq!(f5.display_label(ShortcutPlatform::MacOs), "F5");

        assert_eq!(
            ShortcutBinding::parse_for_platform("a", ShortcutPlatform::MacOs),
            Err(ShortcutValidationError::MissingModifier)
        );
        assert_eq!(
            ShortcutBinding::parse_for_platform("shift+a", ShortcutPlatform::MacOs),
            Err(ShortcutValidationError::MissingModifier)
        );
        assert_eq!(
            ShortcutBinding::parse_for_platform("escape", ShortcutPlatform::MacOs),
            Err(ShortcutValidationError::ReservedKey("escape"))
        );
        assert_eq!(
            ShortcutBinding::parse_for_platform("cmd+q", ShortcutPlatform::MacOs),
            Err(ShortcutValidationError::ReservedKey("cmd-q"))
        );
        assert_eq!(
            ShortcutBinding::parse_for_platform("ctrl+shift", ShortcutPlatform::Other),
            Err(ShortcutValidationError::ModifierOnly)
        );
    }

    #[test]
    fn overrides_conflict_detection_swap_and_reset_roundtrip() {
        let mut overrides = BTreeMap::new();
        let platform = ShortcutPlatform::MacOs;

        let cmd_k = ShortcutBinding::parse_for_platform("cmd-k", platform).unwrap();
        assert_eq!(
            find_shortcut_conflict(&overrides, ShortcutAction::TerminalClear, &cmd_k, platform),
            Some(ShortcutAction::CommandPalette)
        );

        swap_shortcut_bindings(
            &mut overrides,
            ShortcutAction::TerminalClear,
            ShortcutAction::CommandPalette,
            platform,
        );
        assert_eq!(
            resolve_action_binding(&overrides, ShortcutAction::TerminalClear, platform)
                .binding
                .unwrap()
                .canonical(),
            "cmd-k"
        );
        assert_eq!(
            resolve_action_binding(&overrides, ShortcutAction::CommandPalette, platform)
                .binding
                .unwrap()
                .canonical(),
            "cmd-l"
        );
        assert_eq!(customized_shortcut_count(&overrides, platform), 2);

        // Explicit unbind stores empty string and disables the action.
        set_shortcut_override(&mut overrides, ShortcutAction::TerminalFind, None, platform);
        let find = resolve_action_binding(&overrides, ShortcutAction::TerminalFind, platform);
        assert!(find.binding.is_none());
        assert!(find.is_custom);

        // Setting back to default cleans the map entry.
        let cmd_f = ShortcutBinding::parse_for_platform("cmd-f", platform).unwrap();
        set_shortcut_override(
            &mut overrides,
            ShortcutAction::TerminalFind,
            Some(&cmd_f),
            platform,
        );
        assert!(!overrides.contains_key(ShortcutAction::TerminalFind.id()));

        reset_all_shortcut_overrides(&mut overrides);
        assert!(overrides.is_empty());
        assert_eq!(customized_shortcut_count(&overrides, platform), 0);
    }

    #[test]
    fn bare_ctrl_letters_yield_only_when_customized_on_windows() {
        let mut overrides = BTreeMap::new();
        let ctrl_w =
            ShortcutBinding::parse_for_platform("ctrl-w", ShortcutPlatform::Other).unwrap();
        assert!(!should_yield_terminal_to_workspace(
            &overrides,
            ShortcutAction::CloseTab,
            &ctrl_w,
            ShortcutPlatform::Other
        ));

        let ctrl_shift_k =
            ShortcutBinding::parse_for_platform("ctrl-shift-k", ShortcutPlatform::Other).unwrap();
        assert!(should_yield_terminal_to_workspace(
            &overrides,
            ShortcutAction::CommandPalette,
            &ctrl_shift_k,
            ShortcutPlatform::Other
        ));

        let ctrl_slash =
            ShortcutBinding::parse_for_platform("ctrl-/", ShortcutPlatform::Other).unwrap();
        assert!(should_yield_terminal_to_workspace(
            &overrides,
            ShortcutAction::OpenShortcuts,
            &ctrl_slash,
            ShortcutPlatform::Other
        ));

        // Explicitly customizing an action to Ctrl+B overrides the PTY guard.
        let ctrl_b =
            ShortcutBinding::parse_for_platform("ctrl-b", ShortcutPlatform::Other).unwrap();
        set_shortcut_override(
            &mut overrides,
            ShortcutAction::CommandPalette,
            Some(&ctrl_b),
            ShortcutPlatform::Other,
        );
        assert!(should_yield_terminal_to_workspace(
            &overrides,
            ShortcutAction::CommandPalette,
            &ctrl_b,
            ShortcutPlatform::Other
        ));
    }

    #[test]
    fn action_ids_roundtrip() {
        for action in ShortcutAction::ALL {
            assert_eq!(ShortcutAction::from_id(action.id()), Some(action));
        }
        assert_eq!(
            ShortcutAction::from_id("clear"),
            Some(ShortcutAction::TerminalClear)
        );
        assert_eq!(
            ShortcutAction::from_id("shortcuts"),
            Some(ShortcutAction::OpenShortcuts)
        );
    }
}
