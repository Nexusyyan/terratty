use std::collections::HashSet;

use chrono::Utc;
use gpui_kit::assets::IconName;
use gpui_kit::base::StyledExt;
use gpui_kit::component::Icon;
use gpui_kit::component::input::{Input, InputEvent, InputState, Textarea, TextareaState};
use gpui_kit::{
    App, AppContext, Context, Entity, Focusable, InteractiveElement, IntoElement, ParentElement,
    SharedString, StatefulInteractiveElement, Styled, Subscription, Window, div, img, px,
};
use terratty_core::{
    AuthMethod, HostOs, HostProfile, I18n, ImportedSshHost, Locale, SecretString, ShortcutAction,
    ShortcutBinding, ShortcutCategory, ShortcutPlatform, TagColor, ThemeMode,
    customized_shortcut_count, resolve_action_binding,
};
use terratty_sftp::SftpClient;
use terratty_ssh::{HostKeyDecision, HostKeyPromptRequest};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::assets::{brand_logo_image, render_os_icon};
use crate::state::{SshAuthPromptRequest, UpdateStatus};
use crate::theme::{
    RADIUS_LG, RADIUS_MD, RADIUS_MODAL, RADIUS_PILL, RADIUS_SM, RADIUS_XS, WarmPalette, rgb_hsla,
    rgba_hsla,
};
use crate::workspace::{TopTab, WorkspaceView};

/// Authentication mode picker inside the Host Add/Edit modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthKindSelection {
    Agent,
    PrivateKey,
    Password,
    KeyboardInteractive,
}

pub struct HostEditorModal {
    pub editing_id: Option<Uuid>,
    pub name_input: Entity<InputState>,
    pub hostname_input: Entity<InputState>,
    pub port_input: Entity<InputState>,
    pub username_input: Entity<InputState>,
    pub group_input: Entity<InputState>,
    pub key_path_input: Entity<InputState>,
    pub secret_input: Entity<InputState>,
    pub proxy_jump_input: Entity<InputState>,
    pub notes_input: Entity<InputState>,
    pub tag_color: TagColor,
    pub host_os: HostOs,
    pub existing_tags: Vec<String>,
    pub auth_kind: AuthKindSelection,
    pub forward_agent: bool,
}

pub struct SshImportModal {
    pub entries: Vec<ImportedSshHost>,
    pub selected: HashSet<String>,
    pub error: Option<String>,
}

pub struct CommandPaletteModal {
    pub query_input: Entity<InputState>,
}

/// Functional navigation sections inside the two-column Settings modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsTab {
    Appearance,
    Terminal,
    Shortcuts,
    Vault,
    Automation,
    Updates,
}

impl SettingsTab {
    pub const ALL: [SettingsTab; 6] = [
        SettingsTab::Appearance,
        SettingsTab::Terminal,
        SettingsTab::Shortcuts,
        SettingsTab::Vault,
        SettingsTab::Automation,
        SettingsTab::Updates,
    ];

    pub const fn icon(self) -> IconName {
        match self {
            SettingsTab::Appearance => IconName::Sun,
            SettingsTab::Terminal => IconName::SquareTerminal,
            SettingsTab::Shortcuts => IconName::Keyboard,
            SettingsTab::Vault => IconName::Database,
            SettingsTab::Automation => IconName::Bot,
            SettingsTab::Updates => IconName::ArrowUp,
        }
    }

    pub const fn title_key(self) -> &'static str {
        match self {
            SettingsTab::Appearance => "settings.tab.appearance",
            SettingsTab::Terminal => "settings.tab.terminal",
            SettingsTab::Shortcuts => "settings.tab.shortcuts",
            SettingsTab::Vault => "settings.tab.vault",
            SettingsTab::Automation => "settings.tab.automation",
            SettingsTab::Updates => "settings.tab.updates",
        }
    }

    pub const fn subtitle_key(self) -> &'static str {
        match self {
            SettingsTab::Appearance => "settings.subtitle.appearance",
            SettingsTab::Terminal => "settings.subtitle.terminal",
            SettingsTab::Shortcuts => "settings.subtitle.shortcuts",
            SettingsTab::Vault => "settings.subtitle.vault",
            SettingsTab::Automation => "settings.subtitle.automation",
            SettingsTab::Updates => "settings.subtitle.updates",
        }
    }
}

/// Pending shortcut conflict awaiting user resolution (Swap, Replace, or Cancel).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortcutConflict {
    pub target_action: ShortcutAction,
    pub binding: ShortcutBinding,
    pub conflict_action: ShortcutAction,
}

pub struct SettingsModal {
    pub active_tab: SettingsTab,
    pub font_family_input: Entity<InputState>,
    pub font_size_input: Entity<InputState>,
    pub scrollback_input: Entity<InputState>,
    pub keepalive_input: Entity<InputState>,
    pub shortcuts_search_input: Entity<InputState>,
    pub recording_action: Option<ShortcutAction>,
    pub recording_error: Option<String>,
    pub pending_conflict: Option<ShortcutConflict>,
    pub vault_passphrase_input: Entity<InputState>,
    pub vault_json_input: Entity<InputState>,
    pub status_message: Option<String>,
    _shortcuts_search_sub: Subscription,
}

pub struct HostKeyVerifyModal {
    pub host_pattern: String,
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub mismatch_previous: Option<String>,
    pub responder: Option<oneshot::Sender<HostKeyDecision>>,
}

impl HostKeyVerifyModal {
    pub fn from_request(req: HostKeyPromptRequest) -> Self {
        Self {
            host_pattern: req.challenge.host_pattern,
            key_type: req.challenge.key_type,
            fingerprint_sha256: req.challenge.fingerprint_sha256,
            mismatch_previous: req.challenge.mismatch_previous,
            responder: Some(req.responder),
        }
    }

    pub fn respond(&mut self, decision: HostKeyDecision) {
        if let Some(tx) = self.responder.take() {
            let _ = tx.send(decision);
        }
    }
}

impl Drop for HostKeyVerifyModal {
    fn drop(&mut self) {
        // Default-deny: dismissing or closing the modal never auto-accepts an untrusted host key.
        if let Some(tx) = self.responder.take() {
            let _ = tx.send(HostKeyDecision::Reject);
        }
    }
}

pub enum AuthPromptKind {
    SingleSecret {
        prompt: String,
        input: Entity<InputState>,
        responder: Option<oneshot::Sender<Option<SecretString>>>,
    },
    KeyboardInteractive {
        name: String,
        instructions: String,
        fields: Vec<(String, Entity<InputState>)>,
        responder: Option<oneshot::Sender<Option<Vec<SecretString>>>>,
    },
}

pub struct PassphraseModal {
    pub kind: AuthPromptKind,
}

impl PassphraseModal {
    pub fn from_request(
        req: SshAuthPromptRequest,
        window: &mut Window,
        cx: &mut Context<WorkspaceView>,
    ) -> Self {
        match req {
            SshAuthPromptRequest::Passphrase {
                key_path,
                responder,
            } => {
                let input = cx.new(|cx| {
                    InputState::new(window, cx)
                        .placeholder("Private key passphrase")
                        .masked(true)
                });
                let focus = input.read(cx).focus_handle(cx);
                window.focus(&focus, cx);
                Self {
                    kind: AuthPromptKind::SingleSecret {
                        prompt: format!("Enter passphrase for key {}", key_path.display()),
                        input,
                        responder: Some(responder),
                    },
                }
            }
            SshAuthPromptRequest::Password {
                username,
                host,
                responder,
            } => {
                let input = cx.new(|cx| {
                    InputState::new(window, cx)
                        .placeholder("SSH password")
                        .masked(true)
                });
                let focus = input.read(cx).focus_handle(cx);
                window.focus(&focus, cx);
                Self {
                    kind: AuthPromptKind::SingleSecret {
                        prompt: format!("Enter password for {username}@{host}"),
                        input,
                        responder: Some(responder),
                    },
                }
            }
            SshAuthPromptRequest::KeyboardInteractive {
                challenge,
                responder,
            } => {
                let mut fields = Vec::with_capacity(challenge.prompts.len());
                for p in challenge.prompts {
                    let ph = p.prompt.trim().to_string();
                    let masked = !p.echo;
                    let input = cx.new(|cx| {
                        let st = InputState::new(window, cx).placeholder(ph.clone());
                        if masked { st.masked(true) } else { st }
                    });
                    fields.push((p.prompt, input));
                }
                if let Some((_, first)) = fields.first() {
                    let focus = first.read(cx).focus_handle(cx);
                    window.focus(&focus, cx);
                }
                Self {
                    kind: AuthPromptKind::KeyboardInteractive {
                        name: challenge.name,
                        instructions: challenge.instructions,
                        fields,
                        responder: Some(responder),
                    },
                }
            }
        }
    }

    pub fn submit(&mut self, cx: &App) {
        match &mut self.kind {
            AuthPromptKind::SingleSecret {
                input, responder, ..
            } => {
                let secret = SecretString::new(input.read(cx).value().to_string());
                if let Some(tx) = responder.take() {
                    let _ = tx.send(Some(secret));
                }
            }
            AuthPromptKind::KeyboardInteractive {
                fields, responder, ..
            } => {
                let answers: Vec<SecretString> = fields
                    .iter()
                    .map(|(_, input)| SecretString::new(input.read(cx).value().to_string()))
                    .collect();
                if let Some(tx) = responder.take() {
                    let _ = tx.send(Some(answers));
                }
            }
        }
    }

    pub fn cancel(&mut self) {
        match &mut self.kind {
            AuthPromptKind::SingleSecret { responder, .. } => {
                if let Some(tx) = responder.take() {
                    let _ = tx.send(None);
                }
            }
            AuthPromptKind::KeyboardInteractive { responder, .. } => {
                if let Some(tx) = responder.take() {
                    let _ = tx.send(None);
                }
            }
        }
    }
}

impl Drop for PassphraseModal {
    fn drop(&mut self) {
        self.cancel();
    }
}

pub struct RemoteQuickEditModal {
    pub remote_path: String,
    pub client: SftpClient,
    pub original_content: String,
    pub editor: Entity<TextareaState>,
    pub saving: bool,
    pub error: Option<String>,
    pub status_message: Option<String>,
}

impl RemoteQuickEditModal {
    pub fn new(
        remote_path: String,
        client: SftpClient,
        content: String,
        window: &mut Window,
        cx: &mut Context<WorkspaceView>,
    ) -> Self {
        let initial = content.clone();
        let editor = cx.new(|cx| {
            TextareaState::new(window, cx)
                .default_value(initial)
                .rows(18)
                .soft_wrap(false)
        });
        Self {
            remote_path,
            client,
            original_content: content,
            editor,
            saving: false,
            error: None,
            status_message: None,
        }
    }

    pub fn is_dirty(&self, cx: &App) -> bool {
        self.editor.read(cx).value().as_ref() != self.original_content.as_str()
    }
}

/// Active modal dialog displayed above the workspace (`20px` rounded `04-notion-arc-warm`).
pub enum ActiveModal {
    HostEditor(HostEditorModal),
    SshConfigImport(SshImportModal),
    CommandPalette(CommandPaletteModal),
    Settings(SettingsModal),
    HostKeyVerify(HostKeyVerifyModal),
    Passphrase(PassphraseModal),
    RemoteQuickEdit(RemoteQuickEditModal),
}

impl HostEditorModal {
    pub fn new(
        existing: Option<HostProfile>,
        app_state: &Entity<crate::state::AppState>,
        window: &mut Window,
        cx: &mut Context<WorkspaceView>,
    ) -> Self {
        let i18n = app_state.read(cx).i18n;
        let (
            editing_id,
            name,
            hostname,
            port,
            username,
            group,
            tag_color,
            host_os,
            existing_tags,
            auth_kind,
            key_path,
            proxy,
            forward_agent,
            notes,
        ) = match existing {
            Some(h) => {
                let (auth_kind, key_path) = match &h.auth {
                    AuthMethod::Agent => (AuthKindSelection::Agent, String::new()),
                    AuthMethod::PrivateKey { key_path, .. } => {
                        (AuthKindSelection::PrivateKey, key_path.clone())
                    }
                    AuthMethod::Password { .. } => (AuthKindSelection::Password, String::new()),
                    AuthMethod::KeyboardInteractive => {
                        (AuthKindSelection::KeyboardInteractive, String::new())
                    }
                };
                (
                    Some(h.id),
                    h.name,
                    h.hostname,
                    h.port.to_string(),
                    h.username,
                    h.group_name.unwrap_or_default(),
                    h.tag_color,
                    h.os,
                    h.tags,
                    auth_kind,
                    key_path,
                    h.proxy_jump.join(", "),
                    h.forward_agent,
                    h.notes,
                )
            }
            None => (
                None,
                String::new(),
                String::new(),
                "22".to_string(),
                std::env::var("USER")
                    .or_else(|_| std::env::var("USERNAME"))
                    .unwrap_or_else(|_| "root".to_string()),
                String::new(),
                TagColor::Sage,
                HostOs::Auto,
                Vec::new(),
                AuthKindSelection::Agent,
                "~/.ssh/id_ed25519".to_string(),
                String::new(),
                false,
                String::new(),
            ),
        };

        let name_ph = i18n.t("host.field.name").to_string();
        let host_ph = i18n.t("host.field.hostname").to_string();
        let port_ph = i18n.t("host.field.port").to_string();
        let user_ph = i18n.t("host.field.username").to_string();
        let group_ph = i18n.t("host.field.group").to_string();
        let key_ph = i18n.t("host.field.private_key").to_string();
        let pass_ph = i18n.t("host.field.password").to_string();
        let proxy_ph = i18n.t("host.field.proxy_jump").to_string();
        let notes_ph = i18n.t("host.field.notes").to_string();

        Self {
            editing_id,
            name_input: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(name_ph)
                    .default_value(name)
            }),
            hostname_input: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(host_ph)
                    .default_value(hostname)
            }),
            port_input: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(port_ph)
                    .default_value(port)
            }),
            username_input: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(user_ph)
                    .default_value(username)
            }),
            group_input: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(group_ph)
                    .default_value(group)
            }),
            key_path_input: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(key_ph)
                    .default_value(key_path)
            }),
            secret_input: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(pass_ph)
                    .masked(true)
            }),
            proxy_jump_input: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(proxy_ph)
                    .default_value(proxy)
            }),
            notes_input: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(notes_ph)
                    .default_value(notes)
            }),
            tag_color,
            host_os,
            existing_tags,
            auth_kind,
            forward_agent,
        }
    }

    pub fn build_profile_and_secret(
        &self,
        cx: &App,
    ) -> Option<(HostProfile, Option<(String, SecretString)>)> {
        let hostname = self.hostname_input.read(cx).value().trim().to_string();
        if hostname.is_empty() {
            return None;
        }
        let name = self.name_input.read(cx).value().trim().to_string();
        let name = if name.is_empty() {
            hostname.clone()
        } else {
            name
        };
        let port = self
            .port_input
            .read(cx)
            .value()
            .trim()
            .parse::<u16>()
            .unwrap_or(22);
        let username = self.username_input.read(cx).value().trim().to_string();
        let username = if username.is_empty() {
            "root".to_string()
        } else {
            username
        };
        let group_raw = self.group_input.read(cx).value().trim().to_string();
        let proxy_jump: Vec<String> = self
            .proxy_jump_input
            .read(cx)
            .value()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let secret_val = self.secret_input.read(cx).value().to_string();
        let key_path = self.key_path_input.read(cx).value().trim().to_string();
        let notes = self.notes_input.read(cx).value().to_string();

        let id = self.editing_id.unwrap_or_else(Uuid::new_v4);
        let now = Utc::now();
        let mut tags: Vec<String> = self
            .existing_tags
            .iter()
            .filter(|t| {
                let trimmed = t.trim();
                !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("other")
            })
            .cloned()
            .collect();
        if self.tag_color != TagColor::Gray {
            let cat = self.tag_color.default_category();
            if !tags.iter().any(|t| t.eq_ignore_ascii_case(cat)) {
                tags.insert(0, cat.to_string());
            }
        }
        let mut profile = HostProfile {
            id,
            name,
            hostname,
            port,
            username,
            group_id: None,
            group_name: (!group_raw.is_empty()).then_some(group_raw),
            tag_color: self.tag_color,
            os: self.host_os,
            tags,
            auth: AuthMethod::Agent,
            proxy_jump,
            forward_agent: self.forward_agent,
            keepalive_secs: Some(30),
            notes,
            created_at: now,
            updated_at: now,
        };

        let mut secret_to_store = None;
        profile.auth = match self.auth_kind {
            AuthKindSelection::Agent => AuthMethod::Agent,
            AuthKindSelection::PrivateKey => {
                let passphrase_key = if !secret_val.is_empty() {
                    let k = profile.passphrase_secret_key();
                    secret_to_store = Some((k.clone(), SecretString::new(secret_val)));
                    Some(k)
                } else {
                    None
                };
                AuthMethod::PrivateKey {
                    key_path,
                    passphrase_secret_key: passphrase_key,
                }
            }
            AuthKindSelection::Password => {
                let k = profile.password_secret_key();
                if !secret_val.is_empty() {
                    secret_to_store = Some((k.clone(), SecretString::new(secret_val)));
                }
                AuthMethod::Password { secret_key: k }
            }
            AuthKindSelection::KeyboardInteractive => AuthMethod::KeyboardInteractive,
        };

        Some((profile, secret_to_store))
    }
}

impl SshImportModal {
    pub fn load_default() -> Self {
        match terratty_core::parse_default_ssh_config() {
            Ok(entries) => {
                let selected = entries.iter().map(|e| e.alias.clone()).collect();
                Self {
                    entries,
                    selected,
                    error: None,
                }
            }
            Err(err) => Self {
                entries: Vec::new(),
                selected: HashSet::new(),
                error: Some(err.to_string()),
            },
        }
    }
}

impl SettingsModal {
    pub fn new_with_tab(
        active_tab: SettingsTab,
        app_state: &Entity<crate::state::AppState>,
        window: &mut Window,
        cx: &mut Context<WorkspaceView>,
    ) -> Self {
        let state = app_state.read(cx);
        let settings = state.settings.clone();
        let i18n = state.i18n;
        let pass_ph = i18n.t("settings.vault_passphrase").to_string();
        let json_ph = i18n.t("settings.vault_json_placeholder").to_string();
        let shortcuts_search_ph = i18n.t("shortcuts.search_placeholder").to_string();
        let shortcuts_search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder(shortcuts_search_ph));
        let shortcuts_search_sub = cx.subscribe_in(
            &shortcuts_search_input,
            window,
            |this, _input, event: &InputEvent, _window, cx| match event {
                InputEvent::Change => cx.notify(),
                InputEvent::Focus => {
                    if let Some(ActiveModal::Settings(m)) = this.active_modal.as_mut()
                        && m.recording_action.is_some()
                    {
                        m.recording_action = None;
                        m.recording_error = None;
                        cx.notify();
                    }
                }
                _ => {}
            },
        );

        Self {
            active_tab,
            font_family_input: cx
                .new(|cx| InputState::new(window, cx).default_value(settings.terminal_font_family)),
            font_size_input: cx.new(|cx| {
                InputState::new(window, cx)
                    .default_value(format!("{:.1}", settings.terminal_font_size))
            }),
            scrollback_input: cx.new(|cx| {
                InputState::new(window, cx).default_value(settings.scrollback_lines.to_string())
            }),
            keepalive_input: cx.new(|cx| {
                InputState::new(window, cx)
                    .default_value(settings.default_keepalive_secs.to_string())
            }),
            shortcuts_search_input,
            recording_action: None,
            recording_error: None,
            pending_conflict: None,
            vault_passphrase_input: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(pass_ph)
                    .masked(true)
            }),
            vault_json_input: cx.new(|cx| InputState::new(window, cx).placeholder(json_ph)),
            status_message: None,
            _shortcuts_search_sub: shortcuts_search_sub,
        }
    }
}

/// Render whichever modal is currently active above the workspace scrim.
pub fn render_active_modal(
    workspace: &WorkspaceView,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> Option<impl IntoElement> {
    let modal = workspace.active_modal.as_ref()?;
    let content = match modal {
        ActiveModal::HostEditor(m) => {
            render_host_editor(workspace, m, palette, cx).into_any_element()
        }
        ActiveModal::SshConfigImport(m) => {
            render_ssh_import(workspace, m, palette, cx).into_any_element()
        }
        ActiveModal::CommandPalette(m) => {
            render_command_palette(workspace, m, palette, cx).into_any_element()
        }
        ActiveModal::Settings(m) => render_settings(workspace, m, palette, cx).into_any_element(),
        ActiveModal::HostKeyVerify(m) => {
            render_host_key_verify(workspace, m, palette, cx).into_any_element()
        }
        ActiveModal::Passphrase(m) => {
            render_passphrase(workspace, m, palette, cx).into_any_element()
        }
        ActiveModal::RemoteQuickEdit(m) => {
            render_remote_quick_edit(workspace, m, palette, cx).into_any_element()
        }
    };

    Some(
        div()
            .id("modal-scrim")
            .absolute()
            .top_0()
            .left_0()
            .size_full()
            .bg(rgba_hsla(palette.scrim))
            .flex()
            .items_center()
            .justify_center()
            .on_click(cx.listener(|this, _, window, cx| {
                this.dismiss_active_modal(window, cx);
            }))
            .child(
                div()
                    .id("modal-dialog-surface")
                    .on_click(cx.listener(|_, _, _, cx| {
                        cx.stop_propagation();
                    }))
                    .child(content),
            ),
    )
}

fn modal_shell(
    title: String,
    icon: IconName,
    icon_color: TagColor,
    width: f32,
    palette: WarmPalette,
    on_close: impl Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
) -> gpui_kit::Div {
    let (tile_bg, tile_fg) = palette.tag_pair_hsla(icon_color);
    div()
        .w(px(width))
        .max_h(px(804.0))
        .rounded(px(RADIUS_MODAL))
        .bg(rgb_hsla(palette.bg_surface))
        .border_1()
        .border_color(rgba_hsla(palette.border_strong))
        .shadow(palette.modal_shadow())
        .p(px(16.0))
        .flex()
        .flex_col()
        .gap(px(10.0))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(12.0))
                        .child(
                            div()
                                .w(px(38.0))
                                .h(px(38.0))
                                .rounded(px(RADIUS_MD))
                                .bg(tile_bg)
                                .text_color(tile_fg)
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(Icon::new(icon)),
                        )
                        .child(
                            div()
                                .text_size(px(17.0))
                                .font_semibold()
                                .text_color(rgb_hsla(palette.text_primary))
                                .child(SharedString::from(title)),
                        ),
                )
                .child(
                    div()
                        .id("modal-close-x")
                        .cursor_pointer()
                        .p(px(6.0))
                        .rounded(px(RADIUS_SM))
                        .text_color(rgb_hsla(palette.text_secondary))
                        .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
                        .on_click(on_close)
                        .child(Icon::new(IconName::Close)),
                ),
        )
}

fn render_host_editor(
    workspace: &WorkspaceView,
    modal: &HostEditorModal,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement {
    let i18n = workspace.app_state.read(cx).i18n;
    let title = if modal.editing_id.is_some() {
        i18n.t("host.modal.edit_title").to_string()
    } else {
        i18n.t("host.modal.add_title").to_string()
    };
    let save_label = i18n.t("common.save").to_string();
    let cancel_label = i18n.t("common.cancel").to_string();
    let tag_label = i18n.t("host.field.tag_color").to_string();
    let os_label = i18n.t("host.field.os").to_string();
    let os_auto_label = i18n.t("host.os.auto").to_string();
    let auth_label = i18n.t("host.field.auth_method").to_string();

    let mut os_strip = div().flex().flex_wrap().gap(px(5.0));
    for os in HostOs::ALL {
        let active = modal.host_os == os;
        let label = if os == HostOs::Auto {
            os_auto_label.clone()
        } else {
            os.display_name().to_string()
        };
        let icon_color = if active {
            rgb_hsla(palette.accent_text)
        } else {
            let (_, fg) = palette.tag_pair_hsla(os.accent_tag_color());
            fg
        };
        let icon_el = if os == HostOs::Auto {
            Icon::new(IconName::Cpu)
                .w(px(13.0))
                .h(px(13.0))
                .text_color(icon_color)
                .into_any_element()
        } else {
            render_os_icon(os, IconName::Server, 13.0, icon_color)
        };
        os_strip = os_strip.child(
            div()
                .id(("host-os-pick", os as usize))
                .cursor_pointer()
                .px(px(8.0))
                .py(px(3.5))
                .rounded(px(RADIUS_PILL))
                .bg(if active {
                    rgb_hsla(palette.bg_selected)
                } else {
                    rgb_hsla(palette.bg_subtle)
                })
                .border_1()
                .border_color(if active {
                    rgba_hsla(palette.accent_border)
                } else {
                    rgba_hsla(palette.border_subtle)
                })
                .flex()
                .items_center()
                .gap(px(5.0))
                .text_xs()
                .text_color(if active {
                    rgb_hsla(palette.accent_text)
                } else {
                    rgb_hsla(palette.text_secondary)
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Some(ActiveModal::HostEditor(m)) = this.active_modal.as_mut() {
                        m.host_os = os;
                        cx.notify();
                    }
                }))
                .child(icon_el)
                .child(SharedString::from(label)),
        );
    }

    let mut swatches = div().flex().flex_wrap().gap(px(6.0));
    for color in TagColor::ALL {
        let (bg, fg) = palette.tag_pair_hsla(color);
        let active = modal.tag_color == color;
        let key = format!("host.tag.{}", color.default_category());
        let label = i18n.t(&key).to_string();
        swatches = swatches.child(
            div()
                .id(("host-tag-swatch", color as usize))
                .cursor_pointer()
                .px(px(9.0))
                .py(px(3.0))
                .rounded(px(RADIUS_PILL))
                .bg(bg)
                .text_color(fg)
                .border_1()
                .border_color(if active {
                    rgb_hsla(palette.accent)
                } else {
                    rgba_hsla(palette.border_subtle)
                })
                .text_xs()
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Some(ActiveModal::HostEditor(m)) = this.active_modal.as_mut() {
                        m.tag_color = color;
                        cx.notify();
                    }
                }))
                .child(SharedString::from(label)),
        );
    }

    let auth_options = [
        (AuthKindSelection::Agent, i18n.t("host.auth.agent")),
        (
            AuthKindSelection::PrivateKey,
            i18n.t("host.auth.private_key"),
        ),
        (AuthKindSelection::Password, i18n.t("host.auth.password")),
        (
            AuthKindSelection::KeyboardInteractive,
            i18n.t("host.auth.keyboard_interactive"),
        ),
    ];
    let mut auth_strip = div().flex().flex_wrap().gap(px(6.0));
    for (kind, label) in auth_options {
        let active = modal.auth_kind == kind;
        auth_strip = auth_strip.child(
            div()
                .id(("host-auth-kind", kind as usize))
                .cursor_pointer()
                .px(px(9.0))
                .py(px(4.0))
                .rounded(px(RADIUS_PILL))
                .bg(if active {
                    rgb_hsla(palette.bg_selected)
                } else {
                    rgb_hsla(palette.bg_subtle)
                })
                .border_1()
                .border_color(if active {
                    rgba_hsla(palette.accent_border)
                } else {
                    rgba_hsla(palette.border_subtle)
                })
                .text_xs()
                .text_color(if active {
                    rgb_hsla(palette.accent_text)
                } else {
                    rgb_hsla(palette.text_secondary)
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Some(ActiveModal::HostEditor(m)) = this.active_modal.as_mut() {
                        m.auth_kind = kind;
                        cx.notify();
                    }
                }))
                .child(SharedString::from(label.to_string())),
        );
    }

    let mut form = div()
        .id("host-editor-scroll")
        .flex()
        .flex_col()
        .gap(px(8.0))
        .max_h(px(560.0))
        .overflow_y_scroll()
        .child(Input::new(&modal.name_input))
        .child(
            div()
                .flex()
                .gap(px(8.0))
                .child(div().flex_1().child(Input::new(&modal.hostname_input)))
                .child(div().w(px(90.0)).child(Input::new(&modal.port_input))),
        )
        .child(
            div()
                .flex()
                .gap(px(8.0))
                .child(div().flex_1().child(Input::new(&modal.username_input)))
                .child(div().flex_1().child(Input::new(&modal.group_input))),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgb_hsla(palette.text_muted))
                .child(SharedString::from(os_label)),
        )
        .child(os_strip)
        .child(
            div()
                .text_xs()
                .text_color(rgb_hsla(palette.text_muted))
                .child(SharedString::from(tag_label)),
        )
        .child(swatches)
        .child(
            div()
                .text_xs()
                .text_color(rgb_hsla(palette.text_muted))
                .child(SharedString::from(auth_label)),
        )
        .child(auth_strip);

    if modal.auth_kind == AuthKindSelection::PrivateKey {
        form = form.child(Input::new(&modal.key_path_input));
    }
    if matches!(
        modal.auth_kind,
        AuthKindSelection::PrivateKey | AuthKindSelection::Password
    ) {
        form = form.child(Input::new(&modal.secret_input));
    }
    form = form
        .child(Input::new(&modal.proxy_jump_input))
        .child(Input::new(&modal.notes_input));

    modal_shell(
        title,
        IconName::Server,
        modal.tag_color,
        520.0,
        palette,
        cx.listener(|this, _, _, cx| {
            this.active_modal = None;
            cx.notify();
        }),
    )
    .child(form)
    .child(
        div()
            .flex()
            .justify_end()
            .gap(px(8.0))
            .child(modal_secondary_btn(
                "host-modal-cancel",
                cancel_label,
                palette,
                cx.listener(|this, _, _, cx| {
                    this.active_modal = None;
                    cx.notify();
                }),
            ))
            .child(modal_primary_btn(
                "host-modal-save",
                save_label,
                palette,
                cx.listener(|this, _, _, cx| {
                    this.save_host_editor_modal(cx);
                }),
            )),
    )
}

fn render_ssh_import(
    workspace: &WorkspaceView,
    modal: &SshImportModal,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement {
    let i18n = workspace.app_state.read(cx).i18n;
    let title = i18n.t("ssh_import.title").to_string();
    let subtitle = i18n.t("ssh_import.subtitle").to_string();
    let empty_msg = i18n.t("ssh_import.empty").to_string();
    let select_all_label = i18n.t("ssh_import.select_all").to_string();
    let import_label = format!(
        "{} ({})",
        i18n.t("ssh_import.import_selected"),
        modal.selected.len()
    );
    let cancel_label = i18n.t("common.cancel").to_string();

    let mut list = div()
        .id("ssh-import-list")
        .flex()
        .flex_col()
        .max_h(px(320.0))
        .overflow_y_scroll()
        .gap(px(6.0));

    if let Some(ref err) = modal.error {
        list = list.child(
            div()
                .p(px(10.0))
                .rounded(px(RADIUS_MD))
                .bg(rgb_hsla(palette.danger_soft))
                .text_xs()
                .text_color(rgb_hsla(palette.danger))
                .child(SharedString::from(err.clone())),
        );
    } else if modal.entries.is_empty() {
        list = list.child(
            div()
                .p(px(14.0))
                .text_xs()
                .text_color(rgb_hsla(palette.text_muted))
                .child(SharedString::from(empty_msg)),
        );
    } else {
        for (idx, entry) in modal.entries.iter().enumerate() {
            let checked = modal.selected.contains(&entry.alias);
            let alias = entry.alias.clone();
            let detail = format!(
                "{}  |  {} forwards",
                entry.profile.endpoint_display(),
                entry.forwards.len()
            );
            list = list.child(
                div()
                    .id(("ssh-import-row", idx))
                    .cursor_pointer()
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(RADIUS_MD))
                    .bg(if checked {
                        rgb_hsla(palette.bg_selected)
                    } else {
                        rgb_hsla(palette.bg_subtle)
                    })
                    .border_1()
                    .border_color(if checked {
                        rgba_hsla(palette.accent_border)
                    } else {
                        rgba_hsla(palette.border_subtle)
                    })
                    .flex()
                    .items_center()
                    .justify_between()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(ActiveModal::SshConfigImport(m)) = this.active_modal.as_mut() {
                            if !m.selected.remove(&alias) {
                                m.selected.insert(alias.clone());
                            }
                            cx.notify();
                        }
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .font_semibold()
                                    .text_color(rgb_hsla(palette.text_primary))
                                    .child(SharedString::from(entry.alias.clone())),
                            )
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(rgb_hsla(palette.text_muted))
                                    .child(SharedString::from(detail)),
                            ),
                    )
                    .child(Icon::new(if checked {
                        IconName::CircleCheck
                    } else {
                        IconName::Square
                    })),
            );
        }
    }

    modal_shell(
        title,
        IconName::Download,
        TagColor::Sky,
        540.0,
        palette,
        cx.listener(|this, _, _, cx| {
            this.active_modal = None;
            cx.notify();
        }),
    )
    .child(
        div()
            .text_xs()
            .text_color(rgb_hsla(palette.text_secondary))
            .child(SharedString::from(subtitle)),
    )
    .child(list)
    .child(
        div()
            .flex()
            .items_center()
            .justify_between()
            .child(modal_secondary_btn(
                "ssh-import-select-all",
                select_all_label,
                palette,
                cx.listener(|this, _, _, cx| {
                    if let Some(ActiveModal::SshConfigImport(m)) = this.active_modal.as_mut() {
                        m.selected = m.entries.iter().map(|e| e.alias.clone()).collect();
                        cx.notify();
                    }
                }),
            ))
            .child(
                div()
                    .flex()
                    .gap(px(8.0))
                    .child(modal_secondary_btn(
                        "ssh-import-cancel",
                        cancel_label,
                        palette,
                        cx.listener(|this, _, _, cx| {
                            this.active_modal = None;
                            cx.notify();
                        }),
                    ))
                    .child(modal_primary_btn(
                        "ssh-import-confirm",
                        import_label,
                        palette,
                        cx.listener(|this, _, _, cx| {
                            this.confirm_ssh_import_modal(cx);
                        }),
                    )),
            ),
    )
}

fn render_command_palette(
    workspace: &WorkspaceView,
    modal: &CommandPaletteModal,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement {
    let state = workspace.app_state.read(cx);
    let i18n = state.i18n;
    let query = modal
        .query_input
        .read(cx)
        .value()
        .trim()
        .to_ascii_lowercase();

    let title = i18n.t("palette.title").to_string();
    let hosts_sec = i18n.t("palette.hosts_section").to_string();
    let actions_sec = i18n.t("palette.actions_section").to_string();
    let new_local_label = i18n.t("chrome.new_local_tab").to_string();
    let ssh_progress_label = i18n.t("ssh_progress.open_window").to_string();
    let settings_label = i18n.t("chrome.settings").to_string();
    let import_label = i18n.t("sidebar.import_ssh_config").to_string();

    let matching_hosts: Vec<HostProfile> = state
        .hosts
        .iter()
        .filter(|h| {
            query.is_empty()
                || h.name.to_ascii_lowercase().contains(&query)
                || h.hostname.to_ascii_lowercase().contains(&query)
                || h.username.to_ascii_lowercase().contains(&query)
        })
        .take(8)
        .cloned()
        .collect();

    let matching_scripts: Vec<terratty_core::QuickScript> = state
        .scripts
        .iter()
        .filter(|s| {
            query.is_empty()
                || s.name.to_ascii_lowercase().contains(&query)
                || s.category.to_ascii_lowercase().contains(&query)
                || s.body.to_ascii_lowercase().contains(&query)
        })
        .take(5)
        .cloned()
        .collect();
    let scripts_sec = i18n.t("scripts.title").to_string();

    let mut items = div()
        .id("palette-items-scroll")
        .flex()
        .flex_col()
        .max_h(px(340.0))
        .overflow_y_scroll()
        .gap(px(4.0));

    // Direct `user@host` quick-connect row if the user typed an `@` address.
    if let Some((u, h)) = query.split_once('@')
        && !u.is_empty()
        && !h.is_empty()
    {
        let quick_profile = HostProfile::new(h, h, u);
        let label = format!("Connect {u}@{h}");
        items = items.child(palette_row(
            "palette-direct-ssh",
            IconName::Zap,
            TagColor::Peach,
            label,
            "SSH Quick Connect".to_string(),
            palette,
            cx.listener(move |this, _, window, cx| {
                this.active_modal = None;
                this.connect_host(quick_profile.clone(), window, cx);
            }),
        ));
    }

    if !matching_hosts.is_empty() {
        items = items.child(
            div()
                .mt(px(4.0))
                .text_xs()
                .text_color(rgb_hsla(palette.text_muted))
                .child(SharedString::from(hosts_sec)),
        );
        for host in matching_hosts {
            let h_id = host.id;
            let ep = host.endpoint_display();
            let color = host.tag_color;
            let h_clone = host.clone();
            items = items.child(palette_row(
                ("palette-host", h_id.as_u128() as usize),
                IconName::Server,
                color,
                host.name,
                ep,
                palette,
                cx.listener(move |this, _, window, cx| {
                    this.active_modal = None;
                    this.connect_host(h_clone.clone(), window, cx);
                }),
            ));
        }
    }

    if !matching_scripts.is_empty() {
        items = items.child(
            div()
                .mt(px(6.0))
                .text_xs()
                .text_color(rgb_hsla(palette.text_muted))
                .child(SharedString::from(scripts_sec)),
        );
        for script in matching_scripts {
            let s_id = script.id;
            let cat = script.category.clone();
            let color = TagColor::for_category(&cat);
            let s_clone = script.clone();
            items = items.child(palette_row(
                ("palette-script", s_id.as_u128() as usize),
                IconName::FileCode,
                color,
                script.name,
                cat,
                palette,
                cx.listener(move |this, _, window, cx| {
                    this.active_modal = None;
                    this.run_script_from_palette(s_clone.clone(), window, cx);
                }),
            ));
        }
    }

    let footer_hint = i18n.t("palette.footer_hint").to_string();
    let sftp_label = i18n.t("sftp.title").to_string();
    let monitor_label = i18n.t("monitor.title").to_string();
    let clear_terminal_label = i18n.t("shortcuts.action.terminal_clear").to_string();
    let shortcuts_label = i18n.t("shortcuts.action.open_shortcuts").to_string();
    #[cfg(target_os = "windows")]
    let new_admin_label = i18n.t("chrome.new_admin_tab").to_string();
    let wsl_distros = state.wsl_distros.clone();
    let new_local_shortcut = state
        .settings
        .shortcut_label(ShortcutAction::NewLocalTab)
        .unwrap_or_default();
    #[cfg(target_os = "windows")]
    let new_admin_shortcut = state
        .settings
        .shortcut_label(ShortcutAction::NewAdminTab)
        .unwrap_or_default();
    let new_wsl_shortcut = state
        .settings
        .shortcut_label(ShortcutAction::NewWslTab)
        .unwrap_or_default();
    let clear_terminal_shortcut = state
        .settings
        .shortcut_label(ShortcutAction::TerminalClear)
        .unwrap_or_default();
    let import_ssh_shortcut = state
        .settings
        .shortcut_label(ShortcutAction::ImportSshConfig)
        .unwrap_or_else(|| "~/.ssh/config".to_string());
    let shortcuts_shortcut = state
        .settings
        .shortcut_label(ShortcutAction::OpenShortcuts)
        .unwrap_or_default();
    let settings_shortcut = state
        .settings
        .shortcut_label(ShortcutAction::OpenSettings)
        .unwrap_or_default();
    let is_terminal_tab = matches!(workspace.active_tab, TopTab::Terminal(_));

    items = items
        .child(
            div()
                .mt(px(6.0))
                .text_xs()
                .text_color(rgb_hsla(palette.text_muted))
                .child(SharedString::from(actions_sec)),
        )
        .child(palette_row(
            "palette-new-local",
            IconName::SquareTerminal,
            TagColor::Sand,
            new_local_label,
            new_local_shortcut,
            palette,
            cx.listener(|this, _, window, cx| {
                this.active_modal = None;
                this.open_local_terminal(window, cx);
            }),
        ));

    #[cfg(target_os = "windows")]
    {
        items = items.child(palette_row(
            "palette-new-admin-local",
            IconName::Shield,
            TagColor::Peach,
            new_admin_label,
            new_admin_shortcut,
            palette,
            cx.listener(|this, _, window, cx| {
                this.active_modal = None;
                this.open_admin_local_terminal(window, cx);
            }),
        ));
    }

    for (idx, distro) in wsl_distros.iter().enumerate() {
        let distro_name = distro.name.clone();
        let distro_lower = distro_name.to_ascii_lowercase();
        if !query.is_empty() && !distro_lower.contains(&query) && !"wsl".contains(&query) {
            continue;
        }
        let secondary = if (distro.is_default || idx == 0) && !new_wsl_shortcut.is_empty() {
            new_wsl_shortcut.clone()
        } else {
            format!("WSL {}", distro.version)
        };
        let distro_for_click = distro_name.clone();
        items = items.child(palette_row(
            ("palette-new-wsl", idx),
            IconName::SquareTerminal,
            TagColor::Sage,
            format!("WSL ({distro_name})"),
            secondary,
            palette,
            cx.listener(move |this, _, window, cx| {
                this.active_modal = None;
                this.open_wsl_terminal(Some(distro_for_click.clone()), window, cx);
            }),
        ));
    }

    if is_terminal_tab {
        items = items.child(palette_row(
            "palette-clear-terminal",
            IconName::Eraser,
            TagColor::Sand,
            clear_terminal_label,
            clear_terminal_shortcut,
            palette,
            cx.listener(|this, _, window, cx| {
                this.active_modal = None;
                this.clear_active_terminal(window, cx);
            }),
        ));
    }

    items = items
        .child(palette_row(
            "palette-toggle-sftp",
            IconName::Folder,
            TagColor::Sky,
            sftp_label,
            "SFTP".to_string(),
            palette,
            cx.listener(|this, _, window, cx| {
                this.active_modal = None;
                this.toggle_sftp_panel(window, cx);
            }),
        ))
        .child(palette_row(
            "palette-open-ssh-progress",
            IconName::Activity,
            TagColor::Peach,
            ssh_progress_label,
            "SSH".to_string(),
            palette,
            cx.listener(|this, _, window, cx| {
                this.active_modal = None;
                this.open_ssh_progress_window(None, window, cx);
            }),
        ))
        .child(palette_row(
            "palette-toggle-monitor",
            IconName::Activity,
            TagColor::Sage,
            monitor_label,
            "Monitor".to_string(),
            palette,
            cx.listener(|this, _, window, cx| {
                this.active_modal = None;
                this.toggle_monitor_panel(window, cx);
            }),
        ))
        .child(palette_row(
            "palette-import-ssh",
            IconName::Download,
            TagColor::Lilac,
            import_label,
            import_ssh_shortcut,
            palette,
            cx.listener(|this, _, window, cx| {
                this.open_ssh_import_modal(window, cx);
            }),
        ))
        .child(palette_row(
            "palette-shortcuts",
            IconName::Keyboard,
            TagColor::Butter,
            shortcuts_label,
            shortcuts_shortcut,
            palette,
            cx.listener(|this, _, window, cx| {
                this.open_settings_modal_tab(SettingsTab::Shortcuts, window, cx);
            }),
        ))
        .child(palette_row(
            "palette-settings",
            IconName::Settings,
            TagColor::Gray,
            settings_label,
            settings_shortcut,
            palette,
            cx.listener(|this, _, window, cx| {
                this.open_settings_modal(window, cx);
            }),
        ));

    modal_shell(
        title,
        IconName::Command,
        TagColor::Peach,
        540.0,
        palette,
        cx.listener(|this, _, _, cx| {
            this.active_modal = None;
            cx.notify();
        }),
    )
    .child(Input::new(&modal.query_input))
    .child(items)
    .child(
        div()
            .pt(px(8.0))
            .border_t_1()
            .border_color(rgba_hsla(palette.border_subtle))
            .text_xs()
            .text_color(rgb_hsla(palette.text_muted))
            .child(SharedString::from(footer_hint)),
    )
}

fn palette_row(
    id: impl Into<gpui_kit::ElementId>,
    icon: IconName,
    color: TagColor,
    primary: String,
    secondary: String,
    palette: WarmPalette,
    on_click: impl Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let (bg, fg) = palette.tag_pair_hsla(color);
    div()
        .id(id)
        .cursor_pointer()
        .px(px(12.0))
        .py(px(9.0))
        .rounded(px(RADIUS_MD))
        .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
        .flex()
        .items_center()
        .justify_between()
        .on_click(on_click)
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(10.0))
                .child(
                    div()
                        .w(px(28.0))
                        .h(px(28.0))
                        .rounded(px(RADIUS_SM))
                        .bg(bg)
                        .text_color(fg)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(Icon::new(icon).w(px(15.0)).h(px(15.0))),
                )
                .child(
                    div()
                        .text_size(px(14.0))
                        .font_medium()
                        .text_color(rgb_hsla(palette.text_primary))
                        .child(SharedString::from(primary)),
                ),
        )
        .child(
            div()
                .text_size(px(12.5))
                .text_color(rgb_hsla(palette.text_muted))
                .child(SharedString::from(secondary)),
        )
}

fn render_settings(
    workspace: &WorkspaceView,
    modal: &SettingsModal,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement {
    let state = workspace.app_state.read(cx);
    let i18n = state.i18n;
    let settings = state.settings.clone();
    let update_status = state.update_status.clone();
    let rss_badge = state.rss_compact();

    let modal_title = i18n.t("settings.title").to_string();
    let save_label = i18n.t("common.save").to_string();
    let close_label = i18n.t("common.close").to_string();
    let active_tab = modal.active_tab;
    let section_title = i18n.t(active_tab.title_key()).to_string();
    let section_subtitle = i18n.t(active_tab.subtitle_key()).to_string();
    let has_update_badge = matches!(
        update_status,
        UpdateStatus::Available(_) | UpdateStatus::ReadyToInstall(_)
    );

    let (tile_bg, tile_fg) = palette.tag_pair_hsla(TagColor::Sand);

    // Left category navigation rail
    let mut nav_list = div().flex().flex_col().gap(px(4.0)).px(px(10.0)).flex_1();
    for tab in SettingsTab::ALL {
        let is_active = tab == active_tab;
        let label = i18n.t(tab.title_key()).to_string();
        let show_dot = tab == SettingsTab::Updates && has_update_badge;
        let mut item = div()
            .id(("settings-nav-tab", tab as usize))
            .cursor_pointer()
            .px(px(12.0))
            .py(px(9.5))
            .rounded(px(RADIUS_MD))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.0))
            .bg(if is_active {
                rgb_hsla(palette.bg_selected)
            } else {
                rgb_hsla(palette.bg_chrome)
            })
            .text_color(if is_active {
                rgb_hsla(palette.accent_text)
            } else {
                rgb_hsla(palette.text_secondary)
            })
            .hover(|s| {
                s.bg(if is_active {
                    rgb_hsla(palette.bg_selected)
                } else {
                    rgba_hsla(palette.bg_hover)
                })
                .text_color(if is_active {
                    rgb_hsla(palette.accent_text)
                } else {
                    rgb_hsla(palette.text_primary)
                })
            })
            .on_click(cx.listener(move |this, _, _, cx| {
                if let Some(ActiveModal::Settings(m)) = this.active_modal.as_mut() {
                    m.active_tab = tab;
                    if tab != SettingsTab::Shortcuts {
                        m.recording_action = None;
                        m.recording_error = None;
                        m.pending_conflict = None;
                    }
                    cx.notify();
                }
            }))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .min_w_0()
                    .child(Icon::new(tab.icon()).w(px(16.0)).h(px(16.0)))
                    .child(
                        div()
                            .text_size(px(13.5))
                            .truncate()
                            .child(SharedString::from(label)),
                    ),
            )
            .children(show_dot.then(|| {
                div()
                    .w(px(7.0))
                    .h(px(7.0))
                    .flex_shrink_0()
                    .rounded(px(RADIUS_PILL))
                    .bg(rgb_hsla(palette.accent))
            }));
        if is_active {
            item = item.font_semibold();
        } else {
            item = item.font_medium();
        }
        nav_list = nav_list.child(item);
    }

    let left_rail = div()
        .w(px(208.0))
        .flex_shrink_0()
        .h_full()
        .rounded_tl(px(RADIUS_MODAL - 1.0))
        .rounded_bl(px(RADIUS_MODAL - 1.0))
        .bg(rgb_hsla(palette.bg_chrome))
        .border_r_1()
        .border_color(rgba_hsla(palette.border_subtle))
        .flex()
        .flex_col()
        .child(
            div()
                .px(px(16.0))
                .pt(px(18.0))
                .pb(px(14.0))
                .flex()
                .items_center()
                .gap(px(10.0))
                .child(
                    div()
                        .w(px(32.0))
                        .h(px(32.0))
                        .rounded(px(RADIUS_MD))
                        .bg(tile_bg)
                        .text_color(tile_fg)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(Icon::new(IconName::Settings).w(px(16.0)).h(px(16.0))),
                )
                .child(
                    div()
                        .text_size(px(16.0))
                        .font_semibold()
                        .text_color(rgb_hsla(palette.text_primary))
                        .child(SharedString::from(modal_title)),
                ),
        )
        .child(nav_list)
        .child(
            div()
                .px(px(18.0))
                .py(px(14.0))
                .border_t_1()
                .border_color(rgba_hsla(palette.border_subtle))
                .text_size(px(12.0))
                .text_color(rgb_hsla(palette.text_muted))
                .child(format!("TerraTTY v{}", env!("CARGO_PKG_VERSION"))),
        );

    // Right active section body with generous breathing room.
    // Shortcuts uses a pinned search/status header above its own scrollable list so recording
    // hints and conflict-resolution banners never scroll out of view.
    let section_content: gpui_kit::AnyElement = if active_tab == SettingsTab::Shortcuts {
        render_settings_shortcuts_pane(modal, &settings.keybindings, i18n, palette, cx)
            .into_any_element()
    } else {
        let mut section_body = div()
            .id("settings-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .px(px(26.0))
            .py(px(20.0))
            .flex()
            .flex_col()
            .gap(px(16.0));

        match active_tab {
            SettingsTab::Appearance => {
                let theme_label = i18n.t("settings.theme").to_string();
                let dark_canvas_label = i18n.t("settings.dark_terminal_canvas").to_string();
                let dark_canvas_desc = i18n.t("settings.dark_terminal_desc").to_string();
                let locale_label = i18n.t("settings.locale").to_string();

                section_body = section_body
                    .child(
                        div()
                            .p(px(16.0))
                            .rounded(px(RADIUS_LG))
                            .bg(rgb_hsla(palette.bg_subtle))
                            .border_1()
                            .border_color(rgba_hsla(palette.border_subtle))
                            .flex()
                            .flex_col()
                            .gap(px(14.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(12.0))
                                    .child(
                                        div()
                                            .text_size(px(14.0))
                                            .font_medium()
                                            .text_color(rgb_hsla(palette.text_primary))
                                            .child(SharedString::from(theme_label)),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .gap(px(6.0))
                                            .child(setting_pill(
                                                "set-theme-sys",
                                                i18n.t("chrome.theme_system").to_string(),
                                                settings.theme == ThemeMode::System,
                                                palette,
                                                cx.listener(|this, _, window, cx| {
                                                    this.set_theme_mode(
                                                        ThemeMode::System,
                                                        window,
                                                        cx,
                                                    );
                                                }),
                                            ))
                                            .child(setting_pill(
                                                "set-theme-light",
                                                i18n.t("chrome.theme_light").to_string(),
                                                settings.theme == ThemeMode::Light,
                                                palette,
                                                cx.listener(|this, _, window, cx| {
                                                    this.set_theme_mode(
                                                        ThemeMode::Light,
                                                        window,
                                                        cx,
                                                    );
                                                }),
                                            ))
                                            .child(setting_pill(
                                                "set-theme-dark",
                                                i18n.t("chrome.theme_dark").to_string(),
                                                settings.theme == ThemeMode::Dark,
                                                palette,
                                                cx.listener(|this, _, window, cx| {
                                                    this.set_theme_mode(
                                                        ThemeMode::Dark,
                                                        window,
                                                        cx,
                                                    );
                                                }),
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .h(px(1.0))
                                    .w_full()
                                    .bg(rgba_hsla(palette.border_subtle)),
                            )
                            .child(
                                div()
                                    .id("set-always-dark-term")
                                    .cursor_pointer()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(16.0))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.app_state.update(cx, |st, _| {
                                            st.settings.always_dark_terminal =
                                                !st.settings.always_dark_terminal;
                                            let _ = st.save_settings();
                                        });
                                        cx.notify();
                                    }))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap(px(3.0))
                                            .min_w_0()
                                            .child(
                                                div()
                                                    .text_size(px(14.0))
                                                    .font_medium()
                                                    .text_color(rgb_hsla(palette.text_primary))
                                                    .child(SharedString::from(dark_canvas_label)),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(12.5))
                                                    .text_color(rgb_hsla(palette.text_muted))
                                                    .child(SharedString::from(dark_canvas_desc)),
                                            ),
                                    )
                                    .child({
                                        let mut track = div()
                                            .flex_shrink_0()
                                            .w(px(36.0))
                                            .h(px(20.0))
                                            .rounded(px(RADIUS_PILL))
                                            .bg(rgb_hsla(if settings.always_dark_terminal {
                                                palette.accent
                                            } else {
                                                palette.sw_off
                                            }))
                                            .p(px(2.0))
                                            .flex()
                                            .items_center();
                                        track = if settings.always_dark_terminal {
                                            track.justify_end()
                                        } else {
                                            track.justify_start()
                                        };
                                        track.child(
                                            div()
                                                .w(px(16.0))
                                                .h(px(16.0))
                                                .rounded(px(RADIUS_PILL))
                                                .bg(rgb_hsla(if settings.always_dark_terminal {
                                                    palette.on_accent
                                                } else {
                                                    palette.bg_surface
                                                })),
                                        )
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .p(px(16.0))
                            .rounded(px(RADIUS_LG))
                            .bg(rgb_hsla(palette.bg_subtle))
                            .border_1()
                            .border_color(rgba_hsla(palette.border_subtle))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(12.0))
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .font_medium()
                                    .text_color(rgb_hsla(palette.text_primary))
                                    .child(SharedString::from(locale_label)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(px(6.0))
                                    .child(setting_pill(
                                        "set-locale-en",
                                        "English".to_string(),
                                        settings.locale == Locale::En,
                                        palette,
                                        cx.listener(|this, _, _, cx| {
                                            this.set_locale(Locale::En, cx);
                                        }),
                                    ))
                                    .child(setting_pill(
                                        "set-locale-zh",
                                        "ZH-CN".to_string(),
                                        settings.locale == Locale::ZhCn,
                                        palette,
                                        cx.listener(|this, _, _, cx| {
                                            this.set_locale(Locale::ZhCn, cx);
                                        }),
                                    )),
                            ),
                    );
            }
            SettingsTab::Terminal => {
                let font_label = i18n.t("settings.font_family").to_string();
                let size_label = i18n.t("settings.font_size").to_string();
                let scrollback_label = i18n.t("settings.scrollback_lines").to_string();
                let keepalive_label = i18n.t("settings.keepalive_secs").to_string();
                let guardrail = i18n.t("settings.terminal_guardrail").to_string();
                let restore_label = i18n.t("settings.restore_session").to_string();
                let restore_desc = i18n.t("settings.restore_session_desc").to_string();
                let restore_enabled = settings.restore_session;

                section_body = section_body
                    .child(
                        div()
                            .p(px(16.0))
                            .rounded(px(RADIUS_LG))
                            .bg(rgb_hsla(palette.bg_subtle))
                            .border_1()
                            .border_color(rgba_hsla(palette.border_subtle))
                            .child(
                                div()
                                    .id("set-restore-session")
                                    .cursor_pointer()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(16.0))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.app_state.update(cx, |st, _| {
                                            st.settings.restore_session =
                                                !st.settings.restore_session;
                                            let _ = st.save_settings();
                                        });
                                        cx.notify();
                                    }))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap(px(3.0))
                                            .min_w_0()
                                            .child(
                                                div()
                                                    .text_size(px(14.0))
                                                    .font_medium()
                                                    .text_color(rgb_hsla(palette.text_primary))
                                                    .child(SharedString::from(restore_label)),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(12.5))
                                                    .text_color(rgb_hsla(palette.text_muted))
                                                    .child(SharedString::from(restore_desc)),
                                            ),
                                    )
                                    .child({
                                        let mut track = div()
                                            .flex_shrink_0()
                                            .w(px(36.0))
                                            .h(px(20.0))
                                            .rounded(px(RADIUS_PILL))
                                            .bg(rgb_hsla(if restore_enabled {
                                                palette.accent
                                            } else {
                                                palette.sw_off
                                            }))
                                            .p(px(2.0))
                                            .flex()
                                            .items_center();
                                        track = if restore_enabled {
                                            track.justify_end()
                                        } else {
                                            track.justify_start()
                                        };
                                        track.child(
                                            div()
                                                .w(px(16.0))
                                                .h(px(16.0))
                                                .rounded(px(RADIUS_PILL))
                                                .bg(rgb_hsla(if restore_enabled {
                                                    palette.on_accent
                                                } else {
                                                    palette.bg_surface
                                                })),
                                        )
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .p(px(16.0))
                            .rounded(px(RADIUS_LG))
                            .bg(rgb_hsla(palette.bg_subtle))
                            .border_1()
                            .border_color(rgba_hsla(palette.border_subtle))
                            .flex()
                            .gap(px(14.0))
                            .child(
                                div()
                                    .flex_1()
                                    .flex()
                                    .flex_col()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(13.0))
                                            .font_medium()
                                            .text_color(rgb_hsla(palette.text_secondary))
                                            .child(SharedString::from(font_label)),
                                    )
                                    .child(Input::new(&modal.font_family_input)),
                            )
                            .child(
                                div()
                                    .w(px(156.0))
                                    .flex()
                                    .flex_col()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(13.0))
                                            .font_medium()
                                            .text_color(rgb_hsla(palette.text_secondary))
                                            .child(SharedString::from(size_label)),
                                    )
                                    .child(Input::new(&modal.font_size_input)),
                            ),
                    )
                    .child(
                        div()
                            .p(px(16.0))
                            .rounded(px(RADIUS_LG))
                            .bg(rgb_hsla(palette.bg_subtle))
                            .border_1()
                            .border_color(rgba_hsla(palette.border_subtle))
                            .flex()
                            .flex_col()
                            .gap(px(12.0))
                            .child(
                                div()
                                    .flex()
                                    .gap(px(14.0))
                                    .child(
                                        div()
                                            .flex_1()
                                            .flex()
                                            .flex_col()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .text_size(px(13.0))
                                                    .font_medium()
                                                    .text_color(rgb_hsla(palette.text_secondary))
                                                    .child(SharedString::from(scrollback_label)),
                                            )
                                            .child(Input::new(&modal.scrollback_input)),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .flex()
                                            .flex_col()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .text_size(px(13.0))
                                                    .font_medium()
                                                    .text_color(rgb_hsla(palette.text_secondary))
                                                    .child(SharedString::from(keepalive_label)),
                                            )
                                            .child(Input::new(&modal.keepalive_input)),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(rgb_hsla(palette.text_muted))
                                    .child(SharedString::from(guardrail)),
                            ),
                    );
            }
            SettingsTab::Shortcuts => unreachable!(),
            SettingsTab::Vault => {
                let vault_desc = i18n.t("settings.vault_desc").to_string();
                let pass_label = i18n.t("settings.vault_passphrase").to_string();
                let export_label = i18n.t("settings.export_vault").to_string();
                let import_label = i18n.t("settings.import_vault").to_string();

                let mut vault_card = div()
                    .p(px(18.0))
                    .rounded(px(RADIUS_LG))
                    .bg(rgb_hsla(palette.bg_subtle))
                    .border_1()
                    .border_color(rgba_hsla(palette.border_subtle))
                    .flex()
                    .flex_col()
                    .gap(px(14.0))
                    .child(
                        div()
                            .text_size(px(13.0))
                            .text_color(rgb_hsla(palette.text_secondary))
                            .child(SharedString::from(vault_desc)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .font_medium()
                                    .text_color(rgb_hsla(palette.text_secondary))
                                    .child(SharedString::from(pass_label)),
                            )
                            .child(Input::new(&modal.vault_passphrase_input)),
                    )
                    .child(Input::new(&modal.vault_json_input))
                    .child(
                        div()
                            .flex()
                            .gap(px(10.0))
                            .pt(px(2.0))
                            .child(modal_secondary_btn(
                                "settings-export-vault",
                                export_label,
                                palette,
                                cx.listener(|this, _, window, cx| {
                                    this.export_encrypted_vault_from_modal(window, cx);
                                }),
                            ))
                            .child(modal_secondary_btn(
                                "settings-import-vault",
                                import_label,
                                palette,
                                cx.listener(|this, _, _, cx| {
                                    this.import_encrypted_vault_from_modal(cx);
                                }),
                            )),
                    );

                if let Some(ref msg) = modal.status_message {
                    vault_card = vault_card.child(
                        div()
                            .px(px(12.0))
                            .py(px(8.0))
                            .rounded(px(RADIUS_SM))
                            .bg(rgb_hsla(palette.ok_soft))
                            .text_size(px(12.5))
                            .text_color(rgb_hsla(palette.ok))
                            .child(SharedString::from(msg.clone())),
                    );
                }
                section_body = section_body.child(vault_card);
            }
            SettingsTab::Automation => {
                let ai_mcp_title = i18n.t("settings.ai_mcp").to_string();
                let ai_mcp_badge = i18n.t("settings.ai_mcp_badge").to_string();
                let ai_mcp_desc = i18n.t("settings.ai_mcp_desc").to_string();
                let ai_mcp_copy = i18n.t("settings.ai_mcp_copy").to_string();
                let snippet_label = i18n.t("settings.ai_mcp_snippet_label").to_string();
                let cli_label = i18n.t("settings.ai_mcp_cli_label").to_string();
                let (sky_bg, sky_fg) = palette.tag_pair_hsla(TagColor::Sky);
                let exe = std::env::current_exe()
                    .unwrap_or_else(|_| std::path::PathBuf::from("terratty"));
                let snippet = terratty_core::mcp_config_snippet(&exe);

                section_body = section_body
                .child(
                    div()
                        .p(px(16.0))
                        .rounded(px(RADIUS_LG))
                        .bg(rgb_hsla(palette.bg_subtle))
                        .border_1()
                        .border_color(rgba_hsla(palette.border_subtle))
                        .flex()
                        .flex_col()
                        .gap(px(12.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(10.0))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(8.0))
                                        .min_w_0()
                                        .child(
                                            Icon::new(IconName::Bot)
                                                .w(px(17.0))
                                                .h(px(17.0))
                                                .text_color(sky_fg),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(14.5))
                                                .font_semibold()
                                                .text_color(rgb_hsla(palette.text_primary))
                                                .truncate()
                                                .child(SharedString::from(ai_mcp_title)),
                                        )
                                        .child(
                                            div()
                                                .flex_shrink_0()
                                                .px(px(8.0))
                                                .py(px(2.0))
                                                .rounded(px(RADIUS_PILL))
                                                .bg(sky_bg)
                                                .text_color(sky_fg)
                                                .text_size(px(11.5))
                                                .font_medium()
                                                .child(SharedString::from(ai_mcp_badge)),
                                        ),
                                )
                                .child(
                                    div()
                                        .id("settings-copy-mcp-config")
                                        .cursor_pointer()
                                        .flex_shrink_0()
                                        .px(px(12.0))
                                        .py(px(6.0))
                                        .rounded(px(RADIUS_MD))
                                        .bg(rgb_hsla(palette.bg_surface))
                                        .border_1()
                                        .border_color(rgba_hsla(palette.border_control))
                                        .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                                        .flex()
                                        .items_center()
                                        .gap(px(6.0))
                                        .text_size(px(13.0))
                                        .font_medium()
                                        .text_color(rgb_hsla(palette.text_primary))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.copy_mcp_config_to_clipboard(cx);
                                        }))
                                        .child(Icon::new(IconName::Copy).w(px(13.5)).h(px(13.5)))
                                        .child(SharedString::from(ai_mcp_copy)),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(13.0))
                                .text_color(rgb_hsla(palette.text_secondary))
                                .child(SharedString::from(ai_mcp_desc)),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .font_medium()
                                        .text_color(rgb_hsla(palette.text_muted))
                                        .child(SharedString::from(snippet_label)),
                                )
                                .child(
                                    div()
                                        .p(px(12.0))
                                        .rounded(px(RADIUS_MD))
                                        .bg(rgba_hsla(palette.bg_inset))
                                        .border_1()
                                        .border_color(rgba_hsla(palette.border_subtle))
                                        .text_size(px(12.0))
                                        .text_color(rgb_hsla(palette.text_secondary))
                                        .child(SharedString::from(snippet)),
                                ),
                        ),
                )
                .child(
                    div()
                        .p(px(14.0))
                        .rounded(px(RADIUS_LG))
                        .bg(rgb_hsla(palette.bg_subtle))
                        .border_1()
                        .border_color(rgba_hsla(palette.border_subtle))
                        .flex()
                        .flex_col()
                        .gap(px(6.0))
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_medium()
                                .text_color(rgb_hsla(palette.text_secondary))
                                .child(SharedString::from(cli_label)),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(rgb_hsla(palette.text_muted))
                                .child("terratty doctor --json  |  terratty status --json  |  terratty mcp --print-config"),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(rgb_hsla(palette.text_muted))
                                .child("terratty script upsert --name ... --body ... --json"),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(rgb_hsla(palette.text_muted))
                                .child("terratty forward upsert --host ... --kind local --bind-port 8080 --target-port 80 --json"),
                        ),
                );
            }
            SettingsTab::Updates => {
                let about_desc = i18n.t("settings.about_desc").to_string();
                let brand_logo = brand_logo_image(cx);
                let updater_card = render_updater_card(
                    &update_status,
                    settings.auto_check_updates,
                    i18n,
                    palette,
                    cx,
                );

                section_body = section_body
                    .child(
                        div()
                            .p(px(16.0))
                            .rounded(px(RADIUS_LG))
                            .bg(rgb_hsla(palette.bg_subtle))
                            .border_1()
                            .border_color(rgba_hsla(palette.border_subtle))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(14.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(14.0))
                                    .min_w_0()
                                    .children(
                                        brand_logo.map(|logo| img(logo).w(px(44.0)).h(px(44.0))),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap(px(3.0))
                                            .min_w_0()
                                            .child(
                                                div()
                                                    .text_size(px(15.5))
                                                    .font_semibold()
                                                    .text_color(rgb_hsla(palette.text_primary))
                                                    .child(format!(
                                                        "TerraTTY v{}",
                                                        env!("CARGO_PKG_VERSION")
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(13.0))
                                                    .text_color(rgb_hsla(palette.text_muted))
                                                    .child(SharedString::from(about_desc)),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .px(px(11.0))
                                    .py(px(4.0))
                                    .rounded(px(RADIUS_PILL))
                                    .bg(rgb_hsla(palette.ok_soft))
                                    .text_color(rgb_hsla(palette.ok))
                                    .text_size(px(12.5))
                                    .font_medium()
                                    .child(SharedString::from(rss_badge)),
                            ),
                    )
                    .child(updater_card);
            }
        }
        section_body.into_any_element()
    };

    let right_pane = div()
        .flex_1()
        .min_w_0()
        .h_full()
        .flex()
        .flex_col()
        // Right section header
        .child(
            div()
                .px(px(26.0))
                .pt(px(18.0))
                .pb(px(14.0))
                .border_b_1()
                .border_color(rgba_hsla(palette.border_subtle))
                .flex()
                .items_start()
                .justify_between()
                .gap(px(12.0))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(3.0))
                        .min_w_0()
                        .child(
                            div()
                                .text_size(px(17.0))
                                .font_semibold()
                                .text_color(rgb_hsla(palette.text_primary))
                                .child(SharedString::from(section_title)),
                        )
                        .child(
                            div()
                                .text_size(px(13.0))
                                .text_color(rgb_hsla(palette.text_muted))
                                .child(SharedString::from(section_subtitle)),
                        ),
                )
                .child(
                    div()
                        .id("modal-close-x")
                        .cursor_pointer()
                        .flex_shrink_0()
                        .p(px(6.0))
                        .rounded(px(RADIUS_SM))
                        .text_color(rgb_hsla(palette.text_secondary))
                        .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.active_modal = None;
                            cx.notify();
                        }))
                        .child(Icon::new(IconName::Close)),
                ),
        )
        .child(section_content)
        // Right bottom action footer
        .child(
            div()
                .px(px(26.0))
                .py(px(14.0))
                .border_t_1()
                .border_color(rgba_hsla(palette.border_subtle))
                .flex()
                .justify_end()
                .gap(px(10.0))
                .child(modal_secondary_btn(
                    "settings-close",
                    close_label,
                    palette,
                    cx.listener(|this, _, _, cx| {
                        this.active_modal = None;
                        cx.notify();
                    }),
                ))
                .child(modal_primary_btn(
                    "settings-save",
                    save_label,
                    palette,
                    cx.listener(|this, _, _, cx| {
                        this.save_settings_modal(cx);
                    }),
                )),
        );

    div()
        .w(px(820.0))
        .h(px(620.0))
        .rounded(px(RADIUS_MODAL))
        .bg(rgb_hsla(palette.bg_surface))
        .border_1()
        .border_color(rgba_hsla(palette.border_strong))
        .shadow(palette.modal_shadow())
        .overflow_hidden()
        .flex()
        .child(left_rail)
        .child(right_pane)
}

fn render_settings_shortcuts_pane(
    modal: &SettingsModal,
    overrides: &std::collections::BTreeMap<String, String>,
    i18n: I18n,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement {
    let platform = ShortcutPlatform::current();
    let query = modal
        .shortcuts_search_input
        .read(cx)
        .value()
        .trim()
        .to_ascii_lowercase();
    let customized_count = customized_shortcut_count(overrides, platform);
    let reset_all_label = i18n.t("shortcuts.reset_all").to_string();
    let custom_suffix = i18n.t("shortcuts.customized_count_suffix").to_string();

    // Pinned top area: search toolbar + recording/error/conflict status banner
    let mut header_box = div()
        .flex_shrink_0()
        .px(px(26.0))
        .pt(px(16.0))
        .pb(px(12.0))
        .border_b_1()
        .border_color(rgba_hsla(palette.border_subtle))
        .flex()
        .flex_col()
        .gap(px(10.0));

    let mut toolbar = div().flex().items_center().gap(px(10.0)).child(
        div()
            .flex_1()
            .min_w_0()
            .child(Input::new(&modal.shortcuts_search_input)),
    );

    if customized_count > 0 {
        toolbar = toolbar.child(
            div()
                .flex_shrink_0()
                .px(px(8.0))
                .py(px(3.5))
                .rounded(px(RADIUS_PILL))
                .bg(rgba_hsla(palette.accent_soft))
                .text_size(px(11.5))
                .font_medium()
                .text_color(rgb_hsla(palette.accent_text))
                .child(SharedString::from(format!(
                    "{customized_count} {custom_suffix}"
                ))),
        );
    }

    let mut reset_btn = div()
        .id("shortcuts-reset-all")
        .flex_shrink_0()
        .h(px(32.0))
        .px(px(11.0))
        .rounded(px(RADIUS_MD))
        .border_1()
        .flex()
        .items_center()
        .gap(px(6.0))
        .text_size(px(12.5))
        .font_medium()
        .child(Icon::new(IconName::RotateCcw).w(px(13.0)).h(px(13.0)))
        .child(SharedString::from(reset_all_label));

    if customized_count > 0 {
        reset_btn = reset_btn
            .cursor_pointer()
            .bg(rgb_hsla(palette.bg_surface))
            .border_color(rgba_hsla(palette.border_control))
            .text_color(rgb_hsla(palette.text_primary))
            .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
            .on_click(cx.listener(|this, _, _, cx| {
                this.reset_all_shortcuts(cx);
            }));
    } else {
        reset_btn = reset_btn
            .bg(rgb_hsla(palette.bg_subtle))
            .border_color(rgba_hsla(palette.border_subtle))
            .text_color(rgb_hsla(palette.text_muted));
    }

    header_box = header_box.child(toolbar.child(reset_btn));

    // Inline status / recording / validation / conflict resolution banner (always pinned above scroll)
    if let Some(ref conflict) = modal.pending_conflict {
        let prefix = i18n.t("shortcuts.conflict_prefix").to_string();
        let conflict_name = i18n.t(conflict.conflict_action.title_key()).to_string();
        let swap_label = i18n.t("shortcuts.conflict_swap").to_string();
        let replace_label = i18n.t("shortcuts.conflict_replace").to_string();
        let cancel_label = i18n.t("common.cancel").to_string();
        let key_display = conflict.binding.display_label(platform);

        header_box = header_box.child(
            div()
                .p(px(12.0))
                .rounded(px(RADIUS_LG))
                .bg(rgb_hsla(palette.warn_soft))
                .border_1()
                .border_color(rgba_hsla(palette.border_control))
                .flex()
                .flex_col()
                .gap(px(10.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .text_size(px(12.5))
                        .font_medium()
                        .text_color(rgb_hsla(palette.warn))
                        .child(Icon::new(IconName::TriangleAlert).w(px(15.0)).h(px(15.0)))
                        .child(div().flex_1().min_w_0().child(SharedString::from(format!(
                            "{key_display}: {prefix} \"{conflict_name}\""
                        )))),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_end()
                        .gap(px(8.0))
                        .child(modal_secondary_btn(
                            "shortcut-conflict-cancel",
                            cancel_label,
                            palette,
                            cx.listener(|this, _, _, cx| {
                                this.dismiss_shortcut_conflict(cx);
                            }),
                        ))
                        .child(modal_secondary_btn(
                            "shortcut-conflict-replace",
                            replace_label,
                            palette,
                            cx.listener(|this, _, _, cx| {
                                this.resolve_shortcut_conflict_replace(cx);
                            }),
                        ))
                        .child(modal_primary_btn(
                            "shortcut-conflict-swap",
                            swap_label,
                            palette,
                            cx.listener(|this, _, _, cx| {
                                this.resolve_shortcut_conflict_swap(cx);
                            }),
                        )),
                ),
        );
    } else if let Some(ref err_msg) = modal.recording_error {
        header_box = header_box.child(
            div()
                .px(px(12.0))
                .py(px(8.5))
                .rounded(px(RADIUS_MD))
                .bg(rgb_hsla(palette.danger_soft))
                .text_size(px(12.5))
                .text_color(rgb_hsla(palette.danger))
                .child(SharedString::from(err_msg.clone())),
        );
    } else if let Some(recording) = modal.recording_action {
        let action_name = i18n.t(recording.title_key()).to_string();
        let rec_hint = i18n.t("shortcuts.recording_hint").to_string();
        let cancel_label = i18n.t("common.cancel").to_string();

        header_box = header_box.child(
            div()
                .px(px(12.0))
                .py(px(8.5))
                .rounded(px(RADIUS_MD))
                .bg(rgba_hsla(palette.accent_soft))
                .border_1()
                .border_color(rgba_hsla(palette.accent_border))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(10.0))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(12.5))
                        .text_color(rgb_hsla(palette.accent_text))
                        .child(SharedString::from(format!("{action_name}: {rec_hint}"))),
                )
                .child(
                    div()
                        .id("shortcut-cancel-record")
                        .cursor_pointer()
                        .flex_shrink_0()
                        .px(px(8.0))
                        .py(px(3.0))
                        .rounded(px(RADIUS_SM))
                        .bg(rgb_hsla(palette.bg_surface))
                        .border_1()
                        .border_color(rgba_hsla(palette.border_control))
                        .text_size(px(11.5))
                        .font_medium()
                        .text_color(rgb_hsla(palette.text_secondary))
                        .hover(|s| s.text_color(rgb_hsla(palette.text_primary)))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.cancel_recording_shortcut(cx);
                        }))
                        .child(SharedString::from(cancel_label)),
                ),
        );
    } else {
        let click_hint = i18n.t("shortcuts.click_hint").to_string();
        header_box = header_box.child(
            div()
                .text_size(px(12.0))
                .text_color(rgb_hsla(palette.text_muted))
                .child(SharedString::from(click_hint)),
        );
    }

    let mut list_scroll = div()
        .id("shortcuts-list-scroll")
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .px(px(26.0))
        .py(px(14.0))
        .flex()
        .flex_col()
        .gap(px(14.0));

    let custom_badge_label = i18n.t("shortcuts.custom_badge").to_string();
    let unbound_label = i18n.t("shortcuts.unbound").to_string();
    let press_keys_label = i18n.t("shortcuts.press_keys").to_string();
    let mut matched_any = false;

    for category in ShortcutCategory::ALL {
        let mut rows = Vec::new();
        for action in ShortcutAction::ALL {
            if action.category() != category || !action.is_relevant_for_platform(platform) {
                continue;
            }
            let resolved = resolve_action_binding(overrides, action, platform);
            let title = i18n.t(action.title_key()).to_string();
            let desc = i18n.t(action.desc_key()).to_string();
            let display = resolved
                .binding
                .as_ref()
                .map(|b| b.display_label(platform))
                .unwrap_or_default();
            let canonical = resolved
                .binding
                .as_ref()
                .map(|b| b.canonical())
                .unwrap_or_default();

            if !query.is_empty() {
                let matches = title.to_ascii_lowercase().contains(&query)
                    || desc.to_ascii_lowercase().contains(&query)
                    || action.id().contains(&query)
                    || display.to_ascii_lowercase().contains(&query)
                    || canonical.contains(&query);
                if !matches {
                    continue;
                }
            }
            rows.push((action, resolved, title, desc));
        }

        if rows.is_empty() {
            continue;
        }
        matched_any = true;

        let cat_title = i18n.t(category.title_key()).to_string();
        let mut card = div()
            .rounded(px(RADIUS_LG))
            .bg(rgb_hsla(palette.bg_subtle))
            .border_1()
            .border_color(rgba_hsla(palette.border_subtle))
            .overflow_hidden()
            .flex()
            .flex_col();

        for (idx, (action, resolved, title, desc)) in rows.into_iter().enumerate() {
            let is_recording = modal.recording_action == Some(action);
            if idx > 0 {
                card = card.child(
                    div()
                        .h(px(1.0))
                        .w_full()
                        .bg(rgba_hsla(palette.border_subtle)),
                );
            }

            let key_button = if is_recording {
                div()
                    .id(("shortcut-record-btn", action as usize))
                    .cursor_pointer()
                    .h(px(28.0))
                    .px(px(10.0))
                    .rounded(px(RADIUS_SM))
                    .bg(rgba_hsla(palette.accent_soft))
                    .border_1()
                    .border_color(rgb_hsla(palette.accent))
                    .flex()
                    .items_center()
                    .text_size(px(12.0))
                    .font_semibold()
                    .text_color(rgb_hsla(palette.accent_text))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.cancel_recording_shortcut(cx);
                    }))
                    .child(SharedString::from(press_keys_label.clone()))
            } else {
                let mut trigger = div()
                    .id(("shortcut-record-btn", action as usize))
                    .cursor_pointer()
                    .h(px(28.0))
                    .px(px(6.0))
                    .rounded(px(RADIUS_SM))
                    .border_1()
                    .border_color(rgba_hsla(terratty_term::TermRgba::new(0, 0, 0, 0)))
                    .hover(|s| {
                        s.bg(rgba_hsla(palette.bg_hover))
                            .border_color(rgba_hsla(palette.accent_border))
                    })
                    .flex()
                    .items_center()
                    .gap(px(4.0))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.start_recording_shortcut(action, window, cx);
                    }));

                if let Some(ref binding) = resolved.binding {
                    for token in binding.display_tokens(platform) {
                        trigger = trigger.child(render_kbd_chip(token, false, palette));
                    }
                } else {
                    trigger = trigger.child(render_kbd_chip(unbound_label.clone(), true, palette));
                }
                trigger
            };

            let mut title_line = div().flex().items_center().gap(px(6.0)).child(
                div()
                    .text_size(px(13.5))
                    .font_medium()
                    .text_color(rgb_hsla(palette.text_primary))
                    .truncate()
                    .child(SharedString::from(title)),
            );
            if resolved.is_custom {
                title_line = title_line.child(
                    div()
                        .flex_shrink_0()
                        .px(px(6.0))
                        .py(px(1.5))
                        .rounded(px(RADIUS_PILL))
                        .bg(rgba_hsla(palette.accent_soft))
                        .text_size(px(10.5))
                        .font_semibold()
                        .text_color(rgb_hsla(palette.accent_text))
                        .child(SharedString::from(custom_badge_label.clone())),
                );
            }

            let mut controls = div()
                .flex()
                .items_center()
                .flex_shrink_0()
                .gap(px(4.0))
                .child(key_button);

            if resolved.is_custom {
                controls = controls.child(
                    div()
                        .id(("shortcut-reset-btn", action as usize))
                        .cursor_pointer()
                        .w(px(26.0))
                        .h(px(26.0))
                        .rounded(px(RADIUS_XS))
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_color(rgb_hsla(palette.text_muted))
                        .hover(|s| {
                            s.bg(rgba_hsla(palette.bg_hover))
                                .text_color(rgb_hsla(palette.text_primary))
                        })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.reset_shortcut_action(action, cx);
                        }))
                        .child(Icon::new(IconName::RotateCcw).w(px(13.0)).h(px(13.0))),
                );
            }
            if resolved.binding.is_some() {
                controls = controls.child(
                    div()
                        .id(("shortcut-unbind-btn", action as usize))
                        .cursor_pointer()
                        .w(px(26.0))
                        .h(px(26.0))
                        .rounded(px(RADIUS_XS))
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_color(rgb_hsla(palette.text_muted))
                        .hover(|s| {
                            s.bg(rgb_hsla(palette.danger_soft))
                                .text_color(rgb_hsla(palette.danger))
                        })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.unbind_shortcut_action(action, cx);
                        }))
                        .child(Icon::new(IconName::Close).w(px(13.0)).h(px(13.0))),
                );
            }

            card = card.child(
                div()
                    .px(px(14.0))
                    .py(px(8.5))
                    .bg(if is_recording {
                        rgba_hsla(palette.accent_row)
                    } else {
                        rgb_hsla(palette.bg_subtle)
                    })
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(12.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(title_line)
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(rgb_hsla(palette.text_muted))
                                    .truncate()
                                    .child(SharedString::from(desc)),
                            ),
                    )
                    .child(controls),
            );
        }

        list_scroll = list_scroll.child(
            div()
                .flex()
                .flex_col()
                .gap(px(7.0))
                .child(
                    div()
                        .px(px(2.0))
                        .text_size(px(12.0))
                        .font_semibold()
                        .text_color(rgb_hsla(palette.text_secondary))
                        .child(SharedString::from(cat_title)),
                )
                .child(card),
        );
    }

    // Built-in system & mouse reference rows (read-only cheat sheet)
    let mut ref_rows: Vec<(String, String, Vec<String>)> = Vec::new();
    if platform.is_macos() {
        ref_rows.push((
            i18n.t("shortcuts.ref.quit").to_string(),
            i18n.t("shortcuts.ref.quit_desc").to_string(),
            vec!["\u{2318}".to_string(), "Q".to_string()],
        ));
    }
    ref_rows.push((
        i18n.t("shortcuts.ref.escape").to_string(),
        i18n.t("shortcuts.ref.escape_desc").to_string(),
        vec!["Esc".to_string()],
    ));
    ref_rows.push((
        i18n.t("shortcuts.ref.open_url").to_string(),
        i18n.t("shortcuts.ref.open_url_desc").to_string(),
        if platform.is_macos() {
            vec!["\u{2318}".to_string(), "Click".to_string()]
        } else {
            vec!["Ctrl".to_string(), "Click".to_string()]
        },
    ));
    ref_rows.push((
        i18n.t("shortcuts.ref.bypass_mouse").to_string(),
        i18n.t("shortcuts.ref.bypass_mouse_desc").to_string(),
        if platform.is_macos() {
            vec!["\u{21E7}".to_string(), "Drag".to_string()]
        } else {
            vec!["Shift".to_string(), "Drag".to_string()]
        },
    ));
    ref_rows.push((
        i18n.t("shortcuts.ref.sftp_select").to_string(),
        i18n.t("shortcuts.ref.sftp_select_desc").to_string(),
        if platform.is_macos() {
            vec!["\u{2318} / \u{21E7}".to_string(), "Click".to_string()]
        } else {
            vec!["Ctrl / Shift".to_string(), "Click".to_string()]
        },
    ));

    let filtered_refs: Vec<(String, String, Vec<String>)> = ref_rows
        .into_iter()
        .filter(|(t, d, tokens)| {
            query.is_empty()
                || t.to_ascii_lowercase().contains(&query)
                || d.to_ascii_lowercase().contains(&query)
                || tokens
                    .iter()
                    .any(|tok| tok.to_ascii_lowercase().contains(&query))
        })
        .collect();

    if !filtered_refs.is_empty() {
        matched_any = true;
        let ref_cat_title = i18n.t("shortcuts.category.reference").to_string();
        let builtin_badge = i18n.t("shortcuts.builtin_badge").to_string();
        let mut ref_card = div()
            .rounded(px(RADIUS_LG))
            .bg(rgb_hsla(palette.bg_subtle))
            .border_1()
            .border_color(rgba_hsla(palette.border_subtle))
            .overflow_hidden()
            .flex()
            .flex_col();

        for (idx, (title, desc, tokens)) in filtered_refs.into_iter().enumerate() {
            if idx > 0 {
                ref_card = ref_card.child(
                    div()
                        .h(px(1.0))
                        .w_full()
                        .bg(rgba_hsla(palette.border_subtle)),
                );
            }
            let mut chips = div().flex().items_center().flex_shrink_0().gap(px(4.0));
            for tok in tokens {
                chips = chips.child(render_kbd_chip(tok, true, palette));
            }
            ref_card = ref_card.child(
                div()
                    .px(px(14.0))
                    .py(px(8.5))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(12.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(13.5))
                                            .font_medium()
                                            .text_color(rgb_hsla(palette.text_primary))
                                            .truncate()
                                            .child(SharedString::from(title)),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .px(px(6.0))
                                            .py(px(1.5))
                                            .rounded(px(RADIUS_PILL))
                                            .bg(rgb_hsla(palette.bg_selected))
                                            .text_size(px(10.5))
                                            .font_medium()
                                            .text_color(rgb_hsla(palette.text_muted))
                                            .child(SharedString::from(builtin_badge.clone())),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(rgb_hsla(palette.text_muted))
                                    .truncate()
                                    .child(SharedString::from(desc)),
                            ),
                    )
                    .child(chips),
            );
        }

        list_scroll = list_scroll.child(
            div()
                .flex()
                .flex_col()
                .gap(px(7.0))
                .child(
                    div()
                        .px(px(2.0))
                        .text_size(px(12.0))
                        .font_semibold()
                        .text_color(rgb_hsla(palette.text_secondary))
                        .child(SharedString::from(ref_cat_title)),
                )
                .child(ref_card),
        );
    }

    if !matched_any {
        let empty = i18n.t("shortcuts.no_matches").to_string();
        list_scroll = list_scroll.child(
            div()
                .p(px(24.0))
                .rounded(px(RADIUS_LG))
                .bg(rgb_hsla(palette.bg_subtle))
                .border_1()
                .border_color(rgba_hsla(palette.border_subtle))
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(13.0))
                .text_color(rgb_hsla(palette.text_muted))
                .child(SharedString::from(empty)),
        );
    }

    div()
        .flex_1()
        .min_h_0()
        .flex()
        .flex_col()
        .child(header_box)
        .child(list_scroll)
}

fn render_kbd_chip(label: String, muted: bool, palette: WarmPalette) -> impl IntoElement {
    div()
        .min_w(px(24.0))
        .h(px(22.0))
        .px(px(6.5))
        .rounded(px(RADIUS_XS))
        .bg(if muted {
            rgb_hsla(palette.bg_chrome)
        } else {
            rgb_hsla(palette.bg_surface)
        })
        .border_1()
        .border_color(rgba_hsla(if muted {
            palette.border_subtle
        } else {
            palette.border_control
        }))
        .flex()
        .items_center()
        .justify_center()
        .text_size(px(11.5))
        .font_medium()
        .text_color(rgb_hsla(if muted {
            palette.text_muted
        } else {
            palette.text_primary
        }))
        .child(SharedString::from(label))
}

fn render_host_key_verify(
    workspace: &WorkspaceView,
    modal: &HostKeyVerifyModal,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement {
    let i18n = workspace.app_state.read(cx).i18n;
    let mismatch = modal.mismatch_previous.is_some();
    let title = i18n.t("host_key.title").to_string();
    let msg = if mismatch {
        i18n.t("host_key.mismatch_warning").to_string()
    } else {
        i18n.t("host_key.first_connect").to_string()
    };
    let prev_label = i18n.t("host_key.previous_fingerprint").to_string();
    let accept_once_label = i18n.t("host_key.accept_once").to_string();
    let trust_label = i18n.t("host_key.trust_and_connect").to_string();
    let reject_label = i18n.t("host_key.reject").to_string();

    let mut details = div()
        .p(px(10.0))
        .rounded(px(RADIUS_MD))
        .bg(rgb_hsla(palette.bg_subtle))
        .flex()
        .flex_col()
        .gap(px(4.0))
        .child(
            div()
                .text_xs()
                .text_color(rgb_hsla(palette.text_primary))
                .child(SharedString::from(format!(
                    "{} ({})",
                    modal.host_pattern, modal.key_type
                ))),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgb_hsla(palette.text_secondary))
                .child(SharedString::from(modal.fingerprint_sha256.clone())),
        );

    if let Some(ref previous) = modal.mismatch_previous {
        details = details.child(
            div()
                .mt(px(4.0))
                .text_xs()
                .text_color(rgb_hsla(palette.danger))
                .child(SharedString::from(format!("{prev_label}: {previous}"))),
        );
    }

    modal_shell(
        title,
        IconName::ShieldCheck,
        if mismatch {
            TagColor::Rose
        } else {
            TagColor::Butter
        },
        520.0,
        palette,
        cx.listener(|this, _, window, cx| {
            this.resolve_host_key_modal(HostKeyDecision::Reject, window, cx);
        }),
    )
    .child(
        div()
            .p(px(10.0))
            .rounded(px(RADIUS_MD))
            .bg(rgb_hsla(if mismatch {
                palette.danger_soft
            } else {
                palette.warn_soft
            }))
            .text_xs()
            .text_color(rgb_hsla(if mismatch {
                palette.danger
            } else {
                palette.warn
            }))
            .child(SharedString::from(msg)),
    )
    .child(details)
    .child(
        div()
            .flex()
            .justify_end()
            .gap(px(8.0))
            .child(modal_secondary_btn(
                "hostkey-reject",
                reject_label,
                palette,
                cx.listener(|this, _, window, cx| {
                    this.resolve_host_key_modal(HostKeyDecision::Reject, window, cx);
                }),
            ))
            .child(modal_secondary_btn(
                "hostkey-accept-once",
                accept_once_label,
                palette,
                cx.listener(|this, _, window, cx| {
                    this.resolve_host_key_modal(HostKeyDecision::AcceptOnce, window, cx);
                }),
            ))
            .child(modal_primary_btn(
                "hostkey-trust",
                trust_label,
                palette,
                cx.listener(|this, _, window, cx| {
                    this.resolve_host_key_modal(HostKeyDecision::TrustAndSave, window, cx);
                }),
            )),
    )
}

fn render_passphrase(
    workspace: &WorkspaceView,
    modal: &PassphraseModal,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement {
    let i18n = workspace.app_state.read(cx).i18n;
    let title = i18n.t("passphrase.title").to_string();
    let submit = i18n.t("passphrase.submit").to_string();
    let cancel = i18n.t("common.cancel").to_string();

    let mut body = div().flex().flex_col().gap(px(8.0));
    match &modal.kind {
        AuthPromptKind::SingleSecret { prompt, input, .. } => {
            body = body
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb_hsla(palette.text_secondary))
                        .child(SharedString::from(prompt.clone())),
                )
                .child(Input::new(input));
        }
        AuthPromptKind::KeyboardInteractive {
            name,
            instructions,
            fields,
            ..
        } => {
            if !name.trim().is_empty() {
                body = body.child(
                    div()
                        .text_xs()
                        .text_color(rgb_hsla(palette.text_primary))
                        .child(SharedString::from(name.clone())),
                );
            }
            if !instructions.trim().is_empty() {
                body = body.child(
                    div()
                        .text_xs()
                        .text_color(rgb_hsla(palette.text_secondary))
                        .child(SharedString::from(instructions.clone())),
                );
            }
            for (label, input) in fields {
                body = body.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb_hsla(palette.text_muted))
                                .child(SharedString::from(label.clone())),
                        )
                        .child(Input::new(input)),
                );
            }
        }
    }

    modal_shell(
        title,
        IconName::KeyRound,
        TagColor::Lilac,
        460.0,
        palette,
        cx.listener(|this, _, window, cx| {
            this.cancel_auth_modal(window, cx);
        }),
    )
    .child(body)
    .child(
        div()
            .flex()
            .justify_end()
            .gap(px(8.0))
            .child(modal_secondary_btn(
                "passphrase-cancel",
                cancel,
                palette,
                cx.listener(|this, _, window, cx| {
                    this.cancel_auth_modal(window, cx);
                }),
            ))
            .child(modal_primary_btn(
                "passphrase-submit",
                submit,
                palette,
                cx.listener(|this, _, window, cx| {
                    this.submit_auth_modal(window, cx);
                }),
            )),
    )
}

fn render_remote_quick_edit(
    workspace: &WorkspaceView,
    modal: &RemoteQuickEditModal,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement {
    let i18n = workspace.app_state.read(cx).i18n;
    let title = i18n.t("sftp.quick_edit_title").to_string();
    let unsaved = i18n.t("sftp.quick_edit_unsaved").to_string();
    let save_label = if modal.saving {
        i18n.t("sftp.quick_edit_saving").to_string()
    } else {
        i18n.t("common.save").to_string()
    };
    let close_label = i18n.t("common.close").to_string();
    let dirty = modal.is_dirty(cx);
    let (dirty_bg, dirty_fg) = palette.tag_pair_hsla(TagColor::Butter);

    let mut shell = modal_shell(
        title,
        IconName::FileText,
        TagColor::Sky,
        720.0,
        palette,
        cx.listener(|this, _, window, cx| {
            this.dismiss_active_modal(window, cx);
        }),
    )
    .child(
        div()
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.0))
            .child(
                div()
                    .text_xs()
                    .text_color(rgb_hsla(palette.text_secondary))
                    .truncate()
                    .child(SharedString::from(modal.remote_path.clone())),
            )
            .children(dirty.then(|| {
                div()
                    .px(px(8.0))
                    .py(px(2.0))
                    .rounded(px(RADIUS_PILL))
                    .bg(dirty_bg)
                    .text_color(dirty_fg)
                    .text_xs()
                    .child(SharedString::from(unsaved))
            })),
    )
    .child(
        div()
            .w_full()
            .rounded(px(RADIUS_MD))
            .border_1()
            .border_color(rgba_hsla(palette.border_control))
            .overflow_hidden()
            .child(Textarea::new(&modal.editor).h(px(360.0))),
    );

    if let Some(ref err) = modal.error {
        shell = shell.child(
            div()
                .p(px(8.0))
                .rounded(px(RADIUS_SM))
                .bg(rgb_hsla(palette.danger_soft))
                .text_xs()
                .text_color(rgb_hsla(palette.danger))
                .child(SharedString::from(err.clone())),
        );
    } else if let Some(ref status) = modal.status_message {
        shell = shell.child(
            div()
                .text_xs()
                .text_color(rgb_hsla(palette.ok))
                .child(SharedString::from(status.clone())),
        );
    }

    shell.child(
        div()
            .flex()
            .justify_end()
            .gap(px(8.0))
            .child(modal_secondary_btn(
                "quick-edit-close",
                close_label,
                palette,
                cx.listener(|this, _, window, cx| {
                    this.dismiss_active_modal(window, cx);
                }),
            ))
            .child(modal_primary_btn(
                "quick-edit-save",
                save_label,
                palette,
                cx.listener(|this, _, window, cx| {
                    this.save_remote_quick_edit_modal(window, cx);
                }),
            )),
    )
}

fn setting_pill(
    id: &'static str,
    label: String,
    active: bool,
    palette: WarmPalette,
    on_click: impl Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .cursor_pointer()
        .px(px(12.0))
        .py(px(5.0))
        .rounded(px(RADIUS_PILL))
        .bg(if active {
            rgb_hsla(palette.bg_selected)
        } else {
            rgb_hsla(palette.bg_subtle)
        })
        .border_1()
        .border_color(if active {
            rgba_hsla(palette.accent_border)
        } else {
            rgba_hsla(palette.border_subtle)
        })
        .text_size(px(13.0))
        .font_medium()
        .text_color(if active {
            rgb_hsla(palette.accent_text)
        } else {
            rgb_hsla(palette.text_secondary)
        })
        .on_click(on_click)
        .child(SharedString::from(label))
}

fn modal_primary_btn(
    id: &'static str,
    label: String,
    palette: WarmPalette,
    on_click: impl Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .cursor_pointer()
        .px(px(16.0))
        .py(px(8.0))
        .rounded(px(RADIUS_MD))
        .bg(rgb_hsla(palette.accent))
        .hover(|s| s.bg(rgb_hsla(palette.accent_hover)))
        .text_color(rgb_hsla(palette.on_accent))
        .text_size(px(13.5))
        .font_semibold()
        .on_click(on_click)
        .child(SharedString::from(label))
}

fn modal_secondary_btn(
    id: &'static str,
    label: String,
    palette: WarmPalette,
    on_click: impl Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .cursor_pointer()
        .px(px(14.0))
        .py(px(8.0))
        .rounded(px(RADIUS_MD))
        .bg(rgb_hsla(palette.bg_subtle))
        .border_1()
        .border_color(rgba_hsla(palette.border_control))
        .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
        .text_color(rgb_hsla(palette.text_primary))
        .text_size(px(13.5))
        .font_medium()
        .on_click(on_click)
        .child(SharedString::from(label))
}

fn render_updater_card(
    status: &UpdateStatus,
    auto_check: bool,
    i18n: I18n,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement + use<> {
    let section_title = i18n.t("updater.section").to_string();
    let verified_badge = i18n.t("updater.verified_badge").to_string();
    let auto_check_label = i18n.t("updater.auto_check").to_string();
    let releases_label = i18n.t("updater.release_notes").to_string();
    let (sage_bg, sage_fg) = palette.tag_pair_hsla(TagColor::Sage);

    let mut card = div()
        .p(px(16.0))
        .rounded(px(RADIUS_LG))
        .bg(rgb_hsla(palette.bg_subtle))
        .border_1()
        .border_color(rgba_hsla(palette.border_subtle))
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .text_size(px(13.5))
                                .font_semibold()
                                .text_color(rgb_hsla(palette.text_primary))
                                .child(SharedString::from(section_title)),
                        )
                        .child(
                            div()
                                .px(px(8.0))
                                .py(px(2.0))
                                .rounded(px(RADIUS_PILL))
                                .bg(sage_bg)
                                .text_color(sage_fg)
                                .text_size(px(11.5))
                                .font_medium()
                                .child(SharedString::from(verified_badge)),
                        ),
                )
                .child(
                    div()
                        .id("set-auto-check-updates")
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.app_state.update(cx, |st, _| {
                                st.settings.auto_check_updates = !st.settings.auto_check_updates;
                                let _ = st.save_settings();
                            });
                            cx.notify();
                        }))
                        .child(
                            div()
                                .text_size(px(12.5))
                                .text_color(rgb_hsla(palette.text_secondary))
                                .child(SharedString::from(auto_check_label)),
                        )
                        .child({
                            let mut track = div()
                                .w(px(32.0))
                                .h(px(17.0))
                                .rounded(px(RADIUS_PILL))
                                .bg(rgb_hsla(if auto_check {
                                    palette.accent
                                } else {
                                    palette.sw_off
                                }))
                                .p(px(2.0))
                                .flex()
                                .items_center();
                            track = if auto_check {
                                track.justify_end()
                            } else {
                                track.justify_start()
                            };
                            track.child(div().w(px(13.0)).h(px(13.0)).rounded(px(RADIUS_PILL)).bg(
                                rgb_hsla(if auto_check {
                                    palette.on_accent
                                } else {
                                    palette.bg_surface
                                }),
                            ))
                        }),
                ),
        );

    if terratty_core::current_exe_translocated() {
        let hint = i18n.t("updater.translocated_hint").to_string();
        card = card.child(
            div()
                .px(px(10.0))
                .py(px(6.0))
                .rounded(px(RADIUS_SM))
                .bg(rgb_hsla(palette.warn_soft))
                .text_size(px(12.0))
                .text_color(rgb_hsla(palette.warn))
                .child(SharedString::from(hint)),
        );
    }

    match status {
        UpdateStatus::Idle => {
            let check_label = i18n.t("updater.check_now").to_string();
            card = card.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .text_color(rgb_hsla(palette.text_muted))
                            .child(format!(
                                "v{}  ({})",
                                env!("CARGO_PKG_VERSION"),
                                terratty_core::current_platform_key()
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(6.0))
                            .child(modal_secondary_btn(
                                "updater-open-releases",
                                releases_label,
                                palette,
                                cx.listener(|this, _, _, cx| {
                                    this.open_update_release_page(cx);
                                }),
                            ))
                            .child(modal_secondary_btn(
                                "updater-check-now",
                                check_label,
                                palette,
                                cx.listener(|this, _, _, cx| {
                                    this.check_for_updates(false, cx);
                                }),
                            )),
                    ),
            );
        }
        UpdateStatus::Checking => {
            let checking_label = i18n.t("updater.checking").to_string();
            card = card.child(
                div()
                    .text_size(px(13.0))
                    .text_color(rgb_hsla(palette.text_secondary))
                    .child(SharedString::from(checking_label)),
            );
        }
        UpdateStatus::UpToDate { latest_version } => {
            let up_to_date = format!("{} (v{latest_version})", i18n.t("updater.up_to_date"));
            let check_label = i18n.t("updater.check_now").to_string();
            card = card.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_size(px(13.0))
                            .font_medium()
                            .text_color(rgb_hsla(palette.ok))
                            .child(SharedString::from(up_to_date)),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(6.0))
                            .child(modal_secondary_btn(
                                "updater-open-releases",
                                releases_label,
                                palette,
                                cx.listener(|this, _, _, cx| {
                                    this.open_update_release_page(cx);
                                }),
                            ))
                            .child(modal_secondary_btn(
                                "updater-recheck",
                                check_label,
                                palette,
                                cx.listener(|this, _, _, cx| {
                                    this.check_for_updates(false, cx);
                                }),
                            )),
                    ),
            );
        }
        UpdateStatus::Available(avail) => {
            let headline = format!(
                "{}: v{} -> v{}",
                i18n.t("updater.available"),
                avail.current_version,
                avail.latest_version
            );
            let dl_label = i18n.t("updater.download_verify").to_string();
            card = card.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_semibold()
                            .text_color(rgb_hsla(palette.accent_text))
                            .child(SharedString::from(headline)),
                    )
                    .children({
                        let parsed_notes =
                            terratty_core::updater::parse_release_notes_lines(&avail.notes);
                        (!parsed_notes.is_empty()).then(|| {
                            let mut notes_box = div()
                                .id("updater-release-notes")
                                .flex()
                                .flex_col()
                                .gap(px(4.0))
                                .max_h(px(160.0))
                                .overflow_y_scroll()
                                .rounded(px(8.0))
                                .bg(rgb_hsla(palette.bg_subtle))
                                .border_1()
                                .border_color(rgba_hsla(palette.border_subtle))
                                .px(px(10.0))
                                .py(px(8.0));
                            for line in parsed_notes {
                                match line {
                                    terratty_core::updater::ReleaseNoteLine::Heading(text) => {
                                        notes_box = notes_box.child(
                                            div()
                                                .pt(px(2.0))
                                                .text_size(px(11.0))
                                                .font_semibold()
                                                .text_color(rgb_hsla(palette.text_primary))
                                                .child(SharedString::from(text)),
                                        );
                                    }
                                    terratty_core::updater::ReleaseNoteLine::Bullet(text) => {
                                        notes_box = notes_box.child(
                                            div()
                                                .flex()
                                                .gap(px(6.0))
                                                .text_size(px(12.0))
                                                .text_color(rgb_hsla(palette.text_secondary))
                                                .child(
                                                    div()
                                                        .text_color(rgb_hsla(palette.text_muted))
                                                        .child(SharedString::from("-")),
                                                )
                                                .child(
                                                    div().flex_1().child(SharedString::from(text)),
                                                ),
                                        );
                                    }
                                    terratty_core::updater::ReleaseNoteLine::Paragraph(text) => {
                                        notes_box = notes_box.child(
                                            div()
                                                .text_size(px(12.0))
                                                .text_color(rgb_hsla(palette.text_secondary))
                                                .child(SharedString::from(text)),
                                        );
                                    }
                                }
                            }
                            notes_box
                        })
                    })
                    .child(
                        div()
                            .flex()
                            .justify_end()
                            .gap(px(6.0))
                            .child(modal_secondary_btn(
                                "updater-open-notes",
                                releases_label,
                                palette,
                                cx.listener(|this, _, _, cx| {
                                    this.open_update_release_page(cx);
                                }),
                            ))
                            .child(modal_primary_btn(
                                "updater-download-now",
                                dl_label,
                                palette,
                                cx.listener(|this, _, _, cx| {
                                    this.download_available_update(cx);
                                }),
                            )),
                    ),
            );
        }
        UpdateStatus::Downloading {
            update,
            downloaded_bytes,
            total_bytes,
        } => {
            let frac = total_bytes
                .filter(|&t| t > 0)
                .map(|t| (*downloaded_bytes as f32 / t as f32).clamp(0.02, 1.0))
                .unwrap_or(0.25);
            let progress_text = match total_bytes {
                Some(total) if *total > 0 => format!(
                    "{} v{} ({:.0}% - {} / {})",
                    i18n.t("updater.downloading"),
                    update.latest_version,
                    frac * 100.0,
                    format_update_bytes(*downloaded_bytes),
                    format_update_bytes(*total),
                ),
                _ => format!(
                    "{} v{} ({})",
                    i18n.t("updater.downloading"),
                    update.latest_version,
                    format_update_bytes(*downloaded_bytes),
                ),
            };
            let cancel_label = i18n.t("common.cancel").to_string();
            card = card.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(12.5))
                                    .text_color(rgb_hsla(palette.text_secondary))
                                    .child(SharedString::from(progress_text)),
                            )
                            .child(modal_secondary_btn(
                                "updater-cancel-download",
                                cancel_label,
                                palette,
                                cx.listener(|this, _, _, cx| {
                                    this.cancel_update_download(cx);
                                }),
                            )),
                    )
                    .child(
                        div()
                            .w_full()
                            .h(px(6.0))
                            .rounded(px(RADIUS_PILL))
                            .bg(rgba_hsla(palette.border_subtle))
                            .overflow_hidden()
                            .child(
                                div()
                                    .h_full()
                                    .w(gpui_kit::relative(frac))
                                    .bg(rgb_hsla(palette.accent)),
                            ),
                    ),
            );
        }
        UpdateStatus::ReadyToInstall(staged) => {
            let ready_text = format!("{} (v{})", i18n.t("updater.ready_title"), staged.version);
            let restart_label = i18n.t("updater.restart_install").to_string();
            card = card.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(13.0))
                            .font_medium()
                            .text_color(rgb_hsla(palette.ok))
                            .child(SharedString::from(ready_text)),
                    )
                    .child(modal_primary_btn(
                        "updater-restart-install",
                        restart_label,
                        palette,
                        cx.listener(|this, _, _, cx| {
                            this.install_staged_update(cx);
                        }),
                    )),
            );
        }
        UpdateStatus::Error(err) => {
            let retry_label = i18n.t("updater.retry").to_string();
            card = card.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .px(px(10.0))
                            .py(px(6.0))
                            .rounded(px(RADIUS_SM))
                            .bg(rgb_hsla(palette.danger_soft))
                            .text_size(px(12.5))
                            .text_color(rgb_hsla(palette.danger))
                            .child(SharedString::from(err.clone())),
                    )
                    .child(
                        div()
                            .flex()
                            .justify_end()
                            .gap(px(6.0))
                            .child(modal_secondary_btn(
                                "updater-error-releases",
                                releases_label,
                                palette,
                                cx.listener(|this, _, _, cx| {
                                    this.open_update_release_page(cx);
                                }),
                            ))
                            .child(modal_secondary_btn(
                                "updater-retry-check",
                                retry_label,
                                palette,
                                cx.listener(|this, _, _, cx| {
                                    this.check_for_updates(false, cx);
                                }),
                            )),
                    ),
            );
        }
    }

    card
}

fn format_update_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.0} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}
