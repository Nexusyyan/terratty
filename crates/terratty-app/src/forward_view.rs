use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use gpui_kit::assets::IconName;
use gpui_kit::base::StyledExt;
use gpui_kit::component::Icon;
use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::{
    App, AppContext, Context, Entity, EventEmitter, FocusHandle, Focusable, InteractiveElement,
    IntoElement, ParentElement, Render, SharedString, StatefulInteractiveElement, Styled,
    Subscription, Task, Window, div, px,
};
use terratty_core::{ForwardKind, ForwardRule, HostProfile, SharedRuntime, TagColor};
use terratty_forward::{ForwardState, ForwardStatus};
use terratty_ssh::SshSession;
use uuid::Uuid;

use crate::assets::render_os_icon;
use crate::state::AppState;
use crate::theme::{
    RADIUS_CARD, RADIUS_LG, RADIUS_MD, RADIUS_PILL, RADIUS_SM, WarmPalette, rgb_hsla, rgba_hsla,
};

const DEFAULT_HOST: &str = "127.0.0.1";

/// Events emitted by `ForwardPanel` so `WorkspaceView` updates SSH session indicators,
/// opens the Add Host modal on demand, and displays toasts.
#[derive(Debug, Clone)]
pub enum ForwardPanelEvent {
    SessionConnected,
    OpenAddHost,
    Toast(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ForwardPreset {
    id: &'static str,
    kind: ForwardKind,
    label_key: &'static str,
    bind_port: &'static str,
    target_port: &'static str,
    default_name: &'static str,
}

const FORWARD_PRESETS: &[ForwardPreset] = &[
    ForwardPreset {
        id: "preset-web",
        kind: ForwardKind::Local,
        label_key: "forward.preset.web",
        bind_port: "8080",
        target_port: "80",
        default_name: "Web UI",
    },
    ForwardPreset {
        id: "preset-pg",
        kind: ForwardKind::Local,
        label_key: "forward.preset.postgres",
        bind_port: "15432",
        target_port: "5432",
        default_name: "PostgreSQL",
    },
    ForwardPreset {
        id: "preset-mysql",
        kind: ForwardKind::Local,
        label_key: "forward.preset.mysql",
        bind_port: "13306",
        target_port: "3306",
        default_name: "MySQL",
    },
    ForwardPreset {
        id: "preset-redis",
        kind: ForwardKind::Local,
        label_key: "forward.preset.redis",
        bind_port: "16379",
        target_port: "6379",
        default_name: "Redis",
    },
    ForwardPreset {
        id: "preset-dev",
        kind: ForwardKind::Local,
        label_key: "forward.preset.dev",
        bind_port: "3000",
        target_port: "3000",
        default_name: "Dev Server",
    },
    ForwardPreset {
        id: "preset-remote-web",
        kind: ForwardKind::Remote,
        label_key: "forward.preset.local_web",
        bind_port: "8080",
        target_port: "3000",
        default_name: "Local Web",
    },
    ForwardPreset {
        id: "preset-remote-api",
        kind: ForwardKind::Remote,
        label_key: "forward.preset.local_api",
        bind_port: "8000",
        target_port: "8000",
        default_name: "Local API",
    },
    ForwardPreset {
        id: "preset-socks-1080",
        kind: ForwardKind::DynamicSocks5,
        label_key: "forward.preset.socks_default",
        bind_port: "1080",
        target_port: "",
        default_name: "SOCKS5 :1080",
    },
    ForwardPreset {
        id: "preset-socks-10808",
        kind: ForwardKind::DynamicSocks5,
        label_key: "forward.preset.socks_alt",
        bind_port: "10808",
        target_port: "",
        default_name: "SOCKS5 :10808",
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointError {
    EmptyPort,
    InvalidPort,
    InvalidHost,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ValidatedDraft {
    host_id: Uuid,
    host_name: String,
    kind: ForwardKind,
    name: String,
    bind_host: String,
    bind_port: u16,
    target_host: Option<String>,
    target_port: Option<u16>,
}

impl ValidatedDraft {
    fn into_rule(self) -> ForwardRule {
        match self.kind {
            ForwardKind::Local => ForwardRule::new_local(
                self.host_id,
                self.name,
                self.bind_host,
                self.bind_port,
                self.target_host.unwrap_or_else(|| DEFAULT_HOST.to_string()),
                self.target_port.unwrap_or(80),
            ),
            ForwardKind::Remote => ForwardRule::new_remote(
                self.host_id,
                self.name,
                self.bind_host,
                self.bind_port,
                self.target_host.unwrap_or_else(|| DEFAULT_HOST.to_string()),
                self.target_port.unwrap_or(3000),
            ),
            ForwardKind::DynamicSocks5 => {
                ForwardRule::new_socks5(self.host_id, self.name, self.bind_host, self.bind_port)
            }
        }
    }
}

struct AddForwardDraft {
    kind: ForwardKind,
    selected_host_id: Option<Uuid>,
    host_picker_open: bool,
    awaiting_new_host: bool,
    show_advanced: bool,
    host_filter_input: Entity<InputState>,
    name_input: Entity<InputState>,
    bind_input: Entity<InputState>,
    target_input: Entity<InputState>,
    bind_host_input: Entity<InputState>,
    target_host_input: Entity<InputState>,
    last_auto_bind: String,
    last_auto_target: String,
    last_auto_name: String,
    _subscriptions: Vec<Subscription>,
}

/// Port Forwarding manager panel (`-L`, `-R`, `-D` SOCKS5) wired live to `terratty_forward::ForwardManager`.
pub struct ForwardPanel {
    app_state: Entity<AppState>,
    focus_handle: FocusHandle,
    draft: Option<AddForwardDraft>,
    statuses: HashMap<Uuid, ForwardStatus>,
    drawer_open: bool,
    panel_active: bool,
    window_focused: bool,
    _refresh_task: Option<Task<()>>,
}

impl ForwardPanel {
    pub fn new(app_state: Entity<AppState>, cx: &mut Context<Self>) -> Self {
        Self {
            app_state,
            focus_handle: cx.focus_handle(),
            draft: None,
            statuses: HashMap::new(),
            drawer_open: false,
            panel_active: true,
            window_focused: true,
            _refresh_task: None,
        }
    }

    pub fn set_drawer_open(&mut self, open: bool, cx: &mut Context<Self>) {
        self.drawer_open = open;
        self.refresh_statuses_inner(cx);
        self.sync_refresh_timer(cx);
        cx.notify();
    }

    pub fn set_window_focused(&mut self, focused: bool, cx: &mut Context<Self>) {
        self.window_focused = focused;
        self.sync_refresh_timer(cx);
        cx.notify();
    }

    /// Called by `WorkspaceView` after saving a host from `HostEditorModal` so an open
    /// tunnel form immediately refreshes and auto-selects newly created hosts.
    pub fn on_host_saved(&mut self, host_id: Uuid, cx: &mut Context<Self>) {
        if let Some(draft) = self.draft.as_mut()
            && (draft.awaiting_new_host || draft.selected_host_id.is_none())
        {
            draft.selected_host_id = Some(host_id);
            draft.awaiting_new_host = false;
            draft.host_picker_open = false;
        }
        cx.notify();
    }

    pub fn refresh_statuses(&mut self, cx: &mut Context<Self>) {
        self.refresh_statuses_inner(cx);
        self.sync_refresh_timer(cx);
        cx.notify();
    }

    fn refresh_statuses_inner(&mut self, cx: &App) {
        let manager = Arc::clone(&self.app_state.read(cx).forward_manager);
        self.statuses = manager
            .list_statuses()
            .into_iter()
            .map(|st| (st.rule.id, st))
            .collect();
    }

    fn should_poll_metrics(&self) -> bool {
        self.drawer_open
            && self.panel_active
            && self.window_focused
            && self.statuses.values().any(|s| s.state.is_running())
    }

    /// Zero-idle-wakeup telemetry refresher: timer task runs ONLY while panel is visible,
    /// window is focused, and at least one forwarding tunnel is actively running.
    fn sync_refresh_timer(&mut self, cx: &mut Context<Self>) {
        if !self.should_poll_metrics() {
            self._refresh_task = None;
            return;
        }
        if self._refresh_task.is_some() {
            return;
        }
        let task = cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                let keep = this
                    .update(cx, |panel, cx| {
                        panel.refresh_statuses_inner(cx);
                        cx.notify();
                        panel.should_poll_metrics()
                    })
                    .unwrap_or(false);
                if !keep {
                    let _ = this.update(cx, |panel, _| {
                        panel._refresh_task = None;
                    });
                    break;
                }
            }
        });
        self._refresh_task = Some(task);
    }

    fn open_draft(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.draft.is_some() {
            return;
        }

        let (default_host_id, name_ph, filter_ph) = {
            let st = self.app_state.read(cx);
            let hid = resolve_host_id(None, st.active_ssh_host_id, &st.hosts);
            (
                hid,
                st.i18n.t("forward.field.name_placeholder").to_string(),
                st.i18n.t("forward.host.search_placeholder").to_string(),
            )
        };

        let (default_bind, default_target) = default_ports_for_kind(ForwardKind::Local);

        let host_filter_input = cx.new(|cx| InputState::new(window, cx).placeholder(filter_ph));
        let name_input = cx.new(|cx| InputState::new(window, cx).placeholder(name_ph));
        let bind_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(default_bind)
                .default_value(default_bind)
        });
        let target_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(default_target)
                .default_value(default_target)
        });
        let bind_host_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(DEFAULT_HOST)
                .default_value(DEFAULT_HOST)
        });
        let target_host_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(DEFAULT_HOST)
                .default_value(DEFAULT_HOST)
        });

        let mut subscriptions = Vec::with_capacity(6);
        for input in [
            &host_filter_input,
            &name_input,
            &bind_input,
            &target_input,
            &bind_host_input,
            &target_host_input,
        ] {
            let sub = cx.subscribe(input, |_this, _input, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            });
            subscriptions.push(sub);
        }

        self.draft = Some(AddForwardDraft {
            kind: ForwardKind::Local,
            selected_host_id: default_host_id,
            host_picker_open: false,
            awaiting_new_host: false,
            show_advanced: false,
            host_filter_input,
            name_input,
            bind_input,
            target_input,
            bind_host_input,
            target_host_input,
            last_auto_bind: default_bind.to_string(),
            last_auto_target: default_target.to_string(),
            last_auto_name: String::new(),
            _subscriptions: subscriptions,
        });
        cx.notify();
    }

    fn switch_draft_kind(
        &mut self,
        new_kind: ForwardKind,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(draft) = self.draft.as_mut() else {
            return;
        };
        if draft.kind == new_kind {
            return;
        }
        draft.kind = new_kind;
        draft.host_picker_open = false;

        let (next_bind, next_target) = default_ports_for_kind(new_kind);
        let cur_bind = draft.bind_input.read(cx).value().trim().to_string();
        if cur_bind.is_empty() || cur_bind == draft.last_auto_bind {
            draft.bind_input.update(cx, |input, cx| {
                input.set_value(next_bind.to_string(), window, cx);
            });
            draft.last_auto_bind = next_bind.to_string();
        }

        if new_kind != ForwardKind::DynamicSocks5 {
            let cur_target = draft.target_input.read(cx).value().trim().to_string();
            if cur_target.is_empty() || cur_target == draft.last_auto_target {
                draft.target_input.update(cx, |input, cx| {
                    input.set_value(next_target.to_string(), window, cx);
                });
                draft.last_auto_target = next_target.to_string();
            }
        }

        let cur_name = draft.name_input.read(cx).value().trim().to_string();
        if !draft.last_auto_name.is_empty() && cur_name == draft.last_auto_name {
            draft.name_input.update(cx, |input, cx| {
                input.set_value(String::new(), window, cx);
            });
            draft.last_auto_name.clear();
        }

        cx.notify();
    }

    fn apply_preset(&mut self, preset: ForwardPreset, window: &mut Window, cx: &mut Context<Self>) {
        let Some(draft) = self.draft.as_mut() else {
            return;
        };
        draft.kind = preset.kind;
        draft.host_picker_open = false;

        draft.bind_input.update(cx, |input, cx| {
            input.set_value(preset.bind_port.to_string(), window, cx);
        });
        draft.last_auto_bind = preset.bind_port.to_string();

        if preset.kind != ForwardKind::DynamicSocks5 {
            draft.target_input.update(cx, |input, cx| {
                input.set_value(preset.target_port.to_string(), window, cx);
            });
            draft.last_auto_target = preset.target_port.to_string();
        }

        let cur_name = draft.name_input.read(cx).value().trim().to_string();
        if cur_name.is_empty() || cur_name == draft.last_auto_name {
            draft.name_input.update(cx, |input, cx| {
                input.set_value(preset.default_name.to_string(), window, cx);
            });
            draft.last_auto_name = preset.default_name.to_string();
        }
        cx.notify();
    }

    fn validate_draft(
        draft: &AddForwardDraft,
        hosts: &[HostProfile],
        active_ssh_host_id: Option<Uuid>,
        cx: &App,
    ) -> Result<ValidatedDraft, &'static str> {
        let Some(host_id) = resolve_host_id(draft.selected_host_id, active_ssh_host_id, hosts)
        else {
            return Err("forward.error.no_host");
        };
        let host_name = hosts
            .iter()
            .find(|h| h.id == host_id)
            .map(|h| h.name.clone())
            .unwrap_or_else(|| "host".to_string());

        let bind_raw = draft.bind_input.read(cx).value().trim().to_string();
        let bind_host_raw = draft.bind_host_input.read(cx).value().trim().to_string();
        let (bind_host, bind_port) = parse_endpoint_input(&bind_raw, &bind_host_raw)
            .map_err(|_| "forward.error.invalid_bind_port")?;

        let (target_host, target_port) = if draft.kind == ForwardKind::DynamicSocks5 {
            (None, None)
        } else {
            let target_raw = draft.target_input.read(cx).value().trim().to_string();
            let target_host_raw = draft.target_host_input.read(cx).value().trim().to_string();
            let (th, tp) = parse_endpoint_input(&target_raw, &target_host_raw)
                .map_err(|_| "forward.error.invalid_target_port")?;
            (Some(th), Some(tp))
        };

        let custom_name = draft.name_input.read(cx).value().trim().to_string();
        let name = if custom_name.is_empty() {
            default_tunnel_name(draft.kind, bind_port, target_port)
        } else {
            custom_name
        };

        Ok(ValidatedDraft {
            host_id,
            host_name,
            kind: draft.kind,
            name,
            bind_host,
            bind_port,
            target_host,
            target_port,
        })
    }

    fn save_draft(&mut self, start_immediately: bool, cx: &mut Context<Self>) {
        let validation = {
            let Some(ref draft) = self.draft else {
                return;
            };
            let st = self.app_state.read(cx);
            let i18n = st.i18n;
            Self::validate_draft(draft, &st.hosts, st.active_ssh_host_id, cx)
                .map_err(|key| i18n.t(key).to_string())
        };

        let validated = match validation {
            Ok(v) => v,
            Err(msg) => {
                cx.emit(ForwardPanelEvent::Toast(msg));
                return;
            }
        };

        let rule = validated.into_rule();
        self.draft = None;

        self.app_state.update(cx, |st, _| {
            let _ = st.upsert_forward(rule.clone());
        });

        if start_immediately {
            self.start_rule(rule, cx);
        } else {
            cx.notify();
        }
    }

    fn start_rule(&mut self, rule: ForwardRule, cx: &mut Context<Self>) {
        let host_id = rule.host_id;
        let (conn_tx, mut conn_rx) = tokio::sync::mpsc::unbounded_channel::<SshSession>();
        let on_connected: terratty_forward::SshSessionConnectedCallback =
            Arc::new(move |session| {
                let _ = conn_tx.send(session);
            });

        let start_res = self
            .app_state
            .read(cx)
            .start_forward_rule(rule, Some(on_connected));

        let handle = match start_res {
            Ok(handle) => handle,
            Err(err) => {
                cx.emit(ForwardPanelEvent::Toast(err));
                self.refresh_statuses_inner(cx);
                cx.notify();
                return;
            }
        };

        self.refresh_statuses_inner(cx);
        self.sync_refresh_timer(cx);
        cx.notify();

        let app_state = self.app_state.clone();
        let mut state_rx = handle.subscribe_state();
        cx.spawn(async move |this, cx| {
            loop {
                tokio::select! {
                    maybe_sess = conn_rx.recv() => {
                        match maybe_sess {
                            Some(session) => {
                                let ok = this
                                    .update(cx, |panel, cx| {
                                        app_state.update(cx, |st, _| {
                                            st.register_ssh_session(host_id, session);
                                        });
                                        cx.emit(ForwardPanelEvent::SessionConnected);
                                        panel.refresh_statuses_inner(cx);
                                        panel.sync_refresh_timer(cx);
                                        cx.notify();
                                    })
                                    .is_ok();
                                if !ok {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                    changed = state_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        let st = state_rx.borrow_and_update().clone();
                        let should_stop = matches!(st, ForwardState::Stopped);
                        let err_toast = match &st {
                            ForwardState::Error(msg) => Some(msg.clone()),
                            _ => None,
                        };
                        let ok = this
                            .update(cx, |panel, cx| {
                                if let Some(msg) = err_toast {
                                    cx.emit(ForwardPanelEvent::Toast(msg));
                                }
                                panel.refresh_statuses_inner(cx);
                                panel.sync_refresh_timer(cx);
                                cx.notify();
                            })
                            .is_ok();
                        if !ok || should_stop {
                            break;
                        }
                    }
                }
            }
        })
        .detach();
    }

    fn stop_rule(&mut self, rule_id: Uuid, cx: &mut Context<Self>) {
        let manager = Arc::clone(&self.app_state.read(cx).forward_manager);
        let (tx, rx) = tokio::sync::oneshot::channel();
        SharedRuntime::global().spawn(async move {
            let _ = manager.stop_rule(rule_id).await;
            let _ = tx.send(());
        });
        cx.spawn(async move |this, cx| {
            let _ = rx.await;
            let _ = this.update(cx, |panel, cx| {
                panel.refresh_statuses_inner(cx);
                panel.sync_refresh_timer(cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn render_draft_card(
        &self,
        draft: &AddForwardDraft,
        hosts: &[HostProfile],
        online_hosts: &HashMap<Uuid, bool>,
        active_ssh_host_id: Option<Uuid>,
        palette: WarmPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let i18n = self.app_state.read(cx).i18n;
        let kind = draft.kind;

        let form_title = i18n.t("forward.form.title").to_string();
        let form_subtitle = i18n.t("forward.form.subtitle").to_string();
        let step_mode = i18n.t("forward.step.mode").to_string();
        let step_host = i18n.t("forward.step.host").to_string();
        let step_ports = i18n.t("forward.step.ports").to_string();

        let local_title = i18n.t("forward.mode.local.title").to_string();
        let local_desc = i18n.t("forward.mode.local.desc").to_string();
        let remote_title = i18n.t("forward.mode.remote.title").to_string();
        let remote_desc = i18n.t("forward.mode.remote.desc").to_string();
        let socks_title = i18n.t("forward.mode.socks5.title").to_string();
        let socks_desc = i18n.t("forward.mode.socks5.desc").to_string();

        let presets_label = i18n.t("forward.presets.label").to_string();
        let name_label = i18n.t("forward.field.name").to_string();
        let advanced_label = i18n.t("forward.advanced.toggle").to_string();
        let adv_bind_label = i18n.t("forward.advanced.bind_host").to_string();
        let adv_target_label = i18n.t("forward.advanced.target_host").to_string();
        let adv_local_only = i18n.t("forward.advanced.local_only").to_string();
        let adv_lan_open = i18n.t("forward.advanced.lan_open").to_string();
        let adv_target_hint = i18n.t("forward.advanced.target_hint").to_string();

        let connect_hint = i18n.t("forward.connect_first").to_string();
        let cancel_label = i18n.t("common.cancel").to_string();
        let save_only_label = i18n.t("forward.save_only").to_string();
        let save_start_label = i18n.t("forward.save_and_start").to_string();

        let (bind_label, bind_hint, target_label, target_hint) = match kind {
            ForwardKind::Local => (
                i18n.t("forward.field.local_port").to_string(),
                i18n.t("forward.field.local_port_hint").to_string(),
                i18n.t("forward.field.remote_port").to_string(),
                i18n.t("forward.field.remote_port_hint").to_string(),
            ),
            ForwardKind::Remote => (
                i18n.t("forward.field.remote_listen_port").to_string(),
                i18n.t("forward.field.remote_listen_hint").to_string(),
                i18n.t("forward.field.local_service_port").to_string(),
                i18n.t("forward.field.local_service_hint").to_string(),
            ),
            ForwardKind::DynamicSocks5 => (
                i18n.t("forward.field.socks_port").to_string(),
                i18n.t("forward.field.socks_port_hint").to_string(),
                String::new(),
                String::new(),
            ),
        };

        let selected_id = resolve_host_id(draft.selected_host_id, active_ssh_host_id, hosts);
        let selected_host = selected_id.and_then(|id| hosts.iter().find(|h| h.id == id));

        let host_count_badge = format!("{} {}", hosts.len(), i18n.t("forward.host.count_suffix"));
        let add_host_label = i18n.t("forward.host.add_new").to_string();
        let online_label = i18n.t("forward.host.online").to_string();

        let host_selector = if hosts.is_empty() {
            div()
                .p(px(12.0))
                .rounded(px(RADIUS_MD))
                .bg(rgb_hsla(palette.bg_subtle))
                .border_1()
                .border_color(rgba_hsla(palette.border_control))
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
                        .flex_1()
                        .text_size(px(13.0))
                        .text_color(rgb_hsla(palette.text_secondary))
                        .child(Icon::new(IconName::Server).w(px(15.0)).h(px(15.0)))
                        .child(SharedString::from(
                            i18n.t("forward.host.no_hosts").to_string(),
                        )),
                )
                .child(
                    div()
                        .id("fwd-draft-add-host-empty")
                        .cursor_pointer()
                        .flex_shrink_0()
                        .px(px(11.0))
                        .py(px(6.0))
                        .rounded(px(RADIUS_SM))
                        .bg(rgb_hsla(palette.accent))
                        .hover(|s| s.bg(rgb_hsla(palette.accent_hover)))
                        .text_color(rgb_hsla(palette.on_accent))
                        .text_size(px(12.5))
                        .font_semibold()
                        .flex()
                        .items_center()
                        .gap(px(5.0))
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(d) = this.draft.as_mut() {
                                d.awaiting_new_host = true;
                            }
                            cx.emit(ForwardPanelEvent::OpenAddHost);
                        }))
                        .child(Icon::new(IconName::Plus).w(px(13.0)).h(px(13.0)))
                        .child(SharedString::from(add_host_label.clone())),
                )
        } else {
            let picker_open = draft.host_picker_open;
            let action_hint = if picker_open {
                i18n.t("forward.host.collapse").to_string()
            } else {
                i18n.t("forward.host.change").to_string()
            };

            let trigger_left = if let Some(host) = selected_host {
                let is_online = online_hosts.get(&host.id).copied().unwrap_or(false);
                let host_os = host.effective_os();
                let (_, os_fg) = palette.tag_pair_hsla(host_os.accent_tag_color());
                let endpoint = format!("{}@{}:{}", host.username, host.hostname, host.port);
                div()
                    .flex()
                    .items_center()
                    .gap(px(9.0))
                    .min_w_0()
                    .flex_1()
                    .child(render_os_icon(host_os, IconName::Server, 15.5, os_fg))
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_semibold()
                            .text_color(rgb_hsla(palette.text_primary))
                            .flex_shrink_0()
                            .child(SharedString::from(host.name.clone())),
                    )
                    .child(
                        div()
                            .text_size(px(12.5))
                            .text_color(rgb_hsla(palette.text_muted))
                            .truncate()
                            .min_w_0()
                            .flex_1()
                            .child(SharedString::from(endpoint)),
                    )
                    .when(is_online, |el| {
                        el.child(
                            div()
                                .flex_shrink_0()
                                .px(px(7.0))
                                .py(px(2.0))
                                .rounded(px(RADIUS_PILL))
                                .bg(rgb_hsla(palette.ok_soft))
                                .text_color(rgb_hsla(palette.ok))
                                .text_size(px(11.5))
                                .font_medium()
                                .flex()
                                .items_center()
                                .gap(px(4.0))
                                .child(
                                    div()
                                        .w(px(6.0))
                                        .h(px(6.0))
                                        .rounded(px(RADIUS_PILL))
                                        .bg(rgb_hsla(palette.ok)),
                                )
                                .child(SharedString::from(online_label.clone())),
                        )
                    })
            } else {
                div()
                    .text_size(px(13.0))
                    .text_color(rgb_hsla(palette.text_muted))
                    .child(SharedString::from(
                        i18n.t("forward.host.select_placeholder").to_string(),
                    ))
            };

            let trigger = div()
                .id("fwd-draft-host-trigger")
                .cursor_pointer()
                .min_h(px(40.0))
                .px(px(12.0))
                .py(px(8.0))
                .rounded(px(RADIUS_MD))
                .bg(if picker_open {
                    rgb_hsla(palette.bg_selected)
                } else {
                    rgb_hsla(palette.bg_subtle)
                })
                .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                .border_1()
                .border_color(if picker_open {
                    rgba_hsla(palette.accent_border)
                } else {
                    rgba_hsla(palette.border_control)
                })
                .flex()
                .items_center()
                .justify_between()
                .gap(px(10.0))
                .on_click(cx.listener(|this, _, window, cx| {
                    if let Some(d) = this.draft.as_mut() {
                        d.host_picker_open = !d.host_picker_open;
                        if !d.host_picker_open {
                            d.host_filter_input.update(cx, |input, cx| {
                                input.set_value(String::new(), window, cx);
                            });
                        }
                        cx.notify();
                    }
                }))
                .child(trigger_left)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(5.0))
                        .flex_shrink_0()
                        .text_size(px(12.0))
                        .font_medium()
                        .text_color(if picker_open {
                            rgb_hsla(palette.accent_text)
                        } else {
                            rgb_hsla(palette.text_secondary)
                        })
                        .child(SharedString::from(action_hint))
                        .child(Icon::new(IconName::ChevronDown).w(px(14.5)).h(px(14.5))),
                );

            let mut container = div().flex().flex_col().gap(px(6.0)).child(trigger);

            if picker_open {
                let query = draft
                    .host_filter_input
                    .read(cx)
                    .value()
                    .trim()
                    .to_ascii_lowercase();
                let filtered: Vec<&HostProfile> = hosts
                    .iter()
                    .filter(|h| {
                        if query.is_empty() {
                            return true;
                        }
                        h.name.to_ascii_lowercase().contains(&query)
                            || h.hostname.to_ascii_lowercase().contains(&query)
                            || h.username.to_ascii_lowercase().contains(&query)
                    })
                    .collect();

                let mut list_box = div()
                    .id("fwd-draft-host-list")
                    .max_h(px(192.0))
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap(px(2.0));

                if filtered.is_empty() {
                    list_box = list_box.child(
                        div()
                            .px(px(10.0))
                            .py(px(10.0))
                            .text_size(px(12.5))
                            .text_color(rgb_hsla(palette.text_muted))
                            .child(SharedString::from(
                                i18n.t("forward.host.no_match").to_string(),
                            )),
                    );
                } else {
                    for host in filtered {
                        let hid = host.id;
                        let is_selected = selected_id == Some(hid);
                        let is_online = online_hosts.get(&hid).copied().unwrap_or(false);
                        let host_os = host.effective_os();
                        let (_, os_fg) = palette.tag_pair_hsla(host_os.accent_tag_color());
                        let endpoint = format!("{}@{}:{}", host.username, host.hostname, host.port);

                        list_box = list_box.child(
                            div()
                                .id(("fwd-host-opt", hid.as_u128() as usize))
                                .cursor_pointer()
                                .px(px(10.0))
                                .py(px(7.0))
                                .rounded(px(RADIUS_SM))
                                .bg(if is_selected {
                                    rgb_hsla(palette.bg_selected)
                                } else {
                                    rgb_hsla(palette.bg_elevated)
                                })
                                .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(8.0))
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    if let Some(d) = this.draft.as_mut() {
                                        d.selected_host_id = Some(hid);
                                        d.host_picker_open = false;
                                        d.host_filter_input.update(cx, |input, cx| {
                                            input.set_value(String::new(), window, cx);
                                        });
                                        cx.notify();
                                    }
                                }))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(8.0))
                                        .min_w_0()
                                        .flex_1()
                                        .child(render_os_icon(
                                            host_os,
                                            IconName::Server,
                                            14.5,
                                            os_fg,
                                        ))
                                        .child(
                                            div()
                                                .text_size(px(13.0))
                                                .font_semibold()
                                                .text_color(if is_selected {
                                                    rgb_hsla(palette.accent_text)
                                                } else {
                                                    rgb_hsla(palette.text_primary)
                                                })
                                                .flex_shrink_0()
                                                .child(SharedString::from(host.name.clone())),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(12.0))
                                                .text_color(rgb_hsla(palette.text_muted))
                                                .truncate()
                                                .min_w_0()
                                                .flex_1()
                                                .child(SharedString::from(endpoint)),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(6.0))
                                        .flex_shrink_0()
                                        .when(is_online, |el| {
                                            el.child(
                                                div()
                                                    .w(px(6.5))
                                                    .h(px(6.5))
                                                    .rounded(px(RADIUS_PILL))
                                                    .bg(rgb_hsla(palette.ok)),
                                            )
                                        })
                                        .when(is_selected, |el| {
                                            el.child(
                                                Icon::new(IconName::Check)
                                                    .w(px(14.5))
                                                    .h(px(14.5))
                                                    .text_color(rgb_hsla(palette.accent_text)),
                                            )
                                        }),
                                ),
                        );
                    }
                }

                let footer_hint = if hosts.len() == 1 {
                    i18n.t("forward.host.only_one_hint").to_string()
                } else {
                    i18n.t("forward.host.more_hint").to_string()
                };

                let mut dropdown = div()
                    .id("fwd-draft-host-dropdown")
                    .p(px(6.0))
                    .rounded(px(RADIUS_MD))
                    .bg(rgb_hsla(palette.bg_elevated))
                    .border_1()
                    .border_color(rgba_hsla(palette.border_strong))
                    .shadow(palette.popover_shadow())
                    .flex()
                    .flex_col()
                    .gap(px(6.0));

                if hosts.len() > 5 {
                    dropdown = dropdown.child(Input::new(&draft.host_filter_input));
                }

                dropdown = dropdown.child(list_box).child(
                    div()
                        .pt(px(6.0))
                        .px(px(6.0))
                        .border_t_1()
                        .border_color(rgba_hsla(palette.border_subtle))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(rgb_hsla(palette.text_muted))
                                .child(SharedString::from(footer_hint)),
                        )
                        .child(
                            div()
                                .id("fwd-draft-add-host-inline")
                                .cursor_pointer()
                                .px(px(9.0))
                                .py(px(4.0))
                                .rounded(px(RADIUS_SM))
                                .bg(rgba_hsla(palette.accent_soft))
                                .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                                .text_color(rgb_hsla(palette.accent_text))
                                .text_size(px(12.0))
                                .font_medium()
                                .flex()
                                .items_center()
                                .gap(px(4.0))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if let Some(d) = this.draft.as_mut() {
                                        d.awaiting_new_host = true;
                                        d.host_picker_open = false;
                                    }
                                    cx.emit(ForwardPanelEvent::OpenAddHost);
                                }))
                                .child(Icon::new(IconName::Plus).w(px(12.5)).h(px(12.5)))
                                .child(SharedString::from(add_host_label)),
                        ),
                );

                container = container.child(dropdown);
            }

            container
        };

        // Presets strip filtered to current mode
        let cur_bind_val = draft.bind_input.read(cx).value().trim().to_string();
        let cur_target_val = draft.target_input.read(cx).value().trim().to_string();
        let mut preset_pills = div().flex().flex_wrap().items_center().gap(px(6.0));
        for preset in FORWARD_PRESETS.iter().copied().filter(|p| p.kind == kind) {
            let active = cur_bind_val == preset.bind_port
                && (kind == ForwardKind::DynamicSocks5 || cur_target_val == preset.target_port);
            let label = i18n.t(preset.label_key).to_string();
            let port_summary = if preset.kind == ForwardKind::DynamicSocks5 {
                format!(":{}", preset.bind_port)
            } else {
                format!("{} -> {}", preset.bind_port, preset.target_port)
            };

            preset_pills = preset_pills.child(
                div()
                    .id(preset.id)
                    .cursor_pointer()
                    .px(px(10.0))
                    .py(px(4.5))
                    .rounded(px(RADIUS_PILL))
                    .bg(if active {
                        rgba_hsla(palette.accent_soft)
                    } else {
                        rgb_hsla(palette.bg_subtle)
                    })
                    .border_1()
                    .border_color(if active {
                        rgba_hsla(palette.accent_border)
                    } else {
                        rgba_hsla(palette.border_subtle)
                    })
                    .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                    .flex()
                    .items_center()
                    .gap(px(5.0))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.apply_preset(preset, window, cx);
                    }))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .font_medium()
                            .text_color(if active {
                                rgb_hsla(palette.accent_text)
                            } else {
                                rgb_hsla(palette.text_primary)
                            })
                            .child(SharedString::from(label)),
                    )
                    .when(preset.kind != ForwardKind::DynamicSocks5, |el| {
                        el.child(
                            div()
                                .text_size(px(11.5))
                                .text_color(if active {
                                    rgb_hsla(palette.accent_text)
                                } else {
                                    rgb_hsla(palette.text_muted)
                                })
                                .child(SharedString::from(port_summary)),
                        )
                    }),
            );
        }

        // Port inputs row
        let ports_row = if kind == ForwardKind::DynamicSocks5 {
            div().flex().flex_col().gap(px(4.0)).child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .max_w(px(340.0))
                    .child(
                        div()
                            .text_size(px(13.0))
                            .font_medium()
                            .text_color(rgb_hsla(palette.text_primary))
                            .child(SharedString::from(bind_label)),
                    )
                    .child(Input::new(&draft.bind_input))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(rgb_hsla(palette.text_muted))
                            .child(SharedString::from(bind_hint)),
                    ),
            )
        } else {
            div()
                .flex()
                .items_start()
                .gap(px(10.0))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(
                            div()
                                .text_size(px(13.0))
                                .font_medium()
                                .text_color(rgb_hsla(palette.text_primary))
                                .child(SharedString::from(bind_label)),
                        )
                        .child(Input::new(&draft.bind_input))
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(rgb_hsla(palette.text_muted))
                                .child(SharedString::from(bind_hint)),
                        ),
                )
                .child(
                    div().pt(px(26.0)).flex_shrink_0().child(
                        div()
                            .w(px(28.0))
                            .h(px(28.0))
                            .rounded(px(RADIUS_PILL))
                            .bg(rgb_hsla(palette.bg_subtle))
                            .border_1()
                            .border_color(rgba_hsla(palette.border_subtle))
                            .text_color(rgb_hsla(palette.text_secondary))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(Icon::new(IconName::ChevronRight).w(px(14.0)).h(px(14.0))),
                    ),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(
                            div()
                                .text_size(px(13.0))
                                .font_medium()
                                .text_color(rgb_hsla(palette.text_primary))
                                .child(SharedString::from(target_label)),
                        )
                        .child(Input::new(&draft.target_input))
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(rgb_hsla(palette.text_muted))
                                .child(SharedString::from(target_hint)),
                        ),
                )
        };

        // Optional name + collapsible Advanced toggle
        let cur_bind_host = draft.bind_host_input.read(cx).value().trim().to_string();
        let advanced_toggle = div()
            .id("fwd-draft-advanced-toggle")
            .cursor_pointer()
            .flex_shrink_0()
            .h(px(34.0))
            .px(px(11.0))
            .rounded(px(RADIUS_SM))
            .bg(if draft.show_advanced {
                rgb_hsla(palette.bg_selected)
            } else {
                rgb_hsla(palette.bg_subtle)
            })
            .border_1()
            .border_color(if draft.show_advanced {
                rgba_hsla(palette.accent_border)
            } else {
                rgba_hsla(palette.border_subtle)
            })
            .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
            .text_size(px(12.5))
            .font_medium()
            .text_color(if draft.show_advanced {
                rgb_hsla(palette.accent_text)
            } else {
                rgb_hsla(palette.text_secondary)
            })
            .flex()
            .items_center()
            .gap(px(5.0))
            .on_click(cx.listener(|this, _, _, cx| {
                if let Some(d) = this.draft.as_mut() {
                    d.show_advanced = !d.show_advanced;
                    cx.notify();
                }
            }))
            .child(Icon::new(IconName::Settings).w(px(13.5)).h(px(13.5)))
            .child(SharedString::from(advanced_label))
            .child(
                Icon::new(if draft.show_advanced {
                    IconName::ChevronDown
                } else {
                    IconName::ChevronRight
                })
                .w(px(13.0))
                .h(px(13.0)),
            );

        let name_and_adv_row = div()
            .flex()
            .items_end()
            .gap(px(10.0))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_medium()
                            .text_color(rgb_hsla(palette.text_secondary))
                            .child(SharedString::from(name_label)),
                    )
                    .child(Input::new(&draft.name_input)),
            )
            .child(advanced_toggle);

        let advanced_box = draft.show_advanced.then(|| {
            let local_only_active = cur_bind_host.is_empty() || cur_bind_host == "127.0.0.1";
            let lan_active = cur_bind_host == "0.0.0.0";
            let mut panel = div()
                .p(px(12.0))
                .rounded(px(RADIUS_MD))
                .bg(rgb_hsla(palette.bg_subtle))
                .border_1()
                .border_color(rgba_hsla(palette.border_subtle))
                .flex()
                .flex_col()
                .gap(px(10.0));

            let bind_col = div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(5.0))
                .child(
                    div()
                        .text_size(px(12.0))
                        .font_medium()
                        .text_color(rgb_hsla(palette.text_secondary))
                        .child(SharedString::from(adv_bind_label)),
                )
                .child(Input::new(&draft.bind_host_input))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap(px(6.0))
                        .child(host_quick_chip(
                            "fwd-adv-bind-local",
                            adv_local_only,
                            local_only_active,
                            palette,
                            cx.listener(|this, _, window, cx| {
                                if let Some(d) = this.draft.as_mut() {
                                    d.bind_host_input.update(cx, |input, cx| {
                                        input.set_value("127.0.0.1".to_string(), window, cx);
                                    });
                                    cx.notify();
                                }
                            }),
                        ))
                        .child(host_quick_chip(
                            "fwd-adv-bind-lan",
                            adv_lan_open,
                            lan_active,
                            palette,
                            cx.listener(|this, _, window, cx| {
                                if let Some(d) = this.draft.as_mut() {
                                    d.bind_host_input.update(cx, |input, cx| {
                                        input.set_value("0.0.0.0".to_string(), window, cx);
                                    });
                                    cx.notify();
                                }
                            }),
                        )),
                );

            if kind == ForwardKind::DynamicSocks5 {
                panel = panel.child(bind_col);
            } else {
                let target_col = div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(5.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .font_medium()
                            .text_color(rgb_hsla(palette.text_secondary))
                            .child(SharedString::from(adv_target_label)),
                    )
                    .child(Input::new(&draft.target_host_input))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(rgb_hsla(palette.text_muted))
                            .child(SharedString::from(adv_target_hint)),
                    );

                panel = panel.child(
                    div()
                        .flex()
                        .items_start()
                        .gap(px(12.0))
                        .child(bind_col)
                        .child(target_col),
                );
            }
            panel
        });

        // Live preview / validation banner
        let validation = Self::validate_draft(draft, hosts, active_ssh_host_id, cx);
        let is_valid = validation.is_ok();
        let preview_box = match validation {
            Ok(ref valid) => {
                let (badge_bg, badge_fg) = palette.tag_pair_hsla(TagColor::Sage);
                let bind_ep = format_endpoint(&valid.bind_host, valid.bind_port);
                let via_label = format!("{} {}", i18n.t("forward.preview.via"), valid.host_name);
                let (from_text, to_text, tip_prefix, usable_addr) = match valid.kind {
                    ForwardKind::Local => {
                        let target_ep = format_endpoint(
                            valid.target_host.as_deref().unwrap_or(DEFAULT_HOST),
                            valid.target_port.unwrap_or(80),
                        );
                        (
                            format!("{} {bind_ep}", i18n.t("forward.preview.local_from")),
                            format!("{} {target_ep}", i18n.t("forward.preview.local_to")),
                            i18n.t("forward.preview.tip_local").to_string(),
                            bind_ep,
                        )
                    }
                    ForwardKind::Remote => {
                        let target_ep = format_endpoint(
                            valid.target_host.as_deref().unwrap_or(DEFAULT_HOST),
                            valid.target_port.unwrap_or(3000),
                        );
                        (
                            format!("{} {bind_ep}", i18n.t("forward.preview.remote_listen")),
                            format!("{} {target_ep}", i18n.t("forward.preview.remote_to")),
                            i18n.t("forward.preview.tip_remote").to_string(),
                            target_ep,
                        )
                    }
                    ForwardKind::DynamicSocks5 => {
                        let socks_url = format!("socks5://{bind_ep}");
                        (
                            format!("{} {socks_url}", i18n.t("forward.preview.socks_from")),
                            i18n.t("forward.preview.socks_to").to_string(),
                            i18n.t("forward.preview.tip_socks").to_string(),
                            socks_url,
                        )
                    }
                };

                div()
                    .p(px(12.0))
                    .rounded(px(RADIUS_MD))
                    .bg(rgb_hsla(palette.bg_subtle))
                    .border_1()
                    .border_color(rgba_hsla(palette.border_subtle))
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .px(px(8.0))
                                    .py(px(2.0))
                                    .rounded(px(RADIUS_PILL))
                                    .bg(badge_bg)
                                    .text_color(badge_fg)
                                    .text_size(px(11.5))
                                    .font_semibold()
                                    .child(SharedString::from(
                                        i18n.t("forward.preview.badge").to_string(),
                                    )),
                            )
                            .child(preview_node(from_text, true, palette))
                            .child(
                                Icon::new(IconName::ChevronRight)
                                    .w(px(13.0))
                                    .h(px(13.0))
                                    .text_color(rgb_hsla(palette.text_muted)),
                            )
                            .child(preview_node(via_label, false, palette))
                            .child(
                                Icon::new(IconName::ChevronRight)
                                    .w(px(13.0))
                                    .h(px(13.0))
                                    .text_color(rgb_hsla(palette.text_muted)),
                            )
                            .child(preview_node(to_text, false, palette)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(6.0))
                            .text_size(px(12.0))
                            .text_color(rgb_hsla(palette.text_secondary))
                            .child(SharedString::from(tip_prefix))
                            .child(
                                div()
                                    .px(px(7.0))
                                    .py(px(1.5))
                                    .rounded(px(6.0))
                                    .bg(rgb_hsla(palette.bg_surface))
                                    .border_1()
                                    .border_color(rgba_hsla(palette.border_subtle))
                                    .text_size(px(12.0))
                                    .font_semibold()
                                    .text_color(rgb_hsla(palette.text_primary))
                                    .child(SharedString::from(usable_addr)),
                            ),
                    )
            }
            Err(err_key) => div()
                .px(px(12.0))
                .py(px(10.0))
                .rounded(px(RADIUS_MD))
                .bg(rgb_hsla(palette.danger_soft))
                .border_1()
                .border_color(rgb_hsla(palette.danger))
                .text_size(px(12.5))
                .font_medium()
                .text_color(rgb_hsla(palette.danger))
                .child(SharedString::from(i18n.t(err_key).to_string())),
        };

        let mut card = div()
            .p(px(18.0))
            .rounded(px(RADIUS_CARD))
            .bg(rgb_hsla(palette.bg_surface))
            .border_1()
            .border_color(rgba_hsla(palette.border_strong))
            .shadow(palette.card_shadow())
            .flex()
            .flex_col()
            .gap(px(14.0))
            // Form Header
            .child(
                div()
                    .flex()
                    .items_start()
                    .justify_between()
                    .gap(px(10.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(15.0))
                                    .font_semibold()
                                    .text_color(rgb_hsla(palette.text_primary))
                                    .child(SharedString::from(form_title)),
                            )
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(rgb_hsla(palette.text_muted))
                                    .child(SharedString::from(form_subtitle)),
                            ),
                    )
                    .child(
                        div()
                            .id("fwd-draft-close-x")
                            .cursor_pointer()
                            .w(px(28.0))
                            .h(px(28.0))
                            .rounded(px(RADIUS_SM))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_color(rgb_hsla(palette.text_muted))
                            .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.draft = None;
                                cx.notify();
                            }))
                            .child(Icon::new(IconName::Close).w(px(15.0)).h(px(15.0))),
                    ),
            )
            // Step 1: Purpose cards
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(7.0))
                    .child(section_label(step_mode, None, palette))
                    .child(
                        div()
                            .flex()
                            .gap(px(10.0))
                            .child(mode_card(
                                ModeCardProps {
                                    id: "fwd-kind-l",
                                    title: local_title,
                                    desc: local_desc,
                                    badge: "-L",
                                    tag_color: TagColor::Sky,
                                    icon: IconName::Download,
                                    active: kind == ForwardKind::Local,
                                },
                                palette,
                                cx.listener(|this, _, window, cx| {
                                    this.switch_draft_kind(ForwardKind::Local, window, cx);
                                }),
                            ))
                            .child(mode_card(
                                ModeCardProps {
                                    id: "fwd-kind-r",
                                    title: remote_title,
                                    desc: remote_desc,
                                    badge: "-R",
                                    tag_color: TagColor::Lilac,
                                    icon: IconName::Upload,
                                    active: kind == ForwardKind::Remote,
                                },
                                palette,
                                cx.listener(|this, _, window, cx| {
                                    this.switch_draft_kind(ForwardKind::Remote, window, cx);
                                }),
                            ))
                            .child(mode_card(
                                ModeCardProps {
                                    id: "fwd-kind-d",
                                    title: socks_title,
                                    desc: socks_desc,
                                    badge: "-D",
                                    tag_color: TagColor::Peach,
                                    icon: IconName::Globe,
                                    active: kind == ForwardKind::DynamicSocks5,
                                },
                                palette,
                                cx.listener(|this, _, window, cx| {
                                    this.switch_draft_kind(ForwardKind::DynamicSocks5, window, cx);
                                }),
                            )),
                    ),
            )
            // Step 2: Host Picker
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(7.0))
                    .child(section_label(step_host, Some(host_count_badge), palette))
                    .child(host_selector),
            )
            // Step 3: Presets + Ports + Name/Advanced
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(section_label(step_ports, None, palette))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .flex_wrap()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(4.0))
                                    .text_size(px(12.0))
                                    .text_color(rgb_hsla(palette.text_muted))
                                    .child(Icon::new(IconName::Zap).w(px(12.5)).h(px(12.5)))
                                    .child(SharedString::from(presets_label)),
                            )
                            .child(preset_pills),
                    )
                    .child(ports_row)
                    .child(name_and_adv_row),
            );

        if let Some(adv) = advanced_box {
            card = card.child(adv);
        }

        card.child(preview_box).child(
            div()
                .pt(px(4.0))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(12.0))
                .child(
                    div()
                        .text_size(px(12.0))
                        .text_color(rgb_hsla(palette.text_muted))
                        .min_w_0()
                        .flex_1()
                        .child(SharedString::from(connect_hint)),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .flex_shrink_0()
                        .child(
                            div()
                                .id("fwd-draft-cancel")
                                .cursor_pointer()
                                .px(px(12.0))
                                .py(px(7.0))
                                .rounded(px(RADIUS_SM))
                                .bg(rgb_hsla(palette.bg_subtle))
                                .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                                .text_size(px(13.0))
                                .font_medium()
                                .text_color(rgb_hsla(palette.text_secondary))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.draft = None;
                                    cx.notify();
                                }))
                                .child(SharedString::from(cancel_label)),
                        )
                        .child(
                            div()
                                .id("fwd-draft-save")
                                .cursor_pointer()
                                .px(px(13.0))
                                .py(px(7.0))
                                .rounded(px(RADIUS_SM))
                                .bg(rgb_hsla(palette.bg_surface))
                                .border_1()
                                .border_color(rgba_hsla(palette.border_control))
                                .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                                .text_size(px(13.0))
                                .font_medium()
                                .text_color(if is_valid {
                                    rgb_hsla(palette.text_primary)
                                } else {
                                    rgb_hsla(palette.text_muted)
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.save_draft(false, cx);
                                }))
                                .child(SharedString::from(save_only_label)),
                        )
                        .child(
                            div()
                                .id("fwd-draft-save-start")
                                .cursor_pointer()
                                .px(px(15.0))
                                .py(px(7.0))
                                .rounded(px(RADIUS_SM))
                                .bg(if is_valid {
                                    rgb_hsla(palette.accent)
                                } else {
                                    rgb_hsla(palette.bg_subtle)
                                })
                                .when(is_valid, |el| {
                                    el.hover(|s| s.bg(rgb_hsla(palette.accent_hover)))
                                        .shadow(palette.card_shadow())
                                })
                                .text_size(px(13.0))
                                .font_semibold()
                                .text_color(if is_valid {
                                    rgb_hsla(palette.on_accent)
                                } else {
                                    rgb_hsla(palette.text_muted)
                                })
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.save_draft(true, cx);
                                }))
                                .child(Icon::new(IconName::Play).w(px(13.5)).h(px(13.5)))
                                .child(SharedString::from(save_start_label)),
                        ),
                ),
        )
    }
}

impl EventEmitter<PanelEvent> for ForwardPanel {}
impl EventEmitter<ForwardPanelEvent> for ForwardPanel {}

impl Focusable for ForwardPanel {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for ForwardPanel {
    fn panel_name(&self) -> &'static str {
        "forward_panel"
    }

    fn set_active(&mut self, active: bool, _window: &mut Window, cx: &mut Context<Self>) {
        self.panel_active = active;
        self.refresh_statuses_inner(cx);
        self.sync_refresh_timer(cx);
        cx.notify();
    }
}

impl Panel for ForwardPanel {
    fn tab_name(&self, cx: &App) -> Option<SharedString> {
        Some(SharedString::from(
            self.app_state.read(cx).i18n.t("forward.title").to_string(),
        ))
    }

    fn title(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        SharedString::from(self.app_state.read(cx).i18n.t("forward.title").to_string())
    }
}

impl Render for ForwardPanel {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let system_dark = matches!(
            window.appearance(),
            gpui_kit::WindowAppearance::Dark | gpui_kit::WindowAppearance::VibrantDark
        );
        let (palette, i18n, forwards, hosts, online_hosts, active_ssh_host_id) = {
            let state = self.app_state.read(cx);
            let online: HashMap<Uuid, bool> = state
                .hosts
                .iter()
                .map(|h| (h.id, state.is_host_connected(h.id)))
                .collect();
            (
                state.palette(system_dark),
                state.i18n,
                state.forwards.clone(),
                state.hosts.clone(),
                online,
                state.active_ssh_host_id,
            )
        };
        let host_names: HashMap<Uuid, String> =
            hosts.iter().map(|h| (h.id, h.name.clone())).collect();

        let title = i18n.t("forward.title").to_string();
        let add_label = i18n.t("forward.add").to_string();
        let start_label = i18n.t("forward.start").to_string();
        let stop_label = i18n.t("forward.stop").to_string();
        let active_label = i18n.t("forward.status.active").to_string();
        let starting_label = i18n.t("forward.status.starting").to_string();
        let reconnecting_label = i18n.t("forward.status.reconnecting").to_string();
        let stopped_label = i18n.t("forward.status.stopped").to_string();
        let error_label = i18n.t("forward.status.error").to_string();
        let empty_hint = i18n.t("forward.empty_hint").to_string();
        let empty_cta = i18n.t("forward.list.empty_cta").to_string();
        let copied_prefix = i18n.t("forward.copied_toast").to_string();
        let local_tag = i18n.t("forward.list.local_tag").to_string();
        let remote_tag = i18n.t("forward.list.remote_tag").to_string();
        let socks_tag = i18n.t("forward.list.socks_tag").to_string();

        let (icon_bg, icon_fg) = palette.tag_pair_hsla(TagColor::Peach);

        let header = div()
            .flex_shrink_0()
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
                            .bg(icon_bg)
                            .text_color(icon_fg)
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(Icon::new(IconName::ArrowRightLeft).w(px(19.0)).h(px(19.0))),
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
                    .id("forward-add-btn")
                    .cursor_pointer()
                    .h(px(36.0))
                    .px(px(15.0))
                    .rounded(px(RADIUS_MD))
                    .bg(rgb_hsla(palette.accent))
                    .hover(|s| s.bg(rgb_hsla(palette.accent_hover)))
                    .shadow(palette.card_shadow())
                    .text_color(rgb_hsla(palette.on_accent))
                    .text_size(px(14.0))
                    .font_semibold()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_draft(window, cx);
                    }))
                    .child(Icon::new(IconName::Plus).w(px(15.0)).h(px(15.0)))
                    .child(SharedString::from(add_label)),
            );

        let mut body_scroll = div()
            .id("forward-body-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap(px(14.0));

        if let Some(ref draft) = self.draft {
            body_scroll = body_scroll.child(self.render_draft_card(
                draft,
                &hosts,
                &online_hosts,
                active_ssh_host_id,
                palette,
                cx,
            ));
        }

        let mut list = div()
            .id("forward-table-card")
            .flex_shrink_0()
            .rounded(px(RADIUS_CARD))
            .bg(rgb_hsla(palette.bg_surface))
            .border_1()
            .border_color(rgba_hsla(palette.border_subtle))
            .flex()
            .flex_col();

        if forwards.is_empty() {
            let mut empty_card = div()
                .p(px(28.0))
                .flex()
                .flex_col()
                .items_start()
                .gap(px(10.0))
                .child(
                    div()
                        .text_size(px(14.0))
                        .text_color(rgb_hsla(palette.text_muted))
                        .child(SharedString::from(empty_hint)),
                );
            if self.draft.is_none() {
                empty_card = empty_card.child(
                    div()
                        .id("fwd-empty-cta")
                        .cursor_pointer()
                        .px(px(13.0))
                        .py(px(7.0))
                        .rounded(px(RADIUS_MD))
                        .bg(rgba_hsla(palette.accent_soft))
                        .border_1()
                        .border_color(rgba_hsla(palette.accent_border))
                        .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                        .text_size(px(13.0))
                        .font_semibold()
                        .text_color(rgb_hsla(palette.accent_text))
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.open_draft(window, cx);
                        }))
                        .child(Icon::new(IconName::Plus).w(px(14.0)).h(px(14.0)))
                        .child(SharedString::from(empty_cta)),
                );
            }
            list = list.child(empty_card);
        } else {
            for rule in forwards {
                let rule_id = rule.id;
                let rule_for_start = rule.clone();
                let status_opt = self.statuses.get(&rule_id);
                let fwd_state = status_opt
                    .map(|s| s.state.clone())
                    .unwrap_or(ForwardState::Stopped);
                let is_running = fwd_state.is_running();
                let metrics = status_opt.map(|s| s.metrics).unwrap_or_default();

                let (pill_text, pill_color, err_detail) = match &fwd_state {
                    ForwardState::Active => (active_label.clone(), TagColor::Sage, None),
                    ForwardState::Starting => (starting_label.clone(), TagColor::Sky, None),
                    ForwardState::Reconnecting { attempt, .. } => (
                        format!("{reconnecting_label} #{attempt}"),
                        TagColor::Butter,
                        None,
                    ),
                    ForwardState::Stopped => (stopped_label.clone(), TagColor::Gray, None),
                    ForwardState::Error(err) => {
                        (error_label.clone(), TagColor::Rose, Some(err.clone()))
                    }
                };
                let (p_bg, p_fg) = palette.tag_pair_hsla(pill_color);

                let host_label = host_names
                    .get(&rule.host_id)
                    .cloned()
                    .unwrap_or_else(|| "host".to_string());
                let (kind_tag, kind_color) = match rule.kind {
                    ForwardKind::Local => (format!("{local_tag} -L"), TagColor::Sky),
                    ForwardKind::Remote => (format!("{remote_tag} -R"), TagColor::Lilac),
                    ForwardKind::DynamicSocks5 => (format!("{socks_tag} -D"), TagColor::Peach),
                };
                let (k_bg, k_fg) = palette.tag_pair_hsla(kind_color);
                let bound_port = status_opt
                    .and_then(|s| s.bound_port)
                    .unwrap_or(rule.bind_port);
                let bind_ep = format_endpoint(&rule.bind_host, bound_port);
                let (mapping, copyable_addr) = match (&rule.target_host, rule.target_port) {
                    (Some(th), Some(tp)) => {
                        let target_ep = format_endpoint(th, tp);
                        let copy = if rule.kind == ForwardKind::Remote {
                            target_ep.clone()
                        } else {
                            bind_ep.clone()
                        };
                        (format!("{bind_ep}  ->  {target_ep}"), copy)
                    }
                    _ => {
                        let socks_ep = format!("socks5://{bind_ep}");
                        (socks_ep.clone(), socks_ep)
                    }
                };
                let metrics_text = if is_running || metrics.bytes_tx > 0 || metrics.bytes_rx > 0 {
                    Some(format!(
                        "TX {}  RX {}  |  {} conn",
                        format_bytes(metrics.bytes_tx),
                        format_bytes(metrics.bytes_rx),
                        metrics.active_connections
                    ))
                } else {
                    None
                };

                let group = SharedString::from(format!("fwd-row-{rule_id}"));
                let copied_prefix_for_row = copied_prefix.clone();

                let mut card = div()
                    .id(("fwd-row", rule_id.as_u128() as usize))
                    .group(group.clone())
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .px(px(18.0))
                    .py(px(14.0))
                    .border_b_1()
                    .border_color(rgba_hsla(palette.border_subtle))
                    .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
                    // Row 1: Kind pill + Rule name + Status pill + Start/Stop action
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
                                    .flex_1()
                                    .child(
                                        div()
                                            .px(px(8.0))
                                            .py(px(2.0))
                                            .flex_shrink_0()
                                            .rounded(px(RADIUS_PILL))
                                            .bg(k_bg)
                                            .text_color(k_fg)
                                            .text_size(px(12.0))
                                            .font_semibold()
                                            .child(SharedString::from(kind_tag)),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_size(px(14.5))
                                            .font_semibold()
                                            .text_color(rgb_hsla(palette.text_primary))
                                            .truncate()
                                            .child(SharedString::from(rule.name.clone())),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .flex_shrink_0()
                                    .child(
                                        div()
                                            .px(px(9.0))
                                            .py(px(3.0))
                                            .rounded(px(RADIUS_PILL))
                                            .bg(p_bg)
                                            .text_color(p_fg)
                                            .text_size(px(12.5))
                                            .font_medium()
                                            .child(SharedString::from(pill_text)),
                                    )
                                    .child(
                                        div()
                                            .id(("fwd-toggle", rule_id.as_u128() as usize))
                                            .cursor_pointer()
                                            .px(px(12.0))
                                            .py(px(4.0))
                                            .rounded(px(RADIUS_SM))
                                            .bg(if is_running {
                                                rgb_hsla(palette.danger_soft)
                                            } else {
                                                rgb_hsla(palette.ok_soft)
                                            })
                                            .text_color(if is_running {
                                                rgb_hsla(palette.danger)
                                            } else {
                                                rgb_hsla(palette.ok)
                                            })
                                            .text_size(px(13.0))
                                            .font_medium()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if is_running {
                                                    this.stop_rule(rule_id, cx);
                                                } else {
                                                    this.start_rule(rule_for_start.clone(), cx);
                                                }
                                            }))
                                            .child(SharedString::from(if is_running {
                                                stop_label.clone()
                                            } else {
                                                start_label.clone()
                                            })),
                                    ),
                            ),
                    )
                    // Row 2: Full-width mapping address + hover copy/delete + host badge
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(13.0))
                                    .text_color(rgb_hsla(palette.text_secondary))
                                    .truncate()
                                    .child(SharedString::from(mapping)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .flex_shrink_0()
                                    .child(
                                        div()
                                            .id(("fwd-copy", rule_id.as_u128() as usize))
                                            .cursor_pointer()
                                            .p(px(4.0))
                                            .rounded(px(RADIUS_SM))
                                            .opacity(0.0)
                                            .group_hover(group.clone(), |s| s.opacity(1.0))
                                            .text_color(rgb_hsla(palette.text_secondary))
                                            .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
                                            .on_click(cx.listener(move |_this, _, _, cx| {
                                                crate::clipboard::write_text(
                                                    copyable_addr.clone(),
                                                    cx,
                                                );
                                                cx.emit(ForwardPanelEvent::Toast(format!(
                                                    "{copied_prefix_for_row} {copyable_addr}"
                                                )));
                                            }))
                                            .child(
                                                Icon::new(IconName::Copy).w(px(14.5)).h(px(14.5)),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .id(("fwd-del", rule_id.as_u128() as usize))
                                            .cursor_pointer()
                                            .p(px(4.0))
                                            .rounded(px(RADIUS_SM))
                                            .opacity(0.0)
                                            .group_hover(group, |s| s.opacity(1.0))
                                            .text_color(rgb_hsla(palette.danger))
                                            .hover(|s| s.bg(rgb_hsla(palette.danger_soft)))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.app_state.update(cx, |st, _| {
                                                    let _ = st.delete_forward(rule_id);
                                                });
                                                this.statuses.remove(&rule_id);
                                                this.sync_refresh_timer(cx);
                                                cx.notify();
                                            }))
                                            .child(
                                                Icon::new(IconName::Delete).w(px(15.0)).h(px(15.0)),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .px(px(8.0))
                                            .py(px(2.0))
                                            .rounded(px(RADIUS_SM))
                                            .bg(rgb_hsla(palette.bg_subtle))
                                            .text_size(px(12.5))
                                            .text_color(rgb_hsla(palette.text_muted))
                                            .child(SharedString::from(host_label)),
                                    ),
                            ),
                    );

                if let Some(m_line) = metrics_text {
                    card = card.child(
                        div()
                            .text_size(px(12.5))
                            .text_color(rgb_hsla(palette.text_muted))
                            .child(SharedString::from(m_line)),
                    );
                }
                if let Some(err) = err_detail {
                    card = card.child(
                        div()
                            .text_size(px(12.5))
                            .text_color(rgb_hsla(palette.danger))
                            .truncate()
                            .child(SharedString::from(err)),
                    );
                }

                list = list.child(card);
            }
        }

        body_scroll = body_scroll.child(list);

        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb_hsla(palette.bg_canvas))
            .p(px(24.0))
            .gap(px(14.0))
            .child(header)
            .child(body_scroll)
    }
}

trait WhenExt: Sized {
    fn when(self, cond: bool, f: impl FnOnce(Self) -> Self) -> Self {
        if cond { f(self) } else { self }
    }
}

impl<T> WhenExt for T {}

struct ModeCardProps {
    id: &'static str,
    title: String,
    desc: String,
    badge: &'static str,
    tag_color: TagColor,
    icon: IconName,
    active: bool,
}

fn mode_card(
    props: ModeCardProps,
    palette: WarmPalette,
    on_click: impl Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let (badge_bg, badge_fg) = palette.tag_pair_hsla(props.tag_color);
    let (bg, border) = if props.active {
        (
            rgba_hsla(palette.accent_row),
            rgba_hsla(palette.accent_border),
        )
    } else {
        (
            rgb_hsla(palette.bg_subtle),
            rgba_hsla(palette.border_subtle),
        )
    };

    div()
        .id(props.id)
        .cursor_pointer()
        .flex_1()
        .min_w_0()
        .p(px(11.0))
        .rounded(px(RADIUS_LG))
        .bg(bg)
        .border_1()
        .border_color(border)
        .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
        .flex()
        .flex_col()
        .gap(px(6.0))
        .on_click(on_click)
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(6.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(7.0))
                        .min_w_0()
                        .child(
                            div()
                                .w(px(24.0))
                                .h(px(24.0))
                                .flex_shrink_0()
                                .rounded(px(7.0))
                                .bg(badge_bg)
                                .text_color(badge_fg)
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(Icon::new(props.icon).w(px(13.5)).h(px(13.5))),
                        )
                        .child(
                            div()
                                .text_size(px(13.0))
                                .font_semibold()
                                .text_color(if props.active {
                                    rgb_hsla(palette.accent_text)
                                } else {
                                    rgb_hsla(palette.text_primary)
                                })
                                .truncate()
                                .child(SharedString::from(props.title)),
                        ),
                )
                .child(
                    div()
                        .px(px(6.5))
                        .py(px(1.5))
                        .flex_shrink_0()
                        .rounded(px(RADIUS_PILL))
                        .bg(badge_bg)
                        .text_color(badge_fg)
                        .text_size(px(11.0))
                        .font_semibold()
                        .child(SharedString::from(props.badge)),
                ),
        )
        .child(
            div()
                .text_size(px(11.5))
                .text_color(rgb_hsla(palette.text_secondary))
                .child(SharedString::from(props.desc)),
        )
}

fn section_label(
    title: String,
    right_badge: Option<String>,
    palette: WarmPalette,
) -> impl IntoElement {
    let mut row = div()
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.0))
        .child(
            div()
                .text_size(px(12.5))
                .font_semibold()
                .text_color(rgb_hsla(palette.text_secondary))
                .child(SharedString::from(title)),
        );
    if let Some(badge) = right_badge {
        row = row.child(
            div()
                .text_size(px(12.0))
                .text_color(rgb_hsla(palette.text_muted))
                .child(SharedString::from(badge)),
        );
    }
    row
}

fn host_quick_chip(
    id: &'static str,
    label: String,
    active: bool,
    palette: WarmPalette,
    on_click: impl Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .cursor_pointer()
        .px(px(8.0))
        .py(px(3.0))
        .rounded(px(RADIUS_PILL))
        .bg(if active {
            rgba_hsla(palette.accent_soft)
        } else {
            rgb_hsla(palette.bg_surface)
        })
        .border_1()
        .border_color(if active {
            rgba_hsla(palette.accent_border)
        } else {
            rgba_hsla(palette.border_subtle)
        })
        .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
        .text_size(px(11.5))
        .font_medium()
        .text_color(if active {
            rgb_hsla(palette.accent_text)
        } else {
            rgb_hsla(palette.text_secondary)
        })
        .on_click(on_click)
        .child(SharedString::from(label))
}

fn preview_node(text: String, emphasize: bool, palette: WarmPalette) -> impl IntoElement {
    div()
        .px(px(8.0))
        .py(px(3.0))
        .rounded(px(7.0))
        .bg(rgb_hsla(palette.bg_surface))
        .border_1()
        .border_color(if emphasize {
            rgba_hsla(palette.accent_border)
        } else {
            rgba_hsla(palette.border_subtle)
        })
        .text_size(px(12.0))
        .font_medium()
        .text_color(if emphasize {
            rgb_hsla(palette.accent_text)
        } else {
            rgb_hsla(palette.text_primary)
        })
        .child(SharedString::from(text))
}

fn resolve_host_id(
    selected: Option<Uuid>,
    active_ssh_host_id: Option<Uuid>,
    hosts: &[HostProfile],
) -> Option<Uuid> {
    if let Some(id) = selected
        && hosts.iter().any(|h| h.id == id)
    {
        return Some(id);
    }
    if let Some(aid) = active_ssh_host_id
        && hosts.iter().any(|h| h.id == aid)
    {
        return Some(aid);
    }
    hosts.first().map(|h| h.id)
}

fn default_ports_for_kind(kind: ForwardKind) -> (&'static str, &'static str) {
    match kind {
        ForwardKind::Local => ("8080", "80"),
        ForwardKind::Remote => ("8080", "3000"),
        ForwardKind::DynamicSocks5 => ("1080", ""),
    }
}

fn parse_valid_port(raw: &str) -> Result<u16, EndpointError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(EndpointError::EmptyPort);
    }
    let port = trimmed
        .parse::<u16>()
        .map_err(|_| EndpointError::InvalidPort)?;
    if port == 0 {
        return Err(EndpointError::InvalidPort);
    }
    Ok(port)
}

fn parse_endpoint_input(raw: &str, fallback_host: &str) -> Result<(String, u16), EndpointError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(EndpointError::EmptyPort);
    }
    let default_host = {
        let fh = fallback_host.trim();
        if fh.is_empty() { DEFAULT_HOST } else { fh }
    };
    if default_host.chars().any(char::is_whitespace) {
        return Err(EndpointError::InvalidHost);
    }

    // 1. Bare port number (beginner path): "8080" -> ("127.0.0.1", 8080)
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let port = parse_valid_port(trimmed)?;
        return Ok((default_host.to_string(), port));
    }

    // 2. Bracketed IPv6 host:port: "[::1]:8080"
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((host, port_str)) = rest.split_once("]:") else {
            return Err(EndpointError::InvalidHost);
        };
        let host = host.trim();
        if host.is_empty() || host.chars().any(char::is_whitespace) {
            return Err(EndpointError::InvalidHost);
        }
        let port = parse_valid_port(port_str)?;
        return Ok((host.to_string(), port));
    }

    // 3. host:port or :port
    let Some((host_part, port_part)) = trimmed.rsplit_once(':') else {
        return Err(EndpointError::InvalidPort);
    };
    let host_part = host_part.trim();
    if host_part.contains(':') || host_part.chars().any(char::is_whitespace) {
        return Err(EndpointError::InvalidHost);
    }
    let port = parse_valid_port(port_part)?;
    let host = if host_part.is_empty() {
        default_host
    } else {
        host_part
    };
    Ok((host.to_string(), port))
}

fn format_endpoint(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn default_tunnel_name(kind: ForwardKind, bind_port: u16, target_port: Option<u16>) -> String {
    match kind {
        ForwardKind::Local => {
            let tp = target_port.unwrap_or(80);
            let service = match tp {
                80 | 443 => Some("Web"),
                5432 => Some("PostgreSQL"),
                3306 => Some("MySQL"),
                6379 => Some("Redis"),
                27017 => Some("MongoDB"),
                8888 => Some("Jupyter"),
                3389 => Some("RDP"),
                5900 => Some("VNC"),
                _ => None,
            };
            match service {
                Some(svc) => format!("{svc} ({bind_port} -> {tp})"),
                None => format!("Local ({bind_port} -> {tp})"),
            }
        }
        ForwardKind::Remote => {
            let tp = target_port.unwrap_or(3000);
            format!("Remote ({bind_port} -> {tp})")
        }
        ForwardKind::DynamicSocks5 => format!("SOCKS5 (:{bind_port})"),
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.1} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use terratty_core::{ForwardKind, HostProfile};

    use super::{
        EndpointError, FORWARD_PRESETS, default_ports_for_kind, default_tunnel_name,
        format_endpoint, parse_endpoint_input, resolve_host_id,
    };

    #[test]
    fn parses_bare_ports_and_host_port_variants() {
        assert_eq!(
            parse_endpoint_input("8080", "127.0.0.1"),
            Ok(("127.0.0.1".to_string(), 8080))
        );
        assert_eq!(
            parse_endpoint_input("5432", "0.0.0.0"),
            Ok(("0.0.0.0".to_string(), 5432))
        );
        assert_eq!(
            parse_endpoint_input("10.0.0.5:3306", "127.0.0.1"),
            Ok(("10.0.0.5".to_string(), 3306))
        );
        assert_eq!(
            parse_endpoint_input(":1080", ""),
            Ok(("127.0.0.1".to_string(), 1080))
        );
        assert_eq!(
            parse_endpoint_input("[::1]:8443", "127.0.0.1"),
            Ok(("::1".to_string(), 8443))
        );
    }

    #[test]
    fn rejects_invalid_or_zero_ports_and_malformed_hosts() {
        assert_eq!(
            parse_endpoint_input("", "127.0.0.1"),
            Err(EndpointError::EmptyPort)
        );
        assert_eq!(
            parse_endpoint_input("0", "127.0.0.1"),
            Err(EndpointError::InvalidPort)
        );
        assert_eq!(
            parse_endpoint_input("70000", "127.0.0.1"),
            Err(EndpointError::InvalidPort)
        );
        assert_eq!(
            parse_endpoint_input("not-a-port", "127.0.0.1"),
            Err(EndpointError::InvalidPort)
        );
        assert_eq!(
            parse_endpoint_input("127.0.0.1:0", "127.0.0.1"),
            Err(EndpointError::InvalidPort)
        );
        assert_eq!(
            parse_endpoint_input("bad host:8080", "127.0.0.1"),
            Err(EndpointError::InvalidHost)
        );
        assert_eq!(
            parse_endpoint_input("::1:8080", "127.0.0.1"),
            Err(EndpointError::InvalidHost)
        );
    }

    #[test]
    fn generates_readable_default_tunnel_names() {
        assert_eq!(
            default_tunnel_name(ForwardKind::Local, 15432, Some(5432)),
            "PostgreSQL (15432 -> 5432)"
        );
        assert_eq!(
            default_tunnel_name(ForwardKind::Local, 8080, Some(80)),
            "Web (8080 -> 80)"
        );
        assert_eq!(
            default_tunnel_name(ForwardKind::Remote, 8080, Some(3000)),
            "Remote (8080 -> 3000)"
        );
        assert_eq!(
            default_tunnel_name(ForwardKind::DynamicSocks5, 1080, None),
            "SOCKS5 (:1080)"
        );
    }

    #[test]
    fn formats_ipv4_and_ipv6_endpoints() {
        assert_eq!(format_endpoint("127.0.0.1", 8080), "127.0.0.1:8080");
        assert_eq!(format_endpoint("::1", 8080), "[::1]:8080");
    }

    #[test]
    fn resolves_host_selection_with_graceful_fallback() {
        let h1 = HostProfile::new("alpha", "10.0.0.1", "root");
        let h2 = HostProfile::new("beta", "10.0.0.2", "ubuntu");
        let hosts = vec![h1.clone(), h2.clone()];

        assert_eq!(
            resolve_host_id(Some(h2.id), Some(h1.id), &hosts),
            Some(h2.id)
        );
        assert_eq!(resolve_host_id(None, Some(h2.id), &hosts), Some(h2.id));
        assert_eq!(resolve_host_id(None, None, &hosts), Some(h1.id));
        assert_eq!(resolve_host_id(None, None, &[]), None);
    }

    #[test]
    fn presets_and_mode_defaults_are_all_valid() {
        for kind in [
            ForwardKind::Local,
            ForwardKind::Remote,
            ForwardKind::DynamicSocks5,
        ] {
            let (bind, target) = default_ports_for_kind(kind);
            assert!(parse_endpoint_input(bind, "127.0.0.1").is_ok());
            if kind != ForwardKind::DynamicSocks5 {
                assert!(parse_endpoint_input(target, "127.0.0.1").is_ok());
            }
        }

        for preset in FORWARD_PRESETS {
            assert!(parse_endpoint_input(preset.bind_port, "127.0.0.1").is_ok());
            if preset.kind != ForwardKind::DynamicSocks5 {
                assert!(parse_endpoint_input(preset.target_port, "127.0.0.1").is_ok());
            }
        }
    }
}
