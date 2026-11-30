use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use gpui_kit::assets::IconName;
use gpui_kit::base::StyledExt;
use gpui_kit::component::Icon;
use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent};
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::{
    App, AppContext, Context, Entity, EventEmitter, FocusHandle, Focusable, InteractiveElement,
    IntoElement, ParentElement, Render, SharedString, StatefulInteractiveElement, Styled, Task,
    Window, div, px,
};
use terratty_core::{ForwardKind, ForwardRule, SharedRuntime, TagColor};
use terratty_forward::{ForwardState, ForwardStatus, SshTunnelTransport};
use terratty_ssh::SshSession;
use uuid::Uuid;

use crate::state::AppState;
use crate::theme::{
    RADIUS_CARD, RADIUS_LG, RADIUS_MD, RADIUS_PILL, RADIUS_SM, WarmPalette, rgb_hsla, rgba_hsla,
};

/// Events emitted by `ForwardPanel` so `WorkspaceView` updates SSH session indicators & toasts.
#[derive(Debug, Clone)]
pub enum ForwardPanelEvent {
    SessionConnected,
    Toast(String),
}

struct AddForwardDraft {
    kind: ForwardKind,
    host_idx: usize,
    name_input: Entity<InputState>,
    bind_input: Entity<InputState>,
    target_input: Entity<InputState>,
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
        let name_input = cx.new(|cx| InputState::new(window, cx).placeholder("Tunnel Name"));
        let bind_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("127.0.0.1:15432")
                .default_value("127.0.0.1:15432")
        });
        let target_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("127.0.0.1:5432")
                .default_value("127.0.0.1:5432")
        });
        let default_idx = {
            let st = self.app_state.read(cx);
            st.active_ssh_host_id
                .and_then(|aid| st.hosts.iter().position(|h| h.id == aid))
                .unwrap_or(0)
        };
        self.draft = Some(AddForwardDraft {
            kind: ForwardKind::Local,
            host_idx: default_idx,
            name_input,
            bind_input,
            target_input,
        });
        cx.notify();
    }

    fn save_draft(&mut self, cx: &mut Context<Self>) {
        let Some(draft) = self.draft.take() else {
            return;
        };
        let hosts = &self.app_state.read(cx).hosts;
        let Some(host_id) = hosts
            .get(draft.host_idx)
            .or_else(|| hosts.first())
            .map(|h| h.id)
        else {
            cx.emit(ForwardPanelEvent::Toast(
                "Add an SSH host before creating a tunnel".to_string(),
            ));
            return;
        };
        let name = draft.name_input.read(cx).value().trim().to_string();
        let bind_raw = draft.bind_input.read(cx).value().trim().to_string();
        let target_raw = draft.target_input.read(cx).value().trim().to_string();

        let (bind_host, bind_port) = split_host_port(&bind_raw, 1080);
        let name = if name.is_empty() {
            format!("{} :{bind_port}", draft.kind.as_str())
        } else {
            name
        };

        let rule = match draft.kind {
            ForwardKind::Local => {
                let (th, tp) = split_host_port(&target_raw, 80);
                ForwardRule::new_local(host_id, name, bind_host, bind_port, th, tp)
            }
            ForwardKind::Remote => {
                let (th, tp) = split_host_port(&target_raw, 80);
                ForwardRule::new_remote(host_id, name, bind_host, bind_port, th, tp)
            }
            ForwardKind::DynamicSocks5 => {
                ForwardRule::new_socks5(host_id, name, bind_host, bind_port)
            }
        };

        self.app_state.update(cx, |st, _| {
            let _ = st.upsert_forward(rule);
        });
        cx.notify();
    }

    fn start_rule(&mut self, rule: ForwardRule, cx: &mut Context<Self>) {
        let host_id = rule.host_id;
        let (existing_session, connect_cfg, manager) = {
            let st = self.app_state.read(cx);
            let existing = st.get_live_ssh_session(host_id);
            let cfg = st
                .hosts
                .iter()
                .find(|h| h.id == host_id)
                .map(|h| st.build_ssh_connect_config(h));
            (existing, cfg, Arc::clone(&st.forward_manager))
        };

        if let Some(session) = existing_session {
            let transport = Arc::new(SshTunnelTransport::new(session));
            let res = {
                let _guard = SharedRuntime::global().handle().enter();
                manager.start_rule(rule.clone(), transport)
            };
            match res {
                Ok(_handle) => {
                    self.refresh_statuses_inner(cx);
                    self.sync_refresh_timer(cx);
                    cx.notify();
                }
                Err(err) => {
                    cx.emit(ForwardPanelEvent::Toast(format!(
                        "Failed to start tunnel: {err}"
                    )));
                }
            }
            return;
        }

        let Some(cfg) = connect_cfg else {
            cx.emit(ForwardPanelEvent::Toast(
                "Target SSH host no longer exists in vault".to_string(),
            ));
            return;
        };

        // Auto-connect SSH host asynchronously, then launch the tunnel on SharedRuntime.
        let (tx, rx) = tokio::sync::oneshot::channel();
        let rule_clone = rule.clone();
        SharedRuntime::global().spawn(async move {
            let res = match SshSession::connect(cfg).await {
                Ok(session) => {
                    let transport = Arc::new(SshTunnelTransport::new(session.clone()));
                    manager
                        .start_rule(rule_clone, transport)
                        .map(|_| session)
                        .map_err(|e| e.to_string())
                }
                Err(err) => Err(format!("SSH connect failed: {err}")),
            };
            let _ = tx.send(res);
        });

        let app_state = self.app_state.clone();
        cx.spawn(async move |this, cx| {
            let Ok(outcome) = rx.await else {
                return;
            };
            let _ = this.update(cx, |panel, cx| match outcome {
                Ok(session) => {
                    app_state.update(cx, |st, _| {
                        st.register_ssh_session(host_id, session);
                    });
                    cx.emit(ForwardPanelEvent::SessionConnected);
                    panel.refresh_statuses_inner(cx);
                    panel.sync_refresh_timer(cx);
                    cx.notify();
                }
                Err(err) => {
                    cx.emit(ForwardPanelEvent::Toast(err));
                    panel.refresh_statuses_inner(cx);
                    cx.notify();
                }
            });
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
        let state = self.app_state.read(cx);
        let palette = state.palette(system_dark);
        let i18n = state.i18n;
        let forwards = state.forwards.clone();
        let hosts = state.hosts.clone();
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
        let save_label = i18n.t("common.save").to_string();
        let cancel_label = i18n.t("common.cancel").to_string();

        let (icon_bg, icon_fg) = palette.tag_pair_hsla(TagColor::Peach);

        let mut root = div()
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb_hsla(palette.bg_canvas))
            .p(px(24.0))
            .gap(px(14.0))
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
                                    .bg(icon_bg)
                                    .text_color(icon_fg)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(
                                        Icon::new(IconName::ArrowRightLeft).w(px(19.0)).h(px(19.0)),
                                    ),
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
                    ),
            );

        if let Some(ref draft) = self.draft {
            let kind = draft.kind;
            let host_count = hosts.len();
            let chosen_host = hosts
                .get(draft.host_idx)
                .or_else(|| hosts.first())
                .map(|h| h.name.clone())
                .unwrap_or_else(|| "No hosts in vault".to_string());

            root = root.child(
                div()
                    .p(px(12.0))
                    .rounded(px(RADIUS_LG))
                    .bg(rgb_hsla(palette.bg_surface))
                    .border_1()
                    .border_color(rgba_hsla(palette.border_strong))
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex()
                            .gap(px(6.0))
                            .child(kind_chip(
                                "fwd-kind-l",
                                "Local (-L)",
                                kind == ForwardKind::Local,
                                palette,
                                cx.listener(|this, _, _, cx| {
                                    if let Some(d) = this.draft.as_mut() {
                                        d.kind = ForwardKind::Local;
                                        cx.notify();
                                    }
                                }),
                            ))
                            .child(kind_chip(
                                "fwd-kind-r",
                                "Remote (-R)",
                                kind == ForwardKind::Remote,
                                palette,
                                cx.listener(|this, _, _, cx| {
                                    if let Some(d) = this.draft.as_mut() {
                                        d.kind = ForwardKind::Remote;
                                        cx.notify();
                                    }
                                }),
                            ))
                            .child(kind_chip(
                                "fwd-kind-d",
                                "SOCKS5 (-D)",
                                kind == ForwardKind::DynamicSocks5,
                                palette,
                                cx.listener(|this, _, _, cx| {
                                    if let Some(d) = this.draft.as_mut() {
                                        d.kind = ForwardKind::DynamicSocks5;
                                        cx.notify();
                                    }
                                }),
                            )),
                    )
                    .child(
                        div()
                            .id("fwd-draft-host-cycle")
                            .cursor_pointer()
                            .px(px(10.0))
                            .py(px(5.0))
                            .rounded(px(RADIUS_SM))
                            .bg(rgb_hsla(palette.bg_subtle))
                            .border_1()
                            .border_color(rgba_hsla(palette.border_subtle))
                            .flex()
                            .items_center()
                            .justify_between()
                            .text_xs()
                            .text_color(rgb_hsla(palette.text_primary))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if let Some(d) = this.draft.as_mut()
                                    && host_count > 0
                                {
                                    d.host_idx = (d.host_idx + 1) % host_count;
                                    cx.notify();
                                }
                            }))
                            .child(SharedString::from(format!("Host: {chosen_host}")))
                            .child(Icon::new(IconName::ChevronDown)),
                    )
                    .child(Input::new(&draft.name_input))
                    .child(Input::new(&draft.bind_input))
                    .when(kind != ForwardKind::DynamicSocks5, |this| {
                        this.child(Input::new(&draft.target_input))
                    })
                    .child(
                        div()
                            .flex()
                            .justify_end()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .id("fwd-draft-cancel")
                                    .cursor_pointer()
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(RADIUS_SM))
                                    .bg(rgb_hsla(palette.bg_subtle))
                                    .text_xs()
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
                                    .px(px(12.0))
                                    .py(px(5.0))
                                    .rounded(px(RADIUS_SM))
                                    .bg(rgb_hsla(palette.accent))
                                    .text_xs()
                                    .text_color(rgb_hsla(palette.on_accent))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.save_draft(cx);
                                    }))
                                    .child(SharedString::from(save_label)),
                            ),
                    ),
            );
        }

        let mut list = div()
            .id("forward-table-card")
            .flex_1()
            .overflow_y_scroll()
            .rounded(px(RADIUS_CARD))
            .bg(rgb_hsla(palette.bg_surface))
            .border_1()
            .border_color(rgba_hsla(palette.border_subtle))
            .flex()
            .flex_col();

        if forwards.is_empty() {
            list = list.child(
                div()
                    .p(px(28.0))
                    .text_size(px(14.0))
                    .text_color(rgb_hsla(palette.text_muted))
                    .child(SharedString::from(empty_hint)),
            );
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
                    ForwardKind::Local => ("-L", TagColor::Sky),
                    ForwardKind::Remote => ("-R", TagColor::Lilac),
                    ForwardKind::DynamicSocks5 => ("-D", TagColor::Peach),
                };
                let (k_bg, k_fg) = palette.tag_pair_hsla(kind_color);
                let bound_port = status_opt
                    .and_then(|s| s.bound_port)
                    .unwrap_or(rule.bind_port);
                let mapping = match (&rule.target_host, rule.target_port) {
                    (Some(th), Some(tp)) => {
                        format!("{}:{bound_port} -> {th}:{tp}", rule.bind_host)
                    }
                    _ => format!("{}:{bound_port} (SOCKS5)", rule.bind_host),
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
                                            .text_size(px(12.5))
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
                    // Row 2: Full-width mapping address + host tag + compact hover delete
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
                                    .gap(px(8.0))
                                    .flex_shrink_0()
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

        root.child(list)
    }
}

trait WhenExt: Sized {
    fn when(self, cond: bool, f: impl FnOnce(Self) -> Self) -> Self {
        if cond { f(self) } else { self }
    }
}

impl<T> WhenExt for T {}

fn kind_chip(
    id: &'static str,
    label: &'static str,
    active: bool,
    palette: WarmPalette,
    on_click: impl Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let (bg, fg, border) = if active {
        (
            rgb_hsla(palette.bg_surface),
            rgb_hsla(palette.accent_text),
            rgba_hsla(palette.accent_border),
        )
    } else {
        (
            rgb_hsla(palette.bg_subtle),
            rgb_hsla(palette.text_secondary),
            rgba_hsla(palette.border_subtle),
        )
    };
    div()
        .id(id)
        .cursor_pointer()
        .px(px(9.0))
        .py(px(4.0))
        .rounded(px(RADIUS_PILL))
        .bg(bg)
        .border_1()
        .border_color(border)
        .text_xs()
        .text_color(fg)
        .on_click(on_click)
        .child(SharedString::from(label))
}

fn split_host_port(raw: &str, default_port: u16) -> (String, u16) {
    if let Some((h, p)) = raw.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.to_string(), port);
    }
    if let Ok(port) = raw.parse::<u16>() {
        return ("127.0.0.1".to_string(), port);
    }
    ("127.0.0.1".to_string(), default_port)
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
