use std::sync::Arc;
use std::time::Duration;

use gpui_kit::assets::IconName;
use gpui_kit::base::StyledExt;
use gpui_kit::component::Icon;
use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent};
use gpui_kit::{
    App, Context, Entity, EventEmitter, FocusHandle, Focusable, InteractiveElement, IntoElement,
    ParentElement, Render, SharedString, StatefulInteractiveElement, Styled, Task, Window, div, px,
};
use terratty_core::{HostOs, SharedRuntime, TagColor};
use terratty_monitor::{
    HostMonitorSession, HostTelemetrySample, MonitorConfig, MonitorPlatform, sanitize_probe_stderr,
};
use terratty_ssh::SshSession;
use uuid::Uuid;

use crate::assets::render_os_icon;
use crate::ssh_progress::SshAttemptOrigin;
use crate::state::AppState;
use crate::theme::{
    RADIUS_LG, RADIUS_MD, RADIUS_PILL, RADIUS_SM, WarmPalette, rgb_hsla, rgba_hsla,
};

const POLL_INTERVAL_OPTIONS: [u64; 4] = [1, 2, 5, 10];

/// Lifecycle events emitted by `MonitorPanel` to `WorkspaceView`.
#[derive(Debug, Clone)]
pub enum MonitorPanelEvent {
    SessionConnected(Uuid),
    Toast(String),
}

/// On-demand zero-agent Host Monitor inspector panel wired to `terratty_monitor::HostMonitorSession`.
///
/// Supports direct host selection and on-demand SSH dialing right from the Monitor page,
/// configurable polling cadence (`1s`/`2s`/`5s`/`10s`), manual pause/resume, and immediate
/// refresh while strictly forwarding panel visibility and window focus into `HostMonitorSession`
/// so zero remote probes or timers run when hidden or unfocused.
pub struct MonitorPanel {
    app_state: Entity<AppState>,
    focus_handle: FocusHandle,
    drawer_open: bool,
    panel_active: bool,
    window_focused: bool,
    manual_paused: bool,
    poll_interval_secs: u64,
    user_selected_host_id: Option<Uuid>,
    attached_host_id: Option<Uuid>,
    attached_host_name: Option<String>,
    connecting_host_id: Option<Uuid>,
    connecting_host_name: Option<String>,
    connect_error: Option<String>,
    monitor: Option<Arc<HostMonitorSession>>,
    _sample_task: Option<Task<()>>,
}

impl MonitorPanel {
    pub fn new(app_state: Entity<AppState>, cx: &mut Context<Self>) -> Self {
        Self {
            app_state,
            focus_handle: cx.focus_handle(),
            drawer_open: false,
            panel_active: true,
            window_focused: true,
            manual_paused: false,
            poll_interval_secs: 2,
            user_selected_host_id: None,
            attached_host_id: None,
            attached_host_name: None,
            connecting_host_id: None,
            connecting_host_name: None,
            connect_error: None,
            monitor: None,
            _sample_task: None,
        }
    }

    fn effective_visible(&self) -> bool {
        self.drawer_open && self.panel_active && !self.manual_paused
    }

    pub fn set_drawer_open(&mut self, open: bool, cx: &mut Context<Self>) {
        self.drawer_open = open;
        self.sync_active_session(cx);
        if let Some(ref mon) = self.monitor {
            mon.set_visible(self.effective_visible());
            mon.set_focused(self.window_focused);
        }
        cx.notify();
    }

    pub fn set_window_focused(&mut self, focused: bool, cx: &mut Context<Self>) {
        self.window_focused = focused;
        if let Some(ref mon) = self.monitor {
            mon.set_focused(focused);
            mon.set_visible(self.effective_visible());
        }
        cx.notify();
    }

    /// Update polling cadence (`1s`/`2s`/`5s`/`10s`) immediately on any attached session.
    pub fn set_poll_interval_secs(&mut self, secs: u64, cx: &mut Context<Self>) {
        let clamped = secs.clamp(1, 60);
        self.poll_interval_secs = clamped;
        if let Some(ref mon) = self.monitor {
            mon.set_poll_interval(Duration::from_secs(clamped));
        }
        cx.notify();
    }

    /// Pause or resume telemetry polling manually without disconnecting SSH.
    pub fn toggle_manual_pause(&mut self, cx: &mut Context<Self>) {
        self.manual_paused = !self.manual_paused;
        if let Some(ref mon) = self.monitor {
            mon.set_visible(self.effective_visible());
            mon.set_focused(self.window_focused);
        }
        cx.notify();
    }

    /// Trigger an immediate one-shot telemetry probe on the currently attached session.
    pub fn refresh_now(&mut self, cx: &mut Context<Self>) {
        let Some(ref mon) = self.monitor else {
            return;
        };
        let mon_clone = Arc::clone(mon);
        SharedRuntime::global().spawn(async move {
            let _ = mon_clone.poll_now().await;
        });
        cx.notify();
    }

    /// Select any saved host directly from the Monitor view, reusing a live SSH session or
    /// dialing a new multiplexed SSH connection on demand.
    pub fn select_and_connect_host(
        &mut self,
        host_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.user_selected_host_id = Some(host_id);
        self.connect_error = None;
        self.manual_paused = false;

        if self.attached_host_id == Some(host_id)
            && let Some(ref mon) = self.monitor
        {
            mon.set_visible(self.effective_visible());
            mon.set_focused(self.window_focused);
            self.refresh_now(cx);
            return;
        }

        let (existing, host_opt, ssh_progress) = {
            let st = self.app_state.read(cx);
            let existing = st.get_live_ssh_session(host_id);
            let host = st.hosts.iter().find(|h| h.id == host_id).cloned();
            (existing, host, st.ssh_progress.clone())
        };

        let Some(host) = host_opt else {
            return;
        };
        let label = host.name.clone();

        if let Some(session) = existing {
            self.connecting_host_id = None;
            self.connecting_host_name = None;
            self.attach_session(host_id, label, session, cx);
            return;
        }

        let attempt_id = ssh_progress.begin_attempt(
            &host,
            SshAttemptOrigin::Monitor,
            terratty_ssh::DEFAULT_CONNECT_TIMEOUT.as_secs(),
            false,
        );
        let cfg = self
            .app_state
            .read(cx)
            .build_ssh_connect_config_with_progress(&host, attempt_id);

        self.stop_session();
        self.connecting_host_id = Some(host_id);
        self.connecting_host_name = Some(label.clone());
        cx.notify();

        let (tx, rx) = tokio::sync::oneshot::channel();
        let progress_for_task = ssh_progress.clone();
        let join_handle = SharedRuntime::global().spawn(async move {
            let res = SshSession::connect(cfg).await;
            match &res {
                Ok(session) => {
                    progress_for_task.mark_connected(
                        attempt_id,
                        Some(session.auth_method()),
                        "SSH session connected for host monitor",
                    );
                }
                Err(err) => {
                    progress_for_task.mark_failed(attempt_id, format!("SSH connect failed: {err}"));
                }
            }
            let _ = tx.send(res);
        });
        let abort_handle = join_handle.abort_handle();
        ssh_progress.register_cancel_hook(attempt_id, Arc::new(move || abort_handle.abort()));

        let app_state = self.app_state.clone();
        cx.spawn_in(window, async move |this, cx| {
            let outcome = match rx.await {
                Ok(res) => res,
                Err(_) => {
                    let _ = this.update_in(cx, |panel, _window, cx| {
                        if panel.connecting_host_id == Some(host_id) {
                            panel.connecting_host_id = None;
                            panel.connecting_host_name = None;
                            panel.connect_error = Some("SSH connection cancelled".to_string());
                            cx.notify();
                        }
                    });
                    return;
                }
            };
            let _ = this.update_in(cx, |panel, _window, cx| {
                // Ignore stale connection results if the user switched to another host while dialing.
                if panel.connecting_host_id != Some(host_id) {
                    return;
                }
                panel.connecting_host_id = None;
                panel.connecting_host_name = None;
                match outcome {
                    Ok(session) => {
                        app_state.update(cx, |st, _| {
                            st.register_ssh_session(host_id, session.clone());
                        });
                        cx.emit(MonitorPanelEvent::SessionConnected(host_id));
                        panel.attach_session(host_id, label, session, cx);
                    }
                    Err(err) => {
                        let msg = format!("SSH connect failed: {err}");
                        panel.connect_error = Some(msg.clone());
                        cx.emit(MonitorPanelEvent::Toast(msg));
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    fn attach_session(
        &mut self,
        host_id: Uuid,
        label: String,
        session: SshSession,
        cx: &mut Context<Self>,
    ) {
        self.stop_session();
        self.connect_error = None;

        let cfg = MonitorConfig {
            poll_interval: Duration::from_secs(self.poll_interval_secs),
            initial_visible: self.effective_visible(),
            initial_focused: self.window_focused,
            ..MonitorConfig::default()
        };
        let monitor = {
            let _guard = SharedRuntime::global().handle().enter();
            Arc::new(HostMonitorSession::from_ssh(session, cfg))
        };
        let mut update_rx = monitor.subscribe_updates();
        let mon_weak = Arc::downgrade(&monitor);
        let task = cx.spawn(async move |this, cx| {
            while update_rx.changed().await.is_ok() {
                let detected_os = mon_weak
                    .upgrade()
                    .and_then(|m| match m.detected_platform() {
                        MonitorPlatform::Windows => Some(HostOs::Windows),
                        MonitorPlatform::MacOs => Some(HostOs::MacOs),
                        MonitorPlatform::Linux | MonitorPlatform::Auto => None,
                    });
                let ok = this
                    .update(cx, |panel, cx| {
                        if let Some(os) = detected_os {
                            panel
                                .app_state
                                .update(cx, |st, _| st.set_host_os_if_auto(host_id, os));
                        }
                        cx.notify();
                    })
                    .is_ok();
                if !ok {
                    break;
                }
            }
        });

        self.attached_host_id = Some(host_id);
        self.attached_host_name = Some(label);
        self.monitor = Some(monitor);
        self._sample_task = Some(task);
        cx.notify();
    }

    /// Synchronize the attached `HostMonitorSession` with live SSH sessions while honoring
    /// an explicit host selection made inside the Monitor panel.
    pub fn sync_active_session(&mut self, cx: &mut Context<Self>) {
        // Keep the user's explicitly chosen host if it is still connected or dialing.
        if self.connecting_host_id.is_some() {
            return;
        }
        if let Some(selected_id) = self.user_selected_host_id {
            if let Some(session) = self.app_state.read(cx).get_live_ssh_session(selected_id) {
                if self.attached_host_id == Some(selected_id) && self.monitor.is_some() {
                    if let Some(ref mon) = self.monitor {
                        mon.set_visible(self.effective_visible());
                        mon.set_focused(self.window_focused);
                    }
                    return;
                }
                let label = self
                    .app_state
                    .read(cx)
                    .host_name_for(selected_id)
                    .unwrap_or_else(|| session.remote_host().to_string());
                self.attach_session(selected_id, label, session, cx);
                return;
            }
            if self.attached_host_id == Some(selected_id) {
                self.stop_session();
            }
            self.user_selected_host_id = None;
        }

        let active = self.app_state.read(cx).active_ssh_session();
        match active {
            Some((host_id, session)) => {
                if self.attached_host_id == Some(host_id) && self.monitor.is_some() {
                    if let Some(ref mon) = self.monitor {
                        mon.set_visible(self.effective_visible());
                        mon.set_focused(self.window_focused);
                    }
                    return;
                }
                let label = self
                    .app_state
                    .read(cx)
                    .host_name_for(host_id)
                    .unwrap_or_else(|| session.remote_host().to_string());
                self.attach_session(host_id, label, session, cx);
            }
            None => {
                if self.monitor.is_some() {
                    self.stop_session();
                    cx.notify();
                }
            }
        }
    }

    /// Stop background telemetry polling immediately (called on disconnect or app exit).
    pub fn stop_session(&mut self) {
        if let Some(ref mon) = self.monitor {
            mon.set_visible(false);
        }
        self._sample_task = None;
        self.monitor = None;
        self.attached_host_id = None;
        self.attached_host_name = None;
    }
}

impl EventEmitter<PanelEvent> for MonitorPanel {}
impl EventEmitter<MonitorPanelEvent> for MonitorPanel {}

impl Focusable for MonitorPanel {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for MonitorPanel {
    fn panel_name(&self) -> &'static str {
        "monitor_panel"
    }

    fn set_active(&mut self, active: bool, _window: &mut Window, cx: &mut Context<Self>) {
        self.panel_active = active;
        if let Some(ref mon) = self.monitor {
            mon.set_visible(self.effective_visible());
            mon.set_focused(self.window_focused);
        }
        cx.notify();
    }
}

impl Panel for MonitorPanel {
    fn tab_name(&self, cx: &App) -> Option<SharedString> {
        Some(SharedString::from(
            self.app_state.read(cx).i18n.t("monitor.title").to_string(),
        ))
    }

    fn title(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        SharedString::from(self.app_state.read(cx).i18n.t("monitor.title").to_string())
    }
}

impl Render for MonitorPanel {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let system_dark = matches!(
            window.appearance(),
            gpui_kit::WindowAppearance::Dark | gpui_kit::WindowAppearance::VibrantDark
        );
        let (palette, i18n, demo, host_choices, header_os, header_color) = {
            let state = self.app_state.read(cx);
            let palette = state.palette(system_dark);
            let active_id = self.connecting_host_id.or(self.attached_host_id);
            let active_profile = active_id.and_then(|id| state.hosts.iter().find(|h| h.id == id));
            let header_os = active_profile.map(|h| h.effective_os());
            let header_color = active_profile
                .map(|h| {
                    if h.tag_color == TagColor::Gray {
                        h.effective_os().accent_tag_color()
                    } else {
                        h.tag_color
                    }
                })
                .unwrap_or(TagColor::Sage);
            let choices: Vec<(Uuid, String, HostOs, bool)> = state
                .hosts
                .iter()
                .map(|h| {
                    let online = state.is_host_connected(h.id);
                    (h.id, h.name.clone(), h.effective_os(), online)
                })
                .collect();
            (
                palette,
                state.i18n,
                state.demo_workspace,
                choices,
                header_os,
                header_color,
            )
        };

        let detected_platform = self
            .monitor
            .as_ref()
            .map(|m| m.detected_platform())
            .unwrap_or(MonitorPlatform::Auto);
        let is_windows_target = detected_platform == MonitorPlatform::Windows;

        let active_name = self
            .connecting_host_name
            .as_ref()
            .or(self.attached_host_name.as_ref());
        let title = match active_name {
            Some(name) => format!("{} - {name}", i18n.t("monitor.title")),
            None => i18n.t("monitor.title").to_string(),
        };
        let cpu_label = i18n.t("monitor.cpu").to_string();
        let mem_label = i18n.t("monitor.memory").to_string();
        let swap_label = if is_windows_target {
            i18n.t("monitor.pagefile").to_string()
        } else {
            i18n.t("monitor.swap").to_string()
        };
        let disk_label = i18n.t("monitor.disk").to_string();
        let net_label = i18n.t("monitor.network").to_string();
        let load_label = if is_windows_target {
            i18n.t("monitor.proc_queue").to_string()
        } else {
            i18n.t("monitor.load").to_string()
        };
        let uptime_label = i18n.t("monitor.uptime").to_string();
        let hint = i18n.t("monitor.connect_hint").to_string();
        let select_host_label = i18n.t("monitor.select_host").to_string();
        let no_hosts_label = i18n.t("monitor.no_hosts").to_string();
        let pause_label = if self.manual_paused {
            i18n.t("monitor.resume").to_string()
        } else {
            i18n.t("monitor.pause").to_string()
        };
        let refresh_label = i18n.t("monitor.refresh").to_string();

        let platform_badge = match detected_platform {
            MonitorPlatform::Linux => Some(("Linux", TagColor::Sand)),
            MonitorPlatform::MacOs => Some(("macOS", TagColor::Lilac)),
            MonitorPlatform::Windows => Some(("Windows", TagColor::Sky)),
            MonitorPlatform::Auto => None,
        };

        let (status_badge, status_color) = if self.connecting_host_id.is_some() {
            (i18n.t("monitor.connecting").to_string(), TagColor::Butter)
        } else {
            match &self.monitor {
                Some(mon) if mon.is_polling() => (
                    format!(
                        "{} ({}s)",
                        i18n.t("monitor.live_badge"),
                        self.poll_interval_secs
                    ),
                    TagColor::Sage,
                ),
                Some(_) => (i18n.t("monitor.paused").to_string(), TagColor::Butter),
                None => (i18n.t("monitor.idle_badge").to_string(), TagColor::Gray),
            }
        };
        let (badge_bg, badge_fg) = palette.tag_pair_hsla(status_color);
        let (icon_bg, icon_fg) = palette.tag_pair_hsla(header_color);

        let live_sample: Option<HostTelemetrySample> =
            self.monitor.as_ref().and_then(|m| m.latest());
        let last_error = self
            .connect_error
            .clone()
            .or_else(|| self.monitor.as_ref().and_then(|m| m.last_error()));

        let (cpu_series, mem_series, net_series): (Vec<f32>, Vec<f32>, Vec<f32>) =
            if let Some(ref mon) = self.monitor {
                mon.with_ring(|ring| {
                    let cpu: Vec<f32> = ring
                        .cpu_series()
                        .into_iter()
                        .map(|v| (v / 100.0).clamp(0.05, 1.0))
                        .collect();
                    let mem: Vec<f32> = ring
                        .mem_series()
                        .into_iter()
                        .map(|v| (v / 100.0).clamp(0.05, 1.0))
                        .collect();
                    let raw_net: Vec<f64> = ring
                        .net_series()
                        .into_iter()
                        .map(|n| n.rx_bytes_per_sec + n.tx_bytes_per_sec)
                        .collect();
                    let peak = raw_net.iter().copied().fold(1.0_f64, f64::max);
                    let net: Vec<f32> = raw_net
                        .into_iter()
                        .map(|v| ((v / peak) as f32).clamp(0.05, 1.0))
                        .collect();
                    (cpu, mem, net)
                })
            } else if demo {
                (
                    vec![
                        0.12, 0.18, 0.15, 0.24, 0.31, 0.22, 0.19, 0.27, 0.36, 0.29, 0.21, 0.16,
                        0.23, 0.28, 0.19, 0.22, 0.25, 0.20, 0.17, 0.19,
                    ],
                    vec![
                        0.23, 0.24, 0.24, 0.25, 0.25, 0.26, 0.26, 0.27, 0.26, 0.26, 0.25, 0.26,
                        0.26, 0.27, 0.26, 0.26, 0.26, 0.26, 0.26, 0.26,
                    ],
                    vec![
                        0.18, 0.26, 0.34, 0.22, 0.48, 0.56, 0.39, 0.28, 0.33, 0.45, 0.62, 0.41,
                        0.30, 0.24, 0.38, 0.52, 0.44, 0.31, 0.29, 0.42,
                    ],
                )
            } else {
                (vec![0.08; 8], vec![0.08; 8], vec![0.08; 8])
            };

        let (cpu_val, mem_val, swap_val, load_val, uptime_val, net_val, disks) =
            if let Some(s) = live_sample {
                let cpu_s = format!("{:.1}%", s.cpu_pct);
                let mem_s = format!(
                    "{} / {} ({:.0}%)",
                    format_bytes(s.mem_used_bytes),
                    format_bytes(s.mem_total_bytes),
                    s.mem_usage_pct()
                );
                let swap_s = if s.swap_total_bytes > 0 {
                    format!(
                        "{} / {} ({:.0}%)",
                        format_bytes(s.swap_used_bytes),
                        format_bytes(s.swap_total_bytes),
                        s.swap_usage_pct()
                    )
                } else {
                    "0 / 0".to_string()
                };
                let load_s = if is_windows_target {
                    format!("{}", s.load_1m.max(0.0).round() as u32)
                } else {
                    format!("{:.2}  {:.2}  {:.2}", s.load_1m, s.load_5m, s.load_15m)
                };
                let up_s = format_uptime(s.uptime_secs);
                let net_s = format!(
                    "RX {}/s  TX {}/s",
                    format_bytes(s.net_rx_bps.max(0.0) as u64),
                    format_bytes(s.net_tx_bps.max(0.0) as u64)
                );
                (cpu_s, mem_s, swap_s, load_s, up_s, net_s, s.disks)
            } else if demo {
                (
                    "18.4%".to_string(),
                    "4.2 / 16.0 GB (26%)".to_string(),
                    "0.1 / 2.0 GB (5%)".to_string(),
                    "0.42  0.38  0.31".to_string(),
                    "14d 06h 22m".to_string(),
                    "RX 1.4 MB/s  TX 320 KB/s".to_string(),
                    vec![terratty_monitor::DiskUsage {
                        mount: "/".to_string(),
                        filesystem: "/dev/nvme0n1p2".to_string(),
                        used_bytes: 82 * 1024 * 1024 * 1024,
                        total_bytes: 200 * 1024 * 1024 * 1024,
                        usage_pct: 41.0,
                    }],
                )
            } else {
                (
                    "--%".to_string(),
                    "-- / --".to_string(),
                    "-- / --".to_string(),
                    "--  --  --".to_string(),
                    "--".to_string(),
                    "RX --  TX --".to_string(),
                    Vec::new(),
                )
            };

        // Interval selector pill group (`1s` / `2s` / `5s` / `10s`)
        let mut interval_group = div()
            .flex()
            .items_center()
            .gap(px(2.0))
            .p(px(2.0))
            .rounded(px(RADIUS_MD))
            .bg(rgb_hsla(palette.bg_subtle))
            .border_1()
            .border_color(rgba_hsla(palette.border_subtle));
        for secs in POLL_INTERVAL_OPTIONS {
            let active = self.poll_interval_secs == secs;
            interval_group = interval_group.child(
                div()
                    .id(("monitor-interval", secs as usize))
                    .cursor_pointer()
                    .px(px(8.0))
                    .py(px(3.0))
                    .rounded(px(RADIUS_SM))
                    .bg(if active {
                        rgb_hsla(palette.bg_selected)
                    } else {
                        rgb_hsla(palette.bg_subtle)
                    })
                    .text_size(px(12.0))
                    .font_medium()
                    .text_color(if active {
                        rgb_hsla(palette.accent_text)
                    } else {
                        rgb_hsla(palette.text_secondary)
                    })
                    .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.set_poll_interval_secs(secs, cx);
                    }))
                    .child(SharedString::from(format!("{secs}s"))),
            );
        }

        let has_session = self.monitor.is_some();
        let header_controls = div()
            .flex()
            .items_center()
            .gap(px(8.0))
            .flex_shrink_0()
            .child(interval_group)
            .children(has_session.then(|| {
                div()
                    .id("monitor-toggle-pause")
                    .cursor_pointer()
                    .px(px(10.0))
                    .py(px(4.5))
                    .rounded(px(RADIUS_MD))
                    .bg(rgb_hsla(palette.bg_subtle))
                    .border_1()
                    .border_color(rgba_hsla(palette.border_control))
                    .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                    .flex()
                    .items_center()
                    .gap(px(5.0))
                    .text_size(px(12.5))
                    .font_medium()
                    .text_color(rgb_hsla(palette.text_primary))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.toggle_manual_pause(cx);
                    }))
                    .child(
                        Icon::new(if self.manual_paused {
                            IconName::Play
                        } else {
                            IconName::Pause
                        })
                        .w(px(13.0))
                        .h(px(13.0)),
                    )
                    .child(SharedString::from(pause_label))
            }))
            .children(has_session.then(|| {
                div()
                    .id("monitor-refresh-now")
                    .cursor_pointer()
                    .px(px(10.0))
                    .py(px(4.5))
                    .rounded(px(RADIUS_MD))
                    .bg(rgb_hsla(palette.bg_subtle))
                    .border_1()
                    .border_color(rgba_hsla(palette.border_control))
                    .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                    .flex()
                    .items_center()
                    .gap(px(5.0))
                    .text_size(px(12.5))
                    .font_medium()
                    .text_color(rgb_hsla(palette.text_primary))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.refresh_now(cx);
                    }))
                    .child(Icon::new(IconName::RefreshCw).w(px(13.0)).h(px(13.0)))
                    .child(SharedString::from(refresh_label))
            }))
            .children(platform_badge.map(|(label, color)| {
                let (p_bg, p_fg) = palette.tag_pair_hsla(color);
                div()
                    .px(px(10.0))
                    .py(px(4.0))
                    .rounded(px(RADIUS_PILL))
                    .bg(p_bg)
                    .text_color(p_fg)
                    .text_size(px(12.5))
                    .font_medium()
                    .child(SharedString::from(label))
            }))
            .child(
                div()
                    .px(px(12.0))
                    .py(px(4.0))
                    .rounded(px(RADIUS_PILL))
                    .bg(badge_bg)
                    .text_color(badge_fg)
                    .text_size(px(12.5))
                    .font_medium()
                    .child(SharedString::from(status_badge)),
            );

        // Independent Host Selector card (supports one-click on-demand SSH connect)
        let mut selector_card = div()
            .flex_shrink_0()
            .px(px(14.0))
            .py(px(12.0))
            .rounded(px(RADIUS_LG))
            .bg(rgb_hsla(palette.bg_surface))
            .border_1()
            .border_color(rgba_hsla(palette.border_subtle))
            .shadow(palette.card_shadow())
            .flex()
            .flex_col()
            .gap(px(8.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_medium()
                            .text_color(rgb_hsla(palette.text_secondary))
                            .child(SharedString::from(select_host_label)),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(rgb_hsla(palette.text_muted))
                            .child(SharedString::from(format!("{}", host_choices.len()))),
                    ),
            );

        if host_choices.is_empty() {
            selector_card = selector_card.child(
                div()
                    .text_size(px(13.0))
                    .text_color(rgb_hsla(palette.text_muted))
                    .child(SharedString::from(no_hosts_label)),
            );
        } else {
            let active_target = self.connecting_host_id.or(self.attached_host_id);
            let mut pills = div().flex().flex_wrap().gap(px(7.0));
            for (hid, name, host_os, online) in host_choices {
                let selected = active_target == Some(hid);
                let is_connecting = self.connecting_host_id == Some(hid);
                let icon_color = if selected {
                    rgb_hsla(palette.accent_text)
                } else {
                    let (_, fg) = palette.tag_pair_hsla(host_os.accent_tag_color());
                    fg
                };
                pills = pills.child(
                    div()
                        .id(("monitor-host-pill", hid.as_u128() as usize))
                        .cursor_pointer()
                        .px(px(10.0))
                        .py(px(5.0))
                        .rounded(px(RADIUS_PILL))
                        .bg(if selected {
                            rgb_hsla(palette.bg_selected)
                        } else {
                            rgb_hsla(palette.bg_subtle)
                        })
                        .border_1()
                        .border_color(if selected {
                            rgba_hsla(palette.accent_border)
                        } else {
                            rgba_hsla(palette.border_subtle)
                        })
                        .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.select_and_connect_host(hid, window, cx);
                        }))
                        .child(render_os_icon(host_os, IconName::Server, 13.5, icon_color))
                        .child(
                            div()
                                .text_size(px(13.0))
                                .font_medium()
                                .text_color(if selected {
                                    rgb_hsla(palette.accent_text)
                                } else {
                                    rgb_hsla(palette.text_primary)
                                })
                                .child(SharedString::from(name)),
                        )
                        .children((online || is_connecting).then(|| {
                            div()
                                .w(px(6.5))
                                .h(px(6.5))
                                .rounded(px(RADIUS_PILL))
                                .bg(rgb_hsla(if is_connecting {
                                    palette.warn
                                } else {
                                    palette.ok
                                }))
                        })),
                );
            }
            selector_card = selector_card.child(pills);
        }

        let mut disks_card = div()
            .flex_1()
            .p(px(16.0))
            .rounded(px(RADIUS_LG))
            .bg(rgb_hsla(palette.bg_surface))
            .border_1()
            .border_color(rgba_hsla(palette.border_subtle))
            .shadow(palette.card_shadow())
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(
                div()
                    .text_size(px(13.5))
                    .font_medium()
                    .text_color(rgb_hsla(palette.text_secondary))
                    .child(SharedString::from(disk_label)),
            );

        if disks.is_empty() {
            disks_card = disks_card.child(
                div()
                    .text_size(px(14.0))
                    .text_color(rgb_hsla(palette.text_muted))
                    .child("--"),
            );
        } else {
            for disk in disks.iter().take(5) {
                let pct = disk.usage_pct.clamp(0.0, 100.0);
                let bar_color = if pct >= 85.0 {
                    rgb_hsla(palette.danger)
                } else if pct >= 70.0 {
                    rgb_hsla(palette.warn)
                } else {
                    rgb_hsla(palette.ok)
                };
                disks_card = disks_card.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(5.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .text_size(px(13.5))
                                .child(
                                    div()
                                        .font_medium()
                                        .text_color(rgb_hsla(palette.text_primary))
                                        .truncate()
                                        .child(SharedString::from(disk.mount.clone())),
                                )
                                .child(div().text_color(rgb_hsla(palette.text_secondary)).child(
                                    SharedString::from(format!(
                                        "{pct:.0}% ({} / {})",
                                        format_bytes(disk.used_bytes),
                                        format_bytes(disk.total_bytes)
                                    )),
                                )),
                        )
                        .child(
                            div()
                                .w_full()
                                .h(px(7.0))
                                .rounded(px(RADIUS_PILL))
                                .bg(rgba_hsla(palette.border_subtle))
                                .overflow_hidden()
                                .child(
                                    div()
                                        .h_full()
                                        .w(gpui_kit::relative(pct / 100.0))
                                        .bg(bar_color),
                                ),
                        ),
                );
            }
        }

        let header_icon = match header_os {
            Some(os) => render_os_icon(os, IconName::Activity, 19.0, icon_fg),
            None => Icon::new(IconName::Activity)
                .w(px(19.0))
                .h(px(19.0))
                .into_any_element(),
        };

        let mut root = div()
            .id("monitor-scroll-root")
            .flex()
            .flex_col()
            .size_full()
            .overflow_y_scroll()
            .bg(rgb_hsla(palette.bg_canvas))
            .p(px(24.0))
            .gap(px(14.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(12.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(12.0))
                            .min_w_0()
                            .child(
                                div()
                                    .w(px(38.0))
                                    .h(px(38.0))
                                    .flex_shrink_0()
                                    .rounded(px(RADIUS_SM + 1.0))
                                    .bg(icon_bg)
                                    .text_color(icon_fg)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(header_icon),
                            )
                            .child(
                                div()
                                    .text_size(px(17.0))
                                    .font_semibold()
                                    .text_color(rgb_hsla(palette.text_primary))
                                    .truncate()
                                    .child(SharedString::from(title)),
                            ),
                    )
                    .child(header_controls),
            )
            .child(selector_card);

        if let Some(err) = last_error {
            let clean_err = sanitize_probe_stderr(&err);
            root = root.child(
                div()
                    .flex_shrink_0()
                    .px(px(14.0))
                    .py(px(10.0))
                    .rounded(px(RADIUS_LG))
                    .bg(rgb_hsla(palette.danger_soft))
                    .border_1()
                    .border_color(rgba_hsla(palette.border_subtle))
                    .flex()
                    .items_start()
                    .gap(px(10.0))
                    .child(
                        div()
                            .pt(px(2.0))
                            .flex_shrink_0()
                            .text_color(rgb_hsla(palette.danger))
                            .child(Icon::new(IconName::TriangleAlert).w(px(16.0)).h(px(16.0))),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .max_h(px(88.0))
                            .overflow_hidden()
                            .text_size(px(13.0))
                            .text_color(rgb_hsla(palette.danger))
                            .child(SharedString::from(clean_err)),
                    ),
            );
        }

        // Full-canvas 2-column KPI grid
        root.child(
            div()
                .flex()
                .flex_shrink_0()
                .gap(px(14.0))
                .child(div().flex_1().min_w_0().child(kpi_card(
                    cpu_label,
                    cpu_val,
                    TagColor::Rose,
                    &cpu_series,
                    palette,
                )))
                .child(div().flex_1().min_w_0().child(kpi_card(
                    mem_label,
                    mem_val,
                    TagColor::Sage,
                    &mem_series,
                    palette,
                ))),
        )
        .child(
            div()
                .flex()
                .flex_shrink_0()
                .gap(px(14.0))
                .child(div().flex_1().min_w_0().child(kpi_card(
                    net_label,
                    net_val,
                    TagColor::Sky,
                    &net_series,
                    palette,
                )))
                .child(disks_card),
        )
        .child(
            div()
                .flex()
                .flex_shrink_0()
                .gap(px(14.0))
                .child(
                    div()
                        .flex_1()
                        .child(compact_metric_card(swap_label, swap_val, palette)),
                )
                .child(
                    div()
                        .flex_1()
                        .child(compact_metric_card(uptime_label, uptime_val, palette)),
                )
                .child(
                    div()
                        .flex_1()
                        .child(compact_metric_card(load_label, load_val, palette)),
                ),
        )
        .child(
            div()
                .mt(px(4.0))
                .text_size(px(13.0))
                .text_color(rgb_hsla(palette.text_muted))
                .child(SharedString::from(hint)),
        )
    }
}

fn kpi_card(
    label: String,
    value: String,
    tag: TagColor,
    bars: &[f32],
    palette: WarmPalette,
) -> impl IntoElement {
    let (bar_bg, bar_fg) = palette.tag_pair_hsla(tag);
    let display_bars = if bars.is_empty() { &[0.08][..] } else { bars };
    let last_idx = display_bars.len().saturating_sub(1);
    let mut spark = div()
        .flex()
        .items_end()
        .gap(px(3.0))
        .h(px(52.0))
        .px(px(8.0))
        .py(px(6.0))
        .rounded(px(RADIUS_SM))
        .bg(rgba_hsla(palette.bg_inset));
    for (idx, &fraction) in display_bars.iter().enumerate() {
        let h = (fraction.clamp(0.10, 1.0) * 40.0).round();
        let alpha = if idx == last_idx { 1.0 } else { 0.65 };
        spark = spark.child(
            div()
                .flex_1()
                .h(px(h))
                .rounded(px(3.0))
                .bg(bar_fg)
                .opacity(alpha),
        );
    }

    div()
        .flex_shrink_0()
        .p(px(16.0))
        .rounded(px(RADIUS_LG))
        .bg(rgb_hsla(palette.bg_surface))
        .border_1()
        .border_color(rgba_hsla(palette.border_subtle))
        .shadow(palette.card_shadow())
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
                        .px(px(10.0))
                        .py(px(3.0))
                        .rounded(px(RADIUS_PILL))
                        .bg(bar_bg)
                        .text_color(bar_fg)
                        .text_size(px(13.0))
                        .font_semibold()
                        .child(SharedString::from(label)),
                )
                .child(
                    div()
                        .text_size(px(15.0))
                        .font_semibold()
                        .text_color(rgb_hsla(palette.text_primary))
                        .child(SharedString::from(value)),
                ),
        )
        .child(spark)
}

fn compact_metric_card(label: String, value: String, palette: WarmPalette) -> impl IntoElement {
    div()
        .flex_shrink_0()
        .p(px(16.0))
        .rounded(px(RADIUS_LG))
        .bg(rgb_hsla(palette.bg_surface))
        .border_1()
        .border_color(rgba_hsla(palette.border_subtle))
        .shadow(palette.card_shadow())
        .flex()
        .flex_col()
        .gap(px(5.0))
        .child(
            div()
                .text_size(px(13.0))
                .text_color(rgb_hsla(palette.text_muted))
                .child(SharedString::from(label)),
        )
        .child(
            div()
                .text_size(px(15.0))
                .font_semibold()
                .text_color(rgb_hsla(palette.text_primary))
                .child(SharedString::from(value)),
        )
}

fn format_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    if days > 0 {
        format!("{days}d {hours:02}h {mins:02}m")
    } else if hours > 0 {
        format!("{hours}h {mins:02}m")
    } else {
        format!("{mins}m {}s", secs % 60)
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
