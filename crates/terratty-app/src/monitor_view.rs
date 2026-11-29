use gpui_kit::assets::IconName;
use gpui_kit::base::StyledExt;
use gpui_kit::component::Icon;
use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent};
use gpui_kit::{
    App, Context, Entity, EventEmitter, FocusHandle, Focusable, InteractiveElement, IntoElement,
    ParentElement, Render, SharedString, StatefulInteractiveElement, Styled, Task, Window, div, px,
};
use terratty_core::{SharedRuntime, TagColor};
use terratty_monitor::{
    HostMonitorSession, HostTelemetrySample, MonitorConfig, MonitorPlatform, sanitize_probe_stderr,
};
use uuid::Uuid;

use crate::state::AppState;
use crate::theme::{RADIUS_LG, RADIUS_PILL, RADIUS_SM, WarmPalette, rgb_hsla, rgba_hsla};

/// On-demand zero-agent Host Monitor inspector panel wired to `terratty_monitor::HostMonitorSession`.
///
/// Strictly forwards panel visibility AND window focus/blur into `HostMonitorSession::set_visible`
/// and `set_focused` so zero remote probes or timers run when hidden or unfocused.
pub struct MonitorPanel {
    app_state: Entity<AppState>,
    focus_handle: FocusHandle,
    drawer_open: bool,
    panel_active: bool,
    window_focused: bool,
    attached_host_id: Option<Uuid>,
    attached_host_name: Option<String>,
    monitor: Option<HostMonitorSession>,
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
            attached_host_id: None,
            attached_host_name: None,
            monitor: None,
            _sample_task: None,
        }
    }

    fn effective_visible(&self) -> bool {
        self.drawer_open && self.panel_active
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

    /// Synchronize the attached `HostMonitorSession` with the currently active SSH session.
    pub fn sync_active_session(&mut self, cx: &mut Context<Self>) {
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

                // Tear down any previous session cleanly before attaching the new host.
                self.stop_session();

                let cfg = MonitorConfig {
                    initial_visible: self.effective_visible(),
                    initial_focused: self.window_focused,
                    ..MonitorConfig::default()
                };
                let monitor = {
                    let _guard = SharedRuntime::global().handle().enter();
                    HostMonitorSession::from_ssh(session.clone(), cfg)
                };
                let mut update_rx = monitor.subscribe_updates();
                let task = cx.spawn(async move |this, cx| {
                    while update_rx.changed().await.is_ok() {
                        let ok = this.update(cx, |_panel, cx| cx.notify()).is_ok();
                        if !ok {
                            break;
                        }
                    }
                });

                self.attached_host_id = Some(host_id);
                self.attached_host_name = self
                    .app_state
                    .read(cx)
                    .host_name_for(host_id)
                    .or_else(|| Some(session.remote_host().to_string()));
                self.monitor = Some(monitor);
                self._sample_task = Some(task);
                cx.notify();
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
        self._sample_task = None;
        self.monitor = None;
        self.attached_host_id = None;
        self.attached_host_name = None;
    }
}

impl EventEmitter<PanelEvent> for MonitorPanel {}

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
        let state = self.app_state.read(cx);
        let palette = state.palette(system_dark);
        let i18n = state.i18n;
        let demo = state.demo_workspace;

        let detected_platform = self
            .monitor
            .as_ref()
            .map(HostMonitorSession::detected_platform)
            .unwrap_or(MonitorPlatform::Auto);
        let is_windows_target = detected_platform == MonitorPlatform::Windows;

        let title = match &self.attached_host_name {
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

        let platform_badge = match detected_platform {
            MonitorPlatform::Linux => Some(("Linux", TagColor::Sand)),
            MonitorPlatform::MacOs => Some(("macOS", TagColor::Lilac)),
            MonitorPlatform::Windows => Some(("Windows", TagColor::Sky)),
            MonitorPlatform::Auto => None,
        };

        let (status_badge, status_color) = match &self.monitor {
            Some(mon) if mon.is_polling() => {
                (i18n.t("monitor.live_badge").to_string(), TagColor::Sage)
            }
            Some(_) => (i18n.t("monitor.paused").to_string(), TagColor::Butter),
            None => (i18n.t("monitor.idle_badge").to_string(), TagColor::Gray),
        };
        let (badge_bg, badge_fg) = palette.tag_pair_hsla(status_color);
        let (icon_bg, icon_fg) = palette.tag_pair_hsla(TagColor::Sage);

        let live_sample: Option<HostTelemetrySample> =
            self.monitor.as_ref().and_then(HostMonitorSession::latest);
        let last_error = self
            .monitor
            .as_ref()
            .and_then(HostMonitorSession::last_error);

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
                                    .child(Icon::new(IconName::Activity).w(px(19.0)).h(px(19.0))),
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
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .flex_shrink_0()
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
                                    .text_size(px(13.0))
                                    .font_medium()
                                    .child(SharedString::from(status_badge)),
                            ),
                    ),
            );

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
