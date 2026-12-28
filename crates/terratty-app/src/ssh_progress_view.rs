use std::time::Duration;

#[cfg(not(target_os = "macos"))]
use gpui_kit::WindowControlArea;
use gpui_kit::assets::IconName;
use gpui_kit::base::StyledExt;
use gpui_kit::component::Icon;
#[cfg(target_os = "macos")]
use gpui_kit::component::TitleBar;
use gpui_kit::{
    AnyWindowHandle, App, AppContext, Bounds, Context, Entity, FocusHandle, Focusable, Hsla,
    InteractiveElement, IntoElement, KeyDownEvent, MouseButton, MouseDownEvent, ParentElement,
    Render, SharedString, StatefulInteractiveElement, Styled, Subscription, Task, WeakEntity,
    Window, WindowBounds, WindowOptions, div, px, relative, size,
};
use terratty_core::I18n;
use terratty_ssh::SshProgressLevel;
use uuid::Uuid;

use crate::assets::render_os_icon;
use crate::ssh_progress::{
    PipelineStep, PipelineStepState, SshAttemptStatus, SshConnectionAttempt, SshProgressStore,
    format_duration_compact, format_offset_ms,
};
use crate::state::AppState;
use crate::theme::{
    FONT_BASE, FONT_SM, FONT_XS, RADIUS_CARD, RADIUS_LG, RADIUS_MD, RADIUS_PILL, RADIUS_SM,
    RADIUS_XS, WarmPalette, rgb_hsla, rgba_hsla,
};
use crate::workspace::WorkspaceView;

const PROGRESS_WINDOW_WIDTH: f32 = 940.0;
const PROGRESS_WINDOW_HEIGHT: f32 = 660.0;
const PROGRESS_WINDOW_MIN_WIDTH: f32 = 700.0;
const PROGRESS_WINDOW_MIN_HEIGHT: f32 = 480.0;
#[cfg(not(target_os = "macos"))]
const WINDOWS_CAPTION_BUTTON_WIDTH: f32 = 46.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProgressFilter {
    All,
    Active,
    Failed,
}

/// Callback handlers wired into the in-tab SSH Connection Progress overlay card.
pub struct InTabProgressCallbacks<FCancel, FRetry, FEdit, FCopy, FPopout, FBack> {
    pub on_cancel: FCancel,
    pub on_retry: FRetry,
    pub on_edit_host: FEdit,
    pub on_copy: FCopy,
    pub on_popout: FPopout,
    pub on_back_to_terminal: FBack,
}

/// Render the centered warm-paper SSH Connection Progress card mounted inside a `TerminalView`
/// tab while dialing, waiting for host-key/auth prompts, after connection failure, or when the
/// user reopens Handshake Details from the status bar.
pub fn render_terminal_ssh_progress_overlay<FCancel, FRetry, FEdit, FCopy, FPopout, FBack>(
    attempt: &SshConnectionAttempt,
    can_return_to_terminal: bool,
    i18n: I18n,
    palette: WarmPalette,
    callbacks: InTabProgressCallbacks<FCancel, FRetry, FEdit, FCopy, FPopout, FBack>,
) -> impl IntoElement
where
    FCancel: Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
    FRetry: Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
    FEdit: Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
    FCopy: Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
    FPopout: Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
    FBack: Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
{
    let is_active = attempt.status.is_active();
    let is_connected = attempt.status == SshAttemptStatus::Connected;
    let can_edit = attempt.host_id.is_some();

    let cancel_label = i18n.t("ssh_progress.cancel").to_string();
    let retry_label = i18n.t("ssh_progress.retry").to_string();
    let edit_label = i18n.t("ssh_progress.edit_host").to_string();
    let copy_label = i18n.t("ssh_progress.copy_log").to_string();
    let popout_label = i18n.t("ssh_progress.popout").to_string();
    let back_label = i18n.t("ssh_progress.back_to_terminal").to_string();

    let mut left_actions = div().flex().items_center().flex_wrap().gap(px(8.0));
    if is_active {
        left_actions = left_actions.child(secondary_action_button(
            "ssh-card-cancel",
            IconName::Close,
            cancel_label,
            palette,
            callbacks.on_cancel,
        ));
    } else if is_connected {
        left_actions = left_actions.child(primary_action_button(
            "ssh-card-back-term",
            IconName::SquareTerminal,
            back_label,
            palette,
            callbacks.on_back_to_terminal,
        ));
    } else {
        left_actions = left_actions.child(primary_action_button(
            "ssh-card-retry",
            IconName::RefreshCw,
            retry_label,
            palette,
            callbacks.on_retry,
        ));
        if can_edit {
            left_actions = left_actions.child(secondary_action_button(
                "ssh-card-edit-host",
                IconName::Pencil,
                edit_label,
                palette,
                callbacks.on_edit_host,
            ));
        }
        if can_return_to_terminal {
            left_actions = left_actions.child(secondary_action_button(
                "ssh-card-view-term",
                IconName::SquareTerminal,
                back_label,
                palette,
                callbacks.on_back_to_terminal,
            ));
        }
    }

    let right_actions = div()
        .flex()
        .items_center()
        .gap(px(8.0))
        .child(secondary_action_button(
            "ssh-card-copy-log",
            IconName::Copy,
            copy_label,
            palette,
            callbacks.on_copy,
        ))
        .child(secondary_action_button(
            "ssh-card-popout",
            IconName::ExternalLink,
            popout_label,
            palette,
            callbacks.on_popout,
        ));

    div()
        .id(("ssh-progress-overlay", attempt.id.as_u128() as usize))
        .absolute()
        .inset_0()
        .bg(rgb_hsla(palette.bg_canvas))
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .items_center()
        .px(px(24.0))
        .py(px(24.0))
        .on_mouse_down(MouseButton::Left, |_, _, cx| {
            cx.stop_propagation();
        })
        .on_mouse_down(MouseButton::Right, |_, _, cx| {
            cx.stop_propagation();
        })
        .child(
            div()
                .flex_shrink_0()
                .my_auto()
                .w_full()
                .max_w(px(690.0))
                .rounded(px(RADIUS_CARD))
                .bg(rgb_hsla(palette.bg_surface))
                .border_1()
                .border_color(rgba_hsla(palette.border_control))
                .shadow(palette.popover_shadow())
                .overflow_hidden()
                .flex()
                .flex_col()
                .child(render_attempt_header(attempt, i18n, palette))
                .child(render_progress_bar(attempt, palette))
                .child(
                    div()
                        .px(px(20.0))
                        .py(px(16.0))
                        .flex()
                        .flex_col()
                        .gap(px(14.0))
                        .child(render_pipeline_stepper(attempt, i18n, palette))
                        .child(render_metadata_strip(attempt, i18n, palette))
                        .children(render_failure_diagnostics(attempt, i18n, palette))
                        .child(render_handshake_log_box(
                            "ssh-card-log-scroll",
                            attempt,
                            196.0,
                            i18n,
                            palette,
                        )),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .px(px(20.0))
                        .py(px(13.0))
                        .bg(rgb_hsla(palette.bg_subtle))
                        .border_t_1()
                        .border_color(rgba_hsla(palette.border_subtle))
                        .flex()
                        .items_center()
                        .justify_between()
                        .flex_wrap()
                        .gap(px(10.0))
                        .child(left_actions)
                        .child(right_actions),
                ),
        )
}

/// Standalone native desktop window (`TerraTTY - SSH Progress`) monitoring all active and
/// recent SSH connections across Terminal, SFTP, Monitor, and Port Forwarding.
pub struct SshProgressWindowView {
    app_state: Entity<AppState>,
    ssh_progress: SshProgressStore,
    main_window: AnyWindowHandle,
    workspace: WeakEntity<WorkspaceView>,
    selected_attempt_id: Option<Uuid>,
    filter: ProgressFilter,
    focus_handle: FocusHandle,
    toast_message: Option<String>,
    toast_seq: u64,
    _watch_task: Task<()>,
    _tick_task: Option<Task<()>>,
    _subscriptions: Vec<Subscription>,
}

impl SshProgressWindowView {
    pub fn new(
        app_state: Entity<AppState>,
        main_window: AnyWindowHandle,
        workspace: WeakEntity<WorkspaceView>,
        initial_attempt_id: Option<Uuid>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let ssh_progress = app_state.read(cx).ssh_progress.clone();
        let initial_selected =
            initial_attempt_id.or_else(|| ssh_progress.list().first().map(|a| a.id));

        let app_sub = cx.observe(&app_state, |_this, _state, cx| {
            cx.notify();
        });
        let activation_sub = cx.observe_window_activation(window, |this, window, cx| {
            this.sync_active_tick_task(window, cx);
            cx.notify();
        });

        let mut rx = ssh_progress.subscribe();
        let watch_task = cx.spawn_in(window, async move |this, cx| {
            while rx.changed().await.is_ok() {
                let ok = this
                    .update_in(cx, |view, window, cx| {
                        view.sync_selection_after_update();
                        view.sync_active_tick_task(window, cx);
                        cx.notify();
                    })
                    .is_ok();
                if !ok {
                    break;
                }
            }
        });

        let mut view = Self {
            app_state,
            ssh_progress,
            main_window,
            workspace,
            selected_attempt_id: initial_selected,
            filter: ProgressFilter::All,
            focus_handle: cx.focus_handle(),
            toast_message: None,
            toast_seq: 0,
            _watch_task: watch_task,
            _tick_task: None,
            _subscriptions: vec![app_sub, activation_sub],
        };
        view.sync_active_tick_task(window, cx);
        view
    }

    pub fn select_attempt(&mut self, attempt_id: Option<Uuid>, cx: &mut Context<Self>) {
        if let Some(id) = attempt_id {
            self.selected_attempt_id = Some(id);
            self.filter = ProgressFilter::All;
        } else if self.selected_attempt_id.is_none() {
            self.selected_attempt_id = self.ssh_progress.list().first().map(|a| a.id);
        }
        cx.notify();
    }

    fn sync_selection_after_update(&mut self) {
        let attempts = self.ssh_progress.list();
        if attempts.is_empty() {
            self.selected_attempt_id = None;
            return;
        }
        let exists = self
            .selected_attempt_id
            .is_some_and(|id| attempts.iter().any(|a| a.id == id));
        if !exists {
            self.selected_attempt_id = attempts.first().map(|a| a.id);
        }
    }

    /// Run a lightweight 180ms elapsed-time refresh loop strictly while at least one SSH
    /// attempt is actively dialing and this window is visible/active (0% idle CPU).
    fn sync_active_tick_task(&mut self, window: &Window, cx: &mut Context<Self>) {
        let should_tick = self.ssh_progress.has_active() && window.is_window_active();
        if !should_tick {
            self._tick_task = None;
            return;
        }
        if self._tick_task.is_some() {
            return;
        }
        let store = self.ssh_progress.clone();
        let task = cx.spawn_in(window, async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(180))
                    .await;
                let keep = this
                    .update_in(cx, |view, window, cx| {
                        let active = store.has_active() && window.is_window_active();
                        if active {
                            cx.notify();
                            true
                        } else {
                            view._tick_task = None;
                            false
                        }
                    })
                    .unwrap_or(false);
                if !keep {
                    break;
                }
            }
        });
        self._tick_task = Some(task);
    }

    fn show_toast(&mut self, msg: String, cx: &mut Context<Self>) {
        self.toast_seq = self.toast_seq.wrapping_add(1);
        let seq = self.toast_seq;
        self.toast_message = Some(msg);
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(2)).await;
            let _ = this.update(cx, |view, cx| {
                if view.toast_seq == seq {
                    view.toast_message = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn trigger_reconnect(&mut self, attempt: &SshConnectionAttempt, cx: &mut Context<Self>) {
        let Some(host_id) = attempt.host_id else {
            return;
        };
        let origin = attempt.origin;
        let main_window = self.main_window;
        let workspace = self.workspace.clone();
        let _ = main_window.update(cx, |_, window, cx| {
            let _ = workspace.update(cx, |ws, cx| {
                ws.retry_ssh_from_progress_window(host_id, origin, window, cx);
            });
        });
    }

    fn trigger_edit_host(&mut self, host_id: Uuid, cx: &mut Context<Self>) {
        let main_window = self.main_window;
        let workspace = self.workspace.clone();
        let _ = main_window.update(cx, |_, window, cx| {
            let _ = workspace.update(cx, |ws, cx| {
                ws.open_host_editor_by_id(host_id, window, cx);
            });
            window.activate_window();
        });
    }

    fn handle_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let ks = &event.keystroke;
        let matched_close = crate::state::keystroke_to_shortcut_binding(ks)
            .ok()
            .is_some_and(|binding| {
                let settings = &self.app_state.read(cx).settings;
                if settings.match_shortcut(&binding)
                    == Some(terratty_core::ShortcutAction::CloseTab)
                {
                    return true;
                }
                if settings
                    .resolve_shortcut(terratty_core::ShortcutAction::CloseTab)
                    .binding
                    .is_none()
                {
                    let cmd = if cfg!(target_os = "macos") {
                        ks.modifiers.platform
                    } else {
                        ks.modifiers.control
                    };
                    return cmd && ks.key.eq_ignore_ascii_case("w");
                }
                false
            });
        if matched_close {
            window.remove_window();
            cx.stop_propagation();
        }
    }

    fn render_window_titlebar(
        &self,
        counts: crate::ssh_progress::SshProgressCounts,
        i18n: I18n,
        #[allow(unused_variables)] window: &Window,
        palette: WarmPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let title_label = i18n.t("ssh_progress.title").to_string();
        let clear_label = i18n.t("ssh_progress.clear_finished").to_string();
        let filter_all = i18n.t("ssh_progress.filter.all").to_string();
        let filter_active = i18n.t("ssh_progress.filter.active").to_string();
        let filter_failed = i18n.t("ssh_progress.filter.failed").to_string();
        let has_finished = counts.total > counts.active;

        let title_cluster = div()
            .flex()
            .items_center()
            .gap(px(8.0))
            .flex_shrink_0()
            .child(
                div()
                    .w(px(24.0))
                    .h(px(24.0))
                    .rounded(px(RADIUS_XS))
                    .bg(rgba_hsla(palette.accent_soft))
                    .text_color(rgb_hsla(palette.accent_text))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(Icon::new(IconName::Activity).w(px(13.5)).h(px(13.5))),
            )
            .child(
                div()
                    .text_size(px(FONT_SM))
                    .font_semibold()
                    .text_color(rgb_hsla(palette.text_primary))
                    .child(SharedString::from(title_label)),
            )
            .children((counts.active > 0).then(|| {
                div()
                    .px(px(7.0))
                    .py(px(1.5))
                    .rounded(px(RADIUS_PILL))
                    .bg(rgba_hsla(palette.accent_soft))
                    .border_1()
                    .border_color(rgba_hsla(palette.accent_border))
                    .text_size(px(11.5))
                    .font_semibold()
                    .text_color(rgb_hsla(palette.accent_text))
                    .child(SharedString::from(format!("{}", counts.active)))
            }));

        let filter_bar = div()
            .flex()
            .items_center()
            .gap(px(3.0))
            .p(px(2.0))
            .rounded(px(RADIUS_SM))
            .bg(rgba_hsla(palette.bg_inset))
            .on_mouse_down(MouseButton::Left, stop_titlebar_drag)
            .child(filter_pill(
                "ssh-prog-filter-all",
                format!("{filter_all} ({})", counts.total),
                self.filter == ProgressFilter::All,
                palette,
                cx.listener(|this, _, _, cx| {
                    this.filter = ProgressFilter::All;
                    cx.notify();
                }),
            ))
            .child(filter_pill(
                "ssh-prog-filter-active",
                format!("{filter_active} ({})", counts.active),
                self.filter == ProgressFilter::Active,
                palette,
                cx.listener(|this, _, _, cx| {
                    this.filter = ProgressFilter::Active;
                    cx.notify();
                }),
            ))
            .child(filter_pill(
                "ssh-prog-filter-failed",
                format!("{filter_failed} ({})", counts.failed),
                self.filter == ProgressFilter::Failed,
                palette,
                cx.listener(|this, _, _, cx| {
                    this.filter = ProgressFilter::Failed;
                    cx.notify();
                }),
            ));

        let right_controls = div()
            .flex()
            .items_center()
            .gap(px(8.0))
            .flex_shrink_0()
            .child(filter_bar)
            .children(has_finished.then(|| {
                div()
                    .id("ssh-prog-clear-finished")
                    .cursor_pointer()
                    .h(px(26.0))
                    .px(px(9.0))
                    .rounded(px(RADIUS_SM))
                    .bg(rgb_hsla(palette.bg_surface))
                    .border_1()
                    .border_color(rgba_hsla(palette.border_subtle))
                    .text_size(px(12.0))
                    .font_medium()
                    .text_color(rgb_hsla(palette.text_secondary))
                    .flex()
                    .items_center()
                    .gap(px(5.0))
                    .hover(|s| {
                        s.bg(rgb_hsla(palette.bg_selected))
                            .text_color(rgb_hsla(palette.text_primary))
                    })
                    .on_mouse_down(MouseButton::Left, stop_titlebar_drag)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.ssh_progress.clear_finished();
                        this.sync_selection_after_update();
                        cx.notify();
                    }))
                    .child(SharedString::from(clear_label))
            }));

        #[cfg(target_os = "macos")]
        {
            TitleBar::new()
                .h(WarmPalette::titlebar_height())
                .bg(rgb_hsla(palette.bg_chrome))
                .border_b_1()
                .border_color(rgba_hsla(palette.border_subtle))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .w_full()
                        .h_full()
                        .pr(px(12.0))
                        .gap(px(10.0))
                        .child(title_cluster)
                        .child(div().flex_1().min_w(px(20.0)).h_full())
                        .child(right_controls),
                )
        }

        #[cfg(not(target_os = "macos"))]
        {
            let drag_spacer = div()
                .id("ssh-prog-drag-spacer")
                .flex_1()
                .min_w(px(24.0))
                .h_full()
                .window_control_area(WindowControlArea::Drag);

            div()
                .id("ssh-prog-titlebar")
                .flex_shrink_0()
                .w_full()
                .h(WarmPalette::titlebar_height())
                .bg(rgb_hsla(palette.bg_chrome))
                .border_b_1()
                .border_color(rgba_hsla(palette.border_subtle))
                .flex()
                .items_center()
                .pl(px(14.0))
                .gap(px(10.0))
                .child(title_cluster)
                .child(drag_spacer)
                .child(right_controls.pr(px(4.0)))
                .child(render_secondary_windows_caption_controls(window, palette))
        }
    }

    fn render_attempt_row(
        &self,
        attempt: &SshConnectionAttempt,
        selected: bool,
        i18n: I18n,
        palette: WarmPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let attempt_id = attempt.id;
        let (tile_bg, tile_fg) = palette.tag_pair_hsla(attempt.tag_color);
        let (origin_bg, origin_fg) = palette.tag_pair_hsla(attempt.origin.tag_color());
        let origin_label = i18n.t(attempt.origin.i18n_key()).to_string();
        let status_dot = status_dot_color(attempt.status, palette);
        let duration_str = format_duration_compact(attempt.elapsed_ms());
        let step_label = i18n.t(attempt.active_step_kind().i18n_key()).to_string();
        let status_summary = if attempt.status.is_active() {
            format!("{step_label} - {duration_str}")
        } else {
            format!("{} - {duration_str}", i18n.t(attempt.status.i18n_key()))
        };

        let (bg, border) = if selected {
            (
                rgb_hsla(palette.bg_surface),
                rgba_hsla(palette.accent_border),
            )
        } else {
            (
                rgba_hsla(terratty_term::TermRgba::new(0, 0, 0, 0)),
                rgba_hsla(terratty_term::TermRgba::new(0, 0, 0, 0)),
            )
        };

        let mut row = div()
            .id(("ssh-prog-row", attempt_id.as_u128() as usize))
            .flex_shrink_0()
            .cursor_pointer()
            .px(px(10.0))
            .py(px(9.0))
            .rounded(px(RADIUS_MD))
            .bg(bg)
            .border_1()
            .border_color(border)
            .hover(|s| {
                if selected {
                    s
                } else {
                    s.bg(rgba_hsla(palette.bg_hover))
                }
            })
            .on_click(cx.listener(move |this, _, _, cx| {
                this.selected_attempt_id = Some(attempt_id);
                cx.notify();
            }))
            .flex()
            .items_start()
            .gap(px(10.0))
            .child(
                div()
                    .w(px(30.0))
                    .h(px(30.0))
                    .mt(px(1.0))
                    .flex_shrink_0()
                    .rounded(px(RADIUS_SM))
                    .bg(tile_bg)
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(render_os_icon(
                        attempt.host_os,
                        attempt.origin.icon(),
                        15.0,
                        tile_fg,
                    )),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(3.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(FONT_SM))
                                    .font_semibold()
                                    .text_color(rgb_hsla(palette.text_primary))
                                    .truncate()
                                    .child(SharedString::from(attempt.host_name.clone())),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .px(px(6.0))
                                    .py(px(1.0))
                                    .rounded(px(RADIUS_PILL))
                                    .bg(origin_bg)
                                    .text_size(px(10.5))
                                    .font_medium()
                                    .text_color(origin_fg)
                                    .child(SharedString::from(origin_label)),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(rgb_hsla(palette.text_muted))
                            .truncate()
                            .child(SharedString::from(attempt.endpoint_display())),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(5.0))
                            .child(
                                div()
                                    .w(px(6.5))
                                    .h(px(6.5))
                                    .flex_shrink_0()
                                    .rounded(px(RADIUS_PILL))
                                    .bg(status_dot),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .font_medium()
                                    .text_color(rgb_hsla(palette.text_secondary))
                                    .truncate()
                                    .child(SharedString::from(status_summary)),
                            ),
                    ),
            );
        if selected {
            row = row.shadow(palette.card_shadow());
        }
        row
    }
}

impl Focusable for SshProgressWindowView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for SshProgressWindowView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let system_dark = matches!(
            window.appearance(),
            gpui_kit::WindowAppearance::Dark | gpui_kit::WindowAppearance::VibrantDark
        );
        let (palette, i18n) = {
            let st = self.app_state.read(cx);
            (st.palette(system_dark), st.i18n)
        };

        let all_attempts = self.ssh_progress.list();
        let counts = self.ssh_progress.summary_counts();
        let filtered: Vec<SshConnectionAttempt> = all_attempts
            .iter()
            .filter(|a| match self.filter {
                ProgressFilter::All => true,
                ProgressFilter::Active => a.status.is_active(),
                ProgressFilter::Failed => a.status == SshAttemptStatus::Failed,
            })
            .cloned()
            .collect();

        let selected_attempt = self
            .selected_attempt_id
            .and_then(|id| filtered.iter().find(|a| a.id == id).cloned())
            .or_else(|| filtered.first().cloned());

        let mut list_pane = div()
            .id("ssh-prog-sidebar-scroll")
            .w(px(276.0))
            .h_full()
            .flex_shrink_0()
            .bg(rgb_hsla(palette.bg_sidebar))
            .border_r_1()
            .border_color(rgba_hsla(palette.border_subtle))
            .overflow_y_scroll()
            .p(px(10.0))
            .flex()
            .flex_col()
            .gap(px(5.0));

        if filtered.is_empty() {
            let empty_title = i18n.t("ssh_progress.empty_title").to_string();
            list_pane = list_pane.child(
                div()
                    .px(px(10.0))
                    .py(px(24.0))
                    .text_size(px(12.5))
                    .text_color(rgb_hsla(palette.text_muted))
                    .child(SharedString::from(empty_title)),
            );
        } else {
            let active_id = selected_attempt.as_ref().map(|a| a.id);
            for attempt in &filtered {
                let is_sel = active_id == Some(attempt.id);
                list_pane =
                    list_pane.child(self.render_attempt_row(attempt, is_sel, i18n, palette, cx));
            }
        }

        let detail_pane = if let Some(attempt) = selected_attempt {
            let attempt_id = attempt.id;
            let host_id = attempt.host_id;
            let is_active = attempt.status.is_active();
            let attempt_for_retry = attempt.clone();
            let report_for_copy = attempt.format_diagnostic_report();
            let copied_toast = i18n.t("ssh_progress.copied_toast").to_string();

            let cancel_label = i18n.t("ssh_progress.cancel").to_string();
            let retry_label = i18n.t("ssh_progress.retry").to_string();
            let edit_label = i18n.t("ssh_progress.edit_host").to_string();
            let copy_label = i18n.t("ssh_progress.copy_log").to_string();

            let mut action_row = div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap(px(10.0))
                .pt(px(2.0));

            let mut primary_group = div().flex().items_center().gap(px(8.0));
            if is_active {
                primary_group = primary_group.child(secondary_action_button(
                    "ssh-win-cancel",
                    IconName::Close,
                    cancel_label,
                    palette,
                    cx.listener(move |this, _, _, cx| {
                        this.ssh_progress.cancel_attempt(attempt_id);
                        cx.notify();
                    }),
                ));
            } else if host_id.is_some() {
                primary_group = primary_group.child(primary_action_button(
                    "ssh-win-retry",
                    IconName::RefreshCw,
                    retry_label,
                    palette,
                    cx.listener(move |this, _, _, cx| {
                        this.trigger_reconnect(&attempt_for_retry, cx);
                    }),
                ));
            }
            if let Some(hid) = host_id {
                primary_group = primary_group.child(secondary_action_button(
                    "ssh-win-edit-host",
                    IconName::Pencil,
                    edit_label,
                    palette,
                    cx.listener(move |this, _, _, cx| {
                        this.trigger_edit_host(hid, cx);
                    }),
                ));
            }

            action_row = action_row
                .child(primary_group)
                .child(secondary_action_button(
                    "ssh-win-copy-report",
                    IconName::Copy,
                    copy_label,
                    palette,
                    cx.listener(move |this, _, _, cx| {
                        crate::clipboard::write_text(report_for_copy.clone(), cx);
                        this.show_toast(copied_toast.clone(), cx);
                    }),
                ));

            div()
                .id("ssh-prog-detail-scroll")
                .flex_1()
                .min_w_0()
                .h_full()
                .overflow_y_scroll()
                .p(px(20.0))
                .flex()
                .flex_col()
                .gap(px(14.0))
                .child(
                    div()
                        .flex_shrink_0()
                        .rounded(px(RADIUS_CARD))
                        .bg(rgb_hsla(palette.bg_surface))
                        .border_1()
                        .border_color(rgba_hsla(palette.border_subtle))
                        .shadow(palette.card_shadow())
                        .overflow_hidden()
                        .flex()
                        .flex_col()
                        .child(render_attempt_header(&attempt, i18n, palette))
                        .child(render_progress_bar(&attempt, palette))
                        .child(
                            div()
                                .flex_shrink_0()
                                .px(px(18.0))
                                .py(px(14.0))
                                .flex()
                                .flex_col()
                                .gap(px(12.0))
                                .child(render_pipeline_stepper(&attempt, i18n, palette))
                                .child(render_metadata_strip(&attempt, i18n, palette)),
                        ),
                )
                .children(render_failure_diagnostics(&attempt, i18n, palette))
                .child(render_handshake_log_box(
                    "ssh-win-log-scroll",
                    &attempt,
                    220.0,
                    i18n,
                    palette,
                ))
                .child(action_row)
                .into_any_element()
        } else {
            let title = i18n.t("ssh_progress.empty_title").to_string();
            let hint = if all_attempts.is_empty() {
                i18n.t("ssh_progress.empty_hint").to_string()
            } else {
                i18n.t("ssh_progress.select_hint").to_string()
            };
            div()
                .flex_1()
                .min_w_0()
                .h_full()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .px(px(36.0))
                .gap(px(10.0))
                .child(
                    div()
                        .w(px(46.0))
                        .h(px(46.0))
                        .rounded(px(RADIUS_LG))
                        .bg(rgb_hsla(palette.bg_subtle))
                        .border_1()
                        .border_color(rgba_hsla(palette.border_subtle))
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_color(rgb_hsla(palette.text_muted))
                        .child(Icon::new(IconName::Activity).w(px(20.0)).h(px(20.0))),
                )
                .child(
                    div()
                        .text_size(px(FONT_BASE))
                        .font_semibold()
                        .text_color(rgb_hsla(palette.text_primary))
                        .child(SharedString::from(title)),
                )
                .child(
                    div()
                        .max_w(px(400.0))
                        .text_size(px(FONT_SM))
                        .text_color(rgb_hsla(palette.text_muted))
                        .text_center()
                        .child(SharedString::from(hint)),
                )
                .into_any_element()
        };

        let mut root = div()
            .id("ssh-progress-window-root")
            .relative()
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb_hsla(palette.bg_canvas))
            .text_color(rgb_hsla(palette.text_primary))
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::handle_key_down))
            .child(self.render_window_titlebar(counts, i18n, window, palette, cx))
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .child(list_pane)
                    .child(detail_pane),
            );

        if let Some(ref toast) = self.toast_message {
            root = root.child(
                div()
                    .absolute()
                    .bottom(px(18.0))
                    .left_0()
                    .w_full()
                    .flex()
                    .justify_center()
                    .child(
                        div()
                            .px(px(14.0))
                            .py(px(8.0))
                            .rounded(px(RADIUS_MD))
                            .bg(rgb_hsla(palette.toast_bg))
                            .text_color(rgb_hsla(palette.toast_fg))
                            .shadow(palette.popover_shadow())
                            .text_size(px(12.5))
                            .child(SharedString::from(toast.clone())),
                    ),
            );
        }

        root
    }
}

/// Open a dedicated native OS window for the SSH Connection Progress inspector.
pub fn open_ssh_progress_window(
    app_state: Entity<AppState>,
    main_window: AnyWindowHandle,
    workspace: WeakEntity<WorkspaceView>,
    initial_attempt_id: Option<Uuid>,
    cx: &mut App,
) -> gpui_kit::Result<(AnyWindowHandle, Entity<SshProgressWindowView>)> {
    let bounds = Bounds::centered(
        None,
        size(px(PROGRESS_WINDOW_WIDTH), px(PROGRESS_WINDOW_HEIGHT)),
        cx,
    );
    let mut titlebar = gpui_kit::component::TitleBar::title_bar_options();
    titlebar.title = Some("TerraTTY - SSH Progress".into());
    #[cfg(target_os = "macos")]
    {
        titlebar.traffic_light_position = Some(gpui_kit::point(px(14.0), px(13.0)));
    }
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        window_min_size: Some(size(
            px(PROGRESS_WINDOW_MIN_WIDTH),
            px(PROGRESS_WINDOW_MIN_HEIGHT),
        )),
        titlebar: Some(titlebar),
        ..gpui_kit::component::TitleBar::window_options()
    };

    gpui_kit::open_window(options, cx, move |window, cx| {
        cx.new(|cx| {
            SshProgressWindowView::new(
                app_state,
                main_window,
                workspace,
                initial_attempt_id,
                window,
                cx,
            )
        })
    })
}

fn render_attempt_header(
    attempt: &SshConnectionAttempt,
    i18n: I18n,
    palette: WarmPalette,
) -> impl IntoElement {
    let (tile_bg, tile_fg) = palette.tag_pair_hsla(attempt.tag_color);
    let (origin_bg, origin_fg) = palette.tag_pair_hsla(attempt.origin.tag_color());
    let origin_label = i18n.t(attempt.origin.i18n_key()).to_string();

    let (badge_bg, badge_fg, badge_border, badge_dot) = match attempt.status {
        SshAttemptStatus::Connecting => (
            rgba_hsla(palette.accent_soft),
            rgb_hsla(palette.accent_text),
            rgba_hsla(palette.accent_border),
            rgb_hsla(palette.accent),
        ),
        SshAttemptStatus::WaitingPrompt => (
            rgb_hsla(palette.warn_soft),
            rgb_hsla(palette.warn),
            rgba_hsla(palette.border_subtle),
            rgb_hsla(palette.warn),
        ),
        SshAttemptStatus::Connected => (
            rgb_hsla(palette.ok_soft),
            rgb_hsla(palette.ok),
            rgba_hsla(palette.border_subtle),
            rgb_hsla(palette.ok),
        ),
        SshAttemptStatus::Failed => (
            rgb_hsla(palette.danger_soft),
            rgb_hsla(palette.danger),
            rgba_hsla(palette.border_subtle),
            rgb_hsla(palette.danger),
        ),
        SshAttemptStatus::Cancelled => (
            rgb_hsla(palette.bg_subtle),
            rgb_hsla(palette.text_secondary),
            rgba_hsla(palette.border_subtle),
            rgb_hsla(palette.text_muted),
        ),
    };

    let status_label = i18n.t(attempt.status.i18n_key()).to_string();
    let elapsed_text = format_duration_compact(attempt.elapsed_ms());
    let pill_text = if attempt.status.is_active() {
        format!("{status_label}  {elapsed_text} / {}s", attempt.timeout_secs)
    } else {
        format!("{status_label}  {elapsed_text}")
    };

    div()
        .flex_shrink_0()
        .px(px(20.0))
        .py(px(15.0))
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
                .flex_1()
                .child(
                    div()
                        .w(px(38.0))
                        .h(px(38.0))
                        .flex_shrink_0()
                        .rounded(px(RADIUS_MD))
                        .bg(tile_bg)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(render_os_icon(
                            attempt.host_os,
                            IconName::Server,
                            18.0,
                            tile_fg,
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .min_w_0()
                        .gap(px(2.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .min_w_0()
                                .child(
                                    div()
                                        .text_size(px(15.5))
                                        .font_semibold()
                                        .text_color(rgb_hsla(palette.text_primary))
                                        .truncate()
                                        .child(SharedString::from(attempt.host_name.clone())),
                                )
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .px(px(7.0))
                                        .py(px(1.5))
                                        .rounded(px(RADIUS_PILL))
                                        .bg(origin_bg)
                                        .text_size(px(11.0))
                                        .font_medium()
                                        .text_color(origin_fg)
                                        .child(SharedString::from(origin_label)),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(12.5))
                                .text_color(rgb_hsla(palette.text_secondary))
                                .truncate()
                                .child(SharedString::from(attempt.endpoint_display())),
                        ),
                ),
        )
        .child(
            div()
                .flex_shrink_0()
                .px(px(10.0))
                .py(px(5.0))
                .rounded(px(RADIUS_PILL))
                .bg(badge_bg)
                .border_1()
                .border_color(badge_border)
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(
                    div()
                        .w(px(7.0))
                        .h(px(7.0))
                        .rounded(px(RADIUS_PILL))
                        .bg(badge_dot),
                )
                .child(
                    div()
                        .text_size(px(12.0))
                        .font_semibold()
                        .text_color(badge_fg)
                        .child(SharedString::from(pill_text)),
                ),
        )
}

fn render_progress_bar(attempt: &SshConnectionAttempt, palette: WarmPalette) -> impl IntoElement {
    let frac = attempt.progress_fraction();
    let fill_color = match attempt.status {
        SshAttemptStatus::Connected => rgb_hsla(palette.ok),
        SshAttemptStatus::Failed => rgb_hsla(palette.danger),
        SshAttemptStatus::WaitingPrompt => rgb_hsla(palette.warn),
        SshAttemptStatus::Cancelled => rgb_hsla(palette.text_muted),
        SshAttemptStatus::Connecting => rgb_hsla(palette.accent),
    };

    div()
        .flex_shrink_0()
        .w_full()
        .h(px(3.5))
        .bg(rgba_hsla(palette.bg_inset))
        .child(div().h_full().w(relative(frac)).bg(fill_color))
}

fn render_pipeline_stepper(
    attempt: &SshConnectionAttempt,
    i18n: I18n,
    palette: WarmPalette,
) -> impl IntoElement {
    let mut row = div().flex().items_start().w_full().gap(px(4.0));

    for (idx, step) in attempt.steps.iter().enumerate() {
        let label = i18n.t(step.kind.i18n_key()).to_string();
        let timing = step_timing_label(step, attempt);
        let (dot_bg, dot_fg, dot_border, icon) = match step.state {
            PipelineStepState::Done => (
                rgb_hsla(palette.ok_soft),
                rgb_hsla(palette.ok),
                rgb_hsla(palette.ok_soft),
                Some(IconName::Check),
            ),
            PipelineStepState::Active => (
                rgba_hsla(palette.accent_soft),
                rgb_hsla(palette.accent_text),
                rgba_hsla(palette.accent_border),
                Some(IconName::Activity),
            ),
            PipelineStepState::WaitingUser => (
                rgb_hsla(palette.warn_soft),
                rgb_hsla(palette.warn),
                rgb_hsla(palette.warn_soft),
                Some(IconName::ShieldAlert),
            ),
            PipelineStepState::Failed => (
                rgb_hsla(palette.danger_soft),
                rgb_hsla(palette.danger),
                rgb_hsla(palette.danger_soft),
                Some(IconName::Close),
            ),
            PipelineStepState::Skipped => (
                rgb_hsla(palette.bg_subtle),
                rgb_hsla(palette.text_muted),
                rgba_hsla(palette.border_subtle),
                Some(IconName::Check),
            ),
            PipelineStepState::Pending => (
                rgb_hsla(palette.bg_subtle),
                rgb_hsla(palette.text_muted),
                rgba_hsla(palette.border_subtle),
                None,
            ),
        };

        let label_color = match step.state {
            PipelineStepState::Active | PipelineStepState::WaitingUser => {
                rgb_hsla(palette.text_primary)
            }
            PipelineStepState::Failed => rgb_hsla(palette.danger),
            PipelineStepState::Done => rgb_hsla(palette.text_primary),
            PipelineStepState::Pending | PipelineStepState::Skipped => rgb_hsla(palette.text_muted),
        };

        let node = div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .items_center()
            .gap(px(5.0))
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .child(if idx > 0 {
                        let prev_done = matches!(
                            attempt.steps[idx - 1].state,
                            PipelineStepState::Done | PipelineStepState::Skipped
                        );
                        div()
                            .flex_1()
                            .h(px(2.0))
                            .rounded(px(RADIUS_PILL))
                            .bg(if prev_done {
                                rgb_hsla(palette.ok)
                            } else {
                                rgba_hsla(palette.border_subtle)
                            })
                    } else {
                        div().flex_1().h(px(2.0))
                    })
                    .child(
                        div()
                            .w(px(26.0))
                            .h(px(26.0))
                            .flex_shrink_0()
                            .rounded(px(RADIUS_PILL))
                            .bg(dot_bg)
                            .border_1()
                            .border_color(dot_border)
                            .text_color(dot_fg)
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(if let Some(ic) = icon {
                                Icon::new(ic).w(px(13.0)).h(px(13.0)).into_any_element()
                            } else {
                                div()
                                    .text_size(px(11.0))
                                    .font_semibold()
                                    .child(SharedString::from(format!("{}", idx + 1)))
                                    .into_any_element()
                            }),
                    )
                    .child(if idx + 1 < attempt.steps.len() {
                        let cur_done = matches!(
                            step.state,
                            PipelineStepState::Done | PipelineStepState::Skipped
                        );
                        div()
                            .flex_1()
                            .h(px(2.0))
                            .rounded(px(RADIUS_PILL))
                            .bg(if cur_done {
                                rgb_hsla(palette.ok)
                            } else {
                                rgba_hsla(palette.border_subtle)
                            })
                    } else {
                        div().flex_1().h(px(2.0))
                    }),
            )
            .child(
                div()
                    .text_size(px(12.0))
                    .font_medium()
                    .text_color(label_color)
                    .truncate()
                    .child(SharedString::from(label)),
            )
            .child(
                div()
                    .h(px(14.0))
                    .text_size(px(11.0))
                    .text_color(rgb_hsla(palette.text_muted))
                    .child(SharedString::from(timing)),
            );

        row = row.child(node);
    }

    row
}

fn step_timing_label(step: &PipelineStep, attempt: &SshConnectionAttempt) -> String {
    if let Some(ms) = step.duration_ms {
        return format_duration_compact(ms);
    }
    if matches!(
        step.state,
        PipelineStepState::Active | PipelineStepState::WaitingUser
    ) && let Some(start) = step.started_offset_ms
    {
        let live = attempt.elapsed_ms().saturating_sub(start);
        return format_duration_compact(live);
    }
    if step.state == PipelineStepState::Skipped {
        return "--".to_string();
    }
    String::new()
}

fn render_metadata_strip(
    attempt: &SshConnectionAttempt,
    i18n: I18n,
    palette: WarmPalette,
) -> impl IntoElement {
    let route_value = if attempt.reused_multiplexed {
        i18n.t("ssh_progress.meta.reused").to_string()
    } else if attempt.proxy_jump.is_empty() {
        i18n.t("ssh_progress.meta.direct").to_string()
    } else {
        format!(
            "{} -> {}",
            attempt.proxy_jump.join(" -> "),
            attempt.hostname
        )
    };
    let auth_value = attempt
        .auth_method_used
        .clone()
        .unwrap_or_else(|| attempt.auth_method_label.clone());

    let mut strip = div()
        .flex()
        .items_center()
        .flex_wrap()
        .gap(px(8.0))
        .child(meta_chip(
            IconName::Globe,
            i18n.t("ssh_progress.meta.route"),
            route_value,
            palette,
        ))
        .child(meta_chip(
            IconName::KeyRound,
            i18n.t("ssh_progress.meta.auth"),
            auth_value,
            palette,
        ));

    if let Some(ref resolved) = attempt.resolved_addr {
        strip = strip.child(meta_chip(
            IconName::Server,
            i18n.t("ssh_progress.meta.resolved"),
            resolved.clone(),
            palette,
        ));
    }

    if let Some(ref fp) = attempt.fingerprint {
        let compact_fp = compact_fingerprint(fp);
        let display = match &attempt.key_type {
            Some(kt) => format!("{kt} {compact_fp}"),
            None => compact_fp,
        };
        strip = strip.child(meta_chip(
            IconName::ShieldCheck,
            i18n.t("ssh_progress.meta.fingerprint"),
            display,
            palette,
        ));
    }

    strip
}

fn meta_chip(icon: IconName, label: &str, value: String, palette: WarmPalette) -> impl IntoElement {
    div()
        .px(px(9.0))
        .py(px(5.0))
        .rounded(px(RADIUS_SM))
        .bg(rgb_hsla(palette.bg_subtle))
        .border_1()
        .border_color(rgba_hsla(palette.border_subtle))
        .flex()
        .items_center()
        .gap(px(6.0))
        .max_w(px(320.0))
        .child(
            Icon::new(icon)
                .w(px(12.5))
                .h(px(12.5))
                .text_color(rgb_hsla(palette.text_muted)),
        )
        .child(
            div()
                .text_size(px(11.5))
                .text_color(rgb_hsla(palette.text_muted))
                .flex_shrink_0()
                .child(SharedString::from(format!("{label}:"))),
        )
        .child(
            div()
                .text_size(px(12.0))
                .font_medium()
                .text_color(rgb_hsla(palette.text_primary))
                .truncate()
                .child(SharedString::from(value)),
        )
}

fn render_failure_diagnostics(
    attempt: &SshConnectionAttempt,
    i18n: I18n,
    palette: WarmPalette,
) -> Option<impl IntoElement> {
    if attempt.status != SshAttemptStatus::Failed {
        return None;
    }
    let err_summary = attempt.error_summary.clone().unwrap_or_default();
    let diag_title = i18n.t("ssh_progress.diagnostics_title").to_string();

    let mut box_el = div()
        .flex_shrink_0()
        .rounded(px(RADIUS_MD))
        .bg(rgb_hsla(palette.danger_soft))
        .border_1()
        .border_color(rgba_hsla(palette.border_subtle))
        .px(px(14.0))
        .py(px(11.0))
        .flex()
        .flex_col()
        .gap(px(6.0))
        .child(
            div()
                .flex()
                .items_start()
                .gap(px(8.0))
                .child(
                    Icon::new(IconName::TriangleAlert)
                        .w(px(15.0))
                        .h(px(15.0))
                        .mt(px(1.5))
                        .flex_shrink_0()
                        .text_color(rgb_hsla(palette.danger)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(12.5))
                        .font_semibold()
                        .text_color(rgb_hsla(palette.danger))
                        .child(SharedString::from(err_summary)),
                ),
        );

    if !attempt.diagnostic_hints.is_empty() {
        let mut hints_col = div().pl(px(23.0)).flex().flex_col().gap(px(3.0)).child(
            div()
                .text_size(px(11.5))
                .font_semibold()
                .text_color(rgb_hsla(palette.text_secondary))
                .child(SharedString::from(diag_title)),
        );
        for hint in &attempt.diagnostic_hints {
            let text = i18n.t(hint.i18n_key()).to_string();
            hints_col = hints_col.child(
                div()
                    .text_size(px(12.0))
                    .text_color(rgb_hsla(palette.text_primary))
                    .child(SharedString::from(format!("- {text}"))),
            );
        }
        box_el = box_el.child(hints_col);
    }

    Some(box_el)
}

fn render_handshake_log_box(
    scroll_id: &'static str,
    attempt: &SshConnectionAttempt,
    max_height: f32,
    i18n: I18n,
    palette: WarmPalette,
) -> impl IntoElement {
    let title = i18n.t("ssh_progress.log_title").to_string();
    let suffix = i18n.t("ssh_progress.log_count_suffix").to_string();
    let count_label = format!("{} {suffix}", attempt.logs.len());

    let mut rows = div()
        .id(scroll_id)
        .max_h(px(max_height))
        .min_h(px(96.0))
        .overflow_y_scroll()
        .px(px(12.0))
        .py(px(10.0))
        .flex()
        .flex_col()
        .gap(px(5.0));

    for entry in &attempt.logs {
        let (dot_color, text_color) = match entry.level {
            SshProgressLevel::Info => (
                rgb_hsla(palette.text_muted),
                rgb_hsla(palette.text_secondary),
            ),
            SshProgressLevel::Success => (rgb_hsla(palette.ok), rgb_hsla(palette.text_primary)),
            SshProgressLevel::Warn => (rgb_hsla(palette.warn), rgb_hsla(palette.warn)),
            SshProgressLevel::Error => (rgb_hsla(palette.danger), rgb_hsla(palette.danger)),
        };

        rows = rows.child(
            div()
                .flex_shrink_0()
                .flex()
                .items_start()
                .gap(px(8.0))
                .text_size(px(12.0))
                .child(
                    div()
                        .w(px(64.0))
                        .flex_shrink_0()
                        .text_color(rgb_hsla(palette.text_muted))
                        .child(SharedString::from(format_offset_ms(entry.offset_ms))),
                )
                .child(
                    div()
                        .w(px(6.0))
                        .h(px(6.0))
                        .mt(px(5.5))
                        .flex_shrink_0()
                        .rounded(px(RADIUS_PILL))
                        .bg(dot_color),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_color(text_color)
                        .child(SharedString::from(entry.message.clone())),
                ),
        );
    }

    div()
        .flex_shrink_0()
        .rounded(px(RADIUS_MD))
        .bg(rgb_hsla(palette.bg_subtle))
        .border_1()
        .border_color(rgba_hsla(palette.border_subtle))
        .overflow_hidden()
        .flex()
        .flex_col()
        .child(
            div()
                .flex_shrink_0()
                .px(px(12.0))
                .py(px(7.0))
                .border_b_1()
                .border_color(rgba_hsla(palette.border_subtle))
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .text_size(px(FONT_XS))
                        .font_semibold()
                        .text_color(rgb_hsla(palette.text_secondary))
                        .child(Icon::new(IconName::Code).w(px(13.0)).h(px(13.0)))
                        .child(SharedString::from(title)),
                )
                .child(
                    div()
                        .text_size(px(11.5))
                        .text_color(rgb_hsla(palette.text_muted))
                        .child(SharedString::from(count_label)),
                ),
        )
        .child(rows)
}

fn primary_action_button(
    id: &'static str,
    icon: IconName,
    label: String,
    palette: WarmPalette,
    on_click: impl Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .cursor_pointer()
        .h(px(32.0))
        .px(px(13.0))
        .rounded(px(RADIUS_MD))
        .bg(rgb_hsla(palette.accent))
        .text_color(rgb_hsla(palette.on_accent))
        .hover(|s| s.bg(rgb_hsla(palette.accent_hover)))
        .flex()
        .items_center()
        .gap(px(6.0))
        .text_size(px(12.5))
        .font_semibold()
        .on_click(on_click)
        .child(Icon::new(icon).w(px(13.5)).h(px(13.5)))
        .child(SharedString::from(label))
}

fn secondary_action_button(
    id: &'static str,
    icon: IconName,
    label: String,
    palette: WarmPalette,
    on_click: impl Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .cursor_pointer()
        .h(px(32.0))
        .px(px(11.0))
        .rounded(px(RADIUS_MD))
        .bg(rgb_hsla(palette.bg_surface))
        .border_1()
        .border_color(rgba_hsla(palette.border_control))
        .text_color(rgb_hsla(palette.text_primary))
        .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
        .flex()
        .items_center()
        .gap(px(6.0))
        .text_size(px(12.5))
        .font_medium()
        .on_click(on_click)
        .child(
            Icon::new(icon)
                .w(px(13.5))
                .h(px(13.5))
                .text_color(rgb_hsla(palette.text_secondary)),
        )
        .child(SharedString::from(label))
}

fn filter_pill(
    id: &'static str,
    label: String,
    active: bool,
    palette: WarmPalette,
    on_click: impl Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let (bg, fg) = if active {
        (rgb_hsla(palette.bg_surface), rgb_hsla(palette.text_primary))
    } else {
        (
            rgba_hsla(terratty_term::TermRgba::new(0, 0, 0, 0)),
            rgb_hsla(palette.text_secondary),
        )
    };
    let mut el = div()
        .id(id)
        .cursor_pointer()
        .h(px(22.0))
        .px(px(8.0))
        .rounded(px(RADIUS_XS))
        .bg(bg)
        .text_size(px(11.5))
        .text_color(fg)
        .flex()
        .items_center()
        .hover(|s| {
            if active {
                s
            } else {
                s.bg(rgba_hsla(palette.bg_hover))
                    .text_color(rgb_hsla(palette.text_primary))
            }
        })
        .on_click(on_click)
        .child(SharedString::from(label));
    if active {
        el = el.font_semibold().shadow(palette.card_shadow());
    } else {
        el = el.font_medium();
    }
    el
}

fn status_dot_color(status: SshAttemptStatus, palette: WarmPalette) -> Hsla {
    match status {
        SshAttemptStatus::Connecting => rgb_hsla(palette.accent),
        SshAttemptStatus::WaitingPrompt => rgb_hsla(palette.warn),
        SshAttemptStatus::Connected => rgb_hsla(palette.ok),
        SshAttemptStatus::Failed => rgb_hsla(palette.danger),
        SshAttemptStatus::Cancelled => rgb_hsla(palette.text_muted),
    }
}

fn compact_fingerprint(fp: &str) -> String {
    let chars: Vec<char> = fp.chars().collect();
    if chars.len() <= 26 {
        return fp.to_string();
    }
    let head: String = chars.iter().take(18).collect();
    let tail: String = chars[chars.len() - 5..].iter().collect();
    format!("{head}...{tail}")
}

fn stop_titlebar_drag(_event: &MouseDownEvent, window: &mut Window, cx: &mut App) {
    window.prevent_default();
    cx.stop_propagation();
}

#[cfg(not(target_os = "macos"))]
fn render_secondary_windows_caption_controls(
    window: &Window,
    palette: WarmPalette,
) -> impl IntoElement {
    let max_icon = if window.is_maximized() {
        IconName::WindowRestore
    } else {
        IconName::WindowMaximize
    };

    div()
        .flex()
        .items_center()
        .flex_shrink_0()
        .h_full()
        .child(
            div()
                .id("ssh-prog-win-min")
                .w(px(WINDOWS_CAPTION_BUTTON_WIDTH))
                .h_full()
                .flex()
                .items_center()
                .justify_center()
                .text_color(rgb_hsla(palette.text_secondary))
                .hover(|s| {
                    s.bg(rgba_hsla(palette.bg_hover))
                        .text_color(rgb_hsla(palette.text_primary))
                })
                .window_control_area(WindowControlArea::Min)
                .on_mouse_down(MouseButton::Left, stop_titlebar_drag)
                .on_click(|_, window, cx| {
                    cx.stop_propagation();
                    window.minimize_window();
                })
                .child(Icon::new(IconName::WindowMinimize).w(px(14.0)).h(px(14.0))),
        )
        .child(
            div()
                .id("ssh-prog-win-max")
                .w(px(WINDOWS_CAPTION_BUTTON_WIDTH))
                .h_full()
                .flex()
                .items_center()
                .justify_center()
                .text_color(rgb_hsla(palette.text_secondary))
                .hover(|s| {
                    s.bg(rgba_hsla(palette.bg_hover))
                        .text_color(rgb_hsla(palette.text_primary))
                })
                .window_control_area(WindowControlArea::Max)
                .on_mouse_down(MouseButton::Left, stop_titlebar_drag)
                .on_click(|_, window, cx| {
                    cx.stop_propagation();
                    window.zoom_window();
                })
                .child(Icon::new(max_icon).w(px(14.0)).h(px(14.0))),
        )
        .child(
            div()
                .id("ssh-prog-win-close")
                .w(px(WINDOWS_CAPTION_BUTTON_WIDTH))
                .h_full()
                .flex()
                .items_center()
                .justify_center()
                .text_color(rgb_hsla(palette.text_secondary))
                .hover(|s| {
                    s.bg(rgb_hsla(palette.danger))
                        .text_color(rgb_hsla(palette.on_accent))
                })
                .window_control_area(WindowControlArea::Close)
                .on_mouse_down(MouseButton::Left, stop_titlebar_drag)
                .on_click(|_, window, cx| {
                    cx.stop_propagation();
                    window.remove_window();
                })
                .child(Icon::new(IconName::WindowClose).w(px(14.0)).h(px(14.0))),
        )
}
