use std::cell::Cell;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use gpui_kit::assets::IconName;
use gpui_kit::base::StyledExt;
use gpui_kit::component::Icon;
use gpui_kit::component::dock::{DockArea, DockLayout, DockSkin, PanelHandle, PanelStyle};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::{
    AnyWindowHandle, App, AppContext, Bounds, Context, Entity, FocusHandle, Focusable,
    InteractiveElement, IntoElement, KeyDownEvent, MouseButton, ParentElement, Pixels, Render,
    SharedString, StatefulInteractiveElement, Styled, Subscription, Task, WeakEntity, Window, div,
    px,
};
use terratty_core::{
    DEFAULT_RELEASES_PAGE_URL, HostOs, HostProfile, Locale, QuickScript, SecretString,
    SharedRuntime, ShortcutAction, ShortcutPlatform, ShortcutValidationError, TagColor, ThemeMode,
    UpdateCheckOutcome, UpdaterConfig, UpdaterError, apply_staged_update_and_relaunch,
    check_for_update, download_and_stage_update_cancellable, find_shortcut_conflict,
    mcp_config_snippet, open_url_in_browser, reset_all_shortcut_overrides, reset_shortcut_override,
    set_shortcut_override, swap_shortcut_bindings,
};
use terratty_monitor::detect_remote_os;
use terratty_ssh::HostKeyDecision;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::assets::render_os_icon;
use crate::chrome::render_titlebar;
use crate::forward_view::{ForwardPanel, ForwardPanelEvent};
use crate::ipc::SingleInstanceServer;
use crate::modals::{
    ActiveModal, CommandPaletteModal, HostEditorModal, HostKeyVerifyModal, PassphraseModal,
    RemoteQuickEditModal, SettingsModal, SettingsTab, ShortcutConflict, SshImportModal,
    render_active_modal,
};
use crate::monitor_view::{MonitorPanel, MonitorPanelEvent};
use crate::scripts_view::{ScriptDispatchEvent, ScriptsPanel};
use crate::session::{
    SESSION_SCHEMA_VERSION, SavedActiveSurface, SavedSplitAxis, SavedTerminalPane,
    SavedTerminalTab, SavedVaultSection, SavedWindowGeometry, WorkspaceSessionState,
    compact_cwd_display,
};
use crate::sftp_view::{SftpPanel, SftpPanelEvent};
use crate::ssh_progress::{SshAttemptOrigin, SshAttemptStatus, format_duration_compact};
use crate::ssh_progress_view::{SshProgressWindowView, open_ssh_progress_window};
use crate::state::{
    AppState, KnownHostRecord, LaunchIntent, SshUiPrompt, StartupPanel, UpdateStatus,
    infer_wsl_host_os, keystroke_to_shortcut_binding, parse_quick_connect_ssh,
};
use crate::terminal_view::{TerminalDuplicateTarget, TerminalView, TerminalViewEvent};
use crate::theme::{
    RADIUS_MD, RADIUS_PILL, RADIUS_SM, RADIUS_XL, WarmPalette, apply_warm_theme, rgb_hsla,
    rgba_hsla,
};
use crate::vaults_view::render_vaults_view;

struct TermScriptParamPrompt {
    script: QuickScript,
    execute: bool,
    inputs: Vec<(String, Entity<InputState>)>,
}

/// Top-level workspace tab in the unified browser-style tab bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopTab {
    Vaults,
    Sftp,
    Terminal(Uuid),
}

/// Active left-rail section inside the `Vaults` home tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultSection {
    Hosts,
    Monitor,
    Forwards,
    Scripts,
    KnownHosts,
}

/// Host display layout mode on the `Vaults -> Hosts` page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostViewMode {
    Grid,
    List,
}

/// Live terminal tab owning a dedicated `DockArea` (supporting splits within the tab).
pub struct TerminalTabSession {
    pub id: Uuid,
    pub title: String,
    pub host_id: Option<Uuid>,
    pub elevated: bool,
    pub is_wsl: bool,
    pub wsl_distro: Option<String>,
    pub split_axis: Option<SavedSplitAxis>,
    pub dock_area: Entity<DockArea>,
    _dock_skin: Rc<DockSkin>,
    pub panes: Vec<WeakEntity<TerminalView>>,
}

/// Main desktop workspace shell composing the unified Top Tab Bar, Netcatty-inspired `Vaults`
/// home workspace, full-viewport `SFTP` tab, live split-capable `Terminal` tabs, floating modals,
/// and warm inverted toast notifications.
pub struct WorkspaceView {
    pub app_state: Entity<AppState>,
    pub active_tab: TopTab,
    pub vault_section: VaultSection,
    pub host_view_mode: HostViewMode,
    pub host_search_input: Entity<InputState>,
    pub known_hosts_search_input: Entity<InputState>,
    pub selected_tag_filter: Option<TagColor>,
    pub selected_host_id: Option<Uuid>,
    pub terminal_tabs: Vec<TerminalTabSession>,
    pub new_tab_menu_open: bool,
    pub new_tab_btn_bounds: Rc<Cell<Bounds<Pixels>>>,
    new_tab_menu_search_input: Entity<InputState>,
    pub term_scripts_drawer_open: bool,
    term_scripts_search_input: Entity<InputState>,
    term_scripts_category: Option<String>,
    term_scripts_param_prompt: Option<TermScriptParamPrompt>,
    pub active_modal: Option<ActiveModal>,
    pub toast_message: Option<String>,
    toast_seq: u64,
    pending_prompts: VecDeque<SshUiPrompt>,
    focus_handle: FocusHandle,
    pub sftp_panel: Entity<SftpPanel>,
    pub forward_panel: Entity<ForwardPanel>,
    pub scripts_panel: Entity<ScriptsPanel>,
    pub monitor_panel: Entity<MonitorPanel>,
    last_window_geometry: Option<SavedWindowGeometry>,
    last_saved_session: Option<WorkspaceSessionState>,
    session_dirty: bool,
    restoring_session: bool,
    ipc_server: Option<SingleInstanceServer>,
    ssh_progress_window: Option<(AnyWindowHandle, WeakEntity<SshProgressWindowView>)>,
    _rss_task: Task<()>,
    _progress_watch_task: Task<()>,
    _updater_task: Option<Task<()>>,
    updater_cancel: Option<Arc<AtomicBool>>,
    _prompt_tasks: Vec<Task<()>>,
    _subscriptions: Vec<Subscription>,
}

impl WorkspaceView {
    pub fn new(
        app_state: Entity<AppState>,
        restored_session: Option<WorkspaceSessionState>,
        ipc_server: Option<SingleInstanceServer>,
        ipc_rx: Option<mpsc::Receiver<LaunchIntent>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let (host_search_ph, kh_search_ph, scripts_search_ph, new_tab_search_ph) = {
            let i18n = app_state.read(cx).i18n;
            (
                i18n.t("hosts.search_placeholder").to_string(),
                i18n.t("known_hosts.search_placeholder").to_string(),
                i18n.t("scripts.search_placeholder").to_string(),
                i18n.t("chrome.new_tab_menu.search_placeholder").to_string(),
            )
        };

        let host_search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder(host_search_ph));
        let host_search_sub = cx.subscribe_in(
            &host_search_input,
            window,
            |this, _input, event: &InputEvent, window, cx| match event {
                InputEvent::Change => cx.notify(),
                InputEvent::PressEnter { .. } => {
                    this.trigger_host_quick_connect(window, cx);
                }
                _ => {}
            },
        );

        let known_hosts_search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder(kh_search_ph));
        let kh_search_sub = cx.subscribe_in(
            &known_hosts_search_input,
            window,
            |_this, _input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            },
        );

        let term_scripts_search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder(scripts_search_ph));
        let term_scripts_search_sub = cx.subscribe_in(
            &term_scripts_search_input,
            window,
            |_this, _input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            },
        );

        let new_tab_menu_search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder(new_tab_search_ph));
        let new_tab_search_sub = cx.subscribe_in(
            &new_tab_menu_search_input,
            window,
            |this, _input, event: &InputEvent, window, cx| match event {
                InputEvent::Change => cx.notify(),
                InputEvent::PressEnter { .. } => {
                    this.connect_first_filtered_new_tab_host(window, cx);
                }
                _ => {}
            },
        );

        let sftp_panel = cx.new(|cx| SftpPanel::new(app_state.clone(), window, cx));
        let forward_panel = cx.new(|cx| ForwardPanel::new(app_state.clone(), cx));
        let scripts_panel = cx.new(|cx| ScriptsPanel::new(app_state.clone(), window, cx));
        let monitor_panel = cx.new(|cx| MonitorPanel::new(app_state.clone(), cx));

        let scripts_sub = cx.subscribe_in(
            &scripts_panel,
            window,
            |this, _panel, event: &ScriptDispatchEvent, window, cx| {
                this.dispatch_script(event, window, cx);
            },
        );
        let sftp_sub = cx.subscribe_in(
            &sftp_panel,
            window,
            |this, _panel, event: &SftpPanelEvent, window, cx| match event {
                SftpPanelEvent::OpenQuickEdit {
                    client,
                    remote_path,
                    content,
                } => {
                    let modal = RemoteQuickEditModal::new(
                        remote_path.clone(),
                        client.clone(),
                        content.clone(),
                        window,
                        cx,
                    );
                    this.active_modal = Some(ActiveModal::RemoteQuickEdit(modal));
                    cx.notify();
                }
                SftpPanelEvent::SessionConnected => {
                    this.monitor_panel
                        .update(cx, |m, cx| m.sync_active_session(cx));
                    if let Some(hid) = this.app_state.read(cx).active_ssh_host_id {
                        this.probe_and_persist_host_os(hid, cx);
                    }
                    cx.notify();
                }
                SftpPanelEvent::Toast(msg) => {
                    this.show_toast(msg.clone(), cx);
                }
            },
        );
        let forward_sub = cx.subscribe_in(
            &forward_panel,
            window,
            |this, _panel, event: &ForwardPanelEvent, window, cx| match event {
                ForwardPanelEvent::SessionConnected => {
                    this.monitor_panel
                        .update(cx, |m, cx| m.sync_active_session(cx));
                    if let Some(hid) = this.app_state.read(cx).active_ssh_host_id {
                        this.probe_and_persist_host_os(hid, cx);
                    }
                    cx.notify();
                }
                ForwardPanelEvent::OpenAddHost => {
                    this.open_host_editor(None, window, cx);
                }
                ForwardPanelEvent::Toast(msg) => {
                    this.show_toast(msg.clone(), cx);
                }
            },
        );
        let monitor_sub = cx.subscribe(
            &monitor_panel,
            |this, _panel, event: &MonitorPanelEvent, cx| match event {
                MonitorPanelEvent::SessionConnected(host_id) => {
                    this.probe_and_persist_host_os(*host_id, cx);
                    cx.notify();
                }
                MonitorPanelEvent::Toast(msg) => {
                    this.show_toast(msg.clone(), cx);
                }
            },
        );

        // Strictly forward window focus/blur into MonitorPanel and ForwardPanel (zero idle wakeups),
        // hot-reload external SQLite changes on focus, and flush session memory on blur.
        let activation_sub = cx.observe_window_activation(window, |this, window, cx| {
            let focused = window.is_window_active();
            this.monitor_panel
                .update(cx, |m, cx| m.set_window_focused(focused, cx));
            this.forward_panel
                .update(cx, |f, cx| f.set_window_focused(focused, cx));
            if focused {
                if this
                    .app_state
                    .update(cx, |st, _| st.sync_external_vault_changes())
                {
                    cx.notify();
                }
            } else {
                this.persist_session_if_changed(Some(window), cx);
            }
        });

        let bounds_sub = cx.observe_window_bounds(window, |this, window, _cx| {
            this.last_window_geometry = Some(SavedWindowGeometry::from_window_bounds(
                window.window_bounds(),
            ));
            this.session_dirty = true;
        });

        let intercept_weak = cx.entity().downgrade();
        let keystroke_interceptor = cx.intercept_keystrokes(move |event, window, cx| {
            let intercepted = intercept_weak
                .update(cx, |this, cx| {
                    this.handle_intercepted_keystroke(&event.keystroke, window, cx)
                })
                .unwrap_or(false);
            if intercepted {
                cx.stop_propagation();
            }
        });

        let close_weak = cx.entity().downgrade();
        window.on_window_should_close(cx, move |window, cx| {
            let _ = close_weak.update(cx, |this, cx| {
                this.persist_session_now(Some(window), cx);
                this.shutdown_ipc();
                this.close_ssh_progress_window(cx);
            });
            true
        });

        // Wire interactive SSH host-key and passphrase/2FA prompt channels with zero idle wakeups.
        let mut prompt_tasks = Vec::new();
        let receivers = app_state.update(cx, |st, _| st.take_prompt_receivers());
        if let Some((mut host_key_rx, mut auth_rx)) = receivers {
            let hk_task = cx.spawn_in(window, async move |this, cx| {
                while let Some(req) = host_key_rx.recv().await {
                    let ok = this
                        .update_in(cx, |view, window, cx| {
                            view.enqueue_ssh_prompt(SshUiPrompt::HostKey(req), window, cx);
                        })
                        .is_ok();
                    if !ok {
                        break;
                    }
                }
            });
            let auth_task = cx.spawn_in(window, async move |this, cx| {
                while let Some(req) = auth_rx.recv().await {
                    let ok = this
                        .update_in(cx, |view, window, cx| {
                            view.enqueue_ssh_prompt(SshUiPrompt::Auth(req), window, cx);
                        })
                        .is_ok();
                    if !ok {
                        break;
                    }
                }
            });
            prompt_tasks.push(hk_task);
            prompt_tasks.push(auth_task);
        }

        // Event-driven single-instance IPC listener (zero polling, zero idle wakeups).
        if let Some(mut ipc_rx) = ipc_rx {
            let ipc_task = cx.spawn_in(window, async move |this, cx| {
                while let Some(intent) = ipc_rx.recv().await {
                    let ok = this
                        .update_in(cx, |view, window, cx| {
                            view.apply_launch_intent(intent, true, window, cx);
                        })
                        .is_ok();
                    if !ok {
                        break;
                    }
                }
            });
            prompt_tasks.push(ipc_task);
        }

        // Initial post-init app-memory refresh (~1.2s), then low-cadence (3s) checks while active
        // that only trigger a repaint when the memory badge text or vault state actually changes.
        let rss_task = cx.spawn_in(window, async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(1200))
                .await;
            let ok = this
                .update_in(cx, |view, window, cx| {
                    let changed = view.app_state.update(cx, |st, _| st.refresh_memory());
                    view.persist_session_if_changed(Some(window), cx);
                    if changed {
                        cx.notify();
                    }
                })
                .is_ok();
            if !ok {
                return;
            }
            loop {
                cx.background_executor().timer(Duration::from_secs(3)).await;
                let ok = this
                    .update_in(cx, |view, window, cx| {
                        if window.is_window_active() {
                            let changed = view.app_state.update(cx, |st, _| {
                                let mem_changed = st.refresh_memory();
                                let vault_changed = st.sync_external_vault_changes();
                                mem_changed || vault_changed
                            });
                            view.persist_session_if_changed(Some(window), cx);
                            if changed {
                                cx.notify();
                            }
                        } else if view.session_dirty {
                            view.persist_session_if_changed(Some(window), cx);
                        }
                    })
                    .is_ok();
                if !ok {
                    break;
                }
            }
        });

        let mut ssh_progress_rx = app_state.read(cx).ssh_progress.subscribe();
        let progress_watch_task = cx.spawn_in(window, async move |this, cx| {
            while ssh_progress_rx.changed().await.is_ok() {
                let ok = this
                    .update_in(cx, |_view, _window, cx| {
                        cx.notify();
                    })
                    .is_ok();
                if !ok {
                    break;
                }
            }
        });

        let (demo_workspace, startup_intent, should_auto_check) = {
            app_state.update(cx, |st, _| st.refresh_memory());
            let st = app_state.read(cx);
            (
                st.demo_workspace,
                st.startup_intent.clone(),
                !st.audit_mode && st.settings.auto_check_updates,
            )
        };

        let initial_window_geometry = Some(SavedWindowGeometry::from_window_bounds(
            window.window_bounds(),
        ));
        let mut view = Self {
            app_state,
            active_tab: TopTab::Vaults,
            vault_section: VaultSection::Hosts,
            host_view_mode: HostViewMode::Grid,
            host_search_input,
            known_hosts_search_input,
            selected_tag_filter: None,
            selected_host_id: None,
            terminal_tabs: Vec::new(),
            new_tab_menu_open: false,
            new_tab_btn_bounds: Rc::new(Cell::new(Bounds::default())),
            new_tab_menu_search_input,
            term_scripts_drawer_open: false,
            term_scripts_search_input,
            term_scripts_category: None,
            term_scripts_param_prompt: None,
            active_modal: None,
            toast_message: None,
            toast_seq: 0,
            pending_prompts: VecDeque::new(),
            focus_handle: cx.focus_handle(),
            sftp_panel,
            forward_panel,
            scripts_panel,
            monitor_panel,
            last_window_geometry: initial_window_geometry,
            last_saved_session: None,
            session_dirty: false,
            restoring_session: false,
            ipc_server,
            ssh_progress_window: None,
            _rss_task: rss_task,
            _progress_watch_task: progress_watch_task,
            _updater_task: None,
            updater_cancel: None,
            _prompt_tasks: prompt_tasks,
            _subscriptions: vec![
                host_search_sub,
                kh_search_sub,
                term_scripts_search_sub,
                new_tab_search_sub,
                scripts_sub,
                sftp_sub,
                forward_sub,
                monitor_sub,
                activation_sub,
                bounds_sub,
                keystroke_interceptor,
            ],
        };

        window.focus(&view.focus_handle, cx);
        if demo_workspace {
            // Keep one live local terminal tab present in the top tab bar while showcasing Vaults.
            view.open_local_terminal_with_focus(false, window, cx);
        } else if let Some(saved) = restored_session {
            view.restore_session_state(
                saved,
                startup_intent == LaunchIntent::FocusOnly,
                window,
                cx,
            );
        }
        view.apply_launch_intent(startup_intent, false, window, cx);
        if should_auto_check {
            view.schedule_startup_update_check(cx);
        }

        view
    }

    /// Release the single-instance IPC listener cleanly before exiting or updater relaunch.
    pub fn shutdown_ipc(&mut self) {
        if let Some(mut server) = self.ipc_server.take() {
            server.shutdown();
        }
    }

    /// Apply a resolved startup or warm single-instance IPC [`LaunchIntent`].
    pub fn apply_launch_intent(
        &mut self,
        intent: LaunchIntent,
        from_ipc: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if from_ipc {
            // Dismiss non-security popups/modals so newly opened tabs or panels are immediately visible.
            self.new_tab_menu_open = false;
            if matches!(
                self.active_modal,
                Some(
                    ActiveModal::CommandPalette(_)
                        | ActiveModal::Settings(_)
                        | ActiveModal::SshConfigImport(_)
                )
            ) {
                self.active_modal = None;
            }
        }

        match intent {
            LaunchIntent::FocusOnly => {}
            LaunchIntent::OpenNewTerminal {
                cwd,
                elevated,
                wsl,
                wsl_distro,
                open_scripts_drawer,
            } => {
                if wsl {
                    self.open_wsl_terminal_with_cwd(wsl_distro, cwd, true, window, cx);
                } else {
                    self.open_local_terminal_with_options(cwd, elevated, true, window, cx);
                }
                if open_scripts_drawer {
                    self.term_scripts_drawer_open = true;
                    cx.notify();
                }
            }
            LaunchIntent::OpenPanel {
                panel,
                cwd,
                elevated,
                wsl,
                wsl_distro,
            } => {
                if wsl {
                    self.open_wsl_terminal_with_cwd(wsl_distro, cwd, false, window, cx);
                } else if cwd.is_some() || elevated {
                    self.open_local_terminal_with_options(cwd, elevated, false, window, cx);
                }
                self.open_startup_panel(panel, window, cx);
            }
        }

        if from_ipc {
            bring_window_to_front(window, cx);
            cx.notify();
        }
    }

    fn open_startup_panel(
        &mut self,
        panel: StartupPanel,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match panel {
            StartupPanel::Sftp => self.select_top_tab(TopTab::Sftp, window, cx),
            StartupPanel::Forwards => self.select_vault_section(VaultSection::Forwards, window, cx),
            StartupPanel::Scripts => self.select_vault_section(VaultSection::Scripts, window, cx),
            StartupPanel::Monitor => self.select_vault_section(VaultSection::Monitor, window, cx),
            StartupPanel::KnownHosts => {
                self.select_vault_section(VaultSection::KnownHosts, window, cx)
            }
            StartupPanel::Terminal => {
                if let Some(first_id) = self.terminal_tabs.first().map(|t| t.id) {
                    self.select_top_tab(TopTab::Terminal(first_id), window, cx);
                } else {
                    self.open_local_terminal(window, cx);
                }
            }
            StartupPanel::TerminalScripts => {
                if let Some(first_id) = self.terminal_tabs.first().map(|t| t.id) {
                    self.select_top_tab(TopTab::Terminal(first_id), window, cx);
                } else {
                    self.open_local_terminal(window, cx);
                }
                self.term_scripts_drawer_open = true;
                cx.notify();
            }
            StartupPanel::TerminalSshProgress => {
                let preview_info = {
                    let st = self.app_state.read(cx);
                    let attempt = st.ssh_progress.list().into_iter().next();
                    attempt.map(|a| {
                        let host = a
                            .host_id
                            .and_then(|hid| st.hosts.iter().find(|h| h.id == hid).cloned())
                            .unwrap_or_else(|| {
                                let mut h =
                                    HostProfile::new(&a.host_name, &a.hostname, &a.username);
                                h.port = a.port;
                                h.os = a.host_os;
                                h.tag_color = a.tag_color;
                                h
                            });
                        (host, a.id)
                    })
                };
                if let Some((host, attempt_id)) = preview_info {
                    let title = host.name.clone();
                    let host_id = host.id;
                    let term = cx.new(|cx| {
                        TerminalView::new_ssh_progress_preview(
                            host,
                            attempt_id,
                            self.app_state.clone(),
                            window,
                            cx,
                        )
                    });
                    self.subscribe_ssh_terminal(host_id, &term, window, cx);
                    self.spawn_terminal_tab(title, Some(host_id), term, true, window, cx);
                }
            }
            StartupPanel::SshProgress => {
                self.open_ssh_progress_window(None, window, cx);
            }
            StartupPanel::Settings => {
                self.open_settings_modal_tab(SettingsTab::Appearance, window, cx)
            }
            StartupPanel::SettingsTerminal => {
                self.open_settings_modal_tab(SettingsTab::Terminal, window, cx)
            }
            StartupPanel::SettingsShortcuts => {
                self.open_settings_modal_tab(SettingsTab::Shortcuts, window, cx)
            }
            StartupPanel::SettingsVault => {
                self.open_settings_modal_tab(SettingsTab::Vault, window, cx)
            }
            StartupPanel::SettingsAutomation => {
                self.open_settings_modal_tab(SettingsTab::Automation, window, cx)
            }
            StartupPanel::SettingsUpdates => {
                self.open_settings_modal_tab(SettingsTab::Updates, window, cx)
            }
            StartupPanel::Palette => self.open_command_palette(window, cx),
        }
    }

    pub fn toggle_new_tab_menu(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.new_tab_menu_open {
            self.close_new_tab_menu(window, cx);
        } else {
            self.new_tab_menu_open = true;
            self.app_state.update(cx, |st, _| {
                st.sync_external_vault_changes();
                st.refresh_wsl_distros();
            });
            self.new_tab_menu_search_input.update(cx, |input, cx| {
                input.set_value(String::new(), window, cx);
            });
            if self.app_state.read(cx).hosts.len() > 5 {
                let focus = self.new_tab_menu_search_input.read(cx).focus_handle(cx);
                window.focus(&focus, cx);
            }
            cx.notify();
        }
    }

    pub fn close_new_tab_menu(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.new_tab_menu_open {
            return;
        }
        self.new_tab_menu_open = false;
        self.new_tab_menu_search_input.update(cx, |input, cx| {
            input.set_value(String::new(), window, cx);
        });
        self.focus_active_terminal_pane(window, cx);
        cx.notify();
    }

    fn connect_first_filtered_new_tab_host(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let query = self
            .new_tab_menu_search_input
            .read(cx)
            .value()
            .trim()
            .to_ascii_lowercase();
        let target = {
            let state = self.app_state.read(cx);
            state
                .hosts
                .iter()
                .find(|h| {
                    if query.is_empty() {
                        return true;
                    }
                    h.name.to_ascii_lowercase().contains(&query)
                        || h.hostname.to_ascii_lowercase().contains(&query)
                        || h.username.to_ascii_lowercase().contains(&query)
                })
                .cloned()
        };
        if let Some(host) = target {
            self.close_new_tab_menu(window, cx);
            self.connect_host(host, window, cx);
        }
    }

    fn capture_session_state(&self, window: Option<&Window>, cx: &App) -> WorkspaceSessionState {
        let window_geometry = window
            .map(|w| SavedWindowGeometry::from_window_bounds(w.window_bounds()))
            .or_else(|| self.last_window_geometry.clone());

        let (active_surface, active_terminal_index) = match self.active_tab {
            TopTab::Vaults => (SavedActiveSurface::Vaults, None),
            TopTab::Sftp => (SavedActiveSurface::Sftp, None),
            TopTab::Terminal(tab_id) => {
                let idx = self.terminal_tabs.iter().position(|t| t.id == tab_id);
                (SavedActiveSurface::Terminal, idx)
            }
        };

        let vault_section = match self.vault_section {
            VaultSection::Hosts => SavedVaultSection::Hosts,
            VaultSection::Monitor => SavedVaultSection::Monitor,
            VaultSection::Forwards => SavedVaultSection::Forwards,
            VaultSection::Scripts => SavedVaultSection::Scripts,
            VaultSection::KnownHosts => SavedVaultSection::KnownHosts,
        };

        let mut terminal_tabs = Vec::with_capacity(self.terminal_tabs.len());
        for tab in &self.terminal_tabs {
            let panes: Vec<SavedTerminalPane> = tab
                .panes
                .iter()
                .filter_map(WeakEntity::upgrade)
                .map(|pane| pane.read(cx).session_pane_snapshot())
                .collect();
            if !panes.is_empty() {
                let split_axis = if panes.len() > 1 {
                    tab.split_axis.or(Some(SavedSplitAxis::Horizontal))
                } else {
                    None
                };
                terminal_tabs.push(SavedTerminalTab { panes, split_axis });
            }
        }

        WorkspaceSessionState {
            schema_version: SESSION_SCHEMA_VERSION,
            window: window_geometry,
            active_surface,
            vault_section,
            active_terminal_index,
            terminal_tabs,
            term_scripts_drawer_open: self.term_scripts_drawer_open,
        }
    }

    /// Persist workspace memory immediately if enabled (used on window close and app quit).
    pub fn persist_session_now(&mut self, window: Option<&Window>, cx: &App) {
        if self.restoring_session {
            return;
        }
        let (enabled, data_dir) = {
            let st = self.app_state.read(cx);
            (
                !st.demo_workspace && st.settings.restore_session,
                st.data_dir.clone(),
            )
        };
        if !enabled {
            return;
        }
        let snapshot = self.capture_session_state(window, cx);
        if let Some(ref geom) = snapshot.window {
            self.last_window_geometry = Some(geom.clone());
        }
        if snapshot.save_atomic(&data_dir).is_ok() {
            self.last_saved_session = Some(snapshot);
            self.session_dirty = false;
        }
    }

    /// Persist workspace memory only when tabs, active surface, window geometry, or tracked CWD changed.
    fn persist_session_if_changed(&mut self, window: Option<&Window>, cx: &App) {
        if self.restoring_session {
            return;
        }
        let (enabled, data_dir) = {
            let st = self.app_state.read(cx);
            (
                !st.demo_workspace && st.settings.restore_session,
                st.data_dir.clone(),
            )
        };
        if !enabled {
            return;
        }
        let snapshot = self.capture_session_state(window, cx);
        if let Some(ref geom) = snapshot.window {
            self.last_window_geometry = Some(geom.clone());
        }
        if self.last_saved_session.as_ref() == Some(&snapshot) {
            self.session_dirty = false;
            return;
        }
        if snapshot.save_atomic(&data_dir).is_ok() {
            self.last_saved_session = Some(snapshot);
            self.session_dirty = false;
        }
    }

    fn restore_session_state(
        &mut self,
        saved: WorkspaceSessionState,
        restore_active_surface: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.restoring_session = true;
        if let Some(geom) = saved.window.clone() {
            self.last_window_geometry = Some(geom);
        }

        self.vault_section = match saved.vault_section {
            SavedVaultSection::Hosts => VaultSection::Hosts,
            SavedVaultSection::Monitor => VaultSection::Monitor,
            SavedVaultSection::Forwards => VaultSection::Forwards,
            SavedVaultSection::Scripts => VaultSection::Scripts,
            SavedVaultSection::KnownHosts => VaultSection::KnownHosts,
        };
        self.term_scripts_drawer_open = saved.term_scripts_drawer_open;

        for saved_tab in saved.terminal_tabs {
            let mut restored_panes: Vec<(Entity<TerminalView>, Option<Uuid>, String)> = Vec::new();
            for pane in saved_tab.panes {
                match pane {
                    SavedTerminalPane::Local { elevated, cwd } => {
                        let term = if elevated {
                            cx.new(|cx| {
                                TerminalView::new_local_admin_with_cwd(
                                    self.app_state.clone(),
                                    cwd,
                                    window,
                                    cx,
                                )
                            })
                        } else {
                            cx.new(|cx| {
                                TerminalView::new_local_with_cwd(
                                    self.app_state.clone(),
                                    cwd,
                                    window,
                                    cx,
                                )
                            })
                        };
                        let title = term.read(cx).status_summary().0;
                        restored_panes.push((term, None, title));
                    }
                    SavedTerminalPane::Wsl { distro, cwd } => {
                        if terratty_pty::wsl_exe_path().is_some() {
                            let resolved_distro = distro
                                .or_else(|| self.app_state.read(cx).default_wsl_distro_name());
                            let term = cx.new(|cx| {
                                TerminalView::new_wsl_with_cwd(
                                    self.app_state.clone(),
                                    resolved_distro,
                                    cwd,
                                    window,
                                    cx,
                                )
                            });
                            let title = term.read(cx).status_summary().0;
                            restored_panes.push((term, None, title));
                        }
                    }
                    SavedTerminalPane::Ssh { host_id, cwd } => {
                        let host_opt = self
                            .app_state
                            .read(cx)
                            .hosts
                            .iter()
                            .find(|h| h.id == host_id)
                            .cloned();
                        if let Some(host) = host_opt {
                            let title = host.name.clone();
                            let term = cx.new(|cx| {
                                TerminalView::new_ssh_with_cwd(
                                    host,
                                    cwd,
                                    self.app_state.clone(),
                                    window,
                                    cx,
                                )
                            });
                            self.subscribe_ssh_terminal(host_id, &term, window, cx);
                            restored_panes.push((term, Some(host_id), title));
                        }
                    }
                }
            }

            if restored_panes.is_empty() {
                continue;
            }

            let tab_id = Uuid::new_v4();
            let title = restored_panes[0].2.clone();
            let host_id = restored_panes[0].1;
            let elevated = restored_panes[0].0.read(cx).is_elevated();
            let is_wsl = restored_panes[0].0.read(cx).is_wsl();
            let wsl_distro = restored_panes[0].0.read(cx).wsl_distro();
            let dock_key = SharedString::from(format!("term_tab_{tab_id}"));
            let (dock_area, dock_skin) = DockSkin::dock_area(dock_key, Some(1), window, cx);
            dock_skin.set_panel_style(PanelStyle::TabBar, cx);
            dock_skin.set_close_button_visible(true, cx);
            dock_skin.set_collapsed_tab_bar_visible(false, cx);

            let split_axis = if restored_panes.len() > 1 {
                Some(saved_tab.split_axis.unwrap_or(SavedSplitAxis::Horizontal))
            } else {
                None
            };

            let handles: Vec<Arc<dyn gpui_kit::component::dock::BasePanelView>> = restored_panes
                .iter()
                .map(|(pane, _, _)| {
                    Arc::new(PanelHandle::new(pane.clone()))
                        as Arc<dyn gpui_kit::component::dock::BasePanelView>
                })
                .collect();

            dock_area.update(cx, |area, cx| {
                let layout = if handles.len() == 1 {
                    DockLayout::tabs().panel_view(handles[0].clone(), cx)
                } else {
                    let mut split = match split_axis {
                        Some(SavedSplitAxis::Vertical) => DockLayout::v_split(),
                        _ => DockLayout::h_split(),
                    };
                    for handle in handles {
                        split = split.child(DockLayout::tabs().panel_view(handle, cx), None);
                    }
                    split
                };
                area.set_center(layout, window, cx);
            });

            let weak_panes = restored_panes
                .iter()
                .map(|(pane, _, _)| {
                    self.subscribe_terminal_common(pane, window, cx);
                    pane.downgrade()
                })
                .collect();

            self.terminal_tabs.push(TerminalTabSession {
                id: tab_id,
                title,
                host_id,
                elevated,
                is_wsl,
                wsl_distro,
                split_axis,
                dock_area,
                _dock_skin: dock_skin,
                panes: weak_panes,
            });
        }

        if restore_active_surface {
            let target_tab = match saved.active_surface {
                SavedActiveSurface::Vaults => TopTab::Vaults,
                SavedActiveSurface::Sftp => TopTab::Sftp,
                SavedActiveSurface::Terminal => {
                    if self.terminal_tabs.is_empty() {
                        TopTab::Vaults
                    } else {
                        let idx = saved
                            .active_terminal_index
                            .unwrap_or(self.terminal_tabs.len() - 1)
                            .min(self.terminal_tabs.len() - 1);
                        TopTab::Terminal(self.terminal_tabs[idx].id)
                    }
                }
            };
            self.select_top_tab(target_tab, window, cx);
        } else {
            self.sync_panel_visibility(cx);
        }

        self.restoring_session = false;
        self.last_saved_session = Some(self.capture_session_state(Some(window), cx));
        self.session_dirty = false;
        cx.notify();
    }

    pub fn select_top_tab(&mut self, tab: TopTab, window: &mut Window, cx: &mut Context<Self>) {
        self.new_tab_menu_open = false;
        let same_tab = self.active_tab == tab;
        self.active_tab = tab;
        self.sync_panel_visibility(cx);
        match tab {
            TopTab::Vaults => {
                window.focus(&self.focus_handle, cx);
            }
            TopTab::Sftp => {
                window.focus(&self.focus_handle, cx);
                self.sftp_panel
                    .update(cx, |sftp, cx| sftp.sync_from_active_session(window, cx));
            }
            TopTab::Terminal(tab_id) => {
                if let Some(session) = self.terminal_tabs.iter().find(|t| t.id == tab_id) {
                    let keep_focused = same_tab
                        && session
                            .panes
                            .iter()
                            .filter_map(WeakEntity::upgrade)
                            .any(|pane| pane.read(cx).focus_handle(cx).is_focused(window));
                    if !keep_focused
                        && let Some(pane) = session.panes.iter().rev().find_map(WeakEntity::upgrade)
                    {
                        let focus = pane.read(cx).focus_handle(cx);
                        window.focus(&focus, cx);
                    }
                }
            }
        }
        self.persist_session_if_changed(Some(window), cx);
        cx.notify();
    }

    /// Duplicate an existing terminal tab (local, elevated, or SSH) into a new adjacent tab
    /// initialized at the source pane's live working directory.
    ///
    /// Prefers the currently focused split pane inside that tab, falling back to the most recent
    /// live pane.
    pub fn duplicate_terminal_tab(
        &mut self,
        tab_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(pos) = self.terminal_tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        let live_panes: Vec<Entity<TerminalView>> = self.terminal_tabs[pos]
            .panes
            .iter()
            .filter_map(WeakEntity::upgrade)
            .collect();
        let source_pane = live_panes
            .iter()
            .find(|pane| pane.read(cx).focus_handle(cx).is_focused(window))
            .or_else(|| live_panes.last())
            .cloned();
        let Some(source_pane) = source_pane else {
            return;
        };

        let (target, raw_cwd) = source_pane.read(cx).duplicate_spec();
        let cwd = raw_cwd
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        self.new_tab_menu_open = false;
        let insert_at = Some(pos + 1);
        match target {
            TerminalDuplicateTarget::Local { elevated: true } => {
                let term = cx.new(|cx| {
                    TerminalView::new_local_admin_with_cwd(
                        self.app_state.clone(),
                        cwd.clone(),
                        window,
                        cx,
                    )
                });
                let title = term.read(cx).status_summary().0;
                self.spawn_terminal_tab_at(title, None, term, true, insert_at, window, cx);
            }
            TerminalDuplicateTarget::Local { elevated: false } => {
                let term = cx.new(|cx| {
                    TerminalView::new_local_with_cwd(
                        self.app_state.clone(),
                        cwd.clone(),
                        window,
                        cx,
                    )
                });
                let title = term.read(cx).status_summary().0;
                self.spawn_terminal_tab_at(title, None, term, true, insert_at, window, cx);
            }
            TerminalDuplicateTarget::Wsl { distro } => {
                let term = cx.new(|cx| {
                    TerminalView::new_wsl_with_cwd(
                        self.app_state.clone(),
                        distro,
                        cwd.clone(),
                        window,
                        cx,
                    )
                });
                let title = term.read(cx).status_summary().0;
                self.spawn_terminal_tab_at(title, None, term, true, insert_at, window, cx);
            }
            TerminalDuplicateTarget::Ssh { host } => {
                let host = *host;
                let title = host.name.clone();
                let host_id = host.id;
                let term = cx.new(|cx| {
                    TerminalView::new_ssh_with_cwd(
                        host,
                        cwd.clone(),
                        self.app_state.clone(),
                        window,
                        cx,
                    )
                });
                self.subscribe_ssh_terminal(host_id, &term, window, cx);
                self.spawn_terminal_tab_at(title, Some(host_id), term, true, insert_at, window, cx);
            }
        }

        let i18n = self.app_state.read(cx).i18n;
        let msg = format_duplicated_tab_toast(
            i18n.t("tab.duplicated"),
            i18n.t("tab.duplicated_at"),
            cwd.as_deref(),
        );
        self.show_toast(msg, cx);
    }

    pub fn select_vault_section(
        &mut self,
        section: VaultSection,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.new_tab_menu_open = false;
        self.active_tab = TopTab::Vaults;
        self.vault_section = section;
        self.sync_panel_visibility(cx);
        self.persist_session_if_changed(Some(window), cx);
        cx.notify();
    }

    fn sync_panel_visibility(&mut self, cx: &mut Context<Self>) {
        let monitor_visible =
            self.active_tab == TopTab::Vaults && self.vault_section == VaultSection::Monitor;
        let forwards_visible =
            self.active_tab == TopTab::Vaults && self.vault_section == VaultSection::Forwards;
        self.monitor_panel
            .update(cx, |m, cx| m.set_drawer_open(monitor_visible, cx));
        self.forward_panel
            .update(cx, |f, cx| f.set_drawer_open(forwards_visible, cx));
    }

    pub fn toggle_sftp_panel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.active_tab == TopTab::Sftp {
            self.select_top_tab(TopTab::Vaults, window, cx);
        } else {
            self.select_top_tab(TopTab::Sftp, window, cx);
        }
    }

    pub fn toggle_monitor_panel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.select_vault_section(VaultSection::Monitor, window, cx);
    }

    pub fn open_local_terminal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open_local_terminal_with_focus(true, window, cx);
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub fn open_admin_local_terminal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open_local_terminal_with_options(None, true, true, window, cx);
    }

    fn open_local_terminal_with_focus(
        &mut self,
        switch_to_tab: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_local_terminal_with_options(None, false, switch_to_tab, window, cx);
    }

    pub fn open_local_terminal_with_options(
        &mut self,
        cwd: Option<String>,
        elevated: bool,
        switch_to_tab: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.new_tab_menu_open = false;
        let term = if elevated {
            cx.new(|cx| {
                TerminalView::new_local_admin_with_cwd(self.app_state.clone(), cwd, window, cx)
            })
        } else {
            cx.new(|cx| TerminalView::new_local_with_cwd(self.app_state.clone(), cwd, window, cx))
        };
        let title = term.read(cx).status_summary().0;
        self.spawn_terminal_tab(title, None, term, switch_to_tab, window, cx);
    }

    pub fn open_wsl_terminal(
        &mut self,
        distro: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_wsl_terminal_with_cwd(distro, None, true, window, cx);
    }

    pub fn open_wsl_terminal_with_cwd(
        &mut self,
        distro: Option<String>,
        cwd: Option<String>,
        switch_to_tab: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.new_tab_menu_open = false;
        let (has_wsl, resolved_distro, unavailable_msg) = {
            let st = self.app_state.read(cx);
            let available = terratty_pty::wsl_exe_path().is_some()
                && (!st.wsl_distros.is_empty() || distro.is_some());
            let resolved = distro
                .map(|d| d.trim().to_string())
                .filter(|d| !d.is_empty())
                .or_else(|| st.default_wsl_distro_name());
            (
                available,
                resolved,
                st.i18n.t("terminal.wsl_unavailable").to_string(),
            )
        };
        if !has_wsl {
            self.show_toast(unavailable_msg, cx);
            return;
        }
        let term = cx.new(|cx| {
            TerminalView::new_wsl_with_cwd(self.app_state.clone(), resolved_distro, cwd, window, cx)
        });
        let title = term.read(cx).status_summary().0;
        self.spawn_terminal_tab(title, None, term, switch_to_tab, window, cx);
    }

    fn subscribe_ssh_terminal(
        &mut self,
        host_id: Uuid,
        term: &Entity<TerminalView>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let term_sub = cx.subscribe_in(
            term,
            window,
            move |this, _pane, event: &TerminalViewEvent, window, cx| match event {
                TerminalViewEvent::Connected => {
                    this.monitor_panel
                        .update(cx, |m, cx| m.sync_active_session(cx));
                    let should_sync_sftp = this.active_tab == TopTab::Sftp
                        || this.sftp_panel.read(cx).is_tracking_host(host_id);
                    if should_sync_sftp {
                        this.sftp_panel
                            .update(cx, |s, cx| s.sync_from_active_session(window, cx));
                    }
                    this.probe_and_persist_host_os(host_id, cx);
                    cx.notify();
                }
                TerminalViewEvent::Focused => {
                    this.monitor_panel
                        .update(cx, |m, cx| m.sync_active_session(cx));
                    if this.active_tab == TopTab::Sftp {
                        this.sftp_panel
                            .update(cx, |s, cx| s.sync_from_active_session(window, cx));
                    }
                    cx.notify();
                }
                TerminalViewEvent::Disconnected => {
                    this.monitor_panel
                        .update(cx, |m, cx| m.sync_active_session(cx));
                    cx.notify();
                }
                TerminalViewEvent::ProgressUpdated => {
                    cx.notify();
                }
                TerminalViewEvent::OpenProgressWindow(attempt_id) => {
                    this.open_ssh_progress_window(*attempt_id, window, cx);
                }
                TerminalViewEvent::EditHost(hid) => {
                    this.open_host_editor_by_id(*hid, window, cx);
                }
                TerminalViewEvent::Toast(msg) => {
                    this.show_toast(msg.clone(), cx);
                }
                TerminalViewEvent::TriggerShortcut(_) => {}
            },
        );
        self._subscriptions.push(term_sub);
    }

    fn subscribe_terminal_common(
        &mut self,
        term: &Entity<TerminalView>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let sub = cx.subscribe_in(
            term,
            window,
            |this, _pane, event: &TerminalViewEvent, window, cx| match event {
                TerminalViewEvent::TriggerShortcut(action) => {
                    this.execute_shortcut_action(*action, window, cx);
                }
                TerminalViewEvent::Toast(msg) => {
                    this.show_toast(msg.clone(), cx);
                }
                _ => {}
            },
        );
        self._subscriptions.push(sub);
    }

    pub fn is_ssh_progress_window_open(&self) -> bool {
        self.ssh_progress_window
            .as_ref()
            .is_some_and(|(_, weak)| weak.upgrade().is_some())
    }

    pub fn close_ssh_progress_window(&mut self, cx: &mut Context<Self>) {
        if let Some((handle, _)) = self.ssh_progress_window.take() {
            let _ = handle.update(cx, |_, progress_window, _| {
                progress_window.remove_window();
            });
        }
    }

    /// Open (or focus and update) the dedicated native SSH Connection Progress window.
    pub fn open_ssh_progress_window(
        &mut self,
        attempt_id: Option<Uuid>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.new_tab_menu_open = false;
        if let Some((handle, weak_view)) = self.ssh_progress_window.clone() {
            let focused = handle
                .update(cx, |_, progress_window, cx| {
                    let _ = weak_view.update(cx, |view, cx| {
                        view.select_attempt(attempt_id, cx);
                    });
                    progress_window.activate_window();
                })
                .is_ok();
            if focused {
                cx.notify();
                return;
            }
            self.ssh_progress_window = None;
        }

        let app_state = self.app_state.clone();
        let main_window = window.window_handle();
        let workspace = cx.entity().downgrade();
        match open_ssh_progress_window(app_state, main_window, workspace, attempt_id, cx) {
            Ok((handle, entity)) => {
                self.ssh_progress_window = Some((handle, entity.downgrade()));
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to open ssh progress window");
                self.show_toast(format!("Failed to open SSH Progress window: {err}"), cx);
            }
        }
        cx.notify();
    }

    pub fn open_host_editor_by_id(
        &mut self,
        host_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let host = self
            .app_state
            .read(cx)
            .hosts
            .iter()
            .find(|h| h.id == host_id)
            .cloned();
        if let Some(profile) = host {
            self.open_host_editor(Some(profile), window, cx);
        }
    }

    pub fn retry_ssh_from_progress_window(
        &mut self,
        host_id: Uuid,
        origin: SshAttemptOrigin,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match origin {
            SshAttemptOrigin::Terminal => {
                if let Some(tab) = self
                    .terminal_tabs
                    .iter()
                    .find(|t| t.host_id == Some(host_id))
                    && let Some(pane) = tab.panes.iter().rev().find_map(WeakEntity::upgrade)
                {
                    let tab_id = tab.id;
                    pane.update(cx, |view, cx| view.reconnect(window, cx));
                    self.select_top_tab(TopTab::Terminal(tab_id), window, cx);
                    return;
                }
                let host = self
                    .app_state
                    .read(cx)
                    .hosts
                    .iter()
                    .find(|h| h.id == host_id)
                    .cloned();
                if let Some(profile) = host {
                    self.connect_host(profile, window, cx);
                }
            }
            SshAttemptOrigin::Sftp => {
                self.sftp_panel
                    .update(cx, |sftp, cx| sftp.connect_host(host_id, window, cx));
            }
            SshAttemptOrigin::Monitor => {
                self.monitor_panel.update(cx, |mon, cx| {
                    mon.select_and_connect_host(host_id, window, cx)
                });
            }
            SshAttemptOrigin::Forward => {
                let host = self
                    .app_state
                    .read(cx)
                    .hosts
                    .iter()
                    .find(|h| h.id == host_id)
                    .cloned();
                if let Some(profile) = host {
                    self.connect_host(profile, window, cx);
                }
            }
        }
    }

    pub fn toggle_active_terminal_ssh_progress(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let TopTab::Terminal(tab_id) = self.active_tab else {
            return;
        };
        if let Some(tab) = self.terminal_tabs.iter().find(|t| t.id == tab_id)
            && let Some(pane) = tab.panes.iter().rev().find_map(WeakEntity::upgrade)
        {
            pane.update(cx, |view, cx| {
                view.toggle_ssh_progress_overlay(window, cx);
            });
            cx.notify();
        }
    }

    /// Connect to a saved or quick-connect SSH host using live multiplexed `terratty-ssh`.
    pub fn connect_host(&mut self, host: HostProfile, window: &mut Window, cx: &mut Context<Self>) {
        self.new_tab_menu_open = false;
        let title = host.name.clone();
        let host_id = host.id;
        let term = cx.new(|cx| TerminalView::new_ssh(host, self.app_state.clone(), window, cx));
        self.subscribe_ssh_terminal(host_id, &term, window, cx);
        self.spawn_terminal_tab(title, Some(host_id), term, true, window, cx);
    }

    /// Handle pressing Enter or clicking Connect on the Hosts home quick-connect bar.
    pub fn trigger_host_quick_connect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let raw = self.host_search_input.read(cx).value().trim().to_string();
        if let Some(profile) = parse_quick_connect_ssh(&raw) {
            self.host_search_input.update(cx, |input, cx| {
                input.set_value(String::new(), window, cx);
            });
            self.connect_host(profile, window, cx);
            return;
        }

        let target_host = {
            let state = self.app_state.read(cx);
            if raw.is_empty() {
                self.selected_host_id
                    .and_then(|id| state.hosts.iter().find(|h| h.id == id))
                    .or_else(|| state.hosts.first())
                    .cloned()
            } else {
                let needle = raw.to_ascii_lowercase();
                state
                    .hosts
                    .iter()
                    .find(|h| h.name.eq_ignore_ascii_case(&raw))
                    .or_else(|| {
                        state.hosts.iter().find(|h| {
                            h.name.to_ascii_lowercase().contains(&needle)
                                || h.hostname.to_ascii_lowercase().contains(&needle)
                        })
                    })
                    .cloned()
            }
        };

        if let Some(host) = target_host {
            self.connect_host(host, window, cx);
        } else {
            self.show_toast(
                self.app_state
                    .read(cx)
                    .i18n
                    .t("palette.no_results")
                    .to_string(),
                cx,
            );
        }
    }

    /// Switch to the full-viewport `SFTP` tab and connect to the selected vault host.
    pub fn open_sftp_for_host(
        &mut self,
        host_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.select_top_tab(TopTab::Sftp, window, cx);
        self.sftp_panel
            .update(cx, |sftp, cx| sftp.connect_host(host_id, window, cx));
        cx.notify();
    }

    fn spawn_terminal_tab(
        &mut self,
        title: String,
        host_id: Option<Uuid>,
        term: Entity<TerminalView>,
        switch_to_tab: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.spawn_terminal_tab_at(title, host_id, term, switch_to_tab, None, window, cx);
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_terminal_tab_at(
        &mut self,
        title: String,
        host_id: Option<Uuid>,
        term: Entity<TerminalView>,
        switch_to_tab: bool,
        insert_at: Option<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let tab_id = Uuid::new_v4();
        self.subscribe_terminal_common(&term, window, cx);
        let elevated = term.read(cx).is_elevated();
        let is_wsl = term.read(cx).is_wsl();
        let wsl_distro = term.read(cx).wsl_distro();
        let dock_key = SharedString::from(format!("term_tab_{tab_id}"));
        let (dock_area, dock_skin) = DockSkin::dock_area(dock_key, Some(1), window, cx);
        dock_skin.set_panel_style(PanelStyle::TabBar, cx);
        dock_skin.set_close_button_visible(true, cx);
        dock_skin.set_collapsed_tab_bar_visible(false, cx);

        let handle: Arc<dyn gpui_kit::component::dock::BasePanelView> =
            Arc::new(PanelHandle::new(term.clone()));
        dock_area.update(cx, |area, cx| {
            let layout = DockLayout::tabs().panel_view(handle, cx);
            area.set_center(layout, window, cx);
        });

        let session = TerminalTabSession {
            id: tab_id,
            title,
            host_id,
            elevated,
            is_wsl,
            wsl_distro,
            split_axis: None,
            dock_area,
            _dock_skin: dock_skin,
            panes: vec![term.downgrade()],
        };
        if let Some(index) = insert_at {
            let clamped = index.min(self.terminal_tabs.len());
            self.terminal_tabs.insert(clamped, session);
        } else {
            self.terminal_tabs.push(session);
        }

        if switch_to_tab {
            self.active_tab = TopTab::Terminal(tab_id);
            self.sync_panel_visibility(cx);
            let focus = term.read(cx).focus_handle(cx);
            window.focus(&focus, cx);
        }
        self.persist_session_if_changed(Some(window), cx);
        cx.notify();
    }

    pub fn close_terminal_tab(
        &mut self,
        tab_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(pos) = self.terminal_tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        self.terminal_tabs.remove(pos);
        if self.active_tab == TopTab::Terminal(tab_id) {
            let next_tab = if !self.terminal_tabs.is_empty() {
                let next_idx = pos.min(self.terminal_tabs.len() - 1);
                TopTab::Terminal(self.terminal_tabs[next_idx].id)
            } else {
                TopTab::Vaults
            };
            self.select_top_tab(next_tab, window, cx);
        } else {
            self.persist_session_if_changed(Some(window), cx);
            cx.notify();
        }
    }

    pub fn split_active_horizontal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.split_workspace(true, window, cx);
    }

    pub fn split_active_vertical(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.split_workspace(false, window, cx);
    }

    fn split_workspace(&mut self, horizontal: bool, window: &mut Window, cx: &mut Context<Self>) {
        let TopTab::Terminal(tab_id) = self.active_tab else {
            self.open_local_terminal(window, cx);
            return;
        };
        let Some(tab) = self.terminal_tabs.iter_mut().find(|t| t.id == tab_id) else {
            return;
        };
        tab.panes.retain(|w| w.upgrade().is_some());

        let existing_live: Vec<Entity<TerminalView>> =
            tab.panes.iter().filter_map(WeakEntity::upgrade).collect();
        let (inherited_cwd, inherited_wsl_distro, inherited_is_wsl) = existing_live
            .last()
            .map(|p| {
                let view = p.read(cx);
                (view.current_cwd(), view.wsl_distro(), view.is_wsl())
            })
            .unwrap_or((None, None, false));
        let new_term = if inherited_is_wsl {
            cx.new(|cx| {
                TerminalView::new_wsl_with_cwd(
                    self.app_state.clone(),
                    inherited_wsl_distro,
                    inherited_cwd,
                    window,
                    cx,
                )
            })
        } else {
            cx.new(|cx| {
                TerminalView::new_local_with_cwd(self.app_state.clone(), inherited_cwd, window, cx)
            })
        };
        tab.panes.push(new_term.downgrade());
        tab.split_axis = Some(if horizontal {
            SavedSplitAxis::Horizontal
        } else {
            SavedSplitAxis::Vertical
        });

        let new_handle: Arc<dyn gpui_kit::component::dock::BasePanelView> =
            Arc::new(PanelHandle::new(new_term.clone()));

        if let Some(first) = existing_live.last() {
            let first_handle: Arc<dyn gpui_kit::component::dock::BasePanelView> =
                Arc::new(PanelHandle::new(first.clone()));
            let layout = if horizontal {
                DockLayout::h_split()
                    .child(DockLayout::tabs().panel_view(first_handle, cx), None)
                    .child(DockLayout::tabs().panel_view(new_handle, cx), None)
            } else {
                DockLayout::v_split()
                    .child(DockLayout::tabs().panel_view(first_handle, cx), None)
                    .child(DockLayout::tabs().panel_view(new_handle, cx), None)
            };
            tab.dock_area.update(cx, |area, cx| {
                area.set_center(layout, window, cx);
            });
        } else {
            tab.dock_area.update(cx, |area, cx| {
                let layout = DockLayout::tabs().panel_view(new_handle, cx);
                area.set_center(layout, window, cx);
            });
        }

        self.subscribe_terminal_common(&new_term, window, cx);
        let focus = new_term.read(cx).focus_handle(cx);
        window.focus(&focus, cx);
        self.persist_session_if_changed(Some(window), cx);
        cx.notify();
    }

    pub fn toggle_theme(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let system_dark = matches!(
            window.appearance(),
            gpui_kit::WindowAppearance::Dark | gpui_kit::WindowAppearance::VibrantDark
        );
        let currently_dark = self.app_state.read(cx).effective_dark(system_dark);
        let next = if currently_dark {
            ThemeMode::Light
        } else {
            ThemeMode::Dark
        };
        self.set_theme_mode(next, window, cx);
    }

    pub fn set_theme_mode(&mut self, mode: ThemeMode, window: &mut Window, cx: &mut Context<Self>) {
        let system_dark = matches!(
            window.appearance(),
            gpui_kit::WindowAppearance::Dark | gpui_kit::WindowAppearance::VibrantDark
        );
        self.app_state.update(cx, |st, cx| {
            st.settings.theme = mode;
            let _ = st.save_settings();
            cx.notify();
        });
        apply_warm_theme(mode, system_dark, cx);
        cx.notify();
    }

    pub fn toggle_locale(&mut self, cx: &mut Context<Self>) {
        let next = match self.app_state.read(cx).settings.locale {
            Locale::En => Locale::ZhCn,
            Locale::ZhCn => Locale::En,
        };
        self.set_locale(next, cx);
    }

    pub fn set_locale(&mut self, locale: Locale, cx: &mut Context<Self>) {
        self.app_state.update(cx, |st, cx| {
            st.settings.locale = locale;
            let _ = st.save_settings();
            cx.notify();
        });
        cx.notify();
    }

    pub fn open_command_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.new_tab_menu_open = false;
        let ph = self
            .app_state
            .read(cx)
            .i18n
            .t("chrome.quick_connect_placeholder")
            .to_string();
        let query_input = cx.new(|cx| InputState::new(window, cx).placeholder(ph));
        let focus = query_input.read(cx).focus_handle(cx);
        self.active_modal = Some(ActiveModal::CommandPalette(CommandPaletteModal {
            query_input,
        }));
        window.focus(&focus, cx);
        cx.notify();
    }

    pub fn open_host_editor(
        &mut self,
        existing: Option<HostProfile>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.new_tab_menu_open = false;
        let modal = HostEditorModal::new(existing, &self.app_state, window, cx);
        self.active_modal = Some(ActiveModal::HostEditor(modal));
        cx.notify();
    }

    pub fn save_host_editor_modal(&mut self, cx: &mut Context<Self>) {
        let built = match self.active_modal.as_ref() {
            Some(ActiveModal::HostEditor(m)) => m.build_profile_and_secret(cx),
            _ => None,
        };
        if let Some((profile, secret_opt)) = built {
            let saved_id = profile.id;
            self.app_state.update(cx, |st, _| {
                if let Some((key, secret)) = secret_opt {
                    let _ = st.secrets.set_secret(&key, &secret);
                }
                let _ = st.upsert_host(profile);
            });
            self.forward_panel.update(cx, |panel, cx| {
                panel.on_host_saved(saved_id, cx);
            });
            self.active_modal = None;
            cx.notify();
        }
    }

    pub fn delete_host(&mut self, id: Uuid, cx: &mut Context<Self>) {
        self.app_state.update(cx, |st, _| {
            let _ = st.delete_host(id);
        });
        self.forward_panel.update(cx, |panel, cx| {
            panel.refresh_statuses(cx);
        });
        if self.selected_host_id == Some(id) {
            self.selected_host_id = None;
        }
        cx.notify();
    }

    pub fn delete_known_host_record(&mut self, record: KnownHostRecord, cx: &mut Context<Self>) {
        let res = self
            .app_state
            .update(cx, |st, _| st.delete_known_host_record(&record));
        match res {
            Ok(true) => self.show_toast(format!("Removed {}", record.host_pattern), cx),
            Ok(false) => cx.notify(),
            Err(err) => self.show_toast(format!("Failed to remove key: {err}"), cx),
        }
    }

    pub fn open_ssh_import_modal(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        self.new_tab_menu_open = false;
        self.active_modal = Some(ActiveModal::SshConfigImport(SshImportModal::load_default()));
        cx.notify();
    }

    pub fn confirm_ssh_import_modal(&mut self, cx: &mut Context<Self>) {
        let Some(ActiveModal::SshConfigImport(modal)) = self.active_modal.take() else {
            return;
        };
        let mut imported_count = 0usize;
        self.app_state.update(cx, |st, _| {
            for entry in modal.entries {
                if !modal.selected.contains(&entry.alias) {
                    continue;
                }
                if let Ok(host_id) = st.upsert_imported_host(entry.profile) {
                    imported_count += 1;
                    for fwd in entry.forwards {
                        let _ = st.upsert_forward(fwd.into_rule(host_id));
                    }
                }
            }
        });
        self.show_toast(format!("Imported {imported_count} SSH host(s)"), cx);
    }

    /// Run a lightweight one-shot remote OS probe when a host is still on `HostOs::Auto`
    /// and persist the detected OS into SQLite so its OS logo displays immediately.
    pub fn probe_and_persist_host_os(&mut self, host_id: Uuid, cx: &mut Context<Self>) {
        let session = {
            let st = self.app_state.read(cx);
            let is_auto = st
                .hosts
                .iter()
                .find(|h| h.id == host_id)
                .is_some_and(|h| h.os == HostOs::Auto);
            if !is_auto {
                return;
            }
            st.get_live_ssh_session(host_id)
        };
        let Some(session) = session else {
            return;
        };

        let (tx, rx) = tokio::sync::oneshot::channel();
        SharedRuntime::global().spawn(async move {
            let detected = detect_remote_os(&session).await;
            let _ = tx.send(detected);
        });

        cx.spawn(async move |this, cx| {
            let Ok(Some(detected)) = rx.await else {
                return;
            };
            let _ = this.update(cx, |view, cx| {
                if view
                    .app_state
                    .update(cx, |st, _| st.set_host_os_if_auto(host_id, detected))
                {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Copy the ready-to-paste TerraTTY MCP server JSON snippet to the system clipboard.
    pub fn copy_mcp_config_to_clipboard(&mut self, cx: &mut Context<Self>) {
        let exe = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("terratty"));
        let snippet = mcp_config_snippet(&exe);
        crate::clipboard::write_text(snippet, cx);
        let msg = self
            .app_state
            .read(cx)
            .i18n
            .t("settings.ai_mcp_copied")
            .to_string();
        self.show_toast(msg, cx);
    }

    pub fn open_settings_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open_settings_modal_tab(SettingsTab::Appearance, window, cx);
    }

    pub fn open_settings_modal_tab(
        &mut self,
        tab: SettingsTab,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.new_tab_menu_open = false;
        let modal = SettingsModal::new_with_tab(tab, &self.app_state, window, cx);
        self.active_modal = Some(ActiveModal::Settings(modal));
        window.focus(&self.focus_handle, cx);
        cx.notify();
    }

    pub fn save_settings_modal(&mut self, cx: &mut Context<Self>) {
        let Some(ActiveModal::Settings(ref modal)) = self.active_modal else {
            return;
        };
        let font_family = modal.font_family_input.read(cx).value().trim().to_string();
        let font_size = modal
            .font_size_input
            .read(cx)
            .value()
            .trim()
            .parse::<f32>()
            .unwrap_or(14.0)
            .clamp(10.0, 24.0);
        let scrollback = modal
            .scrollback_input
            .read(cx)
            .value()
            .trim()
            .parse::<u32>()
            .unwrap_or(5_000)
            .clamp(500, 100_000);
        let keepalive = modal
            .keepalive_input
            .read(cx)
            .value()
            .trim()
            .parse::<u32>()
            .unwrap_or(30);

        self.app_state.update(cx, |st, _| {
            if !font_family.is_empty() {
                st.settings.terminal_font_family = font_family;
            }
            st.settings.terminal_font_size = font_size;
            st.settings.scrollback_lines = scrollback;
            st.settings.default_keepalive_secs = keepalive;
            let _ = st.save_settings();
        });
        self.active_modal = None;
        cx.notify();
    }

    pub fn export_encrypted_vault_from_modal(
        &mut self,
        window: &mut Window,
        cx: &mut Context<WorkspaceView>,
    ) {
        let Some(ActiveModal::Settings(ref mut modal)) = self.active_modal else {
            return;
        };
        let pass = SecretString::new(modal.vault_passphrase_input.read(cx).value().to_string());
        let result = self.app_state.read(cx).vault.export_encrypted_json(&pass);
        match result {
            Ok(json) => {
                modal.vault_json_input.update(cx, |input, cx| {
                    input.set_value(json, window, cx);
                });
                modal.status_message = Some(
                    self.app_state
                        .read(cx)
                        .i18n
                        .t("settings.export_success")
                        .to_string(),
                );
            }
            Err(err) => {
                modal.status_message = Some(err.to_string());
            }
        }
        cx.notify();
    }

    pub fn import_encrypted_vault_from_modal(&mut self, cx: &mut Context<WorkspaceView>) {
        let Some(ActiveModal::Settings(ref mut modal)) = self.active_modal else {
            return;
        };
        let pass = SecretString::new(modal.vault_passphrase_input.read(cx).value().to_string());
        let raw_json = modal.vault_json_input.read(cx).value().to_string();
        let res = self.app_state.update(cx, |st, _| {
            st.vault.import_encrypted_json(&raw_json, &pass, true)?;
            st.reload_all()?;
            st.reload_settings_from_vault()
        });
        match res {
            Ok(()) => {
                modal.status_message = Some(
                    self.app_state
                        .read(cx)
                        .i18n
                        .t("settings.import_success")
                        .to_string(),
                );
            }
            Err(err) => {
                modal.status_message = Some(err.to_string());
            }
        }
        cx.notify();
    }

    fn schedule_startup_update_check(&mut self, cx: &mut Context<Self>) {
        let task = cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(4)).await;
            let _ = this.update(cx, |view, cx| {
                view.check_for_updates(true, cx);
            });
        });
        self._updater_task = Some(task);
    }

    /// Check GitHub Releases (`releases/latest` + `SHA256SUMS.txt`) for a newer build.
    pub fn check_for_updates(&mut self, silent: bool, cx: &mut Context<Self>) {
        if matches!(
            self.app_state.read(cx).update_status,
            UpdateStatus::Checking | UpdateStatus::Downloading { .. }
        ) {
            return;
        }
        if !silent {
            self.app_state.update(cx, |st, _| {
                st.update_status = UpdateStatus::Checking;
            });
            cx.notify();
        }

        let cfg = UpdaterConfig::default();
        let (tx, rx) = tokio::sync::oneshot::channel();
        SharedRuntime::global().spawn(async move {
            let outcome = check_for_update(&cfg).await;
            let _ = tx.send(outcome);
        });

        let task = cx.spawn(async move |this, cx| {
            let Ok(result) = rx.await else {
                return;
            };
            let _ = this.update(cx, |view, cx| {
                view.app_state.update(cx, |st, _| match result {
                    Ok(UpdateCheckOutcome::UpToDate { latest_version, .. }) => {
                        if !silent {
                            st.update_status = UpdateStatus::UpToDate { latest_version };
                        }
                    }
                    Ok(UpdateCheckOutcome::UpdateAvailable(avail)) => {
                        st.update_status = UpdateStatus::Available(avail);
                    }
                    Err(err) => {
                        if !silent {
                            let msg = match err {
                                UpdaterError::NotPublished(_) => {
                                    st.i18n.t("updater.not_published").to_string()
                                }
                                other => other.to_string(),
                            };
                            st.update_status = UpdateStatus::Error(msg);
                        }
                    }
                });
                cx.notify();
            });
        });
        self._updater_task = Some(task);
    }

    /// Stream-download the detected release asset and verify its `SHA256SUMS.txt` digest.
    pub fn download_available_update(&mut self, cx: &mut Context<Self>) {
        let available = match &self.app_state.read(cx).update_status {
            UpdateStatus::Available(avail) => avail.clone(),
            _ => return,
        };

        let total_hint = (available.asset.size > 0).then_some(available.asset.size);
        self.app_state.update(cx, |st, _| {
            st.update_status = UpdateStatus::Downloading {
                update: available.clone(),
                downloaded_bytes: 0,
                total_bytes: total_hint,
            };
        });
        cx.notify();

        let cfg = UpdaterConfig::default();
        let cancel = Arc::new(AtomicBool::new(false));
        self.updater_cancel = Some(Arc::clone(&cancel));
        let (prog_tx, mut prog_rx) = tokio::sync::watch::channel((0u64, total_hint));
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let avail_for_dl = available.clone();

        SharedRuntime::global().spawn(async move {
            let res = download_and_stage_update_cancellable(&avail_for_dl, &cfg, cancel, |p| {
                let _ = prog_tx.send_replace((p.downloaded_bytes, p.total_bytes));
            })
            .await;
            let _ = done_tx.send(res);
        });

        let task = cx.spawn(async move |this, cx| {
            let avail_for_ui = available.clone();
            let mut done_rx = done_rx;
            loop {
                tokio::select! {
                    changed = prog_rx.changed() => {
                        if changed.is_ok() {
                            let (downloaded, total) = *prog_rx.borrow();
                            let ok = this.update(cx, |view, cx| {
                                view.app_state.update(cx, |st, _| {
                                    st.update_status = UpdateStatus::Downloading {
                                        update: avail_for_ui.clone(),
                                        downloaded_bytes: downloaded,
                                        total_bytes: total,
                                    };
                                });
                                cx.notify();
                            }).is_ok();
                            if !ok {
                                return;
                            }
                        } else {
                            break;
                        }
                    }
                    res = &mut done_rx => {
                        if let Ok(result) = res {
                            let _ = this.update(cx, |view, cx| {
                                view.updater_cancel = None;
                                view.app_state.update(cx, |st, _| match result {
                                    Ok(staged) => {
                                        st.update_status = UpdateStatus::ReadyToInstall(staged);
                                    }
                                    Err(UpdaterError::Cancelled) => {
                                        st.update_status =
                                            UpdateStatus::Available(avail_for_ui.clone());
                                    }
                                    Err(err) => {
                                        st.update_status = UpdateStatus::Error(err.to_string());
                                    }
                                });
                                cx.notify();
                            });
                        }
                        return;
                    }
                }
            }
            if let Ok(result) = done_rx.await {
                let _ = this.update(cx, |view, cx| {
                    view.updater_cancel = None;
                    view.app_state.update(cx, |st, _| match result {
                        Ok(staged) => {
                            st.update_status = UpdateStatus::ReadyToInstall(staged);
                        }
                        Err(UpdaterError::Cancelled) => {
                            st.update_status = UpdateStatus::Available(avail_for_ui.clone());
                        }
                        Err(err) => {
                            st.update_status = UpdateStatus::Error(err.to_string());
                        }
                    });
                    cx.notify();
                });
            }
        });
        self._updater_task = Some(task);
    }

    /// Cancel an in-flight update download cleanly and return to the available state.
    pub fn cancel_update_download(&mut self, cx: &mut Context<Self>) {
        if let Some(cancel) = self.updater_cancel.take() {
            cancel.store(true, Ordering::Release);
        }
        self._updater_task = None;
        self.app_state.update(cx, |st, _| {
            if let UpdateStatus::Downloading { update, .. } = &st.update_status {
                st.update_status = UpdateStatus::Available(update.clone());
            }
        });
        cx.notify();
    }

    /// Atomically install a verified staged update and quit so the new version launches.
    pub fn install_staged_update(&mut self, cx: &mut Context<Self>) {
        let staged = match &self.app_state.read(cx).update_status {
            UpdateStatus::ReadyToInstall(staged) => staged.clone(),
            _ => return,
        };

        match apply_staged_update_and_relaunch(&staged) {
            Ok(()) => {
                self.persist_session_now(None, cx);
                self.shutdown_ipc();
                self.monitor_panel.update(cx, |m, _| m.stop_session());
                self.app_state.read(cx).stop_all_forwards_blocking();
                cx.quit();
            }
            Err(err) => {
                self.app_state.update(cx, |st, _| {
                    st.update_status = UpdateStatus::Error(err.to_string());
                });
                cx.notify();
            }
        }
    }

    /// Open the GitHub Releases page in the user's default browser.
    pub fn open_update_release_page(&mut self, cx: &mut Context<Self>) {
        let url = match &self.app_state.read(cx).update_status {
            UpdateStatus::Available(u) | UpdateStatus::Downloading { update: u, .. } => {
                u.release_url.clone()
            }
            _ => DEFAULT_RELEASES_PAGE_URL.to_string(),
        };
        if let Err(err) = open_url_in_browser(&url) {
            self.show_toast(err.to_string(), cx);
        }
    }

    fn enqueue_ssh_prompt(
        &mut self,
        prompt: SshUiPrompt,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.pending_prompts.push_back(prompt);
        if self.active_modal.is_none() {
            self.advance_pending_prompts(window, cx);
        }
    }

    fn advance_pending_prompts(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.active_modal.is_some() {
            return;
        }
        if let Some(next) = self.pending_prompts.pop_front() {
            match next {
                SshUiPrompt::HostKey(req) => {
                    self.active_modal = Some(ActiveModal::HostKeyVerify(
                        HostKeyVerifyModal::from_request(req),
                    ));
                }
                SshUiPrompt::Auth(req) => {
                    let modal = PassphraseModal::from_request(req, window, cx);
                    self.active_modal = Some(ActiveModal::Passphrase(modal));
                }
            }
            cx.notify();
        }
    }

    pub fn dismiss_active_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.active_modal = None;
        self.advance_pending_prompts(window, cx);
        if self.active_modal.is_none() {
            if matches!(self.active_tab, TopTab::Terminal(_)) {
                self.focus_active_terminal_pane(window, cx);
            } else {
                window.focus(&self.focus_handle, cx);
            }
        }
        cx.notify();
    }

    pub fn resolve_host_key_modal(
        &mut self,
        decision: HostKeyDecision,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(ActiveModal::HostKeyVerify(mut modal)) = self.active_modal.take() {
            modal.respond(decision);
        }
        self.advance_pending_prompts(window, cx);
        cx.notify();
    }

    pub fn submit_auth_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(ActiveModal::Passphrase(mut modal)) = self.active_modal.take() {
            modal.submit(cx);
        }
        self.advance_pending_prompts(window, cx);
        cx.notify();
    }

    pub fn cancel_auth_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(ActiveModal::Passphrase(mut modal)) = self.active_modal.take() {
            modal.cancel();
        }
        self.advance_pending_prompts(window, cx);
        cx.notify();
    }

    pub fn save_remote_quick_edit_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(ActiveModal::RemoteQuickEdit(ref mut modal)) = self.active_modal else {
            return;
        };
        if modal.saving {
            return;
        }
        let client = modal.client.clone();
        let path = modal.remote_path.clone();
        let content = modal.editor.read(cx).value().to_string();
        let content_for_state = content.clone();
        modal.saving = true;
        modal.error = None;
        modal.status_message = None;
        cx.notify();

        let (tx, rx) = tokio::sync::oneshot::channel();
        SharedRuntime::global().spawn(async move {
            let res = client.write_text_file(&path, &content).await;
            let _ = tx.send(res);
        });

        cx.spawn_in(window, async move |this, cx| {
            let Ok(outcome) = rx.await else {
                return;
            };
            let _ = this.update_in(cx, |workspace, window, cx| {
                let saved_msg = workspace
                    .app_state
                    .read(cx)
                    .i18n
                    .t("sftp.quick_edit_saved")
                    .to_string();
                if let Some(ActiveModal::RemoteQuickEdit(ref mut modal)) = workspace.active_modal {
                    modal.saving = false;
                    match outcome {
                        Ok(()) => {
                            modal.original_content = content_for_state;
                            modal.status_message = Some(saved_msg.clone());
                            workspace.show_toast(saved_msg, cx);
                            workspace
                                .sftp_panel
                                .update(cx, |sftp, cx| sftp.reload_remote(window, cx));
                        }
                        Err(err) => {
                            modal.error = Some(format!("Save failed: {err}"));
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn toggle_terminal_scripts_drawer(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.term_scripts_drawer_open = !self.term_scripts_drawer_open;
        self.term_scripts_param_prompt = None;
        if self.term_scripts_drawer_open {
            self.app_state
                .update(cx, |st, _| st.sync_external_vault_changes());
            let focus = self.term_scripts_search_input.read(cx).focus_handle(cx);
            window.focus(&focus, cx);
        } else {
            self.focus_active_terminal_pane(window, cx);
        }
        self.persist_session_if_changed(Some(window), cx);
        cx.notify();
    }

    pub fn run_script_from_palette(
        &mut self,
        script: QuickScript,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !matches!(self.active_tab, TopTab::Terminal(_)) {
            if let Some(first_id) = self.terminal_tabs.first().map(|t| t.id) {
                self.select_top_tab(TopTab::Terminal(first_id), window, cx);
            } else {
                self.open_local_terminal(window, cx);
            }
        }
        if !script.params.is_empty() {
            self.term_scripts_drawer_open = true;
            self.trigger_drawer_script(script, true, window, cx);
        } else {
            self.dispatch_script_to_active_terminal(script.body, true, window, cx);
        }
    }

    fn focus_active_terminal_pane(&self, window: &mut Window, cx: &mut Context<Self>) {
        if let TopTab::Terminal(tab_id) = self.active_tab
            && let Some(session) = self.terminal_tabs.iter().find(|t| t.id == tab_id)
            && let Some(pane) = session.panes.iter().rev().find_map(WeakEntity::upgrade)
        {
            let focus = pane.read(cx).focus_handle(cx);
            window.focus(&focus, cx);
        }
    }

    fn trigger_drawer_script(
        &mut self,
        script: QuickScript,
        execute: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if script.params.is_empty() {
            self.term_scripts_param_prompt = None;
            self.dispatch_script_to_active_terminal(script.body, execute, window, cx);
            return;
        }
        let mut inputs = Vec::with_capacity(script.params.len());
        for p in &script.params {
            let ph = p.label.clone();
            let def = p.default_value.clone().unwrap_or_default();
            let input = cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(ph)
                    .default_value(def)
            });
            inputs.push((p.name.clone(), input));
        }
        if let Some((_, first)) = inputs.first() {
            let focus = first.read(cx).focus_handle(cx);
            window.focus(&focus, cx);
        }
        self.term_scripts_param_prompt = Some(TermScriptParamPrompt {
            script,
            execute,
            inputs,
        });
        cx.notify();
    }

    fn submit_drawer_script_params(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(prompt) = self.term_scripts_param_prompt.take() else {
            return;
        };
        let mut values = HashMap::new();
        for (name, input) in &prompt.inputs {
            values.insert(name.clone(), input.read(cx).value().to_string());
        }
        let rendered = prompt.script.render(&values);
        self.dispatch_script_to_active_terminal(rendered, prompt.execute, window, cx);
    }

    fn dispatch_script_to_active_terminal(
        &mut self,
        command: String,
        execute: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        for tab in &mut self.terminal_tabs {
            tab.panes.retain(|w| w.upgrade().is_some());
        }
        let target = if let TopTab::Terminal(tab_id) = self.active_tab {
            self.terminal_tabs
                .iter()
                .find(|t| t.id == tab_id)
                .and_then(|t| t.panes.iter().rev().find_map(WeakEntity::upgrade))
        } else {
            None
        };
        if let Some(pane) = target {
            pane.update(cx, |view, cx| {
                view.send_text(&command, execute, cx);
            });
            let focus = pane.read(cx).focus_handle(cx);
            window.focus(&focus, cx);
            cx.notify();
        } else {
            self.show_toast("Open a terminal tab first".to_string(), cx);
        }
    }

    fn dispatch_script(
        &mut self,
        event: &ScriptDispatchEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        for tab in &mut self.terminal_tabs {
            tab.panes.retain(|w| w.upgrade().is_some());
        }
        let all_live: Vec<(Uuid, Entity<TerminalView>)> = self
            .terminal_tabs
            .iter()
            .flat_map(|t| {
                t.panes
                    .iter()
                    .filter_map(WeakEntity::upgrade)
                    .map(move |p| (t.id, p))
            })
            .collect();

        if all_live.is_empty() {
            self.show_toast("Open a terminal tab first".to_string(), cx);
            return;
        }

        if event.broadcast {
            for (_, pane) in all_live {
                pane.update(cx, |view, cx| {
                    view.send_text(&event.command, event.execute, cx);
                });
            }
            self.show_toast("Broadcasted script to all active panes".to_string(), cx);
        } else if let Some((tab_id, target)) = all_live.last() {
            let target_tab_id = *tab_id;
            target.update(cx, |view, cx| {
                view.send_text(&event.command, event.execute, cx);
            });
            self.select_top_tab(TopTab::Terminal(target_tab_id), window, cx);
        }
    }

    fn show_toast(&mut self, msg: String, cx: &mut Context<Self>) {
        self.toast_seq = self.toast_seq.wrapping_add(1);
        let seq = self.toast_seq;
        self.toast_message = Some(msg);
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(3)).await;
            let _ = this.update(cx, |view, cx| {
                if view.toast_seq == seq {
                    view.toast_message = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub fn start_recording_shortcut(
        &mut self,
        action: ShortcutAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(ActiveModal::Settings(m)) = self.active_modal.as_mut() {
            m.recording_action = Some(action);
            m.recording_error = None;
            m.pending_conflict = None;
        }
        window.focus(&self.focus_handle, cx);
        cx.notify();
    }

    pub fn cancel_recording_shortcut(&mut self, cx: &mut Context<Self>) {
        if let Some(ActiveModal::Settings(m)) = self.active_modal.as_mut() {
            m.recording_action = None;
            m.recording_error = None;
        }
        cx.notify();
    }

    pub fn unbind_shortcut_action(&mut self, action: ShortcutAction, cx: &mut Context<Self>) {
        let platform = ShortcutPlatform::current();
        self.app_state.update(cx, |st, _| {
            set_shortcut_override(&mut st.settings.keybindings, action, None, platform);
            let _ = st.save_settings();
        });
        if let Some(ActiveModal::Settings(m)) = self.active_modal.as_mut() {
            if m.recording_action == Some(action) {
                m.recording_action = None;
            }
            m.recording_error = None;
            m.pending_conflict = None;
        }
        cx.notify();
    }

    pub fn reset_shortcut_action(&mut self, action: ShortcutAction, cx: &mut Context<Self>) {
        self.app_state.update(cx, |st, _| {
            reset_shortcut_override(&mut st.settings.keybindings, action);
            let _ = st.save_settings();
        });
        if let Some(ActiveModal::Settings(m)) = self.active_modal.as_mut() {
            if m.recording_action == Some(action) {
                m.recording_action = None;
            }
            m.recording_error = None;
            m.pending_conflict = None;
        }
        cx.notify();
    }

    pub fn reset_all_shortcuts(&mut self, cx: &mut Context<Self>) {
        let toast = self.app_state.update(cx, |st, _| {
            reset_all_shortcut_overrides(&mut st.settings.keybindings);
            let _ = st.save_settings();
            st.i18n.t("shortcuts.toast.reset_all").to_string()
        });
        if let Some(ActiveModal::Settings(m)) = self.active_modal.as_mut() {
            m.recording_action = None;
            m.recording_error = None;
            m.pending_conflict = None;
        }
        self.show_toast(toast, cx);
    }

    pub fn resolve_shortcut_conflict_swap(&mut self, cx: &mut Context<Self>) {
        let conflict = match self.active_modal.as_mut() {
            Some(ActiveModal::Settings(m)) => m.pending_conflict.take(),
            _ => None,
        };
        if let Some(c) = conflict {
            let platform = ShortcutPlatform::current();
            self.app_state.update(cx, |st, _| {
                swap_shortcut_bindings(
                    &mut st.settings.keybindings,
                    c.target_action,
                    c.conflict_action,
                    platform,
                );
                let _ = st.save_settings();
            });
            cx.notify();
        }
    }

    pub fn resolve_shortcut_conflict_replace(&mut self, cx: &mut Context<Self>) {
        let conflict = match self.active_modal.as_mut() {
            Some(ActiveModal::Settings(m)) => m.pending_conflict.take(),
            _ => None,
        };
        if let Some(c) = conflict {
            let platform = ShortcutPlatform::current();
            self.app_state.update(cx, |st, _| {
                set_shortcut_override(
                    &mut st.settings.keybindings,
                    c.conflict_action,
                    None,
                    platform,
                );
                set_shortcut_override(
                    &mut st.settings.keybindings,
                    c.target_action,
                    Some(&c.binding),
                    platform,
                );
                let _ = st.save_settings();
            });
            cx.notify();
        }
    }

    pub fn dismiss_shortcut_conflict(&mut self, cx: &mut Context<Self>) {
        if let Some(ActiveModal::Settings(m)) = self.active_modal.as_mut() {
            m.pending_conflict = None;
            m.recording_error = None;
        }
        cx.notify();
    }

    fn handle_intercepted_keystroke(
        &mut self,
        ks: &gpui_kit::Keystroke,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let recording_action = match self.active_modal.as_ref() {
            Some(ActiveModal::Settings(m)) if m.active_tab == SettingsTab::Shortcuts => {
                m.recording_action
            }
            _ => return false,
        };
        let Some(action) = recording_action else {
            return false;
        };

        let no_mods = !ks.modifiers.control
            && !ks.modifiers.alt
            && !ks.modifiers.shift
            && !ks.modifiers.platform;

        if no_mods && ks.key.eq_ignore_ascii_case("escape") {
            self.cancel_recording_shortcut(cx);
            return true;
        }
        if no_mods
            && (ks.key.eq_ignore_ascii_case("backspace") || ks.key.eq_ignore_ascii_case("delete"))
        {
            self.unbind_shortcut_action(action, cx);
            return true;
        }

        let platform = ShortcutPlatform::current();
        let binding = match keystroke_to_shortcut_binding(ks) {
            Ok(b) => b,
            Err(ShortcutValidationError::ModifierOnly) => {
                // Wait for the user to finish pressing a non-modifier key.
                return true;
            }
            Err(err) => {
                let msg = self.app_state.read(cx).i18n.t(err.i18n_key()).to_string();
                if let Some(ActiveModal::Settings(m)) = self.active_modal.as_mut() {
                    m.recording_error = Some(msg);
                }
                cx.notify();
                return true;
            }
        };

        if let Err(err) = binding.validate(platform) {
            let msg = self.app_state.read(cx).i18n.t(err.i18n_key()).to_string();
            if let Some(ActiveModal::Settings(m)) = self.active_modal.as_mut() {
                m.recording_error = Some(msg);
            }
            cx.notify();
            return true;
        }

        let conflict = find_shortcut_conflict(
            &self.app_state.read(cx).settings.keybindings,
            action,
            &binding,
            platform,
        );
        if let Some(conflict_action) = conflict {
            if let Some(ActiveModal::Settings(m)) = self.active_modal.as_mut() {
                m.recording_action = None;
                m.recording_error = None;
                m.pending_conflict = Some(ShortcutConflict {
                    target_action: action,
                    binding,
                    conflict_action,
                });
            }
            cx.notify();
            return true;
        }

        self.app_state.update(cx, |st, _| {
            set_shortcut_override(
                &mut st.settings.keybindings,
                action,
                Some(&binding),
                platform,
            );
            let _ = st.save_settings();
        });
        if let Some(ActiveModal::Settings(m)) = self.active_modal.as_mut() {
            m.recording_action = None;
            m.recording_error = None;
            m.pending_conflict = None;
        }
        cx.notify();
        true
    }

    pub fn clear_active_terminal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let TopTab::Terminal(tab_id) = self.active_tab else {
            return;
        };
        let Some(session) = self.terminal_tabs.iter().find(|t| t.id == tab_id) else {
            return;
        };
        let live_panes: Vec<Entity<TerminalView>> = session
            .panes
            .iter()
            .filter_map(WeakEntity::upgrade)
            .collect();
        let target = live_panes
            .iter()
            .find(|p| p.read(cx).focus_handle(cx).is_focused(window))
            .or_else(|| live_panes.last())
            .cloned();
        if let Some(pane) = target {
            pane.update(cx, |view, cx| {
                view.clear_terminal(cx);
            });
            let focus = pane.read(cx).focus_handle(cx);
            window.focus(&focus, cx);
        }
    }

    pub fn execute_shortcut_action(
        &mut self,
        action: ShortcutAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        match action {
            ShortcutAction::CommandPalette => {
                self.open_command_palette(window, cx);
                true
            }
            ShortcutAction::NewLocalTab => {
                self.open_local_terminal(window, cx);
                true
            }
            ShortcutAction::NewAdminTab => {
                #[cfg(target_os = "windows")]
                {
                    self.open_admin_local_terminal(window, cx);
                    true
                }
                #[cfg(not(target_os = "windows"))]
                {
                    false
                }
            }
            ShortcutAction::NewWslTab => {
                #[cfg(target_os = "windows")]
                {
                    if !self.app_state.read(cx).wsl_distros.is_empty() {
                        self.open_wsl_terminal(None, window, cx);
                        true
                    } else {
                        false
                    }
                }
                #[cfg(not(target_os = "windows"))]
                {
                    false
                }
            }
            ShortcutAction::CloseTab => {
                if let TopTab::Terminal(tab_id) = self.active_tab {
                    self.close_terminal_tab(tab_id, window, cx);
                    true
                } else {
                    false
                }
            }
            ShortcutAction::TabVaults => {
                self.select_top_tab(TopTab::Vaults, window, cx);
                true
            }
            ShortcutAction::TabSftp => {
                self.select_top_tab(TopTab::Sftp, window, cx);
                true
            }
            ShortcutAction::NewHost => {
                self.open_host_editor(None, window, cx);
                true
            }
            ShortcutAction::ImportSshConfig => {
                self.open_ssh_import_modal(window, cx);
                true
            }
            ShortcutAction::OpenSettings => {
                self.open_settings_modal(window, cx);
                true
            }
            ShortcutAction::OpenShortcuts => {
                if let Some(ActiveModal::Settings(m)) = self.active_modal.as_mut() {
                    if m.active_tab == SettingsTab::Shortcuts {
                        self.active_modal = None;
                        self.focus_active_terminal_pane(window, cx);
                    } else {
                        m.active_tab = SettingsTab::Shortcuts;
                    }
                    cx.notify();
                } else {
                    self.open_settings_modal_tab(SettingsTab::Shortcuts, window, cx);
                }
                true
            }
            ShortcutAction::ToggleScriptsDrawer => {
                if matches!(self.active_tab, TopTab::Terminal(_)) {
                    self.toggle_terminal_scripts_drawer(window, cx);
                    true
                } else {
                    false
                }
            }
            ShortcutAction::SplitHorizontal => {
                if matches!(self.active_tab, TopTab::Terminal(_)) {
                    self.split_active_horizontal(window, cx);
                    true
                } else {
                    false
                }
            }
            ShortcutAction::SplitVertical => {
                if matches!(self.active_tab, TopTab::Terminal(_)) {
                    self.split_active_vertical(window, cx);
                    true
                } else {
                    false
                }
            }
            ShortcutAction::TerminalClear => {
                if matches!(self.active_tab, TopTab::Terminal(_)) {
                    self.clear_active_terminal(window, cx);
                    true
                } else {
                    false
                }
            }
            ShortcutAction::TerminalFind
            | ShortcutAction::TerminalCopy
            | ShortcutAction::TerminalPaste
            | ShortcutAction::TerminalSelectAll
            | ShortcutAction::TerminalScrollPageUp
            | ShortcutAction::TerminalScrollPageDown => false,
        }
    }

    fn handle_global_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let ks = &event.keystroke;

        if ks.key == "escape" {
            if let Some(ActiveModal::Settings(m)) = self.active_modal.as_mut() {
                if m.recording_action.is_some() {
                    m.recording_action = None;
                    m.recording_error = None;
                    cx.notify();
                    cx.stop_propagation();
                    return;
                }
                if m.pending_conflict.is_some() {
                    m.pending_conflict = None;
                    cx.notify();
                    cx.stop_propagation();
                    return;
                }
            }
            if self.active_modal.is_some() {
                self.dismiss_active_modal(window, cx);
                cx.stop_propagation();
                return;
            }
            if self.new_tab_menu_open {
                self.close_new_tab_menu(window, cx);
                cx.stop_propagation();
                return;
            }
            if self.term_scripts_drawer_open && matches!(self.active_tab, TopTab::Terminal(_)) {
                if self.term_scripts_param_prompt.is_some() {
                    self.term_scripts_param_prompt = None;
                } else {
                    self.term_scripts_drawer_open = false;
                    self.focus_active_terminal_pane(window, cx);
                }
                cx.notify();
                cx.stop_propagation();
                return;
            }
        }
        #[cfg(target_os = "macos")]
        if ks.modifiers.platform && ks.key.eq_ignore_ascii_case("q") {
            cx.stop_propagation();
            window.dispatch_action(Box::new(crate::Quit), cx);
            return;
        }

        // Do not trigger navigation shortcuts behind security verification prompts.
        if matches!(
            self.active_modal,
            Some(ActiveModal::HostKeyVerify(_) | ActiveModal::Passphrase(_))
        ) {
            return;
        }

        if let Ok(binding) = keystroke_to_shortcut_binding(ks)
            && let Some(action) = self.app_state.read(cx).settings.match_shortcut(&binding)
            && self.execute_shortcut_action(action, window, cx)
        {
            cx.stop_propagation();
        }
    }

    fn render_status_bar(
        &self,
        tab: &TerminalTabSession,
        palette: WarmPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let i18n = self.app_state.read(cx).i18n;
        let live_panes: Vec<Entity<TerminalView>> =
            tab.panes.iter().filter_map(WeakEntity::upgrade).collect();
        let pane_count = live_panes.len();
        let (session_label, (cols, rows), is_live) = live_panes
            .last()
            .map(|p| p.read(cx).status_summary())
            .unwrap_or_else(|| (tab.title.clone(), (0, 0), false));
        let cwd_label = live_panes
            .last()
            .and_then(|p| p.read(cx).current_cwd())
            .map(|cwd| compact_cwd_display(&cwd, 40));
        let ssh_progress_info = live_panes.last().and_then(|p| {
            let view = p.read(cx);
            view.ssh_progress_status(cx)
                .map(|(id, st, ms)| (id, st, ms, view.is_ssh_progress_overlay_open()))
        });
        let handshake_label = i18n.t("ssh_progress.view_details").to_string();
        let popout_label = i18n.t("ssh_progress.popout").to_string();

        let pane_word = if pane_count == 1 {
            i18n.t("status.pane")
        } else {
            i18n.t("status.panes")
        };
        let find_hint = i18n.t("status.search_hint").to_string();
        let clear_hint = i18n.t("status.clear_hint").to_string();
        let quick_label = i18n.t("chrome.quick_connect").to_string();
        let scripts_label = i18n.t("chrome.panel_scripts").to_string();
        let admin_badge = i18n.t("terminal.admin_badge").to_string();
        let wsl_badge = i18n.t("terminal.wsl_badge").to_string();
        let is_elevated = tab.elevated;
        let is_wsl = tab.is_wsl;
        let wsl_os = tab
            .wsl_distro
            .as_deref()
            .map(infer_wsl_host_os)
            .unwrap_or(HostOs::Linux);
        let (wsl_badge_bg, wsl_badge_fg) = palette.tag_pair_hsla(TagColor::Sage);
        let scripts_open = self.term_scripts_drawer_open;
        let (scripts_btn_text, clear_btn_text, footer_hints_text) = {
            let settings = &self.app_state.read(cx).settings;
            let scripts_text = match settings.shortcut_label(ShortcutAction::ToggleScriptsDrawer) {
                Some(k) => format!("{k} {scripts_label}"),
                None => scripts_label.clone(),
            };
            let clear_text = match settings.shortcut_label(ShortcutAction::TerminalClear) {
                Some(k) => format!("{k} {clear_hint}"),
                None => clear_hint.clone(),
            };
            let mut parts = Vec::with_capacity(2);
            if let Some(k) = settings.shortcut_label(ShortcutAction::TerminalFind) {
                parts.push(format!("{k} {find_hint}"));
            }
            if let Some(k) = settings.shortcut_label(ShortcutAction::CommandPalette) {
                parts.push(format!("{k} {quick_label}"));
            }
            (scripts_text, clear_text, parts.join("  |  "))
        };

        let dot_color = if is_live {
            rgb_hsla(palette.ok)
        } else {
            match ssh_progress_info.map(|(_, st, _, _)| st) {
                Some(SshAttemptStatus::Connecting) => rgb_hsla(palette.accent),
                Some(SshAttemptStatus::WaitingPrompt) => rgb_hsla(palette.warn),
                Some(SshAttemptStatus::Failed) => rgb_hsla(palette.danger),
                _ => rgb_hsla(palette.text_muted),
            }
        };

        let dims_text = if cols > 0 && rows > 0 {
            format!("{cols}x{rows}  |  UTF-8")
        } else {
            "UTF-8".to_string()
        };

        div()
            .h(px(28.0))
            .w_full()
            .flex_shrink_0()
            .px(px(14.0))
            .bg(rgb_hsla(palette.bg_chrome))
            .border_t_1()
            .border_color(rgba_hsla(palette.border_subtle))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(12.0))
            .text_size(px(12.5))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .min_w_0()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .flex_shrink_0()
                            .text_color(rgb_hsla(palette.text_primary))
                            .child(
                                div()
                                    .w(px(7.0))
                                    .h(px(7.0))
                                    .rounded(px(RADIUS_PILL))
                                    .bg(dot_color),
                            )
                            .child(SharedString::from(session_label)),
                    )
                    .children(is_elevated.then(|| {
                        div()
                            .flex()
                            .items_center()
                            .flex_shrink_0()
                            .gap(px(4.0))
                            .px(px(7.0))
                            .py(px(1.0))
                            .rounded(px(RADIUS_PILL))
                            .bg(rgba_hsla(palette.accent_soft))
                            .border_1()
                            .border_color(rgba_hsla(palette.accent_border))
                            .text_size(px(11.5))
                            .font_semibold()
                            .text_color(rgb_hsla(palette.accent_text))
                            .child(Icon::new(IconName::Shield).w(px(11.0)).h(px(11.0)))
                            .child(SharedString::from(admin_badge))
                    }))
                    .children(is_wsl.then(|| {
                        div()
                            .flex()
                            .items_center()
                            .flex_shrink_0()
                            .gap(px(4.0))
                            .px(px(7.0))
                            .py(px(1.0))
                            .rounded(px(RADIUS_PILL))
                            .bg(wsl_badge_bg)
                            .border_1()
                            .border_color(rgba_hsla(palette.border_subtle))
                            .text_size(px(11.5))
                            .font_semibold()
                            .text_color(wsl_badge_fg)
                            .child(render_os_icon(
                                wsl_os,
                                IconName::SquareTerminal,
                                11.0,
                                wsl_badge_fg,
                            ))
                            .child(SharedString::from(wsl_badge))
                    }))
                    .children(cwd_label.map(|cwd| {
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.5))
                            .min_w_0()
                            .px(px(7.0))
                            .py(px(1.0))
                            .rounded(px(RADIUS_SM))
                            .bg(rgba_hsla(palette.bg_inset))
                            .text_size(px(11.5))
                            .text_color(rgb_hsla(palette.text_secondary))
                            .child(
                                Icon::new(IconName::Folder)
                                    .w(px(11.5))
                                    .h(px(11.5))
                                    .text_color(rgb_hsla(palette.text_muted)),
                            )
                            .child(div().min_w_0().truncate().child(SharedString::from(cwd)))
                    }))
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_color(rgb_hsla(palette.text_muted))
                            .child(SharedString::from(dims_text)),
                    )
                    .children(ssh_progress_info.map(
                        |(attempt_id, st, elapsed_ms, overlay_open)| {
                            let status_chip_text = match st {
                                SshAttemptStatus::Connecting | SshAttemptStatus::WaitingPrompt => {
                                    format!(
                                        "{} {}",
                                        i18n.t(st.i18n_key()),
                                        format_duration_compact(elapsed_ms)
                                    )
                                }
                                SshAttemptStatus::Connected => {
                                    format!(
                                        "{handshake_label} ({})",
                                        format_duration_compact(elapsed_ms)
                                    )
                                }
                                SshAttemptStatus::Failed | SshAttemptStatus::Cancelled => {
                                    format!("{handshake_label} - {}", i18n.t(st.i18n_key()))
                                }
                            };
                            let (chip_bg, chip_fg) = if overlay_open {
                                (
                                    rgba_hsla(palette.accent_soft),
                                    rgb_hsla(palette.accent_text),
                                )
                            } else if st == SshAttemptStatus::Failed {
                                (rgb_hsla(palette.danger_soft), rgb_hsla(palette.danger))
                            } else {
                                (
                                    rgba_hsla(palette.bg_inset),
                                    rgb_hsla(palette.text_secondary),
                                )
                            };
                            div()
                                .flex()
                                .items_center()
                                .flex_shrink_0()
                                .gap(px(4.0))
                                .child(
                                    div()
                                        .id("status-toggle-ssh-progress")
                                        .cursor_pointer()
                                        .flex()
                                        .items_center()
                                        .gap(px(4.5))
                                        .px(px(7.0))
                                        .py(px(1.5))
                                        .rounded(px(RADIUS_SM))
                                        .bg(chip_bg)
                                        .text_size(px(11.5))
                                        .font_medium()
                                        .text_color(chip_fg)
                                        .hover(|s| {
                                            s.bg(rgb_hsla(palette.bg_selected))
                                                .text_color(rgb_hsla(palette.text_primary))
                                        })
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.toggle_active_terminal_ssh_progress(window, cx);
                                        }))
                                        .child(
                                            Icon::new(IconName::Activity).w(px(11.5)).h(px(11.5)),
                                        )
                                        .child(SharedString::from(status_chip_text)),
                                )
                                .child(
                                    div()
                                        .id("status-popout-ssh-progress")
                                        .cursor_pointer()
                                        .flex()
                                        .items_center()
                                        .gap(px(3.5))
                                        .px(px(6.0))
                                        .py(px(1.5))
                                        .rounded(px(RADIUS_SM))
                                        .text_size(px(11.5))
                                        .text_color(rgb_hsla(palette.text_muted))
                                        .hover(|s| {
                                            s.bg(rgb_hsla(palette.bg_selected))
                                                .text_color(rgb_hsla(palette.text_primary))
                                        })
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.open_ssh_progress_window(
                                                Some(attempt_id),
                                                window,
                                                cx,
                                            );
                                        }))
                                        .child(
                                            Icon::new(IconName::ExternalLink)
                                                .w(px(11.0))
                                                .h(px(11.0)),
                                        )
                                        .child(SharedString::from(popout_label.clone())),
                                )
                        },
                    )),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .flex_shrink_0()
                    .gap(px(14.0))
                    .text_color(rgb_hsla(palette.text_muted))
                    .child(
                        div()
                            .id("status-toggle-scripts")
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .px(px(6.0))
                            .py(px(1.5))
                            .rounded(px(RADIUS_SM))
                            .bg(if scripts_open {
                                rgb_hsla(palette.bg_selected)
                            } else {
                                rgb_hsla(palette.bg_chrome)
                            })
                            .text_color(if scripts_open {
                                rgb_hsla(palette.accent_text)
                            } else {
                                rgb_hsla(palette.text_secondary)
                            })
                            .hover(|s| {
                                s.bg(rgb_hsla(palette.bg_selected))
                                    .text_color(rgb_hsla(palette.accent_text))
                            })
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.toggle_terminal_scripts_drawer(window, cx);
                            }))
                            .child(Icon::new(IconName::FileCode).w(px(12.5)).h(px(12.5)))
                            .child(SharedString::from(scripts_btn_text)),
                    )
                    .child(
                        div()
                            .id("status-clear-terminal")
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .px(px(6.0))
                            .py(px(1.5))
                            .rounded(px(RADIUS_SM))
                            .text_color(rgb_hsla(palette.text_secondary))
                            .hover(|s| {
                                s.bg(rgb_hsla(palette.bg_selected))
                                    .text_color(rgb_hsla(palette.accent_text))
                            })
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.clear_active_terminal(window, cx);
                            }))
                            .child(Icon::new(IconName::Eraser).w(px(12.5)).h(px(12.5)))
                            .child(SharedString::from(clear_btn_text)),
                    )
                    .children(
                        (!footer_hints_text.is_empty())
                            .then(|| SharedString::from(footer_hints_text)),
                    )
                    .child(SharedString::from(format!("{pane_count} {pane_word}"))),
            )
    }

    fn render_terminal_scripts_drawer(
        &self,
        palette: WarmPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let state = self.app_state.read(cx);
        let i18n = state.i18n;
        let query = self
            .term_scripts_search_input
            .read(cx)
            .value()
            .trim()
            .to_ascii_lowercase();

        let title = i18n.t("scripts.title").to_string();
        let manage_label = i18n.t("scripts.manage").to_string();
        let all_cats = i18n.t("scripts.all_categories").to_string();
        let insert_label = i18n.t("scripts.insert").to_string();
        let run_label = i18n.t("scripts.run").to_string();
        let empty_msg = i18n.t("scripts.drawer_empty").to_string();
        let params_title = i18n.t("scripts.params_title").to_string();
        let cancel_label = i18n.t("common.cancel").to_string();

        let mut categories = BTreeSet::new();
        for s in &state.scripts {
            if !s.category.trim().is_empty() {
                categories.insert(s.category.clone());
            }
        }
        let filtered: Vec<QuickScript> = state
            .scripts
            .iter()
            .filter(|s| {
                if let Some(ref cat) = self.term_scripts_category
                    && !s.category.eq_ignore_ascii_case(cat)
                {
                    return false;
                }
                if query.is_empty() {
                    return true;
                }
                s.name.to_ascii_lowercase().contains(&query)
                    || s.category.to_ascii_lowercase().contains(&query)
                    || s.body.to_ascii_lowercase().contains(&query)
            })
            .cloned()
            .collect();
        let total_count = filtered.len();
        let (icon_bg, icon_fg) = palette.tag_pair_hsla(TagColor::Lilac);

        let mut cat_strip = div().flex().flex_wrap().gap(px(5.0)).child(
            div()
                .id("term-drawer-cat-all")
                .cursor_pointer()
                .px(px(9.0))
                .py(px(3.0))
                .rounded(px(RADIUS_PILL))
                .bg(if self.term_scripts_category.is_none() {
                    rgb_hsla(palette.bg_selected)
                } else {
                    rgb_hsla(palette.bg_subtle)
                })
                .border_1()
                .border_color(if self.term_scripts_category.is_none() {
                    rgba_hsla(palette.accent_border)
                } else {
                    rgba_hsla(palette.border_subtle)
                })
                .text_size(px(12.0))
                .font_medium()
                .text_color(if self.term_scripts_category.is_none() {
                    rgb_hsla(palette.accent_text)
                } else {
                    rgb_hsla(palette.text_secondary)
                })
                .on_click(cx.listener(|this, _, _, cx| {
                    this.term_scripts_category = None;
                    cx.notify();
                }))
                .child(SharedString::from(all_cats)),
        );
        for (idx, cat) in categories.into_iter().enumerate() {
            let active = self
                .term_scripts_category
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case(&cat));
            let cat_click = cat.clone();
            cat_strip = cat_strip.child(
                div()
                    .id(("term-drawer-cat", idx))
                    .cursor_pointer()
                    .px(px(9.0))
                    .py(px(3.0))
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
                    .text_size(px(12.0))
                    .font_medium()
                    .text_color(if active {
                        rgb_hsla(palette.accent_text)
                    } else {
                        rgb_hsla(palette.text_secondary)
                    })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.term_scripts_category = Some(cat_click.clone());
                        cx.notify();
                    }))
                    .child(SharedString::from(cat)),
            );
        }

        let mut list = div()
            .id("term-scripts-drawer-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .px(px(14.0))
            .pb(px(14.0))
            .flex()
            .flex_col()
            .gap(px(8.0));

        if let Some(ref prompt) = self.term_scripts_param_prompt {
            let mut prompt_card = div()
                .p(px(12.0))
                .rounded(px(RADIUS_MD))
                .bg(rgb_hsla(palette.bg_subtle))
                .border_1()
                .border_color(rgba_hsla(palette.accent_border))
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(
                    div()
                        .text_size(px(12.5))
                        .font_semibold()
                        .text_color(rgb_hsla(palette.text_primary))
                        .child(SharedString::from(format!(
                            "{params_title}: {}",
                            prompt.script.name
                        ))),
                );
            for (name, input) in &prompt.inputs {
                prompt_card = prompt_card.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(3.0))
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb_hsla(palette.text_muted))
                                .child(SharedString::from(format!("{{{{{name}}}}}"))),
                        )
                        .child(Input::new(input)),
                );
            }
            prompt_card = prompt_card.child(
                div()
                    .flex()
                    .justify_end()
                    .gap(px(6.0))
                    .child(
                        div()
                            .id("term-drawer-param-cancel")
                            .cursor_pointer()
                            .px(px(10.0))
                            .py(px(4.5))
                            .rounded(px(RADIUS_SM))
                            .bg(rgb_hsla(palette.bg_surface))
                            .border_1()
                            .border_color(rgba_hsla(palette.border_subtle))
                            .text_xs()
                            .text_color(rgb_hsla(palette.text_secondary))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.term_scripts_param_prompt = None;
                                cx.notify();
                            }))
                            .child(SharedString::from(cancel_label)),
                    )
                    .child(
                        div()
                            .id("term-drawer-param-submit")
                            .cursor_pointer()
                            .px(px(12.0))
                            .py(px(4.5))
                            .rounded(px(RADIUS_SM))
                            .bg(rgb_hsla(palette.accent))
                            .hover(|s| s.bg(rgb_hsla(palette.accent_hover)))
                            .text_color(rgb_hsla(palette.on_accent))
                            .text_xs()
                            .font_semibold()
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.submit_drawer_script_params(window, cx);
                            }))
                            .child(SharedString::from(if prompt.execute {
                                run_label.clone()
                            } else {
                                insert_label.clone()
                            })),
                    ),
            );
            list = list.child(prompt_card);
        }

        if filtered.is_empty() {
            list = list.child(
                div()
                    .p(px(16.0))
                    .rounded(px(RADIUS_MD))
                    .bg(rgb_hsla(palette.bg_subtle))
                    .text_size(px(13.0))
                    .text_color(rgb_hsla(palette.text_muted))
                    .child(SharedString::from(empty_msg)),
            );
        } else {
            for script in filtered {
                let sid = script.id;
                let (pill_bg, pill_fg) =
                    palette.tag_pair_hsla(TagColor::for_category(&script.category));
                let s_insert = script.clone();
                let s_run = script.clone();
                list = list.child(
                    div()
                        .id(("term-drawer-script", sid.as_u128() as usize))
                        .p(px(11.0))
                        .rounded(px(RADIUS_MD))
                        .bg(rgb_hsla(palette.bg_subtle))
                        .border_1()
                        .border_color(rgba_hsla(palette.border_subtle))
                        .hover(|s| s.border_color(rgba_hsla(palette.border_strong)))
                        .flex()
                        .flex_col()
                        .gap(px(7.0))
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
                                        .text_size(px(13.5))
                                        .font_semibold()
                                        .text_color(rgb_hsla(palette.text_primary))
                                        .truncate()
                                        .child(SharedString::from(script.name)),
                                )
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .px(px(7.0))
                                        .py(px(1.5))
                                        .rounded(px(RADIUS_PILL))
                                        .bg(pill_bg)
                                        .text_color(pill_fg)
                                        .text_size(px(11.0))
                                        .font_medium()
                                        .child(SharedString::from(script.category)),
                                ),
                        )
                        .child(
                            div()
                                .px(px(8.0))
                                .py(px(5.0))
                                .rounded(px(RADIUS_SM))
                                .bg(rgba_hsla(palette.bg_inset))
                                .text_size(px(12.0))
                                .text_color(rgb_hsla(palette.text_muted))
                                .truncate()
                                .child(SharedString::from(script.body)),
                        )
                        .child(
                            div()
                                .flex()
                                .justify_end()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .id(("term-drawer-insert", sid.as_u128() as usize))
                                        .cursor_pointer()
                                        .px(px(9.0))
                                        .py(px(4.0))
                                        .rounded(px(RADIUS_SM))
                                        .bg(rgb_hsla(palette.bg_surface))
                                        .border_1()
                                        .border_color(rgba_hsla(palette.border_subtle))
                                        .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                                        .text_size(px(12.0))
                                        .font_medium()
                                        .text_color(rgb_hsla(palette.text_primary))
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.trigger_drawer_script(
                                                s_insert.clone(),
                                                false,
                                                window,
                                                cx,
                                            );
                                        }))
                                        .child(SharedString::from(insert_label.clone())),
                                )
                                .child(
                                    div()
                                        .id(("term-drawer-run", sid.as_u128() as usize))
                                        .cursor_pointer()
                                        .px(px(10.0))
                                        .py(px(4.0))
                                        .rounded(px(RADIUS_SM))
                                        .bg(rgb_hsla(palette.accent))
                                        .hover(|s| s.bg(rgb_hsla(palette.accent_hover)))
                                        .text_color(rgb_hsla(palette.on_accent))
                                        .text_size(px(12.0))
                                        .font_semibold()
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.trigger_drawer_script(
                                                s_run.clone(),
                                                true,
                                                window,
                                                cx,
                                            );
                                        }))
                                        .child(SharedString::from(run_label.clone())),
                                ),
                        ),
                );
            }
        }

        div()
            .w(px(364.0))
            .flex_shrink_0()
            .h_full()
            .bg(rgb_hsla(palette.bg_surface))
            .border_l_1()
            .border_color(rgba_hsla(palette.border_subtle))
            .flex()
            .flex_col()
            .child(
                div()
                    .px(px(14.0))
                    .py(px(12.0))
                    .border_b_1()
                    .border_color(rgba_hsla(palette.border_subtle))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .min_w_0()
                            .child(
                                div()
                                    .w(px(28.0))
                                    .h(px(28.0))
                                    .flex_shrink_0()
                                    .rounded(px(RADIUS_SM))
                                    .bg(icon_bg)
                                    .text_color(icon_fg)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(Icon::new(IconName::FileCode).w(px(15.0)).h(px(15.0))),
                            )
                            .child(
                                div()
                                    .text_size(px(14.5))
                                    .font_semibold()
                                    .text_color(rgb_hsla(palette.text_primary))
                                    .truncate()
                                    .child(SharedString::from(title)),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .px(px(7.0))
                                    .py(px(1.0))
                                    .rounded(px(RADIUS_PILL))
                                    .bg(rgb_hsla(palette.bg_subtle))
                                    .text_size(px(11.5))
                                    .text_color(rgb_hsla(palette.text_muted))
                                    .child(SharedString::from(format!("{total_count}"))),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .flex_shrink_0()
                            .child(
                                div()
                                    .id("term-drawer-manage")
                                    .cursor_pointer()
                                    .px(px(8.0))
                                    .py(px(4.0))
                                    .rounded(px(RADIUS_SM))
                                    .bg(rgb_hsla(palette.bg_subtle))
                                    .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                                    .text_size(px(12.0))
                                    .font_medium()
                                    .text_color(rgb_hsla(palette.text_secondary))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.select_vault_section(
                                            VaultSection::Scripts,
                                            window,
                                            cx,
                                        );
                                    }))
                                    .child(SharedString::from(manage_label)),
                            )
                            .child(
                                div()
                                    .id("term-drawer-close")
                                    .cursor_pointer()
                                    .p(px(5.0))
                                    .rounded(px(RADIUS_SM))
                                    .text_color(rgb_hsla(palette.text_secondary))
                                    .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.toggle_terminal_scripts_drawer(window, cx);
                                    }))
                                    .child(Icon::new(IconName::Close).w(px(14.0)).h(px(14.0))),
                            ),
                    ),
            )
            .child(
                div()
                    .px(px(14.0))
                    .pt(px(12.0))
                    .pb(px(10.0))
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        Input::new(&self.term_scripts_search_input)
                            .prefix(
                                Icon::new(IconName::Search)
                                    .w(px(14.0))
                                    .h(px(14.0))
                                    .text_color(rgb_hsla(palette.text_muted)),
                            )
                            .h(px(34.0)),
                    )
                    .child(cat_strip),
            )
            .child(list)
    }

    fn render_new_tab_menu(
        &self,
        window: &Window,
        palette: WarmPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let state = self.app_state.read(cx);
        let i18n = state.i18n;
        let local_section = i18n.t("chrome.new_tab_menu.local_section").to_string();
        let local_label = i18n.t("chrome.new_local_tab").to_string();
        let local_desc = i18n.t("chrome.new_tab_menu.local_desc").to_string();
        #[cfg(target_os = "windows")]
        let admin_label = i18n.t("chrome.new_admin_tab").to_string();
        #[cfg(target_os = "windows")]
        let admin_desc = i18n.t("chrome.new_tab_menu.admin_desc").to_string();
        let wsl_default_badge = i18n.t("chrome.new_tab_menu.wsl_default_badge").to_string();
        let wsl_distros = state.wsl_distros.clone();
        let hosts_section = i18n.t("chrome.new_tab_menu.hosts_section").to_string();
        let no_hosts_text = i18n.t("chrome.new_tab_menu.no_hosts").to_string();
        let no_match_text = i18n.t("chrome.new_tab_menu.no_match").to_string();
        let add_host_label = i18n.t("chrome.new_tab_menu.add_host").to_string();

        let query = self
            .new_tab_menu_search_input
            .read(cx)
            .value()
            .trim()
            .to_ascii_lowercase();
        let total_hosts = state.hosts.len();
        let show_search = total_hosts > 5;
        let filtered_hosts: Vec<(HostProfile, bool)> = state
            .hosts
            .iter()
            .filter(|h| {
                if query.is_empty() {
                    return true;
                }
                h.name.to_ascii_lowercase().contains(&query)
                    || h.hostname.to_ascii_lowercase().contains(&query)
                    || h.username.to_ascii_lowercase().contains(&query)
            })
            .map(|h| {
                let online = state.get_live_ssh_session(h.id).is_some();
                (h.clone(), online)
            })
            .collect();

        let popover_w = 316.0_f32;
        let viewport_w = f32::from(window.viewport_size().width);
        let btn_bounds = self.new_tab_btn_bounds.get();
        let anchor_x = if f32::from(btn_bounds.size.width) > 0.0 {
            f32::from(btn_bounds.origin.x)
        } else {
            190.0
        };
        let left = anchor_x.clamp(12.0, (viewport_w - popover_w - 12.0).max(12.0));
        let top = if f32::from(btn_bounds.size.height) > 0.0 {
            f32::from(btn_bounds.bottom()) + 6.0
        } else {
            f32::from(WarmPalette::titlebar_height()) + 6.0
        };

        let (local_bg, local_fg) = palette.tag_pair_hsla(TagColor::Sand);
        #[cfg(target_os = "windows")]
        let (admin_bg, admin_fg) = palette.tag_pair_hsla(TagColor::Peach);
        let (wsl_bg, wsl_fg) = palette.tag_pair_hsla(TagColor::Sage);
        let local_shortcut_label = state.settings.shortcut_label(ShortcutAction::NewLocalTab);
        #[cfg(target_os = "windows")]
        let admin_shortcut_label = state.settings.shortcut_label(ShortcutAction::NewAdminTab);
        let wsl_shortcut_label = state.settings.shortcut_label(ShortcutAction::NewWslTab);

        let local_group = div()
            .px(px(6.0))
            .pt(px(8.0))
            .pb(px(6.0))
            .flex()
            .flex_col()
            .gap(px(2.0))
            .child(
                div()
                    .px(px(8.0))
                    .pb(px(4.0))
                    .text_size(px(11.5))
                    .font_semibold()
                    .text_color(rgb_hsla(palette.text_muted))
                    .child(SharedString::from(local_section)),
            )
            .child(
                div()
                    .id("new-tab-item-local")
                    .cursor_pointer()
                    .px(px(8.0))
                    .py(px(7.0))
                    .rounded(px(RADIUS_MD))
                    .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
                    .active(|s| s.bg(rgba_hsla(palette.bg_press)))
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_local_terminal(window, cx);
                        cx.stop_propagation();
                    }))
                    .child(
                        div()
                            .w(px(30.0))
                            .h(px(30.0))
                            .flex_shrink_0()
                            .rounded(px(RADIUS_SM))
                            .bg(local_bg)
                            .text_color(local_fg)
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(Icon::new(IconName::SquareTerminal).w(px(15.0)).h(px(15.0))),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(1.0))
                            .child(
                                div()
                                    .text_size(px(13.5))
                                    .font_medium()
                                    .text_color(rgb_hsla(palette.text_primary))
                                    .truncate()
                                    .child(SharedString::from(local_label)),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(rgb_hsla(palette.text_muted))
                                    .truncate()
                                    .child(SharedString::from(local_desc)),
                            ),
                    )
                    .children(local_shortcut_label.map(|label| {
                        div()
                            .flex_shrink_0()
                            .px(px(6.0))
                            .py(px(2.0))
                            .rounded(px(RADIUS_SM))
                            .bg(rgb_hsla(palette.bg_subtle))
                            .border_1()
                            .border_color(rgba_hsla(palette.border_subtle))
                            .text_size(px(11.0))
                            .text_color(rgb_hsla(palette.text_muted))
                            .child(SharedString::from(label))
                    })),
            );

        #[cfg(target_os = "windows")]
        let local_group = local_group.child(
            div()
                .id("new-tab-item-admin")
                .cursor_pointer()
                .px(px(8.0))
                .py(px(7.0))
                .rounded(px(RADIUS_MD))
                .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
                .active(|s| s.bg(rgba_hsla(palette.bg_press)))
                .flex()
                .items_center()
                .gap(px(10.0))
                .on_click(cx.listener(|this, _, window, cx| {
                    this.open_admin_local_terminal(window, cx);
                    cx.stop_propagation();
                }))
                .child(
                    div()
                        .w(px(30.0))
                        .h(px(30.0))
                        .flex_shrink_0()
                        .rounded(px(RADIUS_SM))
                        .bg(admin_bg)
                        .text_color(admin_fg)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(Icon::new(IconName::Shield).w(px(15.0)).h(px(15.0))),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(1.0))
                        .child(
                            div()
                                .text_size(px(13.5))
                                .font_medium()
                                .text_color(rgb_hsla(palette.text_primary))
                                .truncate()
                                .child(SharedString::from(admin_label)),
                        )
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(rgb_hsla(palette.text_muted))
                                .truncate()
                                .child(SharedString::from(admin_desc)),
                        ),
                )
                .children(admin_shortcut_label.map(|label| {
                    div()
                        .flex_shrink_0()
                        .px(px(6.0))
                        .py(px(2.0))
                        .rounded(px(RADIUS_SM))
                        .bg(rgb_hsla(palette.bg_subtle))
                        .border_1()
                        .border_color(rgba_hsla(palette.border_subtle))
                        .text_size(px(11.0))
                        .text_color(rgb_hsla(palette.text_muted))
                        .child(SharedString::from(label))
                })),
        );

        let mut local_group = local_group;
        for (idx, distro) in wsl_distros.iter().enumerate() {
            let distro_name = distro.name.clone();
            let os = infer_wsl_host_os(&distro_name);
            let title = format!("WSL ({distro_name})");
            let subtitle = if distro.is_default {
                format!("WSL {} ({})", distro.version, wsl_default_badge)
            } else {
                format!("WSL {}", distro.version)
            };
            let show_shortcut = distro.is_default || idx == 0;
            let distro_for_click = distro_name.clone();

            local_group = local_group.child(
                div()
                    .id(("new-tab-item-wsl", idx))
                    .cursor_pointer()
                    .px(px(8.0))
                    .py(px(7.0))
                    .rounded(px(RADIUS_MD))
                    .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
                    .active(|s| s.bg(rgba_hsla(palette.bg_press)))
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.open_wsl_terminal(Some(distro_for_click.clone()), window, cx);
                        cx.stop_propagation();
                    }))
                    .child(
                        div()
                            .w(px(30.0))
                            .h(px(30.0))
                            .flex_shrink_0()
                            .rounded(px(RADIUS_SM))
                            .bg(wsl_bg)
                            .text_color(wsl_fg)
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(render_os_icon(os, IconName::SquareTerminal, 15.0, wsl_fg)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(1.0))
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
                                    .text_size(px(11.5))
                                    .text_color(rgb_hsla(palette.text_muted))
                                    .truncate()
                                    .child(SharedString::from(subtitle)),
                            ),
                    )
                    .children(
                        show_shortcut
                            .then(|| wsl_shortcut_label.clone())
                            .flatten()
                            .map(|label| {
                                div()
                                    .flex_shrink_0()
                                    .px(px(6.0))
                                    .py(px(2.0))
                                    .rounded(px(RADIUS_SM))
                                    .bg(rgb_hsla(palette.bg_subtle))
                                    .border_1()
                                    .border_color(rgba_hsla(palette.border_subtle))
                                    .text_size(px(11.0))
                                    .text_color(rgb_hsla(palette.text_muted))
                                    .child(SharedString::from(label))
                            }),
                    ),
            );
        }

        let mut hosts_list = div()
            .id("new-tab-menu-hosts-scroll")
            .max_h(px(284.0))
            .pb(px(4.0))
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap(px(2.0));

        if total_hosts == 0 {
            hosts_list = hosts_list.child(
                div()
                    .px(px(10.0))
                    .py(px(14.0))
                    .text_size(px(12.5))
                    .text_color(rgb_hsla(palette.text_muted))
                    .child(SharedString::from(no_hosts_text)),
            );
        } else if filtered_hosts.is_empty() {
            hosts_list = hosts_list.child(
                div()
                    .px(px(10.0))
                    .py(px(14.0))
                    .text_size(px(12.5))
                    .text_color(rgb_hsla(palette.text_muted))
                    .child(SharedString::from(no_match_text)),
            );
        } else {
            for (host, online) in filtered_hosts {
                let hid = host.id;
                let (tile_bg, tile_fg) = palette.tag_pair_hsla(host.tag_color);
                let endpoint = if host.port == 22 {
                    format!("{}@{}", host.username, host.hostname)
                } else {
                    format!("{}@{}:{}", host.username, host.hostname, host.port)
                };
                let host_name = host.name.clone();
                let host_os = host.os;
                let host_for_click = host;
                hosts_list = hosts_list.child(
                    div()
                        .id(("new-tab-host", hid.as_u128() as usize))
                        .cursor_pointer()
                        .px(px(8.0))
                        .py(px(6.5))
                        .rounded(px(RADIUS_MD))
                        .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
                        .active(|s| s.bg(rgba_hsla(palette.bg_press)))
                        .flex()
                        .items_center()
                        .gap(px(10.0))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.connect_host(host_for_click.clone(), window, cx);
                            cx.stop_propagation();
                        }))
                        .child(
                            div()
                                .w(px(30.0))
                                .h(px(30.0))
                                .flex_shrink_0()
                                .rounded(px(RADIUS_SM))
                                .bg(tile_bg)
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(render_os_icon(host_os, IconName::Server, 15.0, tile_fg)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .gap(px(1.0))
                                .child(
                                    div()
                                        .text_size(px(13.5))
                                        .font_medium()
                                        .text_color(rgb_hsla(palette.text_primary))
                                        .truncate()
                                        .child(SharedString::from(host_name)),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(rgb_hsla(palette.text_muted))
                                        .truncate()
                                        .child(SharedString::from(endpoint)),
                                ),
                        )
                        .children(online.then(|| {
                            div()
                                .w(px(7.0))
                                .h(px(7.0))
                                .flex_shrink_0()
                                .rounded(px(RADIUS_PILL))
                                .bg(rgb_hsla(palette.ok))
                        })),
                );
            }
        }

        let mut hosts_group = div()
            .px(px(6.0))
            .py(px(6.0))
            .flex()
            .flex_col()
            .gap(px(4.0))
            .child(
                div()
                    .px(px(8.0))
                    .py(px(2.0))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(11.5))
                            .font_semibold()
                            .text_color(rgb_hsla(palette.text_muted))
                            .child(SharedString::from(hosts_section)),
                    )
                    .child(
                        div()
                            .px(px(6.0))
                            .py(px(1.0))
                            .rounded(px(RADIUS_PILL))
                            .bg(rgb_hsla(palette.bg_subtle))
                            .text_size(px(11.0))
                            .text_color(rgb_hsla(palette.text_muted))
                            .child(SharedString::from(format!("{total_hosts}"))),
                    ),
            );

        if show_search {
            hosts_group = hosts_group.child(
                div().px(px(4.0)).pb(px(2.0)).child(
                    Input::new(&self.new_tab_menu_search_input)
                        .prefix(
                            Icon::new(IconName::Search)
                                .w(px(13.5))
                                .h(px(13.5))
                                .text_color(rgb_hsla(palette.text_muted)),
                        )
                        .h(px(32.0)),
                ),
            );
        }

        hosts_group = hosts_group.child(hosts_list);

        div()
            .id("new-tab-menu-backdrop")
            .absolute()
            .inset_0()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    this.close_new_tab_menu(window, cx);
                }),
            )
            .child(
                div()
                    .id("new-tab-menu-popover")
                    .absolute()
                    .top(px(top))
                    .left(px(left))
                    .w(px(popover_w))
                    .rounded(px(RADIUS_XL))
                    .bg(rgb_hsla(palette.bg_elevated))
                    .border_1()
                    .border_color(rgba_hsla(palette.border_strong))
                    .shadow(palette.popover_shadow())
                    .flex()
                    .flex_col()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(local_group)
                    .child(
                        div()
                            .h(px(1.0))
                            .mx(px(10.0))
                            .bg(rgba_hsla(palette.border_subtle)),
                    )
                    .child(hosts_group)
                    .child(
                        div()
                            .border_t_1()
                            .border_color(rgba_hsla(palette.border_subtle))
                            .p(px(6.0))
                            .child(
                                div()
                                    .id("new-tab-menu-add-host")
                                    .cursor_pointer()
                                    .px(px(8.0))
                                    .py(px(7.0))
                                    .rounded(px(RADIUS_MD))
                                    .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
                                    .active(|s| s.bg(rgba_hsla(palette.bg_press)))
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .text_size(px(13.0))
                                    .font_medium()
                                    .text_color(rgb_hsla(palette.accent_text))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.open_host_editor(None, window, cx);
                                        cx.stop_propagation();
                                    }))
                                    .child(Icon::new(IconName::Plus).w(px(14.0)).h(px(14.0)))
                                    .child(SharedString::from(add_host_label)),
                            ),
                    ),
            )
    }
}

impl Focusable for WorkspaceView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for WorkspaceView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let system_dark = matches!(
            window.appearance(),
            gpui_kit::WindowAppearance::Dark | gpui_kit::WindowAppearance::VibrantDark
        );
        let palette = self.app_state.read(cx).palette(system_dark);

        let mut root = div()
            .id("workspace-root")
            .relative()
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb_hsla(palette.bg_canvas))
            .text_color(rgb_hsla(palette.text_primary))
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::handle_global_key))
            .child(render_titlebar(self, window, palette, cx));

        match self.active_tab {
            TopTab::Vaults => {
                root = root.child(render_vaults_view(self, window, palette, cx));
            }
            TopTab::Sftp => {
                root = root.child(
                    div()
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .bg(rgb_hsla(palette.bg_canvas))
                        .child(self.sftp_panel.clone()),
                );
            }
            TopTab::Terminal(tab_id) => {
                if let Some(tab_idx) = self.terminal_tabs.iter().position(|t| t.id == tab_id) {
                    let live_panes: Vec<Entity<TerminalView>> = self.terminal_tabs[tab_idx]
                        .panes
                        .iter()
                        .filter_map(WeakEntity::upgrade)
                        .collect();
                    let status = self.render_status_bar(&self.terminal_tabs[tab_idx], palette, cx);
                    // Render a single-pane terminal directly to avoid any redundant nested tab bar;
                    // switch seamlessly to DockArea when split into 2+ panes.
                    let terminal_body = if live_panes.len() == 1 {
                        live_panes[0].clone().into_any_element()
                    } else {
                        self.terminal_tabs[tab_idx]
                            .dock_area
                            .clone()
                            .into_any_element()
                    };
                    let mut body_row = div()
                        .flex()
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .bg(rgb_hsla(palette.bg_canvas))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .min_h_0()
                                .h_full()
                                .child(terminal_body),
                        );
                    if self.term_scripts_drawer_open {
                        body_row = body_row.child(self.render_terminal_scripts_drawer(palette, cx));
                    }
                    root = root.child(body_row).child(status);
                } else {
                    root = root.child(render_vaults_view(self, window, palette, cx));
                }
            }
        }

        if self.new_tab_menu_open {
            root = root.child(self.render_new_tab_menu(window, palette, cx));
        }

        if let Some(modal) = render_active_modal(self, palette, cx) {
            root = root.child(modal);
        }

        if let Some(ref toast) = self.toast_message {
            root = root.child(
                div()
                    .absolute()
                    .bottom(px(36.0))
                    .left_0()
                    .w_full()
                    .flex()
                    .justify_center()
                    .child(
                        div()
                            .max_w(px(640.0))
                            .px(px(16.0))
                            .py(px(9.0))
                            .rounded(px(RADIUS_MD))
                            .bg(rgb_hsla(palette.toast_bg))
                            .text_color(rgb_hsla(palette.toast_fg))
                            .shadow(palette.popover_shadow())
                            .text_size(px(13.5))
                            .truncate()
                            .child(SharedString::from(toast.clone())),
                    ),
            );
        }

        root
    }
}

#[cfg(target_os = "windows")]
fn bring_window_to_front(window: &mut Window, cx: &mut App) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        IsIconic, SW_RESTORE, SetForegroundWindow, ShowWindowAsync,
    };

    if let Ok(handle) = HasWindowHandle::window_handle(window)
        && let RawWindowHandle::Win32(win32) = handle.as_raw()
    {
        let hwnd = win32.hwnd.get() as *mut std::ffi::c_void;
        unsafe {
            if IsIconic(hwnd) != 0 {
                let _ = ShowWindowAsync(hwnd, SW_RESTORE);
            }
            let _ = SetForegroundWindow(hwnd);
        }
    }
    window.activate_window();
    cx.activate(true);
}

#[cfg(not(target_os = "windows"))]
fn bring_window_to_front(window: &mut Window, cx: &mut App) {
    window.activate_window();
    cx.activate(true);
}

fn format_duplicated_tab_toast(fallback: &str, prefix: &str, cwd: Option<&str>) -> String {
    let Some(cwd) = cwd.map(str::trim).filter(|s| !s.is_empty()) else {
        return fallback.to_string();
    };
    let display = compact_cwd_display(cwd, 56);
    if prefix.ends_with(':') {
        format!("{prefix} {display}")
    } else {
        format!("{prefix}{display}")
    }
}

#[cfg(test)]
mod tests {
    use super::format_duplicated_tab_toast;

    #[test]
    fn formats_duplicated_tab_toast_for_ascii_cjk_and_missing_cwd() {
        assert_eq!(
            format_duplicated_tab_toast("Duplicated tab", "Duplicated tab:", None),
            "Duplicated tab"
        );
        assert_eq!(
            format_duplicated_tab_toast(
                "Duplicated tab",
                "Duplicated tab:",
                Some("/Users/dev/project")
            ),
            "Duplicated tab: /Users/dev/project"
        );
        assert_eq!(
            format_duplicated_tab_toast("Dup", "Dup\u{ff1a}", Some("/Users/dev/project")),
            "Dup\u{ff1a}/Users/dev/project"
        );

        let long_path = "/Users/developer/workspace/organization/very-long-repository-name/crates/terratty-app/src";
        let rendered =
            format_duplicated_tab_toast("Duplicated tab", "Duplicated tab:", Some(long_path));
        assert!(rendered.starts_with("Duplicated tab: ..."));
        assert!(rendered.ends_with("terratty-app/src"));
    }
}
