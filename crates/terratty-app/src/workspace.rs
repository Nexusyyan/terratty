use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use gpui_kit::assets::IconName;
use gpui_kit::base::StyledExt;
use gpui_kit::component::Icon;
use gpui_kit::component::dock::{
    DockArea, DockLayout, DockPlacement, DockSkin, PanelHandle, PanelStyle,
};
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::{
    App, AppContext, Context, Entity, FocusHandle, Focusable, InteractiveElement, IntoElement,
    KeyDownEvent, ParentElement, Render, SharedString, StatefulInteractiveElement, Styled,
    Subscription, Task, WeakEntity, Window, div, img, px,
};
use terratty_core::{HostProfile, Locale, SecretString, SharedRuntime, TagColor, ThemeMode};
use terratty_ssh::HostKeyDecision;
use uuid::Uuid;

use crate::assets::brand_logo_image;
use crate::chrome::render_titlebar;
use crate::forward_view::{ForwardPanel, ForwardPanelEvent};
use crate::modals::{
    ActiveModal, CommandPaletteModal, HostEditorModal, HostKeyVerifyModal, PassphraseModal,
    RemoteQuickEditModal, SettingsModal, SshImportModal, render_active_modal,
};
use crate::monitor_view::MonitorPanel;
use crate::scripts_view::{ScriptDispatchEvent, ScriptsPanel};
use crate::sftp_view::{SftpPanel, SftpPanelEvent};
use crate::sidebar::render_sidebar;
use crate::state::{AppState, SshUiPrompt, StartupPanel};
use crate::terminal_view::{TerminalView, TerminalViewEvent};
use crate::theme::{
    RADIUS_CARD, RADIUS_LG, RADIUS_MD, RADIUS_PILL, RADIUS_SM, WarmPalette, apply_warm_theme,
    rgb_hsla, rgba_hsla,
};

/// Main desktop workspace shell composing TitleBar, Host Vault Sidebar, `DockArea`,
/// Welcome empty state, floating modals, and warm inverted toast notifications.
pub struct WorkspaceView {
    pub app_state: Entity<AppState>,
    pub dock_area: Entity<DockArea>,
    _dock_skin: Rc<DockSkin>,
    pub sidebar_search_input: Entity<InputState>,
    pub selected_tag_filter: Option<TagColor>,
    pub selected_host_id: Option<Uuid>,
    pub sftp_open: bool,
    pub forwards_open: bool,
    pub scripts_open: bool,
    pub monitor_open: bool,
    pub active_modal: Option<ActiveModal>,
    pub toast_message: Option<String>,
    pending_prompts: VecDeque<SshUiPrompt>,
    focus_handle: FocusHandle,
    terminal_panes: Vec<WeakEntity<TerminalView>>,
    sftp_panel: Entity<SftpPanel>,
    forward_panel: Entity<ForwardPanel>,
    scripts_panel: Entity<ScriptsPanel>,
    monitor_panel: Entity<MonitorPanel>,
    _rss_task: Task<()>,
    _prompt_tasks: Vec<Task<()>>,
    _subscriptions: Vec<Subscription>,
}

impl WorkspaceView {
    pub fn new(app_state: Entity<AppState>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let (dock_area, dock_skin) = DockSkin::dock_area("main_workspace", Some(1), window, cx);
        dock_skin.set_panel_style(PanelStyle::TabBar, cx);
        dock_skin.set_close_button_visible(true, cx);
        dock_skin.set_collapsed_tab_bar_visible(false, cx);

        let search_placeholder = app_state
            .read(cx)
            .i18n
            .t("sidebar.search_placeholder")
            .to_string();
        let sidebar_search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder(search_placeholder));
        let search_sub = cx.subscribe_in(
            &sidebar_search_input,
            window,
            |_this, _input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            },
        );

        let sftp_panel = cx.new(|cx| SftpPanel::new(app_state.clone(), window, cx));
        let forward_panel = cx.new(|cx| ForwardPanel::new(app_state.clone(), cx));
        let scripts_panel = cx.new(|cx| ScriptsPanel::new(app_state.clone(), window, cx));
        let monitor_panel = cx.new(|cx| MonitorPanel::new(app_state.clone(), cx));

        let scripts_sub = cx.subscribe(
            &scripts_panel,
            |this, _panel, event: &ScriptDispatchEvent, cx| {
                this.dispatch_script(event, cx);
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
                    cx.notify();
                }
                SftpPanelEvent::Toast(msg) => {
                    this.show_toast(msg.clone(), cx);
                }
            },
        );
        let forward_sub = cx.subscribe(
            &forward_panel,
            |this, _panel, event: &ForwardPanelEvent, cx| match event {
                ForwardPanelEvent::SessionConnected => {
                    this.monitor_panel
                        .update(cx, |m, cx| m.sync_active_session(cx));
                    cx.notify();
                }
                ForwardPanelEvent::Toast(msg) => {
                    this.show_toast(msg.clone(), cx);
                }
            },
        );

        // Strictly forward window focus/blur into MonitorPanel and ForwardPanel (zero idle wakeups).
        let activation_sub = cx.observe_window_activation(window, |this, window, cx| {
            let focused = window.is_window_active();
            this.monitor_panel
                .update(cx, |m, cx| m.set_window_focused(focused, cx));
            this.forward_panel
                .update(cx, |f, cx| f.set_window_focused(focused, cx));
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

        // Initial post-Metal-init RSS refresh (~1.2s) unconditionally so the titlebar badge
        // reflects true memory immediately, then low-cadence (3s) updates only while active.
        let rss_task = cx.spawn_in(window, async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(1200))
                .await;
            let ok = this
                .update(cx, |view, cx| {
                    view.app_state.update(cx, |st, _| st.refresh_memory());
                    cx.notify();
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
                            view.app_state.update(cx, |st, _| st.refresh_memory());
                            cx.notify();
                        }
                    })
                    .is_ok();
                if !ok {
                    break;
                }
            }
        });

        let (demo_workspace, startup_panel) = {
            app_state.update(cx, |st, _| st.refresh_memory());
            let st = app_state.read(cx);
            (st.demo_workspace, st.startup_panel)
        };
        let mut view = Self {
            app_state,
            dock_area,
            _dock_skin: dock_skin,
            sidebar_search_input,
            selected_tag_filter: None,
            selected_host_id: None,
            sftp_open: false,
            forwards_open: false,
            scripts_open: false,
            monitor_open: false,
            active_modal: None,
            toast_message: None,
            pending_prompts: VecDeque::new(),
            focus_handle: cx.focus_handle(),
            terminal_panes: Vec::new(),
            sftp_panel,
            forward_panel,
            scripts_panel,
            monitor_panel,
            _rss_task: rss_task,
            _prompt_tasks: prompt_tasks,
            _subscriptions: vec![
                search_sub,
                scripts_sub,
                sftp_sub,
                forward_sub,
                activation_sub,
            ],
        };

        if demo_workspace {
            view.open_local_terminal(window, cx);
        }
        if let Some(panel) = startup_panel {
            view.open_startup_panel(panel, window, cx);
        }

        view
    }

    fn open_startup_panel(
        &mut self,
        panel: StartupPanel,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match panel {
            StartupPanel::Sftp => {
                if !self.sftp_open {
                    self.toggle_sftp_panel(window, cx);
                }
            }
            StartupPanel::Forwards => {
                if !self.forwards_open {
                    self.toggle_forwards_panel(window, cx);
                }
            }
            StartupPanel::Scripts => {
                if !self.scripts_open {
                    self.toggle_scripts_panel(window, cx);
                }
            }
            StartupPanel::Monitor => {
                if !self.monitor_open {
                    self.toggle_monitor_panel(window, cx);
                }
            }
            StartupPanel::Settings => self.open_settings_modal(window, cx),
            StartupPanel::Palette => self.open_command_palette(window, cx),
        }
    }

    pub fn open_local_terminal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let term = cx.new(|cx| TerminalView::new_local(self.app_state.clone(), window, cx));
        self.mount_terminal_panel(term, window, cx);
    }

    /// Connect to a saved or quick-connect SSH host using live multiplexed `terratty-ssh`.
    pub fn connect_host(&mut self, host: HostProfile, window: &mut Window, cx: &mut Context<Self>) {
        let term = cx.new(|cx| TerminalView::new_ssh(host, self.app_state.clone(), window, cx));
        let term_sub = cx.subscribe_in(
            &term,
            window,
            |this, _pane, event: &TerminalViewEvent, window, cx| match event {
                TerminalViewEvent::Connected | TerminalViewEvent::Focused => {
                    this.monitor_panel
                        .update(cx, |m, cx| m.sync_active_session(cx));
                    if this.sftp_open {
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
            },
        );
        self._subscriptions.push(term_sub);
        self.mount_terminal_panel(term, window, cx);
    }

    /// Open the SFTP bottom drawer and immediately attach/connect to the selected vault host.
    pub fn open_sftp_for_host(
        &mut self,
        host_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.sftp_open {
            self.toggle_sftp_panel(window, cx);
        }
        self.sftp_panel
            .update(cx, |sftp, cx| sftp.connect_host(host_id, window, cx));
        cx.notify();
    }

    fn mount_terminal_panel(
        &mut self,
        term: Entity<TerminalView>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.prune_closed_terminals();
        self.terminal_panes.push(term.downgrade());
        let handle: Arc<dyn gpui_kit::component::dock::BasePanelView> =
            Arc::new(PanelHandle::new(term.clone()));

        let center_empty = self.dock_area.read(cx).is_empty(DockPlacement::Center, cx);
        self.dock_area.update(cx, |area, cx| {
            if center_empty {
                let layout = DockLayout::tabs().panel_view(handle, cx);
                area.set_center(layout, window, cx);
            } else {
                area.add_panel_view(handle, DockPlacement::Center, None, window, cx);
            }
        });
        let focus = term.read(cx).focus_handle(cx);
        window.focus(&focus, cx);
        cx.notify();
    }

    pub fn split_active_horizontal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.split_workspace(true, window, cx);
    }

    pub fn split_active_vertical(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.split_workspace(false, window, cx);
    }

    fn split_workspace(&mut self, horizontal: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.prune_closed_terminals();
        let new_term = cx.new(|cx| TerminalView::new_local(self.app_state.clone(), window, cx));
        let existing_live: Vec<Entity<TerminalView>> = self
            .terminal_panes
            .iter()
            .filter_map(WeakEntity::upgrade)
            .collect();
        self.terminal_panes.push(new_term.downgrade());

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
            self.dock_area.update(cx, |area, cx| {
                area.set_center(layout, window, cx);
            });
        } else {
            self.dock_area.update(cx, |area, cx| {
                let layout = DockLayout::tabs().panel_view(new_handle, cx);
                area.set_center(layout, window, cx);
            });
        }

        let focus = new_term.read(cx).focus_handle(cx);
        window.focus(&focus, cx);
        cx.notify();
    }

    pub fn toggle_sidebar(&mut self, cx: &mut Context<Self>) {
        self.app_state.update(cx, |st, _| {
            st.settings.sidebar_collapsed = !st.settings.sidebar_collapsed;
            let _ = st.save_settings();
        });
        cx.notify();
    }

    pub fn toggle_sftp_panel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.sftp_open = !self.sftp_open;
        if self.sftp_open {
            let handle: Arc<dyn gpui_kit::component::dock::BasePanelView> =
                Arc::new(PanelHandle::new(self.sftp_panel.clone()));
            self.dock_area.update(cx, |area, cx| {
                let layout = DockLayout::tabs().panel_view(handle, cx);
                area.set_dock(DockPlacement::Bottom, layout, window, cx);
                area.set_dock_size(DockPlacement::Bottom, px(320.0), window, cx);
            });
            self.sftp_panel
                .update(cx, |sftp, cx| sftp.sync_from_active_session(window, cx));
        } else {
            self.dock_area.update(cx, |area, cx| {
                area.remove_dock(DockPlacement::Bottom, window, cx);
            });
        }
        cx.notify();
    }

    pub fn toggle_forwards_panel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.forwards_open = !self.forwards_open;
        let open = self.forwards_open;
        self.forward_panel
            .update(cx, |f, cx| f.set_drawer_open(open, cx));
        self.sync_right_dock(window, cx);
        cx.notify();
    }

    pub fn toggle_scripts_panel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.scripts_open = !self.scripts_open;
        self.sync_right_dock(window, cx);
        cx.notify();
    }

    pub fn toggle_monitor_panel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.monitor_open = !self.monitor_open;
        let open = self.monitor_open;
        self.monitor_panel
            .update(cx, |m, cx| m.set_drawer_open(open, cx));
        self.sync_right_dock(window, cx);
        cx.notify();
    }

    fn sync_right_dock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let mut tabs = DockLayout::tabs();
        let mut count = 0usize;
        if self.monitor_open {
            let h: Arc<dyn gpui_kit::component::dock::BasePanelView> =
                Arc::new(PanelHandle::new(self.monitor_panel.clone()));
            tabs = tabs.panel_view(h, cx);
            count += 1;
        }
        if self.scripts_open {
            let h: Arc<dyn gpui_kit::component::dock::BasePanelView> =
                Arc::new(PanelHandle::new(self.scripts_panel.clone()));
            tabs = tabs.panel_view(h, cx);
            count += 1;
        }
        if self.forwards_open {
            let h: Arc<dyn gpui_kit::component::dock::BasePanelView> =
                Arc::new(PanelHandle::new(self.forward_panel.clone()));
            tabs = tabs.panel_view(h, cx);
            count += 1;
        }

        self.dock_area.update(cx, |area, cx| {
            if count == 0 {
                area.remove_dock(DockPlacement::Right, window, cx);
            } else {
                area.set_dock(
                    DockPlacement::Right,
                    tabs.active_index(count - 1),
                    window,
                    cx,
                );
                area.set_dock_size(DockPlacement::Right, px(360.0), window, cx);
            }
        });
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
        self.app_state.update(cx, |st, _| {
            st.settings.theme = mode;
            let _ = st.save_settings();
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
        self.app_state.update(cx, |st, _| {
            st.settings.locale = locale;
            let _ = st.save_settings();
        });
        cx.notify();
    }

    pub fn open_command_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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
            self.app_state.update(cx, |st, _| {
                if let Some((key, secret)) = secret_opt {
                    let _ = st.secrets.set_secret(&key, &secret);
                }
                let _ = st.upsert_host(profile);
            });
            self.active_modal = None;
            cx.notify();
        }
    }

    pub fn delete_host(&mut self, id: Uuid, cx: &mut Context<Self>) {
        self.app_state.update(cx, |st, _| {
            let _ = st.delete_host(id);
        });
        if self.selected_host_id == Some(id) {
            self.selected_host_id = None;
        }
        cx.notify();
    }

    pub fn open_ssh_import_modal(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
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
                let host_id = entry.profile.id;
                if st.upsert_host(entry.profile).is_ok() {
                    imported_count += 1;
                    for fwd in entry.forwards {
                        let _ = st.upsert_forward(fwd.into_rule(host_id));
                    }
                }
            }
        });
        self.show_toast(format!("Imported {imported_count} SSH host(s)"), cx);
    }

    pub fn open_settings_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let modal = SettingsModal::new(&self.app_state, window, cx);
        self.active_modal = Some(ActiveModal::Settings(modal));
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
            .unwrap_or(13.5)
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
            st.reload_all()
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

    fn dispatch_script(&mut self, event: &ScriptDispatchEvent, cx: &mut Context<Self>) {
        self.prune_closed_terminals();
        let live: Vec<Entity<TerminalView>> = self
            .terminal_panes
            .iter()
            .filter_map(WeakEntity::upgrade)
            .collect();
        if live.is_empty() {
            self.show_toast("Open a terminal tab first".to_string(), cx);
            return;
        }
        if event.broadcast {
            for pane in live {
                pane.update(cx, |view, cx| {
                    view.send_text(&event.command, event.execute, cx);
                });
            }
            self.show_toast("Broadcasted script to all active panes".to_string(), cx);
        } else if let Some(target) = live.last() {
            target.update(cx, |view, cx| {
                view.send_text(&event.command, event.execute, cx);
            });
        }
    }

    fn prune_closed_terminals(&mut self) {
        self.terminal_panes.retain(|weak| weak.upgrade().is_some());
    }

    fn show_toast(&mut self, msg: String, cx: &mut Context<Self>) {
        self.toast_message = Some(msg);
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(3)).await;
            let _ = this.update(cx, |view, cx| {
                view.toast_message = None;
                cx.notify();
            });
        })
        .detach();
    }

    fn handle_global_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let ks = &event.keystroke;
        let cmd = if cfg!(target_os = "macos") {
            ks.modifiers.platform
        } else {
            ks.modifiers.control
        };

        if ks.key == "escape" && self.active_modal.is_some() {
            self.dismiss_active_modal(window, cx);
            cx.stop_propagation();
            return;
        }
        if cmd && ks.key.eq_ignore_ascii_case("k") {
            self.open_command_palette(window, cx);
            cx.stop_propagation();
            return;
        }
        if cmd && ks.key.eq_ignore_ascii_case("t") {
            self.open_local_terminal(window, cx);
            cx.stop_propagation();
            return;
        }
        if cmd && ks.key.eq_ignore_ascii_case("b") {
            self.toggle_sidebar(cx);
            cx.stop_propagation();
            return;
        }
        if cmd && ks.key.eq_ignore_ascii_case("n") {
            self.open_host_editor(None, window, cx);
            cx.stop_propagation();
            return;
        }
        if cmd && ks.key.eq_ignore_ascii_case("i") {
            self.open_ssh_import_modal(window, cx);
            cx.stop_propagation();
            return;
        }
        if cmd && ks.key == "," {
            self.open_settings_modal(window, cx);
            cx.stop_propagation();
        }
    }

    fn render_status_bar(&self, palette: WarmPalette, cx: &mut Context<Self>) -> impl IntoElement {
        let i18n = self.app_state.read(cx).i18n;
        let live_panes: Vec<Entity<TerminalView>> = self
            .terminal_panes
            .iter()
            .filter_map(WeakEntity::upgrade)
            .collect();
        let pane_count = live_panes.len();
        let (session_label, (cols, rows), is_live) = live_panes
            .last()
            .map(|p| p.read(cx).status_summary())
            .unwrap_or_else(|| (i18n.t("app.name").to_string(), (0, 0), false));

        let pane_word = if pane_count == 1 {
            i18n.t("status.pane")
        } else {
            i18n.t("status.panes")
        };
        let find_hint = i18n.t("status.search_hint").to_string();
        let quick_label = i18n.t("chrome.quick_connect").to_string();
        let mod_key = if cfg!(target_os = "macos") {
            "Cmd"
        } else {
            "Ctrl"
        };

        let dot_color = if is_live {
            rgb_hsla(palette.ok)
        } else {
            rgb_hsla(palette.text_muted)
        };

        let dims_text = if cols > 0 && rows > 0 {
            format!("{cols}x{rows}  |  UTF-8")
        } else {
            "UTF-8".to_string()
        };

        div()
            .h(px(26.0))
            .w_full()
            .flex_shrink_0()
            .px(px(12.0))
            .bg(rgb_hsla(palette.bg_chrome))
            .border_t_1()
            .border_color(rgba_hsla(palette.border_subtle))
            .flex()
            .items_center()
            .justify_between()
            .text_xs()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .text_color(rgb_hsla(palette.text_primary))
                            .child(
                                div()
                                    .w(px(6.0))
                                    .h(px(6.0))
                                    .rounded(px(RADIUS_PILL))
                                    .bg(dot_color),
                            )
                            .child(SharedString::from(session_label)),
                    )
                    .child(
                        div()
                            .text_color(rgb_hsla(palette.text_muted))
                            .child(SharedString::from(dims_text)),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.0))
                    .text_color(rgb_hsla(palette.text_muted))
                    .child(SharedString::from(format!(
                        "{mod_key}+F {find_hint}  |  {mod_key}+K {quick_label}"
                    )))
                    .child(SharedString::from(format!("{pane_count} {pane_word}"))),
            )
    }

    fn render_welcome(&self, palette: WarmPalette, cx: &mut Context<Self>) -> impl IntoElement {
        let state = self.app_state.read(cx);
        let i18n = state.i18n;
        let rss = state.rss_compact();

        let eyebrow = i18n.t("welcome.eyebrow").to_string();
        let title = i18n.t("welcome.title").to_string();
        let subtitle = i18n.t("welcome.subtitle").to_string();
        let local_title = i18n.t("welcome.new_local").to_string();
        let local_desc = i18n.t("welcome.new_local_desc").to_string();
        let host_title = i18n.t("welcome.add_host").to_string();
        let host_desc = i18n.t("welcome.add_host_desc").to_string();
        let import_title = i18n.t("welcome.import_ssh").to_string();
        let import_desc = i18n.t("welcome.import_ssh_desc").to_string();
        let mem_title = i18n.t("welcome.memory_card_title").to_string();
        let mem_desc = i18n.t("welcome.memory_card_desc").to_string();
        let mem_current = i18n.t("welcome.memory_current").to_string();
        let mem_target = i18n.t("welcome.memory_target").to_string();
        let (peach_bg, peach_fg) = palette.tag_pair_hsla(TagColor::Peach);
        let brand_logo = brand_logo_image(cx);
        let mod_key = if cfg!(target_os = "macos") {
            "Cmd"
        } else {
            "Ctrl"
        };

        div()
            .flex_1()
            .size_full()
            .bg(rgb_hsla(palette.bg_canvas))
            .flex()
            .items_center()
            .justify_center()
            .p(px(28.0))
            .child(
                div()
                    .w(px(660.0))
                    .flex()
                    .flex_col()
                    .gap(px(20.0))
                    // Brand Hero Lockup (Light-Tile TerraTTY forged >_ emblem + typography)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(16.0))
                            .child(
                                div()
                                    .w(px(56.0))
                                    .h(px(56.0))
                                    .flex_shrink_0()
                                    .rounded(px(14.0))
                                    .shadow(palette.card_shadow())
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .children(
                                        brand_logo.map(|logo| img(logo).w(px(56.0)).h(px(56.0))),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(8.0))
                                            .child(
                                                div()
                                                    .text_xl()
                                                    .font_semibold()
                                                    .text_color(rgb_hsla(palette.text_primary))
                                                    .child("TerraTTY"),
                                            )
                                            .child(
                                                div()
                                                    .px(px(8.0))
                                                    .py(px(2.0))
                                                    .rounded(px(RADIUS_PILL))
                                                    .bg(peach_bg)
                                                    .text_color(peach_fg)
                                                    .text_xs()
                                                    .font_medium()
                                                    .child(SharedString::from(eyebrow)),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_sm()
                                            .text_color(rgb_hsla(palette.text_primary))
                                            .child(SharedString::from(title)),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb_hsla(palette.text_secondary))
                                            .child(SharedString::from(subtitle)),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(12.0))
                            .child(welcome_card(
                                "welcome-new-local",
                                IconName::SquareTerminal,
                                TagColor::Sand,
                                local_title,
                                local_desc,
                                format!("{mod_key}+T"),
                                palette,
                                cx.listener(|this, _, window, cx| {
                                    this.open_local_terminal(window, cx);
                                }),
                            ))
                            .child(welcome_card(
                                "welcome-add-host",
                                IconName::Server,
                                TagColor::Rose,
                                host_title,
                                host_desc,
                                format!("{mod_key}+N"),
                                palette,
                                cx.listener(|this, _, window, cx| {
                                    this.open_host_editor(None, window, cx);
                                }),
                            ))
                            .child(welcome_card(
                                "welcome-import-ssh",
                                IconName::Download,
                                TagColor::Sky,
                                import_title,
                                import_desc,
                                format!("{mod_key}+I"),
                                palette,
                                cx.listener(|this, _, window, cx| {
                                    this.open_ssh_import_modal(window, cx);
                                }),
                            )),
                    )
                    .child(
                        div()
                            .p(px(16.0))
                            .rounded(px(RADIUS_CARD))
                            .bg(rgb_hsla(palette.bg_surface))
                            .border_1()
                            .border_color(rgba_hsla(palette.border_subtle))
                            .shadow(palette.card_shadow())
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(12.0))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_semibold()
                                            .text_color(rgb_hsla(palette.text_primary))
                                            .child(SharedString::from(mem_title)),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb_hsla(palette.text_muted))
                                            .child(SharedString::from(mem_desc)),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .items_end()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .px(px(10.0))
                                            .py(px(3.0))
                                            .rounded(px(RADIUS_PILL))
                                            .bg(rgb_hsla(palette.ok_soft))
                                            .text_color(rgb_hsla(palette.ok))
                                            .text_xs()
                                            .font_medium()
                                            .child(SharedString::from(format!(
                                                "{mem_current}: {rss}"
                                            ))),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb_hsla(palette.text_muted))
                                            .child(SharedString::from(mem_target)),
                                    ),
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
        let state = self.app_state.read(cx);
        let palette = state.palette(system_dark);
        let sidebar_visible = !state.settings.sidebar_collapsed;

        let center_empty = self.dock_area.read(cx).is_empty(DockPlacement::Center, cx);
        let any_dock_open =
            self.sftp_open || self.forwards_open || self.scripts_open || self.monitor_open;

        let mut body = div().flex().flex_1().min_h_0().w_full();
        if sidebar_visible {
            body = body.child(render_sidebar(self, palette, cx));
        }

        if center_empty && !any_dock_open {
            body = body.child(self.render_welcome(palette, cx));
        } else {
            body = body.child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .bg(rgb_hsla(palette.bg_canvas))
                    .child(self.dock_area.clone()),
            );
        }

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
            .child(render_titlebar(self, palette, cx))
            .child(body);

        if !(center_empty && !any_dock_open) {
            root = root.child(self.render_status_bar(palette, cx));
        }

        if let Some(modal) = render_active_modal(self, palette, cx) {
            root = root.child(modal);
        }

        if let Some(ref toast) = self.toast_message {
            root = root.child(
                div()
                    .absolute()
                    .bottom(px(34.0))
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
                            .text_xs()
                            .child(SharedString::from(toast.clone())),
                    ),
            );
        }

        root
    }
}

#[allow(clippy::too_many_arguments)]
fn welcome_card(
    id: &'static str,
    icon: IconName,
    color: TagColor,
    title: String,
    desc: String,
    shortcut: String,
    palette: WarmPalette,
    on_click: impl Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let (tile_bg, tile_fg) = palette.tag_pair_hsla(color);
    div()
        .id(id)
        .cursor_pointer()
        .flex_1()
        .p(px(16.0))
        .rounded(px(RADIUS_LG))
        .bg(rgb_hsla(palette.bg_surface))
        .border_1()
        .border_color(rgba_hsla(palette.border_subtle))
        .shadow(palette.card_shadow())
        .hover(|s| {
            s.bg(rgb_hsla(palette.bg_subtle))
                .border_color(rgba_hsla(palette.accent_border))
        })
        .flex()
        .flex_col()
        .gap(px(10.0))
        .on_click(on_click)
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .w(px(34.0))
                        .h(px(34.0))
                        .rounded(px(RADIUS_SM))
                        .bg(tile_bg)
                        .text_color(tile_fg)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(Icon::new(icon)),
                )
                .child(
                    div()
                        .px(px(6.0))
                        .py(px(2.0))
                        .rounded(px(6.0))
                        .bg(rgb_hsla(palette.bg_subtle))
                        .border_1()
                        .border_color(rgba_hsla(palette.border_subtle))
                        .text_xs()
                        .text_color(rgb_hsla(palette.text_muted))
                        .child(SharedString::from(shortcut)),
                ),
        )
        .child(
            div()
                .text_sm()
                .font_semibold()
                .text_color(rgb_hsla(palette.text_primary))
                .child(SharedString::from(title)),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgb_hsla(palette.text_muted))
                .child(SharedString::from(desc)),
        )
}
