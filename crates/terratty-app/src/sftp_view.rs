use std::collections::HashMap;
use std::path::{Path, PathBuf};

use gpui_kit::assets::IconName;
use gpui_kit::base::StyledExt;
use gpui_kit::component::Icon;
use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::table::{Column, DataTable, TableDelegate, TableEvent, TableState};
use gpui_kit::{
    App, AppContext, Context, Entity, EventEmitter, FocusHandle, Focusable, InteractiveElement,
    IntoElement, ParentElement, Render, SharedString, StatefulInteractiveElement, Styled,
    Subscription, Task, Window, div, px,
};
use terratty_core::{SharedRuntime, TagColor};
use terratty_sftp::{
    DEFAULT_TEXT_MAX_BYTES, FileEntry, SftpClient, SftpError, TransferDirection, TransferJob,
    TransferQueue, TransferStatus, delete_local, join_remote_path, list_local_dir, mkdir_local,
    rename_local,
};
use terratty_ssh::SshSession;
use uuid::Uuid;

use crate::state::AppState;
use crate::theme::{
    RADIUS_CARD, RADIUS_LG, RADIUS_MD, RADIUS_PILL, RADIUS_SM, WarmPalette, rgb_hsla, rgba_hsla,
};

/// Events emitted from `SftpPanel` to `WorkspaceView` (quick-edit modal, session notify, toast).
#[derive(Clone)]
pub enum SftpPanelEvent {
    OpenQuickEdit {
        client: SftpClient,
        remote_path: String,
        content: String,
    },
    SessionConnected,
    Toast(String),
}

#[derive(Debug, Clone)]
enum InlineOpKind {
    LocalMkdir,
    LocalRename { old_path: PathBuf },
    RemoteMkdir,
    RemoteRename { old_path: String },
    RemoteChmod { path: String },
}

struct InlinePrompt {
    kind: InlineOpKind,
    label: String,
    input: Entity<InputState>,
    _sub: Subscription,
}

struct FsTableDelegate {
    columns: Vec<Column>,
    rows: Vec<FileEntry>,
}

impl FsTableDelegate {
    fn new(
        rows: Vec<FileEntry>,
        name_col: String,
        size_col: String,
        perms_col: String,
        modified_col: String,
    ) -> Self {
        Self {
            columns: vec![
                Column::new("name", name_col).width(px(280.0)),
                Column::new("size", size_col).width(px(88.0)).text_right(),
                Column::new("perms", perms_col).width(px(74.0)).text_right(),
                Column::new("modified", modified_col)
                    .width(px(154.0))
                    .text_right(),
            ],
            rows,
        }
    }
}

impl TableDelegate for FsTableDelegate {
    fn columns_count(&self, _cx: &App) -> usize {
        self.columns.len()
    }

    fn rows_count(&self, _cx: &App) -> usize {
        self.rows.len()
    }

    fn column(&self, col_ix: usize, _cx: &App) -> Column {
        self.columns[col_ix].clone()
    }

    fn render_td(
        &mut self,
        row_ix: usize,
        col_ix: usize,
        _window: &mut Window,
        _cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let row = &self.rows[row_ix];
        match col_ix {
            0 => div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .text_size(px(13.5))
                .child(
                    Icon::new(if row.is_dir {
                        IconName::Folder
                    } else {
                        IconName::FileText
                    })
                    .w(px(15.0))
                    .h(px(15.0)),
                )
                .child(SharedString::from(row.name.clone())),
            1 => {
                let size_text = if row.is_dir {
                    "--".to_string()
                } else {
                    format_bytes(row.size)
                };
                div()
                    .text_size(px(13.0))
                    .child(SharedString::from(size_text))
            }
            2 => div()
                .text_size(px(13.0))
                .child(SharedString::from(row.permissions_octal())),
            _ => div()
                .text_size(px(13.0))
                .child(SharedString::from(format_modified(row.modified_unix))),
        }
    }
}

/// Dual-pane SFTP workspace panel wired end-to-end to `terratty_sftp::SftpClient` and `TransferQueue`.
pub struct SftpPanel {
    app_state: Entity<AppState>,
    focus_handle: FocusHandle,
    local_dir: PathBuf,
    local_table: Entity<TableState<FsTableDelegate>>,
    selected_local_row: Option<usize>,
    _local_table_sub: Option<Subscription>,

    remote_host_id: Option<Uuid>,
    remote_host_label: Option<String>,
    remote_client: Option<SftpClient>,
    transfer_queue: Option<TransferQueue>,
    remote_dir: String,
    remote_table: Entity<TableState<FsTableDelegate>>,
    selected_remote_row: Option<usize>,
    _remote_table_sub: Option<Subscription>,

    connecting: bool,
    error_message: Option<String>,
    inline_prompt: Option<InlinePrompt>,

    transfers_expanded: bool,
    transfer_jobs: Vec<TransferJob>,
    transfer_speeds: HashMap<Uuid, f64>,
    _progress_task: Option<Task<()>>,
}

impl SftpPanel {
    pub fn new(app_state: Entity<AppState>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let (local_dir, name_col, size_col, perms_col, mod_col) = {
            let st = app_state.read(cx);
            let dir = if st.audit_mode && st.demo_workspace {
                prepare_demo_local_dir(&st.data_dir)
            } else {
                std::env::var_os("HOME")
                    .or_else(|| std::env::var_os("USERPROFILE"))
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."))
            };
            (
                dir,
                st.i18n.t("sftp.col.name").to_string(),
                st.i18n.t("sftp.col.size").to_string(),
                st.i18n.t("sftp.col.permissions").to_string(),
                st.i18n.t("sftp.col.modified").to_string(),
            )
        };
        let local_entries = list_local_dir(&local_dir).unwrap_or_default();
        let local_table = cx.new(|cx| {
            TableState::new(
                FsTableDelegate::new(
                    local_entries,
                    name_col.clone(),
                    size_col.clone(),
                    perms_col.clone(),
                    mod_col.clone(),
                ),
                window,
                cx,
            )
        });
        let remote_table = cx.new(|cx| {
            TableState::new(
                FsTableDelegate::new(Vec::new(), name_col, size_col, perms_col, mod_col),
                window,
                cx,
            )
        });

        let mut panel = Self {
            app_state,
            focus_handle: cx.focus_handle(),
            local_dir,
            local_table,
            selected_local_row: None,
            _local_table_sub: None,
            remote_host_id: None,
            remote_host_label: None,
            remote_client: None,
            transfer_queue: None,
            remote_dir: "/".to_string(),
            remote_table,
            selected_remote_row: None,
            _remote_table_sub: None,
            connecting: false,
            error_message: None,
            inline_prompt: None,
            transfers_expanded: true,
            transfer_jobs: Vec::new(),
            transfer_speeds: HashMap::new(),
            _progress_task: None,
        };
        panel.attach_local_table_sub(window, cx);
        panel.attach_remote_table_sub(window, cx);
        panel
    }

    /// Attach to the currently active SSH session if SFTP is not already bound to it.
    pub fn sync_from_active_session(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let active = self.app_state.read(cx).active_ssh_session();
        let Some((host_id, session)) = active else {
            return;
        };
        if self.remote_host_id == Some(host_id) && self.remote_client.is_some() {
            return;
        }
        let label = self
            .app_state
            .read(cx)
            .host_name_for(host_id)
            .unwrap_or_else(|| session.remote_host().to_string());
        self.attach_sftp_session(host_id, label, session, window, cx);
    }

    /// Connect SFTP to a specific vault host (reusing live multiplexed SSH session or dialing).
    pub fn connect_host(&mut self, host_id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        let (existing, host_opt, cfg_opt) = {
            let st = self.app_state.read(cx);
            let existing = st.get_live_ssh_session(host_id);
            let host = st.hosts.iter().find(|h| h.id == host_id).cloned();
            let cfg = host.as_ref().map(|h| st.build_ssh_connect_config(h));
            (existing, host, cfg)
        };

        let Some(host) = host_opt else {
            return;
        };
        let label = host.name.clone();

        if let Some(session) = existing {
            self.attach_sftp_session(host_id, label, session, window, cx);
            return;
        }
        let Some(cfg) = cfg_opt else {
            return;
        };

        self.connecting = true;
        self.error_message = None;
        self.remote_host_id = Some(host_id);
        self.remote_host_label = Some(label.clone());
        cx.notify();

        let (tx, rx) = tokio::sync::oneshot::channel();
        SharedRuntime::global().spawn(async move {
            let res = SshSession::connect(cfg).await;
            let _ = tx.send(res);
        });

        let app_state = self.app_state.clone();
        cx.spawn_in(window, async move |this, cx| {
            let Ok(outcome) = rx.await else {
                return;
            };
            let _ = this.update_in(cx, |panel, window, cx| match outcome {
                Ok(session) => {
                    app_state.update(cx, |st, _| {
                        st.register_ssh_session(host_id, session.clone());
                    });
                    cx.emit(SftpPanelEvent::SessionConnected);
                    panel.attach_sftp_session(host_id, label, session, window, cx);
                }
                Err(err) => {
                    panel.connecting = false;
                    let msg = format!("SSH connect failed: {err}");
                    panel.error_message = Some(msg.clone());
                    cx.emit(SftpPanelEvent::Toast(msg));
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn attach_sftp_session(
        &mut self,
        host_id: Uuid,
        label: String,
        session: SshSession,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.connecting = true;
        self.error_message = None;
        self.remote_host_id = Some(host_id);
        self.remote_host_label = Some(label);
        cx.notify();

        let (tx, rx) = tokio::sync::oneshot::channel();
        SharedRuntime::global().spawn(async move {
            let res: Result<(SftpClient, String, Vec<FileEntry>), SftpError> = async {
                let client = SftpClient::from_ssh_session(&session).await?;
                let home = client
                    .realpath(".")
                    .await
                    .unwrap_or_else(|_| "/".to_string());
                let entries = client.list_dir(&home).await?;
                Ok((client, home, entries))
            }
            .await;
            let _ = tx.send(res);
        });

        cx.spawn_in(window, async move |this, cx| {
            let Ok(outcome) = rx.await else {
                return;
            };
            let _ = this.update_in(cx, |panel, window, cx| {
                panel.connecting = false;
                match outcome {
                    Ok((client, home, entries)) => {
                        let queue = TransferQueue::new(client.clone());
                        panel.remote_client = Some(client);
                        panel.transfer_queue = Some(queue.clone());
                        panel.remote_dir = home;
                        panel.selected_remote_row = None;
                        panel.transfer_jobs.clear();
                        panel.transfer_speeds.clear();
                        panel.set_remote_entries(entries, window, cx);
                        panel.start_progress_listener(queue, window, cx);
                    }
                    Err(err) => {
                        let msg = format!("SFTP open failed: {err}");
                        panel.error_message = Some(msg.clone());
                        cx.emit(SftpPanelEvent::Toast(msg));
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    fn start_progress_listener(
        &mut self,
        queue: TransferQueue,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut rx = queue.subscribe_progress();
        let task = cx.spawn_in(window, async move |this, cx| {
            loop {
                match rx.recv().await {
                    Ok(progress) => {
                        let completed = matches!(progress.status, TransferStatus::Completed);
                        let direction = progress.direction;
                        let job_id = progress.job_id;
                        let bps = progress.bytes_per_sec;
                        let ok = this
                            .update_in(cx, |panel, window, cx| {
                                panel.transfer_speeds.insert(job_id, bps);
                                if let Some(ref q) = panel.transfer_queue {
                                    panel.transfer_jobs = q.list_jobs();
                                }
                                if completed {
                                    match direction {
                                        TransferDirection::Upload => {
                                            panel.reload_remote(window, cx);
                                        }
                                        TransferDirection::Download => {
                                            panel.reload_local(window, cx);
                                        }
                                    }
                                }
                                cx.notify();
                            })
                            .is_ok();
                        if !ok {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        let ok = this
                            .update(cx, |panel, cx| {
                                if let Some(ref q) = panel.transfer_queue {
                                    panel.transfer_jobs = q.list_jobs();
                                }
                                cx.notify();
                            })
                            .is_ok();
                        if !ok {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        self._progress_task = Some(task);
    }

    fn attach_local_table_sub(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let sub = cx.subscribe_in(
            &self.local_table,
            window,
            |this, table, event: &TableEvent, window, cx| match event {
                TableEvent::SelectRow(row_ix) => {
                    this.selected_local_row = Some(*row_ix);
                    cx.notify();
                }
                TableEvent::DoubleClickedRow(row_ix) => {
                    let target = table
                        .read(cx)
                        .delegate()
                        .rows
                        .get(*row_ix)
                        .filter(|r| r.is_dir)
                        .map(|r| PathBuf::from(&r.path));
                    if let Some(dir) = target {
                        this.local_dir = dir;
                        this.selected_local_row = None;
                        this.reload_local(window, cx);
                    }
                }
                _ => {}
            },
        );
        self._local_table_sub = Some(sub);
    }

    fn attach_remote_table_sub(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let sub = cx.subscribe_in(
            &self.remote_table,
            window,
            |this, table, event: &TableEvent, window, cx| match event {
                TableEvent::SelectRow(row_ix) => {
                    this.selected_remote_row = Some(*row_ix);
                    cx.notify();
                }
                TableEvent::DoubleClickedRow(row_ix) => {
                    let entry = table.read(cx).delegate().rows.get(*row_ix).cloned();
                    if let Some(entry) = entry {
                        if entry.is_dir {
                            this.navigate_remote_to(entry.path, window, cx);
                        } else {
                            this.quick_edit_remote_entry(entry, window, cx);
                        }
                    }
                }
                _ => {}
            },
        );
        self._remote_table_sub = Some(sub);
    }

    fn reload_local(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (name_col, size_col, perms_col, mod_col) = {
            let i18n = self.app_state.read(cx).i18n;
            (
                i18n.t("sftp.col.name").to_string(),
                i18n.t("sftp.col.size").to_string(),
                i18n.t("sftp.col.permissions").to_string(),
                i18n.t("sftp.col.modified").to_string(),
            )
        };
        let entries = list_local_dir(&self.local_dir).unwrap_or_default();
        self.local_table = cx.new(|cx| {
            TableState::new(
                FsTableDelegate::new(entries, name_col, size_col, perms_col, mod_col),
                window,
                cx,
            )
        });
        self.selected_local_row = None;
        self.attach_local_table_sub(window, cx);
        cx.notify();
    }

    fn set_remote_entries(
        &mut self,
        entries: Vec<FileEntry>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (name_col, size_col, perms_col, mod_col) = {
            let i18n = self.app_state.read(cx).i18n;
            (
                i18n.t("sftp.col.name").to_string(),
                i18n.t("sftp.col.size").to_string(),
                i18n.t("sftp.col.permissions").to_string(),
                i18n.t("sftp.col.modified").to_string(),
            )
        };
        self.remote_table = cx.new(|cx| {
            TableState::new(
                FsTableDelegate::new(entries, name_col, size_col, perms_col, mod_col),
                window,
                cx,
            )
        });
        self.selected_remote_row = None;
        self.attach_remote_table_sub(window, cx);
        cx.notify();
    }

    pub fn reload_remote(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(client) = self.remote_client.clone() else {
            return;
        };
        let dir = self.remote_dir.clone();
        self.navigate_remote_to(dir, window, cx);
        let _ = client;
    }

    fn navigate_remote_to(&mut self, path: String, window: &mut Window, cx: &mut Context<Self>) {
        let Some(client) = self.remote_client.clone() else {
            return;
        };
        self.error_message = None;
        let (tx, rx) = tokio::sync::oneshot::channel();
        SharedRuntime::global().spawn(async move {
            let res = client.list_dir(&path).await.map(|entries| (path, entries));
            let _ = tx.send(res);
        });
        cx.spawn_in(window, async move |this, cx| {
            let Ok(outcome) = rx.await else {
                return;
            };
            let _ = this.update_in(cx, |panel, window, cx| match outcome {
                Ok((new_dir, entries)) => {
                    panel.remote_dir = new_dir;
                    panel.set_remote_entries(entries, window, cx);
                }
                Err(err) => {
                    let msg = format!("SFTP list failed: {err}");
                    panel.error_message = Some(msg.clone());
                    cx.emit(SftpPanelEvent::Toast(msg));
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn navigate_local_up(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(parent) = self.local_dir.parent().map(Path::to_path_buf) {
            self.local_dir = parent;
            self.reload_local(window, cx);
        }
    }

    fn navigate_remote_up(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let parent = parent_remote_path(&self.remote_dir);
        self.navigate_remote_to(parent, window, cx);
    }

    fn selected_local_entry(&self, cx: &App) -> Option<FileEntry> {
        let idx = self
            .selected_local_row
            .or_else(|| self.local_table.read(cx).selected_row())?;
        self.local_table.read(cx).delegate().rows.get(idx).cloned()
    }

    fn selected_remote_entry(&self, cx: &App) -> Option<FileEntry> {
        let idx = self
            .selected_remote_row
            .or_else(|| self.remote_table.read(cx).selected_row())?;
        self.remote_table.read(cx).delegate().rows.get(idx).cloned()
    }

    fn upload_selected(&mut self, cx: &mut Context<Self>) {
        let Some(queue) = self.transfer_queue.clone() else {
            cx.emit(SftpPanelEvent::Toast(
                self.app_state
                    .read(cx)
                    .i18n
                    .t("sftp.connect_hint")
                    .to_string(),
            ));
            return;
        };
        let Some(entry) = self.selected_local_entry(cx) else {
            return;
        };
        let local_path = PathBuf::from(&entry.path);
        let remote_dest = join_remote_path(&self.remote_dir, &entry.name);
        let is_dir = entry.is_dir;

        if is_dir {
            let q = queue.clone();
            SharedRuntime::global().spawn(async move {
                let _ = q.enqueue_upload_dir(&local_path, &remote_dest).await;
            });
        } else {
            let _guard = SharedRuntime::global().handle().enter();
            if let Err(err) = queue.enqueue_upload(local_path, remote_dest) {
                cx.emit(SftpPanelEvent::Toast(format!("Upload failed: {err}")));
                return;
            }
        }
        self.transfers_expanded = true;
        self.transfer_jobs = queue.list_jobs();
        cx.notify();
    }

    fn download_selected(&mut self, cx: &mut Context<Self>) {
        let Some(queue) = self.transfer_queue.clone() else {
            return;
        };
        let Some(entry) = self.selected_remote_entry(cx) else {
            return;
        };
        let local_dest = self.local_dir.join(&entry.name);
        let remote_path = entry.path.clone();
        let is_dir = entry.is_dir;

        if is_dir {
            let q = queue.clone();
            SharedRuntime::global().spawn(async move {
                let _ = q.enqueue_download_dir(&remote_path, &local_dest).await;
            });
        } else {
            let _guard = SharedRuntime::global().handle().enter();
            if let Err(err) = queue.enqueue_download(remote_path, local_dest) {
                cx.emit(SftpPanelEvent::Toast(format!("Download failed: {err}")));
                return;
            }
        }
        self.transfers_expanded = true;
        self.transfer_jobs = queue.list_jobs();
        cx.notify();
    }

    fn quick_edit_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(entry) = self.selected_remote_entry(cx) else {
            return;
        };
        if entry.is_dir {
            return;
        }
        self.quick_edit_remote_entry(entry, window, cx);
    }

    fn quick_edit_remote_entry(
        &mut self,
        entry: FileEntry,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(client) = self.remote_client.clone() else {
            return;
        };
        let path = entry.path.clone();
        let client_for_task = client.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        SharedRuntime::global().spawn(async move {
            let res = client_for_task
                .read_text_file(&path, Some(DEFAULT_TEXT_MAX_BYTES))
                .await;
            let _ = tx.send(res);
        });

        let remote_path = entry.path;
        cx.spawn_in(window, async move |this, cx| {
            let Ok(outcome) = rx.await else {
                return;
            };
            let _ = this.update(cx, |panel, cx| match outcome {
                Ok(content) => {
                    cx.emit(SftpPanelEvent::OpenQuickEdit {
                        client,
                        remote_path,
                        content,
                    });
                }
                Err(SftpError::FileTooLarge { .. }) => {
                    let msg = panel
                        .app_state
                        .read(cx)
                        .i18n
                        .t("sftp.file_too_large")
                        .to_string();
                    panel.error_message = Some(msg.clone());
                    cx.emit(SftpPanelEvent::Toast(msg));
                    cx.notify();
                }
                Err(err) => {
                    let msg = format!("Quick edit unavailable: {err}");
                    panel.error_message = Some(msg.clone());
                    cx.emit(SftpPanelEvent::Toast(msg));
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn delete_selected_remote(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(client) = self.remote_client.clone() else {
            return;
        };
        let Some(entry) = self.selected_remote_entry(cx) else {
            return;
        };
        let path = entry.path.clone();
        let is_dir = entry.is_dir && !entry.is_symlink;
        let (tx, rx) = tokio::sync::oneshot::channel();
        SharedRuntime::global().spawn(async move {
            let res = if is_dir {
                client.remove_dir_recursive(&path).await
            } else {
                client.remove_file(&path).await
            };
            let _ = tx.send(res);
        });

        cx.spawn_in(window, async move |this, cx| {
            let Ok(outcome) = rx.await else {
                return;
            };
            let _ = this.update_in(cx, |panel, window, cx| match outcome {
                Ok(()) => panel.reload_remote(window, cx),
                Err(err) => {
                    let msg = format!("Delete failed: {err}");
                    panel.error_message = Some(msg.clone());
                    cx.emit(SftpPanelEvent::Toast(msg));
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn delete_selected_local(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(entry) = self.selected_local_entry(cx) else {
            return;
        };
        match delete_local(Path::new(&entry.path)) {
            Ok(()) => self.reload_local(window, cx),
            Err(err) => {
                let msg = format!("Local delete failed: {err}");
                self.error_message = Some(msg.clone());
                cx.emit(SftpPanelEvent::Toast(msg));
                cx.notify();
            }
        }
    }

    fn open_inline_prompt(
        &mut self,
        kind: InlineOpKind,
        label: String,
        default_val: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let ph = label.clone();
        let input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(ph)
                .default_value(default_val)
        });
        let focus = input.read(cx).focus_handle(cx);
        window.focus(&focus, cx);
        let sub = cx.subscribe_in(
            &input,
            window,
            |this, _state, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.confirm_inline_prompt(window, cx);
                }
            },
        );
        self.inline_prompt = Some(InlinePrompt {
            kind,
            label,
            input,
            _sub: sub,
        });
        cx.notify();
    }

    fn confirm_inline_prompt(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(prompt) = self.inline_prompt.take() else {
            return;
        };
        let value = prompt.input.read(cx).value().trim().to_string();
        if value.is_empty() {
            cx.notify();
            return;
        }

        match prompt.kind {
            InlineOpKind::LocalMkdir => {
                let target = self.local_dir.join(&value);
                if let Err(err) = mkdir_local(&target) {
                    cx.emit(SftpPanelEvent::Toast(format!("Local mkdir failed: {err}")));
                } else {
                    self.reload_local(window, cx);
                }
            }
            InlineOpKind::LocalRename { old_path } => {
                let target = self.local_dir.join(&value);
                if let Err(err) = rename_local(&old_path, &target) {
                    cx.emit(SftpPanelEvent::Toast(format!("Local rename failed: {err}")));
                } else {
                    self.reload_local(window, cx);
                }
            }
            InlineOpKind::RemoteMkdir => {
                let Some(client) = self.remote_client.clone() else {
                    return;
                };
                let target = join_remote_path(&self.remote_dir, &value);
                let (tx, rx) = tokio::sync::oneshot::channel();
                SharedRuntime::global().spawn(async move {
                    let _ = tx.send(client.mkdir(&target).await);
                });
                cx.spawn_in(window, async move |this, cx| {
                    if let Ok(outcome) = rx.await {
                        let _ = this.update_in(cx, |panel, window, cx| match outcome {
                            Ok(()) => panel.reload_remote(window, cx),
                            Err(err) => {
                                cx.emit(SftpPanelEvent::Toast(format!("mkdir failed: {err}")))
                            }
                        });
                    }
                })
                .detach();
            }
            InlineOpKind::RemoteRename { old_path } => {
                let Some(client) = self.remote_client.clone() else {
                    return;
                };
                let new_path = if value.starts_with('/') {
                    value
                } else {
                    join_remote_path(&self.remote_dir, &value)
                };
                let (tx, rx) = tokio::sync::oneshot::channel();
                SharedRuntime::global().spawn(async move {
                    let _ = tx.send(client.rename(&old_path, &new_path).await);
                });
                cx.spawn_in(window, async move |this, cx| {
                    if let Ok(outcome) = rx.await {
                        let _ = this.update_in(cx, |panel, window, cx| match outcome {
                            Ok(()) => panel.reload_remote(window, cx),
                            Err(err) => {
                                cx.emit(SftpPanelEvent::Toast(format!("Rename failed: {err}")))
                            }
                        });
                    }
                })
                .detach();
            }
            InlineOpKind::RemoteChmod { path } => {
                let Some(client) = self.remote_client.clone() else {
                    return;
                };
                let parsed = u32::from_str_radix(value.trim_start_matches("0o"), 8);
                let Ok(mode) = parsed else {
                    cx.emit(SftpPanelEvent::Toast(
                        "Invalid octal mode (example: 0644 or 0755)".to_string(),
                    ));
                    cx.notify();
                    return;
                };
                let (tx, rx) = tokio::sync::oneshot::channel();
                SharedRuntime::global().spawn(async move {
                    let _ = tx.send(client.set_permissions(&path, mode).await);
                });
                cx.spawn_in(window, async move |this, cx| {
                    if let Ok(outcome) = rx.await {
                        let _ = this.update_in(cx, |panel, window, cx| match outcome {
                            Ok(()) => panel.reload_remote(window, cx),
                            Err(err) => {
                                cx.emit(SftpPanelEvent::Toast(format!("Chmod failed: {err}")))
                            }
                        });
                    }
                })
                .detach();
            }
        }
        cx.notify();
    }
}

impl EventEmitter<PanelEvent> for SftpPanel {}
impl EventEmitter<SftpPanelEvent> for SftpPanel {}

impl Focusable for SftpPanel {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for SftpPanel {
    fn panel_name(&self) -> &'static str {
        "sftp_panel"
    }
}

impl Panel for SftpPanel {
    fn tab_name(&self, cx: &App) -> Option<SharedString> {
        Some(SharedString::from(
            self.app_state.read(cx).i18n.t("sftp.title").to_string(),
        ))
    }

    fn title(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        SharedString::from(self.app_state.read(cx).i18n.t("sftp.title").to_string())
    }
}

impl Render for SftpPanel {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let system_dark = matches!(
            window.appearance(),
            gpui_kit::WindowAppearance::Dark | gpui_kit::WindowAppearance::VibrantDark
        );
        let state = self.app_state.read(cx);
        let palette = state.palette(system_dark);
        let i18n = state.i18n;
        let hosts = state.hosts.clone();

        let local_label = i18n.t("sftp.local").to_string();
        let remote_label = self
            .remote_host_label
            .clone()
            .unwrap_or_else(|| i18n.t("sftp.remote").to_string());
        let upload_label = i18n.t("sftp.upload").to_string();
        let download_label = i18n.t("sftp.download").to_string();
        let mkdir_label = i18n.t("sftp.new_folder").to_string();
        let quick_edit_label = i18n.t("sftp.quick_edit").to_string();
        let transfers_label = i18n.t("sftp.transfers").to_string();
        let no_transfers = i18n.t("sftp.no_transfers").to_string();
        let cancel_label = i18n.t("sftp.cancel_transfer").to_string();
        let connect_hint = i18n.t("sftp.connect_hint").to_string();
        let connecting_label = i18n.t("sftp.connecting").to_string();
        let local_path_text = self.local_dir.display().to_string();

        let (local_tile_bg, local_tile_fg) = palette.tag_pair_hsla(TagColor::Sand);
        let (remote_tile_bg, remote_tile_fg) = palette.tag_pair_hsla(TagColor::Sky);

        // Remote breadcrumb chips when connected
        let mut breadcrumbs = div()
            .flex()
            .items_center()
            .gap(px(2.0))
            .px(px(12.0))
            .py(px(4.0))
            .bg(rgb_hsla(palette.bg_surface))
            .border_b_1()
            .border_color(rgba_hsla(palette.border_subtle))
            .overflow_hidden();

        for (idx, (seg_label, full_path)) in
            remote_breadcrumbs(&self.remote_dir).into_iter().enumerate()
        {
            if idx > 0 {
                breadcrumbs = breadcrumbs.child(
                    div()
                        .text_xs()
                        .text_color(rgb_hsla(palette.text_muted))
                        .child("/"),
                );
            }
            breadcrumbs = breadcrumbs.child(
                div()
                    .id(("sftp-crumb", idx))
                    .cursor_pointer()
                    .px(px(5.0))
                    .py(px(1.0))
                    .rounded(px(RADIUS_SM))
                    .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
                    .text_xs()
                    .text_color(rgb_hsla(palette.text_secondary))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.navigate_remote_to(full_path.clone(), window, cx);
                    }))
                    .child(SharedString::from(seg_label)),
            );
        }

        // Right pane body: live DataTable when connected, or quick host picker when idle
        let remote_body = if self.connecting {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_xs()
                .text_color(rgb_hsla(palette.text_secondary))
                .child(SharedString::from(connecting_label))
                .into_any_element()
        } else if self.remote_client.is_some() {
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .flex_col()
                .child(breadcrumbs)
                .child(
                    div()
                        .flex_1()
                        .min_h_0()
                        .child(DataTable::new(&self.remote_table).bordered(false)),
                )
                .into_any_element()
        } else {
            let mut host_chips = div().flex().flex_wrap().justify_center().gap(px(8.0));
            for host in hosts.iter().take(8) {
                let h_id = host.id;
                let (h_bg, h_fg) = palette.tag_pair_hsla(host.tag_color);
                host_chips = host_chips.child(
                    div()
                        .id(("sftp-pick-host", h_id.as_u128() as usize))
                        .cursor_pointer()
                        .px(px(14.0))
                        .py(px(6.0))
                        .rounded(px(RADIUS_PILL))
                        .bg(h_bg)
                        .text_color(h_fg)
                        .text_size(px(13.5))
                        .hover(|s| s.opacity(0.85))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.connect_host(h_id, window, cx);
                        }))
                        .child(SharedString::from(host.name.clone())),
                );
            }
            div()
                .flex_1()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .p(px(28.0))
                .gap(px(14.0))
                .child(
                    div()
                        .w(px(46.0))
                        .h(px(46.0))
                        .rounded(px(RADIUS_MD))
                        .bg(remote_tile_bg)
                        .text_color(remote_tile_fg)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(Icon::new(IconName::Folder).w(px(22.0)).h(px(22.0))),
                )
                .child(
                    div()
                        .text_size(px(14.0))
                        .text_color(rgb_hsla(palette.text_muted))
                        .child(SharedString::from(connect_hint)),
                )
                .child(host_chips)
                .into_any_element()
        };

        // Transfer queue bar
        let active_count = self
            .transfer_jobs
            .iter()
            .filter(|j| !j.status.is_terminal())
            .count();
        let summary_text = if self.transfer_jobs.is_empty() {
            no_transfers
        } else {
            format!(
                "{} total / {} active",
                self.transfer_jobs.len(),
                active_count
            )
        };

        let mut transfer_bar = div()
            .rounded(px(RADIUS_LG))
            .bg(rgb_hsla(palette.bg_surface))
            .border_1()
            .border_color(rgba_hsla(palette.border_subtle))
            .px(px(12.0))
            .py(px(7.0))
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .id("sftp-toggle-transfers")
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .text_size(px(13.0))
                            .font_medium()
                            .text_color(rgb_hsla(palette.text_primary))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.transfers_expanded = !this.transfers_expanded;
                                cx.notify();
                            }))
                            .child(Icon::new(if self.transfers_expanded {
                                IconName::ChevronDown
                            } else {
                                IconName::ChevronRight
                            }))
                            .child(SharedString::from(transfers_label)),
                    )
                    .child(
                        div()
                            .text_size(px(13.0))
                            .text_color(rgb_hsla(palette.text_muted))
                            .child(SharedString::from(summary_text)),
                    ),
            );

        if self.transfers_expanded && !self.transfer_jobs.is_empty() {
            let mut rows = div()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .max_h(px(110.0))
                .overflow_hidden();
            for job in self.transfer_jobs.iter().take(4) {
                let job_id = job.id;
                let dir_tag = match job.direction {
                    TransferDirection::Upload => "UP",
                    TransferDirection::Download => "DL",
                };
                let (dir_bg, dir_fg) = match job.direction {
                    TransferDirection::Upload => palette.tag_pair_hsla(TagColor::Peach),
                    TransferDirection::Download => palette.tag_pair_hsla(TagColor::Sky),
                };
                let pct = if job.total_bytes > 0 {
                    ((job.transferred_bytes as f64 / job.total_bytes as f64) * 100.0)
                        .clamp(0.0, 100.0)
                } else if matches!(job.status, TransferStatus::Completed) {
                    100.0
                } else {
                    0.0
                };
                let speed = self.transfer_speeds.get(&job_id).copied().unwrap_or(0.0);
                let status_label = match &job.status {
                    TransferStatus::Queued => "Queued".to_string(),
                    TransferStatus::Running => {
                        format!("{pct:.0}% ({}/s)", format_bytes(speed as u64))
                    }
                    TransferStatus::Completed => "Done".to_string(),
                    TransferStatus::Skipped => "Skipped".to_string(),
                    TransferStatus::Cancelled => "Cancelled".to_string(),
                    TransferStatus::Failed(e) => format!("Err: {e}"),
                };
                let name = job
                    .remote_path
                    .rsplit('/')
                    .next()
                    .unwrap_or(&job.remote_path)
                    .to_string();
                let can_cancel = !job.status.is_terminal();

                rows = rows.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .px(px(6.0))
                        .py(px(3.0))
                        .rounded(px(RADIUS_SM))
                        .bg(rgb_hsla(palette.bg_subtle))
                        .child(
                            div()
                                .px(px(5.0))
                                .py(px(1.0))
                                .rounded(px(RADIUS_PILL))
                                .bg(dir_bg)
                                .text_color(dir_fg)
                                .text_xs()
                                .child(dir_tag),
                        )
                        .child(
                            div()
                                .w(px(140.0))
                                .text_xs()
                                .text_color(rgb_hsla(palette.text_primary))
                                .truncate()
                                .child(SharedString::from(name)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .h(px(6.0))
                                .rounded(px(RADIUS_PILL))
                                .bg(rgba_hsla(palette.border_subtle))
                                .overflow_hidden()
                                .child(
                                    div()
                                        .h_full()
                                        .w(gpui_kit::relative((pct as f32) / 100.0))
                                        .bg(rgb_hsla(palette.accent)),
                                ),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb_hsla(palette.text_secondary))
                                .child(SharedString::from(status_label)),
                        )
                        .children(can_cancel.then(|| {
                            div()
                                .id(("sftp-cancel-job", job_id.as_u128() as usize))
                                .cursor_pointer()
                                .px(px(6.0))
                                .py(px(2.0))
                                .rounded(px(RADIUS_SM))
                                .bg(rgb_hsla(palette.danger_soft))
                                .text_color(rgb_hsla(palette.danger))
                                .text_xs()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(ref q) = this.transfer_queue {
                                        q.cancel_job(job_id);
                                        this.transfer_jobs = q.list_jobs();
                                        cx.notify();
                                    }
                                }))
                                .child(SharedString::from(cancel_label.clone()))
                        })),
                );
            }
            transfer_bar = transfer_bar.child(rows);
        }

        let mut root = div()
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb_hsla(palette.bg_canvas))
            .p(px(18.0))
            .gap(px(12.0));

        if let Some(ref err) = self.error_message {
            root = root.child(
                div()
                    .px(px(10.0))
                    .py(px(5.0))
                    .rounded(px(RADIUS_SM))
                    .bg(rgb_hsla(palette.danger_soft))
                    .text_xs()
                    .text_color(rgb_hsla(palette.danger))
                    .child(SharedString::from(err.clone())),
            );
        }

        if let Some(ref prompt) = self.inline_prompt {
            let ok_label = i18n.t("common.ok").to_string();
            let cancel_txt = i18n.t("common.cancel").to_string();
            root = root.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .px(px(10.0))
                    .py(px(6.0))
                    .rounded(px(RADIUS_MD))
                    .bg(rgb_hsla(palette.bg_surface))
                    .border_1()
                    .border_color(rgba_hsla(palette.border_strong))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb_hsla(palette.text_secondary))
                            .child(SharedString::from(prompt.label.clone())),
                    )
                    .child(div().flex_1().child(Input::new(&prompt.input)))
                    .child(sftp_action_btn(
                        "sftp-prompt-ok",
                        IconName::Check,
                        ok_label,
                        palette,
                        cx.listener(|this, _, window, cx| {
                            this.confirm_inline_prompt(window, cx);
                        }),
                    ))
                    .child(sftp_action_btn(
                        "sftp-prompt-cancel",
                        IconName::Close,
                        cancel_txt,
                        palette,
                        cx.listener(|this, _, _, cx| {
                            this.inline_prompt = None;
                            cx.notify();
                        }),
                    )),
            );
        }

        // Dual-pane split cards
        root.child(
            div()
                .flex()
                .flex_1()
                .min_h_0()
                .gap(px(10.0))
                // Left: Local pane
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .rounded(px(RADIUS_CARD))
                        .bg(rgb_hsla(palette.bg_surface))
                        .border_1()
                        .border_color(rgba_hsla(palette.border_subtle))
                        .shadow(palette.card_shadow())
                        .overflow_hidden()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .px(px(14.0))
                                .py(px(10.0))
                                .bg(rgb_hsla(palette.bg_subtle))
                                .border_b_1()
                                .border_color(rgba_hsla(palette.border_subtle))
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
                                                .rounded(px(RADIUS_SM))
                                                .bg(local_tile_bg)
                                                .text_color(local_tile_fg)
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .child(
                                                    Icon::new(IconName::FolderOpen)
                                                        .w(px(15.0))
                                                        .h(px(15.0)),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(14.0))
                                                .font_semibold()
                                                .text_color(rgb_hsla(palette.text_primary))
                                                .child(SharedString::from(local_label)),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(13.0))
                                                .text_color(rgb_hsla(palette.text_muted))
                                                .truncate()
                                                .child(SharedString::from(local_path_text)),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(4.0))
                                        .child(sftp_action_btn(
                                            "sftp-local-up",
                                            IconName::ArrowUp,
                                            "..".to_string(),
                                            palette,
                                            cx.listener(|this, _, window, cx| {
                                                this.navigate_local_up(window, cx);
                                            }),
                                        ))
                                        .child(sftp_action_btn(
                                            "sftp-local-mkdir",
                                            IconName::Plus,
                                            mkdir_label.clone(),
                                            palette,
                                            cx.listener(|this, _, window, cx| {
                                                this.open_inline_prompt(
                                                    InlineOpKind::LocalMkdir,
                                                    "Local Folder Name".to_string(),
                                                    String::new(),
                                                    window,
                                                    cx,
                                                );
                                            }),
                                        ))
                                        .child(sftp_action_btn(
                                            "sftp-local-rename",
                                            IconName::Pencil,
                                            String::new(),
                                            palette,
                                            cx.listener(|this, _, window, cx| {
                                                if let Some(entry) = this.selected_local_entry(cx) {
                                                    this.open_inline_prompt(
                                                        InlineOpKind::LocalRename {
                                                            old_path: PathBuf::from(&entry.path),
                                                        },
                                                        "Rename Local".to_string(),
                                                        entry.name,
                                                        window,
                                                        cx,
                                                    );
                                                }
                                            }),
                                        ))
                                        .child(sftp_action_btn(
                                            "sftp-local-del",
                                            IconName::Delete,
                                            String::new(),
                                            palette,
                                            cx.listener(|this, _, window, cx| {
                                                this.delete_selected_local(window, cx);
                                            }),
                                        ))
                                        .child(sftp_action_btn(
                                            "sftp-local-refresh",
                                            IconName::RefreshCw,
                                            String::new(),
                                            palette,
                                            cx.listener(|this, _, window, cx| {
                                                this.reload_local(window, cx);
                                            }),
                                        ))
                                        .child(sftp_action_btn(
                                            "sftp-upload-btn",
                                            IconName::Upload,
                                            upload_label,
                                            palette,
                                            cx.listener(|this, _, _, cx| {
                                                this.upload_selected(cx);
                                            }),
                                        )),
                                ),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_h_0()
                                .child(DataTable::new(&self.local_table).bordered(false)),
                        ),
                )
                // Right: Remote SFTP pane
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .rounded(px(RADIUS_CARD))
                        .bg(rgb_hsla(palette.bg_surface))
                        .border_1()
                        .border_color(rgba_hsla(palette.border_subtle))
                        .shadow(palette.card_shadow())
                        .overflow_hidden()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .px(px(14.0))
                                .py(px(10.0))
                                .bg(rgb_hsla(palette.bg_subtle))
                                .border_b_1()
                                .border_color(rgba_hsla(palette.border_subtle))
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
                                                .rounded(px(RADIUS_SM))
                                                .bg(remote_tile_bg)
                                                .text_color(remote_tile_fg)
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .child(
                                                    Icon::new(IconName::Server)
                                                        .w(px(15.0))
                                                        .h(px(15.0)),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(14.0))
                                                .font_semibold()
                                                .text_color(rgb_hsla(palette.text_primary))
                                                .truncate()
                                                .child(SharedString::from(remote_label)),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(4.0))
                                        .child(sftp_action_btn(
                                            "sftp-remote-up",
                                            IconName::ArrowUp,
                                            "..".to_string(),
                                            palette,
                                            cx.listener(|this, _, window, cx| {
                                                this.navigate_remote_up(window, cx);
                                            }),
                                        ))
                                        .child(sftp_action_btn(
                                            "sftp-remote-mkdir",
                                            IconName::Plus,
                                            String::new(),
                                            palette,
                                            cx.listener(|this, _, window, cx| {
                                                if this.remote_client.is_some() {
                                                    this.open_inline_prompt(
                                                        InlineOpKind::RemoteMkdir,
                                                        "Remote Folder Name".to_string(),
                                                        String::new(),
                                                        window,
                                                        cx,
                                                    );
                                                }
                                            }),
                                        ))
                                        .child(sftp_action_btn(
                                            "sftp-remote-rename",
                                            IconName::Pencil,
                                            String::new(),
                                            palette,
                                            cx.listener(|this, _, window, cx| {
                                                if let Some(entry) = this.selected_remote_entry(cx)
                                                {
                                                    this.open_inline_prompt(
                                                        InlineOpKind::RemoteRename {
                                                            old_path: entry.path,
                                                        },
                                                        "Rename To".to_string(),
                                                        entry.name,
                                                        window,
                                                        cx,
                                                    );
                                                }
                                            }),
                                        ))
                                        .child(sftp_action_btn(
                                            "sftp-remote-chmod",
                                            IconName::Lock,
                                            String::new(),
                                            palette,
                                            cx.listener(|this, _, window, cx| {
                                                if let Some(entry) = this.selected_remote_entry(cx)
                                                {
                                                    let cur = entry.permissions_octal();
                                                    this.open_inline_prompt(
                                                        InlineOpKind::RemoteChmod {
                                                            path: entry.path,
                                                        },
                                                        "Chmod Octal".to_string(),
                                                        cur,
                                                        window,
                                                        cx,
                                                    );
                                                }
                                            }),
                                        ))
                                        .child(sftp_action_btn(
                                            "sftp-remote-del",
                                            IconName::Delete,
                                            String::new(),
                                            palette,
                                            cx.listener(|this, _, window, cx| {
                                                this.delete_selected_remote(window, cx);
                                            }),
                                        ))
                                        .child(sftp_action_btn(
                                            "sftp-remote-refresh",
                                            IconName::RefreshCw,
                                            String::new(),
                                            palette,
                                            cx.listener(|this, _, window, cx| {
                                                this.reload_remote(window, cx);
                                            }),
                                        ))
                                        .child(sftp_action_btn(
                                            "sftp-remote-edit",
                                            IconName::FileText,
                                            quick_edit_label,
                                            palette,
                                            cx.listener(|this, _, window, cx| {
                                                this.quick_edit_selected(window, cx);
                                            }),
                                        ))
                                        .child(sftp_action_btn(
                                            "sftp-download-btn",
                                            IconName::Download,
                                            download_label,
                                            palette,
                                            cx.listener(|this, _, _, cx| {
                                                this.download_selected(cx);
                                            }),
                                        )),
                                ),
                        )
                        .child(remote_body),
                ),
        )
        .child(transfer_bar)
    }
}

fn sftp_action_btn(
    id: &'static str,
    icon: IconName,
    label: String,
    palette: WarmPalette,
    on_click: impl Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let mut btn = div()
        .id(id)
        .cursor_pointer()
        .h(px(28.0))
        .px(px(8.0))
        .rounded(px(RADIUS_SM))
        .bg(rgb_hsla(palette.bg_surface))
        .border_1()
        .border_color(rgba_hsla(palette.border_subtle))
        .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
        .text_size(px(13.0))
        .text_color(rgb_hsla(palette.text_secondary))
        .flex()
        .items_center()
        .gap(px(5.0))
        .on_click(on_click)
        .child(Icon::new(icon).w(px(14.0)).h(px(14.0)));

    if !label.is_empty() {
        btn = btn.child(SharedString::from(label));
    }
    btn
}

fn parent_remote_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_string();
    }
    match trimmed.rsplit_once('/') {
        Some(("", _)) => "/".to_string(),
        Some((parent, _)) => parent.to_string(),
        None => "/".to_string(),
    }
}

fn remote_breadcrumbs(path: &str) -> Vec<(String, String)> {
    let mut crumbs = vec![("/".to_string(), "/".to_string())];
    let mut acc = String::new();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        acc.push('/');
        acc.push_str(part);
        crumbs.push((part.to_string(), acc.clone()));
    }
    crumbs
}

fn format_modified(ts: Option<i64>) -> String {
    ts.and_then(|secs| chrono::DateTime::from_timestamp(secs, 0))
        .map(|dt| dt.format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "--".to_string())
}

fn prepare_demo_local_dir(data_dir: &Path) -> PathBuf {
    let demo_dir = data_dir.join("demo_files");
    let _ = std::fs::create_dir_all(demo_dir.join("configs"));
    let _ = std::fs::create_dir_all(demo_dir.join("deploy"));
    let samples = [
        (
            "docker-compose.yml",
            "services:\n  api:\n    image: ghcr.io/example/api:latest\n    ports:\n      - \"8080:8080\"\n",
        ),
        (
            "nginx.conf",
            "server {\n    listen 443 ssl;\n    server_name api.internal;\n    location / { proxy_pass http://127.0.0.1:8080; }\n}\n",
        ),
        (
            "README.md",
            "# Workspace Artifacts\n\nSynthetic local workspace directory for sandboxed SFTP inspection.\n",
        ),
    ];
    for (name, body) in samples {
        let path = demo_dir.join(name);
        if !path.exists() {
            let _ = std::fs::write(path, body);
        }
    }
    demo_dir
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
