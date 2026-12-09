use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use gpui_kit::assets::IconName;
use gpui_kit::base::StyledExt;
use gpui_kit::component::Icon;
use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    App, AppContext, Context, Entity, EventEmitter, FocusHandle, Focusable, InteractiveElement,
    IntoElement, ParentElement, Render, SharedString, StatefulInteractiveElement, Styled,
    Subscription, Task, Window, div, px,
};
use terratty_core::{SharedRuntime, TagColor};
use terratty_sftp::{
    BatchId, BatchPreflightPreview, ConflictResolution, DEFAULT_TEXT_MAX_BYTES,
    DirectoryTransferFailure, DirectoryTransferReport, DirectoryTransferState, FileEntry,
    OverwritePolicy, RetryPreflightReport, SftpClient, SftpError, SourceCheckStatus, TaskId,
    TransferBatch, TransferDirection, TransferFailureKind, TransferJob, TransferQueue,
    TransferStatus, TransferTask, delete_local, join_remote_path, list_local_dir, mkdir_local,
    rename_local,
};
use terratty_ssh::SshSession;
use uuid::Uuid;

use crate::ssh_progress::SshAttemptOrigin;
use crate::state::AppState;
use crate::theme::{
    RADIUS_CARD, RADIUS_LG, RADIUS_MD, RADIUS_PILL, RADIUS_SM, RADIUS_XS, WarmPalette, rgb_hsla,
    rgba_hsla,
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
    SaveAsRetry { batch_id: BatchId, task_id: TaskId },
}

impl InlineOpKind {
    fn is_remote_scoped(&self) -> bool {
        matches!(
            self,
            Self::RemoteMkdir
                | Self::RemoteRename { .. }
                | Self::RemoteChmod { .. }
                | Self::SaveAsRetry { .. }
        )
    }
}

struct InlinePrompt {
    kind: InlineOpKind,
    label: String,
    input: Entity<InputState>,
    _sub: Subscription,
}

#[derive(Clone, Copy)]
struct TaskRowLabels<'a> {
    cancel: &'a str,
    retry_single: &'a str,
    save_as: &'a str,
    reconfirm: &'a str,
}

const MAX_RETAINED_DIRECTORY_REPORTS: usize = 5;

/// Selection state for a single SFTP file pane (local or remote).
///
/// Tracks both the single focused `active_row` (used for folder navigation, rename, delete,
/// chmod, and quick-edit) and multi-selected regular file paths (via checkboxes, Ctrl/Cmd+click,
/// or Shift+click) used for batch uploads and downloads.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct PaneSelectionState {
    active_row: Option<usize>,
    anchor_row: Option<usize>,
    checked_paths: HashSet<String>,
}

impl PaneSelectionState {
    fn clear(&mut self) {
        self.active_row = None;
        self.anchor_row = None;
        self.checked_paths.clear();
    }

    fn clear_checked(&mut self) {
        self.checked_paths.clear();
    }

    fn retain_existing(&mut self, entries: &[FileEntry]) {
        let valid_files: HashSet<&str> = entries
            .iter()
            .filter(|e| !e.is_dir)
            .map(|e| e.path.as_str())
            .collect();
        self.checked_paths
            .retain(|path| valid_files.contains(path.as_str()));
        if self.active_row.is_some_and(|idx| idx >= entries.len()) {
            self.active_row = None;
        }
        if self.anchor_row.is_some_and(|idx| idx >= entries.len()) {
            self.anchor_row = None;
        }
    }

    fn is_checked(&self, path: &str) -> bool {
        self.checked_paths.contains(path)
    }

    fn checked_count(&self) -> usize {
        self.checked_paths.len()
    }

    fn regular_file_count(entries: &[FileEntry]) -> usize {
        entries.iter().filter(|e| !e.is_dir).count()
    }

    fn all_regular_files_checked(&self, entries: &[FileEntry]) -> bool {
        let total = Self::regular_file_count(entries);
        total > 0 && self.checked_paths.len() == total
    }

    fn toggle_select_all_regular(&mut self, entries: &[FileEntry]) {
        if self.all_regular_files_checked(entries) {
            self.checked_paths.clear();
        } else {
            self.checked_paths.clear();
            for entry in entries.iter().filter(|e| !e.is_dir) {
                self.checked_paths.insert(entry.path.clone());
            }
        }
    }

    fn toggle_checkbox(&mut self, entries: &[FileEntry], row_ix: usize) {
        let Some(entry) = entries.get(row_ix) else {
            return;
        };
        self.active_row = Some(row_ix);
        self.anchor_row = Some(row_ix);
        if entry.is_dir {
            return;
        }
        if !self.checked_paths.remove(&entry.path) {
            self.checked_paths.insert(entry.path.clone());
        }
    }

    fn handle_row_click(
        &mut self,
        entries: &[FileEntry],
        row_ix: usize,
        ctrl_or_cmd: bool,
        shift: bool,
    ) {
        let Some(entry) = entries.get(row_ix) else {
            return;
        };
        if shift {
            let anchor = self.anchor_row.or(self.active_row).unwrap_or(row_ix);
            let (start, end) = if anchor <= row_ix {
                (anchor, row_ix)
            } else {
                (row_ix, anchor)
            };
            if !ctrl_or_cmd {
                self.checked_paths.clear();
            }
            for item in entries.iter().skip(start).take(end - start + 1) {
                if !item.is_dir {
                    self.checked_paths.insert(item.path.clone());
                }
            }
            self.active_row = Some(row_ix);
            self.anchor_row = Some(anchor);
        } else if ctrl_or_cmd {
            if !entry.is_dir && !self.checked_paths.remove(&entry.path) {
                self.checked_paths.insert(entry.path.clone());
            }
            self.active_row = Some(row_ix);
            self.anchor_row = Some(row_ix);
        } else {
            self.checked_paths.clear();
            if !entry.is_dir {
                self.checked_paths.insert(entry.path.clone());
            }
            self.active_row = Some(row_ix);
            self.anchor_row = Some(row_ix);
        }
    }

    fn selected_regular_files(&self, entries: &[FileEntry]) -> Vec<FileEntry> {
        if !self.checked_paths.is_empty() {
            return entries
                .iter()
                .filter(|e| !e.is_dir && self.checked_paths.contains(&e.path))
                .cloned()
                .collect();
        }
        if let Some(entry) = self.active_row.and_then(|idx| entries.get(idx))
            && !entry.is_dir
        {
            return vec![entry.clone()];
        }
        Vec::new()
    }
}

/// Tracked aggregate state for a recursive directory upload or download operation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DirectoryTransferRecord {
    id: Uuid,
    report: DirectoryTransferReport,
    completed_jobs: usize,
    cancelled_jobs: usize,
    failed_jobs: Vec<DirectoryTransferFailure>,
}

impl DirectoryTransferRecord {
    fn new(report: DirectoryTransferReport) -> Self {
        Self {
            id: Uuid::new_v4(),
            report,
            completed_jobs: 0,
            cancelled_jobs: 0,
            failed_jobs: Vec::new(),
        }
    }

    fn sync_from_jobs(&mut self, jobs: &[TransferJob]) {
        let mut completed = 0usize;
        let mut cancelled = 0usize;
        let mut failed = Vec::new();
        for job_id in &self.report.enqueued_job_ids {
            if let Some(job) = jobs.iter().find(|j| j.id == *job_id) {
                match &job.status {
                    TransferStatus::Completed => completed += 1,
                    TransferStatus::Cancelled => cancelled += 1,
                    TransferStatus::Failed(err) => {
                        let path = match job.direction {
                            TransferDirection::Upload => job.local_path.display().to_string(),
                            TransferDirection::Download => job.remote_path.clone(),
                        };
                        failed.push(DirectoryTransferFailure {
                            path,
                            error: err.clone(),
                        });
                    }
                    TransferStatus::Queued | TransferStatus::Running | TransferStatus::Skipped => {}
                }
            }
        }
        self.completed_jobs = completed;
        self.cancelled_jobs = cancelled;
        self.failed_jobs = failed;
    }

    fn all_failures(&self) -> Vec<DirectoryTransferFailure> {
        let mut out = self.report.failures.clone();
        out.extend(self.failed_jobs.iter().cloned());
        out
    }

    fn failed_count(&self) -> usize {
        self.report.failures.len() + self.failed_jobs.len()
    }

    fn has_failures(&self) -> bool {
        self.failed_count() > 0
    }

    fn aggregate_state(&self) -> DirectoryTransferState {
        let total_failures = self.failed_count();
        if total_failures == 0 {
            DirectoryTransferState::Completed
        } else if self.report.enqueued_count() > self.failed_jobs.len() {
            DirectoryTransferState::PartialSuccess
        } else {
            DirectoryTransferState::Failed
        }
    }

    fn failed_paths_preview(&self, max_items: usize) -> String {
        let failures = self.all_failures();
        let mut shown: Vec<String> = failures
            .iter()
            .take(max_items)
            .map(|f| format!("{}: {}", f.path, f.error))
            .collect();
        if failures.len() > max_items {
            shown.push(format!("+{} more", failures.len() - max_items));
        }
        shown.join("; ")
    }

    fn format_banner(&self) -> String {
        let verb = match self.report.direction {
            TransferDirection::Upload => "Directory upload",
            TransferDirection::Download => "Directory download",
        };
        let enqueued = self.report.enqueued_count();
        let failed = self.failed_count();
        match self.aggregate_state() {
            DirectoryTransferState::Completed => {
                format!("{verb}: {enqueued} file(s) enqueued")
            }
            DirectoryTransferState::PartialSuccess => {
                let preview = self.failed_paths_preview(3);
                format!("{verb} partial: {enqueued} enqueued, {failed} failed ({preview})")
            }
            DirectoryTransferState::Failed => {
                let preview = self.failed_paths_preview(3);
                format!("{verb} failed: {enqueued} enqueued, {failed} failed ({preview})")
            }
        }
    }
}

/// Retains recent directory transfer outcomes so traversal and per-file errors remain visible.
#[derive(Debug, Default)]
struct DirectoryTransferStore {
    records: Vec<DirectoryTransferRecord>,
}

impl DirectoryTransferStore {
    fn record_report(&mut self, report: DirectoryTransferReport) -> Option<String> {
        let record = DirectoryTransferRecord::new(report);
        let notice = record.has_failures().then(|| record.format_banner());
        self.records.insert(0, record);
        self.records.truncate(MAX_RETAINED_DIRECTORY_REPORTS);
        notice
    }

    fn sync_jobs(&mut self, jobs: &[TransferJob]) {
        for record in &mut self.records {
            record.sync_from_jobs(jobs);
        }
    }

    fn records(&self) -> &[DirectoryTransferRecord] {
        &self.records
    }

    fn has_any_failures(&self) -> bool {
        self.records
            .iter()
            .any(DirectoryTransferRecord::has_failures)
    }

    fn clear(&mut self) {
        self.records.clear();
    }
}

/// Tracks SFTP host attachment, live SSH transport identity, and per-host transfer queues.
///
/// Distinguishes same-host reconnects (which preserve and rebind the existing `TransferQueue`
/// so failed batch items can be retried after session recovery) from host switches (which must
/// clear stale conflict/retry previews and transfer state).
#[derive(Default)]
struct SftpSessionTracker {
    attached_host_id: Option<Uuid>,
    pending_host_id: Option<Uuid>,
    bound_ssh_session: Option<SshSession>,
    connecting: bool,
    connect_generation: u64,
    queues_by_host: HashMap<Uuid, TransferQueue>,
}

impl SftpSessionTracker {
    fn is_tracking_host(&self, host_id: Uuid) -> bool {
        self.attached_host_id == Some(host_id) || self.pending_host_id == Some(host_id)
    }

    fn is_bound_to_live_session(
        &self,
        host_id: Uuid,
        session: &SshSession,
        has_remote_client: bool,
    ) -> bool {
        let Some(bound) = self.bound_ssh_session.as_ref() else {
            return false;
        };
        if !bound.same_connection(session) || !bound.is_connected() {
            return false;
        }
        (self.attached_host_id == Some(host_id) && has_remote_client)
            || (self.connecting && self.pending_host_id == Some(host_id))
    }

    /// Begin a fresh SSH dial for `host_id`.
    ///
    /// Returns `(generation, switching_host)`. When `switching_host` is true, the caller must
    /// immediately clear host-scoped previews and transfer UI state.
    fn begin_dial(&mut self, host_id: Uuid) -> (u64, bool) {
        let switching_host = self.attached_host_id.is_some_and(|prev| prev != host_id)
            || self.pending_host_id.is_some_and(|prev| prev != host_id);
        if switching_host {
            self.attached_host_id = None;
            self.bound_ssh_session = None;
        }
        self.pending_host_id = Some(host_id);
        self.connecting = true;
        self.connect_generation = self.connect_generation.wrapping_add(1);
        (self.connect_generation, switching_host)
    }

    /// Begin opening an SFTP subsystem channel on `session` for `host_id`.
    ///
    /// Returns `(generation, same_host)`. `same_host` is true only when `attached_host_id`
    /// already points to `host_id` (i.e. a same-host reconnect), never on a fresh switch from
    /// another host.
    fn begin_attach(&mut self, host_id: Uuid, session: SshSession) -> (u64, bool) {
        let same_host = self.attached_host_id == Some(host_id);
        if !same_host {
            self.attached_host_id = None;
        }
        self.pending_host_id = Some(host_id);
        self.bound_ssh_session = Some(session);
        self.connecting = true;
        self.connect_generation = self.connect_generation.wrapping_add(1);
        (self.connect_generation, same_host)
    }

    /// Complete an in-flight SFTP attach if `generation` is still current.
    ///
    /// Reuses and rebinds any existing `TransferQueue` for `host_id` so tracked batches and
    /// completion receipts survive disconnects and reconnects.
    fn complete_attach(
        &mut self,
        generation: u64,
        host_id: Uuid,
        client: SftpClient,
        data_dir: &Path,
    ) -> Option<(TransferQueue, bool)> {
        if self.connect_generation != generation {
            return None;
        }
        let same_host = self.attached_host_id == Some(host_id);
        self.connecting = false;
        self.attached_host_id = Some(host_id);
        self.pending_host_id = Some(host_id);

        let host_identity = host_id.to_string();
        let queue = if let Some(existing) = self.queues_by_host.get(&host_id) {
            existing.set_host_identity(host_identity);
            existing.rebind_client(client);
            existing.clone()
        } else {
            let created = TransferQueue::new(client).with_host_identity(host_identity);
            let persist_path = data_dir.join(format!("sftp_batches_{host_id}.json"));
            let _ = created.enable_persistence(persist_path);
            self.queues_by_host.insert(host_id, created.clone());
            created
        };
        Some((queue, same_host))
    }

    fn fail_attempt(&mut self, generation: u64) -> bool {
        if self.connect_generation != generation {
            return false;
        }
        self.connecting = false;
        self.bound_ssh_session = None;
        true
    }
}

/// Dual-pane SFTP workspace panel wired end-to-end to `terratty_sftp::SftpClient` and `TransferQueue`.
pub struct SftpPanel {
    app_state: Entity<AppState>,
    focus_handle: FocusHandle,
    local_dir: PathBuf,
    local_entries: Vec<FileEntry>,
    local_selection: PaneSelectionState,

    session_tracker: SftpSessionTracker,
    remote_host_label: Option<String>,
    remote_client: Option<SftpClient>,
    transfer_queue: Option<TransferQueue>,
    remote_dir: String,
    remote_entries: Vec<FileEntry>,
    remote_selection: PaneSelectionState,

    preflight_busy: bool,
    error_message: Option<String>,
    inline_prompt: Option<InlinePrompt>,
    conflict_preview: Option<BatchPreflightPreview>,
    retry_preview: Option<RetryPreflightReport>,

    transfers_expanded: bool,
    overwrite_policy: OverwritePolicy,
    transfer_jobs: Vec<TransferJob>,
    transfer_batches: Vec<TransferBatch>,
    transfer_speeds: HashMap<Uuid, f64>,
    dir_transfers: DirectoryTransferStore,
    _progress_task: Option<Task<()>>,
}

impl SftpPanel {
    pub fn new(app_state: Entity<AppState>, _window: &mut Window, cx: &mut Context<Self>) -> Self {
        let local_dir = {
            let st = app_state.read(cx);
            if st.audit_mode && st.demo_workspace {
                prepare_demo_local_dir(&st.data_dir)
            } else {
                std::env::var_os("HOME")
                    .or_else(|| std::env::var_os("USERPROFILE"))
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."))
            }
        };
        let local_entries = list_local_dir(&local_dir).unwrap_or_default();

        Self {
            app_state,
            focus_handle: cx.focus_handle(),
            local_dir,
            local_entries,
            local_selection: PaneSelectionState::default(),
            session_tracker: SftpSessionTracker::default(),
            remote_host_label: None,
            remote_client: None,
            transfer_queue: None,
            remote_dir: "/".to_string(),
            remote_entries: Vec::new(),
            remote_selection: PaneSelectionState::default(),
            preflight_busy: false,
            error_message: None,
            inline_prompt: None,
            conflict_preview: None,
            retry_preview: None,
            transfers_expanded: true,
            overwrite_policy: OverwritePolicy::Overwrite,
            transfer_jobs: Vec::new(),
            transfer_batches: Vec::new(),
            transfer_speeds: HashMap::new(),
            dir_transfers: DirectoryTransferStore::default(),
            _progress_task: None,
        }
    }

    /// Returns true if the SFTP panel is currently attached to or connecting to `host_id`.
    pub fn is_tracking_host(&self, host_id: Uuid) -> bool {
        self.session_tracker.is_tracking_host(host_id)
    }

    fn clear_host_scoped_state(&mut self) {
        self.conflict_preview = None;
        self.retry_preview = None;
        self.transfer_speeds.clear();
        self.dir_transfers.clear();
        self.remote_selection.clear();
        self.remote_entries.clear();
        self.remote_client = None;
        self.transfer_queue = None;
        self.transfer_jobs.clear();
        self.transfer_batches.clear();
        self._progress_task = None;
        if self
            .inline_prompt
            .as_ref()
            .is_some_and(|p| p.kind.is_remote_scoped())
        {
            self.inline_prompt = None;
        }
    }

    /// Attach to the currently active SSH session if SFTP is not already bound to the same live transport.
    pub fn sync_from_active_session(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let active = self.app_state.read(cx).active_ssh_session();
        let Some((host_id, session)) = active else {
            return;
        };
        if !session.is_connected() {
            return;
        }
        if self.session_tracker.is_bound_to_live_session(
            host_id,
            &session,
            self.remote_client.is_some(),
        ) {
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
        let (existing, host_opt, ssh_progress) = {
            let st = self.app_state.read(cx);
            let existing = st
                .get_live_ssh_session(host_id)
                .filter(SshSession::is_connected);
            let host = st.hosts.iter().find(|h| h.id == host_id).cloned();
            (existing, host, st.ssh_progress.clone())
        };

        let Some(host) = host_opt else {
            return;
        };
        let label = host.name.clone();

        if let Some(session) = existing {
            let attempt_id = ssh_progress.begin_attempt(&host, SshAttemptOrigin::Sftp, 15, true);
            ssh_progress.mark_connected(
                attempt_id,
                Some(session.auth_method()),
                "Reused live multiplexed SSH session for SFTP",
            );
            self.attach_sftp_session(host_id, label, session, window, cx);
            return;
        }

        let attempt_id = ssh_progress.begin_attempt(
            &host,
            SshAttemptOrigin::Sftp,
            terratty_ssh::DEFAULT_CONNECT_TIMEOUT.as_secs(),
            false,
        );
        let cfg = self
            .app_state
            .read(cx)
            .build_ssh_connect_config_with_progress(&host, attempt_id);

        let (generation, switching_host) = self.session_tracker.begin_dial(host_id);
        if switching_host {
            self.clear_host_scoped_state();
        }
        self.error_message = None;
        self.remote_host_label = Some(label.clone());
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
                        "SSH session ready; attaching SFTP v3 subsystem",
                    );
                }
                Err(err) => {
                    progress_for_task.mark_failed(attempt_id, format!("SSH connect failed: {err}"));
                }
            }
            let _ = tx.send(res);
        });
        let abort_handle = join_handle.abort_handle();
        ssh_progress.register_cancel_hook(
            attempt_id,
            std::sync::Arc::new(move || abort_handle.abort()),
        );

        let app_state = self.app_state.clone();
        cx.spawn_in(window, async move |this, cx| {
            let outcome = match rx.await {
                Ok(res) => res,
                Err(_) => {
                    let _ = this.update_in(cx, |panel, _window, cx| {
                        if panel.session_tracker.connect_generation == generation {
                            panel.session_tracker.fail_attempt(generation);
                            panel.error_message = Some("SSH connection cancelled".to_string());
                            cx.notify();
                        }
                    });
                    return;
                }
            };
            let _ = this.update_in(cx, |panel, window, cx| {
                if panel.session_tracker.connect_generation != generation {
                    return;
                }
                match outcome {
                    Ok(session) => {
                        app_state.update(cx, |st, _| {
                            st.register_ssh_session(host_id, session.clone());
                        });
                        cx.emit(SftpPanelEvent::SessionConnected);
                        panel.attach_sftp_session(host_id, label, session, window, cx);
                    }
                    Err(err) => {
                        panel.session_tracker.fail_attempt(generation);
                        let msg = format!("SSH connect failed: {err}");
                        panel.error_message = Some(msg.clone());
                        cx.emit(SftpPanelEvent::Toast(msg));
                        cx.notify();
                    }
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
        let (generation, same_host) = self.session_tracker.begin_attach(host_id, session.clone());
        if !same_host {
            self.clear_host_scoped_state();
        }
        self.error_message = None;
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
            let _ = this.update_in(cx, |panel, window, cx| match outcome {
                Ok((client, home, entries)) => {
                    let data_dir = panel.app_state.read(cx).data_dir.clone();
                    let Some((queue, same_host)) = panel.session_tracker.complete_attach(
                        generation,
                        host_id,
                        client.clone(),
                        &data_dir,
                    ) else {
                        return;
                    };

                    panel.remote_client = Some(client);
                    panel.transfer_queue = Some(queue.clone());
                    panel.remote_dir = home;
                    panel.remote_entries = entries;
                    panel.remote_selection.clear();
                    panel.transfer_jobs = queue.list_jobs();
                    panel.transfer_batches = queue.list_batches();
                    if !same_host {
                        panel.transfer_speeds.clear();
                        panel.dir_transfers.clear();
                    } else {
                        panel.dir_transfers.sync_jobs(&panel.transfer_jobs);
                    }
                    panel.start_progress_listener(queue, window, cx);
                    cx.notify();
                }
                Err(err) => {
                    if !panel.session_tracker.fail_attempt(generation) {
                        return;
                    }
                    let msg = format!("SFTP open failed: {err}");
                    panel.error_message = Some(msg.clone());
                    cx.emit(SftpPanelEvent::Toast(msg));
                    cx.notify();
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
                        let failed = matches!(progress.status, TransferStatus::Failed(_));
                        let direction = progress.direction;
                        let job_id = progress.job_id;
                        let bps = progress.bytes_per_sec;
                        let ok = this
                            .update_in(cx, |panel, window, cx| {
                                panel.transfer_speeds.insert(job_id, bps);
                                if let Some(ref q) = panel.transfer_queue {
                                    panel.transfer_jobs = q.list_jobs();
                                    panel.transfer_batches = q.list_batches();
                                    panel.dir_transfers.sync_jobs(&panel.transfer_jobs);
                                }
                                if failed {
                                    panel.transfers_expanded = true;
                                }
                                if completed {
                                    match direction {
                                        TransferDirection::Upload => {
                                            panel.reload_remote(window, cx);
                                        }
                                        TransferDirection::Download => {
                                            panel.reload_local(cx);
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
                                    panel.transfer_batches = q.list_batches();
                                    panel.dir_transfers.sync_jobs(&panel.transfer_jobs);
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

    fn reload_local(&mut self, cx: &mut Context<Self>) {
        self.local_entries = list_local_dir(&self.local_dir).unwrap_or_default();
        self.local_selection.retain_existing(&self.local_entries);
        cx.notify();
    }

    fn set_remote_entries(&mut self, entries: Vec<FileEntry>, cx: &mut Context<Self>) {
        self.remote_entries = entries;
        self.remote_selection.retain_existing(&self.remote_entries);
        cx.notify();
    }

    pub fn reload_remote(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.remote_client.is_none() {
            return;
        }
        let dir = self.remote_dir.clone();
        self.navigate_remote_to(dir, window, cx);
    }

    fn navigate_remote_to(&mut self, path: String, window: &mut Window, cx: &mut Context<Self>) {
        let Some(client) = self.remote_client.clone() else {
            return;
        };
        let changing_dir = path != self.remote_dir;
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
            let _ = this.update(cx, |panel, cx| match outcome {
                Ok((new_dir, entries)) => {
                    panel.remote_dir = new_dir;
                    if changing_dir {
                        panel.remote_selection.clear();
                    }
                    panel.set_remote_entries(entries, cx);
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

    fn navigate_local_up(&mut self, cx: &mut Context<Self>) {
        if let Some(parent) = self.local_dir.parent().map(Path::to_path_buf) {
            self.local_dir = parent;
            self.local_selection.clear();
            self.reload_local(cx);
        }
    }

    fn navigate_remote_up(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let parent = parent_remote_path(&self.remote_dir);
        self.navigate_remote_to(parent, window, cx);
    }

    fn selected_local_entry(&self) -> Option<FileEntry> {
        self.local_selection
            .active_row
            .and_then(|idx| self.local_entries.get(idx))
            .cloned()
    }

    fn selected_remote_entry(&self) -> Option<FileEntry> {
        self.remote_selection
            .active_row
            .and_then(|idx| self.remote_entries.get(idx))
            .cloned()
    }

    fn handle_directory_transfer_report(
        &mut self,
        report: DirectoryTransferReport,
        cx: &mut Context<Self>,
    ) {
        if let Some(ref q) = self.transfer_queue {
            self.transfer_jobs = q.list_jobs();
            self.transfer_batches = q.list_batches();
        }
        let notice = self.dir_transfers.record_report(report);
        self.dir_transfers.sync_jobs(&self.transfer_jobs);
        self.transfers_expanded = true;
        if let Some(summary) = notice {
            self.error_message = Some(summary.clone());
            cx.emit(SftpPanelEvent::Toast(summary));
        }
        cx.notify();
    }

    fn upload_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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

        let selected_files = self
            .local_selection
            .selected_regular_files(&self.local_entries);
        if selected_files.is_empty() {
            let Some(entry) = self.selected_local_entry() else {
                return;
            };
            if !entry.is_dir {
                return;
            }
            let local_path = PathBuf::from(&entry.path);
            let remote_dest = join_remote_path(&self.remote_dir, &entry.name);
            let policy = self.overwrite_policy;
            let q = queue.clone();
            let (tx, rx) = tokio::sync::oneshot::channel();
            SharedRuntime::global().spawn(async move {
                let report = q
                    .enqueue_upload_dir_with_policy(&local_path, &remote_dest, policy)
                    .await;
                let _ = tx.send(report);
            });
            cx.spawn(async move |this, cx| {
                let Ok(report) = rx.await else {
                    return;
                };
                let _ = this.update(cx, |panel, cx| {
                    panel.handle_directory_transfer_report(report, cx);
                });
            })
            .detach();
            self.transfers_expanded = true;
            self.transfer_jobs = queue.list_jobs();
            cx.notify();
            return;
        }

        if self.preflight_busy {
            return;
        }
        let local_paths: Vec<PathBuf> = selected_files
            .into_iter()
            .map(|entry| PathBuf::from(entry.path))
            .collect();
        let remote_dir = self.remote_dir.clone();
        self.preflight_busy = true;
        self.error_message = None;
        cx.notify();

        let (tx, rx) = tokio::sync::oneshot::channel();
        SharedRuntime::global().spawn(async move {
            let res = queue
                .preflight_batch_upload(&local_paths, &remote_dir)
                .await;
            let _ = tx.send(res);
        });

        cx.spawn_in(window, async move |this, cx| {
            let Ok(outcome) = rx.await else {
                return;
            };
            let _ = this.update(cx, |panel, cx| {
                panel.preflight_busy = false;
                match outcome {
                    Ok(preview) => {
                        if preview.has_conflicts() {
                            panel.conflict_preview = Some(preview);
                            cx.notify();
                        } else {
                            panel.commit_conflict_preview(preview, cx);
                        }
                    }
                    Err(err) => {
                        let msg = format!("Upload preflight failed: {err}");
                        panel.error_message = Some(msg.clone());
                        cx.emit(SftpPanelEvent::Toast(msg));
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    fn download_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(queue) = self.transfer_queue.clone() else {
            return;
        };

        let selected_files = self
            .remote_selection
            .selected_regular_files(&self.remote_entries);
        if selected_files.is_empty() {
            let Some(entry) = self.selected_remote_entry() else {
                return;
            };
            if !entry.is_dir {
                return;
            }
            let local_dest = self.local_dir.join(&entry.name);
            let remote_path = entry.path;
            let policy = self.overwrite_policy;
            let q = queue.clone();
            let (tx, rx) = tokio::sync::oneshot::channel();
            SharedRuntime::global().spawn(async move {
                let report = q
                    .enqueue_download_dir_with_policy(&remote_path, &local_dest, policy)
                    .await;
                let _ = tx.send(report);
            });
            cx.spawn(async move |this, cx| {
                let Ok(report) = rx.await else {
                    return;
                };
                let _ = this.update(cx, |panel, cx| {
                    panel.handle_directory_transfer_report(report, cx);
                });
            })
            .detach();
            self.transfers_expanded = true;
            self.transfer_jobs = queue.list_jobs();
            cx.notify();
            return;
        }

        if self.preflight_busy {
            return;
        }
        let remote_paths: Vec<String> = selected_files.into_iter().map(|e| e.path).collect();
        let local_dir = self.local_dir.clone();
        self.preflight_busy = true;
        self.error_message = None;
        cx.notify();

        let (tx, rx) = tokio::sync::oneshot::channel();
        SharedRuntime::global().spawn(async move {
            let res = queue
                .preflight_batch_download(&remote_paths, &local_dir)
                .await;
            let _ = tx.send(res);
        });

        cx.spawn_in(window, async move |this, cx| {
            let Ok(outcome) = rx.await else {
                return;
            };
            let _ = this.update(cx, |panel, cx| {
                panel.preflight_busy = false;
                match outcome {
                    Ok(preview) => {
                        if preview.has_conflicts() {
                            panel.conflict_preview = Some(preview);
                            cx.notify();
                        } else {
                            panel.commit_conflict_preview(preview, cx);
                        }
                    }
                    Err(err) => {
                        let msg = format!("Download preflight failed: {err}");
                        panel.error_message = Some(msg.clone());
                        cx.emit(SftpPanelEvent::Toast(msg));
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    fn commit_conflict_preview(&mut self, preview: BatchPreflightPreview, cx: &mut Context<Self>) {
        let Some(queue) = self.transfer_queue.clone() else {
            return;
        };
        let direction = preview.direction;
        let _guard = SharedRuntime::global().handle().enter();
        match queue.enqueue_batch_from_preview(preview) {
            Ok(_batch_id) => {
                self.conflict_preview = None;
                self.error_message = None;
                match direction {
                    TransferDirection::Upload => self.local_selection.clear_checked(),
                    TransferDirection::Download => self.remote_selection.clear_checked(),
                }
                self.transfers_expanded = true;
                self.transfer_jobs = queue.list_jobs();
                self.transfer_batches = queue.list_batches();
                cx.notify();
            }
            Err(err) => {
                let msg = format!("Batch transfer enqueue failed: {err}");
                self.error_message = Some(msg.clone());
                cx.emit(SftpPanelEvent::Toast(msg));
                cx.notify();
            }
        }
    }

    fn start_retry_preflight(
        &mut self,
        batch_id: BatchId,
        selected_tasks: Option<Vec<TaskId>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(queue) = self.transfer_queue.clone() else {
            return;
        };
        if self.preflight_busy {
            return;
        }
        self.preflight_busy = true;
        self.error_message = None;
        cx.notify();

        let (tx, rx) = tokio::sync::oneshot::channel();
        SharedRuntime::global().spawn(async move {
            let res = queue
                .preflight_retry_batch(batch_id, selected_tasks.as_deref())
                .await;
            let _ = tx.send(res);
        });

        cx.spawn_in(window, async move |this, cx| {
            let Ok(outcome) = rx.await else {
                return;
            };
            let _ = this.update(cx, |panel, cx| {
                panel.preflight_busy = false;
                match outcome {
                    Ok(report) => {
                        if report.items.is_empty() {
                            cx.emit(SftpPanelEvent::Toast(
                                "No retryable failed items in this batch.".to_string(),
                            ));
                            cx.notify();
                            return;
                        }
                        if report.needs_confirmation() {
                            panel.retry_preview = Some(report);
                            cx.notify();
                        } else {
                            panel.commit_retry_report(report, cx);
                        }
                    }
                    Err(err) => {
                        let msg = format!("Retry preflight failed: {err}");
                        panel.error_message = Some(msg.clone());
                        cx.emit(SftpPanelEvent::Toast(msg));
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    fn commit_retry_report(&mut self, report: RetryPreflightReport, cx: &mut Context<Self>) {
        let Some(queue) = self.transfer_queue.clone() else {
            return;
        };
        let _guard = SharedRuntime::global().handle().enter();
        match queue.execute_retry_batch(report) {
            Ok(_result) => {
                self.retry_preview = None;
                self.error_message = None;
                self.transfers_expanded = true;
                self.transfer_jobs = queue.list_jobs();
                self.transfer_batches = queue.list_batches();
                cx.notify();
            }
            Err(err) => {
                let msg = format!("Retry failed: {err}");
                self.error_message = Some(msg.clone());
                cx.emit(SftpPanelEvent::Toast(msg));
                cx.notify();
            }
        }
    }

    fn quick_edit_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(entry) = self.selected_remote_entry() else {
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
        let Some(entry) = self.selected_remote_entry() else {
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

    fn delete_selected_local(&mut self, cx: &mut Context<Self>) {
        let Some(entry) = self.selected_local_entry() else {
            return;
        };
        match delete_local(Path::new(&entry.path)) {
            Ok(()) => self.reload_local(cx),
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
                    self.reload_local(cx);
                }
            }
            InlineOpKind::LocalRename { old_path } => {
                let target = self.local_dir.join(&value);
                if let Err(err) = rename_local(&old_path, &target) {
                    cx.emit(SftpPanelEvent::Toast(format!("Local rename failed: {err}")));
                } else {
                    self.reload_local(cx);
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
            InlineOpKind::SaveAsRetry { batch_id, task_id } => {
                let Some(queue) = self.transfer_queue.clone() else {
                    return;
                };
                let (tx, rx) = tokio::sync::oneshot::channel();
                SharedRuntime::global().spawn(async move {
                    let _ = tx.send(queue.retry_task_save_as(batch_id, task_id, &value).await);
                });
                cx.spawn_in(window, async move |this, cx| {
                    if let Ok(outcome) = rx.await {
                        let _ = this.update(cx, |panel, cx| match outcome {
                            Ok(_job_id) => {
                                panel.error_message = None;
                                panel.transfers_expanded = true;
                                if let Some(ref q) = panel.transfer_queue {
                                    panel.transfer_jobs = q.list_jobs();
                                    panel.transfer_batches = q.list_batches();
                                }
                                cx.notify();
                            }
                            Err(err) => {
                                let msg = format!("Save-As retry failed: {err}");
                                panel.error_message = Some(msg.clone());
                                cx.emit(SftpPanelEvent::Toast(msg));
                                cx.notify();
                            }
                        });
                    }
                })
                .detach();
            }
        }
        cx.notify();
    }

    fn render_file_pane_list(
        &self,
        is_local: bool,
        palette: WarmPalette,
        cols: (&str, &str, &str, &str),
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let (entries, selection) = if is_local {
            (&self.local_entries, &self.local_selection)
        } else {
            (&self.remote_entries, &self.remote_selection)
        };
        let all_checked = selection.all_regular_files_checked(entries);
        let has_regular_files = PaneSelectionState::regular_file_count(entries) > 0;
        let header_id = if is_local {
            "sftp-local-select-all"
        } else {
            "sftp-remote-select-all"
        };
        let row_prefix = if is_local {
            "sftp-local-row"
        } else {
            "sftp-remote-row"
        };
        let chk_prefix = if is_local {
            "sftp-local-chk"
        } else {
            "sftp-remote-chk"
        };

        let header = div()
            .flex()
            .items_center()
            .gap(px(8.0))
            .px(px(12.0))
            .py(px(6.0))
            .bg(rgb_hsla(palette.bg_subtle))
            .border_b_1()
            .border_color(rgba_hsla(palette.border_subtle))
            .text_size(px(12.0))
            .font_medium()
            .text_color(rgb_hsla(palette.text_muted))
            .child(
                div()
                    .id(header_id)
                    .w(px(18.0))
                    .h(px(18.0))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .when(has_regular_files, |d| {
                        d.cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if is_local {
                                    this.local_selection
                                        .toggle_select_all_regular(&this.local_entries);
                                } else {
                                    this.remote_selection
                                        .toggle_select_all_regular(&this.remote_entries);
                                }
                                cx.notify();
                            }))
                    })
                    .child(render_checkbox_box(all_checked, has_regular_files, palette)),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(SharedString::from(cols.0.to_string())),
            )
            .child(
                div()
                    .w(px(78.0))
                    .flex()
                    .justify_end()
                    .child(SharedString::from(cols.1.to_string())),
            )
            .child(
                div()
                    .w(px(62.0))
                    .flex()
                    .justify_end()
                    .child(SharedString::from(cols.2.to_string())),
            )
            .child(
                div()
                    .w(px(126.0))
                    .flex()
                    .justify_end()
                    .child(SharedString::from(cols.3.to_string())),
            );

        let mut list = div()
            .id(if is_local {
                "sftp-local-list"
            } else {
                "sftp-remote-list"
            })
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col();

        for (row_ix, entry) in entries.iter().enumerate() {
            let is_checked = !entry.is_dir && selection.is_checked(&entry.path);
            let is_active = selection.active_row == Some(row_ix);
            let is_dir = entry.is_dir;
            let entry_name = entry.name.clone();
            let size_text = if entry.is_dir {
                "--".to_string()
            } else {
                format_bytes(entry.size)
            };
            let perms_text = entry.permissions_octal();
            let mod_text = format_modified(entry.modified_unix);

            let row_bg = if is_checked {
                Some(rgba_hsla(palette.accent_row))
            } else if is_active {
                Some(rgb_hsla(palette.bg_selected))
            } else {
                None
            };

            let mut row = div()
                .id((row_prefix, row_ix))
                .cursor_pointer()
                .flex()
                .items_center()
                .gap(px(8.0))
                .px(px(12.0))
                .py(px(6.0))
                .border_b_1()
                .border_color(rgba_hsla(palette.border_subtle))
                .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
                .on_click(
                    cx.listener(move |this, event: &gpui_kit::ClickEvent, window, cx| {
                        let mods = event.modifiers();
                        let ctrl_or_cmd = mods.control || mods.platform;
                        let shift = mods.shift;
                        if event.click_count() >= 2 && !ctrl_or_cmd && !shift {
                            if is_local {
                                let target = this
                                    .local_entries
                                    .get(row_ix)
                                    .filter(|e| e.is_dir)
                                    .map(|e| PathBuf::from(&e.path));
                                if let Some(dir) = target {
                                    this.local_dir = dir;
                                    this.local_selection.clear();
                                    this.reload_local(cx);
                                }
                            } else if let Some(target) = this.remote_entries.get(row_ix).cloned() {
                                if target.is_dir {
                                    this.navigate_remote_to(target.path, window, cx);
                                } else {
                                    this.quick_edit_remote_entry(target, window, cx);
                                }
                            }
                            return;
                        }
                        if is_local {
                            this.local_selection.handle_row_click(
                                &this.local_entries,
                                row_ix,
                                ctrl_or_cmd,
                                shift,
                            );
                        } else {
                            this.remote_selection.handle_row_click(
                                &this.remote_entries,
                                row_ix,
                                ctrl_or_cmd,
                                shift,
                            );
                        }
                        cx.notify();
                    }),
                );

            if let Some(bg) = row_bg {
                row = row.bg(bg);
            }

            let checkbox_cell = if is_dir {
                div()
                    .w(px(18.0))
                    .h(px(18.0))
                    .flex_shrink_0()
                    .into_any_element()
            } else {
                div()
                    .id((chk_prefix, row_ix))
                    .w(px(18.0))
                    .h(px(18.0))
                    .flex_shrink_0()
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .justify_center()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        if is_local {
                            this.local_selection
                                .toggle_checkbox(&this.local_entries, row_ix);
                        } else {
                            this.remote_selection
                                .toggle_checkbox(&this.remote_entries, row_ix);
                        }
                        cx.notify();
                    }))
                    .child(render_checkbox_box(is_checked, true, palette))
                    .into_any_element()
            };

            row = row
                .child(checkbox_cell)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .text_size(px(13.5))
                        .text_color(rgb_hsla(palette.text_primary))
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_color(if is_dir {
                                    rgb_hsla(palette.accent_text)
                                } else {
                                    rgb_hsla(palette.text_muted)
                                })
                                .child(
                                    Icon::new(if is_dir {
                                        IconName::Folder
                                    } else {
                                        IconName::FileText
                                    })
                                    .w(px(15.0))
                                    .h(px(15.0)),
                                ),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .child(SharedString::from(entry_name)),
                        ),
                )
                .child(
                    div()
                        .w(px(78.0))
                        .flex()
                        .justify_end()
                        .text_size(px(12.5))
                        .text_color(rgb_hsla(palette.text_secondary))
                        .child(SharedString::from(size_text)),
                )
                .child(
                    div()
                        .w(px(62.0))
                        .flex()
                        .justify_end()
                        .text_size(px(12.5))
                        .text_color(rgb_hsla(palette.text_muted))
                        .child(SharedString::from(perms_text)),
                )
                .child(
                    div()
                        .w(px(126.0))
                        .flex()
                        .justify_end()
                        .text_size(px(12.5))
                        .text_color(rgb_hsla(palette.text_muted))
                        .child(SharedString::from(mod_text)),
                );

            list = list.child(row);
        }

        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .child(header)
            .child(list)
    }

    fn render_conflict_preview_card(
        &self,
        preview: &BatchPreflightPreview,
        palette: WarmPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let i18n = self.app_state.read(cx).i18n;
        let title = match preview.direction {
            TransferDirection::Upload => i18n.t("sftp.conflict.title_upload").to_string(),
            TransferDirection::Download => i18n.t("sftp.conflict.title_download").to_string(),
        };
        let skip_lbl = i18n.t("sftp.conflict.skip").to_string();
        let keep_lbl = i18n.t("sftp.conflict.keep_both").to_string();
        let replace_lbl = i18n.t("sftp.conflict.replace").to_string();
        let skip_all_lbl = i18n.t("sftp.conflict.skip_all").to_string();
        let keep_all_lbl = i18n.t("sftp.conflict.keep_both_all").to_string();
        let replace_all_lbl = i18n.t("sftp.conflict.replace_all").to_string();
        let confirm_lbl = i18n.t("sftp.conflict.confirm").to_string();
        let cancel_lbl = i18n.t("common.cancel").to_string();

        let conflict_count = preview.conflict_count();
        let total_count = preview.items.len();
        let (new_n, rep_n, keep_n, skip_n) = preview.counts_by_resolution();
        let summary = format!("{new_n} new / {keep_n} keep both / {rep_n} replace / {skip_n} skip");

        let mut items_box = div()
            .id("sftp-conflict-list")
            .flex()
            .flex_col()
            .gap(px(5.0))
            .max_h(px(190.0))
            .overflow_y_scroll();

        for (idx, item) in preview.items.iter().filter(|i| i.has_conflict).enumerate() {
            let task_id = item.task_id;
            let src_meta = format!(
                "src {} ({})",
                format_bytes(item.source_fingerprint.size),
                format_modified(item.source_fingerprint.modified_unix)
            );
            let dst_meta = item
                .target_snapshot
                .fingerprint
                .map(|fp| {
                    format!(
                        "existing {} ({})",
                        format_bytes(fp.size),
                        format_modified(fp.modified_unix)
                    )
                })
                .unwrap_or_else(|| "existing target".to_string());
            let keep_hint = (item.resolution == ConflictResolution::KeepBoth)
                .then(|| item.keep_both_name.clone())
                .flatten()
                .map(|name| format!("-> {name}"));

            items_box = items_box.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .px(px(10.0))
                    .py(px(6.0))
                    .rounded(px(RADIUS_SM))
                    .bg(rgb_hsla(palette.bg_subtle))
                    .border_1()
                    .border_color(rgba_hsla(palette.border_subtle))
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
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .text_size(px(13.0))
                                            .font_medium()
                                            .text_color(rgb_hsla(palette.text_primary))
                                            .truncate()
                                            .child(SharedString::from(item.file_name.clone())),
                                    )
                                    .children(keep_hint.map(|hint| {
                                        div()
                                            .text_xs()
                                            .font_medium()
                                            .text_color(rgb_hsla(palette.accent_text))
                                            .truncate()
                                            .child(SharedString::from(hint))
                                    })),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb_hsla(palette.text_muted))
                                    .truncate()
                                    .child(SharedString::from(format!(
                                        "{src_meta}  |  {dst_meta}"
                                    ))),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .flex_shrink_0()
                            .child(render_choice_pill(
                                ("sftp-c-skip", idx),
                                skip_lbl.clone(),
                                item.resolution == ConflictResolution::Skip,
                                false,
                                palette,
                                cx.listener(move |this, _, _, cx| {
                                    if let Some(ref mut p) = this.conflict_preview {
                                        p.set_item_resolution(task_id, ConflictResolution::Skip);
                                        cx.notify();
                                    }
                                }),
                            ))
                            .child(render_choice_pill(
                                ("sftp-c-keep", idx),
                                keep_lbl.clone(),
                                item.resolution == ConflictResolution::KeepBoth,
                                false,
                                palette,
                                cx.listener(move |this, _, _, cx| {
                                    if let Some(ref mut p) = this.conflict_preview {
                                        p.set_item_resolution(
                                            task_id,
                                            ConflictResolution::KeepBoth,
                                        );
                                        cx.notify();
                                    }
                                }),
                            ))
                            .child(render_choice_pill(
                                ("sftp-c-replace", idx),
                                replace_lbl.clone(),
                                item.resolution == ConflictResolution::Replace,
                                true,
                                palette,
                                cx.listener(move |this, _, _, cx| {
                                    if let Some(ref mut p) = this.conflict_preview {
                                        p.set_item_resolution(task_id, ConflictResolution::Replace);
                                        cx.notify();
                                    }
                                }),
                            )),
                    ),
            );
        }

        div()
            .rounded(px(RADIUS_CARD))
            .bg(rgb_hsla(palette.bg_surface))
            .border_1()
            .border_color(rgba_hsla(palette.accent_border))
            .shadow(palette.card_shadow())
            .p(px(12.0))
            .flex()
            .flex_col()
            .gap(px(8.0))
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
                                div().text_color(rgb_hsla(palette.warn)).child(
                                    Icon::new(IconName::TriangleAlert).w(px(16.0)).h(px(16.0)),
                                ),
                            )
                            .child(
                                div()
                                    .text_size(px(13.5))
                                    .font_semibold()
                                    .text_color(rgb_hsla(palette.text_primary))
                                    .child(SharedString::from(title)),
                            )
                            .child(
                                div()
                                    .px(px(7.0))
                                    .py(px(1.0))
                                    .rounded(px(RADIUS_PILL))
                                    .bg(rgb_hsla(palette.warn_soft))
                                    .text_color(rgb_hsla(palette.warn))
                                    .text_xs()
                                    .child(SharedString::from(format!(
                                        "{conflict_count} conflict(s) / {total_count} file(s)"
                                    ))),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .child(render_choice_pill(
                                ("sftp-c-all-skip", 0usize),
                                skip_all_lbl,
                                false,
                                false,
                                palette,
                                cx.listener(|this, _, _, cx| {
                                    if let Some(ref mut p) = this.conflict_preview {
                                        p.set_all_conflicts(ConflictResolution::Skip);
                                        cx.notify();
                                    }
                                }),
                            ))
                            .child(render_choice_pill(
                                ("sftp-c-all-keep", 1usize),
                                keep_all_lbl,
                                false,
                                false,
                                palette,
                                cx.listener(|this, _, _, cx| {
                                    if let Some(ref mut p) = this.conflict_preview {
                                        p.set_all_conflicts(ConflictResolution::KeepBoth);
                                        cx.notify();
                                    }
                                }),
                            ))
                            .child(render_choice_pill(
                                ("sftp-c-all-rep", 2usize),
                                replace_all_lbl,
                                false,
                                true,
                                palette,
                                cx.listener(|this, _, _, cx| {
                                    if let Some(ref mut p) = this.conflict_preview {
                                        p.set_all_conflicts(ConflictResolution::Replace);
                                        cx.notify();
                                    }
                                }),
                            )),
                    ),
            )
            .child(items_box)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .pt(px(4.0))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb_hsla(palette.text_muted))
                            .child(SharedString::from(summary)),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(sftp_action_btn(
                                "sftp-conflict-cancel",
                                IconName::Close,
                                cancel_lbl,
                                palette,
                                cx.listener(|this, _, _, cx| {
                                    this.conflict_preview = None;
                                    cx.notify();
                                }),
                            ))
                            .child(
                                div()
                                    .id("sftp-conflict-confirm")
                                    .cursor_pointer()
                                    .h(px(28.0))
                                    .px(px(12.0))
                                    .rounded(px(RADIUS_SM))
                                    .bg(rgb_hsla(palette.accent))
                                    .hover(|s| s.bg(rgb_hsla(palette.accent_hover)))
                                    .text_color(rgb_hsla(palette.on_accent))
                                    .text_size(px(13.0))
                                    .font_medium()
                                    .flex()
                                    .items_center()
                                    .gap(px(5.0))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if let Some(preview) = this.conflict_preview.clone() {
                                            this.commit_conflict_preview(preview, cx);
                                        }
                                    }))
                                    .child(Icon::new(IconName::Check).w(px(14.0)).h(px(14.0)))
                                    .child(SharedString::from(confirm_lbl)),
                            ),
                    ),
            )
    }

    fn render_retry_preview_card(
        &self,
        report: &RetryPreflightReport,
        palette: WarmPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let i18n = self.app_state.read(cx).i18n;
        let title = i18n.t("sftp.retry.title").to_string();
        let source_changed_lbl = i18n.t("sftp.retry.source_changed").to_string();
        let confirm_src_lbl = i18n.t("sftp.retry.confirm_source").to_string();
        let confirm_all_lbl = i18n.t("sftp.retry.confirm_all").to_string();
        let retry_lbl = i18n.t("sftp.retry.single").to_string();
        let skip_lbl = i18n.t("sftp.conflict.skip").to_string();
        let keep_lbl = i18n.t("sftp.conflict.keep_both").to_string();
        let replace_lbl = i18n.t("sftp.conflict.replace").to_string();
        let cancel_lbl = i18n.t("common.cancel").to_string();

        let changed_count = report.changed_source_count();
        let conflict_count = report.target_conflict_count();

        let mut items_box = div()
            .id("sftp-retry-list")
            .flex()
            .flex_col()
            .gap(px(5.0))
            .max_h(px(190.0))
            .overflow_y_scroll();

        for (idx, item) in report.items.iter().enumerate() {
            let task_id = item.task_id;
            let include = item.include;
            let confirmed = item.confirm_source_change;
            let keep_hint = (item.resolution == ConflictResolution::KeepBoth)
                .then(|| item.keep_both_name.clone())
                .flatten()
                .map(|name| format!("-> {name}"));

            let source_badge = match &item.source_status {
                SourceCheckStatus::Unchanged => None,
                SourceCheckStatus::Changed { original, current } => Some((
                    format!(
                        "{source_changed_lbl}: {} -> {}",
                        format_bytes(original.size),
                        format_bytes(current.size)
                    ),
                    false,
                    true,
                )),
                SourceCheckStatus::Missing { error } => {
                    Some((format!("Source missing: {error}"), true, false))
                }
            };

            items_box = items_box.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .px(px(10.0))
                    .py(px(6.0))
                    .rounded(px(RADIUS_SM))
                    .bg(rgb_hsla(palette.bg_subtle))
                    .border_1()
                    .border_color(rgba_hsla(palette.border_subtle))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .id(("sftp-retry-inc", idx))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Some(ref mut r) = this.retry_preview {
                                            r.set_item_included(task_id, !include);
                                            cx.notify();
                                        }
                                    }))
                                    .child(render_checkbox_box(include, true, palette)),
                            )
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
                                                    .text_size(px(13.0))
                                                    .font_medium()
                                                    .text_color(rgb_hsla(palette.text_primary))
                                                    .truncate()
                                                    .child(SharedString::from(
                                                        item.file_name.clone(),
                                                    )),
                                            )
                                            .children(keep_hint.map(|hint| {
                                                div()
                                                    .text_xs()
                                                    .font_medium()
                                                    .text_color(rgb_hsla(palette.accent_text))
                                                    .child(SharedString::from(hint))
                                            })),
                                    )
                                    .children(source_badge.map(|(txt, is_err, is_changed)| {
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(8.0))
                                            .child(
                                                div()
                                                    .px(px(6.0))
                                                    .py(px(1.0))
                                                    .rounded(px(RADIUS_PILL))
                                                    .bg(if is_err {
                                                        rgb_hsla(palette.danger_soft)
                                                    } else {
                                                        rgb_hsla(palette.warn_soft)
                                                    })
                                                    .text_color(if is_err {
                                                        rgb_hsla(palette.danger)
                                                    } else {
                                                        rgb_hsla(palette.warn)
                                                    })
                                                    .text_xs()
                                                    .child(SharedString::from(txt)),
                                            )
                                            .children(is_changed.then(|| {
                                                div()
                                                    .id(("sftp-retry-confirm-src", idx))
                                                    .cursor_pointer()
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(5.0))
                                                    .text_xs()
                                                    .text_color(rgb_hsla(palette.text_secondary))
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        if let Some(ref mut r) = this.retry_preview
                                                        {
                                                            r.set_item_confirm_source_change(
                                                                task_id, !confirmed,
                                                            );
                                                            cx.notify();
                                                        }
                                                    }))
                                                    .child(render_checkbox_box(
                                                        confirmed, true, palette,
                                                    ))
                                                    .child(SharedString::from(
                                                        confirm_src_lbl.clone(),
                                                    ))
                                            }))
                                    })),
                            ),
                    )
                    .children(item.target_conflict.then(|| {
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .flex_shrink_0()
                            .child(render_choice_pill(
                                ("sftp-r-skip", idx),
                                skip_lbl.clone(),
                                item.resolution == ConflictResolution::Skip,
                                false,
                                palette,
                                cx.listener(move |this, _, _, cx| {
                                    if let Some(ref mut r) = this.retry_preview {
                                        r.set_item_resolution(task_id, ConflictResolution::Skip);
                                        cx.notify();
                                    }
                                }),
                            ))
                            .child(render_choice_pill(
                                ("sftp-r-keep", idx),
                                keep_lbl.clone(),
                                item.resolution == ConflictResolution::KeepBoth,
                                false,
                                palette,
                                cx.listener(move |this, _, _, cx| {
                                    if let Some(ref mut r) = this.retry_preview {
                                        r.set_item_resolution(
                                            task_id,
                                            ConflictResolution::KeepBoth,
                                        );
                                        cx.notify();
                                    }
                                }),
                            ))
                            .child(render_choice_pill(
                                ("sftp-r-rep", idx),
                                replace_lbl.clone(),
                                item.resolution == ConflictResolution::Replace,
                                true,
                                palette,
                                cx.listener(move |this, _, _, cx| {
                                    if let Some(ref mut r) = this.retry_preview {
                                        r.set_item_resolution(task_id, ConflictResolution::Replace);
                                        cx.notify();
                                    }
                                }),
                            ))
                    })),
            );
        }

        div()
            .rounded(px(RADIUS_CARD))
            .bg(rgb_hsla(palette.bg_surface))
            .border_1()
            .border_color(rgba_hsla(palette.accent_border))
            .shadow(palette.card_shadow())
            .p(px(12.0))
            .flex()
            .flex_col()
            .gap(px(8.0))
            .child(
                div().flex().items_center().justify_between().child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .text_color(rgb_hsla(palette.warn))
                                .child(Icon::new(IconName::TriangleAlert).w(px(16.0)).h(px(16.0))),
                        )
                        .child(
                            div()
                                .text_size(px(13.5))
                                .font_semibold()
                                .text_color(rgb_hsla(palette.text_primary))
                                .child(SharedString::from(title)),
                        )
                        .children((changed_count > 0).then(|| {
                            div()
                                .px(px(7.0))
                                .py(px(1.0))
                                .rounded(px(RADIUS_PILL))
                                .bg(rgb_hsla(palette.warn_soft))
                                .text_color(rgb_hsla(palette.warn))
                                .text_xs()
                                .child(SharedString::from(format!(
                                    "{changed_count} source changed"
                                )))
                        }))
                        .children((conflict_count > 0).then(|| {
                            div()
                                .px(px(7.0))
                                .py(px(1.0))
                                .rounded(px(RADIUS_PILL))
                                .bg(rgb_hsla(palette.danger_soft))
                                .text_color(rgb_hsla(palette.danger))
                                .text_xs()
                                .child(SharedString::from(format!(
                                    "{conflict_count} target conflict(s)"
                                )))
                        })),
                ),
            )
            .child(items_box)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_end()
                    .gap(px(6.0))
                    .child(sftp_action_btn(
                        "sftp-retry-cancel",
                        IconName::Close,
                        cancel_lbl,
                        palette,
                        cx.listener(|this, _, _, cx| {
                            this.retry_preview = None;
                            cx.notify();
                        }),
                    ))
                    .children((changed_count > 0).then(|| {
                        div()
                            .id("sftp-retry-confirm-all")
                            .cursor_pointer()
                            .h(px(28.0))
                            .px(px(10.0))
                            .rounded(px(RADIUS_SM))
                            .bg(rgba_hsla(palette.accent_soft))
                            .border_1()
                            .border_color(rgba_hsla(palette.accent_border))
                            .text_color(rgb_hsla(palette.accent_text))
                            .text_size(px(12.5))
                            .font_medium()
                            .flex()
                            .items_center()
                            .gap(px(5.0))
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(mut r) = this.retry_preview.clone() {
                                    r.confirm_all_source_changes();
                                    this.commit_retry_report(r, cx);
                                }
                            }))
                            .child(SharedString::from(confirm_all_lbl))
                    }))
                    .child(
                        div()
                            .id("sftp-retry-execute")
                            .cursor_pointer()
                            .h(px(28.0))
                            .px(px(12.0))
                            .rounded(px(RADIUS_SM))
                            .bg(rgb_hsla(palette.accent))
                            .hover(|s| s.bg(rgb_hsla(palette.accent_hover)))
                            .text_color(rgb_hsla(palette.on_accent))
                            .text_size(px(13.0))
                            .font_medium()
                            .flex()
                            .items_center()
                            .gap(px(5.0))
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(r) = this.retry_preview.clone() {
                                    this.commit_retry_report(r, cx);
                                }
                            }))
                            .child(Icon::new(IconName::RefreshCw).w(px(14.0)).h(px(14.0)))
                            .child(SharedString::from(retry_lbl)),
                    ),
            )
    }

    fn render_batch_task_row(
        &self,
        batch_id: BatchId,
        task: &TransferTask,
        palette: WarmPalette,
        labels: TaskRowLabels<'_>,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let task_id = task.task_id;
        let active_job = task
            .active_job_id
            .and_then(|jid| self.transfer_jobs.iter().find(|j| j.id == jid));
        let (pct, speed) = if let Some(job) = active_job {
            let p = if job.total_bytes > 0 {
                ((job.transferred_bytes as f64 / job.total_bytes as f64) * 100.0).clamp(0.0, 100.0)
            } else if matches!(job.status, TransferStatus::Completed) {
                100.0
            } else {
                0.0
            };
            let s = self.transfer_speeds.get(&job.id).copied().unwrap_or(0.0);
            (p, s)
        } else if matches!(task.status, TransferStatus::Completed) {
            (100.0, 0.0)
        } else {
            (0.0, 0.0)
        };

        let display_name = match task.direction {
            TransferDirection::Upload => {
                let resolved_name = task
                    .resolved_remote_path
                    .rsplit('/')
                    .next()
                    .unwrap_or(&task.file_name);
                if resolved_name != task.file_name {
                    format!("{} -> {resolved_name}", task.file_name)
                } else {
                    task.file_name.clone()
                }
            }
            TransferDirection::Download => {
                let resolved_name = task
                    .resolved_local_path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| task.file_name.clone());
                if resolved_name != task.file_name {
                    format!("{} -> {resolved_name}", task.file_name)
                } else {
                    task.file_name.clone()
                }
            }
        };

        let (status_text, status_bg, status_fg) = match &task.status {
            TransferStatus::Queued => (
                "Queued".to_string(),
                rgb_hsla(palette.bg_selected),
                rgb_hsla(palette.text_secondary),
            ),
            TransferStatus::Running => (
                format!("{pct:.0}% ({}/s)", format_bytes(speed as u64)),
                rgba_hsla(palette.accent_soft),
                rgb_hsla(palette.accent_text),
            ),
            TransferStatus::Completed => (
                "Done".to_string(),
                rgb_hsla(palette.ok_soft),
                rgb_hsla(palette.ok),
            ),
            TransferStatus::Skipped => (
                "Skipped".to_string(),
                rgb_hsla(palette.bg_selected),
                rgb_hsla(palette.text_muted),
            ),
            TransferStatus::Cancelled => (
                "Cancelled".to_string(),
                rgb_hsla(palette.warn_soft),
                rgb_hsla(palette.warn),
            ),
            TransferStatus::Failed(err) => (
                format!("Failed: {err}"),
                rgb_hsla(palette.danger_soft),
                rgb_hsla(palette.danger),
            ),
        };

        let attempt_badge =
            (task.retry_count > 0).then(|| format!("#{}", task.attempts.len().max(1)));
        let can_cancel = !task.status.is_terminal() && task.active_job_id.is_some();
        let active_job_id = task.active_job_id;
        let is_retryable = task.is_retryable();
        let failure_kind = task.failure_kind.clone();
        let save_as_prompt_title = self
            .app_state
            .read(cx)
            .i18n
            .t("sftp.retry.save_as_label")
            .to_string();

        let action_btn = if can_cancel {
            active_job_id.map(|jid| {
                div()
                    .id(("sftp-task-cancel", task_id.0.as_u128() as usize))
                    .cursor_pointer()
                    .px(px(6.0))
                    .py(px(2.0))
                    .rounded(px(RADIUS_SM))
                    .bg(rgb_hsla(palette.danger_soft))
                    .text_color(rgb_hsla(palette.danger))
                    .text_xs()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(ref q) = this.transfer_queue {
                            q.cancel_job(jid);
                            this.transfer_jobs = q.list_jobs();
                            this.transfer_batches = q.list_batches();
                            cx.notify();
                        }
                    }))
                    .child(SharedString::from(labels.cancel.to_string()))
                    .into_any_element()
            })
        } else if is_retryable {
            match failure_kind {
                Some(TransferFailureKind::SafeReplaceUnsupported {
                    suggested_save_as, ..
                }) => Some(
                    div()
                        .id(("sftp-task-saveas", task_id.0.as_u128() as usize))
                        .cursor_pointer()
                        .px(px(7.0))
                        .py(px(2.0))
                        .rounded(px(RADIUS_SM))
                        .bg(rgba_hsla(palette.accent_soft))
                        .border_1()
                        .border_color(rgba_hsla(palette.accent_border))
                        .text_color(rgb_hsla(palette.accent_text))
                        .text_xs()
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.open_inline_prompt(
                                InlineOpKind::SaveAsRetry { batch_id, task_id },
                                save_as_prompt_title.clone(),
                                suggested_save_as.clone(),
                                window,
                                cx,
                            );
                        }))
                        .child(SharedString::from(labels.save_as.to_string()))
                        .into_any_element(),
                ),
                Some(TransferFailureKind::TargetChanged { .. }) => Some(
                    div()
                        .id(("sftp-task-reconfirm", task_id.0.as_u128() as usize))
                        .cursor_pointer()
                        .px(px(7.0))
                        .py(px(2.0))
                        .rounded(px(RADIUS_SM))
                        .bg(rgb_hsla(palette.warn_soft))
                        .text_color(rgb_hsla(palette.warn))
                        .text_xs()
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.start_retry_preflight(batch_id, Some(vec![task_id]), window, cx);
                        }))
                        .child(SharedString::from(labels.reconfirm.to_string()))
                        .into_any_element(),
                ),
                _ => Some(
                    div()
                        .id(("sftp-task-retry", task_id.0.as_u128() as usize))
                        .cursor_pointer()
                        .px(px(7.0))
                        .py(px(2.0))
                        .rounded(px(RADIUS_SM))
                        .bg(rgba_hsla(palette.accent_soft))
                        .border_1()
                        .border_color(rgba_hsla(palette.accent_border))
                        .text_color(rgb_hsla(palette.accent_text))
                        .text_xs()
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.start_retry_preflight(batch_id, Some(vec![task_id]), window, cx);
                        }))
                        .child(SharedString::from(labels.retry_single.to_string()))
                        .into_any_element(),
                ),
            }
        } else {
            None
        };

        div()
            .flex()
            .items_center()
            .gap(px(8.0))
            .px(px(8.0))
            .py(px(3.0))
            .rounded(px(RADIUS_SM))
            .bg(rgb_hsla(palette.bg_surface))
            .child(
                div()
                    .w(px(180.0))
                    .text_xs()
                    .text_color(rgb_hsla(palette.text_primary))
                    .truncate()
                    .child(SharedString::from(display_name)),
            )
            .children(attempt_badge.map(|badge| {
                div()
                    .px(px(5.0))
                    .py(px(1.0))
                    .rounded(px(RADIUS_PILL))
                    .bg(rgb_hsla(palette.bg_selected))
                    .text_color(rgb_hsla(palette.text_muted))
                    .text_xs()
                    .child(SharedString::from(badge))
            }))
            .child(
                div()
                    .flex_1()
                    .h(px(5.0))
                    .rounded(px(RADIUS_PILL))
                    .bg(rgba_hsla(palette.border_subtle))
                    .overflow_hidden()
                    .child(
                        div()
                            .h_full()
                            .w(gpui_kit::relative((pct as f32) / 100.0))
                            .bg(if matches!(task.status, TransferStatus::Completed) {
                                rgb_hsla(palette.ok)
                            } else if matches!(task.status, TransferStatus::Failed(_)) {
                                rgb_hsla(palette.danger)
                            } else {
                                rgb_hsla(palette.accent)
                            }),
                    ),
            )
            .child(
                div()
                    .max_w(px(220.0))
                    .px(px(6.0))
                    .py(px(1.0))
                    .rounded(px(RADIUS_PILL))
                    .bg(status_bg)
                    .text_color(status_fg)
                    .text_xs()
                    .truncate()
                    .child(SharedString::from(status_text)),
            )
            .children(action_btn)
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
        let local_checked = self.local_selection.checked_count();
        let remote_checked = self.remote_selection.checked_count();
        let upload_label = if local_checked > 0 {
            format!("{} ({local_checked})", i18n.t("sftp.upload"))
        } else {
            i18n.t("sftp.upload").to_string()
        };
        let download_label = if remote_checked > 0 {
            format!("{} ({remote_checked})", i18n.t("sftp.download"))
        } else {
            i18n.t("sftp.download").to_string()
        };
        let selected_suffix = i18n.t("sftp.selected_count").to_string();
        let clear_sel_label = i18n.t("sftp.clear_selection").to_string();
        let mkdir_label = i18n.t("sftp.new_folder").to_string();
        let quick_edit_label = i18n.t("sftp.quick_edit").to_string();
        let transfers_label = i18n.t("sftp.transfers").to_string();
        let no_transfers = i18n.t("sftp.no_transfers").to_string();
        let cancel_label = i18n.t("sftp.cancel_transfer").to_string();
        let retry_btn_label = i18n.t("sftp.retry.button").to_string();
        let retry_single_label = i18n.t("sftp.retry.single").to_string();
        let save_as_label = i18n.t("sftp.retry.save_as").to_string();
        let reconfirm_label = i18n.t("sftp.retry.reconfirm").to_string();
        let connect_hint = i18n.t("sftp.connect_hint").to_string();
        let connecting_label = i18n.t("sftp.connecting").to_string();
        let local_path_text = self.local_dir.display().to_string();

        let name_col = i18n.t("sftp.col.name").to_string();
        let size_col = i18n.t("sftp.col.size").to_string();
        let perms_col = i18n.t("sftp.col.permissions").to_string();
        let mod_col = i18n.t("sftp.col.modified").to_string();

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

        // Right pane body: live selectable file list when connected, or quick host picker when idle
        let remote_body = if self.session_tracker.connecting {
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
                .child(self.render_file_pane_list(
                    false,
                    palette,
                    (&name_col, &size_col, &perms_col, &mod_col),
                    cx,
                ))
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

        // Identify jobs belonging to tracked batches so standalone (e.g. dir transfer) jobs render cleanly.
        let batch_job_ids: HashSet<Uuid> = self
            .transfer_batches
            .iter()
            .flat_map(|b| b.tasks.iter())
            .flat_map(|t| t.attempts.iter().map(|a| a.job_id).chain(t.active_job_id))
            .collect();
        let standalone_jobs: Vec<&TransferJob> = self
            .transfer_jobs
            .iter()
            .filter(|j| !batch_job_ids.contains(&j.id))
            .collect();

        // Transfer queue summary
        let active_count = self
            .transfer_jobs
            .iter()
            .filter(|j| !j.status.is_terminal())
            .count();
        let failed_dir_count: usize = self
            .dir_transfers
            .records()
            .iter()
            .map(DirectoryTransferRecord::failed_count)
            .sum();
        let retryable_batch_items: usize = self
            .transfer_batches
            .iter()
            .map(|b| b.retryable_task_ids().len())
            .sum();

        let summary_text = if self.preflight_busy {
            "Checking files...".to_string()
        } else if self.transfer_batches.is_empty()
            && self.transfer_jobs.is_empty()
            && !self.dir_transfers.has_any_failures()
        {
            no_transfers
        } else if retryable_batch_items > 0 || failed_dir_count > 0 {
            format!(
                "{} batch(es) / {} active / {} failed",
                self.transfer_batches.len(),
                active_count,
                retryable_batch_items + failed_dir_count
            )
        } else {
            format!(
                "{} batch(es) / {} job(s) / {} active",
                self.transfer_batches.len(),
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
                            .text_color(if failed_dir_count > 0 || retryable_batch_items > 0 {
                                rgb_hsla(palette.danger)
                            } else {
                                rgb_hsla(palette.text_muted)
                            })
                            .child(SharedString::from(summary_text)),
                    ),
            );

        let failed_dir_records: Vec<&DirectoryTransferRecord> = self
            .dir_transfers
            .records()
            .iter()
            .filter(|rec| rec.has_failures())
            .collect();

        if self.transfers_expanded
            && (!failed_dir_records.is_empty()
                || !self.transfer_batches.is_empty()
                || !standalone_jobs.is_empty())
        {
            let mut rows = div()
                .id("sftp-transfer-rows")
                .flex()
                .flex_col()
                .gap(px(6.0))
                .max_h(px(210.0))
                .overflow_y_scroll();

            for rec in failed_dir_records.iter().take(3) {
                let (state_tag, state_color) = match rec.aggregate_state() {
                    DirectoryTransferState::PartialSuccess => ("PARTIAL", TagColor::Butter),
                    DirectoryTransferState::Failed => ("FAILED", TagColor::Rose),
                    DirectoryTransferState::Completed => ("DONE", TagColor::Sage),
                };
                let (st_bg, st_fg) = palette.tag_pair_hsla(state_color);
                let detail = rec.format_banner();
                rows = rows.child(
                    div()
                        .id(("sftp-dir-report", rec.id.as_u128() as usize))
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .px(px(6.0))
                        .py(px(4.0))
                        .rounded(px(RADIUS_SM))
                        .bg(rgb_hsla(palette.danger_soft))
                        .child(
                            div()
                                .px(px(5.0))
                                .py(px(1.0))
                                .rounded(px(RADIUS_PILL))
                                .bg(st_bg)
                                .text_color(st_fg)
                                .text_xs()
                                .child(state_tag),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_xs()
                                .text_color(rgb_hsla(palette.danger))
                                .truncate()
                                .child(SharedString::from(detail)),
                        ),
                );
            }

            // Tracked batches (Feature 02 + Feature 08)
            for batch in self.transfer_batches.iter().take(4) {
                let batch_id = batch.batch_id;
                let counts = batch.counts();
                let retryable_count = batch.retryable_task_ids().len();
                let dir_tag = match batch.direction {
                    TransferDirection::Upload => "UP",
                    TransferDirection::Download => "DL",
                };
                let (dir_bg, dir_fg) = match batch.direction {
                    TransferDirection::Upload => palette.tag_pair_hsla(TagColor::Peach),
                    TransferDirection::Download => palette.tag_pair_hsla(TagColor::Sky),
                };
                let mut stats = vec![format!("{}/{} done", counts.completed, counts.total)];
                if counts.skipped > 0 {
                    stats.push(format!("{} skipped", counts.skipped));
                }
                if counts.failed > 0 {
                    stats.push(format!("{} failed", counts.failed));
                }
                if counts.cancelled > 0 {
                    stats.push(format!("{} cancelled", counts.cancelled));
                }
                if counts.active > 0 {
                    stats.push(format!("{} active", counts.active));
                }

                let mut batch_card = div()
                    .rounded(px(RADIUS_MD))
                    .bg(rgb_hsla(palette.bg_subtle))
                    .border_1()
                    .border_color(rgba_hsla(palette.border_subtle))
                    .p(px(6.0))
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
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
                                    .gap(px(6.0))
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
                                            .text_xs()
                                            .font_medium()
                                            .text_color(rgb_hsla(palette.text_primary))
                                            .child(SharedString::from(stats.join(" / "))),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .children((counts.active > 0).then(|| {
                                        div()
                                            .id((
                                                "sftp-batch-cancel",
                                                batch_id.0.as_u128() as usize,
                                            ))
                                            .cursor_pointer()
                                            .px(px(7.0))
                                            .py(px(2.0))
                                            .rounded(px(RADIUS_SM))
                                            .bg(rgb_hsla(palette.danger_soft))
                                            .text_color(rgb_hsla(palette.danger))
                                            .text_xs()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if let Some(ref q) = this.transfer_queue {
                                                    q.cancel_batch(batch_id);
                                                    this.transfer_jobs = q.list_jobs();
                                                    this.transfer_batches = q.list_batches();
                                                    cx.notify();
                                                }
                                            }))
                                            .child(SharedString::from(cancel_label.clone()))
                                    }))
                                    .children((retryable_count > 0).then(|| {
                                        div()
                                            .id(("sftp-batch-retry", batch_id.0.as_u128() as usize))
                                            .cursor_pointer()
                                            .px(px(8.0))
                                            .py(px(2.0))
                                            .rounded(px(RADIUS_SM))
                                            .bg(rgba_hsla(palette.accent_soft))
                                            .border_1()
                                            .border_color(rgba_hsla(palette.accent_border))
                                            .text_color(rgb_hsla(palette.accent_text))
                                            .text_xs()
                                            .font_medium()
                                            .flex()
                                            .items_center()
                                            .gap(px(4.0))
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                this.start_retry_preflight(
                                                    batch_id, None, window, cx,
                                                );
                                            }))
                                            .child(
                                                Icon::new(IconName::RefreshCw)
                                                    .w(px(12.0))
                                                    .h(px(12.0)),
                                            )
                                            .child(SharedString::from(format!(
                                                "{retry_btn_label} ({retryable_count})"
                                            )))
                                    })),
                            ),
                    );

                let task_row_labels = TaskRowLabels {
                    cancel: &cancel_label,
                    retry_single: &retry_single_label,
                    save_as: &save_as_label,
                    reconfirm: &reconfirm_label,
                };
                for task in &batch.tasks {
                    batch_card = batch_card.child(self.render_batch_task_row(
                        batch_id,
                        task,
                        palette,
                        task_row_labels,
                        cx,
                    ));
                }

                rows = rows.child(batch_card);
            }

            // Standalone jobs (e.g. recursive directory transfer jobs)
            for job in standalone_jobs.iter().take(4) {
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

        if let Some(ref preview) = self.conflict_preview {
            root = root.child(self.render_conflict_preview_card(preview, palette, cx));
        }

        if let Some(ref retry_report) = self.retry_preview {
            root = root.child(self.render_retry_preview_card(retry_report, palette, cx));
        }

        let local_list = self.render_file_pane_list(
            true,
            palette,
            (&name_col, &size_col, &perms_col, &mod_col),
            cx,
        );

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
                                        )
                                        .children((local_checked > 0).then(|| {
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(4.0))
                                                .px(px(7.0))
                                                .py(px(1.0))
                                                .rounded(px(RADIUS_PILL))
                                                .bg(rgba_hsla(palette.accent_soft))
                                                .text_color(rgb_hsla(palette.accent_text))
                                                .text_xs()
                                                .child(SharedString::from(format!(
                                                    "{local_checked} {selected_suffix}"
                                                )))
                                                .child(
                                                    div()
                                                        .id("sftp-local-clear-sel")
                                                        .cursor_pointer()
                                                        .underline()
                                                        .on_click(cx.listener(|this, _, _, cx| {
                                                            this.local_selection.clear_checked();
                                                            cx.notify();
                                                        }))
                                                        .child(SharedString::from(
                                                            clear_sel_label.clone(),
                                                        )),
                                                )
                                        })),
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
                                            cx.listener(|this, _, _, cx| {
                                                this.navigate_local_up(cx);
                                            }),
                                        ))
                                        .child(sftp_action_btn(
                                            "sftp-local-mkdir",
                                            IconName::Plus,
                                            mkdir_label,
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
                                                if let Some(entry) = this.selected_local_entry() {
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
                                            cx.listener(|this, _, _, cx| {
                                                this.delete_selected_local(cx);
                                            }),
                                        ))
                                        .child(sftp_action_btn(
                                            "sftp-local-refresh",
                                            IconName::RefreshCw,
                                            String::new(),
                                            palette,
                                            cx.listener(|this, _, _, cx| {
                                                this.reload_local(cx);
                                            }),
                                        ))
                                        .child(sftp_action_btn(
                                            "sftp-upload-btn",
                                            IconName::Upload,
                                            upload_label,
                                            palette,
                                            cx.listener(|this, _, window, cx| {
                                                this.upload_selected(window, cx);
                                            }),
                                        )),
                                ),
                        )
                        .child(local_list),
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
                                        )
                                        .children((remote_checked > 0).then(|| {
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(4.0))
                                                .px(px(7.0))
                                                .py(px(1.0))
                                                .rounded(px(RADIUS_PILL))
                                                .bg(rgba_hsla(palette.accent_soft))
                                                .text_color(rgb_hsla(palette.accent_text))
                                                .text_xs()
                                                .child(SharedString::from(format!(
                                                    "{remote_checked} {selected_suffix}"
                                                )))
                                                .child(
                                                    div()
                                                        .id("sftp-remote-clear-sel")
                                                        .cursor_pointer()
                                                        .underline()
                                                        .on_click(cx.listener(|this, _, _, cx| {
                                                            this.remote_selection.clear_checked();
                                                            cx.notify();
                                                        }))
                                                        .child(SharedString::from(clear_sel_label)),
                                                )
                                        })),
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
                                                if let Some(entry) = this.selected_remote_entry() {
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
                                                if let Some(entry) = this.selected_remote_entry() {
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
                                            cx.listener(|this, _, window, cx| {
                                                this.download_selected(window, cx);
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

fn render_checkbox_box(checked: bool, enabled: bool, palette: WarmPalette) -> impl IntoElement {
    let mut box_el = div()
        .w(px(15.0))
        .h(px(15.0))
        .rounded(px(RADIUS_XS))
        .border_1()
        .flex()
        .items_center()
        .justify_center();

    if checked {
        box_el = box_el
            .bg(rgb_hsla(palette.accent))
            .border_color(rgb_hsla(palette.accent))
            .text_color(rgb_hsla(palette.on_accent))
            .child(Icon::new(IconName::Check).w(px(11.0)).h(px(11.0)));
    } else if enabled {
        box_el = box_el
            .bg(rgb_hsla(palette.bg_surface))
            .border_color(rgba_hsla(palette.border_control));
    } else {
        box_el = box_el
            .bg(rgb_hsla(palette.bg_subtle))
            .border_color(rgba_hsla(palette.border_subtle))
            .opacity(0.5);
    }
    box_el
}

fn render_choice_pill(
    id: (&'static str, usize),
    label: String,
    active: bool,
    destructive: bool,
    palette: WarmPalette,
    on_click: impl Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let (bg, border, fg) = if active {
        if destructive {
            (
                rgb_hsla(palette.danger_soft),
                rgb_hsla(palette.danger),
                rgb_hsla(palette.danger),
            )
        } else {
            (
                rgba_hsla(palette.accent_soft),
                rgba_hsla(palette.accent_border),
                rgb_hsla(palette.accent_text),
            )
        }
    } else {
        (
            rgb_hsla(palette.bg_surface),
            rgba_hsla(palette.border_subtle),
            rgb_hsla(palette.text_secondary),
        )
    };

    div()
        .id(id)
        .cursor_pointer()
        .px(px(8.0))
        .py(px(3.0))
        .rounded(px(RADIUS_SM))
        .bg(bg)
        .border_1()
        .border_color(border)
        .text_color(fg)
        .text_xs()
        .hover(|s| s.opacity(0.9))
        .on_click(on_click)
        .child(SharedString::from(label))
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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use terratty_sftp::{
        BatchId, BatchPreflightPreview, ConflictResolution, DirectoryTransferFailure,
        DirectoryTransferReport, DirectoryTransferState, FileEntry, FileVersionFingerprint,
        PreflightTransferItem, RetryPreflightItem, RetryPreflightReport, SourceCheckStatus,
        TargetSnapshot, TaskId, TransferDirection, TransferJob, TransferStatus,
    };
    use uuid::Uuid;

    use super::{DirectoryTransferStore, PaneSelectionState, SftpSessionTracker};

    #[tokio::test]
    async fn session_tracker_rebinds_same_host_on_reconnect_and_clears_state_on_host_switch() {
        use terratty_core::SecretString;
        use terratty_ssh::test_harness::{TestServerConfig, TestSshServer};
        use terratty_ssh::{
            HostKeyDecision, KnownHostsStore, SshAuthMethod, SshConnectConfig, SshSession,
        };

        let server = TestSshServer::start(TestServerConfig::new().with_password("ops", "secret"))
            .await
            .expect("start loopback ssh server");

        let connect_fresh = || {
            let cfg = SshConnectConfig::new(server.host(), server.port(), "ops")
                .with_auth(vec![SshAuthMethod::Password(SecretString::new("secret"))])
                .with_known_hosts(KnownHostsStore::empty())
                .with_host_key_verifier(std::sync::Arc::new(|_prompt| {
                    Box::pin(async { HostKeyDecision::AcceptOnce })
                }));
            SshSession::connect(cfg)
        };

        let sess_a1 = connect_fresh().await.expect("connect initial session");
        let sess_a2 = connect_fresh().await.expect("connect reconnected session");
        let sess_b = connect_fresh().await.expect("connect second host session");

        assert!(sess_a1.same_connection(&sess_a1.clone()));
        assert!(!sess_a1.same_connection(&sess_a2));

        let host_a = Uuid::new_v4();
        let host_b = Uuid::new_v4();
        let mut tracker = SftpSessionTracker::default();

        // 1. Initial attach to host_a with sess_a1.
        let (gen_a1, same_host_initial) = tracker.begin_attach(host_a, sess_a1.clone());
        assert!(!same_host_initial);
        tracker.connecting = false;
        tracker.attached_host_id = Some(host_a);

        // Healthy bound session short-circuits redundant syncs.
        assert!(tracker.is_bound_to_live_session(host_a, &sess_a1, true));

        // Dropping sess_a1 prevents short-circuiting even for the same host_a.
        sess_a1.disconnect().await.unwrap();
        assert!(!tracker.is_bound_to_live_session(host_a, &sess_a1, true));

        // Reconnecting host_a with a new live sess_a2 must NOT short-circuit and MUST preserve same_host = true.
        assert!(!tracker.is_bound_to_live_session(host_a, &sess_a2, true));
        let (gen_a2, same_host_rebind) = tracker.begin_attach(host_a, sess_a2.clone());
        assert!(same_host_rebind);
        assert_ne!(gen_a2, gen_a1);
        tracker.connecting = false;
        tracker.attached_host_id = Some(host_a);
        assert!(tracker.is_bound_to_live_session(host_a, &sess_a2, true));

        // 2. Switching to host_b via fresh dial must immediately report switching_host = true
        //    and keep same_host = false when attach_sftp_session subsequently begins.
        let (gen_dial_b, switching_host) = tracker.begin_dial(host_b);
        assert!(switching_host);
        assert_eq!(tracker.attached_host_id, None);
        assert!(!tracker.fail_attempt(gen_a2));

        let (gen_attach_b, same_host_b) = tracker.begin_attach(host_b, sess_b.clone());
        assert!(!same_host_b);
        assert_ne!(gen_attach_b, gen_dial_b);

        sess_a2.disconnect().await.unwrap();
        sess_b.disconnect().await.unwrap();
    }

    fn sample_entries() -> Vec<FileEntry> {
        vec![
            FileEntry {
                name: "configs".to_string(),
                path: "/local/configs".to_string(),
                is_dir: true,
                is_symlink: false,
                size: 0,
                permissions: Some(0o755),
                modified_unix: Some(1_700_000_000),
                owner: None,
                group: None,
            },
            FileEntry {
                name: "alpha.txt".to_string(),
                path: "/local/alpha.txt".to_string(),
                is_dir: false,
                is_symlink: false,
                size: 100,
                permissions: Some(0o644),
                modified_unix: Some(1_700_000_001),
                owner: None,
                group: None,
            },
            FileEntry {
                name: "beta.txt".to_string(),
                path: "/local/beta.txt".to_string(),
                is_dir: false,
                is_symlink: false,
                size: 200,
                permissions: Some(0o644),
                modified_unix: Some(1_700_000_002),
                owner: None,
                group: None,
            },
            FileEntry {
                name: "gamma.txt".to_string(),
                path: "/local/gamma.txt".to_string(),
                is_dir: false,
                is_symlink: false,
                size: 300,
                permissions: Some(0o644),
                modified_unix: Some(1_700_000_003),
                owner: None,
                group: None,
            },
            FileEntry {
                name: "delta.txt".to_string(),
                path: "/local/delta.txt".to_string(),
                is_dir: false,
                is_symlink: false,
                size: 400,
                permissions: Some(0o644),
                modified_unix: Some(1_700_000_004),
                owner: None,
                group: None,
            },
            FileEntry {
                name: "epsilon.txt".to_string(),
                path: "/local/epsilon.txt".to_string(),
                is_dir: false,
                is_symlink: false,
                size: 500,
                permissions: Some(0o644),
                modified_unix: Some(1_700_000_005),
                owner: None,
                group: None,
            },
        ]
    }

    #[test]
    fn pane_selection_supports_three_non_contiguous_files_shift_range_and_checkboxes() {
        let entries = sample_entries();
        let mut sel = PaneSelectionState::default();

        // Plain click on alpha.txt (row 1), then Ctrl+click gamma.txt (row 3) and epsilon.txt (row 5).
        sel.handle_row_click(&entries, 1, false, false);
        sel.handle_row_click(&entries, 3, true, false);
        sel.handle_row_click(&entries, 5, true, false);

        let names: Vec<String> = sel
            .selected_regular_files(&entries)
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(names, vec!["alpha.txt", "gamma.txt", "epsilon.txt"]);
        assert_eq!(sel.checked_count(), 3);

        // Shift+click range from row 0 (directory) to row 3 skips the directory and selects 3 files.
        sel.handle_row_click(&entries, 0, false, false);
        assert_eq!(sel.checked_count(), 0);
        sel.handle_row_click(&entries, 3, false, true);
        let range_names: Vec<String> = sel
            .selected_regular_files(&entries)
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(range_names, vec!["alpha.txt", "beta.txt", "gamma.txt"]);

        // Checkbox toggle adds delta.txt without clearing existing selections, and ignores directories.
        sel.toggle_checkbox(&entries, 4);
        sel.toggle_checkbox(&entries, 0);
        assert_eq!(sel.checked_count(), 4);
        assert!(!sel.is_checked("/local/configs"));

        // Select all toggles all 5 regular files on, then off.
        sel.toggle_select_all_regular(&entries);
        assert_eq!(sel.checked_count(), 5);
        assert!(sel.all_regular_files_checked(&entries));
        sel.toggle_select_all_regular(&entries);
        assert_eq!(sel.checked_count(), 0);
    }

    #[test]
    fn conflict_preview_batch_and_per_item_controls_update_counts_accurately() {
        let t1 = TaskId::new();
        let t2 = TaskId::new();
        let t3 = TaskId::new();
        let mut preview = BatchPreflightPreview {
            host_identity: "host-a".to_string(),
            direction: TransferDirection::Upload,
            items: vec![
                PreflightTransferItem {
                    task_id: t1,
                    file_name: "new.txt".to_string(),
                    local_path: PathBuf::from("/local/new.txt"),
                    remote_path: "/remote/new.txt".to_string(),
                    source_fingerprint: FileVersionFingerprint::new(10, Some(100)),
                    target_snapshot: TargetSnapshot::absent(),
                    has_conflict: false,
                    resolution: ConflictResolution::Transfer,
                    keep_both_name: None,
                },
                PreflightTransferItem {
                    task_id: t2,
                    file_name: "dup1.txt".to_string(),
                    local_path: PathBuf::from("/local/dup1.txt"),
                    remote_path: "/remote/dup1.txt".to_string(),
                    source_fingerprint: FileVersionFingerprint::new(20, Some(200)),
                    target_snapshot: TargetSnapshot {
                        exists: true,
                        is_dir: false,
                        fingerprint: Some(FileVersionFingerprint::new(18, Some(150))),
                    },
                    has_conflict: true,
                    resolution: ConflictResolution::Skip,
                    keep_both_name: Some("dup1 (1).txt".to_string()),
                },
                PreflightTransferItem {
                    task_id: t3,
                    file_name: "dup2.txt".to_string(),
                    local_path: PathBuf::from("/local/dup2.txt"),
                    remote_path: "/remote/dup2.txt".to_string(),
                    source_fingerprint: FileVersionFingerprint::new(30, Some(300)),
                    target_snapshot: TargetSnapshot {
                        exists: true,
                        is_dir: false,
                        fingerprint: Some(FileVersionFingerprint::new(25, Some(250))),
                    },
                    has_conflict: true,
                    resolution: ConflictResolution::Skip,
                    keep_both_name: Some("dup2 (1).txt".to_string()),
                },
            ],
        };

        assert_eq!(preview.conflict_count(), 2);
        assert_eq!(preview.counts_by_resolution(), (1, 0, 0, 2));

        preview.set_all_conflicts(ConflictResolution::KeepBoth);
        assert_eq!(preview.counts_by_resolution(), (1, 0, 2, 0));

        preview.set_item_resolution(t3, ConflictResolution::Replace);
        assert_eq!(preview.counts_by_resolution(), (1, 1, 1, 0));

        preview.set_all_conflicts(ConflictResolution::Skip);
        assert_eq!(preview.counts_by_resolution(), (1, 0, 0, 2));
    }

    #[test]
    fn retry_preflight_report_gates_changed_sources_and_selective_inclusion() {
        let t_ok = TaskId::new();
        let t_changed = TaskId::new();
        let mut report = RetryPreflightReport {
            batch_id: BatchId::new(),
            host_identity: "host-a".to_string(),
            direction: TransferDirection::Upload,
            items: vec![
                RetryPreflightItem {
                    task_id: t_ok,
                    file_name: "same.txt".to_string(),
                    local_path: PathBuf::from("/local/same.txt"),
                    remote_path: "/remote/same.txt".to_string(),
                    source_status: SourceCheckStatus::Unchanged,
                    target_snapshot: TargetSnapshot::absent(),
                    target_conflict: false,
                    include: true,
                    confirm_source_change: false,
                    resolution: ConflictResolution::Transfer,
                    keep_both_name: None,
                },
                RetryPreflightItem {
                    task_id: t_changed,
                    file_name: "edited.txt".to_string(),
                    local_path: PathBuf::from("/local/edited.txt"),
                    remote_path: "/remote/edited.txt".to_string(),
                    source_status: SourceCheckStatus::Changed {
                        original: FileVersionFingerprint::new(50, Some(100)),
                        current: FileVersionFingerprint::new(75, Some(200)),
                    },
                    target_snapshot: TargetSnapshot::absent(),
                    target_conflict: false,
                    include: true,
                    confirm_source_change: false,
                    resolution: ConflictResolution::Transfer,
                    keep_both_name: None,
                },
            ],
        };

        assert!(report.needs_confirmation());
        assert_eq!(report.changed_source_count(), 1);

        // Excluding the changed file removes the confirmation requirement.
        report.set_item_included(t_changed, false);
        assert!(!report.needs_confirmation());
        assert_eq!(report.changed_source_count(), 0);

        // Re-including it restores the prompt and explicit confirm toggles the flag.
        report.set_item_included(t_changed, true);
        assert!(report.needs_confirmation());
        report.confirm_all_source_changes();
        assert!(report.items[1].confirm_source_change);
    }

    #[test]
    fn directory_transfer_store_retains_partial_success_and_failed_subpaths() {
        let ok_job_id = Uuid::new_v4();
        let mut report =
            DirectoryTransferReport::new(TransferDirection::Download, "/remote_tree", "/local_dst");
        report.enqueued_job_ids.push(ok_job_id);
        report.failures.push(DirectoryTransferFailure {
            path: "/remote_tree/denied_sub".to_string(),
            error: "permission denied".to_string(),
        });

        let mut store = DirectoryTransferStore::default();
        let notice = store
            .record_report(report)
            .expect("partial directory transfer must produce user-visible notice");
        assert!(notice.contains("partial"));
        assert!(notice.contains("1 enqueued"));
        assert!(notice.contains("1 failed"));
        assert!(notice.contains("/remote_tree/denied_sub"));
        assert!(store.has_any_failures());

        // Even after the enqueued file completes successfully, the directory record still surfaces partial failure.
        let completed_job = TransferJob {
            id: ok_job_id,
            direction: TransferDirection::Download,
            local_path: PathBuf::from("/local_dst/ok_sub/file.txt"),
            remote_path: "/remote_tree/ok_sub/file.txt".to_string(),
            total_bytes: 128,
            transferred_bytes: 128,
            status: TransferStatus::Completed,
        };
        store.sync_jobs(&[completed_job]);

        let rec = &store.records()[0];
        assert_eq!(
            rec.aggregate_state(),
            DirectoryTransferState::PartialSuccess
        );
        assert_eq!(rec.completed_jobs, 1);
        assert_eq!(rec.failed_count(), 1);
        assert!(rec.format_banner().contains("/remote_tree/denied_sub"));
    }

    #[test]
    fn directory_transfer_store_surfaces_total_failure_with_zero_enqueued() {
        let mut report = DirectoryTransferReport::new(
            TransferDirection::Upload,
            "/local_src",
            "/remote_readonly",
        );
        report.failures.push(DirectoryTransferFailure {
            path: "/remote_readonly".to_string(),
            error: "permission denied".to_string(),
        });

        let mut store = DirectoryTransferStore::default();
        let notice = store
            .record_report(report)
            .expect("failed directory transfer must produce user-visible notice");
        assert!(notice.contains("failed"));
        assert!(notice.contains("0 enqueued"));
        assert!(notice.contains("/remote_readonly"));
        assert_eq!(
            store.records()[0].aggregate_state(),
            DirectoryTransferState::Failed
        );
    }
}
