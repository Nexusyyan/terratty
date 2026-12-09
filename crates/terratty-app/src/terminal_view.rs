use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::ops::Range;
use std::panic::Location;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use gpui_kit::assets::IconName;
use gpui_kit::component::Icon;
use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::{
    App, AppContext, BorderStyle, Bounds, Context, Element, ElementId, ElementInputHandler, Entity,
    EntityInputHandler, EventEmitter, FocusHandle, Focusable, Font, FontFallbacks, FontFeatures,
    FontStyle, FontWeight, GlobalElementId, Hitbox, HitboxBehavior, Hsla, InspectorElementId,
    InteractiveElement, IntoElement, KeyBinding, KeyDownEvent, Keystroke, LayoutId,
    MouseButton as GpuiMouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, ParentElement,
    Pixels, Point, Render, ScrollDelta, ScrollEvent, ShapedLine, SharedString,
    StatefulInteractiveElement, StrikethroughStyle, Style, Styled, Subscription, Task, TextAlign,
    TextRun, UTF16Selection, UnderlineStyle, Window, div, fill, outline, point, px, size,
};
use terratty_core::{HostProfile, SharedRuntime};
#[cfg(target_os = "windows")]
use terratty_pty::ElevatedPty;
use terratty_pty::{
    LocalPty, PtyConfig, PtyEvent, build_wsl_pty_config, is_current_process_elevated,
};
use terratty_ssh::{SessionEvent, SshSession, SshShellEvent, SshShellWriter};
use terratty_term::{
    CursorKind, DEFAULT_SCROLLBACK_LINES, FrameCoalescer, KeyInput, Modifiers as TermModifiers,
    MouseButton as TermMouseButton, MouseEventKind, MouseInput, RenderCursor, RenderSnapshot,
    SearchHighlight, SelectionMode, TerminalEngine, WarmTermPalette, encode_key, encode_mouse,
    encode_paste,
};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc};
use uuid::Uuid;

use crate::session::{SavedTerminalPane, build_posix_ssh_cd_command};
use crate::ssh_progress::{SshAttemptOrigin, SshAttemptStatus};
use crate::ssh_progress_view::{InTabProgressCallbacks, render_terminal_ssh_progress_overlay};
use crate::state::AppState;
use crate::theme::{RADIUS_MD, RADIUS_SM, WarmPalette, rgb_hsla, rgba_hsla};

const PADDING_X: f32 = 14.0;
const PADDING_Y: f32 = 10.0;

/// GPUI key context attached to focused terminal panes so terminal keybindings take
/// precedence over `gpui_kit::component::Root`'s global `Tab` / `Shift+Tab` focus cycling
/// and `Ctrl+C` / `Cmd+C` text-selection copy bindings.
pub const TERMINAL_KEY_CONTEXT: &str = "Terminal";

gpui_kit::actions!(terratty_terminal, [TerminalTab, TerminalBackTab]);
#[cfg(not(target_os = "macos"))]
gpui_kit::actions!(terratty_terminal, [TerminalInterrupt]);
#[cfg(target_os = "macos")]
gpui_kit::actions!(terratty_terminal, [TerminalCopy]);

/// Register terminal-scoped keybindings after `gpui_kit::init(cx)` so `Tab`, `Shift+Tab`,
/// and `Ctrl+C` (Windows/Linux) / `Cmd+C` (macOS) route cleanly to the active terminal pane.
pub fn bind_terminal_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("tab", TerminalTab, Some(TERMINAL_KEY_CONTEXT)),
        KeyBinding::new("shift-tab", TerminalBackTab, Some(TERMINAL_KEY_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-c", TerminalInterrupt, Some(TERMINAL_KEY_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-c", TerminalCopy, Some(TERMINAL_KEY_CONTEXT)),
    ]);
}

/// Lifecycle events emitted by `TerminalView` so `WorkspaceView` keeps Monitor/SFTP/Progress synced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalViewEvent {
    Connected,
    Focused,
    Disconnected,
    ProgressUpdated,
    OpenProgressWindow(Option<Uuid>),
    EditHost(Uuid),
    Toast(String),
}

/// Session origin descriptor for display, icons, and reconnect logic.
#[derive(Debug, Clone)]
pub enum TerminalSessionKind {
    Local { shell: String, elevated: bool },
    Wsl { distro: Option<String> },
    Ssh { host: Box<HostProfile> },
}

const SSH_WRITE_HIGH_WATER_CHUNKS: usize = 256;
const SSH_WRITE_HIGH_WATER_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
enum SshWriteError {
    Disconnected(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WriteEnqueueStatus {
    backpressured: bool,
    queued_chunks: usize,
    queued_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteCloseMode {
    Open,
    DrainThenClose,
    Immediate,
}

struct SshWriteQueueState {
    writes: VecDeque<Vec<u8>>,
    queued_bytes: usize,
    pending_resize: Option<(u32, u32)>,
    close_mode: WriteCloseMode,
    closed_reason: Option<String>,
}

struct SshWriteQueueInner {
    state: Mutex<SshWriteQueueState>,
    data_notify: Notify,
    space_notify: Notify,
    async_send_lock: AsyncMutex<()>,
    high_water_chunks: usize,
    high_water_bytes: usize,
}

/// Ordered SSH terminal writer queue providing backpressure without silent drops,
/// latest-wins terminal resize coalescing, and immediate disconnect notification.
#[derive(Clone)]
struct SshWriteQueue {
    inner: Arc<SshWriteQueueInner>,
}

trait SshShellSink: Send + 'static {
    fn write_chunk<'a>(
        &'a self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    fn resize_pty<'a>(
        &'a self,
        cols: u32,
        rows: u32,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    fn close_shell<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
}

impl SshShellSink for SshShellWriter {
    fn write_chunk<'a>(
        &'a self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move { self.write(data).await.map_err(|err| err.to_string()) })
    }

    fn resize_pty<'a>(
        &'a self,
        cols: u32,
        rows: u32,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move { self.resize(cols, rows).await.map_err(|err| err.to_string()) })
    }

    fn close_shell<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move { self.close().await.map_err(|err| err.to_string()) })
    }
}

enum NextWriteAction {
    Write(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    Close,
    Wait,
}

impl SshWriteQueue {
    fn new() -> Self {
        Self::with_high_water(SSH_WRITE_HIGH_WATER_CHUNKS, SSH_WRITE_HIGH_WATER_BYTES)
    }

    fn with_high_water(high_water_chunks: usize, high_water_bytes: usize) -> Self {
        Self {
            inner: Arc::new(SshWriteQueueInner {
                state: Mutex::new(SshWriteQueueState {
                    writes: VecDeque::new(),
                    queued_bytes: 0,
                    pending_resize: None,
                    close_mode: WriteCloseMode::Open,
                    closed_reason: None,
                }),
                data_notify: Notify::new(),
                space_notify: Notify::new(),
                async_send_lock: AsyncMutex::new(()),
                high_water_chunks: high_water_chunks.max(1),
                high_water_bytes: high_water_bytes.max(1),
            }),
        }
    }

    fn closed_error(state: &SshWriteQueueState) -> SshWriteError {
        let reason = state
            .closed_reason
            .clone()
            .unwrap_or_else(|| "Remote SSH channel closed".to_string());
        SshWriteError::Disconnected(reason)
    }

    /// Enqueue terminal input bytes in strict FIFO order without blocking the UI thread.
    ///
    /// Never silently drops bytes; reports backpressure status and returns
    /// `Err(SshWriteError::Disconnected)` once the remote channel is closed.
    fn enqueue_write(&self, data: Vec<u8>) -> Result<WriteEnqueueStatus, SshWriteError> {
        let status = {
            let mut state = self.inner.state.lock().expect("ssh write queue poisoned");
            if state.closed_reason.is_some() || state.close_mode != WriteCloseMode::Open {
                return Err(Self::closed_error(&state));
            }
            if !data.is_empty() {
                state.queued_bytes = state.queued_bytes.saturating_add(data.len());
                state.writes.push_back(data);
            }
            let queued_chunks = state.writes.len();
            let queued_bytes = state.queued_bytes;
            let backpressured = queued_chunks >= self.inner.high_water_chunks
                || queued_bytes >= self.inner.high_water_bytes;
            WriteEnqueueStatus {
                backpressured,
                queued_chunks,
                queued_bytes,
            }
        };
        self.inner.data_notify.notify_one();
        Ok(status)
    }

    /// Enqueue terminal input bytes asynchronously with ordered backpressure once the
    /// high-water mark is reached.
    #[cfg_attr(not(test), allow(dead_code))]
    async fn send_write(&self, data: Vec<u8>) -> Result<(), SshWriteError> {
        let _order_guard = self.inner.async_send_lock.lock().await;
        loop {
            let notified = self.inner.space_notify.notified();
            tokio::pin!(notified);
            {
                let mut state = self.inner.state.lock().expect("ssh write queue poisoned");
                if state.closed_reason.is_some() || state.close_mode != WriteCloseMode::Open {
                    return Err(Self::closed_error(&state));
                }
                let below_high_water = state.writes.len() < self.inner.high_water_chunks
                    && state.queued_bytes < self.inner.high_water_bytes;
                if below_high_water || state.writes.is_empty() {
                    if !data.is_empty() {
                        state.queued_bytes = state.queued_bytes.saturating_add(data.len());
                        state.writes.push_back(data);
                    }
                    drop(state);
                    self.inner.data_notify.notify_one();
                    return Ok(());
                }
                notified.as_mut().enable();
            }
            notified.await;
        }
    }

    /// Record the latest terminal dimensions, coalescing any earlier unsent resize update.
    fn enqueue_resize(&self, cols: u32, rows: u32) -> Result<(), SshWriteError> {
        {
            let mut state = self.inner.state.lock().expect("ssh write queue poisoned");
            if state.closed_reason.is_some() || state.close_mode != WriteCloseMode::Open {
                return Err(Self::closed_error(&state));
            }
            state.pending_resize = Some((cols, rows));
        }
        self.inner.data_notify.notify_one();
        Ok(())
    }

    /// Immediately request writer shutdown (never dropped even under full input backlog).
    fn request_close(&self) {
        {
            let mut state = self.inner.state.lock().expect("ssh write queue poisoned");
            state.close_mode = WriteCloseMode::Immediate;
            if state.closed_reason.is_none() {
                state.closed_reason = Some("Remote SSH channel closed".to_string());
            }
        }
        self.inner.data_notify.notify_waiters();
        self.inner.space_notify.notify_waiters();
    }

    /// Drain all currently queued writes and the latest resize, then close the writer cleanly.
    #[cfg_attr(not(test), allow(dead_code))]
    fn finish_and_close(&self) {
        {
            let mut state = self.inner.state.lock().expect("ssh write queue poisoned");
            if state.close_mode == WriteCloseMode::Open {
                state.close_mode = WriteCloseMode::DrainThenClose;
            }
        }
        self.inner.data_notify.notify_waiters();
        self.inner.space_notify.notify_waiters();
    }

    /// Mark the channel disconnected with a user-visible reason and wake any waiting producers.
    fn mark_disconnected(&self, reason: String) {
        {
            let mut state = self.inner.state.lock().expect("ssh write queue poisoned");
            if state.closed_reason.is_none() {
                state.closed_reason = Some(reason);
            }
            state.close_mode = WriteCloseMode::Immediate;
        }
        self.inner.data_notify.notify_waiters();
        self.inner.space_notify.notify_waiters();
    }

    fn spawn_writer_task<S, F>(self, sink: S, on_error: F) -> tokio::task::JoinHandle<()>
    where
        S: SshShellSink,
        F: FnOnce(String) + Send + 'static,
    {
        tokio::spawn(async move {
            let mut on_error = Some(on_error);
            loop {
                let notified = self.inner.data_notify.notified();
                tokio::pin!(notified);

                let (action, notify_space) = {
                    let mut state = self.inner.state.lock().expect("ssh write queue poisoned");
                    if state.close_mode == WriteCloseMode::Immediate {
                        (NextWriteAction::Close, true)
                    } else if let Some((cols, rows)) = state.pending_resize.take() {
                        (NextWriteAction::Resize { cols, rows }, false)
                    } else if let Some(bytes) = state.writes.pop_front() {
                        state.queued_bytes = state.queued_bytes.saturating_sub(bytes.len());
                        let has_space = state.writes.len() < self.inner.high_water_chunks
                            && state.queued_bytes < self.inner.high_water_bytes;
                        (NextWriteAction::Write(bytes), has_space)
                    } else if state.close_mode == WriteCloseMode::DrainThenClose {
                        (NextWriteAction::Close, true)
                    } else {
                        notified.as_mut().enable();
                        (NextWriteAction::Wait, false)
                    }
                };

                if notify_space {
                    self.inner.space_notify.notify_waiters();
                }

                match action {
                    NextWriteAction::Write(bytes) => {
                        if let Err(err) = sink.write_chunk(&bytes).await {
                            let reason = format!("SSH write failed (disconnected): {err}");
                            self.mark_disconnected(reason.clone());
                            if let Some(cb) = on_error.take() {
                                cb(reason);
                            }
                            break;
                        }
                    }
                    NextWriteAction::Resize { cols, rows } => {
                        if let Err(err) = sink.resize_pty(cols, rows).await {
                            let reason = format!("SSH resize failed (disconnected): {err}");
                            self.mark_disconnected(reason.clone());
                            if let Some(cb) = on_error.take() {
                                cb(reason);
                            }
                            break;
                        }
                    }
                    NextWriteAction::Close => {
                        let _ = sink.close_shell().await;
                        self.mark_disconnected("Remote SSH channel closed".to_string());
                        break;
                    }
                    NextWriteAction::Wait => {
                        notified.await;
                    }
                }
            }
        })
    }
}

enum SshBridgeEvent {
    Connected {
        session: SshSession,
        writer: SshWriteQueue,
    },
    Banner(String),
    Data(Vec<u8>),
    Disconnected(String),
}

/// Active transport backing a `TerminalView`.
enum TerminalBackend {
    Local(Arc<LocalPty>),
    #[cfg(target_os = "windows")]
    ElevatedLocal(Arc<ElevatedPty>),
    Connecting,
    Ssh {
        _session: SshSession,
        writer: SshWriteQueue,
    },
    Disconnected,
}

#[derive(Debug, Clone, Copy)]
struct CellMetrics {
    width: f32,
    height: f32,
}

impl Default for CellMetrics {
    fn default() -> Self {
        Self {
            width: 8.2,
            height: 19.0,
        }
    }
}

/// Target session identity captured when duplicating an active terminal tab.
#[derive(Debug, Clone)]
pub enum TerminalDuplicateTarget {
    Local { elevated: bool },
    Wsl { distro: Option<String> },
    Ssh { host: Box<HostProfile> },
}

/// Native GPU terminal pane mounted inside `DockArea` as tabs or split panes.
pub struct TerminalView {
    id: Uuid,
    kind: TerminalSessionKind,
    title: String,
    app_state: Entity<AppState>,
    engine: Arc<Mutex<TerminalEngine>>,
    backend: TerminalBackend,
    focus_handle: FocusHandle,
    active: bool,
    cursor_blink_on: bool,
    marked_text: String,
    search_open: bool,
    search_input: Entity<InputState>,
    cell_metrics: Rc<Cell<CellMetrics>>,
    canvas_bounds: Rc<Cell<Bounds<Pixels>>>,
    snapshot_cache: Rc<RefCell<RenderSnapshot>>,
    selection_dragging: bool,
    closed: Arc<AtomicBool>,
    exited_banner: Option<String>,
    initial_cwd: Option<String>,
    pending_ssh_restore_cwd: Option<String>,
    cached_font_request: String,
    cached_resolved_font: Option<SharedString>,
    cached_font_fallbacks: Option<FontFallbacks>,
    ssh_attempt_id: Option<Uuid>,
    show_ssh_progress: bool,
    has_ever_connected: bool,
    ssh_connect_abort: Option<tokio::task::AbortHandle>,
    _reader_task: Option<Task<()>>,
    _progress_task: Option<Task<()>>,
    _blink_task: Option<Task<()>>,
    _subscriptions: Vec<Subscription>,
}

impl TerminalView {
    /// Returns `true` when this local terminal session holds elevated (Administrator/root) privileges.
    pub fn is_elevated(&self) -> bool {
        matches!(self.kind, TerminalSessionKind::Local { elevated: true, .. })
    }

    /// Returns `true` when this terminal session runs inside Windows Subsystem for Linux (WSL).
    pub fn is_wsl(&self) -> bool {
        matches!(self.kind, TerminalSessionKind::Wsl { .. })
    }

    /// Optional WSL distribution name if this terminal pane runs inside WSL.
    pub fn wsl_distro(&self) -> Option<String> {
        match &self.kind {
            TerminalSessionKind::Wsl { distro } => distro.clone(),
            _ => None,
        }
    }

    pub fn is_ssh(&self) -> bool {
        matches!(self.kind, TerminalSessionKind::Ssh { .. })
    }

    /// Return `(attempt_id, status, elapsed_ms)` for an SSH terminal pane's latest handshake.
    pub fn ssh_progress_status(&self, cx: &App) -> Option<(Uuid, SshAttemptStatus, u64)> {
        let id = self.ssh_attempt_id?;
        let attempt = self.app_state.read(cx).ssh_progress.get(id)?;
        Some((id, attempt.status, attempt.elapsed_ms()))
    }

    pub fn is_ssh_progress_overlay_open(&self) -> bool {
        self.show_ssh_progress
    }

    pub fn toggle_ssh_progress_overlay(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.is_ssh() || self.ssh_attempt_id.is_none() {
            return;
        }
        self.show_ssh_progress = !self.show_ssh_progress;
        if !self.show_ssh_progress {
            window.focus(&self.focus_handle, cx);
        }
        self.sync_cursor_blink(window, cx);
        cx.notify();
    }

    pub fn close_ssh_progress_overlay(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.show_ssh_progress {
            return;
        }
        self.show_ssh_progress = false;
        window.focus(&self.focus_handle, cx);
        self.sync_cursor_blink(window, cx);
        cx.notify();
    }

    pub fn cancel_ssh_connect(&mut self, cx: &mut Context<Self>) {
        if let Some(abort) = self.ssh_connect_abort.take() {
            abort.abort();
        }
        if let Some(id) = self.ssh_attempt_id {
            self.app_state.read(cx).ssh_progress.cancel_attempt(id);
        }
        self.backend = TerminalBackend::Disconnected;
        cx.emit(TerminalViewEvent::ProgressUpdated);
        cx.notify();
    }

    /// Best-effort current working directory of this terminal pane:
    /// 1. Explicit live OSC 7 / 9;9 / 777;cwd emitted by the shell,
    /// 2. Live OS child-process CWD query for local Unix PTYs,
    /// 3. Shell-title CWD fallback (OSC 0 / OSC 2, e.g. default SSH bash/zsh prompts),
    /// 4. Restored/inherited initial CWD.
    pub fn current_cwd(&self) -> Option<String> {
        let (live_osc, title_cwd) = self
            .engine
            .lock()
            .ok()
            .map(|eng| (eng.live_osc_cwd(), eng.title_cwd()))
            .unwrap_or((None, None));
        if let Some(cwd) = live_osc {
            return Some(cwd);
        }
        if let TerminalBackend::Local(ref pty) = self.backend
            && let Some(path) = pty.current_working_dir()
        {
            return Some(path.to_string_lossy().into_owned());
        }
        if let Some(cwd) = title_cwd {
            return Some(cwd);
        }
        self.initial_cwd.clone()
    }

    /// Capture this pane's session type and live working directory for tab duplication.
    pub fn duplicate_spec(&self) -> (TerminalDuplicateTarget, Option<String>) {
        let target = match &self.kind {
            TerminalSessionKind::Local { elevated, .. } => TerminalDuplicateTarget::Local {
                elevated: *elevated,
            },
            TerminalSessionKind::Wsl { distro } => TerminalDuplicateTarget::Wsl {
                distro: distro.clone(),
            },
            TerminalSessionKind::Ssh { host } => {
                TerminalDuplicateTarget::Ssh { host: host.clone() }
            }
        };
        (target, self.current_cwd())
    }

    /// Build a serializable session snapshot for this pane.
    pub fn session_pane_snapshot(&self) -> SavedTerminalPane {
        let cwd = self.current_cwd();
        match &self.kind {
            TerminalSessionKind::Local { elevated, .. } => SavedTerminalPane::Local {
                elevated: *elevated,
                cwd,
            },
            TerminalSessionKind::Wsl { distro } => SavedTerminalPane::Wsl {
                distro: distro.clone(),
                cwd,
            },
            TerminalSessionKind::Ssh { host } => SavedTerminalPane::Ssh {
                host_id: host.id,
                cwd,
            },
        }
    }

    fn validated_local_cwd(&self) -> Option<std::path::PathBuf> {
        resolve_local_cwd_candidate(self.initial_cwd.as_deref()?)
    }

    #[cfg(target_os = "windows")]
    fn validated_elevated_local_cwd(&self) -> Option<std::path::PathBuf> {
        let raw = self.initial_cwd.as_deref()?.trim();
        if raw.is_empty() {
            return None;
        }
        let path = std::path::PathBuf::from(raw);
        match std::fs::metadata(&path) {
            Ok(meta) if meta.is_dir() => Some(path),
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => Some(path),
            _ => None,
        }
    }

    /// Compact read-only status summary `(label, (cols, rows), is_live)` for the workspace status bar.
    pub fn status_summary(&self) -> (String, (usize, usize), bool) {
        let dims = self.engine.lock().map(|e| e.size()).unwrap_or((80, 24));
        let is_live = match &self.backend {
            TerminalBackend::Local(_) | TerminalBackend::Ssh { .. } => true,
            #[cfg(target_os = "windows")]
            TerminalBackend::ElevatedLocal(_) => true,
            TerminalBackend::Connecting | TerminalBackend::Disconnected => false,
        };
        let label = match &self.kind {
            TerminalSessionKind::Local { shell, elevated } => {
                let short = std::path::Path::new(shell)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(shell);
                if *elevated {
                    format!("Admin ({short})")
                } else {
                    format!("Local ({short})")
                }
            }
            TerminalSessionKind::Wsl { distro } => match distro {
                Some(name) if !name.trim().is_empty() => format!("WSL ({name})"),
                _ => "WSL".to_string(),
            },
            TerminalSessionKind::Ssh { host } => {
                format!("SSH {}@{}", host.username, host.hostname)
            }
        };
        (label, dims, is_live)
    }

    /// Spawn a local shell terminal pane with an optional initial working directory.
    pub fn new_local_with_cwd(
        app_state: Entity<AppState>,
        cwd: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        Self::new_local_with_elevation(app_state, false, cwd, window, cx)
    }

    /// Spawn an elevated local shell terminal pane with an optional initial working directory.
    pub fn new_local_admin_with_cwd(
        app_state: Entity<AppState>,
        cwd: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        Self::new_local_with_elevation(app_state, true, cwd, window, cx)
    }

    /// Spawn a Windows Subsystem for Linux (WSL) terminal pane with an optional distribution
    /// name and initial working directory (Windows path, UNC WSL path, or Linux POSIX path).
    pub fn new_wsl_with_cwd(
        app_state: Entity<AppState>,
        distro: Option<String>,
        initial_cwd: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let scrollback = app_state.read(cx).settings.scrollback_lines as usize;
        let scrollback = if scrollback == 0 {
            DEFAULT_SCROLLBACK_LINES
        } else {
            scrollback
        };
        let mut engine_inner = TerminalEngine::new(80, 24, scrollback);
        engine_inner.set_initial_cwd(initial_cwd.clone());
        let engine = Arc::new(Mutex::new(engine_inner));
        let focus_handle = cx.focus_handle();
        let search_input = cx.new(|cx| {
            let ph = app_state
                .read(cx)
                .i18n
                .t("terminal.search_placeholder")
                .to_string();
            InputState::new(window, cx).placeholder(ph)
        });

        let search_sub = cx.subscribe_in(
            &search_input,
            window,
            |this, state, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    let query = state.read(cx).value().to_string();
                    if let Ok(mut eng) = this.engine.lock() {
                        eng.search(&query);
                    }
                    cx.notify();
                } else if matches!(event, InputEvent::PressEnter { .. }) {
                    if let Ok(mut eng) = this.engine.lock() {
                        eng.next_match();
                    }
                    cx.notify();
                }
            },
        );

        let clean_distro = distro
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty());
        let title = match &clean_distro {
            Some(name) => format!("WSL ({name})"),
            None => "WSL".to_string(),
        };

        let mut view = Self {
            id: Uuid::new_v4(),
            kind: TerminalSessionKind::Wsl {
                distro: clean_distro,
            },
            title,
            app_state,
            engine,
            backend: TerminalBackend::Disconnected,
            focus_handle,
            active: true,
            cursor_blink_on: true,
            marked_text: String::new(),
            search_open: false,
            search_input,
            cell_metrics: Rc::new(Cell::new(CellMetrics::default())),
            canvas_bounds: Rc::new(Cell::new(Bounds::default())),
            snapshot_cache: Rc::new(RefCell::new(
                RenderSnapshot::empty(WarmTermPalette::light()),
            )),
            selection_dragging: false,
            closed: Arc::new(AtomicBool::new(false)),
            exited_banner: None,
            initial_cwd,
            pending_ssh_restore_cwd: None,
            cached_font_request: String::new(),
            cached_resolved_font: None,
            cached_font_fallbacks: None,
            ssh_attempt_id: None,
            show_ssh_progress: false,
            has_ever_connected: true,
            ssh_connect_abort: None,
            _reader_task: None,
            _progress_task: None,
            _blink_task: None,
            _subscriptions: vec![search_sub],
        };

        view.attach_focus_observers(window, cx);
        view.start_wsl_shell(cx);
        view.sync_cursor_blink(window, cx);
        view
    }

    fn new_local_with_elevation(
        app_state: Entity<AppState>,
        elevated: bool,
        initial_cwd: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let scrollback = app_state.read(cx).settings.scrollback_lines as usize;
        let scrollback = if scrollback == 0 {
            DEFAULT_SCROLLBACK_LINES
        } else {
            scrollback
        };
        let mut engine_inner = TerminalEngine::new(80, 24, scrollback);
        engine_inner.set_initial_cwd(initial_cwd.clone());
        let engine = Arc::new(Mutex::new(engine_inner));
        let focus_handle = cx.focus_handle();
        let search_input = cx.new(|cx| {
            let ph = app_state
                .read(cx)
                .i18n
                .t("terminal.search_placeholder")
                .to_string();
            InputState::new(window, cx).placeholder(ph)
        });

        let search_sub = cx.subscribe_in(
            &search_input,
            window,
            |this, state, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    let query = state.read(cx).value().to_string();
                    if let Ok(mut eng) = this.engine.lock() {
                        eng.search(&query);
                    }
                    cx.notify();
                } else if matches!(event, InputEvent::PressEnter { .. }) {
                    if let Ok(mut eng) = this.engine.lock() {
                        eng.next_match();
                    }
                    cx.notify();
                }
            },
        );

        let shell = terratty_pty::detect_default_shell();
        let shell_label = std::path::Path::new(&shell)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("shell")
            .to_string();
        let effective_elevated = elevated || is_current_process_elevated();

        let mut view = Self {
            id: Uuid::new_v4(),
            kind: TerminalSessionKind::Local {
                shell: shell.clone(),
                elevated: effective_elevated,
            },
            title: shell_label,
            app_state,
            engine,
            backend: TerminalBackend::Disconnected,
            focus_handle,
            active: true,
            cursor_blink_on: true,
            marked_text: String::new(),
            search_open: false,
            search_input,
            cell_metrics: Rc::new(Cell::new(CellMetrics::default())),
            canvas_bounds: Rc::new(Cell::new(Bounds::default())),
            snapshot_cache: Rc::new(RefCell::new(
                RenderSnapshot::empty(WarmTermPalette::light()),
            )),
            selection_dragging: false,
            closed: Arc::new(AtomicBool::new(false)),
            exited_banner: None,
            initial_cwd,
            pending_ssh_restore_cwd: None,
            cached_font_request: String::new(),
            cached_resolved_font: None,
            cached_font_fallbacks: None,
            ssh_attempt_id: None,
            show_ssh_progress: false,
            has_ever_connected: true,
            ssh_connect_abort: None,
            _reader_task: None,
            _progress_task: None,
            _blink_task: None,
            _subscriptions: vec![search_sub],
        };

        view.attach_focus_observers(window, cx);
        if elevated && !is_current_process_elevated() {
            view.start_elevated_local_shell(cx);
        } else {
            view.start_local_shell(cx);
        }
        view.sync_cursor_blink(window, cx);
        view
    }

    /// Spawn a live multiplexed SSH terminal pane via `terratty_ssh::SshSession` + `SshShellChannel`.
    pub fn new_ssh(
        host: HostProfile,
        app_state: Entity<AppState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        Self::new_ssh_with_cwd(host, None, app_state, window, cx)
    }

    /// Spawn a live multiplexed SSH terminal pane and optionally restore its last POSIX working directory.
    pub fn new_ssh_with_cwd(
        host: HostProfile,
        initial_cwd: Option<String>,
        app_state: Entity<AppState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let scrollback = app_state.read(cx).settings.scrollback_lines as usize;
        let scrollback = if scrollback == 0 {
            DEFAULT_SCROLLBACK_LINES
        } else {
            scrollback
        };
        let mut engine_inner = TerminalEngine::new(80, 24, scrollback);
        engine_inner.set_initial_cwd(initial_cwd.clone());
        let engine = Arc::new(Mutex::new(engine_inner));
        let focus_handle = cx.focus_handle();
        let search_input = cx.new(|cx| {
            let ph = app_state
                .read(cx)
                .i18n
                .t("terminal.search_placeholder")
                .to_string();
            InputState::new(window, cx).placeholder(ph)
        });

        let search_sub = cx.subscribe_in(
            &search_input,
            window,
            |this, state, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    let query = state.read(cx).value().to_string();
                    if let Ok(mut eng) = this.engine.lock() {
                        eng.search(&query);
                    }
                    cx.notify();
                } else if matches!(event, InputEvent::PressEnter { .. }) {
                    if let Ok(mut eng) = this.engine.lock() {
                        eng.next_match();
                    }
                    cx.notify();
                }
            },
        );

        let title = host.name.clone();
        let mut view = Self {
            id: Uuid::new_v4(),
            kind: TerminalSessionKind::Ssh {
                host: Box::new(host),
            },
            title,
            app_state,
            engine,
            backend: TerminalBackend::Connecting,
            focus_handle,
            active: true,
            cursor_blink_on: true,
            marked_text: String::new(),
            search_open: false,
            search_input,
            cell_metrics: Rc::new(Cell::new(CellMetrics::default())),
            canvas_bounds: Rc::new(Cell::new(Bounds::default())),
            snapshot_cache: Rc::new(RefCell::new(
                RenderSnapshot::empty(WarmTermPalette::light()),
            )),
            selection_dragging: false,
            closed: Arc::new(AtomicBool::new(false)),
            exited_banner: None,
            initial_cwd: initial_cwd.clone(),
            pending_ssh_restore_cwd: initial_cwd,
            cached_font_request: String::new(),
            cached_resolved_font: None,
            cached_font_fallbacks: None,
            ssh_attempt_id: None,
            show_ssh_progress: true,
            has_ever_connected: false,
            ssh_connect_abort: None,
            _reader_task: None,
            _progress_task: None,
            _blink_task: None,
            _subscriptions: vec![search_sub],
        };

        view.attach_focus_observers(window, cx);
        view.start_ssh_session(false, cx);
        view.sync_cursor_blink(window, cx);
        view
    }

    /// Spawn a non-dialing SSH terminal pane pinned to an existing demo progress attempt
    /// (used strictly by `--demo-workspace --open-panel terminal-ssh-progress` for visual QA).
    pub fn new_ssh_progress_preview(
        host: HostProfile,
        attempt_id: Uuid,
        app_state: Entity<AppState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let scrollback = app_state.read(cx).settings.scrollback_lines as usize;
        let scrollback = if scrollback == 0 {
            DEFAULT_SCROLLBACK_LINES
        } else {
            scrollback
        };
        let engine = Arc::new(Mutex::new(TerminalEngine::new(80, 24, scrollback)));
        let focus_handle = cx.focus_handle();
        let search_input = cx.new(|cx| {
            let ph = app_state
                .read(cx)
                .i18n
                .t("terminal.search_placeholder")
                .to_string();
            InputState::new(window, cx).placeholder(ph)
        });
        let title = host.name.clone();
        let mut view = Self {
            id: Uuid::new_v4(),
            kind: TerminalSessionKind::Ssh {
                host: Box::new(host),
            },
            title,
            app_state,
            engine,
            backend: TerminalBackend::Disconnected,
            focus_handle,
            active: true,
            cursor_blink_on: true,
            marked_text: String::new(),
            search_open: false,
            search_input,
            cell_metrics: Rc::new(Cell::new(CellMetrics::default())),
            canvas_bounds: Rc::new(Cell::new(Bounds::default())),
            snapshot_cache: Rc::new(RefCell::new(
                RenderSnapshot::empty(WarmTermPalette::light()),
            )),
            selection_dragging: false,
            closed: Arc::new(AtomicBool::new(false)),
            exited_banner: None,
            initial_cwd: None,
            pending_ssh_restore_cwd: None,
            cached_font_request: String::new(),
            cached_resolved_font: None,
            cached_font_fallbacks: None,
            ssh_attempt_id: Some(attempt_id),
            show_ssh_progress: true,
            has_ever_connected: false,
            ssh_connect_abort: None,
            _reader_task: None,
            _progress_task: None,
            _blink_task: None,
            _subscriptions: Vec::new(),
        };
        view.attach_focus_observers(window, cx);
        view
    }

    fn attach_focus_observers(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let focus_handle = self.focus_handle.clone();
        let act_sub = cx.observe_window_activation(window, |this, window, cx| {
            this.sync_cursor_blink(window, cx);
        });
        let focus_sub = cx.on_focus(&focus_handle, window, |this, window, cx| {
            this.cursor_blink_on = true;
            this.sync_cursor_blink(window, cx);
            cx.notify();
        });
        let blur_sub = cx.on_blur(&focus_handle, window, |this, window, cx| {
            this.cursor_blink_on = true;
            this.sync_cursor_blink(window, cx);
            cx.notify();
        });
        self._subscriptions.push(act_sub);
        self._subscriptions.push(focus_sub);
        self._subscriptions.push(blur_sub);
    }

    pub fn display_title(&self) -> String {
        if let Ok(eng) = self.engine.lock()
            && let Some(osc_title) = eng.title()
            && !osc_title.trim().is_empty()
        {
            return osc_title;
        }
        self.title.clone()
    }

    fn handle_ssh_write_disconnect(&mut self, reason: String, cx: &mut Context<Self>) {
        self.exited_banner = Some(reason);
        self.backend = TerminalBackend::Disconnected;
        if let TerminalSessionKind::Ssh { host } = &self.kind {
            let host_id = host.id;
            self.app_state.update(cx, |st, _| {
                st.remove_ssh_session_if_disconnected(host_id);
            });
        }
        cx.emit(TerminalViewEvent::Disconnected);
        cx.notify();
    }

    /// Write raw bytes to the active PTY/SSH backend.
    pub fn write_bytes(&mut self, bytes: &[u8], cx: &mut Context<Self>) {
        if bytes.is_empty() {
            return;
        }
        match &self.backend {
            TerminalBackend::Local(pty) => {
                if let Err(err) = pty.write(bytes) {
                    tracing::warn!(error = %err, "failed to write to local pty");
                }
            }
            #[cfg(target_os = "windows")]
            TerminalBackend::ElevatedLocal(pty) => {
                if let Err(err) = pty.write(bytes) {
                    tracing::warn!(error = %err, "failed to write to elevated pty");
                }
            }
            TerminalBackend::Ssh { writer, .. } => match writer.enqueue_write(bytes.to_vec()) {
                Ok(status) => {
                    if status.backpressured {
                        tracing::debug!(
                            queued_chunks = status.queued_chunks,
                            queued_bytes = status.queued_bytes,
                            "ssh write queue under backpressure; preserving ordered input"
                        );
                    }
                }
                Err(SshWriteError::Disconnected(reason)) => {
                    self.handle_ssh_write_disconnect(reason, cx);
                }
            },
            TerminalBackend::Connecting => {}
            TerminalBackend::Disconnected => {
                if self.exited_banner.is_none() {
                    self.exited_banner = Some("Terminal session is disconnected".to_string());
                    cx.notify();
                }
            }
        }
    }

    /// Insert or immediately execute a command string (used by Quick Scripts & broadcast).
    pub fn send_text(&mut self, text: &str, execute: bool, cx: &mut Context<Self>) {
        if let Ok(mut eng) = self.engine.lock() {
            eng.scroll_to_bottom();
        }
        let mut payload = text.as_bytes().to_vec();
        if execute && !text.ends_with('\r') && !text.ends_with('\n') {
            payload.push(b'\r');
        }
        self.write_bytes(&payload, cx);
        cx.notify();
    }

    pub fn toggle_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.search_open = !self.search_open;
        if self.search_open {
            let search_focus = self.search_input.read(cx).focus_handle(cx);
            window.focus(&search_focus, cx);
        } else {
            if let Ok(mut eng) = self.engine.lock() {
                eng.clear_search();
            }
            window.focus(&self.focus_handle, cx);
        }
        cx.notify();
    }

    /// Reconnect local PTY or SSH session while preserving the existing scrollback buffer.
    pub fn reconnect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.exited_banner = None;
        match &self.kind {
            TerminalSessionKind::Local { elevated, .. } => {
                if *elevated && !is_current_process_elevated() {
                    self.start_elevated_local_shell(cx);
                } else {
                    self.start_local_shell(cx);
                }
            }
            TerminalSessionKind::Wsl { .. } => {
                self.start_wsl_shell(cx);
            }
            TerminalSessionKind::Ssh { .. } => {
                self.start_ssh_session(true, cx);
            }
        }
        self.sync_cursor_blink(window, cx);
        cx.notify();
    }

    fn start_elevated_local_shell(&mut self, cx: &mut Context<Self>) {
        #[cfg(target_os = "windows")]
        {
            let (cols, rows) = self.engine.lock().map(|e| e.size()).unwrap_or((80, 24));
            let shell = match &self.kind {
                TerminalSessionKind::Local { shell, .. } => Some(shell.clone()),
                TerminalSessionKind::Wsl { .. } | TerminalSessionKind::Ssh { .. } => None,
            };
            let current_exe = match std::env::current_exe() {
                Ok(path) => path,
                Err(err) => {
                    self.exited_banner = Some(format!("Failed to locate terratty.exe: {err}"));
                    self.backend = TerminalBackend::Disconnected;
                    return;
                }
            };

            self.backend = TerminalBackend::Connecting;
            self.exited_banner = None;
            self.closed.store(false, Ordering::Release);

            if let Ok(mut eng) = self.engine.lock() {
                eng.feed_bytes(b"\x1b[33mRequesting Administrator privileges (UAC)...\x1b[0m\r\n");
            }

            let config = PtyConfig {
                shell,
                cwd: self.validated_elevated_local_cwd(),
                cols: cols as u16,
                rows: rows as u16,
                ..PtyConfig::default()
            };

            let (tx, rx) = tokio::sync::oneshot::channel();
            std::thread::Builder::new()
                .name("terratty-uac-launcher".to_string())
                .spawn(move || {
                    let res = ElevatedPty::spawn_windows_elevated(&current_exe, config);
                    let _ = tx.send(res);
                })
                .ok();

            let engine = Arc::clone(&self.engine);
            let closed = Arc::clone(&self.closed);

            let task = cx.spawn(async move |this, cx| {
                let spawn_res = match rx.await {
                    Ok(res) => res,
                    Err(_) => Err(terratty_pty::PtyError::Open(
                        "elevation launcher aborted".to_string(),
                    )),
                };
                if closed.load(Ordering::Acquire) {
                    return;
                }

                let (pty, mut pty_rx) = match spawn_res {
                    Ok((pty, pty_rx)) => (Arc::new(pty), pty_rx),
                    Err(err) => {
                        let reason = err.to_string();
                        let _ = this.update(cx, |view, cx| {
                            view.exited_banner = Some(reason);
                            view.backend = TerminalBackend::Disconnected;
                            cx.notify();
                        });
                        return;
                    }
                };

                let ok = this
                    .update(cx, |view, cx| {
                        view.backend = TerminalBackend::ElevatedLocal(Arc::clone(&pty));
                        view.exited_banner = None;
                        cx.notify();
                    })
                    .is_ok();
                if !ok {
                    let _ = pty.kill();
                    return;
                }

                // Sync live viewport size immediately after elevated shell connects.
                let (c, r) = engine.lock().map(|e| e.size()).unwrap_or((80, 24));
                let _ = pty.resize(c as u16, r as u16);

                let mut coalescer = FrameCoalescer::default();
                let mut exited_reason: Option<String> = None;

                loop {
                    if closed.load(Ordering::Acquire) {
                        break;
                    }

                    let mut disconnected = false;
                    if coalescer.is_empty() {
                        match pty_rx.recv().await {
                            Some(PtyEvent::Output(bytes)) => {
                                let _ = coalescer.push(&bytes);
                            }
                            Some(PtyEvent::Exit(code)) => {
                                exited_reason = Some(match code {
                                    Some(c) => format!("Process exited (status {c})"),
                                    None => "Process exited".to_string(),
                                });
                                disconnected = true;
                            }
                            Some(PtyEvent::Error(err)) => {
                                exited_reason = Some(format!("PTY error: {err}"));
                                disconnected = true;
                            }
                            None => {
                                disconnected = true;
                            }
                        }
                    }

                    if !disconnected {
                        cx.background_executor()
                            .timer(Duration::from_millis(4))
                            .await;
                        loop {
                            match pty_rx.try_recv() {
                                Ok(PtyEvent::Output(bytes)) => {
                                    if coalescer.push(&bytes) {
                                        break;
                                    }
                                }
                                Ok(PtyEvent::Exit(code)) => {
                                    exited_reason = Some(match code {
                                        Some(c) => format!("Process exited (status {c})"),
                                        None => "Process exited".to_string(),
                                    });
                                    disconnected = true;
                                    break;
                                }
                                Ok(PtyEvent::Error(err)) => {
                                    exited_reason = Some(format!("PTY error: {err}"));
                                    disconnected = true;
                                    break;
                                }
                                Err(mpsc::error::TryRecvError::Empty) => break,
                                Err(mpsc::error::TryRecvError::Disconnected) => {
                                    disconnected = true;
                                    break;
                                }
                            }
                        }
                    }

                    if let Some(batch) = coalescer.take_batch(true) {
                        let (pty_writes, clipboards) = {
                            if let Ok(mut eng) = engine.lock() {
                                eng.feed_bytes(&batch);
                                (eng.drain_pty_writes(), eng.drain_clipboard_stores())
                            } else {
                                (Vec::new(), Vec::new())
                            }
                        };
                        for reply in pty_writes {
                            let _ = pty.write(&reply);
                        }

                        let keep_going = this
                            .update(cx, |view, cx| {
                                for clip in clipboards {
                                    crate::clipboard::write_text(clip, cx);
                                }
                                if view.active {
                                    cx.notify();
                                }
                            })
                            .is_ok();
                        if !keep_going {
                            break;
                        }
                    }

                    if disconnected {
                        let reason = exited_reason
                            .unwrap_or_else(|| "Admin shell session ended".to_string());
                        let _ = this.update(cx, |view, cx| {
                            view.exited_banner = Some(reason);
                            view.backend = TerminalBackend::Disconnected;
                            cx.notify();
                        });
                        break;
                    }
                }
            });
            self._reader_task = Some(task);
        }

        #[cfg(not(target_os = "windows"))]
        {
            self.start_local_shell(cx);
        }
    }

    fn start_local_shell(&mut self, cx: &mut Context<Self>) {
        let (cols, rows) = self.engine.lock().map(|e| e.size()).unwrap_or((80, 24));
        let shell = match &self.kind {
            TerminalSessionKind::Local { shell, .. } => Some(shell.clone()),
            TerminalSessionKind::Wsl { .. } | TerminalSessionKind::Ssh { .. } => None,
        };

        // Launch macOS login shell (`-l`) so `.app` bundles inherit Homebrew & user PATH
        // via `/etc/zprofile` and `~/.zprofile` instead of LaunchServices' minimal PATH.
        #[cfg(target_os = "macos")]
        let args = shell
            .as_deref()
            .and_then(|s| std::path::Path::new(s).file_name())
            .and_then(|n| n.to_str())
            .filter(|name| matches!(*name, "zsh" | "bash" | "fish"))
            .map(|_| vec!["-l".to_string()])
            .unwrap_or_default();
        #[cfg(not(target_os = "macos"))]
        let args = Vec::new();

        let config = PtyConfig {
            shell,
            args,
            cwd: self.validated_local_cwd(),
            cols: cols as u16,
            rows: rows as u16,
            ..PtyConfig::default()
        };

        match LocalPty::spawn(config) {
            Ok((pty, rx)) => self.attach_local_pty_reader(pty, rx, cx),
            Err(err) => {
                let reason = format!("Failed to spawn local shell: {err}");
                self.exited_banner = Some(reason);
                self.backend = TerminalBackend::Disconnected;
            }
        }
    }

    fn start_wsl_shell(&mut self, cx: &mut Context<Self>) {
        let (cols, rows) = self.engine.lock().map(|e| e.size()).unwrap_or((80, 24));
        let distro = match &self.kind {
            TerminalSessionKind::Wsl { distro } => distro.clone(),
            _ => return,
        };
        let config = build_wsl_pty_config(
            distro.as_deref(),
            self.initial_cwd.as_deref(),
            cols as u16,
            rows as u16,
        );
        match LocalPty::spawn(config) {
            Ok((pty, rx)) => self.attach_local_pty_reader(pty, rx, cx),
            Err(err) => {
                let reason = format!("Failed to spawn WSL shell: {err}");
                self.exited_banner = Some(reason);
                self.backend = TerminalBackend::Disconnected;
            }
        }
    }

    fn attach_local_pty_reader(
        &mut self,
        pty: LocalPty,
        mut rx: mpsc::Receiver<PtyEvent>,
        cx: &mut Context<Self>,
    ) {
        let pty = Arc::new(pty);
        self.backend = TerminalBackend::Local(Arc::clone(&pty));
        self.exited_banner = None;
        self.closed.store(false, Ordering::Release);

        let engine = Arc::clone(&self.engine);
        let closed = Arc::clone(&self.closed);
        let pty_for_replies = Arc::clone(&pty);

        // Event-driven reader awaiting `tokio::sync::mpsc::Receiver::recv()` directly
        // (zero idle wakeups) with 4ms-8ms `FrameCoalescer` burst batching.
        let task = cx.spawn(async move |this, cx| {
            let mut coalescer = FrameCoalescer::default();
            let mut exited_reason: Option<String> = None;

            loop {
                if closed.load(Ordering::Acquire) {
                    break;
                }

                let mut disconnected = false;
                if coalescer.is_empty() {
                    match rx.recv().await {
                        Some(PtyEvent::Output(bytes)) => {
                            let _ = coalescer.push(&bytes);
                        }
                        Some(PtyEvent::Exit(code)) => {
                            exited_reason = Some(match code {
                                Some(c) => format!("Process exited (status {c})"),
                                None => "Process exited".to_string(),
                            });
                            disconnected = true;
                        }
                        Some(PtyEvent::Error(err)) => {
                            exited_reason = Some(format!("PTY error: {err}"));
                            disconnected = true;
                        }
                        None => {
                            disconnected = true;
                        }
                    }
                }

                if !disconnected {
                    // Short 4ms coalescing window for rapid bursts before flushing frame.
                    cx.background_executor()
                        .timer(Duration::from_millis(4))
                        .await;
                    loop {
                        match rx.try_recv() {
                            Ok(PtyEvent::Output(bytes)) => {
                                if coalescer.push(&bytes) {
                                    break;
                                }
                            }
                            Ok(PtyEvent::Exit(code)) => {
                                exited_reason = Some(match code {
                                    Some(c) => format!("Process exited (status {c})"),
                                    None => "Process exited".to_string(),
                                });
                                disconnected = true;
                                break;
                            }
                            Ok(PtyEvent::Error(err)) => {
                                exited_reason = Some(format!("PTY error: {err}"));
                                disconnected = true;
                                break;
                            }
                            Err(mpsc::error::TryRecvError::Empty) => break,
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                disconnected = true;
                                break;
                            }
                        }
                    }
                }

                if let Some(batch) = coalescer.take_batch(true) {
                    let (pty_writes, clipboards) = {
                        if let Ok(mut eng) = engine.lock() {
                            eng.feed_bytes(&batch);
                            (eng.drain_pty_writes(), eng.drain_clipboard_stores())
                        } else {
                            (Vec::new(), Vec::new())
                        }
                    };
                    for reply in pty_writes {
                        let _ = pty_for_replies.write(&reply);
                    }

                    let keep_going = this
                        .update(cx, |view, cx| {
                            for clip in clipboards {
                                crate::clipboard::write_text(clip, cx);
                            }
                            if view.active {
                                cx.notify();
                            }
                        })
                        .is_ok();
                    if !keep_going {
                        break;
                    }
                }

                if disconnected {
                    let reason = exited_reason.unwrap_or_else(|| "Shell session ended".to_string());
                    let _ = this.update(cx, |view, cx| {
                        view.exited_banner = Some(reason);
                        view.backend = TerminalBackend::Disconnected;
                        cx.notify();
                    });
                    break;
                }
            }
        });
        self._reader_task = Some(task);
    }

    fn start_ssh_session(&mut self, force_new_session: bool, cx: &mut Context<Self>) {
        let host = match &self.kind {
            TerminalSessionKind::Ssh { host } => (**host).clone(),
            TerminalSessionKind::Local { .. } | TerminalSessionKind::Wsl { .. } => return,
        };
        let host_id = host.id;
        let (cols, rows) = self.engine.lock().map(|e| e.size()).unwrap_or((80, 24));

        if let Some(abort) = self.ssh_connect_abort.take() {
            abort.abort();
        }
        // Close any previous SSH writer channel cleanly without dropping scrollback.
        if let TerminalBackend::Ssh { writer, .. } = &self.backend {
            writer.request_close();
        }

        self.backend = TerminalBackend::Connecting;
        self.exited_banner = None;
        self.closed.store(false, Ordering::Release);

        let (existing_session, ssh_progress) = {
            let st = self.app_state.read(cx);
            let existing = if force_new_session {
                None
            } else {
                st.get_live_ssh_session(host_id)
            };
            (existing, st.ssh_progress.clone())
        };

        let attempt_id = ssh_progress.begin_attempt(
            &host,
            SshAttemptOrigin::Terminal,
            terratty_ssh::DEFAULT_CONNECT_TIMEOUT.as_secs(),
            existing_session.is_some(),
        );
        self.ssh_attempt_id = Some(attempt_id);
        self.show_ssh_progress = true;
        cx.emit(TerminalViewEvent::ProgressUpdated);

        let connect_cfg = self
            .app_state
            .read(cx)
            .build_ssh_connect_config_with_progress(&host, attempt_id);

        // Reactive watcher + bounded elapsed timer that stops immediately once this attempt ends.
        let mut progress_rx = ssh_progress.subscribe();
        let progress_for_watch = ssh_progress.clone();
        let closed_for_watch = Arc::clone(&self.closed);
        self._progress_task = Some(cx.spawn(async move |this, cx| {
            loop {
                if closed_for_watch.load(Ordering::Acquire) {
                    break;
                }
                let is_active = progress_for_watch
                    .get(attempt_id)
                    .is_some_and(|a| a.status.is_active());
                if !is_active {
                    let _ = this.update(cx, |_, cx| {
                        cx.emit(TerminalViewEvent::ProgressUpdated);
                        cx.notify();
                    });
                    break;
                }
                tokio::select! {
                    changed = progress_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                    }
                    _ = cx.background_executor().timer(Duration::from_millis(160)) => {}
                }
                let keep = this
                    .update(cx, |view, cx| {
                        if view.ssh_attempt_id != Some(attempt_id) {
                            return false;
                        }
                        if view.active {
                            cx.emit(TerminalViewEvent::ProgressUpdated);
                            cx.notify();
                        }
                        true
                    })
                    .unwrap_or(false);
                if !keep {
                    break;
                }
            }
        }));

        let (bridge_tx, mut bridge_rx) = mpsc::channel::<SshBridgeEvent>(128);
        let closed_for_rt = Arc::clone(&self.closed);
        let progress_for_rt = ssh_progress.clone();

        let connect_handle = SharedRuntime::global().spawn(async move {
            let session = match existing_session {
                Some(s) => s,
                None => match SshSession::connect(connect_cfg).await {
                    Ok(s) => s,
                    Err(err) => {
                        let reason = format!("SSH connection failed: {err}");
                        progress_for_rt.mark_failed(attempt_id, reason.clone());
                        let _ = bridge_tx.send(SshBridgeEvent::Disconnected(reason)).await;
                        return;
                    }
                },
            };

            if closed_for_rt.load(Ordering::Acquire) {
                return;
            }

            progress_for_rt.begin_channel_open(
                attempt_id,
                format!("Opening interactive PTY shell ({cols}x{rows}, xterm-256color)..."),
            );
            let shell = match session
                .open_shell(cols as u32, rows as u32, "xterm-256color")
                .await
            {
                Ok(ch) => ch,
                Err(err) => {
                    let reason = format!("Failed to open remote shell: {err}");
                    progress_for_rt.mark_failed(attempt_id, reason.clone());
                    let _ = bridge_tx.send(SshBridgeEvent::Disconnected(reason)).await;
                    return;
                }
            };

            progress_for_rt.mark_connected(
                attempt_id,
                Some(session.auth_method()),
                format!("Interactive PTY shell ready ({cols}x{rows})"),
            );

            let (writer, mut shell_rx) = shell.split();
            let write_queue = SshWriteQueue::new();
            let bridge_tx_for_writer = bridge_tx.clone();
            write_queue
                .clone()
                .spawn_writer_task(writer, move |reason| {
                    tokio::spawn(async move {
                        let _ = bridge_tx_for_writer
                            .send(SshBridgeEvent::Disconnected(reason))
                            .await;
                    });
                });

            let mut session_events = session.subscribe_events();
            if bridge_tx
                .send(SshBridgeEvent::Connected {
                    session,
                    writer: write_queue.clone(),
                })
                .await
                .is_err()
            {
                write_queue.request_close();
                return;
            }

            loop {
                if closed_for_rt.load(Ordering::Acquire) {
                    write_queue.request_close();
                    break;
                }
                tokio::select! {
                    shell_ev = shell_rx.recv() => {
                        match shell_ev {
                            Some(SshShellEvent::Data(bytes))
                            | Some(SshShellEvent::ExtendedData { data: bytes, .. }) => {
                                if bridge_tx.send(SshBridgeEvent::Data(bytes)).await.is_err() {
                                    write_queue.request_close();
                                    break;
                                }
                            }
                            Some(SshShellEvent::ExitStatus(code)) => {
                                let msg = format!("Remote shell exited (status {code})");
                                write_queue.mark_disconnected(msg.clone());
                                let _ = bridge_tx
                                    .send(SshBridgeEvent::Disconnected(msg))
                                    .await;
                                break;
                            }
                            Some(SshShellEvent::ExitSignal { signal, message, .. }) => {
                                let msg = if message.is_empty() {
                                    format!("Remote shell killed by {signal}")
                                } else {
                                    format!("Remote shell killed by {signal}: {message}")
                                };
                                write_queue.mark_disconnected(msg.clone());
                                let _ = bridge_tx.send(SshBridgeEvent::Disconnected(msg)).await;
                                break;
                            }
                            Some(SshShellEvent::Eof) => {}
                            Some(SshShellEvent::Closed) | None => {
                                let msg = "Remote SSH channel closed".to_string();
                                write_queue.mark_disconnected(msg.clone());
                                let _ = bridge_tx
                                    .send(SshBridgeEvent::Disconnected(msg))
                                    .await;
                                break;
                            }
                        }
                    }
                    sess_ev = session_events.recv() => {
                        match sess_ev {
                            Ok(SessionEvent::Banner(text)) => {
                                let _ = bridge_tx.send(SshBridgeEvent::Banner(text)).await;
                            }
                            Ok(SessionEvent::Disconnected { reason }) => {
                                let msg = format!("SSH disconnected: {reason}");
                                write_queue.mark_disconnected(msg.clone());
                                let _ = bridge_tx
                                    .send(SshBridgeEvent::Disconnected(msg))
                                    .await;
                                break;
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                write_queue.mark_disconnected("SSH session closed".to_string());
                                break;
                            }
                        }
                    }
                }
            }
        });

        let abort_for_view = connect_handle.abort_handle();
        let abort_for_store = connect_handle.abort_handle();
        self.ssh_connect_abort = Some(abort_for_view);
        ssh_progress.register_cancel_hook(attempt_id, Arc::new(move || abort_for_store.abort()));

        let engine = Arc::clone(&self.engine);
        let closed = Arc::clone(&self.closed);
        let app_state = self.app_state.clone();
        let mut pending_ssh_cd = self
            .pending_ssh_restore_cwd
            .take()
            .and_then(|cwd| build_posix_ssh_cd_command(&cwd));

        let task = cx.spawn(async move |this, cx| {
            let mut coalescer = FrameCoalescer::default();
            let mut active_writer: Option<SshWriteQueue> = None;

            loop {
                if closed.load(Ordering::Acquire) {
                    break;
                }

                let mut disconnect_reason: Option<String> = None;

                if coalescer.is_empty() {
                    match bridge_rx.recv().await {
                        Some(SshBridgeEvent::Connected { session, writer }) => {
                            active_writer = Some(writer.clone());
                            let ok = this
                                .update(cx, |view, cx| {
                                    view.backend = TerminalBackend::Ssh {
                                        _session: session.clone(),
                                        writer: writer.clone(),
                                    };
                                    view.exited_banner = None;
                                    view.has_ever_connected = true;
                                    view.show_ssh_progress = false;
                                    view.ssh_connect_abort = None;
                                    app_state.update(cx, |st, _| {
                                        st.register_ssh_session(host_id, session);
                                    });
                                    cx.emit(TerminalViewEvent::Connected);
                                    cx.notify();
                                })
                                .is_ok();
                            if !ok {
                                break;
                            }
                            // Sync current viewport size immediately after shell attach.
                            let (c, r) = engine.lock().map(|e| e.size()).unwrap_or((80, 24));
                            let _ = writer.enqueue_resize(c as u32, r as u32);
                            continue;
                        }
                        Some(SshBridgeEvent::Banner(banner)) => {
                            let formatted = banner.replace('\n', "\r\n");
                            let _ = coalescer.push(formatted.as_bytes());
                        }
                        Some(SshBridgeEvent::Data(bytes)) => {
                            let _ = coalescer.push(&bytes);
                        }
                        Some(SshBridgeEvent::Disconnected(reason)) => {
                            disconnect_reason = Some(reason);
                        }
                        None => {
                            let was_cancelled = ssh_progress
                                .get(attempt_id)
                                .is_some_and(|a| a.status == SshAttemptStatus::Cancelled);
                            disconnect_reason = Some(if was_cancelled {
                                "SSH connection cancelled".to_string()
                            } else {
                                "SSH session ended".to_string()
                            });
                        }
                    }
                }

                if disconnect_reason.is_none() {
                    cx.background_executor()
                        .timer(Duration::from_millis(4))
                        .await;
                    loop {
                        match bridge_rx.try_recv() {
                            Ok(SshBridgeEvent::Data(bytes)) => {
                                if coalescer.push(&bytes) {
                                    break;
                                }
                            }
                            Ok(SshBridgeEvent::Banner(banner)) => {
                                let formatted = banner.replace('\n', "\r\n");
                                if coalescer.push(formatted.as_bytes()) {
                                    break;
                                }
                            }
                            Ok(SshBridgeEvent::Connected { session, writer }) => {
                                active_writer = Some(writer.clone());
                                let _ = this.update(cx, |view, cx| {
                                    view.backend = TerminalBackend::Ssh {
                                        _session: session.clone(),
                                        writer,
                                    };
                                    view.exited_banner = None;
                                    view.has_ever_connected = true;
                                    view.show_ssh_progress = false;
                                    view.ssh_connect_abort = None;
                                    app_state.update(cx, |st, _| {
                                        st.register_ssh_session(host_id, session);
                                    });
                                    cx.emit(TerminalViewEvent::Connected);
                                    cx.notify();
                                });
                            }
                            Ok(SshBridgeEvent::Disconnected(reason)) => {
                                disconnect_reason = Some(reason);
                                break;
                            }
                            Err(mpsc::error::TryRecvError::Empty) => break,
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                let was_cancelled = ssh_progress
                                    .get(attempt_id)
                                    .is_some_and(|a| a.status == SshAttemptStatus::Cancelled);
                                disconnect_reason = Some(if was_cancelled {
                                    "SSH connection cancelled".to_string()
                                } else {
                                    "SSH session ended".to_string()
                                });
                                break;
                            }
                        }
                    }
                }

                if let Some(batch) = coalescer.take_batch(true) {
                    let (pty_writes, clipboards) = {
                        if let Ok(mut eng) = engine.lock() {
                            eng.feed_bytes(&batch);
                            (eng.drain_pty_writes(), eng.drain_clipboard_stores())
                        } else {
                            (Vec::new(), Vec::new())
                        }
                    };
                    if let Some(ref writer) = active_writer {
                        for reply in pty_writes {
                            if let Err(SshWriteError::Disconnected(reason)) =
                                writer.enqueue_write(reply)
                            {
                                disconnect_reason.get_or_insert(reason);
                                break;
                            }
                        }
                        if disconnect_reason.is_none()
                            && let Some(cd_cmd) = pending_ssh_cd.take()
                        {
                            // Wait briefly for initial login prompt burst to settle, then restore
                            // the remembered POSIX working directory cleanly once.
                            let writer_for_cd = writer.clone();
                            let closed_for_cd = Arc::clone(&closed);
                            let bg = cx.background_executor().clone();
                            cx.background_executor()
                                .spawn(async move {
                                    bg.timer(Duration::from_millis(220)).await;
                                    if !closed_for_cd.load(Ordering::Acquire) {
                                        let _ = writer_for_cd.enqueue_write(cd_cmd.into_bytes());
                                    }
                                })
                                .detach();
                        }
                    }

                    let keep_going = this
                        .update(cx, |view, cx| {
                            for clip in clipboards {
                                crate::clipboard::write_text(clip, cx);
                            }
                            if view.active {
                                cx.notify();
                            }
                        })
                        .is_ok();
                    if !keep_going {
                        break;
                    }
                }

                if let Some(reason) = disconnect_reason {
                    let _ = this.update(cx, |view, cx| {
                        view.ssh_connect_abort = None;
                        view.exited_banner = Some(reason.clone());
                        view.backend = TerminalBackend::Disconnected;
                        if !view.has_ever_connected {
                            view.show_ssh_progress = true;
                        }
                        app_state.update(cx, |st, _| {
                            st.remove_ssh_session_if_disconnected(host_id);
                        });
                        cx.emit(TerminalViewEvent::Disconnected);
                        cx.notify();
                    });
                    break;
                }
            }
        });
        self._reader_task = Some(task);
    }

    /// Start or suspend the 530ms cursor blink timer so unfocused or hidden windows
    /// perform ZERO background wakeups or Metal repaints.
    fn sync_cursor_blink(&mut self, window: &Window, cx: &mut Context<Self>) {
        let should_blink = self.active
            && !self.show_ssh_progress
            && self.exited_banner.is_none()
            && !self.closed.load(Ordering::Acquire)
            && window.is_window_active()
            && self.focus_handle.is_focused(window);

        if !should_blink {
            self._blink_task = None;
            self.cursor_blink_on = true;
            return;
        }
        if self._blink_task.is_some() {
            return;
        }

        let closed = Arc::clone(&self.closed);
        let task = cx.spawn_in(window, async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(530))
                    .await;
                if closed.load(Ordering::Acquire) {
                    break;
                }
                let keep = this
                    .update_in(cx, |view, window, cx| {
                        let active_focus = view.active
                            && !view.show_ssh_progress
                            && view.exited_banner.is_none()
                            && window.is_window_active()
                            && view.focus_handle.is_focused(window);
                        if active_focus {
                            view.cursor_blink_on = !view.cursor_blink_on;
                            cx.notify();
                            true
                        } else {
                            view.cursor_blink_on = true;
                            view._blink_task = None;
                            false
                        }
                    })
                    .unwrap_or(false);
                if !keep {
                    break;
                }
            }
        });
        self._blink_task = Some(task);
    }

    fn sync_resize(&mut self, cols: usize, rows: usize, cx: &mut Context<Self>) {
        let cols = cols.max(terratty_term::MIN_COLS);
        let rows = rows.max(terratty_term::MIN_ROWS);
        let changed = {
            if let Ok(mut eng) = self.engine.lock() {
                if eng.size() != (cols, rows) {
                    eng.resize(cols, rows);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if changed {
            match &self.backend {
                TerminalBackend::Local(pty) => {
                    let _ = pty.resize(cols as u16, rows as u16);
                }
                #[cfg(target_os = "windows")]
                TerminalBackend::ElevatedLocal(pty) => {
                    let _ = pty.resize(cols as u16, rows as u16);
                }
                TerminalBackend::Ssh { writer, .. } => {
                    if let Err(SshWriteError::Disconnected(reason)) =
                        writer.enqueue_resize(cols as u32, rows as u32)
                    {
                        self.handle_ssh_write_disconnect(reason, cx);
                    }
                }
                TerminalBackend::Connecting | TerminalBackend::Disconnected => {}
            }
        }
    }

    fn pixel_to_cell(&self, pos: Point<Pixels>) -> (usize, usize) {
        let bounds = self.canvas_bounds.get();
        let metrics = self.cell_metrics.get();
        let rel_x = (f32::from(pos.x - bounds.origin.x) - PADDING_X).max(0.0);
        let rel_y = (f32::from(pos.y - bounds.origin.y) - PADDING_Y).max(0.0);
        let col = (rel_x / metrics.width.max(1.0)).floor() as usize;
        let row = (rel_y / metrics.height.max(1.0)).floor() as usize;
        (col, row)
    }

    fn dispatch_terminal_key(
        &mut self,
        key_input: KeyInput,
        mods: TermModifiers,
        cx: &mut Context<Self>,
    ) -> bool {
        let modes = self
            .engine
            .lock()
            .map(|e| e.input_modes())
            .unwrap_or_default();
        let encoded = encode_key(key_input, mods, modes);
        if encoded.is_empty() {
            return false;
        }
        if let Ok(mut eng) = self.engine.lock() {
            eng.clear_selection();
            eng.scroll_to_bottom();
        }
        self.cursor_blink_on = true;
        self.write_bytes(&encoded, cx);
        cx.notify();
        true
    }

    fn handle_tab_action(&mut self, _: &TerminalTab, window: &mut Window, cx: &mut Context<Self>) {
        if !self.focus_handle.is_focused(window) || !self.marked_text.is_empty() {
            cx.propagate();
            return;
        }
        self.dispatch_terminal_key(KeyInput::Tab, TermModifiers::NONE, cx);
    }

    fn handle_back_tab_action(
        &mut self,
        _: &TerminalBackTab,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.focus_handle.is_focused(window) || !self.marked_text.is_empty() {
            cx.propagate();
            return;
        }
        self.dispatch_terminal_key(
            KeyInput::BackTab,
            TermModifiers {
                shift: true,
                ..TermModifiers::NONE
            },
            cx,
        );
    }

    #[cfg(not(target_os = "macos"))]
    fn handle_interrupt_action(
        &mut self,
        _: &TerminalInterrupt,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.focus_handle.is_focused(window) {
            cx.propagate();
            return;
        }
        self.dispatch_terminal_key(
            KeyInput::Char('c'),
            TermModifiers {
                ctrl: true,
                ..TermModifiers::NONE
            },
            cx,
        );
    }

    #[cfg(target_os = "macos")]
    fn handle_copy_action(
        &mut self,
        _: &TerminalCopy,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.focus_handle.is_focused(window) {
            cx.propagate();
            return;
        }
        let selected = self.engine.lock().ok().and_then(|e| e.selected_text());
        if let Some(text) = selected
            && !text.is_empty()
        {
            crate::clipboard::write_text(text, cx);
        }
    }

    fn handle_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let ks = &event.keystroke;
        let primary_cmd = if cfg!(target_os = "macos") {
            ks.modifiers.platform
        } else {
            ks.modifiers.control && ks.modifiers.shift
        };

        // App shortcuts handled before PTY encoding.
        if primary_cmd && ks.key.eq_ignore_ascii_case("f") {
            self.toggle_search(window, cx);
            cx.stop_propagation();
            return;
        }
        if primary_cmd && ks.key.eq_ignore_ascii_case("v") {
            if let Some(item) = cx.read_from_clipboard()
                && let Some(text) = item.text()
            {
                let modes = self
                    .engine
                    .lock()
                    .map(|e| e.input_modes())
                    .unwrap_or_default();
                let bytes = encode_paste(&text, modes);
                self.write_bytes(&bytes, cx);
                if let Ok(mut eng) = self.engine.lock() {
                    eng.scroll_to_bottom();
                }
                cx.notify();
            }
            cx.stop_propagation();
            return;
        }
        if primary_cmd && ks.key.eq_ignore_ascii_case("c") {
            let selected = self.engine.lock().ok().and_then(|e| e.selected_text());
            if let Some(text) = selected
                && !text.is_empty()
            {
                crate::clipboard::write_text(text, cx);
                cx.stop_propagation();
                return;
            }
        }
        if primary_cmd
            && (ks.key.eq_ignore_ascii_case("k")
                || ks.key.eq_ignore_ascii_case("s")
                || (cfg!(target_os = "windows")
                    && (ks.key.eq_ignore_ascii_case("t") || ks.key.eq_ignore_ascii_case("l"))))
        {
            // Let WorkspaceView handle Command Palette (Cmd/Ctrl+Shift+K),
            // Quick Scripts drawer (Cmd/Ctrl+Shift+S), Windows Admin Terminal (Ctrl+Shift+T),
            // and Windows WSL Terminal (Ctrl+Shift+L).
            return;
        }
        if ks.modifiers.platform {
            // Preserve macOS window/app shortcuts (Cmd+T, Cmd+B, Cmd+,, Cmd+Q).
            return;
        }

        // Shift+PageUp / Shift+PageDown for scrollback navigation.
        if ks.modifiers.shift && ks.key == "pageup" {
            if let Ok(mut eng) = self.engine.lock() {
                eng.scroll_page_up();
            }
            cx.notify();
            cx.stop_propagation();
            return;
        }
        if ks.modifiers.shift && ks.key == "pagedown" {
            if let Ok(mut eng) = self.engine.lock() {
                eng.scroll_page_down();
            }
            cx.notify();
            cx.stop_propagation();
            return;
        }

        if ks.key == "escape" && self.show_ssh_progress && self.has_ever_connected {
            self.close_ssh_progress_overlay(window, cx);
            cx.stop_propagation();
            return;
        }
        if self.show_ssh_progress {
            return;
        }

        // If IME composition is active, let the OS IME handle regular keystrokes.
        if !self.marked_text.is_empty() {
            return;
        }

        if let Some(key_input) = map_gpui_keystroke(ks) {
            // On macOS, plain printable characters without Ctrl/Alt are delivered through
            // `EntityInputHandler::replace_text_in_range` for full CJK IME support.
            // Handle control/special keys directly here to avoid duplicate character entry.
            let is_plain_text = matches!(key_input, KeyInput::Char(_) | KeyInput::Space)
                && !ks.modifiers.control
                && !ks.modifiers.alt
                && !ks.modifiers.platform;
            if is_plain_text && ks.key_char.is_some() {
                return;
            }

            let mods = to_term_modifiers(ks);
            if self.dispatch_terminal_key(key_input, mods, cx) {
                cx.stop_propagation();
            }
        }
    }

    fn handle_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.focus(&self.focus_handle, cx);
        let (col, row) = self.pixel_to_cell(event.position);
        let cmd_clicked = if cfg!(target_os = "macos") {
            event.modifiers.platform
        } else {
            event.modifiers.control
        };

        if cmd_clicked
            && event.button == GpuiMouseButton::Left
            && let Ok(eng) = self.engine.lock()
            && let Some(url) = eng.url_at(col, row)
        {
            cx.open_url(&url);
            return;
        }

        let modes = self
            .engine
            .lock()
            .map(|e| e.input_modes())
            .unwrap_or_default();
        if modes.mouse_reporting_active() && !event.modifiers.shift {
            let input = MouseInput {
                button: map_gpui_mouse_button(event.button),
                kind: MouseEventKind::Press,
                col,
                row,
                mods: TermModifiers {
                    shift: event.modifiers.shift,
                    alt: event.modifiers.alt,
                    ctrl: event.modifiers.control,
                    meta: event.modifiers.platform,
                },
            };
            if let Some(bytes) = encode_mouse(input, modes) {
                self.write_bytes(&bytes, cx);
                return;
            }
        }

        if event.button == GpuiMouseButton::Left {
            let mode = match event.click_count {
                3.. => SelectionMode::Line,
                2 => SelectionMode::Word,
                _ => SelectionMode::Char,
            };
            if let Ok(mut eng) = self.engine.lock() {
                eng.start_selection(col, row, mode);
            }
            self.selection_dragging = true;
            cx.notify();
        }
    }

    fn handle_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (col, row) = self.pixel_to_cell(event.position);
        let modes = self
            .engine
            .lock()
            .map(|e| e.input_modes())
            .unwrap_or_default();

        if modes.mouse_reporting_active() && !event.modifiers.shift {
            let kind = if event.pressed_button.is_some() {
                MouseEventKind::Drag
            } else {
                MouseEventKind::Move
            };
            let button = event
                .pressed_button
                .map(map_gpui_mouse_button)
                .unwrap_or(TermMouseButton::None);
            let input = MouseInput {
                button,
                kind,
                col,
                row,
                mods: TermModifiers {
                    shift: event.modifiers.shift,
                    alt: event.modifiers.alt,
                    ctrl: event.modifiers.control,
                    meta: event.modifiers.platform,
                },
            };
            if let Some(bytes) = encode_mouse(input, modes) {
                self.write_bytes(&bytes, cx);
                return;
            }
        }

        if self.selection_dragging && event.pressed_button == Some(GpuiMouseButton::Left) {
            if let Ok(mut eng) = self.engine.lock() {
                eng.update_selection(col, row);
            }
            cx.notify();
        }
    }

    fn handle_mouse_up(
        &mut self,
        event: &MouseUpEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (col, row) = self.pixel_to_cell(event.position);
        let modes = self
            .engine
            .lock()
            .map(|e| e.input_modes())
            .unwrap_or_default();
        if modes.mouse_reporting_active() && !event.modifiers.shift {
            let input = MouseInput {
                button: map_gpui_mouse_button(event.button),
                kind: MouseEventKind::Release,
                col,
                row,
                mods: TermModifiers {
                    shift: event.modifiers.shift,
                    alt: event.modifiers.alt,
                    ctrl: event.modifiers.control,
                    meta: event.modifiers.platform,
                },
            };
            if let Some(bytes) = encode_mouse(input, modes) {
                self.write_bytes(&bytes, cx);
                return;
            }
        }

        if self.selection_dragging {
            self.selection_dragging = false;
            cx.notify();
        }
    }

    fn handle_scroll_wheel(
        &mut self,
        event: &ScrollEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let metrics = self.cell_metrics.get();
        let line_delta: i32 = match event.delta {
            ScrollDelta::Lines(pt) => pt.y.round() as i32,
            ScrollDelta::Pixels(pt) => (f32::from(pt.y) / metrics.height.max(1.0)).round() as i32,
        };
        if line_delta == 0 {
            return;
        }

        let (col, row) = self.pixel_to_cell(event.position);
        let modes = self
            .engine
            .lock()
            .map(|e| e.input_modes())
            .unwrap_or_default();

        if modes.mouse_reporting_active() || (modes.alt_screen && modes.alternate_scroll) {
            let button = if line_delta > 0 {
                TermMouseButton::WheelUp
            } else {
                TermMouseButton::WheelDown
            };
            let steps = line_delta.unsigned_abs().min(5);
            for _ in 0..steps {
                let input = MouseInput {
                    button,
                    kind: MouseEventKind::Press,
                    col,
                    row,
                    mods: TermModifiers::NONE,
                };
                if let Some(bytes) = encode_mouse(input, modes) {
                    self.write_bytes(&bytes, cx);
                }
            }
            return;
        }

        if let Ok(mut eng) = self.engine.lock() {
            eng.scroll_lines(line_delta);
        }
        cx.notify();
    }

    fn render_search_overlay(
        &self,
        palette: WarmPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (match_count, active_idx) = self
            .engine
            .lock()
            .map(|e| {
                (
                    e.search_matches().len(),
                    e.active_search_match().map(|(i, _)| i),
                )
            })
            .unwrap_or((0, None));
        let counter = match (match_count, active_idx) {
            (0, _) => "0/0".to_string(),
            (total, Some(idx)) => format!("{}/{total}", idx + 1),
            (total, None) => format!("0/{total}"),
        };

        div()
            .absolute()
            .top(px(10.0))
            .right(px(14.0))
            .flex()
            .items_center()
            .gap(px(6.0))
            .px(px(10.0))
            .py(px(6.0))
            .rounded(px(RADIUS_MD))
            .bg(rgb_hsla(palette.bg_surface))
            .border_1()
            .border_color(rgba_hsla(palette.border_strong))
            .child(div().w(px(200.0)).child(Input::new(&self.search_input)))
            .child(
                div()
                    .text_xs()
                    .text_color(rgb_hsla(palette.text_muted))
                    .child(SharedString::from(counter)),
            )
            .child(
                div()
                    .id("term-search-prev")
                    .cursor_pointer()
                    .p(px(4.0))
                    .rounded(px(RADIUS_SM))
                    .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Ok(mut eng) = this.engine.lock() {
                            eng.prev_match();
                        }
                        cx.notify();
                    }))
                    .child(Icon::new(IconName::ArrowUp)),
            )
            .child(
                div()
                    .id("term-search-next")
                    .cursor_pointer()
                    .p(px(4.0))
                    .rounded(px(RADIUS_SM))
                    .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Ok(mut eng) = this.engine.lock() {
                            eng.next_match();
                        }
                        cx.notify();
                    }))
                    .child(Icon::new(IconName::ArrowDown)),
            )
            .child(
                div()
                    .id("term-search-close")
                    .cursor_pointer()
                    .p(px(4.0))
                    .rounded(px(RADIUS_SM))
                    .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.toggle_search(window, cx);
                    }))
                    .child(Icon::new(IconName::Close)),
            )
    }
}

impl Drop for TerminalView {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        if let Some(abort) = self.ssh_connect_abort.take() {
            abort.abort();
        }
        match &self.backend {
            TerminalBackend::Local(pty) => {
                let _ = pty.kill();
            }
            #[cfg(target_os = "windows")]
            TerminalBackend::ElevatedLocal(pty) => {
                let _ = pty.kill();
            }
            TerminalBackend::Ssh { writer, .. } => {
                writer.request_close();
            }
            TerminalBackend::Connecting | TerminalBackend::Disconnected => {}
        }
    }
}

impl EventEmitter<PanelEvent> for TerminalView {}
impl EventEmitter<TerminalViewEvent> for TerminalView {}

impl Focusable for TerminalView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for TerminalView {
    fn panel_name(&self) -> &'static str {
        "terminal_pane"
    }

    fn set_active(&mut self, active: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.active = active;
        if let Ok(mut eng) = self.engine.lock() {
            eng.set_focused(active);
        }
        self.sync_cursor_blink(window, cx);
        if active {
            if let TerminalSessionKind::Ssh { host } = &self.kind {
                let host_id = host.id;
                self.app_state.update(cx, |st, _| {
                    if st.get_live_ssh_session(host_id).is_some() {
                        st.active_ssh_host_id = Some(host_id);
                    }
                });
                cx.emit(TerminalViewEvent::Focused);
            }
            cx.notify();
        } else {
            self.snapshot_cache.borrow_mut().clear_and_shrink();
        }
    }

    fn on_removed(&mut self, _window: &mut Window, _cx: &mut Context<Self>) {
        self.closed.store(true, Ordering::Release);
        if let Some(abort) = self.ssh_connect_abort.take() {
            abort.abort();
        }
        self._blink_task = None;
        self._progress_task = None;
        self._reader_task = None;
        match &self.backend {
            TerminalBackend::Local(pty) => {
                let _ = pty.kill();
            }
            #[cfg(target_os = "windows")]
            TerminalBackend::ElevatedLocal(pty) => {
                let _ = pty.kill();
            }
            TerminalBackend::Ssh { writer, .. } => {
                writer.request_close();
            }
            TerminalBackend::Connecting | TerminalBackend::Disconnected => {}
        }
    }
}

impl Panel for TerminalView {
    fn tab_name(&self, _cx: &App) -> Option<SharedString> {
        Some(SharedString::from(self.display_title()))
    }

    fn title(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        SharedString::from(self.display_title())
    }

    fn inner_padding(&self, _cx: &App) -> bool {
        false
    }
}

/// Native macOS & Windows IME integration (`EntityInputHandler`) for CJK composition.
impl EntityInputHandler for TerminalView {
    fn text_for_range(
        &mut self,
        range: Range<usize>,
        adjusted_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let len = self.marked_text.encode_utf16().count();
        let clamped_start = range.start.min(len);
        let clamped_end = range.end.min(len);
        *adjusted_range = Some(clamped_start..clamped_end);
        let units: Vec<u16> = self.marked_text.encode_utf16().collect();
        String::from_utf16(&units[clamped_start..clamped_end]).ok()
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        let len = self.marked_text.encode_utf16().count();
        Some(UTF16Selection {
            range: len..len,
            reversed: false,
        })
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        if self.marked_text.is_empty() {
            None
        } else {
            Some(0..self.marked_text.encode_utf16().count())
        }
    }

    fn unmark_text(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        if !self.marked_text.is_empty() {
            self.marked_text.clear();
            cx.notify();
        }
    }

    fn replace_text_in_range(
        &mut self,
        _range: Option<Range<usize>>,
        text: &str,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.marked_text.clear();
        if !text.is_empty() {
            if let Ok(mut eng) = self.engine.lock() {
                eng.clear_selection();
                eng.scroll_to_bottom();
            }
            self.cursor_blink_on = true;
            self.write_bytes(text.as_bytes(), cx);
        }
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        _range: Option<Range<usize>>,
        new_text: &str,
        _new_selected_range: Option<Range<usize>>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !new_text.is_empty()
            && let Ok(mut eng) = self.engine.lock()
        {
            eng.clear_selection();
            eng.scroll_to_bottom();
        }
        self.marked_text = new_text.to_string();
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        _range_utf16: Range<usize>,
        element_bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let metrics = self.cell_metrics.get();
        let (col, row) = self
            .engine
            .lock()
            .ok()
            .map(|eng| eng.cursor_ime_position())
            .unwrap_or((0, 0));
        let x = element_bounds.origin.x + px(PADDING_X + (col as f32) * metrics.width);
        let y = element_bounds.origin.y + px(PADDING_Y + (row as f32) * metrics.height);
        Some(Bounds::new(
            point(x, y),
            size(px(metrics.width), px(metrics.height)),
        ))
    }

    fn character_index_for_point(
        &mut self,
        _point: Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        Some(self.marked_text.encode_utf16().count())
    }
}

impl Render for TerminalView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let system_dark = matches!(
            window.appearance(),
            gpui_kit::WindowAppearance::Dark | gpui_kit::WindowAppearance::VibrantDark
        );
        let state = self.app_state.read(cx);
        let ui_palette = state.palette(system_dark);
        let term_palette = state.term_palette(system_dark);
        let i18n = state.i18n;
        let requested_font = state.settings.terminal_font_family.clone();
        let font_size = state.settings.terminal_font_size.clamp(10.0, 24.0);
        let reconnect_label = i18n.t("terminal.reconnect").to_string();
        let details_label = i18n.t("ssh_progress.view_details").to_string();
        let ssh_attempt = if self.show_ssh_progress {
            self.ssh_attempt_id
                .and_then(|id| state.ssh_progress.get(id))
        } else {
            None
        };

        if self.cached_resolved_font.is_none()
            || self.cached_font_fallbacks.is_none()
            || self.cached_font_request != requested_font
        {
            let (resolved, fallbacks) = resolve_terminal_font_cached(&requested_font, window);
            self.cached_font_request = requested_font.clone();
            self.cached_resolved_font = Some(resolved);
            self.cached_font_fallbacks = Some(fallbacks);
        }
        let font_family = self
            .cached_resolved_font
            .clone()
            .unwrap_or_else(|| SharedString::from(default_mono_family()));
        let font_fallbacks = self
            .cached_font_fallbacks
            .clone()
            .unwrap_or_else(|| resolve_mono_fallbacks(font_family.as_ref(), &[]));

        let is_focused = self.focus_handle.is_focused(window);
        let view_entity = cx.entity().clone();

        let element = TerminalElement {
            view: view_entity,
            engine: Arc::clone(&self.engine),
            snapshot_cache: Rc::clone(&self.snapshot_cache),
            focus_handle: self.focus_handle.clone(),
            active: self.active,
            is_focused,
            cursor_blink_on: self.cursor_blink_on || !is_focused,
            term_palette: term_palette.clone(),
            font_family,
            font_fallbacks,
            font_size,
            marked_text: self.marked_text.clone(),
            cell_metrics: Rc::clone(&self.cell_metrics),
            canvas_bounds: Rc::clone(&self.canvas_bounds),
        };

        let mut root = div()
            .id(("terminal-pane", self.id.as_u128() as usize))
            .key_context(TERMINAL_KEY_CONTEXT)
            .relative()
            .flex()
            .flex_col()
            .size_full()
            .overflow_hidden()
            .bg(rgb_hsla(term_palette.background))
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(Self::handle_tab_action))
            .on_action(cx.listener(Self::handle_back_tab_action))
            .on_key_down(cx.listener(Self::handle_key_down))
            .on_mouse_down(GpuiMouseButton::Left, cx.listener(Self::handle_mouse_down))
            .on_mouse_down(GpuiMouseButton::Right, cx.listener(Self::handle_mouse_down))
            .on_mouse_down(
                GpuiMouseButton::Middle,
                cx.listener(Self::handle_mouse_down),
            )
            .on_mouse_move(cx.listener(Self::handle_mouse_move))
            .on_mouse_up(GpuiMouseButton::Left, cx.listener(Self::handle_mouse_up))
            .on_mouse_up(GpuiMouseButton::Right, cx.listener(Self::handle_mouse_up))
            .on_scroll(cx.listener(Self::handle_scroll_wheel))
            .child(div().flex_1().size_full().child(element));

        #[cfg(not(target_os = "macos"))]
        {
            root = root.on_action(cx.listener(Self::handle_interrupt_action));
        }
        #[cfg(target_os = "macos")]
        {
            root = root.on_action(cx.listener(Self::handle_copy_action));
        }

        if !self.show_ssh_progress
            && let Some(banner) = &self.exited_banner
        {
            let show_details_btn = self.is_ssh() && self.ssh_attempt_id.is_some();
            root = root.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .px(px(14.0))
                    .py(px(8.0))
                    .bg(rgb_hsla(ui_palette.warn_soft))
                    .border_t_1()
                    .border_color(rgba_hsla(ui_palette.border_subtle))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .min_w_0()
                            .flex_1()
                            .text_xs()
                            .text_color(rgb_hsla(ui_palette.warn))
                            .child(Icon::new(IconName::TriangleAlert))
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .child(SharedString::from(banner.clone())),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .flex_shrink_0()
                            .gap(px(6.0))
                            .children(show_details_btn.then(|| {
                                div()
                                    .id("term-handshake-details-btn")
                                    .cursor_pointer()
                                    .px(px(9.0))
                                    .py(px(4.0))
                                    .rounded(px(RADIUS_SM))
                                    .bg(rgb_hsla(ui_palette.bg_surface))
                                    .border_1()
                                    .border_color(rgba_hsla(ui_palette.border_control))
                                    .text_color(rgb_hsla(ui_palette.text_primary))
                                    .text_xs()
                                    .hover(|s| s.bg(rgb_hsla(ui_palette.bg_selected)))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.toggle_ssh_progress_overlay(window, cx);
                                    }))
                                    .child(SharedString::from(details_label.clone()))
                            }))
                            .child(
                                div()
                                    .id("term-reconnect-btn")
                                    .cursor_pointer()
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .rounded(px(RADIUS_SM))
                                    .bg(rgb_hsla(ui_palette.accent))
                                    .text_color(rgb_hsla(ui_palette.on_accent))
                                    .text_xs()
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.reconnect(window, cx);
                                    }))
                                    .child(SharedString::from(reconnect_label)),
                            ),
                    ),
            );
        }

        if let Some(ref attempt) = ssh_attempt {
            let attempt_id = attempt.id;
            let host_id = attempt.host_id;
            let report = attempt.format_diagnostic_report();
            let copied_toast = i18n.t("ssh_progress.copied_toast").to_string();
            let can_return = self.has_ever_connected;
            root = root.child(render_terminal_ssh_progress_overlay(
                attempt,
                can_return,
                i18n,
                ui_palette,
                InTabProgressCallbacks {
                    on_cancel: cx.listener(|this, _, _, cx| {
                        this.cancel_ssh_connect(cx);
                    }),
                    on_retry: cx.listener(|this, _, window, cx| {
                        this.reconnect(window, cx);
                    }),
                    on_edit_host: cx.listener(move |_this, _, _, cx| {
                        if let Some(hid) = host_id {
                            cx.emit(TerminalViewEvent::EditHost(hid));
                        }
                    }),
                    on_copy: cx.listener(move |_this, _, _, cx| {
                        crate::clipboard::write_text(report.clone(), cx);
                        cx.emit(TerminalViewEvent::Toast(copied_toast.clone()));
                    }),
                    on_popout: cx.listener(move |_this, _, _, cx| {
                        cx.emit(TerminalViewEvent::OpenProgressWindow(Some(attempt_id)));
                    }),
                    on_back_to_terminal: cx.listener(|this, _, window, cx| {
                        this.close_ssh_progress_overlay(window, cx);
                    }),
                },
            ));
        }

        if self.search_open {
            root = root.child(self.render_search_overlay(ui_palette, cx));
        }

        root
    }
}

struct PreparedRow {
    row_index: usize,
    bg_quads: Vec<(usize, usize, Hsla)>,
    shaped_runs: Vec<(f32, ShapedLine)>,
}

struct TerminalPrepaintState {
    hitbox: Hitbox,
    cell_width: f32,
    cell_height: f32,
    cursor: Option<RenderCursor>,
    prepared_rows: Vec<PreparedRow>,
    marked_line: Option<ShapedLine>,
}

/// Custom GPU `Element` rendering `terratty_term::RenderSnapshot` directly via `paint_quad`
/// and `window.text_system().shape_line(...)` with zero layout/shaping on hidden panes.
struct TerminalElement {
    view: Entity<TerminalView>,
    engine: Arc<Mutex<TerminalEngine>>,
    snapshot_cache: Rc<RefCell<RenderSnapshot>>,
    focus_handle: FocusHandle,
    active: bool,
    is_focused: bool,
    cursor_blink_on: bool,
    term_palette: WarmTermPalette,
    font_family: SharedString,
    font_fallbacks: FontFallbacks,
    font_size: f32,
    marked_text: String,
    cell_metrics: Rc<Cell<CellMetrics>>,
    canvas_bounds: Rc<Cell<Bounds<Pixels>>>,
}

impl Element for TerminalElement {
    type RequestLayoutState = ();
    type PrepaintState = TerminalPrepaintState;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = gpui_kit::relative(1.0).into();
        style.size.height = gpui_kit::relative(1.0).into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let hitbox = window.insert_hitbox(bounds, HitboxBehavior::Normal);
        self.canvas_bounds.set(bounds);

        // Hidden tabs skip all GPU text shaping & layout work (memory/power guardrail).
        if !self.active
            || f32::from(bounds.size.width) <= 4.0
            || f32::from(bounds.size.height) <= 4.0
        {
            return TerminalPrepaintState {
                hitbox,
                cell_width: self.cell_metrics.get().width,
                cell_height: self.cell_metrics.get().height,
                cursor: None,
                prepared_rows: Vec::new(),
                marked_line: None,
            };
        }

        let font_px = px(self.font_size);
        let base_font = resolve_mono_font(
            &self.font_family,
            &self.font_fallbacks,
            FontWeight::NORMAL,
            FontStyle::Normal,
        );
        let sample_str = "0000000000";
        let sample_run = TextRun {
            len: sample_str.len(),
            font: base_font.clone(),
            color: rgb_hsla(self.term_palette.foreground),
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let shaped_sample = window.text_system().shape_line(
            SharedString::from(sample_str),
            font_px,
            &[sample_run],
            None,
        );
        let cell_width = (f32::from(shaped_sample.width) / 10.0).max(self.font_size * 0.54);
        let cell_height = (self.font_size * 1.42).round().max(14.0);
        self.cell_metrics.set(CellMetrics {
            width: cell_width,
            height: cell_height,
        });

        let inner_w = (f32::from(bounds.size.width) - PADDING_X * 2.0).max(cell_width * 2.0);
        let inner_h = (f32::from(bounds.size.height) - PADDING_Y * 2.0).max(cell_height);
        let cols = ((inner_w / cell_width).floor() as usize).max(terratty_term::MIN_COLS);
        let rows = ((inner_h / cell_height).floor() as usize).max(terratty_term::MIN_ROWS);

        self.view.update(cx, |view, cx| {
            view.sync_resize(cols, rows, cx);
        });

        let mut snap = self.snapshot_cache.borrow_mut();
        let has_snapshot = if let Ok(eng) = self.engine.lock() {
            eng.render_snapshot_into(&self.term_palette, &mut snap);
            true
        } else {
            false
        };

        let mut prepared_rows = Vec::new();
        let cursor = if has_snapshot {
            prepared_rows.reserve(snap.lines.len());
            for row in &snap.lines {
                let mut bg_quads = Vec::new();
                let mut shaped_runs = Vec::new();

                for run in &row.runs {
                    let effective_bg = if run.selected {
                        Some(rgba_hsla(self.term_palette.selection_bg))
                    } else {
                        match run.search_highlight {
                            SearchHighlight::ActiveMatch => {
                                Some(rgba_hsla(self.term_palette.search_active_bg))
                            }
                            SearchHighlight::Match => {
                                Some(rgba_hsla(self.term_palette.search_match_bg))
                            }
                            SearchHighlight::None => {
                                if run.bg != self.term_palette.background {
                                    Some(rgb_hsla(run.bg))
                                } else {
                                    None
                                }
                            }
                        }
                    };

                    if let Some(bg_hsla) = effective_bg {
                        bg_quads.push((run.start_col, run.col_span, bg_hsla));
                    }

                    // Skip shaping pure whitespace runs that have no text decorations.
                    if run.text.bytes().all(|b| b == b' ')
                        && !run.flags.is_underline()
                        && !run.flags.is_strikeout()
                    {
                        continue;
                    }

                    let weight = if run.flags.is_bold() {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::NORMAL
                    };
                    let style = if run.flags.is_italic() {
                        FontStyle::Italic
                    } else {
                        FontStyle::Normal
                    };
                    let fg_hsla = rgb_hsla(run.fg);
                    let underline = if run.flags.is_underline() || run.flags.has_hyperlink() {
                        Some(UnderlineStyle {
                            thickness: px(1.0),
                            color: Some(fg_hsla),
                            wavy: (run.flags.bits() & terratty_term::CellStyleFlags::UNDERCURL)
                                != 0,
                        })
                    } else {
                        None
                    };
                    let strikethrough = if run.flags.is_strikeout() {
                        Some(StrikethroughStyle {
                            thickness: px(1.0),
                            color: Some(fg_hsla),
                        })
                    } else {
                        None
                    };

                    let run_font =
                        resolve_mono_font(&self.font_family, &self.font_fallbacks, weight, style);
                    if run.text.is_ascii() {
                        let text_run = TextRun {
                            len: run.text.len(),
                            font: run_font,
                            color: fg_hsla,
                            background_color: None,
                            underline,
                            strikethrough,
                        };
                        let shaped = window.text_system().shape_line(
                            SharedString::from(run.text.clone()),
                            font_px,
                            &[text_run],
                            None,
                        );
                        shaped_runs.push(((run.start_col as f32) * cell_width, shaped));
                    } else {
                        // Lock non-ASCII and double-width CJK glyphs onto exact terminal grid
                        // columns so fallback font advance deltas never drift subsequent runs
                        // or desync cursor/selection coordinates.
                        let end_col = (run.start_col + run.col_span).min(row.cells.len());
                        let mut ascii_buf = String::new();
                        let mut ascii_start_col: Option<usize> = None;

                        for cell in &row.cells[run.start_col..end_col] {
                            if cell.flags.is_wide_spacer() {
                                continue;
                            }
                            let is_plain_ascii = cell.c.is_ascii()
                                && cell.zerowidth.is_none()
                                && !cell.flags.is_wide();
                            if is_plain_ascii {
                                if ascii_start_col.is_none() {
                                    ascii_start_col = Some(cell.col);
                                }
                                ascii_buf.push(cell.c);
                                continue;
                            }

                            if let Some(start_c) = ascii_start_col.take() {
                                if !ascii_buf.bytes().all(|b| b == b' ')
                                    || underline.is_some()
                                    || strikethrough.is_some()
                                {
                                    let seg = std::mem::take(&mut ascii_buf);
                                    let text_run = TextRun {
                                        len: seg.len(),
                                        font: run_font.clone(),
                                        color: fg_hsla,
                                        background_color: None,
                                        underline,
                                        strikethrough,
                                    };
                                    let shaped = window.text_system().shape_line(
                                        SharedString::from(seg),
                                        font_px,
                                        &[text_run],
                                        None,
                                    );
                                    shaped_runs.push(((start_c as f32) * cell_width, shaped));
                                } else {
                                    ascii_buf.clear();
                                }
                            }

                            let mut grapheme = String::new();
                            grapheme.push(cell.c);
                            if let Some(ref extra) = cell.zerowidth {
                                for &zw in extra {
                                    grapheme.push(zw);
                                }
                            }
                            let text_run = TextRun {
                                len: grapheme.len(),
                                font: run_font.clone(),
                                color: fg_hsla,
                                background_color: None,
                                underline,
                                strikethrough,
                            };
                            let shaped = window.text_system().shape_line(
                                SharedString::from(grapheme),
                                font_px,
                                &[text_run],
                                None,
                            );
                            let slot_w = if cell.flags.is_wide() {
                                cell_width * 2.0
                            } else {
                                cell_width
                            };
                            let pad_x = ((slot_w - f32::from(shaped.width)) * 0.5).max(0.0);
                            let x_off = (cell.col as f32) * cell_width + pad_x;
                            shaped_runs.push((x_off, shaped));
                        }

                        if let Some(start_c) = ascii_start_col
                            && (!ascii_buf.bytes().all(|b| b == b' ')
                                || underline.is_some()
                                || strikethrough.is_some())
                        {
                            let text_run = TextRun {
                                len: ascii_buf.len(),
                                font: run_font,
                                color: fg_hsla,
                                background_color: None,
                                underline,
                                strikethrough,
                            };
                            let shaped = window.text_system().shape_line(
                                SharedString::from(ascii_buf),
                                font_px,
                                &[text_run],
                                None,
                            );
                            shaped_runs.push(((start_c as f32) * cell_width, shaped));
                        }
                    }
                }

                prepared_rows.push(PreparedRow {
                    row_index: row.row,
                    bg_quads,
                    shaped_runs,
                });
            }
            Some(snap.cursor)
        } else {
            None
        };
        drop(snap);

        let marked_line = if !self.marked_text.is_empty() {
            let fg_hsla = rgb_hsla(self.term_palette.foreground);
            let run = TextRun {
                len: self.marked_text.len(),
                font: base_font,
                color: fg_hsla,
                background_color: None,
                underline: Some(UnderlineStyle {
                    thickness: px(1.5),
                    color: Some(rgb_hsla(self.term_palette.cursor)),
                    wavy: false,
                }),
                strikethrough: None,
            };
            Some(window.text_system().shape_line(
                SharedString::from(self.marked_text.clone()),
                font_px,
                &[run],
                None,
            ))
        } else {
            None
        };

        TerminalPrepaintState {
            hitbox,
            cell_width,
            cell_height,
            cursor,
            prepared_rows,
            marked_line,
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let _ = &prepaint.hitbox;
        window.handle_input(
            &self.focus_handle,
            ElementInputHandler::new(bounds, self.view.clone()),
            cx,
        );

        // Paint warm canvas background.
        window.paint_quad(fill(bounds, rgb_hsla(self.term_palette.background)));

        let Some(cursor) = prepaint.cursor else {
            return;
        };

        let origin_x = f32::from(bounds.origin.x) + PADDING_X;
        let origin_y = f32::from(bounds.origin.y) + PADDING_Y;
        let cell_w = prepaint.cell_width;
        let cell_h = prepaint.cell_height;

        // 1. Paint per-run background, selection, and search highlight quads.
        for row in &prepaint.prepared_rows {
            let y = origin_y + (row.row_index as f32) * cell_h;
            for &(start_col, col_span, bg) in &row.bg_quads {
                let x = origin_x + (start_col as f32) * cell_w;
                let w = (col_span as f32) * cell_w;
                window.paint_quad(fill(
                    Bounds::new(point(px(x), px(y)), size(px(w), px(cell_h))),
                    bg,
                ));
            }
        }

        // 2. Paint cursor behind/around glyph (focus-only blink).
        if cursor.visible && self.cursor_blink_on {
            let cx_px = origin_x + (cursor.col as f32) * cell_w;
            let cy_px = origin_y + (cursor.row as f32) * cell_h;
            let cursor_color = rgb_hsla(self.term_palette.cursor);
            let effective_shape = if !self.is_focused {
                CursorKind::HollowBlock
            } else {
                cursor.shape
            };

            match effective_shape {
                CursorKind::Block => {
                    window.paint_quad(fill(
                        Bounds::new(point(px(cx_px), px(cy_px)), size(px(cell_w), px(cell_h))),
                        cursor_color,
                    ));
                }
                CursorKind::HollowBlock => {
                    window.paint_quad(outline(
                        Bounds::new(point(px(cx_px), px(cy_px)), size(px(cell_w), px(cell_h))),
                        cursor_color,
                        BorderStyle::Solid,
                    ));
                }
                CursorKind::Beam => {
                    window.paint_quad(fill(
                        Bounds::new(point(px(cx_px), px(cy_px)), size(px(2.0), px(cell_h))),
                        cursor_color,
                    ));
                }
                CursorKind::Underline => {
                    window.paint_quad(fill(
                        Bounds::new(
                            point(px(cx_px), px(cy_px + cell_h - 2.0)),
                            size(px(cell_w), px(2.0)),
                        ),
                        cursor_color,
                    ));
                }
                CursorKind::Hidden => {}
            }
        }

        // 3. Paint shaped glyph lines.
        let line_height_px = px(cell_h);
        for row in &prepaint.prepared_rows {
            let y = origin_y + (row.row_index as f32) * cell_h;
            for (x_offset, shaped) in &row.shaped_runs {
                let x = origin_x + *x_offset;
                let _ = shaped.paint(
                    point(px(x), px(y)),
                    line_height_px,
                    TextAlign::Left,
                    None,
                    window,
                    cx,
                );
            }
        }

        // 4. Paint active CJK IME preedit string directly at the cursor position.
        if let Some(ref marked) = prepaint.marked_line {
            let cx_px = origin_x + (cursor.col as f32) * cell_w;
            let cy_px = origin_y + (cursor.row as f32) * cell_h;
            let preedit_w = f32::from(marked.width).max(cell_w);
            window.paint_quad(fill(
                Bounds::new(point(px(cx_px), px(cy_px)), size(px(preedit_w), px(cell_h))),
                rgb_hsla(self.term_palette.background),
            ));
            let _ = marked.paint(
                point(px(cx_px), px(cy_px)),
                line_height_px,
                TextAlign::Left,
                None,
                window,
                cx,
            );
        }
    }
}

fn default_mono_family() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "Menlo"
    }
    #[cfg(target_os = "windows")]
    {
        "Consolas"
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        "DejaVu Sans Mono"
    }
}

/// Resolve the first installed monospace font family from the platform preference chain
/// so missing optional fonts (e.g. JetBrains Mono) never degrade to proportional sans-serif.
fn resolve_installed_mono_family_from(requested: &str, installed: &[String]) -> String {
    let trimmed = requested.trim();

    #[cfg(target_os = "macos")]
    let defaults = [
        "JetBrains Mono",
        "SF Mono",
        "Menlo",
        "Monaco",
        "Courier New",
    ];
    #[cfg(target_os = "windows")]
    let defaults = ["JetBrains Mono", "Cascadia Mono", "Consolas", "Courier New"];
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let defaults = [
        "JetBrains Mono",
        "DejaVu Sans Mono",
        "Liberation Mono",
        "Monospace",
    ];

    if !trimmed.is_empty()
        && let Some(found) = installed
            .iter()
            .find(|name| name.eq_ignore_ascii_case(trimmed))
    {
        return found.clone();
    }
    for candidate in defaults {
        if let Some(found) = installed
            .iter()
            .find(|name| name.eq_ignore_ascii_case(candidate))
        {
            return found.clone();
        }
    }
    default_mono_family().to_string()
}

fn is_nerd_font_family(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.contains("nerd font")
        || lower.ends_with(" nf")
        || lower.ends_with(" nfm")
        || lower.ends_with(" nf cn")
        || lower.contains(" nf ")
        || lower.ends_with(" nerd")
}

fn is_weight_or_style_variant(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    const SUFFIXES: &[&str] = &[
        " thin",
        " extralight",
        " ultralight",
        " light",
        " semilight",
        " medium",
        " semibold",
        " demibold",
        " bold",
        " extrabold",
        " black",
        " heavy",
        " italic",
        " oblique",
        " condensed",
        " propo",
    ];
    SUFFIXES.iter().any(|suffix| lower.contains(suffix))
}

fn find_installed_nerd_font(primary: &str, installed: &[String]) -> Option<String> {
    if is_nerd_font_family(primary) {
        return None;
    }

    const PREFERRED_NERD_FONTS: &[&str] = &[
        "Symbols Nerd Font Mono",
        "Symbols Nerd Font",
        "JetBrainsMono Nerd Font Mono",
        "JetBrainsMono Nerd Font",
        "JetBrainsMono NF",
        "CaskaydiaMono Nerd Font Mono",
        "CaskaydiaMono Nerd Font",
        "CaskaydiaCove Nerd Font Mono",
        "CaskaydiaCove Nerd Font",
        "Cascadia Mono NF",
        "Cascadia Code NF",
        "Maple Mono NF",
        "Maple Mono NF CN",
        "MesloLGS NF",
        "MesloLGM Nerd Font Mono",
        "MesloLGM Nerd Font",
        "FiraCode Nerd Font Mono",
        "FiraCode Nerd Font",
        "FiraCode NF",
        "Hack Nerd Font Mono",
        "Hack Nerd Font",
        "Iosevka Nerd Font Mono",
        "Iosevka Nerd Font",
        "UbuntuMono Nerd Font Mono",
        "UbuntuMono Nerd Font",
        "DejaVuSansM Nerd Font Mono",
        "DejaVuSansM Nerd Font",
        "SauceCodePro Nerd Font Mono",
        "SauceCodePro Nerd Font",
        "Sarasa Term SC Nerd",
    ];

    for candidate in PREFERRED_NERD_FONTS {
        if let Some(found) = installed
            .iter()
            .find(|name| name.eq_ignore_ascii_case(candidate))
        {
            return Some(found.clone());
        }
    }

    installed
        .iter()
        .find(|name| is_nerd_font_family(name) && !is_weight_or_style_variant(name))
        .or_else(|| installed.iter().find(|name| is_nerd_font_family(name)))
        .cloned()
}

fn build_mono_fallback_list(primary: &str, installed: &[String]) -> Vec<String> {
    let mut list: Vec<String> = Vec::new();
    let mut push_unique = |candidate: String| {
        if candidate.eq_ignore_ascii_case(primary)
            || list.iter().any(|x| x.eq_ignore_ascii_case(&candidate))
        {
            return;
        }
        list.push(candidate);
    };

    // 1. Auto-discovered Nerd Font handles Powerline / Devicons / Starship / Oh My Posh PUA glyphs.
    if let Some(nerd_font) = find_installed_nerd_font(primary, installed) {
        push_unique(nerd_font);
    }

    // 2. Color Emoji MUST precede monochrome Symbol fonts so DirectWrite / CoreText never
    //    hijack emoji codepoints with black-and-white symbol outlines.
    #[cfg(target_os = "macos")]
    let platform_defaults = ["Apple Color Emoji", "PingFang SC", "Apple Symbols", "Menlo"];
    #[cfg(target_os = "windows")]
    let platform_defaults = [
        "Segoe UI Emoji",
        "Microsoft YaHei UI",
        "Segoe UI Symbol",
        "Consolas",
    ];
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let platform_defaults = ["Noto Color Emoji", "Noto Sans CJK SC", "DejaVu Sans Mono"];

    for candidate in platform_defaults {
        if installed.is_empty() {
            push_unique(candidate.to_string());
        } else if let Some(found) = installed
            .iter()
            .find(|name| name.eq_ignore_ascii_case(candidate))
        {
            push_unique(found.clone());
        }
    }

    list
}

fn resolve_mono_fallbacks(primary: &str, installed: &[String]) -> FontFallbacks {
    FontFallbacks::from_fonts(build_mono_fallback_list(primary, installed))
}

static INSTALLED_FONT_FAMILIES: OnceLock<Vec<String>> = OnceLock::new();
static RESOLVED_TERMINAL_FONT_CACHE: OnceLock<
    Mutex<HashMap<String, (SharedString, FontFallbacks)>>,
> = OnceLock::new();

/// Enumerate macOS font family names via `CTFontManagerCopyAvailableFontFamilyNames`
/// without calling `CTFontCollectionCreateMatchingFontDescriptors`, avoiding ~340+
/// permanent CoreText `TBaseFont` descriptor allocations across the entire system font library.
#[cfg(target_os = "macos")]
fn macos_available_font_family_names() -> Vec<String> {
    use std::ffi::{CStr, c_char, c_void};

    const UTF8_ENCODING: u32 = 0x0800_0100;

    #[link(name = "CoreText", kind = "framework")]
    unsafe extern "C" {
        fn CTFontManagerCopyAvailableFontFamilyNames() -> *const c_void;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFArrayGetCount(the_array: *const c_void) -> isize;
        fn CFArrayGetValueAtIndex(the_array: *const c_void, idx: isize) -> *const c_void;
        fn CFStringGetCString(
            the_string: *const c_void,
            buffer: *mut c_char,
            buffer_size: isize,
            encoding: u32,
        ) -> u8;
        fn CFRelease(cf: *const c_void);
    }

    // SAFETY: CoreText returns a retained CFArray of CFString names; we copy UTF-8 bytes
    // out and release the array before returning.
    unsafe {
        let array = CTFontManagerCopyAvailableFontFamilyNames();
        if array.is_null() {
            return Vec::new();
        }
        let count = CFArrayGetCount(array);
        let mut names = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        let mut stack_buf = [0u8; 512];
        for idx in 0..count {
            let cf_str = CFArrayGetValueAtIndex(array, idx);
            if cf_str.is_null() {
                continue;
            }
            if CFStringGetCString(
                cf_str,
                stack_buf.as_mut_ptr().cast::<c_char>(),
                stack_buf.len() as isize,
                UTF8_ENCODING,
            ) != 0
                && let Ok(text) = CStr::from_ptr(stack_buf.as_ptr().cast::<c_char>()).to_str()
            {
                names.push(text.to_string());
            }
        }
        CFRelease(array);
        names
    }
}

fn probe_direct_font(text_system: &gpui_kit::WindowTextSystem, family: &str) -> bool {
    let trimmed = family.trim();
    if trimmed.is_empty() {
        return false;
    }
    let probe = Font {
        family: SharedString::from(trimmed.to_string()),
        features: FontFeatures::default(),
        fallbacks: None,
        weight: FontWeight::NORMAL,
        style: FontStyle::Normal,
    };
    let font_id = text_system.resolve_font(&probe);
    text_system
        .get_font_for_id(font_id)
        .is_some_and(|resolved| resolved.family.eq_ignore_ascii_case(trimmed))
}

fn is_hidden_macos_system_font(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.starts_with('.') || trimmed.eq_ignore_ascii_case("SF Mono")
}

/// Resolve and globally cache the primary monospace family and fallback stack so opening
/// additional terminal tabs performs zero system font enumeration.
fn resolve_terminal_font_cached(requested: &str, window: &Window) -> (SharedString, FontFallbacks) {
    let cache_key = requested.trim().to_ascii_lowercase();
    let cache = RESOLVED_TERMINAL_FONT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(hit) = guard.get(&cache_key)
    {
        return hit.clone();
    }

    let installed = INSTALLED_FONT_FAMILIES.get_or_init(|| {
        #[cfg(target_os = "macos")]
        {
            macos_available_font_family_names()
        }
        #[cfg(not(target_os = "macos"))]
        {
            window.text_system().all_font_names()
        }
    });

    let trimmed = requested.trim();
    let resolved = if !trimmed.is_empty()
        && is_hidden_macos_system_font(trimmed)
        && !installed
            .iter()
            .any(|name| name.eq_ignore_ascii_case(trimmed))
        && probe_direct_font(window.text_system(), trimmed)
    {
        trimmed.to_string()
    } else {
        resolve_installed_mono_family_from(requested, installed)
    };
    let fallbacks = resolve_mono_fallbacks(&resolved, installed);
    let entry = (SharedString::from(resolved), fallbacks);

    if let Ok(mut guard) = cache.lock() {
        guard.insert(cache_key, entry.clone());
    }
    entry
}

fn resolve_mono_font(
    family: &SharedString,
    fallbacks: &FontFallbacks,
    weight: FontWeight,
    style: FontStyle,
) -> Font {
    let resolved = if family.trim().is_empty() {
        SharedString::from(default_mono_family())
    } else {
        family.clone()
    };

    Font {
        family: resolved,
        features: FontFeatures::default(),
        fallbacks: Some(fallbacks.clone()),
        weight,
        style,
    }
}

fn to_term_modifiers(ks: &Keystroke) -> TermModifiers {
    TermModifiers {
        shift: ks.modifiers.shift,
        alt: ks.modifiers.alt,
        ctrl: ks.modifiers.control,
        meta: ks.modifiers.platform,
    }
}

fn map_gpui_keystroke(ks: &Keystroke) -> Option<KeyInput> {
    match ks.key.as_str() {
        "enter" | "return" => Some(KeyInput::Enter),
        "tab" => Some(KeyInput::Tab),
        "backtab" => Some(KeyInput::BackTab),
        "backspace" => Some(KeyInput::Backspace),
        "escape" => Some(KeyInput::Escape),
        "space" => Some(KeyInput::Space),
        "up" => Some(KeyInput::Up),
        "down" => Some(KeyInput::Down),
        "left" => Some(KeyInput::Left),
        "right" => Some(KeyInput::Right),
        "home" => Some(KeyInput::Home),
        "end" => Some(KeyInput::End),
        "pageup" => Some(KeyInput::PageUp),
        "pagedown" => Some(KeyInput::PageDown),
        "insert" => Some(KeyInput::Insert),
        "delete" => Some(KeyInput::Delete),
        "f1" => Some(KeyInput::F(1)),
        "f2" => Some(KeyInput::F(2)),
        "f3" => Some(KeyInput::F(3)),
        "f4" => Some(KeyInput::F(4)),
        "f5" => Some(KeyInput::F(5)),
        "f6" => Some(KeyInput::F(6)),
        "f7" => Some(KeyInput::F(7)),
        "f8" => Some(KeyInput::F(8)),
        "f9" => Some(KeyInput::F(9)),
        "f10" => Some(KeyInput::F(10)),
        "f11" => Some(KeyInput::F(11)),
        "f12" => Some(KeyInput::F(12)),
        _ => {
            // When Ctrl or Alt/Option is held, prefer the base physical key over
            // OS-composed `key_char` (e.g. macOS Option+C produces key="c", key_char=U+00E7
            // and must encode as ESC c for zsh/fzf/readline rather than ESC + accented char).
            if ks.modifiers.control || ks.modifiers.alt {
                let mut chars = ks.key.chars();
                if let (Some(ch), None) = (chars.next(), chars.next()) {
                    return Some(KeyInput::Char(ch));
                }
            }
            if let Some(ref text) = ks.key_char {
                let mut chars = text.chars();
                if let (Some(ch), None) = (chars.next(), chars.next()) {
                    return Some(KeyInput::Char(ch));
                }
            }
            let mut chars = ks.key.chars();
            if let (Some(ch), None) = (chars.next(), chars.next()) {
                return Some(KeyInput::Char(ch));
            }
            None
        }
    }
}

fn map_gpui_mouse_button(btn: GpuiMouseButton) -> TermMouseButton {
    match btn {
        GpuiMouseButton::Left => TermMouseButton::Left,
        GpuiMouseButton::Middle => TermMouseButton::Middle,
        GpuiMouseButton::Right => TermMouseButton::Right,
        _ => TermMouseButton::None,
    }
}

fn resolve_local_cwd_candidate(raw: &str) -> Option<std::path::PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let home = || {
        std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(std::path::PathBuf::from)
    };
    let path = if trimmed == "~" {
        home()?
    } else if let Some(rel) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        home()?.join(rel)
    } else {
        std::path::PathBuf::from(trimmed)
    };
    if path.is_dir() { Some(path) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nerd_font_fallback_prefers_base_family_and_places_color_emoji_before_symbol() {
        let installed: Vec<String> = [
            "Cascadia Mono",
            "Consolas",
            "Maple Mono NF ExtraLight",
            "Maple Mono NF",
            "Maple Mono NF CN",
            "Microsoft YaHei UI",
            "Segoe UI Emoji",
            "Segoe UI Symbol",
            "Apple Color Emoji",
            "PingFang SC",
            "Apple Symbols",
            "Menlo",
            "Noto Color Emoji",
            "Noto Sans CJK SC",
            "DejaVu Sans Mono",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        let fallbacks = build_mono_fallback_list("Cascadia Mono", &installed);
        assert_eq!(fallbacks.first().map(String::as_str), Some("Maple Mono NF"));

        #[cfg(target_os = "windows")]
        {
            let emoji_idx = fallbacks
                .iter()
                .position(|f| f == "Segoe UI Emoji")
                .expect("Segoe UI Emoji should be in fallbacks");
            let sym_idx = fallbacks
                .iter()
                .position(|f| f == "Segoe UI Symbol")
                .expect("Segoe UI Symbol should be in fallbacks");
            assert!(
                emoji_idx < sym_idx,
                "Segoe UI Emoji must precede Segoe UI Symbol to render color emoji"
            );
        }

        #[cfg(target_os = "macos")]
        {
            let emoji_idx = fallbacks
                .iter()
                .position(|f| f == "Apple Color Emoji")
                .expect("Apple Color Emoji should be in fallbacks");
            let sym_idx = fallbacks
                .iter()
                .position(|f| f == "Apple Symbols")
                .expect("Apple Symbols should be in fallbacks");
            assert!(
                emoji_idx < sym_idx,
                "Apple Color Emoji must precede Apple Symbols to render color emoji"
            );
        }
    }

    #[test]
    fn discovers_arbitrary_installed_nerd_font_and_skips_weight_variants() {
        let installed: Vec<String> = [
            "Consolas",
            "CustomMono Nerd Font Light",
            "CustomMono Nerd Font",
            "Segoe UI Emoji",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        assert_eq!(
            find_installed_nerd_font("Consolas", &installed).as_deref(),
            Some("CustomMono Nerd Font")
        );
        // When the primary font is already a Nerd Font, do not append a redundant Nerd fallback.
        assert_eq!(
            find_installed_nerd_font("Maple Mono NF CN", &installed),
            None
        );
    }

    #[test]
    fn prefers_dedicated_symbols_nerd_font_when_installed() {
        let installed: Vec<String> = ["Cascadia Mono", "Maple Mono NF", "Symbols Nerd Font Mono"]
            .into_iter()
            .map(str::to_string)
            .collect();

        assert_eq!(
            find_installed_nerd_font("Cascadia Mono", &installed).as_deref(),
            Some("Symbols Nerd Font Mono")
        );
    }

    struct SlowShellSink {
        received: Arc<Mutex<Vec<u8>>>,
        resizes: Arc<Mutex<Vec<(u32, u32)>>>,
        first_write_entered: Arc<Notify>,
        release_first_write: Arc<Notify>,
        first_write_seen: Arc<AtomicBool>,
        per_write_delay: Duration,
    }

    impl SshShellSink for SlowShellSink {
        fn write_chunk<'a>(
            &'a self,
            data: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            let chunk = data.to_vec();
            let received = Arc::clone(&self.received);
            let first_entered = Arc::clone(&self.first_write_entered);
            let release_first = Arc::clone(&self.release_first_write);
            let first_seen = Arc::clone(&self.first_write_seen);
            let delay = self.per_write_delay;
            Box::pin(async move {
                if !first_seen.swap(true, Ordering::AcqRel) {
                    first_entered.notify_waiters();
                    release_first.notified().await;
                } else if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                received.lock().unwrap().extend_from_slice(&chunk);
                Ok(())
            })
        }

        fn resize_pty<'a>(
            &'a self,
            cols: u32,
            rows: u32,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            let resizes = Arc::clone(&self.resizes);
            let delay = self.per_write_delay;
            Box::pin(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                resizes.lock().unwrap().push((cols, rows));
                Ok(())
            })
        }

        fn close_shell<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn ssh_write_queue_slow_writer_preserves_all_ordered_input_and_coalesces_final_resize() {
        let received = Arc::new(Mutex::new(Vec::new()));
        let resizes = Arc::new(Mutex::new(Vec::new()));
        let first_write_entered = Arc::new(Notify::new());
        let release_first_write = Arc::new(Notify::new());

        let sink = SlowShellSink {
            received: Arc::clone(&received),
            resizes: Arc::clone(&resizes),
            first_write_entered: Arc::clone(&first_write_entered),
            release_first_write: Arc::clone(&release_first_write),
            first_write_seen: Arc::new(AtomicBool::new(false)),
            per_write_delay: Duration::from_micros(200),
        };

        // Use a small high-water threshold to verify backpressure engagement cleanly.
        let queue = SshWriteQueue::with_high_water(16, 1024);
        let error_seen = Arc::new(Mutex::new(None::<String>));
        let err_slot = Arc::clone(&error_seen);
        let writer_handle = queue.clone().spawn_writer_task(sink, move |reason| {
            *err_slot.lock().unwrap() = Some(reason);
        });

        let mut expected = Vec::new();
        let first_chunk = b"chunk-0000\n".to_vec();
        expected.extend_from_slice(&first_chunk);
        queue.enqueue_write(first_chunk).unwrap();
        first_write_entered.notified().await;

        // While the slow writer is stalled on chunk 0, push 400 more writes (exceeding legacy 256 cap)
        // and 60 rapid resize updates; none of the input may be dropped and resizes must coalesce.
        let mut saw_backpressure = false;
        for i in 1..=400usize {
            let chunk = format!("chunk-{i:04}\n").into_bytes();
            expected.extend_from_slice(&chunk);
            let status = queue.enqueue_write(chunk).unwrap();
            if status.backpressured {
                saw_backpressure = true;
            }
            if i <= 60 {
                queue
                    .enqueue_resize(80 + i as u32, 24 + (i % 25) as u32)
                    .unwrap();
            }
        }
        queue.enqueue_resize(142, 46).unwrap();
        assert!(
            saw_backpressure,
            "expected backpressure indicator while slow writer was stalled"
        );

        // Unblock the slow writer and continue streaming via async backpressured send_write
        // interleaved with another burst of resize updates ending at (188, 60).
        release_first_write.notify_waiters();
        for i in 401..=600usize {
            let chunk = format!("chunk-{i:04}\n").into_bytes();
            expected.extend_from_slice(&chunk);
            queue.send_write(chunk).await.unwrap();
            if i % 5 == 0 {
                queue
                    .enqueue_resize(140 + (i % 40) as u32, 40 + (i % 15) as u32)
                    .unwrap();
            }
        }
        queue.enqueue_resize(188, 60).unwrap();

        queue.finish_and_close();
        writer_handle.await.unwrap();

        assert!(
            error_seen.lock().unwrap().is_none(),
            "unexpected writer error: {:?}",
            error_seen.lock().unwrap()
        );
        assert_eq!(
            *received.lock().unwrap(),
            expected,
            "slow writer must receive every single input byte in exact FIFO order"
        );

        let recorded_resizes = resizes.lock().unwrap().clone();
        assert!(
            !recorded_resizes.is_empty(),
            "expected at least one resize call"
        );
        assert!(
            recorded_resizes.len() < 100,
            "expected intermediate resizes to coalesce, got {} calls",
            recorded_resizes.len()
        );
        assert_eq!(
            recorded_resizes.last().copied(),
            Some((188, 60)),
            "final terminal size must match the latest resize update"
        );
    }

    struct FailingShellSink {
        fail_after: usize,
        writes: Arc<Mutex<usize>>,
    }

    impl SshShellSink for FailingShellSink {
        fn write_chunk<'a>(
            &'a self,
            _data: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            let writes = Arc::clone(&self.writes);
            let fail_after = self.fail_after;
            Box::pin(async move {
                let mut count = writes.lock().unwrap();
                *count += 1;
                if *count > fail_after {
                    Err("broken pipe".to_string())
                } else {
                    Ok(())
                }
            })
        }

        fn resize_pty<'a>(
            &'a self,
            _cols: u32,
            _rows: u32,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Err("broken pipe".to_string()) })
        }

        fn close_shell<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn ssh_write_queue_surfaces_disconnect_notice_when_channel_fails() {
        let sink = FailingShellSink {
            fail_after: 2,
            writes: Arc::new(Mutex::new(0)),
        };
        let queue = SshWriteQueue::new();
        let (err_tx, err_rx) = tokio::sync::oneshot::channel();
        let writer_handle = queue.clone().spawn_writer_task(sink, move |reason| {
            let _ = err_tx.send(reason);
        });

        queue.enqueue_write(b"one".to_vec()).unwrap();
        queue.enqueue_write(b"two".to_vec()).unwrap();
        queue.enqueue_write(b"three-fails".to_vec()).unwrap();

        let disconnect_notice = tokio::time::timeout(Duration::from_secs(2), err_rx)
            .await
            .expect("disconnect notification must arrive promptly")
            .expect("error callback must fire");
        assert!(
            disconnect_notice.contains("broken pipe"),
            "got {disconnect_notice:?}"
        );
        writer_handle.await.unwrap();

        // Subsequent writes and resizes must report Disconnected instead of silently dropping.
        let write_err = queue
            .enqueue_write(b"after-close".to_vec())
            .expect_err("write after close must fail");
        assert!(
            matches!(write_err, SshWriteError::Disconnected(ref msg) if msg.contains("broken pipe")),
            "got {write_err:?}"
        );
        let resize_err = queue
            .enqueue_resize(120, 40)
            .expect_err("resize after close must fail");
        assert!(
            matches!(resize_err, SshWriteError::Disconnected(ref msg) if msg.contains("broken pipe")),
            "got {resize_err:?}"
        );
        let async_err = queue
            .send_write(b"async-after-close".to_vec())
            .await
            .expect_err("async write after close must fail");
        assert!(
            matches!(async_err, SshWriteError::Disconnected(ref msg) if msg.contains("broken pipe")),
            "got {async_err:?}"
        );
    }

    #[test]
    fn maps_tab_backtab_and_ctrl_alt_base_keys_across_platforms() {
        let tab_ks = Keystroke {
            modifiers: gpui_kit::Modifiers::default(),
            key: "tab".to_string(),
            key_char: None,
        };
        assert_eq!(map_gpui_keystroke(&tab_ks), Some(KeyInput::Tab));
        assert_eq!(
            encode_key(
                KeyInput::Tab,
                TermModifiers::NONE,
                terratty_term::TerminalInputModes::default()
            ),
            b"\t".to_vec()
        );

        let backtab_ks = Keystroke {
            modifiers: gpui_kit::Modifiers {
                shift: true,
                ..gpui_kit::Modifiers::default()
            },
            key: "backtab".to_string(),
            key_char: None,
        };
        assert_eq!(map_gpui_keystroke(&backtab_ks), Some(KeyInput::BackTab));
        assert_eq!(
            encode_key(
                KeyInput::BackTab,
                TermModifiers {
                    shift: true,
                    ..TermModifiers::NONE
                },
                terratty_term::TerminalInputModes::default()
            ),
            b"\x1b[Z".to_vec()
        );

        // macOS Option+C emits key="c" and key_char=U+00E7; terminal must send ESC c.
        let opt_c = Keystroke {
            modifiers: gpui_kit::Modifiers {
                alt: true,
                ..gpui_kit::Modifiers::default()
            },
            key: "c".to_string(),
            key_char: Some("\u{00e7}".to_string()),
        };
        assert_eq!(map_gpui_keystroke(&opt_c), Some(KeyInput::Char('c')));
        assert_eq!(
            encode_key(
                KeyInput::Char('c'),
                to_term_modifiers(&opt_c),
                terratty_term::TerminalInputModes::default()
            ),
            vec![0x1b, b'c']
        );

        // Shifted symbols without Ctrl/Alt still preserve `key_char` ("!").
        let shift_1 = Keystroke {
            modifiers: gpui_kit::Modifiers {
                shift: true,
                ..gpui_kit::Modifiers::default()
            },
            key: "1".to_string(),
            key_char: Some("!".to_string()),
        };
        assert_eq!(map_gpui_keystroke(&shift_1), Some(KeyInput::Char('!')));
    }

    #[test]
    fn resolve_local_cwd_candidate_handles_existing_dirs_and_tilde() {
        let tmp = std::env::temp_dir();
        assert_eq!(
            resolve_local_cwd_candidate(&tmp.to_string_lossy()),
            Some(tmp)
        );
        assert_eq!(resolve_local_cwd_candidate("   "), None);
        assert_eq!(
            resolve_local_cwd_candidate("/nonexistent-terratty-dir-999999"),
            None
        );
        if std::env::var_os("HOME").is_some() || std::env::var_os("USERPROFILE").is_some() {
            assert!(
                resolve_local_cwd_candidate("~")
                    .as_deref()
                    .is_some_and(std::path::Path::is_dir)
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_font_family_enumeration_finds_builtin_mono_without_descriptor_scan() {
        let families = macos_available_font_family_names();
        assert!(
            !families.is_empty(),
            "expected non-empty macOS font families"
        );
        assert!(
            families
                .iter()
                .any(|name| name.eq_ignore_ascii_case("Menlo")),
            "expected Menlo in macOS available font families"
        );
    }
}
