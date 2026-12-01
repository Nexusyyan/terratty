use std::collections::HashSet;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use uuid::Uuid;

/// Stable identifier grouping a multi-select SFTP transfer and any subsequent retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BatchId(pub Uuid);

impl BatchId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for BatchId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for BatchId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Stable identifier tracking an individual file item across attempts inside a [`TransferBatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TaskId(pub Uuid);

impl TaskId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for TaskId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for TaskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Return the current UNIX timestamp in seconds.
pub(crate) fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// File size and modification timestamp fingerprint used to detect source or target drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileVersionFingerprint {
    pub size: u64,
    pub modified_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_subsec_nanos: Option<u32>,
}

impl FileVersionFingerprint {
    pub fn new(size: u64, modified_unix: Option<i64>) -> Self {
        Self {
            size,
            modified_unix,
            modified_subsec_nanos: None,
        }
    }

    /// Compare two fingerprints, using sub-second precision whenever both sides report it.
    pub fn matches(&self, other: &Self) -> bool {
        if self.size != other.size || self.modified_unix != other.modified_unix {
            return false;
        }
        if let (Some(a), Some(b)) = (self.modified_subsec_nanos, other.modified_subsec_nanos) {
            return a == b;
        }
        true
    }
}

/// Snapshot of a destination path observed during preflight conflict checking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetSnapshot {
    pub exists: bool,
    pub is_dir: bool,
    pub fingerprint: Option<FileVersionFingerprint>,
}

impl TargetSnapshot {
    pub fn absent() -> Self {
        Self {
            exists: false,
            is_dir: false,
            fingerprint: None,
        }
    }
}

/// Pre-commit guard verifying that the destination did not drift since conflict preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ExpectedTargetState {
    /// Legacy unguarded mode (used by direct single-file helpers).
    #[default]
    Any,
    /// Destination did not exist at preview time; abort if anything appeared before commit.
    MustNotExist,
    /// Destination existed at preview time with this exact fingerprint; abort if size or mtime drifted.
    MustMatch(FileVersionFingerprint),
}

/// Per-item conflict decision chosen in Conflict Preview or Retry Confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolution {
    /// Destination did not exist at preview time; transfer normally while guarding late collisions.
    Transfer,
    /// Skip transferring this file; keep existing destination untouched.
    Skip,
    /// Keep existing destination and write the transferred file to a unique disambiguated name.
    KeepBoth,
    /// Replace existing destination safely via temp-file staging and pre-commit drift check.
    Replace,
}

/// Machine-readable reason why a transfer attempt failed, enabling targeted UI follow-up actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TransferFailureKind {
    Transport,
    Cancelled,
    TargetChanged {
        path: String,
        expected: Option<FileVersionFingerprint>,
        actual: Option<FileVersionFingerprint>,
    },
    SafeReplaceUnsupported {
        path: String,
        suggested_save_as: String,
    },
}

/// Immutable receipt recorded once a task completes successfully.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferReceipt {
    pub attempt: u32,
    pub job_id: Uuid,
    pub final_local_path: PathBuf,
    pub final_remote_path: String,
    pub bytes_transferred: u64,
    pub completed_unix: i64,
}

/// Audit record for one execution attempt of a [`TransferTask`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferAttemptRecord {
    pub attempt: u32,
    pub job_id: Uuid,
    pub started_unix: i64,
    pub finished_unix: Option<i64>,
    pub bytes_transferred: u64,
    pub status: TransferStatus,
    pub failure_kind: Option<TransferFailureKind>,
}

/// Tracked file item inside a [`TransferBatch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferTask {
    pub task_id: TaskId,
    pub batch_id: BatchId,
    pub host_identity: String,
    pub direction: TransferDirection,
    pub file_name: String,
    pub local_path: PathBuf,
    pub remote_path: String,
    pub resolved_local_path: PathBuf,
    pub resolved_remote_path: String,
    pub source_fingerprint: FileVersionFingerprint,
    pub target_snapshot: TargetSnapshot,
    pub resolution: ConflictResolution,
    pub status: TransferStatus,
    pub failure_kind: Option<TransferFailureKind>,
    pub retry_count: u32,
    pub attempts: Vec<TransferAttemptRecord>,
    pub receipt: Option<TransferReceipt>,
    pub active_job_id: Option<Uuid>,
}

impl TransferTask {
    /// True when this task failed or was cancelled and has no completion receipt.
    pub fn is_retryable(&self) -> bool {
        self.receipt.is_none()
            && matches!(
                self.status,
                TransferStatus::Failed(_) | TransferStatus::Cancelled
            )
    }

    /// True when the task completed and holds an immutable completion receipt.
    pub fn is_succeeded(&self) -> bool {
        self.receipt.is_some() && matches!(self.status, TransferStatus::Completed)
    }
}

/// Aggregate summary counts for a [`TransferBatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TransferBatchCounts {
    pub total: usize,
    pub completed: usize,
    pub skipped: usize,
    pub failed: usize,
    pub cancelled: usize,
    pub active: usize,
}

/// Logical transfer batch grouping multi-select file items and any subsequent retries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferBatch {
    pub batch_id: BatchId,
    pub host_identity: String,
    pub direction: TransferDirection,
    pub created_unix: i64,
    pub tasks: Vec<TransferTask>,
}

impl TransferBatch {
    pub fn counts(&self) -> TransferBatchCounts {
        let mut counts = TransferBatchCounts {
            total: self.tasks.len(),
            ..TransferBatchCounts::default()
        };
        for task in &self.tasks {
            match task.status {
                TransferStatus::Completed => counts.completed += 1,
                TransferStatus::Skipped => counts.skipped += 1,
                TransferStatus::Failed(_) => counts.failed += 1,
                TransferStatus::Cancelled => counts.cancelled += 1,
                TransferStatus::Queued | TransferStatus::Running => counts.active += 1,
            }
        }
        counts
    }

    pub fn retryable_task_ids(&self) -> Vec<TaskId> {
        self.tasks
            .iter()
            .filter(|t| t.is_retryable())
            .map(|t| t.task_id)
            .collect()
    }

    pub fn has_retryable_items(&self) -> bool {
        self.tasks.iter().any(TransferTask::is_retryable)
    }

    pub fn is_all_terminal(&self) -> bool {
        self.tasks.iter().all(|t| t.status.is_terminal())
    }
}

/// Single regular-file item inspected during batch preflight conflict detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightTransferItem {
    pub task_id: TaskId,
    pub file_name: String,
    pub local_path: PathBuf,
    pub remote_path: String,
    pub source_fingerprint: FileVersionFingerprint,
    pub target_snapshot: TargetSnapshot,
    pub has_conflict: bool,
    pub resolution: ConflictResolution,
    pub keep_both_name: Option<String>,
}

/// Result of preflighting a multi-select batch transfer before enqueuing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchPreflightPreview {
    pub host_identity: String,
    pub direction: TransferDirection,
    pub items: Vec<PreflightTransferItem>,
}

impl BatchPreflightPreview {
    pub fn conflict_count(&self) -> usize {
        self.items.iter().filter(|item| item.has_conflict).count()
    }

    pub fn has_conflicts(&self) -> bool {
        self.conflict_count() > 0
    }

    pub fn set_item_resolution(&mut self, task_id: TaskId, resolution: ConflictResolution) {
        if let Some(item) = self.items.iter_mut().find(|i| i.task_id == task_id) {
            if item.has_conflict {
                item.resolution = match resolution {
                    ConflictResolution::Transfer => ConflictResolution::Replace,
                    other => other,
                };
            } else {
                item.resolution = match resolution {
                    ConflictResolution::Skip => ConflictResolution::Skip,
                    _ => ConflictResolution::Transfer,
                };
            }
        }
    }

    /// Apply one resolution choice to every conflicting item in this preview.
    pub fn set_all_conflicts(&mut self, resolution: ConflictResolution) {
        let effective = match resolution {
            ConflictResolution::Transfer => ConflictResolution::Replace,
            other => other,
        };
        for item in &mut self.items {
            if item.has_conflict {
                item.resolution = effective;
            }
        }
    }

    /// Returns `(transfer_new, replace, keep_both, skip)` counts for preview badges.
    pub fn counts_by_resolution(&self) -> (usize, usize, usize, usize) {
        let mut transfer_new = 0;
        let mut replace = 0;
        let mut keep_both = 0;
        let mut skip = 0;
        for item in &self.items {
            match item.resolution {
                ConflictResolution::Transfer => transfer_new += 1,
                ConflictResolution::Replace => replace += 1,
                ConflictResolution::KeepBoth => keep_both += 1,
                ConflictResolution::Skip => skip += 1,
            }
        }
        (transfer_new, replace, keep_both, skip)
    }
}

/// Source verification result computed before retrying a failed transfer task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SourceCheckStatus {
    Unchanged,
    Changed {
        original: FileVersionFingerprint,
        current: FileVersionFingerprint,
    },
    Missing {
        error: String,
    },
}

/// Single failed item inspected during retry preflight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryPreflightItem {
    pub task_id: TaskId,
    pub file_name: String,
    pub local_path: PathBuf,
    pub remote_path: String,
    pub source_status: SourceCheckStatus,
    pub target_snapshot: TargetSnapshot,
    pub target_conflict: bool,
    pub include: bool,
    pub confirm_source_change: bool,
    pub resolution: ConflictResolution,
    pub keep_both_name: Option<String>,
}

/// Preflight verification report produced before retrying failed items in a batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryPreflightReport {
    pub batch_id: BatchId,
    pub host_identity: String,
    pub direction: TransferDirection,
    pub items: Vec<RetryPreflightItem>,
}

impl RetryPreflightReport {
    /// True if any included item requires explicit user confirmation before retrying.
    pub fn needs_confirmation(&self) -> bool {
        self.items.iter().any(|item| {
            item.include
                && (!matches!(item.source_status, SourceCheckStatus::Unchanged)
                    || item.target_conflict)
        })
    }

    /// Count of included items whose source file changed since the original attempt.
    pub fn changed_source_count(&self) -> usize {
        self.items
            .iter()
            .filter(|item| {
                item.include && matches!(item.source_status, SourceCheckStatus::Changed { .. })
            })
            .count()
    }

    /// Count of included items that now collide with an existing destination file.
    pub fn target_conflict_count(&self) -> usize {
        self.items
            .iter()
            .filter(|item| item.include && item.target_conflict)
            .count()
    }

    /// Explicitly confirm all changed-source items (typically after user clicks Confirm).
    pub fn confirm_all_source_changes(&mut self) {
        for item in &mut self.items {
            if matches!(item.source_status, SourceCheckStatus::Changed { .. }) {
                item.confirm_source_change = true;
            }
        }
    }

    pub fn set_item_included(&mut self, task_id: TaskId, include: bool) {
        if let Some(item) = self.items.iter_mut().find(|i| i.task_id == task_id) {
            item.include = include;
        }
    }

    pub fn set_item_confirm_source_change(&mut self, task_id: TaskId, confirmed: bool) {
        if let Some(item) = self.items.iter_mut().find(|i| i.task_id == task_id) {
            item.confirm_source_change = confirmed;
        }
    }

    pub fn set_item_resolution(&mut self, task_id: TaskId, resolution: ConflictResolution) {
        if let Some(item) = self.items.iter_mut().find(|i| i.task_id == task_id) {
            item.resolution = resolution;
        }
    }
}

/// Outcome returned when failed items of a batch are re-enqueued for retry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryExecutionResult {
    pub batch_id: BatchId,
    pub enqueued_task_ids: Vec<TaskId>,
    pub enqueued_job_ids: Vec<Uuid>,
    pub skipped_task_ids: Vec<TaskId>,
}

/// Generate a unique sibling filename such as `report (1).txt` that does not collide with `occupied`.
pub fn disambiguate_filename(
    original: &str,
    occupied: &HashSet<String>,
    case_insensitive: bool,
) -> String {
    let is_taken = |candidate: &str| {
        if case_insensitive {
            let lower = candidate.to_ascii_lowercase();
            occupied.iter().any(|x| x.to_ascii_lowercase() == lower)
        } else {
            occupied.contains(candidate)
        }
    };

    let (stem, ext) = split_filename_stem_ext(original);
    for idx in 1u32..=100_000 {
        let candidate = if ext.is_empty() {
            format!("{stem} ({idx})")
        } else {
            format!("{stem} ({idx}).{ext}")
        };
        if !is_taken(&candidate) {
            return candidate;
        }
    }
    let token = Uuid::new_v4().simple();
    if ext.is_empty() {
        format!("{stem}-{token}")
    } else {
        format!("{stem}-{token}.{ext}")
    }
}

fn split_filename_stem_ext(name: &str) -> (&str, &str) {
    if let Some((stem, ext)) = name.rsplit_once('.')
        && !stem.is_empty()
        && !ext.is_empty()
    {
        return (stem, ext);
    }
    (name, "")
}

/// Unified file/directory entry shared by both remote SFTP and local filesystem panes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub permissions: Option<u32>,
    pub modified_unix: Option<i64>,
    pub owner: Option<String>,
    pub group: Option<String>,
}

impl FileEntry {
    /// Format the permission bits as a 4-digit octal string (e.g. `0644`), or `----` if unknown.
    pub fn permissions_octal(&self) -> String {
        match self.permissions {
            Some(mode) => format!("{:04o}", mode & 0o7777),
            None => "----".to_string(),
        }
    }

    /// Format the permission bits in classic POSIX `drwxr-xr-x` style.
    pub fn permissions_rwx(&self) -> String {
        let prefix = if self.is_symlink {
            'l'
        } else if self.is_dir {
            'd'
        } else {
            '-'
        };
        let Some(mode) = self.permissions else {
            return format!("{prefix}---------");
        };
        let bits = [
            (0o400, 'r'),
            (0o200, 'w'),
            (0o100, 'x'),
            (0o040, 'r'),
            (0o020, 'w'),
            (0o010, 'x'),
            (0o004, 'r'),
            (0o002, 'w'),
            (0o001, 'x'),
        ];
        let mut out = String::with_capacity(10);
        out.push(prefix);
        for (mask, ch) in bits {
            if mode & mask != 0 {
                out.push(ch);
            } else {
                out.push('-');
            }
        }
        out
    }
}

/// Direction of an SFTP file transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Upload,
    Download,
}

/// Conflict policy applied when committing a staged file over an existing destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverwritePolicy {
    /// Atomically or safely replace an existing target after the staged temporary file is closed.
    #[default]
    Overwrite,
    /// Preserve an existing target without modifying it and complete with zero transferred bytes.
    SkipIfExists,
    /// Preserve an existing target without modifying it and fail with `SftpError::AlreadyExists`.
    FailIfExists,
}

/// Aggregate status classification for a recursive directory enqueue operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectoryTransferState {
    /// All directories were traversed and all discovered files were enqueued without errors.
    Completed,
    /// Some files were enqueued, while one or more subpaths failed during traversal or setup.
    PartialSuccess,
    /// No files were enqueued and at least one error occurred.
    Failed,
}

/// A single subpath error encountered while walking or creating directories for a transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryTransferFailure {
    pub path: String,
    pub error: String,
}

/// Aggregate outcome returned by recursive directory upload or download enqueue operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryTransferReport {
    pub direction: TransferDirection,
    pub root_source: String,
    pub root_destination: String,
    pub enqueued_job_ids: Vec<Uuid>,
    pub failures: Vec<DirectoryTransferFailure>,
}

impl DirectoryTransferReport {
    pub fn new(
        direction: TransferDirection,
        root_source: impl Into<String>,
        root_destination: impl Into<String>,
    ) -> Self {
        Self {
            direction,
            root_source: root_source.into(),
            root_destination: root_destination.into(),
            enqueued_job_ids: Vec::new(),
            failures: Vec::new(),
        }
    }

    pub fn enqueued_count(&self) -> usize {
        self.enqueued_job_ids.len()
    }

    pub fn failed_count(&self) -> usize {
        self.failures.len()
    }

    pub fn has_failures(&self) -> bool {
        !self.failures.is_empty()
    }

    pub fn state(&self) -> DirectoryTransferState {
        if self.failures.is_empty() {
            DirectoryTransferState::Completed
        } else if !self.enqueued_job_ids.is_empty() {
            DirectoryTransferState::PartialSuccess
        } else {
            DirectoryTransferState::Failed
        }
    }

    /// Format a concise user-facing summary including status, enqueued count, and failed subpaths.
    pub fn format_summary(&self) -> String {
        let verb = match self.direction {
            TransferDirection::Upload => "Directory upload",
            TransferDirection::Download => "Directory download",
        };
        let enqueued = self.enqueued_count();
        let failed = self.failed_count();
        match self.state() {
            DirectoryTransferState::Completed => {
                format!("{verb} queued {enqueued} file(s)")
            }
            DirectoryTransferState::PartialSuccess => {
                let preview = self.failed_paths_preview(3);
                format!("{verb} partial: {enqueued} enqueued, {failed} failed ({preview})")
            }
            DirectoryTransferState::Failed => {
                let preview = self.failed_paths_preview(3);
                format!("{verb} failed: 0 enqueued, {failed} failed ({preview})")
            }
        }
    }

    pub fn failed_paths_preview(&self, max_items: usize) -> String {
        let mut shown: Vec<String> = self
            .failures
            .iter()
            .take(max_items)
            .map(|f| format!("{}: {}", f.path, f.error))
            .collect();
        if self.failures.len() > max_items {
            shown.push(format!("+{} more", self.failures.len() - max_items));
        }
        shown.join("; ")
    }
}

/// Lifecycle state of a queued or active SFTP transfer job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "error", rename_all = "snake_case")]
pub enum TransferStatus {
    Queued,
    Running,
    Completed,
    Skipped,
    Cancelled,
    Failed(String),
}

impl TransferStatus {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            TransferStatus::Completed
                | TransferStatus::Skipped
                | TransferStatus::Cancelled
                | TransferStatus::Failed(_)
        )
    }
}

/// Metadata and state snapshot of an individual SFTP transfer job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferJob {
    pub id: Uuid,
    pub direction: TransferDirection,
    pub local_path: PathBuf,
    pub remote_path: String,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub status: TransferStatus,
}

/// Throttled transfer progress event emitted by [`crate::TransferQueue`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransferProgress {
    pub job_id: Uuid,
    pub direction: TransferDirection,
    pub local_path: PathBuf,
    pub remote_path: String,
    pub transferred_bytes: u64,
    pub total_bytes: u64,
    pub bytes_per_sec: f64,
    pub status: TransferStatus,
}

impl TransferProgress {
    /// Completion ratio in `0.0..=1.0`.
    pub fn fraction(&self) -> f64 {
        if self.total_bytes == 0 {
            if matches!(self.status, TransferStatus::Completed) {
                1.0
            } else {
                0.0
            }
        } else {
            (self.transferred_bytes as f64 / self.total_bytes as f64).clamp(0.0, 1.0)
        }
    }
}

/// Cooperative async cancellation token for streaming transfers and queue jobs.
#[derive(Clone, Debug)]
pub struct CancellationToken {
    flag: Arc<AtomicBool>,
    tx: Arc<watch::Sender<bool>>,
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancellationToken {
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self {
            flag: Arc::new(AtomicBool::new(false)),
            tx: Arc::new(tx),
        }
    }

    /// Signal cancellation to all waiters and clones of this token.
    pub fn cancel(&self) {
        if !self.flag.swap(true, Ordering::AcqRel) {
            let _ = self.tx.send(true);
        }
    }

    /// Non-blocking check whether cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }

    /// Resolves immediately if already cancelled, or waits asynchronously until `cancel()` is called.
    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let mut rx = self.tx.subscribe();
        while !*rx.borrow_and_update() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }
}

/// Sort entries directories-first, then case-insensitively by name.
pub(crate) fn sort_file_entries(entries: &mut [FileEntry]) {
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
            .then_with(|| a.name.cmp(&b.name))
    });
}
