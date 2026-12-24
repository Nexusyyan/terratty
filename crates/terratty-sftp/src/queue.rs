use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::{Notify, Semaphore, broadcast};
use uuid::Uuid;

use crate::client::{SftpClient, join_remote_path, split_remote_parent_and_name};
use crate::error::{SftpError, SftpResult};
use crate::local::{snapshot_local_target, stat_local_fingerprint};
use crate::model::{
    BatchId, BatchPreflightPreview, CancellationToken, ConflictResolution,
    DirectoryTransferFailure, DirectoryTransferReport, ExpectedTargetState, OverwritePolicy,
    PreflightTransferItem, RetryExecutionResult, RetryPreflightItem, RetryPreflightReport,
    SourceCheckStatus, TaskId, TransferAttemptRecord, TransferBatch, TransferDirection,
    TransferFailureKind, TransferJob, TransferProgress, TransferReceipt, TransferStatus,
    TransferTask, current_unix_secs, disambiguate_filename,
};

/// Default maximum number of concurrent file transfers per queue.
pub const DEFAULT_MAX_CONCURRENCY: usize = 3;
/// Default minimum interval between non-terminal progress broadcasts per job.
pub const DEFAULT_PROGRESS_THROTTLE: Duration = Duration::from_millis(100);
/// Maximum number of retained transfer batches per queue.
const MAX_RETAINED_BATCHES: usize = 30;

#[derive(Clone, Copy)]
struct BatchTaskLink {
    batch_id: BatchId,
    task_id: TaskId,
    attempt: u32,
}

struct JobRecord {
    job: TransferJob,
    cancel: CancellationToken,
    done_notify: Arc<Notify>,
    batch_link: Option<BatchTaskLink>,
}

/// Bounded-concurrency SFTP transfer queue with throttled progress updates,
/// per-job cancellation, multi-select batch tracking, conflict preview,
/// failed-item-only retry, and recursive directory transfer support.
#[derive(Clone)]
pub struct TransferQueue {
    client: Arc<RwLock<SftpClient>>,
    host_identity: Arc<RwLock<String>>,
    semaphore: Arc<Semaphore>,
    progress_throttle: Duration,
    jobs: Arc<Mutex<HashMap<Uuid, JobRecord>>>,
    batches: Arc<Mutex<Vec<TransferBatch>>>,
    batch_notify: Arc<Notify>,
    persistence_path: Arc<RwLock<Option<PathBuf>>>,
    persist_lock: Arc<Mutex<()>>,
    progress_tx: broadcast::Sender<TransferProgress>,
}

impl std::fmt::Debug for TransferQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let jobs_count = self.jobs.lock().map(|g| g.len()).unwrap_or(0);
        let batches_count = self.batches.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("TransferQueue")
            .field("jobs_count", &jobs_count)
            .field("batches_count", &batches_count)
            .field("progress_throttle", &self.progress_throttle)
            .finish()
    }
}

impl TransferQueue {
    /// Create a transfer queue with default concurrency (`3`) and 100ms progress throttling.
    pub fn new(client: SftpClient) -> Self {
        Self::with_options(client, DEFAULT_MAX_CONCURRENCY, DEFAULT_PROGRESS_THROTTLE)
    }

    /// Create a transfer queue with explicit concurrency and progress throttle interval.
    pub fn with_options(
        client: SftpClient,
        max_concurrency: usize,
        progress_throttle: Duration,
    ) -> Self {
        let (progress_tx, _) = broadcast::channel(256);
        Self {
            client: Arc::new(RwLock::new(client)),
            host_identity: Arc::new(RwLock::new(String::new())),
            semaphore: Arc::new(Semaphore::new(max_concurrency.max(1))),
            progress_throttle,
            jobs: Arc::new(Mutex::new(HashMap::new())),
            batches: Arc::new(Mutex::new(Vec::new())),
            batch_notify: Arc::new(Notify::new()),
            persistence_path: Arc::new(RwLock::new(None)),
            persist_lock: Arc::new(Mutex::new(())),
            progress_tx,
        }
    }

    /// Tag this queue with a stable host identity recorded on every [`TransferBatch`] and [`TransferTask`].
    pub fn with_host_identity(self, host_identity: impl Into<String>) -> Self {
        self.set_host_identity(host_identity);
        self
    }

    /// Update the stable host identity associated with this queue.
    pub fn set_host_identity(&self, host_identity: impl Into<String>) {
        if let Ok(mut guard) = self.host_identity.write() {
            *guard = host_identity.into();
        }
    }

    /// Return the current host identity associated with this queue.
    pub fn host_identity(&self) -> String {
        self.host_identity
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn ensure_host_identity_matches(&self, expected: &str) -> SftpResult<()> {
        let current_host = self.host_identity();
        if !expected.is_empty() && !current_host.is_empty() && expected != current_host {
            return Err(SftpError::HostMismatch {
                expected: expected.to_string(),
                actual: current_host,
            });
        }
        Ok(())
    }

    /// Rebind the underlying [`SftpClient`] after an SSH/SFTP connection recovers while
    /// preserving all tracked batches, completion receipts, and retryable failed tasks.
    pub fn rebind_client(&self, new_client: SftpClient) {
        if let Ok(mut guard) = self.client.write() {
            *guard = new_client;
        }
    }

    fn current_client(&self) -> SftpClient {
        self.client
            .read()
            .expect("sftp client lock poisoned")
            .clone()
    }

    /// Enable atomic JSON persistence of tracked transfer batches at `path` and load any existing records.
    pub fn enable_persistence(&self, path: impl Into<PathBuf>) -> SftpResult<usize> {
        let path = path.into();
        if let Ok(mut guard) = self.persistence_path.write() {
            *guard = Some(path.clone());
        }
        if path.exists() {
            self.load_batches_from_path(&path)
        } else {
            Ok(0)
        }
    }

    /// Persist all tracked batches atomically to `path` as JSON.
    ///
    /// Serialized behind `persist_lock` so concurrent worker completions always write
    /// monotonically newer snapshots and never overwrite completed receipts with stale state.
    pub fn save_batches_to_path(&self, path: &Path) -> SftpResult<()> {
        use std::io::Write;

        let _persist_guard = self
            .persist_lock
            .lock()
            .expect("batches persistence mutex poisoned");
        let snapshot = self.list_batches();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let encoded = serde_json::to_vec_pretty(&snapshot)?;
        let temp_path = path.with_extension(format!("tmp-{}", Uuid::new_v4().simple()));
        {
            let mut file = std::fs::File::create(&temp_path)?;
            file.write_all(&encoded)?;
            file.sync_data()?;
        }
        if let Err(err) = std::fs::rename(&temp_path, path) {
            let _ = std::fs::remove_file(&temp_path);
            return Err(SftpError::Io(err));
        }
        Ok(())
    }

    /// Load previously persisted transfer batches from `path`.
    ///
    /// Any task that was `Queued` or `Running` when persisted is normalized to `Failed`
    /// so it can be cleanly retried after restart while completed receipts remain intact.
    pub fn load_batches_from_path(&self, path: &Path) -> SftpResult<usize> {
        let _persist_guard = self
            .persist_lock
            .lock()
            .expect("batches persistence mutex poisoned");
        let bytes = std::fs::read(path)?;
        let mut loaded: Vec<TransferBatch> = serde_json::from_slice(&bytes)?;
        for batch in &mut loaded {
            for task in &mut batch.tasks {
                if !task.status.is_terminal() {
                    task.status =
                        TransferStatus::Failed("interrupted before transfer completed".to_string());
                    task.failure_kind = Some(TransferFailureKind::Transport);
                    task.active_job_id = None;
                }
            }
        }
        let count = loaded.len();
        let mut guard = self.batches.lock().expect("batches mutex poisoned");
        *guard = loaded;
        guard.truncate(MAX_RETAINED_BATCHES);
        Ok(count)
    }

    fn persist_batches_best_effort(&self) {
        let path = self.persistence_path.read().ok().and_then(|g| g.clone());
        if let Some(path) = path
            && let Err(err) = self.save_batches_to_path(&path)
        {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "failed to persist SFTP transfer batches"
            );
        }
    }

    /// Subscribe to throttled [`TransferProgress`] updates across all jobs.
    pub fn subscribe_progress(&self) -> broadcast::Receiver<TransferProgress> {
        self.progress_tx.subscribe()
    }

    /// Enqueue a single local-to-remote streaming file upload using [`OverwritePolicy::Overwrite`].
    pub fn enqueue_upload(
        &self,
        local_path: impl Into<PathBuf>,
        remote_path: impl Into<String>,
    ) -> SftpResult<Uuid> {
        self.enqueue_upload_with_policy(local_path, remote_path, OverwritePolicy::Overwrite)
    }

    /// Enqueue a single local-to-remote streaming file upload with an explicit [`OverwritePolicy`].
    pub fn enqueue_upload_with_policy(
        &self,
        local_path: impl Into<PathBuf>,
        remote_path: impl Into<String>,
        policy: OverwritePolicy,
    ) -> SftpResult<Uuid> {
        let local_path = local_path.into();
        let total_bytes = std::fs::metadata(&local_path).map(|m| m.len()).unwrap_or(0);
        Ok(self.spawn_job(
            TransferDirection::Upload,
            local_path,
            remote_path.into(),
            total_bytes,
            policy,
            ExpectedTargetState::Any,
            None,
        ))
    }

    /// Enqueue a single remote-to-local streaming file download using [`OverwritePolicy::Overwrite`].
    pub fn enqueue_download(
        &self,
        remote_path: impl Into<String>,
        local_path: impl Into<PathBuf>,
    ) -> SftpResult<Uuid> {
        self.enqueue_download_with_policy(remote_path, local_path, OverwritePolicy::Overwrite)
    }

    /// Enqueue a single remote-to-local streaming file download with an explicit [`OverwritePolicy`].
    pub fn enqueue_download_with_policy(
        &self,
        remote_path: impl Into<String>,
        local_path: impl Into<PathBuf>,
        policy: OverwritePolicy,
    ) -> SftpResult<Uuid> {
        Ok(self.spawn_job(
            TransferDirection::Download,
            local_path.into(),
            remote_path.into(),
            0,
            policy,
            ExpectedTargetState::Any,
            None,
        ))
    }

    /// Preflight a multi-select batch of local regular files prior to uploading into `remote_dir`.
    ///
    /// Captures each source file's version fingerprint, inspects destination collisions,
    /// proposes unique `KeepBoth` names, and defaults colliding items safely to `Skip`.
    pub async fn preflight_batch_upload(
        &self,
        local_files: &[PathBuf],
        remote_dir: &str,
    ) -> SftpResult<BatchPreflightPreview> {
        let client = self.current_client();
        let mut occupied: HashSet<String> = client
            .list_dir(remote_dir)
            .await
            .map(|entries| entries.into_iter().map(|e| e.name).collect())
            .unwrap_or_default();

        let mut items = Vec::with_capacity(local_files.len());
        for local_path in local_files {
            let meta = std::fs::metadata(local_path)?;
            if !meta.is_file() {
                return Err(SftpError::InvalidPath(format!(
                    "batch transfer only supports regular files: {}",
                    local_path.display()
                )));
            }
            let file_name = local_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    SftpError::InvalidPath(format!("missing filename for {}", local_path.display()))
                })?;
            let source_fingerprint = stat_local_fingerprint(local_path)?;
            let remote_path = join_remote_path(remote_dir, &file_name);
            let target_snapshot = client.snapshot_remote_target(&remote_path).await?;
            let has_conflict = target_snapshot.exists || occupied.contains(&file_name);

            let (resolution, keep_both_name) = if has_conflict {
                occupied.insert(file_name.clone());
                let candidate = disambiguate_filename(&file_name, &occupied, false);
                occupied.insert(candidate.clone());
                (ConflictResolution::Skip, Some(candidate))
            } else {
                occupied.insert(file_name.clone());
                (ConflictResolution::Transfer, None)
            };

            items.push(PreflightTransferItem {
                task_id: TaskId::new(),
                file_name,
                local_path: local_path.clone(),
                remote_path,
                source_fingerprint,
                target_snapshot,
                has_conflict,
                resolution,
                keep_both_name,
            });
        }

        Ok(BatchPreflightPreview {
            host_identity: self.host_identity(),
            direction: TransferDirection::Upload,
            items,
        })
    }

    /// Preflight a multi-select batch of remote regular files prior to downloading into `local_dir`.
    ///
    /// Captures each remote source file's version fingerprint, inspects local destination collisions,
    /// proposes unique `KeepBoth` names, and defaults colliding items safely to `Skip`.
    pub async fn preflight_batch_download(
        &self,
        remote_files: &[String],
        local_dir: &Path,
    ) -> SftpResult<BatchPreflightPreview> {
        let client = self.current_client();
        let mut occupied: HashSet<String> = std::fs::read_dir(local_dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();

        let case_insensitive = cfg!(windows);
        let mut items = Vec::with_capacity(remote_files.len());
        for remote_path in remote_files {
            let entry = client.stat(remote_path).await?;
            if entry.is_dir {
                return Err(SftpError::InvalidPath(format!(
                    "batch transfer only supports regular files: {remote_path}"
                )));
            }
            let file_name = entry.name.clone();
            let source_fingerprint = client.stat_fingerprint(remote_path).await?;
            let local_path = local_dir.join(&file_name);
            let target_snapshot = snapshot_local_target(&local_path)?;
            let name_taken = if case_insensitive {
                let lower = file_name.to_ascii_lowercase();
                occupied.iter().any(|x| x.to_ascii_lowercase() == lower)
            } else {
                occupied.contains(&file_name)
            };
            let has_conflict = target_snapshot.exists || name_taken;

            let (resolution, keep_both_name) = if has_conflict {
                occupied.insert(file_name.clone());
                let candidate = disambiguate_filename(&file_name, &occupied, case_insensitive);
                occupied.insert(candidate.clone());
                (ConflictResolution::Skip, Some(candidate))
            } else {
                occupied.insert(file_name.clone());
                (ConflictResolution::Transfer, None)
            };

            items.push(PreflightTransferItem {
                task_id: TaskId::new(),
                file_name,
                local_path,
                remote_path: remote_path.clone(),
                source_fingerprint,
                target_snapshot,
                has_conflict,
                resolution,
                keep_both_name,
            });
        }

        Ok(BatchPreflightPreview {
            host_identity: self.host_identity(),
            direction: TransferDirection::Download,
            items,
        })
    }

    /// Commit a confirmed [`BatchPreflightPreview`] into the queue as a single tracked [`TransferBatch`].
    ///
    /// Every selected item (transferred, replaced, kept-both, or skipped) is recorded under one
    /// stable [`BatchId`] with per-item [`TaskId`]s, source fingerprints, target drift guards,
    /// and traceable attempt history.
    pub fn enqueue_batch_from_preview(
        &self,
        preview: BatchPreflightPreview,
    ) -> SftpResult<BatchId> {
        self.ensure_host_identity_matches(&preview.host_identity)?;
        let batch_id = BatchId::new();
        let now = current_unix_secs();
        let host_identity = if preview.host_identity.is_empty() {
            self.host_identity()
        } else {
            preview.host_identity
        };

        struct PendingSpawn {
            task_id: TaskId,
            direction: TransferDirection,
            local_path: PathBuf,
            remote_path: String,
            total_bytes: u64,
            policy: OverwritePolicy,
            expected_target: ExpectedTargetState,
        }

        let mut tasks = Vec::with_capacity(preview.items.len());
        let mut to_spawn = Vec::new();

        for item in preview.items {
            let (resolved_local, resolved_remote) = match item.resolution {
                ConflictResolution::KeepBoth => {
                    let chosen_name = item.keep_both_name.clone().unwrap_or_else(|| {
                        disambiguate_filename(
                            &item.file_name,
                            &HashSet::from([item.file_name.clone()]),
                            matches!(preview.direction, TransferDirection::Download)
                                && cfg!(windows),
                        )
                    });
                    match preview.direction {
                        TransferDirection::Upload => {
                            let (parent, _) = split_remote_parent_and_name(&item.remote_path);
                            let new_remote = if parent.is_empty() {
                                chosen_name
                            } else {
                                join_remote_path(&parent, &chosen_name)
                            };
                            (item.local_path.clone(), new_remote)
                        }
                        TransferDirection::Download => {
                            let parent = item.local_path.parent().unwrap_or_else(|| Path::new("."));
                            (parent.join(chosen_name), item.remote_path.clone())
                        }
                    }
                }
                _ => (item.local_path.clone(), item.remote_path.clone()),
            };

            let status = if item.resolution == ConflictResolution::Skip {
                TransferStatus::Skipped
            } else {
                TransferStatus::Queued
            };

            if item.resolution != ConflictResolution::Skip {
                let (policy, expected_target) = match item.resolution {
                    ConflictResolution::Transfer | ConflictResolution::KeepBoth => (
                        OverwritePolicy::FailIfExists,
                        ExpectedTargetState::MustNotExist,
                    ),
                    ConflictResolution::Replace => {
                        let expected = if item.target_snapshot.exists {
                            match item.target_snapshot.fingerprint {
                                Some(fp) => ExpectedTargetState::MustMatch(fp),
                                None => ExpectedTargetState::MustNotExist,
                            }
                        } else {
                            ExpectedTargetState::MustNotExist
                        };
                        (OverwritePolicy::Overwrite, expected)
                    }
                    ConflictResolution::Skip => unreachable!(),
                };
                to_spawn.push(PendingSpawn {
                    task_id: item.task_id,
                    direction: preview.direction,
                    local_path: resolved_local.clone(),
                    remote_path: resolved_remote.clone(),
                    total_bytes: item.source_fingerprint.size,
                    policy,
                    expected_target,
                });
            }

            tasks.push(TransferTask {
                task_id: item.task_id,
                batch_id,
                host_identity: host_identity.clone(),
                direction: preview.direction,
                file_name: item.file_name,
                local_path: item.local_path,
                remote_path: item.remote_path,
                resolved_local_path: resolved_local,
                resolved_remote_path: resolved_remote,
                source_fingerprint: item.source_fingerprint,
                target_snapshot: item.target_snapshot,
                resolution: item.resolution,
                status,
                failure_kind: None,
                retry_count: 0,
                attempts: Vec::new(),
                receipt: None,
                active_job_id: None,
            });
        }

        {
            let mut guard = self.batches.lock().expect("batches mutex poisoned");
            guard.insert(
                0,
                TransferBatch {
                    batch_id,
                    host_identity,
                    direction: preview.direction,
                    created_unix: now,
                    tasks,
                },
            );
            guard.truncate(MAX_RETAINED_BATCHES);
        }

        for pending in to_spawn {
            let job_id = Uuid::new_v4();
            self.record_task_attempt_started(batch_id, pending.task_id, 1, job_id);
            self.spawn_job_with_id(
                job_id,
                pending.direction,
                pending.local_path,
                pending.remote_path,
                pending.total_bytes,
                pending.policy,
                pending.expected_target,
                Some(BatchTaskLink {
                    batch_id,
                    task_id: pending.task_id,
                    attempt: 1,
                }),
            );
        }

        self.persist_batches_best_effort();
        if self
            .batch(batch_id)
            .is_some_and(|batch| batch.is_all_terminal())
        {
            self.batch_notify.notify_waiters();
        }
        Ok(batch_id)
    }

    /// Inspect retryable failed/cancelled tasks in `batch_id` before re-submitting them.
    ///
    /// Never includes completed or skipped tasks. Re-checks every candidate's source file
    /// version fingerprint (flagging changed or missing sources) and current destination
    /// collision status.
    pub async fn preflight_retry_batch(
        &self,
        batch_id: BatchId,
        selected_tasks: Option<&[TaskId]>,
    ) -> SftpResult<RetryPreflightReport> {
        let batch = self
            .batch(batch_id)
            .ok_or(SftpError::BatchNotFound(batch_id))?;
        self.ensure_host_identity_matches(&batch.host_identity)?;

        let client = self.current_client();
        let selected_set: Option<HashSet<TaskId>> =
            selected_tasks.map(|ids| ids.iter().copied().collect());
        let candidates: Vec<TransferTask> = batch
            .tasks
            .into_iter()
            .filter(|task| {
                task.is_retryable()
                    && selected_set
                        .as_ref()
                        .is_none_or(|set| set.contains(&task.task_id))
            })
            .collect();

        let mut remote_dir_cache: HashMap<String, HashSet<String>> = HashMap::new();
        let mut local_dir_cache: HashMap<PathBuf, HashSet<String>> = HashMap::new();
        let mut items = Vec::with_capacity(candidates.len());

        for task in candidates {
            let source_status = match task.direction {
                TransferDirection::Upload => match stat_local_fingerprint(&task.local_path) {
                    Ok(current) => {
                        if task.source_fingerprint.matches(&current) {
                            SourceCheckStatus::Unchanged
                        } else {
                            SourceCheckStatus::Changed {
                                original: task.source_fingerprint,
                                current,
                            }
                        }
                    }
                    Err(err) => SourceCheckStatus::Missing {
                        error: err.to_string(),
                    },
                },
                TransferDirection::Download => {
                    match client.stat_fingerprint(&task.remote_path).await {
                        Ok(current) => {
                            if task.source_fingerprint.matches(&current) {
                                SourceCheckStatus::Unchanged
                            } else {
                                SourceCheckStatus::Changed {
                                    original: task.source_fingerprint,
                                    current,
                                }
                            }
                        }
                        Err(err) => SourceCheckStatus::Missing {
                            error: err.to_string(),
                        },
                    }
                }
            };

            let target_snapshot = match task.direction {
                TransferDirection::Upload => {
                    client
                        .snapshot_remote_target(&task.resolved_remote_path)
                        .await?
                }
                TransferDirection::Download => snapshot_local_target(&task.resolved_local_path)?,
            };

            let target_conflict = target_snapshot.exists;
            let (resolution, keep_both_name) = if target_conflict {
                let candidate = match task.direction {
                    TransferDirection::Upload => {
                        let (parent, name) =
                            split_remote_parent_and_name(&task.resolved_remote_path);
                        let dir_key = if parent.is_empty() {
                            ".".to_string()
                        } else {
                            parent
                        };
                        if !remote_dir_cache.contains_key(&dir_key) {
                            let names = client
                                .list_dir(&dir_key)
                                .await
                                .map(|entries| entries.into_iter().map(|e| e.name).collect())
                                .unwrap_or_default();
                            remote_dir_cache.insert(dir_key.clone(), names);
                        }
                        let occupied = remote_dir_cache.get_mut(&dir_key).expect("cached dir");
                        occupied.insert(name.clone());
                        let next_name = disambiguate_filename(&name, occupied, false);
                        occupied.insert(next_name.clone());
                        next_name
                    }
                    TransferDirection::Download => {
                        let parent = task
                            .resolved_local_path
                            .parent()
                            .unwrap_or_else(|| Path::new("."))
                            .to_path_buf();
                        let name = task
                            .resolved_local_path
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_else(|| task.file_name.clone());
                        let occupied = local_dir_cache.entry(parent.clone()).or_insert_with(|| {
                            std::fs::read_dir(&parent)
                                .map(|rd| {
                                    rd.filter_map(|e| e.ok())
                                        .map(|e| e.file_name().to_string_lossy().into_owned())
                                        .collect()
                                })
                                .unwrap_or_default()
                        });
                        occupied.insert(name.clone());
                        let next_name = disambiguate_filename(&name, occupied, cfg!(windows));
                        occupied.insert(next_name.clone());
                        next_name
                    }
                };
                (ConflictResolution::Skip, Some(candidate))
            } else {
                (ConflictResolution::Transfer, None)
            };

            items.push(RetryPreflightItem {
                task_id: task.task_id,
                file_name: task.file_name,
                local_path: task.local_path,
                remote_path: task.remote_path,
                source_status,
                target_snapshot,
                target_conflict,
                include: true,
                confirm_source_change: false,
                resolution,
                keep_both_name,
            });
        }

        Ok(RetryPreflightReport {
            batch_id,
            host_identity: batch.host_identity,
            direction: batch.direction,
            items,
        })
    }

    /// Execute retries for failed items from a verified [`RetryPreflightReport`] inside the same batch.
    ///
    /// Enforces explicit confirmation for any changed source file, restarts failed items from byte 0,
    /// increments per-task `retry_count` and `attempts`, and guarantees completed tasks keep their
    /// original receipts and are never rewritten.
    pub fn execute_retry_batch(
        &self,
        report: RetryPreflightReport,
    ) -> SftpResult<RetryExecutionResult> {
        self.ensure_host_identity_matches(&report.host_identity)?;

        // Validate all included retry items before mutating batch state or spawning any job.
        for item in &report.items {
            if !item.include || item.resolution == ConflictResolution::Skip {
                continue;
            }
            match &item.source_status {
                SourceCheckStatus::Unchanged => {}
                SourceCheckStatus::Changed { original, current } => {
                    if !item.confirm_source_change {
                        let path = match report.direction {
                            TransferDirection::Upload => item.local_path.display().to_string(),
                            TransferDirection::Download => item.remote_path.clone(),
                        };
                        return Err(SftpError::SourceChangedConfirmationRequired {
                            task_id: item.task_id,
                            path,
                            original: *original,
                            current: *current,
                        });
                    }
                }
                SourceCheckStatus::Missing { error } => {
                    return Err(SftpError::InvalidPath(format!(
                        "cannot retry '{}' because source file is unavailable: {error}",
                        item.file_name
                    )));
                }
            }
        }

        struct PendingRetry {
            task_id: TaskId,
            attempt: u32,
            direction: TransferDirection,
            local_path: PathBuf,
            remote_path: String,
            total_bytes: u64,
            policy: OverwritePolicy,
            expected_target: ExpectedTargetState,
        }

        let mut pending_retries = Vec::new();
        let mut skipped_task_ids = Vec::new();

        {
            let mut guard = self.batches.lock().expect("batches mutex poisoned");
            let batch = guard
                .iter_mut()
                .find(|b| b.batch_id == report.batch_id)
                .ok_or(SftpError::BatchNotFound(report.batch_id))?;

            for item in report.items {
                if !item.include || item.resolution == ConflictResolution::Skip {
                    skipped_task_ids.push(item.task_id);
                    continue;
                }
                let Some(task) = batch.tasks.iter_mut().find(|t| t.task_id == item.task_id) else {
                    return Err(SftpError::TaskNotFound(item.task_id));
                };
                // Never rewrite or re-enqueue a task that already succeeded with a receipt.
                if !task.is_retryable() {
                    skipped_task_ids.push(item.task_id);
                    continue;
                }

                if let SourceCheckStatus::Changed { current, .. } = item.source_status {
                    task.source_fingerprint = current;
                }
                task.target_snapshot = item.target_snapshot.clone();
                task.resolution = item.resolution;

                if item.resolution == ConflictResolution::KeepBoth {
                    let chosen_name = item.keep_both_name.clone().unwrap_or_else(|| {
                        disambiguate_filename(
                            &task.file_name,
                            &HashSet::from([task.file_name.clone()]),
                            matches!(task.direction, TransferDirection::Download) && cfg!(windows),
                        )
                    });
                    match task.direction {
                        TransferDirection::Upload => {
                            let (parent, _) =
                                split_remote_parent_and_name(&task.resolved_remote_path);
                            task.resolved_remote_path = if parent.is_empty() {
                                chosen_name
                            } else {
                                join_remote_path(&parent, &chosen_name)
                            };
                        }
                        TransferDirection::Download => {
                            let parent = task
                                .resolved_local_path
                                .parent()
                                .unwrap_or_else(|| Path::new("."));
                            task.resolved_local_path = parent.join(chosen_name);
                        }
                    }
                }

                let (policy, expected_target) = match item.resolution {
                    ConflictResolution::Transfer | ConflictResolution::KeepBoth => (
                        OverwritePolicy::FailIfExists,
                        ExpectedTargetState::MustNotExist,
                    ),
                    ConflictResolution::Replace => {
                        let expected = if item.target_snapshot.exists {
                            match item.target_snapshot.fingerprint {
                                Some(fp) => ExpectedTargetState::MustMatch(fp),
                                None => ExpectedTargetState::MustNotExist,
                            }
                        } else {
                            ExpectedTargetState::MustNotExist
                        };
                        (OverwritePolicy::Overwrite, expected)
                    }
                    ConflictResolution::Skip => unreachable!(),
                };

                task.retry_count = task.retry_count.saturating_add(1);
                let attempt = (task.attempts.len() as u32).saturating_add(1);
                task.status = TransferStatus::Queued;
                task.failure_kind = None;

                pending_retries.push(PendingRetry {
                    task_id: task.task_id,
                    attempt,
                    direction: task.direction,
                    local_path: task.resolved_local_path.clone(),
                    remote_path: task.resolved_remote_path.clone(),
                    total_bytes: task.source_fingerprint.size,
                    policy,
                    expected_target,
                });
            }
        }

        let mut enqueued_task_ids = Vec::with_capacity(pending_retries.len());
        let mut enqueued_job_ids = Vec::with_capacity(pending_retries.len());

        for retry in pending_retries {
            let job_id = Uuid::new_v4();
            self.record_task_attempt_started(report.batch_id, retry.task_id, retry.attempt, job_id);
            self.spawn_job_with_id(
                job_id,
                retry.direction,
                retry.local_path,
                retry.remote_path,
                retry.total_bytes,
                retry.policy,
                retry.expected_target,
                Some(BatchTaskLink {
                    batch_id: report.batch_id,
                    task_id: retry.task_id,
                    attempt: retry.attempt,
                }),
            );
            enqueued_task_ids.push(retry.task_id);
            enqueued_job_ids.push(job_id);
        }

        self.persist_batches_best_effort();
        Ok(RetryExecutionResult {
            batch_id: report.batch_id,
            enqueued_task_ids,
            enqueued_job_ids,
            skipped_task_ids,
        })
    }

    /// Retry a single failed task under an explicit Save-As sibling filename (for example after
    /// `SafeReplaceUnsupported` when the remote server cannot safely overwrite an existing target).
    pub async fn retry_task_save_as(
        &self,
        batch_id: BatchId,
        task_id: TaskId,
        new_file_name: &str,
    ) -> SftpResult<Uuid> {
        let trimmed = new_file_name.trim();
        if trimmed.is_empty()
            || trimmed == "."
            || trimmed == ".."
            || trimmed.contains('/')
            || trimmed.contains('\\')
        {
            return Err(SftpError::InvalidPath(format!(
                "invalid save-as filename: '{new_file_name}'"
            )));
        }

        let batch = self
            .batch(batch_id)
            .ok_or(SftpError::BatchNotFound(batch_id))?;
        self.ensure_host_identity_matches(&batch.host_identity)?;
        let task = batch
            .tasks
            .into_iter()
            .find(|t| t.task_id == task_id)
            .ok_or(SftpError::TaskNotFound(task_id))?;
        if !task.is_retryable() {
            return Err(SftpError::InvalidPath(format!(
                "task {task_id} is not in a retryable failed state"
            )));
        }

        let client = self.current_client();
        let (new_local, new_remote) = match task.direction {
            TransferDirection::Upload => {
                let (parent, _) = split_remote_parent_and_name(&task.remote_path);
                let dst = if parent.is_empty() {
                    trimmed.to_string()
                } else {
                    join_remote_path(&parent, trimmed)
                };
                let snap = client.snapshot_remote_target(&dst).await?;
                if snap.exists {
                    return Err(SftpError::AlreadyExists { path: dst });
                }
                (task.local_path.clone(), dst)
            }
            TransferDirection::Download => {
                let parent = task.local_path.parent().unwrap_or_else(|| Path::new("."));
                let dst = parent.join(trimmed);
                let snap = snapshot_local_target(&dst)?;
                if snap.exists {
                    return Err(SftpError::AlreadyExists {
                        path: dst.display().to_string(),
                    });
                }
                (dst, task.remote_path.clone())
            }
        };

        let attempt = {
            let mut guard = self.batches.lock().expect("batches mutex poisoned");
            let batch = guard
                .iter_mut()
                .find(|b| b.batch_id == batch_id)
                .ok_or(SftpError::BatchNotFound(batch_id))?;
            let entry = batch
                .tasks
                .iter_mut()
                .find(|t| t.task_id == task_id)
                .ok_or(SftpError::TaskNotFound(task_id))?;
            entry.resolved_local_path = new_local.clone();
            entry.resolved_remote_path = new_remote.clone();
            entry.resolution = ConflictResolution::KeepBoth;
            entry.target_snapshot = crate::model::TargetSnapshot::absent();
            entry.retry_count = entry.retry_count.saturating_add(1);
            entry.status = TransferStatus::Queued;
            entry.failure_kind = None;
            (entry.attempts.len() as u32).saturating_add(1)
        };

        let job_id = Uuid::new_v4();
        self.record_task_attempt_started(batch_id, task_id, attempt, job_id);
        self.spawn_job_with_id(
            job_id,
            task.direction,
            new_local,
            new_remote,
            task.source_fingerprint.size,
            OverwritePolicy::FailIfExists,
            ExpectedTargetState::MustNotExist,
            Some(BatchTaskLink {
                batch_id,
                task_id,
                attempt,
            }),
        );
        self.persist_batches_best_effort();
        Ok(job_id)
    }

    /// Return a snapshot of a single tracked [`TransferBatch`].
    pub fn batch(&self, batch_id: BatchId) -> Option<TransferBatch> {
        self.batches
            .lock()
            .ok()
            .and_then(|g| g.iter().find(|b| b.batch_id == batch_id).cloned())
    }

    /// Return snapshots of all tracked [`TransferBatch`]es (most recent first).
    pub fn list_batches(&self) -> Vec<TransferBatch> {
        self.batches.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Cancel all queued or running jobs belonging to `batch_id`.
    pub fn cancel_batch(&self, batch_id: BatchId) {
        let job_ids: Vec<Uuid> = self
            .batch(batch_id)
            .map(|b| {
                b.tasks
                    .into_iter()
                    .filter_map(|t| t.active_job_id)
                    .collect()
            })
            .unwrap_or_default();
        for job_id in job_ids {
            self.cancel_job(job_id);
        }
    }

    /// Await until every task in `batch_id` has reached a terminal status.
    pub async fn wait_batch(&self, batch_id: BatchId) -> SftpResult<TransferBatch> {
        loop {
            let notified = self.batch_notify.notified();
            tokio::pin!(notified);
            {
                let guard = self.batches.lock().expect("batches mutex poisoned");
                let batch = guard
                    .iter()
                    .find(|b| b.batch_id == batch_id)
                    .ok_or(SftpError::BatchNotFound(batch_id))?;
                if batch.is_all_terminal() {
                    return Ok(batch.clone());
                }
                notified.as_mut().enable();
            }
            notified.await;
        }
    }

    /// Recursively upload a local directory, creating remote subdirectories, enqueuing all
    /// accessible files, and retaining every subpath error in a [`DirectoryTransferReport`].
    pub async fn enqueue_upload_dir(
        &self,
        local_dir: impl AsRef<Path>,
        remote_dir: &str,
    ) -> DirectoryTransferReport {
        self.enqueue_upload_dir_with_policy(local_dir, remote_dir, OverwritePolicy::Overwrite)
            .await
    }

    /// Recursively upload a local directory with an explicit [`OverwritePolicy`], returning
    /// the aggregate [`DirectoryTransferReport`] including partial-success failures.
    pub async fn enqueue_upload_dir_with_policy(
        &self,
        local_dir: impl AsRef<Path>,
        remote_dir: &str,
        policy: OverwritePolicy,
    ) -> DirectoryTransferReport {
        let local_dir = local_dir.as_ref();
        let mut report = DirectoryTransferReport::new(
            TransferDirection::Upload,
            local_dir.display().to_string(),
            remote_dir.to_string(),
        );
        if let Err(err) = self.current_client().mkdir_all(remote_dir).await {
            report.failures.push(DirectoryTransferFailure {
                path: remote_dir.to_string(),
                error: err.to_string(),
            });
            return report;
        }
        self.walk_upload_dir(local_dir, remote_dir, policy, &mut report)
            .await;
        report
    }

    fn walk_upload_dir<'a>(
        &'a self,
        local_dir: &'a Path,
        remote_dir: &'a str,
        policy: OverwritePolicy,
        report: &'a mut DirectoryTransferReport,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            let read_dir = match std::fs::read_dir(local_dir) {
                Ok(rd) => rd,
                Err(err) => {
                    report.failures.push(DirectoryTransferFailure {
                        path: local_dir.display().to_string(),
                        error: err.to_string(),
                    });
                    return;
                }
            };

            let mut subdirs = Vec::new();
            let mut files = Vec::new();

            for entry_res in read_dir {
                let entry = match entry_res {
                    Ok(entry) => entry,
                    Err(err) => {
                        report.failures.push(DirectoryTransferFailure {
                            path: local_dir.display().to_string(),
                            error: err.to_string(),
                        });
                        continue;
                    }
                };
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                let remote_child = join_remote_path(remote_dir, &name);
                let meta = match std::fs::symlink_metadata(&path) {
                    Ok(meta) => meta,
                    Err(err) => {
                        report.failures.push(DirectoryTransferFailure {
                            path: path.display().to_string(),
                            error: err.to_string(),
                        });
                        continue;
                    }
                };
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    subdirs.push((path, remote_child));
                } else if meta.is_file() {
                    files.push((path, remote_child));
                }
            }

            files.sort_by(|a, b| a.0.cmp(&b.0));
            subdirs.sort_by(|a, b| a.0.cmp(&b.0));

            for (path, remote_child) in files {
                match self.enqueue_upload_with_policy(&path, remote_child, policy) {
                    Ok(id) => report.enqueued_job_ids.push(id),
                    Err(err) => report.failures.push(DirectoryTransferFailure {
                        path: path.display().to_string(),
                        error: err.to_string(),
                    }),
                }
            }

            for (sub_local, sub_remote) in subdirs {
                if let Err(err) = self.current_client().mkdir_all(&sub_remote).await {
                    report.failures.push(DirectoryTransferFailure {
                        path: sub_remote,
                        error: err.to_string(),
                    });
                    continue;
                }
                self.walk_upload_dir(&sub_local, &sub_remote, policy, report)
                    .await;
            }
        })
    }

    /// Recursively download a remote directory, creating local subdirectories, enqueuing all
    /// accessible files, and retaining every subpath error in a [`DirectoryTransferReport`].
    pub async fn enqueue_download_dir(
        &self,
        remote_dir: &str,
        local_dir: impl AsRef<Path>,
    ) -> DirectoryTransferReport {
        self.enqueue_download_dir_with_policy(remote_dir, local_dir, OverwritePolicy::Overwrite)
            .await
    }

    /// Recursively download a remote directory with an explicit [`OverwritePolicy`], returning
    /// the aggregate [`DirectoryTransferReport`] including partial-success failures.
    pub async fn enqueue_download_dir_with_policy(
        &self,
        remote_dir: &str,
        local_dir: impl AsRef<Path>,
        policy: OverwritePolicy,
    ) -> DirectoryTransferReport {
        let local_dir = local_dir.as_ref();
        let mut report = DirectoryTransferReport::new(
            TransferDirection::Download,
            remote_dir.to_string(),
            local_dir.display().to_string(),
        );
        if let Err(err) = tokio::fs::create_dir_all(local_dir).await {
            report.failures.push(DirectoryTransferFailure {
                path: local_dir.display().to_string(),
                error: err.to_string(),
            });
            return report;
        }
        self.walk_download_dir(remote_dir, local_dir, policy, &mut report)
            .await;
        report
    }

    fn walk_download_dir<'a>(
        &'a self,
        remote_dir: &'a str,
        local_dir: &'a Path,
        policy: OverwritePolicy,
        report: &'a mut DirectoryTransferReport,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            let entries = match self.current_client().list_dir(remote_dir).await {
                Ok(entries) => entries,
                Err(err) => {
                    report.failures.push(DirectoryTransferFailure {
                        path: remote_dir.to_string(),
                        error: err.to_string(),
                    });
                    return;
                }
            };
            for entry in entries {
                let local_child = local_dir.join(&entry.name);
                if entry.is_dir && !entry.is_symlink {
                    if let Err(err) = tokio::fs::create_dir_all(&local_child).await {
                        report.failures.push(DirectoryTransferFailure {
                            path: entry.path,
                            error: err.to_string(),
                        });
                        continue;
                    }
                    self.walk_download_dir(&entry.path, &local_child, policy, report)
                        .await;
                } else if !entry.is_symlink {
                    let id = self.spawn_job(
                        TransferDirection::Download,
                        local_child,
                        entry.path,
                        entry.size,
                        policy,
                        ExpectedTargetState::Any,
                        None,
                    );
                    report.enqueued_job_ids.push(id);
                }
            }
        })
    }

    /// Cancel a single queued or running transfer job.
    pub fn cancel_job(&self, job_id: Uuid) -> bool {
        let mut cancelled_link: Option<BatchTaskLink> = None;
        let found = {
            let Ok(mut guard) = self.jobs.lock() else {
                return false;
            };
            if let Some(record) = guard.get_mut(&job_id) {
                record.cancel.cancel();
                if matches!(record.job.status, TransferStatus::Queued) {
                    record.job.status = TransferStatus::Cancelled;
                    let progress = snapshot_progress(&record.job, 0.0);
                    let _ = self.progress_tx.send(progress);
                    record.done_notify.notify_waiters();
                    cancelled_link = record.batch_link;
                }
                true
            } else {
                false
            }
        };
        if let Some(link) = cancelled_link {
            self.record_task_finished(
                link,
                job_id,
                TransferStatus::Cancelled,
                Some(TransferFailureKind::Cancelled),
                0,
            );
        }
        found
    }

    /// Cancel all non-terminal transfer jobs in the queue.
    pub fn cancel_all(&self) {
        let ids: Vec<Uuid> = self
            .jobs
            .lock()
            .map(|g| g.keys().copied().collect())
            .unwrap_or_default();
        for id in ids {
            self.cancel_job(id);
        }
    }

    /// Return a snapshot of a single job's current state.
    pub fn job(&self, job_id: Uuid) -> Option<TransferJob> {
        self.jobs
            .lock()
            .ok()
            .and_then(|g| g.get(&job_id).map(|r| r.job.clone()))
    }

    /// Return snapshots of all tracked jobs.
    pub fn list_jobs(&self) -> Vec<TransferJob> {
        self.jobs
            .lock()
            .map(|g| g.values().map(|r| r.job.clone()).collect())
            .unwrap_or_default()
    }

    /// Await until `job_id` reaches a terminal status (`Completed`, `Cancelled`, or `Failed`).
    pub async fn wait_job(&self, job_id: Uuid) -> SftpResult<TransferJob> {
        loop {
            let notify = {
                let guard = self.jobs.lock().expect("jobs mutex poisoned");
                let record = guard.get(&job_id).ok_or(SftpError::JobNotFound(job_id))?;
                if record.job.status.is_terminal() {
                    return Ok(record.job.clone());
                }
                Arc::clone(&record.done_notify)
            };
            notify.notified().await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_job(
        &self,
        direction: TransferDirection,
        local_path: PathBuf,
        remote_path: String,
        total_bytes: u64,
        policy: OverwritePolicy,
        expected_target: ExpectedTargetState,
        batch_link: Option<BatchTaskLink>,
    ) -> Uuid {
        let id = Uuid::new_v4();
        self.spawn_job_with_id(
            id,
            direction,
            local_path,
            remote_path,
            total_bytes,
            policy,
            expected_target,
            batch_link,
        );
        id
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_job_with_id(
        &self,
        id: Uuid,
        direction: TransferDirection,
        local_path: PathBuf,
        remote_path: String,
        total_bytes: u64,
        policy: OverwritePolicy,
        expected_target: ExpectedTargetState,
        batch_link: Option<BatchTaskLink>,
    ) {
        let cancel = CancellationToken::new();
        let done_notify = Arc::new(Notify::new());

        let job = TransferJob {
            id,
            direction,
            local_path: local_path.clone(),
            remote_path: remote_path.clone(),
            total_bytes,
            transferred_bytes: 0,
            status: TransferStatus::Queued,
        };

        let initial_progress = snapshot_progress(&job, 0.0);
        {
            let mut guard = self.jobs.lock().expect("jobs mutex poisoned");
            guard.insert(
                id,
                JobRecord {
                    job,
                    cancel: cancel.clone(),
                    done_notify: Arc::clone(&done_notify),
                    batch_link,
                },
            );
        }
        let _ = self.progress_tx.send(initial_progress);

        let queue = self.clone();
        tokio::spawn(async move {
            let permit = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    queue.finish_job(
                        id,
                        TransferStatus::Cancelled,
                        Some(TransferFailureKind::Cancelled),
                        None,
                        0.0,
                    );
                    return;
                }
                res = Arc::clone(&queue.semaphore).acquire_owned() => {
                    match res {
                        Ok(p) => p,
                        Err(_) => {
                            queue.finish_job(
                                id,
                                TransferStatus::Failed("transfer queue closed".to_string()),
                                Some(TransferFailureKind::Transport),
                                None,
                                0.0,
                            );
                            return;
                        }
                    }
                }
            };

            if cancel.is_cancelled() {
                drop(permit);
                queue.finish_job(
                    id,
                    TransferStatus::Cancelled,
                    Some(TransferFailureKind::Cancelled),
                    None,
                    0.0,
                );
                return;
            }

            queue.update_job_running(id);

            let started = Instant::now();
            let mut last_emit = Instant::now()
                .checked_sub(queue.progress_throttle)
                .unwrap_or(started);
            let throttle = queue.progress_throttle;
            let jobs_ref = Arc::clone(&queue.jobs);
            let progress_tx = queue.progress_tx.clone();

            let mut on_progress = move |transferred: u64, total: u64| {
                let now = Instant::now();
                let should_emit = now.duration_since(last_emit) >= throttle
                    || (total > 0 && transferred >= total);
                if let Ok(mut guard) = jobs_ref.lock()
                    && let Some(rec) = guard.get_mut(&id)
                {
                    rec.job.transferred_bytes = transferred;
                    if total > 0 {
                        rec.job.total_bytes = total;
                    }
                    if should_emit {
                        last_emit = now;
                        let elapsed = started.elapsed().as_secs_f64().max(0.001);
                        let bps = transferred as f64 / elapsed;
                        let _ = progress_tx.send(snapshot_progress(&rec.job, bps));
                    }
                }
            };

            let client = queue.current_client();
            let result = match direction {
                TransferDirection::Upload => {
                    client
                        .upload_file_guarded(
                            &local_path,
                            &remote_path,
                            policy,
                            &expected_target,
                            &cancel,
                            &mut on_progress,
                        )
                        .await
                }
                TransferDirection::Download => {
                    client
                        .download_file_guarded(
                            &remote_path,
                            &local_path,
                            policy,
                            &expected_target,
                            &cancel,
                            &mut on_progress,
                        )
                        .await
                }
            };

            drop(permit);

            let elapsed = started.elapsed().as_secs_f64().max(0.001);
            match result {
                Ok(bytes) => {
                    queue.finish_job(
                        id,
                        TransferStatus::Completed,
                        None,
                        Some(bytes),
                        bytes as f64 / elapsed,
                    );
                }
                Err(SftpError::Cancelled) => {
                    queue.finish_job(
                        id,
                        TransferStatus::Cancelled,
                        Some(TransferFailureKind::Cancelled),
                        None,
                        0.0,
                    );
                }
                Err(err) => {
                    let failure_kind = classify_sftp_error(&err);
                    queue.finish_job(
                        id,
                        TransferStatus::Failed(err.to_string()),
                        Some(failure_kind),
                        None,
                        0.0,
                    );
                }
            }
        });
    }

    fn record_task_attempt_started(
        &self,
        batch_id: BatchId,
        task_id: TaskId,
        attempt: u32,
        job_id: Uuid,
    ) {
        if let Ok(mut guard) = self.batches.lock()
            && let Some(batch) = guard.iter_mut().find(|b| b.batch_id == batch_id)
            && let Some(task) = batch.tasks.iter_mut().find(|t| t.task_id == task_id)
        {
            task.active_job_id = Some(job_id);
            task.attempts.push(TransferAttemptRecord {
                attempt,
                job_id,
                started_unix: current_unix_secs(),
                finished_unix: None,
                bytes_transferred: 0,
                status: TransferStatus::Queued,
                failure_kind: None,
            });
        }
    }

    fn record_task_running(&self, link: BatchTaskLink, job_id: Uuid) {
        if let Ok(mut guard) = self.batches.lock()
            && let Some(batch) = guard.iter_mut().find(|b| b.batch_id == link.batch_id)
            && let Some(task) = batch.tasks.iter_mut().find(|t| t.task_id == link.task_id)
        {
            if let Some(att) = task.attempts.iter_mut().find(|a| a.job_id == job_id)
                && !att.status.is_terminal()
            {
                att.status = TransferStatus::Running;
            }
            if task.active_job_id == Some(job_id) {
                task.status = TransferStatus::Running;
            }
        }
    }

    fn record_task_finished(
        &self,
        link: BatchTaskLink,
        job_id: Uuid,
        status: TransferStatus,
        failure_kind: Option<TransferFailureKind>,
        bytes_transferred: u64,
    ) {
        let now = current_unix_secs();
        let mut updated = false;
        if let Ok(mut guard) = self.batches.lock()
            && let Some(batch) = guard.iter_mut().find(|b| b.batch_id == link.batch_id)
            && let Some(task) = batch.tasks.iter_mut().find(|t| t.task_id == link.task_id)
        {
            if let Some(att) = task.attempts.iter_mut().find(|a| a.job_id == job_id)
                && !att.status.is_terminal()
            {
                att.finished_unix = Some(now);
                att.bytes_transferred = bytes_transferred;
                att.status = status.clone();
                att.failure_kind = failure_kind.clone();
                updated = true;
            }
            // Only the currently active job attempt may update task-level state.
            // A stale worker exiting after a queued cancel + immediate retry must never
            // overwrite the newer attempt's Queued/Running/Completed state.
            if task.active_job_id == Some(job_id) {
                task.active_job_id = None;
                if task.receipt.is_none() {
                    task.status = status.clone();
                    task.failure_kind = failure_kind;
                    if matches!(status, TransferStatus::Completed) {
                        task.receipt = Some(TransferReceipt {
                            attempt: link.attempt,
                            job_id,
                            final_local_path: task.resolved_local_path.clone(),
                            final_remote_path: task.resolved_remote_path.clone(),
                            bytes_transferred,
                            completed_unix: now,
                        });
                    }
                }
                updated = true;
            }
        }
        if updated {
            self.persist_batches_best_effort();
            self.batch_notify.notify_waiters();
        }
    }

    fn update_job_running(&self, job_id: Uuid) {
        let link = {
            let Ok(mut guard) = self.jobs.lock() else {
                return;
            };
            if let Some(rec) = guard.get_mut(&job_id) {
                if rec.job.status.is_terminal() {
                    return;
                }
                rec.job.status = TransferStatus::Running;
                let _ = self.progress_tx.send(snapshot_progress(&rec.job, 0.0));
                rec.batch_link
            } else {
                None
            }
        };
        if let Some(link) = link {
            self.record_task_running(link, job_id);
        }
    }

    fn finish_job(
        &self,
        job_id: Uuid,
        status: TransferStatus,
        failure_kind: Option<TransferFailureKind>,
        final_bytes: Option<u64>,
        bytes_per_sec: f64,
    ) {
        let (link, bytes_done) = {
            let Ok(mut guard) = self.jobs.lock() else {
                return;
            };
            if let Some(rec) = guard.get_mut(&job_id) {
                if rec.job.status.is_terminal() {
                    return;
                }
                if let Some(bytes) = final_bytes {
                    rec.job.transferred_bytes = bytes;
                    if rec.job.total_bytes < bytes {
                        rec.job.total_bytes = bytes;
                    }
                }
                rec.job.status = status.clone();
                let _ = self
                    .progress_tx
                    .send(snapshot_progress(&rec.job, bytes_per_sec));
                rec.done_notify.notify_waiters();
                (rec.batch_link, rec.job.transferred_bytes)
            } else {
                (None, 0)
            }
        };
        if let Some(link) = link {
            self.record_task_finished(link, job_id, status, failure_kind, bytes_done);
        }
    }
}

fn classify_sftp_error(err: &SftpError) -> TransferFailureKind {
    match err {
        SftpError::Cancelled => TransferFailureKind::Cancelled,
        SftpError::TargetChangedAfterPreview {
            path,
            expected,
            actual,
        } => TransferFailureKind::TargetChanged {
            path: path.clone(),
            expected: *expected,
            actual: *actual,
        },
        SftpError::SafeReplaceUnsupported {
            path,
            suggested_save_as,
            ..
        } => TransferFailureKind::SafeReplaceUnsupported {
            path: path.clone(),
            suggested_save_as: suggested_save_as.clone(),
        },
        _ => TransferFailureKind::Transport,
    }
}

fn snapshot_progress(job: &TransferJob, bytes_per_sec: f64) -> TransferProgress {
    TransferProgress {
        job_id: job.id,
        direction: job.direction,
        local_path: job.local_path.clone(),
        remote_path: job.remote_path.clone(),
        transferred_bytes: job.transferred_bytes,
        total_bytes: job.total_bytes,
        bytes_per_sec,
        status: job.status.clone(),
    }
}
