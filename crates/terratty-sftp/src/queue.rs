use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{Notify, Semaphore, broadcast};
use uuid::Uuid;

use crate::client::{SftpClient, join_remote_path};
use crate::error::{SftpError, SftpResult};
use crate::model::{
    CancellationToken, TransferDirection, TransferJob, TransferProgress, TransferStatus,
};

/// Default maximum number of concurrent file transfers per queue.
pub const DEFAULT_MAX_CONCURRENCY: usize = 3;
/// Default minimum interval between non-terminal progress broadcasts per job.
pub const DEFAULT_PROGRESS_THROTTLE: Duration = Duration::from_millis(100);

struct JobRecord {
    job: TransferJob,
    cancel: CancellationToken,
    done_notify: Arc<Notify>,
}

/// Bounded-concurrency SFTP transfer queue with throttled progress updates,
/// per-job cancellation, and recursive directory transfer support.
#[derive(Clone)]
pub struct TransferQueue {
    client: SftpClient,
    semaphore: Arc<Semaphore>,
    progress_throttle: Duration,
    jobs: Arc<Mutex<HashMap<Uuid, JobRecord>>>,
    progress_tx: broadcast::Sender<TransferProgress>,
}

impl std::fmt::Debug for TransferQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.jobs.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("TransferQueue")
            .field("jobs_count", &count)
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
            client,
            semaphore: Arc::new(Semaphore::new(max_concurrency.max(1))),
            progress_throttle,
            jobs: Arc::new(Mutex::new(HashMap::new())),
            progress_tx,
        }
    }

    /// Subscribe to throttled [`TransferProgress`] updates across all jobs.
    pub fn subscribe_progress(&self) -> broadcast::Receiver<TransferProgress> {
        self.progress_tx.subscribe()
    }

    /// Enqueue a single local-to-remote streaming file upload.
    pub fn enqueue_upload(
        &self,
        local_path: impl Into<PathBuf>,
        remote_path: impl Into<String>,
    ) -> SftpResult<Uuid> {
        let local_path = local_path.into();
        let total_bytes = std::fs::metadata(&local_path).map(|m| m.len()).unwrap_or(0);
        Ok(self.spawn_job(
            TransferDirection::Upload,
            local_path,
            remote_path.into(),
            total_bytes,
        ))
    }

    /// Enqueue a single remote-to-local streaming file download.
    pub fn enqueue_download(
        &self,
        remote_path: impl Into<String>,
        local_path: impl Into<PathBuf>,
    ) -> SftpResult<Uuid> {
        Ok(self.spawn_job(
            TransferDirection::Download,
            local_path.into(),
            remote_path.into(),
            0,
        ))
    }

    /// Recursively upload a local directory, creating remote subdirectories and enqueuing all files.
    pub async fn enqueue_upload_dir(
        &self,
        local_dir: impl AsRef<Path>,
        remote_dir: &str,
    ) -> SftpResult<Vec<Uuid>> {
        let local_dir = local_dir.as_ref();
        self.client.mkdir_all(remote_dir).await?;
        let mut job_ids = Vec::new();
        self.walk_upload_dir(local_dir, remote_dir, &mut job_ids)
            .await?;
        Ok(job_ids)
    }

    fn walk_upload_dir<'a>(
        &'a self,
        local_dir: &'a Path,
        remote_dir: &'a str,
        job_ids: &'a mut Vec<Uuid>,
    ) -> Pin<Box<dyn Future<Output = SftpResult<()>> + Send + 'a>> {
        Box::pin(async move {
            let mut subdirs = Vec::new();
            let mut files = Vec::new();

            for entry in std::fs::read_dir(local_dir)? {
                let entry = entry?;
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                let remote_child = join_remote_path(remote_dir, &name);
                let meta = std::fs::symlink_metadata(&path)?;
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    subdirs.push((path, remote_child));
                } else if meta.is_file() {
                    files.push((path, remote_child));
                }
            }

            for (path, remote_child) in files {
                let id = self.enqueue_upload(path, remote_child)?;
                job_ids.push(id);
            }

            for (sub_local, sub_remote) in subdirs {
                self.client.mkdir_all(&sub_remote).await?;
                self.walk_upload_dir(&sub_local, &sub_remote, job_ids)
                    .await?;
            }

            Ok(())
        })
    }

    /// Recursively download a remote directory, creating local subdirectories and enqueuing all files.
    pub async fn enqueue_download_dir(
        &self,
        remote_dir: &str,
        local_dir: impl AsRef<Path>,
    ) -> SftpResult<Vec<Uuid>> {
        let local_dir = local_dir.as_ref();
        tokio::fs::create_dir_all(local_dir).await?;
        let mut job_ids = Vec::new();
        self.walk_download_dir(remote_dir, local_dir, &mut job_ids)
            .await?;
        Ok(job_ids)
    }

    fn walk_download_dir<'a>(
        &'a self,
        remote_dir: &'a str,
        local_dir: &'a Path,
        job_ids: &'a mut Vec<Uuid>,
    ) -> Pin<Box<dyn Future<Output = SftpResult<()>> + Send + 'a>> {
        Box::pin(async move {
            let entries = self.client.list_dir(remote_dir).await?;
            for entry in entries {
                let local_child = local_dir.join(&entry.name);
                if entry.is_dir && !entry.is_symlink {
                    tokio::fs::create_dir_all(&local_child).await?;
                    self.walk_download_dir(&entry.path, &local_child, job_ids)
                        .await?;
                } else if !entry.is_symlink {
                    let id = self.spawn_job(
                        TransferDirection::Download,
                        local_child,
                        entry.path,
                        entry.size,
                    );
                    job_ids.push(id);
                }
            }
            Ok(())
        })
    }

    /// Cancel a single queued or running transfer job.
    pub fn cancel_job(&self, job_id: Uuid) -> bool {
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
            }
            true
        } else {
            false
        }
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

    fn spawn_job(
        &self,
        direction: TransferDirection,
        local_path: PathBuf,
        remote_path: String,
        total_bytes: u64,
    ) -> Uuid {
        let id = Uuid::new_v4();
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
                },
            );
        }
        let _ = self.progress_tx.send(initial_progress);

        let queue = self.clone();
        tokio::spawn(async move {
            let permit = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    queue.finish_job(id, TransferStatus::Cancelled, None, 0.0);
                    return;
                }
                res = Arc::clone(&queue.semaphore).acquire_owned() => {
                    match res {
                        Ok(p) => p,
                        Err(_) => {
                            queue.finish_job(
                                id,
                                TransferStatus::Failed("transfer queue closed".to_string()),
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
                queue.finish_job(id, TransferStatus::Cancelled, None, 0.0);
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

            let result = match direction {
                TransferDirection::Upload => {
                    queue
                        .client
                        .upload_file(&local_path, &remote_path, &cancel, &mut on_progress)
                        .await
                }
                TransferDirection::Download => {
                    queue
                        .client
                        .download_file(&remote_path, &local_path, &cancel, &mut on_progress)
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
                        Some(bytes),
                        bytes as f64 / elapsed,
                    );
                }
                Err(SftpError::Cancelled) => {
                    queue.finish_job(id, TransferStatus::Cancelled, None, 0.0);
                }
                Err(err) => {
                    queue.finish_job(id, TransferStatus::Failed(err.to_string()), None, 0.0);
                }
            }
        });

        id
    }

    fn update_job_running(&self, job_id: Uuid) {
        if let Ok(mut guard) = self.jobs.lock()
            && let Some(rec) = guard.get_mut(&job_id)
        {
            rec.job.status = TransferStatus::Running;
            let _ = self.progress_tx.send(snapshot_progress(&rec.job, 0.0));
        }
    }

    fn finish_job(
        &self,
        job_id: Uuid,
        status: TransferStatus,
        final_bytes: Option<u64>,
        bytes_per_sec: f64,
    ) {
        if let Ok(mut guard) = self.jobs.lock()
            && let Some(rec) = guard.get_mut(&job_id)
        {
            if let Some(bytes) = final_bytes {
                rec.job.transferred_bytes = bytes;
                if rec.job.total_bytes < bytes {
                    rec.job.total_bytes = bytes;
                }
            }
            rec.job.status = status;
            let _ = self
                .progress_tx
                .send(snapshot_progress(&rec.job, bytes_per_sec));
            rec.done_notify.notify_waiters();
        }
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
