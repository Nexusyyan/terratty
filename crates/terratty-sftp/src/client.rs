use std::collections::HashSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use terratty_ssh::SshSession;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

use crate::error::{SftpError, SftpResult};
use crate::local::snapshot_local_target;
use crate::model::{
    CancellationToken, ExpectedTargetState, FileEntry, FileVersionFingerprint, OverwritePolicy,
    TargetSnapshot, disambiguate_filename, sort_file_entries,
};

/// Fixed streaming chunk size (128 KiB) for uploads and downloads.
pub const DEFAULT_TRANSFER_CHUNK_SIZE: usize = 128 * 1024;
/// Default maximum file size for remote quick-edit text reads (2 MiB).
pub const DEFAULT_TEXT_MAX_BYTES: usize = 2 * 1024 * 1024;

/// Multiplexed async SFTP v3 client wrapping `russh_sftp::client::SftpSession`.
///
/// Cheap to clone; all clones share the same underlying multiplexed SFTP subsystem channel.
#[derive(Clone)]
pub struct SftpClient {
    session: Arc<SftpSession>,
}

impl std::fmt::Debug for SftpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpClient").finish()
    }
}

impl SftpClient {
    /// Open a multiplexed SFTP subsystem channel on an existing [`SshSession`].
    pub async fn from_ssh_session(ssh: &SshSession) -> SftpResult<Self> {
        let channel = ssh.open_sftp_channel().await?;
        Self::from_stream(channel.into_stream()).await
    }

    /// Initialize an SFTP client over an arbitrary async byte stream.
    pub async fn from_stream<S>(stream: S) -> SftpResult<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let session = SftpSession::new(stream).await?;
        Ok(Self {
            session: Arc::new(session),
        })
    }

    /// Configure the per-request SFTP response timeout in seconds.
    pub fn set_timeout(&self, secs: u64) {
        self.session.set_timeout(secs);
    }

    /// Close the underlying SFTP subsystem channel.
    pub async fn close(&self) -> SftpResult<()> {
        self.session.close().await?;
        Ok(())
    }

    /// Resolve a remote path to its canonical absolute path.
    pub async fn realpath(&self, path: &str) -> SftpResult<String> {
        Ok(self.session.canonicalize(path).await?)
    }

    /// Query metadata for a remote path (following symlinks).
    pub async fn stat(&self, path: &str) -> SftpResult<FileEntry> {
        let attrs = self.session.metadata(path).await?;
        Ok(attrs_to_entry(path, remote_basename(path), &attrs))
    }

    /// Query metadata for a remote path without following symlinks.
    pub async fn lstat(&self, path: &str) -> SftpResult<FileEntry> {
        let attrs = self.session.symlink_metadata(path).await?;
        Ok(attrs_to_entry(path, remote_basename(path), &attrs))
    }

    /// Capture a remote source file's version fingerprint (`size` + `modified_unix`).
    pub async fn stat_fingerprint(&self, path: &str) -> SftpResult<FileVersionFingerprint> {
        let attrs = self.session.metadata(path).await?;
        Ok(FileVersionFingerprint::new(
            attrs.size.unwrap_or(0),
            attrs.mtime.map(i64::from),
        ))
    }

    /// Inspect a remote destination path to determine whether it exists and capture its fingerprint.
    pub async fn snapshot_remote_target(&self, path: &str) -> SftpResult<TargetSnapshot> {
        match self.session.symlink_metadata(path).await {
            Ok(attrs) => {
                let is_dir = if attrs.is_symlink() {
                    self.session
                        .metadata(path)
                        .await
                        .map(|m| m.is_dir())
                        .unwrap_or(false)
                } else {
                    attrs.is_dir()
                };
                let fingerprint = if is_dir {
                    None
                } else {
                    Some(FileVersionFingerprint::new(
                        attrs.size.unwrap_or(0),
                        attrs.mtime.map(i64::from),
                    ))
                };
                Ok(TargetSnapshot {
                    exists: true,
                    is_dir,
                    fingerprint,
                })
            }
            Err(russh_sftp::client::error::Error::Status(st))
                if st.status_code == StatusCode::NoSuchFile =>
            {
                Ok(TargetSnapshot::absent())
            }
            Err(err) => Err(SftpError::Protocol(err)),
        }
    }

    /// List directory entries sorted directories-first, then case-insensitively by name.
    pub async fn list_dir(&self, path: &str) -> SftpResult<Vec<FileEntry>> {
        let read_dir = self.session.read_dir(path).await?;
        let mut entries = Vec::new();
        for dir_entry in read_dir {
            let name = dir_entry.file_name();
            let full_path = join_remote_path(path, &name);
            let attrs = dir_entry.metadata();
            entries.push(attrs_to_entry(&full_path, name, &attrs));
        }
        sort_file_entries(&mut entries);
        Ok(entries)
    }

    /// Create a single remote directory.
    pub async fn mkdir(&self, path: &str) -> SftpResult<()> {
        self.session.create_dir(path).await?;
        Ok(())
    }

    /// Create a remote directory and any missing parent directories.
    pub async fn mkdir_all(&self, path: &str) -> SftpResult<()> {
        let trimmed = path.trim_end_matches('/');
        if trimmed.is_empty() {
            return Ok(());
        }
        if self.session.try_exists(trimmed).await? {
            return Ok(());
        }

        let is_abs = trimmed.starts_with('/');
        let mut current = String::new();
        if is_abs {
            current.push('/');
        }

        for part in trimmed.split('/').filter(|p| !p.is_empty()) {
            if !current.is_empty() && !current.ends_with('/') {
                current.push('/');
            }
            current.push_str(part);
            if !self.session.try_exists(&current).await? {
                match self.session.create_dir(&current).await {
                    Ok(()) => {}
                    Err(_) if self.session.try_exists(&current).await.unwrap_or(false) => {}
                    Err(err) => return Err(SftpError::Protocol(err)),
                }
            }
        }
        Ok(())
    }

    /// Rename or move a remote file or directory.
    pub async fn rename(&self, old_path: &str, new_path: &str) -> SftpResult<()> {
        if self.session.posix_rename(old_path, new_path).await? {
            return Ok(());
        }
        self.session.rename(old_path, new_path).await?;
        Ok(())
    }

    /// Remove a single remote file or symlink.
    pub async fn remove_file(&self, path: &str) -> SftpResult<()> {
        self.session.remove_file(path).await?;
        Ok(())
    }

    /// Remove an empty remote directory.
    pub async fn remove_dir(&self, path: &str) -> SftpResult<()> {
        self.session.remove_dir(path).await?;
        Ok(())
    }

    /// Recursively delete a remote directory and all of its contents without following symlinks.
    pub fn remove_dir_recursive<'a>(
        &'a self,
        path: &'a str,
    ) -> Pin<Box<dyn Future<Output = SftpResult<()>> + Send + 'a>> {
        Box::pin(async move {
            let entries = self.list_dir(path).await?;
            for entry in entries {
                if entry.is_dir && !entry.is_symlink {
                    self.remove_dir_recursive(&entry.path).await?;
                } else {
                    self.remove_file(&entry.path).await?;
                }
            }
            self.remove_dir(path).await
        })
    }

    /// Change POSIX permission bits on a remote file or directory (`chmod`).
    pub async fn set_permissions(&self, path: &str, mode: u32) -> SftpResult<()> {
        let attrs = FileAttributes {
            permissions: Some(mode & 0o7777),
            ..FileAttributes::empty()
        };
        self.session.set_metadata(path, attrs).await?;
        Ok(())
    }

    /// Read a bounded UTF-8 text file for remote quick-editing.
    ///
    /// Enforces `max_bytes` (defaults to 2 MiB) both via `stat` preflight and during streaming,
    /// and rejects binary files containing NUL (`0x00`) bytes.
    pub async fn read_text_file(&self, path: &str, max_bytes: Option<usize>) -> SftpResult<String> {
        let limit = max_bytes.unwrap_or(DEFAULT_TEXT_MAX_BYTES);

        if let Ok(meta) = self.session.metadata(path).await
            && let Some(size) = meta.size
            && size > limit as u64
        {
            return Err(SftpError::FileTooLarge {
                path: path.to_string(),
                size,
                max_bytes: limit,
            });
        }

        let mut file = self.session.open(path).await?;
        let mut out = Vec::new();
        let mut chunk = vec![0u8; 64 * 1024];

        loop {
            let n = file.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            let slice = &chunk[..n];
            if slice.contains(&0) {
                let _ = file.close().await;
                return Err(SftpError::BinaryFile {
                    path: path.to_string(),
                });
            }
            let new_len = out.len().saturating_add(n);
            if new_len > limit {
                let _ = file.close().await;
                return Err(SftpError::FileTooLarge {
                    path: path.to_string(),
                    size: new_len as u64,
                    max_bytes: limit,
                });
            }
            out.extend_from_slice(slice);
        }

        file.close().await?;

        String::from_utf8(out).map_err(|_| SftpError::InvalidUtf8 {
            path: path.to_string(),
        })
    }

    /// Write a UTF-8 text file to the remote host using bounded streaming chunks.
    ///
    /// Stages to a unique temporary file in the same directory before replacing `path`
    /// so an interrupted write never truncates or corrupts the existing remote file.
    pub async fn write_text_file(&self, path: &str, content: &str) -> SftpResult<()> {
        let temp_path = unique_remote_temp_path(path, "part");
        let mut file = self
            .session
            .open_with_flags(
                &temp_path,
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE,
            )
            .await?;
        for chunk in content.as_bytes().chunks(DEFAULT_TRANSFER_CHUNK_SIZE) {
            if let Err(err) = file.write_all(chunk).await {
                let _ = tokio::time::timeout(Duration::from_secs(1), file.close()).await;
                self.cleanup_remote_temp(&temp_path).await;
                return Err(err.into());
            }
        }
        if let Err(err) = file.flush().await {
            let _ = tokio::time::timeout(Duration::from_secs(1), file.close()).await;
            self.cleanup_remote_temp(&temp_path).await;
            return Err(err.into());
        }
        if let Err(err) = file.close().await {
            self.cleanup_remote_temp(&temp_path).await;
            return Err(err.into());
        }
        if let Err(err) = self
            .commit_remote_file(&temp_path, path, OverwritePolicy::Overwrite)
            .await
        {
            self.cleanup_remote_temp(&temp_path).await;
            return Err(err);
        }
        Ok(())
    }

    /// Stream a local file to a remote path using fixed 128 KiB chunks (constant memory usage).
    ///
    /// Writes to a unique temporary file in the same remote directory and atomically replaces
    /// `remote_path` only after flushing and closing cleanly. On cancel or disconnect, only the
    /// temporary file is removed and any pre-existing target file is preserved byte-for-byte.
    pub async fn upload_file<F>(
        &self,
        local_path: &Path,
        remote_path: &str,
        cancel: &CancellationToken,
        on_progress: F,
    ) -> SftpResult<u64>
    where
        F: FnMut(u64, u64) + Send,
    {
        self.upload_file_with_policy(
            local_path,
            remote_path,
            OverwritePolicy::Overwrite,
            cancel,
            on_progress,
        )
        .await
    }

    /// Stream a local file to a remote path with an explicit [`OverwritePolicy`].
    ///
    /// Stages into a unique sibling temporary file, flushes and closes cleanly, then commits
    /// to `remote_path` according to `policy`. Any interruption leaves an existing target intact.
    pub async fn upload_file_with_policy<F>(
        &self,
        local_path: &Path,
        remote_path: &str,
        policy: OverwritePolicy,
        cancel: &CancellationToken,
        on_progress: F,
    ) -> SftpResult<u64>
    where
        F: FnMut(u64, u64) + Send,
    {
        self.upload_file_guarded(
            local_path,
            remote_path,
            policy,
            &ExpectedTargetState::Any,
            cancel,
            on_progress,
        )
        .await
    }

    /// Stream a local file to a remote path with an explicit [`OverwritePolicy`] and
    /// pre-commit [`ExpectedTargetState`] drift check.
    ///
    /// If the remote target changes between conflict preview and final commit, the temporary
    /// file is deleted, the existing target is preserved byte-for-byte, and
    /// [`SftpError::TargetChangedAfterPreview`] is returned.
    pub async fn upload_file_guarded<F>(
        &self,
        local_path: &Path,
        remote_path: &str,
        policy: OverwritePolicy,
        expected_target: &ExpectedTargetState,
        cancel: &CancellationToken,
        mut on_progress: F,
    ) -> SftpResult<u64>
    where
        F: FnMut(u64, u64) + Send,
    {
        if cancel.is_cancelled() {
            return Err(SftpError::Cancelled);
        }

        if !matches!(expected_target, ExpectedTargetState::Any) {
            let current = self.snapshot_remote_target(remote_path).await?;
            verify_target_state(remote_path, &current, expected_target)?;
        }

        if matches!(
            policy,
            OverwritePolicy::SkipIfExists | OverwritePolicy::FailIfExists
        ) && self.session.try_exists(remote_path).await?
        {
            return match policy {
                OverwritePolicy::SkipIfExists => Ok(0),
                OverwritePolicy::FailIfExists => Err(SftpError::AlreadyExists {
                    path: remote_path.to_string(),
                }),
                OverwritePolicy::Overwrite => unreachable!(),
            };
        }

        let mut local = tokio::fs::File::open(local_path).await?;
        let total_bytes = local.metadata().await?.len();

        let temp_remote_path = unique_remote_temp_path(remote_path, "part");
        let mut remote = self
            .session
            .open_with_flags(
                &temp_remote_path,
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE,
            )
            .await?;
        let mut buf = vec![0u8; DEFAULT_TRANSFER_CHUNK_SIZE];
        let mut transferred: u64 = 0;

        on_progress(0, total_bytes);

        let stream_result: SftpResult<()> = async {
            loop {
                if cancel.is_cancelled() {
                    return Err(SftpError::Cancelled);
                }

                let read_n = tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        return Err(SftpError::Cancelled);
                    }
                    res = local.read(&mut buf) => res?,
                };

                if read_n == 0 {
                    break;
                }

                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        return Err(SftpError::Cancelled);
                    }
                    res = remote.write_all(&buf[..read_n]) => res?,
                }

                transferred = transferred.saturating_add(read_n as u64);
                on_progress(transferred, total_bytes);
            }

            if cancel.is_cancelled() {
                return Err(SftpError::Cancelled);
            }

            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Err(SftpError::Cancelled);
                }
                res = remote.flush() => res?,
            }

            Ok(())
        }
        .await;

        if let Err(err) = stream_result {
            let _ = tokio::time::timeout(Duration::from_secs(2), remote.close()).await;
            self.cleanup_remote_temp(&temp_remote_path).await;
            return Err(err);
        }

        let close_result: SftpResult<()> = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(SftpError::Cancelled),
            res = remote.close() => res.map_err(SftpError::from),
        };
        if let Err(err) = close_result {
            self.cleanup_remote_temp(&temp_remote_path).await;
            return Err(err);
        }

        if cancel.is_cancelled() {
            self.cleanup_remote_temp(&temp_remote_path).await;
            return Err(SftpError::Cancelled);
        }

        if !matches!(expected_target, ExpectedTargetState::Any) {
            let current = match self.snapshot_remote_target(remote_path).await {
                Ok(snap) => snap,
                Err(err) => {
                    self.cleanup_remote_temp(&temp_remote_path).await;
                    return Err(err);
                }
            };
            if let Err(err) = verify_target_state(remote_path, &current, expected_target) {
                self.cleanup_remote_temp(&temp_remote_path).await;
                return Err(err);
            }
        }

        match self
            .commit_remote_file(&temp_remote_path, remote_path, policy)
            .await
        {
            Ok(true) => Ok(transferred),
            Ok(false) => Ok(0),
            Err(err) => {
                self.cleanup_remote_temp(&temp_remote_path).await;
                Err(err)
            }
        }
    }

    /// Stream a remote file to a local path using fixed 128 KiB chunks (constant memory usage).
    ///
    /// Writes to a unique temporary file in the same local directory and replaces `local_path`
    /// only after flushing and closing cleanly. On cancel or disconnect, only the temporary file
    /// is removed and any pre-existing target file is preserved byte-for-byte.
    pub async fn download_file<F>(
        &self,
        remote_path: &str,
        local_path: &Path,
        cancel: &CancellationToken,
        on_progress: F,
    ) -> SftpResult<u64>
    where
        F: FnMut(u64, u64) + Send,
    {
        self.download_file_with_policy(
            remote_path,
            local_path,
            OverwritePolicy::Overwrite,
            cancel,
            on_progress,
        )
        .await
    }

    /// Stream a remote file to a local path with an explicit [`OverwritePolicy`].
    ///
    /// Stages into a unique sibling temporary file, flushes and closes cleanly, then commits
    /// to `local_path` according to `policy`. Any interruption leaves an existing target intact.
    pub async fn download_file_with_policy<F>(
        &self,
        remote_path: &str,
        local_path: &Path,
        policy: OverwritePolicy,
        cancel: &CancellationToken,
        on_progress: F,
    ) -> SftpResult<u64>
    where
        F: FnMut(u64, u64) + Send,
    {
        self.download_file_guarded(
            remote_path,
            local_path,
            policy,
            &ExpectedTargetState::Any,
            cancel,
            on_progress,
        )
        .await
    }

    /// Stream a remote file to a local path with an explicit [`OverwritePolicy`] and
    /// pre-commit [`ExpectedTargetState`] drift check.
    ///
    /// If the local target changes between conflict preview and final commit, the temporary
    /// file is deleted, the existing target is preserved byte-for-byte, and
    /// [`SftpError::TargetChangedAfterPreview`] is returned.
    pub async fn download_file_guarded<F>(
        &self,
        remote_path: &str,
        local_path: &Path,
        policy: OverwritePolicy,
        expected_target: &ExpectedTargetState,
        cancel: &CancellationToken,
        mut on_progress: F,
    ) -> SftpResult<u64>
    where
        F: FnMut(u64, u64) + Send,
    {
        if cancel.is_cancelled() {
            return Err(SftpError::Cancelled);
        }

        if !matches!(expected_target, ExpectedTargetState::Any) {
            let current = snapshot_local_target(local_path)?;
            verify_target_state(&local_path.display().to_string(), &current, expected_target)?;
        }

        if matches!(
            policy,
            OverwritePolicy::SkipIfExists | OverwritePolicy::FailIfExists
        ) && tokio::fs::try_exists(local_path).await?
        {
            return match policy {
                OverwritePolicy::SkipIfExists => Ok(0),
                OverwritePolicy::FailIfExists => Err(SftpError::AlreadyExists {
                    path: local_path.display().to_string(),
                }),
                OverwritePolicy::Overwrite => unreachable!(),
            };
        }

        let total_bytes = self
            .session
            .metadata(remote_path)
            .await
            .ok()
            .and_then(|m| m.size)
            .unwrap_or(0);

        if let Some(parent) = local_path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }

        let mut remote = self.session.open(remote_path).await?;
        let temp_local_path = unique_local_temp_path(local_path);
        let mut local = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_local_path)
            .await?;
        let mut buf = vec![0u8; DEFAULT_TRANSFER_CHUNK_SIZE];
        let mut transferred: u64 = 0;

        on_progress(0, total_bytes);

        let stream_result: SftpResult<()> = async {
            loop {
                if cancel.is_cancelled() {
                    return Err(SftpError::Cancelled);
                }

                let read_n = tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        return Err(SftpError::Cancelled);
                    }
                    res = remote.read(&mut buf) => res?,
                };

                if read_n == 0 {
                    break;
                }

                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        return Err(SftpError::Cancelled);
                    }
                    res = local.write_all(&buf[..read_n]) => res?,
                }

                transferred = transferred.saturating_add(read_n as u64);
                on_progress(transferred, total_bytes);
            }

            if cancel.is_cancelled() {
                return Err(SftpError::Cancelled);
            }

            local.flush().await?;
            local.sync_data().await?;
            Ok(())
        }
        .await;

        // Close the local handle before removing or renaming (mandatory on Windows).
        drop(local);

        if let Err(err) = stream_result {
            drop(remote);
            let _ = tokio::fs::remove_file(&temp_local_path).await;
            return Err(err);
        }

        let close_result: SftpResult<()> = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(SftpError::Cancelled),
            res = remote.close() => res.map_err(SftpError::from),
        };
        if let Err(err) = close_result {
            let _ = tokio::fs::remove_file(&temp_local_path).await;
            return Err(err);
        }

        if cancel.is_cancelled() {
            let _ = tokio::fs::remove_file(&temp_local_path).await;
            return Err(SftpError::Cancelled);
        }

        if !matches!(expected_target, ExpectedTargetState::Any) {
            let current = match snapshot_local_target(local_path) {
                Ok(snap) => snap,
                Err(err) => {
                    let _ = tokio::fs::remove_file(&temp_local_path).await;
                    return Err(err);
                }
            };
            if let Err(err) =
                verify_target_state(&local_path.display().to_string(), &current, expected_target)
            {
                let _ = tokio::fs::remove_file(&temp_local_path).await;
                return Err(err);
            }
        }

        match replace_local_file(&temp_local_path, local_path, policy).await {
            Ok(true) => Ok(transferred),
            Ok(false) => Ok(0),
            Err(err) => {
                let _ = tokio::fs::remove_file(&temp_local_path).await;
                Err(err)
            }
        }
    }

    async fn cleanup_remote_temp(&self, temp_path: &str) {
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            if self.session.remove_file(temp_path).await.is_err() {
                tokio::time::sleep(Duration::from_millis(25)).await;
                let _ = self.session.remove_file(temp_path).await;
            }
        })
        .await;
    }

    async fn suggest_remote_save_as_name(&self, target_path: &str) -> String {
        let (parent, name) = split_remote_parent_and_name(target_path);
        let dir_to_list = if parent.is_empty() { "." } else { &parent };
        let occupied: HashSet<String> = self
            .list_dir(dir_to_list)
            .await
            .map(|entries| entries.into_iter().map(|e| e.name).collect())
            .unwrap_or_else(|_| HashSet::from([name.clone()]));
        disambiguate_filename(&name, &occupied, false)
    }

    async fn commit_remote_file(
        &self,
        temp_path: &str,
        target_path: &str,
        policy: OverwritePolicy,
    ) -> SftpResult<bool> {
        match policy {
            OverwritePolicy::FailIfExists => {
                if self.session.try_exists(target_path).await? {
                    return Err(SftpError::AlreadyExists {
                        path: target_path.to_string(),
                    });
                }
                self.session.rename(temp_path, target_path).await?;
                Ok(true)
            }
            OverwritePolicy::SkipIfExists => {
                if self.session.try_exists(target_path).await? {
                    self.cleanup_remote_temp(temp_path).await;
                    return Ok(false);
                }
                self.session.rename(temp_path, target_path).await?;
                Ok(true)
            }
            OverwritePolicy::Overwrite => {
                if let Ok(true) = self.session.posix_rename(temp_path, target_path).await {
                    return Ok(true);
                }
                match self.session.rename(temp_path, target_path).await {
                    Ok(()) => Ok(true),
                    Err(first_err) => {
                        if !self.session.try_exists(target_path).await.unwrap_or(false) {
                            return Err(SftpError::Protocol(first_err));
                        }
                        // Strict SFTP v3 servers reject rename-over-existing without posix-rename.
                        // Swap via a unique sibling backup so the original target is restored on error;
                        // if the server cannot safely move/replace the target, surface a Save-As prompt.
                        let backup_path = unique_remote_temp_path(target_path, "bak");
                        if let Err(backup_err) =
                            self.session.rename(target_path, &backup_path).await
                        {
                            let suggested = self.suggest_remote_save_as_name(target_path).await;
                            return Err(SftpError::SafeReplaceUnsupported {
                                path: target_path.to_string(),
                                suggested_save_as: suggested,
                                reason: format!("{first_err}; backup swap failed: {backup_err}"),
                            });
                        }
                        match self.session.rename(temp_path, target_path).await {
                            Ok(()) => {
                                let _ = self.session.remove_file(&backup_path).await;
                                Ok(true)
                            }
                            Err(swap_err) => {
                                let _ = self.session.rename(&backup_path, target_path).await;
                                let suggested = self.suggest_remote_save_as_name(target_path).await;
                                Err(SftpError::SafeReplaceUnsupported {
                                    path: target_path.to_string(),
                                    suggested_save_as: suggested,
                                    reason: swap_err.to_string(),
                                })
                            }
                        }
                    }
                }
            }
        }
    }
}

fn verify_target_state(
    path: &str,
    current: &TargetSnapshot,
    expected: &ExpectedTargetState,
) -> SftpResult<()> {
    match expected {
        ExpectedTargetState::Any => Ok(()),
        ExpectedTargetState::MustNotExist => {
            if current.exists {
                Err(SftpError::TargetChangedAfterPreview {
                    path: path.to_string(),
                    expected: None,
                    actual: current.fingerprint,
                })
            } else {
                Ok(())
            }
        }
        ExpectedTargetState::MustMatch(expected_fp) => {
            if !current.exists || current.is_dir {
                return Err(SftpError::TargetChangedAfterPreview {
                    path: path.to_string(),
                    expected: Some(*expected_fp),
                    actual: current.fingerprint,
                });
            }
            match current.fingerprint {
                Some(actual_fp) if expected_fp.matches(&actual_fp) => Ok(()),
                actual => Err(SftpError::TargetChangedAfterPreview {
                    path: path.to_string(),
                    expected: Some(*expected_fp),
                    actual,
                }),
            }
        }
    }
}

fn suggest_local_save_as_name(target_path: &Path) -> String {
    let raw_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let occupied: HashSet<String> = std::fs::read_dir(parent)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_else(|_| HashSet::from([raw_name.to_string()]));
    disambiguate_filename(raw_name, &occupied, cfg!(windows))
}

async fn replace_local_file(
    temp_path: &Path,
    target_path: &Path,
    policy: OverwritePolicy,
) -> SftpResult<bool> {
    match policy {
        OverwritePolicy::Overwrite => match tokio::fs::rename(temp_path, target_path).await {
            Ok(()) => Ok(true),
            Err(err) => {
                if tokio::fs::try_exists(target_path).await.unwrap_or(false) {
                    let suggested = suggest_local_save_as_name(target_path);
                    Err(SftpError::SafeReplaceUnsupported {
                        path: target_path.display().to_string(),
                        suggested_save_as: suggested,
                        reason: err.to_string(),
                    })
                } else {
                    Err(SftpError::Io(err))
                }
            }
        },
        OverwritePolicy::SkipIfExists => {
            if tokio::fs::try_exists(target_path).await? {
                let _ = tokio::fs::remove_file(temp_path).await;
                return Ok(false);
            }
            match tokio::fs::hard_link(temp_path, target_path).await {
                Ok(()) => {
                    let _ = tokio::fs::remove_file(temp_path).await;
                    Ok(true)
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    let _ = tokio::fs::remove_file(temp_path).await;
                    Ok(false)
                }
                Err(_) => {
                    if tokio::fs::try_exists(target_path).await? {
                        let _ = tokio::fs::remove_file(temp_path).await;
                        return Ok(false);
                    }
                    tokio::fs::rename(temp_path, target_path).await?;
                    Ok(true)
                }
            }
        }
        OverwritePolicy::FailIfExists => {
            if tokio::fs::try_exists(target_path).await? {
                return Err(SftpError::AlreadyExists {
                    path: target_path.display().to_string(),
                });
            }
            match tokio::fs::hard_link(temp_path, target_path).await {
                Ok(()) => {
                    let _ = tokio::fs::remove_file(temp_path).await;
                    Ok(true)
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    Err(SftpError::AlreadyExists {
                        path: target_path.display().to_string(),
                    })
                }
                Err(_) => {
                    if tokio::fs::try_exists(target_path).await? {
                        return Err(SftpError::AlreadyExists {
                            path: target_path.display().to_string(),
                        });
                    }
                    tokio::fs::rename(temp_path, target_path).await?;
                    Ok(true)
                }
            }
        }
    }
}

fn sanitize_temp_stem(raw_name: &str) -> String {
    let mut out = String::new();
    for ch in raw_name.chars() {
        let safe = if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            ch
        } else {
            '_'
        };
        if out.len() + 1 > 48 {
            break;
        }
        out.push(safe);
    }
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() {
        "file".to_string()
    } else {
        trimmed.to_string()
    }
}

fn unique_local_temp_path(target_path: &Path) -> PathBuf {
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let raw_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let stem = sanitize_temp_stem(raw_name);
    let token = Uuid::new_v4().simple();
    parent.join(format!(".{stem}.{token}.terratty-part"))
}

/// Split a POSIX remote file path into `(parent_dir, file_name)`.
pub(crate) fn split_remote_parent_and_name(remote_path: &str) -> (String, String) {
    let trimmed = remote_path.trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some(("", name)) => ("/".to_string(), name.to_string()),
        Some((dir, name)) => (dir.to_string(), name.to_string()),
        None => (String::new(), trimmed.to_string()),
    }
}

fn unique_remote_temp_path(remote_path: &str, suffix: &str) -> String {
    let (parent, raw_name) = split_remote_parent_and_name(remote_path);
    let stem = sanitize_temp_stem(&raw_name);
    let token = Uuid::new_v4().simple();
    let temp_name = format!(".{stem}.{token}.terratty-{suffix}");
    if parent.is_empty() {
        temp_name
    } else {
        join_remote_path(&parent, &temp_name)
    }
}

/// Join a POSIX remote base directory and child name cleanly.
pub fn join_remote_path(base: &str, child: &str) -> String {
    if base.is_empty() || base == "." {
        return child.to_string();
    }
    if base.ends_with('/') {
        format!("{base}{child}")
    } else {
        format!("{base}/{child}")
    }
}

fn remote_basename(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_string();
    }
    trimmed.rsplit('/').next().unwrap_or(trimmed).to_string()
}

fn attrs_to_entry(path: &str, name: String, attrs: &FileAttributes) -> FileEntry {
    let owner = attrs
        .user
        .clone()
        .or_else(|| attrs.uid.map(|u| u.to_string()));
    let group = attrs
        .group
        .clone()
        .or_else(|| attrs.gid.map(|g| g.to_string()));
    let permissions = attrs.permissions.map(|m| m & 0o7777);
    let modified_unix = attrs.mtime.map(i64::from);

    FileEntry {
        name,
        path: path.to_string(),
        is_dir: attrs.is_dir(),
        is_symlink: attrs.is_symlink(),
        size: attrs.size.unwrap_or(0),
        permissions,
        modified_unix,
        owner,
        group,
    }
}
