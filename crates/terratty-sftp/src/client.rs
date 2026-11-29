use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;

use russh_sftp::client::SftpSession;
use russh_sftp::protocol::FileAttributes;
use terratty_ssh::SshSession;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{SftpError, SftpResult};
use crate::model::{CancellationToken, FileEntry, sort_file_entries};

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
    pub async fn write_text_file(&self, path: &str, content: &str) -> SftpResult<()> {
        let mut file = self.session.create(path).await?;
        for chunk in content.as_bytes().chunks(DEFAULT_TRANSFER_CHUNK_SIZE) {
            file.write_all(chunk).await?;
        }
        file.flush().await?;
        file.close().await?;
        Ok(())
    }

    /// Stream a local file to a remote path using fixed 128 KiB chunks (constant memory usage).
    ///
    /// Supports cooperative cancellation via `cancel` and invokes `on_progress(transferred, total)`.
    pub async fn upload_file<F>(
        &self,
        local_path: &Path,
        remote_path: &str,
        cancel: &CancellationToken,
        mut on_progress: F,
    ) -> SftpResult<u64>
    where
        F: FnMut(u64, u64) + Send,
    {
        if cancel.is_cancelled() {
            return Err(SftpError::Cancelled);
        }

        let mut local = tokio::fs::File::open(local_path).await?;
        let total_bytes = local.metadata().await?.len();

        let mut remote = self.session.create(remote_path).await?;
        let mut buf = vec![0u8; DEFAULT_TRANSFER_CHUNK_SIZE];
        let mut transferred: u64 = 0;

        on_progress(0, total_bytes);

        loop {
            if cancel.is_cancelled() {
                drop(remote);
                return Err(SftpError::Cancelled);
            }

            let read_n = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    drop(remote);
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
                    drop(remote);
                    return Err(SftpError::Cancelled);
                }
                res = remote.write_all(&buf[..read_n]) => res?,
            }

            transferred = transferred.saturating_add(read_n as u64);
            on_progress(transferred, total_bytes);
        }

        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return Err(SftpError::Cancelled);
            }
            res = remote.close() => res?,
        }

        Ok(transferred)
    }

    /// Stream a remote file to a local path using fixed 128 KiB chunks (constant memory usage).
    ///
    /// Supports cooperative cancellation via `cancel` and removes partial output if cancelled.
    pub async fn download_file<F>(
        &self,
        remote_path: &str,
        local_path: &Path,
        cancel: &CancellationToken,
        mut on_progress: F,
    ) -> SftpResult<u64>
    where
        F: FnMut(u64, u64) + Send,
    {
        if cancel.is_cancelled() {
            return Err(SftpError::Cancelled);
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
        let mut local = tokio::fs::File::create(local_path).await?;
        let mut buf = vec![0u8; DEFAULT_TRANSFER_CHUNK_SIZE];
        let mut transferred: u64 = 0;

        on_progress(0, total_bytes);

        loop {
            if cancel.is_cancelled() {
                drop(local);
                drop(remote);
                let _ = tokio::fs::remove_file(local_path).await;
                return Err(SftpError::Cancelled);
            }

            let read_n = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    drop(local);
                    drop(remote);
                    let _ = tokio::fs::remove_file(local_path).await;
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
                    drop(local);
                    drop(remote);
                    let _ = tokio::fs::remove_file(local_path).await;
                    return Err(SftpError::Cancelled);
                }
                res = local.write_all(&buf[..read_n]) => res?,
            }

            transferred = transferred.saturating_add(read_n as u64);
            on_progress(transferred, total_bytes);
        }

        local.flush().await?;
        remote.close().await?;
        Ok(transferred)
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
