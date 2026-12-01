use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString, Status,
    StatusCode, Version,
};
use terratty_core::SecretString;
use terratty_ssh::test_harness::{TestServerConfig, TestSshServer};
use terratty_ssh::{HostKeyDecision, KnownHostsStore, SshAuthMethod, SshConnectConfig, SshSession};
use tokio::sync::Notify;

use crate::client::SftpClient;
use crate::error::SftpError;
use crate::local::{delete_local, list_local_dir, mkdir_local, rename_local, stat_local};
use crate::model::{
    BatchPreflightPreview, CancellationToken, ConflictResolution, DirectoryTransferState,
    OverwritePolicy, SourceCheckStatus, TransferDirection, TransferFailureKind, TransferStatus,
};
use crate::queue::TransferQueue;

fn temp_dir_for(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "terratty_sftp_it_{}_{}_{}",
        label,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[derive(Clone, Default)]
struct LoopbackFaults {
    fail_opendir_paths: HashSet<String>,
    fail_mkdir_paths: HashSet<String>,
    fail_open_write_substrings: Vec<String>,
    strict_v3_rename: bool,
    block_target_rename: bool,
    fail_write_after_bytes: Option<u64>,
    drop_after_write_bytes: Option<u64>,
    drop_after_read_bytes: Option<u64>,
    drop_trigger: Option<Arc<Notify>>,
    opened_write_paths: Option<Arc<std::sync::Mutex<Vec<String>>>>,
}

/// Real local-filesystem SFTP v3 server handler jailed under `root` for loopback integration tests.
struct LoopbackSftpHandler {
    root: PathBuf,
    next_id: u64,
    open_files: HashMap<String, fs::File>,
    open_dirs: HashMap<String, Vec<File>>,
    faults: LoopbackFaults,
    bytes_written: u64,
    bytes_read: u64,
}

impl LoopbackSftpHandler {
    fn with_faults(root: PathBuf, faults: LoopbackFaults) -> Self {
        Self {
            root,
            next_id: 1,
            open_files: HashMap::new(),
            open_dirs: HashMap::new(),
            faults,
            bytes_written: 0,
            bytes_read: 0,
        }
    }

    fn alloc_handle(&mut self, prefix: &str) -> String {
        let id = self.next_id;
        self.next_id += 1;
        format!("{prefix}-{id}")
    }

    fn resolve(&self, remote_path: &str) -> PathBuf {
        let mut rel = PathBuf::new();
        for comp in Path::new(remote_path).components() {
            match comp {
                Component::Normal(seg) => rel.push(seg),
                Component::ParentDir => {
                    rel.pop();
                }
                Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            }
        }
        self.root.join(rel)
    }

    fn canonical_remote(&self, remote_path: &str) -> String {
        let mut parts: Vec<String> = Vec::new();
        for comp in Path::new(remote_path).components() {
            match comp {
                Component::Normal(seg) => parts.push(seg.to_string_lossy().into_owned()),
                Component::ParentDir => {
                    parts.pop();
                }
                Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            }
        }
        if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        }
    }
}

fn map_io_err(err: std::io::Error) -> StatusCode {
    match err.kind() {
        std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    }
}

fn ok_status(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".to_string(),
        language_tag: "en-US".to_string(),
    }
}

impl russh_sftp::server::Handler for LoopbackSftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let canon = self.canonical_remote(&filename);
        if pflags.contains(OpenFlags::WRITE) {
            if self
                .faults
                .fail_open_write_substrings
                .iter()
                .any(|needle| canon.contains(needle))
            {
                return Err(StatusCode::Failure);
            }
            if let Some(ref log) = self.faults.opened_write_paths {
                log.lock().unwrap().push(canon);
            }
        }
        let path = self.resolve(&filename);
        let mut opts = OpenOptions::new();
        opts.read(pflags.contains(OpenFlags::READ));
        opts.write(pflags.contains(OpenFlags::WRITE));
        if pflags.contains(OpenFlags::EXCLUDE) && pflags.contains(OpenFlags::CREATE) {
            opts.create_new(true);
        } else {
            opts.create(pflags.contains(OpenFlags::CREATE));
        }
        opts.truncate(pflags.contains(OpenFlags::TRUNCATE));
        opts.append(pflags.contains(OpenFlags::APPEND));

        let file = opts.open(&path).map_err(map_io_err)?;
        let handle = self.alloc_handle("f");
        self.open_files.insert(handle.clone(), file);
        Ok(Handle {
            id,
            handle: handle.into(),
        })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        self.open_files.remove(&key);
        self.open_dirs.remove(&key);
        Ok(ok_status(id))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        let file = self.open_files.get_mut(&key).ok_or(StatusCode::Failure)?;
        file.seek(SeekFrom::Start(offset)).map_err(map_io_err)?;
        let mut buf = vec![0u8; (len as usize).min(256 * 1024)];
        let n = file.read(&mut buf).map_err(map_io_err)?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        buf.truncate(n);
        self.bytes_read = self.bytes_read.saturating_add(n as u64);
        if let Some(limit) = self.faults.drop_after_read_bytes
            && self.bytes_read >= limit
        {
            if let Some(ref notify) = self.faults.drop_trigger {
                notify.notify_waiters();
            }
            std::future::pending::<()>().await;
        }
        Ok(Data { id, data: buf })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        let file = self.open_files.get_mut(&key).ok_or(StatusCode::Failure)?;
        file.seek(SeekFrom::Start(offset)).map_err(map_io_err)?;
        file.write_all(&data).map_err(map_io_err)?;
        self.bytes_written = self.bytes_written.saturating_add(data.len() as u64);
        if let Some(limit) = self.faults.fail_write_after_bytes
            && self.bytes_written >= limit
        {
            return Err(StatusCode::Failure);
        }
        if let Some(limit) = self.faults.drop_after_write_bytes
            && self.bytes_written >= limit
        {
            if let Some(ref notify) = self.faults.drop_trigger {
                notify.notify_waiters();
            }
            std::future::pending::<()>().await;
        }
        Ok(ok_status(id))
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let meta = fs::metadata(self.resolve(&path)).map_err(map_io_err)?;
        Ok(Attrs {
            id,
            attrs: FileAttributes::from(&meta),
        })
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let meta = fs::symlink_metadata(self.resolve(&path)).map_err(map_io_err)?;
        Ok(Attrs {
            id,
            attrs: FileAttributes::from(&meta),
        })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        let file = self.open_files.get(&key).ok_or(StatusCode::Failure)?;
        let meta = file.metadata().map_err(map_io_err)?;
        Ok(Attrs {
            id,
            attrs: FileAttributes::from(&meta),
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let target = self.resolve(&path);
        if let Some(perms) = attrs.permissions {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&target, fs::Permissions::from_mode(perms & 0o7777))
                    .map_err(map_io_err)?;
            }
            #[cfg(not(unix))]
            {
                let mut p = fs::metadata(&target).map_err(map_io_err)?.permissions();
                p.set_readonly((perms & 0o200) == 0);
                fs::set_permissions(&target, p).map_err(map_io_err)?;
            }
        }
        Ok(ok_status(id))
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let canon = self.canonical_remote(&path);
        if self.faults.fail_opendir_paths.contains(&canon) {
            return Err(StatusCode::PermissionDenied);
        }
        let dir_path = self.resolve(&path);
        let mut files = Vec::new();
        for entry in fs::read_dir(&dir_path).map_err(map_io_err)? {
            let entry = entry.map_err(map_io_err)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let meta = fs::symlink_metadata(entry.path()).map_err(map_io_err)?;
            files.push(File::new(name, FileAttributes::from(&meta)));
        }
        let handle = self.alloc_handle("d");
        self.open_dirs.insert(handle.clone(), files);
        Ok(Handle {
            id,
            handle: handle.into(),
        })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        let files = self.open_dirs.get_mut(&key).ok_or(StatusCode::Failure)?;
        if files.is_empty() {
            return Err(StatusCode::Eof);
        }
        let batch = std::mem::take(files);
        Ok(Name { id, files: batch })
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        fs::remove_file(self.resolve(&filename)).map_err(map_io_err)?;
        Ok(ok_status(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let canon = self.canonical_remote(&path);
        if self.faults.fail_mkdir_paths.contains(&canon) {
            return Err(StatusCode::PermissionDenied);
        }
        fs::create_dir(self.resolve(&path)).map_err(map_io_err)?;
        Ok(ok_status(id))
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        fs::remove_dir(self.resolve(&path)).map_err(map_io_err)?;
        Ok(ok_status(id))
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let canon = self.canonical_remote(&path);
        Ok(Name {
            id,
            files: vec![File::dummy(canon)],
        })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> Result<Status, Self::Error> {
        let src = self.resolve(&oldpath);
        let dst = self.resolve(&newpath);
        if self.faults.block_target_rename && (dst.exists() || !oldpath.contains(".terratty-part"))
        {
            return Err(StatusCode::PermissionDenied);
        }
        if self.faults.strict_v3_rename && dst.exists() {
            return Err(StatusCode::Failure);
        }
        fs::rename(src, dst).map_err(map_io_err)?;
        Ok(ok_status(id))
    }
}

async fn start_loopback_sftp(root: PathBuf) -> (TestSshServer, SshSession, SftpClient) {
    start_loopback_sftp_with_faults(root, LoopbackFaults::default()).await
}

async fn start_loopback_sftp_with_faults(
    root: PathBuf,
    faults: LoopbackFaults,
) -> (TestSshServer, SshSession, SftpClient) {
    let root_clone = root.clone();
    let cfg = TestServerConfig::new()
        .with_password("sftpuser", "sftppass")
        .with_subsystem(
            "sftp",
            Arc::new(move |channel| {
                let handler = LoopbackSftpHandler::with_faults(root_clone.clone(), faults.clone());
                let drop_trigger = faults.drop_trigger.clone();
                tokio::spawn(async move {
                    let stream = channel.into_stream();
                    if let Some(trigger) = drop_trigger {
                        tokio::select! {
                            _ = russh_sftp::server::run(stream, handler) => {}
                            _ = trigger.notified() => {}
                        }
                    } else {
                        russh_sftp::server::run(stream, handler).await;
                    }
                });
            }),
        );

    let server = TestSshServer::start(cfg).await.expect("start ssh server");
    let client_cfg = SshConnectConfig::new(server.host(), server.port(), "sftpuser")
        .with_auth(vec![SshAuthMethod::Password(SecretString::new("sftppass"))])
        .with_known_hosts(KnownHostsStore::empty())
        .with_host_key_verifier(Arc::new(|_| {
            Box::pin(async { HostKeyDecision::AcceptOnce })
        }));

    let ssh = SshSession::connect(client_cfg).await.expect("ssh connect");
    let sftp = SftpClient::from_ssh_session(&ssh)
        .await
        .expect("open sftp client");
    (server, ssh, sftp)
}

#[tokio::test]
async fn sftp_crud_chmod_and_recursive_remove() {
    let root = temp_dir_for("crud");
    let (_server, ssh, sftp) = start_loopback_sftp(root.clone()).await;

    assert_eq!(sftp.realpath("/").await.unwrap(), "/");
    assert_eq!(sftp.realpath("/a/b/../c").await.unwrap(), "/a/c");

    // mkdir + write files + list_dir ordering (dirs before files, case-insensitive).
    sftp.mkdir("/workspace").await.unwrap();
    sftp.mkdir("/workspace/nested").await.unwrap();
    sftp.write_text_file("/workspace/zebra.txt", "z-content")
        .await
        .unwrap();
    sftp.write_text_file("/workspace/alpha.txt", "a-content")
        .await
        .unwrap();
    sftp.write_text_file("/workspace/nested/deep.txt", "deep")
        .await
        .unwrap();

    let entries = sftp.list_dir("/workspace").await.unwrap();
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["nested", "alpha.txt", "zebra.txt"]);
    assert!(entries[0].is_dir);
    assert!(!entries[1].is_dir);
    assert_eq!(entries[1].size, 9);

    // Rename + stat.
    sftp.rename("/workspace/alpha.txt", "/workspace/beta.txt")
        .await
        .unwrap();
    let beta_stat = sftp.stat("/workspace/beta.txt").await.unwrap();
    assert_eq!(beta_stat.name, "beta.txt");
    assert_eq!(beta_stat.size, 9);

    // chmod via set_permissions.
    sftp.set_permissions("/workspace/beta.txt", 0o750)
        .await
        .unwrap();
    let after_chmod = sftp.stat("/workspace/beta.txt").await.unwrap();
    assert_eq!(after_chmod.name, "beta.txt");
    #[cfg(unix)]
    assert_eq!(after_chmod.permissions, Some(0o750));
    #[cfg(unix)]
    assert_eq!(after_chmod.permissions_octal(), "0750");
    #[cfg(unix)]
    assert_eq!(after_chmod.permissions_rwx(), "-rwxr-x---");

    // Remove single file + recursive directory deletion.
    sftp.remove_file("/workspace/zebra.txt").await.unwrap();
    sftp.remove_dir_recursive("/workspace").await.unwrap();
    let root_entries = sftp.list_dir("/").await.unwrap();
    assert!(root_entries.is_empty());

    sftp.close().await.unwrap();
    ssh.disconnect().await.unwrap();
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn sftp_read_text_file_size_guard_and_binary_rejection() {
    let root = temp_dir_for("text_guard");
    let (_server, ssh, sftp) = start_loopback_sftp(root.clone()).await;

    // Valid UTF-8 text within limit.
    sftp.write_text_file("/notes.md", "Hello SFTP quick editor!\n")
        .await
        .unwrap();
    let content = sftp.read_text_file("/notes.md", Some(1024)).await.unwrap();
    assert_eq!(content, "Hello SFTP quick editor!\n");

    // Oversized file triggers FileTooLarge without reading whole file.
    let big_text = "x".repeat(4096);
    sftp.write_text_file("/oversized.log", &big_text)
        .await
        .unwrap();
    let err = sftp
        .read_text_file("/oversized.log", Some(1024))
        .await
        .expect_err("oversized text file must fail");
    assert!(
        matches!(
            err,
            SftpError::FileTooLarge {
                size: 4096,
                max_bytes: 1024,
                ..
            }
        ),
        "got {err:?}"
    );

    // Binary file containing NUL byte triggers BinaryFile.
    fs::write(root.join("blob.bin"), b"\x7fELF\x00binary-payload").unwrap();
    let bin_err = sftp
        .read_text_file("/blob.bin", Some(4096))
        .await
        .expect_err("binary file must fail");
    assert!(
        matches!(bin_err, SftpError::BinaryFile { .. }),
        "got {bin_err:?}"
    );

    sftp.close().await.unwrap();
    ssh.disconnect().await.unwrap();
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn sftp_streaming_multi_mb_upload_download_and_cancellation() {
    let remote_root = temp_dir_for("stream_remote");
    let local_root = temp_dir_for("stream_local");
    let (_server, ssh, sftp) = start_loopback_sftp(remote_root.clone()).await;

    // Create a 3.5 MiB deterministic payload (28+ chunks at 128 KiB each).
    let payload_len: usize = 3 * 1024 * 1024 + 512 * 1024;
    let payload: Vec<u8> = (0..payload_len).map(|i| ((i * 31) % 251) as u8).collect();
    let src_local = local_root.join("upload_3_5mb.bin");
    fs::write(&src_local, &payload).unwrap();

    // 1. Streaming upload.
    let cancel_up = CancellationToken::new();
    let mut upload_ticks = Vec::new();
    let uploaded = sftp
        .upload_file(&src_local, "/big_file.bin", &cancel_up, |done, total| {
            upload_ticks.push((done, total));
        })
        .await
        .expect("3.5 MiB streaming upload");
    assert_eq!(uploaded, payload_len as u64);
    assert!(
        upload_ticks.len() >= 10,
        "expected chunked progress callbacks"
    );
    assert_eq!(
        upload_ticks.last().copied(),
        Some((payload_len as u64, payload_len as u64))
    );
    assert_eq!(fs::read(remote_root.join("big_file.bin")).unwrap(), payload);

    // 2. Streaming download.
    let dst_local = local_root.join("download_3_5mb.bin");
    let cancel_down = CancellationToken::new();
    let mut download_ticks = Vec::new();
    let downloaded = sftp
        .download_file("/big_file.bin", &dst_local, &cancel_down, |done, total| {
            download_ticks.push((done, total));
        })
        .await
        .expect("3.5 MiB streaming download");
    assert_eq!(downloaded, payload_len as u64);
    assert_eq!(fs::read(&dst_local).unwrap(), payload);

    // 3. Mid-flight cancellation during download removes partial local file.
    let cancelled_local = local_root.join("cancelled.bin");
    let cancel_mid = CancellationToken::new();
    let cancel_trigger = cancel_mid.clone();
    let cancel_err = sftp
        .download_file(
            "/big_file.bin",
            &cancelled_local,
            &cancel_mid,
            move |done, _| {
                if done >= 256 * 1024 {
                    cancel_trigger.cancel();
                }
            },
        )
        .await
        .expect_err("mid-flight cancel must abort download");
    assert!(
        matches!(cancel_err, SftpError::Cancelled),
        "got {cancel_err:?}"
    );
    assert!(
        !cancelled_local.exists(),
        "partial cancelled download file should be removed"
    );

    sftp.close().await.unwrap();
    ssh.disconnect().await.unwrap();
    let _ = fs::remove_dir_all(&remote_root);
    let _ = fs::remove_dir_all(&local_root);
}

#[tokio::test]
async fn transfer_queue_recursive_dirs_and_job_cancel() {
    let remote_root = temp_dir_for("queue_remote");
    let local_src = temp_dir_for("queue_local_src");
    let local_dst = temp_dir_for("queue_local_dst");
    let (_server, ssh, sftp) = start_loopback_sftp(remote_root.clone()).await;

    // Build nested local directory tree.
    fs::create_dir_all(local_src.join("sub/deep")).unwrap();
    fs::write(local_src.join("a.txt"), vec![b'A'; 300_000]).unwrap();
    fs::write(local_src.join("sub/b.txt"), vec![b'B'; 300_000]).unwrap();
    fs::write(local_src.join("sub/deep/c.txt"), vec![b'C'; 300_000]).unwrap();

    let queue = TransferQueue::with_options(sftp.clone(), 2, Duration::from_millis(20));
    let mut progress_rx = queue.subscribe_progress();

    let up_report = queue.enqueue_upload_dir(&local_src, "/uploaded_tree").await;
    assert_eq!(up_report.state(), DirectoryTransferState::Completed);
    assert!(up_report.failures.is_empty());
    let up_ids = up_report.enqueued_job_ids;
    assert_eq!(up_ids.len(), 3);

    for id in &up_ids {
        let finished = queue.wait_job(*id).await.unwrap();
        assert_eq!(finished.status, TransferStatus::Completed);
        assert_eq!(finished.transferred_bytes, 300_000);
    }

    // Download entire directory tree back via queue.
    let down_report = queue
        .enqueue_download_dir("/uploaded_tree", &local_dst)
        .await;
    assert_eq!(down_report.state(), DirectoryTransferState::Completed);
    assert!(down_report.failures.is_empty());
    let down_ids = down_report.enqueued_job_ids;
    assert_eq!(down_ids.len(), 3);

    for id in &down_ids {
        let finished = queue.wait_job(*id).await.unwrap();
        assert_eq!(finished.status, TransferStatus::Completed);
    }

    assert_eq!(fs::read(local_dst.join("a.txt")).unwrap().len(), 300_000);
    assert_eq!(
        fs::read(local_dst.join("sub/b.txt")).unwrap().len(),
        300_000
    );
    assert_eq!(
        fs::read(local_dst.join("sub/deep/c.txt")).unwrap().len(),
        300_000
    );

    // Ensure progress events were broadcast.
    let mut saw_completed = 0usize;
    while let Ok(ev) = progress_rx.try_recv() {
        if ev.status == TransferStatus::Completed {
            saw_completed += 1;
        }
    }
    assert!(saw_completed >= 6);

    // Queue job cancellation: enqueue a 4 MiB upload with concurrency=1 and cancel a queued follower job.
    let big_local = local_src.join("big_cancel_src.bin");
    fs::write(&big_local, vec![0x5Au8; 4 * 1024 * 1024]).unwrap();
    let serial_queue = TransferQueue::with_options(sftp.clone(), 1, Duration::from_millis(20));
    let blocker_id = serial_queue
        .enqueue_upload(&big_local, "/blocker.bin")
        .unwrap();
    let victim_id = serial_queue
        .enqueue_upload(&big_local, "/victim.bin")
        .unwrap();
    assert!(serial_queue.cancel_job(victim_id));
    let victim_state = serial_queue.wait_job(victim_id).await.unwrap();
    assert_eq!(victim_state.status, TransferStatus::Cancelled);
    let blocker_state = serial_queue.wait_job(blocker_id).await.unwrap();
    assert_eq!(blocker_state.status, TransferStatus::Completed);

    sftp.close().await.unwrap();
    ssh.disconnect().await.unwrap();
    let _ = fs::remove_dir_all(&remote_root);
    let _ = fs::remove_dir_all(&local_src);
    let _ = fs::remove_dir_all(&local_dst);
}

#[test]
fn local_pane_operations_match_file_entry_parity() {
    let dir = temp_dir_for("local_pane");
    mkdir_local(&dir.join("folder_b")).unwrap();
    mkdir_local(&dir.join("Folder_a")).unwrap();
    fs::write(dir.join("z_file.txt"), b"hello").unwrap();
    fs::write(dir.join("a_file.txt"), b"world!").unwrap();

    let entries = list_local_dir(&dir).unwrap();
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["Folder_a", "folder_b", "a_file.txt", "z_file.txt"]
    );
    assert!(entries[0].is_dir);
    assert!(!entries[2].is_dir);
    assert_eq!(entries[2].size, 6);

    rename_local(&dir.join("z_file.txt"), &dir.join("m_file.txt")).unwrap();
    let st = stat_local(&dir.join("m_file.txt")).unwrap();
    assert_eq!(st.name, "m_file.txt");
    assert_eq!(st.size, 5);

    delete_local(&dir.join("m_file.txt")).unwrap();
    delete_local(&dir.join("Folder_a")).unwrap();
    let remaining: Vec<String> = list_local_dir(&dir)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(remaining, vec!["folder_b", "a_file.txt"]);

    let _ = fs::remove_dir_all(&dir);
}

fn list_terratty_temp_files(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .expect("read dir for temp file audit")
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().to_string_lossy().into_owned();
            if name.contains(".terratty-part") || name.contains(".terratty-bak") {
                Some(name)
            } else {
                None
            }
        })
        .collect()
}

#[tokio::test]
async fn interrupted_overwrite_preserves_existing_targets_on_cancel_and_disconnect() {
    let remote_root = temp_dir_for("overwrite_remote");
    let local_root = temp_dir_for("overwrite_local");

    let original_remote = b"ORIGINAL-REMOTE-TARGET-CONTENT-DO-NOT-DESTROY";
    let original_local = b"ORIGINAL-LOCAL-TARGET-CONTENT-DO-NOT-DESTROY";
    let new_payload_len: usize = 2 * 1024 * 1024 + 256 * 1024;
    let new_payload: Vec<u8> = (0..new_payload_len)
        .map(|i| ((i * 29 + 7) % 251) as u8)
        .collect();

    let remote_target_fs = remote_root.join("shared.bin");
    let remote_source_fs = remote_root.join("remote_source.bin");
    let local_target_fs = local_root.join("shared.bin");
    let local_source_fs = local_root.join("local_source.bin");

    fs::write(&remote_target_fs, original_remote).unwrap();
    fs::write(&remote_source_fs, &new_payload).unwrap();
    fs::write(&local_target_fs, original_local).unwrap();
    fs::write(&local_source_fs, &new_payload).unwrap();

    // 1. Mid-flight upload cancel and download cancel preserve pre-existing targets byte-for-byte.
    {
        let (_server, ssh, sftp) = start_loopback_sftp(remote_root.clone()).await;

        let cancel_up = CancellationToken::new();
        let trigger_up = cancel_up.clone();
        let up_err = sftp
            .upload_file(
                &local_source_fs,
                "/shared.bin",
                &cancel_up,
                move |done, _| {
                    if done >= 256 * 1024 {
                        trigger_up.cancel();
                    }
                },
            )
            .await
            .expect_err("mid-flight upload cancel must fail");
        assert!(matches!(up_err, SftpError::Cancelled), "got {up_err:?}");
        assert_eq!(fs::read(&remote_target_fs).unwrap(), original_remote);
        assert!(
            list_terratty_temp_files(&remote_root).is_empty(),
            "remote temp files left behind after upload cancel: {:?}",
            list_terratty_temp_files(&remote_root)
        );

        let cancel_down = CancellationToken::new();
        let trigger_down = cancel_down.clone();
        let down_err = sftp
            .download_file(
                "/remote_source.bin",
                &local_target_fs,
                &cancel_down,
                move |done, _| {
                    if done >= 256 * 1024 {
                        trigger_down.cancel();
                    }
                },
            )
            .await
            .expect_err("mid-flight download cancel must fail");
        assert!(matches!(down_err, SftpError::Cancelled), "got {down_err:?}");
        assert_eq!(fs::read(&local_target_fs).unwrap(), original_local);
        assert!(
            list_terratty_temp_files(&local_root).is_empty(),
            "local temp files left behind after download cancel: {:?}",
            list_terratty_temp_files(&local_root)
        );

        // OverwritePolicy::FailIfExists and SkipIfExists preserve existing targets.
        let fail_up = sftp
            .upload_file_with_policy(
                &local_source_fs,
                "/shared.bin",
                OverwritePolicy::FailIfExists,
                &CancellationToken::new(),
                |_, _| {},
            )
            .await
            .expect_err("FailIfExists must reject existing remote target");
        assert!(
            matches!(fail_up, SftpError::AlreadyExists { .. }),
            "got {fail_up:?}"
        );
        assert_eq!(fs::read(&remote_target_fs).unwrap(), original_remote);

        let skip_down = sftp
            .download_file_with_policy(
                "/remote_source.bin",
                &local_target_fs,
                OverwritePolicy::SkipIfExists,
                &CancellationToken::new(),
                |_, _| {},
            )
            .await
            .expect("SkipIfExists should succeed without overwriting");
        assert_eq!(skip_down, 0);
        assert_eq!(fs::read(&local_target_fs).unwrap(), original_local);

        sftp.close().await.unwrap();
        ssh.disconnect().await.unwrap();
    }

    // 2. Simulated disconnect mid-upload preserves existing remote target byte-for-byte.
    {
        let faults = LoopbackFaults {
            drop_after_write_bytes: Some(256 * 1024),
            drop_trigger: Some(Arc::new(Notify::new())),
            ..LoopbackFaults::default()
        };
        let (_server, _ssh, sftp) =
            start_loopback_sftp_with_faults(remote_root.clone(), faults).await;
        sftp.set_timeout(2);

        let up_err = sftp
            .upload_file(
                &local_source_fs,
                "/shared.bin",
                &CancellationToken::new(),
                |_, _| {},
            )
            .await
            .expect_err("mid-upload disconnect must return an error");
        assert!(!matches!(up_err, SftpError::Cancelled), "got {up_err:?}");
        assert_eq!(
            fs::read(&remote_target_fs).unwrap(),
            original_remote,
            "existing remote target must remain byte-for-byte intact after disconnect"
        );
    }

    // 3. Simulated disconnect mid-download preserves existing local target byte-for-byte and removes temp file.
    {
        let faults = LoopbackFaults {
            drop_after_read_bytes: Some(256 * 1024),
            drop_trigger: Some(Arc::new(Notify::new())),
            ..LoopbackFaults::default()
        };
        let (_server, _ssh, sftp) =
            start_loopback_sftp_with_faults(remote_root.clone(), faults).await;
        sftp.set_timeout(2);

        let down_err = sftp
            .download_file(
                "/remote_source.bin",
                &local_target_fs,
                &CancellationToken::new(),
                |_, _| {},
            )
            .await
            .expect_err("mid-download disconnect must return an error");
        assert!(
            !matches!(down_err, SftpError::Cancelled),
            "got {down_err:?}"
        );
        assert_eq!(
            fs::read(&local_target_fs).unwrap(),
            original_local,
            "existing local target must remain byte-for-byte intact after disconnect"
        );
        assert!(
            list_terratty_temp_files(&local_root).is_empty(),
            "local temp files left behind after download disconnect: {:?}",
            list_terratty_temp_files(&local_root)
        );
    }

    // 4. Completed overwrite succeeds cleanly even on strict SFTP v3 servers that reject rename-over-existing.
    {
        let faults = LoopbackFaults {
            strict_v3_rename: true,
            ..LoopbackFaults::default()
        };
        let (_server, ssh, sftp) =
            start_loopback_sftp_with_faults(remote_root.clone(), faults).await;

        let uploaded = sftp
            .upload_file(
                &local_source_fs,
                "/shared.bin",
                &CancellationToken::new(),
                |_, _| {},
            )
            .await
            .expect("completed overwrite upload should replace target");
        assert_eq!(uploaded, new_payload.len() as u64);
        assert_eq!(fs::read(&remote_target_fs).unwrap(), new_payload);
        // Remove any orphaned remote temp file from the simulated hard-disconnect test above before checking clean state.
        let downloaded = sftp
            .download_file(
                "/shared.bin",
                &local_target_fs,
                &CancellationToken::new(),
                |_, _| {},
            )
            .await
            .expect("completed overwrite download should replace target");
        assert_eq!(downloaded, new_payload.len() as u64);
        assert_eq!(fs::read(&local_target_fs).unwrap(), new_payload);
        assert!(list_terratty_temp_files(&local_root).is_empty());

        sftp.close().await.unwrap();
        ssh.disconnect().await.unwrap();
    }

    let _ = fs::remove_dir_all(&remote_root);
    let _ = fs::remove_dir_all(&local_root);
}

#[tokio::test]
async fn directory_transfer_reports_partial_success_with_accessible_and_failing_subdirs() {
    let remote_root = temp_dir_for("dir_partial_remote");
    let local_src = temp_dir_for("dir_partial_local_src");
    let local_dst = temp_dir_for("dir_partial_local_dst");

    // Prepare remote tree with one denied subdir (sorting first) and one accessible subdir.
    fs::create_dir_all(remote_root.join("remote_tree/aaa_denied")).unwrap();
    fs::create_dir_all(remote_root.join("remote_tree/zzz_accessible")).unwrap();
    fs::write(
        remote_root.join("remote_tree/aaa_denied/secret.txt"),
        b"secret",
    )
    .unwrap();
    fs::write(
        remote_root.join("remote_tree/zzz_accessible/ok.txt"),
        b"accessible-download",
    )
    .unwrap();

    // Prepare local tree with one failing subdir (remote mkdir denied) and one accessible subdir.
    fs::create_dir_all(local_src.join("aaa_denied")).unwrap();
    fs::create_dir_all(local_src.join("zzz_accessible")).unwrap();
    fs::write(local_src.join("aaa_denied/blocked.txt"), b"blocked").unwrap();
    fs::write(
        local_src.join("zzz_accessible/ok.txt"),
        b"accessible-upload",
    )
    .unwrap();

    let mut faults = LoopbackFaults::default();
    faults
        .fail_opendir_paths
        .insert("/remote_tree/aaa_denied".to_string());
    faults
        .fail_mkdir_paths
        .insert("/uploaded_tree/aaa_denied".to_string());

    let (_server, ssh, sftp) = start_loopback_sftp_with_faults(remote_root.clone(), faults).await;
    let queue = TransferQueue::with_options(sftp.clone(), 2, Duration::from_millis(10));

    // 1. Recursive download partial success.
    let down_report = queue.enqueue_download_dir("/remote_tree", &local_dst).await;
    assert_eq!(down_report.direction, TransferDirection::Download);
    assert_eq!(down_report.state(), DirectoryTransferState::PartialSuccess);
    assert_eq!(down_report.enqueued_count(), 1);
    assert_eq!(down_report.failed_count(), 1);
    assert_eq!(down_report.failures[0].path, "/remote_tree/aaa_denied");
    assert!(down_report.format_summary().contains("partial"));
    assert!(
        down_report
            .format_summary()
            .contains("/remote_tree/aaa_denied")
    );

    let down_job = queue
        .wait_job(down_report.enqueued_job_ids[0])
        .await
        .unwrap();
    assert_eq!(down_job.status, TransferStatus::Completed);
    assert_eq!(
        fs::read(local_dst.join("zzz_accessible/ok.txt")).unwrap(),
        b"accessible-download"
    );

    // 2. Recursive upload partial success.
    let up_report = queue.enqueue_upload_dir(&local_src, "/uploaded_tree").await;
    assert_eq!(up_report.direction, TransferDirection::Upload);
    assert_eq!(up_report.state(), DirectoryTransferState::PartialSuccess);
    assert_eq!(up_report.enqueued_count(), 1);
    assert_eq!(up_report.failed_count(), 1);
    assert_eq!(up_report.failures[0].path, "/uploaded_tree/aaa_denied");
    assert!(up_report.format_summary().contains("partial"));
    assert!(
        up_report
            .format_summary()
            .contains("/uploaded_tree/aaa_denied")
    );

    let up_job = queue.wait_job(up_report.enqueued_job_ids[0]).await.unwrap();
    assert_eq!(up_job.status, TransferStatus::Completed);
    assert_eq!(
        fs::read(remote_root.join("uploaded_tree/zzz_accessible/ok.txt")).unwrap(),
        b"accessible-upload"
    );

    sftp.close().await.unwrap();
    ssh.disconnect().await.unwrap();
    let _ = fs::remove_dir_all(&remote_root);
    let _ = fs::remove_dir_all(&local_src);
    let _ = fs::remove_dir_all(&local_dst);
}

#[tokio::test]
async fn feature02_multiselect_conflict_preview_skip_keep_both_and_cancel_replace() {
    let remote_root = temp_dir_for("f02_multi_remote");
    let local_src = temp_dir_for("f02_multi_local_src");
    let local_dst = temp_dir_for("f02_multi_local_dst");
    let (_server, ssh, sftp) = start_loopback_sftp(remote_root.clone()).await;

    // Prepare 5 local files; select 3 non-contiguous regular files: f1, f3, f5.
    for i in 1..=5 {
        fs::write(
            local_src.join(format!("f{i}.txt")),
            format!("local-content-{i}").as_bytes(),
        )
        .unwrap();
    }
    let selected_upload = vec![
        local_src.join("f1.txt"),
        local_src.join("f3.txt"),
        local_src.join("f5.txt"),
    ];

    let queue = TransferQueue::with_options(sftp.clone(), 2, Duration::from_millis(10))
        .with_host_identity("host-f02");

    // 1. Upload with 1 colliding file -> verify Skip leaves existing file intact and counts match.
    fs::create_dir_all(remote_root.join("skip_dest")).unwrap();
    fs::write(
        remote_root.join("skip_dest/f3.txt"),
        b"EXISTING-REMOTE-F3-KEEP",
    )
    .unwrap();

    let preview_skip = queue
        .preflight_batch_upload(&selected_upload, "/skip_dest")
        .await
        .expect("preflight_batch_upload skip");
    assert_eq!(preview_skip.conflict_count(), 1);
    assert_eq!(preview_skip.counts_by_resolution(), (2, 0, 0, 1));
    let colliding = preview_skip
        .items
        .iter()
        .find(|i| i.file_name == "f3.txt")
        .unwrap();
    assert!(colliding.has_conflict);
    assert_eq!(colliding.resolution, ConflictResolution::Skip);
    assert_eq!(colliding.keep_both_name.as_deref(), Some("f3 (1).txt"));

    let skip_batch_id = queue
        .enqueue_batch_from_preview(preview_skip)
        .expect("enqueue skip batch");
    let skip_batch = queue.wait_batch(skip_batch_id).await.unwrap();
    let skip_counts = skip_batch.counts();
    assert_eq!(skip_counts.total, 3);
    assert_eq!(skip_counts.completed, 2);
    assert_eq!(skip_counts.skipped, 1);
    assert_eq!(skip_counts.failed, 0);
    assert_eq!(
        fs::read(remote_root.join("skip_dest/f1.txt")).unwrap(),
        b"local-content-1"
    );
    assert_eq!(
        fs::read(remote_root.join("skip_dest/f3.txt")).unwrap(),
        b"EXISTING-REMOTE-F3-KEEP"
    );
    assert_eq!(
        fs::read(remote_root.join("skip_dest/f5.txt")).unwrap(),
        b"local-content-5"
    );

    // 2. Upload with 1 colliding file -> verify KeepBoth preserves original and creates f3 (1).txt.
    fs::create_dir_all(remote_root.join("keep_dest")).unwrap();
    fs::write(
        remote_root.join("keep_dest/f3.txt"),
        b"EXISTING-REMOTE-F3-ORIG",
    )
    .unwrap();

    let mut preview_keep = queue
        .preflight_batch_upload(&selected_upload, "/keep_dest")
        .await
        .expect("preflight_batch_upload keep_both");
    preview_keep.set_all_conflicts(ConflictResolution::KeepBoth);
    assert_eq!(preview_keep.counts_by_resolution(), (2, 0, 1, 0));

    let keep_batch_id = queue
        .enqueue_batch_from_preview(preview_keep)
        .expect("enqueue keep_both batch");
    let keep_batch = queue.wait_batch(keep_batch_id).await.unwrap();
    let keep_counts = keep_batch.counts();
    assert_eq!(keep_counts.total, 3);
    assert_eq!(keep_counts.completed, 3);
    assert_eq!(keep_counts.skipped, 0);
    assert_eq!(keep_counts.failed, 0);
    assert_eq!(
        fs::read(remote_root.join("keep_dest/f3.txt")).unwrap(),
        b"EXISTING-REMOTE-F3-ORIG"
    );
    assert_eq!(
        fs::read(remote_root.join("keep_dest/f3 (1).txt")).unwrap(),
        b"local-content-3"
    );

    // 3. Cancel an in-flight Replace transfer -> existing target bytes remain 100% intact.
    let original_big = b"ORIGINAL-REMOTE-BIG-CONTENT-MUST-REMAIN-INTACT";
    let new_big_payload: Vec<u8> = (0..(3 * 1024 * 1024 + 512 * 1024))
        .map(|i| ((i * 19 + 3) % 251) as u8)
        .collect();
    let local_big = local_src.join("replace_big.bin");
    fs::write(&local_big, &new_big_payload).unwrap();
    fs::write(remote_root.join("replace_big.bin"), original_big).unwrap();

    let mut preview_replace = queue
        .preflight_batch_upload(&[local_big], "/")
        .await
        .expect("preflight replace");
    preview_replace.set_all_conflicts(ConflictResolution::Replace);

    let mut progress_rx = queue.subscribe_progress();
    let replace_batch_id = queue
        .enqueue_batch_from_preview(preview_replace)
        .expect("enqueue replace batch");
    let replace_job_id = queue.batch(replace_batch_id).unwrap().tasks[0]
        .active_job_id
        .expect("replace job id");

    // Cancel as soon as at least 256 KiB has streamed into the sibling temp file.
    while let Ok(ev) = progress_rx.recv().await {
        if ev.job_id == replace_job_id && ev.transferred_bytes >= 256 * 1024 {
            queue.cancel_job(replace_job_id);
            break;
        }
        if ev.job_id == replace_job_id && ev.status.is_terminal() {
            break;
        }
    }

    let replace_batch = queue.wait_batch(replace_batch_id).await.unwrap();
    let task = &replace_batch.tasks[0];
    assert_eq!(task.status, TransferStatus::Cancelled);
    assert_eq!(task.failure_kind, Some(TransferFailureKind::Cancelled));
    assert!(task.receipt.is_none());
    assert_eq!(
        fs::read(remote_root.join("replace_big.bin")).unwrap(),
        original_big,
        "cancelled Replace must preserve existing remote target byte-for-byte"
    );
    assert!(
        list_terratty_temp_files(&remote_root).is_empty(),
        "temp files left after cancelled Replace"
    );

    // 4. Multi-select Download with 3 non-contiguous files & 1 colliding local file (KeepBoth).
    fs::write(local_dst.join("f3.txt"), b"EXISTING-LOCAL-F3-ORIG").unwrap();
    let remote_selected = vec![
        "/skip_dest/f1.txt".to_string(),
        "/skip_dest/f3.txt".to_string(),
        "/skip_dest/f5.txt".to_string(),
    ];
    let mut dl_preview = queue
        .preflight_batch_download(&remote_selected, &local_dst)
        .await
        .expect("preflight_batch_download");
    assert_eq!(dl_preview.conflict_count(), 1);
    dl_preview.set_all_conflicts(ConflictResolution::KeepBoth);
    let dl_batch_id = queue.enqueue_batch_from_preview(dl_preview).unwrap();
    let dl_batch = queue.wait_batch(dl_batch_id).await.unwrap();
    assert_eq!(dl_batch.counts().completed, 3);
    assert_eq!(
        fs::read(local_dst.join("f3.txt")).unwrap(),
        b"EXISTING-LOCAL-F3-ORIG"
    );
    assert_eq!(
        fs::read(local_dst.join("f3 (1).txt")).unwrap(),
        b"EXISTING-REMOTE-F3-KEEP"
    );

    sftp.close().await.unwrap();
    ssh.disconnect().await.unwrap();
    let _ = fs::remove_dir_all(&remote_root);
    let _ = fs::remove_dir_all(&local_src);
    let _ = fs::remove_dir_all(&local_dst);
}

#[tokio::test]
async fn feature02_target_changed_guard_safe_replace_fallback_and_write_failure() {
    let remote_root = temp_dir_for("f02_guard_remote");
    let local_root = temp_dir_for("f02_guard_local");

    // 1. Target-changed-after-preview guard for both upload and download, plus late-arrival MustNotExist.
    {
        let (_server, ssh, sftp) = start_loopback_sftp(remote_root.clone()).await;
        let queue = TransferQueue::with_options(sftp.clone(), 2, Duration::from_millis(10))
            .with_host_identity("host-guard");

        let local_src = local_root.join("doc.txt");
        fs::write(&local_src, b"new-upload-payload").unwrap();
        fs::write(remote_root.join("doc.txt"), b"v1-preview").unwrap();

        let mut up_preview = queue
            .preflight_batch_upload(std::slice::from_ref(&local_src), "/")
            .await
            .unwrap();
        up_preview.set_all_conflicts(ConflictResolution::Replace);

        // Mutate remote target AFTER preview and BEFORE commit.
        fs::write(
            remote_root.join("doc.txt"),
            b"v2-concurrent-remote-change-must-not-be-overwritten",
        )
        .unwrap();

        let up_batch_id = queue.enqueue_batch_from_preview(up_preview).unwrap();
        let up_batch = queue.wait_batch(up_batch_id).await.unwrap();
        let up_task = &up_batch.tasks[0];
        assert!(matches!(up_task.status, TransferStatus::Failed(_)));
        assert!(
            matches!(
                up_task.failure_kind,
                Some(TransferFailureKind::TargetChanged { .. })
            ),
            "expected TargetChanged failure kind, got {:?}",
            up_task.failure_kind
        );
        assert!(up_task.receipt.is_none());
        assert_eq!(
            fs::read(remote_root.join("doc.txt")).unwrap(),
            b"v2-concurrent-remote-change-must-not-be-overwritten"
        );
        assert!(list_terratty_temp_files(&remote_root).is_empty());

        // Download target-changed-after-preview guard.
        let local_dl_dir = local_root.join("dl");
        fs::create_dir_all(&local_dl_dir).unwrap();
        let local_dl_target = local_dl_dir.join("doc.txt");
        fs::write(&local_dl_target, b"local-v1").unwrap();

        let mut dl_preview = queue
            .preflight_batch_download(&["/doc.txt".to_string()], &local_dl_dir)
            .await
            .unwrap();
        dl_preview.set_all_conflicts(ConflictResolution::Replace);

        // Mutate local target after preview.
        fs::write(&local_dl_target, b"local-v2-concurrent-edit-preserve").unwrap();

        let dl_batch_id = queue.enqueue_batch_from_preview(dl_preview).unwrap();
        let dl_batch = queue.wait_batch(dl_batch_id).await.unwrap();
        assert!(matches!(
            dl_batch.tasks[0].failure_kind,
            Some(TransferFailureKind::TargetChanged { .. })
        ));
        assert_eq!(
            fs::read(&local_dl_target).unwrap(),
            b"local-v2-concurrent-edit-preserve"
        );
        assert!(list_terratty_temp_files(&local_dl_dir).is_empty());

        // Late-arrival guard: target did not exist at preview, appears before commit.
        let late_src = local_root.join("late.txt");
        fs::write(&late_src, b"my-late-upload").unwrap();
        let late_preview = queue
            .preflight_batch_upload(&[late_src], "/")
            .await
            .unwrap();
        assert_eq!(late_preview.conflict_count(), 0);
        fs::write(remote_root.join("late.txt"), b"created-by-other-user").unwrap();
        let late_batch_id = queue.enqueue_batch_from_preview(late_preview).unwrap();
        let late_batch = queue.wait_batch(late_batch_id).await.unwrap();
        assert!(matches!(
            late_batch.tasks[0].failure_kind,
            Some(TransferFailureKind::TargetChanged { .. })
        ));
        assert_eq!(
            fs::read(remote_root.join("late.txt")).unwrap(),
            b"created-by-other-user"
        );

        sftp.close().await.unwrap();
        ssh.disconnect().await.unwrap();
    }

    // 2. Remote server unable to safely replace surfaces SafeReplaceUnsupported + Save-As recovery.
    {
        let faults = LoopbackFaults {
            block_target_rename: true,
            ..LoopbackFaults::default()
        };
        let (_server, ssh, sftp) =
            start_loopback_sftp_with_faults(remote_root.clone(), faults).await;
        let queue = TransferQueue::with_options(sftp.clone(), 2, Duration::from_millis(10))
            .with_host_identity("host-strict");

        let locked_local = local_root.join("locked.txt");
        fs::write(&locked_local, b"replacement-body").unwrap();
        fs::write(remote_root.join("locked.txt"), b"LOCKED-ORIGINAL-BODY").unwrap();

        let mut preview = queue
            .preflight_batch_upload(&[locked_local], "/")
            .await
            .unwrap();
        preview.set_all_conflicts(ConflictResolution::Replace);
        let batch_id = queue.enqueue_batch_from_preview(preview).unwrap();
        let batch = queue.wait_batch(batch_id).await.unwrap();
        let task = &batch.tasks[0];
        let suggested = match &task.failure_kind {
            Some(TransferFailureKind::SafeReplaceUnsupported {
                suggested_save_as, ..
            }) => suggested_save_as.clone(),
            other => panic!("expected SafeReplaceUnsupported, got {other:?}"),
        };
        assert_eq!(suggested, "locked (1).txt");
        assert_eq!(
            fs::read(remote_root.join("locked.txt")).unwrap(),
            b"LOCKED-ORIGINAL-BODY"
        );
        assert!(list_terratty_temp_files(&remote_root).is_empty());

        // Recover via Save-As copy in the same batch without touching the original file.
        let save_as_job = queue
            .retry_task_save_as(batch_id, task.task_id, &suggested)
            .await
            .expect("retry_task_save_as");
        let finished_job = queue.wait_job(save_as_job).await.unwrap();
        assert_eq!(finished_job.status, TransferStatus::Completed);
        let updated_batch = queue.batch(batch_id).unwrap();
        assert_eq!(updated_batch.tasks[0].retry_count, 1);
        assert_eq!(updated_batch.tasks[0].attempts.len(), 2);
        assert_eq!(
            fs::read(remote_root.join("locked.txt")).unwrap(),
            b"LOCKED-ORIGINAL-BODY"
        );
        assert_eq!(
            fs::read(remote_root.join("locked (1).txt")).unwrap(),
            b"replacement-body"
        );

        sftp.close().await.unwrap();
        ssh.disconnect().await.unwrap();
    }

    // 3. Simulated disk-full / mid-write failure preserves existing target and records accurate failure.
    {
        let faults = LoopbackFaults {
            fail_write_after_bytes: Some(256 * 1024),
            ..LoopbackFaults::default()
        };
        let (_server, ssh, sftp) =
            start_loopback_sftp_with_faults(remote_root.clone(), faults).await;
        let queue = TransferQueue::with_options(sftp.clone(), 1, Duration::from_millis(10));

        let big_local = local_root.join("diskfull.bin");
        fs::write(&big_local, vec![0xABu8; 512 * 1024]).unwrap();
        fs::write(remote_root.join("diskfull.bin"), b"PRE-EXISTING-TARGET").unwrap();

        let mut preview = queue
            .preflight_batch_upload(&[big_local], "/")
            .await
            .unwrap();
        preview.set_all_conflicts(ConflictResolution::Replace);
        let batch_id = queue.enqueue_batch_from_preview(preview).unwrap();
        let batch = queue.wait_batch(batch_id).await.unwrap();
        assert!(matches!(batch.tasks[0].status, TransferStatus::Failed(_)));
        assert_eq!(
            batch.tasks[0].failure_kind,
            Some(TransferFailureKind::Transport)
        );
        assert_eq!(
            fs::read(remote_root.join("diskfull.bin")).unwrap(),
            b"PRE-EXISTING-TARGET"
        );
        assert!(list_terratty_temp_files(&remote_root).is_empty());

        sftp.close().await.unwrap();
        ssh.disconnect().await.unwrap();
    }

    let _ = fs::remove_dir_all(&remote_root);
    let _ = fs::remove_dir_all(&local_root);
}

#[tokio::test]
async fn feature08_retry_failed_only_preserves_succeeded_receipts_and_prompts_on_source_change() {
    let remote_root = temp_dir_for("f08_retry_remote");
    let local_src = temp_dir_for("f08_retry_local");
    let persist_file = local_src.join("batches.json");

    // Prepare 10 local regular files.
    let mut local_files = Vec::new();
    for idx in 1..=10u32 {
        let path = local_src.join(format!("item_{idx:02}.txt"));
        fs::write(&path, format!("initial-payload-{idx:02}").as_bytes()).unwrap();
        local_files.push(path);
    }

    // Attempt 1: fault-inject failures on exactly 3 items (03, 07, 09).
    let faults_attempt1 = LoopbackFaults {
        fail_open_write_substrings: vec![
            "item_03.txt".to_string(),
            "item_07.txt".to_string(),
            "item_09.txt".to_string(),
        ],
        ..LoopbackFaults::default()
    };
    let (_server1, ssh1, sftp1) =
        start_loopback_sftp_with_faults(remote_root.clone(), faults_attempt1).await;

    let queue = TransferQueue::with_options(sftp1.clone(), 3, Duration::from_millis(10))
        .with_host_identity("host-f08");
    assert_eq!(queue.enable_persistence(&persist_file).unwrap(), 0);

    let preview = queue
        .preflight_batch_upload(&local_files, "/")
        .await
        .expect("preflight 10 files");
    assert_eq!(preview.items.len(), 10);
    assert_eq!(preview.conflict_count(), 0);

    let batch_id = queue.enqueue_batch_from_preview(preview).unwrap();
    let batch_after_1 = queue.wait_batch(batch_id).await.unwrap();
    let counts_1 = batch_after_1.counts();
    assert_eq!(counts_1.total, 10);
    assert_eq!(counts_1.completed, 7);
    assert_eq!(counts_1.failed, 3);
    assert_eq!(queue.list_jobs().len(), 10);

    let original_receipts: HashMap<_, _> = batch_after_1
        .tasks
        .iter()
        .filter_map(|t| t.receipt.clone().map(|r| (t.task_id, r)))
        .collect();
    assert_eq!(original_receipts.len(), 7);

    // Drop old session and recover with a fresh healthy SFTP connection that logs every write open.
    sftp1.close().await.unwrap();
    ssh1.disconnect().await.unwrap();

    let recovered_write_opens = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let faults_recovered = LoopbackFaults {
        opened_write_paths: Some(Arc::clone(&recovered_write_opens)),
        ..LoopbackFaults::default()
    };
    let (_server2, ssh2, sftp2) =
        start_loopback_sftp_with_faults(remote_root.clone(), faults_recovered).await;
    queue.rebind_client(sftp2.clone());

    // Modify 1 of the 3 failed source files (item_07.txt) before retrying.
    fs::write(
        local_src.join("item_07.txt"),
        b"MODIFIED-SOURCE-PAYLOAD-FOR-ITEM-07-LONGER",
    )
    .unwrap();

    let mut retry_report = queue
        .preflight_retry_batch(batch_id, None)
        .await
        .expect("preflight_retry_batch");
    assert_eq!(retry_report.items.len(), 3);
    assert!(retry_report.needs_confirmation());
    assert_eq!(retry_report.changed_source_count(), 1);
    assert_eq!(retry_report.target_conflict_count(), 0);

    let changed_item = retry_report
        .items
        .iter()
        .find(|i| i.file_name == "item_07.txt")
        .expect("item_07 in retry report");
    assert!(matches!(
        changed_item.source_status,
        SourceCheckStatus::Changed { .. }
    ));

    // Retrying without explicit confirmation of the changed source must be rejected with 0 new jobs.
    let unconfirmed_err = queue
        .execute_retry_batch(retry_report.clone())
        .expect_err("unconfirmed changed source must require prompt confirmation");
    assert!(
        matches!(
            unconfirmed_err,
            SftpError::SourceChangedConfirmationRequired { .. }
        ),
        "got {unconfirmed_err:?}"
    );
    assert_eq!(queue.list_jobs().len(), 10);

    // Confirm the source change and execute retry within the exact same BatchId.
    retry_report.confirm_all_source_changes();
    let exec_res = queue
        .execute_retry_batch(retry_report)
        .expect("execute_retry_batch after confirmation");
    assert_eq!(exec_res.batch_id, batch_id);
    assert_eq!(exec_res.enqueued_task_ids.len(), 3);
    assert_eq!(exec_res.enqueued_job_ids.len(), 3);
    assert_eq!(queue.list_jobs().len(), 13);

    let batch_after_2 = queue.wait_batch(batch_id).await.unwrap();
    let counts_2 = batch_after_2.counts();
    assert_eq!(counts_2.total, 10);
    assert_eq!(counts_2.completed, 10);
    assert_eq!(counts_2.failed, 0);

    // Verify the 7 succeeded items kept their original receipts and were NEVER rewritten.
    let write_opens = recovered_write_opens.lock().unwrap().clone();
    assert_eq!(
        write_opens.len(),
        3,
        "only the 3 failed files may be opened for write on retry, got {write_opens:?}"
    );
    for task in &batch_after_2.tasks {
        if let Some(orig_receipt) = original_receipts.get(&task.task_id) {
            assert_eq!(task.retry_count, 0);
            assert_eq!(task.attempts.len(), 1);
            assert_eq!(task.receipt.as_ref(), Some(orig_receipt));
            assert!(
                !write_opens.iter().any(|p| p.contains(&task.file_name)),
                "succeeded file {} must never be rewritten on retry",
                task.file_name
            );
        } else {
            assert_eq!(task.retry_count, 1);
            assert_eq!(task.attempts.len(), 2);
            assert!(matches!(task.attempts[0].status, TransferStatus::Failed(_)));
            assert_eq!(task.attempts[1].status, TransferStatus::Completed);
            assert_eq!(task.receipt.as_ref().map(|r| r.attempt), Some(2));
        }
    }

    assert_eq!(
        fs::read(remote_root.join("item_03.txt")).unwrap(),
        b"initial-payload-03"
    );
    assert_eq!(
        fs::read(remote_root.join("item_07.txt")).unwrap(),
        b"MODIFIED-SOURCE-PAYLOAD-FOR-ITEM-07-LONGER"
    );
    assert_eq!(
        fs::read(remote_root.join("item_09.txt")).unwrap(),
        b"initial-payload-09"
    );

    // Verify persisted batch JSON reloads cleanly with intact BatchId, TaskIds, attempts, and receipts.
    let reloaded_queue = TransferQueue::new(sftp2.clone()).with_host_identity("host-f08");
    assert_eq!(
        reloaded_queue
            .load_batches_from_path(&persist_file)
            .unwrap(),
        1
    );
    let reloaded_batch = reloaded_queue.batch(batch_id).expect("persisted batch");
    assert_eq!(reloaded_batch, batch_after_2);

    sftp2.close().await.unwrap();
    ssh2.disconnect().await.unwrap();
    let _ = fs::remove_dir_all(&remote_root);
    let _ = fs::remove_dir_all(&local_src);
}

#[tokio::test]
async fn feature08_selective_retry_target_collision_and_host_mismatch_guard() {
    let remote_root = temp_dir_for("f08_sel_remote");
    let local_src = temp_dir_for("f08_sel_local");

    let names = ["a.txt", "b.txt", "c.txt", "d.txt"];
    let mut local_files = Vec::new();
    for name in names {
        let p = local_src.join(name);
        fs::write(&p, format!("payload-{name}").as_bytes()).unwrap();
        local_files.push(p);
    }

    // Attempt 1: fail b.txt and d.txt; let a.txt and c.txt succeed.
    let faults_1 = LoopbackFaults {
        fail_open_write_substrings: vec!["b.txt".to_string(), "d.txt".to_string()],
        ..LoopbackFaults::default()
    };
    let (_server1, ssh1, sftp1) =
        start_loopback_sftp_with_faults(remote_root.clone(), faults_1).await;
    let queue = TransferQueue::with_options(sftp1.clone(), 2, Duration::from_millis(10))
        .with_host_identity("host-alpha");

    let preview = queue
        .preflight_batch_upload(&local_files, "/")
        .await
        .unwrap();
    let batch_id = queue.enqueue_batch_from_preview(preview).unwrap();
    let batch_1 = queue.wait_batch(batch_id).await.unwrap();
    assert_eq!(batch_1.counts().completed, 2);
    assert_eq!(batch_1.counts().failed, 2);

    let b_task_id = batch_1
        .tasks
        .iter()
        .find(|t| t.file_name == "b.txt")
        .unwrap()
        .task_id;
    let orig_a_receipt = batch_1
        .tasks
        .iter()
        .find(|t| t.file_name == "a.txt")
        .unwrap()
        .receipt
        .clone()
        .unwrap();
    let orig_c_receipt = batch_1
        .tasks
        .iter()
        .find(|t| t.file_name == "c.txt")
        .unwrap()
        .receipt
        .clone()
        .unwrap();

    sftp1.close().await.unwrap();
    ssh1.disconnect().await.unwrap();

    // Recover session with healthy server logging write opens.
    let opened_writes = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let faults_2 = LoopbackFaults {
        opened_write_paths: Some(Arc::clone(&opened_writes)),
        ..LoopbackFaults::default()
    };
    let (_server2, ssh2, sftp2) =
        start_loopback_sftp_with_faults(remote_root.clone(), faults_2).await;
    queue.rebind_client(sftp2.clone());

    // Host mismatch guard prevents retrying a batch belonging to another host.
    queue.set_host_identity("host-beta");
    let mismatch_err = queue
        .preflight_retry_batch(batch_id, None)
        .await
        .expect_err("host mismatch must reject retry preflight");
    assert!(matches!(mismatch_err, SftpError::HostMismatch { .. }));

    let save_as_mismatch = queue
        .retry_task_save_as(batch_id, b_task_id, "b-alt.txt")
        .await
        .expect_err("host mismatch must reject retry_task_save_as");
    assert!(matches!(save_as_mismatch, SftpError::HostMismatch { .. }));

    let stale_preview = BatchPreflightPreview {
        host_identity: "host-alpha".to_string(),
        direction: TransferDirection::Upload,
        items: Vec::new(),
    };
    let enqueue_mismatch = queue
        .enqueue_batch_from_preview(stale_preview)
        .expect_err("host mismatch must reject enqueue_batch_from_preview");
    assert!(matches!(enqueue_mismatch, SftpError::HostMismatch { .. }));

    queue.set_host_identity("host-alpha");

    // Simulate a remote target collision appearing at /b.txt before retrying b.txt.
    fs::write(remote_root.join("b.txt"), b"REMOTE-COLLISION-BEFORE-RETRY").unwrap();

    // Selective retry of ONLY b.txt detects the new target collision.
    let mut b_report = queue
        .preflight_retry_batch(batch_id, Some(&[b_task_id]))
        .await
        .expect("selective preflight retry");
    assert_eq!(b_report.items.len(), 1);
    assert_eq!(b_report.items[0].file_name, "b.txt");
    assert!(b_report.items[0].target_conflict);
    assert_eq!(b_report.target_conflict_count(), 1);
    assert!(b_report.needs_confirmation());
    assert_eq!(
        b_report.items[0].keep_both_name.as_deref(),
        Some("b (1).txt")
    );

    b_report.set_item_resolution(b_task_id, ConflictResolution::KeepBoth);
    let b_exec = queue
        .execute_retry_batch(b_report)
        .expect("selective retry KeepBoth");
    assert_eq!(b_exec.enqueued_task_ids, vec![b_task_id]);
    assert_eq!(b_exec.enqueued_job_ids.len(), 1);
    let b_job = queue.wait_job(b_exec.enqueued_job_ids[0]).await.unwrap();
    assert_eq!(b_job.status, TransferStatus::Completed);

    assert_eq!(
        fs::read(remote_root.join("b.txt")).unwrap(),
        b"REMOTE-COLLISION-BEFORE-RETRY"
    );
    assert_eq!(
        fs::read(remote_root.join("b (1).txt")).unwrap(),
        b"payload-b.txt"
    );

    // d.txt should still be the sole remaining retryable task.
    let mid_batch = queue.batch(batch_id).unwrap();
    assert_eq!(mid_batch.counts().completed, 3);
    assert_eq!(mid_batch.counts().failed, 1);

    let d_report = queue
        .preflight_retry_batch(batch_id, None)
        .await
        .expect("preflight remaining d.txt");
    assert_eq!(d_report.items.len(), 1);
    assert_eq!(d_report.items[0].file_name, "d.txt");
    assert!(!d_report.needs_confirmation());

    let d_exec = queue.execute_retry_batch(d_report).unwrap();
    assert_eq!(d_exec.enqueued_task_ids.len(), 1);
    let final_batch = queue.wait_batch(batch_id).await.unwrap();
    assert_eq!(final_batch.counts().completed, 4);
    assert_eq!(final_batch.counts().failed, 0);

    // Verify succeeded items a.txt and c.txt kept immutable receipts and were never written again.
    let writes = opened_writes.lock().unwrap().clone();
    assert_eq!(
        writes.len(),
        2,
        "only b (1).txt and d.txt should have been opened for write, got {writes:?}"
    );
    assert!(!writes.iter().any(|p| p.contains("a.txt")));
    assert!(!writes.iter().any(|p| p.contains("c.txt")));

    let final_a = final_batch
        .tasks
        .iter()
        .find(|t| t.file_name == "a.txt")
        .unwrap();
    let final_c = final_batch
        .tasks
        .iter()
        .find(|t| t.file_name == "c.txt")
        .unwrap();
    assert_eq!(final_a.receipt.as_ref(), Some(&orig_a_receipt));
    assert_eq!(final_c.receipt.as_ref(), Some(&orig_c_receipt));
    assert_eq!(final_a.retry_count, 0);
    assert_eq!(final_c.retry_count, 0);
    assert_eq!(
        fs::read(remote_root.join("d.txt")).unwrap(),
        b"payload-d.txt"
    );

    sftp2.close().await.unwrap();
    ssh2.disconnect().await.unwrap();
    let _ = fs::remove_dir_all(&remote_root);
    let _ = fs::remove_dir_all(&local_src);
}

#[tokio::test]
async fn concurrent_batch_persistence_preserves_all_completed_receipts() {
    let remote_root = temp_dir_for("f08_persist_race_remote");
    let local_src = temp_dir_for("f08_persist_race_local");
    let persist_file = local_src.join("concurrent_batches.json");

    let mut local_files = Vec::new();
    for idx in 1..=16u32 {
        let path = local_src.join(format!("c_{idx:02}.txt"));
        fs::write(&path, format!("concurrent-body-{idx:02}").as_bytes()).unwrap();
        local_files.push(path);
    }

    let (_server, ssh, sftp) = start_loopback_sftp(remote_root.clone()).await;
    let queue = TransferQueue::with_options(sftp.clone(), 8, Duration::from_millis(5))
        .with_host_identity("host-concurrent");
    assert_eq!(queue.enable_persistence(&persist_file).unwrap(), 0);

    let preview = queue
        .preflight_batch_upload(&local_files, "/")
        .await
        .expect("preflight 16 concurrent files");
    let batch_id = queue.enqueue_batch_from_preview(preview).unwrap();
    let completed = queue.wait_batch(batch_id).await.unwrap();
    assert_eq!(completed.counts().completed, 16);
    assert_eq!(completed.counts().failed, 0);

    // Reload persisted JSON into a brand-new queue and verify every single receipt survived intact.
    let reloaded = TransferQueue::new(sftp.clone()).with_host_identity("host-concurrent");
    assert_eq!(reloaded.load_batches_from_path(&persist_file).unwrap(), 1);
    let persisted_batch = reloaded.batch(batch_id).expect("persisted batch");
    assert_eq!(persisted_batch.counts().completed, 16);
    assert_eq!(persisted_batch.counts().failed, 0);
    assert!(persisted_batch.retryable_task_ids().is_empty());
    assert!(
        persisted_batch
            .tasks
            .iter()
            .all(|t| t.is_succeeded() && t.receipt.is_some())
    );
    assert_eq!(persisted_batch, completed);

    sftp.close().await.unwrap();
    ssh.disconnect().await.unwrap();
    let _ = fs::remove_dir_all(&remote_root);
    let _ = fs::remove_dir_all(&local_src);
}

#[tokio::test]
async fn cancel_queued_task_and_immediate_retry_ignores_stale_cancelled_worker() {
    let remote_root = temp_dir_for("f08_cancel_retry_remote");
    let local_src = temp_dir_for("f08_cancel_retry_local");

    let blocker_path = local_src.join("blocker.bin");
    let victim_path = local_src.join("victim.txt");
    fs::write(&blocker_path, vec![0x42u8; 3 * 1024 * 1024]).unwrap();
    fs::write(&victim_path, b"VICTIM-MUST-COMPLETE-ON-RETRY").unwrap();

    let (_server, ssh, sftp) = start_loopback_sftp(remote_root.clone()).await;
    // Concurrency = 1 forces victim.txt to stay Queued while blocker.bin uploads.
    let queue = TransferQueue::with_options(sftp.clone(), 1, Duration::from_millis(10))
        .with_host_identity("host-cancel-race");

    let preview = queue
        .preflight_batch_upload(&[blocker_path, victim_path], "/")
        .await
        .expect("preflight blocker + victim");
    let batch_id = queue.enqueue_batch_from_preview(preview).unwrap();

    let initial_batch = queue.batch(batch_id).unwrap();
    let victim_task = initial_batch
        .tasks
        .iter()
        .find(|t| t.file_name == "victim.txt")
        .unwrap();
    let victim_task_id = victim_task.task_id;
    let first_job_id = victim_task.active_job_id.expect("initial job id");

    // Cancel victim.txt immediately while queued, then immediately retry before the cancelled worker exits.
    assert!(queue.cancel_job(first_job_id));
    let cancelled_snap = queue.batch(batch_id).unwrap();
    let victim_cancelled = cancelled_snap
        .tasks
        .iter()
        .find(|t| t.task_id == victim_task_id)
        .unwrap();
    assert_eq!(victim_cancelled.status, TransferStatus::Cancelled);
    assert_eq!(victim_cancelled.active_job_id, None);

    let retry_report = queue
        .preflight_retry_batch(batch_id, Some(&[victim_task_id]))
        .await
        .expect("preflight immediate retry");
    assert_eq!(retry_report.items.len(), 1);
    let retry_exec = queue
        .execute_retry_batch(retry_report)
        .expect("execute immediate retry");
    assert_eq!(retry_exec.enqueued_task_ids, vec![victim_task_id]);

    let final_batch = queue.wait_batch(batch_id).await.unwrap();
    assert_eq!(final_batch.counts().completed, 2);
    assert_eq!(final_batch.counts().failed, 0);
    assert_eq!(final_batch.counts().cancelled, 0);

    let final_victim = final_batch
        .tasks
        .iter()
        .find(|t| t.task_id == victim_task_id)
        .unwrap();
    assert_eq!(final_victim.status, TransferStatus::Completed);
    assert_eq!(final_victim.retry_count, 1);
    assert_eq!(final_victim.attempts.len(), 2);
    assert_eq!(final_victim.attempts[0].status, TransferStatus::Cancelled);
    assert_eq!(final_victim.attempts[1].status, TransferStatus::Completed);
    assert_eq!(final_victim.receipt.as_ref().map(|r| r.attempt), Some(2));
    assert_eq!(
        fs::read(remote_root.join("victim.txt")).unwrap(),
        b"VICTIM-MUST-COMPLETE-ON-RETRY"
    );

    sftp.close().await.unwrap();
    ssh.disconnect().await.unwrap();
    let _ = fs::remove_dir_all(&remote_root);
    let _ = fs::remove_dir_all(&local_src);
}
