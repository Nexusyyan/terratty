use std::collections::HashMap;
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

use crate::client::SftpClient;
use crate::error::SftpError;
use crate::local::{delete_local, list_local_dir, mkdir_local, rename_local, stat_local};
use crate::model::{CancellationToken, TransferStatus};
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

/// Real local-filesystem SFTP v3 server handler jailed under `root` for loopback integration tests.
struct LoopbackSftpHandler {
    root: PathBuf,
    next_id: u64,
    open_files: HashMap<String, fs::File>,
    open_dirs: HashMap<String, Vec<File>>,
}

impl LoopbackSftpHandler {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            next_id: 1,
            open_files: HashMap::new(),
            open_dirs: HashMap::new(),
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
        let path = self.resolve(&filename);
        let mut opts = OpenOptions::new();
        opts.read(pflags.contains(OpenFlags::READ));
        opts.write(pflags.contains(OpenFlags::WRITE));
        opts.create(pflags.contains(OpenFlags::CREATE));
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
        fs::rename(self.resolve(&oldpath), self.resolve(&newpath)).map_err(map_io_err)?;
        Ok(ok_status(id))
    }
}

async fn start_loopback_sftp(root: PathBuf) -> (TestSshServer, SshSession, SftpClient) {
    let root_clone = root.clone();
    let cfg = TestServerConfig::new()
        .with_password("sftpuser", "sftppass")
        .with_subsystem(
            "sftp",
            Arc::new(move |channel| {
                let handler = LoopbackSftpHandler::new(root_clone.clone());
                tokio::spawn(async move {
                    russh_sftp::server::run(channel.into_stream(), handler).await;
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

    let up_ids = queue
        .enqueue_upload_dir(&local_src, "/uploaded_tree")
        .await
        .expect("enqueue_upload_dir");
    assert_eq!(up_ids.len(), 3);

    for id in &up_ids {
        let finished = queue.wait_job(*id).await.unwrap();
        assert_eq!(finished.status, TransferStatus::Completed);
        assert_eq!(finished.transferred_bytes, 300_000);
    }

    // Download entire directory tree back via queue.
    let down_ids = queue
        .enqueue_download_dir("/uploaded_tree", &local_dst)
        .await
        .expect("enqueue_download_dir");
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
