use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

use crate::error::{SftpError, SftpResult};
use crate::model::{FileEntry, FileVersionFingerprint, TargetSnapshot, sort_file_entries};

/// List entries in a local directory using the same [`FileEntry`] schema as remote SFTP panes.
pub fn list_local_dir(path: &Path) -> SftpResult<Vec<FileEntry>> {
    let mut entries = Vec::new();
    for item in fs::read_dir(path)? {
        let dir_entry = item?;
        let entry_path = dir_entry.path();
        let name = dir_entry.file_name().to_string_lossy().into_owned();
        let meta = match fs::symlink_metadata(&entry_path) {
            Ok(m) => m,
            Err(err) => {
                tracing::debug!(path = %entry_path.display(), error = %err, "skipping unreadable local entry");
                continue;
            }
        };
        entries.push(metadata_to_entry(&entry_path, name, &meta));
    }
    sort_file_entries(&mut entries);
    Ok(entries)
}

/// Inspect metadata for a single local path (follows symlinks only if target exists, else lstat).
pub fn stat_local(path: &Path) -> SftpResult<FileEntry> {
    let meta = fs::symlink_metadata(path)?;
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned());
    Ok(metadata_to_entry(path, name, &meta))
}

/// Capture a local file's version fingerprint (`size` + `modified_unix` + sub-second nanos).
pub fn stat_local_fingerprint(path: &Path) -> SftpResult<FileVersionFingerprint> {
    let meta = fs::metadata(path)?;
    Ok(metadata_to_fingerprint(&meta))
}

/// Inspect a local destination path to determine whether it exists and capture its fingerprint.
pub fn snapshot_local_target(path: &Path) -> SftpResult<TargetSnapshot> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let is_dir = if meta.file_type().is_symlink() {
                fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false)
            } else {
                meta.is_dir()
            };
            let fingerprint = if is_dir {
                None
            } else {
                Some(metadata_to_fingerprint(&meta))
            };
            Ok(TargetSnapshot {
                exists: true,
                is_dir,
                fingerprint,
            })
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(TargetSnapshot::absent()),
        Err(err) => Err(SftpError::Io(err)),
    }
}

fn metadata_to_fingerprint(meta: &fs::Metadata) -> FileVersionFingerprint {
    let (modified_unix, modified_subsec_nanos) = meta
        .modified()
        .ok()
        .and_then(|ts| ts.duration_since(UNIX_EPOCH).ok())
        .map(|d| (Some(d.as_secs() as i64), Some(d.subsec_nanos())))
        .unwrap_or((None, None));
    FileVersionFingerprint {
        size: meta.len(),
        modified_unix,
        modified_subsec_nanos,
    }
}

/// Create a local directory (including missing parent directories).
pub fn mkdir_local(path: &Path) -> SftpResult<()> {
    fs::create_dir_all(path)?;
    Ok(())
}

/// Rename or move a local file or directory.
pub fn rename_local(old_path: &Path, new_path: &Path) -> SftpResult<()> {
    fs::rename(old_path, new_path)?;
    Ok(())
}

/// Delete a local file, symlink, or directory (recursively for directories).
pub fn delete_local(path: &Path) -> SftpResult<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || meta.is_file() {
        fs::remove_file(path)?;
    } else if meta.is_dir() {
        fs::remove_dir_all(path)?;
    } else {
        return Err(SftpError::InvalidPath(format!(
            "unsupported local file type at {}",
            path.display()
        )));
    }
    Ok(())
}

fn metadata_to_entry(path: &Path, name: String, meta: &fs::Metadata) -> FileEntry {
    let is_symlink = meta.file_type().is_symlink();
    let is_dir = if is_symlink {
        fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false)
    } else {
        meta.is_dir()
    };

    let modified_unix = meta
        .modified()
        .ok()
        .and_then(|ts| ts.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64);

    let (permissions, owner, group) = platform_meta(meta, is_dir);

    FileEntry {
        name,
        path: path.to_string_lossy().into_owned(),
        is_dir,
        is_symlink,
        size: if is_dir { 0 } else { meta.len() },
        permissions,
        modified_unix,
        owner,
        group,
    }
}

#[cfg(unix)]
fn platform_meta(
    meta: &fs::Metadata,
    _is_dir: bool,
) -> (Option<u32>, Option<String>, Option<String>) {
    use std::os::unix::fs::MetadataExt;
    (
        Some(meta.mode() & 0o7777),
        Some(meta.uid().to_string()),
        Some(meta.gid().to_string()),
    )
}

#[cfg(not(unix))]
fn platform_meta(
    meta: &fs::Metadata,
    is_dir: bool,
) -> (Option<u32>, Option<String>, Option<String>) {
    let readonly = meta.permissions().readonly();
    let mode = match (is_dir, readonly) {
        (true, true) => 0o555,
        (true, false) => 0o755,
        (false, true) => 0o444,
        (false, false) => 0o644,
    };
    (Some(mode), None, None)
}
