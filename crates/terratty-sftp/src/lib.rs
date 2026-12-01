pub mod client;
pub mod error;
pub mod local;
pub mod model;
pub mod queue;

#[cfg(test)]
mod integration_tests;

pub use client::{
    DEFAULT_TEXT_MAX_BYTES, DEFAULT_TRANSFER_CHUNK_SIZE, SftpClient, join_remote_path,
};
pub use error::{SftpError, SftpResult};
pub use local::{
    delete_local, list_local_dir, mkdir_local, rename_local, snapshot_local_target, stat_local,
    stat_local_fingerprint,
};
pub use model::{
    BatchId, BatchPreflightPreview, CancellationToken, ConflictResolution,
    DirectoryTransferFailure, DirectoryTransferReport, DirectoryTransferState, ExpectedTargetState,
    FileEntry, FileVersionFingerprint, OverwritePolicy, PreflightTransferItem,
    RetryExecutionResult, RetryPreflightItem, RetryPreflightReport, SourceCheckStatus,
    TargetSnapshot, TaskId, TransferAttemptRecord, TransferBatch, TransferBatchCounts,
    TransferDirection, TransferFailureKind, TransferJob, TransferProgress, TransferReceipt,
    TransferStatus, TransferTask, disambiguate_filename,
};
pub use queue::{DEFAULT_MAX_CONCURRENCY, DEFAULT_PROGRESS_THROTTLE, TransferQueue};

/// Smoke check confirming `russh-sftp` and `terratty-ssh` link cleanly.
pub fn crate_ready() -> bool {
    let _ = std::any::type_name::<russh_sftp::client::SftpSession>();
    terratty_ssh::crate_ready()
}
