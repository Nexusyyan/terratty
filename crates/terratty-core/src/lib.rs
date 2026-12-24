pub mod agent_api;
pub mod error;
pub mod i18n;
pub mod memory;
pub mod model;
pub mod runtime;
pub mod secrets;
pub mod ssh_config;
pub mod updater;
pub mod vault;

pub use agent_api::{handle_mcp_stream, mcp_config_snippet, run_cli, run_mcp_stdio};
pub use error::{CoreError, CoreResult};
pub use i18n::I18n;
pub use memory::{MemorySnapshot, current_memory_snapshot, current_process_rss_kib};
pub use model::{
    AppSettings, AuthMethod, ForwardKind, ForwardRule, HostGroup, HostOs, HostProfile,
    KnownHostEntry, Locale, QuickScript, ScriptParam, TagColor, ThemeMode, VaultSnapshot,
};
pub use runtime::{SharedRuntime, bounded_worker_threads};
pub use secrets::{KeyringSecretStore, MemorySecretStore, SecretStore, SecretString};
pub use ssh_config::{
    ImportedForward, ImportedSshHost, default_ssh_config_path, parse_default_ssh_config,
    parse_ssh_config_file, parse_ssh_config_str,
};
pub use updater::{
    AvailableUpdate, DEFAULT_MANIFEST_URL, DEFAULT_RELEASES_PAGE_URL, DEFAULT_SIGNATURE_URL,
    DownloadProgress, StagedUpdate, UPDATER_PUBLIC_KEY_B64, UpdateAssetKind, UpdateCheckOutcome,
    UpdateManifest, UpdatePlatformAsset, UpdaterConfig, UpdaterError, UpdaterResult,
    apply_staged_update_and_relaunch, atomic_swap_path_with_rollback, check_for_update,
    check_in_app_update_preflight, cleanup_stale_updater_files, current_exe_translocated,
    current_platform_key, download_and_stage_update, download_and_stage_update_cancellable,
    extract_zip_safely, is_macos_translocated_path, open_url_in_browser, validate_release_page_url,
    verify_windows_pe_header,
};
pub use vault::{SQLITE_CACHE_SIZE_KIB, VAULT_SCHEMA_VERSION, Vault, default_vault_data_dir};
