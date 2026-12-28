pub mod agent_api;
pub mod error;
pub mod i18n;
pub mod logging;
#[cfg(feature = "mcp")]
pub mod mcp;
pub mod memory;
pub mod model;
pub mod runtime;
pub mod secrets;
pub mod shortcuts;
pub mod ssh_config;
pub mod updater;
pub mod vault;

#[cfg(feature = "mcp")]
pub use agent_api::run_mcp_stdio;
pub use agent_api::{
    ActionSource, AiCore, AppError, AppResult, CliStructuredOutput, DebugBundleArgs,
    DeleteForwardArgs, DeleteHostArgs, DeleteScriptArgs, ListForwardsArgs, ListHostsArgs,
    ListScriptsArgs, ListShortcutsArgs, ResetShortcutsArgs, ScriptParamInput, SetShortcutArgs,
    TailLogsArgs, UpsertForwardArgs, UpsertGroupArgs, UpsertHostArgs, UpsertScriptArgs,
    mcp_config_snippet, run_cli, run_cli_structured,
};
pub use error::{CoreError, CoreResult};
pub use i18n::I18n;
pub use logging::{
    LOG_ENV_VAR, LOG_FILE_PREFIX, PROFILE_ENV_VAR, init_logging, profile_log_dir,
    redact_sensitive_text, resolve_profile_dir,
};
pub use memory::{MemorySnapshot, current_memory_snapshot, current_process_rss_kib};
pub use model::{
    AppSettings, AuthMethod, ForwardKind, ForwardRule, HostGroup, HostOs, HostProfile,
    KnownHostEntry, Locale, QuickScript, ScriptParam, TagColor, ThemeMode, VaultSnapshot,
};
pub use runtime::{SharedRuntime, bounded_worker_threads};
pub use secrets::{KeyringSecretStore, MemorySecretStore, SecretStore, SecretString};
pub use shortcuts::{
    ResolvedShortcut, ShortcutAction, ShortcutBinding, ShortcutCategory, ShortcutPlatform,
    ShortcutScope, ShortcutValidationError, customized_shortcut_count, find_shortcut_conflict,
    match_shortcut_action, reset_all_shortcut_overrides, reset_shortcut_override,
    resolve_action_binding, resolve_all_shortcuts, set_shortcut_override, shortcut_display_label,
    should_yield_terminal_to_workspace, swap_shortcut_bindings,
};
pub use ssh_config::{
    ImportedForward, ImportedSshHost, default_ssh_config_path, parse_default_ssh_config,
    parse_ssh_config_file, parse_ssh_config_str,
};
pub use updater::{
    AvailableUpdate, DEFAULT_RELEASES_API_URL, DEFAULT_RELEASES_DOWNLOAD_BASE_URL,
    DEFAULT_RELEASES_PAGE_URL, DownloadProgress, StagedUpdate, UpdateAssetKind, UpdateCheckOutcome,
    UpdatePlatformAsset, UpdaterConfig, UpdaterError, UpdaterResult,
    apply_staged_update_and_relaunch, atomic_swap_path_with_rollback, check_for_update,
    check_in_app_update_preflight, cleanup_stale_updater_files, current_exe_translocated,
    current_platform_key, download_and_stage_update, download_and_stage_update_cancellable,
    extract_zip_safely, is_macos_translocated_path, open_url_in_browser, parse_sha256sums,
    platform_asset_spec, validate_release_page_url, verify_windows_pe_header,
};
pub use vault::{SQLITE_CACHE_SIZE_KIB, VAULT_SCHEMA_VERSION, Vault, default_vault_data_dir};
