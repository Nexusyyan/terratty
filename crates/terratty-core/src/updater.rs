use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use reqwest::Client;
use reqwest::redirect::Policy as RedirectPolicy;
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tracing::{debug, error, info, warn};
use url::Url;
use uuid::Uuid;
use zip::ZipArchive;

/// Canonical GitHub repository slug publishing TerraTTY releases.
pub const DEFAULT_RELEASE_REPO: &str = "Nexusyyan/terratty";

/// Canonical public GitHub Releases API endpoint for latest release discovery.
pub const DEFAULT_RELEASES_API_URL: &str =
    "https://api.github.com/repos/Nexusyyan/terratty/releases/latest";

/// Canonical GitHub Release asset download prefix for `SHA256SUMS.txt` and platform binaries.
pub const DEFAULT_RELEASES_DOWNLOAD_BASE_URL: &str =
    "https://github.com/Nexusyyan/terratty/releases/download";

/// Human-readable GitHub Releases page fallback.
pub const DEFAULT_RELEASES_PAGE_URL: &str = "https://github.com/Nexusyyan/terratty/releases";

const ALLOWED_GITHUB_HOSTS: &[&str] = &[
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "uploads.github.com",
];

/// Maximum allowed update payload size (128 MiB) to bound disk and network usage.
pub const MAX_UPDATE_BYTES: u64 = 128 * 1024 * 1024;

/// Minimum plausible size for a compiled Windows PE executable (64 KiB).
pub const MIN_WINDOWS_PE_BYTES: u64 = 64 * 1024;

/// Windows PE COFF machine constant for x86_64 (`IMAGE_FILE_MACHINE_AMD64`).
pub const PE_MACHINE_AMD64: u16 = 0x8664;

/// Windows PE COFF machine constant for ARM64 (`IMAGE_FILE_MACHINE_ARM64`).
pub const PE_MACHINE_ARM64: u16 = 0xAA64;

/// Maximum entries permitted inside a Windows portable update ZIP.
pub const MAX_ZIP_ENTRIES: usize = 2048;

/// Maximum entries permitted inside a macOS `.app` ZIP bundle.
pub const MAX_MACOS_ZIP_ENTRIES: usize = 4096;

/// Maximum total uncompressed bytes permitted while extracting an update ZIP (256 MiB).
pub const MAX_ZIP_UNPACKED_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum allowed manifest/signature download size (256 KiB).
const MAX_MANIFEST_BYTES: usize = 256 * 1024;

const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MANIFEST_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const DOWNLOAD_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

const PROTECTED_USER_DATA_ROOTS: &[&str] = &[
    "vault.db",
    "vault.db-wal",
    "vault.db-shm",
    "portable.json",
    "session_state.json",
    "logs",
    "terratty-data",
];

/// Errors emitted by the native cross-platform auto-updater.
#[derive(Debug, Error)]
pub enum UpdaterError {
    #[error("network request failed: {0}")]
    Network(String),

    #[error("no published release manifest found yet (HTTP {0})")]
    NotPublished(u16),

    #[error("invalid update URL: {0}")]
    InvalidUrl(String),

    #[error("invalid update metadata: {0}")]
    InvalidManifest(String),

    #[error("invalid semantic version '{0}'")]
    InvalidVersion(String),

    #[error("no update package published for platform '{0}'")]
    UnsupportedPlatform(String),

    #[error("update download exceeded {MAX_UPDATE_BYTES} byte limit")]
    PayloadTooLarge,

    #[error("SHA-256 verification failed: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },

    #[error("downloaded update package failed verification: {0}")]
    VerificationFailed(String),

    #[error("install location is not writable ({path}): {reason}")]
    InstallPermission { path: String, reason: String },

    #[error(
        "application is running from macOS App Translocation ({path}); move TerraTTY.app to /Applications to enable in-app updates"
    )]
    AppTranslocated { path: String },

    #[error("update download cancelled")]
    Cancelled,

    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
}

pub type UpdaterResult<T> = Result<T, UpdaterError>;

/// Packaging format of a signed release asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateAssetKind {
    #[serde(alias = "macos_app_zip")]
    MacOsAppZip,
    WindowsExe,
    WindowsPortableZip,
}

/// Platform-specific binary artifact entry verified against `SHA256SUMS.txt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatePlatformAsset {
    pub url: String,
    pub sha256: String,
    pub size: u64,
    pub kind: UpdateAssetKind,
}

#[derive(Debug, Deserialize)]
struct GithubReleaseAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

#[derive(Debug, Deserialize)]
struct GithubLatestRelease {
    tag_name: String,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    assets: Vec<GithubReleaseAsset>,
}

/// Verified newer release ready for user-confirmed download and installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvailableUpdate {
    pub current_version: String,
    pub latest_version: String,
    pub tag: String,
    pub pub_date: String,
    pub notes: String,
    pub release_url: String,
    pub platform_key: String,
    pub asset: UpdatePlatformAsset,
}

/// Result of checking the signed remote manifest against the running version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckOutcome {
    UpToDate {
        current_version: String,
        latest_version: String,
    },
    UpdateAvailable(AvailableUpdate),
}

/// Streaming download progress notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadProgress {
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
}

impl DownloadProgress {
    /// Progress percentage in `0.0..=100.0` when `total_bytes` is known.
    pub fn percent(self) -> Option<f32> {
        let total = self.total_bytes.filter(|&t| t > 0)?;
        Some(((self.downloaded_bytes as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32)
    }
}

/// Structured, Markdown-cleaned release note line for native in-app rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseNoteLine {
    Heading(String),
    Bullet(String),
    Paragraph(String),
}

fn strip_inline_markdown(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Convert Markdown link [label](https://...) to label.
        if bytes[i] == b'['
            && let Some(close_bracket) = input[i + 1..].find(']')
        {
            let after_bracket = i + 1 + close_bracket + 1;
            if input[after_bracket..].starts_with("(http")
                && let Some(close_paren) = input[after_bracket + 1..].find(')')
            {
                out.push_str(&input[i + 1..i + 1 + close_bracket]);
                i = after_bracket + 1 + close_paren + 1;
                continue;
            }
        }
        // Strip ** bold markers.
        if input[i..].starts_with("**") {
            i += 2;
            continue;
        }
        // Strip backticks.
        if bytes[i] == b'`' {
            i += 1;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out.trim().to_string()
}

fn is_skip_section_heading(lower: &str) -> bool {
    lower.starts_with("downloads")
        || lower.starts_with("quick start")
        || lower.starts_with("sha-256 checksums")
        || lower.starts_with("sha256 checksums")
        || lower.starts_with("checksums")
        || lower.starts_with("installation")
        || lower.starts_with("verification")
}

/// Parse GitHub release notes or signed `latest.json` notes into clean display lines,
/// stripping web-only download/SHA-256 tables and raw Markdown markers.
pub fn parse_release_notes_lines(raw: &str) -> Vec<ReleaseNoteLine> {
    let mut lines_out = Vec::new();
    let mut skip_until_level: Option<usize> = None;
    let mut in_code_fence = false;

    for raw_line in raw.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") {
            in_code_fence = !in_code_fence;
            continue;
        }
        if in_code_fence || trimmed.is_empty() {
            continue;
        }

        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("**full changelog**:")
            || lower.starts_with("full changelog:")
            || lower.starts_with("> built transparently from source")
            || lower.starts_with("> on macos, builds are self-signed")
        {
            continue;
        }

        let hash_count = trimmed.bytes().take_while(|&b| b == b'#').count();
        if hash_count > 0 && hash_count <= 6 && trimmed.as_bytes().get(hash_count) == Some(&b' ') {
            let title_raw = trimmed[hash_count + 1..]
                .trim()
                .trim_end_matches('#')
                .trim();
            let title = title_raw.split(" / ").next().unwrap_or(title_raw).trim();
            let title_lower = title.to_ascii_lowercase();

            if let Some(level) = skip_until_level
                && hash_count <= level
            {
                skip_until_level = None;
            }
            if is_skip_section_heading(&title_lower) {
                skip_until_level = Some(hash_count);
                continue;
            }
            if skip_until_level.is_some() {
                continue;
            }
            if title_lower == "what's changed"
                || title_lower == "whats changed"
                || (hash_count <= 2 && title_lower.contains(" v") && title_lower.contains('.'))
            {
                continue;
            }
            if !title.is_empty() {
                lines_out.push(ReleaseNoteLine::Heading(strip_inline_markdown(title)));
            }
            continue;
        }

        if skip_until_level.is_some() {
            continue;
        }

        if (trimmed.starts_with('|') && trimmed.ends_with('|'))
            || trimmed.chars().all(|c| matches!(c, '-' | '*' | '_'))
        {
            continue;
        }

        if let Some(rest) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
            .or_else(|| trimmed.strip_prefix("+ "))
        {
            let clean = strip_inline_markdown(rest);
            if !clean.is_empty() {
                lines_out.push(ReleaseNoteLine::Bullet(clean));
            }
            continue;
        }

        let cleaned = strip_inline_markdown(trimmed.trim_start_matches('>').trim());
        if !cleaned.is_empty() {
            lines_out.push(ReleaseNoteLine::Paragraph(cleaned));
        }
    }

    // Prune dangling section headings without following content.
    let mut pruned = Vec::with_capacity(lines_out.len());
    for i in 0..lines_out.len() {
        if matches!(lines_out[i], ReleaseNoteLine::Heading(_))
            && !matches!(
                lines_out.get(i + 1),
                Some(ReleaseNoteLine::Bullet(_) | ReleaseNoteLine::Paragraph(_))
            )
        {
            continue;
        }
        pruned.push(lines_out[i].clone());
    }
    pruned
}

/// Verified downloaded update staged on disk, ready for atomic install and relaunch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedUpdate {
    pub version: String,
    pub tag: String,
    pub staging_dir: PathBuf,
    /// Path to extracted `TerraTTY.app` (macOS) or verified `terratty.exe` (Windows).
    pub payload_path: PathBuf,
    pub asset_kind: UpdateAssetKind,
    pub sha256: String,
}

/// Runtime configuration for update checks and downloads.
#[derive(Debug, Clone)]
pub struct UpdaterConfig {
    pub releases_api_url: String,
    pub download_base_url: String,
    pub current_version: String,
    pub platform_key: String,
    /// Strictly `false` in production; enabled only in loopback unit tests.
    pub allow_http_loopback: bool,
}

impl Default for UpdaterConfig {
    fn default() -> Self {
        Self {
            releases_api_url: DEFAULT_RELEASES_API_URL.to_string(),
            download_base_url: DEFAULT_RELEASES_DOWNLOAD_BASE_URL.to_string(),
            current_version: env!("CARGO_PKG_VERSION").to_string(),
            platform_key: current_platform_key().to_string(),
            allow_http_loopback: false,
        }
    }
}

/// Resolve the expected release asset filename and packaging kind for `platform_key`.
pub fn platform_asset_spec(platform_key: &str) -> Option<(&'static str, UpdateAssetKind)> {
    match platform_key {
        "macos-aarch64" => Some(("TerraTTY-macos-arm64.zip", UpdateAssetKind::MacOsAppZip)),
        "windows-x86_64" => Some(("terratty.exe", UpdateAssetKind::WindowsExe)),
        _ => None,
    }
}

/// Parse `SHA256SUMS.txt` and return the lowercase 64-hex SHA-256 digest for `filename`.
pub fn parse_sha256sums(contents: &str, filename: &str) -> Option<String> {
    for raw_line in contents.lines() {
        let line = raw_line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let digest = parts.next()?;
        let rest = parts.next()?;
        let candidate_name = rest.trim_start_matches('*').trim_start_matches("./");
        if candidate_name == filename
            && digest.len() == 64
            && digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(digest.to_ascii_lowercase());
        }
    }
    None
}

/// Canonical manifest platform key for the current OS and CPU architecture.
pub const fn current_platform_key() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "macos-aarch64"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "macos-x86_64"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "windows-x86_64"
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        "windows-aarch64"
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "aarch64"),
    )))]
    {
        "unsupported"
    }
}

/// Compare two semver version strings (optional leading `v`), returning `true` iff `latest > current`.
pub fn is_newer_version(current: &str, latest: &str) -> UpdaterResult<bool> {
    let cur = Version::parse(current.trim().trim_start_matches('v'))
        .map_err(|_| UpdaterError::InvalidVersion(current.to_string()))?;
    let lat = Version::parse(latest.trim().trim_start_matches('v'))
        .map_err(|_| UpdaterError::InvalidVersion(latest.to_string()))?;
    Ok(lat > cur)
}

/// Validate that an update URL uses HTTPS on an allowlisted GitHub host
/// (allowing loopback HTTP only when explicitly enabled in tests).
pub fn validate_download_url(url: &str, allow_http_loopback: bool) -> UpdaterResult<()> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err(UpdaterError::InvalidUrl(
            "URL must be non-empty and contain no whitespace".to_string(),
        ));
    }
    let parsed =
        Url::parse(trimmed).map_err(|e| UpdaterError::InvalidUrl(format!("malformed URL: {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| UpdaterError::InvalidUrl("URL is missing host".to_string()))?
        .to_ascii_lowercase();

    if allow_http_loopback
        && matches!(parsed.scheme(), "http" | "https")
        && matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]" | "::1")
    {
        return Ok(());
    }
    if parsed.scheme() != "https" {
        return Err(UpdaterError::InvalidUrl(format!(
            "refusing non-HTTPS URL: {trimmed}"
        )));
    }
    let allowed =
        ALLOWED_GITHUB_HOSTS.contains(&host.as_str()) || host.ends_with(".githubusercontent.com");
    if !allowed {
        return Err(UpdaterError::InvalidUrl(format!(
            "update URL host '{host}' is not allowlisted"
        )));
    }
    Ok(())
}

/// Compute lowercase hex SHA-256 digest of a file on disk using bounded streaming reads.
pub fn compute_file_sha256(path: &Path) -> UpdaterResult<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = std::io::Read::read(&mut file, &mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(encode_hex_lower(&hasher.finalize()))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn build_http_client_chain(
    timeout: Duration,
    allow_http_loopback: bool,
) -> UpdaterResult<Vec<(&'static str, Client)>> {
    let user_agent = format!("TerraTTY/{}", env!("CARGO_PKG_VERSION"));
    let make_redirect = || {
        RedirectPolicy::custom(move |attempt| {
            if attempt.previous().len() >= 8 {
                return attempt.error("too many update redirects");
            }
            match validate_download_url(attempt.url().as_str(), allow_http_loopback) {
                Ok(()) => attempt.follow(),
                Err(err) => attempt.error(err.to_string()),
            }
        })
    };

    let direct_client = Client::builder()
        .no_proxy()
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .timeout(timeout)
        .user_agent(user_agent.clone())
        .redirect(make_redirect())
        .build()
        .map_err(|e| UpdaterError::Network(e.to_string()))?;

    if allow_http_loopback {
        return Ok(vec![("direct", direct_client)]);
    }

    let proxy_client = Client::builder()
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .timeout(timeout)
        .user_agent(user_agent)
        .redirect(make_redirect())
        .build()
        .map_err(|e| UpdaterError::Network(e.to_string()))?;
    Ok(vec![
        ("system_proxy", proxy_client),
        ("direct", direct_client),
    ])
}

async fn send_get_with_proxy_fallback(
    url: &str,
    timeout: Duration,
    allow_http_loopback: bool,
    accept_header: Option<&str>,
) -> UpdaterResult<reqwest::Response> {
    let clients = build_http_client_chain(timeout, allow_http_loopback)?;
    let mut last_err: Option<String> = None;
    for (idx, (channel, client)) in clients.iter().enumerate() {
        let mut req = client.get(url);
        if let Some(accept) = accept_header {
            req = req.header("Accept", accept);
        }
        match req.send().await {
            Ok(resp) => {
                if idx > 0 {
                    info!(channel, "update request succeeded via direct fallback");
                }
                return Ok(resp);
            }
            Err(err) => {
                debug!(
                    channel,
                    error = %err,
                    "update HTTP transport failed on channel"
                );
                last_err = Some(err.to_string());
            }
        }
    }
    Err(UpdaterError::Network(last_err.unwrap_or_else(|| {
        "all outbound HTTP channels failed".to_string()
    })))
}

/// Query GitHub Releases (`releases/latest`) and verify the platform asset checksum
/// against `SHA256SUMS.txt` published on the same release tag.
pub async fn check_for_update(config: &UpdaterConfig) -> UpdaterResult<UpdateCheckOutcome> {
    validate_download_url(&config.releases_api_url, config.allow_http_loopback)?;
    validate_download_url(&config.download_base_url, config.allow_http_loopback)?;

    let api_resp = send_get_with_proxy_fallback(
        &config.releases_api_url,
        MANIFEST_REQUEST_TIMEOUT,
        config.allow_http_loopback,
        Some("application/vnd.github+json"),
    )
    .await?;
    let api_status = api_resp.status();
    if api_status.as_u16() == 404 {
        return Err(UpdaterError::NotPublished(404));
    }
    if !api_status.is_success() {
        return Err(UpdaterError::Network(format!(
            "GitHub Releases API HTTP status {}",
            api_status.as_u16()
        )));
    }
    let raw_api = api_resp
        .bytes()
        .await
        .map_err(|e| UpdaterError::Network(e.to_string()))?;
    if raw_api.len() > MAX_MANIFEST_BYTES * 4 {
        return Err(UpdaterError::InvalidManifest(
            "GitHub Releases API payload exceeded size limit".to_string(),
        ));
    }
    let release: GithubLatestRelease = serde_json::from_slice(&raw_api)
        .map_err(|e| UpdaterError::InvalidManifest(e.to_string()))?;
    if release.draft {
        return Err(UpdaterError::NotPublished(404));
    }

    let tag = release.tag_name.trim().to_string();
    let latest_version = tag.trim_start_matches(['v', 'V']).to_string();
    if latest_version.is_empty() {
        return Err(UpdaterError::InvalidManifest(
            "release tag_name is empty".to_string(),
        ));
    }

    let newer = is_newer_version(&config.current_version, &latest_version)?;
    if !newer {
        return Ok(UpdateCheckOutcome::UpToDate {
            current_version: config.current_version.clone(),
            latest_version,
        });
    }

    let (asset_name, asset_kind) = platform_asset_spec(&config.platform_key)
        .ok_or_else(|| UpdaterError::UnsupportedPlatform(config.platform_key.clone()))?;

    let base = config.download_base_url.trim_end_matches('/');
    let checksums_url = release
        .assets
        .iter()
        .find(|a| a.name == "SHA256SUMS.txt")
        .map(|a| a.browser_download_url.clone())
        .unwrap_or_else(|| format!("{base}/{tag}/SHA256SUMS.txt"));
    validate_download_url(&checksums_url, config.allow_http_loopback)?;

    let matched_asset = release.assets.iter().find(|a| a.name == asset_name);
    let asset_url = matched_asset
        .map(|a| a.browser_download_url.clone())
        .unwrap_or_else(|| format!("{base}/{tag}/{asset_name}"));
    let asset_size = matched_asset.map(|a| a.size).unwrap_or(0);
    validate_download_url(&asset_url, config.allow_http_loopback)?;

    let sums_resp = send_get_with_proxy_fallback(
        &checksums_url,
        MANIFEST_REQUEST_TIMEOUT,
        config.allow_http_loopback,
        None,
    )
    .await?;
    let sums_status = sums_resp.status();
    if sums_status.as_u16() == 404 {
        return Err(UpdaterError::InvalidManifest(
            "SHA256SUMS.txt not found on latest release".to_string(),
        ));
    }
    if !sums_status.is_success() {
        return Err(UpdaterError::Network(format!(
            "SHA256SUMS.txt HTTP status {}",
            sums_status.as_u16()
        )));
    }
    let sums_bytes = sums_resp
        .bytes()
        .await
        .map_err(|e| UpdaterError::Network(e.to_string()))?;
    if sums_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(UpdaterError::InvalidManifest(
            "SHA256SUMS.txt exceeds 256 KiB limit".to_string(),
        ));
    }
    let sums_text = String::from_utf8(sums_bytes.to_vec()).map_err(|_| {
        UpdaterError::InvalidManifest("SHA256SUMS.txt is not valid UTF-8".to_string())
    })?;
    let sha256 = parse_sha256sums(&sums_text, asset_name).ok_or_else(|| {
        UpdaterError::InvalidManifest(format!("SHA256SUMS.txt is missing digest for {asset_name}"))
    })?;

    let release_url = release
        .html_url
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_RELEASES_PAGE_URL.to_string());

    Ok(UpdateCheckOutcome::UpdateAvailable(AvailableUpdate {
        current_version: config.current_version.clone(),
        latest_version,
        tag,
        pub_date: release.published_at.unwrap_or_default(),
        notes: release.body.unwrap_or_default(),
        release_url,
        platform_key: config.platform_key.clone(),
        asset: UpdatePlatformAsset {
            url: asset_url,
            sha256,
            size: asset_size,
            kind: asset_kind,
        },
    }))
}

/// Stream-download an available update, verify its signed SHA-256 digest, and
/// prepare/validate the staged payload on disk without loading it into RAM.
pub async fn download_and_stage_update<F>(
    update: &AvailableUpdate,
    config: &UpdaterConfig,
    on_progress: F,
) -> UpdaterResult<StagedUpdate>
where
    F: FnMut(DownloadProgress) + Send,
{
    download_and_stage_update_cancellable(
        update,
        config,
        Arc::new(AtomicBool::new(false)),
        on_progress,
    )
    .await
}

/// Cancellable variant of [`download_and_stage_update`]. Setting `cancel` to `true`
/// aborts the active stream immediately and removes the staging directory.
pub async fn download_and_stage_update_cancellable<F>(
    update: &AvailableUpdate,
    config: &UpdaterConfig,
    cancel: Arc<AtomicBool>,
    mut on_progress: F,
) -> UpdaterResult<StagedUpdate>
where
    F: FnMut(DownloadProgress) + Send,
{
    if cancel.load(Ordering::Acquire) {
        return Err(UpdaterError::Cancelled);
    }
    validate_download_url(&update.asset.url, config.allow_http_loopback)?;
    let expected_sha256 = update.asset.sha256.trim().to_ascii_lowercase();
    if expected_sha256.len() != 64 || !expected_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(UpdaterError::InvalidManifest(
            "asset sha256 must be 64 hex characters".to_string(),
        ));
    }

    let staging_dir = std::env::temp_dir().join(format!(
        "terratty-update-{}-{}",
        sanitize_version_segment(&update.latest_version),
        Uuid::new_v4()
    ));
    fs::create_dir_all(&staging_dir)?;

    let download_name = match update.asset.kind {
        UpdateAssetKind::MacOsAppZip => "TerraTTY-update.zip",
        UpdateAssetKind::WindowsExe => "terratty-update.exe",
        UpdateAssetKind::WindowsPortableZip => "TerraTTY-update-portable.zip",
    };
    let download_path = staging_dir.join(download_name);

    let outcome = stream_download_and_hash(
        &update.asset.url,
        &download_path,
        if update.asset.size > 0 {
            Some(update.asset.size)
        } else {
            None
        },
        config.allow_http_loopback,
        &cancel,
        &mut on_progress,
    )
    .await;

    let actual_sha256 = match outcome {
        Ok(hash) => hash,
        Err(err) => {
            if let Err(rm_err) = fs::remove_dir_all(&staging_dir) {
                warn!(
                    dir = %staging_dir.display(),
                    error = %rm_err,
                    "failed to remove staging dir after download error"
                );
            }
            return Err(err);
        }
    };

    if actual_sha256 != expected_sha256 {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(UpdaterError::ChecksumMismatch {
            expected: expected_sha256,
            actual: actual_sha256,
        });
    }

    let payload_path = match prepare_staged_payload(
        &staging_dir,
        &download_path,
        update.asset.kind,
        &update.platform_key,
    ) {
        Ok(path) => path,
        Err(err) => {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
    };

    info!(
        version = %update.latest_version,
        sha256 = %actual_sha256,
        payload = %payload_path.display(),
        "verified and staged TerraTTY update"
    );

    Ok(StagedUpdate {
        version: update.latest_version.clone(),
        tag: update.tag.clone(),
        staging_dir,
        payload_path,
        asset_kind: update.asset.kind,
        sha256: actual_sha256,
    })
}

async fn stream_download_and_hash<F>(
    url: &str,
    dest_path: &Path,
    expected_size: Option<u64>,
    allow_http_loopback: bool,
    cancel: &AtomicBool,
    on_progress: &mut F,
) -> UpdaterResult<String>
where
    F: FnMut(DownloadProgress),
{
    if cancel.load(Ordering::Acquire) {
        return Err(UpdaterError::Cancelled);
    }
    let mut response =
        send_get_with_proxy_fallback(url, DOWNLOAD_REQUEST_TIMEOUT, allow_http_loopback, None)
            .await?;

    let status = response.status();
    if !status.is_success() {
        return Err(UpdaterError::Network(format!(
            "download HTTP status {}",
            status.as_u16()
        )));
    }

    let total_bytes = response.content_length().or(expected_size);
    if let Some(total) = total_bytes
        && total > MAX_UPDATE_BYTES
    {
        return Err(UpdaterError::PayloadTooLarge);
    }

    let mut file = fs::File::create(dest_path)?;
    let mut hasher = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut last_report = Instant::now();

    on_progress(DownloadProgress {
        downloaded_bytes: 0,
        total_bytes,
    });

    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| UpdaterError::Network(e.to_string()))?
    {
        if cancel.load(Ordering::Acquire) {
            return Err(UpdaterError::Cancelled);
        }
        downloaded = downloaded.saturating_add(chunk.len() as u64);
        if downloaded > MAX_UPDATE_BYTES {
            return Err(UpdaterError::PayloadTooLarge);
        }
        file.write_all(&chunk)?;
        hasher.update(&chunk);

        if last_report.elapsed() >= Duration::from_millis(80) {
            on_progress(DownloadProgress {
                downloaded_bytes: downloaded,
                total_bytes,
            });
            last_report = Instant::now();
        }
    }

    file.flush()?;
    on_progress(DownloadProgress {
        downloaded_bytes: downloaded,
        total_bytes: total_bytes.or(Some(downloaded)),
    });

    Ok(encode_hex_lower(&hasher.finalize()))
}

fn expected_pe_machine_for_platform(platform_key: &str) -> Option<u16> {
    match platform_key {
        "windows-x86_64" => Some(PE_MACHINE_AMD64),
        "windows-aarch64" => Some(PE_MACHINE_ARM64),
        _ => None,
    }
}

fn prepare_staged_payload(
    staging_dir: &Path,
    download_path: &Path,
    kind: UpdateAssetKind,
    platform_key: &str,
) -> UpdaterResult<PathBuf> {
    match kind {
        UpdateAssetKind::MacOsAppZip => prepare_macos_app_zip(staging_dir, download_path),
        UpdateAssetKind::WindowsExe => {
            verify_windows_pe_header_for_machine(
                download_path,
                expected_pe_machine_for_platform(platform_key),
            )?;
            Ok(download_path.to_path_buf())
        }
        UpdateAssetKind::WindowsPortableZip => {
            prepare_windows_portable_zip(staging_dir, download_path, platform_key)
        }
    }
}

/// Validate a Windows PE executable header: minimum size, `MZ` DOS magic,
/// valid `e_lfanew` offset pointing to `PE\0\0`, and COFF `Machine` architecture.
pub fn verify_windows_pe_header(path: &Path) -> UpdaterResult<()> {
    verify_windows_pe_header_for_machine(
        path,
        expected_pe_machine_for_platform(current_platform_key()),
    )
}

/// Validate a Windows PE executable header against an optional required COFF `Machine` value.
pub fn verify_windows_pe_header_for_machine(
    path: &Path,
    expected_machine: Option<u16>,
) -> UpdaterResult<()> {
    let mut file = fs::File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < MIN_WINDOWS_PE_BYTES {
        return Err(UpdaterError::VerificationFailed(format!(
            "downloaded PE executable is too small ({file_len} bytes, minimum {MIN_WINDOWS_PE_BYTES})"
        )));
    }

    let mut dos_header = [0u8; 64];
    file.read_exact(&mut dos_header).map_err(|_| {
        UpdaterError::VerificationFailed("truncated DOS header in PE executable".to_string())
    })?;
    if &dos_header[0..2] != b"MZ" {
        return Err(UpdaterError::VerificationFailed(
            "downloaded file is not a valid Windows PE executable (missing MZ magic)".to_string(),
        ));
    }

    let e_lfanew = u32::from_le_bytes([
        dos_header[0x3c],
        dos_header[0x3d],
        dos_header[0x3e],
        dos_header[0x3f],
    ]);
    let pe_offset = u64::from(e_lfanew);
    if pe_offset < 0x40 || pe_offset.saturating_add(6) > file_len {
        return Err(UpdaterError::VerificationFailed(format!(
            "invalid PE e_lfanew offset {e_lfanew} for file size {file_len}"
        )));
    }

    file.seek(SeekFrom::Start(pe_offset))?;
    let mut pe_sig_and_machine = [0u8; 6];
    file.read_exact(&mut pe_sig_and_machine).map_err(|_| {
        UpdaterError::VerificationFailed("truncated PE signature/COFF header".to_string())
    })?;
    if &pe_sig_and_machine[0..4] != b"PE\0\0" {
        return Err(UpdaterError::VerificationFailed(
            "downloaded file is missing PE\\0\\0 signature".to_string(),
        ));
    }

    let machine = u16::from_le_bytes([pe_sig_and_machine[4], pe_sig_and_machine[5]]);
    match expected_machine {
        Some(expected) if machine != expected => Err(UpdaterError::VerificationFailed(format!(
            "PE machine architecture mismatch: expected 0x{expected:04x}, got 0x{machine:04x}"
        ))),
        None if machine != PE_MACHINE_AMD64 && machine != PE_MACHINE_ARM64 => {
            Err(UpdaterError::VerificationFailed(format!(
                "unsupported PE machine architecture 0x{machine:04x}"
            )))
        }
        _ => Ok(()),
    }
}

fn validate_zip_entry_relative_path(
    raw_name: &str,
    reject_protected_user_data: bool,
) -> UpdaterResult<PathBuf> {
    if raw_name.is_empty() || raw_name.contains('\0') {
        return Err(UpdaterError::VerificationFailed(
            "ZIP archive contains empty or NUL entry name".to_string(),
        ));
    }
    let normalized = raw_name.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(UpdaterError::VerificationFailed(format!(
            "ZIP archive entry uses absolute path: {raw_name}"
        )));
    }

    let mut clean = PathBuf::new();
    for (idx, seg) in normalized.split('/').enumerate() {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(UpdaterError::VerificationFailed(format!(
                "ZIP archive entry attempts path traversal: {raw_name}"
            )));
        }
        if idx == 0 && seg.contains(':') {
            return Err(UpdaterError::VerificationFailed(format!(
                "ZIP archive entry uses drive prefix: {raw_name}"
            )));
        }
        if idx == 0 && reject_protected_user_data {
            let lower = seg.to_ascii_lowercase();
            if PROTECTED_USER_DATA_ROOTS.contains(&lower.as_str()) {
                return Err(UpdaterError::VerificationFailed(format!(
                    "ZIP archive attempts to overwrite protected user data path: {raw_name}"
                )));
            }
        }
        clean.push(seg);
    }

    if clean.as_os_str().is_empty() {
        return Err(UpdaterError::VerificationFailed(format!(
            "ZIP archive entry resolves to empty path: {raw_name}"
        )));
    }
    for comp in clean.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(UpdaterError::VerificationFailed(format!(
                "ZIP archive entry contains non-normal path component: {raw_name}"
            )));
        }
    }
    Ok(clean)
}

/// Pre-validate a ZIP archive's entry count, total declared unpacked size, and entry paths
/// without extracting it (useful before invoking platform bundle extractors like macOS `ditto`).
pub fn validate_zip_archive_safety(
    zip_path: &Path,
    max_entries: usize,
    max_unpacked_bytes: u64,
    reject_symlinks: bool,
    reject_protected_user_data: bool,
) -> UpdaterResult<()> {
    let file = fs::File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| UpdaterError::VerificationFailed(format!("invalid ZIP archive: {e}")))?;
    if archive.len() > max_entries {
        return Err(UpdaterError::VerificationFailed(format!(
            "ZIP archive exceeds entry limit ({} > {max_entries})",
            archive.len()
        )));
    }

    let mut declared_total: u64 = 0;
    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| UpdaterError::VerificationFailed(format!("invalid ZIP entry {i}: {e}")))?;
        let raw_name = entry.name().to_string();
        if entry.enclosed_name().is_none() {
            return Err(UpdaterError::VerificationFailed(format!(
                "ZIP archive entry failed enclosed path check: {raw_name}"
            )));
        }
        validate_zip_entry_relative_path(&raw_name, reject_protected_user_data)?;
        if reject_symlinks
            && let Some(mode) = entry.unix_mode()
            && (mode & 0o170000) == 0o120000
        {
            return Err(UpdaterError::VerificationFailed(format!(
                "ZIP archive contains disallowed symlink entry: {raw_name}"
            )));
        }
        declared_total = declared_total.saturating_add(entry.size());
        if declared_total > max_unpacked_bytes {
            return Err(UpdaterError::VerificationFailed(format!(
                "ZIP archive exceeds unpacked byte limit ({declared_total} > {max_unpacked_bytes})"
            )));
        }
    }
    Ok(())
}

/// Safely extract a ZIP archive in pure Rust with zip-slip protection, symlink rejection,
/// entry count cap, streaming unpacked-size cap, and protected user-data guards.
pub fn extract_zip_safely(zip_path: &Path, dest_dir: &Path) -> UpdaterResult<Vec<PathBuf>> {
    extract_zip_safely_with_limits(zip_path, dest_dir, MAX_ZIP_ENTRIES, MAX_ZIP_UNPACKED_BYTES)
}

/// Configurable limit variant of [`extract_zip_safely`] for deterministic unit testing.
pub fn extract_zip_safely_with_limits(
    zip_path: &Path,
    dest_dir: &Path,
    max_entries: usize,
    max_unpacked_bytes: u64,
) -> UpdaterResult<Vec<PathBuf>> {
    validate_zip_archive_safety(zip_path, max_entries, max_unpacked_bytes, true, true)?;
    fs::create_dir_all(dest_dir)?;

    let file = fs::File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| UpdaterError::VerificationFailed(format!("invalid ZIP archive: {e}")))?;

    let mut extracted_files = Vec::new();
    let mut actual_total: u64 = 0;
    let mut buf = [0u8; 64 * 1024];

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| UpdaterError::VerificationFailed(format!("invalid ZIP entry {i}: {e}")))?;
        let rel = validate_zip_entry_relative_path(entry.name(), true)?;
        let out_path = dest_dir.join(&rel);
        if !out_path.starts_with(dest_dir) {
            return Err(UpdaterError::VerificationFailed(format!(
                "ZIP entry escaped destination directory: {}",
                entry.name()
            )));
        }

        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
            continue;
        }
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut out_file = fs::File::create(&out_path)?;
        loop {
            let n = entry.read(&mut buf)?;
            if n == 0 {
                break;
            }
            actual_total = actual_total.saturating_add(n as u64);
            if actual_total > max_unpacked_bytes {
                drop(out_file);
                let _ = fs::remove_file(&out_path);
                return Err(UpdaterError::VerificationFailed(format!(
                    "ZIP archive exceeded streaming unpacked byte limit ({max_unpacked_bytes})"
                )));
            }
            out_file.write_all(&buf[..n])?;
        }
        out_file.flush()?;
        extracted_files.push(out_path);
    }

    Ok(extracted_files)
}

#[cfg(target_os = "macos")]
fn prepare_macos_app_zip(staging_dir: &Path, zip_path: &Path) -> UpdaterResult<PathBuf> {
    validate_zip_archive_safety(
        zip_path,
        MAX_MACOS_ZIP_ENTRIES,
        MAX_ZIP_UNPACKED_BYTES,
        false,
        false,
    )?;

    let extracted_dir = staging_dir.join("extracted");
    fs::create_dir_all(&extracted_dir)?;

    let status = Command::new("/usr/bin/ditto")
        .arg("-x")
        .arg("-k")
        .arg(zip_path)
        .arg(&extracted_dir)
        .status()?;
    if !status.success() {
        return Err(UpdaterError::VerificationFailed(format!(
            "ditto extraction failed (exit {:?})",
            status.code()
        )));
    }

    let app_path = extracted_dir.join("TerraTTY.app");
    let bin_path = app_path.join("Contents").join("MacOS").join("terratty");
    if !bin_path.is_file() {
        return Err(UpdaterError::VerificationFailed(
            "archive did not contain TerraTTY.app/Contents/MacOS/terratty".to_string(),
        ));
    }

    let verify = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&app_path)
        .output()?;
    if !verify.status.success() {
        let stderr = String::from_utf8_lossy(&verify.stderr);
        return Err(UpdaterError::VerificationFailed(format!(
            "codesign verification failed: {}",
            stderr.trim()
        )));
    }

    Ok(app_path)
}

#[cfg(not(target_os = "macos"))]
fn prepare_macos_app_zip(_staging_dir: &Path, zip_path: &Path) -> UpdaterResult<PathBuf> {
    validate_zip_archive_safety(
        zip_path,
        MAX_MACOS_ZIP_ENTRIES,
        MAX_ZIP_UNPACKED_BYTES,
        false,
        false,
    )?;
    Ok(zip_path.to_path_buf())
}

fn prepare_windows_portable_zip(
    staging_dir: &Path,
    zip_path: &Path,
    platform_key: &str,
) -> UpdaterResult<PathBuf> {
    let extracted_dir = staging_dir.join("extracted");
    if extracted_dir.exists() {
        fs::remove_dir_all(&extracted_dir)?;
    }
    extract_zip_safely(zip_path, &extracted_dir)?;

    let exe_path = extracted_dir.join("terratty.exe");
    if !exe_path.is_file() {
        return Err(UpdaterError::VerificationFailed(
            "portable archive did not contain terratty.exe".to_string(),
        ));
    }
    verify_windows_pe_header_for_machine(
        &exe_path,
        expected_pe_machine_for_platform(platform_key),
    )?;
    Ok(exe_path)
}

/// Remove leftover `.old` executables (Windows) and stale updater staging folders (>24h).
pub fn cleanup_stale_updater_files() {
    #[cfg(target_os = "windows")]
    if let Ok(exe) = std::env::current_exe() {
        let old = windows_backup_exe_path(&exe);
        if old.exists() {
            if let Err(err) = fs::remove_file(&old) {
                debug!(path = %old.display(), error = %err, "deferred removal of old executable");
            } else {
                debug!(path = %old.display(), "cleaned up previous executable backup");
            }
        }
    }

    let temp_dir = std::env::temp_dir();
    let Ok(entries) = fs::read_dir(&temp_dir) else {
        return;
    };
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(24 * 60 * 60))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("terratty-update-") {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let is_old = meta.modified().map(|mtime| mtime < cutoff).unwrap_or(false);
        if is_old {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// Atomically install a verified [`StagedUpdate`] and trigger relaunch.
///
/// On success the caller should immediately save state, stop active sessions,
/// and exit the current process so the updated binary takes over cleanly.
pub fn apply_staged_update_and_relaunch(staged: &StagedUpdate) -> UpdaterResult<()> {
    #[cfg(target_os = "macos")]
    {
        apply_macos_update_and_relaunch(staged)
    }
    #[cfg(target_os = "windows")]
    {
        apply_windows_update_and_relaunch(staged)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = staged;
        Err(UpdaterError::UnsupportedPlatform(
            current_platform_key().to_string(),
        ))
    }
}

/// Return `true` when `path` resides inside a macOS App Translocation mount.
pub fn is_macos_translocated_path(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, Component::Normal(part) if part == "AppTranslocation"))
        || path.to_string_lossy().contains("/AppTranslocation/")
}

/// Return `true` when the currently running executable is inside macOS App Translocation.
pub fn current_exe_translocated() -> bool {
    std::env::current_exe()
        .map(|p| is_macos_translocated_path(&p))
        .unwrap_or(false)
}

/// Preflight check confirming an executable path is eligible for in-app replacement.
pub fn check_in_app_update_preflight(current_exe: &Path) -> UpdaterResult<()> {
    if is_macos_translocated_path(current_exe) {
        return Err(UpdaterError::AppTranslocated {
            path: current_exe.display().to_string(),
        });
    }
    Ok(())
}

/// Atomically replace `target` with `source` using `backup`, automatically rolling back
/// `backup -> target` on failure and never silently swallowing rollback errors.
pub fn atomic_swap_path_with_rollback(
    source: &Path,
    target: &Path,
    backup: &Path,
) -> UpdaterResult<()> {
    if !source.exists() {
        return Err(UpdaterError::VerificationFailed(format!(
            "staged update payload does not exist: {}",
            source.display()
        )));
    }

    if backup.exists() {
        let rm_res = if backup.is_dir() {
            fs::remove_dir_all(backup)
        } else {
            fs::remove_file(backup)
        };
        if let Err(err) = rm_res {
            warn!(
                backup = %backup.display(),
                error = %err,
                "failed to remove stale update backup before swap"
            );
            return Err(UpdaterError::Io(err));
        }
    }

    let target_existed = target.exists();
    if target_existed {
        rename_with_retry(target, backup).map_err(|err| UpdaterError::InstallPermission {
            path: target.display().to_string(),
            reason: err.to_string(),
        })?;
    }

    if let Err(swap_err) = rename_with_retry(source, target) {
        warn!(
            source = %source.display(),
            target = %target.display(),
            error = %swap_err,
            "failed to move new update payload into place; attempting rollback"
        );
        if target_existed {
            if let Err(rollback_err) = rename_with_retry(backup, target) {
                error!(
                    backup = %backup.display(),
                    target = %target.display(),
                    swap_error = %swap_err,
                    rollback_error = %rollback_err,
                    "CRITICAL: failed to roll back update backup after swap failure"
                );
                return Err(UpdaterError::VerificationFailed(format!(
                    "update swap failed ({swap_err}) AND rollback failed ({rollback_err}); backup remains at {}",
                    backup.display()
                )));
            }
            info!(
                target = %target.display(),
                "rolled back previous binary after update swap failure"
            );
        }
        return Err(UpdaterError::Io(swap_err));
    }

    Ok(())
}

fn rename_with_retry(from: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        const MAX_ATTEMPTS: usize = 25;
        let mut last_err = None;
        for attempt in 0..MAX_ATTEMPTS {
            match fs::rename(from, to) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    last_err = Some(err);
                    if attempt + 1 < MAX_ATTEMPTS {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| std::io::Error::other("rename failed")))
    }
    #[cfg(not(target_os = "windows"))]
    {
        fs::rename(from, to)
    }
}

#[cfg(target_os = "macos")]
fn detect_macos_bundle_root(exe_path: &Path) -> Option<PathBuf> {
    let macos_dir = exe_path.parent()?;
    if macos_dir.file_name()?.to_str()? != "MacOS" {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name()?.to_str()? != "Contents" {
        return None;
    }
    let bundle_dir = contents_dir.parent()?;
    if bundle_dir.extension()?.to_str()? != "app" {
        return None;
    }
    Some(bundle_dir.to_path_buf())
}

#[cfg(target_os = "macos")]
fn apply_macos_update_and_relaunch(staged: &StagedUpdate) -> UpdaterResult<()> {
    use std::os::unix::fs::PermissionsExt;

    let current_exe = std::env::current_exe()?;
    check_in_app_update_preflight(&current_exe)?;
    let (target_path, source_path, is_bundle) =
        if let Some(bundle_root) = detect_macos_bundle_root(&current_exe) {
            (bundle_root, staged.payload_path.clone(), true)
        } else {
            let new_bin = staged
                .payload_path
                .join("Contents")
                .join("MacOS")
                .join("terratty");
            (current_exe.clone(), new_bin, false)
        };

    let parent_dir = target_path
        .parent()
        .ok_or_else(|| UpdaterError::InstallPermission {
            path: target_path.display().to_string(),
            reason: "cannot determine parent directory".to_string(),
        })?;
    verify_dir_writable(parent_dir)?;

    let script_path = staged.staging_dir.join("apply-update.sh");
    let relaunch_line = if is_bundle {
        "  /usr/bin/xattr -dr com.apple.quarantine \"$TARGET\" 2>/dev/null || true\n  /usr/bin/open -n \"$TARGET\" >/dev/null 2>&1 || true"
    } else {
        "  chmod +x \"$TARGET\" 2>/dev/null || true\n  \"$TARGET\" >/dev/null 2>&1 &"
    };

    let script = format!(
        "#!/bin/sh\n\
         set -eu\n\
         PID=\"$1\"\n\
         SRC=\"$2\"\n\
         TARGET=\"$3\"\n\
         STAGE=\"$4\"\n\
         BACKUP=\"${{TARGET}}.backup-$$\"\n\
         i=0\n\
         while kill -0 \"$PID\" 2>/dev/null && [ \"$i\" -lt 150 ]; do\n\
           sleep 0.1\n\
           i=$((i + 1))\n\
         done\n\
         rm -rf \"$BACKUP\"\n\
         if [ -e \"$TARGET\" ]; then\n\
           mv \"$TARGET\" \"$BACKUP\"\n\
         fi\n\
         if mv \"$SRC\" \"$TARGET\"; then\n\
           rm -rf \"$BACKUP\"\n\
           {relaunch_line}\n\
         else\n\
           if [ -e \"$BACKUP\" ] && [ ! -e \"$TARGET\" ]; then\n\
             mv \"$BACKUP\" \"$TARGET\" || true\n\
           fi\n\
           exit 1\n\
         fi\n\
         rm -rf \"$STAGE\"\n"
    );

    fs::write(&script_path, script)?;
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o700))?;

    Command::new("/bin/sh")
        .arg(&script_path)
        .arg(std::process::id().to_string())
        .arg(&source_path)
        .arg(&target_path)
        .arg(&staged.staging_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    info!(
        target = %target_path.display(),
        version = %staged.version,
        "spawned detached macOS update swap helper"
    );
    Ok(())
}

#[cfg(target_os = "windows")]
fn windows_backup_exe_path(exe_path: &Path) -> PathBuf {
    let mut os = exe_path.as_os_str().to_os_string();
    os.push(".old");
    PathBuf::from(os)
}

#[cfg(target_os = "windows")]
fn apply_windows_update_and_relaunch(staged: &StagedUpdate) -> UpdaterResult<()> {
    use std::os::windows::process::CommandExt;

    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const DETACHED_PROCESS: u32 = 0x0000_0008;

    let current_exe = std::env::current_exe()?;
    let parent_dir = current_exe
        .parent()
        .ok_or_else(|| UpdaterError::InstallPermission {
            path: current_exe.display().to_string(),
            reason: "cannot determine executable directory".to_string(),
        })?;
    verify_dir_writable(parent_dir)?;

    let mut new_os = current_exe.as_os_str().to_os_string();
    new_os.push(".new");
    let local_new = PathBuf::from(new_os);
    let backup_exe = windows_backup_exe_path(&current_exe);

    // Copy onto the target volume first so final rename is atomic even across drives.
    fs::copy(&staged.payload_path, &local_new)?;
    if let Err(err) = atomic_swap_path_with_rollback(&local_new, &current_exe, &backup_exe) {
        if local_new.exists()
            && let Err(rm_err) = fs::remove_file(&local_new)
        {
            warn!(
                path = %local_new.display(),
                error = %rm_err,
                "failed to clean up staged .new executable after failed swap"
            );
        }
        return Err(err);
    }

    let spawn_res = Command::new(&current_exe)
        .creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    if let Err(err) = spawn_res {
        warn!(error = %err, "failed to launch updated executable");
        return Err(UpdaterError::Io(err));
    }

    if let Err(err) = fs::remove_dir_all(&staged.staging_dir) {
        warn!(
            dir = %staged.staging_dir.display(),
            error = %err,
            "failed to remove staging directory after Windows update swap"
        );
    }
    info!(
        target = %current_exe.display(),
        version = %staged.version,
        "swapped Windows executable and spawned relaunched process"
    );
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn verify_dir_writable(dir: &Path) -> UpdaterResult<()> {
    let probe = dir.join(format!(".terratty-write-probe-{}", Uuid::new_v4()));
    match fs::File::create(&probe) {
        Ok(_) => {
            if let Err(err) = fs::remove_file(&probe) {
                warn!(
                    probe = %probe.display(),
                    error = %err,
                    "failed to remove writability probe file"
                );
            }
            Ok(())
        }
        Err(err) => Err(UpdaterError::InstallPermission {
            path: dir.display().to_string(),
            reason: err.to_string(),
        }),
    }
}

/// Strictly validate an external browser URL against the canonical repository allowlist:
/// `https://github.com/Nexusyyan/terratty` or `https://github.com/Nexusyyan/terratty/...`,
/// rejecting shell/cmd metacharacters, credentials, non-default ports, and path traversal.
pub fn validate_release_page_url(url: &str) -> UpdaterResult<Url> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(UpdaterError::InvalidUrl(
            "URL must be non-empty and contain no whitespace or control characters".to_string(),
        ));
    }
    if trimmed.chars().any(|c| {
        matches!(
            c,
            '"' | '\'' | '&' | '|' | '^' | '<' | '>' | '%' | '`' | ';' | '$' | '\\'
        )
    }) {
        return Err(UpdaterError::InvalidUrl(
            "URL contains disallowed shell or escape characters".to_string(),
        ));
    }

    let parsed =
        Url::parse(trimmed).map_err(|e| UpdaterError::InvalidUrl(format!("malformed URL: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(UpdaterError::InvalidUrl(format!(
            "refusing non-HTTPS browser URL: {trimmed}"
        )));
    }
    if parsed.host_str() != Some("github.com")
        || parsed.port().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(UpdaterError::InvalidUrl(format!(
            "URL host is outside the github.com/{DEFAULT_RELEASE_REPO} allowlist"
        )));
    }
    let expected_prefix = format!("/{DEFAULT_RELEASE_REPO}");
    let expected_prefix_slash = format!("/{DEFAULT_RELEASE_REPO}/");
    let path = parsed.path();
    if path != expected_prefix && !path.starts_with(&expected_prefix_slash) {
        return Err(UpdaterError::InvalidUrl(format!(
            "URL path '{path}' is outside the https://github.com/{DEFAULT_RELEASE_REPO}/ allowlist"
        )));
    }
    if trimmed.contains("..") {
        return Err(UpdaterError::InvalidUrl(
            "URL must not contain path traversal segments".to_string(),
        ));
    }
    Ok(parsed)
}

/// Open an allowlisted `https://github.com/Nexusyyan/terratty/...` URL safely in the default browser.
pub fn open_url_in_browser(url: &str) -> UpdaterResult<()> {
    let validated = validate_release_page_url(url)?;
    let safe_url = validated.as_str();

    #[cfg(target_os = "macos")]
    {
        Command::new("/usr/bin/open")
            .arg(safe_url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", safe_url])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = safe_url;
        Err(UpdaterError::UnsupportedPlatform(
            current_platform_key().to_string(),
        ))
    }
}

fn sanitize_version_segment(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn start_mock_release_server(
        routes: BTreeMap<String, Vec<u8>>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let routes = routes.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let Ok(n) = socket.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if let Some(body) = routes.get(path) {
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = socket.write_all(header.as_bytes()).await;
                        let _ = socket.write_all(body).await;
                    } else {
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                });
            }
        });

        (base_url, handle)
    }

    #[test]
    fn sha256sums_parser_and_workflow_asset_contract() {
        let hash_mac = "a".repeat(64);
        let hash_win = "ABCDEF01".repeat(8);
        let sums = format!(
            "# TerraTTY checksums\n\
             {hash_mac}  *./TerraTTY-macos-arm64.zip\n\
             {hash_win}  terratty.exe\n\
             deadbeef  invalid.bin\n"
        );
        assert_eq!(
            parse_sha256sums(&sums, "TerraTTY-macos-arm64.zip"),
            Some(hash_mac)
        );
        assert_eq!(
            parse_sha256sums(&sums, "terratty.exe"),
            Some(hash_win.to_ascii_lowercase())
        );
        assert_eq!(parse_sha256sums(&sums, "invalid.bin"), None);
        assert_eq!(parse_sha256sums(&sums, "missing.zip"), None);

        assert_eq!(
            platform_asset_spec("macos-aarch64"),
            Some(("TerraTTY-macos-arm64.zip", UpdateAssetKind::MacOsAppZip))
        );
        assert_eq!(
            platform_asset_spec("windows-x86_64"),
            Some(("terratty.exe", UpdateAssetKind::WindowsExe))
        );

        // Guard against drift between release.yml and SHA256SUMS.txt asset names.
        let workflow = include_str!("../../../.github/workflows/release.yml");
        assert!(workflow.contains("TerraTTY-macos-arm64.zip"));
        assert!(workflow.contains("terratty.exe"));
        assert!(workflow.contains("SHA256SUMS.txt"));
        assert!(
            !workflow.contains("TERRATTY_UPDATER_PRIVATE_KEY"),
            "release.yml must not require an offline updater private key"
        );
    }

    #[test]
    fn version_comparison_and_url_security_rules() {
        assert!(is_newer_version("0.1.0", "0.2.0").unwrap());
        assert!(is_newer_version("v0.1.0", "v0.1.1").unwrap());
        assert!(!is_newer_version("0.2.0", "0.2.0").unwrap());
        assert!(!is_newer_version("0.2.0", "0.1.9").unwrap());

        assert!(validate_download_url("https://github.com/Nexusyyan/terratty", false).is_ok());
        assert!(validate_download_url(DEFAULT_RELEASES_API_URL, false).is_ok());
        assert!(
            validate_download_url(
                "https://release-assets.githubusercontent.com/assets/terratty.exe",
                false
            )
            .is_ok()
        );
        assert!(validate_download_url("https://evil.example.com/terratty.exe", false).is_err());
        assert!(validate_download_url("http://github.com/Nexusyyan/terratty", false).is_err());
        assert!(validate_download_url("http://127.0.0.1:8080/releases/latest", false).is_err());
        assert!(validate_download_url("http://127.0.0.1:8080/releases/latest", true).is_ok());
    }

    #[tokio::test]
    async fn github_release_sha256sums_check_download_and_tamper_rejection() {
        let payload = build_synthetic_pe(PE_MACHINE_AMD64, MIN_WINDOWS_PE_BYTES as usize + 1024);
        let payload_sha = encode_hex_lower(&Sha256::digest(&payload));
        let good_sums = format!("{payload_sha}  terratty.exe\n");
        let missing_sums = format!("{}  TerraTTY-macos-arm64.zip\n", "a".repeat(64));

        let mut payload_routes = BTreeMap::new();
        payload_routes.insert("/v0.2.0/terratty.exe".to_string(), payload.clone());
        payload_routes.insert("/v0.2.0/SHA256SUMS.txt".to_string(), good_sums.into_bytes());
        payload_routes.insert(
            "/missing/v0.2.0/SHA256SUMS.txt".to_string(),
            missing_sums.into_bytes(),
        );
        let (dl_base, dl_handle) = start_mock_release_server(payload_routes).await;

        let release_json = serde_json::json!({
            "tag_name": "v0.2.0",
            "published_at": "2026-12-27T00:00:00Z",
            "body": "### What's Changed\n- **updater**: unified SHA256SUMS flow",
            "html_url": "https://github.com/Nexusyyan/terratty/releases/tag/v0.2.0",
            "draft": false,
            "assets": [
                {
                    "name": "terratty.exe",
                    "browser_download_url": format!("{dl_base}/v0.2.0/terratty.exe"),
                    "size": payload.len()
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": format!("{dl_base}/v0.2.0/SHA256SUMS.txt"),
                    "size": 80
                }
            ]
        });
        let missing_entry_json = serde_json::json!({
            "tag_name": "v0.2.0",
            "draft": false,
            "assets": [
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": format!("{dl_base}/missing/v0.2.0/SHA256SUMS.txt"),
                    "size": 80
                }
            ]
        });
        let draft_json = serde_json::json!({
            "tag_name": "v0.2.0",
            "draft": true,
            "assets": []
        });

        let mut api_routes = BTreeMap::new();
        api_routes.insert(
            "/releases/latest".to_string(),
            serde_json::to_vec(&release_json).unwrap(),
        );
        api_routes.insert(
            "/releases/missing-sum".to_string(),
            serde_json::to_vec(&missing_entry_json).unwrap(),
        );
        api_routes.insert(
            "/releases/draft".to_string(),
            serde_json::to_vec(&draft_json).unwrap(),
        );
        let (api_base, api_handle) = start_mock_release_server(api_routes).await;

        let cfg = UpdaterConfig {
            releases_api_url: format!("{api_base}/releases/latest"),
            download_base_url: dl_base.clone(),
            current_version: "0.1.0".to_string(),
            platform_key: "windows-x86_64".to_string(),
            allow_http_loopback: true,
        };

        // 1. Happy path check -> UpdateAvailable
        let outcome = check_for_update(&cfg).await.unwrap();
        let available = match outcome {
            UpdateCheckOutcome::UpdateAvailable(u) => u,
            other => panic!("expected UpdateAvailable, got {other:?}"),
        };
        assert_eq!(available.latest_version, "0.2.0");
        assert_eq!(available.asset.sha256, payload_sha);

        // 2. Streaming download + SHA-256 verification + progress callbacks
        let mut last_progress = 0u64;
        let staged = download_and_stage_update(&available, &cfg, |p| {
            last_progress = p.downloaded_bytes;
        })
        .await
        .unwrap();
        assert_eq!(last_progress, payload.len() as u64);
        assert_eq!(staged.sha256, payload_sha);
        assert!(staged.payload_path.is_file());
        let _ = fs::remove_dir_all(&staged.staging_dir);

        // 3. Up-to-date check when current == latest
        let mut current_cfg = cfg.clone();
        current_cfg.current_version = "0.2.0".to_string();
        assert!(matches!(
            check_for_update(&current_cfg).await.unwrap(),
            UpdateCheckOutcome::UpToDate { .. }
        ));

        // 4. Missing checksum entry MUST fail closed
        let mut missing_cfg = cfg.clone();
        missing_cfg.releases_api_url = format!("{api_base}/releases/missing-sum");
        assert!(matches!(
            check_for_update(&missing_cfg).await,
            Err(UpdaterError::InvalidManifest(_))
        ));

        // 5. Draft release treated as NotPublished
        let mut draft_cfg = cfg.clone();
        draft_cfg.releases_api_url = format!("{api_base}/releases/draft");
        assert!(matches!(
            check_for_update(&draft_cfg).await,
            Err(UpdaterError::NotPublished(404))
        ));

        // 6. Checksum mismatch MUST be rejected and staging dir cleaned up
        let mut bad_update = available.clone();
        bad_update.asset.sha256 = "0".repeat(64);
        assert!(matches!(
            download_and_stage_update(&bad_update, &cfg, |_| {}).await,
            Err(UpdaterError::ChecksumMismatch { .. })
        ));

        api_handle.abort();
        dl_handle.abort();
    }

    fn build_synthetic_pe(machine: u16, total_len: usize) -> Vec<u8> {
        let len = total_len.max(0x100);
        let mut buf = vec![0x42u8; len];
        buf[0] = b'M';
        buf[1] = b'Z';
        let pe_offset: u32 = 0x80;
        buf[0x3c..0x40].copy_from_slice(&pe_offset.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        buf[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        buf
    }

    fn write_test_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let file = fs::File::create(path).unwrap();
        let mut writer = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in entries {
            writer.start_file(*name, options).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
    }

    #[test]
    fn parse_release_notes_strips_downloads_and_markdown_markers() {
        let raw = "\
### What's Changed

#### Features
- **terminal**: add smooth wheel scrolling (`abc1234`)

#### Fixes
- **updater**: preserve [release guide](https://example.com/guide) wording

**Full Changelog**: https://github.com/Nexusyyan/terratty/compare/v0.2.9...v0.2.10

### Downloads
| File | SHA-256 |
| :--- | :--- |
| `terratty.exe` | `deadbeef` |
";
        let lines = parse_release_notes_lines(raw);
        assert_eq!(
            lines,
            vec![
                ReleaseNoteLine::Heading("Features".to_string()),
                ReleaseNoteLine::Bullet(
                    "terminal: add smooth wheel scrolling (abc1234)".to_string()
                ),
                ReleaseNoteLine::Heading("Fixes".to_string()),
                ReleaseNoteLine::Bullet("updater: preserve release guide wording".to_string()),
            ]
        );
    }

    #[test]
    fn parse_release_notes_handles_legacy_downloads_only_body() {
        let raw = "### Downloads\n| File | SHA-256 |\n| --- | --- |\n| `terratty.exe` | `1234` |";
        assert!(parse_release_notes_lines(raw).is_empty());
    }

    #[test]
    fn windows_portable_zip_extracts_and_validates_pe_header() {
        let tmp = std::env::temp_dir().join(format!("terratty-zip-test-{}", Uuid::new_v4()));
        let src_dir = tmp.join("src");
        let staging_dir = tmp.join("staging");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&staging_dir).unwrap();

        let pe_stub = build_synthetic_pe(PE_MACHINE_AMD64, MIN_WINDOWS_PE_BYTES as usize);
        let src_exe = src_dir.join("terratty.exe");
        fs::write(&src_exe, &pe_stub).unwrap();

        let zip_path = tmp.join("TerraTTY-windows-x64-portable.zip");
        write_test_zip(&zip_path, &[("terratty.exe", &pe_stub)]);

        let extracted = prepare_windows_portable_zip(&staging_dir, &zip_path, "windows-x86_64")
            .expect("prepare_windows_portable_zip must extract and validate PE header");
        assert!(extracted.is_file());
        assert_eq!(fs::read(&extracted).unwrap(), pe_stub);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn windows_pe_validation_enforces_size_signature_and_architecture() {
        let tmp = std::env::temp_dir().join(format!("terratty-pe-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();

        // 1. Valid x86_64 PE passes.
        let valid_x64 = tmp.join("valid-x64.exe");
        fs::write(
            &valid_x64,
            build_synthetic_pe(PE_MACHINE_AMD64, MIN_WINDOWS_PE_BYTES as usize),
        )
        .unwrap();
        assert!(verify_windows_pe_header_for_machine(&valid_x64, Some(PE_MACHINE_AMD64)).is_ok());

        // 2. Wrong architecture rejected.
        assert!(matches!(
            verify_windows_pe_header_for_machine(&valid_x64, Some(PE_MACHINE_ARM64)),
            Err(UpdaterError::VerificationFailed(_))
        ));

        // 3. 2-byte MZ stub or HTML page rejected.
        let mz_only = tmp.join("mz-only.exe");
        fs::write(&mz_only, b"MZ").unwrap();
        assert!(matches!(
            verify_windows_pe_header_for_machine(&mz_only, Some(PE_MACHINE_AMD64)),
            Err(UpdaterError::VerificationFailed(_))
        ));

        let html_page = tmp.join("proxy-error.exe");
        fs::write(&html_page, vec![b'<'; MIN_WINDOWS_PE_BYTES as usize]).unwrap();
        assert!(matches!(
            verify_windows_pe_header_for_machine(&html_page, Some(PE_MACHINE_AMD64)),
            Err(UpdaterError::VerificationFailed(_))
        ));

        // 4. MZ + large size but bogus PE signature rejected.
        let mut bad_pe_sig = build_synthetic_pe(PE_MACHINE_AMD64, MIN_WINDOWS_PE_BYTES as usize);
        bad_pe_sig[0x80..0x84].copy_from_slice(b"NOPE");
        let bad_sig_path = tmp.join("bad-sig.exe");
        fs::write(&bad_sig_path, &bad_pe_sig).unwrap();
        assert!(matches!(
            verify_windows_pe_header_for_machine(&bad_sig_path, Some(PE_MACHINE_AMD64)),
            Err(UpdaterError::VerificationFailed(_))
        ));

        // 5. Out-of-bounds e_lfanew rejected.
        let mut bad_lfanew = build_synthetic_pe(PE_MACHINE_AMD64, MIN_WINDOWS_PE_BYTES as usize);
        bad_lfanew[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        let bad_lfanew_path = tmp.join("bad-lfanew.exe");
        fs::write(&bad_lfanew_path, &bad_lfanew).unwrap();
        assert!(matches!(
            verify_windows_pe_header_for_machine(&bad_lfanew_path, Some(PE_MACHINE_AMD64)),
            Err(UpdaterError::VerificationFailed(_))
        ));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn zip_extraction_blocks_zip_slip_bombs_and_protected_user_data() {
        let tmp = std::env::temp_dir().join(format!("terratty-zip-sec-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();

        // 1. Clean portable ZIP succeeds on every OS.
        let pe = build_synthetic_pe(PE_MACHINE_AMD64, MIN_WINDOWS_PE_BYTES as usize);
        let good_zip = tmp.join("good.zip");
        write_test_zip(&good_zip, &[("terratty.exe", &pe), ("LICENSE-MIT", b"MIT")]);
        let stage = tmp.join("stage-good");
        let exe = prepare_windows_portable_zip(&stage, &good_zip, "windows-x86_64").unwrap();
        assert!(exe.is_file());

        // 2. Zip-slip traversal rejected.
        let slip_zip = tmp.join("slip.zip");
        write_test_zip(&slip_zip, &[("../escaped.txt", b"pwn")]);
        assert!(matches!(
            extract_zip_safely(&slip_zip, &tmp.join("stage-slip")),
            Err(UpdaterError::VerificationFailed(_))
        ));

        // 3. Absolute path & Windows drive prefix rejected.
        let abs_zip = tmp.join("abs.zip");
        write_test_zip(&abs_zip, &[("/etc/passwd", b"x")]);
        assert!(matches!(
            extract_zip_safely(&abs_zip, &tmp.join("stage-abs")),
            Err(UpdaterError::VerificationFailed(_))
        ));

        let drive_zip = tmp.join("drive.zip");
        write_test_zip(&drive_zip, &[("C:\\Windows\\evil.dll", b"x")]);
        assert!(matches!(
            extract_zip_safely(&drive_zip, &tmp.join("stage-drive")),
            Err(UpdaterError::VerificationFailed(_))
        ));

        // 4. Protected user data overwrite rejected.
        let vault_zip = tmp.join("vault.zip");
        write_test_zip(&vault_zip, &[("vault.db", b"overwrite")]);
        assert!(matches!(
            extract_zip_safely(&vault_zip, &tmp.join("stage-vault")),
            Err(UpdaterError::VerificationFailed(_))
        ));

        // 5. Entry count limit and unpacked byte cap enforced.
        let many_zip = tmp.join("many.zip");
        write_test_zip(
            &many_zip,
            &[("a.txt", b"1234"), ("b.txt", b"5678"), ("c.txt", b"9012")],
        );
        assert!(matches!(
            extract_zip_safely_with_limits(&many_zip, &tmp.join("stage-cnt"), 2, 1024),
            Err(UpdaterError::VerificationFailed(_))
        ));
        assert!(matches!(
            extract_zip_safely_with_limits(&many_zip, &tmp.join("stage-sz"), 10, 8),
            Err(UpdaterError::VerificationFailed(_))
        ));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn release_url_allowlist_and_translocation_preflight() {
        assert!(
            validate_release_page_url("https://github.com/Nexusyyan/terratty/releases/tag/v0.2.10")
                .is_ok()
        );
        assert!(validate_release_page_url("https://github.com/Nexusyyan/terratty").is_ok());

        for rejected in [
            "http://github.com/Nexusyyan/terratty/releases",
            "https://evil.example.com/Nexusyyan/terratty",
            "https://github.com/other/terratty/releases",
            "https://github.com/Nexusyyan/terratty-evil/releases",
            "https://user:pass@github.com/Nexusyyan/terratty/releases",
            "https://github.com:8443/Nexusyyan/terratty/releases",
            "https://github.com/Nexusyyan/terratty/releases/../../other",
            "https://github.com/Nexusyyan/terratty/releases?a=1&b=2",
            "https://github.com/Nexusyyan/terratty/releases|calc",
            "https://github.com/Nexusyyan/terratty/releases;rm",
        ] {
            assert!(
                validate_release_page_url(rejected).is_err(),
                "URL must be rejected: {rejected}"
            );
        }

        let translocated = Path::new(
            "/private/var/folders/xx/yy/T/AppTranslocation/1234/d/TerraTTY.app/Contents/MacOS/terratty",
        );
        assert!(is_macos_translocated_path(translocated));
        assert!(matches!(
            check_in_app_update_preflight(translocated),
            Err(UpdaterError::AppTranslocated { .. })
        ));
        let normal = Path::new("/Applications/TerraTTY.app/Contents/MacOS/terratty");
        assert!(!is_macos_translocated_path(normal));
        assert!(check_in_app_update_preflight(normal).is_ok());
    }

    #[test]
    fn atomic_swap_replaces_target_and_rolls_back_on_failure() {
        let tmp = std::env::temp_dir().join(format!("terratty-swap-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();

        // 1. Successful atomic file swap.
        let target = tmp.join("terratty.bin");
        let source = tmp.join("terratty.new");
        let backup = tmp.join("terratty.bak");
        fs::write(&target, b"old-v1").unwrap();
        fs::write(&source, b"new-v2").unwrap();
        atomic_swap_path_with_rollback(&source, &target, &backup).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new-v2");
        assert_eq!(fs::read(&backup).unwrap(), b"old-v1");
        assert!(!source.exists());

        // 2. Successful atomic bundle directory swap.
        let target_app = tmp.join("TerraTTY.app");
        let source_app = tmp.join("TerraTTY.new.app");
        let backup_app = tmp.join("TerraTTY.bak.app");
        fs::create_dir_all(target_app.join("Contents")).unwrap();
        fs::create_dir_all(source_app.join("Contents")).unwrap();
        fs::write(target_app.join("Contents/ver"), b"v1").unwrap();
        fs::write(source_app.join("Contents/ver"), b"v2").unwrap();
        atomic_swap_path_with_rollback(&source_app, &target_app, &backup_app).unwrap();
        assert_eq!(fs::read(target_app.join("Contents/ver")).unwrap(), b"v2");
        assert_eq!(fs::read(backup_app.join("Contents/ver")).unwrap(), b"v1");

        // 3. Failure during second rename triggers automatic rollback restoring original target.
        // Force second rename failure by swapping a source inside a non-existent destination parent
        // is caught before backup; instead, replace `source` with a directory that fails rename
        // onto an existing non-empty target? Wait: target is moved to backup first, so instead we
        // test rollback directly when target is a file in a read-only? No, easiest cross-platform
        // deterministic failure: make `source` a regular file inside `target_dir` so once `target`
        // moves to `backup`, `source` path no longer exists -> second rename fails with ENOENT and
        // rollback moves `backup` back to `target`!
        let rb_target = tmp.join("rollback-bundle");
        let rb_backup = tmp.join("rollback-bundle.bak");
        fs::create_dir_all(&rb_target).unwrap();
        let nested_source = rb_target.join("nested-payload");
        fs::write(&nested_source, b"payload").unwrap();
        fs::write(rb_target.join("sentinel.txt"), b"original-state").unwrap();

        let err = atomic_swap_path_with_rollback(&nested_source, &rb_target, &rb_backup)
            .expect_err("swap must fail when source disappears during step 2");
        assert!(matches!(err, UpdaterError::Io(_)));
        assert_eq!(
            fs::read(rb_target.join("sentinel.txt")).unwrap(),
            b"original-state",
            "rollback must restore original target directory intact"
        );
        assert!(!rb_backup.exists(), "backup must be moved back to target");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn cancellable_download_aborts_cleanly_and_cleans_staging() {
        let cancel = Arc::new(AtomicBool::new(true));
        let update = AvailableUpdate {
            current_version: "0.1.0".to_string(),
            latest_version: "0.2.0".to_string(),
            tag: "v0.2.0".to_string(),
            pub_date: String::new(),
            notes: String::new(),
            release_url: DEFAULT_RELEASES_PAGE_URL.to_string(),
            platform_key: "windows-x86_64".to_string(),
            asset: UpdatePlatformAsset {
                url: "http://127.0.0.1:9/terratty.exe".to_string(),
                sha256: "a".repeat(64),
                size: 1024,
                kind: UpdateAssetKind::WindowsExe,
            },
        };
        let cfg = UpdaterConfig {
            allow_http_loopback: true,
            ..UpdaterConfig::default()
        };
        let res = download_and_stage_update_cancellable(&update, &cfg, cancel, |_| {}).await;
        assert!(matches!(res, Err(UpdaterError::Cancelled)));
    }
}
