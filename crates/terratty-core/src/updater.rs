use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use reqwest::Client;
use ring::signature::{ED25519, UnparsedPublicKey};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tracing::info;
#[cfg(target_os = "windows")]
use tracing::{debug, warn};
use uuid::Uuid;

/// Canonical GitHub repository slug publishing signed TerraTTY releases.
pub const DEFAULT_RELEASE_REPO: &str = "Nexusyyan/terratty";

/// Direct CDN-backed signed release manifest URL (avoids GitHub API rate limits).
pub const DEFAULT_MANIFEST_URL: &str =
    "https://github.com/Nexusyyan/terratty/releases/latest/download/latest.json";

/// Detached Base64 Ed25519 signature over the exact raw bytes of `latest.json`.
pub const DEFAULT_SIGNATURE_URL: &str =
    "https://github.com/Nexusyyan/terratty/releases/latest/download/latest.json.sig";

/// Human-readable GitHub Releases page fallback.
pub const DEFAULT_RELEASES_PAGE_URL: &str = "https://github.com/Nexusyyan/terratty/releases";

/// Raw 32-byte Ed25519 public key (Base64) matching the CI release signing key.
pub const UPDATER_PUBLIC_KEY_B64: &str = "bW5CncQHtWhSfYzsIfUW58E1QqkEf4BRpipy97dzh10=";

/// Maximum allowed update payload size (128 MiB) to bound disk and network usage.
pub const MAX_UPDATE_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum allowed manifest/signature download size (256 KiB).
const MAX_MANIFEST_BYTES: usize = 256 * 1024;

const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MANIFEST_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const DOWNLOAD_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

/// Errors emitted by the native cross-platform auto-updater.
#[derive(Debug, Error)]
pub enum UpdaterError {
    #[error("network request failed: {0}")]
    Network(String),

    #[error("no published release manifest found yet (HTTP {0})")]
    NotPublished(u16),

    #[error("invalid update URL: {0}")]
    InvalidUrl(String),

    #[error("ed25519 manifest signature verification failed: {0}")]
    InvalidSignature(String),

    #[error("invalid update manifest: {0}")]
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

/// Platform-specific binary artifact entry inside `latest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatePlatformAsset {
    pub url: String,
    pub sha256: String,
    pub size: u64,
    pub kind: UpdateAssetKind,
}

/// Signed release manifest published alongside GitHub Release assets as `latest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub version: String,
    pub tag: String,
    #[serde(default)]
    pub pub_date: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub release_url: String,
    pub platforms: BTreeMap<String, UpdatePlatformAsset>,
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
    pub manifest_url: String,
    pub signature_url: String,
    pub public_key_b64: String,
    pub current_version: String,
    pub platform_key: String,
    /// Strictly `false` in production; enabled only in loopback unit tests.
    pub allow_http_loopback: bool,
}

impl Default for UpdaterConfig {
    fn default() -> Self {
        Self {
            manifest_url: DEFAULT_MANIFEST_URL.to_string(),
            signature_url: DEFAULT_SIGNATURE_URL.to_string(),
            public_key_b64: UPDATER_PUBLIC_KEY_B64.to_string(),
            current_version: env!("CARGO_PKG_VERSION").to_string(),
            platform_key: current_platform_key().to_string(),
            allow_http_loopback: false,
        }
    }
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

/// Verify an Ed25519 signature (Base64, 64 bytes) over `payload` using `public_key_b64` (32 bytes).
pub fn verify_ed25519_signature(
    payload: &[u8],
    signature_b64: &str,
    public_key_b64: &str,
) -> UpdaterResult<()> {
    let pubkey_bytes = BASE64
        .decode(public_key_b64.trim())
        .map_err(|e| UpdaterError::InvalidSignature(format!("bad public key base64: {e}")))?;
    if pubkey_bytes.len() != 32 {
        return Err(UpdaterError::InvalidSignature(format!(
            "expected 32-byte ed25519 public key, got {}",
            pubkey_bytes.len()
        )));
    }

    let sig_bytes = BASE64
        .decode(signature_b64.trim())
        .map_err(|e| UpdaterError::InvalidSignature(format!("bad signature base64: {e}")))?;
    if sig_bytes.len() != 64 {
        return Err(UpdaterError::InvalidSignature(format!(
            "expected 64-byte ed25519 signature, got {}",
            sig_bytes.len()
        )));
    }

    let public_key = UnparsedPublicKey::new(&ED25519, &pubkey_bytes);
    public_key
        .verify(payload, &sig_bytes)
        .map_err(|_| UpdaterError::InvalidSignature("signature mismatch".to_string()))
}

/// Cryptographically verify `raw_manifest` using `signature_b64` BEFORE parsing JSON.
pub fn parse_and_verify_manifest(
    raw_manifest: &[u8],
    signature_b64: &str,
    public_key_b64: &str,
) -> UpdaterResult<UpdateManifest> {
    verify_ed25519_signature(raw_manifest, signature_b64, public_key_b64)?;
    let manifest: UpdateManifest = serde_json::from_slice(raw_manifest)
        .map_err(|e| UpdaterError::InvalidManifest(e.to_string()))?;
    if manifest.version.trim().is_empty() {
        return Err(UpdaterError::InvalidManifest(
            "manifest version is empty".to_string(),
        ));
    }
    Ok(manifest)
}

/// Compare two semver version strings (optional leading `v`), returning `true` iff `latest > current`.
pub fn is_newer_version(current: &str, latest: &str) -> UpdaterResult<bool> {
    let cur = Version::parse(current.trim().trim_start_matches('v'))
        .map_err(|_| UpdaterError::InvalidVersion(current.to_string()))?;
    let lat = Version::parse(latest.trim().trim_start_matches('v'))
        .map_err(|_| UpdaterError::InvalidVersion(latest.to_string()))?;
    Ok(lat > cur)
}

/// Validate that an update URL uses HTTPS (allowing loopback HTTP only when explicitly enabled in tests).
pub fn validate_download_url(url: &str, allow_http_loopback: bool) -> UpdaterResult<()> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err(UpdaterError::InvalidUrl(
            "URL must be non-empty and contain no whitespace".to_string(),
        ));
    }
    if trimmed.starts_with("https://") {
        return Ok(());
    }
    if allow_http_loopback
        && (trimmed.starts_with("http://127.0.0.1:")
            || trimmed.starts_with("http://localhost:")
            || trimmed.starts_with("http://[::1]:"))
    {
        return Ok(());
    }
    Err(UpdaterError::InvalidUrl(format!(
        "refusing non-HTTPS URL: {trimmed}"
    )))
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

fn build_http_client(timeout: Duration) -> UpdaterResult<Client> {
    Client::builder()
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .timeout(timeout)
        .user_agent(format!("TerraTTY/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| UpdaterError::Network(e.to_string()))
}

/// Fetch and cryptographically verify the latest signed release manifest.
pub async fn check_for_update(config: &UpdaterConfig) -> UpdaterResult<UpdateCheckOutcome> {
    validate_download_url(&config.manifest_url, config.allow_http_loopback)?;
    validate_download_url(&config.signature_url, config.allow_http_loopback)?;

    let client = build_http_client(MANIFEST_REQUEST_TIMEOUT)?;

    let manifest_resp = client
        .get(&config.manifest_url)
        .send()
        .await
        .map_err(|e| UpdaterError::Network(e.to_string()))?;
    let manifest_status = manifest_resp.status();
    if manifest_status.as_u16() == 404 {
        return Err(UpdaterError::NotPublished(404));
    }
    if !manifest_status.is_success() {
        return Err(UpdaterError::Network(format!(
            "manifest HTTP status {}",
            manifest_status.as_u16()
        )));
    }
    let raw_manifest = manifest_resp
        .bytes()
        .await
        .map_err(|e| UpdaterError::Network(e.to_string()))?;
    if raw_manifest.len() > MAX_MANIFEST_BYTES {
        return Err(UpdaterError::InvalidManifest(
            "manifest exceeds 256 KiB limit".to_string(),
        ));
    }

    let sig_resp = client
        .get(&config.signature_url)
        .send()
        .await
        .map_err(|e| UpdaterError::Network(e.to_string()))?;
    let sig_status = sig_resp.status();
    if sig_status.as_u16() == 404 {
        return Err(UpdaterError::NotPublished(404));
    }
    if !sig_status.is_success() {
        return Err(UpdaterError::Network(format!(
            "signature HTTP status {}",
            sig_status.as_u16()
        )));
    }
    let sig_text = sig_resp
        .text()
        .await
        .map_err(|e| UpdaterError::Network(e.to_string()))?;

    let manifest = parse_and_verify_manifest(&raw_manifest, &sig_text, &config.public_key_b64)?;
    let newer = is_newer_version(&config.current_version, &manifest.version)?;
    if !newer {
        return Ok(UpdateCheckOutcome::UpToDate {
            current_version: config.current_version.clone(),
            latest_version: manifest.version,
        });
    }

    let asset = manifest
        .platforms
        .get(&config.platform_key)
        .cloned()
        .ok_or_else(|| UpdaterError::UnsupportedPlatform(config.platform_key.clone()))?;
    validate_download_url(&asset.url, config.allow_http_loopback)?;

    let release_url = if manifest.release_url.trim().is_empty() {
        DEFAULT_RELEASES_PAGE_URL.to_string()
    } else {
        manifest.release_url
    };

    Ok(UpdateCheckOutcome::UpdateAvailable(AvailableUpdate {
        current_version: config.current_version.clone(),
        latest_version: manifest.version,
        tag: manifest.tag,
        pub_date: manifest.pub_date,
        notes: manifest.notes,
        release_url,
        platform_key: config.platform_key.clone(),
        asset,
    }))
}

/// Stream-download an available update, verify its signed SHA-256 digest, and
/// prepare/validate the staged payload on disk without loading it into RAM.
pub async fn download_and_stage_update<F>(
    update: &AvailableUpdate,
    config: &UpdaterConfig,
    mut on_progress: F,
) -> UpdaterResult<StagedUpdate>
where
    F: FnMut(DownloadProgress) + Send,
{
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
        &mut on_progress,
    )
    .await;

    let actual_sha256 = match outcome {
        Ok(hash) => hash,
        Err(err) => {
            let _ = fs::remove_dir_all(&staging_dir);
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

    let payload_path = match prepare_staged_payload(&staging_dir, &download_path, update.asset.kind)
    {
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
    on_progress: &mut F,
) -> UpdaterResult<String>
where
    F: FnMut(DownloadProgress),
{
    let client = build_http_client(DOWNLOAD_REQUEST_TIMEOUT)?;
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|e| UpdaterError::Network(e.to_string()))?;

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

fn prepare_staged_payload(
    staging_dir: &Path,
    download_path: &Path,
    kind: UpdateAssetKind,
) -> UpdaterResult<PathBuf> {
    match kind {
        UpdateAssetKind::MacOsAppZip => prepare_macos_app_zip(staging_dir, download_path),
        UpdateAssetKind::WindowsExe => {
            verify_windows_pe_header(download_path)?;
            Ok(download_path.to_path_buf())
        }
        UpdateAssetKind::WindowsPortableZip => {
            prepare_windows_portable_zip(staging_dir, download_path)
        }
    }
}

fn verify_windows_pe_header(path: &Path) -> UpdaterResult<()> {
    let mut file = fs::File::open(path)?;
    let mut magic = [0u8; 2];
    let n = std::io::Read::read(&mut file, &mut magic)?;
    if n < 2 || &magic != b"MZ" {
        return Err(UpdaterError::VerificationFailed(
            "downloaded file is not a valid Windows PE executable".to_string(),
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn prepare_macos_app_zip(staging_dir: &Path, zip_path: &Path) -> UpdaterResult<PathBuf> {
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
    Ok(zip_path.to_path_buf())
}

#[cfg(target_os = "windows")]
fn prepare_windows_portable_zip(staging_dir: &Path, zip_path: &Path) -> UpdaterResult<PathBuf> {
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let extracted_dir = staging_dir.join("extracted");
    if extracted_dir.exists() {
        let _ = fs::remove_dir_all(&extracted_dir);
    }
    fs::create_dir_all(&extracted_dir)?;

    let zip_arg = zip_path.to_string_lossy().replace('\'', "''");
    let dst_arg = extracted_dir.to_string_lossy().replace('\'', "''");
    // Use .NET ZipFile directly instead of Expand-Archive so extraction never depends on
    // Microsoft.PowerShell.Archive or an inherited PowerShell 7 PSModulePath.
    let ps_cmd = format!(
        "$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::ExtractToDirectory('{zip_arg}', '{dst_arg}')"
    );
    let output = Command::new("powershell.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-InputFormat",
            "None",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &ps_cmd,
        ])
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(UpdaterError::VerificationFailed(format!(
            "zip extraction failed (exit {:?}): {}",
            output.status.code(),
            stderr.trim()
        )));
    }

    let exe_path = extracted_dir.join("terratty.exe");
    if !exe_path.is_file() {
        return Err(UpdaterError::VerificationFailed(
            "portable archive did not contain terratty.exe".to_string(),
        ));
    }
    verify_windows_pe_header(&exe_path)?;
    Ok(exe_path)
}

#[cfg(not(target_os = "windows"))]
fn prepare_windows_portable_zip(_staging_dir: &Path, zip_path: &Path) -> UpdaterResult<PathBuf> {
    Ok(zip_path.to_path_buf())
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
    let _ = fs::remove_file(&backup_exe);

    if let Err(err) = fs::rename(&current_exe, &backup_exe) {
        let _ = fs::remove_file(&local_new);
        return Err(UpdaterError::InstallPermission {
            path: current_exe.display().to_string(),
            reason: err.to_string(),
        });
    }

    if let Err(err) = fs::rename(&local_new, &current_exe) {
        warn!(error = %err, "failed to move new executable into place; rolling back");
        let _ = fs::rename(&backup_exe, &current_exe);
        let _ = fs::remove_file(&local_new);
        return Err(UpdaterError::Io(err));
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

    let _ = fs::remove_dir_all(&staged.staging_dir);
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
            let _ = fs::remove_file(&probe);
            Ok(())
        }
        Err(err) => Err(UpdaterError::InstallPermission {
            path: dir.display().to_string(),
            reason: err.to_string(),
        }),
    }
}

/// Open an `https://` release URL safely in the user's default browser.
pub fn open_url_in_browser(url: &str) -> UpdaterResult<()> {
    validate_download_url(url, false)?;
    if url
        .chars()
        .any(|c| matches!(c, '"' | '\'' | '&' | '|' | '^' | '<' | '>' | '%' | '`'))
    {
        return Err(UpdaterError::InvalidUrl(
            "URL contains disallowed shell characters".to_string(),
        ));
    }

    #[cfg(target_os = "macos")]
    {
        Command::new("/usr/bin/open")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", url])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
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
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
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
    fn embedded_public_key_decodes_to_32_bytes() {
        let bytes = BASE64.decode(UPDATER_PUBLIC_KEY_B64).unwrap();
        assert_eq!(bytes.len(), 32);
    }

    #[test]
    fn manifest_parses_both_macos_kind_variants_and_matches_release_workflow() {
        for mac_kind in ["mac_os_app_zip", "macos_app_zip"] {
            let raw = format!(
                r#"{{
                  "version": "0.2.4",
                  "tag": "v0.2.4",
                  "pub_date": "2026-12-02T04:05:42Z",
                  "notes": "Release",
                  "release_url": "https://github.com/Nexusyyan/terratty/releases/tag/v0.2.4",
                  "platforms": {{
                    "macos-aarch64": {{
                      "url": "https://github.com/Nexusyyan/terratty/releases/download/v0.2.4/TerraTTY-macos-arm64.zip",
                      "sha256": "{}",
                      "size": 9379594,
                      "kind": "{mac_kind}"
                    }},
                    "windows-x86_64": {{
                      "url": "https://github.com/Nexusyyan/terratty/releases/download/v0.2.4/terratty.exe",
                      "sha256": "{}",
                      "size": 21810688,
                      "kind": "windows_exe"
                    }}
                  }}
                }}"#,
                "a".repeat(64),
                "b".repeat(64),
            );
            let parsed: UpdateManifest = serde_json::from_str(&raw).expect("parse manifest");
            assert_eq!(
                parsed.platforms["macos-aarch64"].kind,
                UpdateAssetKind::MacOsAppZip
            );
            assert_eq!(
                parsed.platforms["windows-x86_64"].kind,
                UpdateAssetKind::WindowsExe
            );
        }

        // Guard against future drift between release.yml and Rust UpdateAssetKind serde names.
        let workflow = include_str!("../../../.github/workflows/release.yml");
        assert!(
            workflow.contains(r#"asset_entry("TerraTTY-macos-arm64.zip", "mac_os_app_zip")"#),
            "release.yml must emit canonical mac_os_app_zip for backwards compatibility"
        );
        assert!(
            workflow.contains(r#"asset_entry("terratty.exe", "windows_exe")"#),
            "release.yml must emit canonical windows_exe"
        );
    }

    #[test]
    fn version_comparison_and_url_security_rules() {
        assert!(is_newer_version("0.1.0", "0.2.0").unwrap());
        assert!(is_newer_version("v0.1.0", "v0.1.1").unwrap());
        assert!(!is_newer_version("0.2.0", "0.2.0").unwrap());
        assert!(!is_newer_version("0.2.0", "0.1.9").unwrap());

        assert!(validate_download_url("https://github.com/Nexusyyan/terratty", false).is_ok());
        assert!(validate_download_url("http://github.com/Nexusyyan/terratty", false).is_err());
        assert!(validate_download_url("http://127.0.0.1:8080/latest.json", false).is_err());
        assert!(validate_download_url("http://127.0.0.1:8080/latest.json", true).is_ok());
    }

    #[tokio::test]
    async fn signed_manifest_check_download_and_tamper_rejection() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_b64 = BASE64.encode(keypair.public_key().as_ref());

        // Synthetic Windows PE payload (`MZ` header + deterministic body).
        let mut payload = b"MZ\x90\x00terratty-test-binary-v0.2.0".to_vec();
        payload.extend_from_slice(&[0x42u8; 4096]);
        let payload_sha = encode_hex_lower(&Sha256::digest(&payload));

        let mut routes = BTreeMap::new();
        routes.insert("/terratty.exe".to_string(), payload.clone());

        // Start listener first to get bound port, then sign manifest with real URL.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let _ = addr;

        // Use two-step server so URLs match the listening address cleanly.
        let (base_url, server_handle) = start_mock_release_server(routes).await;
        let payload_url = format!("{base_url}/terratty.exe");

        let mut platforms = BTreeMap::new();
        platforms.insert(
            "windows-x86_64".to_string(),
            UpdatePlatformAsset {
                url: payload_url.clone(),
                sha256: payload_sha.clone(),
                size: payload.len() as u64,
                kind: UpdateAssetKind::WindowsExe,
            },
        );
        let manifest = UpdateManifest {
            version: "0.2.0".to_string(),
            tag: "v0.2.0".to_string(),
            pub_date: "2026-11-30T00:00:00Z".to_string(),
            notes: "Windows monitor and auto-update".to_string(),
            release_url: "https://github.com/Nexusyyan/terratty/releases/tag/v0.2.0".to_string(),
            platforms,
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
        let sig_b64 = BASE64.encode(keypair.sign(&manifest_bytes).as_ref());

        // Serve manifest + sig + payload on a fresh server.
        let mut full_routes = BTreeMap::new();
        full_routes.insert("/latest.json".to_string(), manifest_bytes.clone());
        full_routes.insert("/latest.json.sig".to_string(), sig_b64.as_bytes().to_vec());
        let mut tampered_manifest = manifest_bytes.clone();
        tampered_manifest[0] = b' ';
        full_routes.insert("/tampered.json".to_string(), tampered_manifest);

        let (meta_base, meta_handle) = start_mock_release_server(full_routes).await;

        let cfg = UpdaterConfig {
            manifest_url: format!("{meta_base}/latest.json"),
            signature_url: format!("{meta_base}/latest.json.sig"),
            public_key_b64: pub_b64.clone(),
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

        // 4. Tampered manifest MUST be rejected by Ed25519 signature check
        let mut tampered_cfg = cfg.clone();
        tampered_cfg.manifest_url = format!("{meta_base}/tampered.json");
        assert!(matches!(
            check_for_update(&tampered_cfg).await,
            Err(UpdaterError::InvalidSignature(_))
        ));

        // 5. Checksum mismatch MUST be rejected and staging dir cleaned up
        let mut bad_update = available.clone();
        bad_update.asset.sha256 = "0".repeat(64);
        assert!(matches!(
            download_and_stage_update(&bad_update, &cfg, |_| {}).await,
            Err(UpdaterError::ChecksumMismatch { .. })
        ));

        meta_handle.abort();
        server_handle.abort();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn openssl3_ed25519_signature_matches_ring_verifier() {
        let openssl = Path::new("/opt/homebrew/opt/openssl@3/bin/openssl");
        if !openssl.is_file() {
            return;
        }
        let tmp = std::env::temp_dir().join(format!("terratty-ed25519-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let key_path = tmp.join("priv.pem");
        let msg_path = tmp.join("latest.json");
        let sig_path = tmp.join("latest.json.sig");

        let msg = b"{\"version\":\"0.2.0\",\"tag\":\"v0.2.0\",\"platforms\":{}}";
        fs::write(&msg_path, msg).unwrap();

        assert!(
            Command::new(openssl)
                .args(["genpkey", "-algorithm", "ED25519", "-out"])
                .arg(&key_path)
                .status()
                .unwrap()
                .success()
        );
        let pub_der = Command::new(openssl)
            .args(["pkey", "-in"])
            .arg(&key_path)
            .args(["-pubout", "-outform", "DER"])
            .output()
            .unwrap();
        assert!(pub_der.status.success());
        let raw_pub = &pub_der.stdout[pub_der.stdout.len() - 32..];
        let pub_b64 = BASE64.encode(raw_pub);

        assert!(
            Command::new(openssl)
                .args(["pkeyutl", "-sign", "-inkey"])
                .arg(&key_path)
                .args(["-rawin", "-in"])
                .arg(&msg_path)
                .args(["-out"])
                .arg(&sig_path)
                .status()
                .unwrap()
                .success()
        );
        let raw_sig = fs::read(&sig_path).unwrap();
        let sig_b64 = BASE64.encode(&raw_sig);

        verify_ed25519_signature(msg, &sig_b64, &pub_b64).unwrap();
        let _ = fs::remove_dir_all(&tmp);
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

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_portable_zip_extracts_without_hanging_on_null_stdin() {
        use std::os::windows::process::CommandExt;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let tmp = std::env::temp_dir().join(format!("terratty-zip-test-{}", Uuid::new_v4()));
        let src_dir = tmp.join("src");
        let staging_dir = tmp.join("staging");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&staging_dir).unwrap();

        let mut pe_stub = vec![0u8; 128];
        pe_stub[0] = b'M';
        pe_stub[1] = b'Z';
        pe_stub[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe_stub[0x40..0x44].copy_from_slice(b"PE\0\0");
        let src_exe = src_dir.join("terratty.exe");
        fs::write(&src_exe, &pe_stub).unwrap();

        let zip_path = tmp.join("TerraTTY-windows-x64-portable.zip");
        let ps_compress = format!(
            "$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::CreateFromDirectory('{}', '{}')",
            src_dir.to_string_lossy().replace('\'', "''"),
            zip_path.to_string_lossy().replace('\'', "''"),
        );
        let output = Command::new("powershell.exe")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-InputFormat",
                "None",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &ps_compress,
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "ZipFile::CreateFromDirectory failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let extracted = prepare_windows_portable_zip(&staging_dir, &zip_path)
            .expect("prepare_windows_portable_zip must extract and validate PE header");
        assert!(extracted.is_file());
        assert_eq!(fs::read(&extracted).unwrap(), pe_stub);
        let _ = fs::remove_dir_all(&tmp);
    }
}
