use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chacha20poly1305::aead::{Aead, Generate, Key, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::{CoreError, CoreResult};
use crate::model::{
    AppSettings, AuthMethod, ForwardKind, ForwardRule, HostGroup, HostOs, HostProfile,
    KnownHostEntry, QuickScript, ScriptParam, TagColor, VaultSnapshot,
};
use crate::secrets::SecretString;

/// Current SQLite schema version managed via `PRAGMA user_version`.
pub const VAULT_SCHEMA_VERSION: u32 = 2;

/// Platform-standard application data directory housing `vault.db`.
pub fn default_vault_data_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("com.nexusyyan.terratty");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("TerraTTY");
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("terratty");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("terratty");
    }
    std::env::temp_dir().join("terratty")
}

/// SQLite page cache cap: `-2000` means 2,000 KiB (~2 MB).
pub const SQLITE_CACHE_SIZE_KIB: i64 = -2000;

const ENVELOPE_FORMAT: &str = "terratty_vault_v1";
const ENVELOPE_AAD: &[u8] = b"terratty_vault_v1";
const DEFAULT_ARGON2_M_COST: u32 = 19_456;
const DEFAULT_ARGON2_T_COST: u32 = 2;
const DEFAULT_ARGON2_P_COST: u32 = 1;
const SETTINGS_ROW_KEY: &str = "app_settings";

/// Thread-safe SQLite WAL vault persisting hosts, groups, tunnels, scripts,
/// trusted host keys, and application settings.
pub struct Vault {
    conn: Mutex<Connection>,
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedVaultEnvelope {
    format: String,
    kdf: String,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    salt_b64: String,
    cipher: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

impl Vault {
    /// Open or create a persistent SQLite WAL vault at `path`.
    pub fn open(path: impl AsRef<Path>) -> CoreResult<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        configure_connection(&conn, true)?;
        let vault = Self {
            conn: Mutex::new(conn),
        };
        vault.migrate()?;
        tracing::debug!(path = %path.display(), "opened sqlite wal vault");
        Ok(vault)
    }

    /// Open an isolated in-memory SQLite vault (useful for unit and integration tests).
    pub fn open_in_memory() -> CoreResult<Self> {
        let conn = Connection::open_in_memory()?;
        configure_connection(&conn, false)?;
        let vault = Self {
            conn: Mutex::new(conn),
        };
        vault.migrate()?;
        Ok(vault)
    }

    fn lock_conn(&self) -> CoreResult<std::sync::MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(|_| CoreError::LockPoisoned)
    }

    /// Read the configured SQLite `cache_size` pragma value (expected `-2000`).
    pub fn pragma_cache_size(&self) -> CoreResult<i64> {
        let conn = self.lock_conn()?;
        let size: i64 = conn.query_row("PRAGMA cache_size;", [], |row| row.get(0))?;
        Ok(size)
    }

    /// Read the active SQLite `journal_mode` pragma value (`wal` for file DBs).
    pub fn pragma_journal_mode(&self) -> CoreResult<String> {
        let conn = self.lock_conn()?;
        let mode: String = conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
        Ok(mode)
    }

    /// Read SQLite `PRAGMA data_version`, which increments whenever another
    /// connection/process (e.g. `terratty cli` or `terratty mcp`) commits changes.
    pub fn data_version(&self) -> CoreResult<i64> {
        let conn = self.lock_conn()?;
        let ver: i64 = conn.query_row("PRAGMA data_version;", [], |row| row.get(0))?;
        Ok(ver)
    }

    fn migrate(&self) -> CoreResult<()> {
        let mut conn = self.lock_conn()?;
        let current_version: u32 = conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?;

        if current_version > VAULT_SCHEMA_VERSION {
            return Err(CoreError::Migration(format!(
                "database schema version {current_version} is newer than supported version {VAULT_SCHEMA_VERSION}"
            )));
        }

        if current_version < 1 {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "
                CREATE TABLE IF NOT EXISTS host_groups (
                    id TEXT PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL UNIQUE,
                    color TEXT NOT NULL,
                    sort_order INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS hosts (
                    id TEXT PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    username TEXT NOT NULL,
                    group_id TEXT NULL,
                    group_name TEXT NULL,
                    tag_color TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    auth_json TEXT NOT NULL,
                    proxy_jump_json TEXT NOT NULL,
                    forward_agent INTEGER NOT NULL DEFAULT 0,
                    keepalive_secs INTEGER NULL,
                    notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (group_id) REFERENCES host_groups(id) ON DELETE SET NULL
                );

                CREATE TABLE IF NOT EXISTS forwards (
                    id TEXT PRIMARY KEY NOT NULL,
                    host_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    bind_host TEXT NOT NULL,
                    bind_port INTEGER NOT NULL,
                    target_host TEXT NULL,
                    target_port INTEGER NULL,
                    auto_start INTEGER NOT NULL DEFAULT 0,
                    auto_reconnect INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS scripts (
                    id TEXT PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    body TEXT NOT NULL,
                    params_json TEXT NOT NULL,
                    auto_run INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS known_hosts_extra (
                    host_pattern TEXT NOT NULL,
                    key_type TEXT NOT NULL,
                    fingerprint_sha256 TEXT NOT NULL,
                    public_key_base64 TEXT NOT NULL,
                    trusted_at TEXT NOT NULL,
                    PRIMARY KEY (host_pattern, key_type)
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY NOT NULL,
                    value_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_hosts_group_id ON hosts(group_id);
                CREATE INDEX IF NOT EXISTS idx_forwards_host_id ON forwards(host_id);
                CREATE INDEX IF NOT EXISTS idx_scripts_category ON scripts(category);

                PRAGMA user_version = 1;
                ",
            )?;
            tx.commit()?;
        }

        if current_version < 2 {
            let has_os_col = {
                let mut stmt = conn.prepare("PRAGMA table_info(hosts);")?;
                let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
                let mut found = false;
                for col in cols {
                    if col?.eq_ignore_ascii_case("os") {
                        found = true;
                        break;
                    }
                }
                found
            };
            let tx = conn.transaction()?;
            if !has_os_col {
                tx.execute_batch("ALTER TABLE hosts ADD COLUMN os TEXT NOT NULL DEFAULT 'auto';")?;
            }
            tx.execute_batch("PRAGMA user_version = 2;")?;
            tx.commit()?;
        }

        Ok(())
    }

    // -------------------------------------------------------------------------
    // Host Groups
    // -------------------------------------------------------------------------

    pub fn upsert_group(&self, group: &HostGroup) -> CoreResult<()> {
        let conn = self.lock_conn()?;
        upsert_group_conn(&conn, group)
    }

    pub fn list_groups(&self) -> CoreResult<Vec<HostGroup>> {
        let conn = self.lock_conn()?;
        list_groups_conn(&conn)
    }

    pub fn delete_group(&self, id: Uuid) -> CoreResult<bool> {
        let conn = self.lock_conn()?;
        let affected = conn.execute("DELETE FROM host_groups WHERE id = ?1", [id.to_string()])?;
        Ok(affected > 0)
    }

    // -------------------------------------------------------------------------
    // Hosts
    // -------------------------------------------------------------------------

    pub fn upsert_host(&self, host: &HostProfile) -> CoreResult<()> {
        let conn = self.lock_conn()?;
        upsert_host_conn(&conn, host)
    }

    pub fn get_host(&self, id: Uuid) -> CoreResult<Option<HostProfile>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, hostname, port, username, group_id, group_name, tag_color, os,
                    tags_json, auth_json, proxy_jump_json, forward_agent, keepalive_secs,
                    notes, created_at, updated_at
             FROM hosts WHERE id = ?1",
        )?;
        let row = stmt.query_row([id.to_string()], row_to_host).optional()?;
        row.transpose()
    }

    pub fn update_host_os(&self, id: Uuid, os: HostOs) -> CoreResult<bool> {
        let conn = self.lock_conn()?;
        let affected = conn.execute(
            "UPDATE hosts SET os = ?1, updated_at = ?2 WHERE id = ?3",
            params![os.as_str(), Utc::now().to_rfc3339(), id.to_string()],
        )?;
        Ok(affected > 0)
    }

    pub fn list_hosts(&self) -> CoreResult<Vec<HostProfile>> {
        let conn = self.lock_conn()?;
        list_hosts_conn(&conn)
    }

    pub fn delete_host(&self, id: Uuid) -> CoreResult<bool> {
        let conn = self.lock_conn()?;
        let affected = conn.execute("DELETE FROM hosts WHERE id = ?1", [id.to_string()])?;
        Ok(affected > 0)
    }

    // -------------------------------------------------------------------------
    // Port Forwarding Rules
    // -------------------------------------------------------------------------

    pub fn upsert_forward(&self, rule: &ForwardRule) -> CoreResult<()> {
        let conn = self.lock_conn()?;
        upsert_forward_conn(&conn, rule)
    }

    pub fn list_forwards(&self) -> CoreResult<Vec<ForwardRule>> {
        let conn = self.lock_conn()?;
        list_forwards_conn(&conn)
    }

    pub fn list_forwards_for_host(&self, host_id: Uuid) -> CoreResult<Vec<ForwardRule>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, host_id, name, kind, bind_host, bind_port, target_host, target_port,
                    auto_start, auto_reconnect, created_at
             FROM forwards WHERE host_id = ?1 ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([host_id.to_string()], row_to_forward)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    pub fn delete_forward(&self, id: Uuid) -> CoreResult<bool> {
        let conn = self.lock_conn()?;
        let affected = conn.execute("DELETE FROM forwards WHERE id = ?1", [id.to_string()])?;
        Ok(affected > 0)
    }

    // -------------------------------------------------------------------------
    // Quick Scripts
    // -------------------------------------------------------------------------

    pub fn upsert_script(&self, script: &QuickScript) -> CoreResult<()> {
        let conn = self.lock_conn()?;
        upsert_script_conn(&conn, script)
    }

    pub fn get_script(&self, id: Uuid) -> CoreResult<Option<QuickScript>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, category, body, params_json, auto_run, created_at, updated_at
             FROM scripts WHERE id = ?1",
        )?;
        let row = stmt.query_row([id.to_string()], row_to_script).optional()?;
        row.transpose()
    }

    pub fn list_scripts(&self) -> CoreResult<Vec<QuickScript>> {
        let conn = self.lock_conn()?;
        list_scripts_conn(&conn)
    }

    pub fn delete_script(&self, id: Uuid) -> CoreResult<bool> {
        let conn = self.lock_conn()?;
        let affected = conn.execute("DELETE FROM scripts WHERE id = ?1", [id.to_string()])?;
        Ok(affected > 0)
    }

    // -------------------------------------------------------------------------
    // Known Hosts Extra
    // -------------------------------------------------------------------------

    pub fn upsert_known_host(&self, entry: &KnownHostEntry) -> CoreResult<()> {
        let conn = self.lock_conn()?;
        upsert_known_host_conn(&conn, entry)
    }

    pub fn get_known_host(
        &self,
        host_pattern: &str,
        key_type: &str,
    ) -> CoreResult<Option<KnownHostEntry>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT host_pattern, key_type, fingerprint_sha256, public_key_base64, trusted_at
             FROM known_hosts_extra
             WHERE host_pattern = ?1 AND key_type = ?2",
        )?;
        let row = stmt
            .query_row(params![host_pattern, key_type], row_to_known_host)
            .optional()?;
        row.transpose()
    }

    pub fn list_known_hosts(&self) -> CoreResult<Vec<KnownHostEntry>> {
        let conn = self.lock_conn()?;
        list_known_hosts_conn(&conn)
    }

    pub fn delete_known_host(&self, host_pattern: &str, key_type: &str) -> CoreResult<bool> {
        let conn = self.lock_conn()?;
        let affected = conn.execute(
            "DELETE FROM known_hosts_extra WHERE host_pattern = ?1 AND key_type = ?2",
            params![host_pattern, key_type],
        )?;
        Ok(affected > 0)
    }

    // -------------------------------------------------------------------------
    // Settings
    // -------------------------------------------------------------------------

    pub fn load_settings(&self) -> CoreResult<AppSettings> {
        let conn = self.lock_conn()?;
        load_settings_conn(&conn)
    }

    pub fn save_settings(&self, settings: &AppSettings) -> CoreResult<()> {
        let conn = self.lock_conn()?;
        save_settings_conn(&conn, settings)
    }

    // -------------------------------------------------------------------------
    // Snapshot & Encrypted Export / Import (Argon2id + ChaCha20-Poly1305)
    // -------------------------------------------------------------------------

    pub fn export_snapshot(&self) -> CoreResult<VaultSnapshot> {
        let conn = self.lock_conn()?;
        Ok(VaultSnapshot {
            schema_version: VAULT_SCHEMA_VERSION,
            exported_at: Utc::now(),
            groups: list_groups_conn(&conn)?,
            hosts: list_hosts_conn(&conn)?,
            forwards: list_forwards_conn(&conn)?,
            scripts: list_scripts_conn(&conn)?,
            known_hosts: list_known_hosts_conn(&conn)?,
            settings: load_settings_conn(&conn)?,
        })
    }

    /// Import a `VaultSnapshot` into SQLite. When `merge` is false, existing
    /// vault tables are replaced atomically inside a single transaction.
    pub fn import_snapshot(&self, snapshot: &VaultSnapshot, merge: bool) -> CoreResult<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;

        if !merge {
            tx.execute_batch(
                "
                DELETE FROM forwards;
                DELETE FROM hosts;
                DELETE FROM host_groups;
                DELETE FROM scripts;
                DELETE FROM known_hosts_extra;
                ",
            )?;
        }

        for group in &snapshot.groups {
            upsert_group_conn(&tx, group)?;
        }
        for host in &snapshot.hosts {
            upsert_host_conn(&tx, host)?;
        }
        for forward in &snapshot.forwards {
            upsert_forward_conn(&tx, forward)?;
        }
        for script in &snapshot.scripts {
            upsert_script_conn(&tx, script)?;
        }
        for known_host in &snapshot.known_hosts {
            upsert_known_host_conn(&tx, known_host)?;
        }
        save_settings_conn(&tx, &snapshot.settings)?;

        tx.commit()?;
        Ok(())
    }

    /// Export the entire vault into an Argon2id + ChaCha20-Poly1305 encrypted JSON envelope.
    pub fn export_encrypted_json(&self, passphrase: &SecretString) -> CoreResult<String> {
        if passphrase.is_empty() {
            return Err(CoreError::InvalidInput(
                "vault export passphrase must not be empty".to_string(),
            ));
        }

        let snapshot = self.export_snapshot()?;
        let mut plaintext = serde_json::to_vec(&snapshot)?;

        let random_material = Key::<ChaCha20Poly1305>::generate();
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&random_material[..16]);

        let mut derived_key = derive_key_argon2id(
            passphrase.expose_secret().as_bytes(),
            &salt,
            DEFAULT_ARGON2_M_COST,
            DEFAULT_ARGON2_T_COST,
            DEFAULT_ARGON2_P_COST,
        )?;

        let cipher = ChaCha20Poly1305::new(&Key::<ChaCha20Poly1305>::from(derived_key));
        derived_key.zeroize();

        let nonce = Nonce::generate();
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext.as_slice(),
                    aad: ENVELOPE_AAD,
                },
            )
            .map_err(|err| CoreError::Crypto(format!("encryption failed: {err}")))?;
        plaintext.zeroize();

        let envelope = EncryptedVaultEnvelope {
            format: ENVELOPE_FORMAT.to_string(),
            kdf: "argon2id".to_string(),
            m_cost: DEFAULT_ARGON2_M_COST,
            t_cost: DEFAULT_ARGON2_T_COST,
            p_cost: DEFAULT_ARGON2_P_COST,
            salt_b64: BASE64.encode(salt),
            cipher: "chacha20poly1305".to_string(),
            nonce_b64: BASE64.encode(nonce.as_slice()),
            ciphertext_b64: BASE64.encode(ciphertext),
        };

        Ok(serde_json::to_string_pretty(&envelope)?)
    }

    /// Decrypt and import an encrypted vault JSON envelope created by `export_encrypted_json`.
    pub fn import_encrypted_json(
        &self,
        encrypted_json: &str,
        passphrase: &SecretString,
        merge: bool,
    ) -> CoreResult<VaultSnapshot> {
        if passphrase.is_empty() {
            return Err(CoreError::InvalidInput(
                "vault import passphrase must not be empty".to_string(),
            ));
        }

        let envelope: EncryptedVaultEnvelope = serde_json::from_str(encrypted_json)?;
        if envelope.format != ENVELOPE_FORMAT {
            return Err(CoreError::Crypto(format!(
                "unsupported vault envelope format: {}",
                envelope.format
            )));
        }
        if envelope.kdf != "argon2id" || envelope.cipher != "chacha20poly1305" {
            return Err(CoreError::Crypto(format!(
                "unsupported kdf/cipher combination: {}/{}",
                envelope.kdf, envelope.cipher
            )));
        }

        let salt = BASE64
            .decode(envelope.salt_b64.as_bytes())
            .map_err(|err| CoreError::Crypto(format!("invalid base64 salt: {err}")))?;
        let nonce_vec = BASE64
            .decode(envelope.nonce_b64.as_bytes())
            .map_err(|err| CoreError::Crypto(format!("invalid base64 nonce: {err}")))?;
        let nonce_bytes: [u8; 12] = nonce_vec
            .try_into()
            .map_err(|_| CoreError::Crypto("invalid nonce length".to_string()))?;
        let ciphertext = BASE64
            .decode(envelope.ciphertext_b64.as_bytes())
            .map_err(|err| CoreError::Crypto(format!("invalid base64 ciphertext: {err}")))?;

        let mut derived_key = derive_key_argon2id(
            passphrase.expose_secret().as_bytes(),
            &salt,
            envelope.m_cost,
            envelope.t_cost,
            envelope.p_cost,
        )?;
        let cipher = ChaCha20Poly1305::new(&Key::<ChaCha20Poly1305>::from(derived_key));
        derived_key.zeroize();

        let mut plaintext = cipher
            .decrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: ENVELOPE_AAD,
                },
            )
            .map_err(|_| {
                CoreError::Crypto("decryption failed (wrong passphrase or corrupted vault)".into())
            })?;

        let snapshot: VaultSnapshot = serde_json::from_slice(&plaintext)?;
        plaintext.zeroize();

        self.import_snapshot(&snapshot, merge)?;
        Ok(snapshot)
    }
}

fn configure_connection(conn: &Connection, enable_wal: bool) -> CoreResult<()> {
    if enable_wal {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
    }
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "cache_size", SQLITE_CACHE_SIZE_KIB)?;
    conn.pragma_update(None, "busy_timeout", 5000)?;
    Ok(())
}

fn derive_key_argon2id(
    password: &[u8],
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> CoreResult<[u8; 32]> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|err| CoreError::Crypto(format!("invalid argon2 params: {err}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(password, salt, &mut key)
        .map_err(|err| CoreError::Crypto(format!("argon2 key derivation failed: {err}")))?;
    Ok(key)
}

fn upsert_group_conn(conn: &Connection, group: &HostGroup) -> CoreResult<()> {
    conn.execute(
        "INSERT INTO host_groups (id, name, color, sort_order)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            color = excluded.color,
            sort_order = excluded.sort_order",
        params![
            group.id.to_string(),
            group.name,
            group.color.as_str(),
            group.sort_order,
        ],
    )?;
    Ok(())
}

fn list_groups_conn(conn: &Connection) -> CoreResult<Vec<HostGroup>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, color, sort_order FROM host_groups ORDER BY sort_order ASC, name ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        let id_str: String = row.get(0)?;
        let name: String = row.get(1)?;
        let color_str: String = row.get(2)?;
        let sort_order: i32 = row.get(3)?;
        Ok((id_str, name, color_str, sort_order))
    })?;

    let mut out = Vec::new();
    for item in rows {
        let (id_str, name, color_str, sort_order) = item?;
        out.push(HostGroup {
            id: parse_uuid(&id_str)?,
            name,
            color: TagColor::from_str_lossy(&color_str),
            sort_order,
        });
    }
    Ok(out)
}

fn upsert_host_conn(conn: &Connection, host: &HostProfile) -> CoreResult<()> {
    let tags_json = serde_json::to_string(&host.tags)?;
    let auth_json = serde_json::to_string(&host.auth)?;
    let proxy_jump_json = serde_json::to_string(&host.proxy_jump)?;
    conn.execute(
        "INSERT INTO hosts (
            id, name, hostname, port, username, group_id, group_name, tag_color, os,
            tags_json, auth_json, proxy_jump_json, forward_agent, keepalive_secs,
            notes, created_at, updated_at
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
            ?10, ?11, ?12, ?13, ?14,
            ?15, ?16, ?17
        )
        ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            hostname = excluded.hostname,
            port = excluded.port,
            username = excluded.username,
            group_id = excluded.group_id,
            group_name = excluded.group_name,
            tag_color = excluded.tag_color,
            os = excluded.os,
            tags_json = excluded.tags_json,
            auth_json = excluded.auth_json,
            proxy_jump_json = excluded.proxy_jump_json,
            forward_agent = excluded.forward_agent,
            keepalive_secs = excluded.keepalive_secs,
            notes = excluded.notes,
            updated_at = excluded.updated_at",
        params![
            host.id.to_string(),
            host.name,
            host.hostname,
            i64::from(host.port),
            host.username,
            host.group_id.map(|id| id.to_string()),
            host.group_name,
            host.tag_color.as_str(),
            host.os.as_str(),
            tags_json,
            auth_json,
            proxy_jump_json,
            i64::from(host.forward_agent),
            host.keepalive_secs.map(i64::from),
            host.notes,
            host.created_at.to_rfc3339(),
            host.updated_at.to_rfc3339(),
        ],
    )?;
    Ok(())
}

fn list_hosts_conn(conn: &Connection) -> CoreResult<Vec<HostProfile>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, hostname, port, username, group_id, group_name, tag_color, os,
                tags_json, auth_json, proxy_jump_json, forward_agent, keepalive_secs,
                notes, created_at, updated_at
         FROM hosts ORDER BY name ASC",
    )?;
    let rows = stmt.query_map([], row_to_host)?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item??);
    }
    Ok(out)
}

fn row_to_host(row: &rusqlite::Row<'_>) -> rusqlite::Result<CoreResult<HostProfile>> {
    let id_str: String = row.get(0)?;
    let name: String = row.get(1)?;
    let hostname: String = row.get(2)?;
    let port: i64 = row.get(3)?;
    let username: String = row.get(4)?;
    let group_id_str: Option<String> = row.get(5)?;
    let group_name: Option<String> = row.get(6)?;
    let tag_color_str: String = row.get(7)?;
    let os_str: String = row.get(8)?;
    let tags_json: String = row.get(9)?;
    let auth_json: String = row.get(10)?;
    let proxy_jump_json: String = row.get(11)?;
    let forward_agent: i64 = row.get(12)?;
    let keepalive_secs: Option<i64> = row.get(13)?;
    let notes: String = row.get(14)?;
    let created_at_str: String = row.get(15)?;
    let updated_at_str: String = row.get(16)?;

    Ok((|| -> CoreResult<HostProfile> {
        let port = u16::try_from(port)
            .map_err(|_| CoreError::InvalidInput(format!("invalid port: {port}")))?;
        let group_id = match group_id_str {
            Some(ref s) => Some(parse_uuid(s)?),
            None => None,
        };
        let tags: Vec<String> = serde_json::from_str(&tags_json)?;
        let auth: AuthMethod = serde_json::from_str(&auth_json)?;
        let proxy_jump: Vec<String> = serde_json::from_str(&proxy_jump_json)?;
        let keepalive_secs = match keepalive_secs {
            Some(v) => Some(
                u32::try_from(v)
                    .map_err(|_| CoreError::InvalidInput(format!("invalid keepalive: {v}")))?,
            ),
            None => None,
        };

        Ok(HostProfile {
            id: parse_uuid(&id_str)?,
            name,
            hostname,
            port,
            username,
            group_id,
            group_name,
            tag_color: TagColor::from_str_lossy(&tag_color_str),
            os: HostOs::from_str_lossy(&os_str),
            tags,
            auth,
            proxy_jump,
            forward_agent: forward_agent != 0,
            keepalive_secs,
            notes,
            created_at: parse_timestamp(&created_at_str)?,
            updated_at: parse_timestamp(&updated_at_str)?,
        })
    })())
}

fn upsert_forward_conn(conn: &Connection, rule: &ForwardRule) -> CoreResult<()> {
    conn.execute(
        "INSERT INTO forwards (
            id, host_id, name, kind, bind_host, bind_port, target_host, target_port,
            auto_start, auto_reconnect, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
        ON CONFLICT(id) DO UPDATE SET
            host_id = excluded.host_id,
            name = excluded.name,
            kind = excluded.kind,
            bind_host = excluded.bind_host,
            bind_port = excluded.bind_port,
            target_host = excluded.target_host,
            target_port = excluded.target_port,
            auto_start = excluded.auto_start,
            auto_reconnect = excluded.auto_reconnect",
        params![
            rule.id.to_string(),
            rule.host_id.to_string(),
            rule.name,
            rule.kind.as_str(),
            rule.bind_host,
            i64::from(rule.bind_port),
            rule.target_host,
            rule.target_port.map(i64::from),
            i64::from(rule.auto_start),
            i64::from(rule.auto_reconnect),
            rule.created_at.to_rfc3339(),
        ],
    )?;
    Ok(())
}

fn list_forwards_conn(conn: &Connection) -> CoreResult<Vec<ForwardRule>> {
    let mut stmt = conn.prepare(
        "SELECT id, host_id, name, kind, bind_host, bind_port, target_host, target_port,
                auto_start, auto_reconnect, created_at
         FROM forwards ORDER BY created_at ASC",
    )?;
    let rows = stmt.query_map([], row_to_forward)?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item??);
    }
    Ok(out)
}

fn row_to_forward(row: &rusqlite::Row<'_>) -> rusqlite::Result<CoreResult<ForwardRule>> {
    let id_str: String = row.get(0)?;
    let host_id_str: String = row.get(1)?;
    let name: String = row.get(2)?;
    let kind_str: String = row.get(3)?;
    let bind_host: String = row.get(4)?;
    let bind_port: i64 = row.get(5)?;
    let target_host: Option<String> = row.get(6)?;
    let target_port: Option<i64> = row.get(7)?;
    let auto_start: i64 = row.get(8)?;
    let auto_reconnect: i64 = row.get(9)?;
    let created_at_str: String = row.get(10)?;

    Ok((|| -> CoreResult<ForwardRule> {
        let kind = ForwardKind::parse(&kind_str)
            .ok_or_else(|| CoreError::InvalidInput(format!("invalid forward kind: {kind_str}")))?;
        let bind_port = u16::try_from(bind_port)
            .map_err(|_| CoreError::InvalidInput(format!("invalid bind_port: {bind_port}")))?;
        let target_port = match target_port {
            Some(p) => Some(
                u16::try_from(p)
                    .map_err(|_| CoreError::InvalidInput(format!("invalid target_port: {p}")))?,
            ),
            None => None,
        };
        Ok(ForwardRule {
            id: parse_uuid(&id_str)?,
            host_id: parse_uuid(&host_id_str)?,
            name,
            kind,
            bind_host,
            bind_port,
            target_host,
            target_port,
            auto_start: auto_start != 0,
            auto_reconnect: auto_reconnect != 0,
            created_at: parse_timestamp(&created_at_str)?,
        })
    })())
}

fn upsert_script_conn(conn: &Connection, script: &QuickScript) -> CoreResult<()> {
    let params_json = serde_json::to_string(&script.params)?;
    conn.execute(
        "INSERT INTO scripts (
            id, name, category, body, params_json, auto_run, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
        ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            category = excluded.category,
            body = excluded.body,
            params_json = excluded.params_json,
            auto_run = excluded.auto_run,
            updated_at = excluded.updated_at",
        params![
            script.id.to_string(),
            script.name,
            script.category,
            script.body,
            params_json,
            i64::from(script.auto_run),
            script.created_at.to_rfc3339(),
            script.updated_at.to_rfc3339(),
        ],
    )?;
    Ok(())
}

fn list_scripts_conn(conn: &Connection) -> CoreResult<Vec<QuickScript>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, category, body, params_json, auto_run, created_at, updated_at
         FROM scripts ORDER BY category ASC, name ASC",
    )?;
    let rows = stmt.query_map([], row_to_script)?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item??);
    }
    Ok(out)
}

fn row_to_script(row: &rusqlite::Row<'_>) -> rusqlite::Result<CoreResult<QuickScript>> {
    let id_str: String = row.get(0)?;
    let name: String = row.get(1)?;
    let category: String = row.get(2)?;
    let body: String = row.get(3)?;
    let params_json: String = row.get(4)?;
    let auto_run: i64 = row.get(5)?;
    let created_at_str: String = row.get(6)?;
    let updated_at_str: String = row.get(7)?;

    Ok((|| -> CoreResult<QuickScript> {
        let params: Vec<ScriptParam> = serde_json::from_str(&params_json)?;
        Ok(QuickScript {
            id: parse_uuid(&id_str)?,
            name,
            category,
            body,
            params,
            auto_run: auto_run != 0,
            created_at: parse_timestamp(&created_at_str)?,
            updated_at: parse_timestamp(&updated_at_str)?,
        })
    })())
}

fn upsert_known_host_conn(conn: &Connection, entry: &KnownHostEntry) -> CoreResult<()> {
    conn.execute(
        "INSERT INTO known_hosts_extra (
            host_pattern, key_type, fingerprint_sha256, public_key_base64, trusted_at
        ) VALUES (?1, ?2, ?3, ?4, ?5)
        ON CONFLICT(host_pattern, key_type) DO UPDATE SET
            fingerprint_sha256 = excluded.fingerprint_sha256,
            public_key_base64 = excluded.public_key_base64,
            trusted_at = excluded.trusted_at",
        params![
            entry.host_pattern,
            entry.key_type,
            entry.fingerprint_sha256,
            entry.public_key_base64,
            entry.trusted_at.to_rfc3339(),
        ],
    )?;
    Ok(())
}

fn list_known_hosts_conn(conn: &Connection) -> CoreResult<Vec<KnownHostEntry>> {
    let mut stmt = conn.prepare(
        "SELECT host_pattern, key_type, fingerprint_sha256, public_key_base64, trusted_at
         FROM known_hosts_extra ORDER BY host_pattern ASC, key_type ASC",
    )?;
    let rows = stmt.query_map([], row_to_known_host)?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item??);
    }
    Ok(out)
}

fn row_to_known_host(row: &rusqlite::Row<'_>) -> rusqlite::Result<CoreResult<KnownHostEntry>> {
    let host_pattern: String = row.get(0)?;
    let key_type: String = row.get(1)?;
    let fingerprint_sha256: String = row.get(2)?;
    let public_key_base64: String = row.get(3)?;
    let trusted_at_str: String = row.get(4)?;

    Ok((|| -> CoreResult<KnownHostEntry> {
        Ok(KnownHostEntry {
            host_pattern,
            key_type,
            fingerprint_sha256,
            public_key_base64,
            trusted_at: parse_timestamp(&trusted_at_str)?,
        })
    })())
}

fn load_settings_conn(conn: &Connection) -> CoreResult<AppSettings> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value_json FROM settings WHERE key = ?1",
            [SETTINGS_ROW_KEY],
            |row| row.get(0),
        )
        .optional()?;
    match raw {
        Some(json) => Ok(serde_json::from_str(&json)?),
        None => Ok(AppSettings::default()),
    }
}

fn save_settings_conn(conn: &Connection, settings: &AppSettings) -> CoreResult<()> {
    let json = serde_json::to_string(settings)?;
    conn.execute(
        "INSERT INTO settings (key, value_json) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
        params![SETTINGS_ROW_KEY, json],
    )?;
    Ok(())
}

fn parse_uuid(raw: &str) -> CoreResult<Uuid> {
    Uuid::parse_str(raw)
        .map_err(|err| CoreError::InvalidInput(format!("invalid uuid '{raw}': {err}")))
}

fn parse_timestamp(raw: &str) -> CoreResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|err| CoreError::InvalidInput(format!("invalid timestamp '{raw}': {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Locale, ThemeMode};

    #[test]
    fn sqlite_wal_and_cache_cap_on_file_db() {
        let dir = std::env::temp_dir().join(format!("tt-vault-test-{}", Uuid::new_v4()));
        let db_path = dir.join("vault.db");

        let vault = Vault::open(&db_path).expect("open file vault");
        assert_eq!(vault.pragma_cache_size().unwrap(), SQLITE_CACHE_SIZE_KIB);
        assert_eq!(
            vault.pragma_journal_mode().unwrap().to_ascii_lowercase(),
            "wal"
        );

        drop(vault);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn full_crud_across_all_vault_tables() {
        let vault = Vault::open_in_memory().unwrap();
        assert_eq!(vault.pragma_cache_size().unwrap(), SQLITE_CACHE_SIZE_KIB);

        // Groups
        let group = HostGroup::new("Production", TagColor::Rose);
        vault.upsert_group(&group).unwrap();
        assert_eq!(vault.list_groups().unwrap().len(), 1);

        // Hosts
        let mut host = HostProfile::new("prod-web-01", "10.0.1.10", "deploy");
        host.port = 2222;
        host.group_id = Some(group.id);
        host.group_name = Some(group.name.clone());
        host.tag_color = TagColor::Rose;
        host.tags = vec!["prod".to_string(), "web".to_string()];
        host.auth = AuthMethod::PrivateKey {
            key_path: "~/.ssh/id_ed25519".to_string(),
            passphrase_secret_key: Some(host.passphrase_secret_key()),
        };
        host.proxy_jump = vec!["bastion.internal".to_string()];
        host.forward_agent = true;
        host.keepalive_secs = Some(30);
        host.notes = "Primary edge node".to_string();

        vault.upsert_host(&host).unwrap();
        let fetched = vault.get_host(host.id).unwrap().unwrap();
        assert_eq!(fetched, host);
        assert_eq!(vault.list_hosts().unwrap().len(), 1);

        // Forwards
        let local_fwd =
            ForwardRule::new_local(host.id, "Postgres", "127.0.0.1", 15432, "127.0.0.1", 5432);
        let socks_fwd = ForwardRule::new_socks5(host.id, "Corp SOCKS", "127.0.0.1", 1080);
        vault.upsert_forward(&local_fwd).unwrap();
        vault.upsert_forward(&socks_fwd).unwrap();
        assert_eq!(vault.list_forwards_for_host(host.id).unwrap().len(), 2);

        // Scripts
        let mut script = QuickScript::new("Disk Free", "ops", "df -h {{mount}}");
        script.params.push(ScriptParam {
            name: "mount".to_string(),
            label: "Mount Point".to_string(),
            default_value: Some("/".to_string()),
            required: false,
        });
        vault.upsert_script(&script).unwrap();
        assert_eq!(vault.get_script(script.id).unwrap().unwrap(), script);
        assert_eq!(vault.list_scripts().unwrap().len(), 1);

        // Known hosts extra
        let kh = KnownHostEntry {
            host_pattern: "10.0.1.10:2222".to_string(),
            key_type: "ssh-ed25519".to_string(),
            fingerprint_sha256: "SHA256:abcdef1234567890".to_string(),
            public_key_base64: "AAAAC3NzaC1lZDI1NTE5AAAA".to_string(),
            trusted_at: Utc::now(),
        };
        vault.upsert_known_host(&kh).unwrap();
        assert_eq!(
            vault
                .get_known_host("10.0.1.10:2222", "ssh-ed25519")
                .unwrap()
                .unwrap(),
            kh
        );
        assert_eq!(vault.list_known_hosts().unwrap().len(), 1);

        // Settings
        let mut custom_keys = std::collections::BTreeMap::new();
        custom_keys.insert("terminal.clear".to_string(), "cmd-shift-k".to_string());
        let settings = AppSettings {
            theme: ThemeMode::Dark,
            locale: Locale::ZhCn,
            always_dark_terminal: true,
            terminal_font_family: "SF Mono".to_string(),
            terminal_font_size: 14.0,
            scrollback_lines: 10_000,
            default_keepalive_secs: 45,
            sidebar_collapsed: true,
            auto_check_updates: true,
            restore_session: false,
            keybindings: custom_keys,
        };
        vault.save_settings(&settings).unwrap();
        assert_eq!(vault.load_settings().unwrap(), settings);

        // Cascading delete of host removes bound forwards
        assert!(vault.delete_host(host.id).unwrap());
        assert!(vault.list_forwards_for_host(host.id).unwrap().is_empty());
        assert!(vault.delete_script(script.id).unwrap());
        assert!(
            vault
                .delete_known_host("10.0.1.10:2222", "ssh-ed25519")
                .unwrap()
        );
        assert!(vault.delete_group(group.id).unwrap());
    }

    #[test]
    fn encrypted_export_and_import_roundtrip() {
        let src = Vault::open_in_memory().unwrap();
        let group = HostGroup::new("Homelab", TagColor::Sage);
        src.upsert_group(&group).unwrap();

        let mut host = HostProfile::new("pve-01", "192.168.10.5", "root");
        host.group_id = Some(group.id);
        host.tag_color = TagColor::Sage;
        src.upsert_host(&host).unwrap();

        let fwd = ForwardRule::new_local(host.id, "WebUI", "127.0.0.1", 8006, "127.0.0.1", 8006);
        src.upsert_forward(&fwd).unwrap();

        let script = QuickScript::new("Uptime", "sys", "uptime");
        src.upsert_script(&script).unwrap();

        let passphrase = SecretString::new("correct-horse-battery-staple");
        let encrypted = src.export_encrypted_json(&passphrase).unwrap();
        assert!(!encrypted.contains("192.168.10.5"));
        assert!(!encrypted.contains("pve-01"));

        let dst = Vault::open_in_memory().unwrap();
        let wrong_pass = SecretString::new("wrong-passphrase");
        assert!(
            dst.import_encrypted_json(&encrypted, &wrong_pass, false)
                .is_err()
        );

        let imported = dst
            .import_encrypted_json(&encrypted, &passphrase, false)
            .unwrap();
        assert_eq!(imported.hosts.len(), 1);
        assert_eq!(dst.list_hosts().unwrap()[0].hostname, "192.168.10.5");
        assert_eq!(dst.list_forwards().unwrap().len(), 1);
        assert_eq!(dst.list_scripts().unwrap().len(), 1);
        assert_eq!(dst.list_groups().unwrap().len(), 1);
    }

    #[test]
    fn migrates_v1_database_to_v2_and_tracks_cross_connection_data_version() {
        let dir = std::env::temp_dir().join(format!("terratty-v1-mig-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("vault.db");

        // Create a legacy v1 schema without the `os` column on `hosts`.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "
                CREATE TABLE host_groups (id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL UNIQUE, color TEXT NOT NULL, sort_order INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE hosts (
                    id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL, hostname TEXT NOT NULL,
                    port INTEGER NOT NULL, username TEXT NOT NULL, group_id TEXT NULL,
                    group_name TEXT NULL, tag_color TEXT NOT NULL, tags_json TEXT NOT NULL,
                    auth_json TEXT NOT NULL, proxy_jump_json TEXT NOT NULL,
                    forward_agent INTEGER NOT NULL DEFAULT 0, keepalive_secs INTEGER NULL,
                    notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE forwards (
                    id TEXT PRIMARY KEY NOT NULL, host_id TEXT NOT NULL, name TEXT NOT NULL,
                    kind TEXT NOT NULL, bind_host TEXT NOT NULL, bind_port INTEGER NOT NULL,
                    target_host TEXT NULL, target_port INTEGER NULL,
                    auto_start INTEGER NOT NULL DEFAULT 0, auto_reconnect INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE scripts (
                    id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL, category TEXT NOT NULL,
                    body TEXT NOT NULL, params_json TEXT NOT NULL, auto_run INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE known_hosts_extra (
                    host_pattern TEXT NOT NULL, key_type TEXT NOT NULL,
                    fingerprint_sha256 TEXT NOT NULL, public_key_base64 TEXT NOT NULL,
                    trusted_at TEXT NOT NULL, PRIMARY KEY (host_pattern, key_type)
                );
                CREATE TABLE settings (key TEXT PRIMARY KEY NOT NULL, value_json TEXT NOT NULL);
                INSERT INTO hosts VALUES (
                    '00000000-0000-0000-0000-000000000001', 'legacy-ubuntu', '198.51.100.9', 22,
                    'ubuntu', NULL, NULL, 'gray', '[]', '{\"type\":\"agent\"}', '[]', 0, NULL, '',
                    '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'
                );
                PRAGMA user_version = 1;
                ",
            )
            .unwrap();
        }

        // Open with v2 Vault -> automatically adds `os` column preserving legacy rows.
        let v_gui = Vault::open(&db_path).unwrap();
        let hosts = v_gui.list_hosts().unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].os, HostOs::Auto);
        assert_eq!(hosts[0].effective_os(), HostOs::Ubuntu);

        let dv1 = v_gui.data_version().unwrap();
        let v_cli = Vault::open(&db_path).unwrap();
        assert!(v_cli.update_host_os(hosts[0].id, HostOs::Debian).unwrap());
        let dv2 = v_gui.data_version().unwrap();
        assert_ne!(
            dv1, dv2,
            "cross-process write must bump PRAGMA data_version"
        );
        assert_eq!(v_gui.list_hosts().unwrap()[0].os, HostOs::Debian);

        drop(v_cli);
        drop(v_gui);
        let _ = fs::remove_dir_all(&dir);
    }
}
