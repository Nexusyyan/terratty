use std::collections::HashMap;
use std::fmt;
use std::sync::RwLock;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CoreError, CoreResult};

/// Zeroizing string wrapper for sensitive credentials.
///
/// Deliberately redacts its contents in `Debug` output and does not implement
/// `Display` or `Serialize` so secrets cannot leak into logs or config files.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretString {
    inner: String,
}

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            inner: value.into(),
        }
    }

    /// Borrow the underlying secret string slice.
    pub fn expose_secret(&self) -> &str {
        &self.inner
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

/// Abstract credential store backed by OS Keychain in production or memory in tests.
pub trait SecretStore: Send + Sync {
    fn set_secret(&self, key: &str, value: &SecretString) -> CoreResult<()>;
    fn get_secret(&self, key: &str) -> CoreResult<Option<SecretString>>;
    fn delete_secret(&self, key: &str) -> CoreResult<()>;
}

/// Production OS Keychain / Credential Manager store powered by `keyring 4.2`.
#[derive(Debug, Clone)]
pub struct KeyringSecretStore {
    service: String,
}

impl KeyringSecretStore {
    pub const DEFAULT_SERVICE: &'static str = "com.nexusyyan.terminal_tool";

    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    pub fn service(&self) -> &str {
        &self.service
    }
}

impl Default for KeyringSecretStore {
    fn default() -> Self {
        Self::new(Self::DEFAULT_SERVICE)
    }
}

impl SecretStore for KeyringSecretStore {
    fn set_secret(&self, key: &str, value: &SecretString) -> CoreResult<()> {
        let entry = keyring::Entry::new(&self.service, key)
            .map_err(|err| CoreError::Keyring(err.to_string()))?;
        entry
            .set_password(value.expose_secret())
            .map_err(|err| CoreError::Keyring(err.to_string()))
    }

    fn get_secret(&self, key: &str) -> CoreResult<Option<SecretString>> {
        let entry = keyring::Entry::new(&self.service, key)
            .map_err(|err| CoreError::Keyring(err.to_string()))?;
        match entry.get_password() {
            Ok(secret) => Ok(Some(SecretString::new(secret))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(CoreError::Keyring(err.to_string())),
        }
    }

    fn delete_secret(&self, key: &str) -> CoreResult<()> {
        let entry = keyring::Entry::new(&self.service, key)
            .map_err(|err| CoreError::Keyring(err.to_string()))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(CoreError::Keyring(err.to_string())),
        }
    }
}

/// Thread-safe in-memory secret store for deterministic automated tests.
#[derive(Debug, Default)]
pub struct MemorySecretStore {
    entries: RwLock<HashMap<String, SecretString>>,
}

impl MemorySecretStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for MemorySecretStore {
    fn set_secret(&self, key: &str, value: &SecretString) -> CoreResult<()> {
        let mut guard = self.entries.write().map_err(|_| CoreError::LockPoisoned)?;
        guard.insert(key.to_string(), value.clone());
        Ok(())
    }

    fn get_secret(&self, key: &str) -> CoreResult<Option<SecretString>> {
        let guard = self.entries.read().map_err(|_| CoreError::LockPoisoned)?;
        Ok(guard.get(key).cloned())
    }

    fn delete_secret(&self, key: &str) -> CoreResult<()> {
        let mut guard = self.entries.write().map_err(|_| CoreError::LockPoisoned)?;
        guard.remove(key);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_redacts_debug() {
        let secret = SecretString::new("super-secret-password");
        let formatted = format!("{secret:?}");
        assert_eq!(formatted, "SecretString([REDACTED])");
        assert!(!formatted.contains("super-secret-password"));
        assert_eq!(secret.expose_secret(), "super-secret-password");
        assert_eq!(secret.len(), 21);
        assert!(!secret.is_empty());
    }

    #[test]
    fn memory_secret_store_crud() {
        let store = MemorySecretStore::new();
        assert_eq!(store.get_secret("missing").unwrap(), None);

        store
            .set_secret("host:1:password", &SecretString::new("hunter2"))
            .unwrap();
        let fetched = store.get_secret("host:1:password").unwrap().unwrap();
        assert_eq!(fetched.expose_secret(), "hunter2");

        store
            .set_secret("host:1:password", &SecretString::new("rotated"))
            .unwrap();
        assert_eq!(
            store
                .get_secret("host:1:password")
                .unwrap()
                .unwrap()
                .expose_secret(),
            "rotated"
        );

        store.delete_secret("host:1:password").unwrap();
        assert_eq!(store.get_secret("host:1:password").unwrap(), None);
        // Deleting missing key is idempotent.
        store.delete_secret("host:1:password").unwrap();
    }
}
