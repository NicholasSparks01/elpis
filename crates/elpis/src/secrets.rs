//! Host-side secrets for the credential proxy, like `sbx secret set`: one per kit service (`anthropic`,
//! `openai`, `github`, …), kept in the OS's own store (on Windows, Credential Manager, as `elpis/SERVICE`).
//! They never enter a box: the proxy adds them to matching requests on the way out.

use crate::sys::secrets::STORE;
use anyhow::{Result, bail};

/// Where an OS keeps this user's secrets. Service names have been checked by the time they get here.
pub trait SecretStore: Sync {
    fn set(&self, service: &str, secret: &str) -> Result<()>;
    fn get(&self, service: &str) -> Option<String>;
    /// True if there was one
    fn remove(&self, service: &str) -> Result<bool>;
    /// The services that have one, sorted
    fn list(&self) -> Vec<String>;
}

pub(crate) fn check_service(service: &str) -> Result<()> {
    if service.is_empty() || !service.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.') {
        bail!("service names are letters, digits, '-', '_' and '.' (got {service:?})");
    }
    Ok(())
}

/// Stores (or replaces) the secret for `service`.
pub fn set(service: &str, secret: &str) -> Result<()> {
    check_service(service)?;
    STORE.set(service, secret)
}

/// The secret for `service`, if one is stored.
pub fn get(service: &str) -> Option<String> {
    check_service(service).ok()?;
    STORE.get(service)
}

/// Removes the secret for `service`; true if there was one.
pub fn remove(service: &str) -> Result<bool> {
    check_service(service)?;
    STORE.remove(service)
}

/// The services that have a secret stored.
pub fn list() -> Vec<String> {
    STORE.list()
}
