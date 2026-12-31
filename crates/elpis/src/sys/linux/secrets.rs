//! The desktop's keyring (GNOME Keyring, KWallet: whichever provides the Secret Service), which encrypts what it holds
//! with the login password. For a machine without one, `ELPIS_SECRETS=file` keeps secrets in a plain file instead: only
//! when asked, since anything that can read this user's files can then read them.

use crate::secrets::SecretStore;
use anyhow::{Context, Result, bail};
use secret_service::{EncryptionType, Error, Item, SecretService};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// This OS's store.
pub static STORE: Chosen = Chosen;

/// The keyring, or the file if `ELPIS_SECRETS` says so.
pub struct Chosen;

enum Place {
    #[cfg_attr(test, allow(dead_code))]
    Keyring,
    File(SecretFile),
}

#[cfg(not(test))]
fn place() -> Result<Place> {
    match std::env::var("ELPIS_SECRETS").unwrap_or_default().as_str() {
        "" => Ok(Place::Keyring),
        "file" => Ok(Place::File(SecretFile { path: crate::credproxy::ca_dir().join("secrets.json") })),
        other => bail!("ELPIS_SECRETS is {other:?}; it can only be \"file\", or unset to use the desktop's keyring"),
    }
}

/// Unit tests leave the keyring of whoever runs them alone.
#[cfg(test)]
fn place() -> Result<Place> {
    static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    Ok(Place::File(SecretFile { path: DIR.get_or_init(|| elpis_testdir::temp_dir("secrets")).join("secrets.json") }))
}

impl SecretStore for Chosen {
    fn set(&self, service: &str, secret: &str) -> Result<()> {
        match place()? {
            Place::Keyring => keyring::set(&Entry::service(service), secret),
            Place::File(file) => file.change(|kept| {
                kept.secrets.retain(|name, _| !name.eq_ignore_ascii_case(service));
                kept.secrets.insert(service.to_owned(), secret.to_owned());
            }),
        }
    }

    fn get(&self, service: &str) -> Result<Option<String>> {
        match place()? {
            Place::Keyring => keyring::get(&Entry::service(service)),
            Place::File(file) => Ok(file.read()?.secrets.into_iter().find(|(name, _)| name.eq_ignore_ascii_case(service)).map(|(_, secret)| secret)),
        }
    }

    fn remove(&self, service: &str) -> Result<bool> {
        match place()? {
            Place::Keyring => keyring::remove(&Entry::service(service)),
            Place::File(file) => file.change(|kept| {
                let before = kept.secrets.len();
                kept.secrets.retain(|name, _| !name.eq_ignore_ascii_case(service));
                kept.secrets.len() < before
            }),
        }
    }

    fn list(&self) -> Result<Vec<String>> {
        match place()? {
            Place::Keyring => keyring::list(),
            Place::File(file) => Ok(file.read()?.secrets.into_keys().collect()),
        }
    }
}

/// The key that sign-ins are encrypted with; `make` it if there is none yet. Kept where the secrets are but not as one of
/// them, so there's no service name a kit could ask for it by.
pub(super) fn sign_in_key(make: bool) -> Result<[u8; 32]> {
    // Every request that uses a sign-in needs it, and asking the keyring takes a while
    static KNOWN: Mutex<Option<[u8; 32]>> = Mutex::new(None);
    let mut known = KNOWN.lock().unwrap();
    if let Some(key) = *known {
        return Ok(key);
    }
    let new = || -> Result<String> {
        let key: [u8; 32] = ring::rand::generate(&ring::rand::SystemRandom::new()).map_err(|_| anyhow::anyhow!("no random numbers"))?.expose();
        Ok(crate::b64::encode(&key))
    };
    let kept = match place()? {
        Place::Keyring => {
            // Two boxes' first sign-ins at once would each make one, and the first box's sign-in be lost
            let lock = std::fs::File::create(super::super::runtime_dir()?.join("sign-in-key.lock"))?;
            lock.lock()?;
            match keyring::get(&Entry::sign_in_key())? {
                None if make => {
                    let key = new()?;
                    keyring::set(&Entry::sign_in_key(), &key)?;
                    Some(key)
                }
                kept => kept,
            }
        }
        Place::File(file) if make => {
            let key = new()?;
            Some(file.change(|kept| kept.sign_in_key.get_or_insert(key).clone())?)
        }
        Place::File(file) => file.read()?.sign_in_key,
    };
    let kept = kept.context("the key that sign-ins are encrypted with is gone; sign in again")?;
    let key = crate::b64::decode(&kept)?.try_into().map_err(|_| anyhow::anyhow!("the key that sign-ins are encrypted with is damaged"))?;
    *known = Some(key);
    Ok(key)
}

// ---- the file ----

#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct Kept {
    secrets: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sign_in_key: Option<String>,
}

struct SecretFile {
    path: PathBuf,
}

impl SecretFile {
    fn read(&self) -> Result<Kept> {
        match std::fs::read(&self.path) {
            // Not taken for empty: the next change would then lose what is in it. The error leaves out what it says
            Ok(data) => serde_json::from_slice(&data).map_err(|e| anyhow::anyhow!("{} is damaged at line {}; fix or delete it", self.path.display(), e.line())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Kept::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", self.path.display())),
        }
    }

    fn change<T>(&self, change: impl FnOnce(&mut Kept) -> T) -> Result<T> {
        crate::sys::create_private_dir(self.path.parent().context("no folder")?)?;
        let lock = std::fs::File::create(self.path.with_extension("lock"))?;
        lock.lock()?;
        let mut kept = self.read()?;
        let out = change(&mut kept);
        let tmp = self.path.with_extension("tmp");
        let written = crate::sys::write_private(&tmp, &serde_json::to_vec_pretty(&kept)?).and_then(|()| std::fs::rename(&tmp, &self.path));
        written.with_context(|| format!("writing {}", self.path.display()))?;
        Ok(out)
    }
}

// ---- the keyring ----

/// How an item of ours is found again, and what the desktop's keyring program shows it as.
struct Entry {
    label: String,
    attributes: Vec<(&'static str, String)>,
}

const OURS: (&str, &str) = ("application", "elpis");

impl Entry {
    fn service(name: &str) -> Entry {
        // Found in any case, as on Windows; the label keeps the name as it was given
        Entry { label: format!("elpis/{name}"), attributes: vec![(OURS.0, OURS.1.into()), ("service", name.to_ascii_lowercase())] }
    }

    fn sign_in_key() -> Entry {
        Entry { label: "elpis: key to the sign-ins it keeps".into(), attributes: vec![(OURS.0, OURS.1.into()), ("purpose", "sign-ins".into())] }
    }

    fn attributes(&self) -> HashMap<&str, &str> {
        self.attributes.iter().map(|(k, v)| (*k, v.as_str())).collect()
    }
}

mod keyring {
    use super::*;

    /// For a keyring that answers by itself, and for one that asks its user to unlock it.
    const ANSWER: Duration = Duration::from_secs(5);
    const PERSON: Duration = Duration::from_secs(90);

    /// Someone closed the unlock dialog. They aren't asked again for each request a box makes, only when they store a key.
    static DECLINED: AtomicBool = AtomicBool::new(false);

    /// What [`list`] last found. The dashboard asks several times a second.
    static LISTED: Mutex<Option<(Instant, Vec<String>)>> = Mutex::new(None);

    /// Runs `work` on a thread of its own, since callers may be inside an async runtime already.
    fn wait<T: Send>(patience: Duration, work: impl Future<Output = Result<T>> + Send) -> Result<T> {
        let run = move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            runtime.block_on(async { tokio::time::timeout(patience, work).await }).unwrap_or_else(|_| bail!("the desktop's keyring didn't answer in {} s; is it waiting to be unlocked?", patience.as_secs()))
        };
        std::thread::scope(|s| s.spawn(run).join()).unwrap_or_else(|_| bail!("talking to the desktop's keyring failed"))
    }

    async fn connect() -> Result<SecretService<'static>> {
        SecretService::connect(EncryptionType::Dh).await.map_err(|e| {
            anyhow::anyhow!("no desktop keyring to keep keys in ({e}). Start one (GNOME Keyring or KWallet), or set ELPIS_SECRETS=file to keep them unencrypted in a file only you can read")
        })
    }

    const LOCKED: &str = "the desktop's keyring is locked. Unlock it by logging in to the desktop or in its own program, or, where there's no desktop, set ELPIS_SECRETS=file to keep keys unencrypted in a file only you can read";

    fn unlocked(result: Result<(), Error>) -> Result<()> {
        match result {
            Ok(()) => Ok(()),
            Err(Error::Prompt) => {
                DECLINED.store(true, Ordering::Relaxed);
                bail!("{LOCKED}")
            }
            Err(e) => Err(e).context("unlocking the desktop's keyring"),
        }
    }

    async fn unlock(item: &Item<'_>) -> Result<()> {
        if item.is_locked().await? {
            unlocked(item.unlock().await)?;
        }
        Ok(())
    }

    pub fn set(entry: &Entry, secret: &str) -> Result<()> {
        *LISTED.lock().unwrap() = None;
        wait(PERSON, async {
            let service = connect().await?;
            let keyring = match service.get_default_collection().await {
                // Not just any other: one of them forgets everything at logout
                Err(Error::NoResult) => service.create_collection("Default keyring", "default").await.context("making a keyring")?,
                found => found?,
            };
            if keyring.is_locked().await? {
                unlocked(keyring.unlock().await)?;
            }
            keyring.create_item(&entry.label, entry.attributes(), secret.as_bytes(), true, "text/plain").await.context("storing it in the desktop's keyring")?;
            DECLINED.store(false, Ordering::Relaxed);
            Ok(())
        })
    }

    pub fn get(entry: &Entry) -> Result<Option<String>> {
        wait(PERSON, async {
            let service = connect().await?;
            let found = service.search_items(entry.attributes()).await?;
            let Some(item) = found.unlocked.first().or(found.locked.first()) else { return Ok(None) };
            if found.unlocked.is_empty() && DECLINED.load(Ordering::Relaxed) {
                bail!("{LOCKED}");
            }
            unlock(item).await?;
            Ok(Some(String::from_utf8(item.get_secret().await?).context("what the desktop's keyring holds isn't text")?))
        })
    }

    pub fn remove(entry: &Entry) -> Result<bool> {
        *LISTED.lock().unwrap() = None;
        wait(PERSON, async {
            let service = connect().await?;
            let found = service.search_items(entry.attributes()).await?;
            for item in found.unlocked.iter().chain(&found.locked) {
                unlock(item).await?;
                item.delete().await.context("removing it from the desktop's keyring")?;
            }
            Ok(!found.unlocked.is_empty() || !found.locked.is_empty())
        })
    }

    /// Never asks to unlock: it's for showing, and the dashboard would ask again and again.
    pub fn list() -> Result<Vec<String>> {
        let mut listed = LISTED.lock().unwrap();
        if let Some((_, names)) = listed.as_ref().filter(|(at, _)| at.elapsed() < Duration::from_secs(2)) {
            return Ok(names.clone());
        }
        let names = wait(ANSWER, async {
            let service = connect().await?;
            let found = service.search_items(HashMap::from([OURS])).await?;
            if !found.locked.is_empty() {
                bail!("{LOCKED}");
            }
            let mut names = Vec::new();
            for item in &found.unlocked {
                let Some(service) = item.get_attributes().await?.remove("service") else { continue };
                let label = item.get_label().await?;
                // Its owner may have renamed it
                names.push(label.strip_prefix("elpis/").filter(|n| n.eq_ignore_ascii_case(&service)).map_or(service.clone(), str::to_owned));
            }
            names.sort();
            names.dedup();
            Ok(names)
        });
        // A keyring that can't be reached isn't asked for every frame either
        *listed = Some((Instant::now(), names.as_ref().map(Clone::clone).unwrap_or_default()));
        names
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn the_file_is_private_and_a_damaged_one_is_not_overwritten() {
        let file = SecretFile { path: elpis_testdir::temp_dir("secret-file").join("proxy").join("secrets.json") };
        assert!(file.read().unwrap().secrets.is_empty());
        file.change(|k| k.secrets.insert("svc".into(), "sk-1".into())).unwrap();
        assert_eq!(file.read().unwrap().secrets["svc"], "sk-1");
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&file.path), mode(file.path.parent().unwrap())), (0o600, 0o700));
        std::fs::write(&file.path, "{\"secrets\": {\"svc\": \"sk-1\"").unwrap();
        let error = format!("{:#}", file.change(|k| k.secrets.clear()).unwrap_err());
        assert!(error.contains("damaged") && !error.contains("sk-1"), "{error}");
        assert!(std::fs::read_to_string(&file.path).unwrap().contains("sk-1"));
    }

    #[test]
    fn services_are_found_in_any_case_and_the_sign_in_key_is_not_one() {
        sign_in_key(true).unwrap();
        STORE.set("MiXed", "one").unwrap();
        STORE.set("mixed", "two").unwrap();
        assert_eq!(STORE.get("MIXED").unwrap().as_deref(), Some("two"));
        assert_eq!(STORE.list().unwrap().iter().filter(|s| s.eq_ignore_ascii_case("mixed")).count(), 1);
        assert!(STORE.list().unwrap().iter().all(|s| !s.contains("sign")));
        assert!(STORE.remove("Mixed").unwrap() && !STORE.remove("mixed").unwrap());
        assert_eq!(STORE.get("mixed").unwrap(), None);
    }
}
