//! Network policy for a VM's egress, modeled on `sbx policy`: allow/deny rules matched against the
//! destination's hostname (as the guest resolved it through our DNS) or IP, with deny beating allow and a
//! default for everything else. Persisted per work folder in `network-policy.json`, and reloaded when that
//! file changes, so a running VM picks up edits made by another process (the CLI, a TUI).
//!
//! The default can also be `ask` (sbx's approval prompts): a connection no rule covers waits for an answer.
//! "Allow once" answers are kept in memory only, for as long as the VM runs.
//!
//! The policy is a security boundary, so it fails closed: a missing, unreadable or malformed
//! `network-policy.json` means "deny everything" (never "allow everything"), [`Policy::fault`] says why, and
//! changes are refused until the file is fixed rather than overwriting it. Writes are atomic (a temp file,
//! checked by reading it back, then renamed over the old one), so a crash or a failed write leaves the
//! previous valid policy in place. New boxes get an explicit file, chosen by [`NetProfile`].
//!
//! The Windows host (the gateway address, `host.docker.internal`) is opt-in: only a rule or grant that names
//! it allows it. `**`, CIDRs and an `allow` default don't, so a box can't reach services on the host's
//! loopback unless someone allowed exactly that.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::collections::HashSet;
use std::sync::{Arc, Mutex, RwLock};
use std::time::SystemTime;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
    /// Only as the default: hold the connection until someone allows or denies it
    Ask,
}

impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Action::Allow => "allow",
            Action::Deny => "deny",
            Action::Ask => "ask",
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Rule {
    pub id: u64,
    /// `example.com`, `*.example.com` (any subdomain), `**.example.com` (it and any subdomain), `**` (everything), `1.2.3.4`, `10.0.0.0/8`,
    /// each optionally with `:PORT`
    pub pattern: String,
    pub action: Action,
    pub created: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    pub default: Action,
    pub rules: Vec<Rule>,
}

/// Deny everything: what a box gets when its policy can't be trusted.
impl Default for PolicyFile {
    fn default() -> Self {
        PolicyFile { default: Action::Deny, rules: Vec::new() }
    }
}

/// How much network a new box starts with. The file is written when the box is made, so the choice is visible
/// and doesn't depend on a default that could change under it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetProfile {
    /// Untrusted work (an image, a kit's agent, a Capsule): deny, then allow what's named
    Locked,
    /// A person at a shell: new destinations wait for an answer
    Interactive,
    /// A trusted environment: everything is open (the host stays opt-in)
    Open,
}

impl From<Action> for NetProfile {
    fn from(action: Action) -> Self {
        match action {
            Action::Deny => NetProfile::Locked,
            Action::Ask => NetProfile::Interactive,
            Action::Allow => NetProfile::Open,
        }
    }
}

impl NetProfile {
    pub fn default_action(self) -> Action {
        match self {
            NetProfile::Locked => Action::Deny,
            NetProfile::Interactive => Action::Ask,
            NetProfile::Open => Action::Allow,
        }
    }
}

/// The outcome for one destination: what happened and which rule (if any) decided it.
#[derive(Clone, Debug)]
pub struct Decision {
    pub action: Action,
    pub rule: Option<String>,
}

/// The file's modified time and length: a change in either means it was rewritten
type Stamp = Option<(SystemTime, u64)>;

struct State {
    file: PolicyFile,
    stamp: Stamp,
    /// Why the file couldn't be used (the policy is then deny-all)
    fault: Option<String>,
}

pub struct Policy {
    path: PathBuf,
    state: RwLock<State>,
    /// Hosts allowed until the VM stops ("allow once")
    grants: Mutex<HashSet<String>>,
}

impl Policy {
    pub fn path_for(work: &Path) -> PathBuf {
        work.join("network-policy.json")
    }

    /// Loads the policy for a work folder. A missing, unreadable or malformed file means deny everything (see
    /// [`Policy::fault`]); it never means allow.
    pub fn load(work: &Path) -> Arc<Policy> {
        let path = Self::path_for(work);
        let state = read(&path);
        Arc::new(Policy { path, state: RwLock::new(state), grants: Mutex::default() })
    }

    /// Writes a new box's policy: the profile's default and no rules. Replaces whatever is there.
    pub fn initialize(work: &Path, profile: NetProfile) -> Result<Arc<Policy>> {
        let path = Self::path_for(work);
        write_atomic(&path, &PolicyFile { default: profile.default_action(), rules: Vec::new() })?;
        Ok(Self::load(work))
    }

    /// Why the policy can't be used, if it can't: the box is denied everything until the file is fixed
    /// (or removed and recreated with `policy default ...`).
    pub fn fault(&self) -> Option<String> {
        self.refresh();
        self.state.read().unwrap().fault.clone()
    }

    fn refresh(&self) {
        if stamp(&self.path) != self.state.read().unwrap().stamp {
            *self.state.write().unwrap() = read(&self.path);
        }
    }

    pub fn snapshot(&self) -> PolicyFile {
        self.refresh();
        self.state.read().unwrap().file.clone()
    }

    pub fn decide(&self, name: Option<&str>, ip: IpAddr, port: u16) -> Decision {
        self.refresh();
        let state = self.state.read().unwrap();
        if state.fault.is_some() {
            return Decision { action: Action::Deny, rule: Some("policy file unusable: denying everything".into()) };
        }
        let host = ip == HOST_IP;
        // Rules about the host match it however the box addressed it (by name, either alias, or IP)
        let name = if host { Some(name.unwrap_or(HOST_NAMES[0])) } else { name };
        let hits = |pattern: &str| matches(pattern, name, ip, port) || (host && matches(pattern, Some(HOST_NAMES[0]), ip, port));
        // Any deny covers the host, but only an allow that names it opens it
        let applies = |pattern: &str, action| hits(pattern) && (action == Action::Deny || !host || names_host(pattern));
        let matching = |action| state.file.rules.iter().find(|r| r.action == action && applies(&r.pattern, action));
        if let Some(r) = matching(Action::Deny) {
            return Decision { action: Action::Deny, rule: Some(r.pattern.clone()) };
        }
        if let Some(r) = matching(Action::Allow) {
            return Decision { action: Action::Allow, rule: Some(r.pattern.clone()) };
        }
        if let Some(g) = self.grants.lock().unwrap().iter().find(|g| applies(g, Action::Allow)) {
            return Decision { action: Action::Allow, rule: Some(format!("{g} (once)")) };
        }
        if host && state.file.default != Action::Ask {
            return Decision { action: Action::Deny, rule: Some("host access is opt-in".into()) };
        }
        Decision { action: state.file.default, rule: None }
    }

    /// Allow a host until the VM stops, without saving a rule.
    pub fn grant_once(&self, pattern: &str) -> Result<()> {
        let pattern = pattern.trim().to_lowercase();
        validate(&pattern)?;
        self.grants.lock().unwrap().insert(pattern);
        Ok(())
    }

    /// Adds a rule, replacing any existing rule for the same pattern. Returns the stored rule.
    pub fn add(&self, pattern: &str, action: Action) -> Result<Rule> {
        if action == Action::Ask {
            bail!("'ask' can only be the default; rules allow or deny");
        }
        let pattern = pattern.trim().to_lowercase();
        validate(&pattern)?;
        self.update(|file| {
            file.rules.retain(|r| r.pattern != pattern);
            let id = file.rules.iter().map(|r| r.id).max().unwrap_or(0) + 1;
            let rule = Rule { id, pattern: pattern.clone(), action, created: crate::win::local_time() };
            file.rules.push(rule.clone());
            rule
        })
    }

    pub fn remove(&self, id: u64) -> Result<bool> {
        self.update(|file| {
            let before = file.rules.len();
            file.rules.retain(|r| r.id != id);
            file.rules.len() != before
        })
    }

    pub fn set_default(&self, action: Action) -> Result<()> {
        self.update(|file| file.default = action)
    }

    /// Applies a change on a copy and saves it atomically; the policy in force only changes if the save worked.
    fn update<T>(&self, change: impl FnOnce(&mut PolicyFile) -> T) -> Result<T> {
        self.refresh();
        let mut state = self.state.write().unwrap();
        if let Some(fault) = &state.fault {
            bail!(
                "{} can't be used ({fault}), so this box is denied all network access. Fix or delete the file, then try again",
                self.path.display()
            );
        }
        let mut next = state.file.clone();
        let out = change(&mut next);
        write_atomic(&self.path, &next)?;
        state.file = next;
        state.stamp = stamp(&self.path);
        Ok(out)
    }
}

fn stamp(path: &Path) -> Stamp {
    std::fs::metadata(path).and_then(|m| m.modified().map(|t| (t, m.len()))).ok()
}

/// Reads the policy; anything but a valid file (or no file at all, a box that hasn't been given one) is deny-all.
/// A missing file isn't a fault: the first change writes it.
fn read(path: &Path) -> State {
    let stamp = stamp(path);
    let broken = |why: String| State { file: PolicyFile::default(), stamp, fault: Some(why) };
    match std::fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str::<PolicyFile>(&text) {
            Ok(file) => match file.rules.iter().find_map(|r| rule_error(r).map(|e| (r, e))) {
                None => State { file, stamp, fault: None },
                Some((rule, e)) => broken(format!("rule {}: {e}", rule.id)),
            },
            Err(e) => broken(format!("not a valid policy: {e}")),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => State { file: PolicyFile::default(), stamp, fault: None },
        Err(e) => broken(format!("unreadable: {e}")),
    }
}

/// Why a rule read from disk can't be used: the same checks `add` makes, so a hand-edited file can't hold
/// what the commands refuse.
fn rule_error(rule: &Rule) -> Option<anyhow::Error> {
    if rule.action == Action::Ask {
        return Some(anyhow::anyhow!("'ask' can only be the default; rules allow or deny"));
    }
    validate(&rule.pattern).err()
}

/// Writes next to the file, reads the copy back to check it parses to the same policy, then renames it over
/// the old file, so a reader (another process, a crash) sees the old policy or the new one and never half of one.
fn write_atomic(path: &Path, file: &PolicyFile) -> Result<()> {
    let text = serde_json::to_string_pretty(file)?;
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    let result = (|| -> Result<()> {
        let mut f = std::fs::File::create(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
        std::io::Write::write_all(&mut f, text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        let back: PolicyFile = serde_json::from_str(&std::fs::read_to_string(&tmp)?).context("the policy written to disk doesn't read back")?;
        if serde_json::to_string_pretty(&back)? != text {
            bail!("the policy written to disk doesn't match what was saved");
        }
        std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Splits an optional `:PORT` off a pattern (IPv6 isn't supported here, so the last colon is the port).
fn split_port(pattern: &str) -> (&str, Option<u16>) {
    match pattern.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() => match port.parse() {
            Ok(p) => (host, Some(p)),
            Err(_) => (pattern, None),
        },
        _ => (pattern, None),
    }
}

fn validate(pattern: &str) -> Result<()> {
    let (host, _) = split_port(pattern);
    if host.is_empty() || host == "*" {
        bail!("pattern '{pattern}' matches nothing useful; use '**' for everything");
    }
    if let Some((ip, bits)) = host.split_once('/') {
        let ok = ip.parse::<IpAddr>().is_ok() && bits.parse::<u8>().is_ok_and(|b| b <= 32);
        if !ok {
            bail!("'{host}' is not a valid IPv4 CIDR");
        }
    }
    Ok(())
}

/// The gateway address, which the network stack maps to the Windows host's loopback.
const HOST_IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(172, 17, 0, 0));
/// Names the box's DNS answers with [`HOST_IP`].
const HOST_NAMES: [&str; 2] = ["host.docker.internal", "gateway.docker.internal"];

/// Whether a pattern names the host itself (optionally with a port), as opposed to covering it by accident.
fn names_host(pattern: &str) -> bool {
    let host = split_port(pattern).0.to_lowercase();
    HOST_NAMES.contains(&host.as_str()) || host.parse::<IpAddr>() == Ok(HOST_IP)
}

fn matches(pattern: &str, name: Option<&str>, ip: IpAddr, port: u16) -> bool {
    let (host, want_port) = split_port(pattern);
    if want_port.is_some_and(|p| p != port) {
        return false;
    }
    if host == "**" {
        return true;
    }
    if let Some((net, bits)) = host.split_once('/') {
        if let (Ok(IpAddr::V4(net)), Ok(bits), IpAddr::V4(ip)) = (net.parse::<IpAddr>(), bits.parse::<u32>(), ip) {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            return u32::from(net) & mask == u32::from(ip) & mask;
        }
        return false;
    }
    if let Ok(literal) = host.parse::<IpAddr>() {
        return literal == ip;
    }
    let Some(name) = name.map(str::to_lowercase) else { return false };
    if let Some(domain) = host.strip_prefix("**.") {
        return name == domain || name.ends_with(&format!(".{domain}"));
    }
    match host.strip_prefix("*.") {
        Some(domain) => name.ends_with(&format!(".{domain}")),
        None => name == host,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        let ip: IpAddr = "93.184.215.14".parse().unwrap();
        assert!(matches("example.com", Some("example.com"), ip, 443));
        assert!(!matches("example.com", Some("www.example.com"), ip, 443));
        assert!(matches("*.example.com", Some("www.example.com"), ip, 443));
        assert!(!matches("*.example.com", Some("example.com"), ip, 443));
        assert!(matches("example.com:443", Some("example.com"), ip, 443));
        assert!(!matches("example.com:80", Some("example.com"), ip, 443));
        assert!(matches("93.184.0.0/16", None, ip, 1));
        assert!(matches("93.184.215.14", None, ip, 1));
        assert!(matches("**", None, ip, 1));
        assert!(matches("**.example.com", Some("example.com"), ip, 443));
        assert!(matches("**.example.com", Some("a.b.example.com"), ip, 443));
        assert!(!matches("example.com", None, ip, 443));
    }

    #[test]
    fn ask_and_grants() {
        let dir = std::env::temp_dir().join(format!("elpis-policy-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = Policy::load(&dir);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        p.set_default(Action::Ask).unwrap();
        assert_eq!(p.decide(Some("a.example"), ip, 443).action, Action::Ask);
        assert!(p.add("a.example", Action::Ask).is_err()); // ask is only a default
        p.grant_once("a.example").unwrap();
        let d = p.decide(Some("a.example"), ip, 443);
        assert_eq!((d.action, d.rule.as_deref()), (Action::Allow, Some("a.example (once)")));
        p.add("a.example", Action::Deny).unwrap(); // a saved deny beats a grant
        assert_eq!(p.decide(Some("a.example"), ip, 443).action, Action::Deny);
        assert_eq!(Policy::load(&dir).snapshot().default, Action::Ask); // grants aren't saved, the default is
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_is_opt_in() {
        let dir = std::env::temp_dir().join(format!("elpis-policy-host-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = Policy::load(&dir);
        let gw: IpAddr = "172.17.0.0".parse().unwrap();
        let other: IpAddr = "1.2.3.4".parse().unwrap();
        // Default allow: the internet is open, the host isn't
        p.set_default(Action::Allow).unwrap();
        assert_eq!(p.decide(None, other, 443).action, Action::Allow);
        assert_eq!(p.decide(Some("host.docker.internal"), gw, 11434).action, Action::Deny);
        assert_eq!(p.decide(None, gw, 11434).action, Action::Deny);
        // Broad rules don't open it
        p.add("**", Action::Allow).unwrap();
        p.add("172.16.0.0/12", Action::Allow).unwrap();
        assert_eq!(p.decide(None, gw, 11434).action, Action::Deny);
        // A rule naming it does, by either name or the IP, and a port limits it
        p.add("host.docker.internal:11434", Action::Allow).unwrap();
        assert_eq!(p.decide(None, gw, 11434).action, Action::Allow);
        assert_eq!(p.decide(Some("gateway.docker.internal"), gw, 11434).action, Action::Allow);
        assert_eq!(p.decide(None, gw, 22).action, Action::Deny);
        // Ask still asks
        p.set_default(Action::Ask).unwrap();
        assert_eq!(p.decide(None, gw, 22).action, Action::Ask);
        p.grant_once("172.17.0.0:22").unwrap();
        assert_eq!(p.decide(None, gw, 22).action, Action::Allow);
        // A broad deny still covers it
        p.add("172.16.0.0/12", Action::Deny).unwrap();
        assert_eq!(p.decide(None, gw, 11434).action, Action::Deny);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("elpis-policy-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn denies_everything(p: &Policy) {
        for (name, ip) in [(Some("api.example.com"), "93.184.215.14"), (None, "1.2.3.4"), (Some("host.docker.internal"), "172.17.0.0")] {
            assert_eq!(p.decide(name, ip.parse().unwrap(), 443).action, Action::Deny, "{name:?} {ip}");
        }
    }

    #[test]
    fn a_missing_policy_denies_and_the_first_change_writes_it() {
        let dir = temp("missing");
        let p = Policy::load(&dir);
        assert!(p.fault().is_none());
        denies_everything(&p);
        p.add("api.example.com", Action::Allow).unwrap();
        assert!(Policy::path_for(&dir).exists());
        assert_eq!(p.decide(Some("api.example.com"), "1.2.3.4".parse().unwrap(), 443).action, Action::Allow);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_broken_policy_fails_closed_and_is_not_overwritten() {
        for (tag, contents) in [
            ("garbage", "{ this is not json"),
            ("empty", ""),
            ("typo", r#"{"defualt":"allow","rules":[]}"#),
            ("extra", r#"{"default":"allow","rules":[],"note":"x"}"#),
            ("badrule", r#"{"default":"allow","rules":[{"id":1,"pattern":"*","action":"allow","created":""}]}"#),
            ("askrule", r#"{"default":"allow","rules":[{"id":1,"pattern":"a.example","action":"ask","created":""}]}"#),
        ] {
            let dir = temp(tag);
            std::fs::write(Policy::path_for(&dir), contents).unwrap();
            let p = Policy::load(&dir);
            assert!(p.fault().is_some(), "{tag}");
            denies_everything(&p);
            assert_eq!(p.snapshot().default, Action::Deny, "{tag}");
            assert!(p.add("api.example.com", Action::Allow).is_err(), "{tag}");
            assert!(p.set_default(Action::Allow).is_err(), "{tag}");
            assert_eq!(std::fs::read_to_string(Policy::path_for(&dir)).unwrap(), contents, "{tag}: the broken file is left for its owner to fix");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn an_unreadable_policy_fails_closed() {
        let dir = temp("unreadable");
        std::fs::create_dir(Policy::path_for(&dir)).unwrap(); // a directory where the file should be
        let p = Policy::load(&dir);
        assert!(p.fault().is_some_and(|f| f.contains("unreadable")));
        denies_everything(&p);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_running_policy_that_is_corrupted_or_deleted_goes_deny_all_then_recovers() {
        let dir = temp("live");
        let p = Policy::initialize(&dir, NetProfile::Open).unwrap();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(p.decide(None, ip, 443).action, Action::Allow);
        let good = std::fs::read_to_string(Policy::path_for(&dir)).unwrap();
        std::fs::write(Policy::path_for(&dir), "{").unwrap();
        assert_eq!(p.decide(None, ip, 443).action, Action::Deny);
        assert!(p.fault().is_some());
        std::fs::write(Policy::path_for(&dir), &good).unwrap();
        assert_eq!(p.decide(None, ip, 443).action, Action::Allow);
        assert!(p.fault().is_none());
        std::fs::remove_file(Policy::path_for(&dir)).unwrap();
        assert_eq!(p.decide(None, ip, 443).action, Action::Deny);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_write_keeps_the_previous_policy() {
        let dir = temp("failwrite");
        let p = Policy::initialize(&dir, NetProfile::Locked).unwrap();
        p.add("a.example", Action::Allow).unwrap();
        // Make the temp file's name unusable: a directory sits where it would go
        let tmp = Policy::path_for(&dir).with_extension(format!("json.{}.tmp", std::process::id()));
        std::fs::create_dir(&tmp).unwrap();
        assert!(p.add("b.example", Action::Allow).is_err());
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(p.decide(Some("a.example"), ip, 443).action, Action::Allow);
        assert_eq!(p.decide(Some("b.example"), ip, 443).action, Action::Deny); // not half-applied in memory
        assert_eq!(Policy::load(&dir).snapshot().rules.len(), 1); // nor on disk
        std::fs::remove_dir(&tmp).unwrap();
        p.add("b.example", Action::Allow).unwrap();
        assert!(std::fs::read_dir(&dir).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".tmp")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn profiles_choose_the_default() {
        let dir = temp("profiles");
        for (profile, want) in [(NetProfile::Locked, Action::Deny), (NetProfile::Interactive, Action::Ask), (NetProfile::Open, Action::Allow)] {
            assert_eq!(Policy::initialize(&dir, profile).unwrap().snapshot().default, want);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}