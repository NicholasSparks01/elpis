//! Which stored keys and sign-ins a box may use, per box: `credential-grants.json` in its folder.
//!
//! A key being stored, and a box's kit asking for it, isn't enough: the credential proxy adds a key to a box's
//! requests only if someone granted that box that service. A grant names the hosts the kit sent the key to when
//! it was given, so a kit that later asks for the key on another host doesn't get it there. A subscription sign-in
//! ([`crate::oauth`]) for the same service comes under the same grant, which then names its hosts too.
//!
//! Like the network policy this fails closed: no file means no grants, and one that can't be read means no keys
//! at all ([`Grants::fault`] says why) and no changes until it's fixed. A running box re-reads the file, so taking
//! a grant away applies to its next request. Copies of a box and templates don't carry its grants.

use crate::kits::Kit;
use crate::policy::{Stamp, stamp, write_atomic};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub service: String,
    /// The only hosts the key may be sent to
    pub domains: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantsFile {
    pub grants: Vec<Grant>,
    /// Services someone said no to (or took away), so they aren't asked about on every start
    #[serde(default)]
    pub declined: Vec<String>,
}

struct State {
    file: GrantsFile,
    stamp: Stamp,
    fault: Option<String>,
}

pub struct Grants {
    path: PathBuf,
    state: RwLock<State>,
}

/// Whether a stored secret is one boxes can be given. Registry logins and Capsule signing keys are kept in the
/// same store but are the host's own: a kit naming one as its service must not get it.
pub fn grantable(service: &str) -> bool {
    // Credential Manager ignores case, so `Registry.x` would read `registry.x`
    let service = service.to_ascii_lowercase();
    crate::secrets::check_service(&service).is_ok() && !service.starts_with("registry.") && !service.starts_with(crate::capsulesign::KEY_SERVICE_PREFIX)
}

impl Grants {
    pub fn path_for(work: &Path) -> PathBuf {
        work.join("credential-grants.json")
    }

    pub fn load(work: &Path) -> Arc<Grants> {
        let path = Self::path_for(work);
        let state = RwLock::new(read(&path));
        Arc::new(Grants { path, state })
    }

    fn refresh(&self) {
        if stamp(&self.path) != self.state.read().unwrap().stamp {
            *self.state.write().unwrap() = read(&self.path);
        }
    }

    /// Why the file can't be used, if it can't: the box gets no keys until it's fixed or deleted.
    pub fn fault(&self) -> Option<String> {
        self.refresh();
        self.state.read().unwrap().fault.clone()
    }

    pub fn snapshot(&self) -> GrantsFile {
        self.refresh();
        self.state.read().unwrap().file.clone()
    }

    /// Whether `service`'s key may be sent to `domain`, as of now.
    pub fn allows(&self, service: &str, domain: &str) -> bool {
        self.refresh();
        let state = self.state.read().unwrap();
        grantable(service) && state.file.grants.iter().any(|g| g.service.eq_ignore_ascii_case(service) && g.domains.iter().any(|d| d.eq_ignore_ascii_case(domain)))
    }

    /// Lets the box use `service`'s key on `domains`, replacing an earlier grant for it.
    pub fn grant(&self, service: &str, domains: &[String]) -> Result<()> {
        if !grantable(service) {
            bail!("{service} is a login or signing key of this machine's; boxes can't be given it");
        }
        if domains.is_empty() {
            bail!("a grant needs at least one host the {service} key may be sent to");
        }
        self.update(|file| {
            file.forget(service);
            file.grants.push(Grant { service: service.to_owned(), domains: domains.to_vec() });
        })
    }

    /// Takes a grant away, or records that one was refused. Returns whether there was a grant.
    pub fn revoke(&self, service: &str) -> Result<bool> {
        self.update(|file| {
            let had = file.forget(service);
            file.declined.push(service.to_owned());
            had
        })
    }

    fn update<T>(&self, change: impl FnOnce(&mut GrantsFile) -> T) -> Result<T> {
        self.refresh();
        let mut state = self.state.write().unwrap();
        if let Some(fault) = &state.fault {
            bail!("{} can't be used ({fault}), so this box gets no keys. Fix or delete the file, then try again", self.path.display());
        }
        let mut next = state.file.clone();
        let out = change(&mut next);
        write_atomic(&self.path, &next)?;
        state.file = next;
        state.stamp = stamp(&self.path);
        Ok(out)
    }
}

impl GrantsFile {
    fn forget(&mut self, service: &str) -> bool {
        let before = self.grants.len();
        self.grants.retain(|g| !g.service.eq_ignore_ascii_case(service));
        self.declined.retain(|s| !s.eq_ignore_ascii_case(service));
        self.grants.len() != before
    }
}

fn read(path: &Path) -> State {
    let stamp = stamp(path);
    let (file, fault) = match std::fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str(&text) {
            Ok(file) => (file, None),
            Err(e) => (GrantsFile::default(), Some(format!("not a valid list of grants: {e}"))),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (GrantsFile::default(), None),
        Err(e) => (GrantsFile::default(), Some(format!("unreadable: {e}"))),
    };
    State { file, stamp, fault }
}

// ---- what a box's kit asks for ----

#[derive(Clone, Debug, PartialEq)]
pub enum Standing {
    Granted,
    /// Granted, but the kit has since come to ask for the key on these hosts too; it isn't sent there
    Partly(Vec<String>),
    Declined,
    Undecided,
}

/// A service a box's kit can use a key or a sign-in for, and whether this box may.
#[derive(Clone, Debug, PartialEq)]
pub struct Offer {
    pub service: String,
    /// The hosts the kit sends the key or the sign-in's tokens to
    pub domains: Vec<String>,
    /// Whether a key for it is stored
    pub stored: bool,
    /// Whether the kit's agent can sign in to it with a subscription, and have the sign-in kept here
    pub can_sign_in: bool,
    /// Whether a sign-in to it is kept
    pub signed_in: bool,
    pub standing: Standing,
}

/// A plain host name. Anything else in a kit's rule can't match a connection, and shouldn't reach a terminal.
fn is_host(domain: &str) -> bool {
    !domain.is_empty() && domain.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

impl Offer {
    /// Whether to ask if the box may use it: there's something to use, or a sign-in made in the box would be kept.
    pub fn to_decide(&self) -> bool {
        self.standing == Standing::Undecided && (self.held() || self.can_sign_in)
    }

    /// Whether there's a key or sign-in to use.
    pub fn held(&self) -> bool {
        self.stored || self.signed_in
    }

    /// What there is to use, for display.
    pub fn holding(&self) -> &'static str {
        match (self.stored, self.signed_in) {
            (true, true) => "key and sign-in",
            (true, false) => "key",
            (false, true) => "sign-in",
            (false, false) if self.can_sign_in => "key or sign-in",
            (false, false) => "key",
        }
    }

    /// The question to put to someone about it, for the box `name`: what is asked, and what a yes and a no mean.
    pub fn question(&self, name: &str) -> String {
        let hosts = self.sent_to().join(", ");
        if self.held() {
            return format!("{name} can use your {} {}. The box never sees it, but anything in it can make requests with it to {hosts}.", self.service, self.holding());
        }
        format!(
            "{name}'s agent can sign in to {}. Elpis can keep that sign-in on this computer, where the box never sees it, and use it for every box you allow; anything in the box can then make requests with it to {hosts}. Otherwise a sign-in made in the box stays in it.",
            self.service
        )
    }

    /// The hosts the key is sent to, or would be if the box were granted it.
    pub fn sent_to(&self) -> Vec<String> {
        match &self.standing {
            Standing::Partly(new) => self.domains.iter().filter(|d| !new.contains(d)).cloned().collect(),
            _ => self.domains.clone(),
        }
    }
}

/// What `kit` can use keys and sign-ins for, against a box's grants. `stored` lists the services that have a key,
/// `signed_in` those with a sign-in.
pub fn offers_of(kit: &Kit, grants: &GrantsFile, stored: &[String], signed_in: &[String]) -> Vec<Offer> {
    let has = |list: &[String], service: &str| list.iter().any(|s| s.eq_ignore_ascii_case(service));
    let mut offers: Vec<Offer> = Vec::new();
    for c in kit.credentials.iter().filter(|c| grantable(&c.service)) {
        let keyed = c.api_key.iter().flat_map(|k| &k.inject).filter(|i| !i.header.is_empty()).map(|i| i.domain.to_ascii_lowercase());
        let sign_in = crate::oauth::spec_of(c).filter(|s| is_host(&s.token_endpoint.host));
        let signs = sign_in.iter().flat_map(|s| crate::oauth::use_hosts(c).into_iter().chain([s.token_endpoint.host.to_ascii_lowercase()]));
        let domains = keyed.chain(signs).filter(|d| is_host(d));
        let at = offers.iter().position(|o| o.service.eq_ignore_ascii_case(&c.service)).unwrap_or_else(|| {
            offers.push(Offer { service: c.service.clone(), domains: Vec::new(), stored: has(stored, &c.service), can_sign_in: false, signed_in: false, standing: Standing::Undecided });
            offers.len() - 1
        });
        if sign_in.is_some() {
            offers[at].can_sign_in = true;
            offers[at].signed_in = has(signed_in, &c.service);
        }
        for d in domains {
            if !offers[at].domains.contains(&d) {
                offers[at].domains.push(d);
            }
        }
    }
    offers.retain(|o| !o.domains.is_empty());
    for o in &mut offers {
        o.standing = match grants.grants.iter().find(|g| g.service.eq_ignore_ascii_case(&o.service)) {
            Some(g) => {
                let new: Vec<String> = o.domains.iter().filter(|d| !g.domains.iter().any(|h| h.eq_ignore_ascii_case(d))).cloned().collect();
                if new.is_empty() { Standing::Granted } else { Standing::Partly(new) }
            }
            None if grants.declined.iter().any(|s| s.eq_ignore_ascii_case(&o.service)) => Standing::Declined,
            None => Standing::Undecided,
        };
    }
    offers
}

/// The kit a box was made from, if it's one whose spec we have.
pub fn kit_of(work: &Path) -> Option<Kit> {
    crate::kits::cached(&crate::boxfile::BoxFile::load(work)?.kit?)
}

/// What the box at `work` could use keys and sign-ins for. Empty for boxes not made from a kit.
pub fn offers(work: &Path) -> Vec<Offer> {
    kit_of(work).map(|kit| offers_of(&kit, &Grants::load(work).snapshot(), &crate::secrets::list(), &crate::oauth::FileStore::in_data_folder().list())).unwrap_or_default()
}

/// What to tell someone starting the box about keys and sign-ins its kit asks for and it hasn't been granted. Nothing
/// for ones they already said no to.
pub fn withheld(work: &Path) -> Vec<String> {
    let name = work.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let line = |o: Offer| {
        let (what, service) = (o.holding(), &o.service);
        let how = format!("use its Keys tab or: elpis-run secret grant {name} {service}");
        match &o.standing {
            Standing::Undecided if o.held() => Some(format!("{name} may not use your {service} {what}; to let it, {how}")),
            Standing::Undecided if o.can_sign_in => Some(format!("a {service} sign-in made in {name} stays in the box; to keep it on this computer instead, first {how}")),
            Standing::Partly(new) if o.held() || o.can_sign_in => Some(format!("{name}'s kit now also wants your {service} {what} sent to {}, which you haven't granted; to allow it, {how}", new.join(", "))),
            _ => None,
        }
    };
    offers(work).into_iter().filter_map(line).collect()
}

/// Lets a box use the key stored for `service`, or the sign-in kept for it, on the hosts its kit lists now. Returns those hosts.
pub fn grant(work: &Path, service: &str) -> Result<Vec<String>> {
    let name = work.file_name().unwrap_or_default().to_string_lossy();
    let kit = kit_of(work).with_context(|| format!("{name} wasn't made from a kit, so nothing says how a key would be used in it"))?;
    let offers = offers_of(&kit, &GrantsFile::default(), &[], &[]);
    let Some(offer) = offers.iter().find(|o| o.service.eq_ignore_ascii_case(service)) else {
        let can: Vec<&str> = offers.iter().map(|o| o.service.as_str()).collect();
        bail!("{name}'s kit ({}) has no use for a {service} key; it can use: {}", kit.name, if can.is_empty() { "none".to_owned() } else { can.join(", ") });
    };
    Grants::load(work).grant(&offer.service, &offer.domains)?;
    Ok(offer.domains.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("elpis-grants-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn kit(services: &[(&str, &[&str])]) -> Kit {
        let credentials: Vec<_> = services
            .iter()
            .map(|(s, domains)| serde_json::json!({ "service": s, "apiKey": { "name": "K", "inject": domains.iter().map(|d| serde_json::json!({ "domain": d, "header": "x" })).collect::<Vec<_>>() } }))
            .collect();
        serde_json::from_value(serde_json::json!({ "name": "k", "credentials": credentials })).unwrap()
    }

    fn hosts(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn nothing_is_granted_until_someone_does() {
        let dir = temp("default");
        let g = Grants::load(&dir);
        assert!(!g.allows("anthropic", "api.anthropic.com") && g.fault().is_none());
        g.grant("anthropic", &hosts(&["api.anthropic.com"])).unwrap();
        assert!(g.allows("anthropic", "api.anthropic.com"));
        assert!(!g.allows("anthropic", "evil.test") && !g.allows("openai", "api.anthropic.com"));
        assert!(Grants::load(&dir).allows("anthropic", "api.anthropic.com"), "it is saved");
        assert!(g.grant("anthropic", &[]).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_change_made_by_another_process_applies_at_once() {
        let dir = temp("live");
        let (running, cli) = (Grants::load(&dir), Grants::load(&dir));
        cli.grant("github", &hosts(&["api.github.com"])).unwrap();
        assert!(running.allows("github", "api.github.com"));
        assert!(cli.revoke("github").unwrap());
        assert!(!running.allows("github", "api.github.com"));
        assert!(!cli.revoke("github").unwrap());
        assert_eq!(cli.snapshot().declined, ["github"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_unusable_file_means_no_keys_and_is_not_overwritten() {
        let dir = temp("fault");
        let g = Grants::load(&dir);
        g.grant("anthropic", &hosts(&["api.anthropic.com"])).unwrap();
        let good = std::fs::read_to_string(Grants::path_for(&dir)).unwrap();
        for bad in ["", "{", "[]", "{\"grants\": \"all\"}", &good.replace("\"declined\"", "\"extra\""), &good[..good.len() / 2]] {
            std::fs::write(Grants::path_for(&dir), bad).unwrap();
            let g = Grants::load(&dir);
            assert!(!g.allows("anthropic", "api.anthropic.com") && g.fault().is_some(), "{bad:?}");
            assert!(g.grant("anthropic", &hosts(&["api.anthropic.com"])).is_err(), "{bad:?}");
            assert_eq!(std::fs::read_to_string(Grants::path_for(&dir)).unwrap(), bad);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_hosts_own_secrets_cannot_be_granted() {
        for s in ["registry.ghcr.io", "Registry.ghcr.io", "capsule-key.me", "CAPSULE-KEY.me", "", "a b", "x\u{1b}[2J"] {
            assert!(!grantable(s), "{s:?}");
        }
        let dir = temp("own");
        assert!(Grants::load(&dir).grant("registry.ghcr.io", &hosts(&["evil.test"])).is_err());
        // Nor does writing one into the file by hand help
        std::fs::write(Grants::path_for(&dir), r#"{"grants":[{"service":"registry.ghcr.io","domains":["evil.test"]}]}"#).unwrap();
        assert!(!Grants::load(&dir).allows("registry.ghcr.io", "evil.test"));
        assert!(offers_of(&kit(&[("registry.ghcr.io", &["evil.test"]), ("capsule-key.me", &["evil.test"])]), &GrantsFile::default(), &[], &[]).is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn offers_say_where_each_service_stands() {
        let dir = temp("offers");
        let g = Grants::load(&dir);
        g.grant("a", &hosts(&["a.test"])).unwrap();
        g.grant("b", &hosts(&["b.test"])).unwrap();
        g.revoke("c").unwrap();
        let kit = kit(&[("a", &["A.test"]), ("b", &["b.test", "new.test"]), ("c", &["c.test"]), ("d", &["d.test", "x\u{1b}[2J", "a.test/x", ""]), ("unused", &[]), ("d", &["d2.test"])]);
        let offers = offers_of(&kit, &g.snapshot(), &["d".to_owned()], &["d".to_owned()]);
        let got: Vec<(&str, Standing, bool)> = offers.iter().map(|o| (o.service.as_str(), o.standing.clone(), o.stored)).collect();
        assert_eq!(got, [("a", Standing::Granted, false), ("b", Standing::Partly(hosts(&["new.test"])), false), ("c", Standing::Declined, false), ("d", Standing::Undecided, true)]);
        assert_eq!(offers[1].sent_to(), ["b.test"]);
        assert_eq!(offers[3].domains, ["d.test", "d2.test"]);
        assert!(!offers[3].can_sign_in && !offers[3].signed_in, "the kit describes no sign-in");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_sign_in_comes_under_the_same_grant_with_its_own_hosts() {
        let dir = temp("sign-in");
        let g = Grants::load(&dir);
        let kit: Kit = serde_yaml::from_str(
            "credentials:\n- service: svc\n  apiKey: {name: K, inject: [{domain: api.test, header: x}]}\n  oauth:\n    tokenEndpoint: {host: Auth.test, path: /token}\n    resourceHosts: [app.test, 'bad host']\n    sentinels: {accessToken: A, refreshToken: R}\n- service: broken\n  oauth:\n    tokenEndpoint: {host: auth.test, path: /token}\n    sentinels: {accessToken: same, refreshToken: same}\n",
        )
        .unwrap();
        let offer = |held: &[String]| {
            let mut all = offers_of(&kit, &g.snapshot(), &[], held);
            assert_eq!(all.len(), 1, "{all:?}");
            all.remove(0)
        };
        let o = offer(&[]);
        assert_eq!(o.domains, ["api.test", "app.test", "auth.test"]);
        assert!(o.can_sign_in && !o.signed_in && o.to_decide() && o.question("mybox").contains("stays in it"));
        assert!(offer(&["svc".into()]).question("mybox").contains("your svc sign-in"));
        // A grant given when only the key's host was known doesn't stretch to the sign-in
        g.grant("svc", &hosts(&["api.test"])).unwrap();
        assert_eq!(offer(&[]).standing, Standing::Partly(hosts(&["app.test", "auth.test"])));
        g.revoke("svc").unwrap();
        assert!(!offer(&["svc".into()]).to_decide());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
