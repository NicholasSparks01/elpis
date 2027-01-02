//! The credential proxy, like sbx's: API keys stay on the host (see [`crate::secrets`]) and are added to a box's
//! HTTPS requests on the way out, so the agent inside only ever holds the sentinel `proxy-managed`.
//!
//! What to inject comes from the box's kit: each credential's `apiKey.inject` rules say "on requests to
//! DOMAIN, set HEADER to FORMAT with %s = the key". A TCP flow to port 443 of such a domain (named by the box's
//! own DNS lookups), for a service this box was granted ([`crate::credgrants`]), gets an intercepting worker
//! instead of a plain relay:
//!
//! ```text
//! box ──TLS (cert for the host, signed by elpis's CA)──► proxy ──TLS (verified, public roots)──► the API
//!                                     request heads rewritten: HEADER: FORMAT(key)
//! ```
//!
//! Subscription sign-ins go the same way: the real token replaces a placeholder in the request, and the provider's
//! answers to a sign-in are kept on the host ([`crate::oauth`]).
//!
//! The box trusts elpis's CA because the engine installs it there at start ([`guest_setup_script`]). Only
//! HTTP/1.1 is offered to the box, so every request head can be read and rewritten; responses pass through
//! as they are, but for the answers to a sign-in.

use crate::credgrants::Grants;
use crate::kits::{Kit, OAuthSpec};
use crate::log::{Color, Log};
use crate::netstack::Guest;
use crate::oauth::{self, TokenRequest, TokenStore};
use anyhow::{Context, Result, bail};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::{Acceptor, ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::mpsc::TryRecvError;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The value a proxy-managed key variable holds inside the box.
pub const SENTINEL: &str = "proxy-managed";
/// Where the box finds elpis's CA (installed into the system trust store too).
/// The CA's common name; leaves name it as their issuer.
const CA_NAME: &str = "Elpis credential proxy CA";
pub const GUEST_CA_PATH: &str = "/usr/local/share/ca-certificates/elpis-proxy.crt";

/// One injection, resolved: requests to `domain` get `header: value`.
#[derive(Clone, Debug)]
pub struct Rule {
    pub domain: String,
    pub header: String,
    pub value: String,
    pub service: String,
}

/// A subscription sign-in this box may use, resolved.
#[derive(Clone, Debug)]
pub struct SignIn {
    pub service: String,
    pub spec: OAuthSpec,
    /// Where the access token is used (lowercase)
    hosts: Vec<String>,
    /// The token endpoint's host (lowercase)
    token_host: String,
}

pub struct CredProxy {
    rules: Vec<Rule>,
    sign_ins: Vec<SignIn>,
    /// Where the real tokens of sign-ins are kept
    store: Arc<dyn TokenStore>,
    /// When a refresh of a service's sign-in was last answered here
    answered: Mutex<HashMap<String, Instant>>,
    /// The kit's services, each with how the box is signed in to it ([`mode_var`])
    modes: Vec<(String, &'static str)>,
    /// Why keys or sign-ins that are kept couldn't be read when the box started
    unreadable: Vec<String>,
    /// `NAME=proxy-managed` for the kit's proxy-managed key variables that have a secret
    env: Vec<String>,
    /// What this box was granted, re-read as it changes: a rule only counts while its grant stands
    grants: Arc<Grants>,
    ca: Ca,
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    /// Where "this key was used" is reported, once the box's session exists
    events: std::sync::OnceLock<Arc<crate::eventbus::EventBus>>,
}

impl std::fmt::Debug for CredProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredProxy").field("services", &self.services()).finish()
    }
}

impl CredProxy {
    /// Reports each connection a key is added to as a [`crate::eventbus::ElpisEvent::CredentialUsed`] (the
    /// service and host, never the key).
    pub fn set_events(&self, events: Arc<crate::eventbus::EventBus>) {
        let _ = self.events.set(events);
    }

    /// The proxy for a box made from a kit, if the box was granted any of the kit's credentials that has a secret stored.
    pub fn for_box(work: &Path) -> Result<Option<Arc<CredProxy>>> {
        let Some(kit) = crate::credgrants::kit_of(work) else { return Ok(None) };
        let grants = Grants::load(work);
        if let Some(fault) = grants.fault() {
            bail!("{} can't be used ({fault}); fix or delete it, then grant the box its keys again", Grants::path_for(work).display());
        }
        Self::reading(&kit, grants, crate::secrets::get, Arc::new(oauth::FileStore::in_data_folder()))
    }

    /// [`Self::for_kit`], with keys from a store that may be locked. That is said, rather than taken for a key that was
    /// never stored.
    pub fn reading(kit: &Kit, grants: Arc<Grants>, secret: impl Fn(&str) -> Result<Option<String>>, store: Arc<dyn TokenStore>) -> Result<Option<Arc<CredProxy>>> {
        let fault = std::cell::RefCell::new(None);
        let found = |service: &str| secret(service).unwrap_or_else(|e| {
            fault.replace(Some(e));
            None
        });
        let mut proxy = Self::for_kit(kit, grants, found, store)?;
        let Some(e) = fault.into_inner() else { return Ok(proxy) };
        let e = e.context("reading the keys this box was granted");
        // Still needed for sign-ins: without it the placeholders would go to the provider, and a new sign-in's tokens to the box
        match proxy.as_mut().and_then(Arc::get_mut).filter(|p| !p.sign_ins.is_empty()) {
            Some(p) => p.unreadable.insert(0, format!("{e:#}")),
            None => return Err(e),
        }
        Ok(proxy)
    }

    /// The rules of `kit` that `grants` covers and for which `secret` has a value, and the sign-ins it covers. Those
    /// count even when `store` has no tokens yet, so that a sign-in made in the box is kept.
    pub fn for_kit(kit: &Kit, grants: Arc<Grants>, secret: impl Fn(&str) -> Option<String>, store: Arc<dyn TokenStore>) -> Result<Option<Arc<CredProxy>>> {
        let (mut rules, mut env, mut sign_ins) = (Vec::new(), Vec::new(), Vec::<SignIn>::new());
        for c in &kit.credentials {
            if let Some(spec) = oauth::spec_of(c).filter(|s| grants.allows(&c.service, &s.token_endpoint.host)) {
                let hosts = oauth::use_hosts(c).into_iter().filter(|h| grants.allows(&c.service, h)).collect();
                sign_ins.push(SignIn { service: c.service.clone(), token_host: spec.token_endpoint.host.to_ascii_lowercase(), spec: spec.clone(), hosts });
            }
            let Some(key) = &c.api_key else { continue };
            // Checked before the secret is even read
            let inject: Vec<_> = key.inject.iter().filter(|i| !i.domain.is_empty() && !i.header.is_empty() && grants.allows(&c.service, &i.domain)).collect();
            if inject.is_empty() {
                continue;
            }
            let Some(value) = secret(&c.service) else { continue };
            for i in inject {
                let format = if i.format.is_empty() { "%s" } else { &i.format };
                rules.push(Rule {
                    domain: i.domain.to_ascii_lowercase(),
                    header: i.header.clone(),
                    value: format.replacen("%s", value.trim(), 1),
                    service: c.service.clone(),
                });
            }
            if key.proxy_managed && !key.name.is_empty() {
                env.push(format!("{}={SENTINEL}", key.name));
            }
        }
        if rules.is_empty() && sign_ins.is_empty() {
            return Ok(None);
        }
        let mut unreadable = Vec::new();
        let mut mode = |service: &str| {
            if rules.iter().any(|r| r.service == service) {
                "apikey" // wins over a sign-in: it was stored on purpose
            } else if sign_ins.iter().any(|s| s.service == service) {
                match store.load(service) {
                    Ok(Some(_)) => "oauth",
                    Ok(None) => "none",
                    Err(e) => {
                        unreadable.push(format!("{e:#}"));
                        "none"
                    }
                }
            } else {
                "none"
            }
        };
        let modes = kit.credentials.iter().map(|c| (c.service.clone(), mode(&c.service))).collect();
        let ca = Ca::load_or_create(&crate::session::debug_root().join("proxy"))?;
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut client = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"http/1.1".to_vec()];
        let resolver = Arc::new(LeafResolver { ca: ca.clone_signer()?, cache: Mutex::new(HashMap::new()), provider: provider.clone() });
        let mut server = ServerConfig::builder_with_provider(provider).with_safe_default_protocol_versions()?.with_no_client_auth().with_cert_resolver(resolver);
        // HTTP/1.1 only, so every request head is ours to read
        server.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Some(Arc::new(CredProxy { rules, sign_ins, store, answered: Mutex::default(), modes, unreadable, env, grants, ca, client: Arc::new(client), server: Arc::new(server), events: std::sync::OnceLock::new() })))
    }

    /// The rule for a host the box connects to (exact name match, case-insensitive), if its grant still stands.
    pub fn rule_for(&self, host: &str) -> Option<&Rule> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.rules.iter().find(|r| r.domain == host && self.grants.allows(&r.service, &r.domain))
    }

    /// Whether the proxy takes HTTPS flows to `host`: a key goes there, or a sign-in is made or used there.
    pub fn intercepts(&self, host: &str) -> bool {
        self.rule_for(host).is_some() || self.sign_ins_at(host).next().is_some() || self.token_endpoint(host).is_some()
    }

    /// The sign-ins whose access token is used on `host`, while their grant stands.
    fn sign_ins_at(&self, host: &str) -> impl Iterator<Item = &SignIn> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.sign_ins.iter().filter(move |s| s.hosts.contains(&host) && self.grants.allows(&s.service, &host))
    }

    /// The sign-in whose token endpoint is on `host`, while its grant stands.
    fn token_endpoint(&self, host: &str) -> Option<&SignIn> {
        let host = host.trim_end_matches('.');
        self.sign_ins.iter().find(|s| s.token_host.eq_ignore_ascii_case(host) && self.grants.allows(&s.service, host))
    }

    /// The credential files to write into the box at start, for services signed in to on the host and without an API
    /// key: (service, path, content). They hold only placeholders. Paths may start with `~/`.
    pub fn sign_in_files(&self) -> Vec<(String, String, String)> {
        let file = |s: &SignIn| {
            let (path, content) = oauth::credential_file(&s.spec, &self.store.load(&s.service).ok()??)?;
            Some((s.service.clone(), path, content))
        };
        self.sign_ins.iter().filter(|s| !self.rules.iter().any(|r| r.service == s.service)).filter_map(file).collect()
    }

    /// Why keys or sign-ins that are kept couldn't be read when the box started, as when the keyring is locked. Tokens are
    /// looked for again at each request, so unlocking it is enough for a box that has its credential file already.
    pub fn unreadable(&self) -> &[String] {
        &self.unreadable
    }

    /// `SBX_CRED_SERVICE_MODE=…` for each of the kit's services.
    pub fn mode_env(&self) -> Vec<String> {
        self.modes.iter().map(|(service, mode)| format!("{}={mode}", mode_var(service))).collect()
    }

    fn rewriter(self: &Arc<Self>, host: &str) -> RequestRewriter {
        RequestRewriter {
            proxy: self.clone(),
            domain: host.trim_end_matches('.').to_ascii_lowercase(),
            rule: self.rule_for(host).cloned(),
            state: State::Head(Vec::new()),
            used: Vec::new(),
            withheld: 0,
            behind: false,
            refused: None,
            capture: None,
            answer: None,
            unread: None,
        }
    }

    /// What a server at `host` is sent for `requests` from the box, and why the connection is then dropped, if it is:
    /// what [`Self::intercept`] does to them, without the connections. For tests.
    pub fn rewritten(self: &Arc<Self>, host: &str, requests: &[u8]) -> Option<(Vec<u8>, Option<&'static str>)> {
        let mut r = self.intercepts(host).then(|| self.rewriter(host))?;
        let sent = r.feed(requests);
        Some((sent, r.refused))
    }

    pub fn services(&self) -> Vec<String> {
        let mut s: Vec<String> = self.rules.iter().map(|r| r.service.clone()).collect();
        s.dedup();
        s.extend(self.sign_ins.iter().map(|o| format!("{} sign-in", o.service)));
        s
    }

    /// `NAME=proxy-managed` for each proxy-managed key variable, for the box's environment.
    pub fn env(&self) -> &[String] {
        &self.env
    }

    pub fn ca_pem(&self) -> &str {
        &self.ca.cert_pem
    }

    /// Takes over a flow from the box to `real`, an address it looked up under each of `hosts` (names we add a
    /// credential for): TLS in from the box, TLS out to the host, request heads rewritten in between. An address can
    /// be shared, so the name the box asks for in its TLS hello decides which host this is; if that's none of `hosts`,
    /// the flow is relayed as it is, without a credential. Runs until either side is done.
    pub fn intercept(
        self: Arc<Self>,
        real: SocketAddr,
        hosts: Vec<String>,
        guest: Guest,
        log: Log,
    ) {
        let (hello, first, rest) = match read_hello(&guest) {
            Ok(Some(h)) => h,
            Ok(None) => return guest.done.store(true, Ordering::SeqCst),
            Err(e) => {
                log.line("proxy", Color::Yellow, &format!("{}: {e:#}", hosts.join(", ")));
                return guest.done.store(true, Ordering::SeqCst);
            }
        };
        let asked = hello.client_hello().server_name().unwrap_or_default().to_owned();
        let Some(host) = hosts.iter().find(|h| same_host(&asked, h)).cloned() else {
            let asked = if asked.is_empty() { "no name".to_owned() } else { asked };
            log.line("proxy", Color::Cyan, &format!("the box asked for {asked} at an address it also resolved for {}; relayed without a credential", hosts.join(", ")));
            let stream = TcpStream::connect_timeout(&real, Duration::from_secs(10)).and_then(|mut s| s.write_all(&first).map(|()| s));
            return match stream {
                Ok(s) => crate::netstack::bridge(s, guest),
                Err(_) => guest.done.store(true, Ordering::SeqCst),
            };
        };
        let result = hello.into_connection(self.server.clone()).map_err(|(e, _)| anyhow::anyhow!("TLS from the box failed ({e})"));
        let started = result.and_then(|mut server| {
            let mut rest = rest.as_slice();
            while !rest.is_empty() {
                server.read_tls(&mut rest)?;
                server.process_new_packets()?;
            }
            Ok(server)
        });
        if let Err(e) = started.and_then(|server| self.run(real, &host, server, &guest, &log)) {
            log.line("proxy", Color::Yellow, &format!("{host}: {e:#}"));
        }
        guest.done.store(true, Ordering::SeqCst);
    }

    fn run(self: &Arc<Self>, real: SocketAddr, host: &str, mut server: ServerConnection, guest: &Guest, log: &Log) -> Result<()> {
        let name = ServerName::try_from(host.to_owned()).context("bad host name")?;
        let dial = || -> Result<(TcpStream, ClientConnection)> {
            let upstream = TcpStream::connect_timeout(&real, Duration::from_secs(10)).context("connecting")?;
            upstream.set_read_timeout(Some(Duration::from_millis(15)))?;
            let _ = upstream.set_nodelay(true);
            Ok((upstream, ClientConnection::new(self.client.clone(), name.clone())?))
        };
        let (mut upstream, mut client) = dial()?;
        let mut sent = false;
        let mut requests = self.rewriter(host);
        let mut buf = vec![0u8; 32 * 1024];
        let (mut guest_eof, mut hung_up, mut upstream_eof) = (false, false, false);
        let mut reported: Vec<Used> = Vec::new();
        // A token answer, held until it's all here; then the connection ends
        let mut answer = Vec::new();
        let mut closing = false;

        loop {
            // box → proxy (TLS records from the box)
            loop {
                match guest.from.try_recv() {
                    Ok(data) => {
                        let mut slice = data.as_slice();
                        while !slice.is_empty() {
                            server.read_tls(&mut slice)?;
                            if let Err(e) = server.process_new_packets() {
                                let _ = flush_server(&mut server, guest);
                                bail!("TLS from the box failed ({e}); is elpis's CA trusted in the box?");
                            }
                            // Read from the box's first hello; a second one (a retry) must not name another host
                            if server.server_name().is_some_and(|sni| !same_host(sni, host)) {
                                bail!("the box changed the name it asked for");
                            }
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        (guest_eof, hung_up) = (true, true);
                        break;
                    }
                }
            }
            // plaintext from the box → rewritten → upstream
            loop {
                match server.reader().read(&mut buf) {
                    Ok(0) => {
                        guest_eof = true;
                        // A box that leaves mid-refresh: the answer is still wanted, as the old refresh token is spent
                        if requests.capture.is_none() {
                            client.send_close_notify();
                        }
                        break;
                    }
                    Ok(n) => {
                        requests.behind = false;
                        let waiting = requests.capture.is_some();
                        let out = requests.feed(&buf[..n]);
                        // On a connection of its own, so what's read next can only be the answer to it
                        if sent && !waiting && requests.capture.is_some() {
                            (upstream, client) = dial()?;
                        }
                        sent |= !out.is_empty();
                        for used in requests.used.drain(..) {
                            if reported.contains(&used) {
                                continue;
                            }
                            log.line("proxy", Color::Cyan, &format!("{host}: {} added for {}", used.what, used.service));
                            if let Some(events) = self.events.get() {
                                events.emit(crate::eventbus::ElpisEvent::CredentialUsed { service: used.service.clone(), host: host.to_owned() });
                            }
                            reported.push(used);
                        }
                        client.writer().write_all(&out)?;
                        if let Some(why) = requests.refused {
                            bail!("refused a request from the box: {why}; the server might read it differently, and a credential could end up where the box can see it");
                        }
                        if let Some(answer) = requests.answer.take() {
                            match requests.unread.take() {
                                Some(why) => log.line("proxy", Color::Yellow, &format!("{host}: {why}; the box got an error instead")),
                                None => log.line("proxy", Color::Cyan, &format!("{host}: refresh answered from the sign-in kept here")),
                            }
                            server.writer().write_all(&answer)?;
                            server.send_close_notify();
                            closing = true;
                            break;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e.into()),
                }
            }
            // The box finished without TLS's own goodbye. Only now: what it asked for last has just been passed on
            if hung_up && requests.capture.is_none() {
                client.send_close_notify();
            }
            while client.wants_write() {
                client.write_tls(&mut upstream)?;
            }

            // upstream → proxy, but not while the box hasn't taken what's already queued: a box that doesn't read must
            // not make the host buffer an endless download
            let stalled = requests.capture.is_none() && guest.queued.load(Ordering::SeqCst) >= crate::netstack::DOWNLOAD_QUEUE;
            if stalled {
                if guest.gone() {
                    return Ok(()); // nobody is left to take it
                }
                std::thread::sleep(Duration::from_millis(10));
            } else if !upstream_eof {
                match client.read_tls(&mut upstream) {
                    Ok(0) => upstream_eof = true,
                    Ok(_) => {
                        client.process_new_packets().context("TLS to the server failed")?;
                    }
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            // plaintext from upstream → the box
            loop {
                match client.reader().read(&mut buf) {
                    Ok(0) => {
                        upstream_eof = true;
                        break;
                    }
                    Ok(n) if requests.capture.is_some() => answer.extend_from_slice(&buf[..n]),
                    Ok(n) => server.writer().write_all(&buf[..n])?,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    // The server closed without close_notify: treat as the end
                    Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                        upstream_eof = true;
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            // The answer to a sign-in or refresh: keep the tokens, give the box the placeholders
            let ended = |c: &Capture| upstream_eof || answer.len() > oauth::MAX_ANSWER || c.since.elapsed() > ANSWER_WAIT || oauth::response_complete(&answer);
            if requests.capture.as_ref().is_some_and(ended) {
                let c = requests.capture.take().expect("checked above");
                server.writer().write_all(&self.settle(&c, host, &answer, log))?;
                closing = true;
            }
            if upstream_eof || closing {
                server.send_close_notify();
            }
            if !flush_server(&mut server, guest) && requests.capture.is_none() {
                return Ok(()); // the flow was reaped
            }
            if closing && !server.wants_write() {
                return Ok(());
            }

            if upstream_eof && !server.wants_write() {
                return Ok(());
            }
            if guest_eof && !client.wants_write() && upstream_eof {
                return Ok(());
            }
            if guest_eof && !server.is_handshaking() && server.wants_read() && requests.idle() && guest.gone() {
                // the box is gone and nothing is in flight
                return Ok(());
            }
        }
    }
}

/// How long a provider has to answer a sign-in or refresh; other boxes' refreshes wait for it.
const ANSWER_WAIT: Duration = Duration::from_secs(60);

impl CredProxy {
    /// Keeps the tokens in the answer to `c`, and returns what the box gets instead.
    fn settle(&self, c: &Capture, host: &str, answer: &[u8], log: &Log) -> Vec<u8> {
        let service = &c.sign_in.service;
        let (out, what) = if self.grants.allows(service, host) {
            oauth::token_response(&c.sign_in.spec, service, self.store.as_ref(), c.refresh, answer)
        } else {
            // Taken away while the box was signing in: it may not have the tokens, and we may not use them for it
            let why = format!("this box may no longer use {service}");
            (oauth::withheld(&why), oauth::Captured::Withheld(why))
        };
        match what {
            oauth::Captured::Kept if c.refresh => log.line("proxy", Color::Cyan, &format!("{host}: {service} sign-in refreshed; the new tokens are kept here")),
            oauth::Captured::Kept => log.line("proxy", Color::Cyan, &format!("{host}: signed in to {service}; the tokens are kept here, the box has placeholders")),
            oauth::Captured::Refused(status) => log.line("proxy", Color::Yellow, &format!("{host}: {service} refused the {} (HTTP {status})", if c.refresh { "refresh; sign in again in the box" } else { "sign-in" })),
            oauth::Captured::Withheld(why) => log.line("proxy", Color::Yellow, &format!("{host}: {service} sign-in not completed: {why}")),
        }
        out
    }
}

/// The box's TLS hello, all bytes read from the box for it, and those of them the TLS session hasn't taken yet.
type Hello = (rustls::server::Accepted, Vec<u8>, Vec<u8>);

/// Reads the box's TLS hello. `None` if the box went away or never sent one.
fn read_hello(guest: &Guest) -> Result<Option<Hello>> {
    let mut acceptor = Acceptor::default();
    let mut first = Vec::new();
    loop {
        let Ok(data) = guest.from.recv_timeout(Duration::from_secs(60)) else { return Ok(None) };
        first.extend_from_slice(&data);
        let mut slice = data.as_slice();
        while !slice.is_empty() {
            acceptor.read_tls(&mut slice)?;
            match acceptor.accept() {
                Ok(None) => {}
                Ok(Some(hello)) => return Ok(Some((hello, first, slice.to_vec()))),
                Err((e, mut alert)) => {
                    let mut out = Vec::new();
                    let _ = alert.write_all(&mut out);
                    guest.queued.fetch_add(out.len(), Ordering::SeqCst);
                    let _ = guest.to.send(out);
                    bail!("the box didn't start TLS properly ({e})");
                }
            }
        }
    }
}

/// Sends the TLS records the box-side session has queued; false if the flow is gone.
fn flush_server(server: &mut ServerConnection, guest: &Guest) -> bool {
    while server.wants_write() {
        let mut out = Vec::new();
        if server.write_tls(&mut out).is_err() {
            return false;
        }
        if !out.is_empty() {
            guest.queued.fetch_add(out.len(), Ordering::SeqCst);
            if guest.to.send(out).is_err() {
                return false;
            }
        }
    }
    true
}

// ---- the CA and per-host certificates ----

struct Ca {
    cert_pem: String,
    key_pem: String,
}

impl Ca {
    /// `dir\ca.pem` and `dir\ca.key.pem`, made on first use.
    fn load_or_create(dir: &Path) -> Result<Ca> {
        let (cert_path, key_path) = (dir.join("ca.pem"), dir.join("ca.key.pem"));
        crate::sys::create_private_dir(dir)?;
        // Two boxes started for the first time together must not read each other's half-written files, or end up with
        // one's key and the other's certificate
        let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("ca.lock"))?;
        lock.lock().context("locking the proxy's CA")?;
        if let (Ok(cert_pem), Ok(key_pem)) = (std::fs::read_to_string(&cert_path), std::fs::read_to_string(&key_path)) {
            // Leaves are signed as CA_NAME (see `params`): a stored CA with another name (an older version's)
            // wouldn't chain, so it's replaced
            let der = rustls_pemfile_cert(&cert_pem).map(|c| c.to_vec()).unwrap_or_default();
            if der.windows(CA_NAME.len()).any(|w| w == CA_NAME.as_bytes()) {
                return Ok(Ca { cert_pem, key_pem });
            }
        }
        let key = rcgen::KeyPair::generate()?;
        let cert = Self::params().self_signed(&key)?;
        let ca = Ca { cert_pem: cert.pem(), key_pem: key.serialize_pem() };
        crate::sys::write_private(&key_path, ca.key_pem.as_bytes())?;
        std::fs::write(&cert_path, &ca.cert_pem)?;
        Ok(ca)
    }

    fn params() -> rcgen::CertificateParams {
        let mut p = rcgen::CertificateParams::default();
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name.push(rcgen::DnType::CommonName, CA_NAME);
        p.distinguished_name.push(rcgen::DnType::OrganizationName, "elpis");
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::CrlSign, rcgen::KeyUsagePurpose::DigitalSignature];
        p
    }

    /// The CA as a signer: the same name and key as the stored certificate, so what it signs chains to it.
    fn clone_signer(&self) -> Result<Signer> {
        let key = rcgen::KeyPair::from_pem(&self.key_pem)?;
        let cert = Self::params().self_signed(&key)?;
        let ca_der = rustls_pemfile_cert(&self.cert_pem)?;
        Ok(Signer { cert, key, ca_der })
    }
}

fn rustls_pemfile_cert(pem: &str) -> Result<CertificateDer<'static>> {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = base64_decode(&body).context("bad CA certificate")?;
    Ok(CertificateDer::from(der))
}

pub(crate) fn base64_decode(s: &str) -> Option<Vec<u8>> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
        acc = (acc << 6) | T.iter().position(|&t| t == c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

struct Signer {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
    ca_der: CertificateDer<'static>,
}

/// Picks (and makes, once per host) the leaf certificate for the name the box asked for in its ClientHello.
struct LeafResolver {
    ca: Signer,
    cache: Mutex<HashMap<String, Arc<CertifiedKey>>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl std::fmt::Debug for LeafResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LeafResolver")
    }
}

impl LeafResolver {
    fn leaf(&self, host: &str) -> Result<Arc<CertifiedKey>> {
        if let Some(k) = self.cache.lock().unwrap().get(host) {
            return Ok(k.clone());
        }
        let key = rcgen::KeyPair::generate()?;
        let mut params = rcgen::CertificateParams::new(vec![host.to_owned()])?;
        params.distinguished_name.push(rcgen::DnType::CommonName, host);
        params.use_authority_key_identifier_extension = true;
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &self.ca.cert, &self.ca.key)?;
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let signing = self.provider.key_provider.load_private_key(der)?;
        let certified = Arc::new(CertifiedKey::new(vec![cert.der().clone(), self.ca.ca_der.clone()], signing));
        self.cache.lock().unwrap().insert(host.to_owned(), certified.clone());
        Ok(certified)
    }
}

impl ResolvesServerCert for LeafResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.leaf(hello.server_name()?).ok()
    }
}

// ---- HTTP/1.1 request rewriting ----

enum State {
    /// Collecting a request head
    Head(Vec<u8>),
    /// Passing `n` more body bytes
    Body(u64),
    /// Chunked body: reading a chunk-size line
    ChunkSize(Vec<u8>),
    /// Chunked body: `n` more data bytes
    ChunkData(u64),
    /// Chunked body: the CRLF after a chunk's data, of which this much has been seen
    ChunkEnd(Vec<u8>),
    /// Chunked body: trailers until an empty line
    Trailers(Vec<u8>),
    /// After an Upgrade (WebSocket): bytes pass through untouched
    Raw,
    /// A token request's body, collected to be read whole; `chunked` until its last chunk, else up to `need` bytes
    Token { head: Head, need: usize, chunked: bool, body: Vec<u8> },
    /// A request was refused, or a token request ends the connection: nothing more is sent on
    Done,
}

/// A credential that went into a request.
#[derive(Clone, Debug, PartialEq)]
struct Used {
    service: String,
    /// The API key's header, or "sign-in token"
    what: String,
}

/// A token request that went to the provider: its answer is ours to read first.
struct Capture {
    sign_in: SignIn,
    refresh: bool,
    since: Instant,
    /// Keeps other boxes from refreshing the same sign-in until this answer is kept
    _lock: Option<std::fs::File>,
}

/// Follows the box's request stream and rewrites each request head: the API key's header is set, and a sign-in's
/// placeholder becomes the real token. Bodies pass through unchanged, except at a sign-in's token endpoint.
///
/// A request the server could read differently from us is refused, not guessed at. If the two disagreed about where
/// a body ends, we would take part of a body for the next request and write the key into it, and a service that
/// stores or repeats bodies would hand it back to the box.
struct RequestRewriter {
    proxy: Arc<CredProxy>,
    /// The host the flow goes to
    domain: String,
    /// The API key for it. Its grant, and each sign-in's, is looked at again at every request, so one that's taken
    /// away stops the next request even on an open connection
    rule: Option<Rule>,
    state: State,
    /// Credentials that went into requests since the last look
    used: Vec<Used>,
    /// Requests that could have had a credential but named another site, or came after the grant was taken away
    withheld: u64,
    /// A request was sent on since the caller last cleared this
    behind: bool,
    /// Why the connection must end, once a request was refused
    refused: Option<&'static str>,
    /// A token request went to the provider
    capture: Option<Capture>,
    /// What to answer the box, in place of sending a request on
    answer: Option<Vec<u8>>,
    /// Why that is an error: the sign-in the request needs can't be read now
    unread: Option<String>,
}

/// Whether a Host header or SNI value names `domain` (a port, case and a trailing dot don't matter).
fn same_host(value: &str, domain: &str) -> bool {
    let value = value.trim();
    let value = match value.rsplit_once(':') {
        Some((h, port)) if port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => value,
    };
    value.trim_end_matches('.').eq_ignore_ascii_case(domain.trim_end_matches('.'))
}

const MAX_HEAD: usize = 256 * 1024;
const MAX_CHUNK_LINE: usize = 4096;

/// How the body after a head is delimited.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Framing {
    Length(u64),
    Chunked,
}

/// A request head that can be read only one way.
struct Head {
    request_line: Vec<u8>,
    method: String,
    target: String,
    fields: Vec<Field>,
    framing: Framing,
    upgrade: bool,
    host: Option<String>,
}

struct Field {
    name: String,
    value: String,
    /// The line as the box sent it
    line: Vec<u8>,
}

fn is_token(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
}

/// Digits only: `parse` alone would also take a sign, which servers read differently.
fn digits(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) { None } else { s.parse().ok() }
}

impl Head {
    /// Takes a head (up to and including its empty line) apart, or says why it isn't safe to.
    fn parse(head: &[u8]) -> Result<Head, &'static str> {
        let head = head.strip_suffix(b"\r\n\r\n").unwrap_or(head);
        let mut lines = Vec::new();
        let mut rest = head;
        while let Some(i) = find(rest, b"\r\n") {
            lines.push(&rest[..i]);
            rest = &rest[i + 2..];
        }
        lines.push(rest);
        if lines.iter().any(|l| l.iter().any(|b| matches!(b, b'\r' | b'\n' | 0))) {
            return Err("a line break or NUL inside a header line");
        }
        let request_line = lines[0].to_vec();
        let parts: Vec<&[u8]> = request_line.split(|b| *b == b' ').collect();
        let [method, target, version] = parts[..] else { return Err("a malformed request line") };
        if !is_token(method) || target.is_empty() || !(version == b"HTTP/1.1" || version == b"HTTP/1.0") {
            return Err("a malformed request line");
        }
        let mut out = Head {
            method: String::from_utf8_lossy(method).into_owned(),
            target: String::from_utf8_lossy(target).into_owned(),
            request_line: Vec::new(),
            fields: Vec::new(),
            framing: Framing::Length(0),
            upgrade: false,
            host: None,
        };
        let (mut length, mut encoding) = (None, None);
        for line in &lines[1..] {
            // A space before the colon, or a folded line, is where servers differ most
            let Some(colon) = line.iter().position(|b| *b == b':').filter(|&i| is_token(&line[..i])) else { return Err("a malformed header line") };
            let name = String::from_utf8_lossy(&line[..colon]).into_owned();
            let value = String::from_utf8_lossy(&line[colon + 1..]).trim_matches([' ', '\t']).to_owned();
            let once = |seen: bool| if seen { Err("a repeated Host, Content-Length or Transfer-Encoding") } else { Ok(()) };
            if name.eq_ignore_ascii_case("content-length") {
                once(length.is_some())?;
                length = Some(digits(&value).ok_or("a Content-Length that isn't a number")?);
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                once(encoding.is_some())?;
                encoding = Some(value.clone());
            } else if name.eq_ignore_ascii_case("host") {
                once(out.host.is_some())?;
                out.host = Some(value.clone());
            } else if name.eq_ignore_ascii_case("upgrade") {
                out.upgrade = true;
            }
            out.fields.push(Field { name, value, line: line.to_vec() });
        }
        out.framing = match (length, encoding) {
            (Some(_), Some(_)) => return Err("both Content-Length and Transfer-Encoding"),
            (_, Some(e)) if !e.eq_ignore_ascii_case("chunked") || version == b"HTTP/1.0" => return Err("a Transfer-Encoding other than chunked"),
            (_, Some(_)) => Framing::Chunked,
            (n, None) => Framing::Length(n.unwrap_or(0)),
        };
        out.request_line = request_line;
        Ok(out)
    }

    /// Whether the request is for `domain` itself. A target that is a whole URL counts over the Host header, so one
    /// could name another site on a shared front end while Host names ours.
    fn is_for(&self, domain: &str) -> bool {
        self.target.starts_with('/') && self.host.as_deref().is_some_and(|h| same_host(h, domain))
    }
}

/// The size a chunk-size line gives, if it can be read only one way.
pub(crate) fn chunk_size(line: &[u8]) -> Option<u64> {
    let line = line.strip_suffix(b"\r\n")?;
    if line.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return None;
    }
    let size = std::str::from_utf8(line.split(|b| *b == b';').next()?).ok()?.trim_end_matches([' ', '\t']);
    if size.is_empty() || !size.bytes().all(|b| b.is_ascii_hexdigit()) { None } else { u64::from_str_radix(size, 16).ok() }
}

impl RequestRewriter {
    fn idle(&self) -> bool {
        matches!(&self.state, State::Head(b) if b.is_empty())
    }

    fn refuse(&mut self, why: &'static str) {
        self.refused = Some(why);
        self.state = State::Done;
    }

    /// What to send on for `input`. Check [`Self::refused`] after: once set, the connection must end.
    fn feed(&mut self, mut input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len() + 128);
        while !input.is_empty() {
            match &mut self.state {
                State::Done => return out,
                State::Raw => {
                    out.extend_from_slice(input);
                    input = &[];
                }
                State::Head(head) => {
                    head.extend_from_slice(input);
                    input = &[];
                    // Empty lines before a request are allowed, and dropped
                    while head.starts_with(b"\r\n") {
                        head.drain(..2);
                    }
                    if let Some(end) = find(head, b"\r\n\r\n") {
                        let rest = head.split_off(end + 4);
                        let head = std::mem::take(head);
                        match Head::parse(&head) {
                            Ok(head) => {
                                let (rewritten, next) = self.rewrite(head);
                                out.extend_from_slice(&rewritten);
                                self.state = next;
                            }
                            Err(why) => self.refuse(why),
                        }
                        // re-feed what followed the head under the new state
                        let mut more = self.feed(&rest);
                        out.append(&mut more);
                    } else if head.len() > MAX_HEAD {
                        // Not HTTP we understand: stop rewriting rather than buffer forever
                        out.append(head);
                        self.state = State::Raw;
                    }
                }
                State::Token { need, chunked, body, .. } => {
                    let mut left = Vec::new();
                    let whole = if *chunked {
                        body.extend_from_slice(input);
                        match oauth::dechunk(body) {
                            Ok(Some((b, taken))) => {
                                left = body.split_off(taken);
                                *body = b;
                                true
                            }
                            Ok(None) => false,
                            Err(why) => {
                                self.refuse(why);
                                return out;
                            }
                        }
                    } else {
                        let (ours, after) = input.split_at(input.len().min(*need - body.len()));
                        body.extend_from_slice(ours);
                        left.extend_from_slice(after);
                        body.len() == *need
                    };
                    input = &[];
                    if whole {
                        if self.behind {
                            self.refuse("a token request sent before the answer to the one ahead of it");
                            return out;
                        }
                        let State::Token { head, body, .. } = std::mem::replace(&mut self.state, State::Head(Vec::new())) else { unreachable!() };
                        out.append(&mut self.finish_token(head, body));
                        let mut more = self.feed(&left);
                        out.append(&mut more);
                    } else if body.len() > 2 * oauth::MAX_REQUEST {
                        self.refuse("a token request that's too large");
                    }
                }
                State::Body(n) => {
                    let take = (*n).min(input.len() as u64) as usize;
                    out.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    *n -= take as u64;
                    if *n == 0 {
                        self.state = State::Head(Vec::new());
                    }
                }
                State::ChunkSize(line) => {
                    let b = input[0];
                    input = &input[1..];
                    out.push(b);
                    line.push(b);
                    if b == b'\n' || line.len() > MAX_CHUNK_LINE {
                        match chunk_size(line) {
                            Some(0) => self.state = State::Trailers(Vec::new()),
                            Some(n) => self.state = State::ChunkData(n),
                            None => self.refuse("a malformed chunk size"),
                        }
                    }
                }
                State::ChunkData(n) => {
                    let take = (*n).min(input.len() as u64) as usize;
                    out.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    *n -= take as u64;
                    if *n == 0 {
                        self.state = State::ChunkEnd(Vec::new());
                    }
                }
                State::ChunkEnd(seen) => {
                    let b = input[0];
                    input = &input[1..];
                    out.push(b);
                    seen.push(b);
                    if !b"\r\n".starts_with(seen) {
                        self.refuse("a chunk longer than its size");
                    } else if seen.len() == 2 {
                        self.state = State::ChunkSize(Vec::new());
                    }
                }
                State::Trailers(line) => {
                    let b = input[0];
                    input = &input[1..];
                    out.push(b);
                    line.push(b);
                    if b == b'\n' || line.len() > MAX_HEAD {
                        match line.strip_suffix(b"\r\n") {
                            Some([]) => self.state = State::Head(Vec::new()),
                            Some(l) if !l.contains(&b'\r') => line.clear(),
                            _ => self.refuse("a malformed trailer"),
                        }
                    }
                }
            }
        }
        out
    }

    /// Answers the box itself: the sign-in its request needs is kept, but can't be read now. Sent on, the placeholder would
    /// be refused, and the agent would take itself for signed out.
    fn answer_unread(&mut self, why: &anyhow::Error) {
        let why = format!("{why:#}");
        self.answer = Some(oauth::withheld(&why));
        self.unread = Some(why);
        self.state = State::Done;
    }

    /// The sign-in whose access placeholder this request carries as its bearer token, and the real token for it. An error
    /// if that can't be read now.
    ///
    /// Only there, and only as the whole token: a placeholder in any other header would put the real token somewhere
    /// an error message could quote it back to the box.
    fn bearer(&self, head: &Head) -> Result<Option<(SignIn, String)>> {
        let wanted = || {
            let mut found = head.fields.iter().filter(|f| f.name.eq_ignore_ascii_case("authorization"));
            let value = found.next().filter(|_| found.next().is_none())?.value.as_str();
            let (scheme, token) = value.split_once(' ')?;
            self.proxy.sign_ins_at(&self.domain).find(|s| scheme.eq_ignore_ascii_case("bearer") && token.trim() == s.spec.sentinels.access_token)
        };
        let Some(sign_in) = wanted() else { return Ok(None) };
        let real = self.proxy.store.load(&sign_in.service)?.map(|t| t.access);
        // It becomes part of a header line
        Ok(real.filter(|r| r.bytes().all(|b| b.is_ascii_graphic())).map(|r| (sign_in.clone(), r)))
    }

    /// The head with its credential in place, and how the body that follows is framed.
    fn rewrite(&mut self, head: Head) -> (Vec<u8>, State) {
        let behind = std::mem::replace(&mut self.behind, true);
        // A credential belongs to `domain` only; a request that names another host on a shared front end gets none
        let ours = head.is_for(&self.domain);
        if ours && head.method == "POST" && self.proxy.token_endpoint(&self.domain).is_some_and(|s| head.target.split('?').next() == Some(&s.spec.token_endpoint.path)) {
            let (need, chunked) = match head.framing {
                Framing::Chunked => (0, true),
                Framing::Length(n) if n > oauth::MAX_REQUEST as u64 => {
                    self.refuse("a token request that's too large");
                    return (Vec::new(), State::Done);
                }
                Framing::Length(n) => (n as usize, false),
            };
            if chunked || need > 0 {
                self.behind = behind;
                return (Vec::new(), State::Token { head, need, chunked, body: Vec::new() });
            }
        }
        let rule = self.rule.clone().filter(|r| ours && self.proxy.grants.allows(&r.service, &r.domain));
        let bearer = match if ours { self.bearer(&head) } else { Ok(None) } {
            Ok(bearer) => bearer,
            Err(e) => {
                self.answer_unread(&e);
                return (Vec::new(), State::Done);
            }
        };
        // The agent chose the sign-in by sending its placeholder, so its service's key, or one in the same header, stays out
        let rule = rule.filter(|r| bearer.as_ref().is_none_or(|(s, _)| s.service != r.service && !r.header.eq_ignore_ascii_case("authorization")));
        let mut out = head.request_line.clone();
        out.extend_from_slice(b"\r\n");
        for f in &head.fields {
            if self.rule.as_ref().is_some_and(|r| f.name.eq_ignore_ascii_case(&r.header)) || (bearer.is_some() && f.name.eq_ignore_ascii_case("authorization")) {
                continue;
            }
            out.extend_from_slice(&f.line);
            out.extend_from_slice(b"\r\n");
        }
        if rule.is_none() && bearer.is_none() {
            self.withheld += 1;
        }
        if let Some(r) = rule {
            out.extend_from_slice(format!("{}: {}\r\n", r.header, r.value).as_bytes());
            self.used.push(Used { service: r.service, what: r.header });
        }
        if let Some((s, real)) = bearer {
            out.extend_from_slice(format!("Authorization: Bearer {real}\r\n").as_bytes());
            self.used.push(Used { service: s.service, what: "sign-in token".into() });
        }
        out.extend_from_slice(b"\r\n");
        let next = match head.framing {
            _ if head.upgrade => State::Raw,
            Framing::Chunked => State::ChunkSize(Vec::new()),
            Framing::Length(0) => State::Head(Vec::new()),
            Framing::Length(n) => State::Body(n),
        };
        (out, next)
    }

    /// A whole token request: sent on as it is, or with the real refresh token and its answer ours, or answered here.
    fn finish_token(&mut self, head: Head, body: Vec<u8>) -> Vec<u8> {
        // Held across reading the tokens and keeping the new ones
        let sign_in = self.proxy.token_endpoint(&self.domain).cloned();
        let lock = sign_in.as_ref().and_then(|s| self.proxy.store.lock(&s.service));
        let request = match &sign_in {
            None => TokenRequest::Pass,
            Some(s) => {
                let answered = self.proxy.answered.lock().unwrap().get(&s.service).is_some_and(|t| t.elapsed() < Duration::from_secs(60));
                match self.proxy.store.load(&s.service) {
                    Ok(held) => oauth::token_request(&s.spec, held.as_ref(), &body, answered),
                    // Any tokens will do to see whether it's a request we'd have a part in
                    Err(e) => {
                        if oauth::token_request(&s.spec, Some(&oauth::Tokens::default()), &body, answered) != TokenRequest::Pass {
                            self.answer_unread(&e);
                            return Vec::new();
                        }
                        TokenRequest::Pass
                    }
                }
            }
        };
        let (body, capture) = match (request, sign_in) {
            (TokenRequest::Answer(answer), Some(s)) => {
                self.proxy.answered.lock().unwrap().insert(s.service, Instant::now());
                self.answer = Some(answer);
                self.state = State::Done;
                return Vec::new();
            }
            (TokenRequest::Capture { body, refresh }, Some(sign_in)) => {
                if refresh {
                    self.proxy.answered.lock().unwrap().remove(&sign_in.service);
                    self.used.push(Used { service: sign_in.service.clone(), what: "refresh token".into() });
                }
                (body, Some(Capture { sign_in, refresh, since: Instant::now(), _lock: lock }))
            }
            _ => (body, None),
        };
        // Its answer must come back uncompressed, and be the connection's last
        let dropped: &[&str] = if capture.is_some() { &["content-length", "transfer-encoding", "accept-encoding", "connection", "expect"] } else { &["content-length", "transfer-encoding"] };
        let mut out = head.request_line;
        out.extend_from_slice(b"\r\n");
        for f in head.fields.iter().filter(|f| !dropped.iter().any(|d| f.name.eq_ignore_ascii_case(d))) {
            out.extend_from_slice(&f.line);
            out.extend_from_slice(b"\r\n");
        }
        if capture.is_some() {
            out.extend_from_slice(b"Accept-Encoding: identity\r\nConnection: close\r\n");
            self.state = State::Done;
        }
        out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        out.extend_from_slice(&body);
        self.behind = true;
        self.capture = capture;
        out
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

// ---- the box side ----

/// A root shell script that trusts elpis's CA in the box: written where Debian/Ubuntu/Alpine look, added to
/// the system bundle (update-ca-certificates, else appended), and kept at [`GUEST_CA_PATH`] for
/// `NODE_EXTRA_CA_CERTS`.
pub fn guest_setup_script(ca_pem: &str) -> String {
    let b64 = base64_encode(ca_pem.as_bytes());
    format!(
        "set -e; mkdir -p /usr/local/share/ca-certificates; \
         echo {b64} | base64 -d > {GUEST_CA_PATH}; \
         if command -v update-ca-certificates >/dev/null 2>&1; then update-ca-certificates >/dev/null 2>&1 || true; \
         elif [ -f /etc/ssl/certs/ca-certificates.crt ] && ! grep -q 'elpis' /etc/ssl/certs/ca-certificates.crt; then cat {GUEST_CA_PATH} >> /etc/ssl/certs/ca-certificates.crt; fi"
    )
}

/// Environment for the box's processes: proxy-managed key sentinels, and the CA for Node/Bun/Python/Go/curl.
pub fn guest_env(proxy: &CredProxy) -> Vec<String> {
    let mut env = proxy.env().to_vec();
    env.extend(proxy.mode_env());
    env.push(format!("NODE_EXTRA_CA_CERTS={GUEST_CA_PATH}"));
    env.push("REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt".into());
    env
}

/// The environment keys elpis manages in a spec, so a box without the proxy loses them again.
pub fn managed_env_keys(kit: Option<&Kit>) -> Vec<String> {
    let mut keys = vec!["NODE_EXTRA_CA_CERTS".to_owned(), "REQUESTS_CA_BUNDLE".to_owned()];
    if let Some(kit) = kit {
        keys.extend(kit.credentials.iter().filter_map(|c| c.api_key.as_ref()).filter(|k| k.proxy_managed && !k.name.is_empty()).map(|k| k.name.clone()));
        keys.extend(kit.credentials.iter().map(|c| mode_var(&c.service)));
    }
    keys
}

/// The variable the published kits' setup steps read to see how a service is signed in to: `apikey`, `oauth` or `none`.
pub fn mode_var(service: &str) -> String {
    let name: String = service.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect();
    format!("SBX_CRED_{name}_MODE")
}

pub(crate) fn base64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                s.push(T[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// Sets the box's proxy environment in its spec (`proxy`), or removes it (`None`), leaving the rest alone.
pub fn apply_env(config_path: &Path, work: &Path, proxy: Option<&CredProxy>) -> Result<()> {
    let kit = crate::credgrants::kit_of(work);
    let keys = managed_env_keys(kit.as_ref());
    let mut spec: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(config_path)?)?;
    let Some(env) = spec["process"]["env"].as_array_mut() else { return Ok(()) };
    let before = env.clone();
    env.retain(|e| e.as_str().and_then(|s| s.split_once('=')).is_none_or(|(k, _)| !keys.iter().any(|m| m == k)));
    let added = match proxy {
        Some(p) => guest_env(p),
        None => kit.iter().flat_map(|k| &k.credentials).map(|c| format!("{}=none", mode_var(&c.service))).collect(),
    };
    env.extend(added.into_iter().map(serde_json::Value::String));
    if *env != before {
        std::fs::write(config_path, serde_json::to_string_pretty(&spec)?)?;
    }
    Ok(())
}

/// Where elpis keeps its CA.
pub fn ca_dir() -> PathBuf {
    crate::session::debug_root().join("proxy")
}

#[cfg(test)]
mod tests {
    use super::*;
    use elpis_testdir::temp_dir;

    use crate::oauth::Tokens;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use crate::oauth::tests::{Locked, MapStore};

    fn sign_in() -> SignIn {
        let spec: OAuthSpec = serde_yaml::from_str("tokenEndpoint: {host: auth.example.com, path: /oauth/token}\nsentinels: {accessToken: AT-SENTINEL, refreshToken: RT-SENTINEL}\n").unwrap();
        SignIn { service: "svc".into(), spec, hosts: vec!["api.example.com".into()], token_host: "auth.example.com".into() }
    }

    fn holding(expires_in_ms: u64) -> Arc<MapStore> {
        let store = MapStore::default();
        store.save("svc", &Tokens { access: "real-at".into(), refresh: "real-rt".into(), expires_at: oauth::now_ms() + expires_in_ms, ..Default::default() }).unwrap();
        Arc::new(store)
    }

    fn tls(ca: &Ca) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let resolver = Arc::new(LeafResolver { ca: ca.clone_signer().unwrap(), cache: Mutex::default(), provider: provider.clone() });
        let server = ServerConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_cert_resolver(resolver);
        let mut roots = RootCertStore::empty();
        roots.add(rustls_pemfile_cert(&ca.cert_pem).unwrap()).unwrap();
        let client = ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth();
        (Arc::new(client), Arc::new(server))
    }

    /// A proxy for a box granted `example` and `svc`, trusting `internet`'s certificates.
    fn proxy(rules: Vec<Rule>, sign_ins: Vec<SignIn>, store: Arc<dyn TokenStore>, internet: Option<Arc<ClientConfig>>) -> Arc<CredProxy> {
        let dir = temp_dir("box");
        let ca = Ca::load_or_create(&dir).unwrap();
        let (client, server) = tls(&ca);
        let grants = Grants::load(&dir);
        grants.grant("example", &["api.example.com".into()]).unwrap();
        grants.grant("svc", &["api.example.com".into(), "auth.example.com".into()]).unwrap();
        Arc::new(CredProxy { rules, sign_ins, store, answered: Mutex::default(), modes: Vec::new(), unreadable: Vec::new(), env: Vec::new(), grants, ca, client: internet.unwrap_or(client), server, events: Default::default() })
    }

    fn keyed() -> RequestRewriter {
        proxy(vec![rule()], Vec::new(), Arc::new(MapStore::default()), None).rewriter("api.example.com")
    }

    fn rule() -> Rule {
        Rule { domain: "api.example.com".into(), header: "x-api-key".into(), value: "REAL".into(), service: "example".into() }
    }

    #[test]
    fn rewrites_heads_across_bodies_and_pipelining() {
        let mut r = keyed();
        let input = b"POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nX-Api-Key: proxy-managed\r\nContent-Length: 5\r\n\r\nhelloGET /two HTTP/1.1\r\nHost: API.example.com:443\r\n\r\n";
        // feed in awkward pieces
        let mut out = Vec::new();
        for piece in input.chunks(7) {
            out.extend(r.feed(piece));
        }
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("proxy-managed"), "{text}");
        assert_eq!(text.matches("x-api-key: REAL\r\n").count(), 2, "{text}");
        assert!(text.contains("\r\n\r\nhelloGET /two"), "{text}");
        assert!(r.idle());
    }

    #[test]
    fn a_request_for_another_host_gets_no_key() {
        let mut r = keyed();
        let input = b"GET / HTTP/1.1\r\nHost: tenant.other.test\r\nX-Api-Key: guess\r\n\r\nGET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let text = String::from_utf8(r.feed(input)).unwrap();
        assert_eq!(text.matches("x-api-key: REAL").count(), 1, "{text}");
        assert!(!text.contains("guess"), "{text}"); // the box's own value for that header is dropped either way
        assert!(text.starts_with("GET / HTTP/1.1\r\nHost: tenant.other.test\r\n\r\nGET"), "{text}");
        assert_eq!((r.used.len(), r.withheld), (1, 1));
        assert!(same_host("API.Example.com.", "api.example.com") && same_host("api.example.com:8443", "api.example.com"));
        assert!(!same_host("api.example.com.evil.test", "api.example.com") && !same_host("xapi.example.com", "api.example.com"));
    }

    #[test]
    fn a_grant_taken_away_stops_the_next_request_on_an_open_connection() {
        let p = proxy(vec![rule()], Vec::new(), Arc::new(MapStore::default()), None);
        let mut r = p.rewriter("api.example.com");
        let request = b"GET / HTTP/1.1\r\nHost: api.example.com\r\nX-Api-Key: proxy-managed\r\n\r\n";
        assert!(String::from_utf8(r.feed(request)).unwrap().contains("x-api-key: REAL"));
        p.grants.revoke("example").unwrap();
        let text = String::from_utf8(r.feed(request)).unwrap();
        assert!(text.starts_with("GET / HTTP/1.1") && !text.contains("REAL"), "{text}");
        assert_eq!((r.used.len(), r.withheld), (1, 1));
    }

    /// The box's side of a flow, as the network stack would drive it: what it reads leaves the queue.
    struct GuestPipe {
        link: crate::netstack::Link,
        left: Vec<u8>,
    }

    impl Read for GuestPipe {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.left.is_empty() {
                let Ok(data) = self.link.from_real.recv_timeout(Duration::from_secs(10)) else { return Ok(0) };
                self.link.queued.fetch_sub(data.len(), Ordering::SeqCst);
                self.left = data;
            }
            let n = buf.len().min(self.left.len());
            buf[..n].copy_from_slice(&self.left[..n]);
            self.left.drain(..n);
            Ok(n)
        }
    }

    impl Write for GuestPipe {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.link.to_real.as_ref().unwrap().send(buf.to_vec()).map_err(|_| ErrorKind::BrokenPipe)?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_box_that_stops_reading_cannot_make_the_proxy_buffer_the_download() {
        let (client, server) = tls(&Ca::load_or_create(&temp_dir("internet")).unwrap());

        // An API that answers with an endless body
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let real = listener.local_addr().unwrap();
        let api = server.clone();
        std::thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            let mut tls = rustls::StreamOwned::new(ServerConnection::new(api).unwrap(), sock);
            let mut head = [0u8; 1024];
            let _ = tls.read(&mut head);
            while tls.write_all(&[b'x'; 16 * 1024]).is_ok() {}
        });

        let proxy = proxy(vec![rule()], Vec::new(), Arc::new(MapStore::default()), Some(client));
        let (mut guest, queued, done) = connect(&proxy, real, &["api.example.com"], "api.example.com", tls(&proxy.ca).0);
        guest.write_all(b"GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n").unwrap();
        let mut buf = vec![0u8; 16 * 1024];
        assert!(guest.read(&mut buf).unwrap() > 0, "control: the download reaches the box");

        // Not reading: the queue fills to its limit and stays there
        let limit = crate::netstack::DOWNLOAD_QUEUE;
        let start = std::time::Instant::now();
        while queued.load(Ordering::SeqCst) < limit && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(500));
        let held = queued.load(Ordering::SeqCst);
        assert!((limit..limit + 256 * 1024).contains(&held), "{held} bytes queued; the limit is {limit}");

        // Reading again: more than was queued arrives, so the download resumed
        let mut got = 0;
        while got < 3 * limit {
            let n = guest.read(&mut buf).unwrap();
            assert!(n > 0, "the download ended after {got} bytes");
            got += n;
        }

        // The box goes away: the worker ends rather than waiting for a reader
        drop(guest);
        let start = std::time::Instant::now();
        while !done.load(Ordering::SeqCst) && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(done.load(Ordering::SeqCst), "the worker is still running");
    }

    #[test]
    fn a_box_that_has_finished_sending_still_gets_a_slow_answer() {
        let (client, server) = tls(&Ca::load_or_create(&temp_dir("internet")).unwrap());
        for polite in [true, false] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let (real, api) = (listener.local_addr().unwrap(), server.clone());
            std::thread::spawn(move || {
                let mut tls = rustls::StreamOwned::new(ServerConnection::new(api).unwrap(), listener.accept().unwrap().0);
                let mut head = [0u8; 1024];
                let n = tls.read(&mut head).unwrap();
                std::thread::sleep(Duration::from_millis(300));
                let keyed = String::from_utf8_lossy(&head[..n]).contains("REAL");
                tls.write_all(format!("HTTP/1.1 200 OK\r\n\r\nkeyed: {keyed}").as_bytes()).unwrap();
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
            let proxy = proxy(vec![rule()], Vec::new(), Arc::new(MapStore::default()), Some(client.clone()));
            let (mut guest, ..) = connect(&proxy, real, &["api.example.com"], "api.example.com", tls(&proxy.ca).0);
            guest.write_all(b"GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n").unwrap();
            if polite {
                guest.conn.send_close_notify();
                guest.flush().unwrap();
            }
            guest.sock.link.to_real = None;
            let mut out = Vec::new();
            let _ = guest.read_to_end(&mut out);
            assert!(out.ends_with(b"keyed: true"), "polite: {polite}: {}", String::from_utf8_lossy(&out));
        }
    }

    type Guest = rustls::StreamOwned<ClientConnection, GuestPipe>;

    /// A TLS connection from the box to `real`, which it resolved under `names`, asking for `name` and trusting `trust`.
    fn connect(proxy: &Arc<CredProxy>, real: SocketAddr, names: &[&str], name: &str, trust: Arc<ClientConfig>) -> (Guest, Arc<AtomicUsize>, Arc<AtomicBool>) {
        let (link, guest) = crate::netstack::Connections::default().link();
        let (done, queued) = (link.done.clone(), link.queued.clone());
        let (p, names) = (proxy.clone(), names.iter().map(|n| (*n).to_owned()).collect());
        std::thread::spawn(move || p.intercept(real, names, guest, Log::new(|_| {})));
        let pipe = GuestPipe { link, left: Vec::new() };
        (rustls::StreamOwned::new(ClientConnection::new(trust, ServerName::try_from(name.to_owned()).unwrap()).unwrap(), pipe), queued, done)
    }

    /// Everything the box reads back for `request`.
    fn ask(proxy: &Arc<CredProxy>, real: SocketAddr, name: &str, trust: Arc<ClientConfig>, request: &str) -> String {
        let (mut guest, ..) = connect(proxy, real, &["api.example.com", "auth.example.com"], name, trust);
        guest.write_all(request.as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = guest.read_to_end(&mut out);
        String::from_utf8(out).unwrap()
    }

    fn post(host: &str, body: &str) -> String {
        format!("POST /oauth/token HTTP/1.1\r\nHost: {host}\r\nAccept-Encoding: gzip\r\nContent-Length: {}\r\n\r\n{body}", body.len())
    }

    /// One address serving every name, as providers' do: a sign-in or refresh gets numbered tokens (dressed up as
    /// `dress` says), anything else is told the name it asked for and the request it sent.
    fn internet(server: Arc<ServerConfig>, dress: fn(String) -> String) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (real, seen) = (listener.local_addr().unwrap(), Arc::new(Mutex::new(Vec::new())));
        let log = seen.clone();
        std::thread::spawn(move || {
            for sock in listener.incoming().flatten() {
                let (server, log) = (server.clone(), log.clone());
                std::thread::spawn(move || {
                    let mut tls = rustls::StreamOwned::new(ServerConnection::new(server).unwrap(), sock);
                    let (mut request, mut buf) = (Vec::new(), [0u8; 4096]);
                    while !String::from_utf8_lossy(&request).split_once("\r\n\r\n").is_some_and(|(h, b)| {
                        b.len() >= h.lines().find_map(|l| l.strip_prefix("Content-Length: ")).map_or(0, |n| n.parse().unwrap())
                    }) {
                        match tls.read(&mut buf) {
                            Ok(n) if n > 0 => request.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    }
                    let request = String::from_utf8(request).unwrap();
                    let n = {
                        let mut log = log.lock().unwrap();
                        log.push(request.clone());
                        log.len()
                    };
                    if request.starts_with("GET /slow") {
                        std::thread::sleep(Duration::from_millis(500));
                    }
                    let answer = if request.starts_with("POST /oauth/token") {
                        dress(format!(r#"{{"access_token":"real-at-{n}","refresh_token":"real-rt-{n}","expires_in":60}}"#))
                    } else {
                        let body = format!("{} got: {request}", tls.conn.server_name().unwrap_or("?"));
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    };
                    let _ = tls.write_all(answer.as_bytes());
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                });
            }
        });
        (real, seen)
    }

    fn plain(body: String) -> String {
        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len())
    }

    #[test]
    fn a_sign_in_made_in_the_box_is_kept_used_and_refreshed_on_the_host() {
        let (client, server) = tls(&Ca::load_or_create(&temp_dir("internet")).unwrap());
        let (real, seen) = internet(server, plain);
        let store = Arc::new(MapStore::default());
        let p = proxy(Vec::new(), vec![sign_in()], store.clone(), Some(client));
        let trust = tls(&p.ca).0;
        let mut box_saw = String::new();

        // Signing in: both names are at the one address, and the box asks for the token endpoint
        let out = ask(&p, real, "auth.example.com", trust.clone(), &post("auth.example.com", "grant_type=authorization_code&code=xyz"));
        assert!(out.starts_with("HTTP/1.1 200") && out.contains("AT-SENTINEL") && out.contains("RT-SENTINEL"), "{out}");
        assert_eq!(store.load("svc").unwrap().unwrap().access, "real-at-1");
        box_saw += &out;

        // Using it, on the other name
        let out = ask(&p, real, "api.example.com", trust.clone(), "GET /me HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer AT-SENTINEL\r\n\r\n");
        assert!(out.contains("api.example.com got: GET /me") && seen.lock().unwrap()[1].contains("Authorization: Bearer real-at-1\r\n"), "{out}");

        // Refreshing: the token has a minute left, so the provider is asked, with the real refresh token
        let refresh = post("auth.example.com", r#"{"grant_type":"refresh_token","refresh_token":"RT-SENTINEL"}"#);
        let out = ask(&p, real, "auth.example.com", trust.clone(), &refresh);
        box_saw += &out;
        let sent = seen.lock().unwrap()[2].clone();
        assert!(sent.contains("real-rt-1") && sent.contains("Accept-Encoding: identity") && !sent.contains("gzip"), "{sent}");
        assert_eq!(store.load("svc").unwrap().unwrap().refresh, "real-rt-3");

        // Fresh again (another box did it): answered here
        store.save("svc", &Tokens { expires_at: oauth::now_ms() + 3_600_000, ..store.load("svc").unwrap().unwrap() }).unwrap();
        let out = ask(&p, real, "auth.example.com", trust.clone(), &refresh);
        assert!(out.contains("AT-SENTINEL") && seen.lock().unwrap().len() == 3, "{out}");
        box_saw += &out;
        assert!(!box_saw.contains("real-"), "the box was given a real token: {box_saw}");

        // Taken away: no token, and a sign-in is the box's own again
        p.grants.revoke("svc").unwrap();
        assert!(!p.intercepts("api.example.com") && !p.intercepts("auth.example.com"));
        let mut open = p.rewriter("api.example.com");
        let sent = String::from_utf8(open.feed(b"GET / HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer AT-SENTINEL\r\n\r\n")).unwrap();
        assert!(!sent.contains("real-"), "{sent}");
    }

    #[test]
    fn a_locked_keyring_is_not_taken_for_a_missing_sign_in() {
        let (client, server) = tls(&Ca::load_or_create(&temp_dir("internet")).unwrap());
        let (real, seen) = internet(server, plain);
        let p = proxy(Vec::new(), vec![sign_in()], Arc::new(Locked), Some(client));
        let trust = tls(&p.ca).0;
        // Sent on, each would fail in a way that means "signed out" to the agent, or use up the code of a new sign-in
        for (host, request) in [
            ("api.example.com", "GET /me HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer AT-SENTINEL\r\n\r\n".to_owned()),
            ("auth.example.com", post("auth.example.com", "grant_type=refresh_token&refresh_token=RT-SENTINEL")),
            ("auth.example.com", post("auth.example.com", "grant_type=authorization_code&code=xyz")),
        ] {
            let out = ask(&p, real, host, trust.clone(), &request);
            assert!(out.starts_with("HTTP/1.1 502") && out.contains("keyring is locked") && seen.lock().unwrap().is_empty(), "{request}: {out}");
        }
        // What doesn't need the sign-in still works
        let out = ask(&p, real, "api.example.com", trust.clone(), "GET /public HTTP/1.1\r\nHost: api.example.com\r\n\r\n");
        assert!(out.contains("got: GET /public"), "{out}");
        ask(&p, real, "auth.example.com", trust, &post("auth.example.com", "grant_type=refresh_token&refresh_token=the-boxes-own"));
        assert!(seen.lock().unwrap()[1].contains("the-boxes-own"));
    }

    #[test]
    fn boxes_starting_together_get_one_ca() {
        let dir = temp_dir("one-ca");
        let made: Vec<_> = (0..16).map(|_| dir.clone()).map(|d| std::thread::spawn(move || Ca::load_or_create(&d).unwrap())).collect();
        let made: Vec<Ca> = made.into_iter().map(|t| t.join().unwrap()).collect();
        assert!(made.iter().all(|c| c.cert_pem == made[0].cert_pem && c.key_pem == made[0].key_pem && c.clone_signer().is_ok()));
    }

    #[test]
    fn a_box_that_leaves_mid_refresh_does_not_lose_the_new_tokens() {
        let (client, server) = tls(&Ca::load_or_create(&temp_dir("internet")).unwrap());
        let (real, _) = internet(server, |b| {
            std::thread::sleep(Duration::from_millis(300));
            plain(b)
        });
        for polite in [true, false] {
            let store = holding(60_000);
            let p = proxy(Vec::new(), vec![sign_in()], store.clone(), Some(client.clone()));
            let (mut guest, _, done) = connect(&p, real, &["auth.example.com"], "auth.example.com", tls(&p.ca).0);
            guest.write_all(post("auth.example.com", "grant_type=refresh_token&refresh_token=RT-SENTINEL").as_bytes()).unwrap();
            if polite {
                guest.conn.send_close_notify();
                guest.flush().unwrap();
            }
            drop(guest);
            let start = Instant::now();
            while !done.load(Ordering::SeqCst) && start.elapsed() < Duration::from_secs(10) {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(store.load("svc").unwrap().unwrap().refresh.starts_with("real-rt-"), "polite: {polite}");
        }
    }

    #[test]
    fn an_earlier_answer_is_not_taken_for_a_sign_ins() {
        let (client, server) = tls(&Ca::load_or_create(&temp_dir("internet")).unwrap());
        let (real, seen) = internet(server, plain);
        let refresh = post("auth.example.com", "grant_type=refresh_token&refresh_token=RT-SENTINEL");
        let first = "GET /echo HTTP/1.1\r\nHost: auth.example.com\r\n\r\n";
        // Together: refused before the refresh token goes anywhere
        let mut r = proxy(Vec::new(), vec![sign_in()], holding(60_000), None).rewriter("auth.example.com");
        let out = String::from_utf8(r.feed(format!("{first}{refresh}").as_bytes())).unwrap();
        assert!(r.refused.is_some() && r.capture.is_none() && !out.contains("real-"), "{out}");
        // One after the other: the refresh gets a connection of its own, though the first answer is still unread
        let store = holding(60_000);
        let p = proxy(Vec::new(), vec![sign_in()], store.clone(), Some(client));
        let (mut guest, ..) = connect(&p, real, &["auth.example.com"], "auth.example.com", tls(&p.ca).0);
        guest.write_all(b"GET /slow HTTP/1.1\r\nHost: auth.example.com\r\n\r\n").unwrap();
        while seen.lock().unwrap().is_empty() {
            std::thread::sleep(Duration::from_millis(10));
        }
        guest.write_all(refresh.as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = guest.read_to_end(&mut out);
        let out = String::from_utf8(out).unwrap();
        assert_eq!(store.load("svc").unwrap().unwrap().access, "real-at-2");
        assert!(out.contains("AT-SENTINEL") && !out.contains("real-") && !out.contains("/slow"), "{out}");
    }

    #[test]
    fn an_answer_the_proxy_cannot_read_never_reaches_the_box() {
        let (client, server) = tls(&Ca::load_or_create(&temp_dir("internet")).unwrap());
        for dress in [(|b| plain(b).replace("Content-Type", "Content-Encoding: br\r\nContent-Type")) as fn(String) -> String, |b| plain(format!("<{b}>")), |b| b] {
            let (real, seen) = internet(server.clone(), dress);
            let p = proxy(Vec::new(), vec![sign_in()], Arc::new(MapStore::default()), Some(client.clone()));
            let out = ask(&p, real, "auth.example.com", tls(&p.ca).0, &post("auth.example.com", "grant_type=authorization_code&code=xyz"));
            assert_eq!(seen.lock().unwrap().len(), 1);
            assert!(out.starts_with("HTTP/1.1 502") && !out.contains("real-"), "{out}");
        }
    }

    #[test]
    fn another_name_at_a_shared_address_is_relayed_untouched() {
        let internet_ca = Ca::load_or_create(&temp_dir("internet")).unwrap();
        let (client, server) = tls(&internet_ca);
        let (real, seen) = internet(server, plain);
        let p = proxy(vec![rule()], vec![sign_in()], holding(3_600_000), Some(client.clone()));
        let request = "GET / HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer AT-SENTINEL\r\n\r\n";
        // The box checks the site's own certificate, so this only works if the proxy isn't in between
        let out = ask(&p, real, "www.example.com", client, request);
        assert!(out.contains("www.example.com got: GET /"), "{out}");
        let sent = seen.lock().unwrap()[0].clone();
        assert!(sent.contains("Bearer AT-SENTINEL") && !sent.to_lowercase().contains("real"), "{sent}");
    }

    #[test]
    fn the_token_goes_only_where_the_agent_puts_its_bearer_token() {
        let p = proxy(vec![rule()], vec![sign_in()], holding(3_600_000), None);
        let sent = |host: &str, fields: &str| {
            let (out, why) = p.rewritten(host, format!("GET / HTTP/1.1\r\nHost: {host}\r\n{fields}\r\n").as_bytes()).unwrap();
            assert!(why.is_none());
            String::from_utf8(out).unwrap()
        };
        let out = sent("api.example.com", "Authorization: bearer AT-SENTINEL\r\n");
        assert!(out.contains("Authorization: Bearer real-at\r\n") && !out.contains("AT-SENTINEL"), "{out}");
        for fields in ["X-Beta: AT-SENTINEL\r\n", "X-Beta: Bearer AT-SENTINEL\r\n", "Authorization: Bearer AT-SENTINELx\r\n", "Authorization: Basic AT-SENTINEL\r\n", "Authorization: Bearer a\r\nAuthorization: Bearer AT-SENTINEL\r\n", "Authorization: Bearer RT-SENTINEL\r\n"] {
            let out = sent("api.example.com", fields);
            assert!(!out.contains("real-"), "{fields:?}: {out}");
        }
        // Nor to the token endpoint's own host, which isn't where it's used
        assert!(!sent("auth.example.com", "Authorization: Bearer AT-SENTINEL\r\n").contains("real-"));
    }

    #[test]
    fn a_key_and_a_sign_in_for_one_service_do_not_mix() {
        let key = Rule { service: "svc".into(), ..rule() };
        let p = proxy(vec![key], vec![sign_in()], holding(3_600_000), None);
        let sent = |fields: &str| String::from_utf8(p.rewritten("api.example.com", format!("GET / HTTP/1.1\r\nHost: api.example.com\r\n{fields}\r\n").as_bytes()).unwrap().0).unwrap();
        let out = sent("X-Api-Key: proxy-managed\r\n");
        assert!(out.contains("x-api-key: REAL") && !out.contains("real-at"), "{out}");
        let out = sent("X-Api-Key: proxy-managed\r\nAuthorization: Bearer AT-SENTINEL\r\n");
        assert!(out.contains("Bearer real-at") && !out.to_lowercase().contains("x-api-key"), "{out}");
    }

    #[test]
    fn token_requests_arrive_in_pieces_chunked_or_followed_by_another() {
        let body = r#"{"grant_type":"refresh_token","refresh_token":"RT-SENTINEL"}"#;
        let plain = post("auth.example.com", body);
        let (a, b) = body.split_at(10);
        let chunked = format!("POST /oauth/token?x=1 HTTP/1.1\r\nHost: auth.example.com\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n", a.len(), b.len());
        for request in [plain, chunked] {
            for size in [1, 50, 4096] {
                let mut r = proxy(Vec::new(), vec![sign_in()], holding(60_000), None).rewriter("auth.example.com");
                let request = format!("{request}GET /after HTTP/1.1\r\nHost: auth.example.com\r\n\r\n");
                let out: Vec<u8> = request.as_bytes().chunks(size).flat_map(|c| r.feed(c)).collect();
                let out = String::from_utf8(out).unwrap();
                let sent = body.replace("RT-SENTINEL", "real-rt");
                assert!(out.ends_with(&format!("Content-Length: {}\r\n\r\n{sent}", sent.len())) && r.capture.is_some() && r.refused.is_none(), "{out}");
            }
        }
        // Another kind of request is sent on as it is, and the connection goes on
        let mut r = proxy(Vec::new(), vec![sign_in()], holding(60_000), None).rewriter("auth.example.com");
        let own = post("auth.example.com", "grant_type=refresh_token&refresh_token=the-boxs-own");
        let out = String::from_utf8(r.feed(format!("{own}GET /after HTTP/1.1\r\nHost: auth.example.com\r\n\r\n").as_bytes())).unwrap();
        assert!(out.contains("the-boxs-own") && out.contains("Accept-Encoding: gzip") && out.contains("GET /after") && r.capture.is_none() && r.idle(), "{out}");
        // One that never ends isn't held forever
        let mut r = proxy(Vec::new(), vec![sign_in()], holding(60_000), None).rewriter("auth.example.com");
        r.feed(b"POST /oauth/token HTTP/1.1\r\nHost: auth.example.com\r\nTransfer-Encoding: chunked\r\n\r\nffff\r\n");
        for _ in 0..200 {
            r.feed(&[b'x'; 1024]);
        }
        assert!(r.refused.is_some());
    }

    #[test]
    fn sign_ins_from_a_kit() {
        let kit: Kit = serde_yaml::from_str(
            "credentials:\n- service: svc\n  apiKey:\n    name: SVC_KEY\n    inject:\n    - {domain: api.example.com, header: x-api-key, format: \"%s\"}\n  oauth:\n    tokenEndpoint: {host: auth.example.com, path: /oauth/token}\n    resourceHosts: [app.example.com]\n    sentinels: {accessToken: AT-SENTINEL, refreshToken: RT-SENTINEL}\n    credentialFile: {path: ~/.svc.json, template: '{\"a\":\"{{.AccessToken}}\"}'}\n",
        )
        .unwrap();
        let dir = temp_dir("kit");
        let grants = Grants::load(&dir);
        let all = ["api.example.com", "app.example.com", "auth.example.com"].map(str::to_owned);
        grants.grant("svc", &all).unwrap();
        let of = |key: Option<&str>, store: Arc<dyn TokenStore>| CredProxy::for_kit(&kit, grants.clone(), |_| key.map(str::to_owned), store).unwrap();
        let p = of(None, holding(3_600_000)).unwrap();
        assert!(all.iter().all(|h| p.intercepts(h)) && p.intercepts("API.example.com.") && !p.intercepts("example.com"));
        assert_eq!(p.sign_in_files(), [("svc".into(), "~/.svc.json".into(), r#"{"a":"AT-SENTINEL"}"#.into())]);
        assert_eq!((p.mode_env(), p.services()), (vec!["SBX_CRED_SVC_MODE=oauth".to_owned()], vec!["svc sign-in".to_owned()]));
        // An API key wins
        let p = of(Some("key"), holding(3_600_000)).unwrap();
        assert!(p.sign_in_files().is_empty() && p.mode_env() == ["SBX_CRED_SVC_MODE=apikey"]);
        // Not signed in yet: the token endpoint is still watched
        let p = of(None, Arc::new(MapStore::default())).unwrap();
        assert!(p.sign_in_files().is_empty() && p.intercepts("auth.example.com") && p.mode_env() == ["SBX_CRED_SVC_MODE=none"]);
        // Signed in, but the keyring is locked: said, rather than taken for not signed in, and the endpoint is still watched
        let p = of(None, Arc::new(Locked)).unwrap();
        assert!(p.sign_in_files().is_empty() && p.intercepts("auth.example.com") && p.mode_env() == ["SBX_CRED_SVC_MODE=none"]);
        assert!(p.unreadable().len() == 1 && p.unreadable()[0].contains("keyring is locked"), "{:?}", p.unreadable());
        // An API key doesn't need the sign-in
        assert!(of(Some("key"), Arc::new(Locked)).unwrap().unreadable().is_empty());
        // Keys that can't be read are said too, and the sign-in still goes through the proxy
        let locked = |_: &str| -> Result<Option<String>> { bail!("no keyring") };
        let p = CredProxy::reading(&kit, grants.clone(), locked, Arc::new(Locked)).unwrap().unwrap();
        assert!(p.intercepts("auth.example.com") && p.unreadable().len() == 2 && p.unreadable()[0].contains("no keyring"), "{:?}", p.unreadable());
        // A grant from before the kit had a sign-in covers only the key's host
        grants.grant("svc", &all[..1]).unwrap();
        assert!(of(None, holding(3_600_000)).is_none());
        assert!(CredProxy::reading(&kit, grants, locked, Arc::new(Locked)).is_err(), "with no sign-in there is nothing to keep it on for");
    }

    #[test]
    fn chunked_bodies() {
        let input = b"POST / HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n5;x=1\r\nhello\r\n0\r\nX-Sum: 1\r\n\r\nGET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        for size in [1, 7, input.len()] {
            let mut r = keyed();
            let text: String = input.chunks(size).map(|c| String::from_utf8(r.feed(c)).unwrap()).collect();
            assert_eq!(text.matches("x-api-key: REAL").count(), 2, "{text}");
            assert!(r.idle() && r.refused.is_none() && text.contains("5;x=1\r\nhello\r\n0\r\nX-Sum: 1\r\n\r\nGET"), "{text}");
        }
    }

    #[test]
    fn a_head_passes_as_it_was_apart_from_the_key() {
        let mut r = keyed();
        let out = r.feed(b"\r\nPUT /a?b=c HTTP/1.1\r\nHost:api.example.com\r\nX-Bytes: caf\xe9 \t\r\nX-Empty:\r\nContent-Length: 2\r\n\r\nok");
        assert_eq!(out, b"PUT /a?b=c HTTP/1.1\r\nHost:api.example.com\r\nX-Bytes: caf\xe9 \t\r\nX-Empty:\r\nContent-Length: 2\r\nx-api-key: REAL\r\n\r\nok");
        assert!(r.idle());
    }

    #[test]
    fn base64_round_trip() {
        for s in ["", "a", "ab", "abc", "abcd", "-----BEGIN CERTIFICATE-----\nxyz\n"] {
            assert_eq!(base64_decode(&base64_encode(s.as_bytes())).unwrap(), s.as_bytes());
        }
    }

    #[test]
    fn rules_from_a_kit() {
        let kit: Kit = serde_yaml::from_str(
            "credentials:\n- service: anthropic\n  apiKey:\n    name: ANTHROPIC_API_KEY\n    proxyManaged: true\n    inject:\n    - domain: api.anthropic.com\n      header: x-api-key\n      format: \"%s\"\n- service: github\n  apiKey:\n    name: \"\"\n    inject:\n    - domain: api.github.com\n      header: Authorization\n      format: Bearer %s\n",
        )
        .unwrap();
        let secret = |s: &str| (s == "github").then(|| "ghp_x".to_owned());
        let rules: Vec<Rule> = kit
            .credentials
            .iter()
            .filter_map(|c| c.api_key.as_ref().map(|k| (c, k)))
            .filter(|(c, _)| secret(&c.service).is_some())
            .flat_map(|(c, k)| k.inject.iter().map(move |i| (c.service.clone(), i.clone())))
            .map(|(service, i)| Rule { domain: i.domain, header: i.header, value: i.format.replacen("%s", "ghp_x", 1), service })
            .collect();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].value, "Bearer ghp_x");
    }
}
