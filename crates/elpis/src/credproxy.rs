//! The credential proxy, like sbx's: API keys stay on the host (see [`crate::secrets`]) and are added to a box's
//! HTTPS requests on the way out, so the agent inside only ever holds the sentinel `proxy-managed`.
//!
//! What to inject comes from the box's kit: each credential's `apiKey.inject` rules say "on requests to
//! DOMAIN, set HEADER to FORMAT with %s = the key". A TCP flow to port 443 of such a domain (named by the box's
//! own DNS lookups) gets an intercepting worker instead of a plain relay:
//!
//! ```text
//! box ──TLS (cert for the host, signed by elpis's CA)──► proxy ──TLS (verified, public roots)──► the API
//!                                     request heads rewritten: HEADER: FORMAT(key)
//! ```
//!
//! The box trusts elpis's CA because the engine installs it there at start ([`guest_setup_script`]). Only
//! HTTP/1.1 is offered to the box, so every request head can be read and rewritten; responses pass through
//! as they are.

use crate::kits::{Kit, OAuthSpec};
use crate::oauth::{self, TokenRequest, TokenStore};
use crate::log::{Color, Log};
use anyhow::{Context, Result, bail};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use std::collections::{HashMap, HashSet};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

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

/// A kit credential's subscription sign-in: where its tokens are used and swapped.
#[derive(Clone, Debug)]
pub struct OAuthRule {
    pub service: String,
    pub spec: OAuthSpec,
    /// Where a request header carrying the access sentinel gets the real token (lowercase)
    hosts: Vec<String>,
}

pub struct CredProxy {
    rules: Vec<Rule>,
    oauth: Vec<OAuthRule>,
    /// Services with an API key stored: those are in API-key mode, so their sign-in file isn't written
    api_services: HashSet<String>,
    store: Arc<dyn TokenStore>,
    /// `NAME=proxy-managed` for the kit's proxy-managed key variables that have a secret
    env: Vec<String>,
    ca: Ca,
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
}

impl std::fmt::Debug for CredProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredProxy").field("services", &self.services()).finish()
    }
}

impl CredProxy {
    /// The proxy for a box made from a kit, if any of the kit's credentials has a secret stored.
    pub fn for_box(work: &Path) -> Result<Option<Arc<CredProxy>>> {
        let Some(kit) = crate::boxfile::BoxFile::load(work).and_then(|b| b.kit).and_then(|k: String| crate::kits::cached(k.as_str())) else {
            return Ok(None);
        };
        Self::for_kit(&kit, crate::secrets::get, Arc::new(oauth::CredentialStore))
    }

    /// The rules of `kit` for which `secret` has a value, and its sign-in blocks (always: a sign-in made in the
    /// box is captured even when nothing is stored yet).
    pub fn for_kit(kit: &Kit, secret: impl Fn(&str) -> Option<String>, store: Arc<dyn TokenStore>) -> Result<Option<Arc<CredProxy>>> {
        let (mut rules, mut env, mut oauth_rules, mut api_services) = (Vec::new(), Vec::new(), Vec::new(), HashSet::new());
        for c in &kit.credentials {
            if let Some(spec) = c.oauth.as_ref().filter(|s| oauth::check(s).is_ok()) {
                let mut hosts: Vec<String> = spec.resource_hosts.iter().map(|h| h.to_ascii_lowercase()).collect();
                hosts.extend(c.api_key.iter().flat_map(|k| k.inject.iter()).map(|i| i.domain.to_ascii_lowercase()));
                hosts.retain(|h| !h.is_empty());
                hosts.sort();
                hosts.dedup();
                oauth_rules.push(OAuthRule { service: c.service.clone(), spec: spec.clone(), hosts });
            }
            let Some(key) = &c.api_key else { continue };
            if key.inject.is_empty() {
                continue;
            }
            let Some(value) = secret(&c.service) else { continue };
            api_services.insert(c.service.clone());
            for i in &key.inject {
                if i.domain.is_empty() || i.header.is_empty() {
                    continue;
                }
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
        if rules.is_empty() && oauth_rules.is_empty() {
            return Ok(None);
        }
        // Each credential's mode, for kits whose setup branches on it: apikey wins, then a kept sign-in
        for c in &kit.credentials {
            let mode = if api_services.contains(&c.service) {
                "apikey"
            } else if c.oauth.is_some() && store.load(&c.service).is_some() {
                "oauth"
            } else {
                "none"
            };
            env.push(format!("{}={mode}", mode_var(&c.service)));
        }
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
        Ok(Some(Arc::new(CredProxy { rules, oauth: oauth_rules, api_services, store, env, ca, client: Arc::new(client), server: Arc::new(server) })))
    }

    /// The rule for a host the box connects to (exact name match, case-insensitive).
    pub fn rule_for(&self, host: &str) -> Option<&Rule> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.rules.iter().find(|r| r.domain == host)
    }

    /// Whether the proxy takes HTTPS flows to `host`: an API key goes there, or a sign-in is used or made there.
    pub fn intercepts(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.rule_for(&host).is_some() || self.oauth.iter().any(|o| o.spec.token_endpoint.host.eq_ignore_ascii_case(&host) || o.hosts.contains(&host))
    }

    pub fn services(&self) -> Vec<String> {
        let mut s: Vec<String> = self.rules.iter().map(|r| r.service.clone()).collect();
        s.dedup();
        s.extend(self.oauth.iter().map(|o| format!("{} sign-in", o.service)));
        s
    }

    /// The kits' credential files to write into the box at start, for services signed in on the host and
    /// without an API key: (service, path, content). Paths may start with `~/` (the box user's home).
    pub fn sign_in_files(&self) -> Vec<(String, String, String)> {
        self.oauth
            .iter()
            .filter(|o| !self.api_services.contains(&o.service))
            .filter_map(|o| {
                let tokens = self.store.load(&o.service)?;
                let (path, content) = oauth::credential_file(&o.spec, &tokens)?;
                Some((o.service.clone(), path, content))
            })
            .collect()
    }

    /// `NAME=proxy-managed` for each proxy-managed key variable, for the box's environment.
    pub fn env(&self) -> &[String] {
        &self.env
    }

    pub fn ca_pem(&self) -> &str {
        &self.ca.cert_pem
    }

    /// Takes over a flow from the box to `host` (at `real`): TLS in from the box, TLS out to the host, request
    /// heads rewritten in between. Runs until either side is done.
    pub fn intercept(
        self: Arc<Self>,
        real: SocketAddr,
        host: String,
        from_guest: Receiver<Vec<u8>>,
        to_guest: Sender<Vec<u8>>,
        done: Arc<AtomicBool>,
        log: Log,
    ) {
        if let Err(e) = self.run(real, &host, from_guest, &to_guest, &log) {
            log.line("proxy", Color::Yellow, &format!("{host}: {e:#}"));
        }
        done.store(true, Ordering::SeqCst);
    }

    fn run(&self, real: SocketAddr, host: &str, from_guest: Receiver<Vec<u8>>, to_guest: &Sender<Vec<u8>>, log: &Log) -> Result<()> {
        let rule = self.rule_for(host).cloned();
        let swaps: Vec<OAuthRule> =
            self.oauth.iter().filter(|o| o.hosts.iter().any(|h| h == host) || o.spec.token_endpoint.host.eq_ignore_ascii_case(host)).cloned().collect();
        let token = self.oauth.iter().find(|o| o.spec.token_endpoint.host.eq_ignore_ascii_case(host)).cloned();
        let mut upstream = TcpStream::connect_timeout(&real, Duration::from_secs(10)).context("connecting")?;
        upstream.set_read_timeout(Some(Duration::from_millis(15)))?;
        let _ = upstream.set_nodelay(true);
        let name = ServerName::try_from(host.to_owned()).context("bad host name")?;
        let mut client = ClientConnection::new(self.client.clone(), name)?;
        let mut server = ServerConnection::new(self.server.clone())?;
        let mut requests = RequestRewriter::new(rule.as_ref(), swaps, token, self.store.clone());
        let mut response = Vec::new();
        let mut closing = false;
        let mut buf = vec![0u8; 32 * 1024];
        let (mut guest_eof, mut upstream_eof) = (false, false);
        let mut injected_logged = false;

        loop {
            // box → proxy (TLS records from the box)
            loop {
                match from_guest.try_recv() {
                    Ok(data) => {
                        let mut slice = data.as_slice();
                        while !slice.is_empty() {
                            server.read_tls(&mut slice)?;
                            if let Err(e) = server.process_new_packets() {
                                let _ = flush_server(&mut server, to_guest);
                                bail!("TLS from the box failed ({e}); is elpis's CA trusted in the box?");
                            }
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        guest_eof = true;
                        break;
                    }
                }
            }
            // plaintext from the box → rewritten → upstream
            loop {
                match server.reader().read(&mut buf) {
                    Ok(0) => {
                        guest_eof = true;
                        client.send_close_notify();
                        break;
                    }
                    Ok(n) => {
                        let out = requests.feed(&buf[..n]);
                        if let Some(rule) = rule.as_ref().filter(|_| requests.injected > 0 && !injected_logged) {
                            log.line("proxy", Color::Cyan, &format!("{host}: {} added for {}", rule.header, rule.service));
                            injected_logged = true;
                        }
                        for service in requests.swapped.drain() {
                            log.line("proxy", Color::Cyan, &format!("{host}: sign-in token added for {service}"));
                        }
                        client.writer().write_all(&out)?;
                        if let Some(answer) = requests.answer.take() {
                            // A refresh answered from the stored sign-in: nothing more on this connection
                            log.line("proxy", Color::Cyan, &format!("{host}: token refresh answered from the stored sign-in"));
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
            while client.wants_write() {
                client.write_tls(&mut upstream)?;
            }

            // upstream → proxy
            if !upstream_eof {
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
                        // A held token answer still has to go out; it closes the connection itself
                        if requests.capture.is_none() {
                            server.send_close_notify();
                        }
                        break;
                    }
                    Ok(n) if requests.capture.is_some() => response.extend_from_slice(&buf[..n]),
                    Ok(n) => server.writer().write_all(&buf[..n])?,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    // The server closed without close_notify: treat as the end
                    Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                        upstream_eof = true;
                        // A held token answer still has to go out; it closes the connection itself
                        if requests.capture.is_none() {
                            server.send_close_notify();
                        }
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            // A token-endpoint answer, held until complete: store the tokens, give the box the sentinels
            if let Some(o) = requests.capture.clone().filter(|_| upstream_eof || oauth::response_complete(&response)) {
                let (out, what) = oauth::token_response(&o.spec, &o.service, self.store.as_ref(), &response);
                match what {
                    oauth::Captured::Stored => log.line("proxy", Color::Cyan, &format!("{host}: signed in to {} (tokens kept on the host)", o.service)),
                    oauth::Captured::Passed(why) => {
                        log.line("proxy", Color::Yellow, &format!("{host}: token response for {} passed on unchanged ({why})", o.service))
                    }
                }
                server.writer().write_all(&out)?;
                server.send_close_notify();
                requests.capture = None;
                response.clear();
                closing = true;
            }
            if !flush_server(&mut server, to_guest) {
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
            if guest_eof && !server.is_handshaking() && server.wants_read() && requests.idle() && from_guest_gone(&from_guest) {
                // the box is gone and nothing is in flight
                return Ok(());
            }
        }
    }
}

fn from_guest_gone(rx: &Receiver<Vec<u8>>) -> bool {
    matches!(rx.try_recv(), Err(TryRecvError::Disconnected))
}

/// Sends the TLS records the box-side session has queued; false if the flow is gone.
fn flush_server(server: &mut ServerConnection, to_guest: &Sender<Vec<u8>>) -> bool {
    while server.wants_write() {
        let mut out = Vec::new();
        if server.write_tls(&mut out).is_err() {
            return false;
        }
        if !out.is_empty() && to_guest.send(out).is_err() {
            return false;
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
        if let (Ok(cert_pem), Ok(key_pem)) = (std::fs::read_to_string(&cert_path), std::fs::read_to_string(&key_path)) {
            // Leaves are signed as CA_NAME (see `params`): a stored CA with another name (an older version's)
            // wouldn't chain, so it's replaced
            let der = rustls_pemfile_cert(&cert_pem).map(|c| c.to_vec()).unwrap_or_default();
            if der.windows(CA_NAME.len()).any(|w| w == CA_NAME.as_bytes()) {
                return Ok(Ca { cert_pem, key_pem });
            }
        }
        std::fs::create_dir_all(dir)?;
        let key = rcgen::KeyPair::generate()?;
        let cert = Self::params().self_signed(&key)?;
        let ca = Ca { cert_pem: cert.pem(), key_pem: key.serialize_pem() };
        std::fs::write(&key_path, &ca.key_pem)?;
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

fn base64_decode(s: &str) -> Option<Vec<u8>> {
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
    /// Chunked body: `n` more data bytes, then CRLF
    ChunkData(u64),
    /// Chunked body: trailers until an empty line
    Trailers(Vec<u8>),
    /// After an Upgrade (WebSocket): bytes pass through untouched
    Raw,
    /// A token-endpoint request body, collected so the refresh sentinel can be swapped; `head` lacks its end
    TokenBody { head: String, need: usize, body: Vec<u8> },
}

/// Follows the box's request stream and rewrites each request head: the API key's header, and sign-in
/// sentinels swapped for real tokens. Bodies pass through unchanged, except at a token endpoint.
struct RequestRewriter {
    /// The API key's header and value, if this host gets one
    set: Option<(String, String)>,
    /// Sign-ins whose access sentinel is swapped in headers here
    swaps: Vec<OAuthRule>,
    /// The sign-in whose token endpoint this host is
    token: Option<OAuthRule>,
    store: Arc<dyn TokenStore>,
    state: State,
    injected: u64,
    /// Services whose token went into a request since the last look (for the log)
    swapped: HashSet<String>,
    /// A token request went upstream: its response is held for [`oauth::token_response`]
    capture: Option<OAuthRule>,
    /// A response to give the box instead of sending the request on
    answer: Option<Vec<u8>>,
}

const MAX_HEAD: usize = 256 * 1024;

impl RequestRewriter {
    fn new(rule: Option<&Rule>, swaps: Vec<OAuthRule>, token: Option<OAuthRule>, store: Arc<dyn TokenStore>) -> Self {
        Self {
            set: rule.map(|r| (r.header.clone(), r.value.clone())),
            swaps,
            token,
            store,
            state: State::Head(Vec::new()),
            injected: 0,
            swapped: HashSet::new(),
            capture: None,
            answer: None,
        }
    }

    /// A header value with a sign-in's access sentinel replaced by the stored token, if it carries one.
    fn swap(&mut self, value: &str) -> Option<String> {
        for o in &self.swaps {
            let sentinel = &o.spec.sentinels.access_token;
            if value.contains(sentinel.as_str()) {
                let real = self.store.load(&o.service)?;
                self.swapped.insert(o.service.clone());
                return Some(value.replace(sentinel.as_str(), &real.access));
            }
        }
        None
    }

    /// A complete token request: sent on (with the real refresh token) and its answer captured, or answered here.
    fn finish_token(&mut self, mut head: String, body: Vec<u8>, out: &mut Vec<u8>) {
        let Some(t) = self.token.clone() else { return };
        let stored = self.store.load(&t.service);
        match oauth::token_request(&t.spec, stored.as_ref(), &body) {
            TokenRequest::Answer(answer) => self.answer = Some(answer),
            TokenRequest::Forward(body) => {
                head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
                out.extend_from_slice(head.as_bytes());
                out.extend_from_slice(&body);
                self.capture = Some(t);
            }
        }
    }

    fn idle(&self) -> bool {
        matches!(&self.state, State::Head(b) if b.is_empty())
    }

    fn feed(&mut self, mut input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len() + 128);
        while !input.is_empty() {
            match &mut self.state {
                State::Raw => {
                    out.extend_from_slice(input);
                    input = &[];
                }
                State::Head(head) => {
                    head.extend_from_slice(input);
                    input = &[];
                    if let Some(end) = find(head, b"\r\n\r\n") {
                        let rest = head.split_off(end + 4);
                        let head = std::mem::take(head);
                        let (rewritten, next) = self.rewrite(&head);
                        out.extend_from_slice(&rewritten);
                        self.state = next;
                        // re-feed what followed the head under the new state
                        let mut more = self.feed(&rest);
                        out.append(&mut more);
                    } else if head.len() > MAX_HEAD {
                        // Not HTTP we understand: stop rewriting rather than buffer forever
                        out.append(head);
                        self.state = State::Raw;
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
                    if line.ends_with(b"\r\n") {
                        let text = String::from_utf8_lossy(&line[..line.len() - 2]).into_owned();
                        let size = u64::from_str_radix(text.split(';').next().unwrap_or("").trim(), 16).unwrap_or(0);
                        self.state = if size == 0 { State::Trailers(Vec::new()) } else { State::ChunkData(size + 2) };
                    }
                }
                State::ChunkData(n) => {
                    let take = (*n).min(input.len() as u64) as usize;
                    out.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    *n -= take as u64;
                    if *n == 0 {
                        self.state = State::ChunkSize(Vec::new());
                    }
                }
                State::TokenBody { need, body, .. } => {
                    let take = (*need - body.len()).min(input.len());
                    body.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    if body.len() == *need {
                        let State::TokenBody { head, body, .. } = std::mem::replace(&mut self.state, State::Head(Vec::new())) else { unreachable!() };
                        self.finish_token(head, body, &mut out);
                        if self.answer.is_some() {
                            return out; // the box gets a local answer; the connection ends with it
                        }
                    }
                }
                State::Trailers(line) => {
                    let b = input[0];
                    input = &input[1..];
                    out.push(b);
                    line.push(b);
                    if line.ends_with(b"\r\n") {
                        if line.len() == 2 {
                            self.state = State::Head(Vec::new());
                        } else {
                            line.clear();
                        }
                    }
                }
            }
        }
        out
    }

    /// The head with our header set (replacing any the box sent) and sentinels swapped, and how the body that
    /// follows is framed.
    fn rewrite(&mut self, head: &[u8]) -> (Vec<u8>, State) {
        let text = String::from_utf8_lossy(head).into_owned();
        let mut lines = text.split("\r\n").filter(|l| !l.is_empty());
        let request_line = lines.next().unwrap_or_default();
        let mut parts = request_line.split(' ');
        let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let path = target.split('?').next().unwrap_or("");
        let token = self.token.clone().filter(|t| method.eq_ignore_ascii_case("POST") && path == t.spec.token_endpoint.path);
        let chunked = text.to_ascii_lowercase().contains("transfer-encoding: chunked");
        let (mut length, mut upgrade) = (0u64, false);
        let mut out = format!("{request_line}\r\n");
        for line in lines {
            let (name, value) = line.split_once(':').map(|(n, v)| (n.trim(), v.trim())).unwrap_or((line, ""));
            if self.set.as_ref().is_some_and(|(h, _)| name.eq_ignore_ascii_case(h)) {
                continue;
            }
            if name.eq_ignore_ascii_case("content-length") {
                length = value.parse().unwrap_or(0);
                if token.is_some() && !chunked {
                    continue; // set again once the body is final
                }
            } else if name.eq_ignore_ascii_case("upgrade") {
                upgrade = true;
            }
            // The token answer must come back uncompressed and be the connection's last
            if token.is_some() && (name.eq_ignore_ascii_case("accept-encoding") || name.eq_ignore_ascii_case("connection")) {
                continue;
            }
            match self.swap(value) {
                Some(real) => out.push_str(&format!("{name}: {real}")),
                None => out.push_str(line),
            }
            out.push_str("\r\n");
        }
        if let Some((header, value)) = &self.set {
            out.push_str(&format!("{header}: {value}\r\n"));
            self.injected += 1;
        }
        if let Some(t) = token {
            out.push_str("Accept-Encoding: identity\r\nConnection: close\r\n");
            if chunked {
                // A chunked body can't have its refresh token swapped here; the answer is still captured
                out.push_str("\r\n");
                self.capture = Some(t);
                return (out.into_bytes(), State::ChunkSize(Vec::new()));
            }
            if length == 0 {
                let mut bytes = Vec::new();
                self.finish_token(out, Vec::new(), &mut bytes);
                return (bytes, State::Head(Vec::new()));
            }
            return (Vec::new(), State::TokenBody { head: out, need: length as usize, body: Vec::new() });
        }
        out.push_str("\r\n");
        let next = if upgrade {
            State::Raw
        } else if chunked {
            State::ChunkSize(Vec::new())
        } else if length > 0 {
            State::Body(length)
        } else {
            State::Head(Vec::new())
        };
        (out.into_bytes(), next)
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

/// The variable kits read a credential's mode from (`apikey`, `oauth` or `none`): `SBX_CRED_<SERVICE>_MODE`,
/// the name the published kits use.
pub fn mode_var(service: &str) -> String {
    let name: String = service.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect();
    format!("SBX_CRED_{name}_MODE")
}

fn base64_encode(data: &[u8]) -> String {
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
    let kit = crate::boxfile::BoxFile::load(work).and_then(|b| b.kit).and_then(|k: String| crate::kits::cached(k.as_str()));
    let keys = managed_env_keys(kit.as_ref());
    let mut spec: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(config_path)?)?;
    let Some(env) = spec["process"]["env"].as_array_mut() else { return Ok(()) };
    let before = env.clone();
    env.retain(|e| e.as_str().and_then(|s| s.split_once('=')).is_none_or(|(k, _)| !keys.iter().any(|m| m == k)));
    if let Some(p) = proxy {
        env.extend(guest_env(p).into_iter().map(serde_json::Value::String));
    }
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
    use crate::oauth::Tokens;

    #[derive(Default)]
    struct MapStore(Mutex<HashMap<String, Tokens>>);
    impl TokenStore for MapStore {
        fn load(&self, service: &str) -> Option<Tokens> {
            self.0.lock().unwrap().get(service).cloned()
        }
        fn save(&self, service: &str, tokens: &Tokens) -> Result<()> {
            self.0.lock().unwrap().insert(service.into(), tokens.clone());
            Ok(())
        }
    }

    fn sign_in() -> OAuthRule {
        let spec: OAuthSpec = serde_yaml::from_str(
            "tokenEndpoint: {host: auth.example.com, path: /oauth/token}\nsentinels: {accessToken: AT-SENTINEL, refreshToken: RT-SENTINEL}\n",
        )
        .unwrap();
        OAuthRule { service: "svc".into(), spec, hosts: vec!["api.example.com".into()] }
    }

    fn store_with(expires_in_ms: u64) -> Arc<MapStore> {
        let store = MapStore::default();
        let t = Tokens { access: "real-at".into(), refresh: "real-rt".into(), expires_at: oauth::now_ms() + expires_in_ms, scopes: vec![] };
        store.save("svc", &t).unwrap();
        Arc::new(store)
    }

    #[test]
    fn swaps_the_access_sentinel_in_headers() {
        let mut r = RequestRewriter::new(None, vec![sign_in()], None, store_with(3_600_000));
        let text = String::from_utf8(r.feed(b"GET /v1 HTTP/1.1\r\nAuthorization: Bearer AT-SENTINEL\r\nX-Other: AT-SENTINELx\r\n\r\n")).unwrap();
        assert!(text.contains("Authorization: Bearer real-at\r\n") && !text.contains("AT-SENTINEL\r\nX") , "{text}");
        assert!(r.swapped.contains("svc"));
        // Nothing stored: the request passes as it is
        let mut r = RequestRewriter::new(None, vec![sign_in()], None, Arc::new(MapStore::default()));
        let text = String::from_utf8(r.feed(b"GET / HTTP/1.1\r\nAuthorization: Bearer AT-SENTINEL\r\n\r\n")).unwrap();
        assert!(text.contains("Bearer AT-SENTINEL"));
    }

    #[test]
    fn token_requests_are_rewritten_or_answered() {
        let body = br#"{"grant_type":"refresh_token","refresh_token":"RT-SENTINEL"}"#;
        let request = [format!("POST /oauth/token HTTP/1.1\r\nHost: auth.example.com\r\nAccept-Encoding: gzip\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes(), body].concat();
        // Expiring soon: forwarded with the real refresh token, uncompressed, and the answer captured
        let mut r = RequestRewriter::new(None, vec![sign_in()], Some(sign_in()), store_with(60_000));
        let mut out = Vec::new();
        for piece in request.chunks(9) {
            out.extend(r.feed(piece));
        }
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("\"refresh_token\":\"real-rt\"") && !text.contains("RT-SENTINEL"), "{text}");
        assert!(text.contains("Accept-Encoding: identity") && !text.contains("gzip") && text.contains("Connection: close"), "{text}");
        let len = text.split("\r\n\r\n").nth(1).unwrap().len();
        assert!(text.contains(&format!("Content-Length: {len}\r\n")), "{text}");
        assert!(r.capture.is_some() && r.answer.is_none());
        // Still fresh: nothing goes upstream, the box gets an answer
        let mut r = RequestRewriter::new(None, vec![sign_in()], Some(sign_in()), store_with(3_600_000));
        assert!(r.feed(&request).is_empty());
        assert!(r.answer.is_some() && r.capture.is_none());
        // Another path on the token host: passed through
        let mut r = RequestRewriter::new(None, vec![sign_in()], Some(sign_in()), store_with(60_000));
        let text = String::from_utf8(r.feed(b"GET /.well-known/x HTTP/1.1\r\n\r\n")).unwrap();
        assert_eq!(text, "GET /.well-known/x HTTP/1.1\r\n\r\n");
        assert!(r.capture.is_none());
    }

    #[test]
    fn sign_in_files_need_tokens_and_no_api_key() {
        let kit: Kit = serde_yaml::from_str(
            "credentials:\n- service: svc\n  apiKey:\n    name: SVC_KEY\n    inject:\n    - {domain: api.example.com, header: x-api-key, format: \"%s\"}\n  oauth:\n    tokenEndpoint: {host: auth.example.com, path: /oauth/token}\n    sentinels: {accessToken: AT-SENTINEL, refreshToken: RT-SENTINEL}\n    credentialFile: {path: ~/.svc.json, template: '{\"a\":\"{{.AccessToken}}\"}'}\n",
        )
        .unwrap();
        let proxy = CredProxy::for_kit(&kit, |_| None, store_with(3_600_000)).unwrap().unwrap();
        assert!(proxy.intercepts("auth.example.com") && proxy.intercepts("API.example.com") && !proxy.intercepts("example.com"));
        assert_eq!(proxy.sign_in_files(), vec![("svc".into(), "~/.svc.json".into(), r#"{"a":"AT-SENTINEL"}"#.into())]);
        // An API key wins: no file
        let proxy = CredProxy::for_kit(&kit, |_| Some("key".into()), store_with(3_600_000)).unwrap().unwrap();
        assert!(proxy.sign_in_files().is_empty());
        // Not signed in: no file, but the token endpoint is still watched for a sign-in
        let proxy = CredProxy::for_kit(&kit, |_| None, Arc::new(MapStore::default())).unwrap().unwrap();
        assert!(proxy.sign_in_files().is_empty() && proxy.intercepts("auth.example.com"));
        assert!(proxy.env().contains(&"SBX_CRED_SVC_MODE=none".to_owned()));
        let signed_in = CredProxy::for_kit(&kit, |_| None, store_with(1)).unwrap().unwrap();
        assert!(signed_in.env().contains(&"SBX_CRED_SVC_MODE=oauth".to_owned()));
        let keyed = CredProxy::for_kit(&kit, |_| Some("k".into()), store_with(1)).unwrap().unwrap();
        assert!(keyed.env().contains(&"SBX_CRED_SVC_MODE=apikey".to_owned()));
    }

    fn rule() -> Rule {
        Rule { domain: "api.example.com".into(), header: "x-api-key".into(), value: "REAL".into(), service: "example".into() }
    }

    #[test]
    fn rewrites_heads_across_bodies_and_pipelining() {
        let mut r = RequestRewriter::new(Some(&rule()), Vec::new(), None, Arc::new(MapStore::default()));
        let input = b"POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nX-Api-Key: proxy-managed\r\nContent-Length: 5\r\n\r\nhelloGET /two HTTP/1.1\r\nHost: a\r\n\r\n";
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
    fn chunked_bodies() {
        let mut r = RequestRewriter::new(Some(&rule()), Vec::new(), None, Arc::new(MapStore::default()));
        let input = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\nGET / HTTP/1.1\r\n\r\n";
        let text = String::from_utf8(r.feed(input)).unwrap();
        assert_eq!(text.matches("x-api-key: REAL").count(), 2, "{text}");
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
