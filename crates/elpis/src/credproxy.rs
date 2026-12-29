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
//! The box trusts elpis's CA because the engine installs it there at start ([`guest_setup_script`]). Only
//! HTTP/1.1 is offered to the box, so every request head can be read and rewritten; responses pass through
//! as they are.

use crate::credgrants::Grants;
use crate::kits::Kit;
use crate::log::{Color, Log};
use anyhow::{Context, Result, bail};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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

pub struct CredProxy {
    rules: Vec<Rule>,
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
        Self::for_kit(&kit, grants, crate::secrets::get)
    }

    /// The rules of `kit` that `grants` covers and for which `secret` has a value.
    pub fn for_kit(kit: &Kit, grants: Arc<Grants>, secret: impl Fn(&str) -> Option<String>) -> Result<Option<Arc<CredProxy>>> {
        let (mut rules, mut env) = (Vec::new(), Vec::new());
        for c in &kit.credentials {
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
        if rules.is_empty() {
            return Ok(None);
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
        Ok(Some(Arc::new(CredProxy { rules, env, grants, ca, client: Arc::new(client), server: Arc::new(server), events: std::sync::OnceLock::new() })))
    }

    /// The rule for a host the box connects to (exact name match, case-insensitive), if its grant still stands.
    pub fn rule_for(&self, host: &str) -> Option<&Rule> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.rules.iter().find(|r| r.domain == host && self.grants.allows(&r.service, &r.domain))
    }

    /// What a server at `host` is sent for `requests` from the box, and why the connection is then dropped, if it is:
    /// what [`Self::intercept`] does to them, without the connections. For tests.
    pub fn rewritten(&self, host: &str, requests: &[u8]) -> Option<(Vec<u8>, Option<&'static str>)> {
        let rule = self.rule_for(host)?.clone();
        let grants = self.grants.clone();
        let mut r = RequestRewriter::new(&rule.clone(), move || grants.allows(&rule.service, &rule.domain));
        let sent = r.feed(requests);
        Some((sent, r.refused))
    }

    pub fn services(&self) -> Vec<String> {
        let mut s: Vec<String> = self.rules.iter().map(|r| r.service.clone()).collect();
        s.dedup();
        s
    }

    /// `NAME=proxy-managed` for each proxy-managed key variable, for the box's environment.
    pub fn env(&self) -> &[String] {
        &self.env
    }

    pub fn ca_pem(&self) -> &str {
        &self.ca.cert_pem
    }

    /// Takes over a flow from the box to `host` (at `real`): TLS in from the box, TLS out to the host, request
    /// heads rewritten in between. Runs until either side is done. `queued` counts the bytes the stack hasn't taken
    /// yet, as in the plain relay.
    #[allow(clippy::too_many_arguments)]
    pub fn intercept(
        self: Arc<Self>,
        real: SocketAddr,
        host: String,
        from_guest: Receiver<Vec<u8>>,
        to_guest: Sender<Vec<u8>>,
        done: Arc<AtomicBool>,
        queued: Arc<AtomicUsize>,
        log: Log,
    ) {
        if let Err(e) = self.run(real, &host, from_guest, &to_guest, &queued, &log) {
            log.line("proxy", Color::Yellow, &format!("{host}: {e:#}"));
        }
        done.store(true, Ordering::SeqCst);
    }

    fn run(&self, real: SocketAddr, host: &str, from_guest: Receiver<Vec<u8>>, to_guest: &Sender<Vec<u8>>, queued: &AtomicUsize, log: &Log) -> Result<()> {
        let rule = self.rule_for(host).context("no rule for this host")?.clone();
        let mut upstream = TcpStream::connect_timeout(&real, Duration::from_secs(10)).context("connecting")?;
        upstream.set_read_timeout(Some(Duration::from_millis(15)))?;
        let _ = upstream.set_nodelay(true);
        let name = ServerName::try_from(host.to_owned()).context("bad host name")?;
        let mut client = ClientConnection::new(self.client.clone(), name)?;
        let mut server = ServerConnection::new(self.server.clone())?;
        let (grants, r) = (self.grants.clone(), rule.clone());
        let mut requests = RequestRewriter::new(&rule, move || grants.allows(&r.service, &r.domain));
        let mut buf = vec![0u8; 32 * 1024];
        let (mut guest_eof, mut upstream_eof, mut reaped) = (false, false, false);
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
                                let _ = flush_server(&mut server, to_guest, queued);
                                bail!("TLS from the box failed ({e}); is elpis's CA trusted in the box?");
                            }
                            // The flow was matched to `host` by the address alone, which other names can share: only
                            // a box that asks for `host` itself gets its credential
                            if let Some(sni) = server.server_name()
                                && !same_host(sni, host)
                            {
                                bail!("the box asked for {sni} at an address it resolved for {host}; not adding {} (shared address, or a box trying to borrow the key)", rule.header);
                            }
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        (guest_eof, reaped) = (true, true);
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
                        if requests.injected > 0 && !injected_logged {
                            log.line("proxy", Color::Cyan, &format!("{host}: {} added for {}", rule.header, rule.service));
                            if let Some(events) = self.events.get() {
                                events.emit(crate::eventbus::ElpisEvent::CredentialUsed { service: rule.service.clone(), host: host.to_owned() });
                            }
                            injected_logged = true;
                        }
                        client.writer().write_all(&out)?;
                        if let Some(why) = requests.refused {
                            bail!("refused a request from the box: {why}; the server might read it differently, and the {} key could end up where the box can see it", rule.service);
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e.into()),
                }
            }
            while client.wants_write() {
                client.write_tls(&mut upstream)?;
            }

            // upstream → proxy, but not while the box hasn't taken what's already queued: a box that doesn't read must
            // not make the host buffer an endless download
            let stalled = queued.load(Ordering::SeqCst) >= crate::netstack::DOWNLOAD_QUEUE;
            if stalled {
                if reaped {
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
                        server.send_close_notify();
                        break;
                    }
                    Ok(n) => server.writer().write_all(&buf[..n])?,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    // The server closed without close_notify: treat as the end
                    Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                        upstream_eof = true;
                        server.send_close_notify();
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            if !flush_server(&mut server, to_guest, queued) {
                return Ok(()); // the flow was reaped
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
fn flush_server(server: &mut ServerConnection, to_guest: &Sender<Vec<u8>>, queued: &AtomicUsize) -> bool {
    while server.wants_write() {
        let mut out = Vec::new();
        if server.write_tls(&mut out).is_err() {
            return false;
        }
        if !out.is_empty() {
            queued.fetch_add(out.len(), Ordering::SeqCst);
            if to_guest.send(out).is_err() {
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
    /// Chunked body: `n` more data bytes
    ChunkData(u64),
    /// Chunked body: the CRLF after a chunk's data, of which this much has been seen
    ChunkEnd(Vec<u8>),
    /// Chunked body: trailers until an empty line
    Trailers(Vec<u8>),
    /// After an Upgrade (WebSocket): bytes pass through untouched
    Raw,
    /// A request was refused: nothing more is sent on
    Refused,
}

/// Follows the box's request stream and rewrites each request head; bodies pass through unchanged.
///
/// A request the server could read differently from us is refused, not guessed at. If the two disagreed about where
/// a body ends, we would take part of a body for the next request and write the key into it, and a service that
/// stores or repeats bodies would hand it back to the box.
struct RequestRewriter {
    domain: String,
    header: String,
    value: String,
    /// Asked at each request, so a grant taken away stops the next one even on an open connection
    allowed: Box<dyn Fn() -> bool + Send>,
    state: State,
    injected: u64,
    /// Requests that named another site, or made after the grant was taken away: passed on without the credential
    withheld: u64,
    /// Why the connection must end, once a request was refused
    refused: Option<&'static str>,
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
    target: String,
    fields: Vec<Field>,
    framing: Framing,
    upgrade: bool,
    host: Option<String>,
}

struct Field {
    name: String,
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
                encoding = Some(value);
            } else if name.eq_ignore_ascii_case("host") {
                once(out.host.is_some())?;
                out.host = Some(value);
            } else if name.eq_ignore_ascii_case("upgrade") {
                out.upgrade = true;
            }
            out.fields.push(Field { name, line: line.to_vec() });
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
fn chunk_size(line: &[u8]) -> Option<u64> {
    let line = line.strip_suffix(b"\r\n")?;
    if line.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return None;
    }
    let size = std::str::from_utf8(line.split(|b| *b == b';').next()?).ok()?.trim_end_matches([' ', '\t']);
    if size.is_empty() || !size.bytes().all(|b| b.is_ascii_hexdigit()) { None } else { u64::from_str_radix(size, 16).ok() }
}

impl RequestRewriter {
    fn new(rule: &Rule, allowed: impl Fn() -> bool + Send + 'static) -> Self {
        Self {
            domain: rule.domain.clone(),
            header: rule.header.clone(),
            value: rule.value.clone(),
            allowed: Box::new(allowed),
            state: State::Head(Vec::new()),
            injected: 0,
            withheld: 0,
            refused: None,
        }
    }

    fn idle(&self) -> bool {
        matches!(&self.state, State::Head(b) if b.is_empty())
    }

    fn refuse(&mut self, why: &'static str) {
        self.refused = Some(why);
        self.state = State::Refused;
    }

    /// What to send on for `input`. Check [`Self::refused`] after: once set, the connection must end.
    fn feed(&mut self, mut input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len() + 128);
        while !input.is_empty() {
            match &mut self.state {
                State::Refused => return out,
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
                                let (rewritten, next) = self.rewrite(&head);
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

    /// The head with our header set (replacing any the box sent), and how the body that follows is framed.
    fn rewrite(&mut self, head: &Head) -> (Vec<u8>, State) {
        let mut out = head.request_line.clone();
        out.extend_from_slice(b"\r\n");
        for f in head.fields.iter().filter(|f| !f.name.eq_ignore_ascii_case(&self.header)) {
            out.extend_from_slice(&f.line);
            out.extend_from_slice(b"\r\n");
        }
        // The key belongs to `domain` only; a request that names another host on a shared front end gets none
        if head.is_for(&self.domain) && (self.allowed)() {
            out.extend_from_slice(format!("{}: {}\r\n", self.header, self.value).as_bytes());
            self.injected += 1;
        } else {
            self.withheld += 1;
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
    }
    keys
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
    let kit = crate::credgrants::kit_of(work);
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

    fn rule() -> Rule {
        Rule { domain: "api.example.com".into(), header: "x-api-key".into(), value: "REAL".into(), service: "example".into() }
    }

    #[test]
    fn rewrites_heads_across_bodies_and_pipelining() {
        let mut r = RequestRewriter::new(&rule(), || true);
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
        let mut r = RequestRewriter::new(&rule(), || true);
        let input = b"GET / HTTP/1.1\r\nHost: tenant.other.test\r\nX-Api-Key: guess\r\n\r\nGET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let text = String::from_utf8(r.feed(input)).unwrap();
        assert_eq!(text.matches("x-api-key: REAL").count(), 1, "{text}");
        assert!(!text.contains("guess"), "{text}"); // the box's own value for that header is dropped either way
        assert!(text.starts_with("GET / HTTP/1.1\r\nHost: tenant.other.test\r\n\r\nGET"), "{text}");
        assert_eq!((r.injected, r.withheld), (1, 1));
        assert!(same_host("API.Example.com.", "api.example.com") && same_host("api.example.com:8443", "api.example.com"));
        assert!(!same_host("api.example.com.evil.test", "api.example.com") && !same_host("xapi.example.com", "api.example.com"));
    }

    #[test]
    fn a_grant_taken_away_stops_the_next_request_on_an_open_connection() {
        let granted = Arc::new(AtomicBool::new(true));
        let g = granted.clone();
        let mut r = RequestRewriter::new(&rule(), move || g.load(Ordering::SeqCst));
        let request = b"GET / HTTP/1.1\r\nHost: api.example.com\r\nX-Api-Key: proxy-managed\r\n\r\n";
        assert!(String::from_utf8(r.feed(request)).unwrap().contains("x-api-key: REAL"));
        granted.store(false, Ordering::SeqCst);
        let text = String::from_utf8(r.feed(request)).unwrap();
        assert!(text.starts_with("GET / HTTP/1.1") && !text.contains("REAL"), "{text}");
        assert_eq!((r.injected, r.withheld), (1, 1));
    }

    /// The box's side of a flow, as the network stack would drive it: what it reads leaves the queue.
    struct GuestPipe {
        to_proxy: std::sync::mpsc::SyncSender<Vec<u8>>,
        from_proxy: Receiver<Vec<u8>>,
        queued: Arc<AtomicUsize>,
        left: Vec<u8>,
    }

    impl Read for GuestPipe {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.left.is_empty() {
                let Ok(data) = self.from_proxy.recv_timeout(Duration::from_secs(10)) else { return Ok(0) };
                self.queued.fetch_sub(data.len(), Ordering::SeqCst);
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
            self.to_proxy.send(buf.to_vec()).map_err(|_| ErrorKind::BrokenPipe)?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_box_that_stops_reading_cannot_make_the_proxy_buffer_the_download() {
        let dir = std::env::temp_dir().join(format!("elpis-proxy-stall-{}", std::process::id()));
        let ca = Ca::load_or_create(&dir).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let resolver = Arc::new(LeafResolver { ca: ca.clone_signer().unwrap(), cache: Mutex::default(), provider: provider.clone() });
        let server = Arc::new(ServerConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_cert_resolver(resolver));
        // The box and the proxy both trust the test CA, which also signs the stand-in for the real API
        let mut roots = RootCertStore::empty();
        roots.add(rustls_pemfile_cert(&ca.cert_pem).unwrap()).unwrap();
        let client = Arc::new(ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth());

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

        let grants = Grants::load(&dir);
        grants.grant("example", &["api.example.com".into()]).unwrap();
        let proxy = Arc::new(CredProxy { rules: vec![rule()], env: Vec::new(), grants, ca, client: client.clone(), server, events: Default::default() });
        let (to_proxy, from_guest) = std::sync::mpsc::sync_channel(16);
        let (to_guest, from_proxy) = std::sync::mpsc::channel();
        let (done, queued) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
        let (d, q) = (done.clone(), queued.clone());
        std::thread::spawn(move || proxy.intercept(real, "api.example.com".into(), from_guest, to_guest, d, q, Log::new(|_| {})));
        let pipe = GuestPipe { to_proxy, from_proxy, queued: queued.clone(), left: Vec::new() };
        let mut guest = rustls::StreamOwned::new(ClientConnection::new(client, ServerName::try_from("api.example.com").unwrap()).unwrap(), pipe);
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
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chunked_bodies() {
        let input = b"POST / HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n5;x=1\r\nhello\r\n0\r\nX-Sum: 1\r\n\r\nGET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        for size in [1, 7, input.len()] {
            let mut r = RequestRewriter::new(&rule(), || true);
            let text: String = input.chunks(size).map(|c| String::from_utf8(r.feed(c)).unwrap()).collect();
            assert_eq!(text.matches("x-api-key: REAL").count(), 2, "{text}");
            assert!(r.idle() && r.refused.is_none() && text.contains("5;x=1\r\nhello\r\n0\r\nX-Sum: 1\r\n\r\nGET"), "{text}");
        }
    }

    #[test]
    fn a_head_passes_as_it_was_apart_from_the_key() {
        let mut r = RequestRewriter::new(&rule(), || true);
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
