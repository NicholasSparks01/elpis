//! Subscription sign-in (OAuth) through the credential proxy.
//!
//! A kit's credential can carry an `oauth` block: the provider's token endpoint, the hosts the access token
//! is used on, two sentinel strings, and a credential file for the agent. A box that was granted the service
//! ([`crate::credgrants`]) never holds a usable token:
//!
//! - **Capture.** When the agent signs in from inside the box, the token endpoint's answer passes through the
//!   proxy. The real tokens are kept on the host ([`FileStore`]) and the box receives the sentinels in their
//!   place, so it saves those.
//! - **Use.** On the service's hosts, `Authorization: Bearer SENTINEL` gets the real token.
//! - **Refresh.** A refresh request carries the refresh sentinel; the proxy puts the real refresh token in
//!   its place, keeps what comes back and masks it again. When the stored token is still fresh (another box
//!   just refreshed it), the proxy answers itself, so boxes sharing a sign-in don't use up each other's
//!   single-use refresh tokens.
//! - **New boxes.** When tokens are kept, the kit's credential file is written into a granted box at start,
//!   with the sentinels and the real expiry, so the agent starts signed in.
//!
//! In a box that wasn't granted the service none of this happens: a sign-in made there stays there.
//!
//! What the box gets fails closed: an answer to a sign-in that we can't read is withheld, never passed on.

use crate::kits::{CredentialSpec, OAuthSpec};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A refresh is answered here when the stored access token has at least this long left.
const FRESH_FOR_MS: u64 = 10 * 60 * 1000;
/// A token request or answer larger than this isn't one.
pub const MAX_REQUEST: usize = 64 * 1024;
pub const MAX_ANSWER: usize = 1 << 20;
/// How long to wait for another box's refresh of the same sign-in.
const LOCK_WAIT: Duration = Duration::from_secs(30);

/// The real tokens for a service, as kept on the host.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Tokens {
    pub access: String,
    pub refresh: String,
    /// Unix time in ms
    pub expires_at: u64,
    #[serde(default)]
    pub scopes: Vec<String>,
    /// The provider's id for the account, if its answer had one
    #[serde(default)]
    pub account: Option<String>,
}

impl std::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tokens").field("expires_at", &self.expires_at).finish_non_exhaustive()
    }
}

/// Where tokens are kept. Files in the product; a map in tests.
pub trait TokenStore: Send + Sync {
    /// None if no sign-in is kept, or what is kept is no use any more; an error if that can't be told now, as when the
    /// keyring is locked. The two mustn't be confused: an agent told its sign-in is gone throws its own copy away.
    fn load(&self, service: &str) -> Result<Option<Tokens>>;
    fn save(&self, service: &str, tokens: &Tokens) -> Result<()>;
    /// Held from a token request until its answer is kept, across processes: two boxes refreshing at once would
    /// both spend the same single-use refresh token, and the provider may then end the sign-in.
    fn lock(&self, _service: &str) -> Option<std::fs::File> {
        None
    }
}

/// Tokens in `proxy\sign-ins\SERVICE.dat`, encrypted for this user (on Windows with DPAPI, on Linux with a
/// key from the keyring). Not in the OS's own store itself: an entry in Credential Manager holds 2560 bytes, which some providers' tokens exceed, and
/// its names are shared with API keys, so a kit could have asked for the tokens as if they were one.
pub struct FileStore {
    dir: PathBuf,
}

impl FileStore {
    pub fn in_data_folder() -> FileStore {
        FileStore { dir: crate::credproxy::ca_dir().join("sign-ins") }
    }

    fn path(&self, service: &str) -> Option<PathBuf> {
        // The suffix keeps a service called `con` or `nul` from being a device
        crate::credgrants::grantable(service).then(|| self.dir.join(format!("{}.sign-in.dat", service.to_ascii_lowercase())))
    }

    /// The services with a sign-in kept.
    pub fn list(&self) -> Vec<String> {
        let names = std::fs::read_dir(&self.dir).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned());
        let mut services: Vec<String> = names.filter_map(|n| n.strip_suffix(".sign-in.dat").map(str::to_owned)).collect();
        services.sort();
        services
    }

    /// Forgets the sign-in for `service`; true if there was one. It isn't revoked at the provider.
    pub fn forget(&self, service: &str) -> Result<bool> {
        let path = self.path(service).with_context(|| format!("{service:?} isn't a service boxes can sign in to"))?;
        let _lock = self.lock(service);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e).with_context(|| format!("removing {}", path.display())),
        }
    }

    /// The sign-in for `service` in words, for display.
    pub fn describe(&self, service: &str) -> String {
        match self.load(service) {
            Err(e) => format!("{e:#}"),
            Ok(None) => "sign-in can't be read; sign in again".into(),
            Ok(Some(t)) if t.expires_at > now_ms() => format!("signed in (token valid for {} min, then refreshed)", (t.expires_at - now_ms()) / 60_000),
            Ok(Some(_)) => "signed in (token expired; refreshed on next use)".into(),
        }
    }
}

impl TokenStore for FileStore {
    fn load(&self, service: &str) -> Result<Option<Tokens>> {
        let Some(path) = self.path(service) else { return Ok(None) };
        let opened = match std::fs::read(&path) {
            Ok(file) => crate::sys::unseal(&file, &seal_context(service)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => Err(e.into()),
        };
        let tokens = opened.with_context(|| format!("the {service} sign-in kept on this computer can't be read now"))?;
        Ok(tokens.and_then(|t| serde_json::from_slice(&t).ok()))
    }

    fn save(&self, service: &str, tokens: &Tokens) -> Result<()> {
        let path = self.path(service).with_context(|| format!("{service:?} isn't a service boxes can sign in to"))?;
        let sealed = crate::sys::seal(&serde_json::to_vec(tokens)?, &seal_context(service)).context("encrypting the sign-in")?;
        crate::sys::create_private_dir(&self.dir)?;
        // Replaced whole: other boxes read it at any time
        let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
        let written = crate::sys::write_private(&tmp, &sealed).and_then(|()| std::fs::rename(&tmp, &path));
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written.with_context(|| format!("writing {}", path.display()))
    }

    fn lock(&self, service: &str) -> Option<std::fs::File> {
        let path = self.path(service)?.with_extension("lock");
        crate::sys::create_private_dir(&self.dir).ok()?;
        let file = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(path).ok()?;
        let start = Instant::now();
        // Not forever: a refresh that hangs mustn't stop every box, and at worst this one is asked to sign in again
        while file.try_lock().is_err() {
            if start.elapsed() > LOCK_WAIT {
                return None;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        Some(file)
    }
}

/// What a service's file is sealed for, so that it can't stand in for another's.
fn seal_context(service: &str) -> String {
    format!("elpis sign-in {}", service.to_ascii_lowercase())
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

// ---- what a kit describes ----

/// A kit credential's sign-in block, if it has a usable one: both sentinels set and distinct, and a token endpoint.
pub fn spec_of(credential: &CredentialSpec) -> Option<&OAuthSpec> {
    credential.oauth.as_ref().filter(|o| {
        let s = &o.sentinels;
        let plain = |v: &str| !v.is_empty() && v.bytes().all(|b| b.is_ascii_graphic());
        plain(&s.access_token) && plain(&s.refresh_token) && s.access_token != s.refresh_token && !o.token_endpoint.host.is_empty() && o.token_endpoint.path.starts_with('/')
    })
}

/// Where a sign-in's access token is used: the block's resource hosts, and those the service's API key goes to.
pub fn use_hosts(credential: &CredentialSpec) -> Vec<String> {
    let Some(spec) = spec_of(credential) else { return Vec::new() };
    let keyed = credential.api_key.iter().flat_map(|k| &k.inject).map(|i| &i.domain);
    let mut hosts: Vec<String> = spec.resource_hosts.iter().chain(keyed).filter(|h| !h.is_empty()).map(|h| h.to_ascii_lowercase()).collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

// ---- the credential file ----

/// The kit's credential file for the box: its path (may start with `~/`) and content, with the sentinels
/// in place of the tokens.
pub fn credential_file(spec: &OAuthSpec, tokens: &Tokens) -> Option<(String, String)> {
    let file = spec.credential_file.as_ref()?;
    if file.path.is_empty() {
        return None;
    }
    let fields = Fields {
        access: &spec.sentinels.access_token,
        refresh: &spec.sentinels.refresh_token,
        expires_at: tokens.expires_at,
        scopes: &tokens.scopes,
    };
    let content = if let Some(structure) = &file.structure {
        serde_json::to_string_pretty(&render_value(structure, &fields)).ok()?
    } else if !file.template.is_empty() {
        render_template(&file.template, &fields)
    } else {
        return None;
    };
    Some((file.path.clone(), content))
}

struct Fields<'a> {
    access: &'a str,
    refresh: &'a str,
    expires_at: u64,
    scopes: &'a [String],
}

impl Fields<'_> {
    /// The value of `{{.Name}}`, as text (`None` for a name we don't know).
    fn get(&self, name: &str) -> Option<String> {
        Some(match name {
            "AccessToken" => self.access.to_owned(),
            "RefreshToken" => self.refresh.to_owned(),
            "ExpiresAt" => self.expires_at.to_string(),
            "ScopesJSON" => serde_json::to_string(self.scopes).unwrap_or_else(|_| "[]".into()),
            "Scopes" => self.scopes.join(" "),
            // A key minted from the subscription; elpis doesn't make one
            "PrimaryApiKey" => String::new(),
            _ => return None,
        })
    }
}

/// A Go-template subset: `{{.Name}}` and non-nested `{{if .Name}}…{{end}}` (kept when the value isn't empty).
fn render_template(template: &str, fields: &Fields) -> String {
    let mut out = String::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let Some(len) = rest[start..].find("}}") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let action = rest[start + 2..start + len].trim();
        rest = &rest[start + len + 2..];
        if let Some(cond) = action.strip_prefix("if ").map(str::trim) {
            let (inner, after) = rest.split_once("{{end}}").unwrap_or((rest, ""));
            let name = cond.trim_start_matches('.');
            if fields.get(name).is_some_and(|v| !v.is_empty()) {
                out.push_str(&render_template(inner, fields));
            }
            rest = after;
        } else if let Some(v) = action.strip_prefix('.').and_then(|n| fields.get(n)) {
            out.push_str(&v);
        }
    }
    out.push_str(rest);
    out
}

/// A structure's strings rendered; a string that is only `{{.ExpiresAt}}` becomes a JSON number.
fn render_value(v: &Value, fields: &Fields) -> Value {
    match v {
        Value::String(s) if s.trim() == "{{.ExpiresAt}}" => Value::from(fields.expires_at),
        Value::String(s) => Value::String(render_template(s, fields)),
        Value::Array(a) => Value::Array(a.iter().map(|x| render_value(x, fields)).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), render_value(x, fields))).collect()),
        other => other.clone(),
    }
}

/// A shell script writing `$2` at `$1` (`~/` is the home of the user it runs as), mode 0600. Run as the agent's
/// user, not root: a link the agent left at the path can't then send the write somewhere it couldn't write itself.
pub const WRITE_FILE: &str = r#"umask 077
p=$1
case "$p" in "~/"*)
  h=$HOME; u=$(id -u)
  while IFS=: read -r _ _ i _ _ d _; do if [ "$i" = "$u" ]; then h=$d; break; fi; done < /etc/passwd
  p="$h/${p#\~/}" ;;
esac
mkdir -p "$(dirname "$p")" && printf '%s' "$2" > "$p.elpis" && mv -f "$p.elpis" "$p""#;

// ---- the token endpoint ----

/// What to do with a request to the token endpoint.
#[derive(Debug, PartialEq)]
pub enum TokenRequest {
    /// Not ours to touch: another grant type, or a refresh of a sign-in the box itself holds
    Pass,
    /// Send this body on, and keep the tokens in the answer. `refresh`: it renews the sign-in we hold.
    Capture { body: Vec<u8>, refresh: bool },
    /// Answer the box with this; nothing goes to the provider
    Answer(Vec<u8>),
}

/// A token request's fields; providers take JSON or a form.
enum Body {
    Json(Map<String, Value>),
    Form(Vec<(String, String)>),
}

impl Body {
    fn parse(body: &[u8]) -> Option<Body> {
        if let Ok(Value::Object(o)) = serde_json::from_slice(body) {
            return Some(Body::Json(o));
        }
        let text = std::str::from_utf8(body).ok()?;
        text.split('&').map(|pair| pair.split_once('=').and_then(|(k, v)| Some((form_decode(k)?, form_decode(v)?)))).collect::<Option<Vec<_>>>().map(Body::Form)
    }

    /// The field's value, if it's there exactly once.
    fn get(&self, name: &str) -> Option<&str> {
        match self {
            Body::Json(o) => o.get(name)?.as_str(),
            Body::Form(pairs) => {
                let mut found = pairs.iter().filter(|(k, _)| k == name);
                let value = found.next()?.1.as_str();
                found.next().is_none().then_some(value)
            }
        }
    }

    fn with(mut self, name: &str, value: &str) -> Vec<u8> {
        match &mut self {
            Body::Json(o) => {
                o.insert(name.to_owned(), Value::from(value));
                Value::Object(o.clone()).to_string().into_bytes()
            }
            Body::Form(pairs) => {
                let pairs = pairs.iter().map(|(k, v)| format!("{}={}", form_encode(k), form_encode(if k == name { value } else { v })));
                pairs.collect::<Vec<_>>().join("&").into_bytes()
            }
        }
    }
}

fn form_decode(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        out.push(match b {
            b'+' => b' ',
            b'%' => {
                let hex = [bytes.next()?, bytes.next()?].map(char::from).map(|c| c.to_digit(16));
                (hex[0]? * 16 + hex[1]?) as u8
            }
            b => b,
        });
    }
    String::from_utf8(out).ok()
}

fn form_encode(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}

/// Reads a token request. `again`: a refresh was just answered here and the agent is asking once more, so the
/// stored token evidently doesn't work, however fresh it looks.
pub fn token_request(spec: &OAuthSpec, stored: Option<&Tokens>, body: &[u8], again: bool) -> TokenRequest {
    let Some(fields) = Body::parse(body) else { return TokenRequest::Pass };
    match fields.get("grant_type") {
        Some("authorization_code" | "urn:ietf:params:oauth:grant-type:device_code") => TokenRequest::Capture { body: body.to_vec(), refresh: false },
        Some("refresh_token") => match stored.filter(|_| fields.get("refresh_token") == Some(spec.sentinels.refresh_token.as_str())) {
            None => TokenRequest::Pass,
            Some(t) if t.expires_at > now_ms() + FRESH_FOR_MS && !again => TokenRequest::Answer(own_answer(spec, t)),
            // Only in its own field: anywhere else (a client id, say) an error could quote it back to the box
            Some(t) => TokenRequest::Capture { body: fields.with("refresh_token", &t.refresh), refresh: true },
        },
        _ => TokenRequest::Pass,
    }
}

fn own_answer(spec: &OAuthSpec, t: &Tokens) -> Vec<u8> {
    let body = serde_json::json!({
        "token_type": "Bearer",
        "access_token": spec.sentinels.access_token,
        "refresh_token": spec.sentinels.refresh_token,
        "expires_in": t.expires_at.saturating_sub(now_ms()) / 1000,
        "scope": t.scopes.join(" "),
    });
    response("200 OK", &body)
}

fn response(status: &str, body: &Value) -> Vec<u8> {
    let body = body.to_string();
    format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}

/// An answer for the box in place of one it can't be given.
pub fn withheld(why: &str) -> Vec<u8> {
    response("502 Bad Gateway", &serde_json::json!({ "error": "server_error", "error_description": format!("elpis: {why}") }))
}

/// Whether `raw` (an answer as read so far) holds a whole response.
pub fn response_complete(raw: &[u8]) -> bool {
    parse_response(raw).is_some_and(|r| r.complete)
}

struct Response<'a> {
    status: u16,
    head_lines: Vec<&'a str>,
    body: Vec<u8>,
    encoded: bool,
    complete: bool,
}

fn parse_response(mut raw: &[u8]) -> Option<Response<'_>> {
    loop {
        let end = find(raw, b"\r\n\r\n")?;
        let head = std::str::from_utf8(&raw[..end]).ok()?;
        let rest = &raw[end + 4..];
        let mut lines = head.split("\r\n");
        let status_line = lines.next().filter(|l| l.starts_with("HTTP/1."))?;
        let status: u16 = status_line.split(' ').nth(1)?.parse().ok()?;
        if (100..200).contains(&status) {
            raw = rest; // "100 Continue": the answer is still to come
            continue;
        }
        let mut head_lines = vec![status_line];
        let (mut length, mut chunked, mut encoded) = (None, false, false);
        for line in lines {
            let (name, value) = line.split_once(':').map(|(n, v)| (n.trim(), v.trim())).unwrap_or((line, ""));
            if name.eq_ignore_ascii_case("content-length") {
                length = value.parse::<usize>().ok();
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                chunked = value.to_ascii_lowercase().contains("chunked");
            } else if name.eq_ignore_ascii_case("content-encoding") {
                encoded = !value.eq_ignore_ascii_case("identity");
            }
            head_lines.push(line);
        }
        let (body, complete) = if chunked {
            match dechunk(rest) {
                Ok(Some((body, _))) => (body, true),
                _ => (Vec::new(), false),
            }
        } else if let Some(n) = length {
            (rest[..rest.len().min(n)].to_vec(), rest.len() >= n)
        } else {
            (rest.to_vec(), false) // until the connection closes
        };
        return Some(Response { status, head_lines, body, encoded, complete });
    }
}

/// A chunked body and how much of `data` it took; `None` while it isn't all there yet.
pub fn dechunk(data: &[u8]) -> Result<Option<(Vec<u8>, usize)>, &'static str> {
    let (mut out, mut at) = (Vec::new(), 0);
    loop {
        let Some(line) = find(&data[at..], b"\r\n") else { return Ok(None) };
        let size = crate::credproxy::chunk_size(&data[at..at + line + 2]).ok_or("a malformed chunk size")?;
        at += line + 2;
        if size == 0 {
            // trailers, up to an empty line
            loop {
                let Some(line) = find(&data[at..], b"\r\n") else { return Ok(None) };
                at += line + 2;
                if line == 0 {
                    return Ok(Some((out, at)));
                }
            }
        }
        let size = usize::try_from(size).ok().filter(|n| *n <= MAX_ANSWER).ok_or("a chunk that's too large")?;
        if data.len() < at + size + 2 {
            return Ok(None);
        }
        if &data[at + size..at + size + 2] != b"\r\n" {
            return Err("a chunk longer than its size");
        }
        out.extend_from_slice(&data[at..at + size]);
        at += size + 2;
    }
}

/// What became of a token answer.
#[derive(Debug, PartialEq)]
pub enum Captured {
    /// The tokens are kept and the box got the sentinels
    Kept,
    /// The provider said no: passed on
    Refused(u16),
    /// The box got an error instead, saying this
    Withheld(String),
}

/// Keeps the tokens in a token-endpoint answer and returns what the box gets: the answer with the sentinels in
/// their place, the provider's error, or an error of ours. `refresh`: it answers a refresh of the sign-in we hold.
pub fn token_response(spec: &OAuthSpec, service: &str, store: &dyn TokenStore, refresh: bool, raw: &[u8]) -> (Vec<u8>, Captured) {
    // Without what we hold, we can't tell whose account this is or whether an error quotes our tokens
    match store.load(service).and_then(|held| keep(spec, service, store, refresh, held.as_ref(), raw)) {
        Ok(out) => out,
        Err(e) => {
            let why = format!("{e:#}");
            (withheld(&why), Captured::Withheld(why))
        }
    }
}

fn keep(spec: &OAuthSpec, service: &str, store: &dyn TokenStore, refresh: bool, held: Option<&Tokens>, raw: &[u8]) -> Result<(Vec<u8>, Captured)> {
    let resp = parse_response(raw).filter(|r| !r.encoded).with_context(|| format!("couldn't read {service}'s answer"))?;
    let sentinels = &spec.sentinels;
    if !(200..300).contains(&resp.status) {
        // An error could quote what we sent
        let body = String::from_utf8_lossy(&resp.body).into_owned();
        return Ok((rebuilt(&resp, &body, spec, held), Captured::Refused(resp.status)));
    }
    let mut json: Value = serde_json::from_slice(&resp.body).ok().filter(Value::is_object).with_context(|| format!("{service}'s answer isn't JSON"))?;
    let access = json["access_token"].as_str().filter(|t| !t.is_empty()).with_context(|| format!("{service}'s answer has no access_token"))?.to_owned();
    let account = account_of(&json);
    // A box could sign in to someone else's account; every other box's work would then go there
    let other = |h: &Tokens| h.account != account && !(refresh && (h.account.is_none() || account.is_none()));
    if held.is_some_and(other) {
        bail!("a sign-in to another {service} account is already kept; to replace it, first run: elpis secret logout {service}");
    }
    let renewed = held.filter(|_| refresh);
    let new_refresh = json["refresh_token"].as_str().map(str::to_owned);
    let tokens = Tokens {
        access,
        refresh: new_refresh.clone().or_else(|| renewed.map(|t| t.refresh.clone())).unwrap_or_default(),
        expires_at: now_ms().saturating_add(seconds(&json["expires_in"]).unwrap_or(3600).saturating_mul(1000)),
        scopes: match json["scope"].as_str() {
            Some(s) => s.split_whitespace().map(str::to_owned).collect(),
            None => renewed.map(|t| t.scopes.clone()).unwrap_or_default(),
        },
        account: account.or_else(|| renewed.and_then(|t| t.account.clone())),
    };
    // Kept first: the box must not hold sentinels for tokens that were lost
    store.save(service, &tokens).context("couldn't keep the sign-in")?;

    let fields = json.as_object_mut().expect("checked above");
    // Another token beside the ones we know (a session or device token) would be usable in the box
    fields.retain(|k, v| !(k.ends_with("_token") && v.is_string()) || matches!(k.as_str(), "access_token" | "refresh_token" | "id_token"));
    if let Some(id) = fields.get_mut("id_token") {
        *id = Value::from(without_signature(id.as_str().unwrap_or_default()));
    }
    fields.insert("access_token".into(), Value::from(sentinels.access_token.clone()));
    if new_refresh.is_some() {
        fields.insert("refresh_token".into(), Value::from(sentinels.refresh_token.clone()));
    }
    Ok((rebuilt(&resp, &json.to_string(), spec, Some(&tokens)), Captured::Kept))
}

/// The response with `body`, as the connection's last, and the sentinels wherever it quotes `real` tokens.
fn rebuilt(resp: &Response, body: &str, spec: &OAuthSpec, real: Option<&Tokens>) -> Vec<u8> {
    let s = &spec.sentinels;
    let pairs: Vec<(&str, &str)> = real.iter().flat_map(|t| [(t.access.as_str(), s.access_token.as_str()), (t.refresh.as_str(), s.refresh_token.as_str())]).filter(|(r, _)| !r.is_empty()).collect();
    let hide = |text: &str| pairs.iter().fold(text.to_owned(), |t, (real, sentinel)| t.replace(real, sentinel));
    let body = hide(body);
    let mut out = String::new();
    for line in &resp.head_lines {
        let name = line.split(':').next().unwrap_or("").trim();
        if !["content-length", "transfer-encoding", "connection", "content-encoding"].iter().any(|h| name.eq_ignore_ascii_case(h)) {
            out.push_str(&hide(line));
            out.push_str("\r\n");
        }
    }
    out.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()));
    out.into_bytes()
}

fn seconds(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_f64().map(|f| f as u64)).or_else(|| v.as_str()?.parse().ok())
}

/// Which account an answer is for: its `account.uuid`, or the subject of its ID token.
fn account_of(json: &Value) -> Option<String> {
    let uuid = json["account"]["uuid"].as_str().map(str::to_owned);
    uuid.or_else(|| {
        let claims = json["id_token"].as_str()?.split('.').nth(1)?.replace('-', "+").replace('_', "/");
        let claims: Value = serde_json::from_slice(&crate::credproxy::base64_decode(&claims)?).ok()?;
        claims["sub"].as_str().map(str::to_owned)
    })
}

/// An ID token whose claims can still be read (agents look up the account in it) but that no server accepts: some
/// providers give out an API key for a valid one.
fn without_signature(jwt: &str) -> String {
    match jwt.split('.').collect::<Vec<_>>()[..] {
        [head, claims, _] => format!("{head}.{claims}.cHJveHktbWFuYWdlZA"), // "proxy-managed"
        _ => String::new(),
    }
}

pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    pub struct MapStore(pub Mutex<HashMap<String, Tokens>>);
    impl TokenStore for MapStore {
        fn load(&self, service: &str) -> Result<Option<Tokens>> {
            Ok(self.0.lock().unwrap().get(service).cloned())
        }
        fn save(&self, service: &str, tokens: &Tokens) -> Result<()> {
            self.0.lock().unwrap().insert(service.into(), tokens.clone());
            Ok(())
        }
    }

    /// Holds a sign-in, but its key can't be had: the keyring is locked.
    pub struct Locked;
    impl TokenStore for Locked {
        fn load(&self, service: &str) -> Result<Option<Tokens>> {
            bail!("the {service} sign-in can't be read: the keyring is locked")
        }
        fn save(&self, _: &str, _: &Tokens) -> Result<()> {
            bail!("the keyring is locked")
        }
    }

    fn spec(file: &str) -> OAuthSpec {
        serde_yaml::from_str(&format!(
            "tokenEndpoint: {{host: auth.example.com, path: /oauth/token}}\nresourceHosts: [api.example.com]\nsentinels: {{accessToken: AT-SENTINEL, refreshToken: RT-SENTINEL}}\n{file}"
        ))
        .unwrap()
    }

    fn tokens(expires_in_ms: i64) -> Tokens {
        Tokens { access: "real-at".into(), refresh: "real-rt".into(), expires_at: (now_ms() as i64 + expires_in_ms) as u64, scopes: vec!["a".into(), "b".into()], account: None }
    }

    fn holding(t: Tokens) -> MapStore {
        let store = MapStore::default();
        store.save("svc", &t).unwrap();
        store
    }

    fn ok(body: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    #[test]
    fn template_file() {
        let s = spec("credentialFile:\n  path: ~/.x/creds.json\n  template: '{\"o\":{\"a\":\"{{.AccessToken}}\",\"r\":\"{{.RefreshToken}}\",\"e\":{{.ExpiresAt}},\"s\":{{.ScopesJSON}}}{{if .PrimaryApiKey}},\"k\":\"{{.PrimaryApiKey}}\"{{end}}}'\n");
        let t = Tokens { expires_at: 123, ..tokens(0) };
        let (path, content) = credential_file(&s, &t).unwrap();
        assert_eq!(path, "~/.x/creds.json");
        assert_eq!(content, r#"{"o":{"a":"AT-SENTINEL","r":"RT-SENTINEL","e":123,"s":["a","b"]}}"#);
    }

    #[test]
    fn structure_file() {
        let s = spec("credentialFile:\n  path: /a.json\n  structure:\n    svc:\n      type: oauth\n      access: \"{{.AccessToken}}\"\n      expires: \"{{.ExpiresAt}}\"\n");
        let (_, content) = credential_file(&s, &Tokens { expires_at: 99, ..tokens(0) }).unwrap();
        let v: Value = serde_json::from_str(&content).unwrap();
        assert_eq!((v["svc"]["access"].as_str(), v["svc"]["expires"].as_u64(), v["svc"]["type"].as_str()), (Some("AT-SENTINEL"), Some(99), Some("oauth")));
    }

    #[test]
    fn refresh_sends_the_real_token_or_is_answered_here() {
        let s = spec("");
        let json = br#"{"client_id":"RT-SENTINEL","grant_type":"refresh_token","refresh_token":"RT-SENTINEL"}"#;
        let form = b"grant_type=refresh_token&refresh_token=RT%2DSENTINEL&client_id=a+b";
        // Nearly expired: sent on, with the real token in its own field and nowhere else
        let sent = |body: &[u8], t: &Tokens, again| match token_request(&s, Some(t), body, again) {
            TokenRequest::Capture { body, refresh: true } => String::from_utf8(body).unwrap(),
            other => panic!("{other:?}"),
        };
        assert_eq!(sent(json, &tokens(60_000), false), r#"{"client_id":"RT-SENTINEL","grant_type":"refresh_token","refresh_token":"real-rt"}"#);
        assert_eq!(sent(form, &Tokens { refresh: "r&t".into(), ..tokens(60_000) }, false), "grant_type=refresh_token&refresh_token=r%26t&client_id=a%20b");
        // Still fresh: answered here, with sentinels only; asked again, the provider decides
        for body in [&json[..], &form[..]] {
            let TokenRequest::Answer(r) = token_request(&s, Some(&tokens(3_600_000)), body, false) else { panic!("should answer") };
            let text = String::from_utf8(r).unwrap();
            assert!(text.starts_with("HTTP/1.1 200") && text.contains("AT-SENTINEL") && !text.contains("real"), "{text}");
            assert!(sent(body, &tokens(3_600_000), true).contains("real-rt"));
        }
    }

    #[test]
    fn requests_that_are_not_ours_pass() {
        let (s, t) = (spec(""), tokens(60_000));
        for body in [
            &br#"{"grant_type":"refresh_token","refresh_token":"the-boxs-own"}"#[..],
            b"grant_type=refresh_token&refresh_token=RT-SENTINEL&refresh_token=RT-SENTINEL",
            br#"{"grant_type":"urn:ietf:params:oauth:grant-type:token-exchange","subject_token":"RT-SENTINEL"}"#,
            br#"["refresh_token","RT-SENTINEL"]"#,
            b"RT-SENTINEL",
            b"",
            b"\xff\xfe",
        ] {
            assert_eq!(token_request(&s, Some(&t), body, false), TokenRequest::Pass, "{}", String::from_utf8_lossy(body));
        }
        // Signed out on the host: the sentinel is only a sentinel
        assert_eq!(token_request(&s, None, br#"{"grant_type":"refresh_token","refresh_token":"RT-SENTINEL"}"#, false), TokenRequest::Pass);
        assert!(matches!(token_request(&s, None, b"grant_type=authorization_code&code=xyz", false), TokenRequest::Capture { refresh: false, body } if body == b"grant_type=authorization_code&code=xyz"));
    }

    #[test]
    fn a_sign_in_is_kept_and_masked() {
        let s = spec("");
        let store = MapStore::default();
        let claims = crate::credproxy::base64_encode(br#"{"sub":"user-1","email":"me@example.com"}"#).replace('=', "").replace('+', "-").replace('/', "_");
        let body = serde_json::json!({ "token_type": "Bearer", "access_token": "real-at", "refresh_token": "real-rt", "expires_in": "3600", "scope": "x y",
            "id_token": format!("aGVhZA.{claims}.real-signature"), "device_token": "real-device", "note": "again: real-at", "account": { "name": "me" } })
        .to_string();
        let raw = format!("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n", body.len());
        assert!(response_complete(raw.as_bytes()) && !response_complete(&raw.as_bytes()[..raw.len() - 2]));
        let (out, what) = token_response(&s, "svc", &store, false, raw.as_bytes());
        assert_eq!(what, Captured::Kept);
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("real-") && text.contains("AT-SENTINEL") && text.contains("RT-SENTINEL"), "{text}");
        assert!(text.contains(&claims) && text.contains("\"name\":\"me\"") && !text.to_ascii_lowercase().contains("transfer-encoding"), "{text}");
        let kept = store.load("svc").unwrap().unwrap();
        assert_eq!((kept.access.as_str(), kept.refresh.as_str(), kept.scopes.len(), kept.account.as_deref()), ("real-at", "real-rt", 2, Some("user-1")));
        assert!(kept.expires_at > now_ms() + 3_500_000);
    }

    #[test]
    fn a_refresh_keeps_what_the_answer_leaves_out() {
        let store = holding(Tokens { account: Some("me".into()), ..tokens(0) });
        let (out, what) = token_response(&spec(""), "svc", &store, true, &ok(r#"{"access_token":"new-at","expires_in":60}"#));
        assert_eq!(what, Captured::Kept);
        assert!(!String::from_utf8(out).unwrap().contains("refresh_token"));
        let kept = store.load("svc").unwrap().unwrap();
        assert_eq!((kept.access.as_str(), kept.refresh.as_str(), kept.scopes.len(), kept.account.as_deref()), ("new-at", "real-rt", 2, Some("me")));
    }

    #[test]
    fn a_box_cannot_swap_the_kept_sign_in_for_another_account() {
        let answer = |uuid: &str| ok(&serde_json::json!({ "access_token": "new-at", "refresh_token": "new-rt", "account": { "uuid": uuid } }).to_string());
        for held in [Some("mine".to_owned()), None] {
            let store = holding(Tokens { account: held, ..tokens(0) });
            let (out, what) = token_response(&spec(""), "svc", &store, false, &answer("theirs"));
            assert!(matches!(what, Captured::Withheld(_)) && !String::from_utf8(out).unwrap().contains("new-"));
            assert_eq!(store.load("svc").unwrap().unwrap().access, "real-at");
        }
        // Signing in again to the same account is how an ended sign-in is renewed
        let store = holding(Tokens { account: Some("mine".into()), ..tokens(0) });
        assert_eq!(token_response(&spec(""), "svc", &store, false, &answer("mine")).1, Captured::Kept);
        assert_eq!(store.load("svc").unwrap().unwrap().access, "new-at");
        assert!(matches!(token_response(&spec(""), "svc", &store, true, &answer("theirs")).1, Captured::Withheld(_)), "nor by a refresh");
    }

    #[test]
    fn a_providers_error_passes_without_what_we_sent() {
        let store = holding(tokens(0));
        let body = r#"{"error":"invalid_grant","error_description":"real-rt is unknown"}"#;
        let raw = format!("HTTP/1.1 400 Bad Request\r\nX-Request: 7 real-rt\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let (out, what) = token_response(&spec(""), "svc", &store, true, raw.as_bytes());
        let text = String::from_utf8(out).unwrap();
        assert_eq!(what, Captured::Refused(400));
        assert!(text.starts_with("HTTP/1.1 400") && text.contains("X-Request: 7") && text.contains("RT-SENTINEL is unknown") && !text.contains("real-rt"), "{text}");
        assert_eq!(store.load("svc").unwrap().unwrap().refresh, "real-rt", "a refusal doesn't lose the sign-in");
    }

    #[test]
    fn an_answer_we_cannot_read_is_withheld() {
        let store = MapStore::default();
        for raw in [
            &b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 7\r\n\r\nreal-at"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nreal-at",
            b"HTTP/1.1 200 OK\r\nContent-Length: 21\r\n\r\n{\"api_key\":\"real-at\"}",
            b"rest of another answer HTTP/1.1 200 OK\r\n\r\n{\"access_token\":\"real-at\"}",
            b"real-at",
            b"",
        ] {
            let (out, what) = token_response(&spec(""), "svc", &store, false, raw);
            let text = String::from_utf8(out).unwrap();
            assert!(matches!(what, Captured::Withheld(_)) && text.starts_with("HTTP/1.1 502") && !text.contains("real-at"), "{text}");
        }
        assert!(store.load("svc").unwrap().is_none());
    }

    #[test]
    fn an_answer_that_comes_while_the_store_is_locked_is_withheld() {
        for raw in [&b"HTTP/1.1 200 OK\r\nContent-Length: 26\r\n\r\n{\"access_token\":\"real-at\"}"[..], b"HTTP/1.1 400 Bad Request\r\nContent-Length: 7\r\n\r\nreal-rt"] {
            let (out, what) = token_response(&spec(""), "svc", &Locked, true, raw);
            let text = String::from_utf8(out).unwrap();
            assert!(matches!(what, Captured::Withheld(_)) && text.contains("keyring is locked") && !text.contains("real-"), "{text}");
        }
    }

    #[test]
    fn files_hold_large_tokens_encrypted_per_service() {
        let dir = elpis_testdir::temp_dir("sign-ins");
        let store = FileStore { dir: dir.clone() };
        let big = Tokens { access: "real-at".repeat(1000), ..tokens(60_000) };
        store.save("Svc", &big).unwrap();
        assert_eq!(store.load("svc").unwrap(), Some(big.clone()));
        assert_eq!(store.list(), ["svc"]);
        let sealed = std::fs::read(dir.join("svc.sign-in.dat")).unwrap();
        assert!(find(&sealed, b"real-at").is_none(), "the file holds the token in the clear");
        // Another service's file, a damaged one, and names that aren't a service's
        std::fs::copy(dir.join("svc.sign-in.dat"), dir.join("other.sign-in.dat")).unwrap();
        assert!(store.load("other").unwrap().is_none());
        std::fs::write(dir.join("other.sign-in.dat"), &sealed[..sealed.len() / 2]).unwrap();
        assert!(store.load("other").unwrap().is_none());
        for name in ["registry.ghcr.io", "capsule-key.me", "../svc", "a/b", ""] {
            assert!(store.save(name, &big).is_err() && store.load(name).unwrap().is_none(), "{name:?}");
        }
        assert!(store.forget("svc").unwrap() && !store.forget("svc").unwrap() && store.load("svc").unwrap().is_none());
    }

    #[test]
    fn one_refresh_at_a_time() {
        let dir = elpis_testdir::temp_dir("sign-in-lock");
        let store = std::sync::Arc::new(FileStore { dir: dir.clone() });
        let held = store.lock("svc").unwrap();
        let (s, start) = (store.clone(), Instant::now());
        let other = std::thread::spawn(move || {
            assert!(s.lock("svc").is_some());
            start.elapsed()
        });
        assert!(store.lock("another").is_some(), "other services aren't held up");
        std::thread::sleep(Duration::from_millis(200));
        drop(held);
        assert!(other.join().unwrap() >= Duration::from_millis(200));
    }
}
