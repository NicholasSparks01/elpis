//! Subscription sign-in (OAuth) through the credential proxy.
//!
//! A kit's credential can carry an `oauth` block: the provider's token endpoint, the hosts the access token
//! is used on, two sentinel strings, and a credential file for the agent. The box never holds a usable token:
//!
//! - **Capture.** When the agent signs in from inside the box, the token endpoint's answer passes through the
//!   proxy. The real tokens are stored on the host (Windows Credential Manager, `elpis/SERVICE.oauth`) and
//!   the box receives the sentinels in their place, so it saves those.
//! - **Use.** On the service's hosts, a request header carrying the access sentinel gets the real token.
//! - **Refresh.** A refresh request carries the refresh sentinel; the proxy puts the real refresh token in
//!   the body, stores what comes back and masks it again. When the stored token is still fresh (another box
//!   just refreshed it), the proxy answers locally, so boxes sharing a sign-in don't race on rotating
//!   refresh tokens.
//! - **New boxes.** When tokens are stored, the kit's credential file is written into the box at start,
//!   with the sentinels and the real expiry, so the agent starts signed in.
//!
//! An API key stored for the same service wins: the box is then in API-key mode and no file is written.

use crate::kits::OAuthSpec;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};

/// A refresh is answered locally when the stored access token has at least this long left.
const FRESH_FOR_MS: u64 = 10 * 60 * 1000;

/// The real tokens for a service, as stored on the host.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Tokens {
    pub access: String,
    pub refresh: String,
    /// Unix time in ms
    pub expires_at: u64,
    #[serde(default)]
    pub scopes: Vec<String>,
}

/// Where tokens live. Credential Manager in the product; a map in tests.
pub trait TokenStore: Send + Sync {
    fn load(&self, service: &str) -> Option<Tokens>;
    fn save(&self, service: &str, tokens: &Tokens) -> Result<()>;
}

/// Tokens in Windows Credential Manager, as `elpis/SERVICE.oauth`.
pub struct CredentialStore;

pub fn secret_name(service: &str) -> String {
    format!("{service}.oauth")
}

impl TokenStore for CredentialStore {
    fn load(&self, service: &str) -> Option<Tokens> {
        serde_json::from_str(&crate::secrets::get(&secret_name(service))?).ok()
    }
    fn save(&self, service: &str, tokens: &Tokens) -> Result<()> {
        crate::secrets::set(&secret_name(service), &serde_json::to_string(tokens)?)
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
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

/// A root shell script writing `content` at `path` for `user` (`~/` is that user's home), mode 0600.
pub fn write_script() -> &'static str {
    r#"h=$(getent passwd "$3" 2>/dev/null | cut -d: -f6); [ -n "$h" ] || h=/root
case "$1" in "~/"*) p="$h/${1#\~/}" ;; *) p="$1" ;; esac
mkdir -p "$(dirname "$p")" && printf '%s' "$2" > "$p" && chmod 600 "$p" && { [ -z "$3" ] || chown "$3:$(id -g "$3" 2>/dev/null || echo 0)" "$p"; }
d=$(dirname "$p"); while [ "$d" != "$h" ] && [ "$d" != "/" ] && [ -n "$3" ]; do chown "$3:$(id -g "$3")" "$d" 2>/dev/null; d=$(dirname "$d"); done"#
}

// ---- the token endpoint ----

/// What to do with a request to the token endpoint, given its body.
pub enum TokenRequest {
    /// Send this body upstream and capture the answer
    Forward(Vec<u8>),
    /// Answer the box with this response; nothing goes upstream
    Answer(Vec<u8>),
}

/// The body with the refresh sentinel swapped for the real refresh token; or, for a refresh while the stored
/// token is still fresh, a local answer.
pub fn token_request(spec: &OAuthSpec, stored: Option<&Tokens>, body: &[u8]) -> TokenRequest {
    let sentinel = spec.sentinels.refresh_token.as_bytes();
    let is_refresh = !sentinel.is_empty() && find(body, sentinel).is_some();
    let Some(t) = stored.filter(|_| is_refresh) else {
        return TokenRequest::Forward(body.to_vec());
    };
    if t.expires_at > now_ms() + FRESH_FOR_MS {
        return TokenRequest::Answer(local_answer(spec, t));
    }
    TokenRequest::Forward(replace_all(body, sentinel, t.refresh.as_bytes()))
}

fn local_answer(spec: &OAuthSpec, t: &Tokens) -> Vec<u8> {
    let body = serde_json::json!({
        "token_type": "Bearer",
        "access_token": spec.sentinels.access_token,
        "refresh_token": spec.sentinels.refresh_token,
        "expires_in": t.expires_at.saturating_sub(now_ms()) / 1000,
        "scope": t.scopes.join(" "),
    })
    .to_string();
    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}

/// Whether `raw` (a response as read so far) holds a whole response.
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

fn parse_response(raw: &[u8]) -> Option<Response<'_>> {
    let end = find(raw, b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next()?;
    let status = status_line.split(' ').nth(1)?.parse().ok()?;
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
    let rest = &raw[end + 4..];
    let (body, complete) = if chunked {
        match dechunk(rest) {
            Some(b) => (b, true),
            None => (Vec::new(), false),
        }
    } else if let Some(n) = length {
        (rest[..rest.len().min(n)].to_vec(), rest.len() >= n)
    } else {
        (rest.to_vec(), false) // until the connection closes
    };
    Some(Response { status, head_lines, body, encoded, complete })
}

fn dechunk(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = find(data, b"\r\n")?;
        let size_text = std::str::from_utf8(&data[..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if data.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

/// What happened to a token response.
#[derive(Debug, PartialEq)]
pub enum Captured {
    /// New tokens were stored and the box got the sentinels
    Stored,
    /// Not a success with tokens in it (an error, or a format we can't read): passed on unchanged
    Passed(String),
}

/// Stores the tokens in a token-endpoint response and returns the response with the sentinels in their place.
/// Anything that isn't a readable success is passed through unchanged.
pub fn token_response(spec: &OAuthSpec, service: &str, store: &dyn TokenStore, raw: &[u8]) -> (Vec<u8>, Captured) {
    let Some(resp) = parse_response(raw) else { return (raw.to_vec(), Captured::Passed("unreadable response".into())) };
    if resp.encoded {
        return (raw.to_vec(), Captured::Passed("compressed response".into()));
    }
    if !(200..300).contains(&resp.status) {
        return (raw.to_vec(), Captured::Passed(format!("HTTP {}", resp.status)));
    }
    let Ok(mut json) = serde_json::from_slice::<Value>(&resp.body) else {
        return (raw.to_vec(), Captured::Passed("not JSON".into()));
    };
    let Some(access) = json["access_token"].as_str().map(str::to_owned) else {
        return (raw.to_vec(), Captured::Passed("no access_token".into()));
    };
    let previous = store.load(service);
    let refresh = json["refresh_token"].as_str().map(str::to_owned).or_else(|| previous.as_ref().map(|p| p.refresh.clone())).unwrap_or_default();
    let expires_at = match json["expires_in"].as_u64() {
        Some(s) => now_ms() + s * 1000,
        None => previous.as_ref().map_or(0, |p| p.expires_at),
    };
    let scopes = match json["scope"].as_str() {
        Some(s) => s.split_whitespace().map(str::to_owned).collect(),
        None => previous.map(|p| p.scopes).unwrap_or_default(),
    };
    if let Err(e) = store.save(service, &Tokens { access, refresh, expires_at, scopes }) {
        // Don't hand the box real tokens we couldn't keep: it would hold them, and the swap couldn't work
        return (error_response(&format!("elpis couldn't store the sign-in: {e:#}")), Captured::Passed("store failed".into()));
    }
    json["access_token"] = Value::from(spec.sentinels.access_token.clone());
    if json.get("refresh_token").is_some() {
        json["refresh_token"] = Value::from(spec.sentinels.refresh_token.clone());
    }
    let body = json.to_string();
    let mut out = String::new();
    for line in &resp.head_lines {
        let name = line.split(':').next().unwrap_or("").trim();
        if ["content-length", "transfer-encoding", "connection"].iter().any(|h| name.eq_ignore_ascii_case(h)) {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()));
    (out.into_bytes(), Captured::Stored)
}

fn error_response(message: &str) -> Vec<u8> {
    let body = serde_json::json!({ "error": "server_error", "error_description": message }).to_string();
    format!("HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}

// ---- helpers ----

pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

pub fn replace_all(hay: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len());
    let mut rest = hay;
    while let Some(i) = find(rest, from) {
        out.extend_from_slice(&rest[..i]);
        out.extend_from_slice(to);
        rest = &rest[i + from.len()..];
    }
    out.extend_from_slice(rest);
    out
}

/// The spec's sentinels, checked: both set and distinct, or the block is unusable.
pub fn check(spec: &OAuthSpec) -> Result<()> {
    let s = &spec.sentinels;
    anyhow::ensure!(!s.access_token.is_empty() && !s.refresh_token.is_empty() && s.access_token != s.refresh_token, "oauth sentinels must be set and distinct");
    anyhow::ensure!(!spec.token_endpoint.host.is_empty() && spec.token_endpoint.path.starts_with('/'), "oauth tokenEndpoint needs a host and a path");
    Ok(())
}

/// The real tokens for an OAuth `service`, for display: when they expire.
pub fn describe(service: &str) -> Option<String> {
    let t = CredentialStore.load(service)?;
    let left = t.expires_at as i64 - now_ms() as i64;
    Some(if left > 0 { format!("signed in, token valid for {} min", left / 60_000) } else { "signed in, token expired (refreshed on next use)".into() })
}

/// Forget the stored sign-in for `service`.
pub fn sign_out(service: &str) -> Result<bool> {
    crate::secrets::remove(&secret_name(service)).context("removing the sign-in")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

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

    fn spec(file: &str) -> OAuthSpec {
        serde_yaml::from_str(&format!(
            "tokenEndpoint: {{host: auth.example.com, path: /oauth/token}}\nresourceHosts: [api.example.com]\nsentinels: {{accessToken: AT-SENTINEL, refreshToken: RT-SENTINEL}}\n{file}"
        ))
        .unwrap()
    }

    fn tokens(expires_in_ms: i64) -> Tokens {
        Tokens { access: "real-at".into(), refresh: "real-rt".into(), expires_at: (now_ms() as i64 + expires_in_ms) as u64, scopes: vec!["a".into(), "b".into()] }
    }

    #[test]
    fn template_file() {
        let s = spec("credentialFile:\n  path: ~/.x/creds.json\n  template: '{\"o\":{\"a\":\"{{.AccessToken}}\",\"r\":\"{{.RefreshToken}}\",\"e\":{{.ExpiresAt}},\"s\":{{.ScopesJSON}}}{{if .PrimaryApiKey}},\"k\":\"{{.PrimaryApiKey}}\"{{end}}}'\n");
        let t = Tokens { expires_at: 123, ..tokens(0) };
        let (path, content) = credential_file(&s, &t).unwrap();
        assert_eq!(path, "~/.x/creds.json");
        assert_eq!(content, r#"{"o":{"a":"AT-SENTINEL","r":"RT-SENTINEL","e":123,"s":["a","b"]}}"#);
        assert!(!content.contains("real"));
    }

    #[test]
    fn structure_file() {
        let s = spec("credentialFile:\n  path: /a.json\n  structure:\n    svc:\n      type: oauth\n      access: \"{{.AccessToken}}\"\n      expires: \"{{.ExpiresAt}}\"\n");
        let (_, content) = credential_file(&s, &Tokens { expires_at: 99, ..tokens(0) }).unwrap();
        let v: Value = serde_json::from_str(&content).unwrap();
        assert_eq!(v["svc"]["access"], "AT-SENTINEL");
        assert_eq!(v["svc"]["expires"], 99);
        assert_eq!(v["svc"]["type"], "oauth");
    }

    #[test]
    fn refresh_swaps_the_token_or_answers_locally() {
        let s = spec("");
        let body = br#"{"grant_type":"refresh_token","refresh_token":"RT-SENTINEL"}"#;
        // nearly expired: forwarded with the real refresh token
        match token_request(&s, Some(&tokens(60_000)), body) {
            TokenRequest::Forward(b) => assert_eq!(b, br#"{"grant_type":"refresh_token","refresh_token":"real-rt"}"#),
            TokenRequest::Answer(_) => panic!("should forward"),
        }
        // still fresh: answered here, with sentinels only
        match token_request(&s, Some(&tokens(3_600_000)), body) {
            TokenRequest::Answer(r) => {
                let text = String::from_utf8(r).unwrap();
                assert!(text.starts_with("HTTP/1.1 200") && text.contains("AT-SENTINEL") && !text.contains("real"), "{text}");
            }
            TokenRequest::Forward(_) => panic!("should answer"),
        }
        // a first sign-in (authorization code): untouched
        let code = b"grant_type=authorization_code&code=xyz";
        assert!(matches!(token_request(&s, None, code), TokenRequest::Forward(b) if b == code));
    }

    #[test]
    fn captures_and_masks_a_token_response() {
        let s = spec("");
        let store = MapStore::default();
        let body = r#"{"token_type":"Bearer","access_token":"real-at","refresh_token":"real-rt","expires_in":3600,"scope":"x y","id_token":"idt"}"#;
        let raw = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n", body.len());
        assert!(response_complete(raw.as_bytes()));
        assert!(!response_complete(&raw.as_bytes()[..raw.len() - 3]));
        let (out, what) = token_response(&s, "svc", &store, raw.as_bytes());
        assert_eq!(what, Captured::Stored);
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("real-") && text.contains("AT-SENTINEL") && text.contains("RT-SENTINEL") && text.contains("idt"), "{text}");
        assert!(!text.to_ascii_lowercase().contains("transfer-encoding"));
        let saved = store.load("svc").unwrap();
        assert_eq!((saved.access.as_str(), saved.refresh.as_str(), saved.scopes.len()), ("real-at", "real-rt", 2));
        assert!(saved.expires_at > now_ms() + 3_500_000);
    }

    #[test]
    fn errors_pass_through() {
        let store = MapStore::default();
        let raw = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 17\r\n\r\n{\"error\":\"nope\"}\n";
        let (out, what) = token_response(&spec(""), "svc", &store, raw);
        assert_eq!(out, raw);
        assert_eq!(what, Captured::Passed("HTTP 400".into()));
        assert!(store.load("svc").is_none());
    }
}
