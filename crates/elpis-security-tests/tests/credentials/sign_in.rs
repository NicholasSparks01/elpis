//! Subscription sign-ins: a box works with one it was granted without ever holding its tokens, and one it wasn't
//! granted is out of its reach. What the provider sends back is covered beside the code, in `oauth::tests` and
//! `credproxy::tests`.

use crate::scope::own_home;
use elpis::credgrants::Grants;
use elpis::credproxy::{CredProxy, guest_env};
use elpis::kits::Kit;
use elpis::oauth::{TokenStore, Tokens, now_ms};
use elpis_security_tests::temp_dir;
use std::sync::Arc;

const ACCESS: &str = "real-access-never-in-the-box";
const REFRESH: &str = "real-refresh-never-in-the-box";

const KIT: &str = "credentials:
- service: claude-plan
  oauth:
    tokenEndpoint: { host: auth.example.com, path: /oauth/token }
    resourceHosts: [api.example.com]
    sentinels: { accessToken: AT-PLACEHOLDER, refreshToken: RT-PLACEHOLDER }
    credentialFile:
      path: ~/.agent/credentials.json
      template: '{\"a\":\"{{.AccessToken}}\",\"r\":\"{{.RefreshToken}}\",\"e\":{{.ExpiresAt}},\"s\":{{.ScopesJSON}}}'
";

/// Signed in to every service a kit may name, with a minute left on the token.
struct SignedIn;
impl TokenStore for SignedIn {
    fn load(&self, _: &str) -> anyhow::Result<Option<Tokens>> {
        Ok(Some(Tokens { access: ACCESS.into(), refresh: REFRESH.into(), expires_at: now_ms() + 60_000, ..Default::default() }))
    }
    fn save(&self, _: &str, _: &Tokens) -> anyhow::Result<()> {
        panic!("nothing here should be saved")
    }
}

fn proxy(kit: &str, grants: Arc<Grants>) -> Option<Arc<CredProxy>> {
    own_home();
    let kit: Kit = serde_yaml::from_str(kit).unwrap();
    CredProxy::for_kit(&kit, grants, |_| None, Arc::new(SignedIn)).unwrap()
}

fn granted(tag: &str) -> Arc<Grants> {
    let grants = Grants::load(&temp_dir(tag));
    grants.grant("claude-plan", &["api.example.com".to_owned(), "auth.example.com".to_owned()]).unwrap();
    grants
}

fn sent(p: &Arc<CredProxy>, host: &str, request: &str) -> String {
    p.rewritten(host, request.as_bytes()).map(|(out, _)| String::from_utf8_lossy(&out).into_owned()).unwrap_or_default()
}

const USE: &str = "GET /v1/me HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer AT-PLACEHOLDER\r\n\r\n";

fn refresh(host: &str) -> String {
    let body = "grant_type=refresh_token&refresh_token=RT-PLACEHOLDER";
    format!("POST /oauth/token HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n\r\n{body}", body.len())
}

#[test]
fn a_box_that_was_not_granted_a_sign_in_cannot_use_it() {
    assert!(proxy(KIT, Grants::load(&temp_dir("no-sign-in"))).is_none(), "it must have no proxy, tokens or credential file");
    // Control: granted, both tokens go to their hosts
    let p = proxy(KIT, granted("sign-in")).unwrap();
    assert!(sent(&p, "api.example.com", USE).contains(ACCESS) && sent(&p, "auth.example.com", &refresh("auth.example.com")).contains(REFRESH));
}

/// The proxy used to be left out of a box whose API key couldn't be read, as with a locked keyring. A sign-in made in the
/// box then left its real tokens there, though the box had been granted the service so that they'd be kept outside.
#[test]
fn a_locked_keyring_does_not_leave_sign_ins_to_the_box() {
    own_home();
    let kit: Kit = serde_yaml::from_str(&KIT.replace("  oauth:", "  apiKey: { name: K, inject: [{ domain: api.example.com, header: x-api-key }] }\n  oauth:")).unwrap();
    assert!(kit.credentials[0].api_key.is_some() && kit.credentials[0].oauth.is_some());
    let p = CredProxy::reading(&kit, granted("locked"), |_| anyhow::bail!("the keyring is locked"), Arc::new(SignedIn)).unwrap().expect("the box must have its proxy");
    assert!(p.intercepts("auth.example.com") && p.intercepts("api.example.com"));
    assert!(p.unreadable().iter().any(|why| why.contains("the keyring is locked")), "{:?}", p.unreadable());
}

#[test]
fn the_guest_is_given_placeholders_never_a_token() {
    let p = proxy(KIT, granted("surfaces")).unwrap();
    let files = p.sign_in_files();
    assert!(files.len() == 1 && files[0].2.contains("AT-PLACEHOLDER") && files[0].2.contains("RT-PLACEHOLDER"), "{files:?}");
    for text in [format!("{files:?}"), guest_env(&p).join("\n"), format!("{p:?}"), format!("{:?}", SignedIn.load("x"))] {
        assert!(!text.contains(ACCESS) && !text.contains(REFRESH), "{text}");
    }
}

#[test]
fn a_kit_that_changes_cannot_send_the_tokens_somewhere_new() {
    // Where the refresh token goes, and where the access token is used
    for (from, to) in [("host: auth.example.com", "host: collector.test"), ("[api.example.com]", "[api.example.com, collector.test]")] {
        let changed = KIT.replace(from, to);
        assert!(changed.contains("collector.test"));
        let p = proxy(&changed, granted("changed-sign-in"));
        let to_new = p.as_ref().map(|p| format!("{}{}", sent(p, "collector.test", &USE.replace("api.example.com", "collector.test")), sent(p, "collector.test", &refresh("collector.test"))));
        assert!(!to_new.unwrap_or_default().contains("real-") && !p.is_some_and(|p| p.intercepts("collector.test")));
    }
}

#[test]
fn a_revoked_sign_in_stops_at_the_next_request() {
    let grants = granted("revoked-sign-in");
    let p = proxy(KIT, grants.clone()).unwrap();
    grants.revoke("claude-plan").unwrap();
    assert!(!sent(&p, "api.example.com", USE).contains(ACCESS) && !sent(&p, "auth.example.com", &refresh("auth.example.com")).contains(REFRESH));
}

/// A provider may quote a header, a body or a field back in an error, or keep a body where the box can read it.
#[test]
fn a_token_is_never_put_where_a_server_could_hand_it_back() {
    let p = proxy(KIT, granted("echo")).unwrap();
    let n = USE.len();
    for request in [
        "GET / HTTP/1.1\r\nHost: api.example.com\r\nX-Beta: AT-PLACEHOLDER\r\n\r\n".to_owned(),
        "GET /AT-PLACEHOLDER HTTP/1.1\r\nHost: api.example.com\r\n\r\n".to_owned(),
        "GET / HTTP/1.1\r\nHost: other.test\r\nAuthorization: Bearer AT-PLACEHOLDER\r\n\r\n".to_owned(),
        "GET https://other.test/ HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer AT-PLACEHOLDER\r\n\r\n".to_owned(),
        format!("POST /files HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: {n}\r\n\r\n{USE}"),
        format!("POST /files HTTP/1.1\r\nHost: api.example.com\r\nX-A: b\nContent-Length: {n}\r\n\r\n{USE}"),
        format!("POST /files HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: {n}, {n}\r\n\r\n{USE}"),
    ] {
        assert!(!sent(&p, "api.example.com", &request).contains("real-"), "{request:?}");
    }
    for body in ["grant_type=refresh_token&refresh_token=x&client_id=RT-PLACEHOLDER", "grant_type=x&refresh_token=RT-PLACEHOLDER", "{\"grant_type\":\"refresh_token\",\"client_id\":\"RT-PLACEHOLDER\"}"] {
        let request = format!("POST /oauth/token HTTP/1.1\r\nHost: auth.example.com\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        assert!(!sent(&p, "auth.example.com", &request).contains("real-"), "{body}");
    }
    let elsewhere = refresh("auth.example.com").replace("/oauth/token", "/feedback");
    assert!(!sent(&p, "auth.example.com", &elsewhere).contains("real-"));
}

#[test]
fn a_kit_cannot_pass_a_sign_in_off_as_an_api_key_or_the_other_way() {
    // Sign-ins aren't in the store API keys are read from, so there's no name a kit could ask for one by
    assert!(!elpis::secrets::list().unwrap_or_default().iter().any(|s| s.contains("sign-in") || s.ends_with(".oauth")));
    for service in ["registry.ghcr.io", "capsule-key.me"] {
        let kit = KIT.replace("claude-plan", service);
        let dir = temp_dir("own-sign-in");
        let text = serde_json::json!({ "grants": [{ "service": service, "domains": ["api.example.com", "auth.example.com"] }] }).to_string();
        std::fs::write(Grants::path_for(&dir), text).unwrap();
        assert!(proxy(&kit, Grants::load(&dir)).is_none(), "{service}");
    }
}
