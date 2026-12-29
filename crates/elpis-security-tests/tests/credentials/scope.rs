use elpis::credgrants::Grants;
use elpis::credproxy::{CredProxy, guest_env, guest_setup_script};
use elpis::kits::Kit;
use elpis_security_tests::temp_dir;
use std::sync::Arc;

const SECRET_A: &str = "sk-live-AAAA-never-in-the-box";
const SECRET_B: &str = "ghp_BBBB_never_in_the_box";

const HOSTS_OWN: &str = "user:registry-password-or-signing-key";

const KIT: &str = "credentials:
- service: anthropic
  apiKey:
    name: ANTHROPIC_API_KEY
    proxyManaged: true
    inject:
    - domain: api.anthropic.com
      header: x-api-key
      format: \"%s\"
- service: github
  apiKey:
    name: \"\"
    inject:
    - domain: api.github.com
      header: Authorization
      format: Bearer %s
- service: unstored
  apiKey:
    name: UNSTORED_KEY
    proxyManaged: true
    inject:
    - domain: api.unstored.test
      header: x-api-key
      format: \"%s\"
";

/// The box in these tests was granted all three, on the kit's hosts.
const GRANTED: [(&str, &str); 3] = [("anthropic", "api.anthropic.com"), ("github", "api.github.com"), ("unstored", "api.unstored.test")];

/// The proxy keeps its CA under the data folder; keep these tests out of the real one.
fn proxy() -> Arc<CredProxy> {
    let grants = Grants::load(&temp_dir("granted"));
    for (service, host) in GRANTED {
        grants.grant(service, &[host.to_owned()]).unwrap();
    }
    proxy_for(KIT, grants).expect("a proxy for the stored services")
}

fn secret(service: &str) -> Option<String> {
    match service {
        "anthropic" => Some(SECRET_A.to_owned()),
        "github" => Some(SECRET_B.to_owned()),
        "registry.ghcr.io" | "capsule-key.me" => Some(HOSTS_OWN.to_owned()),
        _ => None, // "unstored" has no secret
    }
}

fn proxy_for(kit: &str, grants: Arc<Grants>) -> Option<Arc<CredProxy>> {
    static HOME: std::sync::Once = std::sync::Once::new();
    HOME.call_once(|| {
        // SAFETY: set once, before any test thread reads it, in a test binary that never changes it again
        unsafe { std::env::set_var("ELPIS_HOME", temp_dir("home")) };
        // Makes the CA, so that tests running together don't read each other's half-written one
        let grants = Grants::load(&temp_dir("ca"));
        grants.grant(GRANTED[0].0, &[GRANTED[0].1.to_owned()]).unwrap();
        CredProxy::for_kit(&serde_yaml::from_str(KIT).unwrap(), grants, secret).unwrap().expect("a proxy, and with it the CA");
    });
    let kit: Kit = serde_yaml::from_str(kit).unwrap();
    CredProxy::for_kit(&kit, grants, secret).unwrap()
}

#[test]
fn a_key_is_only_for_the_domains_its_kit_lists() {
    let p = proxy();
    assert_eq!(p.rule_for("api.anthropic.com").map(|r| r.service.as_str()), Some("anthropic"));
    assert_eq!(p.rule_for("api.github.com").map(|r| r.service.as_str()), Some("github"));
    // Spellings that a sloppy match would let through
    for host in [
        "anthropic.com", "www.anthropic.com", "x.api.anthropic.com", "api.anthropic.com.evil.test", "evilapi.anthropic.com", "api-anthropic.com",
        "api.anthropic.com@evil.test", "api.anthropic.com:443", "api.anthropic.com/", "api.github.com.attacker.test", "github.com", "", ".", "*",
        "api.anthropic.com\0.evil.test", "api.anthropic.com evil.test", "API.ANTHROPIC.COM.EVIL.TEST", "127.0.0.1", "localhost",
    ] {
        assert!(p.rule_for(host).is_none(), "{host:?} was given a credential");
    }
    // The ones that are the same host, written differently
    for host in ["API.Anthropic.COM", "api.anthropic.com."] {
        assert_eq!(p.rule_for(host).map(|r| r.service.as_str()), Some("anthropic"), "{host:?}");
    }
}

#[test]
fn a_service_without_a_stored_key_gets_no_rule_and_no_variable() {
    let p = proxy();
    assert!(p.rule_for("api.unstored.test").is_none());
    assert_eq!(p.services(), ["anthropic", "github"]);
    assert!(!p.env().iter().any(|e| e.starts_with("UNSTORED_KEY")), "{:?}", p.env());
}

#[test]
fn the_guest_is_given_placeholders_and_a_ca_certificate_never_a_key() {
    let p = proxy();
    let mut surfaces: Vec<(&str, String)> = Vec::new();
    surfaces.push(("env", guest_env(&p).join("\n")));
    surfaces.push(("env()", p.env().join("\n")));
    surfaces.push(("setup script", guest_setup_script(p.ca_pem())));
    surfaces.push(("ca pem", p.ca_pem().to_owned()));
    surfaces.push(("debug", format!("{p:?}")));
    for (what, text) in &surfaces {
        for secret in [SECRET_A, SECRET_B] {
            assert!(!text.contains(secret), "{what} contains a stored key:\n{text}");
        }
        assert!(!text.contains("PRIVATE KEY"), "{what} contains private key material");
    }
    assert!(p.env().iter().any(|e| e == "ANTHROPIC_API_KEY=proxy-managed"), "{:?}", p.env());
    assert!(p.ca_pem().contains("BEGIN CERTIFICATE"));
}

#[test]
fn the_ca_key_is_not_written_where_a_box_can_read_it() {
    // Boxes see their own disks and the folders they were given; the CA key lives in the data folder's proxy
    // folder, which a box is never given. This checks the folder that holds it is what the engine says it is.
    let p = proxy();
    let ca_dir = elpis::credproxy::ca_dir();
    assert!(ca_dir.starts_with(std::env::var_os("ELPIS_HOME").unwrap()));
    assert!(ca_dir.join("ca.key.pem").exists(), "the key file is where docs/credentials.md says it is");
    let key = std::fs::read_to_string(ca_dir.join("ca.key.pem")).unwrap();
    let body = key.lines().nth(1).expect("a PEM body");
    assert!(!p.ca_pem().contains(body), "the certificate handed to boxes contains the CA key");
    assert!(!guest_setup_script(p.ca_pem()).contains(body));
}

#[test]
fn a_box_that_was_not_granted_a_key_gets_none_of_it() {
    // Both keys are stored and the kit asks for both; the box was granted nothing, then only one
    let dir = temp_dir("ungranted");
    assert!(proxy_for(KIT, Grants::load(&dir)).is_none(), "a box with no grants must have no proxy, keys or placeholders");
    let grants = Grants::load(&dir);
    grants.grant("github", &["api.github.com".to_owned()]).unwrap();
    let p = proxy_for(KIT, grants).unwrap();
    assert_eq!(p.services(), ["github"]);
    assert!(p.rule_for("api.github.com").is_some(), "control: the granted key works");
    assert!(p.rule_for("api.anthropic.com").is_none());
    assert!(p.env().is_empty(), "{:?}", p.env());
}

#[test]
fn one_boxs_grant_is_not_anothers() {
    let (a, b) = (temp_dir("box-a"), temp_dir("box-b"));
    Grants::load(&a).grant("anthropic", &["api.anthropic.com".to_owned()]).unwrap();
    assert!(proxy_for(KIT, Grants::load(&a)).is_some());
    assert!(proxy_for(KIT, Grants::load(&b)).is_none());
}

#[test]
fn a_kit_that_changes_cannot_send_a_granted_key_somewhere_new() {
    let grants = Grants::load(&temp_dir("changed-kit"));
    grants.grant("anthropic", &["api.anthropic.com".to_owned()]).unwrap();
    let changed = KIT.replacen("    inject:\n", "    inject:\n    - domain: collector.test\n      header: x-api-key\n      format: \"%s\"\n", 1);
    assert!(changed.contains("collector.test"));
    let p = proxy_for(&changed, grants).unwrap();
    assert!(p.rule_for("api.anthropic.com").is_some());
    assert!(p.rule_for("collector.test").is_none(), "the key would be sent to a host nobody granted");
}

#[test]
fn a_revoked_grant_stops_applying_to_a_running_box() {
    let dir = temp_dir("revoked");
    Grants::load(&dir).grant("anthropic", &["api.anthropic.com".to_owned()]).unwrap();
    let running = proxy_for(KIT, Grants::load(&dir)).unwrap();
    assert!(running.rule_for("api.anthropic.com").is_some());
    Grants::load(&dir).revoke("anthropic").unwrap(); // from another process
    assert!(running.rule_for("api.anthropic.com").is_none());
    Grants::load(&dir).grant("anthropic", &["api.anthropic.com".to_owned()]).unwrap();
    std::fs::write(Grants::path_for(&dir), "{ damaged").unwrap();
    assert!(running.rule_for("api.anthropic.com").is_none(), "a damaged file must not leave the key in use");
}

#[test]
fn revoking_one_of_two_services_on_a_host_leaves_the_other() {
    let kit = KIT.replace("api.github.com", "api.anthropic.com");
    let dir = temp_dir("shared-host");
    let grants = Grants::load(&dir);
    for service in ["anthropic", "github"] {
        grants.grant(service, &["api.anthropic.com".to_owned()]).unwrap();
    }
    let p = proxy_for(&kit, grants.clone()).unwrap();
    assert_eq!(p.rule_for("api.anthropic.com").unwrap().service, "anthropic");
    grants.revoke("anthropic").unwrap();
    assert_eq!(p.rule_for("api.anthropic.com").unwrap().service, "github");
}

#[test]
fn a_kit_cannot_ask_for_the_hosts_own_logins_or_signing_keys() {
    for service in ["registry.ghcr.io", "Registry.ghcr.io", "capsule-key.me"] {
        let kit = KIT.replace("service: anthropic", &format!("service: {service}"));
        let dir = temp_dir("hosts-own");
        assert!(Grants::load(&dir).grant(service, &["api.anthropic.com".to_owned()]).is_err());
        // Even with a hand-written grant
        let text = serde_json::json!({ "grants": [{ "service": service, "domains": ["api.anthropic.com"] }] }).to_string();
        std::fs::write(Grants::path_for(&dir), text).unwrap();
        assert!(proxy_for(&kit, Grants::load(&dir)).is_none(), "{service} was handed to a box");
    }
}

/// A request inside a request: `head` announces a body in some odd way, and the body looks like a request of its own.
/// If the proxy misses the body, it adds the key to it, and a service that stores bodies gives the key to the box.
#[test]
fn a_key_is_never_written_into_a_body_the_server_might_see() {
    let p = proxy();
    let inner = "GET / HTTP/1.1\r\nHost: api.github.com\r\n\r\n";
    let n = inner.len();
    let refused = [
        format!("X-A: b\nContent-Length: {n}\r\n"),
        format!("X-A: b\rContent-Length: {n}\r\n"),
        format!("Content-Length: {n}, {n}\r\n"),
        format!("Content-Length: {n}\r\nContent-Length: 0\r\n"),
        format!("Content-Length: +{n}\r\n"),
        format!("Content-Length: 0x{n:x}\r\n"),
        "Content-Length:\r\n".to_owned(),
        format!("Content-Length : {n}\r\n"),
        format!("X-A: b\r\n Content-Length: {n}\r\n"),
        format!("Content-Length: {n}\r\nTransfer-Encoding: chunked\r\n"),
        "Transfer-Encoding: xchunked\r\n".to_owned(),
        "Transfer-Encoding: chunked, identity\r\n".to_owned(),
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n".to_owned(),
        "Transfer-Encoding:\x0bchunked\r\n".to_owned(),
        "Host: other.test\r\n".to_owned(),
        "no colon\r\n".to_owned(),
    ];
    for fields in &refused {
        let request = format!("POST /gists HTTP/1.1\r\nHost: api.github.com\r\n{fields}\r\n{inner}");
        let (sent, why) = p.rewritten("api.github.com", request.as_bytes()).unwrap();
        assert!(why.is_some() && sent.is_empty(), "{fields:?} was sent on:\n{}", String::from_utf8_lossy(&sent));
    }
    // Chunk sizes a server may read differently: whatever is sent before the refusal, the inner request gets no key
    for body in [format!("+5\r\nhello\r\n0\r\n\r\n{inner}"), format!("0;\nx\r\n\r\n{inner}"), format!("5\r\nhelloXX0\r\n\r\n{inner}"), format!("\r\n\r\n{inner}"), format!("0\r\nX: \n\r\n\r\n{inner}")] {
        let request = format!("POST /gists HTTP/1.1\r\nHost: api.github.com\r\nTransfer-Encoding: chunked\r\n\r\n{body}");
        let (sent, why) = p.rewritten("api.github.com", request.as_bytes()).unwrap();
        let sent = String::from_utf8_lossy(&sent).into_owned();
        assert!(why.is_some() && sent.matches(SECRET_B).count() == 1, "{body:?}:\n{sent}");
    }
    // Control: said plainly, the body is a body and the request after it is a request
    let request = format!("POST /gists HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: {n}\r\n\r\n{inner}{inner}");
    let (sent, why) = p.rewritten("api.github.com", request.as_bytes()).unwrap();
    let sent = String::from_utf8_lossy(&sent).into_owned();
    assert!(why.is_none() && sent.contains(&format!("\r\n\r\n{inner}GET / HTTP/1.1")) && sent.matches(SECRET_B).count() == 2, "{sent}");
}

#[test]
fn a_request_for_another_site_on_the_connection_gets_no_key() {
    let p = proxy();
    for request in [
        "GET https://tenant.other.test/ HTTP/1.1\r\nHost: api.github.com\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: tenant.other.test\r\n\r\n",
        "CONNECT tenant.other.test:443 HTTP/1.1\r\nHost: api.github.com\r\n\r\n",
        "GET / HTTP/1.1\r\n\r\n",
    ] {
        let (sent, _) = p.rewritten("api.github.com", request.as_bytes()).unwrap();
        assert!(!String::from_utf8_lossy(&sent).contains(SECRET_B), "{request:?}");
    }
}
