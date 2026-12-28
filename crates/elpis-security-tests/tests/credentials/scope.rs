use elpis::credproxy::{CredProxy, guest_env, guest_setup_script};
use elpis::kits::Kit;
use elpis_security_tests::temp_dir;
use std::sync::Arc;

const SECRET_A: &str = "sk-live-AAAA-never-in-the-box";
const SECRET_B: &str = "ghp_BBBB_never_in_the_box";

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

/// The proxy keeps its CA under the data folder; keep these tests out of the real one.
fn proxy() -> Arc<CredProxy> {
    static HOME: std::sync::Once = std::sync::Once::new();
    HOME.call_once(|| {
        // SAFETY: set once, before any test thread reads it, in a test binary that never changes it again
        unsafe { std::env::set_var("ELPIS_HOME", temp_dir("home")) };
    });
    let kit: Kit = serde_yaml::from_str(KIT).unwrap();
    let secret = |service: &str| match service {
        "anthropic" => Some(SECRET_A.to_owned()),
        "github" => Some(SECRET_B.to_owned()),
        _ => None, // "unstored" has no secret
    };
    CredProxy::for_kit(&kit, secret).unwrap().expect("a proxy for the stored services")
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
