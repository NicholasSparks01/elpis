//! The Windows host's own services (its loopback, through the gateway address) are opt-in, and only for the
//! host: nothing broader than a rule that names it may open them.

use elpis::policy::{Action, NetProfile, Policy};
use elpis_security_tests::temp_dir;
use std::net::IpAddr;

const GATEWAY: &str = "172.17.0.0";

fn decide(policy: &Policy, name: Option<&str>, ip: &str, port: u16) -> Action {
    policy.decide(name, ip.parse::<IpAddr>().unwrap(), port).action
}

#[test]
fn nothing_but_a_rule_naming_the_host_opens_its_loopback() {
    let broad = [
        "**", "**.docker.internal", "*.internal", "172.16.0.0/12", "172.17.0.0/16", "0.0.0.0/0", "172.0.0.0/8", "127.0.0.1", "127.0.0.0/8",
        "172.17.0.0/31", "host.docker.internal.evil.test", "172.17.0.1", "**:11434", "*.docker.internal:11434",
    ];
    for profile in [NetProfile::Open, NetProfile::Locked] {
        for pattern in broad {
            let dir = temp_dir("host-broad");
            let policy = Policy::initialize(&dir, profile).unwrap();
            // Some of these aren't even valid patterns; a refused rule opens nothing, which is also fine
            let _ = policy.add(pattern, Action::Allow);
            for port in [22, 445, 3389, 5432, 11434] {
                for name in [None, Some("host.docker.internal"), Some("gateway.docker.internal")] {
                    assert_ne!(decide(&policy, name, GATEWAY, port), Action::Allow, "{pattern} ({profile:?}) opened the host's port {port} for {name:?}");
                }
            }
        }
    }
}

#[test]
fn a_rule_for_one_port_of_the_host_opens_only_that_port() {
    let dir = temp_dir("host-port");
    let policy = Policy::initialize(&dir, NetProfile::Locked).unwrap();
    policy.add("host.docker.internal:11434", Action::Allow).unwrap();
    assert_eq!(decide(&policy, None, GATEWAY, 11434), Action::Allow);
    for port in [1, 22, 80, 445, 3389, 11433, 11435, 65535] {
        assert_eq!(decide(&policy, None, GATEWAY, port), Action::Deny, "port {port}");
    }
    // ...and doesn't open the same port on other addresses the host might also have
    for ip in ["127.0.0.1", "192.168.1.10", "10.0.0.5"] {
        assert_eq!(decide(&policy, Some("host.docker.internal"), ip, 11434), Action::Deny, "{ip}");
    }
}

#[test]
fn an_ask_default_asks_about_the_host_instead_of_allowing_it() {
    let dir = temp_dir("host-ask");
    let policy = Policy::initialize(&dir, NetProfile::Interactive).unwrap();
    policy.add("**", Action::Allow).unwrap();
    assert_eq!(decide(&policy, None, GATEWAY, 22), Action::Ask, "a broad allow doesn't open the host: with ask it is still asked about");
    let dir = temp_dir("host-ask-2");
    let policy = Policy::initialize(&dir, NetProfile::Interactive).unwrap();
    assert_eq!(decide(&policy, None, GATEWAY, 22), Action::Ask);
}
