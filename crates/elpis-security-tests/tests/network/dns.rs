//! Names are learned from DNS answers, and the answers come from servers the guest's owner doesn't control:
//! an answer must not teach the stack a name that opens more than the policy meant.

use elpis::dnsmap::{DnsMap, answers};
use elpis::policy::{Action, NetProfile, Policy};
use elpis_security_tests::{dns, temp_dir};
use std::net::Ipv4Addr;

/// Feed a response through the same path the network stack uses.
fn learn(map: &mut DnsMap, response: &[u8]) {
    if let Some((name, found)) = answers(response) {
        for (ip, ttl) in found {
            map.learn(ip, &name, ttl);
        }
    }
}

fn allowed_policy(allow: &[&str]) -> std::sync::Arc<Policy> {
    let policy = Policy::initialize(&temp_dir("dns"), NetProfile::Locked).unwrap();
    for pattern in allow {
        policy.add(pattern, Action::Allow).unwrap();
    }
    policy
}

fn decide(policy: &Policy, map: &DnsMap, ip: &str) -> Action {
    let ip: Ipv4Addr = ip.parse().unwrap();
    policy.decide_any(&map.names(ip), ip.into(), 443).0.action
}

#[test]
fn an_address_shared_with_a_name_that_is_not_allowed_is_not_allowed() {
    let policy = allowed_policy(&["api.example.com"]);
    let mut map = DnsMap::default();
    learn(&mut map, &dns::response("api.example.com", &[("api.example.com", dns::A, 60, dns::a("203.0.113.5"))]));
    assert_eq!(decide(&policy, &map, "203.0.113.5"), Action::Allow);
    // The guest then looks up another site that happens to share the address (a CDN, shared hosting)
    learn(&mut map, &dns::response("tenant.other.test", &[("tenant.other.test", dns::A, 60, dns::a("203.0.113.5"))]));
    assert_eq!(decide(&policy, &map, "203.0.113.5"), Action::Deny, "the second name must not ride on the first name's allow");
}

#[test]
fn a_denied_name_cannot_be_laundered_through_an_allowed_one() {
    let policy = allowed_policy(&[]);
    policy.set_default(Action::Allow).unwrap();
    policy.add("blocked.example.com", Action::Deny).unwrap();
    let mut map = DnsMap::default();
    learn(&mut map, &dns::response("blocked.example.com", &[("blocked.example.com", dns::A, 60, dns::a("198.51.100.7"))]));
    learn(&mut map, &dns::response("fine.example.org", &[("fine.example.org", dns::A, 60, dns::a("198.51.100.7"))]));
    assert_eq!(decide(&policy, &map, "198.51.100.7"), Action::Deny);
}

#[test]
fn an_answer_cannot_attach_addresses_to_names_nobody_asked_about() {
    let policy = allowed_policy(&["api.example.com"]);
    let mut map = DnsMap::default();
    // The guest asks for an attacker's name; the server answers with A records for the allowed name too
    learn(
        &mut map,
        &dns::response(
            "attacker.test",
            &[("attacker.test", dns::A, 60, dns::a("203.0.113.66")), ("api.example.com", dns::A, 60, dns::a("203.0.113.67"))],
        ),
    );
    assert!(map.names("203.0.113.67".parse().unwrap()).is_empty(), "the stray record taught the stack something");
    assert_eq!(decide(&policy, &map, "203.0.113.67"), Action::Deny);
    assert_eq!(decide(&policy, &map, "203.0.113.66"), Action::Deny, "attacker.test isn't allowed");
}

#[test]
fn a_cname_target_does_not_stand_in_for_the_name_that_was_asked() {
    // Only the CNAME target is allowed; the guest asked for the alias. The alias's owner chose where it points.
    let policy = allowed_policy(&["cdn.example.net"]);
    let mut map = DnsMap::default();
    learn(
        &mut map,
        &dns::response(
            "www.attacker.test",
            &[("www.attacker.test", dns::CNAME, 60, dns::name("cdn.example.net")), ("cdn.example.net", dns::A, 60, dns::a("203.0.113.80"))],
        ),
    );
    assert_eq!(map.names("203.0.113.80".parse().unwrap()), ["www.attacker.test"]);
    assert_eq!(decide(&policy, &map, "203.0.113.80"), Action::Deny);
}

#[test]
fn a_name_that_resolves_to_the_local_network_never_opens_it() {
    // An attacker controls a subdomain under an allowed wildcard and points it inward
    let policy = allowed_policy(&["**.example.com"]);
    for target in ["127.0.0.1", "10.0.0.1", "172.16.5.5", "192.168.0.1", "169.254.169.254", "100.64.1.1", "0.0.0.0", "172.17.0.0", "172.17.0.1"] {
        let mut map = DnsMap::default();
        learn(&mut map, &dns::response("evil.example.com", &[("evil.example.com", dns::A, 0, dns::a(target))]));
        assert_eq!(decide(&policy, &map, target), Action::Deny, "evil.example.com -> {target}");
    }
    // The same name pointing at a public address is just an allowed name
    let mut map = DnsMap::default();
    learn(&mut map, &dns::response("evil.example.com", &[("evil.example.com", dns::A, 0, dns::a("203.0.113.10"))]));
    assert_eq!(decide(&policy, &map, "203.0.113.10"), Action::Allow);
}

#[test]
fn a_rebinding_answer_that_changes_the_address_does_not_inherit_the_old_allow() {
    let policy = allowed_policy(&["rebind.example.com"]);
    let mut map = DnsMap::default();
    learn(&mut map, &dns::response("rebind.example.com", &[("rebind.example.com", dns::A, 0, dns::a("203.0.113.20"))]));
    // Then the same name answers with an internal address
    learn(&mut map, &dns::response("rebind.example.com", &[("rebind.example.com", dns::A, 0, dns::a("192.168.1.1"))]));
    assert_eq!(decide(&policy, &map, "192.168.1.1"), Action::Deny);
    // An address the name never resolved to is unknown, so denied
    assert_eq!(decide(&policy, &map, "203.0.113.99"), Action::Deny);
}

#[test]
fn hostile_dns_messages_never_panic_and_never_teach_anything_for_failures() {
    let valid = dns::response("api.example.com", &[("api.example.com", dns::CNAME, 60, dns::name("x.example.net")), ("x.example.net", dns::A, 60, dns::a("203.0.113.5"))]);
    let mut seen = 0;
    for cut in 0..=valid.len() {
        if answers(&valid[..cut]).is_some() {
            seen += 1;
        }
    }
    assert!(seen > 0);
    for at in 0..valid.len() {
        for v in [0u8, 0xff, 0xc0, 0x3f] {
            let mut m = valid.clone();
            m[at] = v;
            let _ = answers(&m); // must not panic or loop
        }
    }
    // an error response with an answer attached (some servers do) teaches nothing
    for rcode in [1u8, 2, 3, 4, 5] {
        let mut m = valid.clone();
        m[3] = 0x80 | rcode;
        assert!(answers(&m).is_none(), "rcode {rcode}");
    }
    // compression pointers that loop, or point past the message
    let mut looping = vec![0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
    looping.extend([0xc0, 12, 0, 1, 0, 1]);
    assert!(answers(&looping).is_none());
    let mut past = vec![0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
    past.extend([0xc3, 0xff, 0, 1, 0, 1]);
    assert!(answers(&past).is_none());
}
