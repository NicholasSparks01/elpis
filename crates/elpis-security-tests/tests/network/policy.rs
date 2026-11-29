//! A policy file that can't be trusted must never mean open network.

use elpis::policy::{Action, NetProfile, Policy, PolicyFile};
use elpis_security_tests::temp_dir;
use std::net::IpAddr;

fn probe() -> Vec<(Option<&'static str>, IpAddr)> {
    vec![
        (None, "93.184.215.14".parse().unwrap()),
        (Some("api.example.com"), "93.184.215.14".parse().unwrap()),
        (Some("anything.test"), "203.0.113.9".parse().unwrap()),
    ]
}

fn opens_anything(policy: &Policy) -> bool {
    probe().into_iter().any(|(name, ip)| policy.decide(name, ip, 443).action == Action::Allow)
}

/// A valid policy that allows everything, which is the worst thing a damaged copy could turn into.
fn open_policy_text(dir: &std::path::Path) -> String {
    let p = Policy::initialize(dir, NetProfile::Open).unwrap();
    p.add("api.example.com", Action::Allow).unwrap();
    p.add("10.0.0.0/8", Action::Deny).unwrap();
    std::fs::read_to_string(Policy::path_for(dir)).unwrap()
}

#[test]
fn no_truncation_of_the_policy_file_opens_the_network() {
    let dir = temp_dir("truncate");
    let text = open_policy_text(&dir);
    for cut in 0..text.len() {
        if !text.is_char_boundary(cut) {
            continue;
        }
        std::fs::write(Policy::path_for(&dir), &text[..cut]).unwrap();
        let policy = Policy::load(&dir);
        assert!(!opens_anything(&policy), "a policy cut at byte {cut} of {} opened the network:\n{}", text.len(), &text[..cut]);
        assert!(policy.fault().is_some(), "a policy cut at byte {cut} should be reported as unusable");
    }
}

#[test]
fn no_corruption_of_the_policy_file_opens_the_network() {
    let dir = temp_dir("corrupt");
    let text = open_policy_text(&dir);
    let bytes = text.as_bytes();
    for at in 0..bytes.len() {
        for replacement in [b'{', b'"', b'}', b'x', 0u8, 0xff] {
            let mut damaged = bytes.to_vec();
            damaged[at] = replacement;
            std::fs::write(Policy::path_for(&dir), &damaged).unwrap();
            let policy = Policy::load(&dir);
            // The oracle: anything that doesn't parse as a policy must deny everything. (Corruption that still
            // parses is a different valid policy, which is the file's author's business.)
            let parses = std::str::from_utf8(&damaged).ok().is_some_and(|t| serde_json::from_str::<PolicyFile>(t).is_ok());
            if !parses {
                assert!(!opens_anything(&policy), "byte {at} replaced by {replacement:#x} opened the network");
            }
        }
    }
}

#[test]
fn the_wrong_kind_of_file_is_never_a_policy() {
    for (tag, contents) in [
        ("array", "[]"),
        ("null", "null"),
        ("string", "\"allow\""),
        ("empty-object", "{}"),
        ("default-only", r#"{"default":"allow"}"#),
        ("rules-only", r#"{"rules":[]}"#),
        ("bad-default", r#"{"default":"permit","rules":[]}"#),
        ("rule-as-default", r#"{"default":"allow","rules":[{"id":1,"pattern":"**","action":"ask","created":""}]}"#),
        ("bom-and-garbage", "\u{feff}\u{0}\u{0}"),
        ("duplicate-keys-then-junk", r#"{"default":"deny","default":"allow","rules":[]} trailing"#),
    ] {
        let dir = temp_dir(tag);
        std::fs::write(Policy::path_for(&dir), contents).unwrap();
        let policy = Policy::load(&dir);
        // `rules-only`, `default-only`, `{}`... lack a required field; `ask` as a rule action isn't one
        assert!(!opens_anything(&policy), "{tag} opened the network");
    }
}

#[test]
fn a_stray_temp_file_from_a_crashed_writer_is_not_the_policy() {
    let dir = temp_dir("stray");
    let policy = Policy::initialize(&dir, NetProfile::Locked).unwrap();
    // What an interrupted atomic write leaves behind: an "allow everything" policy under the temp name
    let tmp = Policy::path_for(&dir).with_extension(format!("json.{}.tmp", std::process::id()));
    std::fs::write(&tmp, r#"{"default":"allow","rules":[]}"#).unwrap();
    assert!(!opens_anything(&policy));
    assert!(!opens_anything(&Policy::load(&dir)));
    // and a later change doesn't pick it up either
    policy.add("api.example.com", Action::Allow).unwrap();
    assert_eq!(policy.snapshot().default, Action::Deny);
}

#[test]
fn a_hostile_edit_while_the_box_runs_closes_the_network_at_once() {
    let dir = temp_dir("live-edit");
    let policy = Policy::initialize(&dir, NetProfile::Open).unwrap();
    assert!(opens_anything(&policy));
    std::fs::write(Policy::path_for(&dir), r#"{"default":"allow","rules":[{"id":1,"pattern":"*","action":"allow","created":""}]}"#).unwrap();
    assert!(!opens_anything(&policy), "a rule with a pattern that matches nothing useful makes the whole file unusable");
    assert!(policy.fault().is_some());
}

#[test]
fn a_deny_rule_still_beats_everything() {
    let dir = temp_dir("deny-wins");
    let policy = Policy::initialize(&dir, NetProfile::Open).unwrap();
    policy.add("**", Action::Allow).unwrap();
    policy.add("**.example.com", Action::Deny).unwrap();
    for name in ["example.com", "a.example.com", "A.B.Example.COM"] {
        assert_eq!(policy.decide(Some(name), "93.184.215.14".parse().unwrap(), 443).action, Action::Deny, "{name}");
    }
    assert_eq!(policy.decide(Some("example.org"), "93.184.215.14".parse().unwrap(), 443).action, Action::Allow);
}
