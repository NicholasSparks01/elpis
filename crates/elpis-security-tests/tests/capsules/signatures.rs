use elpis::capsulesign::{SignatureRecord, Trust, generate, public_key_string, sign, verify, verify_record};
use elpis::capsulestore::{Built, Store};
use elpis_security_tests::temp_dir;

const DIGEST: &str = "docker.io/library/alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn built(tag: &str, name: &str) -> (Store, Built) {
    let src = temp_dir(&format!("{tag}-src"));
    std::fs::create_dir_all(src.join("agent")).unwrap();
    std::fs::write(src.join("agent/run.sh"), "#!/bin/sh\necho hi\n").unwrap();
    std::fs::write(
        src.join("capsule.yaml"),
        format!("apiVersion: elpis.dev/v1alpha1\nkind: Capsule\nmetadata: {{ name: {name}, version: 1.0.0 }}\nspec:\n  runtime: {{ image: {DIGEST}, entrypoint: [run] }}\n  payload: [{{ from: ./agent, to: /opt/agent }}]\n"),
    )
    .unwrap();
    let store = Store::at(temp_dir(&format!("{tag}-store")));
    let built = store.build(&src, false).unwrap();
    (store, built)
}

struct Signer {
    pkcs8: Vec<u8>,
    public: String,
}

fn signer() -> Signer {
    let (pkcs8, public) = generate().unwrap();
    Signer { pkcs8, public: public_key_string(&public) }
}

fn trusting(key: &Signer, namespaces: &[&str]) -> Trust {
    let mut trust = Trust { require_signed: true, ..Default::default() };
    trust.add("team-key", &key.public, &namespaces.iter().map(|n| n.to_string()).collect::<Vec<_>>()).unwrap();
    trust
}

fn signed_by(store: &Store, built: &Built, key: &Signer) -> SignatureRecord {
    let rec = sign(&key.pkcs8, built).unwrap();
    store.add_signature(built, &rec).unwrap();
    rec
}

#[test]
fn a_signature_from_a_key_you_never_trusted_satisfies_nothing() {
    let (store, b) = built("untrusted", "myteam/tool");
    let (trusted, attacker) = (signer(), signer());
    signed_by(&store, &b, &attacker);
    let trust = trusting(&trusted, &["myteam"]);
    let report = verify(&store, &b, &trust);
    assert!(!report.is_trusted(), "{}", report.verdict());
    assert!(trust.admit(&report, false).is_err(), "a signature from an unknown key must not satisfy `require signed`");
}

#[test]
fn a_trusted_key_is_only_trusted_for_its_own_namespaces() {
    let (store, b) = built("scope", "otherteam/tool");
    let key = signer();
    signed_by(&store, &b, &key);
    for namespaces in [&["myteam"][..], &["other"], &["otherteam-evil"], &["team"]] {
        let report = verify(&store, &b, &trusting(&key, namespaces));
        assert!(!report.is_trusted(), "trusted for {namespaces:?} but signed otherteam/tool");
    }
    assert!(verify(&store, &b, &trusting(&key, &["otherteam"])).is_trusted(), "control: the key IS trusted for its own namespace");
    assert!(verify(&store, &b, &trusting(&key, &["*"])).is_trusted());
}

#[test]
fn a_signature_cannot_claim_a_trusted_keys_identity() {
    let (_, b) = built("forged", "myteam/tool");
    let (trusted, attacker) = (signer(), signer());
    let genuine = sign(&trusted.pkcs8, &b).unwrap(); // only to learn the trusted key's id and public string
    let real = sign(&attacker.pkcs8, &b).unwrap();

    // 1. The attacker's signature, labelled with the trusted key's public key
    let forged = SignatureRecord { public_key: genuine.public_key.clone(), key_id: genuine.key_id.clone(), ..real.clone() };
    assert!(verify_record(&forged, &b.name, &b.version, &b.digest).is_err(), "signature verified under another key");
    // 2. Only the id changed
    let id_only = SignatureRecord { key_id: genuine.key_id.clone(), ..real.clone() };
    assert!(verify_record(&id_only, &b.name, &b.version, &b.digest).is_err());
    // 3. The trusted key's real signature over a statement that was edited afterwards (another digest)
    let swapped = SignatureRecord { statement: genuine.statement.replace(&b.digest, "sha256:0000000000000000000000000000000000000000000000000000000000000000"), ..genuine.clone() };
    assert_ne!(swapped.statement, genuine.statement);
    assert!(verify_record(&swapped, &b.name, &b.version, &b.digest).is_err());
    // 4. The trusted key's genuine signature, replayed for another version
    assert!(verify_record(&genuine, &b.name, "9.9.9", &b.digest).is_err());
    assert!(verify_record(&genuine, &b.name, &b.version, &b.digest).is_ok(), "control");

    // None of them count when a store holding them is verified against a trust that includes the real key
    for rec in [forged, id_only, swapped] {
        let (store, b) = built("forged-store", "myteam/tool");
        let _ = store.add_signature(&b, &rec);
        assert!(!verify(&store, &b, &trusting(&trusted, &["myteam"])).is_trusted());
    }
}

#[test]
fn a_signature_for_one_capsule_does_not_vouch_for_another() {
    let (_, a) = built("replay-a", "myteam/tool");
    let (_, b_other) = built("replay-b", "myteam/other");
    let key = signer();
    let rec = sign(&key.pkcs8, &a).unwrap();
    assert!(verify_record(&rec, &b_other.name, &b_other.version, &b_other.digest).is_err());
    // Copied into the other capsule's store entry, it is reported invalid rather than trusted
    let (store_b, b2) = built("replay-b2", "myteam/other");
    let _ = store_b.add_signature(&b2, &rec);
    assert!(!verify(&store_b, &b2, &trusting(&key, &["myteam"])).is_trusted());
    assert!(verify_record(&rec, &a.name, &a.version, &a.digest).is_ok(), "control");
}

#[test]
fn changing_the_payload_after_signing_breaks_trust() {
    let (store, b) = built("tamper", "myteam/tool");
    let key = signer();
    signed_by(&store, &b, &key);
    let trust = trusting(&key, &["myteam"]);
    assert!(verify(&store, &b, &trust).is_trusted(), "control");
    let payload = b.payload_path().expect("this capsule has a payload");
    let mut bytes = std::fs::read(&payload).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xff;
    std::fs::write(&payload, bytes).unwrap();
    let report = verify(&store, &b, &trust);
    assert!(!report.is_trusted() && !report.intact());
    assert!(trust.admit(&report, true).is_err(), "even --allow-unsigned must not run a capsule that fails its integrity check");
}

#[test]
fn a_damaged_trust_file_is_an_error_not_an_empty_policy_or_a_trust_everything_one() {
    let dir = temp_dir("trust");
    let path = dir.join("capsule-trust.json");
    // Control: a file `save` wrote loads, and a missing one is the default policy
    assert_eq!(Trust::load_from(&path).unwrap(), Trust::default());
    let mut policy = Trust { require_signed: true, ..Default::default() };
    policy.add("k", &public_key_string(&generate().unwrap().1), &["myteam".to_string()]).unwrap();
    policy.save_to(&path).unwrap();
    assert_eq!(Trust::load_from(&path).unwrap(), policy);
    for contents in ["{", "[]", "{}", "null", r#"{"keys":[]}"#, r#"{"keys":[{"name":"k"}]}"#, r#"{"requireSigned":false,"keys":[],"extra":1}"#] {
        std::fs::write(&path, contents).unwrap();
        assert!(Trust::load_from(&path).is_err(), "{contents:?} loaded");
    }
}
