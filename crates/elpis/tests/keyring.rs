//! Keys and sign-ins in a real desktop keyring. Ignored by default: it writes to whichever keyring it finds, so run it in
//! a D-Bus session of its own with `scripts/keyring-test.sh`, as CI does.
#![cfg(target_os = "linux")]

use elpis::oauth::{FileStore, TokenStore, Tokens};
use elpis::secrets;

#[test]
#[ignore = "needs a keyring that may be written to: scripts/keyring-test.sh"]
fn keys_and_sign_ins_are_kept_in_the_keyring() {
    assert_eq!(std::env::var("ELPIS_KEYRING_TEST").as_deref(), Ok("1"), "not in the session scripts/keyring-test.sh makes");
    assert!(secrets::list().unwrap().is_empty() && secrets::get("svc").unwrap().is_none() && !secrets::remove("svc").unwrap());
    secrets::set("Svc", "first").unwrap();
    secrets::set("svc", "second é").unwrap();
    secrets::set("registry.example.com", "me:pw").unwrap();
    assert_eq!(secrets::get("SVC").unwrap().as_deref(), Some("second é"));
    assert_eq!(secrets::list().unwrap(), ["registry.example.com", "svc"]);

    // From inside an async runtime, as when a box starts
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    assert_eq!(runtime.block_on(async { secrets::get("svc") }).unwrap().as_deref(), Some("second é"));

    let store = FileStore::in_data_folder();
    let tokens = Tokens { access: "real-at".repeat(1000), refresh: "real-rt".into(), expires_at: 1, scopes: vec!["a".into()], account: None };
    store.save("svc", &tokens).unwrap();
    assert_eq!(store.load("svc"), Some(tokens));
    assert_eq!(secrets::list().unwrap(), ["registry.example.com", "svc"], "the key to the sign-ins must not be listed");
    assert!(store.forget("svc").unwrap());

    assert!(secrets::remove("Svc").unwrap() && secrets::remove("registry.example.com").unwrap());
    assert!(secrets::list().unwrap().is_empty());
}
