//! Keys and sign-ins in a real desktop keyring. Ignored by default: it writes to whichever keyring it finds, so run it in
//! a D-Bus session of its own with `scripts/keyring-test.sh`, as CI does.
#![cfg(target_os = "linux")]

use elpis::oauth::{FileStore, TokenStore, Tokens};
use elpis::secrets;
use std::process::Command;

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
    assert_eq!(store.load("svc").unwrap(), Some(tokens.clone()));
    assert_eq!(secrets::list().unwrap(), ["registry.example.com", "svc"], "the key to the sign-ins must not be listed");
    assert!(store.forget("svc").unwrap());

    assert!(secrets::remove("Svc").unwrap() && secrets::remove("registry.example.com").unwrap());
    assert!(secrets::list().unwrap().is_empty());

    // Last, as nothing here can unlock it again. In a program of its own, since this one remembers the key to the sign-ins
    store.save("svc", &tokens).unwrap();
    secrets::set("svc", "key").unwrap();
    let lock = ["--session", "--print-reply", "--dest=org.freedesktop.secrets", "/org/freedesktop/secrets", "org.freedesktop.Secret.Service.Lock", "array:objpath:/org/freedesktop/secrets/aliases/default"];
    assert!(Command::new("dbus-send").args(lock).status().unwrap().success());
    let seen = Command::new(std::env::current_exe().unwrap()).args(["--ignored", "--exact", "a_locked_keyring_is_not_an_empty_one"]).env("ELPIS_KEYRING_LOCKED", "1").status();
    assert!(seen.unwrap().success());
}

/// Run by the test above, which locks the keyring first.
#[test]
#[ignore = "needs a locked keyring: scripts/keyring-test.sh"]
fn a_locked_keyring_is_not_an_empty_one() {
    if std::env::var_os("ELPIS_KEYRING_LOCKED").is_none() {
        return;
    }
    let (sign_in, key) = (FileStore::in_data_folder().load("svc"), secrets::get("svc"));
    for said in [format!("{:#}", sign_in.expect_err("a sign-in is kept")), format!("{:#}", key.expect_err("a key is stored"))] {
        assert!(said.contains("keyring is locked"), "{said}");
    }
    assert!(FileStore::in_data_folder().load("other").unwrap().is_none(), "there is none, locked or not");
}
