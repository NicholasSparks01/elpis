//! `elpis-shim check`, which needs no hypervisor: without one it says so.

use std::process::Command;

fn check(args: &[&str]) -> std::process::Output {
    // No guest: this is about the rest, and the developer's own may be beside the program
    Command::new(env!("CARGO_BIN_EXE_elpis-shim")).arg("check").args(args).env("ELPIS_KERNEL", "missing-kernel").env("ELPIS_ROOTFS", "missing-rootfs").output().unwrap()
}

#[test]
fn it_confines_a_process_and_says_what_is_missing() {
    let folder = elpis_testdir::temp_dir("check");
    let out = check(&[folder.to_str().unwrap()]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}{}", String::from_utf8_lossy(&out.stderr));
    let found: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(found["version"], env!("CARGO_PKG_VERSION"));
    assert!(found["guest"]["error"].as_str().unwrap().contains("missing-kernel"), "{found}");
    let confinement = &found["confinement"];
    match confinement["state"].as_str().unwrap() {
        "full" => assert!(folder.join("confined").exists(), "nothing ran confined"),
        "weaker" => assert!(!confinement["why"].as_str().unwrap().is_empty() && !confinement["advice"].as_str().unwrap().is_empty(), "{found}"),
        "unknown" => assert!(found["hypervisor"].is_string(), "{found}"),
        other => panic!("{other}: {found}"),
    }
}

#[test]
fn it_needs_a_folder() {
    let out = check(&[]);
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("check FOLDER"));
}
