//! The VM's process can touch only its own box's files. On Linux it gives up the rest before the VM exists, so a flaw in
//! what handles the guest's requests doesn't reach the host's other files.

use elpis_security_tests::temp_dir;
use elpis_security_tests::vm::{self, TestBox};
use std::path::Path;

#[test]
#[ignore = "boots a VM: needs WHP or KVM, the guest built and `cargo build --release` (see the crate README)"]
fn the_vms_process_can_open_only_its_own_boxes_files() {
    let (shared, private) = (temp_dir("conf-shared"), temp_dir("conf-private"));
    std::fs::write(shared.join("f"), "x").unwrap();
    std::fs::write(private.join("f"), "x").unwrap();
    std::os::unix::fs::symlink(private.join("f"), shared.join("link")).unwrap();
    let b = TestBox::create("confined", "alpine:3.20", &["--workspace", &shared.to_string_lossy()]);
    let other = TestBox::create("confined-other", "alpine:3.20", &[]);

    // The control: what this box is made of
    let (disk, spec) = (b.work().join("rwlayer.img"), b.work().join("bundle/config.json"));
    let own = [shared.join("f"), disk, spec];
    let not_own = [private.join("f"), shared.join("link"), other.work().join("rwlayer.img"), other.work().join("bundle/config.json"), b.work().join("network-policy.json"), "/etc/passwd".into()];
    assert!(own.iter().chain(&not_own).all(|p| std::fs::File::open(p).is_ok()), "this user can open them all");

    // The shim's own diagnosis: boots the VM as for a box that starts, then tries
    let paths: Vec<&Path> = own.iter().chain(&not_own).map(|p| p.as_path()).collect();
    let out = std::process::Command::new(vm::shim())
        .args(["-id", "x", "boot-test"])
        .current_dir(b.work().join("bundle"))
        .env("BOOT_TEST_OPEN", std::env::join_paths(&paths).unwrap())
        .output()
        .unwrap();
    let text = vm::text(&out);
    assert!(text.contains("vminitd connected"), "{text}");
    let result = |p: &Path| text.lines().find_map(|l| l.strip_prefix(&format!("boot-test: opening {}: ", p.display()))).map(str::to_owned);
    for p in &own {
        assert_eq!(result(p).as_deref(), Some("opened"), "{}\n{text}", p.display());
    }
    for p in &not_own {
        assert_eq!(result(p).as_deref(), Some("PermissionDenied"), "{}\n{text}", p.display());
    }
}
