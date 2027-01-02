//! The VM's process can touch only its own box's files and sockets. On Linux it gives up the rest before the VM exists, so a
//! flaw in what handles the guest's requests doesn't reach the host's other files, its programs or another box.

use elpis_security_tests::temp_dir;
use elpis_security_tests::vm::{self, TestBox};
use std::path::Path;
use std::process::Stdio;

#[test]
#[ignore = "boots a VM: needs WHP or KVM, the guest built and `cargo build --release` (see the crate README)"]
fn the_vms_process_can_use_only_its_own_boxes_files_and_sockets() {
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

    // Sockets that would hand over more than a file: Docker's, say, and the one that controls another box that runs
    let docker = private.join("docker.sock");
    let _docker = std::os::unix::net::UnixListener::bind(&docker).unwrap();
    let mut owner = vm::command().args(["exec", &other.name, "--", "sleep", "300"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let start = std::time::Instant::now();
    while other.sh_if_running("echo up").is_none() {
        assert!(start.elapsed().as_secs() < 60, "the other box never came up");
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    let running: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(other.work().join("state/running.json")).unwrap()).unwrap();
    let control = std::path::PathBuf::from(running["address"].as_str().unwrap());
    let stream = elpis::sys::shim_socket_path(&b.work(), elpis::session::SHIM_SOCKETS[1]).unwrap();
    let not_own_sockets = [docker, control];
    let sockets: Vec<&Path> = not_own_sockets.iter().chain([&stream]).map(|p| p.as_path()).collect();
    assert!(not_own_sockets.iter().all(|s| std::os::unix::net::UnixStream::connect(s).is_ok()), "this user can connect to both");

    // The shim's own diagnosis: boots the VM as for a box that starts, then tries
    let paths: Vec<&Path> = own.iter().chain(&not_own).map(|p| p.as_path()).collect();
    let out = std::process::Command::new(vm::shim())
        .args(["-id", "x", "boot-test"])
        .current_dir(b.work().join("bundle"))
        .env("BOOT_TEST_OPEN", std::env::join_paths(&paths).unwrap())
        .env("BOOT_TEST_CONNECT", std::env::join_paths(&sockets).unwrap())
        .output()
        .unwrap();
    let text = vm::text(&out);
    let _ = owner.kill();
    let _ = owner.wait();
    assert!(text.contains("vminitd connected"), "{text}");
    let result = |p: &Path| text.lines().find_map(|l| l.strip_prefix(&format!("boot-test: opening {}: ", p.display()))).map(str::to_owned);
    for p in &own {
        assert_eq!(result(p).as_deref(), Some("opened"), "{}\n{text}", p.display());
    }
    for p in &not_own {
        assert_eq!(result(p).as_deref(), Some("PermissionDenied"), "{}\n{text}", p.display());
    }
    let connected = |p: &Path| text.lines().find_map(|l| l.strip_prefix(&format!("boot-test: connecting to {}: ", p.display()))).unwrap_or_else(|| panic!("{text}")).to_owned();
    assert_eq!(connected(&stream), "connected", "{text}");
    for p in &not_own_sockets {
        assert!(connected(p).contains("Permission denied"), "{}\n{text}", p.display());
    }
}
