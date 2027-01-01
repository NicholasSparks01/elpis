use elpis::eventbus::EventBus;
use elpis::lifecycle::{BoxState, Lifecycle, observe, record_path};
use elpis_security_tests::temp_dir;
use elpis_security_tests::vm::{self, TestBox};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;

fn make_box_folder(tag: &str) -> std::path::PathBuf {
    let work = temp_dir(tag);
    std::fs::create_dir_all(work.join("bundle")).unwrap();
    std::fs::write(work.join("bundle").join("config.json"), "{}").unwrap();
    work
}

/// The id of a process that has already exited.
fn dead_pid() -> u32 {
    #[cfg(windows)]
    let mut child = Command::new("cmd").args(["/C", "exit", "0"]).stdout(Stdio::null()).spawn().unwrap();
    #[cfg(not(windows))]
    let mut child = Command::new("true").spawn().unwrap();
    let pid = child.id();
    child.wait().unwrap();
    pid
}

/// Holds a file the way a running VM holds its writable layer: open with no sharing, or locked.
#[cfg(not(windows))]
fn lock_like_a_vm(path: &Path) -> std::fs::File {
    let file = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path).unwrap();
    file.lock().unwrap();
    file
}

#[cfg(windows)]
fn lock_like_a_vm(path: &Path) -> std::fs::File {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).share_mode(0).open(path).unwrap()
}

#[test]
fn two_vms_cannot_be_started_on_the_same_writable_layer() {
    let work = make_box_folder("two-vms");
    let bus = Arc::new(EventBus::new("mybox"));
    let _vm = lock_like_a_vm(&work.join("rwlayer.img"));
    let first = Lifecycle::begin_start(&work, bus.clone()).expect("the first start claims the box");
    assert_eq!(first.state(), BoxState::Starting);
    let second = Lifecycle::begin_start(&work, bus).err().expect("a second start on a box in use must be refused");
    assert!(format!("{second}").contains("already"), "{second}");
    assert_eq!(first.state(), BoxState::Starting, "the refused start must not disturb the first");
}

#[test]
fn a_box_whose_owner_died_is_recovery_and_recovers_when_started() {
    let work = make_box_folder("owner-died");
    std::fs::create_dir_all(work.join("state")).unwrap();
    let record = serde_json::json!({ "state": "running", "since_ms": 1, "owner_pid": dead_pid(), "error": null });
    std::fs::write(record_path(&work), record.to_string()).unwrap();
    std::fs::write(work.join("state").join("running.json"), "{}").unwrap();
    let socket = elpis::sys::socket_path(&work, "net.sock").unwrap();
    std::fs::write(&socket, "").unwrap();
    std::fs::write(work.join("rwlayer.img"), "the box's disk").unwrap();

    let seen = observe(&work).unwrap();
    assert_eq!(seen.state, BoxState::Recovery, "a box recorded as running by a dead process must not look running");
    assert!(seen.detail.unwrap().contains("gone"));

    let started = Lifecycle::begin_start(&work, Arc::new(EventBus::new("mybox"))).expect("an interrupted box can be started again");
    assert_eq!(started.state(), BoxState::Starting);
    assert!(!work.join("state").join("running.json").exists() && !socket.exists(), "stale files are cleaned up");
    assert_eq!(std::fs::read_to_string(work.join("rwlayer.img")).unwrap(), "the box's disk", "recovery never touches disks");
}

#[test]
fn a_live_box_cannot_be_claimed_by_a_start_in_another_process() {
    let work = make_box_folder("other-process");
    std::fs::create_dir_all(work.join("state")).unwrap();
    // A record owned by a process that is alive and isn't us, written after that process started (an older record
    // would mean its owner died and the id was reused)
    let mut sleeper = sleeper();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let record = serde_json::json!({ "state": "running", "since_ms": now, "owner_pid": sleeper.id(), "error": null });
    std::fs::write(record_path(&work), record.to_string()).unwrap();
    assert_eq!(observe(&work).unwrap().state, BoxState::Running);
    let err = Lifecycle::begin_start(&work, Arc::new(EventBus::new("mybox"))).err().expect("must be refused");
    assert!(format!("{err}").contains("already running"), "{err}");
    let _ = sleeper.kill();
    let _ = sleeper.wait();
}

/// A process that stays alive until killed.
#[allow(clippy::zombie_processes)]
fn sleeper() -> std::process::Child {
    #[cfg(windows)]
    let mut c = Command::new("ping");
    #[cfg(windows)]
    c.args(["-n", "60", "127.0.0.1"]);
    #[cfg(not(windows))]
    let mut c = Command::new("sleep");
    #[cfg(not(windows))]
    c.arg("60");
    c.stdout(Stdio::null()).spawn().unwrap()
}

#[test]
#[ignore = "boots a VM: needs WHP or KVM, the guest built and `cargo build --release` (see the crate README)"]
fn the_engine_refuses_to_boot_a_second_vm_on_a_running_box() {
    let b = TestBox::create("two-boots", "alpine:3.20", &[]);
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let config = || {
            let mut c = elpis::Config::new(b.work(), b.name.clone(), b.name.clone());
            c.shim = vm::shim();
            c
        };
        let first = elpis::backend::start(config(), elpis::Log::new(|_| {})).await.expect("the first VM boots");
        let second = elpis::backend::start(config(), elpis::Log::new(|_| {})).await.err().expect("the second must be refused");
        assert!(format!("{second:#}").contains("already"), "{second:#}");
        assert_eq!(first.state(), BoxState::Running, "the refused start left the first VM alone");
        first.stop().await;
    });
    assert_eq!(b.state(), "stopped");
}

#[test]
#[ignore = "boots a VM: needs WHP or KVM, the guest built and `cargo build --release` (see the crate README)"]
fn a_box_of_the_same_name_in_another_data_folder_is_left_alone() {
    let ours = TestBox::create("same-name", "alpine:3.20", &[]);
    let other_home = temp_dir("h2");
    let elsewhere = |args: &[&str]| vm::command().env("ELPIS_HOME", &other_home).args(args).output().unwrap();
    let made = elsewhere(&["create", &ours.name, "--image", "alpine:3.20"]);
    assert!(made.status.success(), "{}", vm::text(&made));

    let mut owner = vm::command().args(["exec", &ours.name, "--", "sleep", "300"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let start = std::time::Instant::now();
    while ours.sh_if_running("echo up").is_none() {
        assert!(start.elapsed().as_secs() < 60, "the box never came up");
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    let both = elsewhere(&["exec", &ours.name, "--", "echo", "the other one"]);
    let removed = elsewhere(&["rm", &ours.name]);
    let after = ours.sh_if_running("echo still here");
    let _ = owner.kill();
    let _ = owner.wait();
    assert!(vm::text(&both).contains("the other one"), "both can run at once: {}", vm::text(&both));
    assert!(removed.status.success(), "{}", vm::text(&removed));
    assert!(after.as_deref().is_some_and(|out| out.contains("still here")), "starting and removing the other box cut ours off: {after:?}");
}

#[test]
#[ignore = "boots a VM: needs WHP or KVM, the guest built and `cargo build --release` (see the crate README)"]
fn a_vm_killed_while_writing_comes_back_clean() {
    let b = TestBox::create("killed", "alpine:3.20", &[]);
    // The owner is an `elpis exec` that writes to the writable layer in a loop until it is killed
    let mut owner = vm::command()
        .args(["exec", &b.name, "--", "sh", "-c", "i=0; while :; do dd if=/dev/urandom of=/churn$((i%4)) bs=64k count=128 conv=fsync 2>/dev/null; i=$((i+1)); done"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // wait for the box to be up and busy
    let mut running = false;
    for _ in 0..60 {
        std::thread::sleep(std::time::Duration::from_secs(1));
        if b.state() == "running" {
            running = true;
            break;
        }
    }
    assert!(running, "the box never came up");
    std::thread::sleep(std::time::Duration::from_secs(5));

    // Kill the owner and nothing else, as a crash would: its VM must go with it
    owner.kill().unwrap();
    let _ = owner.wait();
    std::thread::sleep(std::time::Duration::from_secs(3));
    let after_kill = b.state();
    assert!(after_kill == "recovery" || after_kill == "stopped", "a killed box should be recovery or stopped, was {after_kill}");

    // Start it again: it must boot, its filesystem must be consistent, and it must be writable
    let (out, code) = b.sh("touch /after-the-crash && echo ok; dmesg | grep -ci 'ext4-fs error'; mount | grep ' / ' | grep -c 'ro,'");
    assert!(code == 0 || out.contains("ok"), "the box didn't come back: {out}");
    assert!(out.contains("ok"), "{out}");
    let lines: Vec<&str> = out.lines().map(str::trim).collect();
    assert!(!lines.iter().any(|l| l.parse::<u32>().is_ok_and(|n| n > 0) && *l != "0"), "the filesystem reported errors or was remounted read-only after the crash:\n{out}");
    assert_eq!(b.state(), "stopped");
}
