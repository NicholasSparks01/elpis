//! What the long-lived shim, the process the VM runs in, has open from whoever started it: nothing but the pipe that
//! says its owner is gone.

use std::fs::File;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Leaves `file` to every program started from now on, as a shell does in `elpis … > output.log` or `elpis … 3> extra.txt`.
#[cfg(windows)]
fn leave_to_children(file: &File) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
    // SAFETY: a plain call on a handle we own
    assert_ne!(unsafe { SetHandleInformation(file.as_raw_handle(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) }, 0);
}

#[cfg(unix)]
fn leave_to_children(file: &File) {
    use std::os::fd::AsRawFd;
    file.lock().unwrap(); // held until the last one who has the file closes it, which is how `file_in_use` can tell
    // SAFETY: a plain call on a descriptor we own
    assert_eq!(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) }, 0);
}

/// Ends the server as its owner's end does: on Windows that takes this whole process, so there it is killed.
fn end(leash: elpis::sys::Leash, pid: u32) {
    drop(leash);
    if cfg!(windows) {
        Command::new("taskkill").args(["/F", "/PID", &pid.to_string()]).output().unwrap();
    }
}

#[test]
fn the_server_keeps_no_file_of_its_callers_open() {
    let dir = elpis_testdir::temp_dir("handles");
    let path = dir.join("output.log");
    let file = File::create(&path).unwrap();
    leave_to_children(&file);
    let id = format!("handles-{}", std::process::id());
    let mut leash = elpis::sys::Leash::new().unwrap();
    let mut launcher = Command::new(env!("CARGO_BIN_EXE_elpis-shim"));
    launcher.args(["-namespace", "test", "-id", &id, "start"]).current_dir(&dir).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    leash.prepare(&mut launcher);
    let mut launcher = launcher.spawn().unwrap();
    drop(file);
    // The control: the launcher was given it, and waits for its input to end before it starts the server
    let given = elpis::sys::file_in_use(&path);
    drop(launcher.stdin.take());
    let out = launcher.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let reply: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let pid = reply["pid"].as_u64().unwrap() as u32;
    leash.hold(Some(pid)).unwrap();

    std::thread::sleep(Duration::from_millis(300)); // a server that lost its owner's pipe would end by now
    let (serving, kept) = (elpis::sys::process_exists(pid), elpis::sys::file_in_use(&path));
    end(leash, pid);
    let start = Instant::now();
    while elpis::sys::process_exists(pid) {
        assert!(start.elapsed().as_secs() < 10, "the server outlived its owner");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(given, "the launcher never had the file, so this tested nothing");
    assert!(serving, "the server had already ended, so this tested nothing");
    assert!(!kept, "the server has the file open");
}
