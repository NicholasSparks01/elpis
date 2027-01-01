//! The network stack under a guest that sends endlessly to a remote that never reads, and under a remote that
//! sends endlessly to a guest that never reads. Both used to grow the host's memory without limit.

use elpis_security_tests::vm::{self, TestBox};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Stdio;
use std::time::{Duration, Instant};

/// A process's own memory, in MB.
fn memory_mb(pid: u32) -> Option<u64> {
    Some(elpis::sys::sample_process(pid)?.private_bytes as u64 / (1 << 20))
}

/// Runs `script` in a box whose policy allows the host's `port`, as an `elpis exec` process we can measure,
/// for `seconds`, and returns how much that process's memory grew.
fn growth_during(b: &TestBox, port: u16, script: &str, seconds: u64) -> u64 {
    assert!(vm::run(&["policy", "--work", &b.work().to_string_lossy(), "allow", &format!("host.docker.internal:{port}")]).status.success());
    growth_of(b, script, seconds)
}

/// The same without the network. The process is stopped once it has grown far enough to fail any test, before the machine
/// runs out of memory.
pub fn growth_of(b: &TestBox, script: &str, seconds: u64) -> u64 {
    let mut owner = vm::command().args(["exec", &b.name, "--", "sh", "-c", script]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(200)); // it starts small; the boot adds a few MB
    let before = memory_mb(owner.id()).expect("measuring the owner process");
    let mut peak = before;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(20 + seconds) && peak < before + 2 * LIMIT_MB {
        std::thread::sleep(Duration::from_millis(100));
        peak = peak.max(memory_mb(owner.id()).unwrap_or(peak));
    }
    let _ = owner.kill();
    let _ = owner.wait();
    peak.saturating_sub(before)
}

const LIMIT_MB: u64 = 256;

#[test]
#[ignore = "boots a VM: needs WHP or KVM, the guest built and `cargo build --release` (see the crate README)"]
fn a_guest_sending_to_a_remote_that_never_reads_cannot_grow_host_memory() {
    let b = TestBox::create("up", "alpine:3.20", &["--network", "deny"]);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    // Accept and then never read: the remote's receive buffer fills and stays full
    let connected = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = connected.clone();
    let hold = std::thread::spawn(move || {
        let conn = listener.accept().map(|(c, _)| c);
        flag.store(conn.is_ok(), std::sync::atomic::Ordering::SeqCst);
        std::thread::sleep(Duration::from_secs(120));
        drop(conn);
    });
    let grew = growth_during(&b, port, &format!("yes | nc host.docker.internal {port}"), 30);
    assert!(connected.load(std::sync::atomic::Ordering::SeqCst), "control: the guest reached the remote");
    assert!(grew < LIMIT_MB, "the host process grew by {grew} MB while the guest sent into a stalled connection");
    drop(hold);
}

#[test]
#[ignore = "boots a VM: needs WHP or KVM, the guest built and `cargo build --release` (see the crate README)"]
fn a_remote_sending_to_a_guest_that_never_reads_cannot_grow_host_memory() {
    let b = TestBox::create("down", "alpine:3.20", &["--network", "deny"]);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = stop.clone();
    let flood = std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            let chunk = vec![0u8; 64 * 1024];
            conn.set_write_timeout(Some(Duration::from_millis(200))).ok();
            while !flag.load(std::sync::atomic::Ordering::SeqCst) {
                let _ = conn.write(&chunk); // as fast as the stack will take it
            }
            let mut sink = [0u8; 1];
            let _ = conn.read(&mut sink);
        }
    });
    // Connect, and pass what comes to a program that never reads, so soon the guest doesn't either
    let grew = growth_during(&b, port, &format!("nc host.docker.internal {port} < /dev/null | sleep 3600"), 30);
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(grew < LIMIT_MB, "the host process grew by {grew} MB while a remote flooded a guest that wasn't reading");
    let _ = flood.join();
}

#[test]
#[ignore = "boots a VM: needs WHP or KVM, the guest built and `cargo build --release` (see the crate README)"]
fn connections_a_guest_has_reset_still_count_while_the_host_has_them() {
    let b = TestBox::create("resets", "python:3.13-alpine", &[]);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    assert!(vm::run(&["policy", "--work", &b.work().to_string_lossy(), "allow", &format!("host.docker.internal:{port}")]).status.success());
    // How many got through in less time than one the guest has dropped is kept for (10 s). None is closed here
    let count = std::thread::spawn(move || {
        let mut held = vec![listener.accept().unwrap().0];
        let first = Instant::now();
        listener.set_nonblocking(true).unwrap();
        while first.elapsed() < Duration::from_secs(8) {
            match listener.accept() {
                Ok((c, _)) => held.push(c),
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
        held.len()
    });
    let script = format!(
        r#"python3 -c '
import socket, struct, time
end, made = time.time() + 7, 0
while time.time() < end:
    try:
        s = socket.create_connection(("host.docker.internal", {port}), 5)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.send(b"x")
        time.sleep(0.002)
        s.close()
        made += 1
    except OSError:
        time.sleep(0.005)
print("made", made)'"#
    );
    let (out, _) = b.sh(&script);
    assert!(out.contains("made"), "{out}");
    let n = count.join().unwrap();
    assert!(n >= 200, "control: the guest was fast enough to reach the limit, got {n}: {out}");
    assert!(n <= 256 + 8, "{n} connections reached the host at once; the limit is 256 (ELPIS_MAX_CONNECTIONS)");
}

#[test]
#[ignore = "boots a VM: needs WHP or KVM, the guest built and `cargo build --release` (see the crate README)"]
fn a_guest_opening_thousands_of_connections_is_held_to_the_limit() {
    let b = TestBox::create("conns", "alpine:3.20", &["--network", "allow"]);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    assert!(vm::run(&["policy", "--work", &b.work().to_string_lossy(), "allow", &format!("host.docker.internal:{port}")]).status.success());
    let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = accepted.clone();
    listener.set_nonblocking(true).unwrap();
    let keep = std::thread::spawn(move || {
        let mut held = Vec::new();
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(60) {
            match listener.accept() {
                Ok((c, _)) => {
                    held.push(c);
                    count.store(held.len(), std::sync::atomic::Ordering::SeqCst);
                }
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    });
    // 1500 connections that stay open
    let (_, _) = b.sh(&format!("i=0; while [ $i -lt 1500 ]; do nc host.docker.internal {port} < /dev/zero > /dev/null & i=$((i+1)); done; sleep 30"));
    let n = accepted.load(std::sync::atomic::Ordering::SeqCst);
    assert!(n > 0, "control: some connections should get through");
    assert!(n <= 256 + 8, "{n} concurrent connections reached the host; the limit is 256 (ELPIS_MAX_CONNECTIONS)");
    let _ = keep.join();
}
