//! From inside a real box: the Windows host's loopback services are not reachable unless a rule names them.

use elpis_security_tests::vm::{self, TestBox};
use std::net::TcpListener;
use std::time::{Duration, Instant};

/// Whether something connected to `listener` within `wait`.
fn connected(listener: &TcpListener, wait: Duration) -> bool {
    listener.set_nonblocking(true).unwrap();
    let start = Instant::now();
    while start.elapsed() < wait {
        if listener.accept().is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

fn try_connect(b: &TestBox, host: &str, port: u16) {
    // busybox nc; -w makes it give up. The exit code isn't what matters: the listener is the witness.
    let _ = b.sh(&format!("nc -w 3 {host} {port} < /dev/null; echo rc=$?"));
}

#[test]
#[ignore = "boots a VM: needs Windows with WHP, the guest built and `cargo build --release` (see the crate README)"]
fn a_box_cannot_reach_a_service_on_the_hosts_loopback_until_a_rule_names_it() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let b = TestBox::create("host-loopback", "alpine:3.20", &["--network", "allow"]);

    // The network is wide open (`allow`), and still the host is not reachable by name or by gateway address
    for target in ["host.docker.internal", "gateway.docker.internal", "172.17.0.0"] {
        try_connect(&b, target, port);
        assert!(!connected(&listener, Duration::from_secs(2)), "a box reached the host's loopback service through {target}");
    }
    // A broad rule doesn't open it either
    assert!(vm::run(&["policy", "--work", &b.work().to_string_lossy(), "allow", "172.16.0.0/12"]).status.success());
    try_connect(&b, "172.17.0.0", port);
    assert!(!connected(&listener, Duration::from_secs(2)), "a CIDR rule opened the host");

    // The control: a rule that names the host and the port does, so the checks above could have failed
    assert!(vm::run(&["policy", "--work", &b.work().to_string_lossy(), "allow", &format!("host.docker.internal:{port}")]).status.success());
    try_connect(&b, "host.docker.internal", port);
    assert!(connected(&listener, Duration::from_secs(5)), "with a rule naming the host and port, the connection should arrive");

    // And a different port of the host stays closed
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    try_connect(&b, "host.docker.internal", other.local_addr().unwrap().port());
    assert!(!connected(&other, Duration::from_secs(2)), "the rule for one port opened another");
}
