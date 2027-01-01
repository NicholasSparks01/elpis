//! Helpers shared by the security tests: temp folders, crafted DNS answers, and the pieces the VM tests need to
//! drive a real box without touching the user's own boxes.

pub use elpis_testdir::temp_dir;

/// Builds DNS responses the way an upstream resolver (or an attacker's name server) would answer.
pub mod dns {
    pub fn name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    pub const A: u16 = 1;
    pub const CNAME: u16 = 5;

    /// A response to a question for `question`; each record is (owner, type, ttl, rdata).
    pub fn response(question: &str, records: &[(&str, u16, u32, Vec<u8>)]) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, (records.len() >> 8) as u8, records.len() as u8, 0, 0, 0, 0];
        m.extend(name(question));
        m.extend([0, 1, 0, 1]);
        for (owner, ty, ttl, rdata) in records {
            m.extend(name(owner));
            m.extend(ty.to_be_bytes());
            m.extend([0, 1]);
            m.extend(ttl.to_be_bytes());
            m.extend((rdata.len() as u16).to_be_bytes());
            m.extend(rdata);
        }
        m
    }

    pub fn a(ip: &str) -> Vec<u8> {
        ip.parse::<std::net::Ipv4Addr>().unwrap().octets().to_vec()
    }
}

/// What the VM tests need. They are all `#[ignore]`d: they boot real VMs, so they need a Windows machine with
/// Windows Hypervisor Platform, the guest built (`scripts/build-guest.sh --install`) and `cargo build --release`.
pub mod vm {
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    /// The `target` folder holding the built programs: `ELPIS_TARGET_DIR`, else `target/release` of this workspace.
    pub fn target_dir() -> PathBuf {
        std::env::var_os("ELPIS_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/release"))
    }

    pub fn elpis() -> PathBuf {
        let exe = target_dir().join(elpis::sys::exe_name("elpis"));
        assert!(exe.exists(), "{} not found: run `cargo build --release` first (or set ELPIS_TARGET_DIR)", exe.display());
        exe
    }

    pub fn shim() -> PathBuf {
        let exe = target_dir().join(elpis::sys::exe_name("elpis-shim"));
        assert!(exe.exists(), "{} not found: run `cargo build --release` and `scripts/build-guest.sh --install` first", exe.display());
        exe
    }

    /// The data folder the tests use. Boxes made here never touch the user's own: set `ELPIS_TEST_HOME` to keep
    /// pulled images between runs, else a fresh temp folder is used.
    pub fn home() -> PathBuf {
        static HOME: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        HOME.get_or_init(|| {
            let home = std::env::var_os("ELPIS_TEST_HOME").map(PathBuf::from).unwrap_or_else(|| super::temp_dir("h"));
            std::fs::create_dir_all(&home).unwrap();
            home
        })
        .clone()
    }

    pub fn command() -> Command {
        let mut c = Command::new(elpis());
        c.env("ELPIS_HOME", home());
        c
    }

    /// Runs `elpis ARGS` to completion.
    pub fn run(args: &[&str]) -> Output {
        command().args(args).output().expect("running elpis")
    }

    pub fn text(out: &Output) -> String {
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
    }

    /// A box that is removed again when the test ends, pass or fail.
    pub struct TestBox {
        pub name: String,
    }

    impl TestBox {
        /// Makes a box from `image` with the given extra `create` arguments.
        pub fn create(tag: &str, image: &str, extra: &[&str]) -> TestBox {
            let name = format!("{tag}-{}", std::process::id());
            // Where the shim's sockets are in the box's folder, their paths are limited to 107 bytes
            let socket = elpis::sys::shim_socket_path(&home().join(&name), "run_vminitd.sock").unwrap();
            assert!(socket.as_os_str().len() < 108, "{} is too long for a socket: set ELPIS_TEST_HOME to a folder with a shorter path", socket.display());
            let mut args = vec!["create", &name, "--image", image];
            args.extend_from_slice(extra);
            let out = run(&args);
            assert!(out.status.success(), "creating {name}: {}", text(&out));
            TestBox { name }
        }

        pub fn work(&self) -> PathBuf {
            home().join(&self.name)
        }

        /// Runs `sh -c script` in the box (starting and stopping it) and returns the output and exit code.
        pub fn sh(&self, script: &str) -> (String, i32) {
            let out = run(&["exec", &self.name, "--", "sh", "-c", script]);
            (text(&out), out.status.code().unwrap_or(-1))
        }

        /// The same in the box as it runs now, without starting it; None if it isn't up or the command fails.
        pub fn sh_if_running(&self, script: &str) -> Option<String> {
            elpis::session::running(&self.work())?;
            let (out, code) = self.sh(script);
            (code == 0).then_some(out)
        }

        pub fn state(&self) -> String {
            let listing = text(&run(&["ls"]));
            listing.lines().find(|l| l.contains(&self.name)).and_then(|l| l.split_whitespace().nth(1)).unwrap_or("?").to_owned()
        }
    }

    impl Drop for TestBox {
        fn drop(&mut self) {
            // A test may have killed the box's owner: its VM then needs a moment to exit and let go of the disk
            for _ in 0..30 {
                let removed = run(&["rm", &self.name]);
                if removed.status.success() || !self.work().exists() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            eprintln!("couldn't remove the test box {}", self.work().display());
        }
    }
}
