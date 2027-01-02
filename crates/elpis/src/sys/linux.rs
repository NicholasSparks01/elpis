//! What only Linux has: `/proc`, the XDG folders, the desktop's keyring and its terminals.

use super::ProcessSample;
use std::ffi::OsString;
use std::io;
use std::net::IpAddr;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The fields of `/proc/PID/stat` from the third (the state) on; None if there's no such process.
fn stat(pid: u32) -> Option<Vec<String>> {
    living(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

/// [`stat`]'s fields. A process that has ended but whose parent hasn't noticed counts as gone; one of which only the main
/// thread has ended doesn't: a shim's others still free the guest's memory then, with its disks open.
fn living(stat: &str) -> Option<Vec<String>> {
    // The second field is the program's name in parentheses, which can hold anything
    let fields: Vec<String> = stat.rsplit_once(')')?.1.split_whitespace().map(str::to_owned).collect();
    let ended = matches!(fields.first()?.as_str(), "Z" | "X") && field(&fields, 20).is_none_or(|threads| threads <= 1);
    (!ended).then_some(fields)
}

/// Field `n` of proc_pid_stat(5), as a number.
fn field(stat: &[String], n: usize) -> Option<u64> {
    stat.get(n - 3)?.parse().ok()
}

fn ticks_per_second() -> u64 {
    // SAFETY: a plain call
    unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64
}

/// The number after `key` in a `/proc` file of "key value" lines.
fn number(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|l| l.strip_prefix(key))?.split_whitespace().next()?.parse().ok()
}

pub fn process_exists(pid: u32) -> bool {
    stat(pid).is_some()
}

/// When `pid` started, in a form only good for comparing: with its id it names one process, also after a restart or a
/// change of the clock.
pub fn process_started(pid: u32) -> Option<String> {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    // Counted from boot, so setting the clock doesn't move it
    Some(format!("{}/{}", boot.trim(), field(&stat(pid)?, 22)?))
}

/// Whether `pid` is a process that was already running at `at_ms` (Unix milliseconds). Process ids are reused, after
/// a restart above all, so an id noted down earlier may now belong to an unrelated program. Goes by the clock, so it's
/// wrong after that was changed; [`process_started`] isn't.
pub fn process_running_since(pid: u32, at_ms: u64) -> bool {
    let started = || {
        let ticks = field(&stat(pid)?, 22)?;
        let boot = number(&std::fs::read_to_string("/proc/stat").ok()?, "btime ")?;
        Some(boot * 1000 + ticks * 1000 / ticks_per_second())
    };
    // The boot time is in whole seconds, so a process can seem to start just after it did
    started().is_some_and(|ms| ms <= at_ms + 2000)
}

pub fn sample_process(pid: u32) -> Option<ProcessSample> {
    let stat = stat(pid)?;
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let ticks = field(&stat, 14)? + field(&stat, 15)?;
    Some(ProcessSample {
        cpu_time: ticks * 10_000_000 / ticks_per_second(),
        // Not file pages, which are only cached; shared memory counts, since a VM's RAM can be that
        private_bytes: (number(&status, "RssAnon:")? + number(&status, "RssShmem:").unwrap_or(0)) * 1024,
        taken: std::time::Instant::now(),
    })
}

/// (total, available) physical memory in bytes.
pub fn host_memory() -> (u64, u64) {
    let text = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let bytes = |key| number(&text, key).unwrap_or(0) * 1024;
    (bytes("MemTotal:"), bytes("MemAvailable:"))
}

/// An XDG base folder from the environment; the specification has relative ones ignored.
fn xdg(var: &str) -> Option<PathBuf> {
    std::env::var_os(var).map(PathBuf::from).filter(|p| p.is_absolute())
}

/// The default data folder.
pub fn data_folder() -> PathBuf {
    xdg("XDG_DATA_HOME").unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".local/share")).join("elpis")
}

/// The login session's folder for sockets, if there is one (not in a cron job, say).
pub(super) fn runtime_base() -> Option<PathBuf> {
    xdg("XDG_RUNTIME_DIR").filter(|p| p.is_dir())
}

/// The host's first DNS server.
pub fn dns_server() -> Option<IpAddr> {
    first_server(&std::fs::read_to_string("/etc/resolv.conf").ok()?)
}

/// The first IPv4 server, since that's what the relay speaks, else the first of any kind.
fn first_server(resolv_conf: &str) -> Option<IpAddr> {
    let servers: Vec<IpAddr> = resolv_conf
        .lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            (words.next() == Some("nameserver")).then(|| words.next()?.parse().ok())?
        })
        .collect();
    servers.iter().find(|ip| ip.is_ipv4()).or(servers.first()).copied()
}

/// Opens `program` in a new terminal: a tmux window if this one is in tmux, else a window of the desktop's preferred
/// terminal. None if there's neither, as over SSH.
pub fn open_terminal(title: &str, program: &Path, args: &[OsString]) -> Option<io::Result<()>> {
    let set = |var: &str| std::env::var_os(var).is_some_and(|v| !v.is_empty());
    let mut failed = None;
    if set("TMUX") {
        let mut tmux = Command::new("tmux");
        tmux.args(["new-window", "-n", title]);
        // A window gets tmux's environment, not ours
        for (name, value) in std::env::vars().filter(|(name, _)| name.starts_with("ELPIS_") || name.starts_with("XDG_")) {
            tmux.arg("-e").arg(tmux_word(format!("{name}={value}").into()));
        }
        tmux.arg(tmux_word(program.into())).args(args.iter().cloned().map(tmux_word));
        match tmux.stdin(Stdio::null()).output() {
            Ok(out) if out.status.success() => return Some(Ok(())),
            Ok(out) => failed = Some(io::Error::other(format!("tmux: {}", String::from_utf8_lossy(&out.stderr).trim()))),
            Err(e) => failed = Some(e),
        }
    }
    if set("WAYLAND_DISPLAY") || set("DISPLAY") {
        for (terminal, before) in [("xdg-terminal-exec", &[][..]), ("x-terminal-emulator", &["-e"])] {
            match launch(Command::new(terminal).args(before).arg(program).args(args)) {
                Ok(()) => return Some(Ok(())),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => failed = Some(io::Error::new(e.kind(), format!("{terminal}: {e}"))),
            }
        }
    }
    failed.map(Err)
}

/// `word` for tmux's command line, where a ';' at the end of a word ends the command; '\;' is a literal one.
fn tmux_word(word: OsString) -> OsString {
    let mut bytes = word.into_vec();
    if bytes.last() == Some(&b';') {
        bytes.insert(bytes.len() - 1, b'\\');
    }
    OsString::from_vec(bytes)
}

/// Starts a program that is to outlive this one, and gives it a moment to fail.
fn launch(cmd: &mut Command) -> io::Result<()> {
    // In a group of its own: Ctrl-C here isn't meant for it
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).process_group(0).spawn()?;
    for _ in 0..15 {
        match child.try_wait()? {
            Some(status) if status.success() => return Ok(()), // handed over to one that was running
            Some(status) => return Err(io::Error::other(format!("it ended at once ({status})"))),
            None => std::thread::sleep(std::time::Duration::from_millis(20)),
        }
    }
    std::thread::spawn(move || child.wait());
    Ok(())
}

const SEALED: u8 = 1; // the format: this byte, a nonce, then the encrypted data and its tag

/// Encrypts `data` with a key only this user's keyring has. Tied to `context`, so what was sealed for
/// one can't stand in for another.
pub fn seal(data: &[u8], context: &str) -> anyhow::Result<Vec<u8>> {
    let key = secrets::sign_in_key(true)?.ok_or_else(|| anyhow::anyhow!("no key to encrypt it with"))?;
    seal_with(&key, data, context, true)
}

/// What [`seal`] sealed; None if it's damaged or its key is gone, an error if the key can't be had now, as when the
/// keyring is locked.
pub fn unseal(data: &[u8], context: &str) -> anyhow::Result<Option<Vec<u8>>> {
    Ok(secrets::sign_in_key(false)?.and_then(|key| seal_with(&key, data, context, false).ok()))
}

fn seal_with(key: &[u8; 32], data: &[u8], context: &str, seal: bool) -> anyhow::Result<Vec<u8>> {
    use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).map_err(|_| anyhow::anyhow!("a bad key"))?);
    let aad = Aad::from(context.as_bytes());
    if seal {
        // Random: a key sees far fewer sign-ins than it would take for two to meet
        let nonce: [u8; NONCE_LEN] = ring::rand::generate(&ring::rand::SystemRandom::new()).map_err(|_| anyhow::anyhow!("no random numbers"))?.expose();
        let mut body = data.to_vec();
        key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), aad, &mut body).map_err(|_| anyhow::anyhow!("it is too long to encrypt"))?;
        return Ok([&[SEALED], &nonce[..], &body].concat());
    }
    let open = || {
        let (nonce, body) = data.strip_prefix(&[SEALED])?.split_at_checked(NONCE_LEN)?;
        let mut body = body.to_vec();
        let len = key.open_in_place(Nonce::try_assume_unique_for_key(nonce).ok()?, aad, &mut body).ok()?.len();
        body.truncate(len);
        Some(body)
    };
    open().ok_or_else(|| anyhow::anyhow!("it is damaged, or was encrypted with another key"))
}

pub mod secrets;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_sealed_opens_only_whole_with_its_key_and_for_its_context() {
        let key = [7; 32];
        let sealed = seal_with(&key, b"token", "a", true).unwrap();
        assert_eq!(seal_with(&key, &sealed, "a", false).unwrap(), b"token");
        assert_ne!(sealed, seal_with(&key, b"token", "a", true).unwrap(), "the nonce was used twice");
        assert!(seal_with(&key, &sealed, "b", false).is_err() && seal_with(&[8; 32], &sealed, "a", false).is_err());
        for i in 0..sealed.len() {
            let mut bent = sealed.clone();
            bent[i] ^= 1;
            assert!(seal_with(&key, &bent, "a", false).is_err() && seal_with(&key, &sealed[..i], "a", false).is_err(), "byte {i}");
        }
    }

    #[test]
    fn a_command_cannot_end_tmuxs() {
        let word = |w: &str| tmux_word(w.into()).into_string().unwrap();
        assert_eq!((word("a; b"), word("a;"), word("a\\;"), word("")), ("a; b".into(), "a\\;".into(), "a\\\\;".into(), String::new()));
    }

    #[test]
    fn a_terminal_that_fails_at_once_is_noticed() {
        assert!(launch(&mut Command::new("true")).is_ok());
        assert!(launch(&mut Command::new("false")).is_err());
        assert_eq!(launch(&mut Command::new("no-such-terminal")).unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn processes_started_apart_are_told_apart() {
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let (child_started, ours) = (process_started(child.id()), process_started(std::process::id()));
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut later = Command::new("sleep").arg("30").spawn().unwrap();
        let later_started = process_started(later.id());
        for c in [&mut child, &mut later] {
            c.kill().unwrap();
            c.wait().unwrap();
        }
        assert!(child_started.is_some() && later_started.is_some() && ours.is_some() && child_started != later_started);
        assert_eq!(process_started(child.id()), None);
    }

    #[test]
    fn a_process_nobody_has_reaped_counts_as_gone() {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let start = std::time::Instant::now();
        while process_exists(child.id()) && start.elapsed().as_secs() < 5 {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let (gone, still_listed) = (!process_exists(child.id()), Path::new(&format!("/proc/{}", child.id())).exists());
        child.wait().unwrap();
        assert!(gone && still_listed);
    }

    #[test]
    fn a_process_is_there_until_its_last_thread_has_ended() {
        let stat = |state: &str, threads: u32| format!("7 (a) Z (b)) {state} 1 7 7 0 -1 0 0 0 0 0 5 6 0 0 20 0 {threads} 0 99 0 0\n");
        let fields = living(&stat("S", 12)).unwrap();
        assert_eq!((field(&fields, 14), field(&fields, 20), field(&fields, 22)), (Some(5), Some(12), Some(99)));
        assert!(living(&stat("Z", 2)).is_some(), "a thread is still at work");
        assert!(living(&stat("Z", 1)).is_none() && living(&stat("Z", 0)).is_none() && living(&stat("X", 0)).is_none());
        assert!(living("").is_none());
    }

    #[test]
    fn the_first_usable_name_server_is_used() {
        let first = |text| first_server(text).map(|ip| ip.to_string());
        assert_eq!(first("# nameserver 9.9.9.9\nsearch lan\nnameserver 127.0.0.53\nnameserver 1.1.1.1\n").as_deref(), Some("127.0.0.53"));
        assert_eq!(first("nameserver fe80::1%eth0\nnameserver 2001:db8::1\nnameserver\t192.0.2.1").as_deref(), Some("192.0.2.1"));
        assert_eq!(first("nameserver 2001:db8::1").as_deref(), Some("2001:db8::1"));
        assert_eq!(first("nameserver\nnameserver x\noptions edns0"), None);
    }
}
