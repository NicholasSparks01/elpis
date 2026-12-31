//! What only Linux has: `/proc`, the XDG folders, and (still to come) the desktop's keyring.

use super::ProcessSample;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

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

/// Whether `pid` is a process that was already running at `at_ms` (Unix milliseconds). Process ids are reused, after
/// a restart above all, so an id noted down earlier may now belong to an unrelated program.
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

/// Not known yet how to; the dashboard shows the command instead.
pub fn open_terminal(_title: &str, _program: &Path, _args: &[std::ffi::OsString]) -> Option<io::Result<()>> {
    None
}

/// Encrypts or decrypts a kept sign-in. Refused until there is a keyring to hold the key: never in the clear.
pub fn seal(_data: &[u8], _context: &str, _seal: bool) -> anyhow::Result<Vec<u8>> {
    anyhow::bail!("keeping sign-ins isn't supported on Linux yet")
}

/// The desktop's keyring, once it is supported.
pub mod secrets {
    use crate::secrets::SecretStore;
    use anyhow::{Result, bail};

    pub static STORE: NotYet = NotYet;

    pub struct NotYet;

    impl SecretStore for NotYet {
        fn set(&self, _service: &str, _secret: &str) -> Result<()> {
            bail!("storing secrets isn't supported on Linux yet")
        }

        fn get(&self, _service: &str) -> Option<String> {
            None
        }

        fn remove(&self, _service: &str) -> Result<bool> {
            Ok(false)
        }

        fn list(&self) -> Vec<String> {
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
