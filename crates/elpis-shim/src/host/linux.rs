//! Linux: libkrun runs the VM on KVM.

mod sockets;

use crate::Logger;
use crate::confine::{Access, Allowed, Confinement};
use anyhow::{Context, Result, bail};
use krun::api::FsDevice;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{ErrorKind, PipeWriter, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Allows as many open files as this user may have: libkrun keeps one open for every file the box has looked at in a
/// shared folder, and the usual limit of 1024 is less than one `node_modules`.
pub fn prepare_process() {
    // SAFETY: valid pointers for both calls
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
            limit.rlim_cur = limit.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
        }
    }
}

/// What we start gets only the stdio set for it and the owner's pipe (see [`end_with_owner`]). A child also gets every
/// descriptor without close-on-exec, such as one a script left open when it ran `elpis`. The VM's process would hold it
/// for as long as the box runs, and being confined doesn't take away what is already open.
pub fn keep_handles_to_ourselves() -> Result<()> {
    let owner = owner_fd();
    let open = std::fs::read_dir("/proc/self/fd").context("listing this process's open files, to keep them from the VM's")?;
    for fd in open {
        let fd: RawFd = fd?.file_name().to_str().and_then(|n| n.parse().ok()).context("an open file without a number")?;
        if fd > libc::STDERR_FILENO && Some(fd) != owner {
            // SAFETY: a plain call on one of this process's descriptors
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
                return Err(std::io::Error::last_os_error()).context("keeping an open file from the VM's process");
            }
        }
    }
    Ok(())
}

/// Makes sure the folder for what the last run left is there.
pub fn renew_folder(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)
}

/// Starts this program again, as the process for a VM. It confines itself ([`confine`]), so this does nothing about that.
pub fn start(args: &[String], stdout: Option<PipeWriter>, _how: &Confinement, _allowed: impl Fn() -> Allowed) -> Result<Child> {
    let mut command = Command::new(std::env::current_exe()?);
    command.args(args).stdin(Stdio::null()).stdout(stdout.map_or_else(Stdio::null, Stdio::from)).stderr(Stdio::null());
    Ok(command.spawn()?)
}

/// The descriptor of the pipe that says our owner is gone, if we were given one.
fn owner_fd() -> Option<RawFd> {
    std::env::var(elpis::sys::OWNER_FD).ok()?.parse().ok()
}

/// Ends this process, and the VM in it, when the engine that started it ends, however that happens: the engine holds
/// the other end of a pipe it passed us (`sys::Leash`). Without one (run by hand) nothing is watched.
pub fn end_with_owner() {
    let Some(fd) = owner_fd() else { return };
    // SAFETY: the engine passed us this descriptor for us alone
    let mut owner = unsafe { File::from_raw_fd(fd) };
    std::thread::spawn(move || {
        // Nothing is ever written to it
        while owner.read(&mut [0u8]).is_err_and(|e| e.kind() == ErrorKind::Interrupted) {}
        // SAFETY: always allowed. Not `exit`: there is nobody left to tidy up for, and its handlers could hang
        unsafe { libc::_exit(0) }
    });
}

/// Gives up this process's rights to everything on the host but what `allowed` lists and the hypervisor, for good: files,
/// programs, the network, and other processes and their sockets. Returns a warning where the kernel can't do that, and returns
/// in a child of this process: this one goes on as its helper ([`sockets`]).
pub fn confine(allowed: impl FnOnce() -> Allowed) -> Result<Option<String>> {
    let allowed = allowed();
    if std::fs::read_dir("/proc/self/task")?.count() != 1 {
        bail!("a thread was started before this process was confined"); // it would keep all rights, and share our memory
    }
    match landlock::restrict(&allowed)? {
        Some(warning) => Ok(Some(warning)),
        None => sockets::restrict(&allowed, landlock::version() >= landlock::SOCKETS_BY_PATH),
    }
}

/// Landlock, by its system calls (linux/landlock.h).
mod landlock {
    use super::*;
    use std::os::unix::fs::OpenOptionsExt;

    const READ_FILE: u64 = 1 << 2;
    const READ: u64 = READ_FILE | 1 << 3; // and list folders
    /// Write; remove folders and files; make character devices (only whiteouts: others take root), folders, files, sockets,
    /// pipes and links; move between folders; truncate. Not: run programs, make block devices, control devices.
    const WRITE: u64 = READ | 1 << 1 | 1 << 4 | 1 << 5 | 1 << 6 | 1 << 7 | 1 << 8 | 1 << 9 | 1 << 10 | 1 << 12 | 1 << 13 | 1 << 14;
    const SOCKETS: u64 = 1 << 5 | 1 << 9 | CONNECT;
    const CONNECT: u64 = 1 << 16;
    const DEVICE: u64 = READ_FILE | 1 << 1 | 1 << 15;
    /// The rights a rule for a file can give; the others are for folders
    const OF_FILES: u64 = 1 | 1 << 1 | READ_FILE | 1 << 14 | 1 << 15 | CONNECT;
    /// The version that has CONNECT (Linux 7.1)
    pub const SOCKETS_BY_PATH: i64 = 9;

    #[repr(C)]
    struct Ruleset {
        fs: u64,
        net: u64,
        scoped: u64,
    }

    #[repr(C, packed)]
    struct PathBeneath {
        access: u64,
        fd: RawFd,
    }

    /// What this kernel has of it; -1 for nothing.
    pub fn version() -> i64 {
        // SAFETY: asks for the version, which takes no structure
        unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, std::ptr::null::<Ruleset>(), 0, 1) }
    }

    pub fn restrict(allowed: &Allowed) -> Result<Option<String>> {
        let version = version();
        // The first version refuses every move between folders, which breaks package managers in a workspace
        if version < 2 {
            return Ok(Some("the VM's process isn't confined and has all of your rights: that takes Linux 5.19 or newer with Landlock turned on".into()));
        }
        let since = |v: i64, bits: u64| if version >= v { bits } else { 0 };
        // All rights are refused but those a rule gives; TCP (bind, connect) and the scopes (abstract sockets, signals to
        // other processes) have no rules
        let handled = ((1 << 14) - 1) | since(3, 1 << 14) | since(5, 1 << 15) | since(SOCKETS_BY_PATH, CONNECT);
        let ruleset = Ruleset { fs: handled, net: since(4, 0b11), scoped: since(6, 0b11) };
        // SAFETY: a valid structure and its size; it returns a new descriptor or -1
        let fd = check(unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, &ruleset, size_of::<Ruleset>(), 0) }).context("making a Landlock ruleset")?;
        // SAFETY: just created, and ours
        let rules = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
        let rights = |a: Access| match a {
            Access::Read => READ,
            Access::Write => WRITE,
            Access::Sockets => SOCKETS,
            Access::Connect => CONNECT,
        };
        let devices = [("/dev/kvm", DEVICE), ("/dev/urandom", READ_FILE)].map(|(path, access)| (Path::new(path), access));
        for (path, access) in allowed.iter().map(|(p, a)| (p.as_path(), rights(*a))).chain(devices) {
            if access & handled == 0 {
                continue; // no rule can be empty
            }
            let file = match OpenOptions::new().read(true).custom_flags(libc::O_PATH).open(path) {
                Ok(file) => file,
                Err(e) if e.kind() == ErrorKind::NotFound => continue, // whatever needs it will say so
                Err(e) => return Err(e).with_context(|| format!("opening {} to allow its use", path.display())),
            };
            let access = access & handled & if file.metadata()?.is_dir() { u64::MAX } else { OF_FILES };
            let rule = PathBeneath { access, fd: file.as_raw_fd() };
            // SAFETY: a valid rule of the kind named (1: a path), with an open descriptor
            check(unsafe { libc::syscall(libc::SYS_landlock_add_rule, rules.as_raw_fd(), 1, &rule, 0) }).with_context(|| format!("allowing {}", path.display()))?;
        }
        // SAFETY: plain calls with valid arguments
        unsafe {
            check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0).into()).context("giving up new privileges")?;
            check(libc::syscall(libc::SYS_landlock_restrict_self, rules.as_raw_fd(), 0)).context("confining this process")?;
        }
        Ok(None)
    }

    fn check(result: i64) -> std::io::Result<i64> {
        if result < 0 { Err(std::io::Error::last_os_error()) } else { Ok(result) }
    }
}

/// What to do about a warning of [`confine`]: which one it is can be seen here too.
pub fn confinement_advice(_warning: &str) -> &'static str {
    let ptrace = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope").ok().and_then(|n| n.trim().parse::<u32>().ok());
    advice(landlock::version(), std::io::Error::last_os_error().raw_os_error(), ptrace.unwrap_or(0))
}

fn advice(landlock: i64, error: Option<i32>, ptrace_scope: u32) -> &'static str {
    match (landlock, ptrace_scope) {
        (..0, _) if error == Some(libc::EOPNOTSUPP) => "turn Landlock on: add `landlock` to the list in the kernel's `lsm=` boot parameter (/sys/kernel/security/lsm has the present one), and restart",
        (..2, _) => "use Linux 5.19 or newer, with Landlock; in a container, one whose own filter allows it",
        (_, 3..) => "set kernel.yama.ptrace_scope to 1 in /etc/sysctl.d and restart: from 3 it can't be changed before that",
        (_, 2) => "run `sudo sysctl kernel.yama.ptrace_scope=1`, and set it in /etc/sysctl.d to keep it",
        _ => "run Elpis outside a container: this one's own filter for system calls is in the way; or use Linux 7.1 or newer",
    }
}

/// Whether this user can run a VM here; if not, what to do about it.
pub fn check_hypervisor() -> Result<()> {
    const KVM_CREATE_VM: libc::Ioctl = 0xAE01;
    let kvm = match OpenOptions::new().read(true).write(true).open("/dev/kvm") {
        Ok(kvm) => kvm,
        Err(e) if e.kind() == ErrorKind::NotFound => bail!(
            "this machine has no /dev/kvm: turn on virtualization (VT-x or AMD-V) in its firmware, then load the module with `sudo modprobe kvm_intel` or `sudo modprobe kvm_amd` (in a VM, nested virtualization has to be on)"
        ),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            bail!("you may not use /dev/kvm: run `sudo usermod -aG kvm $USER`, then sign out and in again")
        }
        Err(e) => return Err(e).context("opening /dev/kvm"),
    };
    // SAFETY: a plain call; it returns a new descriptor or -1
    let vm = unsafe { libc::ioctl(kvm.as_raw_fd(), KVM_CREATE_VM, 0) };
    if vm < 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EBUSY) {
            bail!("another hypervisor (VirtualBox or VMware, say) is using this machine's virtualization; stop its VMs and try again");
        }
        return Err(e).context("KVM can't create a VM");
    }
    // SAFETY: just created, and ours
    drop(unsafe { OwnedFd::from_raw_fd(vm) });
    Ok(())
}

/// Locks a disk for this process alone; the lock lasts as long as the returned file. libkrun takes none itself.
pub fn lock_disk(path: &Path) -> Result<Option<File>> {
    let file = File::open(path).with_context(|| format!("opening the disk {}", path.display()))?;
    let start = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Some(file)),
            // The engine holds it for a moment when it looks whether the disk is in use
            Err(TryLockError::WouldBlock) if start.elapsed() < Duration::from_secs(1) => std::thread::sleep(Duration::from_millis(20)),
            Err(TryLockError::WouldBlock) => bail!("{} is in use by another VM; stop that box first", path.display()),
            Err(TryLockError::Error(e)) => {
                return Err(e).with_context(|| format!("locking {}; keep boxes on a filesystem that has file locks (set ELPIS_HOME)", path.display()));
            }
        }
    }
}

/// A share's root with its links resolved: libkrun doesn't follow one there.
pub fn share_root(path: &Path) -> Result<PathBuf> {
    Ok(std::fs::canonicalize(path)?)
}

/// This process opens them: confined, it can open nothing else.
pub fn open_share_elsewhere(_share: &mut FsDevice, _tag: &str) -> Result<()> {
    Ok(())
}

/// An open file the way libkrun takes it.
pub fn borrowed(file: &'static File) -> BorrowedFd<'static> {
    file.as_fd()
}

/// None are asked for: a sleep shows as a jump between the wall clock and `Instant`, which stands still meanwhile, and
/// the clock watcher sees that within its two seconds.
pub fn resume_notifications(_log: &Logger) -> tokio::sync::mpsc::UnboundedReceiver<()> {
    tokio::sync::mpsc::unbounded_channel().1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_confined_thread_reaches_only_what_it_was_allowed() {
        let dir = elpis_testdir::temp_dir("confined");
        for sub in ["rw/a", "rw/b", "ro", "sockets", "other"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        for file in ["rw/a/f", "ro/f", "other/f", "disk", "other-disk"] {
            std::fs::write(dir.join(file), "x").unwrap();
        }
        std::os::unix::fs::symlink(dir.join("other/f"), dir.join("rw/link")).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap();
        let mut sleeper = std::process::Command::new("sleep").arg("60").spawn().unwrap();
        let pid = sleeper.id() as i32;
        let allowed = vec![
            (dir.join("rw"), Access::Write),
            (dir.join("ro"), Access::Read),
            (dir.join("disk"), Access::Write),
            (dir.join("sockets"), Access::Sockets),
            (dir.join("missing"), Access::Read),
        ];
        // Only the thread that asks, and those it starts, are confined
        std::thread::spawn(move || {
            let denied = |r: std::io::Result<()>| r.is_err_and(|e| matches!(e.kind(), ErrorKind::PermissionDenied | ErrorKind::CrossesDevices));
            let read = |p: &str| File::open(dir.join(p)).map(drop);
            let write = |p: &str| OpenOptions::new().write(true).truncate(true).open(dir.join(p)).map(drop);
            // SAFETY: signal 0 only asks
            let signal = move || if unsafe { libc::kill(pid, 0) } == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) };
            let run = || std::process::Command::new("/bin/true").status().map(drop);
            // The control: all of it works before
            for r in [read("other/f"), write("ro/f"), write("other-disk"), std::net::TcpStream::connect(port).map(drop), signal(), run()] {
                r.unwrap();
            }
            if let Some(warning) = landlock::restrict(&allowed).unwrap() {
                eprintln!("not tested: {warning}");
                return;
            }
            // One started later is as confined
            std::thread::scope(|s| s.spawn(|| {
                for r in [read("rw/a/f"), write("rw/a/f"), read("ro/f"), read("disk"), write("disk"), read("/dev/urandom")] {
                    r.unwrap();
                }
                std::fs::write(dir.join("rw/new"), "x").unwrap();
                std::fs::rename(dir.join("rw/a/f"), dir.join("rw/b/f")).unwrap();
                std::fs::hard_link(dir.join("rw/b/f"), dir.join("rw/a/f")).unwrap();
                std::os::unix::net::UnixListener::bind(dir.join("sockets/s")).unwrap();
                std::fs::remove_file(dir.join("sockets/s")).unwrap();

                for p in ["other/f", "other-disk", "rw/link", "/etc/passwd", "/proc/self/environ"] {
                    assert!(denied(read(p)), "read {p}");
                }
                for p in ["ro/f", "other/f", "other-disk", "rw/link"] {
                    assert!(denied(write(p)), "write {p}");
                }
                assert!(denied(std::fs::write(dir.join("sockets/f"), "x")));
                assert!(denied(std::fs::rename(dir.join("rw/b/f"), dir.join("other/g"))));
                assert!(denied(std::fs::read_dir(&*dir).map(drop)));
                assert!(denied(run()), "running a program");
                // Newer than the rest (Linux 6.7 and 6.12)
                // SAFETY: as above
                let version = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, 0, 0, 1) };
                assert!(version < 4 || denied(std::net::TcpStream::connect(port).map(drop)), "TCP");
                assert!(version < 6 || denied(signal()), "a signal to another process");
            }).join().unwrap());
        })
        .join()
        .unwrap();
        sleeper.kill().unwrap();
        sleeper.wait().unwrap();
    }

    #[test]
    fn the_advice_fits_what_is_missing() {
        assert!(advice(-1, Some(libc::EOPNOTSUPP), 1).contains("lsm="));
        assert!(advice(-1, Some(libc::ENOSYS), 1).contains("5.19") && advice(1, None, 2).contains("5.19"));
        assert!(advice(6, None, 2).contains("sudo sysctl") && advice(6, None, 3).contains("restart"));
        assert!(advice(6, None, 1).contains("container") && advice(6, None, 0).contains("container"));
    }

    #[test]
    fn a_disk_is_one_vms_at_a_time() {
        let disk = elpis_testdir::temp_dir("lock").join("rwlayer.img");
        std::fs::write(&disk, "").unwrap();
        assert!(!elpis::workdir::file_busy(&disk));
        let first = lock_disk(&disk).unwrap();
        assert!(elpis::workdir::file_busy(&disk), "the engine sees the VM");
        assert!(lock_disk(&disk).unwrap_err().to_string().contains("in use by another VM"));
        drop(first);
        // Someone only looking doesn't stop a VM from starting
        let look = File::open(&disk).unwrap();
        look.try_lock_shared().unwrap();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            drop(look);
        });
        lock_disk(&disk).unwrap();
    }
}
