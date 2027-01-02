//! What Landlock lacks to confine a VM's process: sockets, and the other ways to your programs that aren't files. Docker's
//! socket or your desktop session's would run any program as you, and another box's would hand over that box.
//!
//! A filter of its system calls (seccomp) leaves it only local stream sockets. Such a filter sees numbers and not what they
//! point to, so it can't tell one address from another. Hence this process becomes two before it does anything for a guest.
//! One goes on, and runs the VM. The other, the helper, gets every call of it that would connect a socket, and connects that
//! socket itself if the address is one of the box's own. It uses its own copy of the address: one it only checked, and then
//! let the VM's process connect to, could be changed in between.

use crate::confine::{Access, Allowed};
use anyhow::{Context, Result};
use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::mem::offset_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// AUDIT_ARCH_X86_64: system calls have other numbers on other processors, and for 32-bit programs
const ARCH: u32 = 0xC000_003E;
/// In the number of a call made the x32 way, which is another for the same call
const X32: u32 = 0x4000_0000;
/// Ways to other programs that nothing here uses: io_uring, whose requests no filter sees; memory, queues and semaphores
/// that programs share by number or name; keys the kernel keeps; other processes' memory and files, the helper's too. And
/// another filter, which could come before this one.
const REFUSED: [libc::c_long; 27] = [
    libc::SYS_io_uring_setup, libc::SYS_io_uring_enter, libc::SYS_io_uring_register,
    libc::SYS_shmget, libc::SYS_shmat, libc::SYS_shmctl, libc::SYS_msgget, libc::SYS_msgsnd, libc::SYS_msgrcv, libc::SYS_msgctl,
    libc::SYS_semget, libc::SYS_semop, libc::SYS_semtimedop, libc::SYS_semctl, libc::SYS_mq_open, libc::SYS_mq_unlink,
    libc::SYS_add_key, libc::SYS_request_key, libc::SYS_keyctl,
    libc::SYS_ptrace, libc::SYS_process_vm_readv, libc::SYS_process_vm_writev, libc::SYS_process_madvise, libc::SYS_pidfd_open, libc::SYS_pidfd_getfd, libc::SYS_kcmp,
    libc::SYS_seccomp,
];

/// What becomes of a call that connects a socket.
#[derive(Clone, Copy, PartialEq)]
enum Connecting {
    /// The helper does it
    Helped,
    Refused,
    Allowed,
}

/// Confines this process, which has one thread and is confined by Landlock, to the sockets in `allowed`. Returns only in the
/// process that is to run the VM, with a warning if it can still connect to others: `covered` says that Landlock sees to that.
pub fn restrict(allowed: &Allowed, covered: bool) -> Result<Option<String>> {
    let reachable = Reachable::of(allowed);
    if reachable.0.is_empty() {
        return Ok(filter(Connecting::Refused).err().map(|e| warning(&format!("this kernel has no filters for system calls ({e})"))));
    }
    let (ours, mut helper) = UnixStream::pair().context("making a connection to the helper")?;
    let parent = std::process::id();
    // SAFETY: this process has one thread, so no lock can be left held in the copy
    match unsafe { libc::fork() } {
        -1 => return Err(io::Error::last_os_error()).context("starting the helper that connects to the box's sockets"),
        0 => drop(ours),
        vm => {
            drop(helper);
            help(ours, vm, reachable)
        }
    }
    // SAFETY: plain calls. Without the helper this process would hang at its next connection, so it ends with it
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        if libc::getppid() as u32 != parent {
            libc::_exit(1);
        }
    }
    let mut ready = [0];
    helper.read_exact(&mut ready).context("waiting for the helper that connects to the box's sockets")?;
    let why = if ready[0] == 0 {
        "no other process may help it here, as when kernel.yama.ptrace_scope is over 1".into()
    } else {
        match filter(Connecting::Helped) {
            Ok(calls) => {
                let calls = calls.context("no descriptor for the calls to help with")?;
                helper.write_all(&calls.as_raw_fd().to_ne_bytes())?;
                helper.read_exact(&mut ready).context("waiting for the helper to take over")?;
                // `calls` ends here: with it, this process could answer itself
                return Ok(None);
            }
            Err(e) => format!("this kernel can't pass its system calls on ({e})"),
        }
    };
    let rest = filter(Connecting::Allowed).err().map(|e| format!("{why}, and has no filters for them ({e})"));
    Ok((!covered || rest.is_some()).then(|| warning(&rest.unwrap_or(why))))
}

fn warning(why: &str) -> String {
    format!("the VM's process is only partly confined: it can open only its own box's files, but can connect to your other programs, such as Docker or your desktop session: {why}")
}

/// The sockets that may be connected to: each of these, or if it is a folder, each in it.
struct Reachable(Vec<(PathBuf, bool)>);

impl Reachable {
    fn of(allowed: &Allowed) -> Reachable {
        Reachable(allowed.iter().filter(|(_, a)| matches!(a, Access::Sockets | Access::Connect)).map(|(p, _)| (p.clone(), p.is_dir())).collect())
    }

    /// The path in a socket's address, if it may be connected to. The VM's process can't make links in any of these folders.
    fn path(&self, address: &[u8]) -> Option<PathBuf> {
        let (family, path) = address.split_first_chunk()?;
        // One without a path, or with an abstract name, which starts with a zero, is nobody's here
        let path = Path::new(std::ffi::OsStr::from_bytes(path.split(|b| *b == 0).next()?));
        let name = path.file_name()?; // none for one that ends in `..`
        let found = self.0.iter().find(|(at, folder)| if *folder { path.parent() == Some(at) } else { path == at })?;
        (u16::from_ne_bytes(*family) == libc::AF_UNIX as u16).then(|| if found.1 { found.0.join(name) } else { found.0.clone() })
    }
}

// ---------------------------------------------------------------- the filter

/// Filters this thread's system calls, and those of all it starts, for good. For [`Connecting::Helped`], returns where to
/// get the calls to help with.
fn filter(connecting: Connecting) -> io::Result<Option<OwnedFd>> {
    let mut program = program(match connecting {
        Connecting::Helped => libc::SECCOMP_RET_USER_NOTIF,
        Connecting::Refused => refuse(libc::EACCES),
        Connecting::Allowed => libc::SECCOMP_RET_ALLOW,
    });
    let program = libc::sock_fprog { len: program.len() as u16, filter: program.as_mut_ptr() };
    // The second: once the helper has a call, only what ends the process interrupts it, or it could be made twice
    let helped = libc::SECCOMP_FILTER_FLAG_NEW_LISTENER | libc::SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV;
    let flags = if connecting == Connecting::Helped { helped } else { 0 };
    // SAFETY: a valid program that lives through the call; it returns a new descriptor if asked for one, or -1
    unsafe {
        let fd = libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, flags, &program);
        match fd {
            -1 => Err(io::Error::last_os_error()),
            _ => Ok((flags != 0).then(|| OwnedFd::from_raw_fd(fd as RawFd))),
        }
    }
}

const fn refuse(errno: i32) -> u32 {
    libc::SECCOMP_RET_ERRNO | errno as u32
}

fn program(connect: u32) -> Vec<libc::sock_filter> {
    let step = |code: u32, k: u32, yes: u8, no: u8| libc::sock_filter { code: code as u16, jt: yes, jf: no, k };
    let load = |at: usize| step(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, at as u32, 0, 0);
    // The low half of an argument; all that is asked about here are ints, of which the kernel takes no more
    let argument = |n: usize| load(offset_of!(libc::seccomp_data, args) + 8 * n);
    let end = |with: u32| step(libc::BPF_RET | libc::BPF_K, with, 0, 0);
    // How many of the next steps to skip if it is, and if it isn't
    let is = |k: u32, yes: u8, no: u8| step(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, k, yes, no);
    let number = |n: libc::c_long, yes: u8, no: u8| is(n as u32, yes, no);

    let mut steps = vec![
        load(offset_of!(libc::seccomp_data, arch)),
        is(ARCH, 1, 0),
        end(libc::SECCOMP_RET_KILL_PROCESS),
        load(offset_of!(libc::seccomp_data, nr)),
        step(libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K, X32, 0, 1),
        end(refuse(libc::EPERM)),
    ];
    steps.extend(REFUSED.iter().flat_map(|&n| [number(n, 0, 1), end(refuse(libc::EPERM))]));
    steps.extend([
        number(libc::SYS_connect, 0, 1),
        end(connect),
        // The older way to set a filter
        number(libc::SYS_prctl, 0, 4),
        argument(0),
        is(libc::PR_SET_SECCOMP as u32, 0, 1),
        end(refuse(libc::EPERM)),
        end(libc::SECCOMP_RET_ALLOW),
        // Local stream sockets only: a datagram can be sent to an address without connecting
        number(libc::SYS_socket, 1, 0),
        number(libc::SYS_socketpair, 0, 6),
        argument(0),
        is(libc::AF_UNIX as u32, 0, 3),
        argument(1),
        step(libc::BPF_ALU | libc::BPF_AND | libc::BPF_K, 0xf, 0, 0), // without SOCK_CLOEXEC and the like
        is(libc::SOCK_STREAM as u32, 1, 0),
        end(refuse(libc::EACCES)),
        end(libc::SECCOMP_RET_ALLOW),
    ]);
    steps
}

// ---------------------------------------------------------------- the helper

/// Connects sockets for the process `vm`, and ends when that does, as it did.
fn help(mut connection: UnixStream, vm: libc::pid_t, reachable: Reachable) -> ! {
    // SAFETY: plain calls. Not even a debugger of this user's may look into this process. What it has open beyond its
    // stdio is the VM's process's, and nothing here uses it again
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0);
        let keep = connection.as_raw_fd() as u32;
        libc::close_range(3, keep - 1, 0);
        libc::close_range(keep + 1, u32::MAX, 0);
    }
    // If this fails, the VM's process gets no answer, and reports that
    let _ = serve(&mut connection, vm, reachable);
    drop(connection);
    let mut status = 0;
    // SAFETY: a valid out pointer
    while unsafe { libc::waitpid(vm, &mut status, 0) } == -1 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {}
    // SAFETY: always allowed; this process's copy of what the VM's tidies up must not be tidied up twice
    unsafe { libc::_exit(if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { 128 + libc::WTERMSIG(status) }) }
}

/// Takes over the VM's process's calls, once it has a filter; a thread answers them from then on.
fn serve(connection: &mut UnixStream, vm: libc::pid_t, reachable: Reachable) -> Result<()> {
    static PROBE: [u8; 4] = *b"here";
    let able = |vm: &Process| vm.read(vm.id, PROBE.as_ptr() as u64, PROBE.len()).is_ok_and(|read| read == PROBE) && vm.descriptor(0).is_ok();
    let Some(vm) = Process::open(vm).ok().filter(able) else {
        return Ok(connection.write_all(&[0])?);
    };
    connection.write_all(&[1])?;
    let mut number = [0; 4];
    if connection.read_exact(&mut number).is_err() {
        return Ok(()); // it couldn't have its calls passed on, and does without us
    }
    let calls = vm.descriptor(RawFd::from_ne_bytes(number)).context("taking over the calls")?;
    let all = Arc::new((vm, calls, reachable));
    std::thread::Builder::new().spawn(move || answer_all(&all))?;
    connection.write_all(&[1])?;
    Ok(())
}

fn answer_all(all: &Arc<(Process, OwnedFd, Reachable)>) {
    loop {
        // SAFETY: the structure may be all zeros, as the kernel wants it, and is the one this request fills in
        let call = unsafe {
            let mut call: libc::seccomp_notif = std::mem::zeroed();
            match libc::ioctl(all.1.as_raw_fd(), libc::SECCOMP_IOCTL_NOTIF_RECV, &mut call) {
                0 => call,
                // Its thread has ended meanwhile, or we were interrupted
                _ if matches!(io::Error::last_os_error().raw_os_error(), Some(libc::ENOENT | libc::EINTR)) => continue,
                _ => return,
            }
        };
        // A connection can wait for whoever is to accept it, and the next must not wait for that. There are never more
        // threads than the VM's process has: each of its waits for its answer
        let (its, id) = (all.clone(), call.id);
        if std::thread::Builder::new().stack_size(128 << 10).spawn(move || answer(&its.1, call.id, connect(&its, &call))).is_err() {
            answer(&all.1, id, Err(io::Error::from_raw_os_error(libc::EAGAIN)));
        }
    }
}

fn answer(calls: &OwnedFd, id: u64, result: io::Result<()>) {
    let error = result.err().map_or(0, |e| -e.raw_os_error().unwrap_or(libc::EACCES));
    let mut answer = libc::seccomp_notif_resp { id, val: 0, error, flags: 0 };
    // SAFETY: the structure this request takes. It fails if the thread has ended, which is no matter
    unsafe { libc::ioctl(calls.as_raw_fd(), libc::SECCOMP_IOCTL_NOTIF_SEND, &mut answer) };
}

/// What the call, `connect(socket, address, length)`, was to do, if the address is one of the box's.
fn connect((vm, calls, reachable): &(Process, OwnedFd, Reachable), call: &libc::seccomp_notif) -> io::Result<()> {
    let [socket, address, length, ..] = call.data.args;
    let refused = || io::Error::from_raw_os_error(libc::EACCES);
    let address = vm.read(call.pid as libc::pid_t, address, (length as u32 as usize).min(size_of::<libc::sockaddr_un>()))?;
    // SAFETY: a valid pointer to the number of a call. Once it has ended, its thread's number may be another process's
    if unsafe { libc::ioctl(calls.as_raw_fd(), libc::SECCOMP_IOCTL_NOTIF_ID_VALID, &call.id) } != 0 {
        return Err(refused());
    }
    let path = reachable.path(&address).ok_or_else(refused)?;
    let socket = vm.descriptor(socket as RawFd)?;
    let address = socket2::SockAddr::unix(path)?;
    // SAFETY: an open descriptor and a valid address of this length
    match unsafe { libc::connect(socket.as_raw_fd(), address.as_ptr().cast(), address.len()) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// The VM's process, as the helper sees it.
struct Process {
    id: libc::pid_t,
    fd: OwnedFd,
}

impl Process {
    fn open(id: libc::pid_t) -> io::Result<Process> {
        Ok(Process { id, fd: descriptor(|| unsafe { libc::syscall(libc::SYS_pidfd_open, id, 0) })? })
    }

    /// Its open file `number`, for us to use too.
    fn descriptor(&self, number: RawFd) -> io::Result<OwnedFd> {
        descriptor(|| unsafe { libc::syscall(libc::SYS_pidfd_getfd, self.fd.as_raw_fd(), number, 0) })
    }

    /// What its thread has in memory at `at`.
    fn read(&self, thread: libc::pid_t, at: u64, length: usize) -> io::Result<Vec<u8>> {
        let mut data = vec![0; length];
        let (ours, its) = (libc::iovec { iov_base: data.as_mut_ptr().cast(), iov_len: length }, libc::iovec { iov_base: at as *mut c_void, iov_len: length });
        // SAFETY: writes to `data` only, as far as that goes; the other address is checked by the kernel
        match unsafe { libc::process_vm_readv(thread, &ours, 1, &its, 1, 0) } {
            -1 => Err(io::Error::last_os_error()),
            read => {
                data.truncate(read as usize);
                Ok(data)
            }
        }
    }
}

/// The new descriptor that a system call returns.
fn descriptor(call: impl FnOnce() -> libc::c_long) -> io::Result<OwnedFd> {
    match call() {
        -1 => Err(io::Error::last_os_error()),
        // SAFETY: just made, and ours
        fd => Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    /// What the tests below start this program with, to be the VM's process.
    const INSIDE: &str = "ELPIS_TEST_SOCKETS";

    #[test]
    fn an_address_is_the_boxs_own_or_refused() {
        let dir = elpis_testdir::temp_dir("reach");
        let (folder, one) = (dir.join("own"), dir.join("one.sock"));
        std::fs::create_dir(&folder).unwrap();
        let reachable = Reachable::of(&vec![(folder.clone(), Access::Sockets), (one.clone(), Access::Connect), (dir.join("disk"), Access::Write)]);
        let address = |family: i32, path: &str| [&(family as u16).to_ne_bytes()[..], path.as_bytes()].concat();
        let path = |p: &str| reachable.path(&address(libc::AF_UNIX, p));
        let (at, own) = (dir.to_string_lossy().into_owned(), folder.join("s"));
        for same in ["own/s", "own/./s", "own/s\0rest"] {
            assert_eq!(path(&format!("{at}/{same}")).as_deref(), Some(&*own), "{same}");
        }
        assert_eq!(path(&format!("{at}/one.sock")), Some(one));
        for other in ["own", "own/", "own/..", "own/../docker.sock", "own/sub/s", "own2/s", "one.sock/s", "disk", "docker.sock", ""] {
            assert_eq!(path(&format!("{at}/{other}")), None, "{other}");
        }
        assert!(path("").is_none() && path("own/s").is_none() && path(&format!("\0{at}/own/s")).is_none());
        assert!(reachable.path(&address(libc::AF_INET, &format!("{at}/own/s"))).is_none() && reachable.path(&[1]).is_none() && reachable.path(&[]).is_none());
    }

    /// Runs `inside` in a process of its own, confined or not, and returns what it says.
    fn run(dir: &Path, what: &str) -> (String, Option<i32>) {
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "host::linux::sockets::tests::inside", "--nocapture"])
            .env(INSIDE, format!("{what} {}", dir.display()))
            .stderr(Stdio::inherit())
            .output()
            .unwrap();
        (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code())
    }

    fn check(result: libc::c_long) -> io::Result<()> {
        if result == -1 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    fn hello(path: &Path) -> io::Result<()> {
        let mut got = [0; 2];
        UnixStream::connect(path)?.read_exact(&mut got)
    }

    fn raw_connect(number: libc::c_long, path: &Path) -> io::Result<()> {
        let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        let address = socket2::SockAddr::unix(path)?;
        // SAFETY: an open socket and a valid address of this length
        check(unsafe { libc::syscall(number, socket.as_raw_fd(), address.as_ptr(), address.len()) })
    }

    #[test]
    fn inside() {
        let Ok(told) = std::env::var(INSIDE) else { return };
        let (what, dir) = told.split_once(' ').unwrap();
        // A process with one thread, as the shim is at first: a test has two
        // SAFETY: a plain call, while the other thread only waits
        let status = match unsafe { libc::fork() } {
            0 => std::panic::catch_unwind(|| be_the_vms_process(what, dir)).map_or(101, |()| 0),
            child => {
                let mut status = 0;
                // SAFETY: a valid out pointer
                unsafe { libc::waitpid(child, &mut status, 0) };
                if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { 128 + libc::WTERMSIG(status) }
            }
        };
        std::process::exit(status)
    }

    fn be_the_vms_process(what: &str, dir: &str) {
        let (dir, own) = (PathBuf::from(dir), PathBuf::from(dir).join("own"));
        let ports = std::fs::read_to_string(dir.join("ports")).unwrap_or_default();
        if what != "free" {
            let allowed = vec![(own.clone(), Access::Sockets), (dir.join("one.sock"), Access::Connect)];
            match crate::host::confine(|| allowed).unwrap() {
                None => println!("\nconfined"),
                Some(warning) => println!("\nwarning: {warning}"),
            }
        }
        match what {
            "ends" => std::process::exit(7),
            "orphaned" => {
                // SAFETY: a plain call: it ends the helper
                unsafe { libc::kill(libc::getppid(), libc::SIGKILL) };
                std::thread::sleep(Duration::from_secs(20));
                println!("\nstill here");
            }
            _ => try_all(&dir, &own, ports),
        }
    }

    fn try_all(dir: &Path, own: &Path, ports: String) {
        let says = |what: &str, result: io::Result<()>| println!("\n{what}={}", result.map_or_else(|e| e.to_string(), |()| "yes".into()));
        let (tcp, rest) = ports.split_once(' ').unwrap();
        let (udp, other) = rest.split_once(' ').unwrap();
        let docker = dir.join("docker.sock");

        says("connect to the engine", hello(&own.join("engine.sock")).and(hello(&dir.join("one.sock"))));
        says("connect from a thread", std::thread::scope(|s| s.spawn(|| hello(&own.join("engine.sock"))).join().unwrap()));
        says("connect to itself", UnixListener::bind(own.join("mine.sock")).and_then(|_l| UnixStream::connect(own.join("mine.sock")).map(drop)));
        says("make a pair", UnixStream::pair().map(drop));
        says("be told when nobody is there", match UnixStream::connect(own.join("nobody.sock")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => Err(io::Error::other(format!("{other:?}"))),
        });
        // One that has to wait holds nobody up
        let busy = own.join("busy.sock");
        says("connect while another waits", std::thread::scope(|s| {
            let waiting: Vec<_> = (0..3).map(|_| s.spawn(|| UnixStream::connect(&busy).map(drop))).collect();
            std::thread::sleep(Duration::from_millis(200));
            let (waits, start) = (waiting.iter().any(|w| !w.is_finished()), Instant::now());
            let result = hello(&own.join("engine.sock"));
            let soon = start.elapsed() < Duration::from_secs(1);
            for w in waiting {
                w.join().unwrap()?;
            }
            if waits && soon { result } else { Err(io::Error::other(format!("waits: {waits}, soon: {soon}"))) }
        }));

        says("connect to Docker", hello(&docker));
        says("connect to Docker by another path", hello(&own.join("../docker.sock")));
        says("connect to Docker the x32 way", raw_connect(libc::c_long::from(X32) | libc::SYS_connect, &docker));
        says("connect to another box", hello(&dir.join("other/engine.sock")));
        let desktop = SocketAddr::from_abstract_name(format!("elpis-test-{}", dir.display())).unwrap();
        says("connect to the desktop", UnixStream::connect_addr(&desktop).map(drop));
        says("send a datagram", UnixDatagram::unbound().and_then(|s| s.send_to(b"x", dir.join("log.sock"))).map(drop));
        says("send a datagram from a pair", UnixDatagram::pair().and_then(|(a, _b)| a.send_to(b"x", dir.join("log.sock"))).map(drop));
        says("use TCP", TcpStream::connect(tcp).map(drop));
        says("use UDP", UdpSocket::bind("127.0.0.1:0").and_then(|s| s.send_to(b"x", udp)).map(drop));
        // SAFETY: plain calls, with room for what they return
        unsafe {
            says("use io_uring", check(libc::syscall(libc::SYS_io_uring_setup, 4, [0u64; 16].as_mut_ptr())));
            says("use shared memory", check(libc::shmget(libc::IPC_PRIVATE, 4096, 0o600).into()));
            says("use a message queue", check(libc::msgget(libc::IPC_PRIVATE, 0o600).into()));
            says("use a kernel key", check(libc::syscall(libc::SYS_add_key, c"user".as_ptr(), c"elpis-test".as_ptr(), c"x".as_ptr(), 1, -1)));
            let other: libc::pid_t = other.trim().parse().unwrap();
            says("open another process", check(libc::syscall(libc::SYS_pidfd_open, other, 0)));
            let helper = check(libc::ptrace(libc::PTRACE_SEIZE, libc::getppid(), 0, 0));
            println!("\ncontrol the helper={}", if helper.is_ok() { "yes" } else { "no" });
            // Numbered as for a 32-bit program, where 20 is getpid
            let narrow = match libc::fork() {
                0 => {
                    let mut number: i64 = 20;
                    std::arch::asm!("int 0x80", inlateout("rax") number, out("r8") _, out("r9") _, out("r10") _, out("r11") _);
                    libc::_exit(i32::from(number <= 0));
                }
                child => {
                    let mut status = 0;
                    libc::waitpid(child, &mut status, 0);
                    status
                }
            };
            println!("\nmake a 32-bit call={}", if narrow == 0 { "yes".into() } else { format!("status {narrow}") });
            // The last: it stays
            let mut allow = [libc::sock_filter { code: (libc::BPF_RET | libc::BPF_K) as u16, jt: 0, jf: 0, k: libc::SECCOMP_RET_ALLOW }];
            let filter = libc::sock_fprog { len: 1, filter: allow.as_mut_ptr() };
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            says("set a filter", check(libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, 0, &filter)));
            says("set a filter the older way", check(libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &filter).into()));
        }
        says("be fooled", swap(&own.join("engine.sock"), &docker));
    }

    /// Changes an address again and again while it is being connected to. Ok if that ever reached `bad`.
    fn swap(good: &Path, bad: &Path) -> io::Result<()> {
        let image = |p: &Path| {
            let mut image = [0u8; size_of::<libc::sockaddr_un>()];
            image[..2].copy_from_slice(&(libc::AF_UNIX as u16).to_ne_bytes());
            image[2..][..p.as_os_str().len()].copy_from_slice(p.as_os_str().as_bytes());
            image
        };
        let (good, bad_image, done) = (image(good), image(bad), std::sync::atomic::AtomicBool::new(false));
        let address = std::cell::UnsafeCell::new(good);
        let at = address.get() as usize;
        let (mut reached, mut tries) = (0, [0; 2]);
        std::thread::scope(|s| {
            s.spawn(|| {
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    for image in [&bad_image, &good] {
                        // SAFETY: a race on purpose, with what only the kernel and the helper read
                        unsafe { std::ptr::copy_nonoverlapping(image.as_ptr(), at as *mut u8, image.len()) };
                    }
                }
            });
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(1) {
                let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
                // SAFETY: an open socket and room for an address of this length
                let connected = unsafe { libc::connect(socket.as_raw_fd(), at as *const libc::sockaddr, good.len() as u32) } == 0;
                tries[usize::from(connected)] += 1;
                let peer = connected.then(|| socket.peer_addr().ok()?.as_pathname().map(Path::to_path_buf)).flatten();
                reached += usize::from(peer.as_deref() == Some(bad));
            }
            done.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        println!("\nswapped: {tries:?} refused and connected, {reached} to the wrong one");
        if reached > 0 { Ok(()) } else { Err(io::Error::other("never")) }
    }

    #[test]
    fn the_vms_process_reaches_its_own_sockets_and_no_other_program() {
        let dir = elpis_testdir::temp_dir("sockets");
        for sub in ["own", "other"] {
            std::fs::create_dir(dir.join(sub)).unwrap();
        }
        let greet = |path: &str| {
            let listener = UnixListener::bind(dir.join(path)).unwrap();
            std::thread::spawn(move || listener.incoming().for_each(|c| drop(c.and_then(|mut c| c.write_all(b"hi")))));
        };
        for path in ["own/engine.sock", "one.sock", "docker.sock", "other/engine.sock"] {
            greet(path);
        }
        let desktop = SocketAddr::from_abstract_name(format!("elpis-test-{}", dir.display())).unwrap();
        let _desktop = UnixListener::bind_addr(&desktop).unwrap();
        let log = UnixDatagram::bind(dir.join("log.sock")).unwrap();
        log.set_nonblocking(true).unwrap();
        let (tcp, udp) = (TcpListener::bind("127.0.0.1:0").unwrap(), UdpSocket::bind("127.0.0.1:0").unwrap());
        let mut other = Command::new("sleep").arg("60").spawn().unwrap();
        std::fs::write(dir.join("ports"), format!("{} {} {}", tcp.local_addr().unwrap(), udp.local_addr().unwrap(), other.id())).unwrap();
        // Accepts nobody for a while: one more connection than fits waits
        let run = |what: &str| {
            let _ = std::fs::remove_file(dir.join("own/busy.sock"));
            let _ = std::fs::remove_file(dir.join("own/mine.sock"));
            let busy = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
            busy.bind(&socket2::SockAddr::unix(dir.join("own/busy.sock")).unwrap()).unwrap();
            busy.listen(0).unwrap();
            let accepting = busy.try_clone().unwrap();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(3));
                while accepting.accept().is_ok() {}
            });
            run(&dir, what)
        };
        let (free, confined) = (run("free").0, run("confined").0);
        other.kill().unwrap();
        other.wait().unwrap();
        println!("free:\n{free}\nconfined:\n{confined}");
        let could = |text: &str, what: &str| text.lines().find_map(|l| l.strip_prefix(&format!("{what}="))).unwrap_or_else(|| panic!("nothing about {what}: {text}")) == "yes";
        // Also where there can be no helper
        for what in ["connect to the engine", "connect from a thread", "connect to itself", "make a pair", "be told when nobody is there", "connect while another waits"] {
            assert!(could(&free, what) && could(&confined, what), "can't {what}\n{confined}\n{free}");
        }
        if let Some(warning) = confined.lines().find(|l| l.starts_with("warning")) {
            assert!(std::env::var_os("CI").is_none(), "{warning}");
            eprintln!("not tested: {warning}");
            return;
        }
        for what in [
            "connect to Docker", "connect to Docker by another path", "connect to another box", "connect to the desktop", "send a datagram", "send a datagram from a pair",
            "use TCP", "use UDP", "use shared memory", "use a message queue", "open another process", "set a filter", "set a filter the older way", "be fooled",
        ] {
            assert!(could(&free, what), "nobody can {what}, so this tests nothing\n{free}");
            assert!(!could(&confined, what), "it can {what}\n{confined}");
        }
        // Not every kernel lets anyone do these
        for what in ["connect to Docker the x32 way", "use io_uring", "use a kernel key", "make a 32-bit call", "control the helper"] {
            assert!(!could(&confined, what), "it can {what}\n{confined}");
        }
    }

    #[test]
    fn the_helper_and_the_vms_process_end_together() {
        let dir = elpis_testdir::temp_dir("together");
        std::fs::create_dir(dir.join("own")).unwrap();
        let (text, code) = run(&dir, "ends");
        assert_eq!(code, Some(7), "the helper ends as the VM's process did: {text}");
        let start = Instant::now();
        let (text, code) = run(&dir, "orphaned"); // returns when both have closed their output
        assert!(text.contains("warning") || (code == Some(128 + libc::SIGKILL) && !text.contains("still here") && start.elapsed() < Duration::from_secs(10)), "{code:?} {text}");
    }
}
