//! What every Unix has: signals, terminals, sockets, file locks and file modes.

pub mod console;
pub mod pipe;

use sha2::{Digest, Sha256};
use std::fs::{DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, PipeReader, PipeWriter, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// "HH:mm:ss.fff" in local time.
pub fn local_time() -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let secs = now.as_secs() as libc::time_t;
    // SAFETY: valid pointers for the call; a zeroed tm is what localtime_r leaves behind if it fails
    let t = unsafe {
        let mut t: libc::tm = std::mem::zeroed();
        libc::localtime_r(&secs, &mut t);
        t
    };
    format!("{:02}:{:02}:{:02}.{:03}", t.tm_hour, t.tm_min, t.tm_sec, now.subsec_millis())
}

/// Nothing to do: files have holes wherever nothing was written.
pub fn mark_sparse(_file: &File) -> io::Result<()> {
    Ok(())
}

/// Copy a sparse file, writing only the ranges that hold data, so a mostly-empty 8 GB disk image stays small.
pub fn sparse_copy(src: &Path, dst: &Path) -> io::Result<()> {
    let mut input = File::open(src)?;
    let len = input.metadata()?.len();
    let mut output = File::create(dst)?;
    output.set_len(len)?;
    let ranges = data_ranges(&input, len)?;
    super::copy_ranges(&mut input, &mut output, ranges)?;
    output.sync_all()
}

/// The (offset, length) parts of a file that aren't holes.
fn data_ranges(file: &File, len: u64) -> io::Result<Vec<(u64, u64)>> {
    // SAFETY: a plain call on an open file
    let seek = |from: u64, whence| match unsafe { libc::lseek(file.as_raw_fd(), from as libc::off_t, whence) } {
        -1 => Err(io::Error::last_os_error()),
        at => Ok(at as u64),
    };
    let mut ranges = Vec::new();
    let mut at = 0;
    while at < len {
        let start = match seek(at, libc::SEEK_DATA) {
            Ok(start) => start,
            Err(e) if e.raw_os_error() == Some(libc::ENXIO) => break, // only a hole is left
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => at,   // a filesystem that can't tell: all of it is data
            Err(e) => return Err(e),
        };
        let end = seek(start, libc::SEEK_HOLE).unwrap_or(len).min(len);
        if end <= start {
            break; // cut short while we looked
        }
        ranges.push((start, end - start));
        at = end;
    }
    Ok(ranges)
}

/// Disk space a (possibly sparse) file actually takes.
pub fn allocated_size(path: &Path) -> Option<u64> {
    Some(std::fs::metadata(path).ok()?.blocks() * 512)
}

/// The launcher's child belongs to another parent once the launcher has exited, so it can't be found from here; our
/// shim names itself in its reply to "start".
pub fn find_child(_parent: u32, _exe: &str) -> Option<u32> {
    None
}

/// The environment variable naming the descriptor a shim watches (see [`Leash`]).
pub const OWNER_FD: &str = "ELPIS_OWNER_FD";

/// Ends the shim, and the VM in it, when this process does, however it ends. We keep the writing end of a pipe that
/// nobody else has; the shim reads the other end, which only ever says that we're gone. (A parent-death signal won't
/// do: the shim's parent is its launcher, which exits at once.) Dropping it ends the shim too.
pub struct Leash {
    _ours: PipeWriter,
    shims: Option<PipeReader>,
}

impl Leash {
    pub fn new() -> io::Result<Leash> {
        let (shims, ours) = io::pipe()?; // both close-on-exec, so no other child gets them
        Ok(Leash { _ours: ours, shims: Some(shims) })
    }

    /// Give the shim's launcher its end, and a session of its own: Ctrl-C is then for us alone, and we stop the box in order.
    pub fn prepare(&self, launcher: &mut Command) {
        let Some(shims) = &self.shims else { return };
        let fd = shims.as_raw_fd();
        launcher.env(OWNER_FD, fd.to_string());
        // SAFETY: only async-signal-safe calls, on a descriptor that is open until after the spawn
        unsafe {
            launcher.pre_exec(move || {
                if libc::setsid() == -1 || libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            })
        };
    }

    /// The shim has its end from the moment it started; ours of it can go.
    pub fn hold(&mut self, _shim: Option<u32>) -> io::Result<()> {
        self.shims = None;
        Ok(())
    }
}

/// Nobody: the shim opens the files of a box's shares itself, confined to them.
pub struct ShareOpener;

impl ShareOpener {
    pub fn new(_name: &str, _shares: &[crate::shares::Share], _container: &str) -> io::Result<ShareOpener> {
        Ok(ShareOpener)
    }

    pub fn address(&self) -> Option<&str> {
        None
    }

    pub fn serve(&mut self, _shim: Option<u32>) -> io::Result<()> {
        Ok(())
    }
}

/// Removes the folder of a stopped box's pipes. (The VM's process confined itself, and that ended with it.)
pub fn forget_container(container: &str) {
    if let Ok(dir) = pipe::folder(container) {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// An absolute path. The guest's own look the same, so ask only about those that came from the engine.
pub fn is_host_path(s: &str) -> bool {
    s.starts_with('/')
}

/// Programs don't open windows here.
pub fn no_window(_cmd: &mut Command) {}

/// Nothing opens one here.
pub fn no_error_boxes() {}

/// The hypervisor is the kernel's here, with no libraries.
pub fn no_hypervisor_libraries(_shim: std::process::ExitStatus) -> Option<&'static str> {
    None
}

/// Whether a file is locked by someone else (a running VM's shim holds its disks locked).
pub fn file_in_use(path: &Path) -> bool {
    match File::open(path) {
        // Shared, so that two looking at once don't take each other for a VM
        Ok(file) => file.try_lock_shared().is_err(),
        Err(e) => e.kind() != io::ErrorKind::NotFound,
    }
}

/// Opens and locks the file at `path` for this process alone; None while someone else has it. The lock ends with its
/// owner, so an interrupted one is never held.
pub fn claim_file(path: &Path) -> io::Result<Option<File>> {
    loop {
        let file = OpenOptions::new().write(true).create(true).truncate(false).open(path)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Error(e)) => return Err(e),
        }
        // Its last owner may have deleted it after we opened it, and someone else locked a new one since
        let ours = file.metadata()?;
        if std::fs::metadata(path).is_ok_and(|m| (m.dev(), m.ino()) == (ours.dev(), ours.ino())) {
            return Ok(Some(file));
        }
    }
}

/// Gives up a claim and removes its file, in that order for whoever waits: removed while it is still ours.
pub fn release_claim(file: File, path: &Path) {
    let _ = std::fs::remove_file(path);
    drop(file);
}

/// Makes `dir` for this user alone. One that exists is left as it is: its mode is then its owner's choice.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

/// Writes a file only this user can read, also where a readable one was.
pub fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?.write_all(data)
}

/// Docker Sandboxes' shim is a Windows program.
pub fn sbx_libexec() -> Option<PathBuf> {
    None
}

/// The folder for this user's sockets. Whoever can reach them can drive the user's boxes, so it has to be theirs alone.
pub fn runtime_dir() -> io::Result<PathBuf> {
    // SAFETY: always succeeds
    let me = unsafe { libc::geteuid() };
    let dir = super::runtime_base().map_or_else(|| PathBuf::from(format!("/tmp/elpis-{me}")), |base| base.join("elpis"));
    private_to(&dir, me)?;
    Ok(dir)
}

/// Makes `dir`, or checks that the one there belongs to `me` and lets nobody else in (in /tmp anyone could have made it).
fn private_to(dir: &Path, me: u32) -> io::Result<()> {
    let refuse = |why: String| Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{} is where elpis keeps its sockets, but {why}", dir.display())));
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return refuse(format!("it can't be made ({e}); check $XDG_RUNTIME_DIR")),
    }
    let found = std::fs::symlink_metadata(dir)?; // not the target of a link someone planted
    if !found.is_dir() || found.uid() != me {
        return refuse("it isn't a folder of yours; remove it".into());
    }
    if found.permissions().mode() & 0o077 != 0 {
        return refuse(format!("others can open it; run: chmod 700 {}", dir.display()));
    }
    Ok(())
}

/// A short name for `text`: a socket's whole path has to fit in 107 bytes (103 on macOS).
fn short_name(text: &[u8]) -> String {
    Sha256::digest(text)[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// The folder a box's sockets are in, which may not exist. Not the box's own: that path can be too long for a socket.
pub fn socket_dir(work: &Path) -> io::Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    // The shim knows the box by its working directory, which has no links in it
    let work = std::fs::canonicalize(work).or_else(|_| std::path::absolute(work))?;
    Ok(runtime_dir()?.join(short_name(work.as_os_str().as_bytes())))
}

/// Where the box in `work` has its socket `name`, in a folder that exists.
pub fn socket_path(work: &Path, name: &str) -> io::Result<PathBuf> {
    let dir = socket_dir(work)?;
    create_private_dir(&dir)?;
    Ok(dir.join(name))
}

/// Where the shim of the box in `work` has its socket `name`: with the others.
pub fn shim_socket_path(work: &Path, name: &str) -> io::Result<PathBuf> {
    socket_path(work, name)
}

/// Removes a stopped box's socket folder, unless something is still in it.
pub fn remove_socket_dir(work: &Path) {
    if let Ok(dir) = socket_dir(work) {
        let _ = std::fs::remove_dir(dir.join("sockets"));
        let _ = std::fs::remove_dir(dir);
    }
}

/// Ends a connection for both sides, and with it any read or write of it that another thread is stuck in.
pub fn end_connection(stream: &std::net::TcpStream) {
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

/// Returns when the user asks this program to stop: Ctrl-C, `kill`, or closing its terminal.
pub async fn stop_requested() -> io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let (mut int, mut term, mut hup) = (signal(SignalKind::interrupt())?, signal(SignalKind::terminate())?, signal(SignalKind::hangup())?);
    tokio::select! {
        _ = int.recv() => {}
        _ = term.recv() => {}
        _ = hup.recv() => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn a_shim_sees_its_owner_go() {
        let mut leash = Leash::new().unwrap();
        let mut shim = Command::new("sh");
        shim.args(["-c", "read x < /dev/fd/$ELPIS_OWNER_FD; exit 7"]);
        leash.prepare(&mut shim);
        let mut shim = shim.spawn().unwrap();
        leash.hold(None).unwrap();
        // A child we start meanwhile must not keep the pipe open
        let mut other = Command::new("sleep").arg("30").spawn().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let early = shim.try_wait().unwrap();
        // SAFETY: a plain call
        let session = unsafe { libc::getsid(shim.id() as i32) };
        drop(leash);
        let start = Instant::now();
        let code = loop {
            match shim.try_wait().unwrap() {
                Some(status) => break status.code(),
                None if start.elapsed() > Duration::from_secs(5) => break None,
                None => std::thread::sleep(Duration::from_millis(10)),
            }
        };
        let _ = (shim.kill(), shim.wait(), other.kill(), other.wait());
        assert!(early.is_none(), "it ended while its owner was there");
        assert_eq!((session, code), (shim.id() as i32, Some(7)));
    }

    #[test]
    fn sockets_are_only_kept_in_a_folder_of_ours() {
        let dir = elpis_testdir::temp_dir("runtime");
        // SAFETY: always succeeds
        let me = unsafe { libc::geteuid() };
        let ours = dir.join("ours");
        private_to(&ours, me).unwrap();
        private_to(&ours, me).expect("again");
        assert_eq!(std::fs::metadata(&ours).unwrap().permissions().mode() & 0o777, 0o700);
        assert!(private_to(&ours, me + 1).is_err(), "someone else's");
        std::os::unix::fs::symlink(&ours, dir.join("link")).unwrap();
        assert!(private_to(&dir.join("link"), me).is_err());
        std::fs::write(dir.join("file"), "").unwrap();
        assert!(private_to(&dir.join("file"), me).is_err());
        std::fs::set_permissions(&ours, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(private_to(&ours, me).unwrap_err().to_string().contains("chmod 700"));
    }

    #[test]
    fn a_boxs_sockets_fit_however_long_its_path_is() {
        let work = elpis_testdir::temp_dir("deep").join("x".repeat(200));
        std::fs::create_dir_all(&work).unwrap();
        let path = socket_path(&work, "sockets").unwrap().join("tcp-65535.sock");
        assert!(path.as_os_str().len() <= 103, "{}", path.display());
        assert_eq!(socket_dir(&work).unwrap(), path.parent().unwrap().parent().unwrap());
        let link = work.parent().unwrap().join("link");
        std::os::unix::fs::symlink(&work, &link).unwrap();
        assert_eq!(socket_dir(&link).unwrap(), socket_dir(&work).unwrap(), "the shim sees the real path");
        remove_socket_dir(&work);
        assert!(!socket_dir(&work).unwrap().exists());
    }

    #[test]
    fn private_files_are_private_also_where_a_readable_one_was() {
        let dir = elpis_testdir::temp_dir("private").join("a/b");
        create_private_dir(&dir).unwrap();
        let key = dir.join("key");
        std::fs::write(&key, "old").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private(&key, b"new").unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&key), mode(&dir), std::fs::read(&key).unwrap()), (0o600, 0o700, b"new".to_vec()));
    }
}
