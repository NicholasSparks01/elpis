//! Linux: libkrun runs the VM on KVM.

use crate::Logger;
use anyhow::{Context, Result, bail};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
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

/// Nothing to do: a child gets only the descriptors it is given.
pub fn keep_stdio_to_ourselves() {}

/// Ends this process, and the VM in it, when the engine that started it ends, however that happens: the engine holds
/// the other end of a pipe it passed us (`sys::Leash`). Without one (run by hand) nothing is watched.
pub fn end_with_owner() {
    let Some(fd) = std::env::var(elpis::sys::OWNER_FD).ok().and_then(|v| v.parse::<RawFd>().ok()) else { return };
    // SAFETY: the engine passed us this descriptor for us alone
    let mut owner = unsafe { File::from_raw_fd(fd) };
    std::thread::spawn(move || {
        // Nothing is ever written to it
        while owner.read(&mut [0u8]).is_err_and(|e| e.kind() == ErrorKind::Interrupted) {}
        // SAFETY: always allowed. Not `exit`: there is nobody left to tidy up for, and its handlers could hang
        unsafe { libc::_exit(0) }
    });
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

/// An open file the way libkrun takes it.
pub fn borrowed(file: &'static File) -> BorrowedFd<'static> {
    file.as_fd()
}

/// An absolute path. The guest's own look the same, so ask only about those that came from the engine.
pub fn is_host_path(s: &str) -> bool {
    s.starts_with('/')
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
