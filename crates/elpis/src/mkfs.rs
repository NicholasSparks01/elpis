//! Making filesystems: erofs images from layer tars, and ext4 disks.
//!
//! With elpis's own guest installed (`elpis-rootfs-x86_64.erofs` beside `elpis-shim.exe`, from
//! `scripts/build-guest.sh --install`) they're made in a tools VM (`elpis-shim mkfs`), which needs nothing
//! else on the host. Otherwise Docker Sandboxes' `mkfs.erofs.exe` and `mkfs.ext4.exe` do it.
//! `ELPIS_MKFS=vm|sbx` picks one explicitly.

use anyhow::{Context, Result, bail};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_SHARING_VIOLATION: i32 = 32;

enum Tool {
    /// elpis-shim.exe
    Vm(PathBuf),
    /// Docker Sandboxes' libexec folder
    Sbx(PathBuf),
}

fn tool() -> Tool {
    let shim = crate::session::elpis_shim();
    match std::env::var("ELPIS_MKFS").as_deref() {
        Ok("vm") => Tool::Vm(shim),
        Ok("sbx") => Tool::Sbx(crate::session::sbx_libexec()),
        _ if crate::session::own_guest_installed() => Tool::Vm(shim),
        _ => Tool::Sbx(crate::session::sbx_libexec()),
    }
}

fn run(mut cmd: Command, what: &str) -> Result<()> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    let out = cmd.creation_flags(CREATE_NO_WINDOW).output().with_context(|| format!("running {program}"))?;
    if !out.status.success() {
        bail!("{what} failed: {}{}", String::from_utf8_lossy(&out.stderr).trim(), String::from_utf8_lossy(&out.stdout).trim());
    }
    Ok(())
}

/// Held while a shared file is being made; another thread or process making the same one waits for it.
struct Making {
    path: PathBuf,
    file: Option<std::fs::File>,
}

impl Making {
    /// Windows closes the file if its owner dies, so an interrupted pull never leaves it locked.
    fn lock(out: &Path, waiting: &dyn Fn()) -> Result<Self> {
        let path = out.with_extension("lock");
        let (mut told, mut denied) = (false, 0);
        loop {
            match std::fs::OpenOptions::new().write(true).create(true).truncate(false).share_mode(0).open(&path) {
                Ok(file) => return Ok(Self { path, file: Some(file) }),
                Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => {
                    if !told {
                        waiting();
                        told = true;
                    }
                }
                // What a lock file in the middle of being deleted gives; for longer than that, it's a real refusal
                Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) && denied < 20 => denied += 1,
                Err(e) => return Err(e).with_context(|| format!("locking {}; check that you can write to its folder", path.display())),
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for Making {
    fn drop(&mut self) {
        self.file = None;
        // Fails if someone waiting has it already, and then it's theirs to delete
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Run `make` for the shared file `out` unless it's `ready`, one at a time across threads and processes: the
/// partial files beside it are named after it, so two at once would overwrite each other's. `waiting` is called
/// once if someone else is making it. Returns whether `make` ran.
pub fn make_once(out: &Path, ready: &dyn Fn() -> bool, waiting: &dyn Fn(), make: impl FnOnce() -> Result<()>) -> Result<bool> {
    if ready() {
        return Ok(false);
    }
    let _making = Making::lock(out, waiting)?;
    if ready() {
        return Ok(false);
    }
    make()?;
    Ok(true)
}

/// An OCI layer tar → an erofs image at `out`, with `.wh.` whiteouts turned into overlayfs ones.
pub fn erofs_from_tar(tar: &Path, out: &Path) -> Result<()> {
    match tool() {
        Tool::Vm(shim) => {
            let mut cmd = Command::new(shim);
            cmd.args(["mkfs", "erofs"]).arg(tar).arg(out);
            run(cmd, "mkfs.erofs (tools VM)")
        }
        Tool::Sbx(libexec) => {
            let mut cmd = Command::new(libexec.join("mkfs.erofs.exe"));
            cmd.args(["--tar=f", "--aufs", "--quiet", "-Enoinline_data"]).arg(out).arg(tar);
            run(cmd, "mkfs.erofs")
        }
    }
}

/// Formats `disk` (an existing, sized file) as journaled ext4.
pub fn ext4(disk: &Path, label: &str) -> Result<()> {
    match tool() {
        Tool::Vm(shim) => {
            let mut cmd = Command::new(shim);
            cmd.args(["mkfs", "ext4"]).arg(disk).arg(label);
            run(cmd, "mkfs.ext4 (tools VM)")
        }
        Tool::Sbx(libexec) => {
            let mut cmd = Command::new(libexec.join("mkfs.ext4.exe"));
            cmd.args(["-F", "-q", "-j", "-L", label]).arg(disk);
            run(cmd, "mkfs.ext4")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("elpis-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_shared_file_is_made_once_however_many_ask() {
        let dir = folder("make-once");
        let out = dir.join("layer.erofs");
        let (makes, waits) = (AtomicUsize::new(0), AtomicUsize::new(0));
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    let waiting = || {
                        waits.fetch_add(1, Ordering::SeqCst);
                    };
                    make_once(&out, &|| out.exists(), &waiting, || {
                        makes.fetch_add(1, Ordering::SeqCst);
                        let part = out.with_extension("erofs.part");
                        std::fs::write(&part, "layer")?;
                        std::thread::sleep(Duration::from_millis(300));
                        Ok(std::fs::rename(&part, &out)?)
                    })
                    .unwrap();
                    assert_eq!(std::fs::read_to_string(&out).unwrap(), "layer");
                });
            }
        });
        assert_eq!(makes.load(Ordering::SeqCst), 1);
        assert!(waits.load(Ordering::SeqCst) > 0, "nobody had to wait, so this tested nothing");
        assert!(!out.with_extension("lock").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_failed_make_lets_the_next_one_try() {
        let dir = folder("make-again");
        let out = dir.join("layer.erofs");
        assert!(make_once(&out, &|| out.exists(), &|| (), || bail!("no network")).is_err());
        // A lock file left by a process that died isn't held by anyone
        std::fs::write(out.with_extension("lock"), "").unwrap();
        assert!(make_once(&out, &|| out.exists(), &|| (), || Ok(std::fs::write(&out, "layer")?)).unwrap());
        assert!(!make_once(&out, &|| out.exists(), &|| (), || bail!("made twice")).unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
