//! `elpis-shim mkfs`: make filesystems in a tools VM (our guest's mkfs.erofs and mke2fs), so the host needs
//! no Windows ports of erofs-utils or e2fsprogs.
//!
//!   elpis-shim mkfs erofs LAYER.tar OUT.erofs     an OCI layer tar → an erofs image (whiteouts as overlayfs)
//!   elpis-shim mkfs ext4 DISK.img LABEL           format an existing (sparse) disk file as journaled ext4

use crate::confine::{Allowed, Confinement};
use crate::vm::{self, Disk};
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::time::Duration;

const EROFS_MAGIC: u32 = 0xE0F5_E1E2;

pub fn main(args: &[String]) -> Result<()> {
    match args {
        [mode, tar, out] if mode == "erofs" => erofs(Path::new(tar), Path::new(out)),
        [mode, disk, label] if mode == "ext4" => {
            let disk = std::path::absolute(disk)?;
            in_vm(&["ext4".into(), label.clone()], &[Disk { path: disk.clone(), read_only: false, vmdk: false }], &disk)
        }
        _ => bail!("usage: elpis-shim mkfs erofs LAYER.tar OUT.erofs | mkfs ext4 DISK.img LABEL"),
    }
}

fn erofs(tar: &Path, out: &Path) -> Result<()> {
    let (tar, out) = (std::path::absolute(tar)?, std::path::absolute(out)?);
    let tar_len = std::fs::metadata(&tar).with_context(|| format!("reading {}", tar.display()))?.len();
    // Room for the image: erofs pads file data to blocks, so it can outgrow the tar; sparse, trimmed after
    sparse_file(&out, tar_len.saturating_mul(4) + (256 << 20))?;
    let disks = [Disk { path: tar, read_only: true, vmdk: false }, Disk { path: out.clone(), read_only: false, vmdk: false }];
    in_vm(&["erofs".into()], &disks, &out)?;
    let size = erofs_size(&out)?;
    std::fs::OpenOptions::new().write(true).open(&out)?.set_len(size)?;
    Ok(())
}

/// The image's size from its superblock (at byte 1024: magic, …, blkszbits at +12, blocks at +36).
pub fn erofs_size(path: &Path) -> Result<u64> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path)?;
    let mut sb = [0u8; 128];
    f.seek(SeekFrom::Start(1024))?;
    f.read_exact(&mut sb)?;
    if u32::from_le_bytes(sb[0..4].try_into()?) != EROFS_MAGIC {
        bail!("{} has no erofs superblock", path.display());
    }
    let (bits, blocks) = (u32::from(sb[12]), u64::from(u32::from_le_bytes(sb[36..40].try_into()?)));
    Ok(blocks << bits)
}

fn sparse_file(path: &Path, len: u64) -> Result<()> {
    let file = std::fs::File::create(path)?;
    let _ = elpis::sys::mark_sparse(&file); // it only takes more room without
    file.set_len(len)?;
    Ok(())
}

/// Boots the tools VM in a child process (`mkfs-vm`) and checks the result line it prints on the console.
fn in_vm(args: &[String], disks: &[Disk], near: &Path) -> Result<()> {
    let console = PathBuf::from(format!("{}.mkfs-console.log", near.display()));
    let text_of = |path: &Path| path.to_str().map(str::to_owned).with_context(|| format!("{} isn't Unicode", path.display()));
    let mut command = vec!["mkfs-vm".into(), text_of(&console)?, disks.len().to_string()];
    for d in disks {
        command.extend([if d.read_only { "ro" } else { "rw" }.into(), text_of(&d.path)?]);
    }
    command.extend_from_slice(args);
    crate::host::keep_handles_to_ourselves()?;
    // There before the process is, which may be let in to this file but not make it
    std::fs::File::create(&console).with_context(|| format!("creating {}", console.display()))?;
    let container = format!("mkfs {}", near.display());
    let ran = run_confined(&command, Confinement::In(container.clone()), || crate::confine::for_tool(disks, &console));
    elpis::sys::forget_container(&container);
    ran?;
    let text = std::fs::read_to_string(&console).unwrap_or_default();
    let _ = std::fs::remove_file(&console);
    match text.lines().rev().find_map(|l| l.split_once("ELPIS-MKFS: ").map(|(_, rest)| rest.trim())) {
        Some("OK") => Ok(()),
        Some(failed) => bail!("{failed}"),
        None => {
            let tail: String = text.chars().rev().take(400).collect::<Vec<_>>().into_iter().rev().collect();
            bail!("the tools VM gave no result (console ends: {tail:?})")
        }
    }
}

/// Runs the tools VM's process to its end.
fn run_confined(command: &[String], how: Confinement, allowed: impl Fn() -> Allowed) -> Result<()> {
    let mut child = crate::host::start(command, None, &how, &allowed).context("starting the tools VM")?;
    let clock = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if clock.elapsed() > Duration::from_secs(30 * 60) {
            let _ = child.kill();
            bail!("the tools VM didn't finish in 30 minutes");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    how.instead(status).map_or(Ok(()), |other| run_confined(command, other, allowed))
}

/// `elpis-shim mkfs-vm CONSOLE N ro|rw DISK… ARGS…` (internal): runs the tools VM in this process.
pub fn vm_main(args: &[String]) -> Result<()> {
    let console = PathBuf::from(args.first().context("no console path")?);
    let n: usize = args.get(1).context("no disk count")?.parse()?;
    let mut disks = Vec::new();
    for i in 0..n {
        let mode = args.get(2 + 2 * i).context("missing disk mode")?;
        let path = args.get(3 + 2 * i).context("missing disk path")?;
        disks.push(Disk { path: PathBuf::from(path), read_only: mode == "ro", vmdk: false });
    }
    std::fs::File::create(&console).with_context(|| format!("creating {}", console.display()))?;
    // Without a word where it can't be: the box made from this says so when it starts
    crate::host::confine(|| crate::confine::for_tool(&disks, &console))?;
    let rest = args.get(2 + 2 * n..).unwrap_or_default().to_vec();
    vm::run_tool(&rest, &disks, &console)?;
    Ok(())
}
