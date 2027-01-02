//! `elpis-shim check FOLDER`, for `elpis doctor`: whether a VM can run on this computer, and how far its process would be
//! confined. It goes as far as starting a box does, short of booting: a process is started and confined as a VM's is.
//! FOLDER stands for the box's own, so it should be on the same drive. The answer is a line of JSON.

use crate::confine::{self, Confinement};
use crate::{host, mkfs, vm};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

pub fn main(args: &[String]) -> Result<()> {
    let [folder] = args else { bail!("usage: elpis-shim check FOLDER") };
    let folder = std::path::absolute(folder)?;
    host::keep_handles_to_ourselves()?;
    let hypervisor = host::check_hypervisor();
    let guest = match guest() {
        Ok((kernel, rootfs)) => json!({ "kernel": kernel, "rootfs": rootfs }),
        Err(e) => json!({ "error": format!("{e:#}") }),
    };
    let container = format!("check {}", folder.display());
    let confinement = confinement(&folder, Confinement::In(container.clone()), hypervisor.is_ok());
    elpis::sys::forget_container(&container);
    let confinement = confinement.unwrap_or_else(|e| json!({ "state": "failed", "why": format!("{e:#}") }));
    let hypervisor = hypervisor.err().map(|e| format!("{e:#}"));
    println!("{}", json!({ "version": env!("CARGO_PKG_VERSION"), "hypervisor": hypervisor, "guest": guest, "confinement": confinement }));
    Ok(())
}

/// The guest's files, if they are what they should be.
fn guest() -> Result<(PathBuf, PathBuf)> {
    let (kernel, rootfs) = vm::guest_files()?;
    let mut magic = [0; 4];
    File::open(&kernel).and_then(|mut f| f.read_exact(&mut magic)).with_context(|| format!("reading the guest kernel {}", kernel.display()))?;
    if magic != *b"\x7fELF" {
        bail!("{} isn't a kernel", kernel.display());
    }
    mkfs::erofs_size(&rootfs).with_context(|| format!("reading the guest rootfs {}", rootfs.display()))?;
    Ok((kernel, rootfs))
}

/// Starts a process confined as `how` says and reports how that went.
fn confinement(folder: &Path, how: Confinement, hypervisor: bool) -> Result<Value> {
    let (mut said, stdout) = std::io::pipe()?;
    let command = ["check-vm".into(), folder.to_str().context("the folder's path isn't Unicode")?.to_owned()];
    let mut child = host::start(&command, Some(stdout), &how, || confine::for_check(folder))?;
    let mut text = String::new();
    said.read_to_string(&mut text)?;
    let status = child.wait()?;
    if let Some(other) = how.instead(status) {
        // It may run no VMs, but without a hypervisor nobody may, and this says nothing
        return if hypervisor { confinement(folder, other, hypervisor) } else { Ok(json!({ "state": "unknown" })) };
    }
    let answer: Value = serde_json::from_str(&text).with_context(|| format!("the confined process ended ({status}) and said {text:?}"))?;
    if let Some(error) = answer["error"].as_str() {
        bail!("{error}");
    }
    Ok(match answer["warning"].as_str() {
        Some(warning) => json!({ "state": "weaker", "why": warning, "advice": host::confinement_advice(warning) }),
        None => json!({ "state": "full" }),
    })
}

/// `elpis-shim check-vm FOLDER` (internal): the process that is confined.
pub fn vm_main(args: &[String]) -> Result<()> {
    let folder = Path::new(args.first().context("no folder")?);
    let answer = match confined(folder) {
        Ok(warning) => json!({ "warning": warning }),
        Err(e) => json!({ "error": format!("{e:#}") }),
    };
    println!("{answer}");
    Ok(())
}

/// Confines this process, and sees that it can still use what a VM's process needs. Returns the warning, if any.
fn confined(folder: &Path) -> Result<Option<String>> {
    let warning = host::confine(|| confine::for_check(folder))?;
    if let Ok((kernel, rootfs)) = vm::guest_files() {
        for file in [kernel, rootfs] {
            match File::open(&file) {
                Err(e) if e.kind() == ErrorKind::NotFound => {} // reported as a missing guest
                opened => drop(opened.with_context(|| format!("opening {} once confined", file.display()))?),
            }
        }
    }
    std::fs::write(folder.join("confined"), "").with_context(|| format!("writing in {} once confined", folder.display()))?;
    Ok(warning)
}
