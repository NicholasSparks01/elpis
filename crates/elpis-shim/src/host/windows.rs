//! Windows: libkrun runs the VM on Windows Hypervisor Platform.

use crate::Logger;
use crate::confine::{Allowed, Confinement, NO_VMS_HERE, WINDOWS_TOO_OLD};
use anyhow::{Context, Result, bail};
use elpis::sys::Process;
use krun::api::FsDevice;
use std::fs::File;
use std::io::{ErrorKind, PipeWriter};
use std::os::windows::io::{AsHandle, BorrowedHandle};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Nothing to set up.
pub fn prepare_process() {}

/// What we start gets none of the handles we have, only the stdio set for it (std passes on copies of that). Windows
/// gives a child every inheritable handle: our stdout, whose closing our caller waits for, and all that our caller was
/// itself given, such as the file `elpis` prints to, which the VM's process would hold for as long as the box runs.
pub fn keep_handles_to_ourselves() -> Result<()> {
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, HANDLE_FLAG_INHERIT, SetHandleInformation};
    use windows_sys::Win32::System::Diagnostics::ProcessSnapshotting::{
        PSS_CAPTURE_HANDLES, PSS_HANDLE_ENTRY, PSS_WALK_HANDLES, PssCaptureSnapshot, PssFreeSnapshot, PssWalkMarkerCreate, PssWalkMarkerFree, PssWalkSnapshot,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    let (mut snapshot, mut marker) = (std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: plain calls on this process, with valid out pointers; the snapshot and its marker are freed below
    let walked = unsafe {
        let mut err = PssCaptureSnapshot(GetCurrentProcess(), PSS_CAPTURE_HANDLES, 0, &mut snapshot);
        if err == 0 {
            err = PssWalkMarkerCreate(std::ptr::null(), &mut marker);
        }
        while err == 0 {
            let mut entry: PSS_HANDLE_ENTRY = std::mem::zeroed();
            err = PssWalkSnapshot(snapshot, PSS_WALK_HANDLES, marker, &mut entry as *mut _ as _, size_of::<PSS_HANDLE_ENTRY>() as u32);
            if err == 0 {
                SetHandleInformation(entry.Handle, HANDLE_FLAG_INHERIT, 0); // fails only for one closed since
            }
        }
        if !marker.is_null() {
            PssWalkMarkerFree(marker);
        }
        if !snapshot.is_null() {
            PssFreeSnapshot(GetCurrentProcess(), snapshot);
        }
        err
    };
    if walked != ERROR_NO_MORE_ITEMS {
        return Err(std::io::Error::from_raw_os_error(walked as i32)).context("listing this process's handles, to keep them from the VM's");
    }
    Ok(())
}

/// The engine's job object does that.
pub fn end_with_owner() {}

/// Why a VM's process that isn't confined isn't.
const WHY_VAR: &str = "ELPIS_UNCONFINED";

/// Empties the folder a VM's process could write, before anything is done in it: what it left there could lead elsewhere.
pub fn renew_folder(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_symlink() => std::fs::remove_dir(path)?,
        Ok(_) => std::fs::remove_dir_all(path)?,
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    std::fs::create_dir_all(path)
}

/// Starts this program again, as the process for a VM: confined as `how` says, to what is `allowed`, where that can be done.
pub fn start(args: &[String], stdout: Option<PipeWriter>, how: &Confinement, allowed: impl Fn() -> Allowed) -> Result<Process> {
    let exe = std::env::current_exe()?;
    let why = match how {
        Confinement::None(why) => why.clone(),
        Confinement::In(container) => match elpis::sys::start_contained(container, &exe, args, stdout.as_ref(), &allowed()) {
            Err(e) if e.kind() == ErrorKind::Unsupported => e.to_string(),
            started => return started.context("confining the VM's process"),
        },
    };
    let mut command = Command::new(exe);
    command.args(args).env(WHY_VAR, why).stdin(Stdio::null()).stdout(stdout.map_or_else(Stdio::null, Stdio::from)).stderr(Stdio::null());
    elpis::sys::no_window(&mut command);
    Ok(command.spawn()?.into())
}

/// Whoever started this process confined it or not ([`start`]); this says which. Ends the process if it is but can't run
/// VMs like that, for it to be started without.
pub fn confine(_allowed: impl FnOnce() -> Allowed) -> Result<Option<String>> {
    if !elpis::sys::contained() {
        let why = std::env::var(WHY_VAR).unwrap_or_else(|_| "it was started by hand".into());
        return Ok(Some(format!("the VM's process isn't confined and has all of your rights: {why}")));
    }
    use windows_sys::Win32::System::Hypervisor::{WHvCreatePartition, WHvDeletePartition};
    let mut partition = 0;
    // SAFETY: a valid out pointer; the partition is deleted
    unsafe {
        if WHvCreatePartition(&mut partition) < 0 {
            std::process::exit(NO_VMS_HERE);
        }
        WHvDeletePartition(partition);
    }
    Ok(None)
}

/// What to do about a warning of [`confine`].
pub fn confinement_advice(warning: &str) -> &'static str {
    use elpis::sys::{NOT_YOURS, NO_ACCESS_LISTS};
    let advice = [
        (WINDOWS_TOO_OLD, "update Windows"),
        (NO_ACCESS_LISTS, "keep Elpis and its data folder (ELPIS_HOME) on an NTFS drive in this PC"),
        (NOT_YOURS, "the file named belongs to another account: keep Elpis and its data in folders of your own"),
    ];
    advice.iter().find(|(why, _)| warning.contains(why)).map_or("see \"The VM doesn't start\" in Elpis's troubleshooting guide", |(_, what)| what)
}

/// Whether this user can run a VM here; if not, what to do about it.
pub fn check_hypervisor() -> Result<()> {
    use windows_sys::Win32::System::Hypervisor::{WHV_CAPABILITY, WHvCapabilityCodeHypervisorPresent, WHvGetCapability};
    // SAFETY: a valid out pointer and its size. What it holds for this code is a BOOL, and zero is one
    let (result, present) = unsafe {
        let mut capability: WHV_CAPABILITY = std::mem::zeroed();
        let result = WHvGetCapability(WHvCapabilityCodeHypervisorPresent, &mut capability as *mut _ as _, size_of::<WHV_CAPABILITY>() as u32, std::ptr::null_mut());
        (result, capability.HypervisorPresent)
    };
    if result < 0 || present == 0 {
        bail!(
            "Windows Hypervisor Platform isn't running: turn it on in \"Turn Windows features on or off\" and restart; if it is on, turn on virtualization (VT-x or AMD-V) in this PC's firmware"
        );
    }
    Ok(())
}

/// Nothing to do: libkrun opens a writable disk so that nobody else can.
pub fn lock_disk(_path: &Path) -> Result<Option<File>> {
    Ok(None)
}

/// libkrun opens a share's root with an NT path, so it must be absolute.
pub fn share_root(path: &Path) -> Result<PathBuf> {
    Ok(std::path::absolute(path)?)
}

/// Has the engine open the share's files, if it said where: then this process needs no right to. Run by sbx or by hand,
/// nobody did.
pub fn open_share_elsewhere(share: &mut FsDevice, tag: &str) -> Result<()> {
    let Some(address) = std::env::var_os(elpis::shares::PIPE_VAR) else { return Ok(()) };
    let files = elpis::sys::ask_for_share(&address.to_string_lossy(), tag).context("asking the engine to open its files")?;
    share.set_share_files(files).map_err(|e| anyhow::anyhow!("{e:?}"))
}

/// An open file the way libkrun takes it.
pub fn borrowed(file: &'static File) -> BorrowedHandle<'static> {
    file.as_handle()
}

/// Windows resume events (`PBT_APMRESUMEAUTOMATIC`, `PBT_APMRESUMESUSPEND`), from
/// `PowerRegisterSuspendResumeNotification`, which needs no window. The registration lives as long as the
/// process; if it fails, the clock-jump watcher still catches most sleeps.
pub fn resume_notifications(log: &Logger) -> tokio::sync::mpsc::UnboundedReceiver<()> {
    use windows_sys::Win32::System::Power::{DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, PowerRegisterSuspendResumeNotification};
    use windows_sys::Win32::UI::WindowsAndMessaging::DEVICE_NOTIFY_CALLBACK;
    const PBT_APMRESUMESUSPEND: u32 = 7;
    const PBT_APMRESUMEAUTOMATIC: u32 = 18;

    unsafe extern "system" fn on_power(context: *const core::ffi::c_void, kind: u32, _setting: *const core::ffi::c_void) -> u32 {
        if kind == PBT_APMRESUMEAUTOMATIC || kind == PBT_APMRESUMESUSPEND {
            // SAFETY: context is the leaked sender below, alive for the whole process
            let tx = unsafe { &*(context as *const tokio::sync::mpsc::UnboundedSender<()>) };
            let _ = tx.send(());
        }
        0
    }

    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let context: &'static tokio::sync::mpsc::UnboundedSender<()> = Box::leak(Box::new(tx));
    let params: &'static mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS = Box::leak(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
        Callback: Some(on_power),
        Context: context as *const _ as *mut core::ffi::c_void,
    }));
    let mut handle: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: params and its context are leaked, so they outlive the registration
    let err = unsafe { PowerRegisterSuspendResumeNotification(DEVICE_NOTIFY_CALLBACK, params as *mut _ as _, &mut handle) };
    if err != 0 {
        log.warn("couldn't register for resume notifications", &[("error", err.to_string())]);
    }
    rx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_last_vm_left_is_removed_and_not_followed() {
        let dir = elpis_testdir::temp_dir("renew");
        let (private, vm) = (dir.join("private"), dir.join("vm"));
        std::fs::create_dir(&private).unwrap();
        std::fs::write(private.join("f"), "x").unwrap();
        let link = |at: &Path| assert!(Command::new("cmd").args(["/C", "mklink", "/J"]).args([at, &private]).stdout(Stdio::null()).status().unwrap().success());
        renew_folder(&vm).unwrap();
        for at in [vm.clone(), vm.join("inside")] {
            if at == vm {
                std::fs::remove_dir(&vm).unwrap();
            }
            link(&at);
            renew_folder(&vm).unwrap();
            assert!(!std::fs::symlink_metadata(&vm).unwrap().is_symlink() && std::fs::read_dir(&vm).unwrap().next().is_none());
            assert!(private.join("f").exists(), "what the link led to is gone");
        }
    }
}
