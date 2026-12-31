//! Windows: libkrun runs the VM on Windows Hypervisor Platform.

use crate::Logger;
use crate::confine::Allowed;
use anyhow::Result;
use std::fs::File;
use std::os::windows::io::{AsHandle, BorrowedHandle};
use std::path::{Path, PathBuf};

/// Nothing to set up.
pub fn prepare_process() {}

/// Our caller waits for our stdout to close, so the server we start must not inherit it.
pub fn keep_stdio_to_ourselves() {
    use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
    // SAFETY: plain calls on this process's own handles
    unsafe {
        for h in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            SetHandleInformation(GetStdHandle(h), HANDLE_FLAG_INHERIT, 0);
        }
    }
}

/// The engine's job object does that.
pub fn end_with_owner() {}

/// Not done here yet: the process keeps this user's rights (docs/security.md says so).
pub fn confine(_allowed: impl FnOnce() -> Allowed) -> Result<Option<String>> {
    Ok(None)
}

/// libkrun's own error says what is missing.
pub fn check_hypervisor() -> Result<()> {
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

/// An open file the way libkrun takes it.
pub fn borrowed(file: &'static File) -> BorrowedHandle<'static> {
    file.as_handle()
}

/// A Windows path (`C:\…`, `\\server\…`), as opposed to a guest path or a bundle-relative one.
pub fn is_host_path(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')) || s.starts_with(r"\\")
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
