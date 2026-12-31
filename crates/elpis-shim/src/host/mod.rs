//! What the shim needs from the host's OS that the engine's `sys` doesn't have, because only a VM's process does.
//! Nothing else in the shim asks which OS it runs on (a test in `elpis` checks), so another host is another file here.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(windows)]
pub use windows::*;
