//! The VM's lifecycle and its isolation from other VMs.
#[cfg(target_os = "linux")]
mod confinement;
mod lifecycle;
