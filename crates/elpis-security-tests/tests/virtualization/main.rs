//! The VM's lifecycle and its isolation from other VMs.
#[cfg(target_os = "linux")]
mod confinement;
#[cfg(windows)]
mod contained;
mod doctor;
mod lifecycle;
