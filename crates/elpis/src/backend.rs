//! The seam between the engine and whatever actually runs a box.
//!
//! Everything above this line (boxes, images, policy, credentials, front ends) is the engine; everything below
//! it is a *runtime backend* that turns a prepared box folder into a running VM and lets the engine drive it.
//! Today both backends are containerd shims driven over ttrpc ([`Flavor::Libkrun`], Elpis's own shim with libkrun
//! linked in, and [`Flavor::DockerSandbox`], an installed copy of Docker Sandboxes' shim), and both are served by
//! [`Session`]. A future backend (a Linux one, a remote one) implements [`RuntimeBackend`] and [`RunningBox`]
//! and the front ends, which hold a `Box<dyn RunningBox>`, don't change.
//!
//! What is deliberately not in the trait: making and deleting a box's folder (`workdir`, the same for every
//! backend, and needs no VM), and `exec` as a method of its own: a running box hands out [`Execs`], which also
//! serves terminals and the commands other processes run with `elpis-run attach`.

use crate::eventbus::EventBus;
use crate::events::Activity;
use crate::exec::Execs;
use crate::lifecycle::BoxState;
use crate::netstack::NetProbe;
use crate::session::{Config, Session};
use crate::Log;
use anyhow::Result;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Which shim drives a box.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavor {
    /// `elpis-shim.exe`: libkrun on Windows Hypervisor Platform, Elpis's own guest
    Libkrun,
    /// Docker Sandboxes' installed shim (`--shim sbx`), under its own terms
    DockerSandbox,
}

impl Flavor {
    pub fn of(shim: &Path) -> Flavor {
        if crate::session::is_elpis_shim(shim) { Flavor::Libkrun } else { Flavor::DockerSandbox }
    }
}

/// Starts boxes. Cheap to make, holds no state.
pub trait RuntimeBackend: Send + Sync {
    fn name(&self) -> &'static str;

    /// Boots the box in `config.work` and starts its container. On failure everything started so far is torn
    /// down, and the box's lifecycle record says why ([`BoxState::Failed`]).
    fn start(&self, config: Config, log: Log) -> BoxFuture<'static, Result<Box<dyn RunningBox>>>;
}

/// A box that is up. One per VM, owned by whoever started it; dropping it without [`RunningBox::stop`] leaves the
/// box in [`BoxState::Recovery`] for the next start to clean up.
pub trait RunningBox: Send {
    fn config(&self) -> &Config;
    /// Where other processes reach this box's control channel (`elpis-run attach`)
    fn address(&self) -> &str;
    /// The VM's process id on the host, once known
    fn shim_pid(&self) -> Option<u32>;
    /// Traffic, egress policy and approvals, when the box has a network
    fn network(&self) -> Option<Arc<NetProbe>>;
    /// Terminal sessions open in the box, for auto-stop
    fn activity(&self) -> Arc<Activity>;
    /// Runs commands and terminals in the box
    fn execs(&self) -> Arc<Execs>;
    /// Structured events about this box ([`crate::eventbus`])
    fn events(&self) -> Arc<EventBus>;
    /// Where the box is in its lifecycle
    fn state(&self) -> BoxState;
    fn has_exited(&self) -> bool;
    /// Waits for the container's init process to exit and returns its status. Safe to cancel and call again.
    fn exited(&mut self) -> BoxFuture<'_, Result<u64>>;
    /// Stops the container, then the VM
    fn stop(self: Box<Self>) -> BoxFuture<'static, ()>;
}

/// The backend for the shim `config` names.
pub fn backend_for(config: &Config) -> Box<dyn RuntimeBackend> {
    Box::new(ShimBackend { flavor: Flavor::of(&config.shim) })
}

/// Starts a box with the backend its config selects. What front ends call.
pub async fn start(config: Config, log: Log) -> Result<Box<dyn RunningBox>> {
    backend_for(&config).start(config, log).await
}

/// Both shim flavors: they speak the same Task API and differ only in a few launch details ([`Session`]).
pub struct ShimBackend {
    pub flavor: Flavor,
}

impl RuntimeBackend for ShimBackend {
    fn name(&self) -> &'static str {
        match self.flavor {
            Flavor::Libkrun => "libkrun",
            Flavor::DockerSandbox => "docker-sandbox",
        }
    }

    fn start(&self, config: Config, log: Log) -> BoxFuture<'static, Result<Box<dyn RunningBox>>> {
        Box::pin(async move { Ok(Box::new(Session::start(config, log).await?) as Box<dyn RunningBox>) })
    }
}

impl RunningBox for Session {
    fn config(&self) -> &Config {
        Session::config(self)
    }
    fn address(&self) -> &str {
        Session::address(self)
    }
    fn shim_pid(&self) -> Option<u32> {
        Session::shim_pid(self)
    }
    fn network(&self) -> Option<Arc<NetProbe>> {
        Session::network(self)
    }
    fn activity(&self) -> Arc<Activity> {
        Session::activity(self)
    }
    fn execs(&self) -> Arc<Execs> {
        Session::execs(self)
    }
    fn events(&self) -> Arc<EventBus> {
        Session::events(self)
    }
    fn state(&self) -> BoxState {
        Session::state(self)
    }
    fn has_exited(&self) -> bool {
        Session::has_exited(self)
    }
    fn exited(&mut self) -> BoxFuture<'_, Result<u64>> {
        Box::pin(Session::exited(self))
    }
    fn stop(self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async move { Session::stop(*self).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn the_shim_picks_the_backend() {
        assert_eq!(Flavor::of(&PathBuf::from(r"C:\tools\elpis-shim.exe")), Flavor::Libkrun);
        assert_eq!(Flavor::of(&PathBuf::from(r"C:\tools\ELPIS-SHIM.EXE")), Flavor::Libkrun);
        assert_eq!(Flavor::of(&PathBuf::from(r"C:\x\containerd-shim-nerdbox-v1.exe")), Flavor::DockerSandbox);
        let mut config = Config::new(r"C:\Users\me\elpis\mybox", "mybox", "mybox");
        config.shim = PathBuf::from(r"C:\tools\elpis-shim.exe");
        assert_eq!(backend_for(&config).name(), "libkrun");
        config.shim = PathBuf::from(r"C:\x\containerd-shim-nerdbox-v1.exe");
        assert_eq!(backend_for(&config).name(), "docker-sandbox");
    }
}
