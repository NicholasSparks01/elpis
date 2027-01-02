//! A running elpis VM and container, driven the way containerd drives the shim.

use crate::eventbus::{ElpisEvent, EventBus};
use crate::exec::Execs;
use crate::lifecycle::{BoxState, Lifecycle};
use crate::log::{Color, Log};
use crate::pb::{self, Fields, Pb};
use crate::shares::{FILES_VAR, PIPE_VAR, Share};
use crate::ttrpc::Client;
use crate::unixsock::Listener;
use crate::{TASK_SERVICE, events, hostports, pipe, shimlog, stdio, sys};
use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::task::JoinHandle;

const GRPC_ADDRESS: &str = r"\\.\pipe\elpis-unused-grpc";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShimLog {
    All,
    Warn,
    Off,
}

#[derive(Clone, Debug)]
pub struct Config {
    /// Holds bundle\config.json, rootfs.json and rwlayer.img
    pub work: PathBuf,
    pub id: String,
    /// What [`Session::start`] makes unique to this box
    pub namespace: String,
    pub shim: PathBuf,
    /// Pass -debug to the shim
    pub debug: bool,
    pub shim_log: ShimLog,
    /// Connect the container's stdout/stderr
    pub stdio: bool,
    /// Windows 127.0.0.1 ports the container can reach through /run/host-sockets/tcp-PORT.sock
    pub host_ports: Vec<u16>,
    /// Attach a virtio-net NIC through the elpis network stack (internet, DNS, policy, credential proxy)
    pub network: bool,
}

impl Config {
    pub fn new(work: impl Into<PathBuf>, id: impl Into<String>, namespace: impl Into<String>) -> Self {
        Config {
            work: work.into(),
            id: id.into(),
            namespace: namespace.into(),
            shim: default_shim(),
            debug: false,
            shim_log: ShimLog::All,
            stdio: true,
            host_ports: Vec::new(),
            network: false,
        }
    }

    pub fn bundle(&self) -> PathBuf {
        self.work.join("bundle")
    }

    pub fn spec(&self) -> PathBuf {
        self.bundle().join("config.json")
    }

    /// This config with a namespace no other box has. Every pipe of a run is named after the namespace and id, and all of
    /// this user's boxes share one place for pipes, where two data folders can each have a box of the same name.
    fn in_own_namespace(mut self) -> Self {
        // However the folder was written; the shim knows it without links
        let work = std::fs::canonicalize(&self.work).or_else(|_| std::path::absolute(&self.work)).unwrap_or_else(|_| self.work.clone());
        let hash = Sha256::digest(work.as_os_str().as_encoded_bytes());
        self.namespace.push('-');
        self.namespace.extend(hash[..4].iter().map(|b| format!("{b:02x}")));
        self
    }

    /// The container's stdout and stderr.
    fn stdio_pipes(&self) -> [String; 2] {
        ["stdout", "stderr"].map(|what| format!("elpis-io-{}-{}-{what}", self.namespace, self.id))
    }

    /// Every pipe of a run: the two above, the shim's log, and elpis-shim's own.
    fn pipes(&self) -> Vec<String> {
        let mut pipes = self.stdio_pipes().to_vec();
        pipes.push(self.log_pipe());
        pipes.push(format!("elpis-shim-{}-{}", self.namespace, self.id));
        pipes
    }

    /// Where the shim asks for shared files. Never the same twice: the last run's shim may not have let go of its own.
    fn share_pipe(&self) -> Result<String> {
        let random: [u8; 8] = ring::rand::generate(&ring::rand::SystemRandom::new()).map_err(|_| anyhow::anyhow!("no random numbers"))?.expose();
        Ok(format!("elpis-shares-{}-{}-{:016x}", self.namespace, self.id, u64::from_ne_bytes(random)))
    }

    /// What the VM's process is confined in.
    fn container(&self) -> String {
        container(&self.namespace, &self.id)
    }

    /// Where containerd's shims serve their log.
    fn log_pipe(&self) -> String {
        format!("containerd-shim-{}-{}-log", self.namespace, self.id)
    }
}

/// Names the container that elpis-shim starts a box's VM in, on Windows. Without it, as when sbx starts the shim, the
/// VM's process isn't confined there: it couldn't open pipes that weren't made for it.
pub const CONTAINER_VAR: &str = "ELPIS_CONTAINER";

/// The container of a box: one for each, for they must not reach each other. On Linux it is only what its pipes are kept
/// apart by.
pub fn container(namespace: &str, id: &str) -> String {
    format!("{namespace}-{id}")
}

/// The shim's own sockets: the one vminitd connects to, and the one for stdio streams.
pub const SHIM_SOCKETS: [&str; 2] = ["run_vminitd.sock", "streaming.sock"];

/// Removes what a run that has ended may have left of its pipes, sockets and container.
fn remove_leftovers(work: &Path, pipes: &[String], container: &str) {
    for address in pipes.iter().filter_map(|name| pipe::address(name, container).ok()) {
        pipe::remove(&address);
    }
    sys::forget_container(container);
    remove_shim_sockets(work);
    sys::remove_socket_dir(work);
}

/// Removes what the last run of the box in `work` left outside its folder, for a box about to be deleted. (A box's id
/// and namespace are its name, unless `elpis boot` was given others.)
pub(crate) fn remove_traces(work: &Path) {
    let _ = crate::lifecycle::recover(work);
    let name = work.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let config = Config::new(work, name.clone(), name).in_own_namespace();
    remove_leftovers(work, &config.pipes(), &config.container());
}

/// Removes the sockets of a shim that has ended: libkrun ends its process without cleaning up.
pub(crate) fn remove_shim_sockets(work: &Path) {
    for path in SHIM_SOCKETS.iter().filter_map(|name| sys::shim_socket_path(work, name).ok()) {
        let _ = std::fs::remove_file(path);
    }
}

/// The guest kernel's file name, for this machine's processor.
pub fn guest_kernel() -> String {
    format!("elpis-kernel-{}", std::env::consts::ARCH)
}

/// The guest rootfs's file name.
pub fn guest_rootfs() -> String {
    format!("elpis-rootfs-{}.erofs", std::env::consts::ARCH)
}

/// Where boxes, images, kits, templates and the proxy CA live: `ELPIS_HOME`, else `%USERPROFILE%\elpis` on Windows and
/// `~/.local/share/elpis` on Linux.
pub fn debug_root() -> PathBuf {
    if let Some(home) = std::env::var_os("ELPIS_HOME").filter(|h| !h.is_empty()) {
        return PathBuf::from(home);
    }
    sys::data_folder()
}

/// Makes the data folder, for this user alone, if it isn't there. An existing one keeps the access it has.
pub fn prepare_data_folder() -> Result<()> {
    let root = debug_root();
    sys::create_private_dir(&root).with_context(|| format!("making the data folder {}; set ELPIS_HOME to use another", root.display()))
}

/// The shim to drive: `ELPIS_SHIM` (`krun`, `sbx` or a path), else elpis's own when it's installed with
/// its guest (`elpis-shim` and `elpis-rootfs-x86_64.erofs` beside this program), else sbx's where there is one.
pub fn default_shim() -> PathBuf {
    let choice = std::env::var("ELPIS_SHIM").unwrap_or_default();
    if choice.is_empty() && own_guest_installed() {
        return elpis_shim();
    }
    resolve_shim(&choice)
}

/// Whether elpis's own shim and guest (scripts/build-guest.sh --install) sit beside this program.
pub fn own_guest_installed() -> bool {
    let shim = elpis_shim();
    shim.exists() && shim.with_file_name(guest_rootfs()).exists() && shim.with_file_name(guest_kernel()).exists()
}

/// A shim choice: `krun` (elpis's own), `sbx` or empty (sbx's shim, on an OS that has it), or a path.
pub fn resolve_shim(choice: &str) -> PathBuf {
    let sbx = choice.eq_ignore_ascii_case("sbx");
    match sys::sbx_libexec() {
        Some(libexec) if sbx || choice.is_empty() => {
            let real = libexec.join("containerd-shim-nerdbox-v1.real.exe");
            if real.exists() { real } else { libexec.join("containerd-shim-nerdbox-v1.exe") }
        }
        None if choice.is_empty() => elpis_shim(),
        _ if choice.eq_ignore_ascii_case("krun") => elpis_shim(),
        _ => PathBuf::from(choice),
    }
}

/// Whether `shim` is elpis's own (libkrun) shim rather than sbx's.
pub fn is_elpis_shim(shim: &Path) -> bool {
    shim.file_name().is_some_and(|n| n.eq_ignore_ascii_case(sys::exe_name("elpis-shim")))
}

/// `elpis-shim` beside the running program.
pub fn elpis_shim() -> PathBuf {
    std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.join(sys::exe_name("elpis-shim")))).unwrap_or_default()
}

pub struct Session {
    config: Config,
    log: Log,
    client: Arc<Client>,
    address: String,
    shim_pid: Option<u32>,
    events_path: String,
    execs: Arc<Execs>,
    wait: Option<JoinHandle<Result<Vec<u8>>>>,
    exit_status: Option<u64>,
    _events: Listener,
    activity: Arc<crate::events::Activity>,
    _ports: Vec<Listener>,
    net: Option<Arc<crate::netstack::NetProbe>>,
    events: Arc<EventBus>,
    lifecycle: Arc<Lifecycle>,
    _leash: sys::Leash,
    _shares: sys::ShareOpener,
}

impl Session {
    /// Boots the VM and starts the container. On failure everything started so far is torn down, and the box's
    /// lifecycle record says why ([`BoxState::Failed`]). Prefer [`crate::backend::start`], which returns the
    /// backend-neutral [`crate::backend::RunningBox`].
    pub async fn start(config: Config, log: Log) -> Result<Session> {
        let work = std::path::absolute(&config.work)?;
        // The shim starts in the bundle, where a path relative to here would name something else
        let shim = std::path::absolute(&config.shim).unwrap_or_default();
        let config = Config { work: work.clone(), shim, ..config }.in_own_namespace();
        let (pipes, container) = (config.pipes(), config.container());
        let (spec, rootfs) = (config.spec(), config.work.join("rootfs.json"));
        if !spec.exists() || !rootfs.exists() {
            bail!("missing {} or {}; make the box with `elpis create` or `run`", spec.display(), rootfs.display());
        }
        crate::workdir::check_shares(&config.work)?;
        if !config.shim.is_file() {
            bail!("there is no shim at {}; build it with `cargo build --release` and its guest with ./scripts/build-guest.sh --install", config.shim.display());
        }
        // Claim the box: refuses one that is already running, and cleans up after one that was interrupted
        std::fs::create_dir_all(config.work.join("state"))?;
        let events = Arc::new(EventBus::for_box(&config.work));
        let lifecycle = Arc::new(Lifecycle::begin_start(&config.work, events.clone())?);
        match Self::boot(config, log, events, lifecycle.clone()).await {
            Ok(session) => {
                lifecycle.set(BoxState::Running, None);
                Ok(session)
            }
            Err(e) => {
                remove_leftovers(&work, &pipes, &container);
                lifecycle.fail(&format!("{e:#}"));
                Err(e)
            }
        }
    }

    async fn boot(config: Config, log: Log, events: Arc<EventBus>, lifecycle: Arc<Lifecycle>) -> Result<Session> {
        let (bundle, spec, rootfs) = (config.bundle(), config.spec(), config.work.join("rootfs.json"));
        for dir in [bundle.join("rootfs"), bundle.join("work"), config.work.join("state")] {
            std::fs::create_dir_all(dir)?;
        }
        crate::workdir::update_idle(&config.work)?;
        log.line("run", Color::White, &format!("shim:   {}", config.shim.display()));
        log.line("run", Color::White, &format!("bundle: {}   id: {}   namespace: {}", bundle.display(), config.id, config.namespace));

        // The event socket containerd normally serves
        let events_path = sys::socket_path(&config.work, "events.sock")?;
        let activity = Arc::new(crate::events::Activity::default());
        let events_listener = events::serve(&events_path, &log, activity.clone())?;

        // Host ports: a unix socket per port, relayed to 127.0.0.1:PORT. sbx's shim reaches them through
        // a shared folder (Sailor's uds-forward); elpis-shim through containerd/nerdbox socket forwarding
        let krun = crate::backend::Flavor::of(&config.shim) == crate::backend::Flavor::Libkrun;
        let mut ports = Vec::new();
        let dir = sys::socket_path(&config.work, "sockets")?;
        if !config.host_ports.is_empty() {
            std::fs::create_dir_all(&dir)?;
            for &port in &config.host_ports {
                ports.push(hostports::serve(&dir.join(format!("tcp-{port}.sock")), port, &log)?);
            }
        }
        if krun {
            hostports::set_uds_mounts(&spec, &dir, &config.host_ports, "/run/host-sockets")?;
        } else if !config.host_ports.is_empty() {
            hostports::share_policy_bind(&spec, &dir, "/run/host-sockets")?;
        }

        // The credential proxy (kits' API keys, added to HTTPS requests on the way out), which needs the network
        let proxy = if config.network {
            crate::credproxy::CredProxy::for_box(&config.work).unwrap_or_else(|e| {
                log.line("proxy", Color::Yellow, &format!("credential proxy off: {e:#}"));
                None
            })
        } else {
            None
        };
        if config.network {
            for line in crate::credgrants::withheld(&config.work) {
                log.line("proxy", Color::Yellow, &line);
            }
        }
        crate::credproxy::apply_env(&spec, &config.work, proxy.as_deref())?;
        if let Some(p) = &proxy {
            p.set_events(events.clone());
            log.line("proxy", Color::Cyan, &format!("credential proxy on for {}", p.services().join(", ")));
            for why in p.unreadable() {
                log.line("proxy", Color::Yellow, why);
            }
        }

        // Networking: inject the NIC annotations and bring up the host datapath before the shim launches
        let net = if config.network {
            Some(Arc::new(crate::netstack::probe(&spec, &config.work, &log, proxy.clone(), events.clone())?))
        } else {
            crate::netstack::remove_annotations(&spec)?;
            None
        };

        // The files of the shared folders, which the engine opens where the VM's process can do without that right
        let shares = if krun { Share::of_spec(&serde_json::from_slice(&std::fs::read(&spec)?)?)? } else { Vec::new() };
        let one_file: Vec<&str> = shares.iter().filter(|s| s.file.is_some()).map(|s| &*s.tag).collect();
        let mut told = vec![(FILES_VAR, one_file.join(","))];
        if krun {
            told.push((CONTAINER_VAR, config.container()));
        }
        let mut shares = sys::ShareOpener::new(&config.share_pipe()?, &shares, &config.container()).context("opening the shared folders")?;
        told.extend(shares.address().map(|address| (PIPE_VAR, address.to_owned())));

        let events_path = events_path.to_string_lossy().into_owned();
        let (Shim { address, log: log_pipe, pid: shim_pid }, leash) = launch_shim(&config, &events_path, told, &log).await?;
        shares.serve(shim_pid).context("answering the shim about shared folders")?;
        // Lets `elpis exec BOX` find the running box (removed again on stop)
        let _ = std::fs::write(
            running_path(&config.work),
            serde_json::json!({ "address": address, "id": config.id, "namespace": config.namespace, "pid": std::process::id() }).to_string(),
        );

        // Read even when off (the lines are dropped): an unread log pipe stalls the shim
        let log_pipe = log_pipe.map_or_else(|| pipe::address(&config.log_pipe(), &config.container()), Ok)?;
        tokio::spawn(shimlog::follow(log_pipe, config.shim_log, log.clone()));

        let client = Client::connect(&address, &config.namespace).await?;
        let execs = Execs::new(client.clone(), &config.id, &spec, "", &log)?;
        let mut session = Session {
            config,
            log,
            client,
            address,
            shim_pid,
            events_path,
            execs,
            wait: None,
            exit_status: None,
            _events: events_listener,
            activity,
            _ports: ports,
            net,
            events,
            lifecycle,
            _leash: leash,
            _shares: shares,
        };
        if let Err(e) = session.create_and_start(&rootfs).await {
            session.log.line("run", Color::Red, &format!("{e:#}"));
            session.teardown().await;
            return Err(e);
        }
        // Boxes made from a kit, image or template: hosts entry, first-boot install, startup commands
        if let Some(p) = &proxy {
            let script = crate::credproxy::guest_setup_script(p.ca_pem());
            let root = Some(serde_json::json!({ "uid": 0, "gid": 0 }));
            if session.execs.run_as(serde_json::json!(["sh", "-c", script]), root, "trust elpis's proxy CA").await != Some(0) {
                session.log.line("proxy", Color::Yellow, "couldn't install elpis's CA in the box; proxied HTTPS will fail its certificate check");
            }
            // Signed in on the host: the agent's credential file, holding only placeholders, so it starts signed in
            let user = crate::boxfile::BoxFile::load(&session.config.work).and_then(|b| b.user_name.as_deref().map(|u| b.oci_user(u)));
            for (service, path, content) in p.sign_in_files() {
                let argv = serde_json::json!(["sh", "-c", crate::oauth::WRITE_FILE, "sh", path, content]);
                if session.execs.run_as(argv, user.clone(), &format!("write {path}")).await == Some(0) {
                    session.log.line("proxy", Color::Cyan, &format!("{service}: starts signed in, with placeholders ({path})"));
                } else {
                    session.log.line("proxy", Color::Yellow, &format!("{service}: couldn't write {path}; sign in inside the box instead"));
                }
            }
        }
        crate::boxfile::setup(&session.config.work, &session.execs, &session.log).await;
        session.publish_saved_ports();
        Ok(session)
    }

    async fn create_and_start(&mut self, rootfs: &Path) -> Result<()> {
        let config = &self.config;
        let mut create = Pb::new().str(1, &config.id).str(2, &config.bundle().to_string_lossy());
        let mounts: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(rootfs)?)?;
        for m in mounts.as_array().context("rootfs.json must be a list of mounts")? {
            let mut mount = Pb::new()
                .str(1, m["type"].as_str().unwrap_or_default())
                .str(2, m["source"].as_str().unwrap_or_default())
                .str(3, m["target"].as_str().unwrap_or_default());
            for option in m["options"].as_array().into_iter().flatten() {
                mount = mount.str(4, option.as_str().unwrap_or_default());
            }
            create = create.msg(3, mount);
        }
        if config.stdio {
            let [stdout_pipe, stderr_pipe] = config.stdio_pipes();
            stdio::serve(&stdout_pipe, &config.container(), "ctr".into(), Color::Cyan, &self.log)?;
            stdio::serve(&stderr_pipe, &config.container(), "ctr".into(), Color::DarkCyan, &self.log)?;
            create = create.str(6, &pipe::address(&stdout_pipe, &config.container())?).str(7, &pipe::address(&stderr_pipe, &config.container())?);
        }

        // containerd sends Create first; Connect is only for re-attaching and fails until the VM exists
        self.log.line("run", Color::White, "Create: booting the VM and creating the container...");
        let clock = Instant::now();
        let created = self.call("Create", create.into_vec(), Duration::from_secs(180)).await?;
        self.log.line(
            "run",
            Color::White,
            &format!("Create: done in {} ms, container init pid {} (inside the VM)", clock.elapsed().as_millis(), created.u(1)),
        );
        self.events.emit(ElpisEvent::VmStarted { boot_ms: clock.elapsed().as_millis() as u64 });
        let started = self.call("Start", self.id_only(), Duration::from_secs(60)).await?;
        self.log.line("run", Color::White, &format!("Start: running, pid {}", started.u(1)));
        self.events.emit(ElpisEvent::AgentStarted);
        let connect = self.call("Connect", self.id_only(), Duration::from_secs(10)).await?;
        self.shim_pid = Some(connect.u(1) as u32);
        self.log.line(
            "run",
            Color::White,
            &format!("Connect: shim pid {}, task pid {}, version {}", connect.u(1), connect.u(2), connect.u(3)),
        );

        // Wait runs in the background so stop() can interrupt it
        let (client, request) = (self.client.clone(), self.id_only());
        self.wait = Some(tokio::spawn(async move {
            client.call(TASK_SERVICE, "Wait", request, Duration::from_secs(86_400)).await
        }));
        Ok(())
    }

    fn id_only(&self) -> Vec<u8> {
        Pb::new().str(1, &self.config.id).into_vec()
    }

    async fn call(&self, method: &str, request: Vec<u8>, timeout: Duration) -> Result<Vec<pb::Field>> {
        pb::parse(&self.client.call(TASK_SERVICE, method, request, timeout).await?)
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The shim's ttrpc pipe, for other clients such as `elpis attach`.
    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn shim_pid(&self) -> Option<u32> {
        self.shim_pid
    }

    /// The VM's network (traffic stats and egress policy), when started with `network`.
    pub fn network(&self) -> Option<Arc<crate::netstack::NetProbe>> {
        self.net.clone()
    }

    /// The ports in box.json, published to Windows (logged and skipped when one can't be).
    fn publish_saved_ports(&self) {
        let ports = crate::boxfile::BoxFile::load(&self.config.work).map(|b| b.ports).unwrap_or_default();
        if ports.is_empty() {
            return;
        }
        let Some(net) = &self.net else {
            self.log.line("net", Color::Yellow, "this box has published ports, but networking is off; start it with --net");
            return;
        };
        for p in ports {
            if let Err(e) = net.publish(p.host_addr(), p.guest) {
                self.log.line("net", Color::Yellow, &format!("couldn't publish {p}: {e:#}"));
            }
        }
    }

    /// Terminal sessions open in the box (from any client), for auto-stop.
    pub fn activity(&self) -> Arc<crate::events::Activity> {
        self.activity.clone()
    }

    pub fn execs(&self) -> Arc<Execs> {
        self.execs.clone()
    }

    /// Structured events about this box (state changes, network decisions, credential use, exit).
    pub fn events(&self) -> Arc<EventBus> {
        self.events.clone()
    }

    /// Where the box is in its lifecycle.
    pub fn state(&self) -> BoxState {
        self.lifecycle.state()
    }

    pub fn has_exited(&self) -> bool {
        self.exit_status.is_some() || self.wait.as_ref().is_some_and(JoinHandle::is_finished)
    }

    /// Waits for the container's init process to exit and returns its status. Safe to cancel and call again.
    pub async fn exited(&mut self) -> Result<u64> {
        if let Some(status) = self.exit_status {
            return Ok(status);
        }
        let wait = self.wait.as_mut().context("container was never started")?;
        let result = wait.await;
        self.wait = None;
        let status = pb::parse(&result??)?.u(1);
        self.exit_status = Some(status);
        self.events.emit(ElpisEvent::BoxExited { status });
        self.log.line("run", Color::White, &format!("container exited with status {status}"));
        Ok(status)
    }

    /// Stops the container (SIGTERM, then SIGKILL after 10 s) and shuts the VM and shim down.
    pub async fn stop(mut self) {
        self.lifecycle.set(BoxState::Stopping, None);
        if !self.has_exited() {
            let id = self.config.id.clone();
            let kill = move |signal: u64| Pb::new().str(1, &id).u64(3, signal).bool(4, true).into_vec();
            self.log.line("run", Color::White, "Kill: SIGTERM to the container");
            if let Err(e) = self.call("Kill", kill(15), Duration::from_secs(10)).await {
                self.log.line("run", Color::Yellow, &format!("Kill: {e:#}"));
            }
            if tokio::time::timeout(Duration::from_secs(10), self.exited()).await.is_err() {
                self.log.line("run", Color::Yellow, "Kill: still running after 10 s, sending SIGKILL");
                let _ = self.call("Kill", kill(9), Duration::from_secs(10)).await;
                let _ = tokio::time::timeout(Duration::from_secs(10), self.exited()).await;
            }
        }
        self.teardown().await;
        self.lifecycle.set(BoxState::Stopped, None);
        let (work, pipes, container) = (self.config.work.clone(), self.config.pipes(), self.config.container());
        drop(self); // closes our sockets
        remove_leftovers(&work, &pipes, &container);
    }

    /// Clean up the way containerd does: Delete, Shutdown, then make sure the shim process is gone.
    async fn teardown(&self) {
        match self.call("Delete", self.id_only(), Duration::from_secs(30)).await {
            Ok(deleted) => self.log.line("run", Color::White, &format!("Delete: exit status {}", deleted.u(2))),
            Err(e) => self.log.line("run", Color::Yellow, &format!("Delete: {e:#}")),
        }
        // The shim may close the connection before replying
        let _ = self.client.call(TASK_SERVICE, "Shutdown", self.id_only(), Duration::from_secs(10)).await;
        self.log.line("run", Color::White, "Shutdown sent");
        if let Some(pid) = self.shim_pid
            && !wait_for_exit(pid, Duration::from_secs(15)).await
        {
            self.log.line("run", Color::Yellow, "shim still running; running its delete action");
            let config = &self.config;
            let mut delete = tokio::process::Command::new(&config.shim);
            delete
                .args(["-namespace", &config.namespace, "-address", GRPC_ADDRESS, "-id", &config.id])
                .args(["-bundle", &config.bundle().to_string_lossy(), "delete"])
                .current_dir(config.bundle())
                .env("TTRPC_ADDRESS", &self.events_path);
            sys::no_window(delete.as_std_mut());
            let _ = tokio::time::timeout(Duration::from_secs(30), delete.status()).await;
        }
        let _ = std::fs::remove_file(running_path(&self.config.work));
        self.log.line("run", Color::White, "shim exited; done");
    }
}

/// The shim's "start" action, exactly as containerd does it. Returns the shim's ttrpc address and,
/// until Connect reports it, the long-lived shim's pid (the launcher's child).
/// Where a running box records its shim address, id and namespace: `<work>\state\running.json`.
pub fn running_path(work: &Path) -> PathBuf {
    work.join("state").join("running.json")
}

/// The running box's (address, id, namespace), if it is running.
pub fn running(work: &Path) -> Option<(String, String, String)> {
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(running_path(work)).ok()?).ok()?;
    let pid = v["pid"].as_u64()? as u32;
    // A crashed owner leaves the file behind; its shim died with it (the leash)
    if !sys::process_exists(pid) {
        return None;
    }
    Some((v["address"].as_str()?.to_owned(), v["id"].as_str()?.to_owned(), v["namespace"].as_str()?.to_owned()))
}

/// A shim that was started.
struct Shim {
    address: String,
    /// Where it serves its log, if it says: not where containerd expects it, when its process is confined
    log: Option<String>,
    pid: Option<u32>,
}

/// Starts the shim, with the variables `told` besides containerd's.
async fn launch_shim(config: &Config, events_path: &str, told: Vec<(&str, String)>, log: &Log) -> Result<(Shim, sys::Leash)> {
    let exe = std::env::current_exe()?.to_string_lossy().into_owned();
    let state = config.work.join("state").to_string_lossy().into_owned();
    let mut args: Vec<&str> = Vec::new();
    if config.debug {
        args.push("-debug");
    }
    args.extend(["-namespace", &config.namespace, "-address", GRPC_ADDRESS, "-publish-binary", &exe, "-id", &config.id, "start"]);
    let libexec = config.shim.parent().context("shim path has no folder")?;
    let path = std::env::var_os("PATH").unwrap_or_default();
    // Its own libraries first. A folder that can't be in a PATH only costs the shim that
    let path = std::env::join_paths([libexec.to_owned(), libexec.join("lib")].into_iter().chain(std::env::split_paths(&path))).unwrap_or(path);
    // Same fields sbx's containerd sends (decoded from a captured launch)
    let start_options = Pb::new()
        .str(1, &config.id)
        .str(2, &config.namespace)
        .str(4, "2.3.5+unknown")
        .str(5, events_path)
        .str(6, GRPC_ADDRESS)
        .str(7, &exe)
        .str(9, &state)
        .into_vec();

    let shim_name = config.shim.file_name().unwrap_or_default().to_string_lossy();
    log.line("run", Color::White, &format!("> {shim_name} {}", args.join(" ")));
    let clock = Instant::now();
    let mut leash = sys::Leash::new().context("preparing to start the shim")?;
    let mut launcher = tokio::process::Command::new(&config.shim);
    launcher
        .args(&args)
        .current_dir(config.bundle())
        .env_remove("GOMAXPROCS")
        .env_remove(PIPE_VAR)
        .env_remove(CONTAINER_VAR)
        .envs(told)
        .env("TTRPC_ADDRESS", events_path)
        .env("GRPC_ADDRESS", GRPC_ADDRESS)
        .env("NAMESPACE", &config.namespace)
        .env("MAX_SHIM_VERSION", "2")
        .env("PATH", path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    leash.prepare(launcher.as_std_mut());
    let mut launcher = launcher
        .spawn()
        .with_context(|| format!("starting {}", config.shim.display()))?;
    let launcher_pid = launcher.id().unwrap_or(0);
    let mut input = launcher.stdin.take().context("launcher has no stdin")?;
    input.write_all(&start_options).await?;
    drop(input);
    let output = tokio::time::timeout(Duration::from_secs(30), launcher.wait_with_output())
        .await
        .context("shim start timed out")??;
    if !output.status.success() {
        bail!("shim start failed ({}): {}", output.status, String::from_utf8_lossy(&output.stderr));
    }
    let (mut shim, protocol) = parse_bootstrap(&output.stdout)?;
    log.line(
        "run",
        Color::White,
        &format!("launcher pid {launcher_pid} exited in {} ms; shim serving {protocol} on {}", clock.elapsed().as_millis(), shim.address),
    );
    shim.pid = shim.pid.or_else(|| sys::find_child(launcher_pid, &shim_name));
    // The shim (and the VM inside it) must not outlive us if we're killed or our window is closed
    let who = shim.pid.map_or_else(|| "the shim".to_owned(), |pid| format!("shim pid {pid}"));
    match leash.hold(shim.pid) {
        Ok(()) => log.line("run", Color::Gray, &format!("{who} will end with this process")),
        Err(e) => log.line("run", Color::Yellow, &format!("couldn't tie {who} to this process ({e}); it may outlive us")),
    }
    Ok((shim, leash))
}

/// The shim's reply to "start": protobuf (version, address, protocol), or JSON in older shims and ours, which adds its pid
/// and where its log is. Returns the protocol too.
fn parse_bootstrap(data: &[u8]) -> Result<(Shim, String)> {
    let text = String::from_utf8_lossy(data);
    let text = text.trim();
    if text.starts_with('{') {
        let j: serde_json::Value = serde_json::from_str(text)?;
        let address = j["address"].as_str().context("bootstrap has no address")?;
        let pid = j["pid"].as_u64().and_then(|p| p.try_into().ok());
        let shim = Shim { address: address.to_owned(), log: j["log"].as_str().map(str::to_owned), pid };
        return Ok((shim, j["protocol"].as_str().unwrap_or("ttrpc").to_owned()));
    }
    let fields = pb::parse(data)?;
    let address = fields.str(2);
    if address.is_empty() {
        bail!("shim start printed no address: {text}");
    }
    Ok((Shim { address, log: None, pid: None }, fields.str(3)))
}

async fn wait_for_exit(pid: u32, limit: Duration) -> bool {
    let clock = Instant::now();
    while sys::process_exists(pid) {
        if clock.elapsed() > limit {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boxes_of_the_same_name_in_two_data_folders_share_no_pipe() {
        let (a, b) = (elpis_testdir::temp_dir("home-a").join("mybox"), elpis_testdir::temp_dir("home-b").join("mybox"));
        let pipes = |work: &Path| Config::new(work, "mybox", "mybox").in_own_namespace().pipes();
        for work in [&a, &b] {
            std::fs::create_dir(work).unwrap();
        }
        assert!(pipes(&a).iter().all(|p| !pipes(&b).contains(p)), "{:?}", pipes(&a));
        // The one that clears up after a box finds them however it writes the box's folder
        assert_eq!(pipes(&a), pipes(&a.join("..").join("mybox")));
        // Removing one box leaves the other's alone
        let container = |work: &Path| Config::new(work, "mybox", "mybox").in_own_namespace().container();
        let (ours, theirs) = (pipe::address(&pipes(&a)[0], &container(&a)).unwrap(), pipe::address(&pipes(&b)[0], &container(&b)).unwrap());
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let _running = pipe::listen(&pipes(&b)[0], &container(&b)).unwrap();
            assert_ne!(ours, theirs);
            remove_traces(&a);
            pipe::connect(&theirs, Duration::ZERO).await.expect("the other box's pipe is gone");
        });
    }
}
