//! Networking for a standalone elpis VM: a host TCP/IP stack on the shim's NIC socket.
//!
//! The NIC contract (as both sbx's shim and elpis-shim provide it): a `mode=unixgram` NIC is an AF_UNIX **stream**
//! socket (we listen, the shim dials) carrying `[u32 big-endian length][raw Ethernet frame]`, no
//! virtio-net header. The guest is 172.17.0.1/31, gateway 172.17.0.0; we are the gateway.
//!
//! We run [`smoltcp`] as the gateway. It answers ARP and ICMP itself. For TCP we NAT: each guest
//! connection to any destination is accepted (smoltcp `any_ip`) by a listening socket bound to that
//! destination, and bridged to a real Windows TCP socket, subject to policy and counted per host.
//!
//! When the policy's default is `ask`, a connection no rule covers is held: we drop the guest's SYN without
//! answering, the guest retransmits it (after 1, 3, 7… s), and once someone allows or denies the host the
//! next retransmission is handled normally. Waiting hosts are listed in [`NetStats::waiting`] and in
//! `<work>\state\approvals.json`, for the TUI and CLI.
//!
//! Published ports go the other way: a Windows listener accepts, and the stack dials the guest from the
//! gateway address with a smoltcp socket, then bridges the two the same way (`sbx run -p`).

use crate::log::{Color, Log};
use crate::dnsmap::{self, DnsMap};
use crate::eventbus::{Destination, ElpisEvent, EventBus};
use crate::policy::{Action, Decision, Policy};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    EthernetAddress, EthernetFrame, EthernetProtocol, HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Address,
    Ipv4Packet, TcpPacket, UdpPacket,
};
use socket2::{Domain, SockAddr, Socket, Type};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, SyncSender, TryRecvError, TrySendError, channel, sync_channel};
use std::sync::{Arc, Mutex, Weak};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const GUEST_IP: &str = "172.17.0.1/31";
const GATEWAY_IP: &str = "172.17.0.0";
const GATEWAY_V4: Ipv4Address = Ipv4Address::new(172, 17, 0, 0);
const GUEST_V4: Ipv4Address = Ipv4Address::new(172, 17, 0, 1);
const MTU: usize = 1500;
/// How many packets each connection may send the guest before we look at what the guest has sent
const PACKETS_PER_TURN: usize = 64;
const FLOW_BUF: usize = 256 * 1024;
/// An unanswered approval request is dropped after this; the guest's connection has usually given up by then
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);

// Per-box ceilings, so a runaway or hostile guest can't take the host's memory, threads or sockets with it.
/// Concurrent TCP connections (each has two 256 KiB buffers and two threads); `ELPIS_MAX_CONNECTIONS` overrides
const MAX_CONNECTIONS: usize = 256;
/// Guest UDP destinations relayed at once (each has 128 KiB of buffers), and Windows sockets per destination
const MAX_UDP_RELAYS: usize = 64;
const MAX_UDP_PEERS: usize = 32;
/// Hosts waiting for an answer, and distinct destinations kept in the activity list
const MAX_APPROVALS: usize = 32;
const MAX_TRACKED_HOSTS: usize = 2048;
/// Guest-to-host chunks queued per connection; past this the guest's TCP window closes and it slows down
const UPLOAD_QUEUE: usize = 16;
/// Host-to-guest bytes queued per connection; past this the real socket isn't read until the guest takes some
pub(crate) const DOWNLOAD_QUEUE: usize = 1 << 20;
/// A connection or UDP destination with no traffic for this long is closed
const TCP_IDLE: Duration = Duration::from_secs(30 * 60);
const UDP_IDLE: Duration = Duration::from_secs(120);

fn max_connections() -> usize {
    static MAX: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *MAX.get_or_init(|| std::env::var("ELPIS_MAX_CONNECTIONS").ok().and_then(|v| v.parse().ok()).filter(|n| *n > 0).unwrap_or(MAX_CONNECTIONS))
}

/// Per-destination traffic, shared with the UI. Key is "name:port" when DNS told us the name, else
/// "ip:port"; UDP keys end in "/udp".
#[derive(Default)]
pub struct NetStats {
    pub hosts: Mutex<BTreeMap<String, HostStat>>,
    /// IPv4 address -> every name the guest recently looked up for it, learned from DNS answers passing through us
    pub names: Mutex<DnsMap>,
    /// Hosts waiting for an allow/deny answer, by the host a rule would name (no port)
    approvals: Mutex<BTreeMap<String, Approval>>,
    /// Where the waiting list is mirrored for other processes (`<work>\state\approvals.json`)
    approvals_path: Option<PathBuf>,
    /// Every decision is also an event, for programs ([`crate::eventbus`])
    events: Arc<EventBus>,
}

/// A connection held until someone answers for its host.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Approval {
    /// What a rule for it would say: the name the guest looked up, or the IP
    pub host: String,
    pub ports: std::collections::BTreeSet<u16>,
    pub first_seen: String,
    /// SYNs held so far (the guest retries)
    pub attempts: u64,
    #[serde(skip)]
    since: Option<Instant>,
    /// Answered "not now": refuse the connection that's waiting, then forget it
    #[serde(skip)]
    dismissed: bool,
}

#[derive(Default, Clone)]
pub struct HostStat {
    /// Connections (TCP) or new peers (UDP) that were allowed
    pub conns: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    /// Attempts the policy refused
    pub blocked: u64,
    pub last_seen: String,
    pub last_action: Option<Action>,
    /// The rule pattern behind the last decision; None means the default applied
    pub rule: Option<String>,
}

impl NetStats {
    fn on_open(&self, host: &str, decision: &Decision) {
        let mut h = self.hosts.lock().unwrap();
        let e = slot(&mut h, host);
        match decision.action {
            Action::Allow => e.conns += 1,
            Action::Deny => e.blocked += 1,
            Action::Ask => {}
        }
        e.last_seen = crate::sys::local_time();
        e.last_action = Some(decision.action);
        e.rule = decision.rule.clone();
        drop(h);
        let destination = Destination { host: host.to_owned(), rule: decision.rule.clone() };
        self.events.emit(match decision.action {
            Action::Allow => ElpisEvent::NetworkAllowed { destination },
            Action::Deny => ElpisEvent::NetworkBlocked { destination },
            Action::Ask => ElpisEvent::NetworkAsked { destination },
        });
    }

    /// Hosts waiting for an answer, oldest first.
    pub fn waiting(&self) -> Vec<Approval> {
        let mut list: Vec<Approval> = self.approvals.lock().unwrap().values().filter(|a| !a.dismissed).cloned().collect();
        list.sort_by_key(|a| a.since);
        list
    }

    /// "Not now": refuse the waiting connection for `host` (it can ask again later).
    pub fn dismiss(&self, host: &str) {
        if let Some(a) = self.approvals.lock().unwrap().get_mut(host) {
            a.dismissed = true;
        }
        self.save_approvals();
    }

    /// Whether `host` can't be added to the waiting list because [`MAX_APPROVALS`] others are on it.
    fn approvals_full(&self, host: &str) -> bool {
        let mut map = self.approvals.lock().unwrap();
        map.retain(|_, a| a.since.is_some_and(|t| t.elapsed() < APPROVAL_TIMEOUT));
        map.len() >= MAX_APPROVALS && !map.contains_key(host)
    }

    /// Hold a connection for `host`; true the first time it asks.
    fn ask(&self, host: &str, port: u16) -> bool {
        let new = {
            let mut map = self.approvals.lock().unwrap();
            map.retain(|_, a| a.since.is_some_and(|t| t.elapsed() < APPROVAL_TIMEOUT));
            let entry = map.entry(host.to_owned()).or_insert_with(|| Approval {
                host: host.to_owned(),
                ports: Default::default(),
                first_seen: crate::sys::local_time(),
                attempts: 0,
                since: Some(Instant::now()),
                dismissed: false,
            });
            entry.attempts += 1;
            entry.ports.insert(port) && entry.attempts == 1
        };
        self.save_approvals();
        new
    }

    /// Whether `host` was answered "not now" (and forget it, so it can ask again).
    fn take_dismissed(&self, host: &str) -> bool {
        let mut map = self.approvals.lock().unwrap();
        let dismissed = map.get(host).is_some_and(|a| a.dismissed);
        if dismissed {
            map.remove(host);
        }
        dismissed
    }

    /// The host was decided by a rule or grant: it no longer waits.
    fn resolved(&self, host: &str) {
        if self.approvals.lock().unwrap().remove(host).is_some() {
            self.save_approvals();
        }
    }

    fn save_approvals(&self) {
        if let Some(path) = &self.approvals_path {
            let _ = std::fs::write(path, serde_json::to_string_pretty(&self.waiting()).unwrap_or_default());
        }
    }

    /// Hits for a host (allowed + blocked), for "how often did this host come up".
    pub fn hits(stat: &HostStat) -> u64 {
        stat.conns + stat.blocked
    }

    /// Every name the guest recently resolved to this address, newest first (an address can serve many).
    fn names_of(&self, dst: &SocketAddr) -> Vec<String> {
        match dst.ip() {
            IpAddr::V4(ip) => self.names.lock().unwrap().names(ip),
            IpAddr::V6(_) => Vec::new(),
        }
    }
    fn on_bytes(&self, host: &str, up: u64, down: u64) {
        let mut h = self.hosts.lock().unwrap();
        let e = slot(&mut h, host);
        e.bytes_up += up;
        e.bytes_down += down;
    }

    /// "name:port" with the name the guest most recently resolved to this address, else "ip:port".
    fn label(&self, dst: &SocketAddr) -> String {
        match self.names_of(dst).first() {
            Some(name) if !crate::policy::is_private(dst.ip()) || dst.ip() == IpAddr::V4(Ipv4Addr::from(GATEWAY_V4.octets())) => format!("{name}:{}", dst.port()),
            _ => dst.to_string(),
        }
    }
}

/// The activity entry for `host`; past [`MAX_TRACKED_HOSTS`] new destinations share one "(other)" entry.
fn slot<'a>(hosts: &'a mut BTreeMap<String, HostStat>, host: &str) -> &'a mut HostStat {
    let key = if hosts.contains_key(host) || hosts.len() < MAX_TRACKED_HOSTS { host } else { "(other destinations)" };
    hosts.entry(key.to_owned()).or_default()
}

pub struct NetProbe {
    socket_path: PathBuf,
    stopped: Arc<AtomicBool>,
    stats: Arc<NetStats>,
    policy: Arc<Policy>,
    /// Connections accepted on published ports, handed to the stack thread
    inbound: Sender<Inbound>,
    ports: Mutex<Vec<PublishedPort>>,
    log: Log,
}

/// A connection from Windows to a published port, waiting to be dialed into the guest.
struct Inbound {
    stream: TcpStream,
    guest_port: u16,
    label: String,
}

/// A port published from the box to Windows: `host` (e.g. 127.0.0.1:8080) forwards to the box's `guest_port`.
pub struct PublishedPort {
    pub host: SocketAddr,
    pub guest_port: u16,
    stop: Arc<AtomicBool>,
}

impl Drop for PublishedPort {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the blocking accept so the listener thread sees the flag and lets go of the port
        let wake = if self.host.ip().is_unspecified() { SocketAddr::from(([127, 0, 0, 1], self.host.port())) } else { self.host };
        let _ = TcpStream::connect_timeout(&wake, Duration::from_millis(200));
    }
}

impl NetProbe {
    /// Forward Windows `host` (`127.0.0.1:8080`; `0.0.0.0:8080` for the whole LAN) to the box's `guest_port`.
    pub fn publish(&self, host: SocketAddr, guest_port: u16) -> Result<()> {
        let mut ports = self.ports.lock().unwrap();
        if ports.iter().any(|p| p.host.port() == host.port()) {
            anyhow::bail!("port {} is already published", host.port());
        }
        let listener = TcpListener::bind(host).with_context(|| format!("listening on {host} (is something else using it?)"))?;
        let host = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, stop2, log) = (self.inbound.clone(), stop.clone(), self.log.clone());
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                if stop2.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = conn else { continue };
                let label = format!("published {}→{guest_port}", host.port());
                let peer = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
                log.line("net", Color::Cyan, &format!("TCP in {peer} → {host} → box :{guest_port}"));
                if tx.send(Inbound { stream, guest_port, label }).is_err() {
                    break;
                }
            }
        });
        self.log.line("net", Color::Cyan, &format!("published {host} → box :{guest_port}"));
        ports.push(PublishedPort { host, guest_port, stop });
        Ok(())
    }

    /// Stop forwarding Windows port `host_port`. Connections already open stay up.
    pub fn unpublish(&self, host_port: u16) -> bool {
        let mut ports = self.ports.lock().unwrap();
        let before = ports.len();
        ports.retain(|p| p.host.port() != host_port);
        let removed = ports.len() != before;
        if removed {
            self.log.line("net", Color::Cyan, &format!("unpublished port {host_port}"));
        }
        removed
    }

    /// (Windows address, box port) for each published port.
    pub fn published(&self) -> Vec<(SocketAddr, u16)> {
        self.ports.lock().unwrap().iter().map(|p| (p.host, p.guest_port)).collect()
    }

    /// Live per-destination traffic, for a dashboard.
    pub fn stats(&self) -> Arc<NetStats> {
        self.stats.clone()
    }

    /// The VM's egress policy; changes apply to new connections immediately.
    pub fn policy(&self) -> Arc<Policy> {
        self.policy.clone()
    }
}

/// `proxy`: the credential proxy for this box, which takes over HTTPS flows to its injection domains.
pub fn probe(config_path: &Path, work: &Path, log: &Log, proxy: Option<Arc<crate::credproxy::CredProxy>>, events: Arc<EventBus>) -> Result<NetProbe> {
    let socket_path = crate::sys::socket_path(work, "net.sock")?;
    let id = net_id();
    // Three distinct MACs: the VM's virtio NIC (network.mac == ctr.network.vmmac, the "host link" the
    // shim looks up), the container's interface on the VM's internal bridge (ctr.network.mac), and our
    // gateway. Sharing one MAC between NIC and container makes the bridge swallow replies.
    let nic_mac = random_mac(0x02);
    let ctr_mac = random_mac(0x06);
    let gw_mac = random_mac(0x0a);
    inject_annotations(config_path, &socket_path, &id, &nic_mac, &ctr_mac)?;

    let _ = std::fs::remove_file(&socket_path);
    let listener = Socket::new(Domain::UNIX, Type::STREAM, None).context("creating an AF_UNIX stream socket")?;
    listener.bind(&SockAddr::unix(&socket_path)?).with_context(|| format!("binding {}", socket_path.display()))?;
    listener.listen(4)?;
    log.line("net", Color::Blue, &format!("gateway {GATEWAY_IP} up on {} (guest {GUEST_IP})", socket_path.display()));

    let stopped = Arc::new(AtomicBool::new(false));
    let approvals_path = work.join("state").join("approvals.json");
    let _ = std::fs::remove_file(&approvals_path);
    let stats = Arc::new(NetStats { approvals_path: Some(approvals_path), events, ..Default::default() });
    let policy = Policy::load(work);
    let snapshot = policy.snapshot();
    log.line("net", Color::Blue, &format!("policy: default {}, {} rule(s) from {}", snapshot.default, snapshot.rules.len(), Policy::path_for(work).display()));
    if let Some(fault) = policy.fault() {
        log.line("net", Color::Red, &format!("policy file unusable ({fault}): every connection is denied until it is fixed"));
    } else if !Policy::path_for(work).exists() {
        log.line("net", Color::Yellow, &format!("no policy file: every connection is denied. Allow some with `elpis policy --work {} default allow` (or `ask`)", work.display()));
    }
    let (stop, stats2, gw, log2, policy2) = (stopped.clone(), stats.clone(), gw_mac_bytes(&gw_mac), log.clone(), policy.clone());
    let (inbound_tx, inbound_rx) = channel::<Inbound>();
    std::thread::spawn(move || {
        let conn = match listener.accept() {
            Ok((conn, _)) => conn,
            Err(e) => {
                if !stop.load(Ordering::SeqCst) {
                    log2.line("net", Color::Red, &format!("accept failed: {e}"));
                }
                return;
            }
        };
        log2.line("net", Color::Green, "shim connected; gateway online");
        if let Err(e) = run_stack(conn, gw, &stop, &stats2, &policy2, &inbound_rx, &log2, proxy.as_ref()) {
            log2.line("net", Color::Red, &format!("stack stopped: {e:#}"));
        }
    });

    Ok(NetProbe { socket_path, stopped, stats, policy, inbound: inbound_tx, ports: Mutex::new(Vec::new()), log: log.clone() })
}

impl Drop for NetProbe {
    fn drop(&mut self) {
        self.ports.lock().unwrap().clear();
        self.stopped.store(true, Ordering::SeqCst);
        let _ = std::fs::remove_file(&self.socket_path);
        if let (Ok(s), Ok(a)) = (Socket::new(Domain::UNIX, Type::STREAM, None), SockAddr::unix(&self.socket_path)) {
            let _ = s.connect(&a);
        }
    }
}

/// One active TCP connection: a smoltcp socket (guest side) bridged to a worker owning the real socket.
struct Flow {
    handle: SocketHandle,
    host: String,
    link: Link,
    pending: Vec<u8>, // bytes pulled from the worker that didn't fit in one smoltcp send
    half_closed: bool,
    /// Denied by policy: the listener exists only to answer the SYN with a reset
    blocked: bool,
    /// Last time data moved either way, and how long without any closes the flow (None for published ports)
    last_active: Instant,
    idle: Option<Duration>,
}

#[allow(clippy::too_many_arguments)]
fn run_stack(
    conn: Socket,
    gw_mac: [u8; 6],
    stop: &AtomicBool,
    stats: &Arc<NetStats>,
    policy: &Arc<Policy>,
    inbound: &Receiver<Inbound>,
    log: &Log,
    proxy: Option<&Arc<crate::credproxy::CredProxy>>,
) -> Result<()> {
    let reader = conn.try_clone().context("cloning the NIC socket")?;
    let (rx_tx, rx_rx) = channel::<Vec<u8>>();
    let (tx_tx, tx_rx) = channel::<Vec<u8>>();
    let rstop = Arc::new(AtomicBool::new(false));
    let (rstop2, rlog) = (rstop.clone(), log.clone());
    let reader_handle = std::thread::spawn(move || deframe(reader, &rx_tx, &rstop2, &rlog));

    let mut device = FramedDevice { inbox: VecDeque::new(), tx: tx_tx };
    let mut iface = interface(gw_mac, GATEWAY_V4, &mut device);
    // any_ip only accepts a packet for a foreign address when a route to it goes via one of our own
    // addresses, so route everything via ourselves: that is what makes us a NAT gateway.
    iface.set_any_ip(true);
    let _ = iface.routes_mut().add_default_ipv4_route(GATEWAY_V4);
    let mut sockets = SocketSet::new(Vec::new());
    let mut flows: HashMap<FlowKey, Flow> = HashMap::new();
    let connections = Connections::default();
    let mut relays: HashMap<UdpKey, UdpRelay> = HashMap::new();
    let dns_upstream = host_dns();
    log.line("net", Color::Blue, &format!("DNS at {GATEWAY_IP}:53 forwards to {dns_upstream}"));
    let mut conn_w = conn;
    let mut next_port: u16 = 49152;

    while !stop.load(Ordering::SeqCst) {
        // Connections to published ports: dial the guest from the gateway
        while let Ok(conn) = inbound.try_recv() {
            next_port = if next_port >= 65000 { 49152 } else { next_port + 1 };
            dial_guest(conn, next_port, &mut iface, &mut sockets, &mut flows, &connections, stats, log);
        }

        // Ingest frames; a new TCP SYN or UDP destination opens a NAT flow before smoltcp sees the frame.
        while let Ok(frame) = rx_rx.try_recv() {
            debug_frame(log, "<-rx", &frame);
            if let Some((key, dst)) = new_tcp_syn(&frame, &flows) {
                if open_flow(key, dst, &mut sockets, &mut flows, &connections, stats, policy, log, proxy) == Opened::Held {
                    continue; // unanswered: drop the SYN, the guest will retry it
                }
            } else if let Some((key, upstream)) = new_udp(&frame, &relays, dns_upstream) {
                open_udp(key, upstream, &mut sockets, &mut relays, stats, policy, log);
            }
            device.inbox.push_back(frame);
        }

        iface.poll(now(), &mut device, &mut sockets);
        service_flows(&mut sockets, &mut flows, stats);
        service_udp(&mut sockets, &mut relays, stats);

        match send_to_guest(&mut iface, &mut device, &mut sockets, &tx_rx, &mut conn_w, log) {
            Ok(Sent::All) => std::thread::sleep(Duration::from_millis(1)),
            Ok(Sent::Some) => {}
            Err(_) => stop.store(true, Ordering::SeqCst),
        }
    }

    rstop.store(true, Ordering::SeqCst);
    let _ = conn_w.shutdown(Shutdown::Both);
    let _ = reader_handle.join();
    log.line("net", Color::Blue, "gateway offline");
    Ok(())
}

fn interface(mac: [u8; 6], ip: Ipv4Address, device: &mut FramedDevice) -> Interface {
    let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
    config.random_seed = seed() as u64;
    let mut iface = Interface::new(config, device, now());
    iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::Ipv4(ip), 31));
    });
    iface
}

#[derive(Debug, PartialEq)]
enum Sent {
    All,
    /// There may be more, but the guest's own frames have waited long enough
    Some,
}

/// Sends the guest the frames made so far and what the sockets have for it. smoltcp sends one packet per socket each time
/// it is asked, so asking once a turn of the loop would hold a download to a packet per millisecond.
fn send_to_guest(iface: &mut Interface, device: &mut FramedDevice, sockets: &mut SocketSet, frames: &Receiver<Vec<u8>>, nic: &mut impl Write, log: &Log) -> std::io::Result<Sent> {
    let mut out = Vec::new();
    for _ in 0..PACKETS_PER_TURN {
        let more = iface.poll_egress(now(), device, sockets) == PollResult::SocketStateChanged;
        out.clear();
        while let Ok(mut frame) = frames.try_recv() {
            debug_frame(log, "tx->", &frame);
            // Pad to Ethernet's 60-byte minimum (without FCS); short frames may be dropped on the NIC path
            if frame.len() < 60 {
                frame.resize(60, 0);
            }
            out.extend_from_slice(&(frame.len() as u32).to_be_bytes());
            out.extend_from_slice(&frame);
        }
        nic.write_all(&out)?;
        if !more {
            return Ok(Sent::All);
        }
    }
    Ok(Sent::Some)
}

type FlowKey = (Ipv4Address, u16, Ipv4Address, u16); // src, sport, dst, dport

/// If the frame is a fresh TCP SYN (no ACK) for a flow we don't know, return its key and destination.
fn new_tcp_syn(frame: &[u8], flows: &HashMap<FlowKey, Flow>) -> Option<(FlowKey, SocketAddr)> {
    let eth = EthernetFrame::new_checked(frame).ok()?;
    if eth.ethertype() != EthernetProtocol::Ipv4 {
        return None;
    }
    let ip = Ipv4Packet::new_checked(eth.payload()).ok()?;
    if ip.next_header() != IpProtocol::Tcp {
        return None;
    }
    let (src, dst) = (ip.src_addr(), ip.dst_addr());
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    if !tcp.syn() || tcp.ack() {
        return None;
    }
    let key = (src, tcp.src_port(), dst, tcp.dst_port());
    if flows.contains_key(&key) {
        return None;
    }
    let dst_addr = SocketAddr::from((std::net::Ipv4Addr::from(dst.octets()), tcp.dst_port()));
    Some((key, dst_addr))
}

#[derive(PartialEq)]
enum Opened {
    Flow,
    /// Waiting for approval: no listener, and the SYN is dropped
    Held,
}

/// Create the smoltcp listener for a new flow and, if policy allows, spawn the worker that owns the real
/// socket. A denied flow still gets a listener, but only so it can answer the SYN with a reset: the guest
/// sees "connection refused" at once instead of waiting for a timeout. An unanswered `ask` holds it.
#[allow(clippy::too_many_arguments)]
fn open_flow(
    key: FlowKey,
    dst: SocketAddr,
    sockets: &mut SocketSet,
    flows: &mut HashMap<FlowKey, Flow>,
    connections: &Connections,
    stats: &Arc<NetStats>,
    policy: &Policy,
    log: &Log,
    proxy: Option<&Arc<crate::credproxy::CredProxy>>,
) -> Opened {
    // Blocked flows are reaped within a poll or two, so a pile of them means a SYN flood: drop, don't answer
    let limit = max_connections();
    if flows.len() >= limit * 4 {
        return Opened::Held;
    }
    let host = stats.label(&dst);
    let names = stats.names_of(&dst);
    let (mut decision, rule_host) = policy.decide_any(&names, dst.ip(), dst.port());
    if decision.action == Action::Ask {
        if stats.take_dismissed(&rule_host) {
            decision = Decision { action: Action::Deny, rule: Some("not now".into()) };
        } else if stats.approvals_full(&rule_host) {
            decision = Decision { action: Action::Deny, rule: Some(format!("{MAX_APPROVALS} approvals are already waiting")) };
        } else {
            if stats.ask(&rule_host, dst.port()) {
                stats.on_open(&host, &decision);
                log.line("net", Color::Magenta, &format!("TCP {host} waits for approval (no rule covers {rule_host})"));
            }
            return Opened::Held;
        }
    } else {
        stats.resolved(&rule_host);
    }
    if decision.action == Action::Allow && connections.open() >= limit {
        decision = Decision { action: Action::Deny, rule: Some(format!("connection limit ({limit}); ELPIS_MAX_CONNECTIONS changes it")) };
    }
    stats.on_open(&host, &decision);
    let blocked = decision.action == Action::Deny;
    let why = decision.rule.as_deref().map_or_else(|| "default".to_owned(), |r| format!("rule {r}"));
    if blocked {
        log.line("net", Color::Yellow, &format!("TCP blocked {host} ({why})"));
    } else {
        log.line("net", Color::Green, &format!("TCP open {host} ({why})"));
    }

    let buf = if blocked { 64 } else { FLOW_BUF };
    let mut socket = tcp::Socket::new(tcp::SocketBuffer::new(vec![0u8; buf]), tcp::SocketBuffer::new(vec![0u8; buf]));
    // any_ip lets us listen on the destination address even though it isn't ours
    if socket.listen((IpAddress::Ipv4(key.2), key.3)).is_err() {
        return Opened::Flow;
    }
    let handle = sockets.add(socket);

    // The gateway address stands for the Windows host (host.docker.internal), like Docker's convention
    let real = if key.2 == GATEWAY_V4 { SocketAddr::from(([127, 0, 0, 1], dst.port())) } else { dst };
    let (link, guest) = if blocked { Connections::default() } else { connections.clone() }.link();
    if !blocked {
        let (wlog, whost) = (log.clone(), host.clone());
        // HTTPS to an address the box looked up under names we add a credential for: the proxy takes the flow, and
        // goes by which of them the box then asks for (the address may be shared)
        let intercept = proxy
            .filter(|_| dst.port() == 443 && !crate::policy::is_private(dst.ip()))
            .map(|p| (p.clone(), names.iter().filter(|name| p.intercepts(name)).cloned().collect::<Vec<_>>()))
            .filter(|(_, names)| !names.is_empty());
        match intercept {
            Some((p, names)) => {
                log.line("proxy", Color::Cyan, &format!("TCP {host} through the credential proxy"));
                std::thread::spawn(move || p.intercept(real, names, guest, wlog));
            }
            None => {
                std::thread::spawn(move || worker(real, guest, whost, wlog));
            }
        }
    }
    flows.insert(
        key,
        Flow {
            handle,
            host,
            link,
            pending: Vec::new(),
            half_closed: false,
            blocked,
            last_active: Instant::now(),
            idle: Some(TCP_IDLE),
        },
    );
    Opened::Flow
}

/// Open a connection from the gateway to the guest for a published port, bridged to the accepted stream.
#[allow(clippy::too_many_arguments)]
fn dial_guest(
    conn: Inbound,
    local_port: u16,
    iface: &mut Interface,
    sockets: &mut SocketSet,
    flows: &mut HashMap<FlowKey, Flow>,
    connections: &Connections,
    stats: &Arc<NetStats>,
    log: &Log,
) {
    let mut socket = tcp::Socket::new(tcp::SocketBuffer::new(vec![0u8; FLOW_BUF]), tcp::SocketBuffer::new(vec![0u8; FLOW_BUF]));
    let remote = (IpAddress::Ipv4(GUEST_V4), conn.guest_port);
    if let Err(e) = socket.connect(iface.context(), remote, (IpAddress::Ipv4(GATEWAY_V4), local_port)) {
        log.line("net", Color::Yellow, &format!("{}: can't dial the box: {e}", conn.label));
        return;
    }
    let handle = sockets.add(socket);
    stats.on_open(&conn.label, &Decision { action: Action::Allow, rule: Some("published port".into()) });
    let (link, guest) = connections.link();
    std::thread::spawn(move || bridge(conn.stream, guest));
    flows.insert(
        (GATEWAY_V4, local_port, GUEST_V4, conn.guest_port),
        Flow {
            handle,
            host: conn.label,
            link,
            pending: Vec::new(),
            half_closed: false,
            blocked: false,
            last_active: Instant::now(),
            idle: None, // someone on Windows opened it on purpose (an SSH session can sit quiet)
        },
    );
}

/// Move data between each flow's smoltcp socket and its worker, and reap finished flows.
fn service_flows(sockets: &mut SocketSet, flows: &mut HashMap<FlowKey, Flow>, stats: &Arc<NetStats>) {
    let mut remove = Vec::new();
    for (key, flow) in flows.iter_mut() {
        let socket = sockets.get_mut::<tcp::Socket>(flow.handle);

        if flow.blocked {
            // The listener has taken the SYN; reset the connection and let it be reaped
            if !matches!(socket.state(), tcp::State::Listen) {
                socket.abort();
            }
            if matches!(socket.state(), tcp::State::Closed) {
                remove.push(*key);
            }
            continue;
        }

        // guest -> real. If the worker's queue is full the data stays in the socket, the TCP window closes and the
        // guest slows down, instead of the host buffering whatever it is sent.
        if socket.can_recv() {
            let mut up = 0u64;
            let _ = socket.recv(|buf| {
                if buf.is_empty() {
                    return (0, ());
                }
                let Some(to_real) = &flow.link.to_real else { return (buf.len(), ()) };
                match to_real.try_send(buf.to_vec()) {
                    Ok(()) => {
                        up = buf.len() as u64;
                        (buf.len(), ())
                    }
                    Err(TrySendError::Full(_)) => (0, ()),
                    Err(TrySendError::Disconnected(_)) => (buf.len(), ()), // the worker is gone; the flow is reaped
                }
            });
            if up > 0 {
                stats.on_bytes(&flow.host, up, 0);
                flow.last_active = Instant::now();
            }
        }

        // The guest has finished sending, and all of it is on its way: the real side may be waiting to hear that
        if matches!(socket.state(), tcp::State::CloseWait | tcp::State::Closing | tcp::State::LastAck | tcp::State::TimeWait) && !socket.can_recv() {
            flow.link.to_real = None;
        }

        // real -> guest (flush any leftover first, then pull more)
        if !flow.pending.is_empty() && socket.can_send()
            && let Ok(sent) = socket.send_slice(&flow.pending) {
                flow.pending.drain(..sent);
            }
        while flow.pending.is_empty() && socket.can_send() {
            match flow.link.from_real.try_recv() {
                Ok(data) => {
                    flow.link.queued.fetch_sub(data.len(), Ordering::SeqCst); // the worker counted it before sending it
                    flow.last_active = Instant::now();
                    let sent = socket.send_slice(&data).unwrap_or(0);
                    stats.on_bytes(&flow.host, 0, data.len() as u64);
                    if sent < data.len() {
                        flow.pending.extend_from_slice(&data[sent..]);
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    flow.half_closed = true;
                    break;
                }
            }
        }

        // close our send side once the real peer is done and everything is flushed
        if flow.link.done.load(Ordering::SeqCst) && flow.pending.is_empty() && flow.half_closed && socket.may_send() {
            socket.close();
        }
        if flow.idle.is_some_and(|limit| flow.last_active.elapsed() > limit) && !matches!(socket.state(), tcp::State::Closed) {
            socket.abort(); // quiet for too long: reset it and let it be reaped
        }
        if matches!(socket.state(), tcp::State::Closed) {
            remove.push(*key);
        }
    }
    for key in remove {
        if let Some(flow) = flows.remove(&key) {
            sockets.remove(flow.handle); // dropping the channels ends the worker
        }
    }
}

/// How long a connection the box has dropped may take to deliver what the box sent before.
const LINGER: Duration = Duration::from_secs(10);

/// The box's end of a connection, for the worker that owns the real one.
pub struct Guest {
    /// What the box sends. Disconnected when there will be no more, though the box may still be waiting for an answer:
    /// see [`Guest::gone`]
    pub from: Receiver<Vec<u8>>,
    pub to: Sender<Vec<u8>>,
    /// Bytes sent `to` the box that the stack hasn't taken yet: count them before sending, and hold back over [`DOWNLOAD_QUEUE`]
    pub queued: Arc<AtomicUsize>,
    /// Set by the worker when nothing more will come from the real side
    pub done: Arc<AtomicBool>,
    flow: Weak<()>,
    counted: Arc<Counted>,
}

impl Guest {
    /// Whether the connection is gone from the stack, so that nothing sent to the box arrives.
    pub fn gone(&self) -> bool {
        self.flow.strong_count() == 0
    }
}

/// The stack's side of a [`Guest`].
pub(crate) struct Link {
    /// None once the box has finished sending
    pub to_real: Option<SyncSender<Vec<u8>>>,
    pub from_real: Receiver<Vec<u8>>,
    pub queued: Arc<AtomicUsize>,
    pub done: Arc<AtomicBool>,
    _flow: Arc<()>,
    _counted: Arc<Counted>,
}

/// The box's connections, each counted until both its [`Link`] and its [`Guest`] are gone: one the box has reset is out of
/// the stack at once, but its worker and the real socket can stay a while, and a box could pile those up.
#[derive(Clone, Default)]
pub(crate) struct Connections(Arc<AtomicUsize>);

struct Counted(Arc<AtomicUsize>);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Connections {
    fn open(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }

    pub fn link(&self) -> (Link, Guest) {
        self.0.fetch_add(1, Ordering::SeqCst);
        let counted = Arc::new(Counted(self.0.clone()));
        let (to_real, from) = sync_channel(UPLOAD_QUEUE);
        let (to, from_real) = channel();
        let (queued, done, flow) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)), Arc::new(()));
        let guest = Guest { from, to, queued: queued.clone(), done: done.clone(), flow: Arc::downgrade(&flow), counted: counted.clone() };
        (Link { to_real: Some(to_real), from_real, queued, done, _flow: flow, _counted: counted }, guest)
    }
}

/// Owns the real TCP socket of a connection the box opened.
fn worker(dst: SocketAddr, guest: Guest, host: String, log: Log) {
    match TcpStream::connect_timeout(&dst, Duration::from_secs(10)) {
        Ok(stream) => bridge(stream, guest),
        Err(e) => {
            log.line("net", Color::Yellow, &format!("TCP {host}: connect failed: {e}"));
            guest.done.store(true, Ordering::SeqCst);
        }
    }
}

/// Pumps bytes between a real TCP stream and the box until both sides are done. A thread for each direction, so that
/// neither waits for the other: data goes on the moment it is there.
pub(crate) fn bridge(stream: TcpStream, guest: Guest) {
    bridge_for(stream, guest, LINGER);
}

fn bridge_for(mut stream: TcpStream, guest: Guest, linger: Duration) {
    let _ = stream.set_nodelay(true); // the box's own stack has already decided what to send together
    let _ = stream.set_read_timeout(Some(Duration::from_secs(1))); // only to notice that the box is gone
    let Guest { from, to, queued, done, flow, counted: _counted } = guest;
    let sender = stream.try_clone().and_then(|mut stream| {
        std::thread::Builder::new().name("net-up".into()).spawn(move || {
            while let Ok(data) = from.recv() {
                if stream.write_all(&data).is_err() {
                    let _ = stream.shutdown(Shutdown::Both); // ends the read below too
                    return;
                }
            }
            let _ = stream.shutdown(Shutdown::Write);
        })
    });
    let Ok(sender) = sender else { return done.store(true, Ordering::SeqCst) };

    let mut gone_since: Option<Instant> = None;
    let mut given_up = || flow.strong_count() == 0 && gone_since.get_or_insert_with(Instant::now).elapsed() > linger;
    let mut buf = [0u8; 32 * 1024];
    let ended = loop {
        if given_up() {
            break false;
        }
        // Not while the guest hasn't taken what's already queued: a guest that doesn't read must not make the host
        // buffer an endless download
        if queued.load(Ordering::SeqCst) >= DOWNLOAD_QUEUE {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        match stream.read(&mut buf) {
            Ok(0) => break true,
            Ok(n) => {
                queued.fetch_add(n, Ordering::SeqCst);
                if to.send(buf[..n].to_vec()).is_err() {
                    break false;
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) => {}
            Err(_) => break false,
        }
    };
    drop(to);
    done.store(true, Ordering::SeqCst);
    // The real peer may have finished sending and still be reading
    while ended && !sender.is_finished() && !given_up() {
        std::thread::sleep(Duration::from_millis(100));
    }
    // Ends a write to a peer that never reads; again, in case that write was only just starting. The connection counts for
    // as long as it has a thread
    crate::sys::end_connection(&stream);
    while !sender.is_finished() {
        std::thread::sleep(Duration::from_millis(100));
        crate::sys::end_connection(&stream);
    }
}

// ---- UDP NAT and DNS ----

type UdpKey = (Ipv4Address, u16); // dst, dport as the guest addressed it

/// One guest-facing UDP endpoint (a smoltcp socket bound to dst:dport via any_ip), with a real Windows
/// socket per guest peer. DNS to the gateway is the same thing with the host's resolver as upstream.
struct UdpRelay {
    handle: SocketHandle,
    upstream: SocketAddr,
    host: String,
    dns: bool,
    peers: HashMap<IpEndpoint, Peer>,
    /// Last datagram either way; a destination quiet for [`UDP_IDLE`] with no live peers is closed
    last_active: Instant,
    replies_tx: Sender<(IpEndpoint, Vec<u8>)>,
    replies_rx: Receiver<(IpEndpoint, Vec<u8>)>,
}

/// A real Windows UDP socket for one guest peer, and whether its reader thread is still running (it gives up
/// after a minute of silence, and a peer whose reader is gone must be made again, not reused).
struct Peer {
    sock: Arc<UdpSocket>,
    alive: Arc<AtomicBool>,
}

/// A UDP datagram for a destination we don't relay yet: return its key and the real upstream.
fn new_udp(frame: &[u8], relays: &HashMap<UdpKey, UdpRelay>, dns_upstream: SocketAddr) -> Option<(UdpKey, SocketAddr)> {
    let eth = EthernetFrame::new_checked(frame).ok()?;
    if eth.ethertype() != EthernetProtocol::Ipv4 {
        return None;
    }
    let ip = Ipv4Packet::new_checked(eth.payload()).ok()?;
    if ip.next_header() != IpProtocol::Udp {
        return None;
    }
    let dst = ip.dst_addr();
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    let key = (dst, udp.dst_port());
    if relays.contains_key(&key) || dst.is_multicast() || dst.is_broadcast() {
        return None;
    }
    if dst == GATEWAY_V4 {
        // Only DNS is served at the gateway itself
        return (udp.dst_port() == 53).then_some((key, dns_upstream));
    }
    Some((key, SocketAddr::from((Ipv4Addr::from(dst.octets()), udp.dst_port()))))
}

#[allow(clippy::too_many_arguments)]
fn open_udp(
    key: UdpKey,
    upstream: SocketAddr,
    sockets: &mut SocketSet,
    relays: &mut HashMap<UdpKey, UdpRelay>,
    stats: &Arc<NetStats>,
    policy: &Policy,
    log: &Log,
) {
    // DNS at the gateway is always served: blocking names is done on the connections that follow
    let dns = key.0 == GATEWAY_V4 && key.1 == 53;
    let host = if dns { format!("dns ({upstream})") } else { format!("{}/udp", stats.label(&upstream)) };
    if !dns {
        let (mut decision, _) = policy.decide_any(&stats.names_of(&upstream), upstream.ip(), upstream.port());
        if decision.action == Action::Allow && relays.values().filter(|r| !r.dns).count() >= MAX_UDP_RELAYS {
            decision = Decision { action: Action::Deny, rule: Some(format!("UDP destination limit ({MAX_UDP_RELAYS})")) };
        }
        stats.on_open(&host, &decision);
        // UDP has no handshake to hold, so an unanswered "ask" is a "no" for now
        if decision.action != Action::Allow {
            log.line("net", Color::Yellow, &format!("UDP blocked {host}"));
            return;
        }
    }
    let mut socket = udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0u8; 64 * 1024]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0u8; 64 * 1024]),
    );
    if socket.bind((IpAddress::Ipv4(key.0), key.1)).is_err() {
        return;
    }
    let handle = sockets.add(socket);
    if !dns {
        log.line("net", Color::Green, &format!("UDP open {host}"));
    }
    let (replies_tx, replies_rx) = channel();
    relays.insert(key, UdpRelay { handle, upstream, host, dns, peers: HashMap::new(), last_active: Instant::now(), replies_tx, replies_rx });
}

fn service_udp(sockets: &mut SocketSet, relays: &mut HashMap<UdpKey, UdpRelay>, stats: &Arc<NetStats>) {
    for relay in relays.values_mut() {
        relay.peers.retain(|_, p| p.alive.load(Ordering::SeqCst));
        let socket = sockets.get_mut::<udp::Socket>(relay.handle);
        let mut local_answers = Vec::new();
        // guest -> real
        while let Ok((data, meta)) = socket.recv() {
            let guest = meta.endpoint;
            if relay.dns
                && let Some(answer) = local_dns(data, stats)
            {
                local_answers.push((guest, answer));
                continue;
            }
            if !relay.peers.contains_key(&guest)
                && relay.peers.len() < MAX_UDP_PEERS
                && let Some(peer) = spawn_udp_peer(relay.upstream, guest, relay.replies_tx.clone())
            {
                relay.peers.insert(guest, peer);
            }
            if let Some(peer) = relay.peers.get(&guest)
                && peer.sock.send(data).is_ok()
            {
                relay.last_active = Instant::now();
                if !relay.dns {
                    stats.on_bytes(&relay.host, data.len() as u64, 0);
                }
            }
        }
        for (guest, answer) in local_answers {
            let _ = socket.send_slice(&answer, guest);
        }
        // real -> guest
        while socket.can_send() {
            let Ok((guest, data)) = relay.replies_rx.try_recv() else { break };
            relay.last_active = Instant::now();
            if relay.dns {
                learn_names(&data, stats);
            } else {
                stats.on_bytes(&relay.host, 0, data.len() as u64);
            }
            let _ = socket.send_slice(&data, guest);
        }
    }
    // Destinations that went quiet with no live peers: close them, so a port scan from the box can't leave
    // hundreds of buffers behind
    let quiet: Vec<UdpKey> = relays.iter().filter(|(_, r)| !r.dns && r.peers.is_empty() && r.last_active.elapsed() > UDP_IDLE).map(|(k, _)| *k).collect();
    for key in quiet {
        if let Some(relay) = relays.remove(&key) {
            sockets.remove(relay.handle);
        }
    }
}

/// A real Windows UDP socket for one guest peer; its replies come back tagged with that peer.
fn spawn_udp_peer(upstream: SocketAddr, guest: IpEndpoint, replies: Sender<(IpEndpoint, Vec<u8>)>) -> Option<Peer> {
    let sock = UdpSocket::bind(("0.0.0.0", 0)).ok()?;
    sock.connect(upstream).ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
    let sock = Arc::new(sock);
    let reader = sock.clone();
    let alive = Arc::new(AtomicBool::new(true));
    let flag = alive.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 65536];
        let mut idle = 0;
        while idle < 60 {
            match reader.recv(&mut buf) {
                Ok(n) => {
                    idle = 0;
                    if replies.send((guest, buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(_) => idle += 1, // timeout tick; give up after a minute of silence
            }
        }
        flag.store(false, Ordering::SeqCst);
    });
    Some(Peer { sock, alive })
}

/// Answers `host.docker.internal` / `gateway.docker.internal` ourselves with the gateway address (which
/// the NAT maps to the Windows host's loopback). Anything else returns None and is forwarded upstream.
fn local_dns(query: &[u8], stats: &NetStats) -> Option<Vec<u8>> {
    if query.len() < 12 || query[2] & 0x80 != 0 {
        return None; // not a query
    }
    let (name, qend) = dnsmap::dns_name(query, 12)?;
    let lname = name.to_lowercase();
    if lname != "host.docker.internal" && lname != "gateway.docker.internal" {
        return None;
    }
    let qtype = u16::from_be_bytes([*query.get(qend)?, *query.get(qend + 1)?]);
    let question = query.get(12..qend + 4)?;
    let answer_a = qtype == 1;
    let mut resp = Vec::with_capacity(64);
    resp.extend_from_slice(&query[0..2]); // id
    resp.extend_from_slice(&[0x81, 0x80]); // response, recursion desired + available, NOERROR
    resp.extend_from_slice(&[0, 1, 0, u8::from(answer_a), 0, 0, 0, 0]); // 1 question, 0/1 answer
    resp.extend_from_slice(question);
    if answer_a {
        resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]); // name ptr, A, IN, ttl 60, len 4
        resp.extend_from_slice(&GATEWAY_V4.octets());
        stats.names.lock().unwrap().learn(Ipv4Addr::from(GATEWAY_V4.octets()), &lname, 60);
    }
    Some(resp)
}

/// Remember the addresses a DNS response gives for the guest's question, so later connections can be matched
/// to the names it looked up (see [`dnsmap`] for what is kept and why).
fn learn_names(msg: &[u8], stats: &NetStats) {
    if let Some((name, found)) = dnsmap::answers(msg) {
        let mut names = stats.names.lock().unwrap();
        for (ip, ttl) in found {
            names.learn(ip, &name, ttl);
        }
    }
}

/// The host's first configured DNS server (ELPIS_DNS overrides; 1.1.1.1 if none is found).
fn host_dns() -> SocketAddr {
    if let Some(ip) = std::env::var("ELPIS_DNS").ok().and_then(|v| v.parse::<IpAddr>().ok()) {
        return (ip, 53).into();
    }
    (crate::sys::dns_server().unwrap_or(Ipv4Addr::new(1, 1, 1, 1).into()), 53).into()
}

/// With ELPIS_NET_DEBUG set, log IPv4/ARP frames in both directions (hex for ARP).
fn debug_frame(log: &Log, dir: &str, f: &[u8]) {
    if std::env::var_os("ELPIS_NET_DEBUG").is_none() || f.len() < 14 {
        return;
    }
    let et = u16::from_be_bytes([f[12], f[13]]);
    if et == 0x86dd {
        return; // IPv6 chatter (MLD, router solicitation) is noise here
    }
    let mac = |o: usize| f[o..o + 6].iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":");
    let mut line = format!("{dir} {} > {} et=0x{et:04x} len={}", mac(6), mac(0), f.len());
    if et == 0x0806 {
        let hex: Vec<String> = f.iter().take(42).map(|b| format!("{b:02x}")).collect();
        line.push_str(&format!(" arp=[{}]", hex.join(" ")));
    } else if et == 0x0800 && f.len() >= 34 {
        line.push_str(&format!(" ip {}.{}.{}.{} > {}.{}.{}.{} proto={}", f[26], f[27], f[28], f[29], f[30], f[31], f[32], f[33], f[23]));
    }
    log.line("net", Color::DarkCyan, &line);
}

// ---- deframing + smoltcp device over the framed stream ----

fn deframe(mut sock: Socket, out: &Sender<Vec<u8>>, stop: &AtomicBool, _log: &Log) {
    let mut hdr = [0u8; 4];
    while !stop.load(Ordering::SeqCst) {
        if read_exact(&mut sock, &mut hdr).is_err() {
            break;
        }
        let len = u32::from_be_bytes(hdr) as usize;
        if len == 0 || len > 65535 {
            break;
        }
        let mut frame = vec![0u8; len];
        if read_exact(&mut sock, &mut frame).is_err() || out.send(frame).is_err() {
            break;
        }
    }
}

fn read_exact(sock: &mut Socket, buf: &mut [u8]) -> std::io::Result<()> {
    let mut got = 0;
    while got < buf.len() {
        match sock.read(&mut buf[got..]) {
            Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

struct FramedDevice {
    inbox: VecDeque<Vec<u8>>,
    tx: Sender<Vec<u8>>,
}

impl Device for FramedDevice {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _t: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.inbox.pop_front().map(|buffer| (RxToken { buffer }, TxToken { tx: &self.tx }))
    }

    fn transmit(&mut self, _t: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TxToken { tx: &self.tx })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = MTU;
        caps
    }
}

struct RxToken {
    buffer: Vec<u8>,
}
impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.buffer)
    }
}

struct TxToken<'a> {
    tx: &'a Sender<Vec<u8>>,
}
impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buffer = vec![0u8; len];
        let result = f(&mut buffer);
        let _ = self.tx.send(buffer);
        result
    }
}

// ---- annotations and helpers ----

/// Drop NIC annotations a previous `--net` run left in the spec; without our socket serving them, Sailor
/// waits on the dead socket and the guest gets a NIC that goes nowhere.
pub fn remove_annotations(config_path: &Path) -> Result<()> {
    let mut spec: Value = serde_json::from_str(&std::fs::read_to_string(config_path)?)?;
    let Some(annotations) = spec["annotations"].as_object_mut() else { return Ok(()) };
    let before = annotations.len();
    annotations.retain(|k, _| {
        !k.starts_with("io.containerd.nerdbox.network.") && !k.starts_with("io.containerd.nerdbox.ctr.network.") && k != "io.containerd.nerdbox.ctr.dns"
    });
    if annotations.len() != before {
        std::fs::write(config_path, serde_json::to_string_pretty(&spec)?)?;
    }
    Ok(())
}

fn inject_annotations(config_path: &Path, socket: &Path, id: &str, nic_mac: &str, ctr_mac: &str) -> Result<()> {
    let mut spec: Value = serde_json::from_str(&std::fs::read_to_string(config_path)?)?;
    let annotations = spec["annotations"].as_object_mut().context("spec has no annotations")?;
    annotations.retain(|k, _| !k.starts_with("io.containerd.nerdbox.network.") && !k.starts_with("io.containerd.nerdbox.ctr.network."));
    let socket = std::path::absolute(socket)?.to_string_lossy().into_owned();
    annotations.insert(
        format!("io.containerd.nerdbox.network.{id}"),
        json!(format!("socket={socket},mode=unixgram,vnet_hdr=false,mac={nic_mac}")),
    );
    annotations.insert(
        format!("io.containerd.nerdbox.ctr.network.{id}"),
        json!(format!("vmmac={nic_mac},mac={ctr_mac},addr={GUEST_IP},gw={GATEWAY_IP}")),
    );
    // The shim writes this annotation into the guest's /etc/resolv.conf verbatim
    annotations.insert("io.containerd.nerdbox.ctr.dns".into(), json!(format!("nameserver {GATEWAY_IP}\n")));
    std::fs::write(config_path, serde_json::to_string_pretty(&spec)?)?;
    Ok(())
}

fn now() -> SmolInstant {
    SmolInstant::from_micros(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as i64)
}

fn seed() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() ^ u128::from(std::process::id())
}

fn net_id() -> String {
    let mut x = seed();
    (0..64)
        .map(|_| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            char::from_digit(((x >> 60) & 0xf) as u32, 16).unwrap()
        })
        .collect()
}

fn random_mac(first: u8) -> String {
    let mut x = seed().wrapping_add(u128::from(first) << 40);
    let mut octet = || {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (x >> 56) as u8
    };
    format!("{first:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", octet(), octet(), octet(), octet(), octet())
}

fn gw_mac_bytes(mac: &str) -> [u8; 6] {
    let mut out = [0u8; 6];
    for (i, part) in mac.split(':').take(6).enumerate() {
        out[i] = u8::from_str_radix(part, 16).unwrap_or(0);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One end of a cable: an interface, and the frames it sent.
    struct End {
        iface: Interface,
        device: FramedDevice,
        sent: Receiver<Vec<u8>>,
        sockets: SocketSet<'static>,
        tcp: SocketHandle,
    }

    fn end(mac: u8, ip: Ipv4Address) -> End {
        let (tx, sent) = channel();
        let mut device = FramedDevice { inbox: VecDeque::new(), tx };
        let iface = interface([2, 0, 0, 0, 0, mac], ip, &mut device);
        let mut sockets = SocketSet::new(Vec::new());
        let tcp = sockets.add(tcp::Socket::new(tcp::SocketBuffer::new(vec![0; FLOW_BUF]), tcp::SocketBuffer::new(vec![0; FLOW_BUF])));
        End { iface, device, sent, sockets, tcp }
    }

    /// The frames in what was written to the NIC.
    fn frames(mut wire: &[u8]) -> Vec<Vec<u8>> {
        let mut found = Vec::new();
        while let Some((len, rest)) = wire.split_first_chunk::<4>() {
            let (frame, rest) = rest.split_at(u32::from_be_bytes(*len) as usize);
            found.push(frame.to_vec());
            wire = rest;
        }
        found
    }

    /// A connection from the box, by its stack's side, to what `real` does with the other end.
    fn bridged<T: Send + 'static>(linger: Duration, real: impl FnOnce(TcpStream) -> T + Send + 'static) -> (Link, std::thread::JoinHandle<T>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let real = std::thread::spawn(move || real(listener.accept().unwrap().0));
        let (link, guest) = Connections::default().link();
        (link, real, std::thread::spawn(move || bridge_for(stream, guest, linger)))
    }

    #[test]
    fn what_the_box_sends_goes_on_at_once() {
        let (link, real, bridge) = bridged(LINGER, |mut s| {
            let mut b = [0; 1];
            while s.read(&mut b).unwrap() == 1 {
                s.write_all(&b).unwrap();
            }
        });
        let start = Instant::now();
        for n in 0..40 {
            link.to_real.as_ref().unwrap().send(vec![n]).unwrap();
            assert_eq!(link.from_real.recv_timeout(Duration::from_secs(5)).unwrap(), [n]);
        }
        assert!(start.elapsed() < Duration::from_millis(800), "40 round trips took {:?}", start.elapsed()); // was up to 50 ms each
        drop(link);
        real.join().unwrap();
        bridge.join().unwrap();
    }

    #[test]
    fn either_side_may_finish_first_and_go_on_receiving() {
        let (link, real, bridge) = bridged(LINGER, |mut s| {
            s.write_all(b"all I have to say").unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).unwrap();
            got.len()
        });
        assert_eq!(link.from_real.iter().flatten().collect::<Vec<_>>(), b"all I have to say");
        for _ in 0..100 {
            link.to_real.as_ref().unwrap().send(vec![1; 10_000]).unwrap(); // after the real side finished
        }
        drop(link.to_real);
        assert_eq!(real.join().unwrap(), 1_000_000);
        bridge.join().unwrap();
    }

    #[test]
    fn a_dropped_connection_ends_its_worker_even_if_the_real_side_never_does() {
        let (over_tx, over) = channel::<()>();
        // Doesn't read, write or close until told
        let (link, real, bridge) = bridged(Duration::from_millis(300), move |s| { let _ = over.recv(); drop(s); });
        let mut sent = 0;
        while link.to_real.as_ref().unwrap().try_send(vec![0; 1 << 20]).is_ok() || sent < 32 {
            sent += 1; // until it is stuck writing
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!bridge.is_finished());
        drop(link);
        let start = Instant::now();
        while !bridge.is_finished() {
            assert!(start.elapsed() < Duration::from_secs(5), "the worker is still there");
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(over_tx);
        real.join().unwrap();
    }

    #[test]
    fn connections_the_box_has_dropped_count_until_their_threads_end() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        // Keeps each connection open until told
        let (over_tx, over) = channel::<()>();
        let real = std::thread::spawn(move || {
            let held: Vec<_> = (0..max_connections()).map(|_| listener.accept().unwrap().0).collect();
            let _ = over.recv();
            drop(held);
        });
        let policy = Policy::initialize(&elpis_testdir::temp_dir("dropped"), crate::policy::NetProfile::Locked).unwrap();
        policy.add(&format!("host.docker.internal:{port}"), Action::Allow).unwrap();
        let (connections, stats, log) = (Connections::default(), Arc::new(NetStats::default()), Log::new(|_| {}));
        let mut guest_port = 1000;
        // As when the box resets a connection as soon as it has it
        let mut opens = || {
            guest_port += 1;
            let (mut sockets, mut flows) = (SocketSet::new(Vec::new()), HashMap::new());
            open_flow((GUEST_V4, guest_port, GATEWAY_V4, port), (Ipv4Addr::from(GATEWAY_V4.octets()), port).into(), &mut sockets, &mut flows, &connections, &stats, &policy, &log, None);
            !flows.values().next().unwrap().blocked
        };
        assert_eq!((0..2 * max_connections()).filter(|_| opens()).count(), max_connections());
        drop(over_tx);
        real.join().unwrap();
        let start = Instant::now();
        while connections.open() > 0 {
            assert!(start.elapsed() < Duration::from_secs(20), "{} still count", connections.open());
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(opens(), "there is room again");
    }

    #[test]
    fn a_box_that_has_finished_sending_still_gets_its_answer() {
        let (mut us, mut guest) = (end(1, GATEWAY_V4), end(2, GUEST_V4));
        us.sockets.get_mut::<tcp::Socket>(us.tcp).listen(80).unwrap();
        guest.sockets.get_mut::<tcp::Socket>(guest.tcp).connect(guest.iface.context(), (IpAddress::Ipv4(GATEWAY_V4), 80), (IpAddress::Ipv4(GUEST_V4), 40000)).unwrap();
        let (link, real) = Connections::default().link();
        let flow = Flow { handle: us.tcp, host: "real".into(), link, pending: Vec::new(), half_closed: false, blocked: false, last_active: Instant::now(), idle: Some(TCP_IDLE) };
        let mut flows = HashMap::from([((GUEST_V4, 40000, GATEWAY_V4, 80), flow)]);
        let stats = Arc::new(NetStats::default());

        let (mut asked, mut answered, mut request, mut answer) = (false, false, Vec::new(), Vec::new());
        let mut real = Some(real);
        let start = Instant::now();
        while !flows.is_empty() && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(1)); // acknowledgements wait a little
            us.device.inbox.extend(guest.sent.try_iter());
            us.iface.poll(now(), &mut us.device, &mut us.sockets);
            service_flows(&mut us.sockets, &mut flows, &stats);
            us.iface.poll(now(), &mut us.device, &mut us.sockets);
            guest.device.inbox.extend(us.sent.try_iter());
            guest.iface.poll(now(), &mut guest.device, &mut guest.sockets);

            let socket = guest.sockets.get_mut::<tcp::Socket>(guest.tcp);
            if socket.can_send() && !asked {
                socket.send_slice(b"question").unwrap();
                socket.close();
                asked = true;
            }
            if socket.can_recv() {
                socket.recv(|b| { answer.extend_from_slice(b); (b.len(), ()) }).unwrap();
            }
            // The real side answers only once it has it all
            if let Some(r) = &real {
                loop {
                    match r.from.try_recv() {
                        Ok(data) => request.extend(data),
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => {
                            assert!(!r.gone(), "the box is waiting for the answer");
                            r.queued.fetch_add(6, Ordering::SeqCst);
                            r.to.send(b"answer".to_vec()).unwrap();
                            r.done.store(true, Ordering::SeqCst);
                            answered = true;
                            break;
                        }
                    }
                }
            }
            if answered {
                real = None;
            }
        }
        assert_eq!((request.as_slice(), answer.as_slice()), (&b"question"[..], &b"answer"[..]));
        assert!(flows.is_empty(), "both are done, so the connection is");
    }

    #[test]
    fn a_connection_sends_all_it_may_in_a_turn_and_the_data_arrives_whole() {
        let (mut us, mut guest, log) = (end(1, GATEWAY_V4), end(2, GUEST_V4), Log::new(|_| {}));
        guest.sockets.get_mut::<tcp::Socket>(guest.tcp).listen(8000).unwrap();
        us.sockets.get_mut::<tcp::Socket>(us.tcp).connect(us.iface.context(), (IpAddress::Ipv4(GUEST_V4), 8000), (IpAddress::Ipv4(GATEWAY_V4), 50000)).unwrap();

        let data: Vec<u8> = (0..1_000_000u32).map(|i| (i / 7) as u8).collect();
        let (mut offered, mut got, mut most, mut turns) = (0, Vec::new(), 0, 0);
        while got.len() < data.len() {
            turns += 1;
            assert!(turns < 200, "{} bytes in {turns} turns", got.len());
            us.device.inbox.extend(guest.sent.try_iter());
            us.iface.poll(now(), &mut us.device, &mut us.sockets);
            let socket = us.sockets.get_mut::<tcp::Socket>(us.tcp);
            if socket.can_send() {
                offered += socket.send_slice(&data[offered..]).unwrap();
            }
            let mut wire = Vec::new();
            send_to_guest(&mut us.iface, &mut us.device, &mut us.sockets, &us.sent, &mut wire, &log).unwrap();
            let sent = frames(&wire);
            assert!(sent.iter().all(|f| f.len() >= 60));
            assert!(sent.len() <= PACKETS_PER_TURN + 4, "the guest gets its turn: {}", sent.len());
            most = most.max(sent.len());
            guest.device.inbox.extend(sent);
            guest.iface.poll(now(), &mut guest.device, &mut guest.sockets);
            let socket = guest.sockets.get_mut::<tcp::Socket>(guest.tcp);
            while socket.can_recv() {
                socket.recv(|b| { got.extend_from_slice(b); (b.len(), ()) }).unwrap();
            }
        }
        assert!(got == data);
        assert!(most > 20, "at most {most} packets a turn");
    }
}
