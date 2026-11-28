//! Structured events about a box: what happened, when, to which box.
//!
//! The log (`log.rs`) is text for people. This is the same story as data, for programs: the TUI and GUI, scripts
//! (`elpis-run events`), monitoring, or an orchestrator driving many boxes. The process that runs a box owns an
//! [`EventBus`]; it hands events to in-process subscribers and appends each one as a line of JSON to
//! `<box>\state\events.jsonl`, which any other process can read ([`read_log`]).
//!
//! Emitting never blocks and never grows without bound: a subscriber that falls behind loses events (and is told
//! how many), and the file is rotated at [`MAX_LOG_BYTES`]. Events carry destinations, service names and states,
//! never secrets, request contents or credentials.

use crate::lifecycle::BoxState;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A box is identified by its name: the folder it lives in under the data folder.
pub type BoxId = String;

/// Events a subscriber can fall behind by before the oldest are dropped.
const SUBSCRIBER_QUEUE: usize = 1024;
/// Recent events kept for late subscribers.
const RECENT: usize = 256;
/// `events.jsonl` is moved to `events.jsonl.1` (replacing the previous one) when it grows past this.
pub const MAX_LOG_BYTES: u64 = 4 << 20;

/// Where a connection was headed and what decided it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Destination {
    /// "name:port" when the box looked the name up through our DNS, else "ip:port"; UDP ends in "/udp"
    pub host: String,
    /// The rule that decided it (a pattern), or None when the policy default did
    pub rule: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ElpisEvent {
    /// The box was made, from `source` (a kit, image, template, copy or Capsule)
    BoxCreated { source: String },
    /// The box moved between lifecycle states ([`BoxState`]); `reason` is set for failures and recoveries
    StateChanged { from: BoxState, to: BoxState, reason: Option<String> },
    /// The VM booted and the container exists; `boot_ms` is how long that took
    VmStarted { boot_ms: u64 },
    /// The container's init process is running
    AgentStarted,
    /// A connection the policy let through
    NetworkAllowed { destination: Destination },
    /// A connection the policy refused
    NetworkBlocked { destination: Destination },
    /// A connection waiting for someone to allow or deny its host (policy default `ask`)
    NetworkAsked { destination: Destination },
    /// The credential proxy added `service`'s key to a connection to `host`
    CredentialUsed { service: String, host: String },
    /// The container's init process exited with `status`
    BoxExited { status: u64 },
}

/// An event with its place in the box's story.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// 1, 2, 3... per bus (restarts when the box's owner restarts)
    pub seq: u64,
    /// Milliseconds since the Unix epoch
    pub at_ms: u64,
    pub box_id: BoxId,
    #[serde(flatten)]
    pub event: ElpisEvent,
}

struct Sub {
    tx: SyncSender<Arc<Event>>,
    dropped: Arc<AtomicU64>,
}

#[derive(Default)]
struct Inner {
    seq: u64,
    subs: Vec<Sub>,
    recent: VecDeque<Arc<Event>>,
    file: Option<(File, u64)>,
}

/// Where a box's events go. One per running box, shared (`Arc`) by everything that reports about it.
#[derive(Default)]
pub struct EventBus {
    box_id: BoxId,
    path: Option<PathBuf>,
    inner: Mutex<Inner>,
}

/// A live view of a bus. Events that arrive while it isn't being read, past a queue of [`SUBSCRIBER_QUEUE`], are
/// dropped rather than held; [`Subscription::dropped`] counts them.
pub struct Subscription {
    rx: Receiver<Arc<Event>>,
    dropped: Arc<AtomicU64>,
}

impl Subscription {
    pub fn try_recv(&self) -> Option<Arc<Event>> {
        self.rx.try_recv().ok()
    }

    /// Waits up to `timeout` for the next event; None on timeout or when the bus is gone.
    pub fn recv_timeout(&self, timeout: Duration) -> Option<Arc<Event>> {
        self.rx.recv_timeout(timeout).ok()
    }

    /// Events lost because this subscriber was too slow, since it subscribed.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::SeqCst)
    }
}

impl EventBus {
    /// A bus that only serves subscribers in this process.
    pub fn new(box_id: impl Into<BoxId>) -> EventBus {
        EventBus { box_id: box_id.into(), path: None, inner: Mutex::default() }
    }

    /// A bus that also appends to `<work>\state\events.jsonl`.
    pub fn for_box(work: &Path) -> EventBus {
        let name = work.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        EventBus { box_id: name, path: Some(log_path(work)), inner: Mutex::default() }
    }

    pub fn box_id(&self) -> &str {
        &self.box_id
    }

    pub fn emit(&self, event: ElpisEvent) {
        let at_ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
        let mut inner = self.inner.lock().unwrap();
        inner.seq += 1;
        let event = Arc::new(Event { seq: inner.seq, at_ms, box_id: self.box_id.clone(), event });
        if inner.recent.len() >= RECENT {
            inner.recent.pop_front();
        }
        inner.recent.push_back(event.clone());
        inner.subs.retain(|s| match s.tx.try_send(event.clone()) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                s.dropped.fetch_add(1, Ordering::SeqCst);
                true
            }
            Err(TrySendError::Disconnected(_)) => false,
        });
        if let Some(path) = &self.path {
            append(&mut inner.file, path, &event);
        }
    }

    /// Events from now on.
    pub fn subscribe(&self) -> Subscription {
        let (tx, rx) = sync_channel(SUBSCRIBER_QUEUE);
        let dropped = Arc::new(AtomicU64::new(0));
        self.inner.lock().unwrap().subs.push(Sub { tx, dropped: dropped.clone() });
        Subscription { rx, dropped }
    }

    /// The most recent events (up to 256), oldest first, for a subscriber that joined late.
    pub fn recent(&self) -> Vec<Arc<Event>> {
        self.inner.lock().unwrap().recent.iter().cloned().collect()
    }
}

/// Where a box's events are written for other processes.
pub fn log_path(work: &Path) -> PathBuf {
    work.join("state").join("events.jsonl")
}

/// Appends one line, opening (and rotating) the file as needed. Events are best-effort: a full disk or a locked
/// file loses the line, never the box.
fn append(file: &mut Option<(File, u64)>, path: &Path, event: &Event) {
    let Ok(mut line) = serde_json::to_string(event) else { return };
    line.push('\n');
    let full = |size: u64| size > 0 && size + line.len() as u64 > MAX_LOG_BYTES;
    if file.as_ref().is_some_and(|(_, size)| full(*size)) {
        *file = None;
        rotate(path);
    }
    if file.is_none() {
        *file = open(path);
        if file.as_ref().is_some_and(|(_, size)| full(*size)) {
            *file = None; // left over from an earlier run
            rotate(path);
            *file = open(path);
        }
    }
    if let Some((f, size)) = file {
        if f.write_all(line.as_bytes()).is_ok() {
            *size += line.len() as u64;
        } else {
            *file = None; // reopen next time
        }
    }
}

fn open(path: &Path) -> Option<(File, u64)> {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let f = std::fs::OpenOptions::new().create(true).append(true).open(path).ok()?;
    let size = f.metadata().map_or(0, |m| m.len());
    Some((f, size))
}

fn rotate(path: &Path) {
    let _ = std::fs::rename(path, path.with_extension("jsonl.1"));
}

/// The events recorded for a box, oldest first (the last `limit`). Lines that don't parse (a write cut short,
/// a newer version's event) are skipped.
pub fn read_log(work: &Path, limit: usize) -> Vec<Event> {
    let mut events: Vec<Event> = Vec::new();
    for path in [log_path(work).with_extension("jsonl.1"), log_path(work)] {
        if let Ok(text) = std::fs::read_to_string(&path) {
            events.extend(text.lines().filter_map(|l| serde_json::from_str(l).ok()));
        }
    }
    let skip = events.len().saturating_sub(limit);
    events.drain(..skip);
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dest(host: &str) -> Destination {
        Destination { host: host.into(), rule: Some("**.example.com".into()) }
    }

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("elpis-events-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("state")).unwrap();
        dir
    }

    #[test]
    fn subscribers_see_events_in_order_with_the_box_id() {
        let bus = EventBus::new("mybox");
        let sub = bus.subscribe();
        bus.emit(ElpisEvent::AgentStarted);
        bus.emit(ElpisEvent::NetworkAllowed { destination: dest("api.example.com:443") });
        let (a, b) = (sub.try_recv().unwrap(), sub.try_recv().unwrap());
        assert_eq!((a.seq, b.seq, a.box_id.as_str()), (1, 2, "mybox"));
        assert_eq!(a.event, ElpisEvent::AgentStarted);
        assert!(sub.try_recv().is_none());
        // a late subscriber gets the recent history from the bus, and only new events from the subscription
        assert_eq!(bus.recent().len(), 2);
        assert!(bus.subscribe().try_recv().is_none());
    }

    #[test]
    fn a_slow_subscriber_loses_events_instead_of_stalling_or_growing() {
        let bus = EventBus::new("mybox");
        let slow = bus.subscribe();
        let fast = bus.subscribe();
        for _ in 0..SUBSCRIBER_QUEUE + 50 {
            bus.emit(ElpisEvent::AgentStarted);
            while fast.try_recv().is_some() {}
        }
        assert_eq!(slow.dropped(), 50);
        assert_eq!(fast.dropped(), 0);
        assert_eq!(bus.recent().len(), RECENT);
        drop(slow);
        bus.emit(ElpisEvent::AgentStarted); // a dropped subscriber is forgotten, not an error
        assert_eq!(bus.inner.lock().unwrap().subs.len(), 1);
    }

    #[test]
    fn events_are_written_as_json_lines_another_process_can_read() {
        let work = temp("jsonl");
        let work = work.join("mybox");
        std::fs::create_dir_all(work.join("state")).unwrap();
        let bus = EventBus::for_box(&work);
        bus.emit(ElpisEvent::StateChanged { from: BoxState::Prepared, to: BoxState::Starting, reason: None });
        bus.emit(ElpisEvent::CredentialUsed { service: "github".into(), host: "api.github.com".into() });
        bus.emit(ElpisEvent::NetworkBlocked { destination: Destination { host: "10.0.0.5:22".into(), rule: None } });
        let text = std::fs::read_to_string(log_path(&work)).unwrap();
        assert_eq!(text.lines().count(), 3);
        assert!(text.lines().next().unwrap().contains(r#""type":"state_changed""#), "{text}");
        assert!(!text.contains("secret") && !text.contains("proxy-managed"));
        let events = read_log(&work, 100);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].box_id, "mybox");
        assert_eq!(events[1].event, ElpisEvent::CredentialUsed { service: "github".into(), host: "api.github.com".into() });
        assert_eq!(read_log(&work, 1).len(), 1);
        // a torn line and a line from a future version are skipped
        std::fs::OpenOptions::new().append(true).open(log_path(&work)).unwrap().write_all(b"{\"seq\":9,\n{\"seq\":9,\"at_ms\":1,\"box_id\":\"x\",\"type\":\"from_the_future\"}\n").unwrap();
        assert_eq!(read_log(&work, 100).len(), 3);
        let _ = std::fs::remove_dir_all(work.parent().unwrap());
    }

    #[test]
    fn the_file_rotates_instead_of_growing() {
        let work = temp("rotate").join("mybox");
        std::fs::create_dir_all(work.join("state")).unwrap();
        let bus = EventBus::for_box(&work);
        let big = "x".repeat(60_000);
        for _ in 0..(MAX_LOG_BYTES / 60_000 + 10) {
            bus.emit(ElpisEvent::BoxCreated { source: big.clone() });
        }
        let current = std::fs::metadata(log_path(&work)).unwrap().len();
        assert!(current <= MAX_LOG_BYTES, "{current}");
        assert!(log_path(&work).with_extension("jsonl.1").exists());
        assert!(!read_log(&work, 1000).is_empty());
        let _ = std::fs::remove_dir_all(work.parent().unwrap());
    }
}
