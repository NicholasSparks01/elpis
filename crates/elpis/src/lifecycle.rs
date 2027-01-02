//! What state a box is in, as one model instead of a set of facts to piece together.
//!
//! A box's *configuration* is on disk (`bundle\config.json`, `rootfs.json`, disks, `box.json`); what is
//! *happening* to it is recorded by whoever runs it, in `<box>\state\lifecycle.json`, written at each step with
//! the process that owns it. [`observe`] reads both and adds the one thing a record can't say for itself: whether
//! its owner is still alive. A box recorded as starting, running or stopping whose owner is gone was interrupted
//! (a crash, a killed terminal, a power cut) and is in [`BoxState::Recovery`] until [`recover`] cleans up after it,
//! which starting it again does automatically.
//!
//! ```text
//!  Created ─► Prepared ─► Starting ─► Running ─► Stopping ─► Stopped ─┐
//!                            │           │          │                  │
//!                            └───────────┴──────────┴─► Failed ────────┤ (start again)
//!             any running state, owner gone ─► Recovery ─► Stopped ─────┘
//! ```

use crate::eventbus::{ElpisEvent, EventBus};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BoxState {
    /// Configuration exists, but its disks or layers aren't all there (creation was interrupted)
    Created,
    /// Images and disks are ready; never started, or started and cleanly stopped before this record existed
    Prepared,
    /// VM initialization is underway
    Starting,
    /// The guest is operational
    Running,
    /// Shutdown is underway
    Stopping,
    /// Cleanly stopped
    Stopped,
    /// The last start or run failed; the record says why
    Failed,
    /// Interrupted or inconsistent: it was starting, running or stopping and the process that owned it is gone
    Recovery,
}

impl std::fmt::Display for BoxState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            BoxState::Created => "created",
            BoxState::Prepared => "prepared",
            BoxState::Starting => "starting",
            BoxState::Running => "running",
            BoxState::Stopping => "stopping",
            BoxState::Stopped => "stopped",
            BoxState::Failed => "failed",
            BoxState::Recovery => "recovery",
        })
    }
}

impl BoxState {
    /// A VM may exist for this box (so it must not be started again, and its disks are in use).
    pub fn is_live(self) -> bool {
        matches!(self, BoxState::Starting | BoxState::Running | BoxState::Stopping)
    }

    /// Whether a running box may move from `self` to `to`. Starting a box is always allowed to begin (see
    /// [`Lifecycle::begin_start`]), and anything live may be found abandoned ([`BoxState::Recovery`]).
    pub fn can_become(self, to: BoxState) -> bool {
        use BoxState::*;
        matches!(
            (self, to),
            (Created, Prepared)
                | (Prepared | Stopped | Failed, Starting)
                | (Starting, Running | Stopping | Failed)
                | (Running, Stopping | Failed)
                | (Stopping, Stopped | Failed)
                | (Recovery, Stopped)
                | (Starting | Running | Stopping, Recovery)
        )
    }
}

/// What the runner last wrote to `state\lifecycle.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub state: BoxState,
    /// Milliseconds since the Unix epoch
    pub since_ms: u64,
    /// The process that owns the box while it is live
    pub owner_pid: u32,
    /// When that process started, as [`crate::sys::process_started`] puts it; none in records from before this was kept
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_started: Option<String>,
    pub error: Option<String>,
}

/// A box's state as found, and how it got there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observed {
    pub state: BoxState,
    pub since_ms: Option<u64>,
    /// Why it failed, or what was interrupted
    pub detail: Option<String>,
    pub owner_pid: Option<u32>,
}

pub fn record_path(work: &Path) -> PathBuf {
    work.join("state").join("lifecycle.json")
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// The state of the box in `work`, or None if the folder isn't a box.
pub fn observe(work: &Path) -> Option<Observed> {
    let facts = facts(work);
    derive(&facts, &|pid| owner_alive(&facts, pid))
}

/// Whether the process a record names is still the one that wrote it, not a later one that got the same id.
fn owner_alive(facts: &Facts, pid: u32) -> bool {
    facts.record.as_ref().is_some_and(|r| match &r.owner_started {
        Some(started) => crate::sys::process_started(pid).as_ref() == Some(started),
        // By the clock, which may have been changed since
        None => crate::sys::process_running_since(pid, r.since_ms),
    })
}

/// What the disk says about a box.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub configured: bool,
    pub prepared: bool,
    pub record: Option<Record>,
}

fn facts(work: &Path) -> Facts {
    let configured = work.join("bundle").join("config.json").exists();
    Facts {
        configured,
        prepared: configured && is_prepared(work),
        record: std::fs::read_to_string(record_path(work)).ok().and_then(|t| serde_json::from_str(&t).ok()),
    }
}

/// The writable layer and every disk-backed layer in rootfs.json are there (the overlay's source is a name, not a file).
fn is_prepared(work: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(work.join("rootfs.json")) else { return false };
    let Ok(mounts) = serde_json::from_str::<Vec<serde_json::Value>>(&text) else { return false };
    work.join("rwlayer.img").exists()
        && mounts.iter().filter(|m| matches!(m["type"].as_str(), Some("ext4" | "erofs"))).all(|m| m["source"].as_str().is_some_and(|s| Path::new(s).exists()))
}

/// The state implied by the facts, given a way to tell whether a process is alive.
pub fn derive(facts: &Facts, alive: &dyn Fn(u32) -> bool) -> Option<Observed> {
    if !facts.configured {
        return None;
    }
    let at_rest = || Observed {
        state: if facts.prepared { BoxState::Prepared } else { BoxState::Created },
        since_ms: None,
        detail: None,
        owner_pid: None,
    };
    let Some(r) = &facts.record else { return Some(at_rest()) };
    let observed = |state, detail: Option<String>| Observed { state, since_ms: Some(r.since_ms), detail, owner_pid: Some(r.owner_pid) };
    Some(match r.state {
        s @ (BoxState::Starting | BoxState::Running | BoxState::Stopping) => {
            if alive(r.owner_pid) {
                observed(s, None)
            } else {
                observed(BoxState::Recovery, Some(format!("it was {s}, and the process that owned it (pid {}) is gone", r.owner_pid)))
            }
        }
        BoxState::Recovery => observed(BoxState::Recovery, r.error.clone()),
        s @ (BoxState::Stopped | BoxState::Failed) => observed(s, r.error.clone()),
        // Created and Prepared are never recorded; whatever is there is a leftover
        BoxState::Created | BoxState::Prepared => at_rest(),
    })
}

/// Files a running box leaves behind that a dead owner can't remove: in its own folder, and beside its sockets.
const LEFTOVERS: [&str; 2] = ["state/running.json", "state/approvals.json"];
const LEFTOVER_SOCKETS: [&str; 2] = ["events.sock", "net.sock"];

/// Cleans up after an interrupted run and records the box as stopped. Returns what it removed. Does not touch
/// disks: the writable layer is journaled ext4 and replays its journal at the next boot.
pub fn recover(work: &Path) -> Result<Vec<String>> {
    let mut removed = Vec::new();
    let sockets = crate::sys::socket_dir(work)?;
    for (dir, leftover) in LEFTOVERS.map(|l| (work, l)).into_iter().chain(LEFTOVER_SOCKETS.map(|l| (sockets.as_path(), l))) {
        let path = dir.join(leftover);
        if path.exists() {
            std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
            removed.push(leftover.to_owned());
        }
    }
    crate::session::remove_shim_sockets(work);
    if let Ok(entries) = std::fs::read_dir(sockets.join("sockets")) {
        for entry in entries.flatten().filter(|e| e.path().extension().is_some_and(|x| x == "sock")) {
            if std::fs::remove_file(entry.path()).is_ok() {
                removed.push(format!("sockets/{}", entry.file_name().to_string_lossy()));
            }
        }
    }
    crate::sys::remove_socket_dir(work);
    Ok(removed)
}

/// The record of a box being run by this process, and the only thing that writes it.
pub struct Lifecycle {
    work: PathBuf,
    events: Arc<EventBus>,
    state: Mutex<BoxState>,
}

impl Lifecycle {
    /// Claims the box in `work` for this process and moves it to [`BoxState::Starting`].
    ///
    /// Refuses a box another process is running (two VMs must never share a box folder). A box left
    /// interrupted is recovered first, unless its VM outlived its owner and still has the disk open.
    pub fn begin_start(work: &Path, events: Arc<EventBus>) -> Result<Lifecycle> {
        let found = facts(work);
        Self::begin_start_with(work, events, &|pid| owner_alive(&found, pid), &|w| crate::workdir::file_busy(&w.join("rwlayer.img")))
    }

    fn begin_start_with(work: &Path, events: Arc<EventBus>, alive: &dyn Fn(u32) -> bool, busy: &dyn Fn(&Path) -> bool) -> Result<Lifecycle> {
        let me = std::process::id();
        let found = derive(&facts(work), alive);
        let mut from = found.as_ref().map_or(BoxState::Created, |o| o.state);
        let lifecycle = Lifecycle { work: work.to_owned(), events, state: Mutex::new(from) };
        if let Some(o) = &found
            && o.state.is_live()
        {
            // Our own stale record (an earlier run in this process that was dropped without stopping) is only
            // live if its disks are still in use
            if o.owner_pid != Some(me) || busy(work) {
                bail!(
                    "{} is already {} (process {}); stop it first. Two VMs must never share a box folder",
                    work.display(),
                    o.state,
                    o.owner_pid.unwrap_or(0)
                );
            }
            from = BoxState::Recovery;
        }
        if from == BoxState::Recovery {
            if busy(work) {
                bail!("{} was interrupted, but a VM still has its disk open; end that elpis-shim process (or wait for it to exit), then start the box again", work.display());
            }
            let why = found.as_ref().and_then(|o| o.detail.clone()).unwrap_or_else(|| "interrupted".into());
            let removed = recover(work)?;
            let reason = format!("{why}; removed {}", if removed.is_empty() { "nothing".to_owned() } else { removed.join(", ") });
            lifecycle.write(BoxState::Recovery, BoxState::Stopped, Some(reason))?;
            from = BoxState::Stopped;
        }
        lifecycle.write(from, BoxState::Starting, None)?;
        Ok(lifecycle)
    }

    pub fn state(&self) -> BoxState {
        *self.state.lock().unwrap()
    }

    /// Moves to `to` if the model allows it from where the box is; returns whether it did.
    pub fn set(&self, to: BoxState, reason: Option<String>) -> bool {
        let from = self.state();
        if from == to || !from.can_become(to) {
            return false;
        }
        // Best effort: a state that can't be written must not take a running box down with it
        self.write(from, to, reason).is_ok()
    }

    /// Records a failure, from any live state.
    pub fn fail(&self, reason: &str) {
        let _ = self.set(BoxState::Failed, Some(reason.to_owned()));
    }

    fn write(&self, from: BoxState, to: BoxState, reason: Option<String>) -> Result<()> {
        let record = Record { state: to, since_ms: now_ms(), owner_pid: std::process::id(), owner_started: crate::sys::process_started(std::process::id()), error: reason.clone() };
        let path = record_path(&self.work);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
        let result = std::fs::write(&tmp, serde_json::to_string_pretty(&record)?).and_then(|()| std::fs::rename(&tmp, &path));
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result.with_context(|| format!("writing {}", path.display()))?;
        *self.state.lock().unwrap() = to;
        self.events.emit(ElpisEvent::StateChanged { from, to, reason });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let dir = elpis_testdir::temp_dir(tag);
        std::fs::create_dir_all(dir.join("bundle")).unwrap();
        std::fs::write(dir.join("bundle").join("config.json"), "{}").unwrap();
        dir
    }

    fn record(state: BoxState, pid: u32) -> Record {
        Record { state, since_ms: 5, owner_pid: pid, owner_started: None, error: None }
    }

    fn facts_with(record: Option<Record>, prepared: bool) -> Facts {
        Facts { configured: true, prepared, record }
    }

    #[test]
    fn what_the_disk_says_becomes_a_state() {
        let alive = |pid: u32| pid == 100;
        let dead = |_: u32| false;
        assert!(derive(&Facts::default(), &alive).is_none(), "not a box");
        assert_eq!(derive(&facts_with(None, false), &alive).unwrap().state, BoxState::Created);
        assert_eq!(derive(&facts_with(None, true), &alive).unwrap().state, BoxState::Prepared);
        for live in [BoxState::Starting, BoxState::Running, BoxState::Stopping] {
            assert_eq!(derive(&facts_with(Some(record(live, 100)), true), &alive).unwrap().state, live);
            let o = derive(&facts_with(Some(record(live, 200)), true), &dead).unwrap();
            assert_eq!(o.state, BoxState::Recovery, "{live} with its owner gone is an interrupted run");
            assert!(o.detail.unwrap().contains("pid 200"));
        }
        // at rest, the owner's liveness doesn't matter
        for rest in [BoxState::Stopped, BoxState::Failed] {
            assert_eq!(derive(&facts_with(Some(record(rest, 200)), true), &dead).unwrap().state, rest);
        }
        let mut failed = record(BoxState::Failed, 1);
        failed.error = Some("boom".into());
        assert_eq!(derive(&facts_with(Some(failed), true), &alive).unwrap().detail.as_deref(), Some("boom"));
    }

    #[test]
    fn the_model_allows_the_documented_moves_and_no_others() {
        use BoxState::*;
        let all = [Created, Prepared, Starting, Running, Stopping, Stopped, Failed, Recovery];
        let allowed = [
            (Created, Prepared),
            (Prepared, Starting),
            (Stopped, Starting),
            (Failed, Starting),
            (Starting, Running),
            (Starting, Stopping),
            (Starting, Failed),
            (Running, Stopping),
            (Running, Failed),
            (Stopping, Stopped),
            (Stopping, Failed),
            (Recovery, Stopped),
            (Starting, Recovery),
            (Running, Recovery),
            (Stopping, Recovery),
        ];
        for from in all {
            for to in all {
                assert_eq!(from.can_become(to), allowed.contains(&(from, to)), "{from} -> {to}");
            }
        }
        assert!(Running.is_live() && !Stopped.is_live() && !Recovery.is_live());
    }

    #[test]
    fn a_run_is_recorded_step_by_step_and_announced() {
        let work = temp("run");
        let bus = Arc::new(EventBus::new("mybox"));
        let sub = bus.subscribe();
        let none = |_: u32| false;
        let l = Lifecycle::begin_start_with(&work, bus.clone(), &none, &|_| false).unwrap();
        assert_eq!(l.state(), BoxState::Starting);
        assert!(l.set(BoxState::Running, None));
        assert!(!l.set(BoxState::Starting, None), "no going back");
        assert!(l.set(BoxState::Stopping, None));
        assert!(l.set(BoxState::Stopped, None));
        let on_disk: Record = serde_json::from_str(&std::fs::read_to_string(record_path(&work)).unwrap()).unwrap();
        assert_eq!((on_disk.state, on_disk.owner_pid), (BoxState::Stopped, std::process::id()));
        let mut moves = Vec::new();
        while let Some(e) = sub.try_recv() {
            if let ElpisEvent::StateChanged { from, to, .. } = &e.event {
                moves.push((*from, *to));
            }
        }
        use BoxState::*;
        assert_eq!(moves, [(Created, Starting), (Starting, Running), (Running, Stopping), (Stopping, Stopped)]);
    }

    #[test]
    fn a_failed_start_says_why_and_can_be_started_again() {
        let work = temp("fail");
        let bus = Arc::new(EventBus::new("mybox"));
        let l = Lifecycle::begin_start_with(&work, bus.clone(), &|_| false, &|_| false).unwrap();
        l.fail("the shim didn't answer");
        let o = derive(&facts(&work), &|_| false).unwrap();
        assert_eq!((o.state, o.detail.as_deref()), (BoxState::Failed, Some("the shim didn't answer")));
        assert!(Lifecycle::begin_start_with(&work, bus, &|_| false, &|_| false).is_ok());
    }

    #[test]
    fn another_process_running_the_box_blocks_a_second_start() {
        let work = temp("twice");
        let bus = Arc::new(EventBus::new("mybox"));
        std::fs::create_dir_all(work.join("state")).unwrap();
        let other = std::process::id() + 1;
        std::fs::write(record_path(&work), serde_json::to_string(&record(BoxState::Running, other)).unwrap()).unwrap();
        let err = Lifecycle::begin_start_with(&work, bus.clone(), &|pid| pid == other, &|_| false).err().unwrap();
        assert!(format!("{err}").contains("already running"), "{err}");
        // our own stale record, with the disks not in use, is just a leftover; in use, it is a second start
        std::fs::write(record_path(&work), serde_json::to_string(&record(BoxState::Running, std::process::id())).unwrap()).unwrap();
        assert!(Lifecycle::begin_start_with(&work, bus.clone(), &|_| true, &|_| true).is_err());
        assert!(Lifecycle::begin_start_with(&work, bus, &|_| true, &|_| false).is_ok());
    }

    #[test]
    fn an_interrupted_box_is_recovered_when_started() {
        let work = temp("recover");
        std::fs::create_dir_all(work.join("state")).unwrap();
        let sockets = crate::sys::socket_path(&work, "sockets").unwrap();
        std::fs::create_dir_all(&sockets).unwrap();
        let socket = |name| crate::sys::socket_dir(&work).unwrap().join(name);
        let leftovers = [work.join("state/running.json"), work.join("state/approvals.json"), socket("events.sock"), socket("net.sock"), socket("sockets/tcp-80.sock")];
        for f in &leftovers {
            std::fs::write(f, "x").unwrap();
        }
        std::fs::write(work.join("rwlayer.img"), "precious").unwrap();
        std::fs::write(record_path(&work), serde_json::to_string(&record(BoxState::Running, 424242)).unwrap()).unwrap();
        assert_eq!(derive(&facts(&work), &|_| false).unwrap().state, BoxState::Recovery);

        let bus = Arc::new(EventBus::new("mybox"));
        let sub = bus.subscribe();
        let l = Lifecycle::begin_start_with(&work, bus, &|_| false, &|_| false).unwrap();
        assert_eq!(l.state(), BoxState::Starting);
        for f in &leftovers {
            assert!(!f.exists(), "{} should be cleaned up", f.display());
        }
        assert_eq!(std::fs::read_to_string(work.join("rwlayer.img")).unwrap(), "precious", "disks are never touched");
        let mut reasons = Vec::new();
        while let Some(e) = sub.try_recv() {
            if let ElpisEvent::StateChanged { from, to, reason } = &e.event {
                reasons.push((*from, *to, reason.clone()));
            }
        }
        assert_eq!((reasons[0].0, reasons[0].1), (BoxState::Recovery, BoxState::Stopped));
        assert!(reasons[0].2.as_deref().unwrap().contains("424242"));
        assert_eq!((reasons[1].0, reasons[1].1), (BoxState::Stopped, BoxState::Starting));
    }

    #[test]
    fn an_interrupted_box_whose_vm_is_still_up_is_not_started_again() {
        let work = temp("orphan");
        std::fs::create_dir_all(work.join("state")).unwrap();
        let socket = crate::sys::socket_path(&work, "net.sock").unwrap();
        std::fs::write(&socket, "x").unwrap();
        let before = serde_json::to_string(&record(BoxState::Running, 424242)).unwrap();
        std::fs::write(record_path(&work), &before).unwrap();
        let bus = Arc::new(EventBus::new("mybox"));
        let err = Lifecycle::begin_start_with(&work, bus.clone(), &|_| false, &|_| true).err().unwrap();
        assert!(format!("{err}").contains("still has its disk open"), "{err}");
        assert!(socket.exists() && std::fs::read_to_string(record_path(&work)).unwrap() == before, "nothing is cleaned up under a live VM");
        assert!(Lifecycle::begin_start_with(&work, bus, &|_| false, &|_| false).is_ok());
    }

    #[test]
    fn changing_the_clock_does_not_make_a_running_box_look_interrupted() {
        let work = temp("clock");
        let l = Lifecycle::begin_start(&work, Arc::new(EventBus::new("mybox"))).unwrap();
        assert!(l.set(BoxState::Running, None));
        let noted: Record = serde_json::from_slice(&std::fs::read(record_path(&work)).unwrap()).unwrap();
        // The clock was years behind when it was written, or is now
        for since_ms in [5, now_ms() + 10 * 365 * 24 * 3600 * 1000] {
            std::fs::write(record_path(&work), serde_json::to_string(&Record { since_ms, ..noted.clone() }).unwrap()).unwrap();
            assert_eq!(observe(&work).unwrap().state, BoxState::Running, "since {since_ms}");
        }
        // Written just now, but by an earlier process that had this one's id
        std::fs::write(record_path(&work), serde_json::to_string(&Record { owner_started: Some("another".into()), since_ms: now_ms(), ..noted }).unwrap()).unwrap();
        assert_eq!(observe(&work).unwrap().state, BoxState::Recovery);
    }

    #[test]
    fn a_recycled_process_id_does_not_keep_a_box_running() {
        let work = temp("recycled");
        std::fs::create_dir_all(work.join("state")).unwrap();
        // The record is older than the process that now has its owner's id (this one)
        std::fs::write(record_path(&work), serde_json::to_string(&record(BoxState::Running, std::process::id())).unwrap()).unwrap();
        assert_eq!(observe(&work).unwrap().state, BoxState::Recovery);
        let l = Lifecycle::begin_start(&work, Arc::new(EventBus::new("mybox"))).unwrap();
        assert_eq!((l.state(), observe(&work).unwrap().state), (BoxState::Starting, BoxState::Starting));
    }

    #[test]
    fn prepared_means_every_disk_and_layer_is_there() {
        let work = temp("prepared");
        assert!(!is_prepared(&work), "no rootfs.json yet");
        let layer = work.join("layer.erofs");
        let overlay = serde_json::json!({ "type": "format/mkdir/overlay", "source": "overlay", "options": ["lowerdir={{ overlay 1 1 }}"] });
        let mounts = serde_json::json!([{ "type": "ext4", "source": work.join("rwlayer.img").to_string_lossy() }, { "type": "erofs", "source": layer.to_string_lossy() }, overlay]);
        std::fs::write(work.join("rootfs.json"), mounts.to_string()).unwrap();
        assert!(!is_prepared(&work), "neither the writable layer nor the image layer exists");
        std::fs::write(work.join("rwlayer.img"), "").unwrap();
        assert!(!is_prepared(&work), "the image layer is still missing");
        std::fs::write(&layer, "").unwrap();
        assert!(is_prepared(&work));
    }
}
