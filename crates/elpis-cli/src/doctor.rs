//! `elpis doctor`: whether boxes can run on this computer, and if not, what to do about it. What only the shim can tell (the
//! hypervisor, the guest, how far a VM's process is confined) it asks the shim, which tries each the way a box would.

use anyhow::{Context, Result, bail};
use elpis::{session, sys};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const UNPACK: &str = "unpack the download again and keep its files together (if you built Elpis, its getting started guide has the steps)";

#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    Good,
    /// Boxes run, but something is less than it should be
    Warning,
    /// Boxes can't run
    Failed,
    /// Something else has to work first
    Unknown,
}

#[derive(Debug)]
struct Check {
    name: &'static str,
    state: State,
    found: String,
    /// What to do next
    next: String,
}

impl Check {
    fn good(name: &'static str, found: impl Into<String>) -> Check {
        Check { name, state: State::Good, found: found.into(), next: String::new() }
    }

    fn warning(name: &'static str, found: impl Into<String>, next: impl Into<String>) -> Check {
        Check { name, state: State::Warning, found: found.into(), next: next.into() }
    }

    fn failed(name: &'static str, found: impl Into<String>, next: impl Into<String>) -> Check {
        Check { name, state: State::Failed, found: found.into(), next: next.into() }
    }

    fn unknown(name: &'static str) -> Check {
        Check { name, state: State::Unknown, found: "not checked: fix the above first".into(), next: String::new() }
    }
}

/// Prints every check; the exit code is 1 if boxes can't run.
pub fn run() -> i32 {
    println!("elpis {}", env!("CARGO_PKG_VERSION"));
    let root = session::debug_root();
    let found = checks(&session::default_shim(), &root);
    print!("{}", report(&found));
    i32::from(!boxes_run(&found))
}

fn boxes_run(found: &[Check]) -> bool {
    !found.iter().any(|c| matches!(c.state, State::Failed | State::Unknown))
}

fn report(found: &[Check]) -> String {
    let mut text = String::new();
    for c in found {
        let state = match c.state {
            State::Good => "ok",
            State::Warning => "warning",
            State::Failed => "FAILED",
            State::Unknown => "-",
        };
        text += &format!("  {state:<8} {:<12} {}\n", c.name, c.found);
        if !c.next.is_empty() {
            text += &format!("  {:<21} -> {}\n", "", c.next);
        }
    }
    text + match (boxes_run(found), found.iter().any(|c| c.state == State::Warning)) {
        (true, false) => "Boxes can run here.\n",
        (true, true) => "Boxes can run here; see the warnings.\n",
        (false, _) => "Boxes can't run here yet.\n",
    }
}

fn checks(shim: &Path, root: &Path) -> Vec<Check> {
    let (data, folder) = data_folder(root);
    let mut found = vec![data];
    // With no guest beside this program the default is Docker Sandboxes' shim, which may not be there either. Then ours is
    // what is missing something
    let own = session::elpis_shim();
    let chosen = std::env::var_os("ELPIS_SHIM").is_some_and(|s| !s.is_empty());
    let shim = if chosen || shim.exists() { shim } else { &own };
    if session::is_elpis_shim(shim) {
        found.extend(of_shim(shim, ask(shim, folder.path())));
        // It can find a guest that making a box's disks doesn't
        if !chosen && !session::own_guest_installed() && found.iter().all(|c| c.name != "Guest" || c.state == State::Good) {
            found.retain(|c| c.name != "Guest");
            found.push(Check::failed("Guest", format!("the guest's kernel and rootfs aren't beside {}", own.display()), UNPACK));
        }
    } else if shim.exists() {
        let next = if chosen { "unset ELPIS_SHIM to use Elpis's own".into() } else { format!("Elpis's own lacks its guest here: {UNPACK}") };
        found.push(Check::warning("Shim", format!("{}, which isn't Elpis's own", shim.display()), next));
        // Ours can still tell whether there is a hypervisor
        let hypervisor = of_shim(&own, ask(&own, folder.path())).into_iter().find(|c| c.name == "Hypervisor");
        found.push(hypervisor.filter(|c| c.state != State::Unknown).unwrap_or_else(|| Check::warning("Hypervisor", "not checked: that takes Elpis's own shim", "")));
        found.push(Check::warning("Confinement", "with this shim, the VM's process has all of your rights", "use Elpis's own shim"));
    } else {
        found.push(Check::failed("Shim", format!("ELPIS_SHIM says {}, which isn't there", shim.display()), "unset ELPIS_SHIM to use Elpis's own"));
    }
    found
}

/// A folder to try things in, removed again when this is dropped.
struct Trial {
    folder: PathBuf,
    /// The data folder, if there was none before
    made: Option<PathBuf>,
}

impl Trial {
    fn path(&self) -> &Path {
        &self.folder
    }
}

impl Drop for Trial {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
        // Only if nothing is in it
        let _ = self.made.as_ref().map(std::fs::remove_dir);
    }
}

/// Whether boxes can be kept in `root`, and a folder in it for the other checks; elsewhere if it can't have one.
fn data_folder(root: &Path) -> (Check, Trial) {
    let name = format!(".doctor-{}", std::process::id());
    let trial = Trial { folder: root.join(&name), made: (!root.exists()).then(|| root.to_owned()) };
    let tried = (|| {
        sys::create_private_dir(root)?;
        std::fs::create_dir(trial.path())?;
        std::fs::write(trial.path().join("file"), "x")?;
        // Boxes and pulls are kept apart by locks
        let lock = trial.path().join("lock");
        let held = sys::claim_file(&lock)?.ok_or_else(|| std::io::Error::other("its drive has no working file locks"))?;
        sys::release_claim(held, &lock);
        std::io::Result::Ok(())
    })();
    match tried {
        Ok(()) => (Check::good("Data folder", root.display().to_string()), trial),
        Err(e) => {
            let elsewhere = Trial { folder: std::env::temp_dir().join(format!("elpis{name}")), made: None };
            let _ = sys::create_private_dir(elsewhere.path());
            let next = "make it a folder that you can write to, or set ELPIS_HOME to one";
            (Check::failed("Data folder", format!("{} can't be used: {e}", root.display()), next), elsewhere)
        }
    }
}

enum Answer {
    Found(Value),
    /// It can't even start, as the hypervisor's libraries aren't there; this says what to do
    NoHypervisor(&'static str),
}

/// Runs `elpis-shim check`.
fn ask(shim: &Path, folder: &Path) -> Result<Answer> {
    if !shim.exists() {
        bail!("{} isn't there", shim.display());
    }
    sys::no_error_boxes();
    let mut command = Command::new(shim);
    command.arg("check").arg(folder);
    sys::no_window(&mut command);
    let out = command.output().with_context(|| format!("{} can't be started", shim.display()))?;
    if let Some(what) = sys::no_hypervisor_libraries(out.status) {
        return Ok(Answer::NoHypervisor(what));
    }
    let said = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        // One from before this command says how it is used
        bail!("{} ended ({}): {}", shim.display(), out.status, said.lines().next().unwrap_or("it said nothing"));
    }
    Ok(Answer::Found(serde_json::from_slice(&out.stdout).with_context(|| format!("{} gave no answer", shim.display()))?))
}

/// What the shim's answer means.
fn of_shim(shim: &Path, answer: Result<Answer>) -> Vec<Check> {
    let answer = match answer {
        Ok(Answer::Found(answer)) => answer,
        Ok(Answer::NoHypervisor(what)) => {
            let hypervisor = Check::failed("Hypervisor", "the shim can't start without the hypervisor's libraries", what);
            return vec![hypervisor, Check::unknown("Guest"), Check::unknown("Confinement")];
        }
        Err(e) => return vec![Check::failed("Shim", format!("{e:#}"), UNPACK), Check::unknown("Hypervisor"), Check::unknown("Guest"), Check::unknown("Confinement")],
    };
    let text = |v: &Value| v.as_str().unwrap_or("it didn't say").to_owned();
    let (version, ours) = (text(&answer["version"]), env!("CARGO_PKG_VERSION"));
    let shim = if version == ours {
        Check::good("Shim", shim.display().to_string())
    } else {
        Check::warning("Shim", format!("{} is version {version}, and this is {ours}", shim.display()), "use both programs from one download")
    };
    let hypervisor = match &answer["hypervisor"] {
        Value::Null => Check::good("Hypervisor", "can run VMs"),
        // It says what to do itself
        why => Check::failed("Hypervisor", text(why), ""),
    };
    let guest = &answer["guest"];
    let guest = match guest["error"].as_str() {
        Some(error) => Check::failed("Guest", error, UNPACK),
        None => {
            let (kernel, rootfs) = (text(&guest["kernel"]), text(&guest["rootfs"]));
            let folder = Path::new(&kernel).parent().filter(|dir| Path::new(&rootfs).parent() == Some(dir));
            Check::good("Guest", folder.map_or_else(|| format!("{kernel}, {rootfs}"), |dir| format!("kernel and rootfs in {}", dir.display())))
        }
    };
    let confinement = &answer["confinement"];
    let confinement = match confinement["state"].as_str() {
        Some("full") => Check::good("Confinement", "a VM's process can use only what its own box needs"),
        Some("weaker") => Check::warning("Confinement", text(&confinement["why"]), text(&confinement["advice"])),
        Some("unknown") => Check::unknown("Confinement"),
        _ => Check::failed("Confinement", text(&confinement["why"]), "see \"The VM doesn't start\" in Elpis's troubleshooting guide"),
    };
    vec![shim, hypervisor, guest, confinement]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn answer() -> Value {
        json!({ "version": env!("CARGO_PKG_VERSION"), "hypervisor": null, "guest": { "kernel": "k", "rootfs": "r" }, "confinement": { "state": "full" } })
    }

    fn of(answer: Value) -> Vec<Check> {
        of_shim(Path::new("elpis-shim"), Ok(Answer::Found(answer)))
    }

    fn state(found: &[Check], name: &str) -> State {
        found.iter().find(|c| c.name == name).unwrap_or_else(|| panic!("no {name}: {found:?}")).state
    }

    #[test]
    fn a_computer_that_has_everything_passes() {
        let found = of(answer());
        assert!(found.iter().all(|c| c.state == State::Good) && boxes_run(&found), "{found:?}");
        assert!(report(&found).ends_with("Boxes can run here.\n"));
    }

    #[test]
    fn what_stops_boxes_fails_and_weaker_confinement_only_warns() {
        let with = |key: &str, value: Value| {
            let mut a = answer();
            a[key] = value;
            of(a)
        };
        let hypervisor = with("hypervisor", json!("turn it on"));
        assert!(!boxes_run(&hypervisor) && report(&hypervisor).contains("FAILED   Hypervisor   turn it on"), "{}", report(&hypervisor));
        let guest = with("guest", json!({ "error": "no kernel" }));
        assert!(!boxes_run(&guest) && state(&guest, "Guest") == State::Failed);
        let refused = with("confinement", json!({ "state": "failed", "why": "a link" }));
        assert!(!boxes_run(&refused) && state(&refused, "Confinement") == State::Failed);

        let weaker = with("confinement", json!({ "state": "weaker", "why": "an old kernel", "advice": "a newer one" }));
        assert!(boxes_run(&weaker) && state(&weaker, "Confinement") == State::Warning);
        let text = report(&weaker);
        assert!(text.contains("an old kernel") && text.contains("-> a newer one") && text.ends_with("see the warnings.\n"), "{text}");
        let other = with("version", json!("0.0.1"));
        assert!(boxes_run(&other) && state(&other, "Shim") == State::Warning);
    }

    #[test]
    fn a_shim_that_cant_answer_is_a_failure_with_something_to_do() {
        let dir = elpis_testdir::temp_dir("doctor-shim");
        let missing = dir.join(sys::exe_name("elpis-shim"));
        for answer in [ask(&missing, &dir), Ok(Answer::NoHypervisor("turn it on"))] {
            let found = of_shim(&missing, answer);
            assert!(!boxes_run(&found), "{found:?}");
            assert!(found.iter().filter(|c| c.state == State::Failed).all(|c| !c.next.is_empty()), "{found:?}");
        }
    }

    #[test]
    fn the_data_folder_is_tried_and_left_as_it_was() {
        let dir = elpis_testdir::temp_dir("doctor-data");
        let root = dir.join("new");
        let (check, trial) = data_folder(&root);
        assert!(check.state == State::Good && trial.path().starts_with(&root) && trial.path().exists(), "{check:?}");
        drop(trial);
        assert!(!root.exists(), "it made a data folder nobody asked for");

        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("mine"), "x").unwrap();
        drop(data_folder(&root));
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);

        // A file in the way
        let (check, trial) = data_folder(&root.join("mine"));
        assert!(check.state == State::Failed && check.next.contains("ELPIS_HOME"), "{check:?}");
        assert!(trial.path().exists() && !trial.path().starts_with(&root));
        let elsewhere = trial.path().to_owned();
        drop(trial);
        assert!(!elsewhere.exists());
    }
}
