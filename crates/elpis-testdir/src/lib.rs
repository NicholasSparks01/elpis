//! Temp folders for tests, removed when the test program ends.
//!
//! A test program's folders are in `%TEMP%\elpis-test\PID`, removed whole when it ends. A folder isn't removed when
//! its test ends: a test often passes on only the path, and what it made (a store, a proxy, a box) still uses it.
//!
//! When a test fails, the program ends without cleaning up, so the folders are there to look at until the next test
//! program starts. That one removes what programs that are no longer running left, killed ones included.

use std::ffi::c_int;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

/// A fresh, empty folder for a test.
pub fn temp_dir(tag: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    let root = ROOT.get_or_init(|| {
        // Short: a VM test's box keeps a unix socket below this, and such a path may have 107 bytes
        let own = Own::claim(&std::env::temp_dir().join("elpis-test"), &std::process::id().to_string());
        let root = own.root();
        *OWN.lock().unwrap() = Some(own);
        // SAFETY: `clean_up` is a plain function that doesn't unwind
        unsafe { atexit(clean_up) };
        root
    });
    let dir = root.join(format!("{}-{tag}", N.fetch_add(1, Ordering::SeqCst)));
    fs::create_dir_all(&dir).unwrap();
    dir
}

static OWN: Mutex<Option<Own>> = Mutex::new(None);

unsafe extern "C" {
    /// The C runtime's: the only hook that runs once the test harness is done
    fn atexit(f: extern "C" fn()) -> c_int;
}

extern "C" fn clean_up() {
    if let Some(own) = OWN.lock().ok().and_then(|mut o| o.take()) {
        own.remove();
    }
}

/// A test program's folder. `ALL\NAME.lock` is held for as long as the program runs, so others leave the folder alone.
struct Own {
    all: PathBuf,
    name: String,
    lock: File,
}

impl Own {
    fn claim(all: &Path, name: &str) -> Own {
        let path = all.join(format!("{name}.lock"));
        for _ in 0..500 {
            // Another program may be removing `all`, or this very lock if one that ended had our name: then again
            let _ = fs::create_dir_all(all);
            if let Ok(lock) = File::create(&path)
                && lock.lock().is_ok()
                && path.exists()
            {
                let own = Own { all: all.to_owned(), name: name.to_owned(), lock };
                let _ = fs::remove_dir_all(own.root());
                sweep(all);
                return own;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("couldn't make a folder for the tests in {}", all.display());
    }

    fn root(&self) -> PathBuf {
        self.all.join(&self.name)
    }

    fn remove(self) {
        remove(&self.root(), &self.all.join(format!("{}.lock", self.name)));
        drop(self.lock);
        let _ = fs::remove_dir(&self.all); // only goes when it's empty
    }
}

/// Removes the folders of programs that no longer run.
fn sweep(all: &Path) {
    for entry in fs::read_dir(all).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "lock")
            && let Ok(lock) = File::open(&path)
            && lock.try_lock().is_ok()
        {
            remove(&path.with_extension(""), &path);
        }
    }
}

/// Removes a program's folder, then its lock: if something still has a file open there, a later sweep finds it again.
fn remove(root: &Path, lock: &Path) {
    if fs::remove_dir_all(root).is_ok() || !root.exists() {
        let _ = fs::remove_file(lock);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_are_fresh_and_apart() {
        let (a, b) = (temp_dir("same"), temp_dir("same"));
        assert!(a != b && a.is_dir() && b.is_dir() && fs::read_dir(&a).unwrap().next().is_none());
    }

    #[test]
    fn a_program_that_ends_leaves_nothing() {
        let all = temp_dir("ends").join("all");
        let own = Own::claim(&all, "1");
        fs::create_dir_all(own.root().join("0-x")).unwrap();
        fs::write(own.root().join("0-x").join("f"), "x").unwrap();
        own.remove();
        assert!(!all.exists());
    }

    #[test]
    fn what_a_dead_program_left_goes_and_a_running_ones_stays() {
        let all = temp_dir("sweep").join("all");
        let running = Own::claim(&all, "1");
        fs::create_dir_all(running.root()).unwrap();
        let dead = Own::claim(&all, "2");
        fs::create_dir_all(dead.root().join("0-x")).unwrap();
        let left = dead.root();
        drop(dead); // its lock is let go, as when a process ends, and nothing is removed
        assert!(left.is_dir());
        fs::write(all.join("not-ours.txt"), "").unwrap();
        let next = Own::claim(&all, "3");
        assert!(!left.exists() && !all.join("2.lock").exists());
        assert!(running.root().is_dir() && all.join("1.lock").exists() && all.join("not-ours.txt").exists());
        next.remove();
        assert!(all.exists(), "still in use by others");
    }
}
