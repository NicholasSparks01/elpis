//! A box that could write Elpis's data folder could change its own rules and grants, and read the proxy's CA key. So a
//! folder with that in it is never shared, however it got into the box's settings.

use elpis::workdir::{check_new_share, check_shares};
use elpis_security_tests::temp_dir;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// A folder with a data folder in it, as a home folder has; that data folder is this program's.
static PARENT: LazyLock<PathBuf> = LazyLock::new(|| {
    let parent = temp_dir("parent");
    let data = parent.join("elpis");
    for dir in ["proxy", "other/bundle", "plain"] {
        std::fs::create_dir_all(data.join(dir)).unwrap();
    }
    // SAFETY: set once, before any test here reads it; the tests that boot boxes give theirs a data folder of their own
    unsafe { std::env::set_var("ELPIS_HOME", &data) };
    parent
});

/// A box in the data folder whose settings share `folder` in the given way.
fn box_sharing(name: &str, folder: &Path, as_mount: bool) -> PathBuf {
    let work = PARENT.join("elpis").join(name);
    std::fs::create_dir_all(work.join("bundle")).unwrap();
    let binds = serde_json::json!([{ "source": folder, "target": "/data", "readOnly": true }]);
    let spec = match as_mount {
        true => serde_json::json!({ "annotations": {}, "mounts": [{ "type": "bind", "source": folder, "destination": "/data", "options": ["ro"] }] }),
        false => serde_json::json!({ "annotations": { "io.containerd.nerdbox.policybinds": binds.to_string() }, "mounts": [] }),
    };
    std::fs::write(work.join("bundle").join("config.json"), spec.to_string()).unwrap();
    std::fs::write(work.join("rootfs.json"), "[]").unwrap();
    work
}

/// Makes `link` lead to the folder `to`.
fn link_folder(to: &Path, link: &Path) {
    #[cfg(windows)]
    assert!(std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).args([link, to]).output().unwrap().status.success()); // needs no rights
    #[cfg(not(windows))]
    std::os::unix::fs::symlink(to, link).unwrap();
}

#[test]
fn a_new_box_cannot_be_given_elpiss_own_data() {
    let (parent, data) = (PARENT.clone(), PARENT.join("elpis"));
    let link = temp_dir("links").join("code");
    link_folder(&parent, &link);
    for folder in [parent.clone(), data.clone(), data.join("proxy"), data.join("other"), data.join("plain"), link.clone(), link.join("elpis"), parent.join("x").join("..")] {
        let e = check_new_share(&folder).err().unwrap_or_else(|| panic!("{} was allowed", folder.display()));
        assert!(e.to_string().contains("can't be shared"), "{e}");
    }
    #[cfg(windows)]
    assert!(check_new_share(Path::new(&parent.to_string_lossy().to_uppercase())).is_err(), "names have no case on Windows");
    check_new_share(&temp_dir("code")).expect("control: any other folder can be shared");
}

#[test]
fn a_box_whose_settings_share_elpiss_own_data_does_not_start() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    for (i, folder) in [PARENT.clone(), PARENT.join("elpis"), PARENT.join("elpis").join("proxy")].iter().enumerate() {
        for as_mount in [false, true] {
            let work = box_sharing(&format!("box-{i}-{as_mount}"), folder, as_mount);
            let config = elpis::Config::new(&work, "mybox", "mybox");
            let e = runtime.block_on(elpis::backend::start(config, elpis::Log::new(|_| {}))).err().expect("it started");
            assert!(format!("{e:#}").contains("can't be shared"), "{e:#}");
        }
    }
    // Controls: one that shares another folder, and one from before this that has a folder of the user's own there
    for (name, folder) in [("fine", temp_dir("code")), ("older", PARENT.join("elpis").join("plain"))] {
        check_shares(&box_sharing(name, &folder, false)).unwrap();
    }
}
