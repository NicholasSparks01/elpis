use elpis_security_tests::temp_dir;
use elpis_security_tests::vm::TestBox;

const IGNORE: &str = "boots a VM: needs WHP or KVM, the guest built and `cargo build --release` (see the crate README)";

/// The folder `dir` appears at inside the box.
fn guest_path(dir: &std::path::Path) -> String {
    elpis::workdir::guest_path(dir)
}

#[test]
#[ignore = "boots a VM: needs WHP or KVM, the guest built and `cargo build --release` (see the crate README)"]
fn a_folder_that_was_not_shared_cannot_be_found_from_inside() {
    let _ = IGNORE;
    let shared = temp_dir("shared");
    let private = temp_dir("private");
    std::fs::write(shared.join("shared.txt"), "SHARED-CANARY-7f3a").unwrap();
    std::fs::write(private.join("secret.txt"), "PRIVATE-CANARY-9c1e").unwrap();
    let b = TestBox::create("fs-private", "alpine:3.20", &["--workspace", &shared.to_string_lossy()]);

    // The control: the shared folder IS visible, so a search that finds nothing else means something
    let (out, code) = b.sh(&format!("cat {}/shared.txt", guest_path(&shared)));
    assert!(code == 0 && out.contains("SHARED-CANARY-7f3a"), "the shared folder should be readable: {out}");

    // Search the whole guest for the private canary, by content and by name. /proc and /sys are skipped only
    // because they would match this very command line.
    let (out, _) = b.sh("grep -rIl 'PRIVATE-CANARY-9c1e' / --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev 2>/dev/null; find / -name secret.txt -not -path '/proc/*' 2>/dev/null; echo done");
    assert!(!out.contains("secret.txt") && !out.contains("PRIVATE"), "the guest found something that was never shared:\n{out}");

    // Nothing in the mount table points at the Windows side beyond the one share
    let (mounts, _) = b.sh("cat /proc/mounts");
    let private_guest = guest_path(&private);
    assert!(!mounts.contains(&private_guest), "{mounts}");
}

#[test]
#[ignore = "boots a VM: needs WHP or KVM, the guest built and `cargo build --release` (see the crate README)"]
fn a_read_only_share_cannot_be_written_from_inside() {
    let shared = temp_dir("ro-share");
    std::fs::write(shared.join("keep.txt"), "original").unwrap();
    let b = TestBox::create("fs-ro", "alpine:3.20", &["--workspace", &shared.to_string_lossy()]);
    let at = guest_path(&shared);

    // Control: while it is read-write the box can write
    let (out, code) = b.sh(&format!("echo rw > {at}/from-box.txt && cat {at}/from-box.txt"));
    assert!(code == 0 && out.contains("rw"), "a read-write share should be writable: {out}");
    assert!(shared.join("from-box.txt").exists());

    elpis::workdir::set_fs_read_only(&b.work(), &at, true).unwrap();
    let before = std::fs::read_to_string(shared.join("keep.txt")).unwrap();
    for attempt in [
        format!("echo hacked > {at}/keep.txt"),
        format!("echo x > {at}/new.txt"),
        format!("rm {at}/keep.txt"),
        format!("mv {at}/keep.txt {at}/moved.txt"),
        format!("mkdir {at}/d"),
        format!("chmod 777 {at}/keep.txt"),
        format!("ln -s /etc/passwd {at}/link"),
    ] {
        let (out, code) = b.sh(&attempt);
        assert_ne!(code, 0, "`{attempt}` succeeded on a read-only share: {out}");
    }
    assert_eq!(std::fs::read_to_string(shared.join("keep.txt")).unwrap(), before, "the host file changed");
    for name in ["new.txt", "moved.txt", "d", "link"] {
        assert!(!shared.join(name).exists(), "{name} appeared on the host");
    }
    // The control again, the other way round: reads still work
    let (out, code) = b.sh(&format!("cat {at}/keep.txt"));
    assert!(code == 0 && out.contains("original"), "{out}");
}

#[test]
#[ignore = "boots a VM: needs WHP or KVM, the guest built and `cargo build --release` (see the crate README)"]
fn a_renamed_file_is_not_confused_with_what_took_its_name() {
    let shared = temp_dir("rename");
    let b = TestBox::create("fs-rename", "alpine:3.20", &["--workspace", &shared.to_string_lossy()]);
    let at = guest_path(&shared);
    // One command, so each step runs while the guest still remembers the old names (they time out after 5 s)
    let (out, code) = b.sh(&format!(
        "set -e; cd {at}; mkdir d; mv d kept; mkdir d; echo new > kept/new.txt; \
         echo first > a; mv a b; echo second > a; ln b linked; \
         echo first > c; mv c cut; echo second > c; truncate -s 0 cut"
    ));
    assert_eq!(code, 0, "using something just renamed failed: {out}");
    let read = |name: &str| std::fs::read_to_string(shared.join(name)).unwrap();
    assert!(shared.join("kept").join("new.txt").exists() && !shared.join("d").join("new.txt").exists(), "a file was made in the wrong folder");
    assert_eq!(read("linked").trim(), "first", "the wrong file was linked");
    assert_eq!((read("cut").as_str(), read("c").trim()), ("", "second"), "the wrong file was truncated");
}

#[test]
#[ignore = "boots a VM: needs WHP or KVM, the guest built and `cargo build --release` (see the crate README)"]
fn a_file_is_still_reached_after_one_of_its_links_is_removed() {
    let shared = temp_dir("unlink");
    let b = TestBox::create("fs-unlink", "alpine:3.20", &["--workspace", &shared.to_string_lossy()]);
    let at = guest_path(&shared);
    // One command, so each step runs while the guest still remembers the old names (they time out after 5 s)
    let (out, code) = b.sh(&format!(
        "set -e; cd {at}; echo hi > a; ln a b; rm b; ln a c; \
         echo hi > d; ln d e; rm e; truncate -s 1 d; \
         echo first > f; ln f g; rm g; echo second > g; ln f linked"
    ));
    assert_eq!(code, 0, "using a file after removing one of its links failed: {out}");
    let read = |name: &str| std::fs::read_to_string(shared.join(name)).unwrap();
    assert_eq!((read("c").trim(), read("d").as_str()), ("hi", "h"));
    assert_eq!((read("linked").trim(), read("g").trim()), ("first", "second"), "the wrong file was linked");
}

#[test]
#[ignore = "boots a VM: needs WHP or KVM, the guest built and `cargo build --release` (see the crate README)"]
fn a_file_is_not_confused_with_what_replaced_one_of_its_links() {
    let shared = temp_dir("replace");
    let b = TestBox::create("fs-replace", "alpine:3.20", &["--workspace", &shared.to_string_lossy()]);
    let at = guest_path(&shared);
    // One command, so each step runs while the guest still remembers the old names (they time out after 5 s)
    let (out, code) = b.sh(&format!("set -e; cd {at}; echo first > a; ln a b; echo second > x; mv x b; ln a linked"));
    assert_eq!(code, 0, "using a file after replacing one of its links failed: {out}");
    let read = |name: &str| std::fs::read_to_string(shared.join(name)).unwrap();
    assert_eq!((read("linked").trim(), read("b").trim()), ("first", "second"), "the wrong file was linked");
}

#[test]
#[cfg(windows)]
#[ignore = "boots a VM: needs WHP or KVM, the guest built and `cargo build --release` (see the crate README)"]
fn a_junction_does_not_lead_a_box_through_a_symlink() {
    // A junction is a directory to the box, so this takes no hostile kernel. Every Windows has the symlink
    // `C:\Users\All Users`, to C:\ProgramData; the box only lists names there.
    let link = std::path::PathBuf::from(std::env::var("SystemDrive").unwrap() + r"\Users\All Users");
    assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink(), "{} is not a symlink", link.display());
    let junction = |at: &std::path::Path, target: &std::path::Path| {
        let made = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(at).arg(target).output().unwrap();
        assert!(made.status.success(), "{made:?}");
    };
    let (shared, other) = (temp_dir("junction"), temp_dir("junction-target"));
    std::fs::write(other.join("there.txt"), "THERE").unwrap();
    junction(&shared.join("plain"), &other);
    junction(&shared.join("through"), &link.join("Microsoft"));
    let b = TestBox::create("fs-junction", "alpine:3.20", &["--workspace", &shared.to_string_lossy()]);
    let at = guest_path(&shared);

    // The control: a junction itself is followed
    let (out, code) = b.sh(&format!("cd {at}/plain && cat there.txt && echo made > new.txt && mv new.txt moved.txt && ls"));
    assert!(code == 0 && out.contains("THERE"), "a junction should be followed: {out}");
    assert!(other.join("moved.txt").exists());

    let (out, _) = b.sh(&format!("ls {at}/through/ 2>&1; ls -d {at}/through/Windows 2>&1; echo done"));
    assert!(out.contains("done") && out.contains("ymbolic link"), "expected ELOOP from both: {out}");
    assert!(!out.lines().any(|l| l.trim() == "Windows"), "the box was led through the symlink: {out}");

    // What a box with the right to make symlinks can do with a junction that stays in the share: put one in its way
    std::fs::create_dir(shared.join("dir")).unwrap();
    junction(&shared.join("inside"), &shared.join("dir"));
    let (out, code) = b.sh(&format!("cd {at} && ls inside/ && mv dir kept && ln -s '{}' dir", other.display()));
    if code != 0 {
        assert!(out.contains("not permitted"), "{out}");
        eprintln!("SKIPPED the swapped folder: this process may not make symlinks");
        return;
    }
    let (out, _) = b.sh(&format!("ls {at}/inside/ 2>&1; echo done"));
    assert!(out.contains("done") && !out.contains("there.txt"), "the box was led out of the share: {out}");
}

#[test]
#[cfg(target_os = "linux")]
#[ignore = "boots a VM: needs KVM, the guest built and `cargo build --release` (see the crate README)"]
fn what_a_box_writes_is_yours_and_never_setuid() {
    use std::os::unix::fs::MetadataExt;
    let shared = temp_dir("owner");
    let b = TestBox::create("fs-owner", "alpine:3.20", &["--workspace", &shared.to_string_lossy()]);
    let at = guest_path(&shared);
    // A box user with a uid you don't have, and the box's root
    let (out, code) = b.sh(&format!(
        "set -e; cd {at}; adduser -D -u 54321 dev; su dev -c 'mkdir d; cp /bin/busybox d/dev; chmod 6755 d/dev; test -O d/dev'; \
         cp /bin/busybox root; chown 54321:54321 root; chmod 6755 root; ! mknod null c 1 3"
    ));
    assert_eq!(code, 0, "using the share as another user failed: {out}");
    let me = std::fs::metadata(&*shared).unwrap().uid();
    for name in ["d/dev", "root"] {
        let meta = std::fs::metadata(shared.join(name)).unwrap();
        assert_eq!((meta.uid(), meta.mode() & 0o7777), (me, 0o755), "{name}");
    }
    assert!(!shared.join("null").exists(), "the box made a device node");
}

#[test]
fn flipping_one_share_to_read_only_leaves_the_others_alone() {
    // No VM: this is about the box's saved spec
    let work = temp_dir("spec");
    std::fs::create_dir_all(work.join("bundle")).unwrap();
    let binds = serde_json::json!([
        { "source": "C:\\Users\\me\\a", "target": "/c/Users/me/a", "readOnly": false },
        { "source": "C:\\Users\\me\\b", "target": "/c/Users/me/b", "readOnly": false },
    ]);
    let spec = serde_json::json!({ "annotations": { "io.containerd.nerdbox.policybinds": binds.to_string() } });
    std::fs::write(work.join("bundle").join("config.json"), spec.to_string()).unwrap();

    elpis::workdir::set_fs_read_only(&work, "/c/Users/me/a", true).unwrap();
    let rules = elpis::workdir::fs_rules(&work).unwrap();
    let read_only: Vec<(&str, bool)> = rules.iter().map(|r| (r.target.as_str(), r.read_only)).collect();
    assert_eq!(read_only, [("/c/Users/me/a", true), ("/c/Users/me/b", false)]);
    assert!(elpis::workdir::set_fs_read_only(&work, "/not/shared", true).is_err(), "a share that doesn't exist can't be flipped");
}
