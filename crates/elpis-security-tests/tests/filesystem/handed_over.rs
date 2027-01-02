//! On Windows the engine opens the files of a box's shares and hands them to the VM's process. Here this test is that
//! process, taken over by a guest: it asks for whatever it likes, and must get the files of its shares and no others.

use elpis::shares::Share;
use elpis::sys::{ShareOpener, ask_for_share};
use elpis_security_tests::temp_dir;
use krun_devices::virtio::fs::share_files::{KnownFile, NameIn, OpenFlags, RenameMode, ShareFiles};
use std::fs::File;
use std::io::{Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use windows_sys::Win32::Foundation::{GENERIC_ALL, GENERIC_READ, GENERIC_WRITE};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES, GetFileInformationByHandle, WRITE_DAC,
    WRITE_OWNER,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;

const OPEN: u32 = 1;
const CREATE: u32 = 2;
const OPEN_IF: u32 = 3;
const OVERWRITE: u32 = 4;
const DIRECTORY: u32 = 0x1;
const SYNC: u32 = 0x20;
const DELETE_ON_CLOSE: u32 = 0x1000;
const BY_FILE_ID: u32 = 0x2000;
const BACKUP_INTENT: u32 = 0x4000;
const ITSELF: u32 = 0x20_0000;

fn flags(access: u32, disposition: u32, options: u32) -> OpenFlags {
    OpenFlags { desired_access: access, create_disposition: disposition, create_options: options | SYNC }
}

fn look() -> OpenFlags {
    flags(FILE_READ_ATTRIBUTES, OPEN, ITSELF)
}

fn in_root(name: &str) -> NameIn<'_> {
    NameIn { dir: KnownFile { id: None, path: Path::new("") }, name: Path::new(name) }
}

fn opener(shares: &[Share], process: u32) -> ShareOpener {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let name = format!("elpis-test-shares-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let mut opener = ShareOpener::new(&name, shares, &name).unwrap();
    opener.serve(Some(process)).unwrap();
    opener
}

/// A share of `dir`, and the files in it as its box's process gets them.
fn share(dir: &Path, read_only: bool) -> (ShareOpener, Arc<dyn ShareFiles>) {
    let opener = opener(&[Share { tag: "s".into(), path: dir.into(), read_only, file: None }], std::process::id());
    let files = ask_for_share(opener.address().unwrap(), "s").unwrap();
    (opener, files)
}

fn id(file: &impl AsRawHandle) -> u64 {
    // SAFETY: an open file and a valid out pointer
    let info = unsafe {
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        assert_ne!(GetFileInformationByHandle(file.as_raw_handle(), &mut info), 0);
        info
    };
    u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow)
}

fn text(file: OwnedHandle) -> String {
    let mut text = String::new();
    File::from(file).read_to_string(&mut text).unwrap();
    text
}

/// Makes an open folder a junction to `target`; whether Windows let it.
fn make_junction(folder: &impl AsRawHandle, target: &Path) -> bool {
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
    let wide = |s: String| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    let (real, shown) = (wide(format!(r"\??\{}", target.display())), wide(target.display().to_string()));
    let mut data = Vec::new();
    for n in [0, real.len(), real.len() + 2, shown.len()] {
        data.extend((n as u16).to_le_bytes());
    }
    data.extend([&real[..], &[0, 0], &shown, &[0, 0]].concat());
    let mut buffer = IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes().to_vec();
    buffer.extend((data.len() as u32).to_le_bytes()); // and two reserved bytes
    buffer.extend(data);
    let mut returned = 0;
    // SAFETY: an open folder and a buffer of the length given
    unsafe {
        DeviceIoControl(
            folder.as_raw_handle(), FSCTL_SET_REPARSE_POINT, buffer.as_ptr().cast(), buffer.len() as u32,
            std::ptr::null_mut(), 0, &mut returned, std::ptr::null_mut(),
        ) != 0
    }
}

#[test]
fn a_shares_own_files_can_be_used() {
    // The control for all the rest: what is refused there works here
    let dir = temp_dir("handed-over");
    std::fs::write(dir.join("f"), "inside").unwrap();
    let (_opener, files) = share(&dir, false);
    assert_eq!(text(files.open_path(Path::new("f"), &flags(GENERIC_READ, OPEN, 0), true).unwrap().0), "inside");
    let (sub, created) = files.open_in(&in_root("sub"), &flags(GENERIC_READ | GENERIC_WRITE, CREATE, DIRECTORY)).unwrap();
    assert!(created && dir.join("sub").is_dir());
    let sub = KnownFile { id: Some(id(&sub)), path: Path::new("sub") };
    let (new, created) = files.open_in(&NameIn { dir: sub, name: Path::new("new") }, &flags(GENERIC_WRITE, OPEN_IF, 0)).unwrap();
    File::from(new).write_all(b"made").unwrap();
    assert!(created);
    files.rename(&NameIn { dir: sub, name: Path::new("new") }, &in_root("moved"), RenameMode::NoReplace).unwrap();
    files.link(Path::new("moved"), &NameIn { dir: sub, name: Path::new("again") }).unwrap();
    assert_eq!(std::fs::read_to_string(dir.join("sub").join("again")).unwrap(), "made");
    files.set_attributes(&sub, Some(true), None, None).unwrap();
    assert!(std::fs::metadata(dir.join("sub")).unwrap().permissions().readonly());
    files.set_attributes(&sub, Some(false), None, None).unwrap();
}

#[test]
fn no_name_leads_out_of_a_share() {
    let dir = temp_dir("names");
    let (shared, outside) = (dir.join("shared"), dir.join("secret.txt"));
    std::fs::create_dir(&shared).unwrap();
    std::fs::write(&outside, "secret").unwrap();
    std::fs::write(shared.join("f"), "inside").unwrap();
    let (_opener, files) = share(&shared, false);
    let absolute = outside.to_string_lossy().into_owned();
    let nt = format!(r"\??\{absolute}");
    for name in [r"..\secret.txt", r"f\..\..\secret.txt", &absolute, &nt, "../secret.txt", r"\secret.txt", "f:stream", "f::$DATA", ".", ".."] {
        let (path, at) = (Path::new(name), in_root(name));
        for junctions in [false, true] {
            assert!(files.open_path(path, &flags(GENERIC_READ, OPEN, 0), junctions).is_err(), "{name} was opened");
        }
        assert!(files.open_known(&KnownFile { id: None, path }, &look()).is_err(), "{name} was opened");
        assert!(files.open_in(&at, &flags(GENERIC_WRITE, OPEN_IF, 0)).is_err(), "{name} was opened");
        assert!(files.open_in(&NameIn { dir: KnownFile { id: None, path }, name: Path::new("new") }, &flags(GENERIC_WRITE, CREATE, 0)).is_err(), "{name}");
        assert!(files.rename(&at, &in_root("got"), RenameMode::Replace).is_err(), "{name} was moved in");
        assert!(files.rename(&in_root("f"), &at, RenameMode::Replace).is_err(), "a file was moved to {name}");
        assert!(files.link(path, &in_root("got")).is_err() && files.link(Path::new("f"), &at).is_err(), "{name} was linked");
        assert!(files.symlink(Path::new("f"), &at).is_err(), "{name} was made");
        assert!(files.set_attributes(&KnownFile { id: None, path }, Some(true), None, None).is_err(), "{name} was changed");
    }
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "secret");
    assert_eq!(std::fs::read_dir(&shared).unwrap().count(), 1);
    assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 2);
}

#[test]
fn a_file_id_finds_only_what_was_opened_before() {
    let dir = temp_dir("ids");
    let shared = dir.join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::write(dir.join("secret.txt"), "secret").unwrap();
    std::fs::write(shared.join("f"), "inside").unwrap();
    let (_opener, files) = share(&shared, false);
    let read = flags(GENERIC_READ, OPEN, 0);

    // The IDs of a file and a folder outside. Nothing is at the path that would serve without one
    let gone = Path::new("gone");
    let secret = KnownFile { id: Some(id(&File::open(dir.join("secret.txt")).unwrap())), path: gone };
    let outside = std::fs::OpenOptions::new().read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(&*dir).unwrap();
    let parent = KnownFile { id: Some(id(&outside)), path: gone };
    assert!(files.open_known(&secret, &read).is_err(), "a file outside was opened by its ID");
    assert!(files.set_attributes(&secret, Some(true), None, None).is_err());
    let at = NameIn { dir: parent, name: Path::new("secret.txt") };
    assert!(files.open_in(&at, &read).is_err(), "a file was opened in a folder outside");
    assert!(files.rename(&at, &in_root("got"), RenameMode::Replace).is_err(), "a file was moved in from a folder outside");

    // The control: one in the share, once opened by its path, is found wherever the host puts it
    let known = KnownFile { id: Some(id(&files.open_path(Path::new("f"), &read, true).unwrap().0)), path: gone };
    std::fs::rename(shared.join("f"), shared.join("renamed")).unwrap();
    assert_eq!(text(files.open_known(&known, &read).unwrap()), "inside");
}

#[test]
fn a_folder_that_was_handed_over_cannot_be_made_a_junction() {
    // The engine follows junctions in a share, as the host's own do no harm. One that the box could aim would
    let dir = temp_dir("aimed");
    let (shared, outside) = (dir.join("shared"), dir.join("outside"));
    for d in [&shared, &outside, &shared.join("there")] {
        std::fs::create_dir(d).unwrap();
    }
    std::fs::write(outside.join("secret.txt"), "secret").unwrap();
    let (_opener, files) = share(&shared, false);
    let all = GENERIC_READ | GENERIC_WRITE | DELETE | FILE_WRITE_ATTRIBUTES;
    let there = KnownFile { id: None, path: Path::new("there") };
    let mut got = vec![files.open_in(&in_root("made"), &flags(all, CREATE, DIRECTORY)).unwrap().0];
    for access in [all, GENERIC_WRITE, FILE_WRITE_ATTRIBUTES] {
        for options in [0, DIRECTORY, ITSELF, ITSELF | DIRECTORY] {
            let flags = flags(access, OPEN, options);
            got.push(files.open_path(there.path, &flags, false).unwrap().0);
            got.push(files.open_known(&there, &flags).unwrap());
            got.push(files.open_in(&in_root("there"), &flags).unwrap().0);
        }
    }
    for folder in &got {
        assert!(!make_junction(folder, &outside), "the box could aim a junction");
    }
    assert!(files.open_path(Path::new(r"there\secret.txt"), &look(), true).is_err());

    // The control: with the right to change the folder, that is all it takes
    let own = std::fs::OpenOptions::new().write(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(shared.join("there")).unwrap();
    assert!(make_junction(&own, &outside), "the attempt itself is wrong: {}", std::io::Error::last_os_error());
    assert!(files.open_path(Path::new(r"there\secret.txt"), &look(), true).is_ok());
}

#[test]
fn a_read_only_share_hands_over_nothing_that_can_change_it() {
    let dir = temp_dir("handed-over-ro");
    std::fs::write(dir.join("f"), "original").unwrap();
    std::fs::create_dir(dir.join("d")).unwrap();
    let (_opener, files) = share(&dir, true);
    let f = Path::new("f");
    assert_eq!(text(files.open_path(f, &flags(GENERIC_READ, OPEN, 0), true).unwrap().0), "original");
    for (access, how) in [
        (GENERIC_WRITE, OPEN), (FILE_WRITE_ATTRIBUTES, OPEN), (DELETE, OPEN), (GENERIC_READ, OVERWRITE), (GENERIC_READ, OPEN_IF), (GENERIC_READ, CREATE),
    ] {
        for name in ["f", "d", "new"] {
            let flags = flags(access, how, 0);
            assert!(files.open_path(Path::new(name), &flags, true).is_err(), "{name} was opened with {flags:?}");
            assert!(files.open_known(&KnownFile { id: None, path: Path::new(name) }, &flags).is_err(), "{name} was opened with {flags:?}");
            assert!(files.open_in(&in_root(name), &flags).is_err(), "{name} was opened with {flags:?}");
        }
    }
    let known = KnownFile { id: None, path: f };
    assert!(files.rename(&in_root("f"), &in_root("g"), RenameMode::Replace).is_err());
    assert!(files.link(f, &in_root("g")).is_err() && files.symlink(f, &in_root("g")).is_err());
    assert!(files.set_attributes(&known, Some(true), Some(0), Some(0)).is_err());
    assert_eq!(std::fs::read_to_string(dir.join("f")).unwrap(), "original");
    assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 2);
}

#[test]
fn rights_that_no_box_needs_are_refused() {
    let dir = temp_dir("rights");
    std::fs::write(dir.join("f"), "").unwrap();
    let (_opener, files) = share(&dir, false);
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    for access in [GENERIC_ALL, WRITE_DAC, WRITE_OWNER, MAXIMUM_ALLOWED, GENERIC_READ | WRITE_DAC] {
        assert!(files.open_path(Path::new("f"), &flags(access, OPEN, 0), true).is_err(), "{access:#x} was given");
    }
    for options in [DELETE_ON_CLOSE, BY_FILE_ID, BACKUP_INTENT] {
        assert!(files.open_path(Path::new("f"), &flags(GENERIC_READ | DELETE, OPEN, options), true).is_err(), "option {options:#x} was taken");
    }
    for how in [0, 6, u32::MAX] {
        assert!(files.open_path(Path::new("f"), &flags(GENERIC_READ | GENERIC_WRITE, how, 0), true).is_err(), "disposition {how} was taken");
    }
}

#[test]
fn only_the_boxs_own_process_is_answered() {
    let dir = temp_dir("another");
    let shares = [Share { tag: "s".into(), path: dir.to_path_buf(), read_only: false, file: None }];
    // Waits for input that never comes
    let mut child = std::process::Command::new("cmd").args(["/C", "pause"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null()).spawn().unwrap();
    let opener = opener(&shares, child.id());
    for _ in 0..3 {
        assert!(ask_for_share(opener.address().unwrap(), "s").is_err(), "a process that isn't the box's was answered");
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn a_share_is_known_by_its_tag_and_given_once() {
    let (a, b) = (temp_dir("tag-a"), temp_dir("tag-b"));
    std::fs::write(b.join("only-b"), "").unwrap();
    let shares = [("a", &a), ("b", &b)].map(|(tag, dir)| Share { tag: tag.into(), path: dir.to_path_buf(), read_only: false, file: None });
    let opener = opener(&shares, std::process::id());
    let address = opener.address().unwrap();
    assert!(ask_for_share(address, "c").is_err() && ask_for_share(address, "").is_err(), "a share that isn't there");
    let (fa, fb) = (ask_for_share(address, "a").unwrap(), ask_for_share(address, "b").unwrap());
    assert!(fa.open_path(Path::new("only-b"), &look(), true).is_err() && fb.open_path(Path::new("only-b"), &look(), true).is_ok());
    assert!(ask_for_share(address, "a").is_err(), "the engine was made to serve a share again");
    let address = address.to_owned();
    drop(opener);
    // Given a moment: another thread has the pipe
    let ended = (0..100).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(20));
        File::options().read(true).write(true).open(&address).is_err()
    });
    assert!(ended, "the pipe outlived its box");
}

#[test]
fn nonsense_ends_the_connection_and_nothing_else() {
    let dir = temp_dir("nonsense");
    let shares = ["a", "b", "c", "d", "e"].map(|tag| Share { tag: tag.into(), path: dir.to_path_buf(), read_only: false, file: None });
    let opener = opener(&shares, std::process::id());
    let message = |bytes: &[u8]| [&(bytes.len() as u32).to_le_bytes()[..], bytes].concat();
    let huge = u32::MAX.to_le_bytes().to_vec();
    let long_text = message(&[2, 0xff, 0xff, 0xff, 0xff, 1, 2, 3]);
    for (tag, nonsense) in [("a", huge), ("b", long_text), ("c", message(&[])), ("d", message(&[99; 40]))] {
        let mut pipe = File::options().read(true).write(true).open(opener.address().unwrap()).unwrap();
        pipe.write_all(&message(tag.as_bytes())).unwrap();
        let mut hello = [0xff; 13];
        pipe.read_exact(&mut hello).unwrap();
        assert_eq!(hello, [0; 13], "{tag}");
        pipe.write_all(&nonsense).unwrap();
        assert!(matches!(pipe.read(&mut hello), Ok(0) | Err(_)), "{tag}: nonsense was answered");
    }
    let files = ask_for_share(opener.address().unwrap(), "e").unwrap();
    assert!(files.root().is_ok(), "the engine stopped answering");
}
