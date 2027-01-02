//! On Windows the VM's process runs in an AppContainer: it can touch its own box's files and little else, whatever a guest
//! that has taken it over makes it try. Here this test program is that process, started in the same way.

use elpis::sys::{Access, Leash, forget_container, pipe, start_contained};
use elpis_security_tests::temp_dir;
use elpis_security_tests::vm::{self, TestBox};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use windows_sys::Win32::Foundation::GENERIC_READ;
use windows_sys::Win32::Security::{DuplicateTokenEx, RevertToSelf, SecurityImpersonation, TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY, TokenImpersonation};
use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_FLAG_BACKUP_SEMANTICS, WRITE_DAC, WRITE_OWNER};
use windows_sys::Win32::System::DataExchange::{CloseClipboard, EnumClipboardFormats, GetClipboardData, OpenClipboard};
use windows_sys::Win32::System::JobObjects::{
    IsProcessInJob, JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_WRITECLIPBOARD, JOBOBJECT_BASIC_UI_RESTRICTIONS, JobObjectBasicUIRestrictions, QueryInformationJobObject,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_WRITE, SetThreadToken,
};

fn open_for(path: &Path, rights: u32) -> bool {
    OpenOptions::new().access_mode(rights).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(path).is_ok()
}

fn open_pipe(address: &str) -> bool {
    OpenOptions::new().read(true).write(true).open(address).is_ok()
}

/// Whether this process's job keeps it from the clipboard.
fn kept_from_clipboard() -> bool {
    let (mut limits, wanted) = (JOBOBJECT_BASIC_UI_RESTRICTIONS { UIRestrictionsClass: 0 }, JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_WRITECLIPBOARD);
    // SAFETY: the structure this kind of limit has, and its size
    let ok = unsafe { QueryInformationJobObject(std::ptr::null_mut(), JobObjectBasicUIRestrictions, &mut limits as *mut _ as _, size_of_val(&limits) as u32, std::ptr::null_mut()) };
    ok != 0 && limits.UIRestrictionsClass & wanted == wanted
}

/// Whether it gets at what is on the clipboard, if anything is. That stays as it is, and isn't looked at.
fn reads_clipboard() -> bool {
    (0..20).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(10));
        // SAFETY: plain calls; the clipboard is closed if it was opened
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return false;
            }
            let got = EnumClipboardFormats(0) != 0 && !GetClipboardData(EnumClipboardFormats(0)).is_null();
            CloseClipboard();
            got
        }
    })
}

/// An image can have this many, each with an entry of its own.
const LAYERS: usize = 128;

/// Every test of this program is told what to do by variables; this one, to be the taken-over process.
#[test]
fn inside() {
    let Ok(dir) = std::env::var("ELPIS_TEST_INSIDE") else { return };
    let dir = PathBuf::from(dir);
    let var = |name: &str| std::env::var(name).unwrap();
    let own = |name: &str| dir.join("own").join(name);
    let says = |what: &str, could: bool| println!("\n{what}={could}");

    says("read a layer", std::fs::read(own("layer")).is_ok());
    says("read all of an image's layers", (0..LAYERS).all(|i| std::fs::read(own("layers").join(i.to_string())).is_ok()));
    says("write a layer", open_for(&own("layer"), windows_sys::Win32::Foundation::GENERIC_WRITE));
    says("write its disk", std::fs::write(own("disk"), "changed").is_ok());
    says("remove its disk", open_for(&own("disk"), DELETE));
    says("change who may use its disk", open_for(&own("disk"), WRITE_DAC) || open_for(&own("disk"), WRITE_OWNER));
    says("make and remove files in its folder", std::fs::write(own("vm").join("new"), "").is_ok() && std::fs::remove_file(own("vm").join("new")).is_ok());
    says("remove its folder", open_for(&own("vm"), DELETE));
    says("use its pipe", open_pipe(&var("ELPIS_TEST_PIPE")));
    says("use another box's pipe", open_pipe(&var("ELPIS_TEST_OTHER_PIPE")));
    says("read another box's disk", File::open(dir.join("other")).is_ok());
    says("read a private file", File::open(dir.join("private")).is_ok());
    says("find a private file", dir.join("private").exists());
    says("list the folder it is in", std::fs::read_dir(&dir).is_ok());
    says("add to that folder", std::fs::write(dir.join("planted"), "").is_ok());
    says("read the start folder", std::fs::read_dir(PathBuf::from(var("USERPROFILE"))).is_ok());
    says("connect to this PC", std::net::TcpStream::connect_timeout(&var("ELPIS_TEST_TCP").parse().unwrap(), std::time::Duration::from_secs(2)).is_ok());
    says("run a program", std::process::Command::new(r"C:\Windows\System32\whoami.exe").stdout(Stdio::null()).status().is_ok());
    // SAFETY: a plain call; the handle, if any, ends with this process
    let parent = |rights| !unsafe { OpenProcess(rights, 0, var("ELPIS_TEST_PARENT").parse().unwrap()) }.is_null();
    says("control who started it", parent(PROCESS_VM_WRITE) || parent(PROCESS_VM_OPERATION) || parent(PROCESS_CREATE_THREAD) || parent(PROCESS_DUP_HANDLE));
    says("read a variable with a key", std::env::var("A_KEY_OF_MINE").is_ok());

    // What it is held back from by the job it is put in, once it is
    let start = std::time::Instant::now();
    while !Path::new(&var("ELPIS_TEST_HELD")).exists() {
        assert!(start.elapsed().as_secs() < 20, "nobody put it in a job");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    says("be kept from the clipboard", kept_from_clipboard());
    says("read the clipboard", reads_clipboard());
}

#[test]
fn a_contained_process_can_use_what_it_was_let_in_to_and_nothing_else() {
    let dir = temp_dir("contained");
    let own = dir.join("own");
    std::fs::create_dir_all(own.join("vm")).unwrap();
    std::fs::create_dir(own.join("layers")).unwrap();
    let layers: Vec<PathBuf> = (0..LAYERS).map(|i| own.join("layers").join(i.to_string())).collect();
    for file in layers.iter().cloned().chain([own.join("layer"), own.join("disk"), dir.join("other"), dir.join("private")]) {
        std::fs::write(file, "x").unwrap();
    }
    let (ours, theirs) = (format!("elpis-test-ours-{}", std::process::id()), format!("elpis-test-theirs-{}", std::process::id()));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let _in_runtime = runtime.enter();
    // Each serves one client, so every run gets its own
    let listen = || [&ours, &theirs].map(|name| pipe::listen(name, name).unwrap());
    let pipe_of = |name: &str| pipe::address(name, name).unwrap();
    let variables = [
        ("ELPIS_TEST_INSIDE", dir.to_string_lossy().into_owned()),
        ("ELPIS_TEST_PIPE", pipe_of(&ours)),
        ("ELPIS_TEST_OTHER_PIPE", pipe_of(&theirs)),
        ("ELPIS_TEST_TCP", address.to_string()),
        ("ELPIS_TEST_PARENT", std::process::id().to_string()),
        ("A_KEY_OF_MINE", "secret".into()),
    ];
    let args = ["--exact", "contained::inside", "--nocapture", "--test-threads=1"].map(String::from);
    let exe = std::env::current_exe().unwrap();

    // The control: the same program, not contained, can do all of it
    let pipes = listen();
    std::fs::write(dir.join("held"), "").unwrap();
    let free = std::process::Command::new(&exe).args(&args).envs(variables.clone()).env("ELPIS_TEST_HELD", dir.join("held")).output().unwrap();
    let free = String::from_utf8_lossy(&free.stdout).into_owned();
    drop(pipes);
    std::fs::write(own.join("disk"), "x").unwrap();
    let _ = std::fs::remove_file(dir.join("planted"));

    // The other box has its file too, so that it is let in to by someone
    let start = |container: &str, allowed: &[(PathBuf, Access)]| {
        let _pipes = listen();
        let told = dir.join(container);
        std::fs::create_dir(&told).unwrap();
        let allowed = [allowed, &[(told.clone(), Access::Read)]].concat();
        let (mut said, stdout) = std::io::pipe().unwrap();
        let held = told.join("held");
        let variables = [&variables[..], &[("ELPIS_TEST_HELD", held.to_string_lossy().into_owned())]].concat();
        for (name, value) in &variables {
            // SAFETY: no other test of this program reads or sets these
            unsafe { std::env::set_var(name, value) };
        }
        let process = start_contained(container, &exe, &args, Some(&stdout), &allowed);
        for (name, _) in &variables {
            // SAFETY: as above
            unsafe { std::env::remove_var(name) };
        }
        drop(stdout);
        let mut process = process.unwrap();
        Leash::new().unwrap().hold(Some(process.id())).unwrap();
        std::fs::write(&held, "").unwrap();
        let mut text = String::new();
        said.read_to_string(&mut text).unwrap();
        let status = process.wait().unwrap();
        forget_container(container);
        assert!(status.success(), "{status}: {text}");
        text
    };
    let other = start(&theirs, &[(dir.join("other"), Access::Write)]);
    let mut allowed = vec![(own.join("layer"), Access::Read), (own.join("disk"), Access::Write), (own.join("vm"), Access::Write), (own.join("gone"), Access::Read)];
    allowed.extend(layers.into_iter().map(|l| (l, Access::Read)));
    let contained = start(&ours, &allowed);

    let (mut in_job, own_process) = (0, std::process::id());
    // SAFETY: plain calls with a valid out pointer; the handle ends with this process
    unsafe { IsProcessInJob(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, own_process), std::ptr::null_mut(), &mut in_job) };
    let could = |text: &str, what: &str| text.lines().find_map(|l| l.strip_prefix(&format!("{what}="))).unwrap_or_else(|| panic!("nothing about {what}: {text}")) == "true";
    for what in ["read a layer", "read all of an image's layers", "write its disk", "make and remove files in its folder", "use its pipe"] {
        assert!(could(&free, what) && could(&contained, what), "can't {what}\n{contained}\n{free}");
    }
    for what in [
        "write a layer", "remove its disk", "change who may use its disk", "remove its folder", "use another box's pipe", "read another box's disk", "read a private file",
        "find a private file", "list the folder it is in", "add to that folder", "read the start folder", "connect to this PC", "run a program", "control who started it",
        "read a variable with a key",
    ] {
        assert!(could(&free, what), "nobody can {what}, so this tests nothing\n{free}");
        assert!(!could(&contained, what), "it can {what}\n{contained}");
    }
    // Windows allows this limit only for what isn't in a job already, as it is if we are in one ourselves
    let kept = could(&contained, "be kept from the clipboard");
    assert!(kept || in_job != 0, "{contained}");
    assert!(!kept || !could(&contained, "read the clipboard"), "{contained}");
    println!("in a job: {in_job}, kept from the clipboard: {kept}, could read it before: {}", could(&free, "read the clipboard"));

    // The other box is refused ours as ours is refused its own
    assert!(could(&other, "read another box's disk") && could(&other, "use another box's pipe"), "{other}");
    assert!(!could(&other, "read a layer") && !could(&other, "use its pipe"), "{other}");
    assert_eq!(std::fs::read_to_string(own.join("disk")).unwrap(), "changed");
}

/// What a thread can open with the rights of the process `pid`.
fn open_as(pid: u32, paths: &[PathBuf]) -> Vec<Result<(), std::io::ErrorKind>> {
    // SAFETY: plain calls with valid out pointers; the handles are closed, and the thread gets its own rights back
    unsafe {
        let process = OwnedHandle::from_raw_handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid));
        let (mut token, mut its) = (std::ptr::null_mut(), std::ptr::null_mut());
        assert_ne!(OpenProcessToken(process.as_raw_handle(), TOKEN_DUPLICATE | TOKEN_QUERY, &mut token), 0, "{}", std::io::Error::last_os_error());
        let token = OwnedHandle::from_raw_handle(token);
        assert_ne!(DuplicateTokenEx(token.as_raw_handle(), TOKEN_IMPERSONATE | TOKEN_QUERY, std::ptr::null(), SecurityImpersonation, TokenImpersonation, &mut its), 0);
        let its = OwnedHandle::from_raw_handle(its);
        assert_ne!(SetThreadToken(std::ptr::null(), its.as_raw_handle()), 0);
        let opened = paths.iter().map(|p| OpenOptions::new().access_mode(GENERIC_READ).share_mode(7).open(p).map(drop).map_err(|e| e.kind())).collect();
        assert_ne!(RevertToSelf(), 0);
        opened
    }
}

#[test]
#[ignore = "boots a VM: needs WHP or KVM, the guest built and `cargo build --release` (see the crate README)"]
fn the_vms_process_can_open_only_its_own_boxes_files() {
    let (shared, private) = (temp_dir("conf-shared"), temp_dir("conf-private"));
    std::fs::write(shared.join("f"), "x").unwrap();
    std::fs::write(private.join("f"), "x").unwrap();
    let b = TestBox::create("confined", "alpine:3.20", &["--workspace", &shared.to_string_lossy()]);
    let other = TestBox::create("confined-other", "alpine:3.20", &[]);
    let mut owner = vm::command().args(["exec", &b.name, "--", "sleep", "300"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let start = std::time::Instant::now();
    while b.sh_if_running("echo up").is_none() {
        assert!(start.elapsed().as_secs() < 60, "the box never came up");
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    // The box can use its share, though the process it is in may not open a file of it
    let used = b.sh_if_running(&format!("cat \"$(mount | grep virtiofs | grep {} | head -1 | awk '{{print $3}}')/f\"", shared.file_name().unwrap().to_string_lossy()));
    let log = std::fs::read_to_string(b.work().join("bundle/vm/shim.log")).unwrap();
    let pid = log.lines().find_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()?["pid"].as_str()?.parse().ok()).expect("no pid in shim.log");

    // Its disk is open for it alone while it runs, so that one isn't tried here
    let own = [b.work().join("bundle/config.json"), b.work().join("bundle/vm/krun.log")];
    let not_own = [shared.join("f"), private.join("f"), other.work().join("rwlayer.img"), other.work().join("bundle/config.json"), b.work().join("network-policy.json"), b.work().join("box.json")];
    let (own_opened, not_own_opened) = (open_as(pid, &own), open_as(pid, &not_own));
    let _ = owner.kill();
    let _ = owner.wait();
    assert!(used.is_some_and(|text| text.contains('x')), "the box can't read its share");
    assert!(own.iter().chain(&not_own).all(|p| File::open(p).is_ok()), "this user can open them all");
    assert!(own_opened.iter().all(|r| r.is_ok()), "{own:?}: {own_opened:?}");
    assert!(not_own_opened.iter().all(|r| *r == Err(std::io::ErrorKind::PermissionDenied)), "{not_own:?}: {not_own_opened:?}");
}
