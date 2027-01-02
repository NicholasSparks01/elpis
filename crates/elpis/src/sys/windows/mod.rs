//! Windows: Win32 calls for processes, files, credentials and the console.

mod appcontainer;
pub mod console;
pub mod pipe;
pub mod secrets;
mod share_files;

pub use appcontainer::{NO_ACCESS_LISTS, NOT_YOURS, Process, contained, forget_container, start_contained};
pub use share_files::{ShareOpener, ask_for_share};

use super::ProcessSample;
use std::fs::File;
use std::io;
use std::net::IpAddr;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE, SYSTEMTIME};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::SystemInformation::GetLocalTime;

/// "HH:mm:ss.fff" in local time.
pub fn local_time() -> String {
    let mut t: SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe { GetLocalTime(&mut t) };
    format!("{:02}:{:02}:{:02}.{:03}", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds)
}

/// (pid, parent pid, exe name) for every running process.
fn processes() -> Vec<(u32, u32, String)> {
    let mut list = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return list;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snapshot, &mut entry);
        while ok != 0 {
            let len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
            list.push((entry.th32ProcessID, entry.th32ParentProcessID, String::from_utf16_lossy(&entry.szExeFile[..len])));
            ok = Process32NextW(snapshot, &mut entry);
        }
        CloseHandle(snapshot);
    }
    list
}

/// The shim's "start" launcher starts the long-lived shim as its child, then exits. It has other children
/// too (its console host), so match the executable name.
pub fn find_child(parent: u32, exe: &str) -> Option<u32> {
    processes().into_iter().find(|(_, p, name)| *p == parent && name.eq_ignore_ascii_case(exe)).map(|(pid, ..)| pid)
}

/// Works even for the shim, whose process object Sailor locks down.
pub fn process_exists(pid: u32) -> bool {
    processes().iter().any(|(p, ..)| *p == pid)
}

/// When `pid` started, in a form only good for comparing: with its id it names one process, also after a restart or a
/// change of the clock.
pub fn process_started(pid: u32) -> Option<String> {
    created(pid).map(|t| t.to_string())
}

/// Whether `pid` is a process that was already running at `at_ms` (Unix milliseconds). Windows reuses process ids,
/// after a restart above all, so an id noted down earlier may now belong to an unrelated program. A process we may
/// not query isn't one of ours, so it counts as unrelated. Goes by the clock, so it can be wrong after that was
/// changed; [`process_started`] isn't.
pub fn process_running_since(pid: u32, at_ms: u64) -> bool {
    // FILETIME counts 100 ns units from 1601
    created(pid).is_some_and(|t| t / 10_000 <= at_ms + 11_644_473_600_000)
}

/// When `pid` was created, as a FILETIME: noted down by Windows then, and not changed when the clock is. None if it has
/// ended or we may not ask.
fn created(pid: u32) -> Option<u64> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    if !process_exists(pid) {
        return None; // exited, though someone may still hold a handle to it
    }
    // SAFETY: plain Win32 calls with valid out pointers; the handle is closed
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut t: [FILETIME; 4] = std::mem::zeroed();
        let [created, exited, kernel, user] = &mut t;
        let ok = GetProcessTimes(handle, created, exited, kernel, user) != 0;
        CloseHandle(handle);
        ok.then(|| (u64::from(t[0].dwHighDateTime) << 32) | u64::from(t[0].dwLowDateTime))
    }
}

/// Sailor's hardened DACL still allows limited-query access.
pub fn sample_process(pid: u32) -> Option<ProcessSample> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX};
    use windows_sys::Win32::System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let (mut created, mut exited, mut kernel, mut user): (FILETIME, FILETIME, FILETIME, FILETIME) =
            (std::mem::zeroed(), std::mem::zeroed(), std::mem::zeroed(), std::mem::zeroed());
        let mut mem: PROCESS_MEMORY_COUNTERS_EX = std::mem::zeroed();
        mem.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        let times_ok = GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) != 0;
        let mem_ok = GetProcessMemoryInfo(handle, &mut mem as *mut _ as *mut _, mem.cb) != 0;
        CloseHandle(handle);
        if !times_ok || !mem_ok {
            return None;
        }
        let ft = |t: FILETIME| (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime);
        Some(ProcessSample { cpu_time: ft(kernel) + ft(user), private_bytes: mem.PrivateUsage as u64, taken: std::time::Instant::now() })
    }
}

/// (total, available) physical memory in bytes.
pub fn host_memory() -> (u64, u64) {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    unsafe {
        let mut status: MEMORYSTATUSEX = std::mem::zeroed();
        status.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut status) == 0 {
            return (0, 0);
        }
        (status.ullTotalPhys, status.ullAvailPhys)
    }
}

/// Lets `file` have holes. Do it before setting the length, or the whole size is allocated.
pub fn mark_sparse(file: &File) -> io::Result<()> {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
    let mut returned = 0u32;
    // SAFETY: valid handle; FSCTL_SET_SPARSE takes no input
    let ok = unsafe { DeviceIoControl(file.as_raw_handle() as _, FSCTL_SET_SPARSE, std::ptr::null(), 0, std::ptr::null_mut(), 0, &mut returned, std::ptr::null_mut()) };
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Copy a sparse file, writing only the ranges that hold data, so a mostly-empty 8 GB disk image stays small.
pub fn sparse_copy(src: &Path, dst: &Path) -> std::io::Result<()> {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{FILE_ALLOCATED_RANGE_BUFFER, FSCTL_QUERY_ALLOCATED_RANGES};

    let mut input = std::fs::File::open(src)?;
    let len = input.metadata()?.len();
    let mut output = std::fs::File::create(dst)?;
    let mut returned = 0u32;
    let _ = mark_sparse(&output); // a filesystem without sparse files still gets a whole copy
    output.set_len(len)?;

    let mut ranges = Vec::new();
    let mut query = FILE_ALLOCATED_RANGE_BUFFER { FileOffset: 0, Length: len as i64 };
    loop {
        let mut buf = vec![FILE_ALLOCATED_RANGE_BUFFER { FileOffset: 0, Length: 0 }; 512];
        let size = std::mem::size_of::<FILE_ALLOCATED_RANGE_BUFFER>();
        // SAFETY: in/out buffers are sized as passed; ERROR_MORE_DATA (234) means call again from the last range
        let ok = unsafe {
            DeviceIoControl(
                input.as_raw_handle() as _,
                FSCTL_QUERY_ALLOCATED_RANGES,
                &query as *const _ as _,
                size as u32,
                buf.as_mut_ptr() as _,
                (buf.len() * size) as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        let more = ok == 0 && std::io::Error::last_os_error().raw_os_error() == Some(234);
        if ok == 0 && !more {
            return Err(std::io::Error::last_os_error());
        }
        let got = &buf[..returned as usize / size];
        ranges.extend(got.iter().map(|r| (r.FileOffset as u64, r.Length as u64)));
        match (more, got.last()) {
            (true, Some(last)) => {
                let next = (last.FileOffset + last.Length) as u64;
                query = FILE_ALLOCATED_RANGE_BUFFER { FileOffset: next as i64, Length: (len - next) as i64 };
            }
            _ => break,
        }
    }

    super::copy_ranges(&mut input, &mut output, ranges)?;
    output.set_len(len)?;
    output.sync_all()
}

/// Disk space a (possibly sparse or compressed) file actually takes.
pub fn allocated_size(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{GetCompressedFileSizeW, INVALID_FILE_SIZE};
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut high = 0u32;
    // SAFETY: NUL-terminated path, valid out pointer
    let low = unsafe { GetCompressedFileSizeW(wide.as_ptr(), &mut high) };
    if low == INVALID_FILE_SIZE && std::io::Error::last_os_error().raw_os_error() != Some(0) {
        return None;
    }
    Some(((high as u64) << 32) | low as u64)
}

/// Make `pid` end when this process does, however it ends (Ctrl-C, closed window, crash): it joins a
/// kill-on-close job object whose only handle this process holds until it exits.
fn tie_to_this_process(pid: u32) -> std::io::Result<()> {
    use std::sync::OnceLock;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_WRITECLIPBOARD, JOBOBJECT_BASIC_UI_RESTRICTIONS, JobObjectBasicUIRestrictions,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE};

    // An app container doesn't keep a process from the clipboard, where people have passwords; a job can
    let keep_from_clipboard = |job: usize, keep: bool| {
        let limits = JOBOBJECT_BASIC_UI_RESTRICTIONS { UIRestrictionsClass: if keep { JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_WRITECLIPBOARD } else { 0 } };
        // SAFETY: a job that is never closed, and the structure this kind of limit has
        unsafe { SetInformationJobObject(job as _, JobObjectBasicUIRestrictions, &limits as *const _ as _, size_of_val(&limits) as u32) };
    };
    static JOB: OnceLock<usize> = OnceLock::new();
    let job = *JOB.get_or_init(|| {
        // SAFETY: plain Win32 calls; the handle is kept (never closed) for the life of the process
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if !job.is_null() {
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as _,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                keep_from_clipboard(job as usize, true);
            }
            job as usize
        }
    });
    if job == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: valid pid lookup; the process handle is closed after assignment
    unsafe {
        let process = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
        if process.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let mut ok = AssignProcessToJobObject(job as _, process);
        if ok == 0 {
            // Some programs that start us put what we start in a job that allows none with such limits below it
            keep_from_clipboard(job, false);
            ok = AssignProcessToJobObject(job as _, process);
        }
        let err = std::io::Error::last_os_error();
        CloseHandle(process);
        if ok == 0 { Err(err) } else { Ok(()) }
    }
}

/// Ends the shim, and the VM in it, when this process does. Here that is a job object, joined by [`Leash::hold`].
pub struct Leash;

impl Leash {
    pub fn new() -> io::Result<Leash> {
        Ok(Leash)
    }

    /// Set the shim's launcher up to be held.
    pub fn prepare(&self, launcher: &mut Command) {
        no_window(launcher);
    }

    /// Hold the shim, once it runs.
    pub fn hold(&mut self, shim: Option<u32>) -> io::Result<()> {
        tie_to_this_process(shim.ok_or_else(|| io::Error::other("couldn't find the shim process"))?)
    }
}

/// A Windows path (`C:\…`, `\\server\…`), as opposed to a guest path or a bundle-relative one.
pub fn is_host_path(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')) || s.starts_with(r"\\")
}

/// Keeps a console program from opening a window.
pub fn no_window(cmd: &mut Command) {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

/// Keeps Windows from opening a message box, which waits for someone to close it, when a program that this one starts from
/// now on lacks a library.
pub fn no_error_boxes() {
    use windows_sys::Win32::System::Diagnostics::Debug::{GetErrorMode, SEM_FAILCRITICALERRORS, SetErrorMode};
    // SAFETY: plain calls; the programs it starts inherit the mode
    unsafe { SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS) };
}

/// Whether the shim ended like this because the hypervisor's own libraries aren't there, and what to do about that.
pub fn no_hypervisor_libraries(shim: std::process::ExitStatus) -> Option<&'static str> {
    const STATUS_DLL_NOT_FOUND: u32 = 0xC000_0135;
    let what = "Windows Hypervisor Platform isn't there: turn it on in \"Turn Windows features on or off\" and restart";
    (shim.code() == Some(STATUS_DLL_NOT_FOUND as i32)).then_some(what)
}

/// Whether a file is open elsewhere (a running VM holds its writable layer open).
pub fn file_in_use(path: &Path) -> bool {
    path.exists() && std::fs::OpenOptions::new().read(true).write(true).share_mode(0).open(path).is_err()
}

/// Opens the lock file at `path` for this process alone; None while someone else has it. Windows closes it if its
/// owner dies, so an interrupted one is never held.
pub fn claim_file(path: &Path) -> io::Result<Option<File>> {
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    let mut denied = 0;
    loop {
        match std::fs::OpenOptions::new().write(true).create(true).truncate(false).share_mode(0).open(path) {
            Ok(file) => return Ok(Some(file)),
            Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => return Ok(None),
            // What a lock file in the middle of being deleted gives; for longer than that, it's a real refusal
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) && denied < 20 => denied += 1,
            Err(e) => return Err(e),
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Gives up a claim and removes its file.
pub fn release_claim(file: File, path: &Path) {
    drop(file);
    // Fails if someone waiting has it already, and then it's theirs to delete
    let _ = std::fs::remove_file(path);
}

/// The default data folder.
pub fn data_folder() -> PathBuf {
    PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default()).join("elpis")
}

/// Makes `dir` for this user alone. The user's profile already is, so there is nothing to add.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)
}

/// Writes a file only this user can read, as everything in the user's profile is.
pub fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    std::fs::write(path, data)
}

/// Docker Sandboxes' `libexec` folder: its shim, Sailor, the guest kernel and rootfs, and `mkfs.*`.
pub fn sbx_libexec() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_default()).join(r"DockerSandboxes\libexec"))
}

/// The folder a box's AF_UNIX sockets are in: its own.
pub fn socket_dir(work: &Path) -> io::Result<PathBuf> {
    Ok(work.to_owned())
}

/// Where the box in `work` has its socket `name`, in a folder that exists.
pub fn socket_path(work: &Path, name: &str) -> io::Result<PathBuf> {
    Ok(work.join(name))
}

/// Where the shim of the box in `work` has its socket `name`, in a folder that may not exist yet.
pub fn shim_socket_path(work: &Path, name: &str) -> io::Result<PathBuf> {
    Ok(work.join("bundle").join("vm").join(name))
}

/// Removes a stopped box's socket folder; here it goes with the box's own.
pub fn remove_socket_dir(_work: &Path) {}

/// Ends a connection for both sides, and with it any read or write of it that another thread is stuck in.
pub fn end_connection(stream: &std::net::TcpStream) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::System::IO::CancelIoEx;
    let _ = stream.shutdown(std::net::Shutdown::Both);
    // A write that is already waiting for room goes on waiting after that; a later one fails by itself
    // SAFETY: an open socket; without an OVERLAPPED it cancels all of this process's I/O on it
    unsafe { CancelIoEx(stream.as_raw_socket() as _, std::ptr::null()) };
}

/// Returns when the user asks this program to stop (Ctrl-C).
pub async fn stop_requested() -> io::Result<()> {
    tokio::signal::ctrl_c().await
}

/// Opens `program` in a new terminal tab; None if this OS has no way to that we know.
pub fn open_terminal(title: &str, program: &Path, args: &[std::ffi::OsString]) -> Option<io::Result<()>> {
    let mut cmd = Command::new("wt.exe");
    cmd.args(["new-tab", "--title", title]).arg(program);
    for arg in args {
        // wt.exe splits its own command line on ';' (one tab per part); '\;' is a literal semicolon
        match arg.to_str() {
            Some(text) => cmd.arg(text.replace(';', r"\;")),
            None => cmd.arg(arg),
        };
    }
    no_window(&mut cmd);
    Some(cmd.spawn().map(|_| ()))
}

/// The host's first configured DNS server.
pub fn dns_server() -> Option<IpAddr> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FIXED_INFO_W2KSP1, GetNetworkParams};
    // SAFETY: the buffer is as large as GetNetworkParams asked for, and aligned for the struct
    unsafe {
        let mut len: u32 = 0;
        GetNetworkParams(std::ptr::null_mut(), &mut len);
        let words = (len.max(size_of::<FIXED_INFO_W2KSP1>() as u32) as usize).div_ceil(8);
        let mut buf = vec![0u64; words]; // u64 storage keeps the struct's pointers aligned
        let info = buf.as_mut_ptr() as *mut FIXED_INFO_W2KSP1;
        if GetNetworkParams(info, &mut len) != 0 {
            return None;
        }
        let raw = &(*info).DnsServerList.IpAddress.String;
        let text: String = raw.iter().take_while(|&&c| c != 0).map(|&c| c as u8 as char).collect();
        text.trim().parse().ok()
    }
}

/// Encrypts `data` for this Windows account (DPAPI). Tied to `context`, so what was sealed for one can't stand in for
/// another.
pub fn seal(data: &[u8], context: &str) -> anyhow::Result<Vec<u8>> {
    dpapi(data, context, true)
}

/// What [`seal`] sealed; None if it's damaged or another account's. Never an error here: nothing has to be unlocked first.
pub fn unseal(data: &[u8], context: &str) -> anyhow::Result<Option<Vec<u8>>> {
    Ok(dpapi(data, context, false).ok())
}

fn dpapi(data: &[u8], context: &str, seal: bool) -> anyhow::Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData};
    let blob = |b: &[u8]| CRYPT_INTEGER_BLOB { cbData: b.len() as u32, pbData: b.as_ptr() as *mut u8 };
    let (input, entropy) = (blob(data), blob(context.as_bytes()));
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    // SAFETY: the input blobs outlive the call; on success `out` is memory freed with LocalFree below
    let ok = unsafe {
        if seal {
            CryptProtectData(&input, std::ptr::null(), &entropy, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        } else {
            CryptUnprotectData(&input, std::ptr::null_mut(), &entropy, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        }
    };
    if ok == 0 {
        anyhow::bail!("{}", io::Error::last_os_error());
    }
    let bytes = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
    unsafe { LocalFree(out.pbData as _) };
    Ok(bytes)
}
