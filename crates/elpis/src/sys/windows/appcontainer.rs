//! Runs a VM's process in an AppContainer, where Windows refuses it what is this user's, but for the files it is let in
//! to. That process handles everything a guest sends, so a guest that finds a flaw there has what the process has.
//!
//! Every box has its own container, registered with Windows for as long as the box runs. Each file it needs gets an entry
//! in its access list, for a capability that stands for this file and this kind of access and that only the processes that
//! need the file are started with. So a file that many boxes use has one entry and not one for each, and there is nothing
//! to take back when a box is gone.

use super::super::Access;
use sha2::{Digest, Sha256};
use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{self, PipeWriter};
use std::marker::PhantomData;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GENERIC_ALL, GENERIC_READ, GENERIC_WRITE, HANDLE, HANDLE_FLAG_INHERIT, LocalFree, SetHandleInformation, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, NO_MULTIPLE_TRUSTEE, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, EqualSid, FreeSid, GetAce, GetLengthSid, GetTokenInformation, INHERIT_ONLY_ACE, INHERITED_ACE,
    OBJECT_INHERIT_ACE, PSID, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES, TOKEN_APPCONTAINER_INFORMATION, TOKEN_QUERY, TOKEN_USER, TokenAppContainerSid,
    TokenIsAppContainer, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_REMOTE_PROTOCOL_INFO, FILE_TRAVERSE,
    FileRemoteProtocolInfo, GetFileInformationByHandleEx, GetVolumeInformationByHandleW, READ_CONTROL, WRITE_DAC,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DETACHED_PROCESS, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcessToken, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

// Win32 constants that windows-sys has under features used for nothing else
const FILE_PERSISTENT_ACLS: u32 = 0x8;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const SE_GROUP_ENABLED: u32 = 0x4;
const PROCESS_CREATION_CHILD_PROCESS_RESTRICTED: u32 = 1;
/// No extensions that other programs install in every process; no code made at run time; no libraries from the network,
/// from folders that a confined process can write, or from elsewhere when Windows has one of that name.
const MITIGATIONS: u64 = 1 << 32 | 1 << 36 | 1 << 52 | 1 << 56 | 1 << 60;

/// Why a file can't be opened to a contained process
pub const NOT_YOURS: &str = "it isn't yours to let it use";
pub const NO_ACCESS_LISTS: &str = "it is on a drive without access lists, or on the network";

/// A security identifier of Windows' app containers (S-1-15-…), laid out as Windows has it.
#[derive(Clone, Debug, PartialEq)]
struct Sid(Vec<u32>);

/// What a capability needs in front of its hash
const CAPABILITY: [u32; 2] = [3, 1024];
/// The capability `hypervisorPlatform`, without which Windows Hypervisor Platform refuses a contained process. (Like every
/// capability it is the SHA-256 of its name in capitals, as UTF-16.)
const HYPERVISOR: [u32; 8] = [1350733694, 1533467442, 3402045280, 1710179238, 1008639688, 2282869650, 3611451526, 669908847];
/// Every app container there is, which Windows lets in to its own files and to Program Files
const ALL_CONTAINERS: [u32; 2] = [2, 1];

impl Sid {
    fn new(parts: &[&[u32]]) -> Sid {
        let parts = parts.concat();
        let mut words = vec![u32::from_le_bytes([1, parts.len() as u8, 0, 0]), u32::from_le_bytes([0, 0, 0, 15])];
        words.extend(parts);
        Sid(words)
    }

    /// SAFETY: `sid` must be a valid SID.
    unsafe fn copy(sid: PSID) -> Sid {
        // SAFETY: a SID is aligned for its numbers and as long as it says
        unsafe { Sid(std::slice::from_raw_parts(sid as *const u32, GetLengthSid(sid) as usize / 4).to_vec()) }
    }

    fn as_ptr(&self) -> PSID {
        self.0.as_ptr() as PSID
    }

    /// As in `S-1-15-2-1`.
    fn text(&self) -> String {
        let [_, _, a, b] = self.0[0].to_le_bytes();
        let [c, d, e, f] = self.0[1].to_le_bytes();
        let authority = u64::from_be_bytes([0, 0, a, b, c, d, e, f]);
        self.0[2..].iter().fold(format!("S-1-{authority}"), |text, n| format!("{text}-{n}"))
    }

    /// The capability to use `path` for what `kind` says.
    fn of_file(path: &Path, kind: &str) -> Sid {
        let mut hash = Sha256::new_with_prefix(format!("elpis {kind} "));
        hash.update(path.as_os_str().as_encoded_bytes());
        let hash = hash.finalize();
        let words: Vec<u32> = hash.as_chunks().0.iter().map(|w| u32::from_le_bytes(*w)).collect();
        Sid::new(&[&CAPABILITY, &words])
    }
}

fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

fn cannot(why: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, why.into())
}

/// The error in an HRESULT.
fn result(hr: i32) -> io::Result<()> {
    match hr {
        0.. => Ok(()),
        // One of Win32's
        _ if hr as u32 >> 16 == 0x8007 => Err(io::Error::from_raw_os_error(hr & 0xffff)),
        _ => Err(io::Error::from_raw_os_error(hr)),
    }
}

fn succeeded(ok: i32) -> io::Result<()> {
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

// ---------------------------------------------------------------- the container

/// The name Windows knows a container by, which may have 64 characters.
fn name(container: &str) -> Vec<u16> {
    let hash = Sha256::digest(container.as_bytes());
    wide(hash[..16].iter().fold(String::from("elpis."), |name, b| name + &format!("{b:02x}")))
}

/// The container's identity. It follows from the name, so it is known before the container is there.
fn identity(container: &str) -> io::Result<Sid> {
    let mut sid = null_mut();
    // SAFETY: a terminated name and a valid out pointer; the SID is copied and freed
    unsafe {
        result(DeriveAppContainerSidFromAppContainerName(name(container).as_ptr(), &mut sid))?;
        let copy = Sid::copy(sid);
        FreeSid(sid);
        Ok(copy)
    }
}

/// Registers the container with Windows, which starts nothing in one it doesn't know.
fn register(container: &str) -> io::Result<()> {
    let (name, mut sid) = (name(container), null_mut());
    let title = wide("Elpis VM");
    // SAFETY: terminated text and a valid out pointer; the SID is freed
    let made = unsafe {
        let hr = CreateAppContainerProfile(name.as_ptr(), title.as_ptr(), title.as_ptr(), null(), 0, &mut sid);
        if !sid.is_null() {
            FreeSid(sid);
        }
        result(hr)
    };
    match made {
        // Left by a run that was interrupted
        Err(e) if e.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) => Ok(()),
        made => made,
    }
}

/// Has Windows forget a container whose process has ended, and remove the folder it made for it.
pub fn forget_container(container: &str) {
    // SAFETY: a terminated name. One that isn't there is no matter
    unsafe { DeleteAppContainerProfile(name(container).as_ptr()) };
}

/// Something of a process's token.
fn token_information(what: i32) -> io::Result<Vec<u64>> {
    // SAFETY: plain calls with valid out pointers and the buffer's real size; u64s keep what is in it aligned
    unsafe {
        let mut token = null_mut();
        succeeded(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token))?;
        let token = OwnedHandle::from_raw_handle(token);
        let (mut buf, mut len) = (vec![0u64; 64], 0);
        succeeded(GetTokenInformation(token.as_raw_handle(), what, buf.as_mut_ptr() as _, size_of_val(&buf[..]) as u32, &mut len))?;
        Ok(buf)
    }
}

/// For a process in a container, the folder of its pipes as the others see it. It can make none elsewhere.
pub(super) fn own_pipes() -> Option<&'static str> {
    static FOLDER: OnceLock<Option<String>> = OnceLock::new();
    let find = || {
        if token_information(TokenIsAppContainer).ok()?[0] as u32 == 0 {
            return None;
        }
        let info = token_information(TokenAppContainerSid).ok()?;
        // SAFETY: Windows has filled it in with this structure, and the SID it points to is in the same buffer
        let sid = unsafe { Sid::copy((*(info.as_ptr() as *const TOKEN_APPCONTAINER_INFORMATION)).TokenAppContainer) };
        let mut session = 0;
        // SAFETY: a valid out pointer
        succeeded(unsafe { ProcessIdToSessionId(std::process::id(), &mut session) }).ok()?;
        Some(format!(r"\\.\pipe\Sessions\{session}\AppContainerNamedObjects\{}\", sid.text()))
    };
    FOLDER.get_or_init(find).as_deref()
}

/// Whether this process is in a container.
pub fn contained() -> bool {
    own_pipes().is_some()
}

/// Who may open a pipe: this user, as by default, and the process in the container.
pub(super) struct PipeSecurity(SECURITY_ATTRIBUTES);

impl PipeSecurity {
    pub fn of(container: &str) -> io::Result<PipeSecurity> {
        let user = token_information(TokenUser)?;
        // SAFETY: as in `own_pipes`
        let user = unsafe { Sid::copy((*(user.as_ptr() as *const TOKEN_USER)).User.Sid) };
        let text = format!(
            "D:P(A;;{GENERIC_ALL:#x};;;{})(A;;{GENERIC_ALL:#x};;;SY)(A;;{GENERIC_ALL:#x};;;BA)(A;;{:#x};;;{})",
            user.text(),
            GENERIC_READ | GENERIC_WRITE,
            identity(container)?.text()
        );
        let mut attributes = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: null_mut(), bInheritHandle: 0 };
        // SAFETY: terminated text and a valid out pointer; freed on drop
        succeeded(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(text).as_ptr(), SDDL_REVISION_1, &mut attributes.lpSecurityDescriptor, null_mut())
        })?;
        Ok(PipeSecurity(attributes))
    }

    pub fn as_ptr(&self) -> *const SECURITY_ATTRIBUTES {
        &self.0
    }
}

impl Drop for PipeSecurity {
    fn drop(&mut self) {
        // SAFETY: allocated by the call in `of`
        unsafe { LocalFree(self.0.lpSecurityDescriptor) };
    }
}

// SAFETY: it is only read once made
unsafe impl Send for PipeSecurity {}
unsafe impl Sync for PipeSecurity {}

// ---------------------------------------------------------------- what it is let in to

/// An entry of an access list: the rights, and what in a folder has them.
type Entry = (u32, u32);

fn entries(access: Access, folder: bool) -> Vec<Entry> {
    const BELOW: u32 = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
    const CHANGE: u32 = FILE_GENERIC_READ | FILE_GENERIC_WRITE;
    match (access, folder) {
        (Access::Read, false) => vec![(FILE_GENERIC_READ, 0)],
        (Access::Read, true) => vec![(FILE_GENERIC_READ | FILE_TRAVERSE, BELOW)],
        (_, false) => vec![(CHANGE, 0)],
        // What is in it, but not the folder itself, can be removed
        (_, true) => vec![(CHANGE | FILE_TRAVERSE, 0), (CHANGE | FILE_TRAVERSE | DELETE, BELOW | INHERIT_ONLY_ACE)],
    }
}

/// Lets processes with the returned capability use a file, or a folder and all in it. None if they all may already, or
/// there is no such file, which is for whoever needs it to say. An error of the kind `Unsupported` if it can't be done here.
fn allow(path: &Path, access: Access) -> io::Result<Option<Sid>> {
    let open = |rights| {
        // A folder that a contained process can write may have been made a junction by it, to have us let it in elsewhere
        let itself = if access == Access::Read { 0 } else { FILE_FLAG_OPEN_REPARSE_POINT };
        OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL | rights).custom_flags(FILE_FLAG_BACKUP_SEMANTICS | itself).open(path)
    };
    let (file, ours) = match open(WRITE_DAC) {
        Ok(file) => (file, true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        // Not our file, as when an administrator installed it
        Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => (open(0)?, false),
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if meta.is_symlink() {
        return Err(io::Error::other("it is a link; remove it"));
    }
    // A socket is a reparse point too, and has no other path
    let real = if access == Access::Read { std::fs::canonicalize(path)? } else { std::path::absolute(path)? };
    let wanted = entries(access, meta.is_dir());
    let mut list = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: an open file and valid out pointers; the list is in the descriptor, freed below
    let err = unsafe { GetSecurityInfo(file.as_raw_handle(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, null_mut(), null_mut(), &mut list, null_mut(), &mut descriptor) };
    if err != 0 {
        return Err(io::Error::from_raw_os_error(err as i32));
    }
    let done = (|| {
        if access == Access::Read && has(list, &Sid::new(&[&ALL_CONTAINERS]), &wanted) {
            return Ok(None);
        }
        let sid = Sid::of_file(&real, if access == Access::Read { "read" } else { "write" });
        if has(list, &sid, &wanted) {
            return Ok(Some(sid));
        }
        if !ours {
            return Err(cannot(NOT_YOURS));
        }
        if !keeps_access_lists(&file) {
            return Err(cannot(NO_ACCESS_LISTS));
        }
        add(&file, list, &sid, &wanted)?;
        Ok(Some(sid))
    })();
    // SAFETY: allocated by GetSecurityInfo
    unsafe { LocalFree(descriptor) };
    done
}

/// Whether the access list has every one of these entries for `sid`.
fn has(list: *const ACL, sid: &Sid, wanted: &[Entry]) -> bool {
    if list.is_null() {
        return false;
    }
    // SAFETY: a valid list, and as many entries as it says; one of this type is an ACCESS_ALLOWED_ACE with the SID at its end
    let found: Vec<Entry> = unsafe {
        let entry = |i| {
            let mut ace = null_mut();
            (GetAce(list, i, &mut ace) != 0).then_some(ace as *const ACCESS_ALLOWED_ACE)
        };
        let all = (0..(*list).AceCount.into()).filter_map(entry);
        let of_sid = all.filter(|&ace| (*ace).Header.AceType == ACCESS_ALLOWED_ACE_TYPE && EqualSid(&raw const (*ace).SidStart as PSID, sid.as_ptr()) != 0);
        of_sid.map(|ace| ((*ace).Mask, u32::from((*ace).Header.AceFlags) & !INHERITED_ACE)).collect()
    };
    wanted.iter().all(|(rights, whose)| found.iter().any(|(r, w)| r & rights == *rights && w == whose))
}

fn add(file: &File, list: *const ACL, sid: &Sid, wanted: &[Entry]) -> io::Result<()> {
    let entry = |&(rights, whose): &Entry| EXPLICIT_ACCESS_W {
        grfAccessPermissions: rights,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: whose,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.as_ptr() as _,
        },
    };
    let (new, mut changed): (Vec<_>, _) = (wanted.iter().map(entry).collect(), null_mut());
    // SAFETY: valid entries, whose SID outlives the calls, a valid list, and an open file; the new list is freed
    unsafe {
        let mut err = SetEntriesInAclW(new.len() as u32, new.as_ptr(), list, &mut changed);
        if err == 0 {
            err = SetSecurityInfo(file.as_raw_handle(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, null_mut(), null_mut(), changed, null());
            LocalFree(changed as _);
        }
        if err == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(err as i32)) }
    }
}

fn keeps_access_lists(file: &File) -> bool {
    let mut flags = 0;
    // SAFETY: an open file, and out pointers that are valid or may be null
    unsafe {
        let mut remote: FILE_REMOTE_PROTOCOL_INFO = std::mem::zeroed();
        let remote = GetFileInformationByHandleEx(file.as_raw_handle(), FileRemoteProtocolInfo, &mut remote as *mut _ as _, size_of_val(&remote) as u32) != 0;
        !remote && GetVolumeInformationByHandleW(file.as_raw_handle(), null_mut(), 0, null_mut(), null_mut(), &mut flags, null_mut(), 0) != 0 && flags & FILE_PERSISTENT_ACLS != 0
    }
}

// ---------------------------------------------------------------- the process

/// A process that was started, contained or not.
pub struct Process {
    handle: OwnedHandle,
    id: u32,
}

impl From<std::process::Child> for Process {
    fn from(child: std::process::Child) -> Process {
        Process { id: child.id(), handle: child.into() }
    }
}

impl Process {
    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn kill(&mut self) -> io::Result<()> {
        // SAFETY: a process we hold open
        succeeded(unsafe { TerminateProcess(self.handle.as_raw_handle(), 1) })
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        // SAFETY: a process we hold open
        unsafe { WaitForSingleObject(self.handle.as_raw_handle(), INFINITE) };
        self.try_wait()?.ok_or_else(io::Error::last_os_error)
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let mut code = 0;
        // SAFETY: a process we hold open and a valid out pointer
        unsafe {
            if WaitForSingleObject(self.handle.as_raw_handle(), 0) != WAIT_OBJECT_0 {
                return Ok(None);
            }
            succeeded(GetExitCodeProcess(self.handle.as_raw_handle(), &mut code))?;
        }
        Ok(Some(ExitStatus::from_raw(code)))
    }
}

/// Starts `program` in `container`, where of this user's files it can use those in `allowed`; it can't start programs or
/// use the network. Of our variables it gets only what it needs. An error of the kind `Unsupported` means that it can't be
/// contained on this PC; any other, that something is wrong.
pub fn start_contained(container: &str, program: &Path, args: &[String], stdout: Option<&PipeWriter>, allowed: &[(PathBuf, Access)]) -> io::Result<Process> {
    let mut capabilities = vec![Sid::new(&[&CAPABILITY, &HYPERVISOR])];
    for (path, access) in allowed {
        let sid = allow(path, *access).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
        capabilities.extend(sid.filter(|sid| !capabilities.contains(sid)));
    }
    register(container)?;
    let identity = identity(container)?;
    let mut capabilities: Vec<_> = capabilities.iter().map(|sid| SID_AND_ATTRIBUTES { Sid: sid.as_ptr(), Attributes: SE_GROUP_ENABLED }).collect();
    let security = SECURITY_CAPABILITIES {
        AppContainerSid: identity.as_ptr(),
        Capabilities: capabilities.as_mut_ptr(),
        CapabilityCount: capabilities.len() as u32,
        Reserved: 0,
    };

    // It gets these handles and no others
    let nothing = OpenOptions::new().read(true).write(true).open("NUL")?;
    let [nowhere, out] = [nothing.as_raw_handle(), stdout.map_or(nothing.as_raw_handle(), |s| s.as_raw_handle())];
    let mut handles: Vec<HANDLE> = vec![nowhere, out];
    handles.dedup();
    for handle in &handles {
        // SAFETY: a plain call on a handle that is open
        succeeded(unsafe { SetHandleInformation(*handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) })?;
    }

    let mut attributes = Attributes::new(4)?;
    // SAFETY: each is what its number calls for
    unsafe {
        attributes.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, std::slice::from_ref(&security))?;
        attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &[PROCESS_CREATION_CHILD_PROCESS_RESTRICTED])?;
        attributes.set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &[MITIGATIONS])?;
    }
    let mut line = quote(program.as_os_str());
    for arg in args {
        line.push(" ");
        line.push(quote(OsStr::new(arg)));
    }
    let (program, mut line, variables) = (wide(program), wide(line), variables(std::env::vars_os()));
    // SAFETY: terminated text, structures that live through the call, and handles that are ours once it succeeds
    unsafe {
        let mut startup: STARTUPINFOEXW = std::mem::zeroed();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        (startup.StartupInfo.hStdInput, startup.StartupInfo.hStdOutput, startup.StartupInfo.hStdError) = (nowhere, out, nowhere);
        startup.lpAttributeList = attributes.list();
        let mut process: PROCESS_INFORMATION = std::mem::zeroed();
        let flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS;
        succeeded(CreateProcessW(program.as_ptr(), line.as_mut_ptr(), null(), null(), 1, flags, variables.as_ptr() as _, null(), &startup.StartupInfo, &mut process))?;
        CloseHandle(process.hThread);
        Ok(Process { handle: OwnedHandle::from_raw_handle(process.hProcess), id: process.dwProcessId })
    }
}

/// The extended attributes of a process to be. Windows keeps only where their values are until it makes the process, so
/// this borrows them: one that was gone by then would leave the process without that restriction, and nobody told.
struct Attributes<'a>(Vec<u64>, PhantomData<&'a ()>);

impl<'a> Attributes<'a> {
    fn new(count: u32) -> io::Result<Attributes<'a>> {
        let mut size = 0;
        // SAFETY: the first call only says how much room it takes
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size);
            let mut list = Attributes(vec![0; size.div_ceil(8)], PhantomData);
            succeeded(InitializeProcThreadAttributeList(list.0.as_mut_ptr() as _, count, 0, &mut size))?;
            Ok(list)
        }
    }

    fn list(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr() as _
    }

    /// SAFETY: `value` must be what `what` calls for.
    unsafe fn set<T>(&mut self, what: u32, value: &'a [T]) -> io::Result<()> {
        // SAFETY: as above
        succeeded(unsafe { UpdateProcThreadAttribute(self.list(), 0, what as usize, value.as_ptr() as _, size_of_val(value), null_mut(), null()) })
    }
}

impl Drop for Attributes<'_> {
    fn drop(&mut self) {
        // SAFETY: initialized in `new`
        unsafe { DeleteProcThreadAttributeList(self.list()) };
    }
}

/// One argument of a command line, so that the program gets it as it is here.
fn quote(arg: &OsStr) -> OsString {
    let (quote, backslash) = (u16::from(b'"'), u16::from(b'\\'));
    let (mut out, mut backslashes) = (vec![quote], 0);
    for c in arg.encode_wide() {
        // Backslashes are only special before a quote
        if c == quote {
            out.extend(std::iter::repeat_n(backslash, backslashes + 1));
        }
        backslashes = if c == backslash { backslashes + 1 } else { 0 };
        out.push(c);
    }
    out.extend(std::iter::repeat_n(backslash, backslashes));
    out.push(quote);
    OsString::from_wide(&out)
}

/// The environment of a contained process: of ours, what Windows and the shim use. People keep keys in the rest.
fn variables(ours: impl Iterator<Item = (OsString, OsString)>) -> Vec<u16> {
    const KEPT: [&str; 16] = [
        "GRPC_ADDRESS", "LOCALAPPDATA", "MAX_SHIM_VERSION", "NAMESPACE", "NUMBER_OF_PROCESSORS", "OS", "PATH", "PROCESSOR_ARCHITECTURE", "RUST_BACKTRACE", "SYSTEMDRIVE", "SYSTEMROOT",
        "TEMP", "TMP", "TTRPC_ADDRESS", "USERPROFILE", "WINDIR",
    ];
    let name = |n: &OsStr| n.to_string_lossy().to_ascii_uppercase();
    let mut kept: Vec<_> = ours.map(|(n, v)| (name(&n), v)).filter(|(n, _)| n.starts_with("ELPIS_") || KEPT.contains(&&**n)).collect();
    kept.sort(); // as Windows wants them
    let mut block: Vec<u16> = kept.iter().flat_map(|(n, v)| n.encode_utf16().chain([u16::from(b'=')]).chain(v.encode_wide()).chain([0])).collect();
    block.push(0);
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The entries of a file's access list that are for a capability, as `icacls` would show them.
    fn let_in(path: &Path) -> usize {
        let (file, mut list, mut descriptor) = (OpenOptions::new().access_mode(READ_CONTROL).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(path).unwrap(), null_mut::<ACL>(), null_mut());
        // SAFETY: as in `allow`
        unsafe {
            assert_eq!(GetSecurityInfo(file.as_raw_handle(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, null_mut(), null_mut(), &mut list, null_mut(), &mut descriptor), 0);
            let entries = (0..(*list).AceCount.into()).filter(|&i| {
                let mut ace = null_mut();
                assert_ne!(GetAce(list, i, &mut ace), 0);
                Sid::copy(&raw const (*(ace as *const ACCESS_ALLOWED_ACE)).SidStart as PSID).text().starts_with("S-1-15-3-1024-")
            });
            let count = entries.count();
            LocalFree(descriptor);
            count
        }
    }

    #[test]
    fn a_file_has_one_entry_however_many_boxes_use_it() {
        let dir = elpis_testdir::temp_dir("let-in");
        let (layer, folder) = (dir.join("layer"), dir.join("vm"));
        std::fs::write(&layer, "x").unwrap();
        std::fs::create_dir(&folder).unwrap();
        let first = allow(&layer, Access::Read).unwrap().unwrap();
        // However it is written
        let again = allow(&dir.join("vm").join("..").join("LAYER"), Access::Read).unwrap().unwrap();
        assert!(first == again && let_in(&layer) == 1, "{} {}", first.text(), again.text());
        // To change it is another matter than to read it, and another file is another matter too
        let change = allow(&layer, Access::Write).unwrap().unwrap();
        assert!(change != first && let_in(&layer) == 2);
        let below = allow(&folder, Access::Write).unwrap().unwrap();
        assert!(below != change && allow(&folder, Access::Sockets).unwrap().unwrap() == below);
        std::fs::write(folder.join("new"), "").unwrap();
        assert_eq!((let_in(&folder), let_in(&folder.join("new"))), (2, 1));
        assert!(allow(&dir.join("gone"), Access::Read).unwrap().is_none());
    }

    #[test]
    fn what_every_container_may_read_is_left_as_it_is() {
        let system = PathBuf::from(std::env::var("SystemRoot").unwrap()).join("System32").join("ntdll.dll");
        assert!(allow(&system, Access::Read).unwrap().is_none());
        // This user can't change that file's access list either, unless it's an administrator, who owns it no more
        assert_eq!(allow(&system, Access::Write).err().map(|e| e.kind()), Some(io::ErrorKind::Unsupported));
    }

    #[test]
    fn a_folder_that_was_made_a_link_is_not_let_in_to() {
        let dir = elpis_testdir::temp_dir("linked");
        let (private, vm) = (dir.join("private"), dir.join("vm"));
        std::fs::create_dir(&private).unwrap();
        let made = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).args([&vm, &private]).output().unwrap();
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        for access in [Access::Write, Access::Sockets] {
            assert!(allow(&vm, access).unwrap_err().to_string().contains("link"));
        }
        assert_eq!(let_in(&private), 0);
    }

    #[test]
    fn arguments_arrive_as_they_were_given() {
        for (arg, line) in [("a b", r#""a b""#), (r"C:\a b\", r#""C:\a b\\""#), (r#"a"b\"c"#, r#""a\"b\\\"c""#), ("", r#""""#), (r"\\x\y", r#""\\x\y""#)] {
            assert_eq!(quote(OsStr::new(arg)), line);
        }
    }

    #[test]
    fn a_contained_process_gets_no_variable_it_has_no_use_for() {
        let ours = [("Path", "p"), ("SOME_API_KEY", "secret"), ("SystemRoot", "s"), ("ELPIS_KERNEL", "k"), ("=C:", "x")].map(|(n, v)| (n.into(), v.into()));
        let block = String::from_utf16(&variables(ours.into_iter())).unwrap();
        assert_eq!(block, "ELPIS_KERNEL=k\0PATH=p\0SYSTEMROOT=s\0\0");
        assert_eq!(variables(std::iter::empty()), [0], "Windows takes an empty one too");
    }

    #[test]
    fn identities_are_written_as_windows_writes_them() {
        assert_eq!(Sid::new(&[&ALL_CONTAINERS]).text(), "S-1-15-2-1");
        let user = token_information(TokenUser).unwrap();
        // SAFETY: as in `PipeSecurity::of`
        assert!(unsafe { Sid::copy((*(user.as_ptr() as *const TOKEN_USER)).User.Sid) }.text().starts_with("S-1-5-"));
        assert!(identity("mybox").unwrap().text().starts_with("S-1-15-2-") && identity("mybox").unwrap() != identity("yourbox").unwrap());
        assert!(!contained());
    }
}
