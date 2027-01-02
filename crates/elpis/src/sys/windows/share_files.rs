//! The engine opens the files of a box's shared folders, and gives the open files to the VM's process. That process
//! handles everything the guest sends, so a guest may have taken it over: then it may still have the files of these
//! shares, and nothing else. So that it can be denied the rest, it must need no right to open files by name.
//!
//! The shim connects to a pipe once per share and asks as libkrun's [`ShareFiles`]; the engine answers with libkrun's
//! own [`LocalFiles`], after [`Guard`] has checked the request. An open file is duplicated into the shim's process.

use super::appcontainer::PipeSecurity;
use crate::shares::Share;
use krun_devices::virtio::fs::share_files::{KnownFile, LocalFiles, NameIn, OpenFlags, RenameMode, ShareFiles};
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_PIPE_CONNECTED,
    GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_APPEND_DATA, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_ATTRIBUTES,
    FILE_WRITE_DATA, GetFileInformationByHandle, PIPE_ACCESS_DUPLEX, SYNCHRONIZE,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcess, PROCESS_DUP_HANDLE};

// NtCreateFile's own values, which windows-sys has under its driver features
const FILE_OPEN: u32 = 1;
/// The last of them; 0 is FILE_SUPERSEDE, which nobody needs
const FILE_OVERWRITE_IF: u32 = 5;
const FILE_DIRECTORY_FILE: u32 = 0x1;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const FILE_OPEN_REPARSE_POINT: u32 = 0x20_0000;

/// More than any request needs: two paths of Windows' greatest length, in two bytes a character
const MAX_REQUEST: u32 = 4 * 32 * 1024 + 1024;

fn refused() -> io::Error {
    io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32)
}

fn malformed() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

// ---------------------------------------------------------------- what may be asked

/// The files of one share, for a process that may ask for anything.
struct Guard {
    files: LocalFiles,
    read_only: bool,
    /// The file IDs given out so far. An ID finds any file on the volume, so no other will do; without one, a file is
    /// found by its path.
    known: HashSet<u64>,
    volume: u32,
}

const READ: u32 = GENERIC_READ | FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
const CHANGE: u32 = GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES;
const OPTIONS: u32 = FILE_DIRECTORY_FILE | FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT;

/// Files remembered before starting over, so that a guest can't fill the engine's memory by making ever more of them.
const MAX_KNOWN: usize = 1 << 20;

impl Guard {
    fn new(share: &Share) -> io::Result<Guard> {
        // libkrun opens a share's root with an NT path, so it must be absolute
        let files = LocalFiles::new(&std::path::absolute(&share.path)?.to_string_lossy())?;
        let (volume, id) = identity(&files.root()?)?;
        Ok(Guard { files, read_only: share.read_only, known: HashSet::from([id]), volume })
    }

    /// Opens with `open` what `flags` ask for, as far as it may be had.
    fn open(&mut self, flags: &OpenFlags, open: impl Fn(&LocalFiles, &OpenFlags) -> io::Result<(OwnedHandle, bool)>) -> io::Result<(OwnedHandle, bool)> {
        let (access, options) = (flags.desired_access, flags.create_options);
        let sound = access & !(READ | CHANGE | DELETE) == 0 && options & !OPTIONS == 0 && (FILE_OPEN..=FILE_OVERWRITE_IF).contains(&flags.create_disposition);
        if !sound || self.read_only && (access & !READ != 0 || flags.create_disposition != FILE_OPEN) {
            return Err(refused());
        }
        // A folder that can be changed can be made a junction, and then we would follow it to wherever it leads. So a
        // folder is only given to be read or deleted; `set_attributes` does the rest
        let folder = |options| OpenFlags { desired_access: access & !CHANGE | FILE_READ_ATTRIBUTES, create_options: options, ..*flags };
        let opened = if options & FILE_DIRECTORY_FILE != 0 {
            open(&self.files, &folder(options))
        } else if access & CHANGE == 0 || options & FILE_NON_DIRECTORY_FILE != 0 {
            open(&self.files, flags)
        } else {
            match open(&self.files, &OpenFlags { create_options: options | FILE_NON_DIRECTORY_FILE, ..*flags }) {
                // What Windows says of a folder here, among others
                Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) && flags.create_disposition == FILE_OPEN => {
                    open(&self.files, &folder(options | FILE_DIRECTORY_FILE)).map_err(|_| e)
                }
                opened => opened,
            }
        }?;
        // Fails for a file opened only to be deleted, which nobody will look for
        if let Ok((volume, id)) = identity(&opened.0)
            && volume == self.volume
        {
            if self.known.len() >= MAX_KNOWN {
                self.known.clear();
            }
            self.known.insert(id);
        }
        Ok(opened)
    }

    fn known<'a>(&self, file: &'a AskedFile) -> KnownFile<'a> {
        KnownFile { id: file.id.filter(|id| self.known.contains(id)), path: &file.path }
    }

    fn name<'a>(&self, at: &'a AskedName) -> NameIn<'a> {
        NameIn { dir: self.known(&at.dir), name: &at.name }
    }

    fn answer(&mut self, request: Request) -> io::Result<(Option<OwnedHandle>, bool)> {
        let changes = matches!(request, Request::Rename(..) | Request::Link(..) | Request::Symlink(..) | Request::SetAttributes(..));
        if changes && self.read_only {
            return Err(refused());
        }
        let opened = match request {
            Request::Root => (self.files.root()?, false),
            Request::OpenPath(path, flags, junctions) => self.open(&flags, |files, flags| files.open_path(&path, flags, junctions))?,
            Request::OpenKnown(file, flags) => {
                let file = self.known(&file);
                self.open(&flags, |files, flags| Ok((files.open_known(&file, flags)?, false)))?
            }
            Request::OpenIn(at, flags) => {
                let at = self.name(&at);
                self.open(&flags, |files, flags| files.open_in(&at, flags))?
            }
            Request::Rename(from, to, mode) => return self.files.rename(&self.name(&from), &self.name(&to), mode).map(|()| (None, false)),
            Request::Link(existing, new) => return self.files.link(&existing, &self.name(&new)).map(|()| (None, false)),
            Request::Symlink(target, at) => return self.files.symlink(&target, &self.name(&at)).map(|()| (None, false)),
            Request::SetAttributes(file, read_only, atime, mtime) => {
                return self.files.set_attributes(&self.known(&file), read_only, atime, mtime).map(|()| (None, false));
            }
        };
        Ok((Some(opened.0), opened.1))
    }
}

/// A file's volume and ID.
fn identity(file: &OwnedHandle) -> io::Result<(u32, u64)> {
    // SAFETY: an open file and a valid out pointer
    let info = unsafe {
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        if GetFileInformationByHandle(file.as_raw_handle(), &mut info) == 0 {
            return Err(io::Error::last_os_error());
        }
        info
    };
    Ok((info.dwVolumeSerialNumber, u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow)))
}

// ---------------------------------------------------------------- on the pipe

struct AskedFile {
    id: Option<u64>,
    path: PathBuf,
}

struct AskedName {
    dir: AskedFile,
    name: PathBuf,
}

/// A call of [`ShareFiles`].
enum Request {
    Root,
    OpenPath(PathBuf, OpenFlags, bool),
    OpenKnown(AskedFile, OpenFlags),
    OpenIn(AskedName, OpenFlags),
    Rename(AskedName, AskedName, RenameMode),
    Link(PathBuf, AskedName),
    Symlink(PathBuf, AskedName),
    SetAttributes(AskedFile, Option<bool>, Option<u64>, Option<u64>),
}

/// Writes a request: its length, its kind, its fields. Numbers are little-endian, text is counted UTF-16 as Windows has
/// it, and what may be absent has a byte before it that says so.
struct Asking(Vec<u8>);

impl Asking {
    fn new(kind: u8) -> Asking {
        Asking(vec![0, 0, 0, 0, kind])
    }

    fn byte(mut self, n: u8) -> Self {
        self.0.push(n);
        self
    }

    fn u32(mut self, n: u32) -> Self {
        self.0.extend(n.to_le_bytes());
        self
    }

    fn option(mut self, n: Option<u64>) -> Self {
        self.0.push(n.is_some().into());
        self.0.extend(n.unwrap_or_default().to_le_bytes());
        self
    }

    fn text(mut self, text: &OsStr) -> Self {
        let start = self.0.len();
        self = self.u32(0);
        self.0.extend(text.encode_wide().flat_map(u16::to_le_bytes));
        let count = (self.0.len() - start - 4) as u32 / 2;
        self.0[start..start + 4].copy_from_slice(&count.to_le_bytes());
        self
    }

    fn flags(self, f: &OpenFlags) -> Self {
        self.u32(f.desired_access).u32(f.create_disposition).u32(f.create_options)
    }

    fn known(self, file: &KnownFile) -> Self {
        self.option(file.id).text(file.path.as_os_str())
    }

    fn name(self, at: &NameIn) -> Self {
        self.known(&at.dir).text(at.name.as_os_str())
    }

    fn done(mut self) -> Vec<u8> {
        let length = (self.0.len() - 4) as u32;
        self.0[..4].copy_from_slice(&length.to_le_bytes());
        self.0
    }
}

/// Reads a request's fields, trusting none of it.
struct Asked<'a>(&'a [u8]);

impl Asked<'_> {
    fn take<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let (taken, rest) = self.0.split_first_chunk().ok_or_else(malformed)?;
        self.0 = rest;
        Ok(*taken)
    }

    fn u32(&mut self) -> io::Result<u32> {
        self.take().map(u32::from_le_bytes)
    }

    fn bool(&mut self) -> io::Result<bool> {
        match self.take()? {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(malformed()),
        }
    }

    fn option(&mut self) -> io::Result<Option<u64>> {
        let given = self.bool()?;
        let n = u64::from_le_bytes(self.take()?);
        Ok(given.then_some(n))
    }

    fn text(&mut self) -> io::Result<PathBuf> {
        let length = (self.u32()? as usize).checked_mul(2).filter(|&n| n <= self.0.len()).ok_or_else(malformed)?;
        let (text, rest) = self.0.split_at(length);
        self.0 = rest;
        let wide: Vec<u16> = text.as_chunks().0.iter().map(|&c| u16::from_le_bytes(c)).collect();
        Ok(OsString::from_wide(&wide).into())
    }

    fn flags(&mut self) -> io::Result<OpenFlags> {
        Ok(OpenFlags { desired_access: self.u32()?, create_disposition: self.u32()?, create_options: self.u32()? })
    }

    fn known(&mut self) -> io::Result<AskedFile> {
        Ok(AskedFile { id: self.option()?, path: self.text()? })
    }

    fn name(&mut self) -> io::Result<AskedName> {
        Ok(AskedName { dir: self.known()?, name: self.text()? })
    }

    fn request(mut self) -> io::Result<Request> {
        let request = match self.take()? {
            [1] => Request::Root,
            [2] => Request::OpenPath(self.text()?, self.flags()?, self.bool()?),
            [3] => Request::OpenKnown(self.known()?, self.flags()?),
            [4] => Request::OpenIn(self.name()?, self.flags()?),
            [5] => {
                let (from, to) = (self.name()?, self.name()?);
                let mode = match self.take()? {
                    [0] => RenameMode::Replace,
                    [1] => RenameMode::NoReplace,
                    [2] => RenameMode::Exchange,
                    _ => return Err(malformed()),
                };
                Request::Rename(from, to, mode)
            }
            [6] => Request::Link(self.text()?, self.name()?),
            [7] => Request::Symlink(self.text()?, self.name()?),
            [8] => {
                let file = self.known()?;
                let read_only = match self.take()? {
                    [0] => None,
                    [1] => Some(false),
                    [2] => Some(true),
                    _ => return Err(malformed()),
                };
                Request::SetAttributes(file, read_only, self.option()?, self.option()?)
            }
            _ => return Err(malformed()),
        };
        if self.0.is_empty() { Ok(request) } else { Err(malformed()) }
    }
}

/// An answer: a Windows error or 0, the open file's handle in the process that asked or 0, and whether it was created.
const ANSWER: usize = 13;

fn answer(result: io::Result<(u64, bool)>) -> [u8; ANSWER] {
    let (error, handle, created) = match result {
        Ok((handle, created)) => (0, handle, created),
        Err(e) => (e.raw_os_error().map_or(ERROR_INVALID_PARAMETER, |e| e as u32).max(1), 0, false),
    };
    let mut answer = [0; ANSWER];
    answer[..4].copy_from_slice(&error.to_le_bytes());
    answer[4..12].copy_from_slice(&handle.to_le_bytes());
    answer[12] = created.into();
    answer
}

// ---------------------------------------------------------------- the engine's side

/// Opens the files of a box's shares for its shim, until it is dropped or the shim ends.
pub struct ShareOpener {
    address: String,
    security: Arc<PipeSecurity>,
    /// What the shim's first connection gets
    first: Option<OwnedHandle>,
    shares: Option<Vec<(String, Guard)>>,
    stopped: Arc<AtomicBool>,
}

impl ShareOpener {
    /// For a shim that is yet to be started, in `container`. The pipe is there from now on, but answers only once
    /// [`Self::serve`] says to whom.
    pub fn new(name: &str, shares: &[Share], container: &str) -> io::Result<ShareOpener> {
        let (address, security) = (super::pipe::address(name, container)?, PipeSecurity::of(container)?);
        let first = instance(&address, FILE_FLAG_FIRST_PIPE_INSTANCE, &security)?;
        let open = |s: &Share| Ok((s.tag.clone(), Guard::new(s).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", s.path.display())))?));
        let shares = shares.iter().map(open).collect::<io::Result<_>>()?;
        Ok(ShareOpener { address, security: Arc::new(security), first: Some(first), shares: Some(shares), stopped: Arc::default() })
    }

    /// Where the shim finds us, if there is anything to ask for.
    pub fn address(&self) -> Option<&str> {
        self.shares.as_ref().is_none_or(|s| !s.is_empty()).then_some(&*self.address)
    }

    /// Answers the shim from now on, and no other process.
    pub fn serve(&mut self, shim: Option<u32>) -> io::Result<()> {
        if self.address().is_none() {
            return Ok(());
        }
        let pid = shim.ok_or_else(|| io::Error::other("couldn't find the shim process"))?;
        // SAFETY: a plain call; the handle is ours to close. Holding it keeps the pid from being used again
        let shim = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid) };
        if shim.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: just opened, and nobody else has it
        let shim = Arc::new(unsafe { OwnedHandle::from_raw_handle(shim) });
        let (Some(mut pipe), Some(shares)) = (self.first.take(), self.shares.take()) else { return Ok(()) };
        // Each goes to the connection that asks for it, and there is one of those per share
        let shares = Arc::new(Mutex::new(shares));
        let (address, security, stopped) = (self.address.clone(), self.security.clone(), self.stopped.clone());
        std::thread::Builder::new().name("shares".into()).spawn(move || {
            loop {
                let connected = accept(&pipe);
                if stopped.load(Ordering::SeqCst) {
                    return;
                }
                // One more instance before this one is used, so the name never goes away
                let Ok(next) = instance(&address, 0, &security) else { return };
                let pipe = std::mem::replace(&mut pipe, next);
                if connected.is_ok() && client(&pipe) == Some(pid) {
                    let (shim, shares) = (shim.clone(), shares.clone());
                    // A connection that fails is the shim's to notice
                    let _ = std::thread::Builder::new().name("share".into()).spawn(move || attend(pipe.into(), &shares, &shim));
                }
            }
        })?;
        Ok(())
    }
}

impl Drop for ShareOpener {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        // Wakes the thread that waits for a connection
        let _ = super::pipe::open(&self.address, Duration::ZERO);
    }
}

fn instance(address: &str, first: u32, security: &PipeSecurity) -> io::Result<OwnedHandle> {
    let name: Vec<u16> = OsStr::new(address).encode_wide().chain([0]).collect();
    let mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    // SAFETY: a terminated name, and security that lives through the call
    let pipe = unsafe { CreateNamedPipeW(name.as_ptr(), PIPE_ACCESS_DUPLEX | first, mode, PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, security.as_ptr()) };
    if pipe == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just made, and nobody else has it
    Ok(unsafe { OwnedHandle::from_raw_handle(pipe) })
}

fn accept(pipe: &OwnedHandle) -> io::Result<()> {
    // SAFETY: a pipe of ours, made for calls that wait
    if unsafe { ConnectNamedPipe(pipe.as_raw_handle(), std::ptr::null_mut()) } == 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(ERROR_PIPE_CONNECTED as i32) {
            return Err(e);
        }
    }
    Ok(())
}

/// The process at the other end.
fn client(pipe: &OwnedHandle) -> Option<u32> {
    let mut pid = 0;
    // SAFETY: a pipe of ours and a valid out pointer
    (unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } != 0).then_some(pid)
}

/// Answers one connection until it ends, or sends what makes no sense.
fn attend(pipe: File, shares: &Mutex<Vec<(String, Guard)>>, shim: &OwnedHandle) -> io::Result<()> {
    let mut requests = BufReader::new(&pipe);
    let mut request = Vec::new();
    let mut next = |request: &mut Vec<u8>| {
        let mut length = [0; 4];
        requests.read_exact(&mut length)?;
        let length = Some(u32::from_le_bytes(length)).filter(|&n| n <= MAX_REQUEST).ok_or_else(malformed)?;
        request.resize(length as usize, 0);
        requests.read_exact(request)
    };
    // The share's tag comes first
    next(&mut request)?;
    let share = {
        let mut shares = shares.lock().unwrap();
        shares.iter().position(|(tag, _)| tag.as_bytes() == request).map(|i| shares.swap_remove(i).1)
    };
    let Some(mut guard) = share else {
        return (&pipe).write_all(&answer(Err(io::Error::from_raw_os_error(ERROR_FILE_NOT_FOUND as i32))));
    };
    (&pipe).write_all(&answer(Ok((0, false))))?;
    loop {
        next(&mut request)?;
        let result = guard.answer(Asked(&request).request()?).and_then(|(file, created)| Ok((file.map_or(Ok(0), |f| hand_over(f, shim))?, created)));
        (&pipe).write_all(&answer(result))?;
    }
}

/// Moves an open file into the shim's process, and returns its handle there.
fn hand_over(file: OwnedHandle, shim: &OwnedHandle) -> io::Result<u64> {
    let mut theirs = std::ptr::null_mut();
    // SAFETY: two open handles and a valid out pointer. This closes ours whether or not it succeeds
    let done = unsafe {
        let options = DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE;
        DuplicateHandle(GetCurrentProcess(), file.into_raw_handle(), shim.as_raw_handle(), &mut theirs, 0, 0, options)
    };
    if done == 0 { Err(io::Error::last_os_error()) } else { Ok(theirs as u64) }
}

// ---------------------------------------------------------------- the shim's side

/// The files of a share, opened by the engine.
#[derive(Debug)]
struct AskedFiles(Mutex<File>);

/// The files of the share called `tag`, opened by the engine at `address`.
pub fn ask_for_share(address: &str, tag: &str) -> io::Result<Arc<dyn ShareFiles>> {
    let files = AskedFiles(Mutex::new(super::pipe::open(address, Duration::from_secs(5))?));
    let mut hello = (tag.len() as u32).to_le_bytes().to_vec();
    hello.extend(tag.as_bytes());
    files.ask(&hello)?;
    Ok(Arc::new(files))
}

impl AskedFiles {
    fn ask(&self, request: &[u8]) -> io::Result<(Option<OwnedHandle>, bool)> {
        let mut answer = [0; ANSWER];
        {
            let mut pipe = self.0.lock().unwrap();
            pipe.write_all(request)?;
            pipe.read_exact(&mut answer)?;
        }
        let mut answer = Asked(&answer);
        match answer.u32()? {
            0 => {}
            e => return Err(io::Error::from_raw_os_error(e as i32)),
        }
        let handle = u64::from_le_bytes(answer.take()?);
        // SAFETY: the engine has just put it in this process, for us
        let file = (handle != 0).then(|| unsafe { OwnedHandle::from_raw_handle(handle as usize as _) });
        Ok((file, answer.bool()?))
    }

    fn ask_to_open(&self, request: Asking) -> io::Result<(OwnedHandle, bool)> {
        let (file, created) = self.ask(&request.done())?;
        Ok((file.ok_or_else(malformed)?, created))
    }
}

impl ShareFiles for AskedFiles {
    fn root(&self) -> io::Result<OwnedHandle> {
        self.ask_to_open(Asking::new(1)).map(|(file, _)| file)
    }

    fn open_path(&self, path: &Path, flags: &OpenFlags, junctions: bool) -> io::Result<(OwnedHandle, bool)> {
        self.ask_to_open(Asking::new(2).text(path.as_os_str()).flags(flags).byte(junctions.into()))
    }

    fn open_known(&self, file: &KnownFile, flags: &OpenFlags) -> io::Result<OwnedHandle> {
        self.ask_to_open(Asking::new(3).known(file).flags(flags)).map(|(file, _)| file)
    }

    fn open_in(&self, at: &NameIn, flags: &OpenFlags) -> io::Result<(OwnedHandle, bool)> {
        self.ask_to_open(Asking::new(4).name(at).flags(flags))
    }

    fn rename(&self, from: &NameIn, to: &NameIn, mode: RenameMode) -> io::Result<()> {
        let mode = match mode {
            RenameMode::Replace => 0,
            RenameMode::NoReplace => 1,
            RenameMode::Exchange => 2,
        };
        self.ask(&Asking::new(5).name(from).name(to).byte(mode).done()).map(drop)
    }

    fn link(&self, existing: &Path, new: &NameIn) -> io::Result<()> {
        self.ask(&Asking::new(6).text(existing.as_os_str()).name(new).done()).map(drop)
    }

    fn symlink(&self, target: &Path, at: &NameIn) -> io::Result<()> {
        self.ask(&Asking::new(7).text(target.as_os_str()).name(at).done()).map(drop)
    }

    fn set_attributes(&self, file: &KnownFile, read_only: Option<bool>, atime: Option<u64>, mtime: Option<u64>) -> io::Result<()> {
        let read_only = read_only.map_or(0, |ro| 1 + u8::from(ro));
        self.ask(&Asking::new(8).known(file).byte(read_only).option(atime).option(mtime).done()).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(bytes: &[u8]) -> io::Result<Request> {
        Asked(&bytes[4..]).request()
    }

    #[test]
    fn a_request_arrives_as_it_was_sent() {
        let flags = OpenFlags { desired_access: 1, create_disposition: 2, create_options: 3 };
        // Windows allows names that aren't text
        let odd = PathBuf::from(OsString::from_wide(&[0xd800, 0x61, 0xe9]));
        let (file, gone) = (KnownFile { id: Some(u64::MAX), path: &odd }, KnownFile { id: None, path: Path::new("") });
        let (from, to) = (NameIn { dir: file, name: Path::new("a") }, NameIn { dir: gone, name: &odd });

        let Request::OpenPath(path, f, true) = asked(&Asking::new(2).text(odd.as_os_str()).flags(&flags).byte(1).done()).unwrap() else { panic!() };
        assert_eq!((path, f.desired_access, f.create_disposition, f.create_options), (odd.clone(), 1, 2, 3));
        let Request::Rename(f, t, RenameMode::Exchange) = asked(&Asking::new(5).name(&from).name(&to).byte(2).done()).unwrap() else { panic!() };
        assert_eq!((f.dir.id, f.dir.path, f.name), (Some(u64::MAX), odd.clone(), "a".into()));
        assert_eq!((t.dir.id, t.dir.path, t.name), (None, PathBuf::new(), odd.clone()));
        let Request::SetAttributes(f, Some(true), None, Some(7)) = asked(&Asking::new(8).known(&file).byte(2).option(None).option(Some(7)).done()).unwrap() else {
            panic!()
        };
        assert_eq!(f.path, odd);
    }

    #[test]
    fn nonsense_is_no_request() {
        let good = Asking::new(3).known(&KnownFile { id: Some(1), path: Path::new("ab") }).u32(1).u32(1).u32(0).done();
        assert!(asked(&good).is_ok());
        for cut in 5..good.len() {
            assert!(asked(&good[..cut]).is_err(), "{cut} bytes accepted");
        }
        assert!(asked(&[&good[..], &[0]].concat()).is_err(), "more than a request accepted");
        for kind in [0, 9, 255] {
            assert!(asked(&Asking::new(kind).done()).is_err());
        }
        // A text that says it is longer than all there is
        assert!(asked(&Asking::new(6).u32(u32::MAX).done()).is_err());
    }

    #[test]
    fn what_was_opened_is_forgotten_before_it_fills_the_memory() {
        let dir = elpis_testdir::temp_dir("known");
        let mut guard = Guard::new(&Share { tag: "t".into(), path: dir.to_path_buf(), read_only: false, file: None }).unwrap();
        guard.known = (0..MAX_KNOWN as u64).collect();
        let look = OpenFlags { desired_access: FILE_READ_ATTRIBUTES, create_disposition: FILE_OPEN, create_options: FILE_SYNCHRONOUS_IO_NONALERT };
        guard.open(&look, |files, flags| files.open_path(Path::new(""), flags, true)).unwrap();
        assert_eq!(guard.known.len(), 1);
    }
}
