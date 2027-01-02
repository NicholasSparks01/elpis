//! Unix sockets standing in for named pipes, in a folder only this user can open. Each box has its own in there: its VM's
//! process may connect to what is in it, and to no other box's. Their names are hashes, because container and exec ids can
//! be longer than a socket's path may be.

use super::{create_private_dir, runtime_dir, short_name};
use std::io;
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::net::{UnixListener, UnixStream};

/// What the listening side gets for each client.
pub type ServerStream = UnixStream;
pub type ClientStream = UnixStream;
/// A client that blocks, for plain threads.
pub type BlockingStream = std::os::unix::net::UnixStream;

/// Where the pipes of the box confined in `container` are, which may not exist.
pub fn folder(container: &str) -> io::Result<PathBuf> {
    Ok(runtime_dir()?.join(format!("{}.pipes", short_name(container.as_bytes()))))
}

pub fn address(name: &str, container: &str) -> io::Result<String> {
    Ok(folder(container)?.join(format!("{}.pipe", short_name(name.as_bytes()))).to_string_lossy().into_owned())
}

pub struct Listener {
    socket: UnixListener,
    path: PathBuf,
}

/// A pipe that clients can already open, for a process that is not yet running tokio.
pub struct Bound {
    socket: std::os::unix::net::UnixListener,
    path: PathBuf,
}

/// Fails if the box already has a pipe called `name`.
pub fn bind(name: &str, container: &str) -> io::Result<Bound> {
    create_private_dir(&folder(container)?)?;
    let path = PathBuf::from(address(name, container)?);
    // The file of a listener that died stays. Asked with the wrong kind of socket, a live one refuses for that reason;
    // a real connection would take the place of the client it waits for
    if UnixDatagram::unbound()?.connect(&path).is_err_and(|e| e.kind() == io::ErrorKind::ConnectionRefused) {
        let _ = std::fs::remove_file(&path);
    }
    Ok(Bound { socket: std::os::unix::net::UnixListener::bind(&path)?, path })
}

impl Bound {
    /// Where others find it.
    pub fn address(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }

    pub fn listen(self) -> io::Result<Listener> {
        self.socket.set_nonblocking(true)?;
        Ok(Listener { socket: UnixListener::from_std(self.socket)?, path: self.path })
    }
}

/// A pipe that exists from now on; fails if the box already has one called `name`.
pub fn listen(name: &str, container: &str) -> io::Result<Listener> {
    bind(name, container)?.listen()
}

impl Listener {
    /// Waits for the only client there will be.
    pub async fn accept_one(self) -> io::Result<ServerStream> {
        Ok(self.socket.accept().await?.0)
    }

    /// Waits for the next client.
    pub async fn accept(&mut self) -> io::Result<ServerStream> {
        Ok(self.socket.accept().await?.0)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Clears up after a listener that ended without doing so itself.
pub fn remove(address: &str) {
    let _ = std::fs::remove_file(address);
}

/// Whether a pipe that couldn't be opened may only not be there yet.
fn not_yet(e: &io::Error) -> bool {
    use io::ErrorKind::{ConnectionRefused, NotFound, WouldBlock};
    matches!(e.kind(), NotFound | ConnectionRefused | WouldBlock)
}

/// Opens a pipe, retrying while nobody listens there yet.
pub async fn connect(address: &str, patience: Duration) -> io::Result<ClientStream> {
    let started = Instant::now();
    loop {
        match UnixStream::connect(address).await {
            Err(e) if not_yet(&e) && started.elapsed() < patience => tokio::time::sleep(Duration::from_millis(50)).await,
            done => return done,
        }
    }
}

/// [`connect`] for a thread that may block.
pub fn open(address: &str, patience: Duration) -> io::Result<BlockingStream> {
    let started = Instant::now();
    loop {
        match BlockingStream::connect(address) {
            Err(e) if not_yet(&e) && started.elapsed() < patience => std::thread::sleep(Duration::from_millis(20)),
            done => return done,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_dead_listeners_name_can_be_used_again_but_not_a_live_ones() {
        let name = format!("elpis-test-dead-{}", std::process::id());
        let path = address(&name, &name).unwrap();
        create_private_dir(&folder(&name).unwrap()).unwrap();
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap()); // leaves its file, as a killed process does
        assert!(std::fs::exists(&path).unwrap());
        let live = listen(&name, &name).unwrap();
        assert_eq!(listen(&name, &name).err().unwrap().kind(), io::ErrorKind::AddrInUse);
        drop(live);
        assert!(!std::fs::exists(&path).unwrap());
        super::super::forget_container(&name);
        assert!(!std::fs::exists(folder(&name).unwrap()).unwrap());
    }
}
