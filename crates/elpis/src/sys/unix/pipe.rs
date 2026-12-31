//! Unix sockets standing in for named pipes, in a folder only this user can open. Their file names are hashes,
//! because container and exec ids can be longer than a socket's path may be.

use super::{runtime_dir, short_name};
use std::io;
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::net::{UnixListener, UnixStream};

/// What the listening side gets for each client.
pub type ServerStream = UnixStream;
pub type ClientStream = UnixStream;

pub fn address(name: &str) -> io::Result<String> {
    Ok(runtime_dir()?.join(format!("{}.pipe", short_name(name.as_bytes()))).to_string_lossy().into_owned())
}

pub struct Listener {
    socket: UnixListener,
    path: PathBuf,
}

/// A pipe that exists from now on; fails if there already is one called `name`.
pub fn listen(name: &str) -> io::Result<Listener> {
    let path = PathBuf::from(address(name)?);
    // The file of a listener that died stays. Asked with the wrong kind of socket, a live one refuses for that reason;
    // a real connection would take the place of the client it waits for
    if UnixDatagram::unbound()?.connect(&path).is_err_and(|e| e.kind() == io::ErrorKind::ConnectionRefused) {
        let _ = std::fs::remove_file(&path);
    }
    Ok(Listener { socket: UnixListener::bind(&path)?, path })
}

impl Listener {
    /// Waits for the only client there will be.
    pub async fn accept_one(self) -> io::Result<ServerStream> {
        Ok(self.socket.accept().await?.0)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Opens a pipe, retrying while nobody listens there yet.
pub async fn connect(address: &str, patience: Duration) -> io::Result<ClientStream> {
    use io::ErrorKind::{ConnectionRefused, NotFound, WouldBlock};
    let started = Instant::now();
    loop {
        match UnixStream::connect(address).await {
            Err(e) if matches!(e.kind(), NotFound | ConnectionRefused | WouldBlock) && started.elapsed() < patience => {
                tokio::time::sleep(Duration::from_millis(50)).await
            }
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
        let path = address(&name).unwrap();
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap()); // leaves its file, as a killed process does
        assert!(std::fs::exists(&path).unwrap());
        let live = listen(&name).unwrap();
        assert_eq!(listen(&name).err().unwrap().kind(), io::ErrorKind::AddrInUse);
        drop(live);
        assert!(!std::fs::exists(&path).unwrap());
    }
}
