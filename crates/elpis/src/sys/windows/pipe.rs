//! Windows named pipes. They are always two-way: the sbx shim's Go pipe client opens with read and write access,
//! which Windows refuses on an inbound-only pipe ("Access is denied").

use std::io;
use std::time::{Duration, Instant};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions};

/// What the listening side gets for each client.
pub type ServerStream = NamedPipeServer;
pub type ClientStream = NamedPipeClient;
/// A client that blocks, for plain threads.
pub type BlockingStream = std::fs::File;

pub fn address(name: &str) -> io::Result<String> {
    Ok(format!(r"\\.\pipe\{name}"))
}

pub struct Listener {
    /// The instance the next client gets
    next: NamedPipeServer,
    address: String,
}

/// A pipe's name, for a process that is not yet running tokio: here a pipe can only be made once it is.
pub struct Bound(String);

pub fn bind(name: &str) -> io::Result<Bound> {
    Ok(Bound(name.to_owned()))
}

impl Bound {
    /// Fails if there already is a pipe of this name.
    pub fn listen(self) -> io::Result<Listener> {
        listen(&self.0)
    }
}

/// A pipe with default security that exists from now on; fails if there already is one called `name`.
pub fn listen(name: &str) -> io::Result<Listener> {
    let address = address(name)?;
    Ok(Listener { next: ServerOptions::new().first_pipe_instance(true).create(&address)?, address })
}

impl Listener {
    /// Waits for the only client there will be.
    pub async fn accept_one(self) -> io::Result<ServerStream> {
        self.next.connect().await?;
        Ok(self.next)
    }

    /// Waits for the next client.
    pub async fn accept(&mut self) -> io::Result<ServerStream> {
        self.next.connect().await?;
        // One more instance before this one is handed out, so the name never goes away
        Ok(std::mem::replace(&mut self.next, ServerOptions::new().create(&self.address)?))
    }
}

/// Clears up after a listener that ended without doing so itself: Windows has already.
pub fn remove(_address: &str) {}

const ERROR_PIPE_BUSY: i32 = 231;

/// Opens a pipe, retrying while it doesn't exist yet or all its instances are busy.
pub async fn connect(address: &str, patience: Duration) -> io::Result<ClientStream> {
    let started = Instant::now();
    loop {
        match ClientOptions::new().open(address) {
            Err(e) if (e.raw_os_error() == Some(ERROR_PIPE_BUSY) || e.kind() == io::ErrorKind::NotFound) && started.elapsed() < patience => {
                tokio::time::sleep(Duration::from_millis(50)).await
            }
            done => return done,
        }
    }
}

/// [`connect`] for a thread that may block. Any failure is retried.
pub fn open(address: &str, patience: Duration) -> io::Result<BlockingStream> {
    let started = Instant::now();
    loop {
        match std::fs::OpenOptions::new().read(true).write(true).open(address) {
            Err(_) if started.elapsed() < patience => std::thread::sleep(Duration::from_millis(20)),
            done => return done,
        }
    }
}
