//! Windows named pipes. They are always two-way: the sbx shim's Go pipe client opens with read and write access,
//! which Windows refuses on an inbound-only pipe ("Access is denied").

use super::appcontainer::{PipeSecurity, own_pipes};
use std::io;
use std::time::{Duration, Instant};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions};

/// What the listening side gets for each client.
pub type ServerStream = NamedPipeServer;
pub type ClientStream = NamedPipeClient;
/// A client that blocks, for plain threads.
pub type BlockingStream = std::fs::File;

/// There is none: here pipes aren't files. Who may open one is up to the pipe ([`listen`]).
pub fn folder(_container: &str) -> io::Result<std::path::PathBuf> {
    Err(io::ErrorKind::Unsupported.into())
}

pub fn address(name: &str, _container: &str) -> io::Result<String> {
    Ok(format!(r"\\.\pipe\{name}"))
}

pub struct Listener {
    /// The instance the next client gets
    next: NamedPipeServer,
    address: String,
    security: Option<PipeSecurity>,
}

/// A pipe's name, for a process that is not yet running tokio: here a pipe can only be made once it is.
pub struct Bound(String);

pub fn bind(name: &str, _container: &str) -> io::Result<Bound> {
    Ok(Bound(name.to_owned()))
}

impl Bound {
    /// Where others find it, which for a process in a container is a folder of its own.
    pub fn address(&self) -> String {
        format!("{}{}", own_pipes().unwrap_or(r"\\.\pipe\"), self.0)
    }

    /// Fails if there already is a pipe of this name.
    pub fn listen(self) -> io::Result<Listener> {
        // The name that folder has for the process itself
        let folder = if own_pipes().is_some() { r"LOCAL\" } else { "" };
        Listener::new(address(&format!("{folder}{}", self.0), "")?, None)
    }
}

/// A pipe that exists from now on, for this user and the process in `container`; fails if there already is one called `name`.
pub fn listen(name: &str, container: &str) -> io::Result<Listener> {
    Listener::new(address(name, container)?, Some(PipeSecurity::of(container)?))
}

impl Listener {
    fn new(address: String, security: Option<PipeSecurity>) -> io::Result<Listener> {
        Ok(Listener { next: instance(ServerOptions::new().first_pipe_instance(true), &address, security.as_ref())?, address, security })
    }

    /// Waits for the only client there will be.
    pub async fn accept_one(self) -> io::Result<ServerStream> {
        self.next.connect().await?;
        Ok(self.next)
    }

    /// Waits for the next client.
    pub async fn accept(&mut self) -> io::Result<ServerStream> {
        self.next.connect().await?;
        // One more instance before this one is handed out, so the name never goes away
        Ok(std::mem::replace(&mut self.next, instance(&ServerOptions::new(), &self.address, self.security.as_ref())?))
    }
}

/// Clears up after a listener that ended without doing so itself: Windows has already.
pub fn remove(_address: &str) {}

fn instance(options: &ServerOptions, address: &str, security: Option<&PipeSecurity>) -> io::Result<NamedPipeServer> {
    match security {
        // SAFETY: valid attributes that live through the call
        Some(security) => unsafe { options.create_with_security_attributes_raw(address, security.as_ptr() as _) },
        None => options.create(address),
    }
}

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
