//! Windows named pipes. They are always two-way: the sbx shim's Go pipe client opens with read and write access,
//! which Windows refuses on an inbound-only pipe ("Access is denied").

use std::io;
use std::time::{Duration, Instant};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions};

/// What the listening side gets for each client.
pub type ServerStream = NamedPipeServer;
pub type ClientStream = NamedPipeClient;

pub fn address(name: &str) -> io::Result<String> {
    Ok(format!(r"\\.\pipe\{name}"))
}

pub struct Listener(NamedPipeServer);

/// A pipe with default security that exists from now on; fails if there already is one called `name`.
pub fn listen(name: &str) -> io::Result<Listener> {
    Ok(Listener(ServerOptions::new().first_pipe_instance(true).create(address(name)?)?))
}

impl Listener {
    /// Waits for the only client there will be.
    pub async fn accept_one(self) -> io::Result<ServerStream> {
        self.0.connect().await?;
        Ok(self.0)
    }
}

/// Opens a pipe, retrying while it doesn't exist yet or all its instances are busy.
pub async fn connect(address: &str, patience: Duration) -> io::Result<ClientStream> {
    const ERROR_PIPE_BUSY: i32 = 231;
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
