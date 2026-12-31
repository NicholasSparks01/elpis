//! Named two-way byte pipes between the engine, the shim and `elpis attach`: Windows named pipes, or Unix sockets in
//! a folder only this user can open.

pub use crate::sys::pipe::{ClientStream, Listener, ServerStream, address, connect, listen};

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn a_pipe_carries_bytes_both_ways_and_ends_when_closed() {
        // Longer than a socket path may be: container ids are 64 characters
        let name = format!("elpis-test-{}-{}", std::process::id(), "x".repeat(120));
        let at = address(&name).unwrap();
        let client = tokio::spawn(async move {
            let mut c = connect(&at, Duration::from_secs(5)).await.unwrap(); // before anyone listens
            c.write_all(b"hello").await.unwrap();
            let mut got = [0u8; 2];
            c.read_exact(&mut got).await.unwrap();
            got
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let listener = listen(&name).unwrap();
        assert!(listen(&name).is_err(), "the name is taken");
        let mut server = listener.accept_one().await.unwrap();
        let mut got = [0u8; 5];
        server.read_exact(&mut got).await.unwrap();
        server.write_all(b"hi").await.unwrap();
        assert_eq!((&got, client.await.unwrap()), (b"hello", *b"hi"));
        assert!(matches!(server.read(&mut got).await, Ok(0) | Err(_)), "the client is gone");
        drop(server);
        assert!(listen(&name).is_ok(), "the name is free again");
        assert!(connect(&address(&name).unwrap(), Duration::ZERO).await.is_err());
    }
}
