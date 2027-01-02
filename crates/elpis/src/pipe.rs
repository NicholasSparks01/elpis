//! Named two-way byte pipes between the engine, the shim and `elpis attach`: Windows named pipes, or Unix sockets in
//! a folder only this user can open.

pub use crate::sys::pipe::{BlockingStream, Bound, ClientStream, Listener, ServerStream, address, bind, connect, folder, listen, open, remove};

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn a_pipe_carries_bytes_both_ways_and_ends_when_closed() {
        // Longer than a socket path may be: container ids are 64 characters
        let name = format!("elpis-test-{}-{}", std::process::id(), "x".repeat(120));
        let at = address(&name, &name).unwrap();
        let client = tokio::spawn(async move {
            let mut c = connect(&at, Duration::from_secs(5)).await.unwrap(); // before anyone listens
            c.write_all(b"hello").await.unwrap();
            let mut got = [0u8; 2];
            c.read_exact(&mut got).await.unwrap();
            got
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let listener = listen(&name, &name).unwrap();
        assert!(listen(&name, &name).is_err(), "the name is taken");
        let mut server = listener.accept_one().await.unwrap();
        let mut got = [0u8; 5];
        server.read_exact(&mut got).await.unwrap();
        server.write_all(b"hi").await.unwrap();
        assert_eq!((&got, client.await.unwrap()), (b"hello", *b"hi"));
        assert!(matches!(server.read(&mut got).await, Ok(0) | Err(_)), "the client is gone");
        drop(server);
        // On Windows the runtime lets go of it a moment later
        let start = std::time::Instant::now();
        while let Err(e) = listen(&name, &name) {
            assert!(start.elapsed() < Duration::from_secs(5), "the name isn't free again: {e}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(connect(&address(&name, &name).unwrap(), Duration::ZERO).await.is_err());
    }

    #[tokio::test]
    async fn a_listener_can_serve_several_clients_at_once() {
        use std::io::{Read, Write};
        let name = format!("elpis-test-many-{}", std::process::id());
        let mut listener = listen(&name, &name).unwrap();
        let clients: Vec<_> = (0..3u8)
            .map(|n| {
                let at = address(&name, &name).unwrap();
                std::thread::spawn(move || {
                    let mut c = open(&at, Duration::from_secs(5)).unwrap();
                    c.write_all(&[n]).unwrap();
                    let mut got = [0u8; 1];
                    c.read_exact(&mut got).unwrap();
                    assert_eq!(got[0], n + 10);
                })
            })
            .collect();
        // None is answered until all are in, so none waits for another to leave
        let mut open = Vec::new();
        for _ in 0..3 {
            let mut s = listener.accept().await.unwrap();
            let mut n = [0u8; 1];
            s.read_exact(&mut n).await.unwrap();
            open.push((s, n[0]));
        }
        for (s, n) in &mut open {
            s.write_all(&[*n + 10]).await.unwrap();
        }
        tokio::task::spawn_blocking(|| clients.into_iter().for_each(|c| c.join().unwrap())).await.unwrap();
    }
}
