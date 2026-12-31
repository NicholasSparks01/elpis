//! containerd creates the container's stdio pipes and the shim connects to them.

use crate::log::{Color, Log};
use crate::pipe;
use std::io;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::task::JoinHandle;

/// Logs each line written to the pipe, which exists on return, so the shim can be told about it; the task ends when
/// the writer closes it.
pub fn serve(name: &str, tag: String, color: Color, log: &Log) -> io::Result<JoinHandle<()>> {
    let listener = pipe::listen(name)?;
    let log = log.clone();
    Ok(tokio::spawn(async move {
        let Ok(stream) = listener.accept_one().await else { return };
        let mut lines = BufReader::new(stream).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            log.line(&tag, color, &line);
        }
    }))
}
