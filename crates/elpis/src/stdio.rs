//! containerd creates the container's stdio pipes and the shim connects to them.

use crate::log::{Color, Log};
use crate::pipe;
use std::io;
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::task::JoinHandle;

/// The longest text handled as one line. A box can write without ever ending a line, and what isn't handed on is kept
/// in this process's memory.
pub const LONGEST_LINE: usize = 16 * 1024;

/// Reads what a box writes as lines of text, whatever it writes: a line over [`LONGEST_LINE`] comes in parts, and bytes
/// that aren't UTF-8 are replaced.
pub struct Lines<R> {
    from: BufReader<R>,
    line: Vec<u8>,
    /// The last part had `more` to come
    open: bool,
}

impl<R: AsyncRead + Unpin> Lines<R> {
    pub fn new(from: R) -> Self {
        Lines { from: BufReader::new(from), line: Vec::new(), open: false }
    }

    /// The next line, or part of one: the text, and whether the line goes on in the next. None at the end.
    pub async fn next(&mut self) -> io::Result<Option<(String, bool)>> {
        loop {
            let buf = self.from.fill_buf().await?;
            if buf.is_empty() {
                let last = !self.line.is_empty() || self.open;
                return Ok(last.then(|| self.take(self.line.len(), false)));
            }
            let room = &buf[..buf.len().min(LONGEST_LINE - self.line.len())];
            let end = room.iter().position(|&b| b == b'\n');
            let text = &room[..end.unwrap_or(room.len())];
            self.line.extend_from_slice(text);
            let used = text.len() + usize::from(end.is_some());
            self.from.consume(used);
            if end.is_some() {
                if self.line.last() == Some(&b'\r') {
                    self.line.pop();
                }
                return Ok(Some(self.take(self.line.len(), false)));
            }
            if self.line.len() == LONGEST_LINE {
                // Not in the middle of a character: its first bytes wait for the rest
                let whole = match std::str::from_utf8(&self.line) {
                    Err(e) if e.error_len().is_none() => e.valid_up_to(),
                    _ => self.line.len(),
                };
                return Ok(Some(self.take(whole, true)));
            }
        }
    }

    fn take(&mut self, len: usize, more: bool) -> (String, bool) {
        self.open = more;
        let rest = self.line.split_off(len);
        let text = String::from_utf8_lossy(&std::mem::replace(&mut self.line, rest)).into_owned();
        (text, more)
    }
}

/// Logs each line that the VM's process, in `container`, writes to the pipe. The pipe exists on return, so the shim can be
/// told about it; the task ends when the writer closes it.
pub fn serve(name: &str, container: &str, tag: String, color: Color, log: &Log) -> io::Result<JoinHandle<()>> {
    let listener = pipe::listen(name, container)?;
    let log = log.clone();
    Ok(tokio::spawn(async move {
        let Ok(stream) = listener.accept_one().await else { return };
        let mut lines = Lines::new(stream);
        while let Ok(Some((text, more))) = lines.next().await {
            log.part(&tag, color, &text, more);
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read(input: &[u8]) -> Vec<(String, bool)> {
        let (mut lines, mut all) = (Lines::new(input), Vec::new());
        while let Some(line) = lines.next().await.unwrap() {
            all.push(line);
        }
        all
    }

    #[tokio::test]
    async fn output_is_read_whole_whatever_it_is() {
        let line = |s: &str| (s.to_owned(), false);
        assert_eq!(read(b"").await, []);
        assert_eq!(read(b"a\r\n\nb").await, [line("a"), line(""), line("b")]);
        assert_eq!(read(b"a\n\xff\xfe\nb\n").await, [line("a"), line("\u{fffd}\u{fffd}"), line("b")], "binary output doesn't end it");
        // One byte less than the limit, the limit and more, all with a character across it
        for len in [LONGEST_LINE - 1, LONGEST_LINE, LONGEST_LINE + 1, 3 * LONGEST_LINE + 5] {
            let text = "x".repeat(len % 3) + &"\u{20ac}".repeat(len / 3);
            let parts = read(format!("{text}\nnext\n").as_bytes()).await;
            let (next, parts) = parts.split_last().unwrap();
            assert_eq!(*next, line("next"));
            assert_eq!(parts.iter().map(|(t, _)| t.as_str()).collect::<String>(), text);
            assert!(parts.iter().rev().skip(1).all(|(t, more)| *more && t.len() <= LONGEST_LINE) && !parts.last().unwrap().1);
        }
    }
}
