//! The terminal, through termios.

use std::io;

const STDIN: i32 = libc::STDIN_FILENO;
const STDOUT: i32 = libc::STDOUT_FILENO;

/// Terminals here need no switching on.
pub fn enable_vt_output() {}

pub fn is_interactive() -> bool {
    // SAFETY: plain calls
    unsafe { libc::isatty(STDIN) == 1 && libc::isatty(STDOUT) == 1 }
}

/// (columns, rows) of the terminal.
pub fn window_size() -> Option<(u16, u16)> {
    // SAFETY: the kernel fills in a winsize
    let size = unsafe {
        let mut size: libc::winsize = std::mem::zeroed();
        (libc::ioctl(STDOUT, libc::TIOCGWINSZ, &mut size) == 0).then_some(size)
    }?;
    (size.ws_col > 0 && size.ws_row > 0).then_some((size.ws_col, size.ws_row))
}

/// Runs a call again when a signal interrupted it.
fn retry(mut call: impl FnMut() -> isize) -> io::Result<usize> {
    loop {
        match call() {
            n if n >= 0 => return Ok(n as usize),
            _ if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
            _ => return Err(io::Error::last_os_error()),
        }
    }
}

pub fn read_input(buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: the buffer is as long as we say
    retry(|| unsafe { libc::read(STDIN, buf.as_mut_ptr() as _, buf.len()) })
}

pub fn write_output(mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        // SAFETY: as above
        let n = retry(|| unsafe { libc::write(STDOUT, data.as_ptr() as _, data.len()) })?;
        data = &data[n..];
    }
    Ok(())
}

/// The terminal with some of its settings changed; put back as they were on drop.
struct Changed(Option<libc::termios>);

impl Changed {
    fn by(change: impl FnOnce(&mut libc::termios)) -> Self {
        // SAFETY: tcgetattr fills in a termios, or fails and we leave the terminal alone
        unsafe {
            let mut before: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(STDIN, &mut before) != 0 {
                return Changed(None);
            }
            let mut now = before;
            change(&mut now);
            libc::tcsetattr(STDIN, libc::TCSADRAIN, &now);
            Changed(Some(before))
        }
    }
}

impl Drop for Changed {
    fn drop(&mut self) {
        if let Some(before) = &self.0 {
            // SAFETY: settings this terminal had
            unsafe { libc::tcsetattr(STDIN, libc::TCSADRAIN, before) };
        }
    }
}

/// Raw mode: every key arrives as it is typed, Ctrl-C included, and output isn't touched.
pub struct RawMode(#[allow(dead_code)] Changed);

impl RawMode {
    pub fn enter() -> Self {
        // SAFETY: only changes the struct
        RawMode(Changed::by(|t| unsafe { libc::cfmakeraw(t) }))
    }
}

/// Typing isn't shown until this is dropped.
pub struct HiddenInput(#[allow(dead_code)] Changed);

impl HiddenInput {
    pub fn enter() -> Self {
        HiddenInput(Changed::by(|t| t.c_lflag &= !libc::ECHO))
    }
}
