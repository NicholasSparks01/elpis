//! The terminal this program runs in: ANSI output, window size, and raw mode for TTY sessions.

pub use crate::sys::console::{HiddenInput, enable_vt_output, is_interactive, read_input, window_size, write_output};
use crate::sys::console::RawMode;
use std::path::Path;

/// Raw mode for a TTY session: keys (Ctrl-C, arrows, ...) arrive as bytes and escape sequences,
/// ANSI output renders, UTF-8 both ways. Everything is restored on drop.
pub struct RawConsole(Option<RawMode>);

impl RawConsole {
    pub fn enter(log_path: &Path) -> Self {
        crate::log::mute_to(Some(log_path.to_path_buf()));
        RawConsole(Some(RawMode::enter()))
    }
}

impl Drop for RawConsole {
    fn drop(&mut self) {
        self.0 = None;
        crate::log::mute_to(None);
        let _ = write_output(b"\r\n");
    }
}
