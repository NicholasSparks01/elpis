//! What a box can see of the Windows host: only what it was given, read-only when it was given read-only.
#[cfg(windows)]
mod handed_over;
mod own_data;
mod shares;
