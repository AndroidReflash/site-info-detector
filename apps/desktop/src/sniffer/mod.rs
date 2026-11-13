#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "windows")]
mod windows;
mod sniffer;

pub use sniffer::{start, SnifferError, SnifferHandle};
