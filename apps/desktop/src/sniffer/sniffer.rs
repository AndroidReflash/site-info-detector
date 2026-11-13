#[cfg(target_os = "linux")]
use super::linux;
#[cfg(target_os = "windows")]
use super::windows;

use std::fmt;

pub struct SnifferHandle {
    inner: HandleInner,
}

enum HandleInner {
    #[cfg(target_os = "linux")]
    Linux(linux::Handle),
    #[cfg(target_os = "windows")]
    Windows(windows::Handle),
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    None,
}

#[derive(Debug)]
pub struct SnifferError(pub String);

impl fmt::Display for SnifferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl SnifferHandle {
    pub fn stop(self) {
        match self.inner {
            #[cfg(target_os = "linux")]
            HandleInner::Linux(h) => h.stop(),
            #[cfg(target_os = "windows")]
            HandleInner::Windows(h) => h.stop(),
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            HandleInner::None => {}
        }
    }
}

pub fn start() -> Result<SnifferHandle, SnifferError> {
    #[cfg(target_os = "linux")]
    {
        return linux::start().map(|h| SnifferHandle {
            inner: HandleInner::Linux(h),
        });
    }
    #[cfg(target_os = "windows")]
    {
        return windows::start().map(|h| SnifferHandle {
            inner: HandleInner::Windows(h),
        });
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Err(SnifferError(
            "[relay] passive sniffing is not implemented \
             for this platform".to_string(),
        ))
    }
}
