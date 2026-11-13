use crate::sniffer::SnifferError;

pub struct Handle;

impl Handle {
    pub fn stop(self) {}
}

pub fn start() -> Result<Handle, SnifferError> {
    Err(SnifferError(
        "[relay] passive sniffing on Windows is not \
         implemented yet".to_string(),
    ))
}
