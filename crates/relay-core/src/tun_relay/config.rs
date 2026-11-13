use std::net::SocketAddr;
use std::sync::Arc;

use detector_common::constants::DEFAULT_CAPTURE_LOCAL_ADDR;

#[derive(Clone)]
pub struct RelayConfig {
    pub capture_addr: SocketAddr,
    pub capture_server_name: String,
    pub ca_cert_pem: String,
    pub tun_fd: Option<i32>,
    pub protect: Option<Arc<dyn Fn(i32) -> bool + Send + Sync>>,
    pub device: Option<String>,
    pub on_event: Option<Arc<dyn Fn(String) + Send + Sync>>,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            capture_addr: DEFAULT_CAPTURE_LOCAL_ADDR.parse().unwrap(),
            capture_server_name: String::new(),
            ca_cert_pem: String::new(),
            tun_fd: None,
            protect: None,
            device: None,
            on_event: None,
        }
    }
}
