mod capture_ctl;
mod collector_ctl;
mod relay_ctl;
mod storage_ctl;
mod util;

use capture::certs::ensure_capture_materials;
use detector_common::init_log;
use detector_common::module_stats::get_module_snapshot;
use detector_constants::env::{
    CA_CERT_FILE, CAPTURE_CERT_FILE, CAPTURE_KEY_FILE,
    DEFAULT_STORAGE_BLOB_DIR, DEFAULT_STORAGE_DB_PATH,
};
use detector_constants::limits::{
    MAX_CAPTURE_RELAY_CONNECTIONS, MAX_COLLECTOR_CAPTURE_CONNECTIONS,
    MAX_STORAGE_COLLECTOR_CONNECTIONS,
};
use detector_constants::net::{
    CERT_DIR, DEFAULT_CAPTURE_RELAY_PORT, DEFAULT_COLLECTOR_PORT,
    DEFAULT_STORAGE_HTTP_BIND, DEFAULT_STORAGE_HTTP_PORT,
    DEFAULT_STORAGE_INGEST_PORT, LOOPBACK_IPV4, OWN_TRAFFIC_MARK, TUN_ADDRESS,
    TUN_MTU, TUN_NETWORK, TUN_PREFIX_LEN, UNSPECIFIED_IPV4,
};
use relay_core::tun_relay::RelayHandle;
use std::mem::take;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use storage::own_ip::own_lan_ipv4s;
use tokio::runtime::Runtime;
use uniffi::setup_scaffolding;

use crate::util::{err, ok};

setup_scaffolding!();

fn device_ip() -> String {
    match own_lan_ipv4s().first() {
        Some(ip) => ip.to_string(),
        None => String::new(),
    }
}

#[uniffi::export(callback_interface)]
pub trait SocketProtector: Send + Sync {
    fn protect(&self, fd: i32) -> bool;
}

pub(crate) struct RuntimeHolder {
    pub(crate) relay: Mutex<Option<(Runtime, RelayHandle)>>,
    pub(crate) capture_rt: Mutex<Option<Runtime>>,
    pub(crate) collector_rt: Mutex<Option<Runtime>>,
    pub(crate) storage_rt: Mutex<Option<Runtime>>,
    pub(crate) relay_event: Mutex<String>,
}

#[derive(uniffi::Object)]
pub struct DetectorBridge {
    pub(crate) inner: Arc<RuntimeHolder>,
}

#[derive(uniffi::Record)]
pub struct StartResult {
    pub ok: bool,
    pub error: String,
}

#[derive(uniffi::Record)]
pub struct ModuleStats {
    pub connections: u32,
    pub external: bool,
}

#[derive(uniffi::Record)]
pub struct ModulePorts {
    pub capture: u16,
    pub collector: u16,
    pub storage: u16,
    pub storage_http: u16,
}

#[derive(uniffi::Record)]
pub struct CertFiles {
    pub cert_dir: String,
    pub ca_cert: String,
    pub capture_cert: String,
    pub capture_key: String,
}

#[derive(uniffi::Record)]
pub struct TunConfig {
    pub address: String,
    pub prefix_len: u8,
    pub network: String,
    pub mtu: u16,
}

#[derive(uniffi::Record)]
pub struct StorageDefaults {
    pub http_bind: String,
    pub http_port: u16,
    pub db_path: String,
    pub blob_dir: String,
}

#[uniffi::export]
impl DetectorBridge {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        init_log();
        Arc::new(Self {
            inner: Arc::new(RuntimeHolder {
                relay: Mutex::new(None),
                capture_rt: Mutex::new(None),
                collector_rt: Mutex::new(None),
                storage_rt: Mutex::new(None),
                relay_event: Mutex::new(String::new()),
            }),
        })
    }

    pub fn start_relay(
        &self,
        tun_fd: i32,
        capture_addr: String,
        ca_cert_pem: String,
        device: String,
        protector: Box<dyn SocketProtector>,
    ) -> StartResult {
        relay_ctl::start_relay(
            self,
            tun_fd,
            capture_addr,
            ca_cert_pem,
            device,
            protector,
        )
    }

    pub fn stop_relay(&self) {
        relay_ctl::stop_relay(self);
    }

    pub fn start_capture(
        &self,
        bind: String,
        collector_addr: String,
        cert_dir: String,
    ) -> StartResult {
        capture_ctl::start_capture(self, bind, collector_addr, cert_dir)
    }

    pub fn stop_capture(&self) {
        capture_ctl::stop_capture(self);
    }

    pub fn start_collector(
        &self,
        bind: String,
        storage_addr: String,
        cert_dir: String,
    ) -> StartResult {
        collector_ctl::start_collector(self, bind, storage_addr, cert_dir)
    }

    pub fn stop_collector(&self) {
        collector_ctl::stop_collector(self);
    }

    pub fn start_storage(
        &self,
        ingest_bind: String,
        http_bind: String,
        db_path: String,
        blob_dir: String,
        cert_dir: String,
    ) -> StartResult {
        storage_ctl::start_storage(
            self,
            ingest_bind,
            http_bind,
            db_path,
            blob_dir,
            cert_dir,
        )
    }

    pub fn start_storage_with_protect(
        &self,
        ingest_bind: String,
        http_bind: String,
        db_path: String,
        blob_dir: String,
        cert_dir: String,
        protector: Box<dyn SocketProtector>,
    ) -> StartResult {
        let protector: Arc<dyn SocketProtector> = Arc::from(protector);
        let protect = Arc::new(move |fd: i32| protector.protect(fd));
        storage_ctl::start_storage_with_protect(
            self,
            ingest_bind,
            http_bind,
            db_path,
            blob_dir,
            cert_dir,
            Some(protect),
        )
    }

    pub fn stop_storage(&self) {
        storage_ctl::stop_storage(self);
    }

    pub fn ensure_certs(&self, cert_dir: String) -> StartResult {
        let base_dir = PathBuf::from(cert_dir);
        match ensure_capture_materials(&base_dir) {
            Ok(_) => ok(),
            Err(e) => err(e),
        }
    }

    pub fn take_relay_event(&self) -> String {
        let mut g = self.inner.relay_event.lock().unwrap();
        take(&mut *g)
    }

    pub fn get_module_stats(&self, module: String) -> ModuleStats {
        let key = module.to_ascii_lowercase();
        if let Some(s) = get_module_snapshot(&key) {
            ModuleStats {
                connections: s.connections as u32,
                external: s.external,
            }
        } else {
            ModuleStats {
                connections: 0,
                external: false,
            }
        }
    }

    pub fn max_capture_relay_connections(&self) -> u32 {
        MAX_CAPTURE_RELAY_CONNECTIONS as u32
    }

    pub fn max_collector_capture_connections(&self) -> u32 {
        MAX_COLLECTOR_CAPTURE_CONNECTIONS as u32
    }

    pub fn max_storage_collector_connections(&self) -> u32 {
        MAX_STORAGE_COLLECTOR_CONNECTIONS as u32
    }

    pub fn module_ports(&self) -> ModulePorts {
        ModulePorts {
            capture: DEFAULT_CAPTURE_RELAY_PORT,
            collector: DEFAULT_COLLECTOR_PORT,
            storage: DEFAULT_STORAGE_INGEST_PORT,
            storage_http: DEFAULT_STORAGE_HTTP_PORT,
        }
    }

    pub fn cert_files(&self) -> CertFiles {
        CertFiles {
            cert_dir: CERT_DIR.to_string(),
            ca_cert: CA_CERT_FILE.to_string(),
            capture_cert: CAPTURE_CERT_FILE.to_string(),
            capture_key: CAPTURE_KEY_FILE.to_string(),
        }
    }

    pub fn tun_config(&self) -> TunConfig {
        TunConfig {
            address: TUN_ADDRESS.to_string(),
            prefix_len: TUN_PREFIX_LEN,
            network: TUN_NETWORK.to_string(),
            mtu: TUN_MTU,
        }
    }

    pub fn storage_defaults(&self) -> StorageDefaults {
        StorageDefaults {
            http_bind: DEFAULT_STORAGE_HTTP_BIND.to_string(),
            http_port: DEFAULT_STORAGE_HTTP_PORT,
            db_path: DEFAULT_STORAGE_DB_PATH.to_string(),
            blob_dir: DEFAULT_STORAGE_BLOB_DIR.to_string(),
        }
    }

    pub fn own_traffic_mark(&self) -> u32 {
        OWN_TRAFFIC_MARK
    }

    pub fn unspecified_ipv4(&self) -> String {
        UNSPECIFIED_IPV4.to_string()
    }

    pub fn loopback_ipv4(&self) -> String {
        LOOPBACK_IPV4.to_string()
    }

    pub fn device_ip(&self) -> String {
        device_ip()
    }
}
