use detector_constants::net::{
    DEFAULT_CAPTURE_RELAY_PORT, DEFAULT_COLLECTOR_PORT,
    DEFAULT_STORAGE_INGEST_PORT,
};
use eframe::egui::Context;
use std::process::Child;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use tokio::runtime::Handle;

use super::repaint::RepaintGate;

pub(crate) fn module_port(name: &str) -> Option<u16> {
    match name {
        "Capture" => Some(DEFAULT_CAPTURE_RELAY_PORT),
        "Collector" => Some(DEFAULT_COLLECTOR_PORT),
        "Storage" => Some(DEFAULT_STORAGE_INGEST_PORT),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ModuleMode {
    Local,
    Network,
}

pub struct ModuleConfig {
    pub name: &'static str,
    pub mode: ModuleMode,
    pub address: String,
    pub error: String,
    pub connections: usize,
    pub has_external: bool,
}

pub struct RelayApp {
    pub modules: Vec<ModuleConfig>,
    pub(crate) capture_child: Option<Child>,
    pub(crate) collector_child: Option<Child>,
    pub(crate) storage_child: Option<Child>,
    pub(crate) relay_handle: Arc<Mutex<Option<Child>>>,
    pub(crate) relay_error: Arc<Mutex<String>>,
    pub(crate) relay_running: Arc<AtomicBool>,
    pub(crate) capture_running: Arc<AtomicBool>,
    pub(crate) collector_running: Arc<AtomicBool>,
    pub(crate) storage_running: Arc<AtomicBool>,
    pub(crate) repaint: Arc<RepaintGate>,
    pub(crate) show_info: bool,
    pub(crate) show_sudo_prompt: bool,
    pub(crate) sudo_password: String,
    pub(crate) sudo_error: String,
    pub(crate) pending_module: Option<String>,
}

impl RelayApp {
    pub fn new(_rt: Handle, ctx: Context) -> Self {
        Self {
            modules: vec![
                ModuleConfig {
                    name: "Relay",
                    mode: ModuleMode::Local,
                    address: String::new(),
                    error: String::new(),
                    connections: 0,
                    has_external: false,
                },
                ModuleConfig {
                    name: "Capture",
                    mode: ModuleMode::Local,
                    address: String::new(),
                    error: String::new(),
                    connections: 0,
                    has_external: false,
                },
                ModuleConfig {
                    name: "Collector",
                    mode: ModuleMode::Local,
                    address: String::new(),
                    error: String::new(),
                    connections: 0,
                    has_external: false,
                },
                ModuleConfig {
                    name: "Storage",
                    mode: ModuleMode::Local,
                    address: String::new(),
                    error: String::new(),
                    connections: 0,
                    has_external: false,
                },
            ],
            capture_child: None,
            collector_child: None,
            storage_child: None,
            relay_handle: Arc::new(Mutex::new(None)),
            relay_error: Arc::new(Mutex::new(String::new())),
            relay_running: Arc::new(AtomicBool::new(false)),
            capture_running: Arc::new(AtomicBool::new(false)),
            collector_running: Arc::new(AtomicBool::new(false)),
            storage_running: Arc::new(AtomicBool::new(false)),
            repaint: Arc::new(RepaintGate::new(ctx)),
            show_info: false,
            show_sudo_prompt: false,
            sudo_password: String::new(),
            sudo_error: String::new(),
            pending_module: None,
        }
    }
}
