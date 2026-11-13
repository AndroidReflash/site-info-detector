use super::process::sudo_no_password;
use super::state::{ModuleMode, RelayApp};
use std::mem::take;
use std::sync::atomic::Ordering;

impl RelayApp {
    pub fn is_relay_running(&self) -> bool {
        self.relay_running.load(Ordering::Relaxed)
    }

    pub fn is_module_running(&self, name: &str) -> bool {
        match name {
            "Relay" => self.is_relay_running(),
            "Capture" => self.capture_running.load(Ordering::Relaxed),
            "Collector" => self.collector_running.load(Ordering::Relaxed),
            "Storage" => self.storage_running.load(Ordering::Relaxed),
            _ => false,
        }
    }

    pub fn set_module_mode(&mut self, name: &str, mode: ModuleMode) {
        let Some(idx) = self.modules.iter().position(|m| m.name == name) else {
            return;
        };
        if self.modules[idx].mode == mode {
            return;
        }
        let mut to_stop: Vec<&'static str> = Vec::new();
        for i in 0..=idx {
            let n = self.modules[i].name;
            let running = self.is_module_running(n);
            let force =
                i == idx && n == "Capture" && mode == ModuleMode::Network;
            if running || force {
                to_stop.push(n);
            }
        }
        if let Some(m) = self.modules.get_mut(idx) {
            m.mode = mode;
            m.error.clear();
            if mode == ModuleMode::Local {
                m.address.clear();
            }
        }
        for n in to_stop {
            match n {
                "Relay" => self.stop_relay(),
                "Capture" => self.stop_capture(),
                "Collector" => self.stop_collector(),
                "Storage" => self.stop_storage(),
                _ => {}
            }
        }
        self.repaint.request();
    }

    pub fn module_error(&self, name: &str) -> String {
        self.modules
            .iter()
            .find(|m| m.name == name)
            .map(|m| m.error.clone())
            .unwrap_or_default()
    }

    pub fn set_module_error(&mut self, name: &str, error: String) {
        if let Some(m) = self.modules.iter_mut().find(|m| m.name == name) {
            m.error = error;
        }
    }

    pub(crate) fn poll_relay_error(&mut self) {
        let msg = if let Ok(mut g) = self.relay_error.lock() {
            if g.is_empty() {
                None
            } else {
                Some(take(&mut *g))
            }
        } else {
            None
        };
        if let Some(msg) = msg {
            self.set_module_error("Relay", msg);
        }
    }
    pub fn toggle_module(&mut self, name: &str) {
        if self.is_module_running(name) {
            self.stop_module(name);
        } else if self.is_network_mode(name) {
            self.mark_module_running(name);
            self.set_module_error(name, String::new());
        } else if sudo_no_password() {
            self.start_module(name);
        } else {
            self.pending_module = Some(name.to_string());
            self.show_sudo_prompt = true;
            self.sudo_error.clear();
        }
        self.repaint.request();
    }

    fn is_network_mode(&self, name: &str) -> bool {
        self.modules
            .iter()
            .find(|m| m.name == name)
            .map(|m| m.mode == ModuleMode::Network)
            .unwrap_or(false)
    }

    fn mark_module_running(&mut self, name: &str) {
        let flag = match name {
            "Capture" => &self.capture_running,
            "Collector" => &self.collector_running,
            "Storage" => &self.storage_running,
            _ => return,
        };
        flag.store(true, Ordering::Relaxed);
    }

    pub fn stop_module(&mut self, name: &str) {
        match name {
            "Relay" => self.stop_relay(),
            "Capture" => self.stop_capture(),
            "Collector" => self.stop_collector(),
            "Storage" => self.stop_storage(),
            _ => {}
        }
    }

    pub fn start_module(&mut self, name: &str) {
        match name {
            "Relay" => self.start_relay(),
            "Capture" => self.start_capture(),
            "Collector" => self.start_collector(),
            "Storage" => self.start_storage(),
            _ => {}
        }
    }
}
