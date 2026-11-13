use detector_common::constants::{
    DEFAULT_CAPTURE_LOCAL_ADDR, DEFAULT_COLLECTOR_ADDR,
    DEFAULT_STORAGE_INGEST_ADDR,
};
use std::env::current_exe;
use detector_constants::net::MODULE_STARTED;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, SocketAddr};
use std::process::{ChildStderr, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::spawn as thread_spawn;
use std::thread::sleep as thread_sleep;
use std::time::Duration;

use super::state::{ModuleMode, RelayApp, module_port};
use super::stats::{
    poll_module_stats as poll_stats, set_module_stats as set_stats,
    spawn_stats_reader,
};
use crate::constants::{
    CAPTURE_BINARY, COLLECTOR_BINARY, LOOPBACK_IPV4_PREFIX,
    MODULE_LOCAL_FLAG, MODULE_NETWORK_FLAG, PROCESS_START_DELAY_MS,
    RELAY_BINARY,
    SORRY_TRY_AGAIN, STORAGE_BINARY, SUDO_BIN,
    SUDO_INVALID_PASSWORD, SUDO_NONINTERACTIVE_FLAG,
    SUDO_READ_STDIN_FLAG, SUDO_VALIDATE_FLAG, TRUE_BIN,
};

fn resolve_network_addr(
    name: &str,
    address: &str,
) -> Result<SocketAddr, String> {
    let a = address.trim();
    if a.is_empty() {
        return Err(format!("адрес {name} пуст"));
    }
    let ip: IpAddr = a.parse().map_err(|e| format!("адрес {name}: {e}"))?;
    let port =
        module_port(name).ok_or_else(|| format!("нет порта для {name}"))?;
    Ok(SocketAddr::new(ip, port))
}

impl RelayApp {
    pub(crate) fn submit_sudo_password(&mut self) {
        let name = match self.pending_module.clone() {
            Some(n) => n,
            None => return,
        };
        let password = self.sudo_password.clone();
        if sudo_validate(&password) {
            self.sudo_password.clear();
            self.sudo_error.clear();
            self.show_sudo_prompt = false;
            self.pending_module = None;
            self.start_module(&name);
        } else {
            self.sudo_password.clear();
            self.sudo_error = SUDO_INVALID_PASSWORD.to_string();
        }
    }

    pub(crate) fn start_relay(&mut self) {
        if self.is_relay_running() {
            return;
        }
        let relay_path = match relay_binary_path() {
            Ok(p) => p,
            Err(e) => {
                self.set_module_error("Relay", e);
                return;
            }
        };
        let capture_addr = match self.resolve_capture_addr() {
            Ok(a) => a,
            Err(e) => {
                self.set_module_error("Relay", e);
                return;
            }
        };
        let mut cmd = Command::new(SUDO_BIN);
        cmd.arg(relay_path);
        if capture_addr.ip().is_loopback() {
            cmd.arg(MODULE_LOCAL_FLAG);
        } else {
            cmd.arg(MODULE_NETWORK_FLAG)
                .arg(capture_addr.ip().to_string());
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                self.set_module_error(
                    "Relay",
                    format!("запуск relay: {e}"),
                );
                return;
            }
        };
        if let Some(out) = child.stdout.take() {
            spawn_stats_reader(out, self.repaint.clone());
        }
        let relay_running = self.relay_running.clone();
        if let Some(err) = child.stderr.take() {
            thread_spawn(move || {
                read_started_callback(err, relay_running);
            });
        }
        match self.relay_handle.lock() {
            Ok(mut guard) => *guard = Some(child),
            Err(_) => return,
        }
        self.set_module_error("Relay", String::new());
        self.repaint.request();
    }

    pub(crate) fn stop_relay(&mut self) {
        let child = match self.relay_handle.lock() {
            Ok(mut guard) => guard.take(),
            Err(_) => None,
        };
        if let Some(mut child) = child {
            if let Err(e) = child.kill() {
                self.set_module_error("Relay", format!("kill: {e}"));
            }
            if let Err(e) = child.wait() {
                self.set_module_error("Relay", format!("wait: {e}"));
            }
        }
        self.relay_running.store(false, Ordering::Relaxed);
    }

    pub(crate) fn start_storage(&mut self) {
        if self.storage_running.load(Ordering::Relaxed) {
            return;
        }
        let local = self
            .modules
            .iter()
            .find(|m| m.name == "Storage")
            .map(|m| m.mode == ModuleMode::Local)
            .unwrap_or(false);
        self.set_module_error("Storage", String::new());
        if local {
            let Some(dir) = current_exe()
                .ok()
                .and_then(|e| e.parent().map(|p| p.to_path_buf()))
            else {
                self.set_module_error(
                    "Storage",
                    "не найден путь к exe".to_string(),
                );
                return;
            };
            let storage_path = dir.join(STORAGE_BINARY);
            let storage_running = self.storage_running.clone();
            match Command::new(SUDO_BIN)
                .arg(&storage_path)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
            {
                Ok(mut child) => {
                    if let Some(out) = child.stdout.take() {
                        spawn_stats_reader(out, self.repaint.clone());
                    }
                    if let Some(err) = child.stderr.take() {
                        thread_spawn(move || {
                            read_started_callback(err, storage_running);
                        });
                    }
                    self.storage_child = Some(child);
                    thread_sleep(Duration::from_millis(
                        PROCESS_START_DELAY_MS,
                    ));
                }
                Err(e) => {
                    self.set_module_error(
                        "Storage",
                        format!("запуск storage: {e}"),
                    );
                    return;
                }
            }
        }
    }

    pub(crate) fn stop_storage(&mut self) {
        if let Some(child) = &mut self.storage_child {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.storage_child = None;
        self.storage_running.store(false, Ordering::Relaxed);
        self.set_module_stats("Storage", 0, false);
    }

    pub(crate) fn start_collector(&mut self) {
        if self.collector_running.load(Ordering::Relaxed) {
            return;
        }
        let local = self
            .modules
            .iter()
            .find(|m| m.name == "Collector")
            .map(|m| m.mode == ModuleMode::Local)
            .unwrap_or(false);
        self.set_module_error("Collector", String::new());
        if local {
            let Some(dir) = current_exe()
                .ok()
                .and_then(|e| e.parent().map(|p| p.to_path_buf()))
            else {
                self.set_module_error(
                    "Collector",
                    "не найден путь к exe".to_string(),
                );
                return;
            };
            let storage_addr = match self.resolve_storage_addr() {
                Ok(a) => a,
                Err(e) => {
                    self.set_module_error("Collector", e);
                    return;
                }
            };
            let collector_path = dir.join(COLLECTOR_BINARY);
            let mut cmd = Command::new(SUDO_BIN);
            cmd.arg(&collector_path);
            if storage_addr.starts_with(LOOPBACK_IPV4_PREFIX) {
                cmd.arg(MODULE_LOCAL_FLAG);
            } else {
                let ip = storage_addr.split(':').next().unwrap_or("");
                cmd.arg(MODULE_NETWORK_FLAG).arg(ip);
            }
            let collector_running = self.collector_running.clone();
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            match cmd.spawn() {
                Ok(mut child) => {
                    if let Some(out) = child.stdout.take() {
                        spawn_stats_reader(out, self.repaint.clone());
                    }
                    if let Some(err) = child.stderr.take() {
                        thread_spawn(move || {
                            read_started_callback(err, collector_running);
                        });
                    }
                    self.collector_child = Some(child);
                    thread_sleep(Duration::from_millis(
                        PROCESS_START_DELAY_MS,
                    ));
                }
                Err(e) => {
                    self.set_module_error(
                        "Collector",
                        format!("запуск collector: {e}"),
                    );
                    return;
                }
            }
        }
    }

    pub(crate) fn stop_collector(&mut self) {
        if let Some(child) = &mut self.collector_child {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.collector_child = None;
        self.collector_running.store(false, Ordering::Relaxed);
        self.set_module_stats("Collector", 0, false);
    }

    pub(crate) fn start_capture(&mut self) {
        if self.capture_running.load(Ordering::Relaxed) {
            return;
        }
        let local = self
            .modules
            .iter()
            .find(|m| m.name == "Capture")
            .map(|m| m.mode == ModuleMode::Local)
            .unwrap_or(false);
        self.set_module_error("Capture", String::new());
        if local {
            let Some(dir) = current_exe()
                .ok()
                .and_then(|e| e.parent().map(|p| p.to_path_buf()))
            else {
                self.set_module_error(
                    "Capture",
                    "не найден путь к exe".to_string(),
                );
                return;
            };
            let collector_addr = match self.resolve_collector_addr() {
                Ok(a) => a,
                Err(e) => {
                    self.set_module_error("Capture", e);
                    return;
                }
            };
            let capture_path = dir.join(CAPTURE_BINARY);
            let mut cmd = Command::new(SUDO_BIN);
            cmd.arg(&capture_path);
            match collector_addr {
                Some(addr) if addr.starts_with(LOOPBACK_IPV4_PREFIX) => {
                    cmd.arg(MODULE_LOCAL_FLAG);
                }
                Some(addr) => {
                    let ip = addr.split(':').next().unwrap_or("");
                    cmd.arg(MODULE_NETWORK_FLAG).arg(ip);
                }
                None => {
                    self.set_module_error(
                        "Capture",
                        "не указан collector".to_string(),
                    );
                    return;
                }
            }
            cmd.stdin(Stdio::null());
            cmd.stdout(Stdio::piped());
            cmd.stderr(Stdio::piped());
            let capture_running = self.capture_running.clone();
            match cmd.spawn() {
                Ok(mut child) => {
                    if let Some(out) = child.stdout.take() {
                        spawn_stats_reader(out, self.repaint.clone());
                    }
                    if let Some(err) = child.stderr.take() {
                        thread_spawn(move || {
                            read_started_callback(err, capture_running);
                        });
                    }
                    self.capture_child = Some(child);
                    thread_sleep(Duration::from_millis(
                        PROCESS_START_DELAY_MS,
                    ));
                }
                Err(e) => {
                    self.set_module_error(
                        "Capture",
                        format!("запуск capture: {e}"),
                    );
                    return;
                }
            }
        }
    }

    pub(crate) fn stop_capture(&mut self) {
        if let Some(child) = &mut self.capture_child {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.capture_child = None;
        self.capture_running.store(false, Ordering::Relaxed);
        self.set_module_stats("Capture", 0, false);
    }

    fn resolve_capture_addr(&self) -> Result<SocketAddr, String> {
        let m = self
            .modules
            .iter()
            .find(|m| m.name == "Capture")
            .ok_or_else(|| "нет модуля Capture".to_string())?;
        match m.mode {
            ModuleMode::Local => DEFAULT_CAPTURE_LOCAL_ADDR
                .parse()
                .map_err(|e| format!("адрес Capture: {e}")),
            ModuleMode::Network => resolve_network_addr("Capture", &m.address),
        }
    }

    fn resolve_collector_addr(&self) -> Result<Option<String>, String> {
        let m = self
            .modules
            .iter()
            .find(|m| m.name == "Collector")
            .ok_or_else(|| "нет модуля Collector".to_string())?;
        match m.mode {
            ModuleMode::Local => Ok(Some(DEFAULT_COLLECTOR_ADDR.to_string())),
            ModuleMode::Network => {
                let addr = resolve_network_addr("Collector", &m.address)?;
                Ok(Some(addr.to_string()))
            }
        }
    }

    fn resolve_storage_addr(&self) -> Result<String, String> {
        let m = self
            .modules
            .iter()
            .find(|m| m.name == "Storage")
            .ok_or_else(|| "нет модуля Storage".to_string())?;
        match m.mode {
            ModuleMode::Local => Ok(DEFAULT_STORAGE_INGEST_ADDR.to_string()),
            ModuleMode::Network => {
                let addr = resolve_network_addr("Storage", &m.address)?;
                Ok(addr.to_string())
            }
        }
    }

    pub(crate) fn poll_module_stats(&mut self) {
        poll_stats(self);
    }

    pub(crate) fn set_module_stats(
        &mut self,
        name: &str,
        connections: usize,
        has_external: bool,
    ) {
        set_stats(self, name, connections, has_external);
    }
}

fn relay_binary_path() -> Result<String, String> {
    let dir = current_exe()
        .map_err(|e| e.to_string())?
        .parent()
        .map(|p| p.to_path_buf())
        .ok_or_else(|| "нет пути к exe".to_string())?;
    let relay = dir.join(RELAY_BINARY);
    relay
        .to_str()
        .map(|s| s.to_string())
        .ok_or_else(|| "путь relay не UTF-8".to_string())
}

pub(crate) fn sudo_no_password() -> bool {
    match Command::new(SUDO_BIN)
        .arg(SUDO_NONINTERACTIVE_FLAG)
        .arg(TRUE_BIN)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(status) => status.success(),
        Err(_) => false,
    }
}

fn sudo_validate(password: &str) -> bool {
    let spawned = Command::new(SUDO_BIN)
        .arg(SUDO_READ_STDIN_FLAG)
        .arg(SUDO_VALIDATE_FLAG)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match spawned {
        Ok(c) => c,
        Err(_) => return false,
    };
    if let Some(mut stdin) = child.stdin.take() {
        let line = format!("{password}\n");
        if stdin.write_all(line.as_bytes()).is_err() {
            drop(stdin);
            return false;
        }
        if stdin.flush().is_err() {
            drop(stdin);
            return false;
        }
        drop(stdin);
    }
    match child.wait_with_output() {
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            out.status.success() && !stderr.contains(SORRY_TRY_AGAIN)
        }
        Err(_) => false,
    }
}

fn read_started_callback(err: ChildStderr, running: Arc<AtomicBool>) {
    let reader = BufReader::new(err);
    for line in reader.lines() {
        let Ok(line) = line else { break; };
        if line.contains(MODULE_STARTED) {
            running.store(true, Ordering::Relaxed);
        }
    }
}

impl Drop for RelayApp {
    fn drop(&mut self) {
        self.stop_relay();
        self.stop_capture();
        self.stop_collector();
        self.stop_storage();
    }
}
