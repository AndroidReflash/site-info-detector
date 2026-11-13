use std::io::{self, Write};
use std::sync::{Mutex, OnceLock};

#[derive(Clone, Copy, Debug)]
pub struct ModuleSnapshot {
    pub connections: usize,
    pub external: bool,
}

fn snapshots()
-> &'static Mutex<std::collections::HashMap<String, ModuleSnapshot>> {
    static S: OnceLock<
        Mutex<std::collections::HashMap<String, ModuleSnapshot>>,
    > = OnceLock::new();
    S.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

pub fn get_module_snapshot(module: &str) -> Option<ModuleSnapshot> {
    let g = match snapshots().lock() {
        Ok(v) => v,
        Err(e) => e.into_inner(),
    };
    g.get(module).copied()
}

fn set_snapshot(module: &str, connections: usize, external: bool) {
    let mut g = match snapshots().lock() {
        Ok(v) => v,
        Err(e) => e.into_inner(),
    };
    g.insert(
        module.to_string(),
        ModuleSnapshot {
            connections,
            external,
        },
    );
}

pub fn emit_module_stats(module: &str, connections: usize, external: bool) {
    set_snapshot(module, connections, external);
    let ext = if external { 1 } else { 0 };
    let mut out = io::stdout().lock();
    let _ = writeln!(
        out,
        "DETECTOR_STATS module={} connections={} external={}",
        module, connections, ext
    );
    let _ = out.flush();
}

pub fn emit_connection_event(
    action: &str,
    peer: &str,
    ip: &str,
    current: usize,
    max: usize,
) {
    let mut out = io::stdout().lock();
    let _ = writeln!(
        out,
        "{} {}, ip={}, подключений {}/{}",
        action, peer, ip, current, max
    );
    let _ = out.flush();
}

pub struct ConnStats {
    module: &'static str,
}

impl ConnStats {
    pub fn new(module: &'static str) -> Self {
        let s = Self { module };
        emit_module_stats(s.module, 0, false);
        s
    }

    pub fn set_counts(&self, total: usize, has_external: bool) {
        emit_module_stats(self.module, total, has_external);
    }
}
