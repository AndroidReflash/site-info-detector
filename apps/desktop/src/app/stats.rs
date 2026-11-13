use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::process::ChildStdout;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::spawn as thread_spawn;

use super::repaint::RepaintGate;
use super::state::{ModuleMode, RelayApp};

pub(crate) fn spawn_stats_reader(out: ChildStdout, repaint: Arc<RepaintGate>) {
    thread_spawn(move || {
        let reader = BufReader::new(out);
        for line in reader.lines().map_while(Result::ok) {
            let Some((name, count, ext)) = parse_stats_line(&line) else {
                continue;
            };
            let mut g = match stats_map().lock() {
                Ok(v) => v,
                Err(e) => e.into_inner(),
            };
            g.insert(name.to_string(), (count, ext));
            drop(g);
            repaint.request();
        }
    });
}

fn parse_stats_line(line: &str) -> Option<(&str, usize, bool)> {
    let rest = line.strip_prefix("DETECTOR_STATS ")?;
    let mut module = None;
    let mut connections = None;
    let mut external = None;
    for part in rest.split_whitespace() {
        if let Some(v) = part.strip_prefix("module=") {
            module = Some(v);
        } else if let Some(v) = part.strip_prefix("connections=") {
            connections = v.parse::<usize>().ok();
        } else if let Some(v) = part.strip_prefix("external=") {
            external = Some(v == "1");
        }
    }
    Some((module?, connections?, external?))
}

pub(crate) fn stats_map() -> &'static Mutex<HashMap<String, (usize, bool)>> {
    static STATS: OnceLock<Mutex<HashMap<String, (usize, bool)>>> =
        OnceLock::new();
    STATS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn poll_module_stats(app: &mut RelayApp) {
    let snapshot = {
        let g = match stats_map().lock() {
            Ok(v) => v,
            Err(e) => e.into_inner(),
        };
        g.clone()
    };
        let running = [
            ("capture", app.capture_running.load(Ordering::Relaxed)),
            ("collector", app.collector_running.load(Ordering::Relaxed)),
            ("storage", app.storage_running.load(Ordering::Relaxed)),
        ];
    for m in &mut app.modules {
        if m.name == "Relay" {
            continue;
        }
        let key = m.name.to_ascii_lowercase();
        let is_running = running
            .iter()
            .find(|(n, _)| *n == key.as_str())
            .map(|(_, v)| *v)
            .unwrap_or(false);
        if m.mode != ModuleMode::Local || !is_running {
            m.connections = 0;
            m.has_external = false;
            continue;
        }
        if let Some((count, ext)) = snapshot.get(&key) {
            m.connections = *count;
            m.has_external = *ext;
        } else {
            m.connections = 0;
            m.has_external = false;
        }
    }
}

pub(crate) fn set_module_stats(
    app: &mut RelayApp,
    name: &str,
    connections: usize,
    has_external: bool,
) {
    let key = name.to_ascii_lowercase();
    if let Some(m) = app.modules.iter_mut().find(|m| m.name == name) {
        m.connections = connections;
        m.has_external = has_external;
    }
    let mut g = match stats_map().lock() {
        Ok(v) => v,
        Err(e) => e.into_inner(),
    };
    g.insert(key, (connections, has_external));
}
