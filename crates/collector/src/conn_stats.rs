use detector_common::module_stats::{ConnStats as Base, emit_connection_event};
use detector_constants::limits::MAX_COLLECTOR_CAPTURE_CONNECTIONS;

pub struct ConnStats {
    inner: Base,
}

impl ConnStats {
    pub fn new() -> Self {
        Self {
            inner: Base::new("collector"),
        }
    }

    pub fn set_total(&self, total: usize) {
        self.inner.set_counts(total, total > 0);
    }

    pub fn connected(&self, ip: &str, total: usize) {
        self.set_total(total);
        emit_connection_event(
            "подключился",
            "capture",
            ip,
            total,
            MAX_COLLECTOR_CAPTURE_CONNECTIONS,
        );
    }

    pub fn disconnected(&self, ip: &str, total: usize) {
        self.set_total(total);
        emit_connection_event(
            "отключился",
            "capture",
            ip,
            total,
            MAX_COLLECTOR_CAPTURE_CONNECTIONS,
        );
    }
}
