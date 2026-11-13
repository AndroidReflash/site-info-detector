use detector_common::module_stats::{ConnStats as Base, emit_connection_event};
use detector_constants::limits::MAX_CAPTURE_RELAY_CONNECTIONS;

pub(crate) struct ConnStats {
    inner: Base,
}

impl ConnStats {
    pub(crate) fn new() -> Self {
        Self {
            inner: Base::new("capture"),
        }
    }

    pub(crate) fn set_total(&self, total: usize) {
        self.inner.set_counts(total, total > 0);
    }

    pub(crate) fn connected(&self, ip: &str, total: usize) {
        self.set_total(total);
        emit_connection_event(
            "подключился",
            "relay",
            ip,
            total,
            MAX_CAPTURE_RELAY_CONNECTIONS,
        );
    }

    pub(crate) fn disconnected(&self, ip: &str, total: usize) {
        self.set_total(total);
        emit_connection_event(
            "отключился",
            "relay",
            ip,
            total,
            MAX_CAPTURE_RELAY_CONNECTIONS,
        );
    }
}
