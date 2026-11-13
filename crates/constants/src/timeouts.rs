/// Пауза между попытками reconnect для всех связок.
pub const RECONNECT_MS: u64 = 1000;

/// Интервал QUIC transport keep-alive.
pub const KEEP_ALIVE_INTERVAL_MS: u64 = 2000;

/// Максимальное время простоя QUIC-соединения.
/// Реальное idle может сработать позже из-за 3*PTO в quinn.
pub const MAX_IDLE_TIMEOUT_MS: u64 = 4000;

/// Интервал отправки прикладного heartbeat по control-стриму.
pub const LIVENESS_INTERVAL_MS: u64 = 2000;

/// Число пропущенных heartbeat-интервалов до смерти
/// соединения по прикладному liveness-watchdog.
pub const LIVENESS_MISSED: u64 = 2;
