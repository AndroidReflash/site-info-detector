/// Максимум одновременных входящих uni-стримов QUIC.
/// Стартовое значение; наблюдать RAM/OOM на реализации.
pub const MAX_CONCURRENT_UNI_STREAMS: u32 = 4096;

/// Flow-control окно приёма на один QUIC-стрим, байт.
pub const STREAM_RECEIVE_WINDOW: u32 = 262_144;

/// Flow-control окно приёма на QUIC-соединение, байт.
pub const CONNECTION_RECEIVE_WINDOW: u32 = 16_777_216;

/// Максимум записей в батче collector -> storage.
pub const BATCH_MAX: usize = 512;

/// Интервал flush батча collector -> storage, мс.
pub const FLUSH_INTERVAL_MS: u64 = 500;

/// Размер очереди capture->collector на один flow.
pub const CAPTURE_FLOW_QUEUE_CAP: usize = 1024;

/// Размер очереди outbound-пакетов на один relay flow
/// (capture -> relay, направление к клиенту).
pub const RELAY_OUT_FLOW_QUEUE_CAP: usize = 1024;

/// Максимум одновременных relay-подключений к capture.
pub const MAX_CAPTURE_RELAY_CONNECTIONS: usize = 100;

/// Максимум одновременных capture-подключений к collector.
pub const MAX_COLLECTOR_CAPTURE_CONNECTIONS: usize = 100;

/// Максимум одновременных collector-подключений к storage.
pub const MAX_STORAGE_COLLECTOR_CONNECTIONS: usize = 100;

/// Нижняя граница диапазона ID relay-подключения capture.
pub const CAPTURE_RELAY_ID_MIN: u64 = 1000;

/// Верхняя граница диапазона ID relay-подключения capture.
pub const CAPTURE_RELAY_ID_MAX: u64 = 9999;
