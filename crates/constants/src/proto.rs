/// ALPN для QUIC-канала relay -> capture.
pub const RELAY_TO_CAPTURE_ALPN: &[u8] = b"detector-relay-capture";
/// ALPN для QUIC-канала capture -> collector.
pub const CAPTURE_TO_COLLECTOR_ALPN: &[u8] = b"detector-capture-collector";
/// ALPN для QUIC-канала collector -> storage.
pub const COLLECTOR_TO_STORAGE_ALPN: &[u8] = b"detector-collector-storage";

/// Control-кадр: heartbeat, payload пустой.
pub const CONTROL_KIND_HEARTBEAT: u8 = 0xF1;
/// Control-кадр: SessionClose { session_id: u64 }.
pub const CONTROL_KIND_SESSION_CLOSE: u8 = 0xF2;
/// Control-кадр: Hello { device: String }.
pub const CONTROL_KIND_HELLO: u8 = 0xF3;

/// Номер протокола TCP в IP-заголовке (IANA).
pub const TRANSPORT_TCP: u8 = 6;
/// Номер протокола UDP в IP-заголовке (IANA).
pub const TRANSPORT_UDP: u8 = 17;

/// Тег версии IPv4 в wire-формате.
pub const WIRE_IP_V4: u8 = 4;
/// Тег версии IPv6 в wire-формате.
pub const WIRE_IP_V6: u8 = 6;

/// Тег отсутствия optional-значения в wire-формате.
pub const WIRE_OPT_NONE: u8 = 0;
/// Тег наличия optional-значения в wire-формате.
pub const WIRE_OPT_SOME: u8 = 1;

/// RelayToCapture: FlowOpen.
pub const RTC_KIND_FLOW_OPEN: u8 = 1;
/// RelayToCapture: FlowData.
pub const RTC_KIND_FLOW_DATA: u8 = 2;
/// RelayToCapture: FlowClose.
pub const RTC_KIND_FLOW_CLOSE: u8 = 3;
/// RelayToCapture: RawPacket.
pub const RTC_KIND_RAW_PACKET: u8 = 4;
/// RelayToCapture: Hello.
pub const RTC_KIND_HELLO: u8 = 5;

/// CaptureToRelay: FlowData.
pub const CTR_KIND_FLOW_DATA: u8 = 1;
/// CaptureToRelay: FlowClose.
pub const CTR_KIND_FLOW_CLOSE: u8 = 2;

/// CaptureToCollector: FlowOpen.
pub const CTC_KIND_FLOW_OPEN: u8 = 1;
/// CaptureToCollector: H2Headers.
pub const CTC_KIND_H2_HEADERS: u8 = 2;
/// CaptureToCollector: H2Data.
pub const CTC_KIND_H2_DATA: u8 = 3;
/// CaptureToCollector: FlowClose.
pub const CTC_KIND_FLOW_CLOSE: u8 = 4;

/// CollectorToCapture: FlowData.
pub const CTC2_KIND_FLOW_DATA: u8 = 1;
/// CollectorToCapture: FlowClose.
pub const CTC2_KIND_FLOW_CLOSE: u8 = 2;

/// CollectorToStorage: Record.
pub const CTS_KIND_RECORD: u8 = 1;

/// StorageToCollector: Ack.
pub const STC_KIND_ACK: u8 = 1;
/// StorageToCollector: StorageHttpAddr.
pub const STC_KIND_STORAGE_HTTP_ADDR: u8 = 2;

/// CaptureToCollector: StorageHttpAddr.
pub const CTC_KIND_STORAGE_HTTP_ADDR: u8 = 5;
/// CollectorToCapture: StorageHttpAddr.
pub const CTC2_KIND_STORAGE_HTTP_ADDR: u8 = 3;

/// CaptureToRelay: StorageHttpAddr.
pub const CTR_KIND_STORAGE_HTTP_ADDR: u8 = 3;
