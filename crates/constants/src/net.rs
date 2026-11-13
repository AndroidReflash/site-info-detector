use crate::env::CA_CERT_FILE;
use std::net::Ipv4Addr;

/// Порт QUIC-канала relay -> capture.
pub const DEFAULT_CAPTURE_RELAY_PORT: u16 = 44330;
/// Порт QUIC-канала capture -> collector.
pub const DEFAULT_COLLECTOR_PORT: u16 = 44331;
/// Порт QUIC-канала collector -> storage.
pub const DEFAULT_STORAGE_INGEST_PORT: u16 = 44332;

/// Адрес (IP:порт), на котором capture слушает QUIC-канал
/// от relay по умолчанию (0.0.0.0 = все интерфейсы).
pub const DEFAULT_CAPTURE_RELAY_BIND: &str = "0.0.0.0:44330";
/// Адрес capture для локального подключения relay.
pub const DEFAULT_CAPTURE_LOCAL_ADDR: &str = "127.0.0.1:44330";

/// Адрес, на котором collector слушает QUIC-канал от capture.
pub const DEFAULT_COLLECTOR_BIND: &str = "0.0.0.0:44331";
/// Адрес collector для локального подключения capture.
pub const DEFAULT_COLLECTOR_ADDR: &str = "127.0.0.1:44331";

/// Адрес QUIC storage от collector.
pub const DEFAULT_STORAGE_INGEST_BIND: &str = "0.0.0.0:44332";
/// Адрес storage для локального collector.
pub const DEFAULT_STORAGE_INGEST_ADDR: &str = "127.0.0.1:44332";

/// Адрес HTTP (1.1/2) storage для браузера и API.
pub const DEFAULT_STORAGE_HTTP_BIND: &str = "0.0.0.0:8888";
/// Порт HTTP storage для браузера и API.
pub const DEFAULT_STORAGE_HTTP_PORT: u16 = 8888;

/// SNI/имя сервера для TLS служебных QUIC-каналов
/// (должно быть в SAN сертификата capture).
pub const CAPTURE_SERVER_NAME: &str = "capture.local";

/// Директория с материалами CA/сертификатов
/// относительно рабочей директории.
pub const CERT_DIR: &str = "sertificates";

pub const MODULE_STARTED: &str = "Модуль запущен";

pub fn cert_system_reminder() -> String {
    format!(
        "Сертификаты записаны в ./{}; установите {} \
в системное хранилище доверенных CA для корректной работы.",
        CERT_DIR,
        CA_CERT_FILE,
    )
}

/// SO_MARK для служебного трафика детектора,
/// чтобы исключать его из перехвата relay.
pub const OWN_TRAFFIC_MARK: u32 = 0x1d37;

/// Адрес TUN-интерфейса relay (IPv4).
pub const TUN_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 203, 0, 1);
/// Длина префикса сети TUN (netmask /24).
pub const TUN_PREFIX_LEN: u8 = 24;
/// Маска сети TUN.
pub const TUN_NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
/// Сеть TUN в CIDR-нотации.
pub const TUN_NETWORK: &str = "10.203.0.0/24";
/// MTU TUN-интерфейса.
pub const TUN_MTU: u16 = 1420;
/// Неопределённый IPv4-адрес (0.0.0.0).
pub const UNSPECIFIED_IPV4: &str = "0.0.0.0";
/// Loopback IPv4-адрес (127.0.0.1).
pub const LOOPBACK_IPV4: &str = "127.0.0.1";
