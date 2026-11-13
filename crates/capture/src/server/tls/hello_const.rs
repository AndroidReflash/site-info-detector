//! Константы разбора TLS ClientHello.
//! Значения соответствуют RFC 5246/8446 структуре
//! TLS record и ClientHello.

/// Тип записи TLS Handshake в record layer.
pub(crate) const TLS_RECORD_HANDSHAKE: u8 = 0x16;

/// Мажорная версия TLS record (3.x).
pub(crate) const TLS_RECORD_VERSION_MAJOR: u8 = 0x03;

/// Тип handshake-сообщения ClientHello.
pub(crate) const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;

/// Минимальный размер TLS record + handshake type.
pub(crate) const TLS_RECORD_HEADER_LEN: usize = 5;

/// Смещение длины TLS record в заголовке.
pub(crate) const TLS_RECORD_LEN_OFFSET: usize = 3;

/// Размер поля длины TLS record (u16).
pub(crate) const TLS_RECORD_LEN_SIZE: usize = 2;

/// Смещение handshake length после record header.
pub(crate) const TLS_HANDSHAKE_LEN_SIZE: usize = 4;

/// Размер поля версии клиента в ClientHello.
pub(crate) const TLS_CLIENT_VERSION_LEN: usize = 2;

/// Размер случайного значения клиента (Random).
pub(crate) const TLS_CLIENT_RANDOM_LEN: usize = 32;

/// Размер поля длины session id.
pub(crate) const TLS_SESSION_ID_LEN_SIZE: usize = 1;

/// Размер поля длины cipher suites.
pub(crate) const TLS_CIPHER_SUITES_LEN_SIZE: usize = 2;

/// Размер поля длины compression methods.
pub(crate) const TLS_COMPRESSION_LEN_SIZE: usize = 1;

/// Размер поля длины extension block.
pub(crate) const TLS_EXTENSIONS_LEN_SIZE: usize = 2;

/// Размер заголовка одного расширения: type+len.
pub(crate) const TLS_EXTENSION_HEADER_LEN: usize = 4;

/// Тип расширения Server Name Indication (SNI).
pub(crate) const TLS_EXT_SNI: u16 = 0x0000;

/// Тип расширения ALPN.
pub(crate) const TLS_EXT_ALPN: u16 = 0x0010;

/// Размер поля длины списка имён SNI.
pub(crate) const SNI_LIST_LEN_SIZE: usize = 2;

/// Минимальный размер записи имени SNI:
/// name_type(1) + name_len(2).
pub(crate) const SNI_NAME_HEADER_LEN: usize = 3;

/// Тип имени host_name в SNI.
pub(crate) const SNI_HOST_NAME_TYPE: u8 = 0;

/// Размер поля длины ALPN-списка.
pub(crate) const ALPN_LIST_LEN_SIZE: usize = 2;

/// Минимальный размер ClientHello для разбора:
/// record header + handshake header + version + random.
pub(crate) const CLIENT_HELLO_MIN_LEN: usize = 43;
