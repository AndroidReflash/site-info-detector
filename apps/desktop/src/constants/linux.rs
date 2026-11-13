/// EtherType: все пакеты (`ETH_P_ALL`).
pub const ETH_P_ALL: u16 = 0x0003;

/// EtherType IPv4 (`ETH_P_IP`).
pub const ETH_P_IP: u16 = 0x0800;

/// EtherType IPv6 (`ETH_P_IPV6`).
pub const ETH_P_IPV6: u16 = 0x86DD;

/// Смещение поля EtherType в Ethernet-кадре.
pub const ETHERTYPE_OFFSET: usize = 12;

/// Конец поля EtherType / начало payload.
pub const ETHERTYPE_END: usize = 14;

/// Длина Ethernet-заголовка.
pub const ETHERNET_HEADER_LEN: usize = 14;

/// Минимальная длина IPv4-заголовка.
pub const IPV4_MIN_HEADER_LEN: usize = 20;

/// Маска IHL в первом байте IPv4.
pub const IPV4_IHL_MASK: u8 = 0x0f;

/// Длина слова IPv4 для расчёта IHL.
pub const IPV4_WORD_LEN: usize = 4;

/// Смещение поля protocol IPv4.
pub const IPV4_PROTOCOL_OFFSET: usize = 9;

/// Начало source IPv4.
pub const IPV4_SRC_OFFSET: usize = 12;

/// Конец source IPv4.
pub const IPV4_SRC_END: usize = 16;

/// Начало destination IPv4.
pub const IPV4_DST_OFFSET: usize = 16;

/// Конец destination IPv4.
pub const IPV4_DST_END: usize = 20;

/// Минимальная длина IPv6-заголовка.
pub const IPV6_MIN_HEADER_LEN: usize = 40;

/// Смещение поля next header IPv6.
pub const IPV6_NEXT_HEADER_OFFSET: usize = 6;

/// Начало source IPv6.
pub const IPV6_SRC_OFFSET: usize = 8;

/// Конец source IPv6.
pub const IPV6_SRC_END: usize = 24;

/// Начало destination IPv6.
pub const IPV6_DST_OFFSET: usize = 24;

/// Конец destination IPv6.
pub const IPV6_DST_END: usize = 40;

/// Длина IPv6-адреса.
pub const IPV6_ADDRESS_LEN: usize = 16;

/// Номер протокола TCP.
pub const TCP_PROTOCOL: u8 = 6;

/// Номер протокола UDP.
pub const UDP_PROTOCOL: u8 = 17;

/// Минимальная длина TCP-заголовка.
pub const TCP_MIN_HEADER_LEN: usize = 20;

/// Минимальная длина UDP-заголовка.
pub const UDP_MIN_HEADER_LEN: usize = 8;

/// Смещение source port.
pub const SOURCE_PORT_OFFSET: usize = 0;

/// Конец source port.
pub const SOURCE_PORT_END: usize = 2;

/// Смещение destination port.
pub const DEST_PORT_OFFSET: usize = 2;

/// Конец destination port.
pub const DEST_PORT_END: usize = 4;

/// Размер буфера приёма пакетов.
pub const PACKET_BUF_LEN: usize = 65_535;

/// Пауза после неблокирующего `recvfrom`, миллисекунды.
pub const RECV_SLEEP_MS: u64 = 5;

/// Код ошибки `socket`.
pub const SOCKET_ERROR: i32 = -1;

/// Нулевой результат `recvfrom`.
pub const EMPTY_RECV_LEN: isize = 0;
