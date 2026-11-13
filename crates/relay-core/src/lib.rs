pub mod channel;
pub mod tun_relay;

use base64::{Engine as _, engine::general_purpose::STANDARD};

pub fn log_packet(data: &[u8]) {
    let (_proto, _src, _dst) = parse_metadata(data).unwrap_or_else(|| {
        ("unknown".to_string(), "-".to_string(), "-".to_string())
    });
    let _dump = STANDARD.encode(data);
}

fn parse_metadata(data: &[u8]) -> Option<(String, String, String)> {
    if data.len() < 14 {
        return None;
    }
    let ethertype = u16::from_be_bytes([data[12], data[13]]);
    match ethertype {
        0x0800 => parse_ipv4(&data[14..]),
        0x86DD => parse_ipv6(&data[14..]),
        _ => Some(("eth".to_string(), "-".to_string(), "-".to_string())),
    }
}

fn parse_ipv4(data: &[u8]) -> Option<(String, String, String)> {
    if data.len() < 20 {
        return None;
    }
    let ihl = ((data[0] & 0x0f) as usize) * 4;
    if data.len() < ihl || ihl == 0 {
        return None;
    }
    let proto = data[9];
    let src_ip = format!("{}.{}.{}.{}", data[12], data[13], data[14], data[15]);
    let dst_ip = format!("{}.{}.{}.{}", data[16], data[17], data[18], data[19]);
    let payload = &data[ihl..];
    match proto {
        6 => parse_l4("tcp", &src_ip, &dst_ip, payload),
        17 => parse_l4("udp", &src_ip, &dst_ip, payload),
        1 => Some(("icmp".to_string(), src_ip, dst_ip)),
        _ => Some((format!("ip/{proto}"), src_ip, dst_ip)),
    }
}

fn parse_ipv6(data: &[u8]) -> Option<(String, String, String)> {
    if data.len() < 40 {
        return None;
    }
    let next = data[6];
    let src_ip = format_ipv6(&data[8..24]);
    let dst_ip = format_ipv6(&data[24..40]);
    let payload = &data[40..];
    match next {
        6 => parse_l4("tcp6", &src_ip, &dst_ip, payload),
        17 => parse_l4("udp6", &src_ip, &dst_ip, payload),
        58 => Some(("icmp6".to_string(), src_ip, dst_ip)),
        _ => Some((format!("ip6/{next}"), src_ip, dst_ip)),
    }
}

fn parse_l4(
    name: &str,
    src_ip: &str,
    dst_ip: &str,
    payload: &[u8],
) -> Option<(String, String, String)> {
    if payload.len() < 4 {
        return Some((
            name.to_string(),
            src_ip.to_string(),
            dst_ip.to_string(),
        ));
    }
    let src_port = u16::from_be_bytes([payload[0], payload[1]]);
    let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
    Some((
        name.to_string(),
        format!("{src_ip}:{src_port}"),
        format!("{dst_ip}:{dst_port}"),
    ))
}

fn format_ipv6(bytes: &[u8]) -> String {
    let mut parts = Vec::with_capacity(8);
    for i in 0..8 {
        parts.push(format!(
            "{:x}",
            u16::from_be_bytes([bytes[i * 2], bytes[i * 2 + 1]])
        ));
    }
    parts.join(":")
}
