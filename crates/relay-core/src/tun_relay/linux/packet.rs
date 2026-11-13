use detector_common::TransportProto;
use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket};
use std::net::SocketAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct FlowKey {
    pub(super) proto: TransportProto,
    pub(super) src: SocketAddr,
    pub(super) dst: SocketAddr,
}

pub(super) fn parse_flow(
    pkt: &[u8],
) -> Option<(TransportProto, SocketAddr, SocketAddr)> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(pkt).ok()?;
            let proto = match ip.next_header() {
                IpProtocol::Tcp => TransportProto::Tcp,
                IpProtocol::Udp => TransportProto::Udp,
                _ => return None,
            };
            let payload = ip.payload();
            let (sp, dp) = match proto {
                TransportProto::Tcp => {
                    let t = TcpPacket::new_checked(payload).ok()?;
                    (t.src_port(), t.dst_port())
                }
                TransportProto::Udp => {
                    let u = UdpPacket::new_checked(payload).ok()?;
                    (u.src_port(), u.dst_port())
                }
            };
            Some((
                proto,
                SocketAddr::new(ip.src_addr().into(), sp),
                SocketAddr::new(ip.dst_addr().into(), dp),
            ))
        }
        6 => {
            let ip = Ipv6Packet::new_checked(pkt).ok()?;
            let proto = match ip.next_header() {
                IpProtocol::Tcp => TransportProto::Tcp,
                IpProtocol::Udp => TransportProto::Udp,
                _ => return None,
            };
            let payload = ip.payload();
            let (sp, dp) = match proto {
                TransportProto::Tcp => {
                    let t = TcpPacket::new_checked(payload).ok()?;
                    (t.src_port(), t.dst_port())
                }
                TransportProto::Udp => {
                    let u = UdpPacket::new_checked(payload).ok()?;
                    (u.src_port(), u.dst_port())
                }
            };
            Some((
                proto,
                SocketAddr::new(ip.src_addr().into(), sp),
                SocketAddr::new(ip.dst_addr().into(), dp),
            ))
        }
        _ => None,
    }
}

#[allow(dead_code)]
pub(super) struct TcpInfo {
    pub(super) src: SocketAddr,
    pub(super) dst: SocketAddr,
    pub(super) flags: u8,
    pub(super) seq: u32,
    pub(super) ack: u32,
    pub(super) win: u16,
}

pub(super) fn tcp_info(pkt: &[u8]) -> Option<TcpInfo> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(pkt).ok()?;
            if ip.next_header() != IpProtocol::Tcp {
                return None;
            }
            let t = TcpPacket::new_checked(ip.payload()).ok()?;
            let mut flags = 0u8;
            if t.fin() {
                flags |= 0x01;
            }
            if t.syn() {
                flags |= 0x02;
            }
            if t.rst() {
                flags |= 0x04;
            }
            if t.psh() {
                flags |= 0x08;
            }
            if t.ack() {
                flags |= 0x10;
            }
            if t.urg() {
                flags |= 0x20;
            }
            Some(TcpInfo {
                src: SocketAddr::new(ip.src_addr().into(), t.src_port()),
                dst: SocketAddr::new(ip.dst_addr().into(), t.dst_port()),
                flags,
                seq: t.seq_number().0 as u32,
                ack: t.ack_number().0 as u32,
                win: t.window_len(),
            })
        }
        6 => {
            let ip = Ipv6Packet::new_checked(pkt).ok()?;
            if ip.next_header() != IpProtocol::Tcp {
                return None;
            }
            let t = TcpPacket::new_checked(ip.payload()).ok()?;
            let mut flags = 0u8;
            if t.fin() {
                flags |= 0x01;
            }
            if t.syn() {
                flags |= 0x02;
            }
            if t.rst() {
                flags |= 0x04;
            }
            if t.psh() {
                flags |= 0x08;
            }
            if t.ack() {
                flags |= 0x10;
            }
            if t.urg() {
                flags |= 0x20;
            }
            Some(TcpInfo {
                src: SocketAddr::new(ip.src_addr().into(), t.src_port()),
                dst: SocketAddr::new(ip.dst_addr().into(), t.dst_port()),
                flags,
                seq: t.seq_number().0 as u32,
                ack: t.ack_number().0 as u32,
                win: t.window_len(),
            })
        }
        _ => None,
    }
}
