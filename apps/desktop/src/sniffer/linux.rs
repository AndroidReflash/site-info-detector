#![cfg(target_os = "linux")]
#![allow(dead_code)]

use std::ptr::{null_mut};
use libc::{
    c_void, close, recvfrom, socket, AF_PACKET, EAGAIN,
    MSG_DONTWAIT, SOCK_RAW,
};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::sync::mpsc;

use crate::sniffer::CapturedPacket;
use std::time::Duration;
use std::thread::spawn as thread_spawn;
use std::thread::sleep as thread_sleep;

use crate::constants::linux::{
    DEST_PORT_END, DEST_PORT_OFFSET, EMPTY_RECV_LEN,
    ETHERTYPE_END, ETHERTYPE_OFFSET, ETHERNET_HEADER_LEN, ETH_P_ALL,
    ETH_P_IP, ETH_P_IPV6, IPV4_DST_END, IPV4_DST_OFFSET,
    IPV4_IHL_MASK, IPV4_MIN_HEADER_LEN, IPV4_PROTOCOL_OFFSET,
    IPV4_SRC_END, IPV4_SRC_OFFSET, IPV4_WORD_LEN,
    IPV6_ADDRESS_LEN, IPV6_DST_END, IPV6_DST_OFFSET,
    IPV6_MIN_HEADER_LEN, IPV6_NEXT_HEADER_OFFSET, IPV6_SRC_END,
    IPV6_SRC_OFFSET, PACKET_BUF_LEN, RECV_SLEEP_MS,
    SOURCE_PORT_END, SOURCE_PORT_OFFSET, SOCKET_ERROR,
    TCP_MIN_HEADER_LEN, TCP_PROTOCOL, UDP_MIN_HEADER_LEN,
    UDP_PROTOCOL,
};

pub fn start_outbound_capture(
    tx: mpsc::Sender<CapturedPacket>,
) -> io::Result<Arc<AtomicBool>> {
    let running = Arc::new(AtomicBool::new(true));
    let running_flag = running.clone();

    thread_spawn(move || {
        if let Err(_) = capture_loop(running_flag, tx) {
        }
    });

    Ok(running)
}

fn capture_loop(
    running: Arc<AtomicBool>,
    tx: mpsc::Sender<CapturedPacket>,
) -> io::Result<()> {
    let fd = unsafe {
        socket(
            AF_PACKET,
            SOCK_RAW,
            (ETH_P_ALL as u16).to_be() as i32,
        )
    };
        if fd == SOCKET_ERROR {
        return Err(io::Error::last_os_error());
    }

    let _guard = FdGuard(fd);

    let mut buf = vec![0u8; PACKET_BUF_LEN];
    while running.load(Ordering::Relaxed) {
        let n = unsafe {
            recvfrom(
                fd,
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                MSG_DONTWAIT,
                null_mut(),
                null_mut(),
            )
        };

        if n < EMPTY_RECV_LEN {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock
                || err.raw_os_error() == Some(EAGAIN)
            {
                thread_sleep(Duration::from_millis(RECV_SLEEP_MS));
                continue;
            }
            break;
        }
        if n == EMPTY_RECV_LEN {
            continue;
        }

        let data = &buf[..n as usize];
        if let Some(pkt) = parse_outbound(data) {
            if tx.blocking_send(pkt).is_err() {
                break;
            }
        }
    }
    Ok(())
}

struct FdGuard(RawFd);
impl Drop for FdGuard {
    fn drop(&mut self) {
        unsafe { close(self.0) };
    }
}

fn parse_outbound(frame: &[u8]) -> Option<CapturedPacket> {
    if frame.len() < ETHERNET_HEADER_LEN {
        return None;
    }
    let eth_type = u16::from_be_bytes(
        frame[ETHERTYPE_OFFSET..ETHERTYPE_END]
            .try_into()
            .ok()?,
    );
    let payload = &frame[ETHERTYPE_END..];
    match eth_type {
        ETH_P_IP => parse_ipv4(payload),
        ETH_P_IPV6 => parse_ipv6(payload),
        _ => None,
    }
}

fn parse_ipv4(pkt: &[u8]) -> Option<CapturedPacket> {
    if pkt.len() < IPV4_MIN_HEADER_LEN {
        return None;
    }
    let ihl = ((pkt[0] & IPV4_IHL_MASK) as usize) * IPV4_WORD_LEN;
    if ihl < IPV4_MIN_HEADER_LEN || pkt.len() < ihl {
        return None;
    }
    let proto = pkt[IPV4_PROTOCOL_OFFSET];
    let src = IpAddr::from(
        pkt[IPV4_SRC_OFFSET..IPV4_SRC_END].try_into().ok()?,
    );
    let dst = IpAddr::from(
        pkt[IPV4_DST_OFFSET..IPV4_DST_END].try_into().ok()?,
    );
    parse_l4(proto, &pkt[ihl..], src, dst)
}

fn parse_ipv6(pkt: &[u8]) -> Option<CapturedPacket> {
    if pkt.len() < IPV6_MIN_HEADER_LEN {
        return None;
    }
    let next = pkt[IPV6_NEXT_HEADER_OFFSET];
    let mut src_bytes = [0u8; IPV6_ADDRESS_LEN];
    let mut dst_bytes = [0u8; IPV6_ADDRESS_LEN];
    src_bytes.copy_from_slice(
        &pkt[IPV6_SRC_OFFSET..IPV6_SRC_END],
    );
    dst_bytes.copy_from_slice(
        &pkt[IPV6_DST_OFFSET..IPV6_DST_END],
    );
    let src = IpAddr::from(src_bytes);
    let dst = IpAddr::from(dst_bytes);
    parse_l4(next, &pkt[IPV6_MIN_HEADER_LEN..], src, dst)
}

fn parse_l4(
    proto: u8,
    data: &[u8],
    src: IpAddr,
    dst: IpAddr,
) -> Option<CapturedPacket> {
    match proto {
        TCP_PROTOCOL if data.len() >= TCP_MIN_HEADER_LEN => {
            let sport = u16::from_be_bytes(
                data[SOURCE_PORT_OFFSET..SOURCE_PORT_END]
                    .try_into()
                    .ok()?,
            );
            let dport = u16::from_be_bytes(
                data[DEST_PORT_OFFSET..DEST_PORT_END]
                    .try_into()
                    .ok()?,
            );
            Some(CapturedPacket {
                src: SocketAddr::new(src, sport),
                dst: SocketAddr::new(dst, dport),
                proto,
                payload: data.to_vec(),
            })
        }
        UDP_PROTOCOL if data.len() >= UDP_MIN_HEADER_LEN => {
            let sport = u16::from_be_bytes(
                data[SOURCE_PORT_OFFSET..SOURCE_PORT_END]
                    .try_into()
                    .ok()?,
            );
            let dport = u16::from_be_bytes(
                data[DEST_PORT_OFFSET..DEST_PORT_END]
                    .try_into()
                    .ok()?,
            );
            Some(CapturedPacket {
                src: SocketAddr::new(src, sport),
                dst: SocketAddr::new(dst, dport),
                proto,
                payload: data.to_vec(),
            })
        }
        _ => None,
    }
}
