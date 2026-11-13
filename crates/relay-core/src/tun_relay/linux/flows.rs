use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use detector_common::{
    FlowEndpoint, FlowId, FlowMeta, RelayToCapture, TransportProto,
};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address,
};

use detector_constants::net::{TUN_ADDRESS, TUN_MTU, TUN_PREFIX_LEN};

use crate::channel;

use super::packet::FlowKey;
use super::phy::TunPhy;

pub(super) struct FlowEntry {
    pub(super) _id: u64,
    pub(super) proto: TransportProto,
    pub(super) src: SocketAddr,
    pub(super) dst: SocketAddr,
    pub(super) phy: TunPhy,
    pub(super) iface: Interface,
    pub(super) sockets: SocketSet<'static>,
    pub(super) handle: SocketHandle,
    pub(super) opened_sent: bool,
    pub(super) close_sent: bool,
    pub(super) capture_closed: bool,
    pub(super) pending_to_sock: VecDeque<Vec<u8>>,
    pub(super) last_tcp_state: Option<tcp::State>,
    pub(super) flow_stream: Option<super::relay_link::FlowStream>,
}

fn make_iface() -> (Interface, TunPhy) {
    let mut phy = TunPhy::new(TUN_MTU as usize);
    let mut iface_config = Config::new(HardwareAddress::Ip);
    iface_config.random_seed = 0x1234_5678_9abc_def0;
    let mut iface = Interface::new(iface_config, &mut phy, Instant::now());
    iface.update_ip_addrs(|addrs| {
        let _ = addrs
            .push(IpCidr::new(IpAddress::from(TUN_ADDRESS), TUN_PREFIX_LEN));
    });
    iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::from(TUN_ADDRESS))
        .ok();
    iface.set_any_ip(true);
    (iface, phy)
}

pub(super) fn handle_incoming_packet(
    ip_pkt: &[u8],
    flows_by_key: &mut HashMap<FlowKey, u64>,
    flows: &mut HashMap<u64, FlowEntry>,
    next_flow_id: &mut u64,
    capture_connected: bool,
    storage_http_bypass: &Arc<Mutex<Vec<SocketAddr>>>,
) {
    if !capture_connected {
        return;
    }
    let Some((proto, src, dst)) = super::packet::parse_flow(ip_pkt) else {
        return;
    };
    if let Ok(g) = storage_http_bypass.lock() {
        if g.iter().any(|b| src == *b || dst == *b) {
            return;
        }
    }
    let key = FlowKey { proto, src, dst };
    if !flows_by_key.contains_key(&key) {
        if let Some(entry) = create_flow(proto, src, dst, *next_flow_id) {
            flows_by_key.insert(key, *next_flow_id);
            flows.insert(*next_flow_id, entry);
            *next_flow_id += 1;
        } else {
            return;
        }
    }
    if let Some(id) = flows_by_key.get(&key).copied() {
        if let Some(entry) = flows.get_mut(&id) {
            entry.phy.rx_queue.push_back(ip_pkt.to_vec());
            entry.iface.poll(
                Instant::now(),
                &mut entry.phy,
                &mut entry.sockets,
            );
        }
    }
}

fn create_flow(
    proto: TransportProto,
    src: SocketAddr,
    dst: SocketAddr,
    id: u64,
) -> Option<FlowEntry> {
    let (iface, phy) = make_iface();
    let mut sockets = SocketSet::new(vec![]);
    let local_ep = IpEndpoint::new(IpAddress::from(dst.ip()), dst.port());
    let handle = match proto {
        TransportProto::Tcp => {
            let rx = tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
            let tx = tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
            let mut socket = tcp::Socket::new(rx, tx);
            socket.listen(local_ep).ok()?;
            socket.set_ack_delay(None);
            sockets.add(socket)
        }
        TransportProto::Udp => {
            let rx_meta = [udp::PacketMetadata::EMPTY; 64];
            let tx_meta = [udp::PacketMetadata::EMPTY; 64];
            let rx =
                udp::PacketBuffer::new(rx_meta.to_vec(), vec![0u8; 64 * 1024]);
            let tx =
                udp::PacketBuffer::new(tx_meta.to_vec(), vec![0u8; 64 * 1024]);
            let mut socket = udp::Socket::new(rx, tx);
            socket.bind(local_ep).ok()?;
            sockets.add(socket)
        }
    };
    Some(FlowEntry {
        _id: id,
        proto,
        src,
        dst,
        phy,
        iface,
        sockets,
        handle,
        opened_sent: false,
        close_sent: false,
        capture_closed: false,
        pending_to_sock: VecDeque::new(),
        last_tcp_state: None,
        flow_stream: None,
    })
}

pub(super) fn push_capture_data(entry: &mut FlowEntry, data: Vec<u8>) {
    entry.pending_to_sock.push_back(data);
}

pub(super) async fn drive_flows(
    flows: &mut HashMap<u64, FlowEntry>,
    flows_by_key: &mut HashMap<FlowKey, u64>,
    sender: Option<&channel::RelaySender>,
    session_id: Option<u64>,
) {
    let mut to_remove = Vec::new();
    let ids: Vec<u64> = flows.keys().copied().collect();
    for id in ids {
        let Some(entry) = flows.get_mut(&id) else {
            continue;
        };
        if let (Some(s), Some(sid)) = (sender, session_id) {
            if !entry.opened_sent {
                let conn = s.connection().clone();
                let fs = super::relay_link::spawn_flow_stream(conn, id);
                let meta = FlowMeta {
                    id: FlowId(id),
                    proto: entry.proto,
                    src: FlowEndpoint {
                        addr: entry.src.ip(),
                        port: entry.src.port(),
                    },
                    dst: FlowEndpoint {
                        addr: entry.dst.ip(),
                        port: entry.dst.port(),
                    },
                };
                match fs.try_send(&RelayToCapture::FlowOpen {
                    session_id: sid,
                    meta,
                }) {
                    Ok(()) => {
                        entry.opened_sent = true;
                        entry.flow_stream = Some(fs);
                    }
                    Err(_e) => {}
                }
            }
        }

        match entry.proto {
            TransportProto::Tcp => {
                let socket = entry.sockets.get_mut::<tcp::Socket>(entry.handle);
                let state = socket.state();
                if entry.last_tcp_state != Some(state) {
                    entry.last_tcp_state = Some(state);
                }
                if socket.may_recv() {
                    while socket.can_recv() {
                        let mut got = Vec::new();
                        let _ = socket.recv(|data| {
                            got.extend_from_slice(data);
                            (data.len(), ())
                        });
                        if got.is_empty() {
                            break;
                        }
                        if let Some(fs) = entry.flow_stream.as_ref() {
                            if let Err(_e) =
                                fs.try_send(&RelayToCapture::FlowData {
                                    id: FlowId(id),
                                    data: got,
                                })
                            {
                                break;
                            }
                        }
                    }
                }
                if socket.can_send() {
                    while let Some(data) = entry.pending_to_sock.front_mut() {
                        if data.is_empty() {
                            entry.pending_to_sock.pop_front();
                            continue;
                        }
                        let sent = socket.send_slice(data).unwrap_or(0);
                        if sent == 0 {
                            break;
                        }
                        data.drain(0..sent);
                        if data.is_empty() {
                            entry.pending_to_sock.pop_front();
                        }
                    }
                    if entry.capture_closed && entry.pending_to_sock.is_empty()
                    {
                        socket.close();
                    }
                }
                let done = matches!(
                    socket.state(),
                    tcp::State::Closed | tcp::State::TimeWait
                ) || (entry.capture_closed
                    && entry.pending_to_sock.is_empty()
                    && !socket.may_recv()
                    && !socket.may_send());
                if done && !socket.is_active() {
                    if let Some(fs) = entry.flow_stream.as_ref() {
                        if !entry.close_sent {
                            match fs.try_send(&RelayToCapture::FlowClose {
                                id: FlowId(id),
                            }) {
                                Ok(()) => entry.close_sent = true,
                                Err(_e) => {}
                            }
                        }
                    }
                    to_remove.push(id);
                } else if entry.capture_closed
                    && entry.pending_to_sock.is_empty()
                    && !socket.may_recv()
                    && matches!(
                        socket.state(),
                        tcp::State::Established | tcp::State::CloseWait
                    )
                {
                    socket.close();
                }
            }
            TransportProto::Udp => {
                let socket = entry.sockets.get_mut::<udp::Socket>(entry.handle);
                while socket.can_recv() {
                    match socket.recv() {
                        Ok((data, meta)) => {
                            let remote = SocketAddr::new(
                                meta.endpoint.addr.into(),
                                meta.endpoint.port,
                            );
                            if remote == entry.src {
                                if let Some(fs) = entry.flow_stream.as_ref() {
                                    if let Err(_e) =
                                        fs.try_send(&RelayToCapture::FlowData {
                                            id: FlowId(id),
                                            data: data.to_vec(),
                                        })
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                while let Some(data) = entry.pending_to_sock.pop_front() {
                    let endpoint = IpEndpoint::new(
                        IpAddress::from(entry.src.ip()),
                        entry.src.port(),
                    );
                    let _ = socket.send_slice(&data, endpoint);
                }
                if entry.capture_closed {
                    if let Some(fs) = entry.flow_stream.as_ref() {
                        if !entry.close_sent {
                            match fs.try_send(&RelayToCapture::FlowClose {
                                id: FlowId(id),
                            }) {
                                Ok(()) => entry.close_sent = true,
                                Err(_e) => {}
                            }
                        }
                    }
                    socket.close();
                    to_remove.push(id);
                }
            }
        }
    }

    for id in to_remove {
        if let Some(e) = flows.remove(&id) {
            flows_by_key.remove(&FlowKey {
                proto: e.proto,
                src: e.src,
                dst: e.dst,
            });
        }
    }
}
