use super::super::RelayConfig;
use super::{flows, packet, phy, routes};
use crate::channel;
use anyhow::Result;
use detector_common::constants::{
    LIVENESS_INTERVAL_MS, LIVENESS_MISSED, RECONNECT_MS,
};
use detector_common::{CaptureToRelay, RelayToCapture};
use detector_constants::net::{TUN_ADDRESS, TUN_MTU, TUN_NETMASK};
use rand::random;
use smoltcp::time::Instant as SmolInstant;
use std::collections::HashMap;
use std::fmt::{
    Display as FmtDisplay, Formatter as FmtFormatter, Result as FmtResult,
};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, watch};
use tokio::{pin, select};
use tun::Device as _;

use quinn::{Connection, Endpoint};
use std::env::consts::ARCH;
use std::env::consts::OS;
use tokio::spawn;
use tokio::time::interval;
use tokio::time::sleep;

#[derive(Debug)]
pub struct RelayStartError(pub String);

impl FmtDisplay for RelayStartError {
    fn fmt(&self, f: &mut FmtFormatter<'_>) -> FmtResult {
        write!(f, "{}", self.0)
    }
}

pub struct RelayHandle {
    stop_tx: watch::Sender<bool>,
}

impl RelayHandle {
    pub fn stop(self) {
        let _ = self.stop_tx.send(true);
    }
}

impl Drop for RelayHandle {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

pub async fn start(
    config: RelayConfig,
) -> Result<RelayHandle, RelayStartError> {
    let (dev, tun_name, manage_routes) = if let Some(fd) = config.tun_fd {
        #[cfg(unix)]
        let dev = {
            let mut tun_config = tun::Configuration::default();
            tun_config.raw_fd(fd);
            tun_config.mtu(TUN_MTU as i32);
            tun::create_as_async(&tun_config).map_err(|e| {
                RelayStartError(format!("create tun from fd: {e}"))
            })?
        };
        #[cfg(not(unix))]
        let dev = {
            let _ = fd;
            return Err(RelayStartError("tun_fd unsupported".to_string()));
        };
        (dev, format!("fd:{fd}"), false)
    } else {
        let mut tun_config = tun::Configuration::default();
        tun_config
            .address(TUN_ADDRESS)
            .netmask(TUN_NETMASK)
            .mtu(TUN_MTU as i32)
            .up();
        let dev = tun::create_as_async(&tun_config)
            .map_err(|e| RelayStartError(format!("create tun: {e}")))?;
        let tun_name = dev
            .get_ref()
            .name()
            .map_err(|e| RelayStartError(format!("tun name: {e}")))?;
        (dev, tun_name, true)
    };

    if manage_routes {
        if let Err(e) = routes::setup_routes(&tun_name).await {
            let _ = routes::teardown_routes(&tun_name).await;
            return Err(RelayStartError(format!("setup routes: {e}")));
        }
    }

    let (stop_tx, stop_rx) = watch::channel(false);
    let tun_name_t = tun_name.clone();
    spawn(async move {
        if let Err(_e) =
            run_loop(dev, stop_rx, config, tun_name_t.clone()).await
        {}
        if manage_routes {
            let _ = routes::teardown_routes(&tun_name_t).await;
        }
    });

    Ok(RelayHandle { stop_tx })
}

async fn run_loop(
    mut dev: tun::AsyncDevice,
    mut stop: watch::Receiver<bool>,
    config: RelayConfig,
    tun_name: String,
) -> Result<()> {
    let device = config
        .device
        .clone()
        .unwrap_or_else(|| format!("desktop {}/{}", OS, ARCH,));
    let endpoint = match channel::make_endpoint(
        &config.ca_cert_pem,
        config.protect.clone(),
    ) {
        Ok(e) => e,
        Err(_e) => {
            return Ok(());
        }
    };

    let (sender_tx, mut sender_rx) =
        mpsc::channel::<(u64, channel::RelaySender)>(1);
    let connector = spawn(connector_loop(
        endpoint.clone(),
        config.capture_addr,
        config.capture_server_name.clone(),
        device,
        stop.clone(),
        sender_tx,
    ));

    let mut sender: Option<channel::RelaySender> = None;
    let mut session_id: Option<u64> = None;
    let (cap_tx_init, mut cap_rx) = mpsc::channel::<Vec<u8>>(1024);
    let mut cap_tx_keepalive = Some(cap_tx_init);
    let wd_timeout = Duration::from_millis(
        LIVENESS_INTERVAL_MS.saturating_mul(LIVENESS_MISSED),
    );

    let mut flows_by_key: HashMap<packet::FlowKey, u64> = HashMap::new();
    let mut flows: HashMap<u64, flows::FlowEntry> = HashMap::new();
    let mut next_flow_id: u64 = 1;
    let storage_http_bypass: Arc<Mutex<Vec<SocketAddr>>> =
        Arc::new(Mutex::new(Vec::new()));

    let mut tun_buf = [0u8; 65535];
    let mut tick = interval(Duration::from_millis(10));

    loop {
        if *stop.borrow() {
            break;
        }

        for entry in flows.values_mut() {
            phy::drain_tx(&mut entry.phy, &mut dev).await?;
            entry.iface.poll(
                SmolInstant::now(),
                &mut entry.phy,
                &mut entry.sockets,
            );
            phy::drain_tx(&mut entry.phy, &mut dev).await?;
        }
        flows::drive_flows(
            &mut flows,
            &mut flows_by_key,
            sender.as_ref(),
            session_id,
        )
        .await;
        for entry in flows.values_mut() {
            entry.iface.poll(
                SmolInstant::now(),
                &mut entry.phy,
                &mut entry.sockets,
            );
            phy::drain_tx(&mut entry.phy, &mut dev).await?;
        }

        select! {
            _ = stop.changed() => break,
            _ = tick.tick() => {}
            s = sender_rx.recv() => {
                let Some((sid, s)) = s else { break; };
                flows.clear();
                flows_by_key.clear();
                let (tx, rx) =
                    mpsc::channel::<Vec<u8>>(1024);
                cap_rx = rx;
                cap_tx_keepalive = None;
                let last_seen = Arc::new(Mutex::new(
                    Instant::now(),
                ));
                let wd_conn = s.connection().clone();
                let wd_seen = last_seen.clone();
                spawn(async move {
                    capture_watchdog(
                        wd_conn, wd_seen, wd_timeout,
                    )
                    .await;
                });
                super::relay_link::spawn_capture_reader(
                    s.connection().clone(),
                    tx,
                    last_seen,
                );
                session_id = Some(sid);
                sender = Some(s);
                if let Some(cb) = &config.on_event {
                    cb(format!(
                        "подключено к Capture: {}",
                        config.capture_addr
                    ));
                }
            }
            msg = cap_rx.recv() => {
                match msg {
                    Some(msg) => {
                    handle_capture_msg(
                        &msg,
                        &mut flows,
                        &storage_http_bypass,
                        &tun_name,
                    );
                    while let Ok(msg) = cap_rx.try_recv() {
                        handle_capture_msg(
                            &msg,
                            &mut flows,
                            &storage_http_bypass,
                            &tun_name,
                        );
                    }
                }
                None => {
                    if cap_tx_keepalive.is_none() {

                        if let Some(s) = sender.as_ref() {
                            s.close();
                        }
                        flows.clear();
                        flows_by_key.clear();
                        sender = None;
                        session_id = None;
                        if let Some(cb) = &config.on_event {
                            cb(format!(
                                "модуль Capture отключился: {}",
                                config.capture_addr,
                            ));
                        }
                        let (tx, rx) =
                            mpsc::channel::<Vec<u8>>(1024);
                        cap_tx_keepalive = Some(tx);
                        cap_rx = rx;
                    }
                }
                }
            }
            result = dev.read(&mut tun_buf) => {
                match result {
                    Ok(n) if n > 0 => {
                        let ip_pkt = tun_buf[..n].to_vec();
                        let capture_connected =
                            sender.is_some()
                                && session_id.is_some();
                        flows::handle_incoming_packet(
                            &ip_pkt,
                            &mut flows_by_key,
                            &mut flows,
                            &mut next_flow_id,
                            capture_connected,
                            &storage_http_bypass,
                        );
                    }
                    Ok(_) => {}
                    Err(_e) => {
                        if !*stop.borrow() {

                        }
                        break;
                    }
                }
            }
        }
        for entry in flows.values_mut() {
            for _ in 0..4 {
                entry.iface.poll(
                    SmolInstant::now(),
                    &mut entry.phy,
                    &mut entry.sockets,
                );
                phy::drain_tx(&mut entry.phy, &mut dev).await?;
                if entry.phy.tx_queue.is_empty() {
                    break;
                }
            }
        }
    }

    connector.abort();
    if let Some(s) = sender.as_ref() {
        s.connection().close(0u32.into(), b"relay-stop");
    }
    endpoint.close(0u32.into(), b"relay-stop");
    flows.clear();
    flows_by_key.clear();
    Ok(())
}

fn handle_capture_msg(
    data: &[u8],
    flows: &mut HashMap<u64, flows::FlowEntry>,
    storage_http_bypass: &Arc<Mutex<Vec<SocketAddr>>>,
    tun_name: &str,
) {
    let Ok(msg) = CaptureToRelay::decode(data) else {
        return;
    };
    match msg {
        CaptureToRelay::FlowData { id, data, .. } => {
            if let Some(entry) = flows.get_mut(&id.0) {
                flows::push_capture_data(entry, data);
            }
        }
        CaptureToRelay::FlowClose { id, .. } => {
            if let Some(entry) = flows.get_mut(&id.0) {
                entry.capture_closed = true;
            }
        }
        CaptureToRelay::StorageHttpAddr { ips, port } => {
            let new_set = ips
                .iter()
                .map(|ip| SocketAddr::new(*ip, port))
                .collect::<Vec<SocketAddr>>();
            let (added, removed) = {
                let mut g = match storage_http_bypass.lock() {
                    Ok(g) => g,
                    Err(_) => return,
                };
                let old = g.clone();
                let added = new_set
                    .iter()
                    .filter(|a| !old.contains(a))
                    .copied()
                    .collect::<Vec<SocketAddr>>();
                let removed = old
                    .iter()
                    .filter(|a| !new_set.contains(a))
                    .copied()
                    .collect::<Vec<SocketAddr>>();
                *g = new_set;
                (added, removed)
            };
            for addr in removed {
                tokio::spawn(async move {
                    if let Err(e) =
                        super::routes::del_storage_http_bypass(addr).await
                    {
                        log::warn!("storage http bypass del error: {}", e);
                    }
                });
            }
            for addr in added {
                let tun_name = tun_name.to_string();
                tokio::spawn(async move {
                    match super::routes::add_storage_http_bypass(addr).await {
                        Ok(()) => {
                            log::info!(
                                "storage http bypass rule: {} dev={}",
                                addr,
                                tun_name
                            );
                        }
                        Err(e) => {
                            log::warn!("storage http bypass rule error: {}", e);
                        }
                    }
                });
            }
        }
    }
}

async fn connector_loop(
    endpoint: Endpoint,
    capture_addr: SocketAddr,
    capture_server_name: String,
    device: String,
    mut stop: watch::Receiver<bool>,
    sender_tx: mpsc::Sender<(u64, channel::RelaySender)>,
) {
    loop {
        if *stop.borrow() {
            endpoint.close(0u32.into(), b"relay-stop");
            return;
        }
        let sender = select! {
            r = channel::connect_via(
                &endpoint,
                capture_addr,
                &capture_server_name,
            ) => match r {
                Ok(s) => s,
                Err(_e) => {

                    if !wait_reconnect(&mut stop).await {
                        endpoint.close(
                            0u32.into(),
                            b"relay-stop",
                        );
                        return;
                    }
                    continue;
                }
            },
            _ = stop.changed() => {
                endpoint.close(0u32.into(), b"relay-stop");
                return;
            }
        };
        let session_id: u64 = random::<u64>() | 1;
        {
            let conn = sender.connection();
            let mut hs = match conn.open_uni().await {
                Ok(s) => s,
                Err(_e) => {
                    if !channel::wait_reconnect(&mut stop).await {
                        endpoint.close(0u32.into(), b"relay-stop");
                        return;
                    }
                    continue;
                }
            };
            let hello = RelayToCapture::Hello {
                session_id,
                device: device.clone(),
            }
            .encode();
            let len = hello.len() as u32;
            let ok = hs.write_all(&len.to_be_bytes()).await.is_ok()
                && hs.write_all(&hello).await.is_ok();
            let _ = hs.finish();
            if !ok {
                if !channel::wait_reconnect(&mut stop).await {
                    endpoint.close(0u32.into(), b"relay-stop");
                    return;
                }
                continue;
            }
        }
        let conn = sender.connection().clone();
        select! {
            r = sender_tx.send((session_id, sender)) => {
                if r.is_err() {
                    endpoint.close(
                        0u32.into(),
                        b"relay-stop",
                    );
                    return;
                }
            }
            _ = stop.changed() => {
                endpoint.close(0u32.into(), b"relay-stop");
                return;
            }
        }
        let hb = channel::heartbeat_loop(conn.clone(), stop.clone());
        pin!(hb);
        select! {
            _ = conn.closed() => {}
            _ = stop.changed() => {
                conn.close(0u32.into(), b"relay-stop");
                endpoint.close(0u32.into(), b"relay-stop");
                return;
            }
            _ = &mut hb => {}
        }
        if !wait_reconnect(&mut stop).await {
            endpoint.close(0u32.into(), b"relay-stop");
            return;
        }
    }
}

async fn capture_watchdog(
    conn: Connection,
    last_seen: Arc<Mutex<Instant>>,
    timeout: Duration,
) {
    let mut tick = interval(Duration::from_millis(LIVENESS_INTERVAL_MS));
    loop {
        tick.tick().await;
        let elapsed = match last_seen.lock() {
            Ok(v) => v.elapsed(),
            Err(_) => return,
        };
        if elapsed > timeout {
            conn.close(0u32.into(), b"liveness-timeout");
            return;
        }
    }
}

async fn wait_reconnect(stop: &mut watch::Receiver<bool>) -> bool {
    if *stop.borrow() {
        return false;
    }
    if RECONNECT_MS == 0 {
        return true;
    }
    select! {
        _ = sleep(
            Duration::from_millis(RECONNECT_MS),
        ) => !*stop.borrow(),
        _ = stop.changed() => false,
    }
}
