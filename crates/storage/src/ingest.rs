use anyhow::{Context, Result};
use collector::record::Record;
#[cfg(target_os = "linux")]
use detector_common::OWN_TRAFFIC_MARK;
use detector_common::{
    COLLECTOR_TO_STORAGE_ALPN, CollectorToStorage, ControlFrame,
    StorageToCollector,
};
use detector_constants::limits::{
    CONNECTION_RECEIVE_WINDOW, MAX_CONCURRENT_UNI_STREAMS,
    MAX_STORAGE_COLLECTOR_CONNECTIONS, STREAM_RECEIVE_WINDOW,
};
use detector_constants::storage::INGEST_FRAME_CHANNEL_CAP;
use detector_constants::timeouts::{LIVENESS_INTERVAL_MS, LIVENESS_MISSED};
#[cfg(target_os = "linux")]
use libc::{SO_MARK, SOL_SOCKET, c_int, c_void, setsockopt, socklen_t};
use quinn::Connection;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{ServerConfig as QuinnServerConfig, TransportConfig};
use rustls::ServerConfig;
use rustls::crypto::ring::default_provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls_pemfile::{certs, pkcs8_private_keys, rsa_private_keys};
use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::mem::size_of;
use std::net::{IpAddr, SocketAddr, UdpSocket as StdUdpSocket};
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::result::Result as StdResult;
use std::sync::mpsc::Sender as StdSender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Mutex as TokioMutex;
use tokio::sync::{mpsc, watch};
use tokio::{pin, select, spawn};

use crate::db::Store;
use crate::own_ip::own_lan_ipv4s;
use quinn::{Endpoint, EndpointConfig, default_runtime};
use serde_json::from_slice;
use std::future::pending;
use tokio::time::interval;

type ReadyTx = StdSender<Result<(), String>>;
type ConnMap = HashMap<String, Connection>;
type SharedConnMap = Arc<Mutex<ConnMap>>;
type DeviceSlot = Arc<Mutex<Option<String>>>;

use crate::conn_stats::ConnStats;


pub async fn run_with_shutdown(
    bind: SocketAddr,
    cert_pem: &str,
    key_pem: &str,
    store: Store,
    ready: Option<ReadyTx>,
    shutdown: Option<watch::Receiver<bool>>,
    http_port: Option<u16>,
) -> Result<()> {
    run_with_shutdown_and_protect(
        bind, cert_pem, key_pem, store, ready, shutdown, http_port, None,
    )
    .await
}

pub async fn run_with_shutdown_and_protect(
    bind: SocketAddr,
    cert_pem: &str,
    key_pem: &str,
    store: Store,
    ready: Option<ReadyTx>,
    mut shutdown: Option<watch::Receiver<bool>>,
    http_port: Option<u16>,
    protect: Option<Arc<dyn Fn(i32) -> bool + Send + Sync>>,
) -> Result<()> {
    let _ = default_provider().install_default();

    let certs = certs(&mut cert_pem.as_bytes())
        .collect::<StdResult<Vec<CertificateDer<'static>>, _>>()
        .context("parse cert pem")?;
    let key = pkcs8_private_keys(&mut key_pem.as_bytes())
        .next()
        .transpose()
        .context("parse key pem")?
        .map(PrivateKeyDer::from)
        .or_else(|| {
            rsa_private_keys(&mut key_pem.as_bytes())
                .next()
                .transpose()
                .ok()
                .flatten()
                .map(PrivateKeyDer::from)
        })
        .context("missing key")?;

    let mut server_crypto = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("build rustls server config")?;
    server_crypto.alpn_protocols = vec![COLLECTOR_TO_STORAGE_ALPN.to_vec()];

    let quic = QuicServerConfig::try_from(server_crypto)?;
    let mut server_config = QuinnServerConfig::with_crypto(Arc::new(quic));
    let mut transport = TransportConfig::default();
    transport.max_concurrent_uni_streams(MAX_CONCURRENT_UNI_STREAMS.into());
    transport.stream_receive_window(STREAM_RECEIVE_WINDOW.into());
    transport.receive_window(
        CONNECTION_RECEIVE_WINDOW
            .try_into()
            .context("invalid connection receive window")?,
    );
    server_config.transport_config(Arc::new(transport));
    let socket =
        StdUdpSocket::bind(bind).context("bind storage quic udp socket")?;
    if let Some(p) = &protect {
        #[cfg(unix)]
        {
            let fd = socket.as_raw_fd();
            if !p(fd) {
                anyhow::bail!("protect storage ingest socket failed");
            }
        }
    } else {
        #[cfg(target_os = "linux")]
        {
            let fd = socket.as_raw_fd();
            let mark = OWN_TRAFFIC_MARK as c_int;
            let rc = unsafe {
                setsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_MARK,
                    &mark as *const _ as *const c_void,
                    size_of::<c_int>() as socklen_t,
                )
            };
            if rc != 0 {
                log::warn!("SO_MARK setsockopt failed");
            }
        }
    }
    let runtime = default_runtime().context("quinn runtime unavailable")?;
    let endpoint = match Endpoint::new(
        EndpointConfig::default(),
        Some(server_config),
        socket,
        runtime,
    )
    .context("create quic endpoint")
    {
        Ok(e) => e,
        Err(e) => {
            if let Some(tx) = ready {
                let _ = tx.send(Err(format!("{e:#}")));
            }
            return Err(e);
        }
    };
    if let Some(tx) = ready {
        let _ = tx.send(Ok(()));
    }

    let by_device: SharedConnMap = Arc::new(Mutex::new(HashMap::new()));
    let active: Arc<TokioMutex<Vec<Connection>>> =
        Arc::new(TokioMutex::new(Vec::new()));
    let stats = Arc::new(ConnStats::new());

    loop {
        select! {
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break; };
                let store = store.clone();
                let by_device = by_device.clone();
                let active = active.clone();
                let stats = stats.clone();
                spawn(async move {
                    match incoming.await {
                        Ok(conn) => {
                            let ip = conn
                                .remote_address()
                                .ip()
                                .to_string();
                            let over_limit = {
                                let g = active.lock().await;
                                g.len()
                                    >= MAX_STORAGE_COLLECTOR_CONNECTIONS
                            };
                            if over_limit {
                                conn.close(
                                    0u32.into(),
                                    b"storage-limit",
                                );
                            } else {
                                let total = {
                                    let mut g = active.lock().await;
                                    g.push(conn.clone());
                                    g.len()
                                };
                                stats.connected(&ip, total);
                                let dev_slot: DeviceSlot =
                                    Arc::new(Mutex::new(None));
                                if let Err(_e) = handle_connection(
                                    conn.clone(),
                                    store,
                                    by_device.clone(),
                                    dev_slot.clone(),
                                    http_port,
                                )
                                .await
                                {

                                }
                                if let Ok(mut m) = by_device.lock() {
                                    if let Some(dev) = dev_slot
                                        .lock()
                                        .ok()
                                        .and_then(|d| d.clone())
                                    {
                                        let same = m
                                            .get(&dev)
                                            .map(|c| {
                                                c.stable_id()
                                                    == conn.stable_id()
                                            })
                                            .unwrap_or(false);
                                        if same {
                                            m.remove(&dev);
                                        }
                                    }
                                }
                                let total = {
                                    let mut g = active.lock().await;
                                    g.retain(|c| {
                                        c.stable_id()
                                            != conn.stable_id()
                                    });
                                    g.len()
                                };
                                stats.disconnected(&ip, total);
                            }
                        }
                        Err(_e) => {

                        }
                    }
                });
            }
            _ = async {
                if let Some(rx) = shutdown.as_mut() {
                    let _ = rx.changed().await;
                } else {
                    pending::<()>().await;
                }
            } => {
                let conns = active.lock().await.clone();
                for c in conns {
                    c.close(0u32.into(), b"storage-stop");
                }
                endpoint.close(0u32.into(), b"storage-stop");
                endpoint.wait_idle().await;
                break;
            }
        }
    }
    Ok(())
}

async fn handle_connection(
    conn: Connection,
    store: Store,
    by_device: SharedConnMap,
    device_slot: DeviceSlot,
    http_port: Option<u16>,
) -> Result<()> {
    let (msg_tx, mut msg_rx) =
        mpsc::channel::<Vec<u8>>(INGEST_FRAME_CHANNEL_CAP);
    let last_seen = Arc::new(Mutex::new(Instant::now()));

    let hb = heartbeat_to_collector(conn.clone(), http_port);
    spawn(hb);
    let wd = watchdog(conn.clone(), last_seen.clone());
    pin!(wd);

    let conn_uni = conn.clone();
    let msg_tx_reader = msg_tx.clone();
    let seen_uni = last_seen.clone();
    spawn(async move {
        loop {
            match conn_uni.accept_uni().await {
                Ok(mut stream) => {
                    let msg_tx = msg_tx_reader.clone();
                    let seen = seen_uni.clone();
                    spawn(async move {
                        loop {
                            let mut len_buf = [0u8; 4];
                            if let Err(_e) =
                                stream.read_exact(&mut len_buf).await
                            {
                                break;
                            }
                            let len = u32::from_be_bytes(len_buf) as usize;
                            let mut buf = vec![0u8; len];
                            if let Err(_e) = stream.read_exact(&mut buf).await {
                                break;
                            }
                            if let Ok(mut s) = seen.lock() {
                                *s = Instant::now();
                            }
                            if msg_tx.send(buf).await.is_err() {
                                return;
                            }
                        }
                    });
                }
                Err(_e) => {
                    break;
                }
            }
        }
    });

    loop {
        select! {
            Some(data) = msg_rx.recv() => {
                handle_msg(
                    &data,
                    &store,
                    &by_device,
                    &device_slot,
                    &conn,
                );
            }
            _ = &mut wd => {

                conn.close(0u32.into(), b"liveness-timeout");
                break;
            }
            _ = conn.closed() => return Ok(()),
        }
    }
    Ok(())
}

async fn heartbeat_to_collector(conn: Connection, http_port: Option<u16>) {
    let mut stream = match conn.open_uni().await {
        Ok(s) => s,
        Err(_e) => {
            return;
        }
    };
    let mut tick = interval(Duration::from_millis(LIVENESS_INTERVAL_MS));
    loop {
        tick.tick().await;
        let payload = ControlFrame::Heartbeat.encode();
        let len = payload.len() as u32;
        if stream.write_all(&len.to_be_bytes()).await.is_err() {
            return;
        }
        if stream.write_all(&payload).await.is_err() {
            return;
        }
        if let Some(port) = http_port {
            let ips = own_lan_ipv4s()
                .into_iter()
                .map(IpAddr::V4)
                .collect::<Vec<IpAddr>>();
            if !ips.is_empty() {
                let payload =
                    StorageToCollector::StorageHttpAddr { ips, port }.encode();
                let len = payload.len() as u32;
                if stream.write_all(&len.to_be_bytes()).await.is_err() {
                    return;
                }
                if stream.write_all(&payload).await.is_err() {
                    return;
                }
            }
        }
    }
}

async fn watchdog(conn: Connection, last_seen: Arc<Mutex<Instant>>) {
    let timeout = Duration::from_millis(
        LIVENESS_INTERVAL_MS.saturating_mul(LIVENESS_MISSED),
    );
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

fn handle_msg(
    data: &[u8],
    store: &Store,
    by_device: &SharedConnMap,
    device_slot: &DeviceSlot,
    connection: &Connection,
) {
    if let Ok(cf) = ControlFrame::decode(data) {
        match cf {
            ControlFrame::Heartbeat => {}
            ControlFrame::SessionClose { session_id: _ } => {
                if let Ok(mut ds) = device_slot.lock() {
                    *ds = None;
                }
            }
            ControlFrame::Hello {
                session_id: _,
                device,
            } => {
                let old = {
                    let mut m = match by_device.lock() {
                        Ok(m) => m,
                        Err(e) => e.into_inner(),
                    };
                    m.insert(device.clone(), connection.clone())
                };
                if let Some(old_conn) = old {
                    if old_conn.stable_id() != connection.stable_id() {
                        old_conn.close(
                            0u32.into(),
                            b"replaced-by-new-device-session",
                        );
                    }
                }
                if let Ok(mut ds) = device_slot.lock() {
                    *ds = Some(device);
                }
            }
        }
        return;
    }
    match CollectorToStorage::decode(data) {
        Ok(CollectorToStorage::Record {
            session_id: _,
            record_json,
            raw,
        }) => {
            let rec: Result<Record, _> = from_slice(&record_json);
            let Ok(record) = rec else {
                return;
            };
            store.enqueue((record, raw));
        }
        Err(_e) => {}
    }
}
