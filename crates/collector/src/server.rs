use anyhow::{Context, Result};
#[cfg(target_os = "linux")]
use detector_common::OWN_TRAFFIC_MARK;
use detector_common::{
    CAPTURE_TO_COLLECTOR_ALPN, CaptureToCollector, ControlFrame,
};
use detector_constants::limits::{
    CONNECTION_RECEIVE_WINDOW, STREAM_RECEIVE_WINDOW,
};
use detector_constants::limits::{
    MAX_COLLECTOR_CAPTURE_CONNECTIONS, MAX_CONCURRENT_UNI_STREAMS,
};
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
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::result::Result as StdResult;
use std::sync::mpsc::Sender as StdSender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Mutex as TokioMutex;
use tokio::sync::{mpsc, watch};
use tokio::{pin, select, spawn};

use crate::flow::State;
use crate::storage::StorageSender;
use quinn::{Endpoint, EndpointConfig, default_runtime};
use std::future::pending;
use tokio::time::interval;

type SharedState = Arc<State>;
type ReadyTx = StdSender<Result<(), String>>;
type ConnMap = HashMap<String, Connection>;
type SharedConnMap = Arc<Mutex<ConnMap>>;
type DeviceSlot = Arc<Mutex<Option<String>>>;

use crate::conn_stats::ConnStats;

const OUT_SHARDS: usize = 4;
const OUT_QUEUE_CAP: usize = 1024;

#[derive(Clone)]
struct OutSender {
    shards: Arc<Vec<mpsc::Sender<Vec<u8>>>>,
}

impl OutSender {
    fn send_payload(&self, payload: Vec<u8>) {
        let idx = 0usize;
        if let Some(tx) = self.shards.get(idx) {
            let _ = tx.try_send(payload);
        }
    }
}

pub async fn run(
    bind: SocketAddr,
    cert_pem: &str,
    key_pem: &str,
    storage: StorageSender,
    ready: Option<ReadyTx>,
) -> Result<()> {
    run_with_shutdown(bind, cert_pem, key_pem, storage, ready, None).await
}

pub async fn run_with_shutdown(
    bind: SocketAddr,
    cert_pem: &str,
    key_pem: &str,
    storage: StorageSender,
    ready: Option<ReadyTx>,
    mut shutdown: Option<watch::Receiver<bool>>,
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
    server_crypto.alpn_protocols = vec![CAPTURE_TO_COLLECTOR_ALPN.to_vec()];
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
        StdUdpSocket::bind(bind).context("bind collector quic udp socket")?;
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

    let state: SharedState = Arc::new(State::new(storage.clone()));
    let by_device: SharedConnMap = Arc::new(Mutex::new(HashMap::new()));
    let active: Arc<TokioMutex<Vec<Connection>>> =
        Arc::new(TokioMutex::new(Vec::new()));
    let stats = Arc::new(ConnStats::new());

    loop {
        select! {
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break; };
                let st = state.clone();
                let storage = storage.clone();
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
                                    >= MAX_COLLECTOR_CAPTURE_CONNECTIONS
                            };
                            if over_limit {
                                conn.close(
                                    0u32.into(),
                                    b"collector-limit",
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
                                    st,
                                    storage,
                                    by_device.clone(),
                                    dev_slot.clone(),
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
                    c.close(0u32.into(), b"collector-stop");
                }
                endpoint.close(0u32.into(), b"collector-stop");
                endpoint.wait_idle().await;
                break;
            }
        }
    }
    Ok(())
}

async fn handle_connection(
    conn: Connection,
    state: SharedState,
    storage: StorageSender,
    by_device: SharedConnMap,
    device_slot: DeviceSlot,
) -> Result<()> {
    let last_seen = Arc::new(Mutex::new(Instant::now()));
    let mut out_shards = Vec::with_capacity(OUT_SHARDS);
    for _shard_idx in 0..OUT_SHARDS {
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(OUT_QUEUE_CAP);
        let conn_out = conn.clone();
        spawn(async move {
            let mut stream = match conn_out.open_uni().await {
                Ok(s) => s,
                Err(_e) => {
                    conn_out.close(0u32.into(), b"collector-out-open-failed");
                    return;
                }
            };
            while let Some(payload) = rx.recv().await {
                let len = payload.len() as u32;
                if let Err(_e) = stream.write_all(&len.to_be_bytes()).await {
                    conn_out.close(0u32.into(), b"collector-out-write-failed");
                    break;
                }
                if let Err(_e) = stream.write_all(&payload).await {
                    conn_out.close(0u32.into(), b"collector-out-write-failed");
                    break;
                }
            }
            let _ = stream.finish();
        });
        out_shards.push(tx);
    }
    let out_tx = OutSender {
        shards: Arc::new(out_shards),
    };

    let hb = heartbeat_to_capture(conn.clone());
    spawn(hb);
    let mut http_addr_rx = storage.subscribe_storage_http_addr();
    if let Some((ips, port)) = http_addr_rx.borrow().clone() {
        let payload =
            detector_common::CollectorToCapture::StorageHttpAddr { ips, port }
                .encode();
        out_tx.send_payload(payload);
    }
    let out_tx_http = out_tx.clone();
    let conn_http = conn.clone();
    spawn(async move {
        loop {
            if http_addr_rx.changed().await.is_err() {
                break;
            }
            let Some((ips, port)) = http_addr_rx.borrow_and_update().clone()
            else {
                continue;
            };
            let payload =
                detector_common::CollectorToCapture::StorageHttpAddr {
                    ips,
                    port,
                }
                .encode();
            let _ = &conn_http;
            out_tx_http.send_payload(payload);
        }
    });
    let wd = watchdog(conn.clone(), last_seen.clone());
    pin!(wd);

    let conn_uni = conn.clone();
    let seen_uni = last_seen.clone();
    let st_uni = state.clone();
    let by_dev_uni = by_device.clone();
    let dev_slot_uni = device_slot.clone();
    spawn(async move {
        loop {
            match conn_uni.accept_uni().await {
                Ok(mut stream) => {
                    let seen = seen_uni.clone();
                    let st = st_uni.clone();
                    let by_dev = by_dev_uni.clone();
                    let dev_slot = dev_slot_uni.clone();
                    let conn_r = conn_uni.clone();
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
                            handle_msg(&buf, &st, &by_dev, &dev_slot, &conn_r);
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
            _ = &mut wd => {

                conn.close(0u32.into(), b"liveness-timeout");
                break;
            }
            _ = conn.closed() => {
                return Ok(());
            }
        }
    }
    Ok(())
}

async fn heartbeat_to_capture(conn: Connection) {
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
    state: &SharedState,
    by_device: &SharedConnMap,
    device_slot: &DeviceSlot,
    connection: &Connection,
) {
    if let Ok(cf) = ControlFrame::decode(data) {
        match cf {
            ControlFrame::Heartbeat => {}
            ControlFrame::SessionClose { session_id } => {
                state.clear_session(session_id);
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
    match CaptureToCollector::decode(data) {
        Ok(CaptureToCollector::FlowOpen {
            session_id,
            meta,
            ts_ms,
            sni,
            alpn,
            device,
        }) => {
            if let Some(dev) = device.as_ref() {
                if let Ok(mut ds) = device_slot.lock() {
                    if ds.is_none() {
                        *ds = Some(dev.clone());
                    }
                }
            }
            state.on_open(session_id, meta, ts_ms, sni, alpn, device);
        }
        Ok(CaptureToCollector::H2Headers {
            session_id,
            id,
            ts_ms: _,
            stream_id,
            end_stream,
            headers,
        }) => {
            state.on_headers(session_id, id.0, stream_id, end_stream, headers);
        }
        Ok(CaptureToCollector::H2Data {
            session_id,
            id,
            ts_ms: _,
            stream_id,
            end_stream,
            data,
        }) => {
            state.on_data(session_id, id.0, stream_id, end_stream, data);
        }
        Ok(CaptureToCollector::FlowClose {
            session_id,
            id,
            ts_ms: _,
        }) => {
            state.on_close(session_id, id.0);
        }
        Ok(CaptureToCollector::StorageHttpAddr { .. }) => {}
        Err(_e) => {}
    }
}
