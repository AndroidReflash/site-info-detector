use crate::record::Record;
use anyhow::{Context, Result};
#[cfg(target_os = "linux")]
use detector_common::OWN_TRAFFIC_MARK;
use detector_common::constants::{
    CAPTURE_SERVER_NAME, KEEP_ALIVE_INTERVAL_MS, MAX_IDLE_TIMEOUT_MS,
    RECONNECT_MS,
};
use detector_common::{
    COLLECTOR_TO_STORAGE_ALPN, CollectorToStorage, ControlFrame,
    StorageToCollector,
};
use detector_constants::limits::MAX_CONCURRENT_UNI_STREAMS;
use detector_constants::limits::{
    CONNECTION_RECEIVE_WINDOW, STREAM_RECEIVE_WINDOW,
};
use detector_constants::net::UNSPECIFIED_IPV4;
use detector_constants::timeouts::{LIVENESS_INTERVAL_MS, LIVENESS_MISSED};
#[cfg(target_os = "linux")]
use libc::{SO_MARK, SOL_SOCKET, c_int, c_void, setsockopt, socklen_t};
use quinn::Connection;
use quinn::Endpoint;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{
    ClientConfig as QuinnClientConfig, EndpointConfig, TransportConfig,
    default_runtime,
};
use rustls::crypto::ring::default_provider;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};
use rustls_pemfile::certs;
use serde_json::to_vec as to_vec_json;
use std::env::consts::{ARCH, OS};
#[cfg(target_os = "linux")]
use std::mem::size_of;
use std::net::SocketAddr;
use std::net::{IpAddr, UdpSocket as StdUdpSocket};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::result::Result as StdResult;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::time::{interval, sleep};
use tokio::{select, spawn};

struct Inner {
    conn: Mutex<Option<Connection>>,
    last_seen: Mutex<Instant>,
    stop: watch::Sender<bool>,
    endpoint: Mutex<Option<Endpoint>>,
    storage_http_addr_tx: watch::Sender<Option<(Vec<IpAddr>, u16)>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(conn) =
            self.conn.lock().unwrap_or_else(|e| e.into_inner()).take()
        {
            conn.close(0u32.into(), b"collector-stop");
        }
        if let Some(ep) = self
            .endpoint
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            ep.close(0u32.into(), b"collector-stop");
        }
    }
}

#[derive(Clone)]
pub struct StorageSender {
    inner: Arc<Inner>,
    session_id: Arc<AtomicU64>,
}

impl StorageSender {
    pub async fn connect(
        addr: SocketAddr,
        ca_cert_pem: &str,
        session_id: Arc<AtomicU64>,
    ) -> Result<Self> {
        let _ = default_provider().install_default();

        let mut roots = RootCertStore::empty();
        let certs = certs(&mut ca_cert_pem.as_bytes())
            .collect::<StdResult<Vec<CertificateDer<'static>>, _>>()
            .context("parse CA cert pem")?;
        for cert in certs {
            roots.add(cert).ok();
        }

        let mut client_crypto = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_crypto.alpn_protocols = vec![COLLECTOR_TO_STORAGE_ALPN.to_vec()];

        let quic_client_config = QuicClientConfig::try_from(client_crypto)?;
        let mut client_config =
            QuinnClientConfig::new(Arc::new(quic_client_config));

        let mut transport = TransportConfig::default();
        let keep_alive = Duration::from_millis(KEEP_ALIVE_INTERVAL_MS);
        transport.keep_alive_interval(Some(keep_alive));
        let idle = Duration::from_millis(MAX_IDLE_TIMEOUT_MS)
            .try_into()
            .context("invalid storage idle timeout")?;
        transport.max_idle_timeout(Some(idle));
        transport.max_concurrent_uni_streams(MAX_CONCURRENT_UNI_STREAMS.into());
        transport.stream_receive_window(STREAM_RECEIVE_WINDOW.into());
        transport.receive_window(
            CONNECTION_RECEIVE_WINDOW
                .try_into()
                .context("invalid connection receive window")?,
        );
        client_config.transport_config(Arc::new(transport));

        let socket = StdUdpSocket::bind((UNSPECIFIED_IPV4, 0))
            .context("bind storage udp socket")?;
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
        let mut endpoint =
            Endpoint::new(EndpointConfig::default(), None, socket, runtime)?;
        endpoint.set_default_client_config(client_config);

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let (http_addr_tx, _http_addr_rx) =
            watch::channel::<Option<(Vec<IpAddr>, u16)>>(None);
        let inner = Arc::new(Inner {
            conn: Mutex::new(None),
            last_seen: Mutex::new(Instant::now()),
            stop: stop_tx,
            endpoint: Mutex::new(Some(endpoint.clone())),
            storage_http_addr_tx: http_addr_tx,
        });
        let bg = inner.clone();
        let session_id_bg = session_id.clone();
        let device = format!("collector {}/{}", OS, ARCH,);
        spawn(async move {
            loop {
                if *stop_rx.borrow() {
                    endpoint.close(0u32.into(), b"collector-stop");
                    return;
                }
                let connecting =
                    match endpoint.connect(addr, CAPTURE_SERVER_NAME) {
                        Ok(c) => c,
                        Err(_e) => {
                            if wait_reconnect(&mut stop_rx).await {
                                continue;
                            }
                            endpoint.close(0u32.into(), b"collector-stop");
                            return;
                        }
                    };
                let res = select! {
                    r = connecting => r,
                    _ = stop_rx.changed() => {
                        endpoint.close(0u32.into(), b"collector-stop");
                        return;
                    }
                };
                match res {
                    Ok(connection) => {
                        {
                            let mut g = bg
                                .conn
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            *g = Some(connection.clone());
                        }
                        if let Ok(mut v) = bg.last_seen.lock() {
                            *v = Instant::now();
                        }
                        let sid =
                            session_id_bg.fetch_add(1, Ordering::Relaxed) + 1;
                        session_id_bg.store(sid, Ordering::Relaxed);
                        let _ = send_control(
                            &connection,
                            &ControlFrame::Hello {
                                session_id: sid,
                                device: device.clone(),
                            },
                        )
                        .await;
                        log::info!("подключено к Storage: {}", addr);

                        let hb =
                            heartbeat_loop(connection.clone(), stop_rx.clone());
                        let rd =
                            read_from_storage(connection.clone(), bg.clone());
                        select! {
                            _ = connection.closed() => {}
                            _ = stop_rx.changed() => {}
                            _ = hb => {}
                            _ = rd => {}
                        }
                        {
                            let mut g = bg
                                .conn
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            *g = None;
                        }
                        if *stop_rx.borrow() {
                            let sid = session_id_bg.load(Ordering::Relaxed);
                            let _ = send_control(
                                &connection,
                                &ControlFrame::SessionClose { session_id: sid },
                            )
                            .await;
                            connection.close(0u32.into(), b"collector-stop");
                            endpoint.close(0u32.into(), b"collector-stop");
                            return;
                        }
                    }
                    Err(_e) => {}
                }
                if !wait_reconnect(&mut stop_rx).await {
                    endpoint.close(0u32.into(), b"collector-stop");
                    return;
                }
            }
        });

        Ok(Self { inner, session_id })
    }

    pub fn connection(&self) -> Option<Connection> {
        let stale = self
            .inner
            .last_seen
            .lock()
            .ok()
            .map(|v| {
                v.elapsed()
                    > Duration::from_millis(
                        LIVENESS_INTERVAL_MS.saturating_mul(LIVENESS_MISSED),
                    )
            })
            .unwrap_or(false);
        if stale {
            if let Some(conn) = self
                .inner
                .conn
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                conn.close(0u32.into(), b"storage-liveness-timeout");
            }
            return None;
        }
        self.inner
            .conn
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn shutdown(&self) {
        let _ = self.inner.stop.send(true);
        if let Some(conn) = self
            .inner
            .conn
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            conn.close(0u32.into(), b"collector-stop");
        }
        if let Some(ep) = self
            .inner
            .endpoint
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            ep.close(0u32.into(), b"collector-stop");
        }
    }

    pub fn storage_http_addr(&self) -> Option<(Vec<IpAddr>, u16)> {
        self.inner.storage_http_addr_tx.borrow().clone()
    }

    pub fn subscribe_storage_http_addr(
        &self,
    ) -> watch::Receiver<Option<(Vec<IpAddr>, u16)>> {
        self.inner.storage_http_addr_tx.subscribe()
    }

    pub fn send(&self, record: Record, raw: Vec<u8>) {
        let Some(conn) = self.connection() else {
            return;
        };
        let record_json = match to_vec_json(&record) {
            Ok(v) => v,
            Err(_e) => {
                return;
            }
        };
        let session_id = self.session_id.load(Ordering::Relaxed);
        let msg = CollectorToStorage::Record {
            session_id,
            record_json,
            raw,
        };
        spawn(async move {
            let mut stream = match conn.open_uni().await {
                Ok(s) => s,
                Err(_e) => {
                    return;
                }
            };
            let payload = msg.encode();
            let len = payload.len() as u32;
            if let Err(_e) = stream.write_all(&len.to_be_bytes()).await {
                return;
            }
            if let Err(_e) = stream.write_all(&payload).await {
                return;
            }
            let _ = stream.finish();
        });
    }
}

async fn wait_reconnect(stop_rx: &mut watch::Receiver<bool>) -> bool {
    if *stop_rx.borrow() {
        return false;
    }
    if RECONNECT_MS == 0 {
        return true;
    }
    select! {
        _ = stop_rx.changed() => false,
        _ = sleep(
            Duration::from_millis(RECONNECT_MS),
        ) => !*stop_rx.borrow(),
    }
}

async fn send_control(
    conn: &Connection,
    frame: &ControlFrame,
) -> Result<(), String> {
    let mut s = conn.open_uni().await.map_err(|e| e.to_string())?;
    let payload = frame.encode();
    let len = payload.len() as u32;
    s.write_all(&len.to_be_bytes())
        .await
        .map_err(|e| e.to_string())?;
    s.write_all(&payload).await.map_err(|e| e.to_string())?;
    let _ = s.finish();
    Ok(())
}

async fn read_from_storage(conn: Connection, inner: Arc<Inner>) {
    loop {
        match conn.accept_uni().await {
            Ok(mut stream) => {
                let inner = inner.clone();
                spawn(async move {
                    loop {
                        let mut len_buf = [0u8; 4];
                        if stream.read_exact(&mut len_buf).await.is_err() {
                            break;
                        }
                        let len = u32::from_be_bytes(len_buf) as usize;
                        let mut buf = vec![0u8; len];
                        if stream.read_exact(&mut buf).await.is_err() {
                            break;
                        }
                        if let Ok(mut v) = inner.last_seen.lock() {
                            *v = Instant::now();
                        }
                        if let Ok(cf) = ControlFrame::decode(&buf) {
                            match cf {
                                ControlFrame::Heartbeat => {}
                                ControlFrame::SessionClose { .. } => {
                                    if let Some(c) = inner
                                        .conn
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .take()
                                    {
                                        c.close(
                                            0u32.into(),
                                            b"storage-session-close",
                                        );
                                    }
                                }
                                ControlFrame::Hello { .. } => {}
                            }
                            continue;
                        }
                        if let Ok(msg) = StorageToCollector::decode(&buf) {
                            match msg {
                                StorageToCollector::Ack {
                                    session_id: _,
                                    record_id: _,
                                } => {}
                                StorageToCollector::StorageHttpAddr {
                                    ips,
                                    port,
                                } => {
                                    inner
                                        .storage_http_addr_tx
                                        .send(Some((ips, port)))
                                        .ok();
                                }
                            }
                        }
                    }
                });
            }
            Err(_) => break,
        }
    }
}

async fn heartbeat_loop(conn: Connection, mut stop_rx: watch::Receiver<bool>) {
    let mut tick = interval(Duration::from_millis(LIVENESS_INTERVAL_MS));
    loop {
        select! {
            _ = stop_rx.changed() => return,
            _ = tick.tick() => {
                let payload = ControlFrame::Heartbeat.encode();
                let mut s = match conn.open_uni().await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                let len = payload.len() as u32;
                if s.write_all(&len.to_be_bytes()).await.is_err() {
                    return;
                }
                if s.write_all(&payload).await.is_err() {
                    return;
                }
                let _ = s.finish();
            }
        }
    }
}
