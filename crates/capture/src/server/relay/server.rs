use crate::certs::CaptureMaterials;
use anyhow::{Context, Result};
#[cfg(target_os = "linux")]
use detector_common::OWN_TRAFFIC_MARK;
use detector_common::{
    CaptureToRelay, CollectorToCapture, ControlFrame, RELAY_TO_CAPTURE_ALPN,
};
use detector_constants::limits::{
    CONNECTION_RECEIVE_WINDOW, MAX_CONCURRENT_UNI_STREAMS,
    STREAM_RECEIVE_WINDOW,
};
use detector_constants::timeouts::{LIVENESS_INTERVAL_MS, LIVENESS_MISSED};
#[cfg(target_os = "linux")]
use libc::{SO_MARK, SOL_SOCKET, c_int, c_void, setsockopt, socklen_t};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::HashMap;
use std::env;
use std::future;
#[cfg(target_os = "linux")]
use std::mem::size_of;
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::sync::atomic::AtomicU64;
use std::sync::mpsc::Sender as StdSender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch};

pub(crate) type ReadyTx = StdSender<Result<(), String>>;

type CollectorFlows =
    HashMap<CollectorFlowKey, mpsc::Sender<CollectorToCapture>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CollectorFlowKey {
    pub(crate) session_id: u64,
    pub(crate) flow_id: u64,
}

use super::conn::handle_connection;
use super::conn_stats::ConnStats;
use super::id_pool::RelayIdPool;
use crate::server::collector::connect as connect_collector;
use quinn::Connection;
use quinn::Endpoint;
use quinn::EndpointConfig;
use quinn::ServerConfig as QuinnServerConfig;
use quinn::TransportConfig;
use quinn::default_runtime;
use rustls::ServerConfig;
use rustls::crypto::ring::default_provider;
use rustls_pemfile::{certs, pkcs8_private_keys, rsa_private_keys};
use tokio::select;
use tokio::spawn;
use tokio::sync::Mutex as TokioMutex;
use tokio::time::interval;

pub async fn run_quic_server(
    bind: SocketAddr,
    materials: &CaptureMaterials,
    collector_addr: Option<SocketAddr>,
    ready: Option<ReadyTx>,
    mut shutdown: Option<watch::Receiver<bool>>,
) -> Result<()> {
    let _ = default_provider().install_default();

    let certs = certs(&mut materials.server_cert_pem.as_bytes())
        .collect::<Result<Vec<CertificateDer<'static>>, _>>()
        .context("parse server cert pem")?;

    let key = pkcs8_private_keys(&mut materials.server_key_pem.as_bytes())
        .next()
        .transpose()
        .context("parse server key pem")?
        .map(PrivateKeyDer::from)
        .or_else(|| {
            rsa_private_keys(&mut materials.server_key_pem.as_bytes())
                .next()
                .transpose()
                .ok()
                .flatten()
                .map(PrivateKeyDer::from)
        })
        .context("missing server private key")?;

    let mut server_crypto = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("build rustls server config")?;
    server_crypto.alpn_protocols = vec![RELAY_TO_CAPTURE_ALPN.to_vec()];

    let quic_server_config = QuicServerConfig::try_from(server_crypto)?;
    let mut server_config =
        QuinnServerConfig::with_crypto(Arc::new(quic_server_config));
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
        StdUdpSocket::bind(bind).context("bind relay quic udp socket")?;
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

    let ca = Arc::new(materials.ca_cert_pem.clone());
    let ca_key = Arc::new(materials.ca_key_pem.clone());
    let (collector_in_tx, mut collector_in_rx) =
        mpsc::channel::<CollectorToCapture>(1024);
    let collector_session = Arc::new(AtomicU64::new(1));
    let collector_sender = match collector_addr {
        Some(addr) => match connect_collector(
            addr,
            &materials.ca_cert_pem,
            format!("capture {}/{}", env::consts::OS, env::consts::ARCH,),
            collector_session.clone(),
            collector_in_tx,
        )
        .await
        {
            Ok(s) => Some(s),
            Err(_e) => None,
        },
        None => None,
    };
    let collector_sender_shutdown = collector_sender.clone();
    let collector_flows: Arc<Mutex<CollectorFlows>> =
        Arc::new(Mutex::new(HashMap::new()));
    let collector_flows_r = collector_flows.clone();
    let active: Arc<TokioMutex<Vec<Connection>>> =
        Arc::new(TokioMutex::new(Vec::new()));
    let active_for_collector = active.clone();
    spawn(async move {
        while let Some(msg) = collector_in_rx.recv().await {
            if let CollectorToCapture::StorageHttpAddr { ips, port } = &msg {
                let conns = active_for_collector.lock().await.clone();
                let payload = CaptureToRelay::StorageHttpAddr {
                    ips: ips.clone(),
                    port: *port,
                }
                .encode();
                for c in conns {
                    let payload = payload.clone();
                    spawn(async move {
                        let Ok(mut s) = c.open_uni().await else {
                            return;
                        };
                        let len = payload.len() as u32;
                        if s.write_all(&len.to_be_bytes()).await.is_err() {
                            return;
                        }
                        let _ = s.write_all(&payload).await;
                        let _ = s.finish();
                    });
                }
                continue;
            }
            let key = match &msg {
                CollectorToCapture::FlowData { session_id, id, .. } => {
                    Some(CollectorFlowKey {
                        session_id: *session_id,
                        flow_id: id.0,
                    })
                }
                CollectorToCapture::FlowClose { session_id, id, .. } => {
                    Some(CollectorFlowKey {
                        session_id: *session_id,
                        flow_id: id.0,
                    })
                }
                CollectorToCapture::StorageHttpAddr { .. } => None,
            };
            let Some(key) = key else {
                continue;
            };
            let tx = collector_flows_r
                .lock()
                .ok()
                .and_then(|m| m.get(&key).cloned());
            if let Some(tx) = tx {
                match tx.try_send(msg) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        let _ = collector_flows_r
                            .lock()
                            .ok()
                            .and_then(|mut m| m.remove(&key));
                    }
                    Err(TrySendError::Closed(_)) => {
                        let _ = collector_flows_r
                            .lock()
                            .ok()
                            .and_then(|mut m| m.remove(&key));
                    }
                }
            }
        }
    });
    let stats = Arc::new(ConnStats::new());
    let id_pool = RelayIdPool::new();
    loop {
        select! {
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break; };
                let ca = ca.clone();
                let ca_key = ca_key.clone();
                let collector_sender = collector_sender.clone();
                let collector_flows = collector_flows.clone();
                let active = active.clone();
                let stats = stats.clone();
                let id_pool = id_pool.clone();
                spawn(async move {
                    match incoming.await {
                        Ok(connection) => {
                            let Some(relay_id) = id_pool.acquire() else {
                                connection.close(
                                    0u32.into(),
                                    b"relay-limit",
                                );
                                return;
                            };
                            let ip = connection
                                .remote_address()
                                .ip()
                                .to_string();
                            let total = {
                                let mut g = active.lock().await;
                                g.push(connection.clone());
                                g.len()
                            };
                            stats.connected(&ip, total);
                            if let Err(_e) = handle_connection(
                                connection.clone(),
                                relay_id,
                                ca,
                                ca_key,
                                collector_sender,
                                collector_flows,
                            ).await {

                            }
                            let total = {
                                let mut g = active.lock().await;
                                g.retain(|c| {
                                    c.stable_id()
                                        != connection.stable_id()
                                });
                                g.len()
                            };
                            stats.disconnected(&ip, total);
                            id_pool.release(relay_id);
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
                    future::pending::<()>().await;
                }
            } => {
                let conns = active.lock().await.clone();
                for c in conns {
                    c.close(0u32.into(), b"capture-stop");
                }
                if let Some(cs) = collector_sender_shutdown.as_ref() {
                    cs.shutdown();
                }
                endpoint.close(0u32.into(), b"capture-stop");
                break;
            }
        }
    }

    Ok(())
}

pub(crate) async fn heartbeat_to_relay(conn: Connection) {
    let mut stream = match conn.open_uni().await {
        Ok(s) => s,
        Err(e) => {
            log::warn!("capture heartbeat open_uni: {}", e);
            return;
        }
    };
    let mut tick = interval(Duration::from_millis(LIVENESS_INTERVAL_MS));
    loop {
        tick.tick().await;
        let payload = ControlFrame::Heartbeat.encode();
        let len = payload.len() as u32;
        if let Err(e) = stream.write_all(&len.to_be_bytes()).await {
            log::warn!("capture heartbeat write len: {}", e);
            return;
        }
        if let Err(e) = stream.write_all(&payload).await {
            log::warn!("capture heartbeat write payload: {}", e);
            return;
        }
    }
}

pub(crate) async fn watchdog(conn: Connection, last_seen: Arc<Mutex<Instant>>) {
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
