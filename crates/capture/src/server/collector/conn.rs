use anyhow::{Context, Result};
#[cfg(target_os = "linux")]
use detector_common::OWN_TRAFFIC_MARK;
use detector_common::constants::{
    CAPTURE_SERVER_NAME, KEEP_ALIVE_INTERVAL_MS, MAX_IDLE_TIMEOUT_MS,
    RECONNECT_MS,
};
use detector_common::{
    CAPTURE_TO_COLLECTOR_ALPN, CollectorToCapture, ControlFrame,
};
use detector_constants::limits::MAX_CONCURRENT_UNI_STREAMS;
use detector_constants::net::UNSPECIFIED_IPV4;
use detector_constants::timeouts::LIVENESS_INTERVAL_MS;
#[cfg(target_os = "linux")]
use libc::{SO_MARK, SOL_SOCKET, c_int, c_void, setsockopt, socklen_t};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{Connection, Endpoint};
use rustls::pki_types::CertificateDer;
use std::net::SocketAddr;
use std::net::UdpSocket as StdUdpSocket;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

use super::sender::{CollectorSender, InnerState, make_inner, set_conn, touch};
use detector_constants::limits::{
    CONNECTION_RECEIVE_WINDOW, STREAM_RECEIVE_WINDOW,
};
use quinn::default_runtime;
use quinn::{
    ClientConfig as QuinnClientConfig, EndpointConfig, TransportConfig,
};
use rustls::crypto::ring::default_provider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pemfile::certs;
#[cfg(target_os = "linux")]
use std::mem::size_of;
use tokio::time::{interval, sleep};
use tokio::{select, spawn};

pub async fn connect(
    addr: SocketAddr,
    ca_cert_pem: &str,
    device: String,
    session_id: Arc<AtomicU64>,
    inbound_tx: mpsc::Sender<CollectorToCapture>,
) -> Result<CollectorSender> {
    let _ = default_provider().install_default();

    let mut roots = RootCertStore::empty();
    let certs = certs(&mut ca_cert_pem.as_bytes())
        .collect::<Result<Vec<CertificateDer<'static>>, _>>()
        .context("parse CA cert pem")?;
    for cert in certs {
        roots.add(cert).ok();
    }

    let mut client_crypto = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_crypto.alpn_protocols = vec![CAPTURE_TO_COLLECTOR_ALPN.to_vec()];

    let quic_client_config = QuicClientConfig::try_from(client_crypto)?;
    let mut client_config =
        QuinnClientConfig::new(Arc::new(quic_client_config));

    let mut transport = TransportConfig::default();
    let keep_alive = Duration::from_millis(KEEP_ALIVE_INTERVAL_MS);
    transport.keep_alive_interval(Some(keep_alive));
    let idle = Duration::from_millis(MAX_IDLE_TIMEOUT_MS)
        .try_into()
        .context("invalid collector idle timeout")?;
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
        .context("bind collector udp socket")?;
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
    let inner = make_inner(stop_tx);
    let bg = inner.clone();
    if let Ok(mut ep) = inner.endpoint.lock() {
        *ep = Some(endpoint.clone());
    }
    spawn(async move {
        let mut prev_sid: Option<u64> = None;
        loop {
            if *stop_rx.borrow() {
                endpoint.close(0u32.into(), b"capture-stop");
                return;
            }
            let connecting = match endpoint.connect(addr, CAPTURE_SERVER_NAME) {
                Ok(c) => c,
                Err(_e) => {
                    if wait_reconnect(&mut stop_rx).await {
                        continue;
                    }
                    endpoint.close(0u32.into(), b"capture-stop");
                    return;
                }
            };
            let res = select! {
                r = connecting => r,
                _ = stop_rx.changed() => {
                    endpoint.close(0u32.into(), b"capture-stop");
                    return;
                }
            };
            match res {
                Ok(connection) => {
                    let sid = session_id.fetch_add(1, Ordering::Relaxed) + 1;
                    session_id.store(sid, Ordering::Relaxed);
                    set_conn(&bg, Some(connection.clone()));
                    touch(&bg);
                    let _ = send_control(
                        &connection,
                        &ControlFrame::Hello {
                            session_id: sid,
                            device: device.clone(),
                        },
                    )
                    .await;
                    log::info!("подключено к Collector: {}", addr);

                    prev_sid = Some(sid);
                    let hb =
                        heartbeat_loop(connection.clone(), stop_rx.clone());
                    let rd = read_from_collector(
                        connection.clone(),
                        bg.clone(),
                        inbound_tx.clone(),
                    );
                    select! {
                        _ = connection.closed() => {}
                        _ = stop_rx.changed() => {}
                        _ = hb => {}
                        _ = rd => {}
                    }
                    set_conn(&bg, None);
                    if *stop_rx.borrow() {
                        let _ = send_control(
                            &connection,
                            &ControlFrame::SessionClose { session_id: sid },
                        )
                        .await;
                        endpoint.close(0u32.into(), b"capture-stop");
                        return;
                    }
                }
                Err(_e) => {}
            }
            let _ = prev_sid;
            if !wait_reconnect(&mut stop_rx).await {
                endpoint.close(0u32.into(), b"capture-stop");
                return;
            }
        }
    });

    // Sender uses same Inner layout as old Inner; bridge via from_inner below
    // Need to align: make CollectorSender wrap Arc<InnerState>.
    Ok(CollectorSender::new(inner))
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

async fn send_control(conn: &Connection, frame: &ControlFrame) -> Result<()> {
    let mut s = conn.open_uni().await?;
    let payload = frame.encode();
    let len = payload.len() as u32;
    s.write_all(&len.to_be_bytes()).await?;
    s.write_all(&payload).await?;
    let _ = s.finish();
    Ok(())
}

async fn read_from_collector(
    conn: Connection,
    inner: Arc<InnerState>,
    inbound_tx: mpsc::Sender<CollectorToCapture>,
) {
    loop {
        match conn.accept_uni().await {
            Ok(mut stream) => {
                let inner = inner.clone();
                let inbound_tx = inbound_tx.clone();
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
                        touch(&inner);
                        if let Ok(cf) = ControlFrame::decode(&buf) {
                            match cf {
                                ControlFrame::Heartbeat => {}
                                ControlFrame::SessionClose { .. } => {}
                                ControlFrame::Hello { .. } => {}
                            }
                            continue;
                        }
                        if let Ok(msg) = CollectorToCapture::decode(&buf) {
                            if inbound_tx.try_send(msg).is_err() {}
                        }
                    }
                });
            }
            Err(_) => break,
        }
    }
}

async fn heartbeat_loop(conn: Connection, mut stop_rx: watch::Receiver<bool>) {
    let mut stream = match conn.open_uni().await {
        Ok(s) => s,
        Err(_e) => {
            return;
        }
    };
    let mut tick = interval(Duration::from_millis(LIVENESS_INTERVAL_MS));
    loop {
        select! {
            _ = stop_rx.changed() => {
                let _ = stream.finish();
                return;
            }
            _ = tick.tick() => {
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
    }
}
