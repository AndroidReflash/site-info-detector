use anyhow::{Context, Result};
use anyhow::{Error as AnyhowError, bail};
#[cfg(target_os = "linux")]
use detector_common::OWN_TRAFFIC_MARK;
use detector_common::constants::{
    KEEP_ALIVE_INTERVAL_MS, MAX_IDLE_TIMEOUT_MS, RECONNECT_MS,
};
use detector_common::{ControlFrame, RELAY_TO_CAPTURE_ALPN};
use detector_constants::limits::MAX_CONCURRENT_UNI_STREAMS;
use detector_constants::limits::{
    CONNECTION_RECEIVE_WINDOW, STREAM_RECEIVE_WINDOW,
};
use detector_constants::net::UNSPECIFIED_IPV4;
use detector_constants::timeouts::LIVENESS_INTERVAL_MS;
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
#[cfg(target_os = "linux")]
use std::mem::size_of;
use std::net::SocketAddr;
use std::net::UdpSocket as StdUdpSocket;
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::result::Result as StdResult;
use std::sync::Arc;
use std::time::Duration;
use tokio::select;
use tokio::sync::watch;
use tokio::time::interval;
use tokio::time::sleep;

#[derive(Clone)]
pub struct RelaySender {
    connection: Connection,
}

fn build_client_config(ca_cert_pem: &str) -> Result<QuinnClientConfig> {
    let mut roots = RootCertStore::empty();
    let certs = certs(&mut ca_cert_pem.as_bytes())
        .collect::<StdResult<Vec<CertificateDer<'static>>, _>>()
        .context("parse CA cert pem")?;
    for cert in certs {
        if let Err(e) = roots.add(cert) {
            return Err(AnyhowError::new(e))
                .context("add CA cert to root store");
        }
    }

    let mut client_crypto = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_crypto.alpn_protocols = vec![RELAY_TO_CAPTURE_ALPN.to_vec()];

    let quic_client_config = QuicClientConfig::try_from(client_crypto)?;
    let mut client_config =
        QuinnClientConfig::new(Arc::new(quic_client_config));

    let mut transport = TransportConfig::default();
    let keep_alive = Duration::from_millis(KEEP_ALIVE_INTERVAL_MS);
    transport.keep_alive_interval(Some(keep_alive));
    let idle = Duration::from_millis(MAX_IDLE_TIMEOUT_MS)
        .try_into()
        .context("invalid relay idle timeout")?;
    transport.max_idle_timeout(Some(idle));
    transport.max_concurrent_uni_streams(MAX_CONCURRENT_UNI_STREAMS.into());
    transport.stream_receive_window(STREAM_RECEIVE_WINDOW.into());
    transport.receive_window(
        CONNECTION_RECEIVE_WINDOW
            .try_into()
            .context("invalid connection receive window")?,
    );
    client_config.transport_config(Arc::new(transport));

    Ok(client_config)
}

pub fn make_endpoint(
    ca_cert_pem: &str,
    protect: Option<Arc<dyn Fn(i32) -> bool + Send + Sync>>,
) -> Result<Endpoint> {
    let _ = default_provider().install_default();

    let socket = StdUdpSocket::bind((UNSPECIFIED_IPV4, 0))
        .context("bind relay udp socket")?;
    #[cfg(unix)]
    {
        let fd = socket.as_raw_fd();
        if let Some(p) = &protect {
            if !p(fd) {
                bail!("protect relay udp socket failed");
            }
        } else {
            #[cfg(target_os = "linux")]
            {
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
    }
    let runtime = default_runtime().context("quinn runtime unavailable")?;
    let mut endpoint =
        Endpoint::new(EndpointConfig::default(), None, socket, runtime)
            .context("create relay quic client endpoint")?;
    endpoint.set_default_client_config(build_client_config(ca_cert_pem)?);
    Ok(endpoint)
}

pub async fn connect_via(
    endpoint: &Endpoint,
    capture_addr: SocketAddr,
    server_name: &str,
) -> Result<RelaySender> {
    let connecting = endpoint
        .connect(capture_addr, server_name)
        .context("start relay->capture QUIC connect")?;
    let connection = match connecting.await {
        Ok(c) => c,
        Err(e) => {
            return Err(AnyhowError::new(e))
                .context("complete relay->capture QUIC connect");
        }
    };
    Ok(RelaySender { connection })
}

pub async fn heartbeat_loop(
    conn: Connection,
    mut stop_rx: watch::Receiver<bool>,
) {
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

pub async fn send_control(
    conn: &Connection,
    frame: &ControlFrame,
) -> Result<()> {
    let mut s = conn.open_uni().await?;
    let payload = frame.encode();
    let len = payload.len() as u32;
    s.write_all(&len.to_be_bytes()).await?;
    s.write_all(&payload).await?;
    let _ = s.finish();
    Ok(())
}

pub async fn wait_reconnect(stop: &mut watch::Receiver<bool>) -> bool {
    select! {
        _ = stop.changed() => false,
        _ = sleep(
            Duration::from_millis(RECONNECT_MS),
        ) => !*stop.borrow(),
    }
}

impl RelaySender {
    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    pub fn close(&self) {
        self.connection.close(0u32.into(), b"relay-stop");
    }
}
