use anyhow::{Context, Result};
use detector_common::{CollectorToCapture, FlowMeta};
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::server::collector::CollectorSender;
use crate::server::flow_emit::CollectorFlow;
use crate::server::net::mark_socket_connect_tcp;
use crate::server::relay::OutSender;
use crate::server::tls::{MitmRelayStream, make_leaf_cert};

use super::decrypted::proxy_decrypted;
use super::time::now_ms;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::str::from_utf8;
use tokio::task::spawn_blocking;
use webpki_roots::TLS_SERVER_ROOTS;

pub(crate) async fn handle_tls_mitm(
    session_id: u64,
    meta: FlowMeta,
    rx: mpsc::Receiver<Vec<u8>>,
    out_tx: OutSender,
    ca_pem: Arc<String>,
    ca_key_pem: Arc<String>,
    first: Vec<u8>,
    sni: Option<String>,
    client_alpns: Vec<Vec<u8>>,
    collector: Option<CollectorSender>,
    device: Option<String>,
    collector_rx: mpsc::Receiver<CollectorToCapture>,
) -> Result<()> {
    mitm_flow(
        session_id,
        meta,
        rx,
        &out_tx,
        &ca_pem,
        &ca_key_pem,
        first,
        sni,
        client_alpns,
        collector,
        device,
        collector_rx,
    )
    .await
}

async fn mitm_flow(
    session_id: u64,
    meta: FlowMeta,
    rx: mpsc::Receiver<Vec<u8>>,
    out_tx: &OutSender,
    ca_pem: &str,
    ca_key_pem: &str,
    first: Vec<u8>,
    sni: Option<String>,
    client_alpns: Vec<Vec<u8>>,
    collector: Option<CollectorSender>,
    device: Option<String>,
    collector_rx: mpsc::Receiver<CollectorToCapture>,
) -> Result<()> {
    let dst = SocketAddr::new(meta.dst.addr, meta.dst.port);
    let flow_id = meta.id.0;
    let host = sni.clone().unwrap_or_else(|| dst.ip().to_string());

    let mut roots = RootCertStore::empty();
    roots.extend(TLS_SERVER_ROOTS.iter().cloned());
    let mut upstream_cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut offered: Vec<Vec<u8>> = client_alpns
        .iter()
        .filter(|p| p.as_slice() == b"h2" || p.as_slice() == b"http/1.1")
        .cloned()
        .collect();
    if offered.is_empty() {
        offered = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    upstream_cfg.alpn_protocols = offered;
    let connector = TlsConnector::from(Arc::new(upstream_cfg));

    let upstream_tcp = mark_socket_connect_tcp(dst)
        .await
        .with_context(|| format!("connect upstream tcp {}", dst))?;
    let server_name = match sni.as_deref() {
        Some(name) => ServerName::try_from(name.to_string())
            .context("invalid sni for upstream tls")?,
        None => ServerName::try_from(dst.ip().to_string())
            .context("invalid ip for upstream tls")?,
    };
    let upstream_tls = connector
        .connect(server_name, upstream_tcp)
        .await
        .with_context(|| format!("connect upstream tls {}", host))?;

    let upstream_alpn =
        upstream_tls.get_ref().1.alpn_protocol().map(|p| p.to_vec());
    let upstream_alpn_str = upstream_alpn
        .as_ref()
        .and_then(|p| from_utf8(p).ok())
        .map(|s| s.to_string());
    let upstream_is_h2 = upstream_alpn.as_deref() == Some(&b"h2"[..]);

    let client_supports_h2 = client_alpns.is_empty()
        || client_alpns.iter().any(|p| p.as_slice() == b"h2");
    let client_supports_h1 = client_alpns.is_empty()
        || client_alpns.iter().any(|p| p.as_slice() == b"http/1.1");
    let selected_alpn: Vec<u8> = if upstream_is_h2 && client_supports_h2 {
        b"h2".to_vec()
    } else if !upstream_is_h2 && client_supports_h1 {
        b"http/1.1".to_vec()
    } else {
        return Ok(());
    };

    let cert_host = host.clone();
    let cert_ca = ca_pem.to_string();
    let cert_key = ca_key_pem.to_string();
    let (certs, key) =
        spawn_blocking(move || make_leaf_cert(&cert_host, &cert_ca, &cert_key))
            .await
            .context("leaf cert task")?
            .context("generate leaf cert")?;

    let mut server_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("build mitm server tls config")?;
    server_cfg.alpn_protocols = vec![selected_alpn.clone()];
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let client_stream =
        MitmRelayStream::new(rx, out_tx.clone(), flow_id, first);
    let client_tls = acceptor
        .accept(client_stream)
        .await
        .context("accept client tls (mitm)")?;

    let client_alpn =
        client_tls.get_ref().1.alpn_protocol().map(|p| p.to_vec());
    let client_is_h2 = client_alpn.as_deref() == Some(&b"h2"[..]);
    if client_is_h2 != upstream_is_h2 {
        return Ok(());
    }

    let cflow = CollectorFlow::open(
        collector,
        session_id,
        meta.clone(),
        now_ms(),
        sni.clone(),
        upstream_alpn_str.clone(),
        device,
        client_is_h2,
    )
    .await;

    proxy_decrypted(
        client_tls,
        upstream_tls,
        cflow,
        out_tx,
        flow_id,
        collector_rx,
    )
    .await
}
