use anyhow::{Context, Result};
use detector_common::{CaptureToRelay, CollectorToCapture, FlowId, FlowMeta};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::server::collector::CollectorSender;
use crate::server::flow_emit::CollectorFlow;
use crate::server::net::mark_socket_connect_tcp;
use crate::server::relay::OutSender;
use crate::server::tls::{
    extract_alpns, extract_sni, is_tls_client_hello, read_client_prefix,
};

use super::time::now_ms;
use super::tls::handle_tls_mitm;
use tokio::select;

pub(crate) async fn handle_tcp_flow(
    session_id: u64,
    meta: FlowMeta,
    mut rx: mpsc::Receiver<Vec<u8>>,
    ca_pem: Arc<String>,
    ca_key_pem: Arc<String>,
    out_tx: OutSender,
    collector: Option<CollectorSender>,
    device: Option<String>,
    mut collector_rx: mpsc::Receiver<CollectorToCapture>,
) -> Result<()> {
    let dst = SocketAddr::new(meta.dst.addr, meta.dst.port);
    let first = match read_client_prefix(&mut rx).await {
        Some(data) => data,
        None => return Ok(()),
    };

    let tls = is_tls_client_hello(&first);
    let sni = if tls { extract_sni(&first) } else { None };
    let client_alpns = if tls {
        extract_alpns(&first)
    } else {
        Vec::new()
    };

    if meta.dst.port == 443 && tls {
        return handle_tls_mitm(
            session_id,
            meta,
            rx,
            out_tx,
            ca_pem,
            ca_key_pem,
            first,
            sni,
            client_alpns,
            collector,
            device,
            collector_rx,
        )
        .await;
    }

    let mut cflow = CollectorFlow::open(
        collector,
        session_id,
        meta.clone(),
        now_ms(),
        sni.clone(),
        None,
        device,
        false,
    )
    .await;
    cflow.on_client_data(now_ms(), &first).await;

    let mut upstream = mark_socket_connect_tcp(dst)
        .await
        .with_context(|| format!("connect upstream {}", dst))?;

    upstream
        .write_all(&first)
        .await
        .with_context(|| format!("write first bytes to upstream {}", dst))?;
    let mut buf = vec![0u8; 16384];
    loop {
        select! {
            data = rx.recv() => {
                let Some(data) = data else { break };
                upstream
                    .write_all(&data)
                    .await
                    .with_context(|| {
                        format!(
                            "write client data to upstream {}",
                            dst
                        )
                    })?;
                cflow.on_client_data(now_ms(), &data).await;
            }
            n = upstream.read(&mut buf) => {
                let n = n.with_context(|| {
                    format!("read from upstream {}", dst)
                })?;
                if n == 0 { break; }
                let msg = CaptureToRelay::FlowData {
                    id: FlowId(meta.id.0),
                    data: buf[..n].to_vec(),
                };
                if let Err(_e) = out_tx
                    .try_send(meta.id.0, msg.encode())
                {

                    break;
                }
            }
            msg = collector_rx.recv() => {
                match msg {
                    Some(CollectorToCapture::FlowClose { id, .. }) => {
                        let msg = CaptureToRelay::FlowClose { id };
                        let _ = out_tx.try_send(meta.id.0, msg.encode());
                        break;
                    }
                    Some(CollectorToCapture::FlowData { id, data, .. }) => {
                        let msg = CaptureToRelay::FlowData { id, data };
                        if out_tx.try_send(meta.id.0, msg.encode()).is_err() {
                            break;
                        }
                    }
                    Some(CollectorToCapture::StorageHttpAddr { .. }) => {}
                    None => break,
                }
            }
        }
    }
    cflow.close(now_ms()).await;
    Ok(())
}
