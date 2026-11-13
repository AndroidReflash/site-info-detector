use anyhow::Result;
use detector_common::{CaptureToRelay, CollectorToCapture, FlowId, FlowMeta};
use std::net::SocketAddr;
use tokio::sync::mpsc;

use crate::server::collector::CollectorSender;
use crate::server::flow_emit::CollectorFlow;
use crate::server::net::mark_socket_udp;
use crate::server::relay::OutSender;

use super::time::now_ms;
use tokio::select;

pub(crate) async fn handle_udp_flow(
    session_id: u64,
    meta: FlowMeta,
    mut rx: mpsc::Receiver<Vec<u8>>,
    out_tx: OutSender,
    collector: Option<CollectorSender>,
    device: Option<String>,
    mut collector_rx: mpsc::Receiver<CollectorToCapture>,
) -> Result<()> {
    let dst = SocketAddr::new(meta.dst.addr, meta.dst.port);
    if dst.port() == 443 {
        while rx.recv().await.is_some() {}
        return Ok(());
    }

    let mut cflow = CollectorFlow::open(
        collector,
        session_id,
        meta.clone(),
        now_ms(),
        None,
        None,
        device,
        false,
    )
    .await;

    let sock = mark_socket_udp().await?;
    sock.connect(dst).await?;
    let mut buf = vec![0u8; 65535];
    loop {
        select! {
            data = rx.recv() => {
                let Some(data) = data else { break };
                sock.send(&data).await?;
                cflow.on_client_data(now_ms(), &data).await;
            }
            n = sock.recv(&mut buf) => {
                let n = n?;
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
