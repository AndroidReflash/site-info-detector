use anyhow::Result;
use detector_common::{
    CaptureToRelay, CollectorToCapture, FlowId, FlowMeta, TransportProto,
};
use std::sync::Arc;
use tokio::sync::mpsc;

use crate::server::collector::CollectorSender;
use crate::server::relay::OutSender;

use super::tcp::handle_tcp_flow;
use super::udp::handle_udp_flow;

pub(crate) async fn handle_flow(
    session_id: u64,
    meta: FlowMeta,
    rx: mpsc::Receiver<Vec<u8>>,
    ca_pem: Arc<String>,
    ca_key_pem: Arc<String>,
    out_tx: OutSender,
    collector: Option<CollectorSender>,
    device: Option<String>,
    collector_rx: mpsc::Receiver<CollectorToCapture>,
) -> Result<()> {
    let flow_id = meta.id.0;
    let out_tx_close = out_tx.clone();
    let result = match meta.proto {
        TransportProto::Tcp => {
            handle_tcp_flow(
                session_id,
                meta.clone(),
                rx,
                ca_pem,
                ca_key_pem,
                out_tx.clone(),
                collector,
                device,
                collector_rx,
            )
            .await
        }
        TransportProto::Udp => {
            handle_udp_flow(
                session_id,
                meta.clone(),
                rx,
                out_tx.clone(),
                collector,
                device,
                collector_rx,
            )
            .await
        }
    };
    if let Err(_e) = &result {}
    let msg = CaptureToRelay::FlowClose {
        id: FlowId(flow_id),
    };
    if let Err(_e) = out_tx_close.send(flow_id, msg.encode()).await {}
    result
}
