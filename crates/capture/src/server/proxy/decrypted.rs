use anyhow::{Context, Result};
use detector_common::{CaptureToRelay, CollectorToCapture};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::server::flow_emit::CollectorFlow;
use crate::server::relay::OutSender;

use super::time::now_ms;
use tokio::select;

pub(crate) async fn proxy_decrypted<C, U>(
    mut client: C,
    mut upstream: U,
    mut cflow: CollectorFlow,
    out_tx: &OutSender,
    flow_id: u64,
    mut collector_rx: mpsc::Receiver<CollectorToCapture>,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let mut cbuf = vec![0u8; 16384];
    let mut ubuf = vec![0u8; 16384];
    loop {
        select! {
            n = client.read(&mut cbuf) => {
                let n = n.context("read plaintext from client")?;
                if n == 0 { break; }
                let chunk = &cbuf[..n];
                upstream
                    .write_all(chunk)
                    .await
                    .context("write plaintext to upstream")?;
                cflow.on_client_data(now_ms(), chunk).await;
            }
            n = upstream.read(&mut ubuf) => {
                let n = n.context("read plaintext from upstream")?;
                if n == 0 { break; }
                client
                    .write_all(&ubuf[..n])
                    .await
                    .context("write plaintext to client")?;
            }
            msg = collector_rx.recv() => {
                match msg {
                    Some(CollectorToCapture::FlowClose { id, .. }) => {
                        let msg = CaptureToRelay::FlowClose { id };
                        let _ = out_tx.try_send(flow_id, msg.encode());
                        break;
                    }
                    Some(CollectorToCapture::FlowData { id, data, .. }) => {
                        let msg = CaptureToRelay::FlowData { id, data };
                        if out_tx.try_send(flow_id, msg.encode()).is_err() {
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
