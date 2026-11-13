use detector_common::{ControlFrame, RelayToCapture};
use quinn::Connection;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::spawn;
use tokio::sync::mpsc;

pub(crate) struct FlowStream {
    tx: mpsc::Sender<Vec<u8>>,
}

impl FlowStream {
    pub(crate) fn try_send(&self, msg: &RelayToCapture) -> Result<(), String> {
        let payload = msg.encode();
        let mut buf = Vec::with_capacity(4 + payload.len());
        buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(&payload);
        self.tx.try_send(buf).map_err(|e| format!("{e}"))
    }
}

pub(crate) fn spawn_flow_stream(conn: Connection, _id: u64) -> FlowStream {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(1024);
    spawn(async move {
        let mut stream = match conn.open_uni().await {
            Ok(s) => s,
            Err(e) => {
                log::warn!("relay flow open_uni {}: {}", _id, e);
                return;
            }
        };
        while let Some(buf) = rx.recv().await {
            if let Err(e) = stream.write_all(&buf).await {
                log::warn!("relay flow write {}: {}", _id, e);
                return;
            }
        }
        let _ = stream.finish();
    });
    FlowStream { tx }
}

pub(crate) fn spawn_capture_reader(
    conn: Connection,
    tx: mpsc::Sender<Vec<u8>>,
    last_seen: Arc<Mutex<Instant>>,
) {
    spawn(async move {
        loop {
            match conn.accept_uni().await {
                Ok(mut stream) => {
                    let tx = tx.clone();
                    let last_seen = last_seen.clone();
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
                            if let Ok(mut v) = last_seen.lock() {
                                *v = Instant::now();
                            }
                            if let Ok(cf) = ControlFrame::decode(&buf) {
                                match cf {
                                    ControlFrame::Heartbeat => {}
                                    ControlFrame::SessionClose { .. } => {}
                                    ControlFrame::Hello { .. } => {}
                                }
                                continue;
                            }
                            if tx.try_send(buf).is_err() {
                                return;
                            }
                        }
                    });
                }
                Err(_e) => {
                    break;
                }
            }
        }
    });
}
