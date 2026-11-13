use detector_common::{CollectorToCapture, ControlFrame, RelayToCapture};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

use super::out::OutSender;
use super::server::CollectorFlowKey;
use crate::server::collector::CollectorSender;
use crate::server::proxy::handle_flow;
use tokio::spawn;

type FlowTx = mpsc::Sender<Vec<u8>>;

pub(crate) async fn handle_msg(
    data: &[u8],
    flows: &Arc<Mutex<HashMap<u64, FlowTx>>>,
    ca_pem: &Arc<String>,
    ca_key_pem: &Arc<String>,
    out_tx: &OutSender,
    collector_sender: &Option<CollectorSender>,
    collector_flows: &Arc<
        Mutex<HashMap<CollectorFlowKey, mpsc::Sender<CollectorToCapture>>>,
    >,
    session_id: &Arc<Mutex<Option<u64>>>,
    device: &Arc<Mutex<Option<String>>>,
    relay_id: u64,
) {
    if let Ok(cf) = ControlFrame::decode(data) {
        match cf {
            ControlFrame::Heartbeat => {}
            ControlFrame::SessionClose { session_id: sid } => {
                if let Ok(mut s) = session_id.lock() {
                    *s = None;
                }
                if let Ok(mut f) = flows.lock() {
                    f.clear();
                }
                if let Ok(mut m) = collector_flows.lock() {
                    m.retain(|k, _| k.session_id != relay_id);
                }
                if let Some(cs) = collector_sender.as_ref() {
                    let cs = cs.clone();
                    spawn(async move {
                        let _ = cs
                            .send_control(&ControlFrame::SessionClose {
                                session_id: sid,
                            })
                            .await;
                    });
                }
            }
            ControlFrame::Hello { .. } => {}
        }
        return;
    }
    match RelayToCapture::decode(data) {
        Ok(RelayToCapture::RawPacket(_p)) => {}
        Ok(RelayToCapture::Hello {
            session_id: sid,
            device: dev,
        }) => {
            let prev_sid = session_id.lock().ok().and_then(|s| *s);
            if prev_sid != Some(sid) {
                if let Ok(mut f) = flows.lock() {
                    f.clear();
                }
                if let Ok(mut m) = collector_flows.lock() {
                    m.retain(|k, _| k.session_id != relay_id);
                }
                if let Some(prev) = prev_sid {
                    if let Some(cs) = collector_sender.as_ref() {
                        let cs = cs.clone();
                        spawn(async move {
                            let _ = cs
                                .send_control(&ControlFrame::SessionClose {
                                    session_id: prev,
                                })
                                .await;
                        });
                    }
                }
            }
            if let Ok(mut s) = session_id.lock() {
                *s = Some(sid);
            }
            if let Ok(mut d) = device.lock() {
                *d = Some(dev);
            }
        }
        Ok(RelayToCapture::FlowOpen {
            session_id: _sid,
            meta,
        }) => {
            let sid = relay_id;
            if let Ok(mut s) = session_id.lock() {
                *s = Some(sid);
            }
            let old = flows.lock().ok().and_then(|mut f| f.remove(&meta.id.0));
            if old.is_some() {}
            let (tx, rx) = mpsc::channel::<Vec<u8>>(1024);
            if let Ok(mut f) = flows.lock() {
                f.insert(meta.id.0, tx);
            }
            let (c_tx, c_rx) = mpsc::channel::<CollectorToCapture>(64);
            let cfk = CollectorFlowKey {
                session_id: sid,
                flow_id: meta.id.0,
            };
            if let Ok(mut m) = collector_flows.lock() {
                m.insert(cfk, c_tx);
            }
            let ca_pem = ca_pem.clone();
            let ca_key_pem = ca_key_pem.clone();
            let out_tx = out_tx.clone();
            let collector_sender = collector_sender.clone();
            let collector_flows = collector_flows.clone();
            let dev = device.lock().ok().and_then(|d| d.clone());
            spawn(async move {
                let res = handle_flow(
                    sid,
                    meta.clone(),
                    rx,
                    ca_pem,
                    ca_key_pem,
                    out_tx.clone(),
                    collector_sender,
                    dev,
                    c_rx,
                )
                .await;
                if let Ok(mut m) = collector_flows.lock() {
                    m.remove(&cfk);
                }
                if let Err(_e) = res {}
            });
        }
        Ok(RelayToCapture::FlowData { id, data }) => {
            let tx = flows.lock().ok().and_then(|f| f.get(&id.0).cloned());
            if let Some(tx) = tx {
                match tx.try_send(data) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        if let Ok(mut f) = flows.lock() {
                            f.remove(&id.0);
                        }
                    }
                    Err(TrySendError::Closed(_)) => {
                        if let Ok(mut f) = flows.lock() {
                            f.remove(&id.0);
                        }
                    }
                }
            }
        }
        Ok(RelayToCapture::FlowClose { id }) => {
            if let Ok(mut f) = flows.lock() {
                f.remove(&id.0);
            }
        }
        Err(_) => {}
    }
}
