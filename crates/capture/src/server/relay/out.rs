use detector_constants::limits::RELAY_OUT_FLOW_QUEUE_CAP;
use quinn::Connection;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::spawn;
use tokio::sync::mpsc;

struct OutFlow {
    tx: mpsc::Sender<Vec<u8>>,
}

#[derive(Clone)]
pub(crate) struct OutSender {
    conn: Connection,
    flows: Arc<Mutex<HashMap<u64, OutFlow>>>,
    alive: Arc<AtomicBool>,
}

impl OutSender {
    pub(crate) fn new(conn: Connection) -> Self {
        Self {
            conn,
            flows: Arc::new(Mutex::new(HashMap::new())),
            alive: Arc::new(AtomicBool::new(true)),
        }
    }

    pub(crate) async fn send(
        &self,
        flow_id: u64,
        payload: Vec<u8>,
    ) -> Result<(), String> {
        self.send_inner(flow_id, payload).await
    }

    pub(crate) fn try_send(
        &self,
        flow_id: u64,
        payload: Vec<u8>,
    ) -> Result<(), String> {
        if !self.alive.load(Ordering::Relaxed) {
            return Err("relay out dead".to_string());
        }
        let tx = self.get_or_spawn(flow_id)?;
        match tx.try_send(payload) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                Err(format!("relay out flow {flow_id} full"))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.remove_flow(flow_id);
                Err(format!("relay out flow {flow_id} closed"))
            }
        }
    }

    async fn send_inner(
        &self,
        flow_id: u64,
        payload: Vec<u8>,
    ) -> Result<(), String> {
        if !self.alive.load(Ordering::Relaxed) {
            return Err("relay out dead".to_string());
        }
        let tx = self.get_or_spawn(flow_id)?;
        tx.send(payload).await.map_err(|_| {
            self.remove_flow(flow_id);
            format!("relay out flow {flow_id} closed")
        })
    }

    fn get_or_spawn(
        &self,
        flow_id: u64,
    ) -> Result<mpsc::Sender<Vec<u8>>, String> {
        if let Ok(g) = self.flows.lock() {
            if let Some(f) = g.get(&flow_id) {
                return Ok(f.tx.clone());
            }
        }
        if !self.alive.load(Ordering::Relaxed) {
            return Err("relay out dead".to_string());
        }
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(RELAY_OUT_FLOW_QUEUE_CAP);
        let conn = self.conn.clone();
        let flows = self.flows.clone();
        let alive = self.alive.clone();
        let tx_ret = tx.clone();
        let mut should_spawn = false;
        if let Ok(mut g) = self.flows.lock() {
            if let Some(f) = g.get(&flow_id) {
                return Ok(f.tx.clone());
            }
            g.insert(flow_id, OutFlow { tx });
            should_spawn = true;
        }
        if should_spawn {
            spawn(async move {
                let mut stream = match conn.open_uni().await {
                    Ok(s) => s,
                    Err(e) => {
                        log::warn!(
                            "relay out open_uni flow {}: {}",
                            flow_id,
                            e
                        );
                        alive.store(false, Ordering::Relaxed);
                        if let Ok(mut g) = flows.lock() {
                            g.remove(&flow_id);
                        }
                        return;
                    }
                };
                while let Some(payload) = rx.recv().await {
                    let len = payload.len() as u32;
                    if let Err(e) = stream.write_all(&len.to_be_bytes()).await {
                        log::warn!(
                            "relay out write len flow {}: {}",
                            flow_id,
                            e
                        );
                        alive.store(false, Ordering::Relaxed);
                        break;
                    }
                    if let Err(e) = stream.write_all(&payload).await {
                        log::warn!(
                            "relay out write payload flow {}: {}",
                            flow_id,
                            e
                        );
                        alive.store(false, Ordering::Relaxed);
                        break;
                    }
                }
                let _ = stream.finish();
                if let Ok(mut g) = flows.lock() {
                    g.remove(&flow_id);
                }
            });
        }
        Ok(tx_ret)
    }

    fn remove_flow(&self, flow_id: u64) {
        if let Ok(mut g) = self.flows.lock() {
            g.remove(&flow_id);
        }
    }

    pub(crate) fn mark_dead(&self) {
        self.alive.store(false, Ordering::Relaxed);
    }
}
