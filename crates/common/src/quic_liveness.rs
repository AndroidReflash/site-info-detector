use crate::ControlFrame;
use detector_constants::timeouts::{LIVENESS_INTERVAL_MS, LIVENESS_MISSED};
use quinn::Connection;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::time::interval;

pub async fn heartbeat(conn: Connection) {
    let mut stream = match conn.open_uni().await {
        Ok(s) => s,
        Err(_e) => return,
    };
    let mut tick = interval(Duration::from_millis(LIVENESS_INTERVAL_MS));
    loop {
        tick.tick().await;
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

pub async fn watchdog(conn: Connection, last_seen: Arc<Mutex<Instant>>) {
    let timeout = Duration::from_millis(
        LIVENESS_INTERVAL_MS.saturating_mul(LIVENESS_MISSED),
    );
    let mut tick = interval(Duration::from_millis(LIVENESS_INTERVAL_MS));
    loop {
        tick.tick().await;
        let elapsed = match last_seen.lock() {
            Ok(v) => v.elapsed(),
            Err(_) => return,
        };
        if elapsed > timeout {
            conn.close(0u32.into(), b"liveness-timeout");
            return;
        }
    }
}
