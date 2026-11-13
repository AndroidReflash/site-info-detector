use anyhow::{Context, Result};
use detector_common::ControlFrame;
use detector_constants::timeouts::{LIVENESS_INTERVAL_MS, LIVENESS_MISSED};
use quinn::{Connection, Endpoint};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

pub(super) struct InnerState {
    pub conn: Mutex<Option<Connection>>,
    pub last_seen: Mutex<Instant>,
    pub stop: watch::Sender<bool>,
    pub endpoint: Mutex<Option<Endpoint>>,
}

impl Drop for InnerState {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(conn) =
            self.conn.lock().unwrap_or_else(|e| e.into_inner()).take()
        {
            conn.close(0u32.into(), b"capture-stop");
        }
        if let Some(ep) = self
            .endpoint
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            ep.close(0u32.into(), b"capture-stop");
        }
    }
}

#[derive(Clone)]
pub struct CollectorSender {
    pub(super) inner: Arc<InnerState>,
}

impl CollectorSender {
    pub(super) fn new(inner: Arc<InnerState>) -> Self {
        Self { inner }
    }

    pub fn shutdown(&self) {
        let _ = self.inner.stop.send(true);
        if let Some(conn) = self
            .inner
            .conn
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            conn.close(0u32.into(), b"capture-stop");
        }
        if let Some(ep) = self
            .inner
            .endpoint
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            ep.close(0u32.into(), b"capture-stop");
        }
    }

    pub fn connection(&self) -> Option<Connection> {
        let stale = self
            .inner
            .last_seen
            .lock()
            .ok()
            .map(|v| {
                v.elapsed()
                    > Duration::from_millis(
                        LIVENESS_INTERVAL_MS.saturating_mul(LIVENESS_MISSED),
                    )
            })
            .unwrap_or(false);
        if stale {
            if let Some(conn) = self
                .inner
                .conn
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                conn.close(0u32.into(), b"collector-liveness-timeout");
            }
            return None;
        }
        self.inner
            .conn
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn is_dead(&self) -> bool {
        self.connection().is_none()
    }

    pub async fn send_control(&self, frame: &ControlFrame) -> Result<()> {
        let conn = self
            .connection()
            .context("collector connection unavailable")?;
        let mut s = conn.open_uni().await?;
        let payload = frame.encode();
        let len = payload.len() as u32;
        s.write_all(&len.to_be_bytes()).await?;
        s.write_all(&payload).await?;
        let _ = s.finish();
        Ok(())
    }
}

pub(super) fn make_inner(stop: watch::Sender<bool>) -> Arc<InnerState> {
    Arc::new(InnerState {
        conn: Mutex::new(None),
        last_seen: Mutex::new(Instant::now()),
        stop,
        endpoint: Mutex::new(None),
    })
}

pub(super) fn set_conn(inner: &Arc<InnerState>, conn: Option<Connection>) {
    *inner.conn.lock().unwrap_or_else(|e| e.into_inner()) = conn;
}

pub(super) fn touch(inner: &Arc<InnerState>) {
    if let Ok(mut v) = inner.last_seen.lock() {
        *v = Instant::now();
    }
}
