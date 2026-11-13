use collector::server::run_with_shutdown as run_collector_with_shutdown;
use collector::storage::StorageSender;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::mpsc::channel;
use std::time::Duration;
use tokio::runtime::Builder as RuntimeBuilder;

use crate::util::{err, ok, read_cert};
use crate::{DetectorBridge, StartResult};
use detector_constants::env::{
    CA_CERT_FILE, CAPTURE_CERT_FILE, CAPTURE_KEY_FILE,
};

pub(crate) fn start_collector(
    bridge: &DetectorBridge,
    bind: String,
    storage_addr: String,
    cert_dir: String,
) -> StartResult {
    let mut guard = bridge.inner.collector_rt.lock().unwrap();
    if guard.is_some() {
        return ok();
    }
    let bind: SocketAddr = match bind.parse() {
        Ok(a) => a,
        Err(e) => return err(e),
    };
    let storage_addr: SocketAddr = match storage_addr.parse() {
        Ok(a) => a,
        Err(e) => return err(e),
    };
    let base = PathBuf::from(cert_dir);
    let cert_pem = match read_cert(&base, CAPTURE_CERT_FILE) {
        Ok(s) => s,
        Err(e) => return err(e),
    };
    let key_pem = match read_cert(&base, CAPTURE_KEY_FILE) {
        Ok(s) => s,
        Err(e) => return err(e),
    };
    let ca_pem = match read_cert(&base, CA_CERT_FILE) {
        Ok(s) => s,
        Err(e) => return err(e),
    };
    let rt = match RuntimeBuilder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => return err(e),
    };
    let (tx, rx) = channel();
    rt.spawn(async move {
        let _ = tx.send(
            StorageSender::connect(
                storage_addr,
                &ca_pem,
                Arc::new(AtomicU64::new(0)),
            )
            .await,
        );
    });
    let sender = match rx.recv_timeout(Duration::from_secs(15)) {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            rt.shutdown_background();
            return err(e);
        }
        Err(e) => {
            rt.shutdown_background();
            return err(e);
        }
    };
    let (ready_tx, ready_rx) = channel();
    rt.spawn(async move {
        let _ = run_collector_with_shutdown(
            bind,
            &cert_pem,
            &key_pem,
            sender,
            Some(ready_tx),
            None,
        )
        .await;
    });
    match ready_rx.recv_timeout(Duration::from_secs(15)) {
        Ok(Ok(())) => {
            *guard = Some(rt);
            ok()
        }
        Ok(Err(e)) => {
            rt.shutdown_background();
            err(e)
        }
        Err(e) => {
            rt.shutdown_background();
            err(e)
        }
    }
}

pub(crate) fn stop_collector(bridge: &DetectorBridge) {
    let rt = bridge.inner.collector_rt.lock().unwrap().take();
    if let Some(rt) = rt {
        rt.shutdown_background();
    }
}
