use capture::certs::ensure_capture_materials;
use capture::server::run_quic_server;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::mpsc::channel;
use std::time::Duration;
use tokio::runtime::Builder as RuntimeBuilder;

use crate::util::{err, ok};
use crate::{DetectorBridge, StartResult};

pub(crate) fn start_capture(
    bridge: &DetectorBridge,
    bind: String,
    collector_addr: String,
    cert_dir: String,
) -> StartResult {
    let mut guard = bridge.inner.capture_rt.lock().unwrap();
    if guard.is_some() {
        return ok();
    }
    let bind: SocketAddr = match bind.parse() {
        Ok(a) => a,
        Err(e) => return err(e),
    };
    let collector = if collector_addr.trim().is_empty() {
        None
    } else {
        match collector_addr.parse::<SocketAddr>() {
            Ok(a) => Some(a),
            Err(e) => return err(e),
        }
    };
    let base_dir = PathBuf::from(cert_dir);
    let materials = match ensure_capture_materials(&base_dir) {
        Ok(m) => m,
        Err(e) => return err(e),
    };
    let rt = match RuntimeBuilder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => return err(e),
    };
    let (ready_tx, ready_rx) = channel();
    rt.spawn(async move {
        let _ =
            run_quic_server(bind, &materials, collector, Some(ready_tx), None)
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

pub(crate) fn stop_capture(bridge: &DetectorBridge) {
    let rt = bridge.inner.capture_rt.lock().unwrap().take();
    if let Some(rt) = rt {
        rt.shutdown_background();
    }
}
