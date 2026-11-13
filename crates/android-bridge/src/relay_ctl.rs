use detector_common::constants::CAPTURE_SERVER_NAME;
use relay_core::tun_relay::{RelayConfig, start};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc::channel;
use std::time::Duration;
use tokio::runtime::Builder as RuntimeBuilder;

use crate::util::{err, ok};
use crate::{DetectorBridge, SocketProtector, StartResult};

pub(crate) fn start_relay(
    bridge: &DetectorBridge,
    tun_fd: i32,
    capture_addr: String,
    ca_cert_pem: String,
    device: String,
    protector: Box<dyn SocketProtector>,
) -> StartResult {
    let mut guard = bridge.inner.relay.lock().unwrap();
    if guard.is_some() {
        return ok();
    }
    let addr: SocketAddr = match capture_addr.parse() {
        Ok(a) => a,
        Err(e) => return err(e),
    };
    let protector: Arc<dyn SocketProtector> = Arc::from(protector);
    let protect = Arc::new(move |fd: i32| protector.protect(fd));
    let ev = bridge.inner.clone();
    let on_event = Arc::new(move |msg: String| {
        if let Ok(mut g) = ev.relay_event.lock() {
            *g = msg;
        }
    });
    let cfg = RelayConfig {
        capture_addr: addr,
        capture_server_name: CAPTURE_SERVER_NAME.to_string(),
        ca_cert_pem,
        tun_fd: Some(tun_fd),
        protect: Some(protect),
        device: Some(device),
        on_event: Some(on_event),
    };
    let rt = match RuntimeBuilder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => return err(e),
    };
    let (tx, rx) = channel();
    rt.spawn(async move {
        let _ = tx.send(start(cfg).await);
    });
    match rx.recv_timeout(Duration::from_secs(15)) {
        Ok(Ok(h)) => {
            *guard = Some((rt, h));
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

pub(crate) fn stop_relay(bridge: &DetectorBridge) {
    let entry = bridge.inner.relay.lock().unwrap().take();
    if let Some((rt, h)) = entry {
        rt.shutdown_background();
        drop(h);
    }
}
