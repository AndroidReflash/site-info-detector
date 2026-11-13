use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::channel;
use std::time::Duration;
use storage::db::Store;
use storage::http_api::router as storage_router;
use storage::ingest::run_with_shutdown_and_protect as run_storage_ingest;
use tokio::net::TcpListener;
use tokio::runtime::Builder as RuntimeBuilder;

use crate::util::{err, ok, read_cert};
use crate::{DetectorBridge, StartResult};
use detector_constants::env::{CAPTURE_CERT_FILE, CAPTURE_KEY_FILE};

pub(crate) fn start_storage(
    bridge: &DetectorBridge,
    ingest_bind: String,
    http_bind: String,
    db_path: String,
    blob_dir: String,
    cert_dir: String,
) -> StartResult {
    start_storage_with_protect(
        bridge,
        ingest_bind,
        http_bind,
        db_path,
        blob_dir,
        cert_dir,
        None,
    )
}

pub(crate) fn start_storage_with_protect(
    bridge: &DetectorBridge,
    ingest_bind: String,
    http_bind: String,
    db_path: String,
    blob_dir: String,
    cert_dir: String,
    protect: Option<Arc<dyn Fn(i32) -> bool + Send + Sync>>,
) -> StartResult {
    let mut guard = bridge.inner.storage_rt.lock().unwrap();
    if guard.is_some() {
        return ok();
    }
    let ingest_bind: SocketAddr = match ingest_bind.parse() {
        Ok(a) => a,
        Err(e) => return err(e),
    };
    let http_bind: SocketAddr = match http_bind.parse() {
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
    let rt = match RuntimeBuilder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => return err(e),
    };
    let (tx, rx) = channel();
    let db_path = PathBuf::from(db_path);
    let blob_dir_p = PathBuf::from(blob_dir);
    rt.spawn(async move {
        let _ = tx.send(Store::open(&db_path, &blob_dir_p).await);
    });
    let store = match rx.recv_timeout(Duration::from_secs(15)) {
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
    let store_i = store.clone();
    let (ready_tx, ready_rx) = channel();
    let cert_pem_i = cert_pem.clone();
    let key_pem_i = key_pem.clone();
    let http_port = http_bind.port();
    let protect_i = protect.clone();
    rt.spawn(async move {
        let _ = run_storage_ingest(
            ingest_bind,
            &cert_pem_i,
            &key_pem_i,
            store_i,
            Some(ready_tx),
            None,
            Some(http_port),
            protect_i,
        )
        .await;
    });
    match ready_rx.recv_timeout(Duration::from_secs(15)) {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            rt.shutdown_background();
            return err(e);
        }
        Err(e) => {
            rt.shutdown_background();
            return err(e);
        }
    }
    let (http_ready_tx, http_ready_rx) = channel();
    let protect_http = protect.clone();
    rt.spawn(async move {
        let app = storage_router(store);
        let std_listener = match std::net::TcpListener::bind(http_bind) {
            Ok(l) => l,
            Err(e) => {
                let _ = http_ready_tx.send(Err(format!("{e}")));
                return;
            }
        };
        if let Err(e) = std_listener.set_nonblocking(true) {
            let _ = http_ready_tx.send(Err(format!("{e}")));
            return;
        }
        let listener = match TcpListener::from_std(std_listener) {
            Ok(l) => l,
            Err(e) => {
                let _ = http_ready_tx.send(Err(format!("{e}")));
                return;
            }
        };
        let _ = http_ready_tx.send(Ok(()));
        loop {
            let (stream, _addr) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            if let Some(p) = &protect_http {
                #[cfg(unix)]
                {
                    use std::os::fd::AsRawFd;
                    let fd = stream.as_raw_fd();
                    if !p(fd) {
                        continue;
                    }
                }
            }
            let app = app.clone();
            tokio::spawn(async move {
                use hyper_util::rt::{TokioExecutor, TokioIo};
                use hyper_util::server::conn::auto::Builder as ConnBuilder;
                use tower::ServiceExt;
                let io = TokioIo::new(stream);
                let svc = hyper::service::service_fn(move |req| {
                    let app = app.clone();
                    async move { app.oneshot(req).await }
                });
                let _ = ConnBuilder::new(TokioExecutor::new())
                    .serve_connection_with_upgrades(io, svc)
                    .await;
            });
        }
    });
    match http_ready_rx.recv_timeout(Duration::from_secs(15)) {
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

pub(crate) fn stop_storage(bridge: &DetectorBridge) {
    let rt = bridge.inner.storage_rt.lock().unwrap().take();
    if let Some(rt) = rt {
        rt.shutdown_background();
    }
}
