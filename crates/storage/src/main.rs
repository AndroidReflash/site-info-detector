use anyhow::{Context, Result, anyhow};
use capture::certs::ensure_capture_materials;
use detector_common::OWN_TRAFFIC_MARK;
use detector_common::constants::{
    CERT_DIR, DEFAULT_STORAGE_HTTP_BIND, DEFAULT_STORAGE_INGEST_BIND,
};
use detector_common::init_log;
#[cfg(target_os = "linux")]
use detector_common::privileged::probe_own_traffic_mark;
use detector_constants::env::{
    CAPTURE_CERT_FILE, CAPTURE_KEY_FILE, DEFAULT_STORAGE_BLOB_DIR,
    DEFAULT_STORAGE_DB_PATH,
};
use detector_constants::net::cert_system_reminder;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
#[cfg(target_os = "linux")]
use libc::{SO_MARK, SOL_SOCKET, c_int, c_void, setsockopt, socklen_t};
use std::env::{args, current_dir};
use std::fs::read_to_string;
#[cfg(target_os = "linux")]
use std::mem::size_of;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::exit;
use storage::{db::Store, http_api, ingest};
use tokio::net::TcpListener;
use tokio::spawn;
use tower::ServiceExt;

fn print_help() {
    eprintln!("storage");
    eprintln!(
        "  только локальный режим; \
аргументы направления не принимает"
    );
    eprintln!("  --help  показать эту справку");
}

fn parse_args() -> Result<()> {
    let mut it = args().skip(1);
    let Some(arg) = it.next() else {
        return Ok(());
    };
    match arg.as_str() {
        "--help" | "-h" => {
            print_help();
            exit(0);
        }
        _ => {
            print_help();
            Err(anyhow!("неизвестный аргумент: {arg}"))
        }
    }
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<()> {
    init_log();
    #[cfg(target_os = "linux")]
    {
        probe_own_traffic_mark()
            .map_err(|e| anyhow!("Operation not permitted: {e}"))?;
    }
    parse_args()?;

    let ingest_bind: SocketAddr = DEFAULT_STORAGE_INGEST_BIND
        .parse()
        .context("parse default storage ingest bind")?;
    let http_bind: SocketAddr = DEFAULT_STORAGE_HTTP_BIND
        .parse()
        .context("parse default storage http bind")?;
    let db_path = PathBuf::from(DEFAULT_STORAGE_DB_PATH);
    let blob_dir = PathBuf::from(DEFAULT_STORAGE_BLOB_DIR);

    let base_dir = current_dir()?;
    ensure_capture_materials(&base_dir)?;
    log::info!(
        "Модуль запущен: storage. {}",
        cert_system_reminder()
    );
    let cert_dir = base_dir.join(CERT_DIR);
    let cert_pem = read_to_string(cert_dir.join(CAPTURE_CERT_FILE))
        .context("read capture.crt")?;
    let key_pem = read_to_string(cert_dir.join(CAPTURE_KEY_FILE))
        .context("read capture.key")?;

    let store = Store::open(&db_path, &blob_dir).await?;

    let ingest_store = store.clone();
    let ingest_cert = cert_pem.clone();
    let ingest_key = key_pem.clone();
    let http_port = http_bind.port();
    spawn(async move {
        let _ = ingest::run_with_shutdown(
            ingest_bind,
            &ingest_cert,
            &ingest_key,
            ingest_store,
            None,
            None,
            Some(http_port),
        )
        .await;
    });

    let app = http_api::router(store);
    let std_listener = std::net::TcpListener::bind(http_bind)?;
    std_listener.set_nonblocking(true)?;
    #[cfg(target_os = "linux")]
    {
        let fd = std_listener.as_raw_fd();
        let mark = OWN_TRAFFIC_MARK as c_int;
        let rc = unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_MARK,
                &mark as *const _ as *const c_void,
                size_of::<c_int>() as socklen_t,
            )
        };
        if rc != 0 {
            log::warn!("SO_MARK setsockopt failed");
        }
    }
    let listener = TcpListener::from_std(std_listener)?;
    loop {
        let (stream, _addr) = listener.accept().await?;
        #[cfg(target_os = "linux")]
        {
            let fd = stream.as_raw_fd();
            let mark = OWN_TRAFFIC_MARK as c_int;
            let rc = unsafe {
                setsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_MARK,
                    &mark as *const _ as *const c_void,
                    size_of::<c_int>() as socklen_t,
                )
            };
            if rc != 0 {
                log::warn!("SO_MARK setsockopt failed");
            }
        }
        let app = app.clone();
        spawn(async move {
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
}
