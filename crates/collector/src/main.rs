use anyhow::{Context, Result, anyhow};
use capture::certs::ensure_capture_materials;
use collector::{server, storage::StorageSender};
use detector_common::constants::{CERT_DIR, DEFAULT_COLLECTOR_BIND};
use detector_common::init_log;
#[cfg(target_os = "linux")]
use detector_common::privileged::probe_own_traffic_mark;
use detector_constants::env::{
    CA_CERT_FILE, CAPTURE_CERT_FILE, CAPTURE_KEY_FILE,
};
use detector_constants::net::{
    DEFAULT_STORAGE_INGEST_PORT, cert_system_reminder,
};
use std::env::{args, current_dir};
use std::fs::read_to_string;
use std::net::{IpAddr, SocketAddr};
use std::process::exit;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

fn print_help() {
    eprintln!("collector --local | --net <IPv4>");
    eprintln!(
        "  --local      передача данных на том же ПК; \
storage запускается на той же машине, \
порт {} подставляется автоматически",
        DEFAULT_STORAGE_INGEST_PORT
    );
    eprintln!(
        "  --net <IPv4> передача по сети; storage \
запускается на машине с указанным IP, \
порт {} подставляется автоматически",
        DEFAULT_STORAGE_INGEST_PORT
    );
}

fn parse_target() -> Result<SocketAddr> {
    let mut it = args().skip(1);
    let Some(arg) = it.next() else {
        print_help();
        return Err(anyhow!("не указана цель"));
    };
    match arg.as_str() {
        "--help" | "-h" => {
            print_help();
            exit(0);
        }
        "--local" => {
            if it.next().is_some() {
                print_help();
                return Err(anyhow!("лишние аргументы"));
            }
            Ok(SocketAddr::new(
                "127.0.0.1".parse().unwrap(),
                DEFAULT_STORAGE_INGEST_PORT,
            ))
        }
        "--net" => {
            let Some(ip_s) = it.next() else {
                print_help();
                return Err(anyhow!("не указан IPv4"));
            };
            if it.next().is_some() {
                print_help();
                return Err(anyhow!("лишние аргументы"));
            }
            let ip: IpAddr = ip_s.parse().map_err(|_| {
                print_help();
                anyhow!("невалидный IPv4: {ip_s}")
            })?;
            let IpAddr::V4(v4) = ip else {
                print_help();
                return Err(anyhow!("ожидается IPv4, получено: {ip_s}"));
            };
            Ok(SocketAddr::new(IpAddr::V4(v4), DEFAULT_STORAGE_INGEST_PORT))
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
    let storage_addr = parse_target()?;
    let base_dir = current_dir()?;
    ensure_capture_materials(&base_dir)?;
    log::info!(
        "Модуль запущен: collector. {}",
        cert_system_reminder()
    );
    let cert_dir = base_dir.join(CERT_DIR);
    let cert_pem = read_to_string(cert_dir.join(CAPTURE_CERT_FILE))?;
    let key_pem = read_to_string(cert_dir.join(CAPTURE_KEY_FILE))?;
    let ca_pem = read_to_string(cert_dir.join(CA_CERT_FILE))
        .context("read ca.crt for storage connection")?;

    let bind: SocketAddr = DEFAULT_COLLECTOR_BIND
        .parse()
        .context("parse default collector bind")?;

    let storage = StorageSender::connect(
        storage_addr,
        &ca_pem,
        Arc::new(AtomicU64::new(0)),
    )
    .await?;
    server::run(bind, &cert_pem, &key_pem, storage, None).await
}
