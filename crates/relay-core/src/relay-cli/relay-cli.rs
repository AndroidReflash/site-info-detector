use anyhow::{Result, anyhow};
use capture::certs::ensure_capture_materials;
use detector_common::init_log;
#[cfg(target_os = "linux")]
use detector_common::privileged::probe_own_traffic_mark;
use detector_constants::net::{
    CAPTURE_SERVER_NAME, DEFAULT_CAPTURE_RELAY_PORT, cert_system_reminder,
};
use relay_core::tun_relay::{RelayConfig, start};
use std::env::{args, current_dir};
use std::net::{IpAddr, SocketAddr};
use std::process::exit;
use tokio::signal::ctrl_c;

fn print_help() {
    eprintln!("relay --local | --net <IPv4>");
    eprintln!(
        "  --local      передача данных на том же ПК; \
capture запускается на той же машине, \
порт {} подставляется автоматически",
        DEFAULT_CAPTURE_RELAY_PORT
    );
    eprintln!(
        "  --net <IPv4> передача по сети; capture \
запускается на машине с указанным IP, \
порт {} подставляется автоматически",
        DEFAULT_CAPTURE_RELAY_PORT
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
                DEFAULT_CAPTURE_RELAY_PORT,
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
            Ok(SocketAddr::new(IpAddr::V4(v4), DEFAULT_CAPTURE_RELAY_PORT))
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
    let capture_addr = parse_target()?;
    let base_dir = current_dir()?;
    let materials = ensure_capture_materials(&base_dir)?;
    log::info!(
        "Модуль запущен: relay. {}",
        cert_system_reminder()
    );
    let cfg = RelayConfig {
        capture_addr,
        capture_server_name: CAPTURE_SERVER_NAME.to_string(),
        ca_cert_pem: materials.ca_cert_pem,
        tun_fd: None,
        protect: None,
        device: None,
        on_event: Some(std::sync::Arc::new(|msg| {
            eprintln!("{msg}");
        })),
    };
    let handle = match start(cfg).await {
        Ok(h) => h,
        Err(e) => {
            eprintln!("relay start error: {e}");
            exit(1);
        }
    };
    let _ = ctrl_c().await;
    handle.stop();
    Ok(())
}
