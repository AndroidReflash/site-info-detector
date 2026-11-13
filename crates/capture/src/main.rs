use anyhow::{Context, Result, anyhow};
use capture::{certs::ensure_capture_materials, server::run_quic_server};
use detector_common::constants::DEFAULT_CAPTURE_RELAY_BIND;
use detector_common::init_log;
#[cfg(target_os = "linux")]
use detector_common::privileged::probe_own_traffic_mark;
use detector_constants::net::{
    DEFAULT_COLLECTOR_PORT, cert_system_reminder,
};
use std::env::{args, current_dir};
use std::net::{IpAddr, SocketAddr};
use std::process::exit;
use tokio::task::spawn_blocking;

fn print_help() {
    eprintln!("capture --local | --net <IPv4>");
    eprintln!(
        "  --local      передача данных на том же ПК; \
collector запускается на той же машине, \
порт {} подставляется автоматически",
        DEFAULT_COLLECTOR_PORT
    );
    eprintln!(
        "  --net <IPv4> передача по сети; collector \
запускается на машине с указанным IP, \
порт {} подставляется автоматически",
        DEFAULT_COLLECTOR_PORT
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
                DEFAULT_COLLECTOR_PORT,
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
            Ok(SocketAddr::new(IpAddr::V4(v4), DEFAULT_COLLECTOR_PORT))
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
    let collector_addr = parse_target()?;
    let base_dir = current_dir()?;
    let materials = spawn_blocking(move || ensure_capture_materials(&base_dir))
        .await
        .context("cert materials task")??;
    log::info!(
        "Модуль запущен: capture. {}",
        cert_system_reminder()
    );

    let bind: SocketAddr = DEFAULT_CAPTURE_RELAY_BIND
        .parse()
        .context("parse default capture bind")?;

    run_quic_server(bind, &materials, Some(collector_addr), None, None).await
}
