use anyhow::{Context, Result, anyhow};
use detector_common::OWN_TRAFFIC_MARK;
use detector_constants::net::TUN_NETWORK;
use std::net::SocketAddr;
use tokio::process::Command;

pub(super) async fn setup_routes(tun_name: &str) -> Result<()> {
    let _ = teardown_routes(tun_name).await;
    run_cmd(
        "ip",
        &[
            "rule",
            "add",
            "fwmark",
            &OWN_TRAFFIC_MARK.to_string(),
            "lookup",
            "main",
            "priority",
            "100",
        ],
    )
    .await?;
    run_cmd(
        "ip",
        &["route", "add", "default", "dev", tun_name, "table", "100"],
    )
    .await?;
    run_cmd("ip", &["rule", "add", "lookup", "100", "priority", "200"]).await?;
    let _ = run_cmd(
        "ip",
        &[
            "route",
            "add",
            TUN_NETWORK,
            "dev",
            tun_name,
            "table",
            "main",
        ],
    )
    .await;
    Ok(())
}

pub(super) async fn teardown_routes(_tun_name: &str) -> Result<()> {
    let _ = run_cmd("ip", &["rule", "del", "lookup", "100", "priority", "200"])
        .await;
    let _ = run_cmd(
        "ip",
        &[
            "rule",
            "del",
            "fwmark",
            &OWN_TRAFFIC_MARK.to_string(),
            "lookup",
            "main",
            "priority",
            "100",
        ],
    )
    .await;
    let _ = run_cmd("ip", &["route", "flush", "table", "100"]).await;
    Ok(())
}

/// Route `addr` to `main`, skipping TUN.
///
/// `addr` is one storage HTTP endpoint `(ip, port)`.
/// relay adds this for every `(ip, port)` `storage`
/// reports so own `storage`/SSE traffic is not
/// re-captured (loop); `dport` here, reverse handled
/// by `SO_MARK`/`fwmark`, `local`, `src==bypass`.
pub(super) async fn add_storage_http_bypass(addr: SocketAddr) -> Result<()> {
    let ip = addr.ip().to_string();
    let port = addr.port().to_string();
    let _ = run_cmd(
        "ip",
        &[
            "rule", "del", "to", &ip, "ipproto", "tcp", "dport", &port,
            "lookup", "main", "priority", "90",
        ],
    )
    .await;
    run_cmd(
        "ip",
        &[
            "rule", "add", "to", &ip, "ipproto", "tcp", "dport", &port,
            "lookup", "main", "priority", "90",
        ],
    )
    .await
}

pub(super) async fn del_storage_http_bypass(addr: SocketAddr) -> Result<()> {
    let ip = addr.ip().to_string();
    let port = addr.port().to_string();
    let _ = run_cmd(
        "ip",
        &[
            "rule", "del", "to", &ip, "ipproto", "tcp", "dport", &port,
            "lookup", "main", "priority", "90",
        ],
    )
    .await;
    Ok(())
}

async fn run_cmd(cmd: &str, args: &[&str]) -> Result<()> {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .await
        .with_context(|| format!("run {cmd} {:?}", args))?;
    if !out.status.success() {
        return Err(anyhow!(
            "{cmd} {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}
