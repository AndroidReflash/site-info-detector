use anyhow::{Context, Result};
use std::io::Error as IoError;
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::task::spawn_blocking;

#[cfg(target_os = "linux")]
use detector_common::OWN_TRAFFIC_MARK;
use detector_constants::net::UNSPECIFIED_IPV4;
#[cfg(target_os = "linux")]
use libc::{SO_MARK, SOL_SOCKET, c_int, c_void, setsockopt, socklen_t};
#[cfg(target_os = "linux")]
use std::mem::size_of;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;

#[cfg(target_os = "linux")]
fn mark_fd(fd: c_int) {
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
        log::warn!("SO_MARK setsockopt failed fd={fd}");
    }
}

pub(crate) async fn mark_socket_connect_tcp(
    addr: SocketAddr,
) -> Result<TcpStream> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    #[cfg(target_os = "linux")]
    {
        let fd = socket.as_raw_fd();
        mark_fd(fd);
    }
    let s = socket.connect(addr).await?;
    Ok(s)
}

pub(crate) async fn mark_socket_udp() -> Result<UdpSocket> {
    let std = spawn_blocking(|| {
        let std = StdUdpSocket::bind((UNSPECIFIED_IPV4, 0))?;
        #[cfg(target_os = "linux")]
        {
            let fd = std.as_raw_fd();
            mark_fd(fd);
        }
        std.set_nonblocking(true)?;
        Ok::<_, IoError>(std)
    })
    .await
    .context("udp socket bind task")??;
    Ok(UdpSocket::from_std(std)?)
}
