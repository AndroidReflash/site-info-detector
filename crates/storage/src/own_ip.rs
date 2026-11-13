#[cfg(not(unix))]
use std::net::Ipv4Addr;

#[cfg(not(unix))]
pub fn own_lan_ipv4s() -> Vec<Ipv4Addr> {
    Vec::new()
}

/// All non-loopback local IPv4 addresses.
///
/// Not just one: `storage` may be reachable from
/// `relay` on any interface, and which one is not known
/// here. Sending every address lets `relay` exclude
/// every `(ip, port)` so own `storage` HTTP/SSE traffic
/// is not fed back into capture (loop). Loopback and
/// `tun*` are skipped. NAT/public IP not on any local
/// interface is not included. Empty if none / not unix.
#[cfg(unix)]
pub use unix::own_lan_ipv4s;

#[cfg(unix)]
mod unix {
    use std::ffi::CStr;
    use std::net::Ipv4Addr;
    use std::ptr::null_mut;

    use libc::{
        AF_INET, IFF_LOOPBACK, freeifaddrs, getifaddrs, ifaddrs, sockaddr_in,
    };

    use crate::consts::TUN_NAME_PREFIX;

    pub fn own_lan_ipv4s() -> Vec<Ipv4Addr> {
        let mut list = null_mut::<ifaddrs>();
        let rc = unsafe { getifaddrs(&mut list) };
        if rc != 0 {
            return Vec::new();
        }
        let mut result = Vec::new();
        let mut cur = list;
        while !cur.is_null() {
            let ifa = unsafe { &*cur };
            if let Some(ip) = iface_ipv4(ifa) {
                result.push(ip);
            }
            cur = ifa.ifa_next;
        }
        unsafe { freeifaddrs(list) };
        result
    }

    fn iface_ipv4(ifa: &ifaddrs) -> Option<Ipv4Addr> {
        if ifa.ifa_flags & IFF_LOOPBACK as u32 != 0 {
            return None;
        }
        if ifa.ifa_addr.is_null() {
            return None;
        }
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_bytes();
        if name.starts_with(TUN_NAME_PREFIX) {
            return None;
        }
        let family = unsafe { (*ifa.ifa_addr).sa_family };
        if family != AF_INET as u16 {
            return None;
        }
        let sin = unsafe { &*(ifa.ifa_addr as *const sockaddr_in) };
        let o = sin.sin_addr.s_addr.to_ne_bytes();
        let ip = Ipv4Addr::new(o[0], o[1], o[2], o[3]);
        if ip.is_loopback() || ip.is_unspecified() {
            return None;
        }
        Some(ip)
    }
}
