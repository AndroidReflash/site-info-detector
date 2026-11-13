use super::wire::{
    DecodeError, FlowId, FlowMeta, Reader, TransportProto, encode_bytes,
    encode_endpoint, encode_ip, encode_u8, encode_u16, encode_u32, encode_u64,
};
use detector_constants::proto::{
    CTR_KIND_FLOW_CLOSE, CTR_KIND_FLOW_DATA, CTR_KIND_STORAGE_HTTP_ADDR,
    RTC_KIND_FLOW_CLOSE, RTC_KIND_FLOW_DATA, RTC_KIND_FLOW_OPEN,
    RTC_KIND_HELLO, RTC_KIND_RAW_PACKET,
};
use std::net::IpAddr;

#[derive(Clone, Debug)]
pub enum RelayToCapture {
    FlowOpen { session_id: u64, meta: FlowMeta },
    FlowData { id: FlowId, data: Vec<u8> },
    FlowClose { id: FlowId },
    RawPacket(Vec<u8>),
    Hello { session_id: u64, device: String },
}

#[derive(Clone, Debug)]
pub enum CaptureToRelay {
    FlowData {
        id: FlowId,
        data: Vec<u8>,
    },
    FlowClose {
        id: FlowId,
    },
    /// Storage HTTP endpoints to exclude from capture.
    ///
    /// Carries every non-loopback local IPv4 of `storage`
    /// plus its HTTP port, not just one address. `relay`
    /// excludes all `(ip, port)` pairs from TUN/relay to
    /// avoid feeding its own storage traffic back in. A
    /// single "first" IP can be unreachable from `relay`
    /// (multi-homed `storage`, different subnets); sending
    /// all avoids picking the wrong one. Not covered:
    /// NAT/public IP not present on any `storage`
    /// interface.
    StorageHttpAddr {
        ips: Vec<IpAddr>,
        port: u16,
    },
}

impl RelayToCapture {
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        match self {
            Self::FlowOpen { session_id, meta } => {
                encode_u8(&mut buf, RTC_KIND_FLOW_OPEN);
                encode_u64(&mut buf, *session_id);
                encode_u64(&mut buf, meta.id.0);
                encode_u8(&mut buf, meta.proto as u8);
                encode_endpoint(&mut buf, &meta.src);
                encode_endpoint(&mut buf, &meta.dst);
            }
            Self::FlowData { id, data } => {
                encode_u8(&mut buf, RTC_KIND_FLOW_DATA);
                encode_u64(&mut buf, id.0);
                encode_bytes(&mut buf, data);
            }
            Self::FlowClose { id } => {
                encode_u8(&mut buf, RTC_KIND_FLOW_CLOSE);
                encode_u64(&mut buf, id.0);
            }
            Self::RawPacket(p) => {
                encode_u8(&mut buf, RTC_KIND_RAW_PACKET);
                encode_bytes(&mut buf, p);
            }
            Self::Hello { session_id, device } => {
                encode_u8(&mut buf, RTC_KIND_HELLO);
                encode_u64(&mut buf, *session_id);
                encode_bytes(&mut buf, device.as_bytes());
            }
        }
        buf
    }
    pub fn decode(buf: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(buf);
        Ok(match r.u8()? {
            RTC_KIND_FLOW_OPEN => Self::FlowOpen {
                session_id: r.u64()?,
                meta: FlowMeta {
                    id: FlowId(r.u64()?),
                    proto: TransportProto::from_u8(r.u8()?)
                        .ok_or(DecodeError::Invalid("proto"))?,
                    src: r.endpoint()?,
                    dst: r.endpoint()?,
                },
            },
            RTC_KIND_FLOW_DATA => Self::FlowData {
                id: FlowId(r.u64()?),
                data: r.bytes()?,
            },
            RTC_KIND_FLOW_CLOSE => Self::FlowClose {
                id: FlowId(r.u64()?),
            },
            RTC_KIND_RAW_PACKET => Self::RawPacket(r.bytes()?),
            RTC_KIND_HELLO => {
                let session_id = r.u64()?;
                let b = r.bytes()?;
                Self::Hello {
                    session_id,
                    device: String::from_utf8(b)
                        .map_err(|_| DecodeError::Invalid("utf8"))?,
                }
            }
            _ => return Err(DecodeError::Invalid("kind")),
        })
    }
}

impl CaptureToRelay {
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        match self {
            Self::FlowData { id, data } => {
                encode_u8(&mut buf, CTR_KIND_FLOW_DATA);
                encode_u64(&mut buf, id.0);
                encode_bytes(&mut buf, data);
            }
            Self::FlowClose { id } => {
                encode_u8(&mut buf, CTR_KIND_FLOW_CLOSE);
                encode_u64(&mut buf, id.0);
            }
            Self::StorageHttpAddr { ips, port } => {
                encode_u8(&mut buf, CTR_KIND_STORAGE_HTTP_ADDR);
                encode_u32(&mut buf, ips.len() as u32);
                for ip in ips {
                    encode_ip(&mut buf, *ip);
                }
                encode_u16(&mut buf, *port);
            }
        }
        buf
    }
    pub fn decode(buf: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(buf);
        Ok(match r.u8()? {
            CTR_KIND_FLOW_DATA => {
                let id = FlowId(r.u64()?);
                let data = r.bytes()?;
                Self::FlowData { id, data }
            }
            CTR_KIND_FLOW_CLOSE => {
                let id = FlowId(r.u64()?);
                Self::FlowClose { id }
            }
            CTR_KIND_STORAGE_HTTP_ADDR => {
                let n = r.u32()? as usize;
                let mut ips = Vec::new();
                for _ in 0..n {
                    ips.push(r.ip()?);
                }
                Self::StorageHttpAddr {
                    ips,
                    port: r.u16()?,
                }
            }
            _ => return Err(DecodeError::Invalid("kind")),
        })
    }
}
