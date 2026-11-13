use super::wire::{
    DecodeError, Reader, encode_bytes, encode_ip, encode_u8, encode_u16,
    encode_u32, encode_u64,
};
use detector_constants::proto::{
    CTS_KIND_RECORD, STC_KIND_ACK, STC_KIND_STORAGE_HTTP_ADDR,
};
use std::net::IpAddr;

#[derive(Clone, Debug)]
pub enum CollectorToStorage {
    Record {
        session_id: u64,
        record_json: Vec<u8>,
        raw: Vec<u8>,
    },
}

#[derive(Clone, Debug)]
pub enum StorageToCollector {
    Ack {
        session_id: u64,
        record_id: String,
    },
    /// All non-loopback local IPv4 of `storage` + HTTP
    /// port. `collector` forwards all to `capture`, then
    /// `relay`, which excludes every `(ip, port)` so
    /// `storage` viewing is not captured (loop). Sending
    /// all avoids picking a `storage` IP unreachable
    /// from `relay`; NAT/public IP not on a `storage`
    /// interface is not included.
    StorageHttpAddr {
        ips: Vec<IpAddr>,
        port: u16,
    },
}

impl CollectorToStorage {
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        match self {
            Self::Record {
                session_id,
                record_json,
                raw,
            } => {
                encode_u8(&mut buf, CTS_KIND_RECORD);
                encode_u64(&mut buf, *session_id);
                encode_bytes(&mut buf, record_json);
                encode_bytes(&mut buf, raw);
            }
        }
        buf
    }
    pub fn decode(buf: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(buf);
        Ok(match r.u8()? {
            CTS_KIND_RECORD => Self::Record {
                session_id: r.u64()?,
                record_json: r.bytes()?,
                raw: r.bytes()?,
            },
            _ => return Err(DecodeError::Invalid("kind")),
        })
    }
}

impl StorageToCollector {
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        match self {
            Self::Ack {
                session_id,
                record_id,
            } => {
                encode_u8(&mut buf, STC_KIND_ACK);
                encode_u64(&mut buf, *session_id);
                encode_bytes(&mut buf, record_id.as_bytes());
            }
            Self::StorageHttpAddr { ips, port } => {
                encode_u8(&mut buf, STC_KIND_STORAGE_HTTP_ADDR);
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
            STC_KIND_ACK => {
                let session_id = r.u64()?;
                let b = r.bytes()?;
                Self::Ack {
                    session_id,
                    record_id: String::from_utf8(b)
                        .map_err(|_| DecodeError::Invalid("utf8"))?,
                }
            }
            STC_KIND_STORAGE_HTTP_ADDR => {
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
