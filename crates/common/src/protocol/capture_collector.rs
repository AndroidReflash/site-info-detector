use super::wire::{
    DecodeError, FlowId, FlowMeta, H2Header, Reader, TransportProto,
    decode_bool, decode_h2_headers, decode_opt_string, encode_bool,
    encode_bytes, encode_endpoint, encode_h2_headers, encode_ip,
    encode_opt_string, encode_u8, encode_u16, encode_u32, encode_u64,
};
use detector_constants::proto::{
    CTC_KIND_FLOW_CLOSE, CTC_KIND_FLOW_OPEN, CTC_KIND_H2_DATA,
    CTC_KIND_H2_HEADERS, CTC_KIND_STORAGE_HTTP_ADDR, CTC2_KIND_FLOW_CLOSE,
    CTC2_KIND_FLOW_DATA, CTC2_KIND_STORAGE_HTTP_ADDR,
};
use std::net::IpAddr;

#[derive(Clone, Debug)]
pub enum CaptureToCollector {
    FlowOpen {
        session_id: u64,
        meta: FlowMeta,
        ts_ms: u64,
        sni: Option<String>,
        alpn: Option<String>,
        device: Option<String>,
    },
    H2Headers {
        session_id: u64,
        id: FlowId,
        ts_ms: u64,
        stream_id: u32,
        end_stream: bool,
        headers: Vec<H2Header>,
    },
    H2Data {
        session_id: u64,
        id: FlowId,
        ts_ms: u64,
        stream_id: u32,
        end_stream: bool,
        data: Vec<u8>,
    },
    FlowClose {
        session_id: u64,
        id: FlowId,
        ts_ms: u64,
    },
    StorageHttpAddr {
        ip: IpAddr,
        port: u16,
    },
}

#[derive(Clone, Debug)]
pub enum CollectorToCapture {
    FlowData {
        session_id: u64,
        id: FlowId,
        data: Vec<u8>,
    },
    FlowClose {
        session_id: u64,
        id: FlowId,
    },
    /// Storage HTTP endpoints for `relay` to exclude.
    ///
    /// All non-loopback local IPv4 of `storage` + HTTP
    /// port; `collector` forwards what `storage` sent.
    /// `capture` relays it to `relay`, which excludes
    /// every `(ip, port)`. See `CaptureToRelay::
    /// StorageHttpAddr`.
    StorageHttpAddr {
        ips: Vec<IpAddr>,
        port: u16,
    },
}

impl CaptureToCollector {
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        match self {
            Self::FlowOpen {
                session_id,
                meta,
                ts_ms,
                sni,
                alpn,
                device,
            } => {
                encode_u8(&mut buf, CTC_KIND_FLOW_OPEN);
                encode_u64(&mut buf, *session_id);
                encode_u64(&mut buf, meta.id.0);
                encode_u8(&mut buf, meta.proto as u8);
                encode_endpoint(&mut buf, &meta.src);
                encode_endpoint(&mut buf, &meta.dst);
                encode_u64(&mut buf, *ts_ms);
                encode_opt_string(&mut buf, sni);
                encode_opt_string(&mut buf, alpn);
                encode_opt_string(&mut buf, device);
            }
            Self::H2Headers {
                session_id,
                id,
                ts_ms,
                stream_id,
                end_stream,
                headers,
            } => {
                encode_u8(&mut buf, CTC_KIND_H2_HEADERS);
                encode_u64(&mut buf, *session_id);
                encode_u64(&mut buf, id.0);
                encode_u64(&mut buf, *ts_ms);
                encode_u32(&mut buf, *stream_id);
                encode_bool(&mut buf, *end_stream);
                encode_h2_headers(&mut buf, headers);
            }
            Self::H2Data {
                session_id,
                id,
                ts_ms,
                stream_id,
                end_stream,
                data,
            } => {
                encode_u8(&mut buf, CTC_KIND_H2_DATA);
                encode_u64(&mut buf, *session_id);
                encode_u64(&mut buf, id.0);
                encode_u64(&mut buf, *ts_ms);
                encode_u32(&mut buf, *stream_id);
                encode_bool(&mut buf, *end_stream);
                encode_bytes(&mut buf, data);
            }
            Self::FlowClose {
                session_id,
                id,
                ts_ms,
            } => {
                encode_u8(&mut buf, CTC_KIND_FLOW_CLOSE);
                encode_u64(&mut buf, *session_id);
                encode_u64(&mut buf, id.0);
                encode_u64(&mut buf, *ts_ms);
            }
            Self::StorageHttpAddr { ip, port } => {
                encode_u8(&mut buf, CTC_KIND_STORAGE_HTTP_ADDR);
                encode_ip(&mut buf, *ip);
                encode_u16(&mut buf, *port);
            }
        }
        buf
    }
    pub fn decode(buf: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(buf);
        Ok(match r.u8()? {
            CTC_KIND_FLOW_OPEN => {
                let session_id = r.u64()?;
                let meta = FlowMeta {
                    id: FlowId(r.u64()?),
                    proto: TransportProto::from_u8(r.u8()?)
                        .ok_or(DecodeError::Invalid("proto"))?,
                    src: r.endpoint()?,
                    dst: r.endpoint()?,
                };
                let ts_ms = r.u64()?;
                let sni = decode_opt_string(&mut r)?;
                let alpn = decode_opt_string(&mut r)?;
                let device = decode_opt_string(&mut r).unwrap_or(None);
                Self::FlowOpen {
                    session_id,
                    meta,
                    ts_ms,
                    sni,
                    alpn,
                    device,
                }
            }
            CTC_KIND_H2_HEADERS => Self::H2Headers {
                session_id: r.u64()?,
                id: FlowId(r.u64()?),
                ts_ms: r.u64()?,
                stream_id: r.u32()?,
                end_stream: decode_bool(&mut r)?,
                headers: decode_h2_headers(&mut r)?,
            },
            CTC_KIND_H2_DATA => Self::H2Data {
                session_id: r.u64()?,
                id: FlowId(r.u64()?),
                ts_ms: r.u64()?,
                stream_id: r.u32()?,
                end_stream: decode_bool(&mut r)?,
                data: r.bytes()?,
            },
            CTC_KIND_FLOW_CLOSE => Self::FlowClose {
                session_id: r.u64()?,
                id: FlowId(r.u64()?),
                ts_ms: r.u64()?,
            },
            CTC_KIND_STORAGE_HTTP_ADDR => Self::StorageHttpAddr {
                ip: r.ip()?,
                port: r.u16()?,
            },
            _ => return Err(DecodeError::Invalid("kind")),
        })
    }
}

impl CollectorToCapture {
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        match self {
            Self::FlowData {
                session_id,
                id,
                data,
            } => {
                encode_u8(&mut buf, CTC2_KIND_FLOW_DATA);
                encode_u64(&mut buf, *session_id);
                encode_u64(&mut buf, id.0);
                encode_bytes(&mut buf, data);
            }
            Self::FlowClose { session_id, id } => {
                encode_u8(&mut buf, CTC2_KIND_FLOW_CLOSE);
                encode_u64(&mut buf, *session_id);
                encode_u64(&mut buf, id.0);
            }
            Self::StorageHttpAddr { ips, port } => {
                encode_u8(&mut buf, CTC2_KIND_STORAGE_HTTP_ADDR);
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
            CTC2_KIND_FLOW_DATA => {
                let session_id = r.u64()?;
                let id = FlowId(r.u64()?);
                let data = r.bytes()?;
                Self::FlowData {
                    session_id,
                    id,
                    data,
                }
            }
            CTC2_KIND_FLOW_CLOSE => {
                let session_id = r.u64()?;
                let id = FlowId(r.u64()?);
                Self::FlowClose { session_id, id }
            }
            CTC2_KIND_STORAGE_HTTP_ADDR => {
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
