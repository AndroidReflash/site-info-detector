use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub use detector_constants::proto::{
    TRANSPORT_TCP, TRANSPORT_UDP, WIRE_IP_V4, WIRE_IP_V6, WIRE_OPT_NONE,
    WIRE_OPT_SOME,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransportProto {
    Tcp = TRANSPORT_TCP as isize,
    Udp = TRANSPORT_UDP as isize,
}

impl TransportProto {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            TRANSPORT_TCP => Some(Self::Tcp),
            TRANSPORT_UDP => Some(Self::Udp),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FlowId(pub u64);

#[derive(Clone, Debug)]
pub struct FlowEndpoint {
    pub addr: IpAddr,
    pub port: u16,
}

#[derive(Clone, Debug)]
pub struct FlowMeta {
    pub id: FlowId,
    pub proto: TransportProto,
    pub src: FlowEndpoint,
    pub dst: FlowEndpoint,
}

#[derive(Debug)]
pub enum DecodeError {
    Eof,
    Invalid(&'static str),
}

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if self.pos + n > self.buf.len() {
            return Err(DecodeError::Eof);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub fn bytes(&mut self) -> Result<Vec<u8>, DecodeError> {
        let l = self.u32()? as usize;
        Ok(self.take(l)?.to_vec())
    }
    pub fn ip(&mut self) -> Result<IpAddr, DecodeError> {
        match self.u8()? {
            WIRE_IP_V4 => {
                let b = self.take(4)?;
                Ok(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])))
            }
            WIRE_IP_V6 => {
                let b = self.take(16)?;
                let mut arr = [0u8; 16];
                arr.copy_from_slice(b);
                Ok(IpAddr::V6(Ipv6Addr::from(arr)))
            }
            _ => Err(DecodeError::Invalid("ip ver")),
        }
    }
    pub fn endpoint(&mut self) -> Result<FlowEndpoint, DecodeError> {
        Ok(FlowEndpoint {
            addr: self.ip()?,
            port: self.u16()?,
        })
    }
}

pub(crate) fn encode_u8(buf: &mut Vec<u8>, v: u8) {
    buf.push(v);
}
pub(crate) fn encode_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_be_bytes());
}
pub(crate) fn encode_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}
pub(crate) fn encode_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_be_bytes());
}
pub(crate) fn encode_bytes(buf: &mut Vec<u8>, b: &[u8]) {
    encode_u32(buf, b.len() as u32);
    buf.extend_from_slice(b);
}
pub(crate) fn encode_ip(buf: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            encode_u8(buf, WIRE_IP_V4);
            buf.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            encode_u8(buf, WIRE_IP_V6);
            buf.extend_from_slice(&v6.octets());
        }
    }
}
pub(crate) fn encode_endpoint(buf: &mut Vec<u8>, ep: &FlowEndpoint) {
    encode_ip(buf, ep.addr);
    encode_u16(buf, ep.port);
}
pub(crate) fn encode_opt_string(buf: &mut Vec<u8>, s: &Option<String>) {
    match s {
        Some(v) => {
            encode_u8(buf, WIRE_OPT_SOME);
            encode_bytes(buf, v.as_bytes());
        }
        None => encode_u8(buf, WIRE_OPT_NONE),
    }
}
pub(crate) fn decode_opt_string(
    r: &mut Reader<'_>,
) -> Result<Option<String>, DecodeError> {
    Ok(if r.u8()? == WIRE_OPT_SOME {
        let b = r.bytes()?;
        Some(String::from_utf8(b).map_err(|_| DecodeError::Invalid("utf8"))?)
    } else {
        None
    })
}
pub(crate) fn encode_bool(buf: &mut Vec<u8>, v: bool) {
    encode_u8(buf, if v { WIRE_OPT_SOME } else { WIRE_OPT_NONE });
}
pub(crate) fn decode_bool(r: &mut Reader<'_>) -> Result<bool, DecodeError> {
    Ok(r.u8()? != WIRE_OPT_NONE)
}

#[derive(Clone, Debug)]
pub struct H2Header {
    pub name: String,
    pub value: String,
}

pub(crate) fn encode_h2_headers(buf: &mut Vec<u8>, headers: &[H2Header]) {
    encode_u32(buf, headers.len() as u32);
    for h in headers {
        encode_bytes(buf, h.name.as_bytes());
        encode_bytes(buf, h.value.as_bytes());
    }
}
pub(crate) fn decode_h2_headers(
    r: &mut Reader<'_>,
) -> Result<Vec<H2Header>, DecodeError> {
    let count = r.u32()? as usize;
    let mut headers = Vec::with_capacity(count);
    for _ in 0..count {
        let name = String::from_utf8(r.bytes()?)
            .map_err(|_| DecodeError::Invalid("utf8"))?;
        let value = String::from_utf8(r.bytes()?)
            .map_err(|_| DecodeError::Invalid("utf8"))?;
        headers.push(H2Header { name, value });
    }
    Ok(headers)
}
