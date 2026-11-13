use super::wire::{DecodeError, Reader, encode_bytes, encode_u8, encode_u64};
use detector_constants::proto::{
    CONTROL_KIND_HEARTBEAT, CONTROL_KIND_HELLO, CONTROL_KIND_SESSION_CLOSE,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlFrame {
    Heartbeat,
    SessionClose { session_id: u64 },
    Hello { session_id: u64, device: String },
}

impl ControlFrame {
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        match self {
            Self::Heartbeat => {
                encode_u8(&mut buf, CONTROL_KIND_HEARTBEAT);
            }
            Self::SessionClose { session_id } => {
                encode_u8(&mut buf, CONTROL_KIND_SESSION_CLOSE);
                encode_u64(&mut buf, *session_id);
            }
            Self::Hello { session_id, device } => {
                encode_u8(&mut buf, CONTROL_KIND_HELLO);
                encode_u64(&mut buf, *session_id);
                encode_bytes(&mut buf, device.as_bytes());
            }
        }
        buf
    }
    pub fn decode(buf: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(buf);
        Ok(match r.u8()? {
            CONTROL_KIND_HEARTBEAT => Self::Heartbeat,
            CONTROL_KIND_SESSION_CLOSE => Self::SessionClose {
                session_id: r.u64()?,
            },
            CONTROL_KIND_HELLO => {
                let session_id = r.u64()?;
                let b = r.bytes()?;
                Self::Hello {
                    session_id,
                    device: String::from_utf8(b)
                        .map_err(|_| DecodeError::Invalid("utf8"))?,
                }
            }
            _ => return Err(DecodeError::Invalid("control kind")),
        })
    }
}
