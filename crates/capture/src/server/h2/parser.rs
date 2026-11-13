use detector_common::H2Header;
use hpack::Decoder;

use super::event::{H2_PREFACE, H2Event, PendingHeaders};

pub(crate) struct Parser {
    decoder: Decoder<'static>,
    buf: Vec<u8>,
    preface_done: bool,
    pub(crate) events: Vec<H2Event>,
    pending: Option<PendingHeaders>,
}

impl Parser {
    pub(crate) fn new() -> Self {
        Self {
            decoder: Decoder::new(),
            buf: Vec::new(),
            preface_done: false,
            events: Vec::new(),
            pending: None,
        }
    }

    pub(crate) fn on_bytes(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
        loop {
            if !self.preface_done {
                if self.buf.len() < H2_PREFACE.len() {
                    return;
                }
                if self.buf.starts_with(H2_PREFACE) {
                    self.buf.drain(..H2_PREFACE.len());
                }
                self.preface_done = true;
            }
            if self.buf.len() < 9 {
                return;
            }
            let len = ((self.buf[0] as usize) << 16)
                | ((self.buf[1] as usize) << 8)
                | self.buf[2] as usize;
            if self.buf.len() < 9 + len {
                return;
            }
            let ftype = self.buf[3];
            let flags = self.buf[4];
            let stream_id = u32::from_be_bytes([
                self.buf[5] & 0x7f,
                self.buf[6],
                self.buf[7],
                self.buf[8],
            ]);
            let payload = self.buf[9..9 + len].to_vec();
            self.buf.drain(..9 + len);
            self.handle_frame(ftype, flags, stream_id, &payload);
        }
    }

    fn handle_frame(
        &mut self,
        ftype: u8,
        flags: u8,
        stream_id: u32,
        payload: &[u8],
    ) {
        match ftype {
            0x00 => self.log_data(flags, stream_id, payload),
            0x01 => self.handle_headers(flags, stream_id, payload),
            0x05 => self.handle_push_promise(flags, stream_id, payload),
            0x09 => self.handle_continuation(flags, stream_id, payload),
            _ => {}
        }
    }

    fn log_data(&mut self, flags: u8, stream_id: u32, payload: &[u8]) {
        let body = if flags & 0x8 != 0 && !payload.is_empty() {
            let pad = payload[0] as usize;
            if pad + 1 <= payload.len() {
                &payload[1..payload.len() - pad]
            } else {
                payload
            }
        } else {
            payload
        };
        if !body.is_empty() {
            self.events.push(H2Event::Data {
                stream_id,
                end_stream: flags & 0x1 != 0,
                data: body.to_vec(),
            });
        } else if flags & 0x1 != 0 {
            self.events.push(H2Event::Data {
                stream_id,
                end_stream: true,
                data: Vec::new(),
            });
        }
    }

    fn handle_headers(&mut self, flags: u8, stream_id: u32, payload: &[u8]) {
        let mut start = 0;
        let mut end = payload.len();
        if flags & 0x8 != 0 {
            if payload.is_empty() {
                return;
            }
            let pad = payload[0] as usize;
            start = 1;
            if pad > end.saturating_sub(start) {
                return;
            }
            end -= pad;
        }
        if flags & 0x20 != 0 {
            start += 5;
        }
        if start > end {
            return;
        }
        let block = &payload[start..end];
        let end_stream = flags & 0x1 != 0;
        if flags & 0x4 != 0 {
            self.decode_headers(stream_id, end_stream, block);
        } else {
            self.pending = Some(PendingHeaders {
                stream_id,
                end_stream,
                block: block.to_vec(),
            });
        }
    }

    fn handle_push_promise(
        &mut self,
        flags: u8,
        stream_id: u32,
        payload: &[u8],
    ) {
        let mut start = 0;
        let mut end = payload.len();
        if flags & 0x8 != 0 {
            if payload.is_empty() {
                return;
            }
            let pad = payload[0] as usize;
            start = 1;
            if pad > end.saturating_sub(start) {
                return;
            }
            end -= pad;
        }
        if start + 4 > end {
            return;
        }
        start += 4;
        if start > end {
            return;
        }
        let block = &payload[start..end];
        if flags & 0x4 != 0 {
            self.decode_headers(stream_id, false, block);
        } else {
            self.pending = Some(PendingHeaders {
                stream_id,
                end_stream: false,
                block: block.to_vec(),
            });
        }
    }

    fn handle_continuation(
        &mut self,
        flags: u8,
        stream_id: u32,
        payload: &[u8],
    ) {
        let pending = match self.pending.take() {
            Some(p) => p,
            None => return,
        };
        if pending.stream_id != stream_id {
            self.pending = Some(pending);
            return;
        }
        let mut pending = pending;
        pending.block.extend_from_slice(payload);
        if flags & 0x4 != 0 {
            self.decode_headers(
                pending.stream_id,
                pending.end_stream,
                &pending.block,
            );
        } else {
            self.pending = Some(pending);
        }
    }

    fn decode_headers(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        block: &[u8],
    ) {
        match self.decoder.decode(block) {
            Ok(headers) => {
                let hdrs = headers
                    .into_iter()
                    .map(|(n, v)| H2Header {
                        name: String::from_utf8_lossy(&n).to_string(),
                        value: String::from_utf8_lossy(&v).to_string(),
                    })
                    .collect();
                self.events.push(H2Event::Headers {
                    stream_id,
                    end_stream,
                    headers: hdrs,
                });
            }
            Err(_e) => {}
        }
    }
}
