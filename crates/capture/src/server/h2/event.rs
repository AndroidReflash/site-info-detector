use detector_common::H2Header;

pub(crate) const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

#[derive(Clone)]
pub(crate) enum H2Event {
    Headers {
        stream_id: u32,
        end_stream: bool,
        headers: Vec<H2Header>,
    },
    Data {
        stream_id: u32,
        end_stream: bool,
        data: Vec<u8>,
    },
}

pub(crate) struct PendingHeaders {
    pub stream_id: u32,
    pub end_stream: bool,
    pub block: Vec<u8>,
}
