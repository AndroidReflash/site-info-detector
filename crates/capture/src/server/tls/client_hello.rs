use std::cmp::min;
use std::str::from_utf8;
use tokio::sync::mpsc;

use super::hello_const::{
    ALPN_LIST_LEN_SIZE, CLIENT_HELLO_MIN_LEN, SNI_HOST_NAME_TYPE,
    SNI_LIST_LEN_SIZE, SNI_NAME_HEADER_LEN, TLS_CIPHER_SUITES_LEN_SIZE,
    TLS_CLIENT_RANDOM_LEN, TLS_CLIENT_VERSION_LEN, TLS_COMPRESSION_LEN_SIZE,
    TLS_EXT_ALPN, TLS_EXT_SNI, TLS_EXTENSION_HEADER_LEN,
    TLS_EXTENSIONS_LEN_SIZE, TLS_HANDSHAKE_CLIENT_HELLO,
    TLS_HANDSHAKE_LEN_SIZE, TLS_RECORD_HANDSHAKE, TLS_RECORD_HEADER_LEN,
    TLS_RECORD_LEN_OFFSET, TLS_RECORD_LEN_SIZE, TLS_RECORD_VERSION_MAJOR,
    TLS_SESSION_ID_LEN_SIZE,
};

pub(crate) fn is_tls_client_hello(data: &[u8]) -> bool {
    data.len() >= TLS_RECORD_HEADER_LEN + 1
        && data[0] == TLS_RECORD_HANDSHAKE
        && data[1] == TLS_RECORD_VERSION_MAJOR
        && data[TLS_RECORD_HEADER_LEN] == TLS_HANDSHAKE_CLIENT_HELLO
}

pub(crate) async fn read_client_prefix(
    rx: &mut mpsc::Receiver<Vec<u8>>,
) -> Option<Vec<u8>> {
    let mut buf = rx.recv().await?;
    while buf.len() < TLS_RECORD_HEADER_LEN {
        match rx.recv().await {
            Some(data) => buf.extend_from_slice(&data),
            None => return Some(buf),
        }
    }
    if !is_tls_client_hello(&buf) {
        return Some(buf);
    }
    let rec_len = u16::from_be_bytes([
        buf[TLS_RECORD_LEN_OFFSET],
        buf[TLS_RECORD_LEN_OFFSET + 1],
    ]) as usize;
    let need = TLS_RECORD_HEADER_LEN + rec_len;
    while buf.len() < need {
        match rx.recv().await {
            Some(data) => buf.extend_from_slice(&data),
            None => break,
        }
    }
    Some(buf)
}

fn parse_client_hello_extensions(data: &[u8]) -> Option<(usize, usize)> {
    if data.len() < CLIENT_HELLO_MIN_LEN
        || data[0] != TLS_RECORD_HANDSHAKE
        || data[TLS_RECORD_HEADER_LEN] != TLS_HANDSHAKE_CLIENT_HELLO
    {
        return None;
    }
    let mut pos = TLS_RECORD_HEADER_LEN
        + TLS_HANDSHAKE_LEN_SIZE
        + TLS_CLIENT_VERSION_LEN
        + TLS_CLIENT_RANDOM_LEN;
    if pos + TLS_SESSION_ID_LEN_SIZE > data.len() {
        return None;
    }
    let sid_len = data[pos] as usize;
    pos += TLS_SESSION_ID_LEN_SIZE + sid_len;
    if pos + TLS_CIPHER_SUITES_LEN_SIZE > data.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += TLS_CIPHER_SUITES_LEN_SIZE + cs_len;
    if pos + TLS_COMPRESSION_LEN_SIZE > data.len() {
        return None;
    }
    let cm_len = data[pos] as usize;
    pos += TLS_COMPRESSION_LEN_SIZE + cm_len;
    if pos + TLS_EXTENSIONS_LEN_SIZE > data.len() {
        return None;
    }
    let ext_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += TLS_EXTENSIONS_LEN_SIZE;
    let end = min(pos + ext_len, data.len());
    Some((pos, end))
}

pub(crate) fn extract_sni(data: &[u8]) -> Option<String> {
    let (mut pos, end) = parse_client_hello_extensions(data)?;
    while pos + TLS_EXTENSION_HEADER_LEN <= end {
        let etype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let elen = u16::from_be_bytes([
            data[pos + TLS_RECORD_LEN_SIZE],
            data[pos + TLS_RECORD_LEN_SIZE + 1],
        ]) as usize;
        pos += TLS_EXTENSION_HEADER_LEN;
        if pos + elen > end {
            break;
        }
        if etype == TLS_EXT_SNI && elen >= SNI_LIST_LEN_SIZE {
            let nl = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            if nl >= SNI_NAME_HEADER_LEN && pos + SNI_LIST_LEN_SIZE + nl <= end
            {
                let ntype = data[pos + SNI_LIST_LEN_SIZE];
                let hlen = u16::from_be_bytes([
                    data[pos + SNI_LIST_LEN_SIZE + 1],
                    data[pos + SNI_LIST_LEN_SIZE + 2],
                ]) as usize;
                let name_start = pos + SNI_LIST_LEN_SIZE + SNI_NAME_HEADER_LEN;
                let name_end = name_start + hlen;
                if ntype == SNI_HOST_NAME_TYPE
                    && name_end <= pos + SNI_LIST_LEN_SIZE + nl
                {
                    if let Ok(name) = from_utf8(&data[name_start..name_end]) {
                        return Some(name.to_string());
                    }
                }
            }
        }
        pos += elen;
    }
    None
}

pub(crate) fn extract_alpns(data: &[u8]) -> Vec<Vec<u8>> {
    let Some((mut pos, end)) = parse_client_hello_extensions(data) else {
        return Vec::new();
    };
    while pos + TLS_EXTENSION_HEADER_LEN <= end {
        let etype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let elen = u16::from_be_bytes([
            data[pos + TLS_RECORD_LEN_SIZE],
            data[pos + TLS_RECORD_LEN_SIZE + 1],
        ]) as usize;
        pos += TLS_EXTENSION_HEADER_LEN;
        if pos + elen > end {
            break;
        }
        if etype == TLS_EXT_ALPN && elen >= ALPN_LIST_LEN_SIZE {
            let list_len =
                u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            let mut p = pos + ALPN_LIST_LEN_SIZE;
            let list_end = min(pos + ALPN_LIST_LEN_SIZE + list_len, pos + elen);
            let mut out = Vec::new();
            while p < list_end {
                let l = data[p] as usize;
                p += 1;
                if p + l > list_end {
                    break;
                }
                out.push(data[p..p + l].to_vec());
                p += l;
            }
            return out;
        }
        pos += elen;
    }
    Vec::new()
}
