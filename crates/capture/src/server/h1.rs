use detector_common::H2Header;
use std::str::from_utf8;

pub(crate) fn parse_h1_headers(data: &[u8]) -> Option<Vec<H2Header>> {
    let header_end = find_header_end(data)?;
    let head = &data[..header_end];
    let head_str = from_utf8(head).ok()?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let mut headers = Vec::new();
    headers.push(H2Header {
        name: ":method".to_string(),
        value: method,
    });
    headers.push(H2Header {
        name: ":path".to_string(),
        value: path,
    });
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "host" {
                if !headers.iter().any(|h| h.name == ":authority") {
                    headers.push(H2Header {
                        name: ":authority".to_string(),
                        value: val.clone(),
                    });
                }
            }
            headers.push(H2Header {
                name: key,
                value: val,
            });
        }
    }
    Some(headers)
}

pub(crate) fn parse_h1_body(data: &[u8]) -> Option<Vec<u8>> {
    let header_end = find_header_end(data)?;
    let body_start = header_end + 4;
    if body_start > data.len() {
        return None;
    }
    let head = from_utf8(&data[..header_end]).ok()?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "content-length" {
                content_length = val.parse().ok();
            } else if kl == "transfer-encoding" {
                chunked = val.to_ascii_lowercase().contains("chunked");
            }
        }
    }
    if chunked {
        return parse_chunked(data, body_start);
    }
    if let Some(len) = content_length {
        if body_start + len > data.len() {
            return None;
        }
        return Some(data[body_start..body_start + len].to_vec());
    }
    Some(data[body_start..].to_vec())
}

pub(crate) fn split_h1_requests(
    mut buf: &[u8],
) -> (Vec<(Vec<H2Header>, Vec<u8>)>, Vec<u8>) {
    let mut out = Vec::new();
    loop {
        if find_header_end(buf).is_none() {
            break;
        }
        let Some(consumed) = request_consumed(buf) else {
            break;
        };
        let req = &buf[..consumed];
        let headers = parse_h1_headers(req).unwrap_or_default();
        let body = parse_h1_body(req).unwrap_or_default();
        out.push((headers, body));
        buf = &buf[consumed..];
        if buf.is_empty() {
            break;
        }
    }
    (out, buf.to_vec())
}

fn request_consumed(buf: &[u8]) -> Option<usize> {
    let header_end = find_header_end(buf)?;
    let body_start = header_end + 4;
    let head = from_utf8(&buf[..header_end]).ok()?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in head.split("\r\n").skip(1) {
        let (k, v) = line.split_once(':')?;
        let kl = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if kl == "content-length" {
            content_length = val.parse().ok();
        } else if kl == "transfer-encoding" {
            chunked = val.to_ascii_lowercase().contains("chunked");
        }
    }
    if chunked {
        return chunked_consumed(buf, body_start);
    }
    match content_length {
        Some(len) => {
            if body_start + len > buf.len() {
                None
            } else {
                Some(body_start + len)
            }
        }
        None => Some(body_start),
    }
}

fn chunked_consumed(buf: &[u8], body_start: usize) -> Option<usize> {
    let mut pos = body_start;
    loop {
        let line_end = find_crlf(buf, pos)?;
        let line = from_utf8(&buf[pos..line_end]).ok()?;
        let size_str = line.split(';').next()?.trim();
        let size = usize::from_str_radix(size_str, 16).ok()?;
        pos = line_end + 2;
        if size == 0 {
            loop {
                let le = find_crlf(buf, pos)?;
                if le == pos {
                    return Some(pos + 2);
                }
                pos = le + 2;
            }
        }
        if pos + size + 2 > buf.len() {
            return None;
        }
        pos += size + 2;
    }
}

fn parse_chunked(buf: &[u8], body_start: usize) -> Option<Vec<u8>> {
    let mut pos = body_start;
    let mut out = Vec::new();
    loop {
        let line_end = find_crlf(buf, pos)?;
        let line = from_utf8(&buf[pos..line_end]).ok()?;
        let size_str = line.split(';').next()?.trim();
        let size = usize::from_str_radix(size_str, 16).ok()?;
        pos = line_end + 2;
        if size == 0 {
            return Some(out);
        }
        if pos + size + 2 > buf.len() {
            return None;
        }
        out.extend_from_slice(&buf[pos..pos + size]);
        pos += size + 2;
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8], from: usize) -> Option<usize> {
    if from >= buf.len() {
        return None;
    }
    buf[from..]
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|p| from + p)
}
