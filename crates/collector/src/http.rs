use crate::record::{BodyData, DecodedBody, RequestData};
use brotli::Decompressor;
use flate2::read::{DeflateDecoder, GzDecoder};
use serde_json::Value as JsonValue;
use serde_json::from_slice;
use serde_json::to_string_pretty;
use std::io::Read;
use std::str::from_utf8;
use zstd::stream::decode_all as zstd_decode_all;

pub fn decode_body(body: &[u8], content_encoding: Option<&str>) -> BodyData {
    decode_body_with_trailers(body, content_encoding, Vec::new())
}

pub fn decode_body_with_trailers(
    body: &[u8],
    content_encoding: Option<&str>,
    trailers: Vec<(String, String)>,
) -> BodyData {
    let (original_text, original_base64) = bytes_to_strings(body);

    let decoded_bytes = content_encoding.and_then(|enc| {
        let enc_l = enc.to_ascii_lowercase();
        if enc_l.contains("gzip") {
            decompress_gzip(body)
        } else if enc_l.contains("br") {
            decompress_br(body)
        } else if enc_l.contains("zstd") {
            decompress_zstd(body)
        } else if enc_l.contains("deflate") {
            decompress_deflate(body)
        } else {
            None
        }
        .map(|b| (enc.to_string(), b))
    });

    let decoded = if let Some((enc, data)) = decoded_bytes {
        Some(decoded_from_bytes(enc, &data))
    } else {
        from_slice::<JsonValue>(body).ok().map(|json| {
            let pretty = to_string_pretty(&json)
                .unwrap_or_else(|_| String::from_utf8_lossy(body).into_owned());
            let (text, text_base64) = bytes_to_strings(pretty.as_bytes());
            DecodedBody {
                encoding: "identity/json".to_string(),
                text,
                json_pretty: Some(pretty),
                text_base64,
                json: Some(json),
            }
        })
    };

    BodyData {
        original_len: body.len(),
        original_text,
        original_base64,
        decoded,
        content_encoding: content_encoding.map(|s| s.to_string()),
        trailers,
    }
}

fn decoded_from_bytes(encoding: String, data: &[u8]) -> DecodedBody {
    let json = from_slice::<JsonValue>(data).ok();
    let json_pretty = json.as_ref().and_then(|j| to_string_pretty(j).ok());
    let (text, text_base64) = if let Some(ref pretty) = json_pretty {
        (Some(pretty.clone()), None)
    } else {
        bytes_to_strings(data)
    };
    DecodedBody {
        encoding,
        text,
        json_pretty,
        text_base64,
        json,
    }
}

fn bytes_to_strings(bytes: &[u8]) -> (Option<String>, Option<String>) {
    if bytes.is_empty() {
        return (Some(String::new()), None);
    }
    if is_mostly_text(bytes) {
        (Some(String::from_utf8_lossy(bytes).into_owned()), None)
    } else {
        (None, Some(to_base64(bytes)))
    }
}

fn is_mostly_text(bytes: &[u8]) -> bool {
    match from_utf8(bytes) {
        Ok(s) => !s.chars().any(|c| {
            c.is_control()
                && c != '\n'
                && c != '\r'
                && c != '\t'
                && c != '\u{000b}'
                && c != '\u{000c}'
        }),
        Err(_) => false,
    }
}

fn to_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if bytes.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity((bytes.len() + 2) / 3 * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = if chunk.len() > 1 {
            chunk[1] as usize
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            chunk[2] as usize
        } else {
            0
        };
        out.push(TABLE[(b0 >> 2) & 0x3f] as char);
        out.push(TABLE[((b0 & 0x03) << 4 | (b1 >> 4)) & 0x3f] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((b1 & 0x0f) << 2 | (b2 >> 6)) & 0x3f] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[b2 & 0x3f] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn decompress_gzip(data: &[u8]) -> Option<Vec<u8>> {
    let mut dec = GzDecoder::new(data);
    let mut out = Vec::new();
    dec.read_to_end(&mut out).ok()?;
    Some(out)
}

fn decompress_deflate(data: &[u8]) -> Option<Vec<u8>> {
    let mut dec = DeflateDecoder::new(data);
    let mut out = Vec::new();
    dec.read_to_end(&mut out).ok()?;
    Some(out)
}

fn decompress_br(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    Decompressor::new(data, 4096).read_to_end(&mut out).ok()?;
    Some(out)
}

fn decompress_zstd(data: &[u8]) -> Option<Vec<u8>> {
    zstd_decode_all(data).ok()
}

pub fn parse_http1_request(
    buf: &[u8],
    allow_partial_body: bool,
) -> Option<(RequestData, usize)> {
    let header_end = find_header_end(buf)?;
    let head = &buf[..header_end];
    let head_str = from_utf8(head).ok()?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let mut headers = Vec::new();
    let mut host = None;
    let mut cookies = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut content_encoding = None;
    let mut transfer_encoding = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            let kl = key.to_ascii_lowercase();
            if kl == "host" {
                host = Some(val.clone());
            }
            if kl == "cookie" {
                cookies.push(val.clone());
            }
            if kl == "content-length" {
                content_length = val.parse().ok();
            }
            if kl == "content-encoding" {
                content_encoding = Some(val.clone());
            }
            if kl == "transfer-encoding" {
                transfer_encoding = Some(val.clone());
            }
            headers.push((key, val));
        }
    }
    let body_start = header_end + 4;
    let (body_bytes, consumed, trailers) = if transfer_encoding
        .as_ref()
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        parse_chunked(buf, body_start, allow_partial_body)?
    } else {
        let available = buf.len().saturating_sub(body_start);
        match content_length {
            Some(declared) => {
                if !allow_partial_body && available < declared {
                    return None;
                }
                let take = if allow_partial_body {
                    declared.min(available)
                } else {
                    declared
                };
                (
                    buf[body_start..body_start + take].to_vec(),
                    body_start + take,
                    Vec::new(),
                )
            }
            None => {
                if !allow_partial_body {
                    return None;
                }
                (buf[body_start..].to_vec(), buf.len(), Vec::new())
            }
        }
    };

    let raw_url = host
        .as_ref()
        .map(|h| format!("//{}{}", h, path))
        .unwrap_or_else(|| path.clone());
    let (path_only, query_params) = parse_query(&path);
    let path_decoded = pct_decode(&path_only);
    let url_decoded = host
        .as_ref()
        .map(|h| {
            let q = if query_params.is_empty() {
                String::new()
            } else {
                format!(
                    "?{}",
                    query_params
                        .iter()
                        .map(|(k, v)| format!("{}={}", k, v))
                        .collect::<Vec<_>>()
                        .join("&")
                )
            };
            format!("//{}{}{}", h, path_decoded, q)
        })
        .unwrap_or_else(|| {
            let q = if query_params.is_empty() {
                String::new()
            } else {
                format!(
                    "?{}",
                    query_params
                        .iter()
                        .map(|(k, v)| format!("{}={}", k, v))
                        .collect::<Vec<_>>()
                        .join("&")
                )
            };
            format!("{}{}", path_decoded, q)
        });

    let body = if !body_bytes.is_empty() || !trailers.is_empty() {
        Some(decode_body_with_trailers(
            &body_bytes,
            content_encoding.as_deref(),
            trailers,
        ))
    } else {
        None
    };
    Some((
        RequestData {
            method: Some(method),
            url: Some(raw_url),
            url_decoded: Some(url_decoded),
            host,
            path: Some(path),
            path_decoded: Some(path_decoded),
            query_params,
            headers,
            cookies,
            body,
        },
        consumed,
    ))
}

fn parse_chunked(
    buf: &[u8],
    body_start: usize,
    allow_partial: bool,
) -> Option<(Vec<u8>, usize, Vec<(String, String)>)> {
    let mut pos = body_start;
    let mut out = Vec::new();
    loop {
        let line_end = find_crlf(buf, pos)?;
        let line = &buf[pos..line_end];
        let line_str = from_utf8(line).ok()?;
        let size_str = line_str.split(';').next()?.trim();
        let size = usize::from_str_radix(size_str, 16).ok()?;
        pos = line_end + 2;
        if size == 0 {
            let mut trailers = Vec::new();
            loop {
                let le = match find_crlf(buf, pos) {
                    Some(v) => v,
                    None => {
                        return if allow_partial {
                            Some((out, pos.min(buf.len()), trailers))
                        } else {
                            None
                        };
                    }
                };
                if le == pos {
                    pos += 2;
                    break;
                }
                if let Ok(line) = from_utf8(&buf[pos..le]) {
                    if let Some((k, v)) = line.split_once(':') {
                        trailers
                            .push((k.trim().to_string(), v.trim().to_string()));
                    }
                }
                pos = le + 2;
            }
            return Some((out, pos, trailers));
        }
        if buf.len() < pos + size + 2 {
            if allow_partial {
                let take = buf.len().saturating_sub(pos).min(size);
                if take > 0 {
                    out.extend_from_slice(&buf[pos..pos + take]);
                }
                return Some((out, buf.len(), Vec::new()));
            } else {
                return None;
            }
        }
        out.extend_from_slice(&buf[pos..pos + size]);
        pos += size;
        if buf.get(pos..pos + 2) != Some(b"\r\n") {
            if allow_partial {
                return Some((out, pos.min(buf.len()), Vec::new()));
            } else {
                return None;
            }
        }
        pos += 2;
    }
}

fn find_crlf(buf: &[u8], start: usize) -> Option<usize> {
    if start >= buf.len() {
        return None;
    }
    buf[start..]
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|p| start + p)
}

pub(crate) fn parse_query(path: &str) -> (String, Vec<(String, String)>) {
    let (pq, _frag) = path.split_once('#').unwrap_or((path, ""));
    if let Some((p, q)) = pq.split_once('?') {
        let params = q
            .split('&')
            .filter(|s| !s.is_empty())
            .map(|kv| {
                if let Some((k, v)) = kv.split_once('=') {
                    (pct_decode(k), pct_decode(v))
                } else {
                    (pct_decode(kv), String::new())
                }
            })
            .collect();
        (p.to_string(), params)
    } else {
        (pq.to_string(), Vec::new())
    }
}

pub(crate) fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) =
                (from_hex(bytes[i + 1]), from_hex(bytes[i + 2]))
            {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}
