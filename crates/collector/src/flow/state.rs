use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use detector_common::constants::{
    DEFAULT_CAPTURE_LOCAL_ADDR, DEFAULT_CAPTURE_RELAY_PORT,
    DEFAULT_COLLECTOR_ADDR, DEFAULT_COLLECTOR_BIND, DEFAULT_COLLECTOR_PORT,
    DEFAULT_STORAGE_HTTP_PORT, DEFAULT_STORAGE_INGEST_PORT,
};
use detector_common::{FlowMeta, H2Header};
use detector_constants::storage::{
    CIVIL_DAYS_OFFSET_TO_UNIX, CIVIL_DAY_ADJUST,
    CIVIL_DOE_DIV_1460, CIVIL_DOE_DIV_146096, CIVIL_DOE_DIV_36524,
    CIVIL_ERA_DAYS_146097, CIVIL_ERA_DIV, CIVIL_MONTH_ADJ_THRESHOLD,
    CIVIL_MONTH_LEAP_THRESHOLD, CIVIL_MONTH_SHIFT_JAN,
    CIVIL_MONTH_SHIFT_MAR, CIVIL_MP_DIV, CIVIL_MP_NUM_A,
    CIVIL_MP_NUM_B, CIVIL_YEAR_ADJ_IF_LE_FEB, CIVIL_YOE_DIV_100,
    CIVIL_YOE_DIV_365, CIVIL_YOE_DIV_4, MILLIS_PER_SECOND,
    SECS_PER_DAY, SECS_PER_HOUR, SECS_PER_MIN, UTC_TIME_FIELD_WIDTH,
    UTC_TIME_MILLIS_WIDTH, UTC_TIME_YEAR_WIDTH,
};

use crate::http::{decode_body_with_trailers, parse_query, pct_decode};
use crate::record::{Record, RequestData};
use crate::storage::StorageSender;

static RECORD_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FlowKey {
    session_id: u64,
    flow_id: u64,
}

#[derive(Clone)]
struct FlowInfo {
    meta: FlowMeta,
    ts_ms: u64,
    sni: Option<String>,
    alpn: Option<String>,
    device: Option<String>,
}

struct Inner {
    flows: HashMap<FlowKey, FlowInfo>,
    ignored: HashSet<FlowKey>,
}

pub(crate) struct State {
    inner: Mutex<Inner>,
    storage: StorageSender,
}

impl State {
    pub(crate) fn new(storage: StorageSender) -> Self {
        Self {
            inner: Mutex::new(Inner {
                flows: HashMap::new(),
                ignored: HashSet::new(),
            }),
            storage,
        }
    }

    pub(crate) fn clear_session(&self, session_id: u64) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.flows.retain(|k, _| k.session_id != session_id);
        g.ignored.retain(|k| k.session_id != session_id);
    }

    pub(crate) fn on_open(
        &self,
        session_id: u64,
        meta: FlowMeta,
        ts_ms: u64,
        sni: Option<String>,
        alpn: Option<String>,
        device: Option<String>,
    ) {
        let key = FlowKey {
            session_id,
            flow_id: meta.id.0,
        };
        if is_service_flow(&meta) {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.ignored.insert(key);
            g.flows.remove(&key);
            return;
        }
        let info = FlowInfo {
            meta: meta.clone(),
            ts_ms,
            sni: sni.clone(),
            alpn: alpn.clone(),
            device: device.clone(),
        };
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.ignored.contains(&key) {
                return;
            }
            g.flows.insert(key, info.clone());
        }
        let rec = make_record(&info, "open", ts_ms, 0, None, Vec::new());
        self.storage.send(rec, Vec::new());
    }

    pub(crate) fn on_headers(
        &self,
        session_id: u64,
        flow_id: u64,
        _stream_id: u32,
        _end_stream: bool,
        headers: Vec<H2Header>,
    ) {
        let Some(info) = self.get_info(session_id, flow_id) else {
            return;
        };
        let pairs: Vec<(String, String)> =
            headers.into_iter().map(|h| (h.name, h.value)).collect();
        let req = build_request_from_headers(&pairs, &info.sni);
        let raw = build_http1_raw(&req, &[]);
        let rec = make_record(
            &info,
            "headers",
            info.ts_ms,
            raw.len(),
            Some(req),
            raw.clone(),
        );
        self.storage.send(rec, raw);
    }

    pub(crate) fn on_data(
        &self,
        session_id: u64,
        flow_id: u64,
        _stream_id: u32,
        _end_stream: bool,
        data: Vec<u8>,
    ) {
        let Some(info) = self.get_info(session_id, flow_id) else {
            return;
        };
        let content_encoding = None;
        let body = if !data.is_empty() {
            Some(decode_body_with_trailers(
                &data,
                content_encoding,
                Vec::new(),
            ))
        } else {
            None
        };
        let req = RequestData {
            body,
            ..Default::default()
        };
        let rec = make_record(
            &info,
            "data",
            info.ts_ms,
            data.len(),
            Some(req),
            data.clone(),
        );
        self.storage.send(rec, data);
    }

    pub(crate) fn on_close(&self, session_id: u64, flow_id: u64) {
        let key = FlowKey {
            session_id,
            flow_id,
        };
        let info = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.ignored.remove(&key) {
                return;
            }
            g.flows.remove(&key)
        };
        let Some(info) = info else {
            return;
        };
        let rec = make_record(&info, "close", info.ts_ms, 0, None, Vec::new());
        self.storage.send(rec, Vec::new());
    }

    fn get_info(&self, session_id: u64, flow_id: u64) -> Option<FlowInfo> {
        let key = FlowKey {
            session_id,
            flow_id,
        };
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.ignored.contains(&key) {
            return None;
        }
        g.flows.get(&key).cloned()
    }
}

/// Service flow not recorded: chain-internal ports
/// 44330/44331/44332 and storage HTTP 8888, plus
/// default service addresses; second layer after
/// relay-level own-traffic exclusion.
fn is_service_flow(meta: &FlowMeta) -> bool {
    let dst = SocketAddr::new(meta.dst.addr, meta.dst.port);
    let src = SocketAddr::new(meta.src.addr, meta.src.port);
    is_service_endpoint(&dst) || is_service_endpoint(&src)
}
fn is_service_endpoint(addr: &SocketAddr) -> bool {
    if addr.port() == DEFAULT_CAPTURE_RELAY_PORT
        || addr.port() == DEFAULT_COLLECTOR_PORT
        || addr.port() == DEFAULT_STORAGE_INGEST_PORT
        || addr.port() == DEFAULT_STORAGE_HTTP_PORT
    {
        return true;
    }
    if let Ok(a) = DEFAULT_CAPTURE_LOCAL_ADDR.parse::<SocketAddr>() {
        if *addr == a {
            return true;
        }
    }
    if let Ok(a) = DEFAULT_COLLECTOR_ADDR.parse::<SocketAddr>() {
        if *addr == a {
            return true;
        }
    }
    if let Ok(a) = DEFAULT_COLLECTOR_BIND.parse::<SocketAddr>() {
        if *addr == a {
            return true;
        }
    }
    false
}

fn make_record(
    info: &FlowInfo,
    kind: &str,
    ts_ms: u64,
    size: usize,
    request: Option<RequestData>,
    _raw: Vec<u8>,
) -> Record {
    let src = SocketAddr::new(info.meta.src.addr, info.meta.src.port);
    let dst = SocketAddr::new(info.meta.dst.addr, info.meta.dst.port);
    let seq = RECORD_SEQ.fetch_add(1, Ordering::Relaxed);
    let record_id = format!(
        "{:013}-{:016x}-{:04}-{:08x}",
        ts_ms, info.meta.id.0, 0u16, seq as u32
    );
    let host = request
        .as_ref()
        .and_then(|r| r.host.clone())
        .or(info.sni.clone());
    let site = host.clone().unwrap_or_else(|| dst.ip().to_string());
    Record {
        record_id: record_id.clone(),
        site,
        device: info.device.clone(),
        time: format_time(ts_ms),
        ts_ms,
        src,
        dst,
        protocol: format!("{:?}", info.meta.proto),
        sni: info.sni.clone(),
        alpn: info.alpn.clone(),
        kind: kind.to_string(),
        size,
        raw_ref: record_id,
        request,
    }
}

fn build_request_from_headers(
    headers: &[(String, String)],
    sni: &Option<String>,
) -> RequestData {
    let mut method = None;
    let mut path = None;
    let mut authority = None;
    let mut out_headers = Vec::new();
    let mut cookies = Vec::new();
    for (k, v) in headers {
        match k.as_str() {
            ":method" => method = Some(v.clone()),
            ":path" => path = Some(v.clone()),
            ":authority" => authority = Some(v.clone()),
            _ if k.starts_with(':') => {}
            "cookie" => {
                cookies.push(v.clone());
                out_headers.push((k.clone(), v.clone()));
            }
            _ => out_headers.push((k.clone(), v.clone())),
        }
    }
    let authority = authority
        .or_else(|| {
            out_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.clone())
        })
        .or_else(|| sni.clone());
    let path = path.unwrap_or_else(|| "/".to_string());
    let (path_only, query_params) = parse_query(&path);
    let path_decoded = pct_decode(&path_only);
    let raw_url = authority
        .as_ref()
        .map(|h| format!("//{}{}", h, path))
        .unwrap_or_else(|| path.clone());
    let url_decoded = {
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
        if let Some(h) = &authority {
            format!("//{}{}{}", h, path_decoded, q)
        } else {
            format!("{}{}", path_decoded, q)
        }
    };
    RequestData {
        method,
        url: Some(raw_url),
        url_decoded: Some(url_decoded),
        host: authority,
        path: Some(path),
        path_decoded: Some(path_decoded),
        query_params,
        headers: out_headers,
        cookies,
        body: None,
    }
}

fn build_http1_raw(request: &RequestData, body_bytes: &[u8]) -> Vec<u8> {
    let method = request.method.as_deref().unwrap_or("GET");
    let path = request.path.as_deref().unwrap_or("/");
    let mut out = Vec::new();
    out.extend_from_slice(
        format!("{} {} HTTP/1.1\r\n", method, path).as_bytes(),
    );
    for (k, v) in &request.headers {
        out.extend_from_slice(format!("{}: {}\r\n", k, v).as_bytes());
    }
    if let Some(host) = &request.host {
        if !request
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("host"))
        {
            out.extend_from_slice(format!("Host: {}\r\n", host).as_bytes());
        }
    }
    if !body_bytes.is_empty()
        && !request
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        out.extend_from_slice(
            format!("Content-Length: {}\r\n", body_bytes.len()).as_bytes(),
        );
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body_bytes);
    out
}

fn format_time(ms: u64) -> String {
    let secs = (ms / MILLIS_PER_SECOND) as i64;
    let millis = (ms % MILLIS_PER_SECOND) as i64;
    let z = secs.div_euclid(SECS_PER_DAY) + CIVIL_DAYS_OFFSET_TO_UNIX;
    let era = if z >= 0 {
        z
    } else {
        z - CIVIL_DOE_DIV_146096
    } / CIVIL_ERA_DAYS_146097;
    let doe = z - era * CIVIL_ERA_DAYS_146097;
    let yoe = (doe - doe / CIVIL_DOE_DIV_1460
        + doe / CIVIL_DOE_DIV_36524
        - doe / CIVIL_DOE_DIV_146096)
        / CIVIL_YOE_DIV_365;
    let mut y = yoe + era * CIVIL_ERA_DIV;
    let doy = doe
        - (CIVIL_YOE_DIV_365 * yoe + yoe / CIVIL_YOE_DIV_4
            - yoe / CIVIL_YOE_DIV_100);
    let mp = (CIVIL_MP_DIV * doy + CIVIL_MP_NUM_B) / CIVIL_MP_NUM_A;
    let d = doy
        - (CIVIL_MP_NUM_A * mp + CIVIL_MP_NUM_B) / CIVIL_MP_DIV
        + CIVIL_DAY_ADJUST;
    let m = if mp < CIVIL_MONTH_ADJ_THRESHOLD {
        mp + CIVIL_MONTH_SHIFT_MAR
    } else {
        mp - CIVIL_MONTH_SHIFT_JAN
    };
    if m <= CIVIL_MONTH_LEAP_THRESHOLD {
        y += CIVIL_YEAR_ADJ_IF_LE_FEB;
    }
    let sod = secs.rem_euclid(SECS_PER_DAY);
    let hh = sod / SECS_PER_HOUR;
    let mm = (sod % SECS_PER_HOUR) / SECS_PER_MIN;
    let ss = sod % SECS_PER_MIN;
    format!(
        "{y:0>year_width$}-{m:0>field_width$}-{d:0>field_width$} \
         {hh:0>field_width$}:{mm:0>field_width$}:{ss:0>field_width$}.\
         {millis:0>millis_width$} UTC",
        year_width = UTC_TIME_YEAR_WIDTH,
        field_width = UTC_TIME_FIELD_WIDTH,
        millis_width = UTC_TIME_MILLIS_WIDTH,
    )
}
