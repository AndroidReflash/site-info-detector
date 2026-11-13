use collector::record::Record;
use serde::Serialize;

pub(crate) type IngestItem = (Record, Vec<u8>);

#[derive(Debug, Clone, Serialize)]
pub struct RecordSummary {
    pub id: String,
    pub ts: String,
    pub ts_ms: u64,
    pub src: String,
    pub dst: String,
    pub host: Option<String>,
    pub protocol: String,
    pub site: String,
    pub kind: String,
}

#[derive(Debug, Clone, Default)]
pub struct Query {
    pub ts_from_ms: Option<i64>,
    pub ts_to_ms: Option<i64>,
    pub src: Option<String>,
    pub dst: Option<String>,
    pub host: Option<String>,
    pub protocol: Option<String>,
    pub q: Option<String>,
    pub limit: i64,
    pub cursor: Option<(i64, String)>,
}

pub(crate) struct WriteRow {
    pub summary: RecordSummary,
    pub record_id: String,
    pub raw: Vec<u8>,
}

pub fn to_summary(r: &Record) -> RecordSummary {
    let host = r
        .request
        .as_ref()
        .and_then(|x| x.host.clone())
        .or(r.sni.clone());
    RecordSummary {
        id: r.record_id.clone(),
        ts: r.time.clone(),
        ts_ms: r.ts_ms,
        src: r.src.to_string(),
        dst: r.dst.to_string(),
        host,
        protocol: r.protocol.clone(),
        site: r.site.clone(),
        kind: r.kind.clone(),
    }
}
