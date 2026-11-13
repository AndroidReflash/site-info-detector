use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::net::SocketAddr;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub record_id: String,
    pub site: String,
    pub device: Option<String>,
    pub time: String,
    pub ts_ms: u64,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub protocol: String,
    pub sni: Option<String>,
    pub alpn: Option<String>,
    pub kind: String,
    pub size: usize,
    pub raw_ref: String,
    pub request: Option<RequestData>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RequestData {
    pub method: Option<String>,
    pub url: Option<String>,
    pub url_decoded: Option<String>,
    pub host: Option<String>,
    pub path: Option<String>,
    pub path_decoded: Option<String>,
    pub query_params: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub cookies: Vec<String>,
    pub body: Option<BodyData>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BodyData {
    pub original_len: usize,
    pub original_text: Option<String>,
    pub original_base64: Option<String>,
    pub decoded: Option<DecodedBody>,
    pub content_encoding: Option<String>,
    pub trailers: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedBody {
    pub encoding: String,
    pub text: Option<String>,
    pub json_pretty: Option<String>,
    pub text_base64: Option<String>,
    pub json: Option<JsonValue>,
}
