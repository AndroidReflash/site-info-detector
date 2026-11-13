use crate::record::{BodyData, Record};
use anyhow::Result;
use std::path::PathBuf;
use tokio::fs::File as TokioFile;
use tokio::fs::{self, OpenOptions};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

pub struct RecordSink {
    path: Option<PathBuf>,
    file: Mutex<Option<TokioFile>>,
    blob_dir: Option<PathBuf>,
}

impl RecordSink {
    pub async fn new(
        path: Option<PathBuf>,
        blob_dir: Option<PathBuf>,
    ) -> Result<Self> {
        if let Some(ref dir) = blob_dir {
            fs::create_dir_all(dir).await?;
        }
        let file = if let Some(ref p) = path {
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).await?;
                }
            }
            Some(OpenOptions::new().create(true).append(true).open(p).await?)
        } else {
            None
        };
        Ok(Self {
            path,
            file: Mutex::new(file),
            blob_dir,
        })
    }

    pub async fn write(&self, record: &Record, raw: &[u8]) -> Result<()> {
        self.write_blob(&record.raw_ref, raw).await?;
        let text = format_letter(record);
        let mut guard = self.file.lock().await;
        if let Some(f) = guard.as_mut() {
            f.write_all(text.as_bytes()).await?;
            f.flush().await?;
        } else {
            print!("{}", text);
        }
        let _ = &self.path;
        Ok(())
    }

    async fn write_blob(&self, raw_ref: &str, raw: &[u8]) -> Result<()> {
        let Some(dir) = &self.blob_dir else {
            return Ok(());
        };
        let name = sanitize_blob_name(raw_ref);
        let path = dir.join(name);
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .await?;
        f.write_all(raw).await?;
        f.flush().await?;
        Ok(())
    }
}

fn sanitize_blob_name(raw_ref: &str) -> String {
    let mut out = String::with_capacity(raw_ref.len());
    for c in raw_ref.chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "blob".to_string()
    } else {
        out
    }
}

pub fn format_letter(r: &Record) -> String {
    let mut out = String::new();
    let dev = r.device.as_deref().unwrap_or("unknown-device");
    out.push_str(&format!("===== {} | {} | {} =====\n", r.site, dev, r.time));
    out.push_str(&format!("record_id: {}\n", r.record_id));
    out.push_str(&format!("site: {}\n", r.site));
    out.push_str(&format!("device: {}\n", dev));
    out.push_str(&format!("time: {}\n", r.time));
    out.push_str(&format!("kind: {}\n", r.kind));
    out.push_str(&format!("ts_ms: {}\n", r.ts_ms));
    out.push_str(&format!("src: {}\n", r.src));
    out.push_str(&format!("dst: {}\n", r.dst));
    out.push_str(&format!("protocol: {}\n", r.protocol));
    if let Some(sni) = &r.sni {
        out.push_str(&format!("sni: {}\n", sni));
    }
    if let Some(alpn) = &r.alpn {
        out.push_str(&format!("alpn: {}\n", alpn));
    }
    out.push_str(&format!("size: {}\n", r.size));
    out.push_str(&format!("raw_ref: {}\n", r.raw_ref));

    if let Some(req) = &r.request {
        if req.method.is_some()
            || req.url.is_some()
            || !req.headers.is_empty()
            || req.body.is_some()
        {
            let method = req.method.as_deref().unwrap_or("?");
            let url = req
                .url_decoded
                .as_deref()
                .or(req.url.as_deref())
                .unwrap_or("?");
            out.push_str(&format!("\nrequest: {} {}\n", method, url));
            if let (Some(raw), Some(dec)) = (&req.url, &req.url_decoded) {
                if raw != dec {
                    out.push_str(&format!("url_raw: {}\n", raw));
                }
            }
            if let Some(host) = &req.host {
                out.push_str(&format!("host: {}\n", host));
            }
            if let Some(path) = req.path_decoded.as_ref().or(req.path.as_ref())
            {
                out.push_str(&format!("path: {}\n", path));
            }
            if !req.query_params.is_empty() {
                out.push_str("query_params:\n");
                for (k, v) in &req.query_params {
                    out.push_str(&format!("  {} = {}\n", k, v));
                }
            }
            if !req.headers.is_empty() {
                out.push_str("headers:\n");
                for (k, v) in &req.headers {
                    out.push_str(&format!("  {}: {}\n", k, v));
                }
            }
            if !req.cookies.is_empty() {
                out.push_str("cookies:\n");
                for c in &req.cookies {
                    out.push_str(&format!("  {}\n", c));
                }
            }
            if let Some(body) = &req.body {
                format_body(&mut out, body);
            }
        } else if let Some(host) = &req.host {
            out.push_str(&format!("\ncontext_host: {}\n", host));
        }
    }
    out.push_str("\n");
    out
}

fn format_body(out: &mut String, body: &BodyData) {
    out.push_str(&format!(
        "\nbody (original {} bytes{}):\n",
        body.original_len,
        body.content_encoding
            .as_ref()
            .map(|e| format!(", content-encoding: {}", e))
            .unwrap_or_default()
    ));
    if let Some(decoded) = &body.decoded {
        out.push_str(&format!("decoded ({}):\n", decoded.encoding));
        if let Some(pretty) = &decoded.json_pretty {
            out.push_str(pretty);
            if !pretty.ends_with('\n') {
                out.push('\n');
            }
        } else if let Some(text) = &decoded.text {
            out.push_str(text);
            if !text.ends_with('\n') {
                out.push('\n');
            }
        } else if let Some(b64) = &decoded.text_base64 {
            out.push_str("<binary, base64url>\n");
            out.push_str(b64);
            out.push('\n');
        }
        out.push_str("original:\n");
    }
    if let Some(text) = &body.original_text {
        out.push_str(text);
        if !text.ends_with('\n') {
            out.push('\n');
        }
    } else if let Some(b64) = &body.original_base64 {
        out.push_str("<binary, base64url>\n");
        out.push_str(b64);
        out.push('\n');
    }
    if !body.trailers.is_empty() {
        out.push_str("trailers:\n");
        for (k, v) in &body.trailers {
            out.push_str(&format!("  {}: {}\n", k, v));
        }
    }
}
