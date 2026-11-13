use anyhow::Result;
use collector::record::Record;
use detector_constants::limits::{BATCH_MAX, FLUSH_INTERVAL_MS};
use detector_constants::storage::RECORDS_INSERT_COLUMNS_COUNT;
use rusqlite::{Connection, params_from_iter, types::Value};
use std::collections::HashSet;
use std::fs::create_dir_all;
use std::fs::write;
use std::iter::repeat;
use std::mem::take;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

use super::model::{IngestItem, RecordSummary, WriteRow, to_summary};
use serde_json::to_string as to_string_json;

pub(crate) fn writer_loop(
    db_path: PathBuf,
    total: Arc<AtomicI64>,
    blob_dir: PathBuf,
    tx: broadcast::Sender<RecordSummary>,
    rx: std_mpsc::Receiver<IngestItem>,
) {
    let conn = match Connection::open(&db_path) {
        Ok(c) => c,
        Err(_e) => {
            return;
        }
    };
    let mut batch: Vec<IngestItem> = Vec::with_capacity(BATCH_MAX);
    let flush_dur = Duration::from_millis(FLUSH_INTERVAL_MS);
    let mut next_tick = Instant::now() + flush_dur;
    loop {
        let now = Instant::now();
        let wait = next_tick.saturating_duration_since(now);
        match rx.recv_timeout(wait) {
            Ok(it) => {
                batch.push(it);
                while let Ok(it) = rx.try_recv() {
                    batch.push(it);
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                while let Ok(it) = rx.try_recv() {
                    batch.push(it);
                }
                if !batch.is_empty() {
                    let items = take(&mut batch);
                    flush_batch(&conn, &total, &blob_dir, &tx, items);
                }
                break;
            }
        }
        if Instant::now() >= next_tick {
            if !batch.is_empty() {
                let items = take(&mut batch);
                flush_batch(&conn, &total, &blob_dir, &tx, items);
            }
            next_tick += flush_dur;
            let now = Instant::now();
            if next_tick < now {
                next_tick = now + flush_dur;
            }
        }
    }
}

fn flush_batch(
    conn: &Connection,
    total: &Arc<AtomicI64>,
    blob_dir: &Path,
    tx: &broadcast::Sender<RecordSummary>,
    items: Vec<IngestItem>,
) {
    let rows = match write_db_batch(conn, total, items) {
        Ok(r) => r,
        Err(_e) => {
            return;
        }
    };
    for r in rows {
        let prefix: String = r.record_id.chars().take(2).collect();
        let path = blob_dir.join(prefix).join(&r.record_id);
        if let Some(parent) = path.parent() {
            let _ = create_dir_all(parent);
        }
        if let Err(_e) = write(&path, r.raw) {
            continue;
        }
        let _ = tx.send(r.summary);
    }
}

struct BatchRow {
    summary: RecordSummary,
    record: Record,
    record_json: String,
    raw: Vec<u8>,
}

fn write_db_batch(
    conn: &Connection,
    total: &Arc<AtomicI64>,
    items: Vec<IngestItem>,
) -> Result<Vec<WriteRow>> {
    let mut rows: Vec<BatchRow> = Vec::with_capacity(items.len());
    for (record, raw) in items {
        let summary = to_summary(&record);
        let record_json = to_string_json(&record)?;
        rows.push(BatchRow {
            summary,
            record,
            record_json,
            raw,
        });
    }

    let ids: Vec<String> =
        rows.iter().map(|r| r.record.record_id.clone()).collect();
    let mut existing = HashSet::new();
    if !ids.is_empty() {
        let placeholders =
            repeat("?").take(ids.len()).collect::<Vec<_>>().join(",");
        let sql = format!(
            "SELECT record_id FROM records WHERE record_id IN ({})",
            placeholders
        );
        let vals: Vec<Value> = ids.into_iter().map(Value::Text).collect();
        let mut stmt = conn.prepare(&sql)?;
        let mut qrows = stmt.query(params_from_iter(vals.iter()))?;
        while let Some(row) = qrows.next()? {
            existing.insert(row.get::<_, String>(0)?);
        }
    }

    let new_rows: Vec<BatchRow> = rows
        .into_iter()
        .filter(|r| !existing.contains(&r.record.record_id))
        .collect();
    if new_rows.is_empty() {
        return Ok(Vec::new());
    }

    let insert_rows: Vec<(
        String,
        i64,
        String,
        String,
        String,
        Option<String>,
        String,
        String,
        String,
        String,
        String,
    )> = new_rows
        .iter()
        .map(|r| {
            let host = r
                .record
                .request
                .as_ref()
                .and_then(|x| x.host.clone())
                .or(r.record.sni.clone());
            (
                r.record.record_id.clone(),
                r.record.ts_ms as i64,
                r.record.time.clone(),
                r.record.src.to_string(),
                r.record.dst.to_string(),
                host,
                r.record.protocol.clone(),
                r.record.site.clone(),
                r.record.kind.clone(),
                r.record.raw_ref.clone(),
                r.record_json.clone(),
            )
        })
        .collect();
    let txdb = conn.unchecked_transaction()?;
    let mut values_sql = String::new();
    let mut vals: Vec<Value> =
        Vec::with_capacity(insert_rows.len() * RECORDS_INSERT_COLUMNS_COUNT);
    for (i, row) in insert_rows.into_iter().enumerate() {
        if i > 0 {
            values_sql.push_str(", ");
        }
        let placeholders = (0..RECORDS_INSERT_COLUMNS_COUNT)
            .map(|_| "?")
            .collect::<Vec<_>>()
            .join(",");
        values_sql.push('(');
        values_sql.push_str(&placeholders);
        values_sql.push(')');
        vals.push(Value::Text(row.0));
        vals.push(Value::Integer(row.1));
        vals.push(Value::Text(row.2));
        vals.push(Value::Text(row.3));
        vals.push(Value::Text(row.4));
        vals.push(match row.5 {
            Some(v) => Value::Text(v),
            None => Value::Null,
        });
        vals.push(Value::Text(row.6));
        vals.push(Value::Text(row.7));
        vals.push(Value::Text(row.8));
        vals.push(Value::Text(row.9));
        vals.push(Value::Text(row.10));
    }
    let sql = format!(
        "INSERT OR IGNORE INTO records(record_id, ts_ms, ts, \
             src, dst, host, protocol, site, kind, \
             raw_ref, record_json) VALUES {}",
        values_sql
    );
    let inserted_count = txdb.execute(&sql, params_from_iter(vals.iter()))?;
    txdb.commit()?;
    total.fetch_add(inserted_count as i64, Ordering::Relaxed);

    let mut out = Vec::with_capacity(new_rows.len());
    for r in new_rows {
        out.push(WriteRow {
            summary: r.summary,
            record_id: r.record.record_id,
            raw: r.raw,
        });
    }
    Ok(out)
}
