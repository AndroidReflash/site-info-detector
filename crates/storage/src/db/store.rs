use anyhow::Result;
use collector::record::Record;
use rusqlite::Connection;
use rusqlite::{OptionalExtension, params, params_from_iter, types::Value};
use std::iter::repeat;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::mpsc::SyncSender;
use tokio::fs::{
    create_dir_all as async_create_dir_all, read as async_read,
    remove_file as async_remove_file,
};
use tokio::sync::broadcast;

use detector_constants::limits::BATCH_MAX;

use super::model::{IngestItem, Query, RecordSummary, to_summary};
use super::writer::writer_loop;
use serde_json::from_str;
use std::io::ErrorKind as IoErrorKind;
use std::thread::spawn as thread_spawn;
use tokio::task::spawn_blocking;

#[derive(Clone)]
pub struct Store {
    db_path: PathBuf,
    total: Arc<AtomicI64>,
    blob_dir: PathBuf,
    tx: broadcast::Sender<RecordSummary>,
    ingest_tx: SyncSender<IngestItem>,
}

impl Store {
    pub async fn open(db_path: &Path, blob_dir: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                async_create_dir_all(parent).await?;
            }
        }
        async_create_dir_all(blob_dir).await?;
        let db_path = db_path.to_path_buf();
        let db_path_open = db_path.clone();
        let (_conn, total) =
            spawn_blocking(move || -> Result<(Connection, i64)> {
                let conn = Connection::open(db_path_open)?;
                conn.execute_batch(
                    "PRAGMA journal_mode=WAL;
                     CREATE TABLE IF NOT EXISTS records (
                        record_id TEXT PRIMARY KEY,
                        ts_ms INTEGER NOT NULL,
                        ts TEXT NOT NULL,
                        src TEXT NOT NULL,
                        dst TEXT NOT NULL,
                        host TEXT,
                        protocol TEXT NOT NULL,
                        site TEXT,
                        kind TEXT,
                        raw_ref TEXT NOT NULL,
                        record_json TEXT NOT NULL
                     );
                     CREATE INDEX IF NOT EXISTS idx_records_ts \
                 ON records(ts_ms DESC, record_id DESC);
                     CREATE INDEX IF NOT EXISTS idx_records_src ON records(src);
                     CREATE INDEX IF NOT EXISTS idx_records_dst ON records(dst);
                     CREATE INDEX IF NOT EXISTS idx_records_host \
                      ON records(host);
                     CREATE INDEX IF NOT EXISTS idx_records_protocol \
                      ON records(protocol);
                     ",
                )?;
                let total: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM records",
                    (),
                    |row| row.get(0),
                )?;
                Ok((conn, total))
            })
            .await??;
        let (tx, _) = broadcast::channel(1024);
        let (ingest_tx, ingest_rx) =
            std_mpsc::sync_channel::<IngestItem>(BATCH_MAX);
        let total = Arc::new(AtomicI64::new(total));
        let blob_dir = blob_dir.to_path_buf();
        let store = Self {
            db_path: db_path.clone(),
            total: total.clone(),
            blob_dir: blob_dir.clone(),
            tx: tx.clone(),
            ingest_tx,
        };
        thread_spawn(move || {
            writer_loop(db_path, total, blob_dir, tx, ingest_rx);
        });
        Ok(store)
    }

    pub fn total(&self) -> i64 {
        self.total.load(Ordering::Relaxed)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<RecordSummary> {
        self.tx.subscribe()
    }

    pub fn enqueue(&self, item: IngestItem) {
        if self.ingest_tx.try_send(item).is_err() {}
    }

    fn blob_path(&self, raw_ref: &str) -> PathBuf {
        let prefix: String = raw_ref.chars().take(2).collect();
        self.blob_dir.join(prefix).join(raw_ref)
    }

    pub async fn get_record_json(&self, id: &str) -> Result<Option<String>> {
        let id = id.to_string();
        let db_path = self.db_path.clone();
        spawn_blocking(move || -> Result<Option<String>> {
            let conn = Connection::open(db_path)?;
            let mut stmt = conn.prepare(
                "SELECT record_json FROM records \
                 WHERE record_id = ?1",
            )?;
            let res = stmt
                .query_row(params![id], |row| row.get::<_, String>(0))
                .optional()?;
            Ok(res)
        })
        .await?
    }

    pub async fn get_records_json_by_ids(
        &self,
        ids: Vec<String>,
    ) -> Result<Vec<String>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let db_path = self.db_path.clone();
        spawn_blocking(move || -> Result<Vec<String>> {
            let conn = Connection::open(db_path)?;
            let placeholders =
                repeat("?").take(ids.len()).collect::<Vec<_>>().join(",");
            let sql = format!(
                "SELECT record_json FROM records WHERE record_id IN ({})",
                placeholders
            );
            let vals: Vec<Value> = ids.into_iter().map(Value::Text).collect();
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(vals.iter()))?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(row.get::<_, String>(0)?);
            }
            Ok(out)
        })
        .await?
    }

    pub async fn backfill_summaries(
        &self,
        n: i64,
    ) -> Result<Vec<RecordSummary>> {
        let db_path = self.db_path.clone();
        spawn_blocking(move || -> Result<Vec<RecordSummary>> {
            let conn = Connection::open(db_path)?;
            let mut stmt = conn.prepare(
                "SELECT record_json FROM records \
                 ORDER BY ts_ms DESC, record_id DESC LIMIT ?",
            )?;
            let mut rows = stmt.query(params![n])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let json: String = row.get(0)?;
                if let Ok(rec) = from_str::<Record>(&json) {
                    out.push(to_summary(&rec));
                }
            }
            out.reverse();
            Ok(out)
        })
        .await?
    }

    pub async fn get_blob(&self, id: &str) -> Result<Option<Vec<u8>>> {
        let exists = self.get_record_json(id).await?.is_some();
        if !exists {
            return Ok(None);
        }
        let path = self.blob_path(id);
        match async_read(path).await {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == IoErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn list_records(
        &self,
        q: Query,
    ) -> Result<(Vec<String>, Option<String>)> {
        let db_path = self.db_path.clone();
        spawn_blocking(move || -> Result<(Vec<String>, Option<String>)> {
            let conn = Connection::open(db_path)?;
            let mut where_parts: Vec<String> = Vec::new();
            let mut vals: Vec<Value> = Vec::new();

            if let Some(v) = q.ts_from_ms {
                where_parts.push("ts_ms >= ?".into());
                vals.push(Value::Integer(v));
            }
            if let Some(v) = q.ts_to_ms {
                where_parts.push("ts_ms <= ?".into());
                vals.push(Value::Integer(v));
            }
            if let Some(v) = q.src.as_ref().filter(|s| !s.is_empty()) {
                where_parts.push("src LIKE ?".into());
                vals.push(Value::Text(format!("%{}%", v)));
            }
            if let Some(v) = q.dst.as_ref().filter(|s| !s.is_empty()) {
                where_parts.push("dst LIKE ?".into());
                vals.push(Value::Text(format!("%{}%", v)));
            }
            if let Some(v) = q.host.as_ref().filter(|s| !s.is_empty()) {
                where_parts.push("COALESCE(host,'') LIKE ?".into());
                vals.push(Value::Text(format!("%{}%", v)));
            }
            if let Some(v) = q.protocol.as_ref().filter(|s| !s.is_empty()) {
                where_parts.push("protocol LIKE ?".into());
                vals.push(Value::Text(format!("%{}%", v)));
            }
            if let Some(v) = q.q.as_ref().filter(|s| !s.is_empty()) {
                where_parts.push("record_json LIKE ?".into());
                vals.push(Value::Text(format!("%{}%", v)));
            }
            if let Some((cts, cid)) = q.cursor.as_ref() {
                where_parts.push(
                    "(ts_ms < ? OR (ts_ms = ? AND record_id < ?))".into(),
                );
                vals.push(Value::Integer(*cts));
                vals.push(Value::Integer(*cts));
                vals.push(Value::Text(cid.clone()));
            }

            let where_sql = if where_parts.is_empty() {
                String::new()
            } else {
                format!("WHERE {}", where_parts.join(" AND "))
            };
            let limit_plus = q.limit + 1;
            let sql = format!(
                "SELECT record_id, ts_ms, record_json FROM records {} \
                 ORDER BY ts_ms DESC, record_id DESC LIMIT ?",
                where_sql
            );
            vals.push(Value::Integer(limit_plus));

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(vals.iter()))?;
            let mut items: Vec<(String, i64, String)> = Vec::new();
            while let Some(row) = rows.next()? {
                let id: String = row.get(0)?;
                let ts_ms: i64 = row.get(1)?;
                let json: String = row.get(2)?;
                items.push((id, ts_ms, json));
            }
            let mut next_cursor = None;
            if items.len() as i64 > q.limit {
                if let Some((id, ts_ms, _)) = items.get(q.limit as usize - 1) {
                    next_cursor = Some(format!("{}|{}", ts_ms, id));
                }
                items.truncate(q.limit as usize);
            }
            let jsons = items.into_iter().map(|(_, _, j)| j).collect();
            Ok((jsons, next_cursor))
        })
        .await?
    }

    pub async fn delete_by_ids_collect(
        &self,
        ids: Vec<String>,
    ) -> Result<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let mut deleted_total = 0usize;
        let mut start = 0usize;
        let chunk = detector_constants::storage::DELETE_IDS_CHUNK_SIZE;
        while start < ids.len() {
            let end = (start + chunk).min(ids.len());
            let to_delete: Vec<String> = ids[start..end].to_vec();
            start = end;
            let db_path = self.db_path.clone();
            let (existing, deleted) =
                spawn_blocking(move || -> Result<(Vec<String>, usize)> {
                    let conn = Connection::open(db_path)?;
                    let placeholders = repeat("?")
                        .take(to_delete.len())
                        .collect::<Vec<_>>()
                        .join(",");
                    let sql_sel = format!(
                        "SELECT record_id FROM records WHERE record_id IN ({})",
                        placeholders
                    );
                    let vals: Vec<Value> =
                        to_delete.iter().cloned().map(Value::Text).collect();
                    let mut stmt = conn.prepare(&sql_sel)?;
                    let mut rows = stmt.query(params_from_iter(vals.iter()))?;
                    let mut existing = Vec::new();
                    while let Some(row) = rows.next()? {
                        existing.push(row.get::<_, String>(0)?);
                    }
                    let sql_del = format!(
                        "DELETE FROM records WHERE record_id IN ({})",
                        placeholders
                    );
                    let deleted =
                        conn.execute(&sql_del, params_from_iter(vals.iter()))?;
                    Ok((existing, deleted))
                })
                .await??;
            for id in &existing {
                let _ = async_remove_file(self.blob_path(id)).await;
            }
            deleted_total += deleted;
            self.total
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    Some((v - deleted as i64).max(0))
                })
                .ok();
        }
        Ok(deleted_total)
    }

    pub async fn delete_by_range(
        &self,
        id_from: Option<String>,
        id_to: Option<String>,
        ts_from_ms: Option<i64>,
        ts_to_ms: Option<i64>,
    ) -> Result<usize> {
        let db_path = self.db_path.clone();
        let (existing, deleted) =
            spawn_blocking(move || -> Result<(Vec<String>, usize)> {
                let conn = Connection::open(db_path)?;
                let mut where_parts: Vec<String> = Vec::new();
                let mut vals: Vec<Value> = Vec::new();
                if let Some(v) = id_from {
                    where_parts.push("record_id >= ?".into());
                    vals.push(Value::Text(v));
                }
                if let Some(v) = id_to {
                    where_parts.push("record_id <= ?".into());
                    vals.push(Value::Text(v));
                }
                if let Some(v) = ts_from_ms {
                    where_parts.push("ts_ms >= ?".into());
                    vals.push(Value::Integer(v));
                }
                if let Some(v) = ts_to_ms {
                    where_parts.push("ts_ms <= ?".into());
                    vals.push(Value::Integer(v));
                }
                if where_parts.is_empty() {
                    return Ok((Vec::new(), 0));
                }
                let where_sql = where_parts.join(" AND ");
                let sql_sel = format!(
                    "SELECT record_id FROM records WHERE {}",
                    where_sql
                );
                let mut stmt = conn.prepare(&sql_sel)?;
                let mut rows = stmt.query(params_from_iter(vals.iter()))?;
                let mut existing = Vec::new();
                while let Some(row) = rows.next()? {
                    existing.push(row.get::<_, String>(0)?);
                }
                let sql_del =
                    format!("DELETE FROM records WHERE {}", where_sql);
                let deleted =
                    conn.execute(&sql_del, params_from_iter(vals.iter()))?;
                Ok((existing, deleted))
            })
            .await??;
        for id in &existing {
            let _ = async_remove_file(self.blob_path(id)).await;
        }
        self.total
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some((v - deleted as i64).max(0))
            })
            .ok();
        Ok(deleted)
    }
}
