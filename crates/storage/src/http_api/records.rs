use axum::Json;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use collector::record::Record;
use collector::sink::format_letter;
use detector_constants::storage::{
    CAL_DAY_MAX, CAL_DAY_MIN, CAL_MONTH_MAX, CAL_MONTH_MIN,
    CIVIL_DAYS_OFFSET_TO_UNIX, CIVIL_ERA_DAYS_146097, CIVIL_ERA_DIV,
    CIVIL_ERA_OFF_NEG, CIVIL_MONTH_SHIFT_JAN, CIVIL_MONTH_SHIFT_MAR,
    CIVIL_MP_DIV, CIVIL_MP_NUM_A, CIVIL_MP_NUM_B, CIVIL_YEAR_ADJ_IF_LE_FEB,
    CIVIL_YOE_DIV_4, CIVIL_YOE_DIV_100, CIVIL_YOE_DIV_365,
    EXPORT_RECORDS_LIMIT_MAX, LIST_LIMIT_DEFAULT, LIST_LIMIT_MAX,
    LIST_LIMIT_MIN, MILLIS_PER_SEC, SECS_PER_DAY, SECS_PER_HOUR, SECS_PER_MIN,
    TS_DAY_END, TS_DAY_START, TS_END_MS_ADD, TS_HOUR_END, TS_HOUR_START,
    TS_MIN_END, TS_MIN_START, TS_MONTH_END, TS_MONTH_START, TS_SEC_END,
    TS_SEC_START, TS_SEP_COLON_1, TS_SEP_COLON_2, TS_SEP_DASH_1, TS_SEP_DASH_2,
    TS_SEP_T, TS_STR_LEN, TS_YEAR_END,
};
use serde::{Deserialize, Serialize};

use crate::db;

use super::state::AppState;
use serde_json::Value as JsonValue;
use serde_json::from_str;
use std::str::from_utf8;

#[derive(Debug, Deserialize, Default)]
pub struct ListParams {
    pub ts_from: Option<String>,
    pub ts_to: Option<String>,
    pub src: Option<String>,
    pub dst: Option<String>,
    pub host: Option<String>,
    pub protocol: Option<String>,
    pub q: Option<String>,
    pub limit: Option<i64>,
    pub cursor: Option<String>,
}

#[derive(Serialize)]
pub struct ListResponse {
    pub items: Vec<JsonValue>,
    pub next_cursor: Option<String>,
}

pub(crate) fn parse_ts_param(s: &str, end: bool) -> Option<i64> {
    let s = s.trim();
    if s.len() != TS_STR_LEN {
        return None;
    }
    let b = s.as_bytes();
    if b[TS_YEAR_END] != TS_SEP_DASH_1
        || b[TS_MONTH_END] != TS_SEP_DASH_2
        || b[TS_DAY_END] != TS_SEP_T
        || b[TS_HOUR_END] != TS_SEP_COLON_1
        || b[TS_MIN_END] != TS_SEP_COLON_2
    {
        return None;
    }
    let y: i64 = s[0..TS_YEAR_END].parse().ok()?;
    let mo: i64 = s[TS_MONTH_START..TS_MONTH_END].parse().ok()?;
    let d: i64 = s[TS_DAY_START..TS_DAY_END].parse().ok()?;
    let h: i64 = s[TS_HOUR_START..TS_HOUR_END].parse().ok()?;
    let mi: i64 = s[TS_MIN_START..TS_MIN_END].parse().ok()?;
    let sec: i64 = s[TS_SEC_START..TS_SEC_END].parse().ok()?;
    let days = days_from_civil(y, mo, d)?;
    let mut ms =
        ((days * SECS_PER_DAY) + h * SECS_PER_HOUR + mi * SECS_PER_MIN + sec)
            * MILLIS_PER_SEC;
    if end {
        ms += TS_END_MS_ADD;
    }
    Some(ms)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> Option<i64> {
    if !(CAL_MONTH_MIN..=CAL_MONTH_MAX).contains(&m)
        || !(CAL_DAY_MIN..=CAL_DAY_MAX).contains(&d)
    {
        return None;
    }
    let y = if m <= CIVIL_YEAR_ADJ_IF_LE_FEB {
        y - CIVIL_YEAR_ADJ_IF_LE_FEB
    } else {
        y
    };
    let era = if y >= 0 { y } else { y - CIVIL_ERA_OFF_NEG } / CIVIL_ERA_DIV;
    let yoe = y - era * CIVIL_ERA_DIV;
    let mp = if m > CIVIL_YEAR_ADJ_IF_LE_FEB {
        m - CIVIL_MONTH_SHIFT_MAR
    } else {
        m + CIVIL_MONTH_SHIFT_JAN
    };
    let doy = (CIVIL_MP_NUM_A * mp + CIVIL_MP_NUM_B) / CIVIL_MP_DIV + d
        - CIVIL_YEAR_ADJ_IF_LE_FEB;
    let doe = yoe * CIVIL_YOE_DIV_365 + yoe / CIVIL_YOE_DIV_4
        - yoe / CIVIL_YOE_DIV_100
        + doy;
    Some(era * CIVIL_ERA_DAYS_146097 + doe - CIVIL_DAYS_OFFSET_TO_UNIX)
}

fn parse_cursor(s: &str) -> Option<(i64, String)> {
    let (a, b) = s.split_once('|')?;
    Some((a.parse().ok()?, b.to_string()))
}

pub fn build_query(p: &ListParams, export: bool) -> db::Query {
    let limit = if export {
        EXPORT_RECORDS_LIMIT_MAX
    } else {
        p.limit
            .unwrap_or(LIST_LIMIT_DEFAULT)
            .clamp(LIST_LIMIT_MIN, LIST_LIMIT_MAX)
    };
    db::Query {
        ts_from_ms: p.ts_from.as_deref().and_then(|s| parse_ts_param(s, false)),
        ts_to_ms: p.ts_to.as_deref().and_then(|s| parse_ts_param(s, true)),
        src: p.src.clone(),
        dst: p.dst.clone(),
        host: p.host.clone(),
        protocol: p.protocol.clone(),
        q: p.q.clone(),
        limit,
        cursor: p.cursor.as_deref().and_then(parse_cursor),
    }
}

pub async fn list_records(
    State(st): State<AppState>,
    Query(p): Query<ListParams>,
) -> impl IntoResponse {
    let q = build_query(&p, false);
    match st.store.list_records(q).await {
        Ok((jsons, next_cursor)) => {
            let items: Vec<JsonValue> = jsons
                .into_iter()
                .filter_map(|j| from_str(&j).ok())
                .collect();
            Json(ListResponse { items, next_cursor }).into_response()
        }
        Err(e) => {
            (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()
        }
    }
}

pub async fn get_record(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match st.store.get_record_json(&id).await {
        Ok(Some(j)) => Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(Body::from(j))
            .unwrap(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()
        }
    }
}

pub async fn get_letter(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match st.store.get_record_json(&id).await {
        Ok(Some(j)) => match from_str::<Record>(&j) {
            Ok(rec) => {
                let text = format_letter(&rec);
                Response::builder()
                    .status(200)
                    .header("content-type", "text/plain; charset=utf-8")
                    .body(Body::from(text))
                    .unwrap()
            }
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                .into_response(),
        },
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()
        }
    }
}

pub async fn get_raw(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let rec_json = match st.store.get_record_json(&id).await {
        Ok(Some(j)) => j,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                .into_response();
        }
    };
    let blob = match st.store.get_blob(&id).await {
        Ok(Some(b)) => b,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                .into_response();
        }
    };
    let ct = content_type_for(&rec_json, &blob);
    Response::builder()
        .status(200)
        .header("content-type", ct)
        .body(Body::from(blob))
        .unwrap()
}

pub fn content_type_for(rec_json: &str, blob: &[u8]) -> &'static str {
    if let Ok(rec) = from_str::<Record>(rec_json) {
        if let Some(req) = rec.request.as_ref() {
            if let Some(_body) = req.body.as_ref() {
                if let Some(ct) = req
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                    .map(|(_, v)| v.as_str())
                {
                    if ct.to_ascii_lowercase().contains("json") {
                        return "application/json; charset=utf-8";
                    }
                    if ct.to_ascii_lowercase().starts_with("text/") {
                        return "text/plain; charset=utf-8";
                    }
                }
                if _body
                    .decoded
                    .as_ref()
                    .and_then(|d| d.json_pretty.as_ref())
                    .is_some()
                {
                    return "application/json; charset=utf-8";
                }
            }
        }
    }
    if from_utf8(blob).is_ok() {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

pub async fn export_records(
    State(st): State<AppState>,
    Query(p): Query<ListParams>,
) -> impl IntoResponse {
    let q = build_query(&p, true);
    match st.store.list_records(q).await {
        Ok((jsons, _)) => {
            let items: Vec<JsonValue> = jsons
                .into_iter()
                .filter_map(|j| from_str(&j).ok())
                .collect();
            Json(items).into_response()
        }
        Err(e) => {
            (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()
        }
    }
}
