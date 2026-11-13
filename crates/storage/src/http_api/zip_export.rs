use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use collector::record::Record;
use collector::sink::format_letter;
use detector_constants::storage::{
    CIVIL_DOE_DIV_1460, CIVIL_DOE_DIV_36524, CIVIL_DOE_DIV_146096,
    CIVIL_ERA_DIV, CIVIL_MONTH_SHIFT_JAN, CIVIL_MONTH_SHIFT_MAR, CIVIL_MP_DIV,
    CIVIL_MP_NUM_A, CIVIL_MP_NUM_B, CIVIL_YEAR_ADJ_IF_LE_FEB, CIVIL_YOE_DIV_4,
    CIVIL_YOE_DIV_100, CIVIL_YOE_DIV_365, DOS_CIVIL_EPOCH_DAYS_OFFSET,
    DOS_DATE_MONTH_SHIFT, DOS_DATE_YEAR_SHIFT, DOS_ERA_DAYS, DOS_SECS_PER_DAY,
    DOS_SECS_PER_HOUR, DOS_SECS_PER_MIN, DOS_TIME_HOUR_SHIFT,
    DOS_TIME_MIN_SHIFT, DOS_TIME_SECONDS_DIVISOR, DOS_YEAR_BASE_1980,
    DOS_YEAR_MAX_OFFSET, MILLIS_PER_SECOND, ZIP_CDH_SIG, ZIP_DEFAULT_NAME,
    ZIP_EOCD_SIG, ZIP_GP_FLAG_UTF8, ZIP_LFH_SIG, ZIP_VERSION_20,
};
use serde::Deserialize;
use std::collections::HashSet;

use super::state::AppState;
use serde_json::from_str;

#[derive(Deserialize)]
pub struct ZipRequest {
    pub ids: Vec<String>,
}

fn sanitize_filename(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        ZIP_DEFAULT_NAME.to_string()
    } else {
        out
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn dos_datetime(ms: u64) -> (u16, u16) {
    let secs = (ms / MILLIS_PER_SECOND) as i64;
    let z = secs.div_euclid(DOS_SECS_PER_DAY) + DOS_CIVIL_EPOCH_DAYS_OFFSET;
    let era = if z >= 0 { z } else { z - DOS_ERA_DAYS + 1 } / DOS_ERA_DAYS;
    let doe = z - era * DOS_ERA_DAYS;
    let yoe = (doe - doe / CIVIL_DOE_DIV_1460 + doe / CIVIL_DOE_DIV_36524
        - doe / CIVIL_DOE_DIV_146096)
        / CIVIL_YOE_DIV_365;
    let mut y = yoe + era * CIVIL_ERA_DIV;
    let doy = doe
        - (CIVIL_YOE_DIV_365 * yoe + yoe / CIVIL_YOE_DIV_4
            - yoe / CIVIL_YOE_DIV_100);
    let mp = (CIVIL_MP_DIV * doy + CIVIL_MP_NUM_B) / CIVIL_MP_NUM_A;
    let d = doy - (CIVIL_MP_NUM_A * mp + CIVIL_MP_NUM_B) / CIVIL_MP_DIV + 1;
    let m = if mp < 10 {
        mp + CIVIL_MONTH_SHIFT_MAR
    } else {
        mp - CIVIL_MONTH_SHIFT_JAN
    };
    if m <= CIVIL_YEAR_ADJ_IF_LE_FEB {
        y += 1;
    }
    let sod = secs.rem_euclid(DOS_SECS_PER_DAY);
    let hh = sod / DOS_SECS_PER_HOUR;
    let mm = (sod % DOS_SECS_PER_HOUR) / DOS_SECS_PER_MIN;
    let ss = sod % DOS_SECS_PER_MIN;
    let year = (y.max(DOS_YEAR_BASE_1980) - DOS_YEAR_BASE_1980)
        .min(DOS_YEAR_MAX_OFFSET) as u16;
    let date = (year << DOS_DATE_YEAR_SHIFT)
        | ((m as u16) << DOS_DATE_MONTH_SHIFT)
        | d as u16;
    let time = ((hh as u16) << DOS_TIME_HOUR_SHIFT)
        | ((mm as u16) << DOS_TIME_MIN_SHIFT)
        | ((ss as u16) / DOS_TIME_SECONDS_DIVISOR);
    (time, date)
}

fn build_zip(entries: &[(String, Vec<u8>, u64)]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for (name, data, ts_ms) in entries {
        let name_bytes = name.as_bytes();
        let (time, date) = dos_datetime(*ts_ms);
        let crc = crc32(data);
        let offset = out.len() as u32;
        out.extend_from_slice(&ZIP_LFH_SIG.to_le_bytes());
        out.extend_from_slice(&ZIP_VERSION_20.to_le_bytes());
        out.extend_from_slice(&ZIP_GP_FLAG_UTF8.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&time.to_le_bytes());
        out.extend_from_slice(&date.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        central.extend_from_slice(&ZIP_CDH_SIG.to_le_bytes());
        central.extend_from_slice(&ZIP_VERSION_20.to_le_bytes());
        central.extend_from_slice(&ZIP_VERSION_20.to_le_bytes());
        central.extend_from_slice(&ZIP_GP_FLAG_UTF8.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&time.to_le_bytes());
        central.extend_from_slice(&date.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let count = entries.len() as u16;
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

pub async fn download_zip(
    State(st): State<AppState>,
    Json(body): Json<ZipRequest>,
) -> impl IntoResponse {
    let jsons = match st.store.get_records_json_by_ids(body.ids).await {
        Ok(v) => v,
        Err(e) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                .into_response();
        }
    };
    if jsons.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut used: HashSet<String> = HashSet::new();
    let mut entries: Vec<(String, Vec<u8>, u64)> =
        Vec::with_capacity(jsons.len());
    for j in jsons {
        let rec: Record = match from_str(&j) {
            Ok(r) => r,
            Err(e) => {
                return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                    .into_response();
            }
        };
        let base = format!(
            "{}_{}_{}",
            rec.site,
            rec.device.as_deref().unwrap_or("unknown-device"),
            rec.time
        );
        let base = sanitize_filename(&base);
        let name = if used.insert(base.clone()) {
            format!("{}.txt", base)
        } else {
            format!("{}-{}.txt", base, sanitize_filename(&rec.record_id))
        };
        entries.push((name, format_letter(&rec).into_bytes(), rec.ts_ms));
    }
    let bytes = build_zip(&entries);
    Response::builder()
        .status(200)
        .header("content-type", "application/zip")
        .header(
            "content-disposition",
            "attachment; filename=\"records.zip\"",
        )
        .body(Body::from(bytes))
        .unwrap()
}
