use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde::{Deserialize, Serialize};

use super::state::AppState;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum DeleteBody {
    Ids {
        ids: Vec<String>,
    },
    IdRange {
        id_from: Option<String>,
        id_to: Option<String>,
    },
    TsRange {
        ts_from: Option<String>,
        ts_to: Option<String>,
    },
}

#[derive(Serialize)]
pub struct DeleteResponse {
    pub deleted: usize,
}

pub async fn delete_record(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match st.store.delete_by_ids_collect(vec![id]).await {
        Ok(n) => Json(DeleteResponse { deleted: n }).into_response(),
        Err(e) => {
            (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()
        }
    }
}

pub async fn delete_records(
    State(st): State<AppState>,
    Json(body): Json<DeleteBody>,
) -> impl IntoResponse {
    let res = match body {
        DeleteBody::Ids { ids } => st.store.delete_by_ids_collect(ids).await,
        DeleteBody::IdRange { id_from, id_to } => {
            st.store.delete_by_range(id_from, id_to, None, None).await
        }
        DeleteBody::TsRange { ts_from, ts_to } => {
            let a = ts_from
                .as_deref()
                .and_then(|s| super::records::parse_ts_param(s, false));
            let b = ts_to
                .as_deref()
                .and_then(|s| super::records::parse_ts_param(s, true));
            st.store.delete_by_range(None, None, a, b).await
        }
    };
    match res {
        Ok(n) => Json(DeleteResponse { deleted: n }).into_response(),
        Err(e) => {
            (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()
        }
    }
}
