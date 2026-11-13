use axum::Router;
use axum::routing::{get, post};

use crate::db::Store;

use super::delete;
use super::events;
use super::records;
use super::state::AppState;
use super::web_ui;
use super::zip_export;

pub fn router(store: Store) -> Router {
    let state = AppState { store };
    Router::new()
        .route("/", get(web_ui::index))
        .route(
            "/api/records",
            get(records::list_records).delete(delete::delete_records),
        )
        .route(
            "/api/records/:id",
            get(records::get_record).delete(delete::delete_record),
        )
        .route("/api/records/:id/raw", get(records::get_raw))
        .route("/api/records/:id/letter", get(records::get_letter))
        .route("/api/records/zip", post(zip_export::download_zip))
        .route("/api/export", get(records::export_records))
        .route("/api/events", get(events::events))
        .with_state(state)
}
