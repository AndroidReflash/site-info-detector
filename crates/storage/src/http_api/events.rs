use axum::extract::{Query, State};
use axum::response::sse::{Event, KeepAlive, Sse};
use futures_util::stream::Stream;
use futures_util::stream::{select, unfold};
use serde::Deserialize;
use serde_json::json;
use std::convert::Infallible;
use std::pin::Pin;
use std::time::Duration;
use tokio_stream::StreamExt;
use tokio_stream::iter as stream_iter;
use tokio_stream::wrappers::BroadcastStream;

use crate::db::RecordSummary;

use super::state::AppState;
use serde_json::Value as JsonValue;
use serde_json::to_string as to_string_json;
use tokio::time::sleep;

#[derive(Debug, Deserialize, Default)]
pub struct EventsParams {
    pub backfill: Option<i64>,
}

pub async fn events(
    State(st): State<AppState>,
    Query(p): Query<EventsParams>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let mut events_vec: Vec<Result<Event, Infallible>> = Vec::new();
    if let Some(n) = p.backfill {
        if n > 0 {
            if let Ok(items) = st.store.backfill_summaries(n.min(1000)).await {
                for it in items {
                    if let Ok(data) = to_string_json(&summary_event(&it)) {
                        events_vec.push(Ok(Event::default()
                            .event("record")
                            .data(data)));
                    }
                }
            }
        }
    }
    let rx = st.store.subscribe();
    let live = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(it) => to_string_json(&summary_event(&it))
            .ok()
            .map(|data| Ok(Event::default().event("record").data(data))),
        Err(_) => None,
    });
    let store = st.store.clone();
    let counts = unfold((), move |_| {
        let store = store.clone();
        async move {
            sleep(Duration::from_millis(500)).await;
            let total = store.total();
            let ev: Result<Event, Infallible> = Ok(Event::default()
                .event("count")
                .data(format!("{{\"total\":{total}}}")));
            Some((ev, ()))
        }
    });
    let base: Pin<Box<dyn Stream<Item = Result<Event, Infallible>> + Send>> =
        Box::pin(stream_iter(events_vec).chain(live));
    let counts: Pin<Box<dyn Stream<Item = Result<Event, Infallible>> + Send>> =
        Box::pin(counts);
    let stream = select(base, counts);
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keepalive"),
    )
}

fn summary_event(s: &RecordSummary) -> JsonValue {
    json!({
        "id": s.id,
        "ts": s.ts,
        "src": s.src,
        "dst": s.dst,
        "host": s.host,
        "protocol": s.protocol,
    })
}
