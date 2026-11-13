use axum::response::Html;

pub const INDEX_HTML: &str = include_str!("../../../../web/ui/index.html");

pub async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}
