//! Optional static dashboard assets supplied by an application embedder.

use axum::body::Body;
use axum::http::{StatusCode, header};
use axum::response::Response;

/// Brotli-compressed dashboard payloads owned by the application package.
///
/// The core server only knows how to serve these bytes. It does not build or
/// embed the dashboard, which keeps library builds independent of Node.js.
#[derive(Clone, Copy, Debug)]
pub struct DashboardAssets {
    index_html_br: &'static [u8],
    ui_js_br: &'static [u8],
    ui_css_br: &'static [u8],
}

impl DashboardAssets {
    /// Construct a dashboard asset set from static Brotli payloads.
    pub const fn new(
        index_html_br: &'static [u8],
        ui_js_br: &'static [u8],
        ui_css_br: &'static [u8],
    ) -> Self {
        Self {
            index_html_br,
            ui_js_br,
            ui_css_br,
        }
    }

    pub(crate) fn serve_index(self) -> Response {
        response(
            "text/html; charset=utf-8",
            "no-store, max-age=0",
            self.index_html_br,
        )
    }

    pub(crate) fn serve_asset(self, name: &str) -> Option<Response> {
        match name {
            "ui.js" => Some(response(
                "text/javascript; charset=utf-8",
                "no-store, max-age=0",
                self.ui_js_br,
            )),
            "ui.css" => Some(response(
                "text/css; charset=utf-8",
                "no-store, max-age=0",
                self.ui_css_br,
            )),
            _ => None,
        }
    }
}

fn response(content_type: &'static str, cache: &'static str, bytes: &'static [u8]) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_ENCODING, "br")
        .header(header::CACHE_CONTROL, cache)
        .body(Body::from(bytes))
        .expect("static response headers are valid")
}
