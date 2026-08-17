//! Serve the embedded spike-web SPA (brotli-compressed).
//!
//! Payloads live next to this file under `ui/`; regenerate with
//! `scripts/build-ui.sh`. Responses carry `Content-Encoding: br` so the
//! browser decompresses them; no runtime brotli dependency is needed.

use axum::body::Body;
use axum::http::{StatusCode, header};
use axum::response::Response;

pub(crate) const INDEX_HTML_BR: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/ui/index.html.br"));
pub(crate) const UI_JS_BR: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ui/assets/ui.js.br"));
pub(crate) const UI_CSS_BR: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/ui/assets/ui.css.br"));

fn response(content_type: &'static str, cache: &'static str, bytes: &'static [u8]) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_ENCODING, "br")
        .header(header::CACHE_CONTROL, cache)
        .body(Body::from(bytes))
        .expect("static response headers are valid")
}

/// SPA entry (`GET /` when the web dashboard is enabled). Served without
/// auth so the browser can load the shell; every API call inside the page
/// still carries the control `Authorization` header.
pub(crate) fn serve_index() -> Response {
    response(
        "text/html; charset=utf-8",
        "no-store, max-age=0",
        INDEX_HTML_BR,
    )
}

/// Content assets under `/assets/` (fixed names from the ui build).
pub(crate) fn serve_asset(name: &str) -> Option<Response> {
    match name {
        "ui.js" => Some(response(
            "text/javascript; charset=utf-8",
            "no-store, max-age=0",
            UI_JS_BR,
        )),
        "ui.css" => Some(response(
            "text/css; charset=utf-8",
            "no-store, max-age=0",
            UI_CSS_BR,
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payloads_are_valid_brotli() {
        // Each payload must decode to a plausible asset; a garbled include
        // (wrong path, uncompressed content) fails the stream header check.
        for (name, bytes) in [
            ("index.html.br", INDEX_HTML_BR),
            ("ui.js.br", UI_JS_BR),
            ("ui.css.br", UI_CSS_BR),
        ] {
            let mut decoder = brotli_decompressor::Decompressor::new(bytes, 4096);
            let mut decoded = Vec::new();
            std::io::Read::read_to_end(&mut decoder, &mut decoded)
                .unwrap_or_else(|error| panic!("{name} is not valid brotli: {error}"));
            assert!(!decoded.is_empty(), "{name} decoded to nothing");
            assert!(decoded.len() > 512, "{name} suspiciously small");
        }
    }

    #[test]
    fn index_html_decompresses_to_the_spa_shell() {
        let mut decoder = brotli_decompressor::Decompressor::new(INDEX_HTML_BR, 4096);
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut decoder, &mut buf)
            .expect("index.html.br must be valid brotli");
        let html = String::from_utf8(buf).expect("index.html must be UTF-8");
        assert!(html.contains("<title>Spike Control</title>"));
        assert!(html.contains("id=\"root\""));
        assert!(html.contains("assets/ui.js"));
    }
}
