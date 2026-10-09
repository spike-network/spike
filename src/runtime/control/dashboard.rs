//! Optional static dashboard assets supplied by an application embedder.

use axum::body::Body;
use axum::http::{HeaderMap, StatusCode, header};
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
    identity: Option<[&'static [u8]; 3]>,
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
            identity: None,
        }
    }

    /// Supply identity representations for clients that cannot decode Brotli.
    pub const fn with_uncompressed(
        mut self,
        index_html: &'static [u8],
        ui_js: &'static [u8],
        ui_css: &'static [u8],
    ) -> Self {
        self.identity = Some([index_html, ui_js, ui_css]);
        self
    }

    pub(crate) fn serve_index(self, headers: &HeaderMap) -> Response {
        response(
            "text/html; charset=utf-8",
            "no-store, max-age=0",
            self.index_html_br,
            self.identity.map(|assets| assets[0]),
            headers,
        )
    }

    pub(crate) fn serve_asset(self, name: &str, headers: &HeaderMap) -> Option<Response> {
        match name {
            "ui.js" => Some(response(
                "text/javascript; charset=utf-8",
                "no-store, max-age=0",
                self.ui_js_br,
                self.identity.map(|assets| assets[1]),
                headers,
            )),
            "ui.css" => Some(response(
                "text/css; charset=utf-8",
                "no-store, max-age=0",
                self.ui_css_br,
                self.identity.map(|assets| assets[2]),
                headers,
            )),
            _ => None,
        }
    }
}

fn response(
    content_type: &'static str,
    cache: &'static str,
    compressed: &'static [u8],
    identity: Option<&'static [u8]>,
    headers: &HeaderMap,
) -> Response {
    let (br_quality, identity_quality) = encoding_quality(headers);
    let identity_quality = if identity.is_some() {
        identity_quality
    } else {
        0
    };
    let brotli = br_quality > 0 && br_quality >= identity_quality;
    let mut builder = Response::builder().header(header::VARY, "Accept-Encoding");
    if !brotli && identity_quality == 0 {
        return builder
            .status(StatusCode::NOT_ACCEPTABLE)
            .body(Body::empty())
            .expect("static response headers are valid");
    }
    let bytes = if brotli {
        builder = builder.header(header::CONTENT_ENCODING, "br");
        compressed
    } else {
        identity.expect("identity representation was selected")
    };
    builder
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, cache)
        .body(Body::from(bytes))
        .expect("static response headers are valid")
}

/// Prefer identity when no encoding is advertised. Explicit entries override '*'.
fn encoding_quality(headers: &HeaderMap) -> (u16, u16) {
    let mut br = None;
    let mut identity = None;
    let mut wildcard = None;
    for value in headers.get_all(header::ACCEPT_ENCODING) {
        let Ok(value) = value.to_str() else { continue };
        for item in value.split(',') {
            let mut parts = item.split(';');
            let coding = parts.next().unwrap_or_default().trim();
            let quality = parts
                .find_map(|part| {
                    let (name, value) = part.trim().split_once('=')?;
                    name.trim()
                        .eq_ignore_ascii_case("q")
                        .then(|| qvalue(value.trim()))
                })
                .unwrap_or(1000);
            let target = if coding.eq_ignore_ascii_case("br") {
                &mut br
            } else if coding.eq_ignore_ascii_case("identity") {
                &mut identity
            } else if coding == "*" {
                &mut wildcard
            } else {
                continue;
            };
            *target = Some(target.unwrap_or(0).max(quality));
        }
    }
    (
        br.or(wildcard).unwrap_or(0),
        identity.unwrap_or(if wildcard == Some(0) { 0 } else { 1000 }),
    )
}

fn qvalue(value: &str) -> u16 {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if fraction.len() > 3 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return 0;
    }
    match whole {
        "1" if fraction.bytes().all(|byte| byte == b'0') => 1000,
        "0" => fraction.parse::<u16>().unwrap_or(0) * 10_u16.pow(3 - fraction.len() as u32),
        _ => 0,
    }
}
