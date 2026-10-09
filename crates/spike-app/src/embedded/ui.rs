//! Embedded spike-web SPA payloads supplied to the core control API.
//!
//! The application build script writes these payloads under Cargo's
//! `OUT_DIR`. Brotli and identity payloads are negotiated per request;
//! no runtime decompression dependency is needed.

use spike_core::runtime::DashboardAssets;

pub(crate) const INDEX_HTML_BR: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/ui/index.html.br"));
pub(crate) const UI_JS_BR: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ui/assets/ui.js.br"));
pub(crate) const UI_CSS_BR: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/ui/assets/ui.css.br"));

pub(crate) fn assets() -> DashboardAssets {
    DashboardAssets::new(INDEX_HTML_BR, UI_JS_BR, UI_CSS_BR).with_uncompressed(
        include_bytes!(concat!(env!("OUT_DIR"), "/ui/index.html")),
        include_bytes!(concat!(env!("OUT_DIR"), "/ui/assets/ui.js")),
        include_bytes!(concat!(env!("OUT_DIR"), "/ui/assets/ui.css")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payloads_are_valid_brotli() {
        // A garbled include (wrong path, uncompressed content) fails the
        // stream header check. The HTML payload has a separate structural
        // assertion below, so its validity must not depend on an arbitrary
        // minimum byte count.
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
