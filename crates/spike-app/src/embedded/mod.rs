//! Brotli-compressed spike-web SPA assets embedded into the application binary.
//!
//! The application build script fingerprints `ui/`, runs the Vite build when
//! needed, and writes the compressed payloads under Cargo's `OUT_DIR`.

pub(crate) mod ui;
