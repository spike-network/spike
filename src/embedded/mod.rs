//! Brotli-compressed spike-web SPA assets embedded into the binary.
//!
//! Regenerate with `scripts/build-ui.sh` after changing anything under `ui/`;
//! the `.br` payloads are committed so a plain `cargo build` never needs Node.

pub(crate) mod ui;
