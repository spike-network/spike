//! Minimal data-plane: mixed inbound + rule match + basic outbounds.

mod engine;
mod inbound;
mod outbound;
mod router;
mod ss;
mod stream;

pub use engine::{run, RunOptions};
