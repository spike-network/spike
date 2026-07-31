//! Minimal data-plane: mixed inbound + rule match + basic outbounds.

mod engine;
mod inbound;
mod outbound;
mod router;

pub use engine::{run, RunOptions};
