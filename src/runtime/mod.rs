//! Minimal data-plane: mixed inbound + rule match + basic outbounds.

mod engine;
mod group;
mod inbound;
mod outbound;
mod policy;
mod router;
mod ss;
mod stream;
mod trojan;

pub use engine::{run, RunOptions};
pub use group::PolicyEngine;
pub use policy::{GroupDef, GroupKind, PolicyTable};
