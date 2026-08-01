//! Minimal data-plane: mixed inbound + rule match + basic outbounds.

mod control;
mod dns;
mod engine;
mod general;
mod geoip;
mod group;
mod inbound;
mod listen;
mod outbound;
mod policy;
mod policy_path;
mod remote_cache;
mod router;
mod anytls;
mod brutal;
mod gecko;
mod h2_connect;
pub(crate) mod hysteria2;
mod salamander;
mod simple_obfs;
mod snell;
mod ss;
mod stats;
mod stream;
mod trojan;
mod tuic;
pub(crate) mod udp_relay;
mod vmess;
mod ws;

pub use control::compat_report;
pub use engine::{run, RunOptions};
pub use general::{ControllerAccess, GeneralSettings, LogLevel, SkipPattern};
pub use group::PolicyEngine;
pub use listen::ListenPlan;
pub use policy::{GroupDef, GroupKind, PolicyPathReport, PolicyTable};
pub use policy_path::PolicyPathLoadOptions;
