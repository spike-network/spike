//! Core adapter for Snell transport wrapping and v6 reuse.
//!
//! Wire framing, cryptography, and protocol stream state machines live in
//! `spike-snell`. Core retains routing, TCP/obfs setup, and v6 reuse state.

#[cfg(feature = "bench-internals")]
pub use spike_snell::bench;
pub use spike_snell::{
    SnellConn, SnellLegacyConn, dial_snell_over, encode_quic_proxy_envelope, is_reply_error,
};
#[cfg(test)]
pub type ReplyError = spike_snell::ReplyError;

pub(crate) mod ech;
pub mod v6;
