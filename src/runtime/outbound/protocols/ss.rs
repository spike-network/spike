//! Shadowsocks reexports used by the runtime.
//!
//! Framing, cryptography, stream wrappers, and UDP sessions live in the
//! standalone `spike-shadowsocks` crate. The outbound dispatcher connects
//! and applies simple-obfs before handing the stream to `dial_ss_over`.

#[cfg(feature = "bench-internals")]
pub use spike_shadowsocks::bench;
pub use spike_shadowsocks::{Ss2022UdpSession, SsAead2017Udp, SsMethod, dial_ss_over};
pub(crate) use spike_shadowsocks::{SsStreamUdp, encode_addr, parse_addr};
