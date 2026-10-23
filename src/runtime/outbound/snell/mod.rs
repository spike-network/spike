//! Core adapter for Snell physical dialing and transport wrapping.
//!
//! Wire framing, cryptography, and protocol stream state machines live in
//! `spike-snell`. Core retains routing, TCP/obfs setup, and v6 reuse state.

use crate::runtime::stream::AnyStream;
use anyhow::{Context, Result};

#[cfg(feature = "bench-internals")]
pub use spike_snell::bench;
pub use spike_snell::{
    SnellConn, SnellLegacyConn, dial_snell_over, encode_quic_proxy_envelope, is_reply_error,
};
#[allow(dead_code)]
pub type ReplyError = spike_snell::ReplyError;

pub(crate) mod ech;
pub(crate) mod v6;

/// Dial the v1-v5 Snell path over TCP and open a tunnel to target.
///
/// v6 uses [`spike_snell::v6::SnellV6Client`] directly because its handshake
/// and optional reuse session have different lifecycle semantics.
#[allow(clippy::too_many_arguments)] // dial params mirror the profile schema
pub async fn dial_snell(
    server: &str,
    port: u16,
    psk: &str,
    version: u8,
    reuse: bool,
    obfs: Option<&str>,
    obfs_host: Option<&str>,
    obfs_uri: Option<&str>,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let tcp = crate::runtime::outbound::tcp_connect(server, port, opts)
        .await
        .with_context(|| format!("snell connect {server}:{port}"))?;
    let host = obfs_host.unwrap_or(server);
    let stream = crate::runtime::outbound::simple_obfs::wrap_obfs(
        AnyStream::new(tcp),
        obfs,
        host,
        port,
        obfs_uri,
    )
    .await?;
    spike_snell::dial_snell_over(stream, psk, version, reuse, target_host, target_port).await
}
