//! Core adapter for Shadowsocks physical dialing and optional simple-obfs.
//!
//! Framing, cryptography, stream wrappers, and UDP sessions live in the
//! standalone `spike-shadowsocks` crate. This module keeps the core-owned
//! connection orchestration and compatibility reexports used by the runtime.

use crate::runtime::stream::AnyStream;
use anyhow::{Context, Result};

#[cfg(feature = "bench-internals")]
pub use spike_shadowsocks::bench;
pub use spike_shadowsocks::{Ss2022UdpSession, SsAead2017Udp, SsMethod, dial_ss_over};
pub(crate) use spike_shadowsocks::{SsStreamUdp, encode_addr, parse_addr};

/// Connect via Shadowsocks and open a tunnel to target.
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge SS schema
pub async fn dial_ss(
    server: &str,
    port: u16,
    method: SsMethod,
    password: &str,
    obfs: Option<&str>,
    obfs_host: Option<&str>,
    obfs_uri: Option<&str>,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let stream = crate::runtime::outbound::tcp_connect(server, port, opts)
        .await
        .with_context(|| format!("ss connect {server}:{port}"))?;
    let host = obfs_host.unwrap_or(server);
    let stream = crate::runtime::outbound::simple_obfs::wrap_obfs(
        AnyStream::new(stream),
        obfs,
        host,
        port,
        obfs_uri,
    )
    .await?;
    dial_ss_over(stream, method, password, target_host, target_port).await
}
