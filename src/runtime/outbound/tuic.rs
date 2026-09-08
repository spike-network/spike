//! TUIC client (v4 token / v5 UUID+password) over QUIC.
//!
//! - Surge `token=...` → protocol v4: Authenticate with BLAKE3(token)
//! - `uuid=` + `password=` → protocol v5: Authenticate with TLS exporter token
//!
//! Spec v5: https://github.com/tuic-protocol/tuic/blob/master/SPEC.md

use crate::runtime::outbound::AnyStream;
use crate::runtime::transport::PolicyDatagram;
use anyhow::{Context, Result};
use spike_quic::resolver::Resolver;
pub use spike_quic::tuic::TuicConfig;
pub(crate) use spike_quic::tuic::{TuicClient, TuicUdpLease};
use std::sync::{Arc, OnceLock};

static CLIENT: OnceLock<TuicClient> = OnceLock::new();

fn client() -> &'static TuicClient {
    CLIENT.get_or_init(|| {
        let resolver: Resolver = Arc::new(|host, port, opts| {
            Box::pin(async move { super::resolve_addresses(&host, port, opts).await })
        });
        TuicClient::new(
            super::pool_metrics::telemetry("tuic-tcp"),
            super::pool_metrics::telemetry("tuic-udp"),
            resolver,
        )
    })
}

/// Open a TCP tunnel to `target_host:target_port` via TUIC.
pub async fn dial_tuic(
    cfg: &TuicConfig,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
    scope: &str,
) -> Result<AnyStream> {
    client()
        .dial_tcp(cfg, target_host, target_port, opts, scope, None)
        .await
}

pub(crate) async fn dial_tuic_over_policy(
    cfg: &TuicConfig,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
    scope: &str,
    datagram: PolicyDatagram,
) -> Result<AnyStream> {
    client()
        .dial_tcp(cfg, target_host, target_port, opts, scope, Some(datagram))
        .await
}

pub(crate) async fn connect_tuic_udp(
    cfg: &TuicConfig,
    opts: crate::runtime::outbound::DialOptions,
    scope: &str,
) -> Result<TuicUdpLease> {
    client().lease_udp(cfg, opts, scope, None).await
}

pub(crate) async fn connect_tuic_udp_over_policy(
    cfg: &TuicConfig,
    opts: crate::runtime::outbound::DialOptions,
    scope: &str,
    datagram: PolicyDatagram,
) -> Result<TuicUdpLease> {
    client().lease_udp(cfg, opts, scope, Some(datagram)).await
}

/// Drop cached sessions whose runtime scope starts with `prefix`.
pub(crate) fn clear_session_scopes(prefix: &str) {
    client().clear_session_scopes(prefix);
}

/// One-shot TUIC UDP packet over a v4 or v5 QUIC native datagram.
#[allow(dead_code)] // kept for the UDP relay path (not yet wired)
pub async fn udp_exchange(
    cfg: &TuicConfig,
    target_host: &str,
    target_port: u16,
    payload: &[u8],
    opts: crate::runtime::outbound::DialOptions,
) -> Result<Vec<u8>> {
    let mut conn = client().connect_udp(cfg, opts).await?;
    conn.send(target_host, target_port, payload).await?;
    let (_host, _port, data) = tokio::time::timeout(std::time::Duration::from_secs(5), conn.recv())
        .await
        .context("tuic-udp recv timeout")??;
    Ok(data)
}
