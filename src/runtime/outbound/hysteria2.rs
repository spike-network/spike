//! Hysteria2 forwarding adapter backed by the client in `spike-quic`.
//!
//! Protocol: https://v2.hysteria.network/docs/developers/Protocol/
//!
//! The extracted client owns QUIC, HTTP/3 authentication, TCP framing, and
//! UDP session state. This module keeps the core runtime's policy, metrics,
//! error classification, and relay boundaries.

use crate::runtime::outbound::AnyStream;
use crate::runtime::transport::PolicyDatagram;
use anyhow::{Context, Result};
pub use spike_quic::hysteria2::Hy2Config;
pub(crate) use spike_quic::hysteria2::Hy2UdpLease;
use spike_quic::hysteria2::{Hy2Client, TargetRejected};
use spike_quic::resolver::Resolver;
use std::sync::{Arc, OnceLock};

static CLIENT: OnceLock<Hy2Client> = OnceLock::new();

fn client() -> &'static Hy2Client {
    CLIENT.get_or_init(|| {
        let resolver: Resolver = Arc::new(|host, port, opts| {
            Box::pin(async move { super::resolve_addresses(&host, port, opts).await })
        });
        Hy2Client::new(
            super::pool_metrics::telemetry("hysteria2-tcp"),
            super::pool_metrics::telemetry("hysteria2-udp"),
            resolver,
        )
    })
}

fn map_target_rejection(error: anyhow::Error) -> anyhow::Error {
    match error.downcast::<TargetRejected>() {
        Ok(rejection) => super::target_dial_rejected("hysteria2 TCP", rejection.message),
        Err(error) => error,
    }
}

/// Open a TCP tunnel to `target_host:target_port` via Hysteria2.
pub async fn dial_hysteria2(
    cfg: &Hy2Config,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
    scope: &str,
) -> Result<AnyStream> {
    client()
        .dial_tcp(cfg, target_host, target_port, opts, scope, None)
        .await
        .map_err(map_target_rejection)
}

pub(crate) async fn dial_hysteria2_over_policy(
    cfg: &Hy2Config,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
    scope: &str,
    datagram: PolicyDatagram,
) -> Result<AnyStream> {
    client()
        .dial_tcp(cfg, target_host, target_port, opts, scope, Some(datagram))
        .await
        .map_err(map_target_rejection)
}

pub(crate) async fn connect_hysteria2_udp(
    cfg: &Hy2Config,
    opts: crate::runtime::outbound::DialOptions,
    scope: &str,
) -> Result<Hy2UdpLease> {
    client().lease_udp(cfg, opts, scope, None).await
}

pub(crate) async fn connect_hysteria2_udp_over_policy(
    cfg: &Hy2Config,
    opts: crate::runtime::outbound::DialOptions,
    scope: &str,
    datagram: PolicyDatagram,
) -> Result<Hy2UdpLease> {
    client().lease_udp(cfg, opts, scope, Some(datagram)).await
}

/// Drop cached sessions whose runtime scope starts with `prefix`.
pub(crate) fn clear_session_scopes(prefix: &str) {
    client().clear_session_scopes(prefix);
}

/// One-shot Hysteria2 UDP relay over QUIC datagrams.
///
/// Wire UDPMessage: `session_id(u32) | pkt_id(u16) | frag_id(u8) | frag_count(u8)
/// | varint(addr_len) | addr | payload`.
#[allow(dead_code)]
pub async fn udp_exchange(
    cfg: &Hy2Config,
    target_host: &str,
    target_port: u16,
    payload: &[u8],
    opts: crate::runtime::outbound::DialOptions,
) -> Result<Vec<u8>> {
    let mut conn = client().connect_udp(cfg, opts).await?;
    conn.send(target_host, target_port, payload).await?;
    let (_host, _port, data) = tokio::time::timeout(std::time::Duration::from_secs(5), conn.recv())
        .await
        .context("hysteria2-udp recv timeout")??;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn typed_target_rejection_maps_through_caller_context() {
        let error = anyhow::Error::new(TargetRejected {
            message: "target unavailable".to_string(),
        })
        .context("caller-added context");
        let mapped = map_target_rejection(error);
        assert!(super::super::is_target_dial_rejection(&mapped));
        assert_eq!(
            mapped.to_string(),
            "hysteria2 TCP target dial rejected: target unavailable"
        );
    }

    #[test]
    fn ordinary_wrapped_transport_error_keeps_type_and_context() {
        let error = anyhow::Error::new(io::Error::new(io::ErrorKind::ConnectionReset, "reset"))
            .context("caller-added context");
        let mapped = map_target_rejection(error);
        assert!(!super::super::is_target_dial_rejection(&mapped));
        assert!(mapped.chain().any(|cause| cause.is::<io::Error>()));
        assert!(
            mapped
                .chain()
                .any(|cause| cause.to_string() == "caller-added context")
        );
    }
}
