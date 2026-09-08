//! Core adapter for the shared HTTP/3 CONNECT transport.
//!
//! The extracted client owns QUIC/TLS setup, HTTP/3 framing, pooled session
//! reuse, and CONNECT stream/datagram state. Core retains resolver injection,
//! policy datagram construction, telemetry ownership, and runtime-scope
//! invalidation.

use crate::runtime::outbound::AnyStream;
use crate::runtime::transport::PolicyDatagram;
use anyhow::Result;
use http::Request;
use spike_quic::h3_connect::H3Client;
use spike_quic::resolver::Resolver;
use std::sync::{Arc, OnceLock};

pub(crate) use spike_quic::h3_connect::{H3ConnectConfig, H3ConnectUdp, PolicyDatagramDial};

static CLIENT: OnceLock<H3Client> = OnceLock::new();

fn client() -> &'static H3Client {
    CLIENT.get_or_init(|| {
        let resolver: Resolver = Arc::new(|host, port, opts| {
            Box::pin(async move { super::resolve_addresses(&host, port, opts).await })
        });
        H3Client::new(super::pool_metrics::telemetry("h3-connect"), resolver)
    })
}

pub(crate) fn clear_session_scopes(prefix: &str) {
    client().clear_session_scopes(prefix);
}

/// Build an HTTP/3 CONNECT request for a target authority.
pub(crate) use spike_quic::h3_connect::tcp_connect_request;

/// Open a native HTTP/3 CONNECT stream.
pub(crate) async fn open_stream(
    config: &H3ConnectConfig,
    scope: &str,
    request: Request<()>,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    client()
        .open_stream(config, scope, request, opts, None)
        .await
}

/// Open an HTTP/3 CONNECT stream over a policy-owned UDP datagram.
pub(crate) async fn open_stream_over_policy(
    config: &H3ConnectConfig,
    scope: &str,
    request: Request<()>,
    opts: crate::runtime::outbound::DialOptions,
    datagram: PolicyDatagram,
) -> Result<AnyStream> {
    client()
        .open_stream(config, scope, request, opts, Some(datagram))
        .await
}

/// Open a native HTTP/3 CONNECT-UDP flow.
pub(crate) async fn open_connect_udp(
    config: &H3ConnectConfig,
    scope: &str,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<H3ConnectUdp> {
    client()
        .open_connect_udp(config, scope, target_host, target_port, opts, None)
        .await
}

/// Open an HTTP/3 CONNECT-UDP flow over a policy-owned datagram factory.
pub(crate) async fn open_connect_udp_over_policy_dial(
    config: &H3ConnectConfig,
    scope: &str,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
    dial: PolicyDatagramDial,
) -> Result<H3ConnectUdp> {
    client()
        .open_connect_udp(config, scope, target_host, target_port, opts, Some(dial))
        .await
}
