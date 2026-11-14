//! Trojan TCP client (TLS + Trojan CONNECT header).
//!
//! ```text
//! hex(SHA224(password)) CRLF
//! CMD(1) ATYP DST.ADDR DST.PORT CRLF
//! [payload...]
//! ```

use crate::runtime::stream::AnyStream;
use anyhow::{Context, Result};

pub use spike_trojan::{dial_trojan_over, read_udp_packet, write_udp_packet};

// Preserve crate-local paths while callers migrate to the shared transport layer.
#[allow(unused_imports)]
pub(crate) use crate::runtime::transport::tls::{
    TlsClientIdentity, cached_tls_config_alpn, cached_tls_config_alpn_with_identity, resolve_sni,
    wrap_tls_stream_negotiated, wrap_tls_stream_proxy_configured,
    wrap_tls_stream_proxy_configured_with_identity,
};

/// Dial a Trojan server and open a CONNECT tunnel to target.
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge Trojan schema
pub async fn dial_trojan(
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&TlsClientIdentity>,
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    ws_http_upgrade: bool,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let tcp = crate::runtime::outbound::tcp_connect(server, port, opts)
        .await
        .with_context(|| format!("trojan connect {server}:{port}"))?;

    let (server_name, _) = resolve_sni(server, sni);
    let mut stream = wrap_tls_stream_proxy_configured_with_identity(
        AnyStream::new(tcp),
        server,
        sni,
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn,
        verify_name,
        client_identity,
    )
    .await?;
    if ws {
        let path = ws_path.unwrap_or("/");
        let headers = crate::runtime::outbound::ws::parse_ws_headers(ws_headers)?;
        stream = crate::runtime::outbound::ws::upgrade_transport(
            stream,
            server_name,
            port,
            path,
            &headers,
            ws_http_upgrade,
        )
        .await
        .context("trojan websocket upgrade")?;
    }
    dial_trojan_over(stream, password, target_host, target_port).await
}

/// Open a Trojan UDP ASSOCIATE tunnel (TLS, optional WebSocket).
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge Trojan schema
pub async fn open_udp_tunnel(
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&TlsClientIdentity>,
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    ws_http_upgrade: bool,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let tcp = crate::runtime::outbound::tcp_connect(server, port, opts)
        .await
        .with_context(|| format!("trojan-udp connect {server}:{port}"))?;
    open_udp_tunnel_over(
        AnyStream::new(tcp),
        server,
        port,
        password,
        sni,
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn,
        verify_name,
        client_identity,
        ws,
        ws_path,
        ws_headers,
        ws_http_upgrade,
    )
    .await
}

/// Open a Trojan UDP ASSOCIATE tunnel over an already-connected transport.
///
/// The supplied stream reaches the Trojan server through an arbitrary TCP
/// policy chain. Trojan's own TLS and optional WebSocket layers are applied on
/// top of that stream before the UDP association header is written.
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge Trojan schema
pub async fn open_udp_tunnel_over(
    stream: AnyStream,
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&TlsClientIdentity>,
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    ws_http_upgrade: bool,
) -> Result<AnyStream> {
    let (server_name, _) = resolve_sni(server, sni);
    let mut stream = wrap_tls_stream_proxy_configured_with_identity(
        stream,
        server,
        sni,
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn,
        verify_name,
        client_identity,
    )
    .await?;
    if ws {
        let path = ws_path.unwrap_or("/");
        let headers = crate::runtime::outbound::ws::parse_ws_headers(ws_headers)?;
        stream = crate::runtime::outbound::ws::upgrade_transport(
            stream,
            server_name,
            port,
            path,
            &headers,
            ws_http_upgrade,
        )
        .await
        .context("trojan-udp websocket upgrade")?;
    }

    spike_trojan::open_udp_association(stream, password).await
}

/// One-shot Trojan UDP exchange (opens tunnel, one packet, one reply).
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge Trojan schema
#[allow(dead_code)] // kept for the UDP relay path (not yet wired)
pub async fn udp_exchange(
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    ws_http_upgrade: bool,
    target_host: &str,
    target_port: u16,
    payload: &[u8],
    opts: crate::runtime::outbound::DialOptions,
) -> Result<Vec<u8>> {
    let mut stream = open_udp_tunnel(
        server,
        port,
        password,
        sni,
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn,
        verify_name,
        None,
        ws,
        ws_path,
        ws_headers,
        ws_http_upgrade,
        opts,
    )
    .await?;
    write_udp_packet(&mut stream, target_host, target_port, payload).await?;
    let (_h, _p, data) = read_udp_packet(&mut stream).await?;
    Ok(data)
}
