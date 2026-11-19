//! Core adapter for VMess physical dialing and optional transport wrapping.
//!
//! VMess framing, cryptography, and stream state machines live in the
//! standalone `spike-vmess` crate. This module keeps core-owned connection
//! orchestration and compatibility entrypoints.

use anyhow::{Context, Result};
use spike_transport::AnyStream;

#[cfg(feature = "bench-internals")]
pub use spike_vmess::bench;
pub use spike_vmess::{VmessSecurity, dial_vmess_over};

/// Connect via VMess and open a TCP tunnel to target.
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge VMess schema
pub async fn dial_vmess(
    server: &str,
    port: u16,
    uuid: &str,
    security: VmessSecurity,
    use_tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&crate::runtime::transport::tls::TlsClientIdentity>,
    legacy: bool,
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
        .with_context(|| format!("vmess connect {server}:{port}"))?;
    let stream = wrap_vmess_transport(
        AnyStream::new(tcp),
        server,
        port,
        use_tls,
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
    .await?;
    spike_vmess::dial_vmess_over(stream, uuid, security, target_host, target_port, legacy).await
}

/// Open a VMess UDP association over TCP/TLS/WS.
///
/// Each write = one UDP datagram payload; each read chunk = one reply datagram.
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge VMess schema
pub async fn dial_vmess_udp(
    server: &str,
    port: u16,
    uuid: &str,
    security: VmessSecurity,
    use_tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&crate::runtime::transport::tls::TlsClientIdentity>,
    legacy: bool,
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
        .with_context(|| format!("vmess connect {server}:{port}"))?;
    let stream = wrap_vmess_transport(
        AnyStream::new(tcp),
        server,
        port,
        use_tls,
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
    .await?;
    spike_vmess::dial_vmess_udp_over(stream, uuid, security, target_host, target_port, legacy).await
}

/// Open a VMess UDP association over an already-connected transport.
///
/// The supplied stream reaches the VMess server through an arbitrary TCP
/// policy chain. TLS and optional WebSocket wrapping remain core-owned.
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge VMess schema
pub async fn dial_vmess_udp_over(
    stream: AnyStream,
    server: &str,
    port: u16,
    uuid: &str,
    security: VmessSecurity,
    use_tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&crate::runtime::transport::tls::TlsClientIdentity>,
    legacy: bool,
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    ws_http_upgrade: bool,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    let stream = wrap_vmess_transport(
        stream,
        server,
        port,
        use_tls,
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
    .await?;
    spike_vmess::dial_vmess_udp_over(stream, uuid, security, target_host, target_port, legacy).await
}

#[allow(clippy::too_many_arguments)] // dial params mirror the Surge VMess schema
async fn wrap_vmess_transport(
    mut stream: AnyStream,
    server: &str,
    port: u16,
    use_tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&crate::runtime::transport::tls::TlsClientIdentity>,
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    ws_http_upgrade: bool,
) -> Result<AnyStream> {
    if use_tls {
        stream = crate::runtime::transport::tls::wrap_tls_stream_proxy_configured_with_identity(
            stream,
            server,
            crate::runtime::transport::tls::TlsSettings {
                sni,
                skip_cert_verify,
                fingerprint: server_cert_fingerprint_sha256,
                alpn,
                verify_name,
                client_identity,
            },
        )
        .await
        .context("vmess TLS")?;
    }
    if ws {
        let path = ws_path.unwrap_or("/");
        let headers = crate::runtime::outbound::ws::parse_ws_headers(ws_headers)?;
        let (host, _) = crate::runtime::transport::tls::resolve_sni(server, sni);
        stream = crate::runtime::outbound::ws::upgrade_transport(
            stream,
            host,
            port,
            path,
            &headers,
            ws_http_upgrade,
        )
        .await
        .context("vmess websocket upgrade")?;
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn udp_can_start_over_an_existing_transport() {
        let (client, mut server) = tokio::io::duplex(4096);
        let _stream = dial_vmess_udp_over(
            AnyStream::new(client),
            "vmess.test",
            443,
            "0233d11c-15a4-47d3-ade3-48ffca0ce119",
            VmessSecurity::Aes128Gcm,
            false,
            None,
            false,
            None,
            &[],
            None,
            None,
            false,
            false,
            None,
            None,
            false,
            "origin.test",
            53,
        )
        .await
        .unwrap();

        let mut header = [0u8; 256];
        let length = server.read(&mut header).await.unwrap();
        assert!(length > 32);
    }
}
