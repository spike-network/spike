//! Core adapter for VMess physical dialing and optional transport wrapping.
//!
//! VMess framing, cryptography, and stream state machines live in the
//! standalone `spike-vmess` crate. This module keeps core-owned connection
//! orchestration and compatibility entrypoints.

use crate::runtime::outbound::ws::WsSettings;
use crate::runtime::transport::tls::{
    TlsSettings, resolve_sni, wrap_tls_stream_proxy_configured_with_identity,
};
use anyhow::{Context, Result};
use spike_transport::AnyStream;

#[cfg(feature = "bench-internals")]
pub use spike_vmess::bench;
pub use spike_vmess::{VmessSecurity, dial_vmess_over};

/// A VMess server and the TLS and WebSocket layers that reach it.
#[derive(Clone, Copy, Debug)]
pub struct VmessEndpoint<'a> {
    pub server: &'a str,
    pub port: u16,
    pub uuid: &'a str,
    pub security: VmessSecurity,
    /// Non-AEAD header (`vmess-aead=false`).
    pub legacy: bool,
    pub use_tls: bool,
    /// Its SNI also names the WebSocket host when TLS is off.
    pub tls: TlsSettings<'a>,
    pub ws: Option<WsSettings<'a>>,
}

impl VmessEndpoint<'_> {
    /// Applies the optional TLS and WebSocket layers to a stream that already
    /// reaches the server, directly or through a policy chain.
    pub async fn wrap(&self, mut stream: AnyStream) -> Result<AnyStream> {
        if self.use_tls {
            stream = wrap_tls_stream_proxy_configured_with_identity(stream, self.server, self.tls)
                .await
                .context("vmess TLS")?;
        }
        if let Some(ws) = self.ws {
            let (host, _) = resolve_sni(self.server, self.tls.sni);
            stream = ws
                .upgrade(stream, host, self.port)
                .await
                .context("vmess websocket upgrade")?;
        }
        Ok(stream)
    }

    async fn connect(&self, opts: crate::runtime::outbound::DialOptions) -> Result<AnyStream> {
        let tcp = crate::runtime::outbound::tcp_connect(self.server, self.port, opts)
            .await
            .with_context(|| format!("vmess connect {}:{}", self.server, self.port))?;
        self.wrap(AnyStream::new(tcp)).await
    }
}

/// Connect via VMess and open a TCP tunnel to target.
pub async fn dial_vmess(
    endpoint: &VmessEndpoint<'_>,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let stream = endpoint.connect(opts).await?;
    dial_vmess_over(
        stream,
        endpoint.uuid,
        endpoint.security,
        target_host,
        target_port,
        endpoint.legacy,
    )
    .await
}

/// Open a VMess UDP association over TCP/TLS/WS.
///
/// Each write = one UDP datagram payload; each read chunk = one reply datagram.
pub async fn dial_vmess_udp(
    endpoint: &VmessEndpoint<'_>,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let stream = endpoint.connect(opts).await?;
    dial_vmess_udp_over(stream, endpoint, target_host, target_port).await
}

/// Open a VMess UDP association over an already-connected transport.
///
/// The supplied stream reaches the VMess server through an arbitrary TCP
/// policy chain. TLS and optional WebSocket wrapping remain core-owned.
pub async fn dial_vmess_udp_over(
    stream: AnyStream,
    endpoint: &VmessEndpoint<'_>,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    let stream = endpoint.wrap(stream).await?;
    spike_vmess::dial_vmess_udp_over(
        stream,
        endpoint.uuid,
        endpoint.security,
        target_host,
        target_port,
        endpoint.legacy,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn udp_can_start_over_an_existing_transport() {
        let (client, mut server) = tokio::io::duplex(4096);
        let endpoint = VmessEndpoint {
            server: "vmess.test",
            port: 443,
            uuid: "0233d11c-15a4-47d3-ade3-48ffca0ce119",
            security: VmessSecurity::Aes128Gcm,
            legacy: false,
            use_tls: false,
            tls: TlsSettings::default(),
            ws: None,
        };
        let _stream = dial_vmess_udp_over(AnyStream::new(client), &endpoint, "origin.test", 53)
            .await
            .unwrap();

        let mut header = [0u8; 256];
        let length = server.read(&mut header).await.unwrap();
        assert!(length > 32);
    }
}
