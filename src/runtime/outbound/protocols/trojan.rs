//! Trojan TCP client (TLS + Trojan CONNECT header).
//!
//! ```text
//! hex(SHA224(password)) CRLF
//! CMD(1) ATYP DST.ADDR DST.PORT CRLF
//! [payload...]
//! ```

use anyhow::{Context, Result};
use spike_transport::AnyStream;

pub use spike_trojan::{dial_trojan_over, read_udp_packet, write_udp_packet};

use crate::runtime::outbound::ws::WsSettings;
use crate::runtime::transport::tls::{
    TlsSettings, resolve_sni, wrap_tls_stream_proxy_configured_with_identity,
};

/// A Trojan server and the TLS and WebSocket layers that reach it.
#[derive(Clone, Copy, Debug)]
pub struct TrojanEndpoint<'a> {
    pub server: &'a str,
    pub port: u16,
    pub password: &'a str,
    pub tls: TlsSettings<'a>,
    pub ws: Option<WsSettings<'a>>,
}

impl TrojanEndpoint<'_> {
    /// Applies Trojan's TLS and optional WebSocket layers to a stream that
    /// already reaches the server, directly or through a policy chain.
    pub async fn wrap(&self, stream: AnyStream) -> Result<AnyStream> {
        let stream = wrap_tls_stream_proxy_configured_with_identity(stream, self.server, self.tls)
            .await
            .context("trojan TLS")?;
        match self.ws {
            Some(ws) => {
                let (server_name, _) = resolve_sni(self.server, self.tls.sni);
                ws.upgrade(stream, server_name, self.port)
                    .await
                    .context("trojan websocket upgrade")
            }
            None => Ok(stream),
        }
    }

    async fn connect(
        &self,
        opts: crate::runtime::outbound::DialOptions,
        label: &str,
    ) -> Result<AnyStream> {
        let tcp = crate::runtime::outbound::tcp_connect(self.server, self.port, opts)
            .await
            .with_context(|| format!("{label} connect {}:{}", self.server, self.port))?;
        self.wrap(AnyStream::new(tcp)).await
    }
}

/// Dial a Trojan server and open a CONNECT tunnel to target.
pub async fn dial_trojan(
    endpoint: &TrojanEndpoint<'_>,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let stream = endpoint.connect(opts, "trojan").await?;
    dial_trojan_over(stream, endpoint.password, target_host, target_port).await
}

/// Open a Trojan UDP ASSOCIATE tunnel (TLS, optional WebSocket).
pub async fn open_udp_tunnel(
    endpoint: &TrojanEndpoint<'_>,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let stream = endpoint.connect(opts, "trojan-udp").await?;
    spike_trojan::open_udp_association(stream, endpoint.password).await
}

/// Open a Trojan UDP ASSOCIATE tunnel over an already-connected transport.
///
/// The supplied stream reaches the Trojan server through an arbitrary TCP
/// policy chain. Trojan's own TLS and optional WebSocket layers are applied on
/// top of that stream before the UDP association header is written.
pub async fn open_udp_tunnel_over(
    stream: AnyStream,
    endpoint: &TrojanEndpoint<'_>,
) -> Result<AnyStream> {
    let stream = endpoint.wrap(stream).await?;
    spike_trojan::open_udp_association(stream, endpoint.password).await
}
