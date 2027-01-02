//! Mixed inbound: sniff first byte to choose HTTP vs SOCKS5.

use crate::runtime::ProxyAuth;
use crate::runtime::group::PolicyEngine;
use crate::runtime::process::ProcessMetadata;
use crate::runtime::stats::ConnectionLog;
use anyhow::{Result, bail};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tracing::debug;

use super::http;
use super::socks5;
use super::{ActivityStream, ConnectionActivity, InboundCtx, enforce_idle_timeout};

/// How a mixed, HTTP or SOCKS listener accepts its clients.
pub struct ListenerSettings<'a> {
    /// `mixed`, `http`, `socks`, `wifi-http` or `wifi-socks`.
    pub kind: &'a str,
    pub proxy_auth: Option<ProxyAuth>,
    pub tcp_idle_timeout: Duration,
    pub udp_session_idle_timeout: Duration,
}

pub async fn handle_connection(
    client: TcpStream,
    peer: SocketAddr,
    snap: &impl super::InboundSnapshot,
    conn_log: Arc<ConnectionLog>,
    listener: ListenerSettings<'_>,
    process: ProcessMetadata,
) -> Result<()> {
    let ListenerSettings {
        kind: listener_kind,
        proxy_auth,
        tcp_idle_timeout,
        udp_session_idle_timeout,
    } = listener;
    let local_addr = client.local_addr()?;
    let local_ip = local_addr.ip().to_canonical();
    let in_port = local_addr.port();
    let (activity, activity_receiver) = ConnectionActivity::channel();
    let client = conn_log
        .runtime_metrics()
        .tcp_traffic_context()
        .meter(client);
    let client = ActivityStream::new(client, activity.clone());
    let general = Arc::clone(snap.general());
    let proxy_auth = proxy_auth.or_else(|| {
        (listener_kind == "wifi-http")
            .then(|| general.wifi_access_http_auth.clone())
            .flatten()
            .map(|(username, password)| ProxyAuth::new(username, password))
    });
    let ctx = InboundCtx {
        router: Arc::clone(snap.router()),
        general,
        dns: Arc::clone(snap.dns()),
        geoip: Arc::clone(snap.geoip()),
        proxy_auth,
        in_port,
        activity: activity.clone(),
        udp_session_idle_timeout,
        http_inspect: Arc::clone(snap.http_inspect()),
        http_capture: conn_log.http_capture(),
        process,
    };
    let result = enforce_idle_timeout(
        handle_connection_inner(
            client,
            peer,
            local_ip,
            ctx,
            Arc::clone(snap.engine()),
            Arc::clone(&conn_log),
            listener_kind,
        ),
        activity_receiver,
        tcp_idle_timeout,
    )
    .await;
    if let Err(error) = &result
        && let Some(timeout) = super::idle_timeout_duration(error)
    {
        if let Some(connection_id) = activity.connection_id() {
            conn_log.finish_idle_timeout(connection_id).await;
        }
        debug!(
            %peer,
            timeout_ms = timeout.as_millis(),
            "connection closed after idle timeout"
        );
        return Ok(());
    }
    result
}

async fn handle_connection_inner(
    mut client: ActivityStream<spike_transport::MeteredStream<TcpStream>>,
    peer: SocketAddr,
    local_ip: IpAddr,
    ctx: InboundCtx,
    engine: Arc<PolicyEngine>,
    conn_log: Arc<ConnectionLog>,
    listener_kind: &str,
) -> Result<()> {
    // Read the initial request/handshake packet in one syscall instead of
    // sniffing a single byte and issuing extra reads immediately afterward.
    let mut initial = [0u8; 512];
    let n = client.read(&mut initial).await?;
    if n == 0 {
        return Ok(());
    }

    match protocol_for_listener(listener_kind, initial[0])? {
        InboundProtocol::Socks5 => {
            debug!(listener = listener_kind, "inbound: SOCKS5");
            socks5::handle_socks5(client, peer, local_ip, &initial[..n], ctx, engine, conn_log)
                .await
        }
        InboundProtocol::Http => {
            debug!(listener = listener_kind, "inbound: HTTP");
            http::handle_http(client, peer, &initial[..n], ctx, engine, conn_log).await
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InboundProtocol {
    Http,
    Socks5,
}

fn protocol_for_listener(listener_kind: &str, first: u8) -> Result<InboundProtocol> {
    match listener_kind {
        "http" | "wifi-http" => Ok(InboundProtocol::Http),
        "socks" | "wifi-socks" => Ok(InboundProtocol::Socks5),
        "mixed" => Ok(if first == 0x05 {
            InboundProtocol::Socks5
        } else {
            InboundProtocol::Http
        }),
        other => bail!("unknown inbound listener kind `{other}`"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_listeners_do_not_protocol_sniff() {
        assert_eq!(
            protocol_for_listener("http", 0x05).unwrap(),
            InboundProtocol::Http
        );
        assert_eq!(
            protocol_for_listener("wifi-http", 0x05).unwrap(),
            InboundProtocol::Http
        );
        assert_eq!(
            protocol_for_listener("socks", b'G').unwrap(),
            InboundProtocol::Socks5
        );
        assert_eq!(
            protocol_for_listener("wifi-socks", b'G').unwrap(),
            InboundProtocol::Socks5
        );
    }

    #[test]
    fn mixed_listener_sniffs_first_byte() {
        assert_eq!(
            protocol_for_listener("mixed", 0x05).unwrap(),
            InboundProtocol::Socks5
        );
        assert_eq!(
            protocol_for_listener("mixed", b'G').unwrap(),
            InboundProtocol::Http
        );
    }
}
