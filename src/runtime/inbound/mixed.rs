//! Mixed inbound: sniff first byte to choose HTTP vs SOCKS5.

use crate::runtime::ProxyAuth;
use crate::runtime::dns::DnsResolver;
use crate::runtime::general::GeneralSettings;
use crate::runtime::geoip::GeoDb;
use crate::runtime::group::PolicyEngine;
use crate::runtime::process::ProcessMetadata;
use crate::runtime::router::Router;
use crate::runtime::stats::ConnectionLog;
use anyhow::{Result, bail};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tracing::debug;

use super::http;
use super::socks5;
use super::{ActivityStream, ConnectionActivity, InboundCtx, enforce_idle_timeout};

#[allow(clippy::too_many_arguments)] // inbound context bundle passed explicitly
pub async fn handle_connection(
    client: TcpStream,
    peer: SocketAddr,
    router: Arc<Router>,
    engine: Arc<PolicyEngine>,
    conn_log: Arc<ConnectionLog>,
    general: Arc<GeneralSettings>,
    dns: Arc<DnsResolver>,
    geoip: Arc<GeoDb>,
    listener_kind: &str,
    proxy_auth: Option<ProxyAuth>,
    tcp_idle_timeout: Duration,
    udp_session_idle_timeout: Duration,
    http_inspect: Arc<crate::runtime::http_inspect::HttpInspectConfig>,
    process: ProcessMetadata,
) -> Result<()> {
    let in_port = client.local_addr()?.port();
    let (activity, activity_receiver) = ConnectionActivity::channel();
    let client = conn_log
        .runtime_metrics()
        .tcp_traffic_context()
        .meter(client);
    let client = ActivityStream::new(client, activity.clone());
    let result = enforce_idle_timeout(
        handle_connection_inner(
            client,
            peer,
            router,
            engine,
            Arc::clone(&conn_log),
            general,
            dns,
            geoip,
            listener_kind,
            proxy_auth,
            in_port,
            activity.clone(),
            udp_session_idle_timeout,
            http_inspect,
            process,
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

#[allow(clippy::too_many_arguments)]
async fn handle_connection_inner(
    mut client: ActivityStream<spike_transport::MeteredStream<TcpStream>>,
    peer: SocketAddr,
    router: Arc<Router>,
    engine: Arc<PolicyEngine>,
    conn_log: Arc<ConnectionLog>,
    general: Arc<GeneralSettings>,
    dns: Arc<DnsResolver>,
    geoip: Arc<GeoDb>,
    listener_kind: &str,
    proxy_auth: Option<ProxyAuth>,
    in_port: u16,
    activity: ConnectionActivity,
    udp_session_idle_timeout: Duration,
    http_inspect: Arc<crate::runtime::http_inspect::HttpInspectConfig>,
    process: ProcessMetadata,
) -> Result<()> {
    let mut first = [0u8; 1];
    let n = client.read(&mut first).await?;
    if n == 0 {
        return Ok(());
    }

    let proxy_auth = proxy_auth.or_else(|| {
        (listener_kind == "wifi-http")
            .then(|| general.wifi_access_http_auth.clone())
            .flatten()
            .map(|(username, password)| ProxyAuth::new(username, password))
    });
    let ctx = InboundCtx {
        router,
        general,
        dns,
        geoip,
        proxy_auth,
        in_port,
        activity,
        udp_session_idle_timeout,
        http_inspect,
        http_capture: conn_log.http_capture(),
        process,
    };

    match protocol_for_listener(listener_kind, first[0])? {
        InboundProtocol::Socks5 => {
            debug!(listener = listener_kind, "inbound: SOCKS5");
            socks5::handle_socks5(client, peer, first[0], ctx, engine, conn_log).await
        }
        InboundProtocol::Http => {
            debug!(listener = listener_kind, "inbound: HTTP");
            Box::pin(http::handle_http(
                client,
                peer,
                &first[..n],
                ctx,
                engine,
                conn_log,
            ))
            .await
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
