//! Mixed inbound: sniff first byte to choose HTTP vs SOCKS5.

use crate::runtime::dns::DnsResolver;
use crate::runtime::general::GeneralSettings;
use crate::runtime::geoip::GeoDb;
use crate::runtime::group::PolicyEngine;
use crate::runtime::router::Router;
use crate::runtime::stats::ConnectionLog;
use anyhow::Result;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tracing::debug;

use super::InboundCtx;
use super::http;
use super::socks5;

#[allow(clippy::too_many_arguments)] // inbound context bundle passed explicitly
pub async fn handle_connection(
    mut client: TcpStream,
    peer: SocketAddr,
    router: Arc<Router>,
    engine: Arc<PolicyEngine>,
    conn_log: Arc<ConnectionLog>,
    general: Arc<GeneralSettings>,
    dns: Arc<DnsResolver>,
    geoip: Arc<GeoDb>,
    listener_kind: &str,
) -> Result<()> {
    let mut first = [0u8; 1];
    let n = client.read(&mut first).await?;
    if n == 0 {
        return Ok(());
    }

    let http_proxy_auth = if listener_kind == "wifi-http" {
        general.wifi_access_http_auth.clone()
    } else {
        None
    };
    let ctx = InboundCtx {
        router,
        general,
        dns,
        geoip,
        http_proxy_auth,
    };

    if first[0] == 0x05 {
        debug!(listener = listener_kind, "mixed: SOCKS5");
        socks5::handle_socks5(client, peer, &first[..n], ctx, engine, conn_log).await
    } else {
        debug!(listener = listener_kind, "mixed: HTTP");
        http::handle_http(client, peer, &first[..n], ctx, engine, conn_log).await
    }
}
