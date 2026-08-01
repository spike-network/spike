mod http;
mod mixed;
mod socks5;

pub use mixed::handle_connection;

use crate::runtime::dns::DnsResolver;
use crate::runtime::general::GeneralSettings;
use crate::runtime::geoip::GeoDb;
use crate::runtime::router::{RequestMeta, Router};
use std::net::SocketAddr;
use std::sync::Arc;

/// Resolve policy with full request context.
pub(crate) async fn resolve_policy_meta(
    general: &GeneralSettings,
    router: &Router,
    dns: &DnsResolver,
    geoip: &GeoDb,
    meta: RequestMeta,
) -> String {
    if let Some(p) = general.pre_rule_policy(&meta.host) {
        return p.to_string();
    }
    router
        .match_meta_async(meta, Some(dns), Some(geoip))
        .await
        .policy
}

/// Convenience: host/port only (TCP defaults).
pub(crate) async fn resolve_policy(
    general: &GeneralSettings,
    router: &Router,
    dns: &DnsResolver,
    geoip: &GeoDb,
    host: &str,
    port: u16,
) -> String {
    resolve_policy_meta(
        general,
        router,
        dns,
        geoip,
        RequestMeta {
            host: host.to_string(),
            port,
            protocol: Some("TCP".into()),
            ..Default::default()
        },
    )
    .await
}

/// Build meta from peer + destination.
pub(crate) fn base_meta(
    peer: SocketAddr,
    host: &str,
    port: u16,
    protocol: &str,
) -> RequestMeta {
    RequestMeta {
        host: host.to_string(),
        port,
        src_ip: Some(peer.ip()),
        in_port: None, // local listen port filled by caller if known
        protocol: Some(protocol.to_ascii_uppercase()),
        network_ssid: std::env::var("SPIKE_SSID").ok().filter(|s| !s.is_empty()),
        ..Default::default()
    }
}

/// Shared context for inbound handlers.
#[derive(Clone)]
pub(crate) struct InboundCtx {
    pub router: Arc<Router>,
    pub general: Arc<GeneralSettings>,
    pub dns: Arc<DnsResolver>,
    pub geoip: Arc<GeoDb>,
    pub http_proxy_auth: Option<(String, String)>,
}
