mod http;
mod mixed;
mod socks5;

pub use mixed::handle_connection;

use crate::runtime::dns::DnsResolver;
use crate::runtime::general::GeneralSettings;
use crate::runtime::geoip::GeoDb;
use crate::runtime::router::Router;
use std::sync::Arc;

/// Resolve policy: General pre-rule overrides then async rule match (DNS + GEOIP).
pub(crate) async fn resolve_policy(
    general: &GeneralSettings,
    router: &Router,
    dns: &DnsResolver,
    geoip: &GeoDb,
    host: &str,
    port: u16,
) -> String {
    if let Some(p) = general.pre_rule_policy(host) {
        return p.to_string();
    }
    router
        .match_policy_async(host, port, Some(dns), Some(geoip))
        .await
}

/// Shared context for inbound handlers.
#[derive(Clone)]
pub(crate) struct InboundCtx {
    pub router: Arc<Router>,
    pub general: Arc<GeneralSettings>,
    pub dns: Arc<DnsResolver>,
    pub geoip: Arc<GeoDb>,
    /// When set (wifi-http listener), require HTTP proxy basic auth.
    pub http_proxy_auth: Option<(String, String)>,
}
