mod http;
mod mixed;
mod socks5;

pub use mixed::handle_connection;

use crate::runtime::general::GeneralSettings;
use crate::runtime::router::{RequestMeta, Router};
use std::sync::Arc;

/// Resolve policy: General pre-rule overrides (skip-proxy, …) then rule match.
pub(crate) fn resolve_policy(
    general: &GeneralSettings,
    router: &Router,
    host: &str,
    port: u16,
) -> String {
    if let Some(p) = general.pre_rule_policy(host) {
        return p.to_string();
    }
    router.match_policy(&RequestMeta {
        host: host.to_string(),
        port,
        ip: host.parse().ok(),
    })
}

/// Shared context for inbound handlers.
#[derive(Clone)]
pub(crate) struct InboundCtx {
    pub router: Arc<Router>,
    pub general: Arc<GeneralSettings>,
    /// When set (wifi-http listener), require HTTP proxy basic auth.
    pub http_proxy_auth: Option<(String, String)>,
}
