//! Upcalls from the data plane into whatever controls it.
//!
//! The router and script runtime sit below the control plane, so they hold a
//! `Weak<dyn ControlHooks>` instead of naming the control plane type.

#[cfg(feature = "scripting")]
use std::{future::Future, pin::Pin, sync::Arc};

#[cfg(feature = "scripting")]
pub(crate) type HttpApiFuture = Pin<Box<dyn Future<Output = anyhow::Result<serde_json::Value>>>>;

pub(crate) trait ControlHooks: Send + Sync {
    /// Publish a notification raised by a matched rule.
    fn post_rule_notification(&self, body: &str, rule: &str);

    /// Publish a notification raised by `$notification.post`.
    #[cfg(feature = "scripting")]
    fn post_script_notification(&self, data: serde_json::Value);

    /// Serve a `$httpAPI` call against the active runtime.
    #[cfg(feature = "scripting")]
    fn call_http_api(
        self: Arc<Self>,
        method: String,
        path: String,
        body: serde_json::Value,
    ) -> HttpApiFuture;
}
