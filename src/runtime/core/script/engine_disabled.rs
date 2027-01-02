//! Build-time stub for deployments that do not include JavaScript scripting.

#![allow(dead_code)]

use super::parse::{ScriptDefinition, ScriptKind};
use super::store::ScriptStore;
use crate::runtime::dns::DnsResolver;
use crate::runtime::geoip::GeoDb;
use crate::runtime::group::PolicyEngine;
use crate::runtime::observability::events::RuntimeEventLog;
use crate::runtime::router::{RequestMeta, Router};
use anyhow::{Result, bail};
use serde_json::Value;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use tokio::time::Instant;

#[derive(Debug, Clone, Default)]
pub(crate) struct ScriptInput {
    pub trigger: Option<String>,
    pub request: Option<Value>,
    pub response: Option<Value>,
    pub request_binary_body: Option<Vec<u8>>,
    pub response_binary_body: Option<Vec<u8>>,
    pub native_binary_output: bool,
    pub domain: Option<String>,
    pub event: Option<Value>,
    pub cronexp: Option<String>,
    pub intent: Option<Value>,
    pub input: Option<Value>,
    pub allow_notification: bool,
    pub editor_logs: Option<Arc<Mutex<super::editor_logs::EditorLogs>>>,
    pub deadline: Option<Instant>,
}

#[derive(Debug, Clone, Default)]
pub struct ScriptOutput {
    pub value: Value,
    pub binary_body: Option<Vec<u8>>,
    pub response_binary_body: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptFeature {
    Execution,
    Rewrite,
    Capture,
}

#[derive(Clone)]
pub struct ScriptRuntime {
    scripts: Arc<Vec<ScriptDefinition>>,
    store: Arc<ScriptStore>,
    enabled: Arc<AtomicBool>,
    generation: u64,
}

impl std::fmt::Debug for ScriptRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ScriptRuntime")
            .field("scripts", &self.scripts.len())
            .field("generation", &self.generation)
            .finish()
    }
}

impl ScriptRuntime {
    pub(crate) fn persistent_store(&self) -> &Arc<ScriptStore> {
        &self.store
    }

    pub(crate) fn open_or_reuse_store(
        previous: Option<&Self>,
        state_dir: &std::path::Path,
    ) -> Result<Arc<ScriptStore>> {
        match previous {
            Some(previous) => Ok(Arc::clone(&previous.store)),
            None => ScriptStore::open(state_dir),
        }
    }

    pub(crate) fn script_resources(
        &self,
    ) -> Vec<crate::runtime::provider::refresh::ScriptResource> {
        self.scripts
            .iter()
            .filter_map(|script| script.resource.clone())
            .collect()
    }

    pub(crate) fn has_configured_scripts(&self) -> bool {
        !self.scripts.is_empty()
    }

    pub(crate) fn summary_json(&self) -> Vec<Value> {
        self.scripts
            .iter()
            .map(|script| {
                serde_json::json!({
                    "name": script.name,
                    "type": script.kind.as_str(),
                    "timeout_ms": script.timeout.as_millis(),
                    "cronexp": script.cronexp,
                    "event_name": script.event_name,
                })
            })
            .collect()
    }

    pub fn set_feature(&self, feature: ScriptFeature, enabled: bool) {
        if feature == ScriptFeature::Execution {
            self.enabled.store(enabled, Ordering::Relaxed);
        }
    }

    pub fn source_content_binding(&self) -> blake3::Hash {
        super::source_binding::loaded_script_binding(self.scripts.as_slice())
    }

    pub(crate) fn new(
        scripts: Vec<ScriptDefinition>,
        store: Arc<ScriptStore>,
        generation: u64,
    ) -> Self {
        Self {
            scripts: Arc::new(scripts),
            store,
            enabled: Arc::new(AtomicBool::new(true)),
            generation,
        }
    }

    pub(crate) fn fork_for_editor(&self) -> Arc<Self> {
        Arc::new(Self {
            scripts: Arc::new(self.scripts.as_ref().clone()),
            store: self.store.fork_for_editor(),
            enabled: Arc::new(AtomicBool::new(self.enabled())),
            generation: self.generation,
        })
    }

    pub(crate) fn fork_for_network(&self, generation: u64) -> Arc<Self> {
        Arc::new(Self {
            scripts: Arc::clone(&self.scripts),
            store: Arc::clone(&self.store),
            enabled: Arc::clone(&self.enabled),
            generation,
        })
    }

    pub(crate) fn attach(
        &self,
        _router: Arc<Router>,
        _engine: Arc<PolicyEngine>,
        _dns: Arc<DnsResolver>,
        _geoip: Arc<GeoDb>,
        _events: Arc<RuntimeEventLog>,
        _control_plane: Option<Weak<dyn crate::runtime::control_hooks::ControlHooks>>,
    ) {
    }

    pub(crate) fn definitions(&self) -> &[ScriptDefinition] {
        &self.scripts
    }

    pub(crate) fn attach_for_editor(
        &self,
        _router: &Arc<Router>,
        _engine: &Arc<PolicyEngine>,
        _dns: &Arc<DnsResolver>,
        _geoip: Arc<GeoDb>,
    ) {
    }

    pub(crate) fn rewrite_enabled(&self) -> bool {
        true
    }

    pub(crate) fn set_rewrite_enabled(&self, _enabled: bool) {}

    pub(crate) fn capture_enabled(&self) -> bool {
        false
    }

    pub(crate) fn set_capture_enabled(&self, _enabled: bool) {}

    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    pub(crate) fn find(&self, name: &str) -> Option<&ScriptDefinition> {
        self.scripts
            .iter()
            .find(|script| script.name.eq_ignore_ascii_case(name))
    }

    pub(crate) fn first_matching(&self, kind: ScriptKind, url: &str) -> Option<&ScriptDefinition> {
        if !self.enabled() {
            return None;
        }
        self.scripts
            .iter()
            .find(|script| script.kind == kind && script.matches_url(url))
    }

    pub(crate) fn evaluate_rule_blocking(&self, _name: &str, _meta: &RequestMeta) -> Option<bool> {
        None
    }

    pub(crate) async fn evaluate(
        &self,
        _script: &ScriptDefinition,
        _input: ScriptInput,
    ) -> Result<ScriptOutput> {
        bail!("JavaScript scripting support is disabled in this build")
    }
}

impl crate::runtime::router::RuleScriptEvaluator for ScriptRuntime {
    fn evaluate_rule_blocking(&self, name: &str, meta: &RequestMeta) -> Option<bool> {
        ScriptRuntime::evaluate_rule_blocking(self, name, meta)
    }

    fn fork_for_editor(&self) -> Arc<dyn crate::runtime::router::RuleScriptEvaluator> {
        ScriptRuntime::fork_for_editor(self)
    }

    fn rewrite_enabled(&self) -> bool {
        ScriptRuntime::rewrite_enabled(self)
    }

    fn match_http_script(
        &self,
        is_response: bool,
        url: &str,
    ) -> Option<crate::runtime::router::MatchedHttpScript> {
        let kind = if is_response {
            ScriptKind::HttpResponse
        } else {
            ScriptKind::HttpRequest
        };
        self.first_matching(kind, url)
            .map(|script| crate::runtime::router::MatchedHttpScript {
                name: script.name.clone(),
                requires_body: script.requires_body,
                max_size: script.max_size,
            })
    }

    fn run_http_request<'a>(
        &'a self,
        url: &'a str,
        method: &'a str,
        headers: &'a [(String, String)],
        body: Option<&'a [u8]>,
    ) -> crate::runtime::router::BoxScriptFuture<
        'a,
        Result<Option<crate::runtime::router::HttpScriptRequestResult>>,
    > {
        Box::pin(ScriptRuntime::run_http_request(
            self, url, method, headers, body,
        ))
    }

    fn run_http_response<'a>(
        &'a self,
        url: &'a str,
        status: u16,
        headers: &'a [(String, String)],
        body: Option<&'a [u8]>,
        trailers: &'a [(String, String)],
    ) -> crate::runtime::router::BoxScriptFuture<
        'a,
        Result<Option<crate::runtime::router::HttpScriptResponseResult>>,
    > {
        Box::pin(ScriptRuntime::run_http_response(
            self, url, status, headers, body, trailers,
        ))
    }

    fn run_dns<'a>(
        &'a self,
        script: &'a str,
        domain: &'a str,
    ) -> crate::runtime::router::BoxScriptFuture<
        'a,
        Result<Option<crate::runtime::router::DnsScriptResult>>,
    > {
        Box::pin(ScriptRuntime::run_dns(self, script, domain))
    }

    #[cfg(test)]
    fn as_any_arc(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
        self
    }
}

static SESSION: AtomicU64 = AtomicU64::new(1);

pub(crate) fn next_request_id() -> String {
    format!("s{:x}", SESSION.fetch_add(1, Ordering::Relaxed))
}
