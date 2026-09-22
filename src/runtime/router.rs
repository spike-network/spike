//! Routing facade and mutable process-local routing state.
//!
//! Resources are loaded and validated before immutable rules are compiled.
//! Evaluation preserves declaration order and coordinates lazy DNS and scripts.

mod compiled;
mod evaluate;
mod resources;

use crate::profile::Profile;
use crate::runtime::outbound::ResolvedAddresses;
use crate::runtime::provider::refresh::ProviderRefreshProgress;
use crate::runtime::provider::remote_cache::{self, RemoteCacheOptions};
use anyhow::Result;
use compiled::CompiledRules;
#[cfg(test)]
use evaluate::MatchCtx;
pub(crate) use evaluate::classify_udp_protocol;
use evaluate::domain_suffix_match;
#[cfg(any(test, feature = "bench-internals"))]
use evaluate::normalize_host;
pub use spike_control_types::OutboundMode;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// Compiled matcher with mutable state kept separate from the rule table.
#[derive(Debug, Clone)]
pub struct Router {
    compiled: CompiledRules,
    script_runtime: Arc<RwLock<Option<Arc<crate::runtime::script::ScriptRuntime>>>>,
    outbound: Arc<RwLock<OutboundState>>,
    dynamic_routes: Arc<RwLock<BTreeMap<String, OwnedDynamicPolicyRoutes>>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DynamicPolicyRoutes {
    pub domain_suffixes: Vec<String>,
    pub addresses: Vec<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OwnedDynamicPolicyRoutes {
    owner: u64,
    routes: DynamicPolicyRoutes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OutboundState {
    mode: OutboundMode,
    global_policy: Option<String>,
}

impl Default for OutboundState {
    fn default() -> Self {
        Self {
            mode: OutboundMode::Rule,
            global_policy: None,
        }
    }
}

/// Per-request context for matching.
#[derive(Debug, Clone, Default)]
pub struct RequestMeta {
    pub host: String,
    pub port: u16,
    pub ip: Option<IpAddr>,
    pub src_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub in_port: Option<u16>,
    /// Uppercase protocol tag: TCP, UDP, HTTP, HTTPS, QUIC, …
    pub protocol: Option<String>,
    pub user_agent: Option<String>,
    /// Full URL for absolute-form HTTP (URL-REGEX).
    pub url: Option<String>,
    /// TLS SNI observed by an inbound that can inspect the ClientHello.
    pub tls_sni: Option<String>,
    /// HTTP Host header or HTTP/2+ `:authority`, without its port.
    pub http_host: Option<String>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    /// Linux cgroup path for locally captured transparent traffic.
    pub process_cgroup: Option<String>,
    /// Canonical uppercase colon-separated MAC for a same-L2 gateway client.
    pub source_mac: Option<String>,
    /// Stable gateway device name resolved from the effective MAC registry.
    pub source_device: Option<String>,
    /// True when DNS lookup was attempted and failed.
    pub dns_failed: bool,
    /// Optional Wi-Fi SSID (SUBNET,SSID:…); may come from env SPIKE_SSID.
    pub network_ssid: Option<String>,
    /// Optional per-request network snapshot. Normal inbounds use the cached
    /// host snapshot; tests and future gateway metadata sources can override it.
    pub(crate) network: Option<crate::runtime::network::NetworkSnapshot>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MatchDetail {
    pub policy: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub always_capture: Option<String>,
    pub rule_index: Option<usize>,
    pub rule_type: String,
    pub rule_value: Option<String>,
    pub resolved_ip: Option<String>,
    /// Full authoritative result used internally by DIRECT dialing. The
    /// public control schema retains `resolved_ip` for compatibility.
    #[serde(skip)]
    pub(crate) resolved_addresses: ResolvedAddresses,
}

impl Router {
    #[allow(dead_code)] // used by unit tests
    pub fn from_profile(profile: &Profile, base_dir: PathBuf) -> Self {
        Self::from_expand_report(resources::expand_local(profile, base_dir), profile)
    }

    #[cfg(test)]
    pub async fn from_profile_async(
        profile: &Profile,
        base_dir: PathBuf,
        remote_opts: RemoteCacheOptions,
        update_interval: Duration,
    ) -> Result<(Self, usize)> {
        let (router, _, loaded) = Self::from_profile_async_with_resources(
            profile,
            base_dir,
            remote_opts,
            update_interval,
            &remote_cache::RemoteFetchPolicy::default(),
            None,
        )
        .await?;
        Ok((router, loaded))
    }

    pub(crate) async fn from_profile_async_with_resources(
        profile: &Profile,
        base_dir: PathBuf,
        remote_opts: RemoteCacheOptions,
        update_interval: Duration,
        fetch_policy: &remote_cache::RemoteFetchPolicy,
        progress: Option<&ProviderRefreshProgress>,
    ) -> Result<(Self, HashMap<String, String>, usize)> {
        let (report, remote_texts, loaded) = resources::load(
            profile,
            base_dir,
            remote_opts,
            update_interval,
            fetch_policy,
            progress,
        )
        .await?;
        Ok((
            Self::from_expand_report(report, profile),
            remote_texts,
            loaded,
        ))
    }

    fn from_expand_report(report: crate::profile::ExpandReport, profile: &Profile) -> Self {
        Self::from_compiled(CompiledRules::from_expanded_rules(
            report.rules,
            resources::collect_scripts(profile),
        ))
    }

    fn from_compiled(compiled: CompiledRules) -> Self {
        Self {
            compiled,
            script_runtime: Arc::new(RwLock::new(None)),
            outbound: Arc::new(RwLock::new(OutboundState::default())),
            dynamic_routes: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    pub fn rule_count(&self) -> usize {
        self.compiled.rules.len()
    }

    pub(crate) fn replace_dynamic_policy_routes(
        &self,
        policy: &str,
        owner: u64,
        mut routes: DynamicPolicyRoutes,
    ) {
        routes.domain_suffixes.sort();
        routes.domain_suffixes.dedup();
        routes.addresses.sort();
        routes.addresses.dedup();
        let mut dynamic = self
            .dynamic_routes
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if routes.domain_suffixes.is_empty() && routes.addresses.is_empty() {
            if dynamic
                .get(policy)
                .is_some_and(|routes| routes.owner == owner)
            {
                dynamic.remove(policy);
            }
        } else {
            dynamic.insert(
                policy.to_string(),
                OwnedDynamicPolicyRoutes { owner, routes },
            );
        }
    }

    pub(crate) fn clear_dynamic_policy_routes(&self, policy: &str, owner: u64) {
        let mut dynamic = self
            .dynamic_routes
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if dynamic
            .get(policy)
            .is_some_and(|routes| routes.owner == owner)
        {
            dynamic.remove(policy);
        }
    }

    fn dynamic_policy(&self, host: &str, ip: Option<IpAddr>) -> Option<String> {
        let routes = self
            .dynamic_routes
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        routes.iter().find_map(|(policy, owned)| {
            (ip.is_some_and(|ip| owned.routes.addresses.binary_search(&ip).is_ok())
                || owned
                    .routes
                    .domain_suffixes
                    .iter()
                    .any(|suffix| domain_suffix_match(host, suffix)))
            .then(|| policy.clone())
        })
    }

    fn dynamic_override(
        &self,
        host: &str,
        ip: Option<IpAddr>,
        resolved_addresses: ResolvedAddresses,
    ) -> Option<MatchDetail> {
        let policy = self.dynamic_policy(host, ip)?;
        Some(MatchDetail {
            policy,
            always_capture: None,
            rule_index: None,
            rule_type: "DYNAMIC-POLICY".into(),
            rule_value: None,
            resolved_ip: ip.map(|address| address.to_string()),
            resolved_addresses,
        })
    }

    pub(crate) fn attach_scripts(&self, runtime: Arc<crate::runtime::script::ScriptRuntime>) {
        *self
            .script_runtime
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(runtime);
    }

    pub(crate) fn current_script_runtime(
        &self,
    ) -> Option<Arc<crate::runtime::script::ScriptRuntime>> {
        self.script_runtime
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Return the active process-wide outbound mode and remembered global
    /// policy. A poisoned lock is recovered because routing must remain
    /// available after an unrelated controller panic.
    pub fn outbound_mode(&self) -> (OutboundMode, Option<String>) {
        let state = self
            .outbound
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (state.mode, state.global_policy.clone())
    }

    /// Atomically replace the process-wide outbound mode.
    pub(crate) fn set_outbound_mode(&self, mode: OutboundMode, global_policy: Option<String>) {
        *self
            .outbound
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = OutboundState {
            mode,
            global_policy,
        };
    }

    /// Copy runtime mode into a newly compiled snapshot. An absent global
    /// policy cannot be carried into the new policy table, so the replacement
    /// safely resumes rule evaluation and reports the dropped name.
    pub(crate) fn inherit_outbound_mode(
        &self,
        previous: &Self,
        policies: &crate::runtime::policy::PolicyTable,
    ) -> Option<String> {
        let (mode, global_policy) = previous.outbound_mode();
        if mode == OutboundMode::Global
            && global_policy
                .as_deref()
                .is_none_or(|policy| !policies.has_policy(policy))
        {
            self.set_outbound_mode(OutboundMode::Rule, None);
            tracing::warn!(
                policy = global_policy.as_deref().unwrap_or(""),
                "global outbound policy disappeared during reload; resumed rule mode"
            );
            return global_policy;
        }
        self.set_outbound_mode(mode, global_policy);
        None
    }

    fn outbound_override(
        &self,
        ip: Option<IpAddr>,
        resolved_addresses: ResolvedAddresses,
    ) -> Option<MatchDetail> {
        let state = self
            .outbound
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let policy = match state.mode {
            OutboundMode::Rule => return None,
            OutboundMode::Direct => "DIRECT".to_string(),
            OutboundMode::Global => state.global_policy.clone()?,
        };
        Some(MatchDetail {
            policy,
            always_capture: None,
            rule_index: None,
            rule_type: "OUTBOUND-MODE".into(),
            rule_value: Some(state.mode.as_str().into()),
            resolved_ip: ip.map(|address| address.to_string()),
            resolved_addresses,
        })
    }
}

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench;

#[cfg(test)]
mod tests;
