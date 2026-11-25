//! Routing facade and mutable process-local routing state.
//!
//! Resources are loaded and validated before immutable rules are compiled.
//! Evaluation preserves declaration order and coordinates lazy DNS and scripts.

mod compiled;
mod evaluate;
mod notification;
mod resources;

use crate::profile::Profile;
use crate::profile::{ExpandedRule, validate_rule_line};
use crate::runtime::outbound::ResolvedAddresses;
use crate::runtime::provider::refresh::ProviderRefreshProgress;
use crate::runtime::provider::remote_cache::{self, RemoteCacheOptions};
use anyhow::Result;

pub(crate) struct LoadedRulesetSources {
    pub(crate) texts: HashMap<String, String>,
    pub(crate) resources: Vec<crate::profile::RemoteRuleset>,
    pub(crate) source_references: crate::profile::RulesetSourceReferences,
    pub(crate) local_texts: HashMap<PathBuf, Arc<str>>,
}

impl LoadedRulesetSources {
    pub(crate) fn content_binding(&self) -> blake3::Hash {
        let mut hash = blake3::Hasher::new();
        hash.update(b"spike-editor-rule-sources-v1");
        let field = |hash: &mut blake3::Hasher, bytes: &[u8]| {
            hash.update(&(bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        };
        for (path, text) in self.local_texts.iter().collect::<BTreeMap<_, _>>() {
            hash.update(&[0]);
            field(&mut hash, path.as_os_str().as_encoded_bytes());
            field(&mut hash, text.as_bytes());
        }
        for (url, text) in self.texts.iter().collect::<BTreeMap<_, _>>() {
            hash.update(&[1]);
            field(&mut hash, url.as_bytes());
            field(&mut hash, text.as_bytes());
        }
        hash.finalize()
    }
}

pub async fn read_editor_ruleset_binding(
    profile: &Profile,
    base_dir: &std::path::Path,
    cache_root: &std::path::Path,
) -> Result<blake3::Hash> {
    let unavailable =
        || anyhow::anyhow!("Editor rule sources are unavailable or invalid; reload the sources");
    let lease = crate::runtime::provider::cache_generation::CacheRead::open(cache_root)
        .await
        .map_err(|_| unavailable())?;
    let options = RemoteCacheOptions {
        cache_dir: lease.root.clone(),
        cache_only: true,
        cache_writes: false,
        allow_stale_on_error: false,
        redact_resource_urls: true,
        ..Default::default()
    };
    let mut policy = remote_cache::RemoteFetchPolicy::default();
    policy.pinned_cache = true;
    let mut binding = None;
    for _ in 0..2 {
        let (_, sources, _) = resources::load_editor(
            profile,
            base_dir.to_owned(),
            options.clone(),
            Duration::from_secs(24 * 60 * 60),
            &policy,
        )
        .await
        .map_err(|_| unavailable())?;
        let current = sources.content_binding();
        if let Some(previous) = binding {
            anyhow::ensure!(
                previous == current,
                "Editor rule sources changed; reload the sources"
            );
        }
        binding = Some(current);
    }
    Ok(binding.expect("two rule source reads"))
}

impl std::fmt::Debug for LoadedRulesetSources {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedRulesetSources")
            .field("documents", &self.texts.len())
            .field("resources", &self.resources.len())
            .field("local_documents", &self.local_texts.len())
            .finish()
    }
}
use arc_swap::ArcSwap;
use compiled::{CompiledRules, MatchRule};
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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

#[derive(Debug, Clone)]
pub(crate) struct HttpScriptRequestResult {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub abort: bool,
    pub response: Option<MockHttpResponse>,
}

#[derive(Debug, Clone)]
pub(crate) struct HttpScriptResponseResult {
    pub status: Option<u16>,
    pub headers: Option<Vec<(String, String)>>,
    pub body: Option<Vec<u8>>,
    /// Replacement trailer section; only `requires-body` scripts see and set
    /// trailers.
    pub trailers: Option<Vec<(String, String)>>,
    pub abort: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct MockHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Trailer section sent after the body to HTTP/2 clients, for example
    /// `grpc-status` and `grpc-message`.
    pub trailers: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub(crate) struct DnsScriptResult {
    pub addresses: Option<Vec<std::net::IpAddr>>,
    pub servers: Option<Vec<String>>,
    pub ttl: Option<Duration>,
}

#[derive(Debug, Clone)]
pub(crate) struct MatchedHttpScript {
    pub name: String,
    pub requires_body: bool,
    pub max_size: usize,
}

pub(crate) type BoxScriptFuture<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

pub(crate) trait RuleScriptEvaluator: std::fmt::Debug + std::any::Any + Send + Sync {
    fn evaluate_rule_blocking(&self, name: &str, meta: &RequestMeta) -> Option<bool>;
    fn fork_for_editor(&self) -> Arc<dyn RuleScriptEvaluator>;
    fn rewrite_enabled(&self) -> bool;
    fn match_http_script(&self, is_response: bool, url: &str) -> Option<MatchedHttpScript>;
    fn run_http_request<'a>(
        &'a self,
        url: &'a str,
        method: &'a str,
        headers: &'a [(String, String)],
        body: Option<&'a [u8]>,
    ) -> BoxScriptFuture<'a, Result<Option<HttpScriptRequestResult>>>;
    fn run_http_response<'a>(
        &'a self,
        url: &'a str,
        status: u16,
        headers: &'a [(String, String)],
        body: Option<&'a [u8]>,
        trailers: &'a [(String, String)],
    ) -> BoxScriptFuture<'a, Result<Option<HttpScriptResponseResult>>>;
    fn run_dns<'a>(
        &'a self,
        script: &'a str,
        domain: &'a str,
    ) -> BoxScriptFuture<'a, Result<Option<DnsScriptResult>>>;
    fn attach_for_editor_any(
        &self,
        router: &Arc<Router>,
        engine: &(dyn std::any::Any + Send + Sync),
        dns: &(dyn std::any::Any + Send + Sync),
        geoip: Arc<crate::runtime::geoip::GeoDb>,
    );
    #[cfg(test)]
    fn as_any_arc(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync>;
}

/// Compiled matcher with mutable state kept separate from the rule table.
#[derive(Debug, Clone)]
pub struct Router {
    network_context: Option<Arc<crate::profile::SubnetNetwork>>,
    compiled: CompiledRules,
    rule_hits: Arc<Vec<AtomicU64>>,
    script_runtime: Arc<RwLock<Option<Arc<dyn RuleScriptEvaluator>>>>,
    notification_plane:
        Arc<RwLock<Option<std::sync::Weak<dyn crate::runtime::control_hooks::ControlHooks>>>>,
    outbound: Arc<RwLock<OutboundState>>,
    dynamic_routes: Arc<RwLock<BTreeMap<String, OwnedDynamicPolicyRoutes>>>,
    temporary_rules: Arc<ArcSwap<TemporaryRuleState>>,
    metered: Arc<arc_swap::ArcSwapOption<crate::runtime::metered::MeteredMode>>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TemporaryRuleEntry {
    pub id: u64,
    pub rule: String,
}

#[derive(Debug, Default)]
struct TemporaryRuleState {
    entries: Vec<TemporaryRuleEntry>,
    next_id: u64,
    generation: u64,
    matcher: Option<Arc<Router>>,
    hits: BTreeMap<u64, Arc<AtomicU64>>,
}

pub(crate) use crate::runtime::network::DynamicPolicyRoutes;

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

pub use crate::runtime::network::RequestMeta;

#[derive(Debug, Clone, serde::Serialize)]
pub struct MatchDetail {
    pub policy: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub always_capture: Option<String>,
    pub rule_index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temporary_rule_id: Option<u64>,
    #[serde(skip)]
    pub(crate) temporary_rule_hits: Option<Arc<AtomicU64>>,
    #[serde(skip)]
    notification: Option<Arc<notification::RuleNotification>>,
    pub rule_type: String,
    pub rule_value: Option<String>,
    /// Sub-rules of a matched AND/OR rule that took part in the match.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub matched_sub_rules: Vec<String>,
    pub resolved_ip: Option<String>,
    /// Full authoritative result used internally by DIRECT dialing. The
    /// public control schema retains `resolved_ip` for compatibility.
    #[serde(skip)]
    pub(crate) resolved_addresses: ResolvedAddresses,
}

impl Router {
    pub(crate) fn validate_policy_references(
        &self,
        table: &crate::runtime::policy::PolicyTable,
    ) -> Result<()> {
        use crate::runtime::user_error::codes;
        for (index, rule) in self.compiled.rules.iter().enumerate() {
            if let Some(policy) = compiled::rule_policy(&rule.matcher)
                && !table.has_policy(policy)
            {
                return Err(self
                    .rule_error(index, &codes::PROFILE_RULE_POLICY_UNAVAILABLE)
                    .arg("policy", policy)
                    .into());
            }
        }
        Ok(())
    }

    pub(crate) fn validate_script_references(
        &self,
        mut has_rule_script: impl FnMut(&str) -> bool,
    ) -> Result<()> {
        use crate::runtime::user_error::codes;
        for (index, rule) in self.compiled.rules.iter().enumerate() {
            for name in compiled::rule_script_names(&rule.matcher) {
                if !has_rule_script(name) {
                    return Err(self
                        .rule_error(index, &codes::PROFILE_RULE_SCRIPT_UNAVAILABLE)
                        .arg("script", name)
                        .into());
                }
            }
        }
        Ok(())
    }

    /// A rule error located at the `[Rule]` line that produced compiled rule
    /// `index`. `index` is the 1-based compiled position; `line` falls back to
    /// it when no declaration covers the rule, and `module` names the module
    /// whose `[Rule]` section the line belongs to.
    fn rule_error(
        &self,
        index: usize,
        code: &'static crate::runtime::user_error::ErrorCode,
    ) -> crate::runtime::user_error::UserError {
        let declaration = self
            .compiled
            .declarations
            .iter()
            .find(|declaration| declaration.rules.contains(&index));
        crate::runtime::user_error::UserError::new(code)
            .arg("index", index + 1)
            .arg(
                "line",
                declaration.map_or(index + 1, |declaration| declaration.line),
            )
            .arg_opt(
                "module",
                declaration.and_then(|declaration| declaration.module.as_deref()),
            )
    }

    #[cfg(any(test, feature = "test-support", feature = "bench-internals"))]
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
    ) -> Result<(Self, LoadedRulesetSources, usize)> {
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

    pub(crate) async fn from_profile_async_for_editor(
        profile: &Profile,
        base_dir: PathBuf,
        remote_opts: RemoteCacheOptions,
        update_interval: Duration,
        fetch_policy: &remote_cache::RemoteFetchPolicy,
    ) -> Result<(Self, LoadedRulesetSources, usize)> {
        let (report, sources, loaded) = resources::load_editor(
            profile,
            base_dir,
            remote_opts,
            update_interval,
            fetch_policy,
        )
        .await?;
        Ok((Self::from_expand_report(report, profile), sources, loaded))
    }

    fn from_expand_report(report: crate::profile::ExpandReport, profile: &Profile) -> Self {
        let mut compiled =
            CompiledRules::from_expanded_rules(report.rules, resources::collect_scripts(profile));
        for declaration in &report.declarations {
            if let Some(notification) = notification::RuleNotification::from_rule(&declaration.rule)
            {
                for rule in &mut compiled.rules[declaration.rules.clone()] {
                    rule.notification = Some(Arc::clone(&notification));
                }
            }
        }
        compiled.declarations = compiled::RuleDeclaration::compact_all(report.declarations);
        compiled.set_scopes = report.set_scopes;
        compiled.set_scopes.shrink_to_fit();
        Self::from_compiled(compiled)
    }

    fn from_compiled(compiled: CompiledRules) -> Self {
        let rule_hits = Arc::new(
            (0..compiled.rules.len())
                .map(|_| AtomicU64::new(0))
                .collect(),
        );
        Self {
            compiled,
            network_context: None,
            rule_hits,
            script_runtime: Arc::new(RwLock::new(None)),
            notification_plane: Arc::new(RwLock::new(None)),
            outbound: Arc::new(RwLock::new(OutboundState::default())),
            dynamic_routes: Arc::new(RwLock::new(BTreeMap::new())),
            temporary_rules: Arc::new(ArcSwap::from_pointee(TemporaryRuleState::default())),
            metered: Arc::new(arc_swap::ArcSwapOption::empty()),
        }
    }

    /// Copy loaded routing semantics into independent editor state. Script
    /// dependencies must be attached to the isolated session before execution.
    /// The caller must bind the source revision; component locks do not provide
    /// a single atomic snapshot of concurrent control-plane changes.
    #[doc(hidden)]
    pub fn fork_proxy_editor_context(&self) -> Self {
        let scripts = self
            .current_script_runtime()
            .map(|runtime| runtime.fork_for_editor());
        self.fork_with_editor_scripts(Arc::new(RwLock::new(scripts)))
    }

    fn fork_with_editor_scripts(
        &self,
        scripts: Arc<RwLock<Option<Arc<dyn RuleScriptEvaluator>>>>,
    ) -> Self {
        let mut fork = Self::from_compiled(self.compiled.clone());
        fork.network_context = self.network_context.clone();
        fork.script_runtime = Arc::clone(&scripts);
        *fork
            .outbound
            .write()
            .unwrap_or_else(|error| error.into_inner()) = self
            .outbound
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        *fork
            .dynamic_routes
            .write()
            .unwrap_or_else(|error| error.into_inner()) = self
            .dynamic_routes
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let temporary = self.temporary_rules.load_full();
        fork.temporary_rules.store(Arc::new(TemporaryRuleState {
            entries: temporary.entries.clone(),
            next_id: temporary.next_id,
            generation: temporary.generation,
            matcher: temporary
                .matcher
                .as_ref()
                .map(|matcher| Arc::new(matcher.fork_with_editor_scripts(scripts))),
            hits: temporary
                .hits
                .keys()
                .map(|id| (*id, Arc::new(AtomicU64::new(0))))
                .collect(),
        }));
        fork
    }

    pub(crate) fn temporary_rules(&self) -> Vec<TemporaryRuleEntry> {
        self.temporary_rules.load().entries.clone()
    }

    pub fn temporary_rule_count(&self) -> usize {
        self.temporary_rules.load().entries.len()
    }

    /// Whether routing must wait for process metadata before matching.
    pub(crate) fn observes_process(&self) -> bool {
        self.compiled.observes_process
            || self
                .metered
                .load()
                .as_ref()
                .is_some_and(|mode| mode.enabled())
            || self
                .temporary_rules
                .load()
                .matcher
                .as_ref()
                .is_some_and(|matcher| matcher.observes_process())
    }

    /// Profile `[Rule]` declarations with hits summed over their concrete rules.
    pub fn rule_declaration_usage(
        &self,
    ) -> impl Iterator<Item = (&compiled::RuleDeclaration, u64)> {
        self.compiled.declarations.iter().map(|declaration| {
            let hits = self.rule_hits[declaration.rules.clone()]
                .iter()
                .map(|counter| counter.load(Ordering::Relaxed))
                .fold(0u64, u64::saturating_add);
            (declaration, hits)
        })
    }

    /// Where a matched profile rule comes from. Computed on demand for
    /// diagnostics; matching itself never pays for it.
    pub(crate) fn rule_source(
        &self,
        detail: &MatchDetail,
    ) -> Option<crate::runtime::ControlRuleSource> {
        if detail.temporary_rule_id.is_some() {
            return None;
        }
        let index = detail.rule_index?;
        let rule = self.compiled.rules.get(index)?;
        let declaration = self
            .compiled
            .declarations
            .iter()
            .find(|declaration| declaration.rules.contains(&index))?;
        let mut scopes = self
            .compiled
            .set_scopes
            .iter()
            .filter(|scope| scope.rules.contains(&index))
            .collect::<Vec<_>>();
        scopes.sort_by_key(|scope| std::cmp::Reverse(scope.depth));
        let declared = declaration.rule();
        let policy = declared
            .as_ref()
            .and_then(|rule| rule.policy.as_deref())
            .unwrap_or_default();
        let sets = scopes
            .iter()
            .enumerate()
            .map(|(position, scope)| {
                let (line, entry) = match position.checked_sub(1).map(|inner| scopes[inner]) {
                    None => (
                        rule.line.map(|line| line as usize),
                        set_entry_text(&scope.rtype, &rule.raw, policy),
                    ),
                    Some(inner) => (
                        Some(inner.line),
                        format!("{},{}", inner.rtype, inner.source),
                    ),
                };
                crate::runtime::ControlRuleSetMatch {
                    set_type: scope.rtype.to_ascii_uppercase(),
                    source: scope.source.clone(),
                    line,
                    entry,
                }
            })
            .collect();
        Some(crate::runtime::ControlRuleSource {
            kind: if declaration.module.is_some() {
                "module"
            } else {
                "profile"
            }
            .into(),
            module: declaration.module.as_deref().map(str::to_owned),
            file: declaration
                .file
                .as_ref()
                .filter(|_| declaration.module.is_none())
                .map(|file| file.display().to_string()),
            line: declaration.line,
            sets,
        })
    }

    /// Zero profile and temporary rule hit counters.
    pub(crate) fn reset_rule_hits(&self) {
        let temporary = self.temporary_rules.load();
        for counter in self
            .rule_hits
            .iter()
            .chain(temporary.hits.values().map(Arc::as_ref))
        {
            counter.store(0, Ordering::Relaxed);
        }
    }

    pub fn record_rule_use(&self, detail: &MatchDetail) {
        if let Some(hits) = &detail.temporary_rule_hits {
            hits.fetch_add(1, Ordering::Relaxed);
        } else if detail.temporary_rule_id.is_none()
            && let Some(index) = detail.rule_index
            && let Some(hits) = self.rule_hits.get(index)
        {
            hits.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(notification) = &detail.notification
            && let Some(plane) = self
                .notification_plane
                .read()
                .unwrap_or_else(|error| error.into_inner())
                .as_ref()
                .and_then(std::sync::Weak::upgrade)
            && notification.claim(std::time::Instant::now())
        {
            plane.post_rule_notification(&notification.text, &notification.rule);
        }
    }

    pub(crate) fn attach_metered_mode(
        &self,
        mode: Option<Arc<crate::runtime::metered::MeteredMode>>,
    ) {
        self.metered.store(mode);
    }

    pub(crate) fn metered_mode(&self) -> Option<Arc<crate::runtime::metered::MeteredMode>> {
        self.metered.load_full()
    }

    pub(crate) fn attach_notification_plane(
        &self,
        plane: Option<std::sync::Weak<dyn crate::runtime::control_hooks::ControlHooks>>,
    ) {
        *self
            .notification_plane
            .write()
            .unwrap_or_else(|error| error.into_inner()) = plane;
    }

    pub(crate) fn rule_usage_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> (usize, u64, Vec<crate::runtime::ControlRuleUsageEntry>) {
        let temporary = self.temporary_rules.load();
        let temporary_count = temporary.entries.len();
        let total = temporary_count + self.compiled.rules.len();
        let end = offset.saturating_add(limit).min(total);
        let mut usage = Vec::with_capacity(end.saturating_sub(offset));
        for position in offset..end {
            if position < temporary_count {
                let entry = &temporary.entries[position];
                let compiled = &temporary
                    .matcher
                    .as_ref()
                    .expect("temporary matcher")
                    .compiled
                    .rules[position];
                usage.push(crate::runtime::ControlRuleUsageEntry {
                    id: format!("TEMP-{}#{}", compiled.rule_type, entry.id),
                    rule: entry.rule.clone(),
                    hits: temporary
                        .hits
                        .get(&entry.id)
                        .map_or(0, |counter| counter.load(Ordering::Relaxed)),
                    origin: None,
                    temporary_rule_id: Some(entry.id),
                });
            } else {
                let index = position - temporary_count;
                let compiled = &self.compiled.rules[index];
                usage.push(crate::runtime::ControlRuleUsageEntry {
                    id: format!("{}#{index}", compiled.rule_type),
                    rule: compiled.raw.clone(),
                    hits: self.rule_hits[index].load(Ordering::Relaxed),
                    origin: Some(compiled.origin.clone()),
                    temporary_rule_id: None,
                });
            }
        }
        (total, temporary.generation, usage)
    }

    #[cfg(test)]
    pub(crate) fn rule_usage(&self) -> Vec<crate::runtime::ControlRuleUsageEntry> {
        self.rule_usage_page(0, usize::MAX).2
    }

    pub(crate) fn inherit_temporary_rules(
        &self,
        previous: &Router,
        profile: &Profile,
    ) -> Result<()> {
        let previous = previous.temporary_rules.load();
        self.replace_temporary_rules(previous.entries.clone(), previous.next_id, profile)
    }

    pub fn replace_temporary_rules(
        &self,
        entries: Vec<TemporaryRuleEntry>,
        next_id: u64,
        profile: &Profile,
    ) -> Result<()> {
        anyhow::ensure!(
            entries.len() <= 256,
            "at most 256 temporary rules are supported"
        );
        let policies = profile.all_policy_names();
        let expanded = entries
            .iter()
            .map(|entry| {
                let parsed = validate_rule_line(&entry.rule, &policies)
                    .map_err(|error| anyhow::anyhow!("temporary rule {}: {error}", entry.id))?;
                anyhow::ensure!(
                    !matches!(
                        parsed.rtype.to_ascii_uppercase().as_str(),
                        "DOMAIN-SET" | "RULE-SET"
                    ),
                    "temporary set-reference rules are not supported"
                );
                Ok(ExpandedRule {
                    rule: parsed,
                    origin: format!("temporary rule {}", entry.id),
                    line: None,
                    file: None,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let matcher = if expanded.is_empty() {
            None
        } else {
            let compiled =
                CompiledRules::from_expanded_rules(expanded, self.compiled.scripts.clone());
            anyhow::ensure!(
                compiled
                    .rules
                    .iter()
                    .all(|rule| !matches!(rule.matcher, MatchRule::Skip)),
                "temporary rule could not be compiled into a matcher"
            );
            let mut router = Router::from_compiled(compiled);
            router.network_context = self.network_context.clone();
            router.script_runtime = Arc::clone(&self.script_runtime);
            Some(Arc::new(router))
        };
        let previous = self.temporary_rules.load();
        let hits = entries
            .iter()
            .map(|entry| {
                let retained = previous
                    .entries
                    .iter()
                    .any(|old| old.id == entry.id && old.rule == entry.rule);
                let counter = retained
                    .then(|| previous.hits.get(&entry.id).cloned())
                    .flatten()
                    .unwrap_or_else(|| Arc::new(AtomicU64::new(0)));
                (entry.id, counter)
            })
            .collect();
        self.temporary_rules.store(Arc::new(TemporaryRuleState {
            entries,
            next_id,
            generation: previous.generation.saturating_add(1),
            matcher,
            hits,
        }));
        Ok(())
    }

    pub(crate) fn last_temporary_rule_id(&self) -> u64 {
        self.temporary_rules.load().next_id
    }

    fn temporary_matcher(&self) -> Option<(Arc<Router>, Arc<TemporaryRuleState>)> {
        let state = self.temporary_rules.load_full();
        let matcher = state.matcher.as_ref().cloned()?;
        Some((matcher, state))
    }

    pub fn rule_count(&self) -> usize {
        self.compiled.rules.len()
    }

    /// Hash of the expanded rule list, including members read from rule and
    /// domain sets. Source line numbers are excluded so comment-only edits to
    /// a set file do not count as a rule change.
    pub(crate) fn rules_content_binding(&self) -> blake3::Hash {
        let mut hash = blake3::Hasher::new();
        hash.update(b"spike-reload-rules-v1");
        hash.update(&(self.compiled.rules.len() as u64).to_le_bytes());
        for rule in &self.compiled.rules {
            for field in [&rule.rule_type, &rule.origin, &rule.raw] {
                hash.update(&(field.len() as u64).to_le_bytes());
                hash.update(field.as_bytes());
            }
        }
        hash.finalize()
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
}

impl crate::runtime::network::DynamicRouteTarget for Router {
    fn replace_dynamic_policy_routes(&self, policy: &str, owner: u64, routes: DynamicPolicyRoutes) {
        Router::replace_dynamic_policy_routes(self, policy, owner, routes);
    }

    fn clear_dynamic_policy_routes(&self, policy: &str, owner: u64) {
        Router::clear_dynamic_policy_routes(self, policy, owner);
    }
}

impl crate::runtime::group::RuntimePolicyRouter for Router {
    fn match_policy_with_resolved(
        &self,
        meta: &RequestMeta,
        geoip: Option<&crate::runtime::geoip::GeoDb>,
        resolved: crate::runtime::outbound::ResolvedAddresses,
    ) -> (String, crate::runtime::outbound::ResolvedAddresses) {
        let detail = self.match_meta_with_resolved_addresses(meta, geoip, resolved);
        (detail.policy, detail.resolved_addresses)
    }

    fn as_dynamic_route_target(
        self: Arc<Self>,
    ) -> Arc<dyn crate::runtime::network::DynamicRouteTarget> {
        self
    }
}

impl Router {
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
            temporary_rule_id: None,
            temporary_rule_hits: None,
            notification: None,
            rule_type: "DYNAMIC-POLICY".into(),
            rule_value: None,
            matched_sub_rules: Vec::new(),
            resolved_ip: ip.map(|address| address.to_string()),
            resolved_addresses,
        })
    }

    pub(crate) fn attach_scripts(&self, runtime: Arc<dyn RuleScriptEvaluator>) {
        *self
            .script_runtime
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(runtime);
    }

    pub(crate) fn bind_network(&mut self, network: Option<Arc<crate::profile::SubnetNetwork>>) {
        self.network_context = network;
    }

    pub(crate) fn fork_for_network(
        &self,
        network: Arc<crate::profile::SubnetNetwork>,
        scripts: Arc<dyn RuleScriptEvaluator>,
        profile: &Profile,
    ) -> Result<Self> {
        let mut fork = Self::from_compiled(self.compiled.clone());
        fork.network_context = Some(network);
        fork.rule_hits = Arc::clone(&self.rule_hits);
        fork.metered = Arc::clone(&self.metered);
        fork.attach_scripts(scripts);
        *fork
            .outbound
            .write()
            .unwrap_or_else(|error| error.into_inner()) = self
            .outbound
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        *fork
            .dynamic_routes
            .write()
            .unwrap_or_else(|error| error.into_inner()) = self
            .dynamic_routes
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let temporary = self.temporary_rules.load_full();
        fork.temporary_rules.store(Arc::new(TemporaryRuleState {
            entries: temporary.entries.clone(),
            next_id: temporary.next_id,
            generation: temporary.generation,
            matcher: None,
            hits: temporary.hits.clone(),
        }));
        fork.inherit_temporary_rules(self, profile)?;
        Ok(fork)
    }

    pub fn network_ssid(&self) -> Option<String> {
        self.network_context
            .as_ref()
            .map_or_else(crate::runtime::network::launch_ssid, |network| {
                network.ssid.clone()
            })
    }

    pub(crate) fn current_script_runtime(&self) -> Option<Arc<dyn RuleScriptEvaluator>> {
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
    pub fn set_outbound_mode(&self, mode: OutboundMode, global_policy: Option<String>) {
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
            temporary_rule_id: None,
            temporary_rule_hits: None,
            notification: None,
            rule_type: "OUTBOUND-MODE".into(),
            rule_value: Some(state.mode.as_str().into()),
            matched_sub_rules: Vec::new(),
            resolved_ip: ip.map(|address| address.to_string()),
            resolved_addresses,
        })
    }
}

/// The set file line a concrete member rule was expanded from.
fn set_entry_text(set_type: &str, raw: &str, policy: &str) -> String {
    let body = raw
        .strip_suffix(policy)
        .and_then(|body| body.strip_suffix(','))
        .unwrap_or(raw);
    if !set_type.eq_ignore_ascii_case("DOMAIN-SET") {
        return body.to_owned();
    }
    match body.split_once(',') {
        Some((kind, value)) if kind.eq_ignore_ascii_case("DOMAIN-SUFFIX") => format!(".{value}"),
        Some((_, value)) => value.to_owned(),
        None => body.to_owned(),
    }
}

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench;

#[cfg(test)]
mod tests;
