//! Background refresh planning and observable scheduler state.

use crate::profile::{DEFAULT_RULESET_UPDATE_INTERVAL, RemoteRuleset};
#[cfg(test)]
use crate::profile::{Profile, collect_remote_rulesets};
use crate::runtime::policy::PolicyTable;
use crate::runtime::provider::remote_cache;
use crate::runtime::{
    ControlGeodataDatabase, ControlProviderAvailability, ControlProviderFreshness,
    ControlProviderReference, ControlProviderRefresh, ControlProviderRefreshItem,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) const RULESET_REFRESH_INTERVAL: Duration = DEFAULT_RULESET_UPDATE_INTERVAL;
pub(crate) type ProviderRefreshProgress = dyn Fn(ControlProviderRefreshItem) + Send + Sync;

pub(crate) fn bounded_provider_refresh_item_error(detail: impl AsRef<str>) -> String {
    detail.as_ref().chars().take(512).collect()
}
const MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const MAX_REFRESH_SLEEP: Duration = Duration::from_secs(365 * 24 * 60 * 60);
const MAX_JITTER: Duration = Duration::from_secs(60);
const INITIAL_RETRY_CEILING: Duration = Duration::from_secs(30);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ProviderRefreshPlan {
    pub(crate) policy_providers: usize,
    pub(crate) ruleset_providers: usize,
    pub(crate) include_providers: usize,
    pub(crate) script_providers: usize,
    pub(crate) geoip_provider: bool,
    pub(crate) next_refresh_after: Option<Duration>,
    pub(crate) interval: Option<Duration>,
}

impl ProviderRefreshPlan {
    #[cfg(test)]
    pub(crate) fn from_profile(
        profile: &Profile,
        table: &PolicyTable,
        cache_root: &std::path::Path,
        country: (Option<&str>, bool),
        asn: (Option<&str>, bool),
        geoip_auto_update: bool,
    ) -> Self {
        Self::from_resources(
            &collect_remote_rulesets(profile, RULESET_REFRESH_INTERVAL),
            table,
            cache_root,
            cache_root,
            country,
            asn,
            geoip_auto_update,
        )
    }

    /// `cache_root` is the provider cache view the snapshot was built from;
    /// GeoIP databases live outside cache generations under `geodata_root`.
    pub(crate) fn from_resources(
        rulesets: &[RemoteRuleset],
        table: &PolicyTable,
        cache_root: &std::path::Path,
        geodata_root: &std::path::Path,
        country: (Option<&str>, bool),
        asn: (Option<&str>, bool),
        geoip_auto_update: bool,
    ) -> Self {
        let policy_cache = cache_root.join("policy-path");
        let mut plan = Self::default();

        for group in table.groups.values() {
            let Some(url) = group
                .policy_path
                .as_deref()
                .filter(|path| remote_cache::looks_like_url(path))
            else {
                continue;
            };
            plan.policy_providers += 1;
            let Some(interval) = group.policy_path_update_interval.map(normalize_interval) else {
                // Automatic updates are off, but a missing cache is still fetched once.
                // The default period only paces that fetch and its retries.
                if remote_cache::next_refresh_after(&policy_cache, "", url, Duration::MAX).is_zero()
                {
                    plan.consider(
                        Duration::ZERO,
                        Duration::from_secs(
                            crate::profile::DEFAULT_POLICY_PATH_UPDATE_INTERVAL_SECONDS,
                        ),
                    );
                }
                continue;
            };
            let remaining = remote_cache::next_refresh_after(&policy_cache, "", url, interval);
            plan.consider(remaining, interval);
        }

        for resource in rulesets {
            plan.ruleset_providers += 1;
            let Some(interval) = resource.update_interval else {
                continue;
            };
            let remaining =
                remote_cache::next_refresh_after(cache_root, "ruleset", &resource.url, interval);
            plan.consider(remaining, interval);
        }

        for (_, _, remaining) in
            geodata_refresh_after(geodata_root, country, asn, geoip_auto_update)
        {
            plan.geoip_provider = true;
            plan.consider(remaining, crate::runtime::geoip::GEOIP_REFRESH_INTERVAL);
        }

        plan
    }

    pub(crate) fn with_remote_includes(
        mut self,
        resources: &[super::remote_include::RemoteIncludeResource],
        cache_root: &Path,
    ) -> Self {
        for resource in resources {
            self.include_providers += 1;
            let interval = normalize_interval(resource.update_interval);
            let remaining =
                remote_cache::next_refresh_after(cache_root, "include", &resource.url, interval);
            self.consider(remaining, interval);
        }
        self
    }

    pub(crate) fn enabled(self) -> bool {
        self.next_refresh_after.is_some() && self.interval.is_some()
    }

    pub(crate) fn with_scripts(
        mut self,
        scripts: &[crate::runtime::script::ScriptDefinition],
        cache_root: &Path,
    ) -> Self {
        for (source, usage) in script_resources(scripts) {
            if !remote_cache::looks_like_url(source) {
                continue;
            }
            self.script_providers += 1;
            self.consider(
                remote_cache::next_refresh_after(cache_root, "scripts", source, usage.interval),
                usage.interval,
            );
        }
        self
    }

    fn consider(&mut self, remaining: Duration, interval: Duration) {
        let replace = self
            .next_refresh_after
            .is_none_or(|current| remaining < current)
            || self
                .next_refresh_after
                .is_some_and(|current| remaining == current)
                && self.interval.is_none_or(|current| interval < current);
        if replace {
            self.next_refresh_after = Some(remaining);
            self.interval = Some(interval);
        }
    }
}

/// Auto-updating databases with their source and the time left until due.
/// An unloaded database is due immediately.
pub(crate) fn geodata_refresh_after<'a>(
    cache_root: &Path,
    country: (Option<&'a str>, bool),
    asn: (Option<&'a str>, bool),
    geoip_auto_update: bool,
) -> Vec<(ControlGeodataDatabase, &'a str, Duration)> {
    if !geoip_auto_update {
        return Vec::new();
    }
    [
        (
            ControlGeodataDatabase::Country,
            country,
            crate::runtime::geoip::db_path(cache_root),
        ),
        (
            ControlGeodataDatabase::Asn,
            asn,
            crate::runtime::geoip::asn_db_path(cache_root),
        ),
    ]
    .into_iter()
    .filter_map(|(database, (url, loaded), path)| {
        let url = url.filter(|url| !url.is_empty())?;
        let remaining = if loaded {
            crate::runtime::geoip::cache_refresh_after(
                &path,
                crate::runtime::geoip::GEOIP_REFRESH_INTERVAL,
            )
        } else {
            Duration::ZERO
        };
        Some((database, url, remaining))
    })
    .collect()
}

#[derive(Debug)]
struct RefreshStateInner {
    plan: ProviderRefreshPlan,
    next_attempt_unix: Option<u64>,
    refreshing: bool,
    backoff_seconds: Option<u64>,
    last_attempt_unix: Option<u64>,
    last_success_unix: Option<u64>,
    last_result: Option<String>,
    attempts_total: u64,
    successes_total: u64,
    failures_total: u64,
    consecutive_failures: u32,
}

#[derive(Debug)]
pub(crate) struct ProviderRefreshState {
    inner: Mutex<RefreshStateInner>,
}

impl ProviderRefreshState {
    pub(crate) fn new(plan: ProviderRefreshPlan) -> Self {
        Self {
            inner: Mutex::new(RefreshStateInner {
                plan,
                next_attempt_unix: None,
                refreshing: false,
                backoff_seconds: None,
                last_attempt_unix: None,
                last_success_unix: None,
                last_result: None,
                attempts_total: 0,
                successes_total: 0,
                failures_total: 0,
                consecutive_failures: 0,
            }),
        }
    }

    pub(crate) fn schedule(
        &self,
        plan: ProviderRefreshPlan,
        delay: Duration,
        backoff: Option<Duration>,
    ) {
        let mut state = self.lock();
        state.plan = plan;
        state.refreshing = false;
        state.next_attempt_unix = Some(unix_now().saturating_add(delay.as_secs()));
        state.backoff_seconds = backoff.map(|duration| duration.as_secs());
    }

    pub(crate) fn disable(&self, plan: ProviderRefreshPlan) {
        let mut state = self.lock();
        state.plan = plan;
        state.next_attempt_unix = None;
        state.refreshing = false;
        state.backoff_seconds = None;
        state.consecutive_failures = 0;
    }

    pub(crate) fn begin_attempt(&self) {
        let mut state = self.lock();
        state.next_attempt_unix = None;
        state.refreshing = true;
        state.backoff_seconds = None;
        state.last_attempt_unix = Some(unix_now());
        state.attempts_total = state.attempts_total.saturating_add(1);
    }

    pub(crate) fn record_success(&self) {
        let mut state = self.lock();
        state.refreshing = false;
        state.last_success_unix = Some(unix_now());
        state.last_result = Some("success".to_string());
        state.successes_total = state.successes_total.saturating_add(1);
        state.consecutive_failures = 0;
    }

    pub(crate) fn record_failure(&self) -> u32 {
        let mut state = self.lock();
        state.refreshing = false;
        state.last_result = Some("error".to_string());
        state.failures_total = state.failures_total.saturating_add(1);
        state.consecutive_failures = state.consecutive_failures.saturating_add(1);
        state.consecutive_failures
    }

    pub(crate) fn snapshot(&self) -> ControlProviderRefresh {
        let state = self.lock();
        ControlProviderRefresh {
            enabled: state.plan.enabled(),
            policy_providers: state.plan.policy_providers,
            ruleset_providers: state.plan.ruleset_providers,
            include_providers: state.plan.include_providers,
            script_providers: state.plan.script_providers,
            interval_seconds: state.plan.interval.map(|duration| duration.as_secs()),
            next_attempt_unix: state.next_attempt_unix,
            refreshing: state.refreshing,
            backoff_seconds: state.backoff_seconds,
            last_attempt_unix: state.last_attempt_unix,
            last_success_unix: state.last_success_unix,
            last_result: state.last_result.clone(),
            attempts_total: state.attempts_total,
            successes_total: state.successes_total,
            failures_total: state.failures_total,
            consecutive_failures: state.consecutive_failures,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, RefreshStateInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

pub(crate) fn scheduled_delay(plan: ProviderRefreshPlan) -> Option<Duration> {
    let remaining = plan.next_refresh_after?.min(MAX_REFRESH_SLEEP);
    let interval = plan.interval?;
    if remaining.is_zero() {
        return Some(Duration::ZERO);
    }
    Some(add_jitter(remaining, interval))
}

/// The snapshot activated by a successful refresh plans from the cache view it
/// published, so wait for the earliest remaining resource. The floor keeps a
/// resource that is still reported due from re-running the refresh in a loop.
pub(crate) fn scheduled_delay_after_success(plan: ProviderRefreshPlan) -> Option<Duration> {
    let floor = normalize_interval(plan.interval?).min(INITIAL_RETRY_CEILING);
    Some(scheduled_delay(plan)?.max(floor))
}

pub(crate) fn retry_backoff(interval: Duration, consecutive_failures: u32) -> Duration {
    let base = normalize_interval(interval).min(INITIAL_RETRY_CEILING);
    let exponent = consecutive_failures.min(16);
    let multiplier = 1_u32.checked_shl(exponent).unwrap_or(u32::MAX);
    let ceiling = normalize_interval(interval)
        .max(Duration::from_secs(60))
        .min(MAX_RETRY_BACKOFF);
    base.saturating_mul(multiplier).min(ceiling)
}

fn add_jitter(delay: Duration, interval: Duration) -> Duration {
    let maximum_millis = (normalize_interval(interval).as_millis() / 10)
        .min(MAX_JITTER.as_millis())
        .min(u64::MAX as u128) as u64;
    if maximum_millis == 0 {
        return delay;
    }
    let jitter_millis = rand::random::<u64>() % maximum_millis.saturating_add(1);
    delay.saturating_add(Duration::from_millis(jitter_millis))
}

fn normalize_interval(interval: Duration) -> Duration {
    interval.max(MIN_REFRESH_INTERVAL)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Latest refresh outcome of one external resource, keyed by provider ID.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ProviderItemState {
    pub(crate) refreshing: bool,
    pub(crate) refresh_state: crate::runtime::ControlProviderRefreshState,
    pub(crate) last_successful_activation_unix_ms: Option<u64>,
    pub(crate) last_attempt_unix: Option<u64>,
    pub(crate) last_error: Option<String>,
}

#[derive(Debug, Default)]
pub(crate) struct ProviderItemStates {
    inner: Mutex<std::collections::HashMap<String, ProviderItemState>>,
}

#[derive(Debug, Clone)]
pub(crate) struct ProviderLoadOutcome {
    pub(crate) kind: String,
    pub(crate) source: String,
    pub(crate) error: Option<String>,
}

/// Candidate-owned results: cache hits do not clear errors, and successes are
/// published only with the snapshot that actually activates their contents.
#[derive(Debug, Default)]
pub(crate) struct ProviderLoadOutcomes {
    inner: Mutex<BTreeMap<(String, String), Option<String>>>,
}

impl ProviderLoadOutcomes {
    pub(crate) fn record(&self, kind: &str, source: &str, error: Option<String>) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).insert(
            (kind.into(), source.into()),
            error.map(bounded_provider_refresh_item_error),
        );
    }

    pub(crate) fn fail_if_recorded(&self, kind: &str, source: &str, error: &str) {
        let mut outcomes = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(outcome) = outcomes.get_mut(&(kind.into(), source.into()))
            && outcome.is_none()
        {
            *outcome = Some(bounded_provider_refresh_item_error(error));
        }
    }

    // Draining prevents a network-context activation from replaying results of
    // its reused cache generation and clearing a more recent refresh error.
    pub(crate) fn take(&self) -> Vec<ProviderLoadOutcome> {
        std::mem::take(&mut *self.inner.lock().unwrap_or_else(|e| e.into_inner()))
            .into_iter()
            .map(|((kind, source), error)| ProviderLoadOutcome {
                kind,
                source,
                error,
            })
            .collect()
    }
}

impl ProviderItemStates {
    pub(crate) fn phase(&self, id: &str, phase: crate::runtime::ControlProviderRefreshState) {
        let mut states = self.lock();
        let state = states.entry(id.into()).or_default();
        state.refresh_state = phase;
        state.refreshing = phase != crate::runtime::ControlProviderRefreshState::Idle;
    }

    pub(crate) fn remove(&self, id: &str) {
        self.lock().remove(id);
    }

    pub(crate) fn finish_loaded(&self, id: &str, error: Option<String>) {
        let mut states = self.lock();
        let state = states.entry(id.into()).or_default();
        if !state.refreshing {
            Self::finish_state(state, error);
        }
    }

    pub(crate) fn retain_inventory(&self, ids: &BTreeSet<String>) {
        self.lock()
            .retain(|id, state| state.refreshing || ids.contains(id));
    }
    /// Marks the given providers as refreshing until the returned guard drops.
    #[cfg(test)]
    pub(crate) fn begin<'a>(&'a self, ids: Vec<String>) -> ProviderItemRefreshGuard<'a> {
        let mut states = self.lock();
        for id in &ids {
            states.entry(id.clone()).or_default().refreshing = true;
        }
        ProviderItemRefreshGuard { states: self, ids }
    }

    pub(crate) fn finish(&self, id: &str, error: Option<String>) {
        let mut states = self.lock();
        let state = states.entry(id.to_owned()).or_default();
        Self::finish_state(state, error);
    }

    fn finish_state(state: &mut ProviderItemState, error: Option<String>) {
        state.refreshing = false;
        state.refresh_state = crate::runtime::ControlProviderRefreshState::Idle;
        state.last_attempt_unix = Some(unix_now());
        if error.is_none() {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            state.last_successful_activation_unix_ms = Some(
                now.max(
                    state
                        .last_successful_activation_unix_ms
                        .unwrap_or(0)
                        .saturating_add(1),
                ),
            );
        }
        state.last_error = error.map(bounded_provider_refresh_item_error);
    }

    pub(crate) fn get(&self, id: &str) -> ProviderItemState {
        self.lock().get(id).cloned().unwrap_or_default()
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, ProviderItemState>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
pub(crate) struct ProviderItemRefreshGuard<'a> {
    states: &'a ProviderItemStates,
    ids: Vec<String>,
}

#[cfg(test)]
impl Drop for ProviderItemRefreshGuard<'_> {
    fn drop(&mut self) {
        let mut states = self.states.lock();
        for id in &self.ids {
            if let Some(state) = states.get_mut(id) {
                state.refreshing = false;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// External provider inventory (control API / UI)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExternalProvider {
    pub(crate) id: String,
    /// `policy-group`, `ruleset`, `include`, `script`, `geoip`, or `asn`
    pub(crate) type_name: String,
    pub(crate) source: String,
    /// `remote` or `local`
    pub(crate) source_kind: String,
    pub(crate) ruleset_types: Vec<String>,
    pub(crate) references: Vec<ControlProviderReference>,
    pub(crate) group: Option<String>,
    /// `ready` when a cache/file is present; `missing` otherwise.
    pub(crate) status: String,
    pub(crate) last_updated_unix: Option<u64>,
    pub(crate) update_interval_seconds: u64,
}

impl ExternalProvider {
    pub(crate) fn geodata_database(&self) -> Option<ControlGeodataDatabase> {
        match self.type_name.as_str() {
            "geoip" => Some(ControlGeodataDatabase::Country),
            "asn" => Some(ControlGeodataDatabase::Asn),
            _ => None,
        }
    }

    pub(crate) fn availability(&self) -> ControlProviderAvailability {
        if self.status == "missing" {
            ControlProviderAvailability::Missing
        } else {
            ControlProviderAvailability::Available
        }
    }

    pub(crate) fn freshness(&self) -> ControlProviderFreshness {
        self.freshness_at(unix_now())
    }

    /// Remote sources whose cache is missing or older than their interval.
    /// Sources with automatic updates disabled are only fetched when missing.
    fn refresh_due_at(&self, now_unix: u64) -> bool {
        self.source_kind == "remote"
            && self.last_updated_unix.is_none_or(|updated_unix| {
                self.update_interval_seconds > 0
                    && now_unix.saturating_sub(updated_unix) >= self.update_interval_seconds
            })
    }

    fn freshness_at(&self, now_unix: u64) -> ControlProviderFreshness {
        if self.availability() == ControlProviderAvailability::Missing {
            return ControlProviderFreshness::Unknown;
        }
        if self.source_kind != "remote" || self.update_interval_seconds == 0 {
            return ControlProviderFreshness::Unmanaged;
        }
        let Some(updated_unix) = self.last_updated_unix else {
            return ControlProviderFreshness::Unknown;
        };
        if now_unix.saturating_sub(updated_unix) < self.update_interval_seconds {
            ControlProviderFreshness::Fresh
        } else {
            ControlProviderFreshness::Stale
        }
    }
}

pub(crate) fn list_external_providers(
    rulesets: &[RemoteRuleset],
    table: &PolicyTable,
    cache_root: &Path,
    base_dir: &Path,
    includes: &[super::remote_include::RemoteIncludeResource],
    scripts: &[crate::runtime::script::ScriptDefinition],
    set_sources: &crate::profile::RulesetSourceReferences,
) -> Vec<ExternalProvider> {
    let policy_cache = cache_root.join("policy-path");
    let mut providers = Vec::new();

    let mut groups: Vec<_> = table.groups.values().collect();
    groups.sort_by(|left, right| left.name.cmp(&right.name));
    for group in groups {
        let Some(source) = group.policy_path.as_deref() else {
            continue;
        };
        let remote = remote_cache::looks_like_url(source);
        let interval = group.policy_path_update_interval.map(normalize_interval);
        let last_updated_unix = if remote {
            remote_cache::cache_mtime_unix(&policy_cache, "", source)
        } else {
            remote_cache::file_mtime_unix(&remote_cache::resolve_local(base_dir, source))
        };
        providers.push(ExternalProvider {
            id: provider_id("policy-group", group.name.as_str(), source),
            type_name: "policy-group".into(),
            source: source.to_string(),
            source_kind: if remote { "remote" } else { "local" }.into(),
            ruleset_types: Vec::new(),
            references: vec![ControlProviderReference {
                type_name: "policy-group".into(),
                from_module: None,
            }],
            group: Some(group.name.clone()),
            status: if last_updated_unix.is_some() {
                "ready".into()
            } else {
                "missing".into()
            },
            last_updated_unix,
            update_interval_seconds: interval.map_or(0, |interval| interval.as_secs()),
        });
    }

    for resource in rulesets {
        let source = resource.url.clone();
        let references = set_sources.get(&source);
        let last_updated_unix = remote_cache::cache_mtime_unix(cache_root, "ruleset", &source);
        providers.push(ExternalProvider {
            id: provider_id("ruleset", "", &source),
            type_name: "ruleset".into(),
            source: source.clone(),
            source_kind: "remote".into(),
            ruleset_types: references
                .into_iter()
                .flatten()
                .map(|reference| reference.rtype.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            references: references
                .into_iter()
                .flatten()
                .map(control_rule_reference)
                .collect(),
            group: None,
            status: if last_updated_unix.is_some() {
                "ready".into()
            } else {
                "missing".into()
            },
            last_updated_unix,
            update_interval_seconds: resource
                .update_interval
                .map(|interval| interval.as_secs())
                .unwrap_or(0),
        });
    }

    for (source, references) in set_sources {
        if remote_cache::looks_like_url(source) {
            continue;
        }
        let last_updated_unix = remote_cache::file_mtime_unix(Path::new(source));
        providers.push(ExternalProvider {
            id: provider_id("ruleset", "", source),
            type_name: "ruleset".into(),
            source: source.clone(),
            source_kind: "local".into(),
            ruleset_types: references
                .iter()
                .map(|reference| reference.rtype.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            references: references.iter().map(control_rule_reference).collect(),
            group: None,
            status: if last_updated_unix.is_some() {
                "ready"
            } else {
                "missing"
            }
            .into(),
            last_updated_unix,
            update_interval_seconds: 0,
        });
    }

    let mut seen = std::collections::HashSet::new();
    for resource in includes {
        if !seen.insert(&resource.url) {
            continue;
        }
        let last_updated_unix =
            remote_cache::cache_mtime_unix(cache_root, "include", &resource.url);
        providers.push(ExternalProvider {
            id: provider_id("include", "", &resource.url),
            type_name: "include".into(),
            source: resource.url.clone(),
            source_kind: "remote".into(),
            ruleset_types: Vec::new(),
            references: vec![ControlProviderReference {
                type_name: "data".into(),
                from_module: None,
            }],
            group: None,
            status: if last_updated_unix.is_some() {
                "ready"
            } else {
                "missing"
            }
            .into(),
            last_updated_unix,
            update_interval_seconds: resource.update_interval.as_secs(),
        });
    }

    for (source, usage) in script_resources(scripts) {
        let remote = remote_cache::looks_like_url(source);
        let last_updated_unix = if remote {
            remote_cache::cache_mtime_unix(cache_root, "scripts", source)
        } else {
            remote_cache::file_mtime_unix(&remote_cache::resolve_local(base_dir, source))
        };
        providers.push(ExternalProvider {
            id: provider_id("script", "", source),
            type_name: "script".into(),
            source: source.to_owned(),
            source_kind: if remote { "remote" } else { "local" }.into(),
            ruleset_types: Vec::new(),
            references: usage
                .modules
                .into_iter()
                .map(|module| ControlProviderReference {
                    type_name: "script".into(),
                    from_module: module.map(str::to_owned),
                })
                .collect(),
            group: None,
            status: if last_updated_unix.is_some() {
                "ready"
            } else {
                "missing"
            }
            .into(),
            last_updated_unix,
            update_interval_seconds: usage.interval.as_secs(),
        });
    }

    providers
}

fn control_rule_reference(
    reference: &crate::profile::RulesetSourceReference,
) -> ControlProviderReference {
    ControlProviderReference {
        type_name: if reference.rtype == "DOMAIN-SET" {
            "domainset"
        } else {
            "ruleset"
        }
        .into(),
        from_module: reference.module.clone(),
    }
}

pub(crate) fn list_geodata_providers(
    general: &crate::runtime::general::GeneralSettings,
    database: &crate::runtime::geoip::GeoDb,
    cache_root: &Path,
) -> Vec<ExternalProvider> {
    [
        (
            ControlGeodataDatabase::Country,
            "geoip",
            general.geoip_maxmind_url.as_deref(),
            general.geoip_maxmind_module.as_deref(),
            database.database_info().is_some(),
            crate::runtime::geoip::db_path(cache_root),
        ),
        (
            ControlGeodataDatabase::Asn,
            "asn",
            general.asn_maxmind_url.as_deref(),
            general.asn_maxmind_module.as_deref(),
            database.asn_database_info().is_some(),
            crate::runtime::geoip::asn_db_path(cache_root),
        ),
    ]
    .into_iter()
    .filter_map(|(kind, type_name, url, module, loaded, cache_path)| {
        let remote = url.filter(|url| !url.is_empty());
        let (source, path) = if let Some(url) = remote {
            (url.to_owned(), cache_path.as_path())
        } else {
            let path = database.source_path(kind)?;
            (path.to_string_lossy().into_owned(), path)
        };
        Some(ExternalProvider {
            id: provider_id(type_name, "", &source),
            type_name: type_name.into(),
            source,
            source_kind: if remote.is_some() { "remote" } else { "local" }.into(),
            ruleset_types: Vec::new(),
            references: vec![ControlProviderReference {
                type_name: "data".into(),
                from_module: remote.and(module).map(str::to_owned),
            }],
            group: None,
            status: if loaded { "ready" } else { "missing" }.into(),
            last_updated_unix: remote_cache::file_mtime_unix(path),
            update_interval_seconds: if remote.is_some() && !general.disable_geoip_db_auto_update {
                crate::runtime::geoip::GEOIP_REFRESH_INTERVAL.as_secs()
            } else {
                0
            },
        })
    })
    .collect()
}

struct ScriptResourceUsage<'a> {
    interval: Duration,
    modules: BTreeSet<Option<&'a str>>,
}

fn script_resources(
    scripts: &[crate::runtime::script::ScriptDefinition],
) -> std::collections::BTreeMap<&str, ScriptResourceUsage<'_>> {
    let mut resources = std::collections::BTreeMap::<&str, ScriptResourceUsage<'_>>::new();
    for resource in scripts.iter().filter_map(|script| script.resource.as_ref()) {
        let interval = normalize_interval(resource.update_interval);
        resources
            .entry(&resource.source)
            .and_modify(|current| {
                current.interval = current.interval.min(interval);
                current.modules.insert(resource.module.as_deref());
            })
            .or_insert_with(|| ScriptResourceUsage {
                interval,
                modules: BTreeSet::from([resource.module.as_deref()]),
            });
    }
    resources
}

/// Providers the background refresh should fetch now, one per cache entry.
pub(crate) fn due_external_providers(providers: Vec<ExternalProvider>) -> Vec<ExternalProvider> {
    due_external_providers_at(providers, unix_now())
}

fn due_external_providers_at(
    providers: Vec<ExternalProvider>,
    now_unix: u64,
) -> Vec<ExternalProvider> {
    let mut seen = std::collections::HashSet::new();
    providers
        .into_iter()
        .filter(|provider| provider.refresh_due_at(now_unix))
        .filter(|provider| seen.insert((provider.type_name.clone(), provider.source.clone())))
        .collect()
}

#[cfg(test)]
pub(crate) fn find_external_provider<'a>(
    providers: &'a [ExternalProvider],
    id: &str,
) -> Option<&'a ExternalProvider> {
    providers.iter().find(|provider| provider.id == id)
}

pub(crate) fn provider_id(kind: &str, key: &str, source: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(kind.as_bytes());
    hasher.update([0]);
    hasher.update(key.as_bytes());
    hasher.update([0]);
    hasher.update(source.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("{kind}-{}", &digest[..16])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    #[tokio::test]
    async fn geodata_inventory_uses_loaded_paths_and_keeps_disabled_remote_sources_visible() {
        let root = std::env::temp_dir().join(format!(
            "spike-geodata-inventory-{:032x}",
            rand::random::<u128>()
        ));
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fixtures");
        let bundled = crate::runtime::geoip::BundledGeodata {
            country: Some(fixtures.join("GeoLite2-Country-Test.mmdb")),
            asn: Some(fixtures.join("GeoLite2-ASN-Test.mmdb")),
        };
        let general = crate::runtime::general::GeneralSettings::default();
        assert!(
            list_geodata_providers(&general, &crate::runtime::geoip::GeoDb::empty(), &root)
                .is_empty()
        );
        let database = crate::runtime::geoip::load_geoip_with_bundled(
            None,
            None,
            true,
            &root,
            false,
            false,
            &Default::default(),
            &bundled,
        )
        .await
        .unwrap();
        let local = list_geodata_providers(&general, &database, &root);
        assert_eq!(local.len(), 2);
        for (row, path) in local.iter().zip([
            bundled.country.as_ref().unwrap(),
            bundled.asn.as_ref().unwrap(),
        ]) {
            assert_eq!(row.source_kind, "local");
            assert_eq!(row.source, path.to_string_lossy());
            assert_eq!(row.status, "ready");
            assert_eq!(row.update_interval_seconds, 0);
            assert_eq!(
                row.references,
                [ControlProviderReference {
                    type_name: "data".into(),
                    from_module: None,
                }]
            );
        }
        let mut general = crate::runtime::general::GeneralSettings {
            geoip_maxmind_url: Some("https://geo.example.test/country.mmdb".into()),
            asn_maxmind_url: Some("https://geo.example.test/asn.mmdb".into()),
            geoip_maxmind_module: Some("Alpha".into()),
            asn_maxmind_module: Some("Beta".into()),
            ..Default::default()
        };
        let remote = list_geodata_providers(&general, &database, &root);
        for (row, owner) in remote.iter().zip(["Alpha", "Beta"]) {
            assert_eq!(row.source_kind, "remote");
            assert_eq!(row.status, "ready");
            assert_eq!(row.last_updated_unix, None);
            assert_eq!(
                row.references,
                [ControlProviderReference {
                    type_name: "data".into(),
                    from_module: Some(owner.into()),
                }]
            );
            assert_eq!(
                row.update_interval_seconds,
                crate::runtime::geoip::GEOIP_REFRESH_INTERVAL.as_secs()
            );
        }
        general.disable_geoip_db_auto_update = true;
        let missing =
            list_geodata_providers(&general, &crate::runtime::geoip::GeoDb::empty(), &root);
        for (row, previous) in missing.iter().zip(&remote) {
            assert_eq!(row.id, previous.id);
            assert_eq!(row.status, "missing");
            assert_eq!(row.update_interval_seconds, 0);
            assert_eq!(row.references, previous.references);
        }
        assert!(!root.exists());
    }

    #[tokio::test]
    async fn script_inventory_and_schedule_share_loaded_source_metadata() {
        let root =
            std::env::temp_dir().join(format!("spike-script-plan-{:x}", rand::random::<u64>()));
        let url = "https://scripts.example.test/gate.js";
        let cache = remote_cache::cache_file(&root, "scripts", url);
        std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
        std::fs::write(&cache, "true\n").unwrap();
        std::fs::write(root.join("local.js"), "$done({});\n").unwrap();
        let mut profile = parse_str(
            &format!(
                "[Script]\nFirst = type=rule,script-path={url},script-update-interval=3600\n\
                 Second = type=rule,script-path={url},script-update-interval=60\n\
                 Local = type=generic,script-path=local.js\nInline = false\n\
                 [Rule]\nFINAL,DIRECT\n"
            ),
            &ParseOptions::default(),
        )
        .unwrap();
        let crate::profile::Entry::Named { module, .. } = &mut profile.sections[0].entries[0]
        else {
            unreachable!();
        };
        *module = Some("Alpha".into());
        let scripts = crate::runtime::script::load_scripts(
            &profile,
            &root,
            &remote_cache::RemoteCacheOptions {
                cache_dir: root.clone(),
                cache_only: true,
                cache_writes: false,
                ..Default::default()
            },
            &remote_cache::RemoteFetchPolicy::default(),
        )
        .await
        .unwrap();
        let table = PolicyTable::from_profile(&profile).unwrap();
        let list = list_external_providers(
            &[],
            &table,
            &root,
            &root,
            &[],
            &scripts,
            &Default::default(),
        );
        assert_eq!(list.len(), 2);
        let remote = list.iter().find(|p| p.source_kind == "remote").unwrap();
        assert_eq!(remote.type_name, "script");
        assert_eq!(remote.source, url);
        assert_eq!(remote.id, provider_id("script", "", url));
        assert_eq!(remote.update_interval_seconds, 60);
        assert_eq!(remote.status, "ready");
        assert_eq!(
            remote.references,
            [
                ControlProviderReference {
                    type_name: "script".into(),
                    from_module: None
                },
                ControlProviderReference {
                    type_name: "script".into(),
                    from_module: Some("Alpha".into())
                },
            ]
        );
        assert!(
            list.iter()
                .any(|p| p.source == "local.js" && p.source_kind == "local")
        );
        let fresh = ProviderRefreshPlan::default().with_scripts(&scripts, &root);
        assert_eq!(fresh.script_providers, 1);
        assert_eq!(fresh.interval, Some(Duration::from_secs(60)));
        assert!(fresh.next_refresh_after.unwrap() > Duration::from_secs(55));
        assert_eq!(
            ProviderRefreshState::new(fresh).snapshot().script_providers,
            1
        );
        assert!(due_external_providers(list.clone()).is_empty());

        // Windows needs write access to change file times.
        std::fs::File::options()
            .write(true)
            .open(&cache)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(120))
            .unwrap();
        let expired = ProviderRefreshPlan::default().with_scripts(&scripts, &root);
        assert_eq!(expired.next_refresh_after, Some(Duration::ZERO));
        let due = due_external_providers(list_external_providers(
            &[],
            &table,
            &root,
            &root,
            &[],
            &scripts,
            &Default::default(),
        ));
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, remote.id);

        std::fs::remove_file(cache).unwrap();
        let missing = ProviderRefreshPlan::default().with_scripts(&scripts, &root);
        assert_eq!(missing.next_refresh_after, Some(Duration::ZERO));
        assert_eq!(missing.script_providers, 1);
        let list = list_external_providers(
            &[],
            &table,
            &root,
            &root,
            &[],
            &scripts,
            &Default::default(),
        );
        assert!(
            list.iter()
                .any(|p| p.source == url && p.status == "missing")
        );
        let local_only = ProviderRefreshPlan::default().with_scripts(&scripts[2..], &root);
        assert!(!local_only.enabled());
        assert_eq!(local_only.script_providers, 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn list_includes_remote_and_local_policy_paths() {
        let profile = parse_str(
            "[Proxy Group]\n\
             Remote = select, policy-path=https://provider.invalid/list, update-interval=5\n\
             Local = select, policy-path=local.list, update-interval=2\n\
             [Rule]\n\
             RULE-SET,https://rules.invalid/list,DIRECT,update-interval=7\n\
             FINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let table = PolicyTable::from_profile(&profile).unwrap();
        let cache_root = std::env::temp_dir().join("spike-provider-list-test");
        let base = std::env::temp_dir();
        let list = list_external_providers(
            &collect_remote_rulesets(&profile, RULESET_REFRESH_INTERVAL),
            &table,
            &cache_root,
            &base,
            &[],
            &[],
            &Default::default(),
        );
        assert_eq!(list.len(), 3);
        assert!(
            list.iter()
                .any(|p| p.type_name == "policy-group" && p.source_kind == "remote")
        );
        assert!(
            list.iter()
                .any(|p| p.type_name == "policy-group" && p.source_kind == "local")
        );
        assert!(list.iter().any(|p| p.type_name == "ruleset"));
        assert_eq!(
            list.iter()
                .find(|provider| provider.type_name == "ruleset")
                .map(|provider| provider.update_interval_seconds),
            Some(7)
        );
        assert!(list.iter().all(|p| p.status == "missing"));
        let remote = list
            .iter()
            .find(|p| p.source.contains("provider.invalid"))
            .unwrap();
        assert_eq!(
            find_external_provider(&list, &remote.id).map(|p| p.id.as_str()),
            Some(remote.id.as_str())
        );
    }

    #[test]
    fn provider_availability_is_independent_from_freshness() {
        let provider = ExternalProvider {
            id: "ruleset-example".into(),
            type_name: "ruleset".into(),
            source: "https://rules.example.test/list".into(),
            source_kind: "remote".into(),
            ruleset_types: Vec::new(),
            references: Vec::new(),
            group: None,
            status: "ready".into(),
            last_updated_unix: Some(100),
            update_interval_seconds: 60,
        };

        assert_eq!(
            provider.availability(),
            ControlProviderAvailability::Available
        );
        assert_eq!(provider.freshness_at(159), ControlProviderFreshness::Fresh);
        assert_eq!(provider.freshness_at(160), ControlProviderFreshness::Stale);

        let missing = ExternalProvider {
            status: "missing".into(),
            last_updated_unix: None,
            ..provider.clone()
        };
        assert_eq!(missing.availability(), ControlProviderAvailability::Missing);
        assert_eq!(missing.freshness_at(160), ControlProviderFreshness::Unknown);

        let local = ExternalProvider {
            source: "rules/local.list".into(),
            source_kind: "local".into(),
            ..provider
        };
        assert_eq!(
            local.freshness_at(1_000),
            ControlProviderFreshness::Unmanaged
        );
    }

    #[test]
    fn due_selection_skips_fresh_local_and_disabled_sources() {
        let provider =
            |id: &str, source: &str, updated: Option<u64>, interval: u64| ExternalProvider {
                id: id.into(),
                type_name: "ruleset".into(),
                source: source.into(),
                source_kind: "remote".into(),
                ruleset_types: Vec::new(),
                references: Vec::new(),
                group: None,
                status: if updated.is_some() {
                    "ready"
                } else {
                    "missing"
                }
                .into(),
                last_updated_unix: updated,
                update_interval_seconds: interval,
            };
        let providers = vec![
            provider("stale", "https://rules.example.test/stale", Some(100), 60),
            provider("fresh", "https://rules.example.test/fresh", Some(150), 60),
            provider(
                "disabled",
                "https://rules.example.test/disabled",
                Some(0),
                0,
            ),
            provider("missing", "https://rules.example.test/missing", None, 0),
            provider(
                "duplicate",
                "https://rules.example.test/stale",
                Some(100),
                60,
            ),
            ExternalProvider {
                source_kind: "local".into(),
                ..provider("local", "rules/local.list", Some(0), 60)
            },
            ExternalProvider {
                type_name: "policy-group".into(),
                ..provider("policy", "https://rules.example.test/stale", Some(100), 60)
            },
        ];

        let due = due_external_providers_at(providers, 160)
            .into_iter()
            .map(|provider| provider.id)
            .collect::<Vec<_>>();
        assert_eq!(due, ["stale", "missing", "policy"]);
    }

    #[test]
    fn plan_includes_remote_policy_and_ruleset_sources() {
        let profile = parse_str(
            "[Proxy Group]\n\
             Remote = select, policy-path=https://provider.invalid/list, update-interval=5\n\
             Local = select, policy-path=local.list, update-interval=2\n\
             [Rule]\n\
             RULE-SET,https://rules.invalid/list,DIRECT,update-interval=3\n\
             FINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let table = PolicyTable::from_profile(&profile).unwrap();

        let cache_root = std::env::temp_dir().join("spike-provider-refresh-plan-test");
        let plan = ProviderRefreshPlan::from_profile(
            &profile,
            &table,
            &cache_root,
            (None, false),
            (None, false),
            false,
        );

        assert!(plan.enabled());
        assert_eq!(plan.policy_providers, 1);
        assert_eq!(plan.ruleset_providers, 1);
        assert_eq!(plan.interval, Some(Duration::from_secs(3)));
        assert!(plan.next_refresh_after <= Some(Duration::from_secs(3)));
    }

    #[test]
    fn disabled_ruleset_refresh_remains_visible_without_scheduling() {
        let profile = parse_str(
            "[Rule]\n\
             DOMAIN-SET,https://rules.invalid/domains,DIRECT,update-interval=-1\n\
             FINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let table = PolicyTable::from_profile(&profile).unwrap();
        let cache_root = std::env::temp_dir().join("spike-provider-disabled-refresh-test");

        let plan = ProviderRefreshPlan::from_profile(
            &profile,
            &table,
            &cache_root,
            (None, false),
            (None, false),
            false,
        );
        assert!(!plan.enabled());
        assert_eq!(plan.ruleset_providers, 1);
        assert_eq!(plan.next_refresh_after, None);
        assert_eq!(plan.interval, None);

        let providers = list_external_providers(
            &collect_remote_rulesets(&profile, RULESET_REFRESH_INTERVAL),
            &table,
            &cache_root,
            &std::env::temp_dir(),
            &[],
            &[],
            &Default::default(),
        );
        assert_eq!(providers.len(), 1);
        assert_eq!(providers[0].update_interval_seconds, 0);
    }

    #[test]
    fn disabled_policy_path_refresh_fetches_only_a_missing_cache() {
        let profile = parse_str(
            "[Proxy Group]\n\
             Remote = select, policy-path=https://provider.invalid/list, update-interval=-1\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let table = PolicyTable::from_profile(&profile).unwrap();
        let cache_root = std::env::temp_dir().join("spike-provider-disabled-policy-test");

        let plan = ProviderRefreshPlan::from_profile(
            &profile,
            &table,
            &cache_root,
            (None, false),
            (None, false),
            false,
        );
        assert_eq!(plan.policy_providers, 1);
        assert_eq!(plan.next_refresh_after, Some(Duration::ZERO));
        assert_eq!(
            plan.interval,
            Some(Duration::from_secs(
                crate::profile::DEFAULT_POLICY_PATH_UPDATE_INTERVAL_SECONDS
            ))
        );

        let providers = list_external_providers(
            &[],
            &table,
            &cache_root,
            &std::env::temp_dir(),
            &[],
            &[],
            &Default::default(),
        );
        assert_eq!(providers.len(), 1);
        assert_eq!(providers[0].update_interval_seconds, 0);
        assert!(providers[0].refresh_due_at(unix_now()));
        let cached = ExternalProvider {
            last_updated_unix: Some(0),
            ..providers[0].clone()
        };
        assert!(!cached.refresh_due_at(unix_now()));
    }

    #[test]
    fn include_only_profiles_schedule_updates_and_report_their_sources() {
        use super::super::remote_include::RemoteIncludeResource;
        let root =
            std::env::temp_dir().join(format!("spike-include-plan-{:x}", rand::random::<u64>()));
        let resources = [RemoteIncludeResource {
            url: "https://config.example.test/profile".into(),
            update_interval: Duration::from_secs(60),
        }];
        let missing = ProviderRefreshPlan::default().with_remote_includes(&resources, &root);
        let table = PolicyTable::from_profile(
            &parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap(),
        )
        .unwrap();
        let inventory = list_external_providers(
            &[],
            &table,
            &root,
            &root,
            &resources,
            &[],
            &Default::default(),
        );
        assert_eq!(inventory.len(), 1);
        assert_eq!(inventory[0].type_name, "include");
        assert_eq!(inventory[0].status, "missing");
        assert_eq!(inventory[0].source, resources[0].url);
        assert_eq!(inventory[0].update_interval_seconds, 60);
        assert!(missing.enabled());
        assert_eq!(missing.next_refresh_after, Some(Duration::ZERO));
        assert_eq!(missing.interval, Some(Duration::from_secs(60)));
        let cache = remote_cache::cache_file(&root, "include", &resources[0].url);
        std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
        std::fs::write(cache, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let inventory = list_external_providers(
            &[],
            &table,
            &root,
            &root,
            &[resources[0].clone(), resources[0].clone()],
            &[],
            &Default::default(),
        );
        assert_eq!(inventory.len(), 1);
        assert_eq!(inventory[0].status, "ready");
        assert_eq!(inventory[0].freshness(), ControlProviderFreshness::Fresh);
        let fresh = ProviderRefreshPlan::default().with_remote_includes(&resources, &root);
        assert!(fresh.next_refresh_after.unwrap() > Duration::from_secs(55));
        let state = ProviderRefreshState::new(fresh).snapshot();
        assert!(state.enabled);
        assert_eq!(state.include_providers, 1);
        assert_eq!(state.policy_providers, 0);
        assert_eq!(state.ruleset_providers, 0);
        assert!(
            !ProviderRefreshPlan::default()
                .with_remote_includes(&[], &root)
                .enabled()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn scheduled_delay_is_jittered_and_backoff_grows() {
        let plan = ProviderRefreshPlan {
            policy_providers: 1,
            ruleset_providers: 0,
            include_providers: 0,
            script_providers: 0,
            geoip_provider: false,
            next_refresh_after: Some(Duration::from_secs(10)),
            interval: Some(Duration::from_secs(10)),
        };
        let delay = scheduled_delay(plan).unwrap();
        assert!(delay >= Duration::from_secs(10));
        assert!(delay <= Duration::from_secs(11));
        assert_eq!(
            retry_backoff(Duration::from_secs(10), 1),
            Duration::from_secs(20)
        );
        assert_eq!(
            retry_backoff(Duration::from_secs(10), 2),
            Duration::from_secs(40)
        );
        assert_eq!(
            retry_backoff(Duration::from_secs(10), 10),
            Duration::from_secs(60)
        );
        assert_eq!(normalize_interval(Duration::ZERO), MIN_REFRESH_INTERVAL);
        assert!(
            scheduled_delay(ProviderRefreshPlan {
                policy_providers: 1,
                ruleset_providers: 0,
                include_providers: 0,
                script_providers: 0,
                geoip_provider: false,
                next_refresh_after: Some(Duration::MAX),
                interval: Some(Duration::MAX),
            })
            .unwrap()
                <= MAX_REFRESH_SLEEP + MAX_JITTER
        );
    }

    #[test]
    fn missing_cache_refresh_is_not_delayed_by_jitter() {
        let plan = ProviderRefreshPlan {
            policy_providers: 1,
            ruleset_providers: 0,
            include_providers: 0,
            script_providers: 0,
            geoip_provider: false,
            next_refresh_after: Some(Duration::ZERO),
            interval: Some(Duration::from_secs(24 * 60 * 60)),
        };
        assert_eq!(scheduled_delay(plan), Some(Duration::ZERO));
    }

    #[test]
    fn provider_item_state_marks_only_the_running_batch() {
        let states = ProviderItemStates::default();
        states.finish("old", Some("HTTP 500".into()));
        {
            let _guard = states.begin(vec!["a".into(), "old".into()]);
            assert!(states.get("a").refreshing);
            assert!(states.get("old").refreshing);
            assert!(!states.get("b").refreshing);
            assert_eq!(states.get("old").last_error.as_deref(), Some("HTTP 500"));
            states.finish("old", None);
            assert!(!states.get("old").refreshing);
        }
        assert!(!states.get("a").refreshing);
        assert_eq!(states.get("a").last_attempt_unix, None);
        assert!(states.get("old").last_attempt_unix.is_some());
        assert_eq!(states.get("old").last_error, None);
        states.finish("long", Some("x".repeat(600)));
        assert_eq!(states.get("long").last_error.unwrap().len(), 512);
    }

    #[test]
    fn successful_refresh_waits_for_the_earliest_remaining_resource() {
        let plan = ProviderRefreshPlan {
            policy_providers: 1,
            ruleset_providers: 1,
            include_providers: 0,
            script_providers: 0,
            geoip_provider: false,
            next_refresh_after: Some(Duration::from_secs(600)),
            interval: Some(Duration::from_secs(3_600)),
        };
        let delay = scheduled_delay_after_success(plan).unwrap();
        assert!(delay >= Duration::from_secs(600));
        assert!(delay <= Duration::from_secs(660));

        let still_due = ProviderRefreshPlan {
            next_refresh_after: Some(Duration::ZERO),
            ..plan
        };
        assert_eq!(scheduled_delay(still_due), Some(Duration::ZERO));
        assert_eq!(
            scheduled_delay_after_success(still_due),
            Some(INITIAL_RETRY_CEILING)
        );
        let short = ProviderRefreshPlan {
            interval: Some(Duration::from_secs(5)),
            ..still_due
        };
        assert_eq!(
            scheduled_delay_after_success(short),
            Some(Duration::from_secs(5))
        );
    }

    #[test]
    fn state_exposes_cumulative_metrics_and_resets_failures() {
        let plan = ProviderRefreshPlan {
            policy_providers: 2,
            ruleset_providers: 1,
            include_providers: 0,
            script_providers: 0,
            geoip_provider: false,
            next_refresh_after: Some(Duration::from_secs(5)),
            interval: Some(Duration::from_secs(5)),
        };
        let state = ProviderRefreshState::new(plan);
        state.schedule(plan, Duration::from_secs(5), None);
        state.begin_attempt();
        assert_eq!(state.record_failure(), 1);
        state.schedule(plan, Duration::from_secs(10), Some(Duration::from_secs(10)));
        let failed = state.snapshot();
        assert_eq!(failed.attempts_total, 1);
        assert_eq!(failed.failures_total, 1);
        assert_eq!(failed.backoff_seconds, Some(10));
        assert_eq!(failed.last_result.as_deref(), Some("error"));

        state.begin_attempt();
        state.record_success();
        let recovered = state.snapshot();
        assert_eq!(recovered.attempts_total, 2);
        assert_eq!(recovered.successes_total, 1);
        assert_eq!(recovered.failures_total, 1);
        assert_eq!(recovered.consecutive_failures, 0);
        assert_eq!(recovered.last_result.as_deref(), Some("success"));
    }

    #[test]
    fn missing_geoip_cache_schedules_background_refresh() {
        let profile = parse_str(
            "[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let table = PolicyTable::from_profile(&profile).unwrap();
        let cache_root = std::env::temp_dir().join(format!(
            "spike-geoip-refresh-plan-{:032x}",
            rand::random::<u128>()
        ));

        let plan = ProviderRefreshPlan::from_profile(
            &profile,
            &table,
            &cache_root,
            (Some("https://geoip.invalid/country.mmdb"), false),
            (None, false),
            true,
        );

        assert!(plan.enabled());
        assert!(plan.geoip_provider);
        assert_eq!(plan.next_refresh_after, Some(Duration::ZERO));
        assert_eq!(plan.interval, Some(Duration::from_secs(7 * 24 * 60 * 60)));
    }

    #[test]
    fn missing_asn_cache_schedules_background_refresh() {
        let profile = parse_str(
            "[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let table = PolicyTable::from_profile(&profile).unwrap();
        let cache_root = std::env::temp_dir().join(format!(
            "spike-asn-refresh-plan-{:032x}",
            rand::random::<u128>()
        ));

        let plan = ProviderRefreshPlan::from_profile(
            &profile,
            &table,
            &cache_root,
            (None, false),
            (Some("https://geoip.invalid/asn.mmdb"), false),
            true,
        );

        assert!(plan.enabled());
        assert!(plan.geoip_provider);
        assert_eq!(plan.next_refresh_after, Some(Duration::ZERO));
        assert_eq!(plan.interval, Some(Duration::from_secs(7 * 24 * 60 * 60)));
    }
}
