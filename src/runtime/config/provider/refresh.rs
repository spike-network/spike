//! Background refresh planning and observable scheduler state.

use crate::profile::{DEFAULT_RULESET_UPDATE_INTERVAL, RemoteRuleset};
#[cfg(test)]
use crate::profile::{Profile, collect_remote_rulesets};
use crate::runtime::provider::remote_cache;
use crate::runtime::{
    ControlGeodataDatabase, ControlProviderAvailability, ControlProviderFreshness,
    ControlProviderReference, ControlProviderRefresh, ControlProviderRefreshItem,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::warn;

pub use super::cache_generation::ProviderLoadOutcome;
pub(crate) use super::cache_generation::bounded_provider_refresh_item_error;
pub(crate) const RULESET_REFRESH_INTERVAL: Duration = DEFAULT_RULESET_UPDATE_INTERVAL;
pub(crate) const GEOIP_REFRESH_INTERVAL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
pub(crate) type ProviderRefreshProgress = dyn Fn(ControlProviderRefreshItem) + Send + Sync;

#[derive(Debug, Clone)]
pub(crate) struct PolicyGroupRefreshSpec {
    pub name: String,
    pub policy_path: String,
    pub update_interval: Option<Duration>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct GeodataProviderStatus {
    pub country_loaded: bool,
    pub country_source: Option<PathBuf>,
    pub asn_loaded: bool,
    pub asn_source: Option<PathBuf>,
}

/// Resolve the GeoIP database path from its file override or the configured cache root.
pub fn db_path(cache_root: &Path) -> PathBuf {
    absolute_override("SPIKE_GEOIP_DB").unwrap_or_else(|| cache_root.join("GeoLite2-Country.mmdb"))
}

pub(crate) fn absolute_override(key: &str) -> Option<PathBuf> {
    if let Ok(p) = std::env::var(key) {
        let path = PathBuf::from(p);
        if path.is_absolute() {
            return Some(path);
        }
        warn!(
            key,
            "ignoring relative geodata file override; file override must be absolute"
        );
    }
    None
}

pub fn asn_db_path(cache_root: &Path) -> PathBuf {
    absolute_override("SPIKE_ASN_DB").unwrap_or_else(|| cache_root.join("GeoLite2-ASN.mmdb"))
}

/// Time left at `now` until the file at `path` is older than `interval`.
/// A missing file is due immediately.
pub(crate) fn cache_refresh_after(path: &Path, interval: Duration, now: SystemTime) -> Duration {
    let Ok(modified) = path.metadata().and_then(|metadata| metadata.modified()) else {
        return Duration::ZERO;
    };
    let age = now.duration_since(modified).unwrap_or_default();
    interval.saturating_sub(age)
}

#[derive(Debug, Clone)]
pub(crate) struct ScriptResource {
    pub source: String,
    pub module: Option<String>,
    pub update_interval: Duration,
}

/// Refresh period of remote Map Local data without an `update-interval`, or with `0`.
pub(crate) const DEFAULT_MAP_LOCAL_UPDATE_INTERVAL: Duration = Duration::from_secs(86_400);

/// Remote file data of one Map Local rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MapLocalResource {
    pub source: String,
    pub module: Option<String>,
    /// `None` disables automatic updates; a missing cache is still fetched once.
    pub update_interval: Option<Duration>,
}

const MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const MAX_REFRESH_SLEEP: Duration = Duration::from_secs(365 * 24 * 60 * 60);
const MAX_JITTER: Duration = Duration::from_secs(60);
const INITIAL_RETRY_CEILING: Duration = Duration::from_secs(30);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProviderRefreshPlan {
    pub(crate) policy_providers: usize,
    pub(crate) ruleset_providers: usize,
    pub(crate) include_providers: usize,
    pub(crate) script_providers: usize,
    pub(crate) map_local_providers: usize,
    pub(crate) geoip_provider: bool,
    pub next_refresh_after: Option<Duration>,
    pub(crate) interval: Option<Duration>,
}

impl ProviderRefreshPlan {
    #[cfg(test)]
    pub(crate) fn from_profile(
        profile: &Profile,
        policy_groups: &[PolicyGroupRefreshSpec],
        cache_root: &std::path::Path,
        country: (Option<&str>, bool),
        asn: (Option<&str>, bool),
        geoip_auto_update: bool,
    ) -> Self {
        Self::from_resources(
            &collect_remote_rulesets(profile, RULESET_REFRESH_INTERVAL),
            policy_groups,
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
        policy_groups: &[PolicyGroupRefreshSpec],
        cache_root: &std::path::Path,
        geodata_root: &std::path::Path,
        country: (Option<&str>, bool),
        asn: (Option<&str>, bool),
        geoip_auto_update: bool,
    ) -> Self {
        let policy_cache = cache_root.join("policy-path");
        let mut plan = Self::default();

        for group in policy_groups {
            if !remote_cache::looks_like_url(&group.policy_path) {
                continue;
            }
            let url = group.policy_path.as_str();
            plan.policy_providers += 1;
            let Some(interval) = group.update_interval.map(normalize_interval) else {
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
            plan.consider(remaining, GEOIP_REFRESH_INTERVAL);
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

    pub(crate) fn with_scripts(mut self, scripts: &[ScriptResource], cache_root: &Path) -> Self {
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

    pub(crate) fn with_map_local(
        mut self,
        resources: &[MapLocalResource],
        cache_root: &Path,
    ) -> Self {
        for (source, usage) in map_local_resources(resources) {
            self.map_local_providers += 1;
            match usage.interval {
                Some(interval) => self.consider(
                    remote_cache::next_refresh_after(cache_root, "map-local", source, interval),
                    interval,
                ),
                // Automatic updates are off, but a missing cache is still fetched
                // once. The default period only paces that fetch and its retries.
                None if remote_cache::next_refresh_after(
                    cache_root,
                    "map-local",
                    source,
                    Duration::MAX,
                )
                .is_zero() =>
                {
                    self.consider(Duration::ZERO, DEFAULT_MAP_LOCAL_UPDATE_INTERVAL);
                }
                None => {}
            }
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

    pub(crate) fn interval_seconds(&self) -> Option<u64> {
        self.interval.map(|duration| duration.as_secs())
    }

    pub(crate) fn retry_backoff(&self, consecutive_failures: u32) -> Duration {
        retry_backoff(
            self.interval.unwrap_or(RULESET_REFRESH_INTERVAL),
            consecutive_failures,
        )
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
            db_path(cache_root),
        ),
        (ControlGeodataDatabase::Asn, asn, asn_db_path(cache_root)),
    ]
    .into_iter()
    .filter_map(|(database, (url, loaded), path)| {
        let url = url.filter(|url| !url.is_empty())?;
        let remaining = if loaded {
            cache_refresh_after(&path, GEOIP_REFRESH_INTERVAL, SystemTime::now())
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
pub struct ProviderRefreshState {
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

    pub fn record_failure(&self) -> u32 {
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
            map_local_providers: state.plan.map_local_providers,
            interval_seconds: state.plan.interval_seconds(),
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
pub fn scheduled_delay_after_success(plan: ProviderRefreshPlan) -> Option<Duration> {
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
pub struct ProviderItemState {
    pub(crate) refreshing: bool,
    pub(crate) refresh_state: crate::runtime::ControlProviderRefreshState,
    pub(crate) last_successful_activation_unix_ms: Option<u64>,
    pub(crate) last_attempt_unix: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Default)]
pub struct ProviderItemStates {
    inner: Mutex<std::collections::HashMap<String, ProviderItemState>>,
}

impl ProviderItemStates {
    pub fn phase(&self, id: &str, phase: crate::runtime::ControlProviderRefreshState) {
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

    pub fn finish(&self, id: &str, error: Option<String>) {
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

    pub fn get(&self, id: &str) -> ProviderItemState {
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

// ---------------------------------------------------------------------------
// External provider inventory (control API / UI)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExternalProvider {
    pub(crate) id: String,
    /// `policy-group`, `ruleset`, `include`, `script`, `map-local`, `geoip`,
    /// or `asn`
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
    /// The file the source is read from: a local file, or the remote cache
    /// entry of the active cache generation. `None` while it is missing.
    pub(crate) content_path: Option<PathBuf>,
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

/// A provider file that exists, with its modification time.
fn existing_file(path: Option<PathBuf>) -> (Option<PathBuf>, Option<u64>) {
    let updated = path.as_deref().and_then(remote_cache::file_mtime_unix);
    (updated.and(path), updated)
}

pub(crate) fn list_external_providers(
    rulesets: &[RemoteRuleset],
    policy_groups: &[PolicyGroupRefreshSpec],
    cache_root: &Path,
    base_dir: &Path,
    includes: &[super::remote_include::RemoteIncludeResource],
    scripts: &[ScriptResource],
    set_sources: &crate::profile::RulesetSourceReferences,
) -> Vec<ExternalProvider> {
    let policy_cache = cache_root.join("policy-path");
    let mut providers = Vec::new();

    let mut groups: Vec<_> = policy_groups.iter().collect();
    groups.sort_by(|left, right| left.name.cmp(&right.name));
    for group in groups {
        let source = group.policy_path.as_str();
        let remote = remote_cache::looks_like_url(source);
        let interval = group.update_interval.map(normalize_interval);
        let (content_path, last_updated_unix) = existing_file(if remote {
            remote_cache::cache_path(&policy_cache, "", source)
        } else {
            Some(remote_cache::resolve_local(base_dir, source))
        });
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
            content_path,
            update_interval_seconds: interval.map_or(0, |interval| interval.as_secs()),
        });
    }

    for resource in rulesets {
        let source = resource.url.clone();
        let references = set_sources.get(&source);
        let (content_path, last_updated_unix) =
            existing_file(remote_cache::cache_path(cache_root, "ruleset", &source));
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
            content_path,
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
        let (content_path, last_updated_unix) = existing_file(Some(PathBuf::from(source)));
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
            content_path,
            update_interval_seconds: 0,
        });
    }

    let mut seen = std::collections::HashSet::new();
    for resource in includes {
        if !seen.insert(&resource.url) {
            continue;
        }
        let (content_path, last_updated_unix) = existing_file(remote_cache::cache_path(
            cache_root,
            "include",
            &resource.url,
        ));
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
            content_path,
            update_interval_seconds: resource.update_interval.as_secs(),
        });
    }

    for (source, usage) in script_resources(scripts) {
        let remote = remote_cache::looks_like_url(source);
        let (content_path, last_updated_unix) = existing_file(if remote {
            remote_cache::cache_path(cache_root, "scripts", source)
        } else {
            Some(remote_cache::resolve_local(base_dir, source))
        });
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
            content_path,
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
    database: &GeodataProviderStatus,
    cache_root: &Path,
) -> Vec<ExternalProvider> {
    [
        (
            "geoip",
            general.geoip_maxmind_url.as_deref(),
            general.geoip_maxmind_module.as_deref(),
            database.country_loaded,
            database.country_source.as_deref(),
            db_path(cache_root),
        ),
        (
            "asn",
            general.asn_maxmind_url.as_deref(),
            general.asn_maxmind_module.as_deref(),
            database.asn_loaded,
            database.asn_source.as_deref(),
            asn_db_path(cache_root),
        ),
    ]
    .into_iter()
    .filter_map(
        |(type_name, url, module, loaded, source_path, cache_path)| {
            let remote = url.filter(|url| !url.is_empty());
            let (source, path) = if let Some(url) = remote {
                (url.to_owned(), cache_path.as_path())
            } else {
                let path = source_path?;
                (path.to_string_lossy().into_owned(), path)
            };
            let (content_path, last_updated_unix) = existing_file(Some(path.to_path_buf()));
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
                last_updated_unix,
                content_path,
                update_interval_seconds: if remote.is_some()
                    && !general.disable_geoip_db_auto_update
                {
                    GEOIP_REFRESH_INTERVAL.as_secs()
                } else {
                    0
                },
            })
        },
    )
    .collect()
}

/// Remote Map Local files, one row per URL shared by all rules that use it.
pub(crate) fn list_map_local_providers(
    resources: &[MapLocalResource],
    cache_root: &Path,
) -> Vec<ExternalProvider> {
    map_local_resources(resources)
        .into_iter()
        .map(|(source, usage)| {
            let (content_path, last_updated_unix) =
                existing_file(remote_cache::cache_path(cache_root, "map-local", source));
            ExternalProvider {
                id: provider_id("map-local", "", source),
                type_name: "map-local".into(),
                source: source.to_owned(),
                source_kind: "remote".into(),
                ruleset_types: Vec::new(),
                references: usage
                    .modules
                    .into_iter()
                    .map(|module| ControlProviderReference {
                        type_name: "data".into(),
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
                content_path,
                update_interval_seconds: usage.interval.map_or(0, |interval| interval.as_secs()),
            }
        })
        .collect()
}

/// Effective refresh period of each remote Map Local URL: the shortest
/// enabled `update-interval` of the rules that share it, or `None` when every
/// one of them disables automatic updates.
pub(crate) fn map_local_update_intervals(
    resources: &[MapLocalResource],
) -> std::collections::BTreeMap<&str, Option<Duration>> {
    map_local_resources(resources)
        .into_iter()
        .map(|(source, usage)| (source, usage.interval))
        .collect()
}

struct MapLocalResourceUsage<'a> {
    /// Shortest enabled period; `None` only when every rule disables updates.
    interval: Option<Duration>,
    modules: BTreeSet<Option<&'a str>>,
}

fn map_local_resources(
    resources: &[MapLocalResource],
) -> std::collections::BTreeMap<&str, MapLocalResourceUsage<'_>> {
    let mut usage = std::collections::BTreeMap::<&str, MapLocalResourceUsage<'_>>::new();
    for resource in resources {
        let interval = resource.update_interval.map(normalize_interval);
        let entry = usage
            .entry(&resource.source)
            .or_insert_with(|| MapLocalResourceUsage {
                interval,
                modules: BTreeSet::new(),
            });
        entry.interval = match (entry.interval, interval) {
            (Some(current), Some(interval)) => Some(current.min(interval)),
            (current, interval) => current.or(interval),
        };
        entry.modules.insert(resource.module.as_deref());
    }
    usage
}

struct ScriptResourceUsage<'a> {
    interval: Duration,
    modules: BTreeSet<Option<&'a str>>,
}

fn script_resources(
    scripts: &[ScriptResource],
) -> std::collections::BTreeMap<&str, ScriptResourceUsage<'_>> {
    let mut resources = std::collections::BTreeMap::<&str, ScriptResourceUsage<'_>>::new();
    for resource in scripts {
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

pub fn provider_id(kind: &str, key: &str, source: &str) -> String {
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
    use crate::runtime::policy::PolicyTable;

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
            list_geodata_providers(&general, &GeodataProviderStatus::default(), &root).is_empty()
        );
        let database = crate::runtime::geoip::load_geoip_with_bundled(
            crate::runtime::geoip::GeoipSources {
                maxmind_url: None,
                asn_url: None,
                disable_auto_update: true,
            },
            &root,
            false,
            false,
            &Default::default(),
            &bundled,
        )
        .await
        .unwrap();
        let status = database.provider_status();
        let local = list_geodata_providers(&general, &status, &root);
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
        let remote = list_geodata_providers(&general, &status, &root);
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
                GEOIP_REFRESH_INTERVAL.as_secs()
            );
        }
        general.disable_geoip_db_auto_update = true;
        let missing = list_geodata_providers(&general, &GeodataProviderStatus::default(), &root);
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
        let profile = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
        let scripts = vec![
            ScriptResource {
                source: url.to_string(),
                module: Some("Alpha".into()),
                update_interval: Duration::from_secs(3600),
            },
            ScriptResource {
                source: url.to_string(),
                module: None,
                update_interval: Duration::from_secs(60),
            },
            ScriptResource {
                source: "local.js".to_string(),
                module: None,
                update_interval: Duration::from_secs(86_400),
            },
        ];
        let table = PolicyTable::from_profile(&profile).unwrap();
        let list = list_external_providers(
            &[],
            &table.refresh_specs(),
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
        assert_eq!(remote.content_path.as_ref(), Some(&cache));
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
        assert!(list.iter().any(|p| p.source == "local.js"
            && p.source_kind == "local"
            && p.content_path == Some(root.join("local.js"))));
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
            // Older than the 60 s interval, whenever the test runs.
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();
        let expired = ProviderRefreshPlan::default().with_scripts(&scripts, &root);
        assert_eq!(expired.next_refresh_after, Some(Duration::ZERO));
        let due = due_external_providers(list_external_providers(
            &[],
            &table.refresh_specs(),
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
            &table.refresh_specs(),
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
    fn map_local_inventory_and_schedule_share_the_shortest_enabled_interval() {
        let root =
            std::env::temp_dir().join(format!("spike-map-local-plan-{:x}", rand::random::<u64>()));
        let shared = "https://mock.example.test/shared.json";
        let disabled = "https://mock.example.test/disabled.json";
        let resource =
            |source: &str, module: Option<&str>, interval: Option<u64>| MapLocalResource {
                source: source.into(),
                module: module.map(str::to_owned),
                update_interval: interval.map(Duration::from_secs),
            };
        let resources = vec![
            resource(shared, Some("Alpha"), None),
            resource(shared, None, Some(3600)),
            resource(shared, None, Some(60)),
            resource(disabled, None, None),
        ];
        let cache = remote_cache::cache_file(&root, "map-local", shared);
        std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
        std::fs::write(&cache, b"\0mapped").unwrap();

        let list = list_map_local_providers(&resources, &root);
        assert_eq!(list.len(), 2);
        let row = |source: &str| list.iter().find(|p| p.source == source).unwrap();
        assert_eq!(row(shared).type_name, "map-local");
        assert_eq!(row(shared).id, provider_id("map-local", "", shared));
        assert_eq!(row(shared).update_interval_seconds, 60);
        assert_eq!(row(shared).status, "ready");
        assert_eq!(
            row(shared).references,
            [
                ControlProviderReference {
                    type_name: "data".into(),
                    from_module: None
                },
                ControlProviderReference {
                    type_name: "data".into(),
                    from_module: Some("Alpha".into())
                },
            ]
        );
        assert_eq!(row(disabled).update_interval_seconds, 0);
        assert_eq!(row(disabled).status, "missing");
        // Only the missing disabled source is due; the fresh shared cache is not.
        let due = due_external_providers(list.clone());
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].source, disabled);

        let plan = ProviderRefreshPlan::default().with_map_local(&resources, &root);
        assert_eq!(plan.map_local_providers, 2);
        assert_eq!(plan.next_refresh_after, Some(Duration::ZERO));
        assert_eq!(plan.interval, Some(DEFAULT_MAP_LOCAL_UPDATE_INTERVAL));
        assert_eq!(
            ProviderRefreshState::new(plan)
                .snapshot()
                .map_local_providers,
            2
        );

        let cached = remote_cache::cache_file(&root, "map-local", disabled);
        std::fs::write(&cached, b"old").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&cached)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();
        let plan = ProviderRefreshPlan::default().with_map_local(&resources, &root);
        assert_eq!(plan.interval, Some(Duration::from_secs(60)));
        assert!(plan.next_refresh_after.unwrap() > Duration::from_secs(55));
        assert!(due_external_providers(list_map_local_providers(&resources, &root)).is_empty());
        let disabled_only = ProviderRefreshPlan::default().with_map_local(&resources[3..], &root);
        assert_eq!(disabled_only.map_local_providers, 1);
        assert!(!disabled_only.enabled());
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
            &table.refresh_specs(),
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
            content_path: None,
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
                content_path: None,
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
            &table.refresh_specs(),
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
            &table.refresh_specs(),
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
            &table.refresh_specs(),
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
            &table.refresh_specs(),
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
            &table.refresh_specs(),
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
        use crate::runtime::provider::remote_include::RemoteIncludeResource;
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
            &table.refresh_specs(),
            &root,
            &root,
            &resources,
            &[],
            &Default::default(),
        );
        assert_eq!(inventory.len(), 1);
        assert_eq!(inventory[0].type_name, "include");
        assert_eq!(inventory[0].status, "missing");
        assert_eq!(inventory[0].content_path, None);
        assert_eq!(inventory[0].source, resources[0].url);
        assert_eq!(inventory[0].update_interval_seconds, 60);
        assert!(missing.enabled());
        assert_eq!(missing.next_refresh_after, Some(Duration::ZERO));
        assert_eq!(missing.interval, Some(Duration::from_secs(60)));
        let cache = remote_cache::cache_file(&root, "include", &resources[0].url);
        std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
        std::fs::write(&cache, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let inventory = list_external_providers(
            &[],
            &table.refresh_specs(),
            &root,
            &root,
            &[resources[0].clone(), resources[0].clone()],
            &[],
            &Default::default(),
        );
        assert_eq!(inventory.len(), 1);
        assert_eq!(inventory[0].status, "ready");
        assert_eq!(inventory[0].content_path.as_ref(), Some(&cache));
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
            map_local_providers: 0,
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
                map_local_providers: 0,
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
            map_local_providers: 0,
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
            states.phase(
                "a",
                crate::runtime::ControlProviderRefreshState::Downloading,
            );
            states.phase(
                "old",
                crate::runtime::ControlProviderRefreshState::Activating,
            );
            assert!(states.get("a").refreshing);
            assert!(states.get("old").refreshing);
            assert!(!states.get("b").refreshing);
            assert_eq!(states.get("old").last_error.as_deref(), Some("HTTP 500"));
            states.finish("old", None);
            assert!(!states.get("old").refreshing);
        }
        states.finish("a", None);
        assert!(!states.get("a").refreshing);
        assert!(states.get("a").last_attempt_unix.is_some());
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
            map_local_providers: 0,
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
            map_local_providers: 0,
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
            &table.refresh_specs(),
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
            &table.refresh_specs(),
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
