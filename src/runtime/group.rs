//! Proxy group runtime: select / url-test / fallback / load-balance.

use crate::runtime::dns::DnsResolver;
use crate::runtime::general::UdpPolicyNotSupportedBehaviour;
use crate::runtime::outbound::proxy_headers::{self, ProxyHeader};
use crate::runtime::outbound::tcp_retransmission::{
    TcpRetransmissionObservation, TcpRetransmissionSource, TcpRetransmissionTelemetry,
};
use crate::runtime::outbound::{self, Outbound, ResolvedAddresses};
use crate::runtime::policy::{GroupDef, GroupKind, LeafPolicy, PolicyTable};
use crate::runtime::state::{
    PersistedGroupMemberState, PersistedGroupRuntimeState, PersistedGroupState,
    PersistedSmartSiteState,
};
use crate::runtime::stats::{
    ConnectionLog, RecordedResolvedRoute, ResolvedRouteIdentity, RuntimeMetrics,
};
use crate::runtime::stream::AnyStream;
use crate::runtime::{ControlRouteGroupStep, ControlRouteResolution};
use anyhow::{Context, Result, bail, ensure};
use arc_swap::ArcSwapOption;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
// AsyncReadExt used by probe HTTP header reads
use tokio::sync::{RwLock, watch};
use tokio::time::timeout;
use tracing::{debug, warn};

/// Global concurrent leaf probes for one group test (flat pool after expand).
pub(crate) const GROUP_PROBE_CONCURRENCY: usize = 64;
/// How many group-test API tasks may run at once (e.g. Proxy + Netflix).
pub(crate) const GROUP_TEST_MAX_ACTIVE_TASKS: usize = 8;
const EMPTY_GROUP_SUBSTITUTE: &str = "SUBSTITUTE";
const CYCLIC_GROUP_SUBSTITUTE: &str = "FAILED";

/// How long a failed member stays deprioritized before optimistic retry.
const FAIL_COOLDOWN: Duration = Duration::from_secs(30);
pub(crate) const SMART_SILENT_RESPONSE_TIMEOUT: Duration = Duration::from_secs(3);
/// How long smart destination affinity and feedback remain valid.
const SMART_SITE_TTL: Duration = Duration::from_secs(60 * 60);
/// Minimum interval between expired smart destination cache sweeps.
const SMART_SITE_CLEANUP_INTERVAL: Duration = Duration::from_secs(60);
/// Defensive ceiling for retained smart destination feedback.
const MAX_SMART_SITE_RECORDS: usize = 10_000;
/// Defensive ceiling for policy groups plus underlying-proxy layers.
const MAX_POLICY_CHAIN_HOPS: u8 = 64;

type UdpLeafFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<ResolvedUdpLeaf>> + Send + 'a>>;

type HttpDialFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<HttpDial>> + Send + 'a>>;

#[derive(Clone)]
struct DialContext {
    target_addresses: ResolvedAddresses,
    probe_resolver: Option<Arc<DnsResolver>>,
    proxy_target: Option<IpAddr>,
    group_underlying: Option<String>,
}

impl DialContext {
    fn unresolved(probe_resolver: Option<Arc<DnsResolver>>) -> Self {
        Self {
            target_addresses: ResolvedAddresses::Unresolved,
            probe_resolver,
            proxy_target: None,
            group_underlying: None,
        }
    }
}

pub(crate) struct HttpDial {
    pub stream: AnyStream,
    pub forward: Option<HttpForwardMetadata>,
}

pub(crate) struct HttpForwardMetadata {
    pub username: Option<String>,
    pub password: Option<String>,
    pub headers: Vec<ProxyHeader>,
    pub proxy_target: Option<IpAddr>,
}

pub(crate) struct ResolvedUdpLeaf {
    pub leaf_name: String,
    pub leaf: LeafPolicy,
    /// The smart group that selected this leaf, including through a select
    /// group. Smart groups cannot contain another group, so at most one exists.
    pub smart_group: Option<String>,
    /// Concrete group choices used to reach this leaf. Cached UDP flows use
    /// these choices for read-only revalidation without advancing selectors.
    pub group_choices: Vec<UdpGroupChoice>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UdpGroupChoice {
    pub group: String,
    pub member: String,
    /// Whether this choice came from an explicit controller override.
    pub manual: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GroupProbeResult {
    pub member: String,
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
    pub udp: Option<GroupUdpProbeResult>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GroupProbeSnapshot {
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub checked_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GroupUdpProbeResult {
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GroupUdpProbeSnapshot {
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub checked_at_unix_ms: u64,
}

#[derive(Debug, Clone)]
struct MemberHealth {
    /// Last successful probe RTT in ms.
    rtt_ms: Option<u64>,
    /// Last probe time (success or fail).
    checked_at: Option<Instant>,
    /// Last explicit latency probe, kept separately from dial health so
    /// successful real traffic cannot overwrite the controller result.
    last_probe: Option<GroupProbeSnapshot>,
    /// Last explicit UDP DNS round-trip. This does not influence TCP health,
    /// latency ordering, fail streaks, or automatic group selection.
    last_udp_probe: Option<GroupUdpProbeSnapshot>,
    alive: bool,
    /// Consecutive failures (probe or dial).
    fail_streak: u32,
    /// Smart-group EWMA of real-traffic first-response delay.
    first_data_delay_ms: Option<f64>,
    /// Smart-group loss/failure EWMA in the 0.0..=1.0 range.
    packet_loss_avg: f64,
    /// TCP retransmission EWMA sampled from Linux TCP_INFO. Kept separate
    /// from application failures so unsupported transports never fake loss.
    tcp_retransmission_avg: Option<f64>,
    tcp_retransmission_source: TcpRetransmissionSource,
    tcp_retransmission_samples: u64,
    tcp_retransmitted_segments: u64,
    tcp_segments_out: u64,
    /// Smart-group EWMA of connector handshake time.
    handshake_ms: Option<f64>,
    /// Decaying recent-use counter and its update point.
    use_score: f64,
    use_score_updated_at: Option<Instant>,
}

impl Default for MemberHealth {
    fn default() -> Self {
        Self {
            rtt_ms: None,
            checked_at: None,
            last_probe: None,
            last_udp_probe: None,
            alive: true, // optimistic until proven dead
            fail_streak: 0,
            first_data_delay_ms: None,
            packet_loss_avg: 0.0,
            tcp_retransmission_avg: None,
            tcp_retransmission_source: TcpRetransmissionSource::NotObserved,
            tcp_retransmission_samples: 0,
            tcp_retransmitted_segments: 0,
            tcp_segments_out: 0,
            handshake_ms: None,
            use_score: 0.0,
            use_score_updated_at: None,
        }
    }
}

impl MemberHealth {
    fn in_cooldown(&self) -> bool {
        if self.alive {
            return false;
        }
        match self.checked_at {
            Some(t) => t.elapsed() < FAIL_COOLDOWN.saturating_mul(self.fail_streak.clamp(1, 4)),
            None => false,
        }
    }

    fn decayed_use_score(&self, now: Instant) -> f64 {
        let Some(updated_at) = self.use_score_updated_at else {
            return 0.0;
        };
        let factor = (1.0 - now.duration_since(updated_at).as_secs_f64() / 7_200.0).max(0.0);
        self.use_score * factor
    }

    fn smart_score(&self, priority_adjustment: f64) -> Option<f64> {
        let delay = self.first_data_delay_ms.filter(|delay| *delay >= 1.0)?;
        let loss_ratio =
            (self.packet_loss_avg + self.tcp_retransmission_avg.unwrap_or(0.0)).clamp(0.0, 1.0);
        let loss_penalty = if loss_ratio > 0.0 {
            // Surge documents roughly 50 ms per 1% loss: ratio * 5_000 ms.
            loss_ratio * 5_000.0
        } else {
            0.0
        };
        Some(((delay + loss_penalty) * priority_adjustment).max(1.0))
    }

    fn score_loss_ratio(&self) -> f64 {
        (self.packet_loss_avg + self.tcp_retransmission_avg.unwrap_or(0.0)).clamp(0.0, 1.0)
    }
}

#[derive(Clone)]
struct SmartCandidate {
    member: String,
    score: Option<f64>,
    priority: f64,
    use_score: f64,
    probe_rtt: Option<u64>,
    cooling: bool,
}

fn url_test_order(group: &GroupDef, state: &GroupRuntimeState) -> Vec<String> {
    let mut good: Vec<(String, u64)> = Vec::new();
    let mut unknown: Vec<String> = Vec::new();
    let mut unavailable: Vec<String> = Vec::new();
    for member in &group.members {
        let key = health_key(&group.name, member);
        match state.health.get(&key) {
            Some(health)
                if health.alive
                    && health
                        .rtt_ms
                        .is_some_and(|rtt| group_accepts_probe_score(group, rtt)) =>
            {
                good.push((member.clone(), health.rtt_ms.unwrap()));
            }
            Some(health) if health.rtt_ms.is_some() || health.in_cooldown() || !health.alive => {
                unavailable.push(member.clone());
            }
            _ => unknown.push(member.clone()),
        }
    }

    if let Some((_, best)) = good.iter().min_by_key(|(_, rtt)| *rtt).cloned()
        && let Some(current) = state.url_test_winner.get(&group.name)
        && let Some((_, current_rtt)) = good.iter().find(|(member, _)| member == current)
        && *current_rtt <= best.saturating_add(group.tolerance_ms)
    {
        let mut order = vec![current.clone()];
        good.sort_by_key(|(_, rtt)| *rtt);
        for (member, _) in &good {
            if member != current {
                order.push(member.clone());
            }
        }
        order.extend(unknown);
        order.extend(unavailable);
        return order;
    }

    good.sort_by_key(|(_, rtt)| *rtt);
    let mut order = good
        .into_iter()
        .map(|(member, _)| member)
        .collect::<Vec<_>>();
    order.extend(unknown);
    order.extend(unavailable);
    if order.is_empty()
        && let Some(default) = &group.default_member
    {
        order.push(default.clone());
    }
    order
}

fn group_accepts_probe_score(group: &GroupDef, rtt_ms: u64) -> bool {
    group
        .timeout
        .is_none_or(|limit| Duration::from_millis(rtt_ms) < limit)
}

fn subnet_group_member(group: &GroupDef) -> Option<String> {
    let network = crate::runtime::network::current();
    subnet_group_member_for(group, &network)
}

fn subnet_group_member_for(
    group: &GroupDef,
    network: &crate::runtime::network::NetworkSnapshot,
) -> Option<String> {
    group
        .subnet_conditions
        .iter()
        .find(|(expression, _)| expression.matches(network))
        .map(|(_, member)| member.clone())
        .or_else(|| group.default_member.clone())
}

fn group_member_is_available(group: &GroupDef, state: &GroupRuntimeState, member: &str) -> bool {
    state
        .health
        .get(&health_key(&group.name, member))
        .is_none_or(|health| {
            health.alive
                && health
                    .rtt_ms
                    .is_none_or(|rtt| group_accepts_probe_score(group, rtt))
        })
}

fn smart_order(
    group: &GroupDef,
    target_host: &str,
    protocol: &str,
    state: &GroupRuntimeState,
    now: Instant,
    cursor: u64,
) -> (Vec<String>, bool) {
    if let Some(selected) = state.selected.get(&group.name).cloned()
        && group
            .members
            .iter()
            .any(|member| member.eq_ignore_ascii_case(&selected))
    {
        let mut order = vec![selected.clone()];
        order.extend(
            group
                .members
                .iter()
                .filter(|member| !member.eq_ignore_ascii_case(&selected))
                .cloned(),
        );
        return (order, false);
    }

    let mut candidates = group
        .members
        .iter()
        .map(|member| {
            let health = state
                .health
                .get(&health_key(&group.name, member))
                .cloned()
                .unwrap_or_default();
            let priority = group.smart_priority_adjustment(member);
            SmartCandidate {
                member: member.clone(),
                score: health.smart_score(priority),
                priority,
                use_score: health.decayed_use_score(now),
                probe_rtt: health.rtt_ms,
                cooling: health.in_cooldown(),
            }
        })
        .collect::<Vec<_>>();

    let best = candidates
        .iter()
        .filter(|candidate| !candidate.cooling)
        .filter_map(|candidate| candidate.score.map(|score| (score, candidate.priority)))
        .min_by(|left, right| left.0.total_cmp(&right.0));
    let window = best.map_or(group.tolerance_ms as f64, |(_, priority)| {
        (group.tolerance_ms as f64).max(priority * 50.0)
    });
    let near_member = |candidate: &SmartCandidate| {
        best.is_some_and(|(best_score, _)| {
            !candidate.cooling
                && candidate
                    .score
                    .is_some_and(|score| score - best_score <= window)
        })
    };

    let site_key = smart_site_key(&group.name, target_host, protocol);
    let sticky = state.smart_sites.get(&site_key).and_then(|record| {
        (record.success && now.duration_since(record.recorded_at) < SMART_SITE_TTL)
            .then(|| record.member.clone())
    });

    let mut order = Vec::with_capacity(candidates.len());
    let mut ordered_members = HashSet::with_capacity(candidates.len());
    if let Some(sticky) = sticky
        && candidates.iter().any(|candidate| {
            candidate.member.eq_ignore_ascii_case(&sticky)
                && (!candidate.cooling && (candidate.score.is_none() || near_member(candidate)))
        })
    {
        push_unique_member(&mut order, &mut ordered_members, sticky);
    }

    let mut untested = candidates
        .iter()
        .filter(|candidate| !candidate.cooling && candidate.score.is_none())
        .cloned()
        .collect::<Vec<_>>();
    untested.sort_by(|left, right| {
        left.probe_rtt
            .unwrap_or(u64::MAX)
            .cmp(&right.probe_rtt.unwrap_or(u64::MAX))
            .then_with(|| left.use_score.total_cmp(&right.use_score))
            .then_with(|| left.member.cmp(&right.member))
    });

    let mut near = candidates
        .iter()
        .filter(|candidate| near_member(candidate))
        .cloned()
        .collect::<Vec<_>>();
    near.sort_by(|left, right| {
        left.use_score
            .total_cmp(&right.use_score)
            .then_with(|| {
                left.score
                    .unwrap_or(f64::INFINITY)
                    .total_cmp(&right.score.unwrap_or(f64::INFINITY))
            })
            .then_with(|| left.member.cmp(&right.member))
    });

    let primary_pool = if !untested.is_empty() {
        &mut untested
    } else {
        &mut near
    };
    let advance_cursor = !primary_pool.is_empty();
    if advance_cursor {
        let length = primary_pool.len();
        primary_pool.rotate_left(cursor as usize % length);
    }
    for candidate in untested.into_iter().chain(near) {
        push_unique_member(&mut order, &mut ordered_members, candidate.member);
    }

    candidates.sort_by(|left, right| {
        left.cooling
            .cmp(&right.cooling)
            .then_with(|| {
                left.score
                    .unwrap_or(f64::INFINITY)
                    .total_cmp(&right.score.unwrap_or(f64::INFINITY))
            })
            .then_with(|| left.member.cmp(&right.member))
    });
    for candidate in candidates {
        push_unique_member(&mut order, &mut ordered_members, candidate.member);
    }
    (order, advance_cursor)
}

#[derive(Debug, Clone)]
struct SmartSiteRecord {
    member: String,
    success: bool,
    delay_ms: Option<u64>,
    recorded_at: Instant,
}

const MAX_STICKY_AFFINITIES: usize = 10_000;

#[derive(Debug)]
struct StickyAffinity {
    member: String,
    last_access: AtomicU64,
}

#[derive(Debug, Default)]
struct StickyEvictionIndex {
    oldest: std::collections::BinaryHeap<std::cmp::Reverse<(u64, String)>>,
}

impl StickyEvictionIndex {
    fn record(
        &mut self,
        sticky: &HashMap<String, StickyAffinity>,
        key: &str,
        access: u64,
        max_entries: usize,
    ) {
        self.oldest
            .push(std::cmp::Reverse((access, key.to_string())));
        if self.oldest.len() > max_entries.saturating_mul(4).max(1) {
            self.oldest = sticky
                .iter()
                .map(|(key, affinity)| {
                    std::cmp::Reverse((affinity.last_access.load(Ordering::Relaxed), key.clone()))
                })
                .collect();
        }
    }

    fn evict_oldest(&mut self, sticky: &mut HashMap<String, StickyAffinity>) {
        while let Some(std::cmp::Reverse((access, key))) = self.oldest.pop() {
            let current = sticky
                .get(&key)
                .map(|affinity| affinity.last_access.load(Ordering::Relaxed));
            if current == Some(access) {
                sticky.remove(&key);
                return;
            }
        }
    }
}

fn insert_sticky_affinity(
    sticky: &mut HashMap<String, StickyAffinity>,
    eviction: &mut StickyEvictionIndex,
    key: String,
    member: String,
    access: u64,
    max_entries: usize,
) {
    if max_entries == 0 {
        return;
    }
    if !sticky.contains_key(&key) && sticky.len() >= max_entries {
        eviction.evict_oldest(sticky);
    }
    let indexed_key = key.clone();
    sticky.insert(
        key,
        StickyAffinity {
            member,
            last_access: AtomicU64::new(access),
        },
    );
    eviction.record(sticky, &indexed_key, access, max_entries);
}

#[derive(Debug, Default)]
struct GroupRuntimeState {
    /// select: currently chosen member
    selected: HashMap<String, String>,
    /// url-test / fallback health keyed by "group\\0member"
    health: HashMap<String, MemberHealth>,
    /// url-test: last full evaluation
    last_eval: HashMap<String, Instant>,
    /// url-test: current winner
    url_test_winner: HashMap<String, String>,
    /// load-balance sticky host -> member
    sticky: HashMap<String, StickyAffinity>,
    /// Smart-group per-(group, protocol, hostname) affinity and feedback.
    smart_sites: HashMap<String, SmartSiteRecord>,
    /// Smart destination keys ordered by feedback time for bounded eviction.
    smart_sites_by_age: BTreeSet<(Instant, String)>,
    /// Last expired-record sweep; capacity eviction is enforced on every insert.
    last_smart_site_cleanup: Option<Instant>,
    /// Smart-group exploration cursor per group; atomic so dials advance it
    /// under the shared read lock.
    smart_cursor: HashMap<String, AtomicU64>,
    /// Last connector selected successfully by each smart group.
    smart_last_selected: HashMap<String, String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GroupProbeCacheState {
    Missing,
    Fresh,
    Due,
}

impl GroupProbeCacheState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Fresh => "fresh",
            Self::Due => "due",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct GroupProbeCacheSnapshot {
    state: GroupProbeCacheState,
    age: Option<Duration>,
    due_in: Option<Duration>,
}

impl GroupProbeCacheSnapshot {
    fn new(last_eval: Option<Instant>, interval: Duration, now: Instant) -> Self {
        let Some(last_eval) = last_eval else {
            return Self {
                state: GroupProbeCacheState::Missing,
                age: None,
                due_in: None,
            };
        };
        let age = now.saturating_duration_since(last_eval);
        if age >= interval {
            Self {
                state: GroupProbeCacheState::Due,
                age: Some(age),
                due_in: Some(Duration::ZERO),
            }
        } else {
            Self {
                state: GroupProbeCacheState::Fresh,
                age: Some(age),
                due_in: Some(interval.saturating_sub(age)),
            }
        }
    }

    fn probe_mode(self, evaluate_before_use: bool) -> &'static str {
        match (self.state, evaluate_before_use) {
            (GroupProbeCacheState::Fresh, _) => "reuse_cached_health",
            (_, true) => "wait_for_probe",
            (_, false) => "request_background_probe",
        }
    }
}

#[derive(Debug)]
struct FallbackDecision {
    order: Vec<String>,
    available_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GroupSelectionSnapshot {
    pub(crate) selected: Option<String>,
    pub(crate) basis: &'static str,
}

impl GroupRuntimeState {
    fn insert_smart_site(&mut self, key: String, record: SmartSiteRecord) {
        let recorded_at = record.recorded_at;
        if let Some(previous) = self.smart_sites.insert(key.clone(), record) {
            let removed = self
                .smart_sites_by_age
                .remove(&(previous.recorded_at, key.clone()));
            debug_assert!(removed, "smart site age index missed an overwritten record");
        }
        self.smart_sites_by_age.insert((recorded_at, key));

        while self.smart_sites.len() > MAX_SMART_SITE_RECORDS {
            let Some((_, oldest_key)) = self.smart_sites_by_age.pop_first() else {
                debug_assert!(false, "smart site age index is unexpectedly empty");
                break;
            };
            let removed = self.smart_sites.remove(&oldest_key);
            debug_assert!(
                removed.is_some(),
                "smart site age index contained a stale key"
            );
        }
    }

    fn smart_site_prune_due(&self, now: Instant) -> bool {
        self.last_smart_site_cleanup.is_none_or(|last_cleanup| {
            now.duration_since(last_cleanup) >= SMART_SITE_CLEANUP_INTERVAL
        })
    }

    fn prune_expired_smart_sites_if_due(&mut self, now: Instant) {
        if self.last_smart_site_cleanup.is_some_and(|last_cleanup| {
            now.duration_since(last_cleanup) < SMART_SITE_CLEANUP_INTERVAL
        }) {
            return;
        }
        self.last_smart_site_cleanup = Some(now);

        while self
            .smart_sites_by_age
            .first()
            .is_some_and(|(recorded_at, _)| now.duration_since(*recorded_at) >= SMART_SITE_TTL)
        {
            let Some((_, expired_key)) = self.smart_sites_by_age.pop_first() else {
                break;
            };
            let removed = self.smart_sites.remove(&expired_key);
            debug_assert!(
                removed.is_some(),
                "smart site age index contained a stale key"
            );
        }
    }
}

struct PolicyExplainContext<'a> {
    target_host: &'a str,
    protocol: &'a str,
    state: &'a GroupRuntimeState,
}

fn canonical_policy_name<'a>(table: &'a PolicyTable, policy: &str) -> Option<&'a str> {
    if let Some((name, _)) = table.leaves.get_key_value(policy).or_else(|| {
        table
            .leaves
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(policy))
    }) {
        return Some(name);
    }
    table.find_group(policy).map(|group| group.name.as_str())
}

pub(crate) fn policy_identity_key(policy: &str) -> String {
    policy.to_ascii_lowercase()
}

struct PolicyGenerationIndex {
    generations: HashMap<String, AtomicU64>,
    group_dependents: HashMap<String, Vec<String>>,
    underlying_dependents: HashMap<String, Vec<String>>,
}

fn policy_generation_index(table: &PolicyTable) -> PolicyGenerationIndex {
    let mut generations = HashMap::new();
    let mut group_dependents: HashMap<String, Vec<String>> = HashMap::new();
    let mut underlying_dependents: HashMap<String, Vec<String>> = HashMap::new();
    for name in table.leaves.keys().chain(table.groups.keys()) {
        let key = policy_identity_key(name);
        generations.insert(key.clone(), AtomicU64::new(1));
        group_dependents.entry(key.clone()).or_default();
        underlying_dependents.entry(key).or_default();
    }

    for group in table.groups.values() {
        for member in group.members.iter().chain(group.default_member.iter()) {
            if let Some(member) = canonical_policy_name(table, member) {
                group_dependents
                    .entry(policy_identity_key(member))
                    .or_default()
                    .push(policy_identity_key(&group.name));
            }
        }
        if let Some(underlying) = group.underlying.as_deref()
            && let Some(underlying) = canonical_policy_name(table, underlying)
        {
            underlying_dependents
                .entry(policy_identity_key(underlying))
                .or_default()
                .push(policy_identity_key(&group.name));
        }
    }
    for (leaf_name, leaf) in &table.leaves {
        if let Some(underlying) = leaf.underlying.as_deref()
            && let Some(underlying) = canonical_policy_name(table, underlying)
        {
            underlying_dependents
                .entry(policy_identity_key(underlying))
                .or_default()
                .push(policy_identity_key(leaf_name));
        }
    }
    for graph in [&mut group_dependents, &mut underlying_dependents] {
        for policies in graph.values_mut() {
            policies.sort();
            policies.dedup();
        }
    }
    PolicyGenerationIndex {
        generations,
        group_dependents,
        underlying_dependents,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeFlightOutcome {
    Running,
    Completed,
    Interrupted,
}

#[derive(Debug)]
struct ProbeFlight {
    outcome: watch::Sender<ProbeFlightOutcome>,
    #[cfg(test)]
    followers: AtomicU64,
    #[cfg(test)]
    follower_joined: tokio::sync::Notify,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ProbeRouteIdentity {
    leaf: String,
    underlying_entry: Option<String>,
}

impl ProbeFlight {
    fn new() -> Arc<Self> {
        let (outcome, _) = watch::channel(ProbeFlightOutcome::Running);
        Arc::new(Self {
            outcome,
            #[cfg(test)]
            followers: AtomicU64::new(0),
            #[cfg(test)]
            follower_joined: tokio::sync::Notify::new(),
        })
    }

    async fn wait(&self) -> ProbeFlightOutcome {
        let mut outcome = self.outcome.subscribe();
        loop {
            let current = *outcome.borrow_and_update();
            if current != ProbeFlightOutcome::Running {
                return current;
            }
            if outcome.changed().await.is_err() {
                return ProbeFlightOutcome::Interrupted;
            }
        }
    }

    #[cfg(test)]
    fn record_follower(&self) {
        self.followers.fetch_add(1, Ordering::SeqCst);
        self.follower_joined.notify_waiters();
    }

    #[cfg(test)]
    async fn wait_for_followers(&self, expected: u64) {
        while self.followers.load(Ordering::SeqCst) < expected {
            let joined = self.follower_joined.notified();
            if self.followers.load(Ordering::SeqCst) >= expected {
                break;
            }
            joined.await;
        }
    }
}

struct ProbeFlightGuard {
    engine: Arc<PolicyEngine>,
    group_key: String,
    flight: Arc<ProbeFlight>,
    outcome: ProbeFlightOutcome,
}

impl ProbeFlightGuard {
    fn complete(&mut self) {
        self.outcome = ProbeFlightOutcome::Completed;
    }
}

impl Drop for ProbeFlightGuard {
    fn drop(&mut self) {
        let mut flights = self
            .engine
            .probe_flights
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if flights
            .get(&self.group_key)
            .is_some_and(|current| Arc::ptr_eq(current, &self.flight))
        {
            flights.remove(&self.group_key);
        }
        drop(flights);
        self.flight.outcome.send_replace(self.outcome);
    }
}

enum ProbeFlightRole {
    Leader(ProbeFlightGuard),
    Follower(Arc<ProbeFlight>),
}

#[cfg(test)]
#[derive(Debug, Default)]
struct ProbeBatchTestHook {
    starts: AtomicU64,
    started: tokio::sync::Notify,
    released: std::sync::atomic::AtomicBool,
    release: tokio::sync::Notify,
    panic_on_start: std::sync::atomic::AtomicBool,
    group_instances: StdMutex<HashSet<usize>>,
}

#[cfg(test)]
impl ProbeBatchTestHook {
    async fn before_batch(&self) {
        self.starts.fetch_add(1, Ordering::SeqCst);
        self.started.notify_waiters();
        if self.panic_on_start.load(Ordering::SeqCst) {
            panic!("probe batch test hook panic");
        }
        while !self.released.load(Ordering::SeqCst) {
            self.release.notified().await;
        }
    }

    async fn wait_for_starts(&self, expected: u64) {
        while self.starts.load(Ordering::SeqCst) < expected {
            let started = self.started.notified();
            if self.starts.load(Ordering::SeqCst) >= expected {
                break;
            }
            started.await;
        }
    }

    fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
        self.release.notify_waiters();
    }

    fn record_group_instance(&self, group: &Arc<GroupDef>) {
        self.group_instances
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(Arc::as_ptr(group) as usize);
    }
}

/// Engine that resolves policies (including groups) at dial time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ActiveRouteRetestSummary {
    pub examined: usize,
    pub pending: usize,
    pub unaffected: usize,
    pub unchanged: usize,
    pub kill_requested: usize,
    pub indeterminate: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveRouteRetestDecision {
    Unaffected,
    Unchanged,
    Mismatch,
    Indeterminate,
}

fn active_route_retest_decision(
    route: &ResolvedRouteIdentity,
    group: &str,
    current_member: Option<&str>,
) -> ActiveRouteRetestDecision {
    let Some(group_index) = route
        .policy_chain
        .iter()
        .position(|segment| segment.eq_ignore_ascii_case(group))
    else {
        return ActiveRouteRetestDecision::Unaffected;
    };
    let Some(actual_member) = route.policy_chain.get(group_index + 1) else {
        return ActiveRouteRetestDecision::Indeterminate;
    };
    let Some(current_member) = current_member else {
        return ActiveRouteRetestDecision::Indeterminate;
    };
    if actual_member.eq_ignore_ascii_case(current_member) {
        ActiveRouteRetestDecision::Unchanged
    } else {
        ActiveRouteRetestDecision::Mismatch
    }
}

pub struct PolicyEngine {
    table: PolicyTable,
    state: RwLock<GroupRuntimeState>,
    probe_flights: StdMutex<HashMap<String, Arc<ProbeFlight>>>,
    probe_permits: tokio::sync::Semaphore,
    probe_owners: std::sync::OnceLock<HashMap<(String, ProbeRouteIdentity), Vec<String>>>,
    empty_group_warnings: StdMutex<HashSet<String>>,
    cyclic_group_warnings: StdMutex<HashSet<String>>,
    #[cfg(test)]
    probe_batch_test_hook: StdMutex<Option<Arc<ProbeBatchTestHook>>>,
    policy_generations: HashMap<String, AtomicU64>,
    group_dependents: HashMap<String, Vec<String>>,
    underlying_dependents: HashMap<String, Vec<String>>,
    group_runtime_revision: AtomicU64,
    sticky_clock: AtomicU64,
    sticky_eviction: StdMutex<StickyEvictionIndex>,
    dial_opts: outbound::DialOptions,
    capture_interface: ArcSwapOption<outbound::InterfaceBinding>,
    udp_policy_not_supported_behaviour: UdpPolicyNotSupportedBehaviour,
    directories: crate::runtime::RuntimeDirectories,
    metrics: Arc<RuntimeMetrics>,
    /// Optional live connection table used by explicit active-route retests.
    connection_log: StdMutex<Option<Arc<ConnectionLog>>>,
    runtime_router: StdMutex<Option<std::sync::Weak<crate::runtime::router::Router>>>,
    runtime_geoip: StdMutex<Option<std::sync::Weak<crate::runtime::geoip::GeoDb>>>,
}

async fn with_dial_deadline<T>(
    timeout: Duration,
    policy: &str,
    target_host: &str,
    target_port: u16,
    future: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    tokio::time::timeout(timeout, future).await.map_err(|_| {
        anyhow::anyhow!(
            "dial `{policy}` to {target_host}:{target_port} timed out after {timeout:?}"
        )
    })?
}

impl PolicyEngine {
    pub fn new(table: PolicyTable) -> Arc<Self> {
        Self::with_dial_opts(table, outbound::DialOptions::default())
    }

    pub fn with_dial_opts(table: PolicyTable, dial_opts: outbound::DialOptions) -> Arc<Self> {
        Self::with_dial_opts_and_metrics(table, dial_opts, RuntimeMetrics::new())
    }

    pub(crate) fn with_dial_opts_and_metrics(
        table: PolicyTable,
        dial_opts: outbound::DialOptions,
        metrics: Arc<RuntimeMetrics>,
    ) -> Arc<Self> {
        Self::with_runtime_context(
            table,
            dial_opts,
            metrics,
            crate::runtime::RuntimeDirectories::default(),
        )
    }

    pub(crate) fn with_runtime_context(
        table: PolicyTable,
        dial_opts: outbound::DialOptions,
        metrics: Arc<RuntimeMetrics>,
        directories: crate::runtime::RuntimeDirectories,
    ) -> Arc<Self> {
        let udp_policy_not_supported_behaviour = table.udp_policy_not_supported_behaviour;
        let capture_interface = dial_opts.interface.map(Arc::new);
        let dial_opts = dial_opts.with_interface(None);
        let PolicyGenerationIndex {
            generations: policy_generations,
            group_dependents,
            underlying_dependents,
        } = policy_generation_index(&table);
        Arc::new(Self {
            table,
            state: RwLock::new(GroupRuntimeState::default()),
            probe_flights: StdMutex::new(HashMap::new()),
            probe_permits: tokio::sync::Semaphore::new(GROUP_PROBE_CONCURRENCY),
            probe_owners: std::sync::OnceLock::new(),
            empty_group_warnings: StdMutex::new(HashSet::new()),
            cyclic_group_warnings: StdMutex::new(HashSet::new()),
            #[cfg(test)]
            probe_batch_test_hook: StdMutex::new(None),
            policy_generations,
            group_dependents,
            underlying_dependents,
            group_runtime_revision: AtomicU64::new(0),
            sticky_clock: AtomicU64::new(1),
            sticky_eviction: StdMutex::new(StickyEvictionIndex::default()),
            dial_opts,
            capture_interface: ArcSwapOption::from(capture_interface),
            udp_policy_not_supported_behaviour,
            directories,
            metrics,
            connection_log: StdMutex::new(None),
            runtime_router: StdMutex::new(None),
            runtime_geoip: StdMutex::new(None),
        })
    }

    /// Carry volatile group health across an in-process profile reload.
    ///
    /// Only groups of the same kind and members still present in the new
    /// profile are copied. Persisted manual selections are applied separately
    /// by the control plane after this migration.
    pub(crate) async fn inherit_compatible_group_state(&self, previous: &PolicyEngine) {
        let previous_state = previous.state.read().await;
        let mut state = self.state.write().await;

        for group in self.table.groups.values() {
            let Some(previous_group) = previous.table.find_group(&group.name) else {
                continue;
            };
            if previous_group.kind != group.kind {
                continue;
            }

            for member in group.members.iter().chain(group.default_member.iter()) {
                let Some(previous_member) = previous_group
                    .members
                    .iter()
                    .chain(previous_group.default_member.iter())
                    .find(|candidate| candidate.eq_ignore_ascii_case(member))
                else {
                    continue;
                };
                let Some(health) = previous_state
                    .health
                    .get(&health_key(&previous_group.name, previous_member))
                else {
                    continue;
                };
                state
                    .health
                    .insert(health_key(&group.name, member), health.clone());
            }

            if let Some(last_eval) = previous_state.last_eval.get(&previous_group.name) {
                state.last_eval.insert(group.name.clone(), *last_eval);
            }
            migrate_group_choice(
                &previous_state.url_test_winner,
                &mut state.url_test_winner,
                previous_group,
                group,
            );
            migrate_group_choice(
                &previous_state.smart_last_selected,
                &mut state.smart_last_selected,
                previous_group,
                group,
            );
            if group.kind == GroupKind::Smart {
                let previous_prefix = format!("{}\0", previous_group.name.to_ascii_lowercase());
                for (key, record) in &previous_state.smart_sites {
                    let Some(rest) = key.strip_prefix(&previous_prefix) else {
                        continue;
                    };
                    let Some(member) = configured_group_member(group, &record.member) else {
                        continue;
                    };
                    if record.recorded_at.elapsed() >= SMART_SITE_TTL {
                        continue;
                    }
                    state.insert_smart_site(
                        format!("{}\0{rest}", group.name.to_ascii_lowercase()),
                        SmartSiteRecord {
                            member: member.to_string(),
                            ..record.clone()
                        },
                    );
                }
            }
        }
        drop(state);
        self.mark_group_runtime_dirty();
    }

    pub(crate) async fn restore_group_runtime_state(&self, persisted: &PersistedGroupRuntimeState) {
        let now = Instant::now();
        let now_unix_ms = unix_time_ms();
        let mut state = self.state.write().await;
        for saved_group in &persisted.groups {
            let Some(group) = self.table.find_group(&saved_group.name) else {
                continue;
            };
            if group.kind.as_str() != saved_group.kind || !is_auto_group_kind(group.kind) {
                continue;
            }

            if let Some(saved) = saved_group.last_eval_unix_ms
                && now_unix_ms.saturating_sub(saved) < duration_millis(group.interval)
                && let Some(saved) = instant_from_unix_ms(saved, now, now_unix_ms)
            {
                state.last_eval.insert(group.name.clone(), saved);
            }
            restore_group_choice(
                &mut state.url_test_winner,
                group,
                saved_group.url_test_winner.as_deref(),
            );
            restore_group_choice(
                &mut state.smart_last_selected,
                group,
                saved_group.smart_last_selected.as_deref(),
            );

            for saved_member in &saved_group.members {
                let Some(member) = configured_group_member(group, &saved_member.name) else {
                    continue;
                };
                let checked_at = saved_member
                    .checked_at_unix_ms
                    .and_then(|saved| instant_from_unix_ms(saved, now, now_unix_ms));
                let use_score_age_seconds = saved_member
                    .use_score_updated_at_unix_ms
                    .map(|saved| now_unix_ms.saturating_sub(saved) as f64 / 1_000.0)
                    .unwrap_or(f64::INFINITY);
                let use_score =
                    saved_member.use_score * (1.0 - use_score_age_seconds / 7_200.0).max(0.0);
                state.health.insert(
                    health_key(&group.name, member),
                    MemberHealth {
                        rtt_ms: saved_member.rtt_ms,
                        checked_at,
                        last_probe: saved_member.last_probe_ok.map(|ok| GroupProbeSnapshot {
                            ok,
                            latency_ms: saved_member.last_probe_latency_ms,
                            checked_at_unix_ms: saved_member
                                .last_probe_checked_at_unix_ms
                                .unwrap_or(0),
                        }),
                        last_udp_probe: saved_member.last_udp_probe_ok.map(|ok| {
                            GroupUdpProbeSnapshot {
                                ok,
                                latency_ms: saved_member.last_udp_probe_latency_ms,
                                checked_at_unix_ms: saved_member
                                    .last_udp_probe_checked_at_unix_ms
                                    .unwrap_or(0),
                            }
                        }),
                        alive: saved_member.alive,
                        fail_streak: saved_member.fail_streak,
                        first_data_delay_ms: saved_member.first_data_delay_ms,
                        packet_loss_avg: saved_member.packet_loss_avg.clamp(0.0, 1.0),
                        tcp_retransmission_avg: saved_member
                            .tcp_retransmission_avg
                            .map(|ratio| ratio.clamp(0.0, 1.0)),
                        tcp_retransmission_source: retransmission_source_from_str(
                            &saved_member.tcp_retransmission_source,
                        ),
                        tcp_retransmission_samples: saved_member.tcp_retransmission_samples,
                        tcp_retransmitted_segments: saved_member.tcp_retransmitted_segments,
                        tcp_segments_out: saved_member.tcp_segments_out,
                        handshake_ms: saved_member.handshake_ms,
                        use_score,
                        use_score_updated_at: (use_score > 0.0).then_some(now),
                    },
                );
            }

            if group.kind != GroupKind::Smart {
                continue;
            }
            for site in &saved_group.smart_sites {
                if now_unix_ms.saturating_sub(site.recorded_at_unix_ms)
                    >= duration_millis(SMART_SITE_TTL)
                {
                    continue;
                }
                let Some(member) = configured_group_member(group, &site.member) else {
                    continue;
                };
                if !matches!(site.protocol.as_str(), "TCP" | "UDP") || site.host.is_empty() {
                    continue;
                }
                let Some(recorded_at) =
                    instant_from_unix_ms(site.recorded_at_unix_ms, now, now_unix_ms)
                else {
                    continue;
                };
                state.insert_smart_site(
                    smart_site_key(&group.name, &site.host, &site.protocol),
                    SmartSiteRecord {
                        member: member.to_string(),
                        success: site.success,
                        delay_ms: site.delay_ms,
                        recorded_at,
                    },
                );
            }
        }
        drop(state);
        self.mark_group_runtime_dirty();
    }

    pub(crate) async fn group_runtime_state(&self) -> PersistedGroupRuntimeState {
        let now = Instant::now();
        let now_unix_ms = unix_time_ms();
        let state = self.state.read().await;
        let mut groups = Vec::new();
        for group in self
            .table
            .groups
            .values()
            .filter(|group| is_auto_group_kind(group.kind))
        {
            let members = group
                .members
                .iter()
                .chain(group.default_member.iter())
                .filter_map(|member| {
                    let health = state.health.get(&health_key(&group.name, member))?;
                    let use_score = health.decayed_use_score(now);
                    Some(PersistedGroupMemberState {
                        name: member.clone(),
                        rtt_ms: health.rtt_ms,
                        checked_at_unix_ms: health
                            .checked_at
                            .map(|at| unix_ms_for_instant(at, now, now_unix_ms)),
                        alive: health.alive,
                        fail_streak: health.fail_streak,
                        first_data_delay_ms: health.first_data_delay_ms,
                        packet_loss_avg: health.packet_loss_avg,
                        tcp_retransmission_avg: health.tcp_retransmission_avg,
                        tcp_retransmission_source: health
                            .tcp_retransmission_source
                            .as_str()
                            .to_string(),
                        tcp_retransmission_samples: health.tcp_retransmission_samples,
                        tcp_retransmitted_segments: health.tcp_retransmitted_segments,
                        tcp_segments_out: health.tcp_segments_out,
                        handshake_ms: health.handshake_ms,
                        use_score,
                        use_score_updated_at_unix_ms: (use_score > 0.0).then_some(now_unix_ms),
                        last_probe_ok: health.last_probe.as_ref().map(|probe| probe.ok),
                        last_probe_latency_ms: health
                            .last_probe
                            .as_ref()
                            .and_then(|probe| probe.latency_ms),
                        last_probe_checked_at_unix_ms: health
                            .last_probe
                            .as_ref()
                            .map(|probe| probe.checked_at_unix_ms),
                        last_udp_probe_ok: health.last_udp_probe.as_ref().map(|probe| probe.ok),
                        last_udp_probe_latency_ms: health
                            .last_udp_probe
                            .as_ref()
                            .and_then(|probe| probe.latency_ms),
                        last_udp_probe_checked_at_unix_ms: health
                            .last_udp_probe
                            .as_ref()
                            .map(|probe| probe.checked_at_unix_ms),
                    })
                })
                .collect();
            let group_prefix = format!("{}\0", group.name.to_ascii_lowercase());
            let smart_sites = if group.kind == GroupKind::Smart {
                state
                    .smart_sites
                    .iter()
                    .filter_map(|(key, record)| {
                        let rest = key.strip_prefix(&group_prefix)?;
                        let (protocol, host) = rest.split_once('\0')?;
                        if now.duration_since(record.recorded_at) >= SMART_SITE_TTL {
                            return None;
                        }
                        Some(PersistedSmartSiteState {
                            protocol: protocol.to_string(),
                            host: host.to_string(),
                            member: record.member.clone(),
                            success: record.success,
                            delay_ms: record.delay_ms,
                            recorded_at_unix_ms: unix_ms_for_instant(
                                record.recorded_at,
                                now,
                                now_unix_ms,
                            ),
                        })
                    })
                    .collect()
            } else {
                Vec::new()
            };
            groups.push(PersistedGroupState {
                name: group.name.clone(),
                kind: group.kind.as_str().into(),
                last_eval_unix_ms: state
                    .last_eval
                    .get(&group.name)
                    .map(|at| unix_ms_for_instant(*at, now, now_unix_ms)),
                url_test_winner: state.url_test_winner.get(&group.name).cloned(),
                smart_last_selected: state.smart_last_selected.get(&group.name).cloned(),
                members,
                smart_sites,
            });
        }
        PersistedGroupRuntimeState { groups }
    }

    pub(crate) fn group_runtime_revision(&self) -> u64 {
        self.group_runtime_revision.load(Ordering::Acquire)
    }

    fn mark_group_runtime_dirty(&self) {
        self.group_runtime_revision.fetch_add(1, Ordering::Release);
    }

    /// Start every due Smart group probe round without blocking the caller.
    /// Other automatic groups retain their use-triggered `interval` semantics.
    pub(crate) async fn schedule_smart_probes(
        self: &Arc<Self>,
        resolver: Option<Arc<DnsResolver>>,
    ) {
        let groups = self
            .table
            .groups
            .values()
            .filter(|group| group.kind == GroupKind::Smart)
            .cloned()
            .collect::<Vec<_>>();
        for group in groups {
            if !self.group_probe_due(&group).await {
                continue;
            }
            let ProbeFlightRole::Leader(mut flight_guard) = self.begin_probe_flight(&group.name)
            else {
                continue;
            };
            let engine = Arc::clone(self);
            let group = Arc::new(group);
            let resolver = resolver.clone();
            tokio::spawn(async move {
                if engine.group_probe_due(group.as_ref()).await {
                    engine.run_probe_batch(group, resolver).await;
                }
                flight_guard.complete();
            });
        }
    }

    pub(crate) async fn group_probe_snapshots(
        &self,
        group: &GroupDef,
    ) -> HashMap<String, GroupProbeSnapshot> {
        let state = self.state.read().await;
        group
            .members
            .iter()
            .filter_map(|member| {
                resolve_member_probe_snapshot(
                    &self.table,
                    &state,
                    group,
                    member,
                    &mut HashSet::new(),
                    0,
                )
                .map(|snapshot| (member.clone(), snapshot))
            })
            .collect()
    }

    pub(crate) async fn group_udp_probe_snapshots(
        &self,
        group: &GroupDef,
    ) -> HashMap<String, GroupUdpProbeSnapshot> {
        let state = self.state.read().await;
        group
            .members
            .iter()
            .filter_map(|member| {
                resolve_member_udp_probe_snapshot(
                    &self.table,
                    &state,
                    group,
                    member,
                    &mut HashSet::new(),
                    0,
                )
                .map(|snapshot| (member.clone(), snapshot))
            })
            .collect()
    }

    /// Attach the runtime connection table (once after engine construction/reload).
    pub(crate) fn attach_connection_log(&self, conn_log: Arc<ConnectionLog>) {
        if let Ok(mut slot) = self.connection_log.lock() {
            *slot = Some(conn_log);
        }
    }

    async fn active_route_retest_member(&self, group: &GroupDef) -> Option<String> {
        if let Some(member) = self.manual_override(group).await {
            return Some(member);
        }
        if matches!(group.kind, GroupKind::Select) {
            return self.current_selection(&group.name).await;
        }
        None
    }

    pub(crate) async fn retest_active_routes_for_group(
        &self,
        group: &str,
    ) -> Result<ActiveRouteRetestSummary> {
        let Some(group) = self.table.find_group(group) else {
            anyhow::bail!("unknown policy group `{group}`");
        };
        let connection_log = self
            .connection_log
            .lock()
            .ok()
            .and_then(|slot| slot.clone())
            .ok_or_else(|| anyhow::anyhow!("runtime connection table is not attached"))?;
        let current_member = self.active_route_retest_member(group).await;
        let batch = connection_log.begin_active_route_retest(&group.name).await;
        let mut summary = ActiveRouteRetestSummary {
            pending: batch.pending,
            ..ActiveRouteRetestSummary::default()
        };

        for snapshot in batch.routes {
            summary.examined += 1;
            match active_route_retest_decision(
                &snapshot.route,
                &group.name,
                current_member.as_deref(),
            ) {
                ActiveRouteRetestDecision::Unaffected => summary.unaffected += 1,
                ActiveRouteRetestDecision::Unchanged => summary.unchanged += 1,
                ActiveRouteRetestDecision::Indeterminate => summary.indeterminate += 1,
                ActiveRouteRetestDecision::Mismatch => {
                    if matches!(
                        connection_log.kill_for_policy_change(snapshot.id).await,
                        crate::runtime::stats::KillConnectionStatus::Requested
                    ) {
                        summary.kill_requested += 1;
                    } else {
                        summary.indeterminate += 1;
                    }
                }
            }
        }

        Ok(summary)
    }

    pub(crate) async fn retest_pending_active_route(&self, recorded: RecordedResolvedRoute) {
        let Some(connection_log) = self
            .connection_log
            .lock()
            .ok()
            .and_then(|slot| slot.clone())
        else {
            return;
        };
        let RecordedResolvedRoute {
            snapshot,
            pending_groups,
        } = recorded;
        for group_name in pending_groups {
            let Some(group) = self.table.find_group(&group_name) else {
                continue;
            };
            let Some(current_member) = self.active_route_retest_member(group).await else {
                continue;
            };
            if matches!(
                active_route_retest_decision(&snapshot.route, &group.name, Some(&current_member),),
                ActiveRouteRetestDecision::Mismatch
            ) {
                let _ = connection_log.kill_for_policy_change(snapshot.id).await;
                return;
            }
        }
    }

    pub(crate) fn attach_runtime_router(
        &self,
        router: &Arc<crate::runtime::router::Router>,
        geoip: &Arc<crate::runtime::geoip::GeoDb>,
    ) {
        if let Ok(mut slot) = self.runtime_router.lock() {
            *slot = Some(Arc::downgrade(router));
        }
        if let Ok(mut slot) = self.runtime_geoip.lock() {
            *slot = Some(Arc::downgrade(geoip));
        }
    }

    pub(crate) fn tailscale_control_dial(
        self: &Arc<Self>,
        policy: &str,
    ) -> Option<crate::runtime::outbound::tailscale::UnderlyingDial> {
        let router = self
            .runtime_router
            .lock()
            .ok()
            .and_then(|router| router.clone())?;
        let geoip = self
            .runtime_geoip
            .lock()
            .ok()
            .and_then(|geoip| geoip.clone())?;
        let engine = Arc::downgrade(self);
        let entry_policy = policy.to_string();
        Some(Arc::new(move |host: String, port: u16| {
            let engine = engine.clone();
            let router = router.clone();
            let geoip = geoip.clone();
            let entry_policy = entry_policy.clone();
            Box::pin(async move {
                let engine = engine
                    .upgrade()
                    .context("Tailscale policy engine stopped")?;
                let router = router
                    .upgrade()
                    .context("Tailscale runtime router stopped")?;
                let geoip = geoip
                    .upgrade()
                    .context("Tailscale GeoIP database stopped")?;
                let addresses =
                    crate::runtime::outbound::resolve_addresses(&host, port, engine.dial_options())
                        .await?;
                let resolved = ResolvedAddresses::resolved(addresses.iter().map(SocketAddr::ip));
                let meta = crate::runtime::router::RequestMeta {
                    host: host.clone(),
                    port,
                    ip: addresses.first().map(SocketAddr::ip),
                    protocol: Some("TCP".into()),
                    ..Default::default()
                };
                let detail =
                    router.match_meta_with_resolved_addresses(&meta, Some(&geoip), resolved);
                engine
                    .dial_inner(
                        &detail.policy,
                        &host,
                        port,
                        vec![entry_policy],
                        DialContext {
                            target_addresses: detail.resolved_addresses,
                            probe_resolver: None,
                            proxy_target: None,
                            group_underlying: None,
                        },
                    )
                    .await
            })
        }))
    }

    pub(crate) fn tailscale_route_sink(
        &self,
        policy: &str,
        config: &crate::runtime::outbound::tailscale::TailscaleConfig,
    ) -> Option<crate::runtime::outbound::tailscale::DynamicRouteSink> {
        if !config.auto_add_magic_dns_rule() {
            return None;
        }
        let router = self
            .runtime_router
            .lock()
            .ok()
            .and_then(|router| router.clone())?;
        Some(crate::runtime::outbound::tailscale::DynamicRouteSink::new(
            router, policy,
        ))
    }

    /// Start policies which must discover dynamic routes before traffic is
    /// matched. Other Tailscale policies remain lazy.
    pub(crate) async fn warm_dynamic_policy_routes(
        self: &Arc<Self>,
        probe_resolver: Arc<DnsResolver>,
    ) {
        for (policy, leaf) in &self.table.leaves {
            let Outbound::Tailscale(config) = &leaf.outbound else {
                continue;
            };
            let Some(route_sink) = self.tailscale_route_sink(policy, config) else {
                continue;
            };
            if leaf.shadow_tls.is_some() {
                warn!(
                    policy,
                    "Tailscale dynamic route warm-up skipped for invalid ShadowTLS policy"
                );
                continue;
            }
            let underlying = leaf
                .underlying
                .as_deref()
                .filter(|underlying| !underlying.eq_ignore_ascii_case("DIRECT"))
                .map(str::to_string);
            let scope = format!(
                "{:p}:{policy}:{}",
                Arc::as_ptr(self),
                underlying.as_deref().unwrap_or("DIRECT")
            );
            let underlying_dial = underlying.map(|underlying| {
                let engine = Arc::downgrade(self);
                let probe_resolver = Arc::clone(&probe_resolver);
                Arc::new(move |host: String, port: u16| {
                    let engine = engine.clone();
                    let underlying = underlying.clone();
                    let probe_resolver = Arc::clone(&probe_resolver);
                    Box::pin(async move {
                        let engine = engine
                            .upgrade()
                            .context("Tailscale policy engine stopped")?;
                        engine
                            .dial_chained(
                                &underlying,
                                &host,
                                port,
                                Vec::new(),
                                Some(probe_resolver),
                            )
                            .await
                    })
                        as std::pin::Pin<
                            Box<
                                dyn std::future::Future<Output = Result<AnyStream>>
                                    + Send
                                    + 'static,
                            >,
                        >
                }) as crate::runtime::outbound::tailscale::UnderlyingDial
            });
            if let Err(error) = crate::runtime::outbound::tailscale::session_reused(
                scope,
                Arc::clone(config),
                &self.directories,
                leaf.physical_dial_options(self.dial_options()),
                underlying_dial,
                Some(route_sink),
                self.tailscale_control_dial(policy),
            )
            .await
            {
                warn!(
                    policy,
                    error = %format!("{error:#}"),
                    "Tailscale dynamic route warm-up failed; policy remains available on demand"
                );
            }
        }
    }

    pub fn table(&self) -> &PolicyTable {
        &self.table
    }

    pub(crate) fn dial_options(&self) -> outbound::DialOptions {
        self.dial_opts
            .with_interface(self.capture_interface.load().as_deref().copied())
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn update_capture_interface(&self, interface: Option<outbound::InterfaceBinding>) {
        self.capture_interface.store(interface.map(Arc::new));
    }

    pub(crate) fn runtime_directories(&self) -> &crate::runtime::RuntimeDirectories {
        &self.directories
    }

    fn clear_policy_scoped_sessions_with_wireguard(&self, clear_wireguard: bool) {
        let prefix = format!("{:p}:", self);
        crate::runtime::outbound::anytls::clear_reused_transport_scopes(&prefix);
        crate::runtime::outbound::h2_connect::clear_session_scopes(&prefix);
        crate::runtime::outbound::snell::v6::reuse::clear_scope(&prefix);
        crate::runtime::outbound::hysteria2::clear_session_scopes(&prefix);
        crate::runtime::outbound::tuic::clear_session_scopes(&prefix);
        crate::runtime::outbound::h3_connect::clear_session_scopes(&prefix);
        crate::runtime::outbound::ssh::clear_session_scopes(&prefix);
        if clear_wireguard {
            crate::runtime::outbound::wireguard::clear_session_scopes(&prefix);
        }
        crate::runtime::outbound::tailscale::clear_session_scopes(&prefix);
        crate::runtime::outbound::external::clear_process_scopes(&prefix);
    }

    fn clear_policy_scoped_sessions(&self) {
        self.clear_policy_scoped_sessions_with_wireguard(true);
    }

    /// Invalidate decisions and long-lived transports tied to the previous
    /// network path while preserving explicit operator selections.
    #[cfg(any(target_os = "linux", target_os = "macos", test))]
    pub(crate) async fn invalidate_network_state(&self) {
        let automatic_groups = self
            .table
            .groups
            .values()
            .filter(|group| {
                matches!(
                    group.kind,
                    GroupKind::Subnet
                        | GroupKind::UrlTest
                        | GroupKind::Fallback
                        | GroupKind::LoadBalance
                        | GroupKind::Smart
                )
            })
            .map(|group| group.name.clone())
            .collect::<Vec<_>>();
        let automatic_keys = automatic_groups
            .iter()
            .map(|group| policy_identity_key(group))
            .collect::<HashSet<_>>();
        let mut state = self.state.write().await;
        state.health.retain(|key, _| {
            let Some(separator) = key.find("\\0") else {
                return true;
            };
            !automatic_keys.contains(&policy_identity_key(&key[..separator]))
        });
        state
            .last_eval
            .retain(|group, _| !automatic_keys.contains(&policy_identity_key(group)));
        state
            .url_test_winner
            .retain(|group, _| !automatic_keys.contains(&policy_identity_key(group)));
        state
            .smart_last_selected
            .retain(|group, _| !automatic_keys.contains(&policy_identity_key(group)));
        state.smart_sites.retain(|key, _| {
            key.split_once('\0')
                .is_none_or(|(group, _)| !automatic_keys.contains(&policy_identity_key(group)))
        });
        state.smart_sites_by_age.retain(|(_, key)| {
            key.split_once('\0')
                .is_none_or(|(group, _)| !automatic_keys.contains(&policy_identity_key(group)))
        });
        state.sticky.clear();
        self.sticky_eviction
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .oldest
            .clear();
        drop(state);

        for group in automatic_groups {
            self.bump_policy_generation(&group);
        }
        self.mark_group_runtime_dirty();
        self.clear_policy_scoped_sessions_with_wireguard(false);
    }

    fn bump_policy_generation(&self, group: &str) {
        let root = policy_identity_key(group);
        if !self.policy_generations.contains_key(&root) {
            return;
        }
        let mut pending = VecDeque::from([root]);
        let mut visited = HashSet::new();
        while let Some(policy) = pending.pop_front() {
            if !visited.insert(policy.clone()) {
                continue;
            }
            if let Some(generation) = self.policy_generations.get(&policy) {
                generation.fetch_add(1, Ordering::Release);
            }
            if let Some(dependents) = self.group_dependents.get(&policy) {
                pending.extend(dependents.iter().cloned());
            }
            if let Some(dependents) = self.underlying_dependents.get(&policy) {
                pending.extend(dependents.iter().cloned());
            }
        }
    }

    /// Generation of one policy and all policies it transitively depends on.
    ///
    /// This token is unaffected by changes in unrelated groups and is safe for
    /// per-route UDP caches.
    pub(crate) fn policy_generation(&self, policy: &str) -> Option<u64> {
        let key = policy_identity_key(policy);
        self.policy_generation_by_key(&key)
    }

    /// Lookup for callers that already retain an ASCII-folded policy key.
    /// UDP fast paths use this to avoid allocating once per packet.
    pub(crate) fn policy_generation_by_key(&self, policy_key: &str) -> Option<u64> {
        self.policy_generations
            .get(policy_key)
            .or_else(|| {
                policy_key
                    .eq_ignore_ascii_case(EMPTY_GROUP_SUBSTITUTE)
                    .then(|| self.policy_generations.get(&policy_identity_key("DIRECT")))
                    .flatten()
            })
            .or_else(|| {
                policy_key
                    .eq_ignore_ascii_case(CYCLIC_GROUP_SUBSTITUTE)
                    .then(|| self.policy_generations.get(&policy_identity_key("REJECT")))
                    .flatten()
            })
            .map(|generation| generation.load(Ordering::Acquire))
    }

    /// Stable pool identity for a concrete policy transport and its resolved
    /// underlying entry. Generations make a selection change invalidate future
    /// lookups without racing an in-flight dial into the new route's scope.
    pub(crate) fn reusable_transport_scope(
        self: &Arc<Self>,
        policy: &str,
        underlying: Option<&str>,
    ) -> String {
        let policy = policy_identity_key(policy);
        let policy_generation = self.policy_generation_by_key(&policy).unwrap_or(0);
        let underlying = underlying.map(policy_identity_key);
        let underlying_generation = underlying
            .as_deref()
            .and_then(|policy| self.policy_generation_by_key(policy))
            .unwrap_or(0);
        let underlying = underlying.as_deref().unwrap_or("direct");
        format!(
            "{:p}:p={}:{}@{policy_generation}:u={}:{}@{underlying_generation}",
            Arc::as_ptr(self),
            policy.len(),
            policy,
            underlying.len(),
            underlying,
        )
    }

    pub(crate) fn canonical_selection(
        &self,
        group: &str,
        member: &str,
    ) -> Result<(String, String)> {
        let group = self
            .table
            .find_group(group)
            .with_context(|| format!("unknown group `{group}`"))?;
        if !group.kind.supports_manual_selection() {
            bail!(
                "policy group `{}` ({}) does not support manual selection",
                group.name,
                group.kind.as_str()
            );
        }
        let member = group
            .members
            .iter()
            .chain(group.default_member.iter())
            .find(|configured| configured.eq_ignore_ascii_case(member))
            .cloned()
            .with_context(|| format!("`{member}` is not a member of group `{}`", group.name))?;
        self.table
            .validate_group_member_underlying(&group.name, &member)?;
        Ok((group.name.clone(), member))
    }

    /// Manually select a configured member for a group.
    pub async fn select_member(&self, group: &str, member: &str) -> Result<(String, String)> {
        let (group, member) = self.canonical_selection(group, member)?;
        let mut st = self.state.write().await;
        let changed = st.selected.get(&group) != Some(&member);
        if changed {
            st.selected.insert(group.clone(), member.clone());
        }
        drop(st);
        if changed {
            self.bump_policy_generation(&group);
        }
        Ok((group, member))
    }

    /// Clear a manual selection or automatic-group override.
    pub async fn clear_member_selection(&self, group: &str) -> Result<String> {
        let group = self
            .table
            .find_group(group)
            .with_context(|| format!("unknown group `{group}`"))?;
        if !group.kind.supports_manual_selection() {
            bail!(
                "policy group `{}` ({}) does not support manual selection",
                group.name,
                group.kind.as_str()
            );
        }
        let group = group.name.clone();
        let changed = self.state.write().await.selected.remove(&group).is_some();
        if changed {
            self.bump_policy_generation(&group);
        }
        Ok(group)
    }

    pub async fn current_override(&self, group: &str) -> Option<String> {
        let group = self.table.find_group(group)?;
        if !group.kind.supports_manual_override() {
            return None;
        }
        self.state.read().await.selected.get(&group.name).cloned()
    }

    async fn manual_override(&self, group: &GroupDef) -> Option<String> {
        if !group.kind.supports_manual_override() {
            return None;
        }
        self.state.read().await.selected.get(&group.name).cloned()
    }

    pub(crate) async fn current_selection_snapshot(
        &self,
        group: &str,
    ) -> Option<GroupSelectionSnapshot> {
        let g = self.table.find_group(group)?;
        if g.members.is_empty() && g.default_member.is_none() {
            return Some(GroupSelectionSnapshot {
                selected: Some(EMPTY_GROUP_SUBSTITUTE.into()),
                basis: "empty_group_substitute",
            });
        }
        let state = self.state.read().await;
        if let Some(cycle) = self.selected_group_cycle(g, &state) {
            drop(state);
            self.warn_cyclic_group_substitute(&cycle);
            return Some(GroupSelectionSnapshot {
                selected: Some(CYCLIC_GROUP_SUBSTITUTE.into()),
                basis: "cycle_substitute",
            });
        }
        if let Some(selected) = state.selected.get(&g.name).cloned()
            && self
                .table
                .validate_group_member_underlying(&g.name, &selected)
                .is_ok()
        {
            return Some(GroupSelectionSnapshot {
                selected: Some(selected),
                basis: "manual_override",
            });
        }
        drop(state);
        if g.kind == GroupKind::Fallback {
            let decision = self.fallback_decision(g).await;
            let selected = decision.order.into_iter().next();
            return Some(GroupSelectionSnapshot {
                basis: if selected.is_none() {
                    "unavailable"
                } else if decision.available_count > 0 {
                    "first_available_member"
                } else {
                    "retry_first_member"
                },
                selected,
            });
        }
        let st = self.state.read().await;
        let first_usable = || {
            g.default_member
                .iter()
                .chain(&g.members)
                .find(|member| {
                    self.table
                        .validate_group_member_underlying(&g.name, member)
                        .is_ok()
                })
                .cloned()
        };
        let snapshot = match g.kind {
            GroupKind::Select | GroupKind::Other => {
                let configured_default = g.default_member.as_ref().filter(|member| {
                    self.table
                        .validate_group_member_underlying(&g.name, member)
                        .is_ok()
                });
                GroupSelectionSnapshot {
                    selected: configured_default.cloned().or_else(first_usable),
                    basis: if configured_default.is_some() {
                        "configured_default"
                    } else {
                        "first_usable_member"
                    },
                }
            }
            GroupKind::Subnet => GroupSelectionSnapshot {
                selected: subnet_group_member(g).filter(|member| {
                    self.table
                        .validate_group_member_underlying(&g.name, member)
                        .is_ok()
                }),
                basis: "network_condition",
            },
            GroupKind::UrlTest => {
                let winner = st.url_test_winner.get(&g.name).cloned().filter(|member| {
                    self.table
                        .validate_group_member_underlying(&g.name, member)
                        .is_ok()
                });
                GroupSelectionSnapshot {
                    selected: winner.clone().or_else(first_usable),
                    basis: if winner.is_some() {
                        "url_test_winner"
                    } else {
                        "first_usable_member"
                    },
                }
            }
            GroupKind::Smart => {
                let last_selected = st
                    .smart_last_selected
                    .get(&g.name)
                    .cloned()
                    .filter(|member| {
                        self.table
                            .validate_group_member_underlying(&g.name, member)
                            .is_ok()
                    });
                GroupSelectionSnapshot {
                    selected: last_selected.clone().or_else(first_usable),
                    basis: if last_selected.is_some() {
                        "last_smart_selection"
                    } else {
                        "first_usable_member"
                    },
                }
            }
            GroupKind::LoadBalance => GroupSelectionSnapshot {
                selected: first_usable(),
                basis: "per_connection_preview",
            },
            GroupKind::Fallback => unreachable!("fallback handled before state snapshot"),
        };
        Some(GroupSelectionSnapshot {
            basis: if snapshot.selected.is_some() {
                snapshot.basis
            } else {
                "unavailable"
            },
            ..snapshot
        })
    }

    pub async fn current_selection(&self, group: &str) -> Option<String> {
        self.current_selection_snapshot(group).await?.selected
    }

    fn selected_group_cycle(
        &self,
        root: &GroupDef,
        state: &GroupRuntimeState,
    ) -> Option<Vec<String>> {
        let mut current = root.name.clone();
        let mut visited = Vec::new();
        loop {
            if let Some(cycle_start) = visited
                .iter()
                .position(|candidate: &String| candidate.eq_ignore_ascii_case(&current))
            {
                let mut cycle = visited[cycle_start..].to_vec();
                cycle.push(current);
                return Some(cycle);
            }
            let group = self.table.find_group(&current)?;
            visited.push(group.name.clone());
            current = self.preview_group_member(group, "", "TCP", state).ok()?.0;
        }
    }

    /// Preview the route selected by current in-memory state without dialing,
    /// probing, advancing cursors, or changing sticky/group selections.
    pub(crate) async fn explain_policy(
        &self,
        policy: &str,
        target_host: &str,
        protocol: &str,
    ) -> ControlRouteResolution {
        let state = self.state.read().await;
        let mut resolution = ControlRouteResolution {
            policy_chain: Vec::new(),
            groups: Vec::new(),
            underlying_chain: Vec::new(),
            final_node: None,
            outbound_type: None,
            builtin_action: None,
            error: None,
        };
        if let Err(error) = self.explain_policy_inner(
            policy,
            "policy",
            &PolicyExplainContext {
                target_host,
                protocol,
                state: &state,
            },
            &mut Vec::new(),
            &mut resolution,
            None,
        ) {
            resolution.error = Some(error.to_string());
        }
        resolution
    }

    fn explain_policy_inner(
        &self,
        policy: &str,
        stage: &str,
        context: &PolicyExplainContext<'_>,
        visited: &mut Vec<String>,
        resolution: &mut ControlRouteResolution,
        underlying_override: Option<&str>,
    ) -> Result<()> {
        if visited.len() >= usize::from(MAX_POLICY_CHAIN_HOPS) {
            bail!("policy group nesting too deep at `{policy}`");
        }
        if let Some(cycle_start) = visited
            .iter()
            .position(|candidate| candidate.eq_ignore_ascii_case(policy))
        {
            let mut cycle = visited[cycle_start..].to_vec();
            cycle.push(policy.to_string());
            let involves_group = cycle
                .iter()
                .any(|candidate| self.table.find_group(candidate).is_some());
            if involves_group {
                self.warn_cyclic_group_substitute(&cycle);
                resolution.policy_chain.push(CYCLIC_GROUP_SUBSTITUTE.into());
                resolution.groups.push(ControlRouteGroupStep {
                    name: cycle.first().cloned().unwrap_or_else(|| policy.into()),
                    kind: "failed".into(),
                    selected: CYCLIC_GROUP_SUBSTITUTE.into(),
                    stage: stage.into(),
                    basis: "cyclic_group_substitute".into(),
                });
                if stage == "policy" {
                    resolution.builtin_action = Some("reject".into());
                }
                return Ok(());
            }
            bail!("policy chain cycle: {}", cycle.join(" -> "));
        }

        if let Some(group) = self.table.find_group(policy) {
            visited.push(group.name.clone());
            resolution.policy_chain.push(group.name.clone());
            if group.members.is_empty() && group.default_member.is_none() {
                resolution.policy_chain.push(EMPTY_GROUP_SUBSTITUTE.into());
                resolution.groups.push(ControlRouteGroupStep {
                    name: group.name.clone(),
                    kind: group.kind.as_str().into(),
                    selected: EMPTY_GROUP_SUBSTITUTE.into(),
                    stage: stage.into(),
                    basis: "empty_group_substitute".into(),
                });
                if stage == "policy" {
                    resolution.builtin_action = Some("direct".into());
                }
                visited.pop();
                return Ok(());
            }
            let (selected, basis) = self.preview_group_member(
                group,
                context.target_host,
                context.protocol,
                context.state,
            )?;
            resolution.groups.push(ControlRouteGroupStep {
                name: group.name.clone(),
                kind: group.kind.as_str().into(),
                selected: selected.clone(),
                stage: stage.into(),
                basis: basis.into(),
            });
            let group_underlying = underlying_override.or(group.underlying.as_deref());
            self.explain_policy_inner(
                &selected,
                stage,
                context,
                visited,
                resolution,
                group_underlying,
            )?;
            visited.pop();
            return Ok(());
        }

        let leaf_entry = self
            .table
            .leaves
            .get_key_value(policy)
            .or_else(|| {
                self.table
                    .leaves
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(policy))
            })
            .with_context(|| format!("unknown policy `{policy}`"))?;
        let (leaf_name, leaf) = leaf_entry;
        visited.push(leaf_name.clone());
        resolution.policy_chain.push(leaf_name.clone());

        if stage == "policy"
            && resolution.final_node.is_none()
            && resolution.builtin_action.is_none()
        {
            match &leaf.outbound {
                Outbound::Direct => resolution.builtin_action = Some("direct".into()),
                Outbound::Reject(_) => resolution.builtin_action = Some("reject".into()),
                outbound => {
                    resolution.final_node = Some(leaf_name.clone());
                    resolution.outbound_type = Some(outbound.kind().into());
                }
            }
        }

        if !matches!(leaf.outbound, Outbound::Direct | Outbound::Reject(_))
            && let Some(underlying) = underlying_override.or(leaf.underlying.as_deref())
        {
            let underlying_start = resolution.policy_chain.len();
            let underlying_result = self.explain_policy_inner(
                underlying,
                "underlying",
                context,
                visited,
                resolution,
                None,
            );
            if stage == "policy" {
                resolution
                    .underlying_chain
                    .extend(resolution.policy_chain[underlying_start..].iter().cloned());
            }
            underlying_result?;
        }
        visited.pop();
        Ok(())
    }

    fn preview_group_member<'a>(
        &self,
        group: &'a GroupDef,
        target_host: &str,
        protocol: &str,
        state: &'a GroupRuntimeState,
    ) -> Result<(String, &'static str)> {
        let first_or_default = || {
            group
                .members
                .first()
                .cloned()
                .or_else(|| group.default_member.clone())
                .map_or_else(
                    || Ok((EMPTY_GROUP_SUBSTITUTE.to_string(), "empty_group_substitute")),
                    |member| Ok((member, "first_member")),
                )
        };
        if group.kind.supports_manual_override()
            && let Some(selected) = state.selected.get(&group.name)
        {
            return Ok((selected.clone(), "manual_override"));
        }
        match group.kind {
            GroupKind::Select | GroupKind::Other => {
                if let Some(selected) = state.selected.get(&group.name) {
                    return Ok((selected.clone(), "manual_selection"));
                }
                if let Some(default) = &group.default_member {
                    return Ok((default.clone(), "configured_default"));
                }
                first_or_default()
            }
            GroupKind::Subnet => subnet_group_member(group)
                .map(|member| (member, "network_condition"))
                .ok_or_else(|| anyhow::anyhow!("subnet group `{}` has no default", group.name)),
            GroupKind::Fallback => {
                let selected = group
                    .members
                    .iter()
                    .find(|member| group_member_is_available(group, state, member))
                    .cloned()
                    .or_else(|| group.members.first().cloned())
                    .or_else(|| group.default_member.clone())
                    .unwrap_or_else(|| "DIRECT".to_string());
                let basis = if selected.eq_ignore_ascii_case("DIRECT")
                    && group.members.is_empty()
                    && group.default_member.is_none()
                {
                    "empty_group_substitute"
                } else {
                    "current_health_order"
                };
                Ok((selected, basis))
            }
            GroupKind::UrlTest => {
                let member = url_test_order(group, state)
                    .into_iter()
                    .next()
                    .or_else(|| group.default_member.clone())
                    .unwrap_or_else(|| "DIRECT".to_string());
                let basis = if member.eq_ignore_ascii_case("DIRECT")
                    && group.members.is_empty()
                    && group.default_member.is_none()
                {
                    "empty_group_substitute"
                } else {
                    "current_url_test_order"
                };
                Ok((member, basis))
            }
            GroupKind::LoadBalance => {
                let alive = group
                    .members
                    .iter()
                    .filter(|member| group_member_is_available(group, state, member))
                    .cloned()
                    .collect::<Vec<_>>();
                let pool = if alive.is_empty() {
                    group.members.clone()
                } else {
                    alive
                };
                if pool.is_empty() {
                    return first_or_default();
                }
                if group.persistent {
                    let sticky_key =
                        format!("{}\\0{}", group.name, target_host.to_ascii_lowercase());
                    if let Some(affinity) = state.sticky.get(&sticky_key)
                        && pool
                            .iter()
                            .any(|candidate| candidate.eq_ignore_ascii_case(&affinity.member))
                    {
                        return Ok((affinity.member.clone(), "existing_host_affinity"));
                    }
                    let index = fnv_hash(target_host) as usize % pool.len();
                    return Ok((pool[index].clone(), "host_hash_preview"));
                }
                Ok((pool[0].clone(), "random_candidate_preview"))
            }
            GroupKind::Smart => {
                let cursor = state
                    .smart_cursor
                    .get(&group.name)
                    .map(|cursor| cursor.load(Ordering::Relaxed))
                    .unwrap_or(0);
                let member =
                    smart_order(group, target_host, protocol, state, Instant::now(), cursor)
                        .0
                        .into_iter()
                        .next()
                        .unwrap_or_else(|| "DIRECT".to_string());
                let basis = if member.eq_ignore_ascii_case("DIRECT")
                    && group.members.is_empty()
                    && group.default_member.is_none()
                {
                    "empty_group_substitute"
                } else {
                    "current_smart_order"
                };
                Ok((member, basis))
            }
        }
    }

    pub(crate) async fn smart_group_report(
        &self,
        group: &GroupDef,
    ) -> Option<crate::runtime::ControlSmartGroup> {
        if group.kind != GroupKind::Smart {
            return None;
        }
        let now = Instant::now();
        let state = self.state.read().await;
        let group_prefix = format!("{}\0", group.name.to_ascii_lowercase());
        let mut latest_site_delay_by_member = HashMap::new();
        let mut site_records = 0;
        for (key, record) in &state.smart_sites {
            if !key.starts_with(&group_prefix) {
                continue;
            }
            if now.duration_since(record.recorded_at) >= SMART_SITE_TTL {
                continue;
            }
            site_records += 1;
            if !record.success {
                continue;
            }
            latest_site_delay_by_member
                .entry(record.member.to_ascii_lowercase())
                .and_modify(|latest: &mut (Instant, Option<u64>)| {
                    if record.recorded_at >= latest.0 {
                        *latest = (record.recorded_at, record.delay_ms);
                    }
                })
                .or_insert((record.recorded_at, record.delay_ms));
        }
        let snapshots = group
            .members
            .iter()
            .map(|member| {
                let health = state
                    .health
                    .get(&health_key(&group.name, member))
                    .cloned()
                    .unwrap_or_default();
                let use_score = health.decayed_use_score(now);
                let last_site_delay_ms = latest_site_delay_by_member
                    .get(&member.to_ascii_lowercase())
                    .and_then(|(_, delay_ms)| *delay_ms);
                (member.clone(), health, use_score, last_site_delay_ms)
            })
            .collect::<Vec<_>>();
        let top_use_score = snapshots
            .iter()
            .map(|(_, _, use_score, _)| *use_score)
            .max_by(f64::total_cmp)
            .unwrap_or(0.0);
        let most_used = snapshots
            .iter()
            .filter(|(_, _, use_score, _)| *use_score > 0.0)
            .max_by(|left, right| left.2.total_cmp(&right.2))
            .map(|(member, _, _, _)| member.clone());
        let members = snapshots
            .into_iter()
            .map(|(member, health, use_score, last_site_delay_ms)| {
                let usage = if !health.alive
                    && health
                        .first_data_delay_ms
                        .is_some_and(|delay| delay >= 10_000.0)
                {
                    "failed"
                } else if most_used
                    .as_ref()
                    .is_some_and(|most_used| most_used.eq_ignore_ascii_case(&member))
                {
                    "most-used"
                } else if use_score > (top_use_score * 0.5).max(5.0) {
                    "often-used"
                } else if use_score > 5.0 {
                    "sometimes"
                } else {
                    "none"
                };
                let priority_adjustment = group.smart_priority_adjustment(&member);
                crate::runtime::ControlSmartMember {
                    member,
                    priority_adjustment: round_metric(priority_adjustment),
                    score_ms: health.smart_score(priority_adjustment).map(round_metric),
                    first_data_delay_ms: health.first_data_delay_ms.map(round_metric),
                    packet_loss_percent: round_metric(health.score_loss_ratio() * 100.0),
                    application_failure_percent: round_metric(health.packet_loss_avg * 100.0),
                    tcp_retransmission_percent: health
                        .tcp_retransmission_avg
                        .map(|ratio| round_metric(ratio * 100.0)),
                    tcp_retransmission_source: health
                        .tcp_retransmission_source
                        .as_str()
                        .to_string(),
                    tcp_retransmission_samples: health.tcp_retransmission_samples,
                    tcp_retransmitted_segments: health.tcp_retransmitted_segments,
                    tcp_segments_out: health.tcp_segments_out,
                    handshake_ms: health.handshake_ms.map(round_metric),
                    last_test_ms: health.rtt_ms,
                    last_site_delay_ms,
                    use_score: round_metric(use_score),
                    alive: health.alive,
                    fail_streak: health.fail_streak,
                    usage: usage.to_string(),
                }
            })
            .collect();
        Some(crate::runtime::ControlSmartGroup {
            most_used,
            last_selected: state.smart_last_selected.get(&group.name).cloned(),
            site_records,
            members,
        })
    }

    /// Probe every configured member in a group, or one named member.
    ///
    /// Nested group members are expanded to leaf policies so a parent group
    /// "Test all" (e.g. Netflix → SG → FCLD/OIXC/…) measures the same leaves
    /// that appear on child group panels.
    pub(crate) async fn test_group(
        self: &Arc<Self>,
        group: &str,
        member: Option<&str>,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<Vec<GroupProbeResult>> {
        let group = Arc::new(
            self.table
                .find_group(group)
                .cloned()
                .with_context(|| format!("unknown group `{group}`"))?,
        );
        let testing_all = member.is_none();
        let configured = if let Some(member) = member {
            vec![
                group
                    .members
                    .iter()
                    .chain(group.default_member.iter())
                    .find(|configured| configured.eq_ignore_ascii_case(member))
                    .cloned()
                    .with_context(|| {
                        format!("`{member}` is not a member of group `{}`", group.name)
                    })?,
            ]
        } else {
            let mut members = group.members.clone();
            if let Some(default) = &group.default_member
                && !members
                    .iter()
                    .any(|member| member.eq_ignore_ascii_case(default))
            {
                members.push(default.clone());
            }
            members
        };
        let leaves = self.expand_probe_targets(configured).await;
        if leaves.is_empty() {
            bail!("group `{}` has no members", group.name);
        }

        let results = probe_leaves_pooled(self, &group, leaves, resolver, None).await?;

        if testing_all {
            self.finalize_group_test(group.as_ref()).await;
        }

        Ok(results)
    }

    /// Probe named leaves or groups with an explicit HTTP URL.
    pub(crate) async fn test_policies(
        self: &Arc<Self>,
        names: &[String],
        url: &str,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<Vec<GroupProbeResult>> {
        ensure!(!names.is_empty(), "policy_names is required");
        ensure!(
            names.len() <= 16,
            "at most 16 policies can be tested at once"
        );
        parse_http_url_ex(url).context("url must be an absolute http or https URL")?;
        let mut unique = HashSet::new();
        for name in names {
            let name = name.trim();
            ensure!(!name.is_empty(), "policy names must be non-empty");
            ensure!(
                unique.insert(name.to_ascii_lowercase()),
                "duplicate policy `{name}`"
            );
            if self.table.find_leaf(name).is_none() && self.table.find_group(name).is_none() {
                bail!("unknown policy `{name}`");
            }
        }
        use futures_util::{StreamExt, stream};

        let work = names
            .iter()
            .enumerate()
            .map(|(index, name)| (index, name.trim().to_string()))
            .collect::<Vec<_>>();
        let mut results = stream::iter(work)
            .map(|(index, name)| {
                let resolver = resolver.clone();
                async move {
                    let probed = timeout(self.table.test_timeout, async {
                        let _permit = self
                            .probe_permits
                            .acquire()
                            .await
                            .expect("group probe semaphore closed");
                        probe_policy_url(self, &name, url, resolver).await
                    })
                    .await;
                    let result = match probed {
                        Ok(Ok(latency_ms)) => GroupProbeResult {
                            member: name.clone(),
                            ok: true,
                            latency_ms: Some(latency_ms),
                            error: None,
                            udp: None,
                        },
                        Ok(Err(error)) => GroupProbeResult {
                            member: name.clone(),
                            ok: false,
                            latency_ms: None,
                            error: Some(error.to_string()),
                            udp: None,
                        },
                        Err(_) => GroupProbeResult {
                            member: name,
                            ok: false,
                            latency_ms: None,
                            error: Some("probe timeout".into()),
                            udp: None,
                        },
                    };
                    (index, result)
                }
            })
            .buffer_unordered(names.len())
            .collect::<Vec<_>>()
            .await;
        results.sort_unstable_by_key(|(index, _)| *index);
        Ok(results.into_iter().map(|(_, result)| result).collect())
    }

    /// Expand group-typed members to effective leaf probe targets.
    ///
    /// Selection groups contribute only their current member. Automatic groups
    /// contribute their whole member set and are aggregated after the probe.
    pub(crate) async fn expand_probe_targets(&self, names: Vec<String>) -> Vec<String> {
        let state = self.state.read().await;
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for name in names {
            expand_probe_target(
                self.table(),
                &state,
                &name,
                &mut out,
                &mut seen,
                &mut HashSet::new(),
                0,
            );
        }
        out
    }

    /// After a full group test, reselect automatic groups from probe health.
    ///
    /// Nested `url-test` / `fallback` / `smart` members expanded during the
    /// parent test also reselect: leaf health is fanned out during probing, and
    /// intermediate group-typed members get an aggregated health sample here.
    pub(crate) async fn finalize_group_test(&self, group: &GroupDef) {
        let mut state = self.state.write().await;
        state.last_eval.insert(group.name.clone(), Instant::now());
        drop(state);

        // Children first so every group-typed member has an effective health
        // sample before its parent performs automatic selection.
        let nested = {
            let state = self.state.read().await;
            collect_nested_groups(self.table(), &state, group)
        };
        for nested_group in nested {
            self.sync_group_member_health(&nested_group).await;
            if is_auto_group_kind(nested_group.kind) {
                self.finalize_auto_group_selection(&nested_group).await;
            }
            if is_auto_group_kind(nested_group.kind) {
                self.state
                    .write()
                    .await
                    .last_eval
                    .insert(nested_group.name.clone(), Instant::now());
            }
        }
        self.sync_group_member_health(group).await;
        self.finalize_auto_group_selection(group).await;

        // A child group test can update probe snapshots for other automatic
        // groups that share the same leaf and route (for example through
        // include-other-group). Refresh their cached winner without marking
        // their own full probe interval as completed.
        let mut shared_groups = HashSet::new();
        for member in group.members.iter().chain(group.default_member.iter()) {
            let Ok((route, _)) = self.resolve_probe_leaf(group, member) else {
                continue;
            };
            for owner in self.probe_owner_names(member, &route) {
                if !owner.eq_ignore_ascii_case(&group.name) {
                    shared_groups.insert(owner);
                }
            }
        }
        let mut shared_groups = shared_groups
            .into_iter()
            .filter_map(|name| self.table.find_group(&name).cloned())
            .filter(|shared| is_auto_group_kind(shared.kind))
            .collect::<Vec<_>>();
        shared_groups.sort_by(|left, right| {
            left.name
                .to_ascii_lowercase()
                .cmp(&right.name.to_ascii_lowercase())
                .then_with(|| left.name.cmp(&right.name))
        });
        for shared in shared_groups {
            self.sync_group_member_health(&shared).await;
            self.finalize_auto_group_selection(&shared).await;
        }

        self.mark_group_runtime_dirty();
    }

    /// Apply probe-driven selection for url-test / fallback / load-balance / smart.
    /// Returns true when the active route for the group changed.
    async fn finalize_auto_group_selection(&self, group: &GroupDef) -> bool {
        match group.kind {
            GroupKind::UrlTest => {
                let has_samples = {
                    let state = self.state.read().await;
                    group_has_probe_samples(group, &state)
                };
                if !has_samples {
                    return false;
                }

                let mut state = self.state.write().await;
                Self::reapply_completed_probe_batch(group, &mut state);
                drop(state);

                if let Some(winner) = self.url_test_dial_order(group).await.first().cloned() {
                    self.set_url_test_winner(&group.name, &winner).await
                } else {
                    false
                }
            }
            GroupKind::Fallback => self.finalize_fallback_probe_health(group).await,
            GroupKind::LoadBalance => {
                let mut state = self.state.write().await;
                if group_has_probe_samples(group, &state) {
                    Self::reapply_completed_probe_batch(group, &mut state);
                }
                false
            }
            GroupKind::Smart => {
                if let Some(winner) = {
                    let state = self.state.read().await;
                    probe_based_winner(group, &state)
                } {
                    let _ = self.set_smart_last_selected(&group.name, &winner).await;
                }
                // Smart chooses per connection and keeps per-site memory; its
                // displayed last-selected member is not a deterministic active
                // route. A probe changing only that display value must not
                // invalidate sessions or kill established streams.
                false
            }
            _ => false,
        }
    }

    fn reapply_completed_probe_batch(group: &GroupDef, state: &mut GroupRuntimeState) {
        let checked_at = Instant::now();
        for member in group.members.iter().chain(group.default_member.iter()) {
            let key = health_key(&group.name, member);
            let Some(snapshot) = state
                .health
                .get(&key)
                .and_then(|health| health.last_probe.clone())
            else {
                continue;
            };
            let health = state.health.entry(key).or_default();
            health.alive = snapshot.ok;
            health.checked_at = Some(checked_at);
            if snapshot.ok {
                health.fail_streak = 0;
                health.rtt_ms = snapshot.latency_ms;
            } else {
                health.fail_streak = health.fail_streak.max(1);
            }
        }
    }

    /// Reapply the completed probe batch after concurrent live dials have had
    /// a chance to update health. The explicit batch is authoritative at its
    /// completion point; later dials may still recover a member normally.
    async fn finalize_fallback_probe_health(&self, group: &GroupDef) -> bool {
        let mut state = self.state.write().await;
        let selected = |state: &GroupRuntimeState| {
            group
                .members
                .iter()
                .find(|member| group_member_is_available(group, state, member))
                .cloned()
                .or_else(|| group.members.first().cloned())
                .or_else(|| group.default_member.clone())
        };
        let previous = selected(&state);
        let override_active = state.selected.contains_key(&group.name);
        Self::reapply_completed_probe_batch(group, &mut state);

        let current = selected(&state);
        let active_changed = !override_active && previous != current;
        drop(state);
        if active_changed {
            self.bump_policy_generation(&group.name);
        }
        active_changed
    }

    /// Synthesize health for group-typed members from each nested group's
    /// effective test result after its leaves have been probed.
    async fn sync_group_member_health(&self, group: &GroupDef) {
        let state = self.state.read().await;
        let updates = group
            .members
            .iter()
            .chain(group.default_member.iter())
            .filter_map(|member| {
                let nested = self.table.find_group(member)?;
                effective_group_probe_health(nested, &state).map(|health| (member.clone(), health))
            })
            .collect::<Vec<_>>();
        drop(state);

        for (member, health) in updates {
            if health.alive {
                self.mark_alive(&group.name, &member, health.rtt_ms).await;
            } else {
                self.mark_dead(&group.name, &member).await;
            }
            let mut state = self.state.write().await;
            let member_health = state
                .health
                .entry(health_key(&group.name, &member))
                .or_default();
            member_health.last_probe = health.last_probe;
            member_health.last_udp_probe = health.last_udp_probe;
            if let Some(checked_at) = health.checked_at {
                member_health.checked_at = Some(checked_at);
            }
        }
    }

    async fn set_url_test_winner(&self, group: &str, winner: &str) -> bool {
        let mut state = self.state.write().await;
        let changed = state
            .url_test_winner
            .get(group)
            .is_none_or(|current| current != winner);
        if changed {
            state
                .url_test_winner
                .insert(group.to_string(), winner.to_string());
        }
        drop(state);
        if changed {
            self.bump_policy_generation(group);
            self.mark_group_runtime_dirty();
        }
        changed
    }

    async fn set_smart_last_selected(&self, group: &str, member: &str) -> bool {
        let mut state = self.state.write().await;
        let changed = state
            .smart_last_selected
            .get(group)
            .is_none_or(|current| current != member);
        if changed {
            state
                .smart_last_selected
                .insert(group.to_string(), member.to_string());
        }
        drop(state);
        if changed {
            self.mark_group_runtime_dirty();
        }
        changed
    }

    /// Dial `policy` toward `target_host:target_port`, resolving groups as needed.
    pub async fn dial(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
    ) -> Result<AnyStream> {
        self.dial_with_resolution(
            policy,
            target_host,
            target_port,
            ResolvedAddresses::Unresolved,
            None,
            None,
        )
        .await
    }

    /// Like [`Self::dial`], with an authoritative destination resolution from
    /// encrypted-DNS endpoint bootstrap. `None` means resolution was attempted
    /// and returned no address; use [`Self::dial`] for an unresolved hostname.
    pub async fn dial_with_ip(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
        resolved_ip: Option<std::net::IpAddr>,
    ) -> Result<AnyStream> {
        self.dial_with_resolution(
            policy,
            target_host,
            target_port,
            ResolvedAddresses::resolved(resolved_ip),
            None,
            None,
        )
        .await
    }

    pub(crate) async fn dial_temporary_leaf(
        self: &Arc<Self>,
        leaf: &LeafPolicy,
        target_host: &str,
        target_port: u16,
        resolved_addresses: ResolvedAddresses,
        probe_resolver: Option<Arc<DnsResolver>>,
    ) -> Result<AnyStream> {
        let started = Instant::now();
        let result = with_dial_deadline(
            self.dial_opts.timeout,
            "<script-descriptor>",
            target_host,
            target_port,
            self.dial_leaf_impl(
                "<script-descriptor>",
                leaf,
                target_host,
                target_port,
                Vec::new(),
                DialContext {
                    target_addresses: resolved_addresses,
                    probe_resolver,
                    proxy_target: None,
                    group_underlying: None,
                },
            ),
        )
        .await;
        self.metrics.observe_outbound_connect(started.elapsed());
        result
    }

    pub(crate) async fn dial_with_resolution(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
        resolved_addresses: ResolvedAddresses,
        probe_resolver: Option<Arc<DnsResolver>>,
        proxy_target: Option<IpAddr>,
    ) -> Result<AnyStream> {
        let started = Instant::now();
        let result = with_dial_deadline(
            self.dial_opts.timeout,
            policy,
            target_host,
            target_port,
            self.dial_inner(
                policy,
                target_host,
                target_port,
                Vec::new(),
                DialContext {
                    target_addresses: resolved_addresses,
                    probe_resolver,
                    proxy_target,
                    group_underlying: None,
                },
            ),
        )
        .await;
        self.metrics.observe_outbound_connect(started.elapsed());
        result
    }

    /// Dial for an explicit absolute-form HTTP request. An HTTP proxy leaf can
    /// return its raw proxy connection when `always-use-connect` is disabled;
    /// all other leaves retain normal tunnel semantics.
    #[cfg(test)]
    pub(crate) async fn dial_http(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
    ) -> Result<HttpDial> {
        self.dial_http_with_resolution(
            policy,
            target_host,
            target_port,
            ResolvedAddresses::Unresolved,
            None,
            None,
        )
        .await
    }

    pub(crate) async fn dial_http_with_resolution(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
        resolved_addresses: ResolvedAddresses,
        probe_resolver: Option<Arc<DnsResolver>>,
        proxy_target: Option<IpAddr>,
    ) -> Result<HttpDial> {
        let started = Instant::now();
        let result = with_dial_deadline(
            self.dial_opts.timeout,
            policy,
            target_host,
            target_port,
            self.dial_http_inner(
                policy,
                target_host,
                target_port,
                Vec::new(),
                DialContext {
                    target_addresses: resolved_addresses,
                    probe_resolver,
                    proxy_target,
                    group_underlying: None,
                },
            ),
        )
        .await;
        self.metrics.observe_outbound_connect(started.elapsed());
        result
    }

    fn dial_http_inner<'a>(
        self: &'a Arc<Self>,
        policy: &'a str,
        target_host: &'a str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> HttpDialFuture<'a> {
        Box::pin(async move {
            self.dial_http_inner_impl(policy, target_host, target_port, chain, dial_context)
                .await
        })
    }

    fn concrete_member_with_underlying(
        &self,
        member: &str,
        underlying: Option<&str>,
    ) -> Option<(String, LeafPolicy)> {
        let underlying = underlying?;
        let canonical = canonical_policy_name(&self.table, member)?.to_string();
        let mut leaf = self.table.find_leaf(member)?.clone();
        if matches!(leaf.outbound, Outbound::Direct | Outbound::Reject(_)) {
            return None;
        }
        leaf.underlying = Some(underlying.to_string());
        Some((canonical, leaf))
    }

    fn warn_empty_group_substitute(&self, group: &GroupDef) {
        let should_warn = self
            .empty_group_warnings
            .lock()
            .map(|mut warned| warned.insert(policy_identity_key(&group.name)))
            .unwrap_or(true);
        if should_warn {
            warn!(
                group = %group.name,
                policy = EMPTY_GROUP_SUBSTITUTE,
                "policy group has no usable members; substituting DIRECT"
            );
        }
    }

    fn warn_cyclic_group_substitute(&self, cycle: &[String]) {
        let identity = cycle
            .first()
            .map_or_else(|| "unknown".into(), |group| policy_identity_key(group));
        let should_warn = self
            .cyclic_group_warnings
            .lock()
            .map(|mut warned| warned.insert(identity))
            .unwrap_or(true);
        if should_warn {
            warn!(
                cycle = %cycle.join(" -> "),
                policy = CYCLIC_GROUP_SUBSTITUTE,
                "policy group reference cycle detected; substituting REJECT"
            );
        }
    }

    fn cyclic_group_reject_leaf(&self) -> Result<LeafPolicy> {
        self.table
            .find_leaf("REJECT")
            .cloned()
            .context("built-in REJECT policy is unavailable")
    }

    async fn dial_http_group_member(
        self: &Arc<Self>,
        member: &str,
        underlying: Option<&str>,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
        mut dial_context: DialContext,
    ) -> Result<HttpDial> {
        let effective_underlying = dial_context
            .group_underlying
            .clone()
            .or_else(|| underlying.map(str::to_string));
        if let Some((leaf_name, leaf)) =
            self.concrete_member_with_underlying(member, effective_underlying.as_deref())
        {
            return self
                .dial_http_leaf(
                    &leaf_name,
                    &leaf,
                    target_host,
                    target_port,
                    chain,
                    dial_context,
                )
                .await;
        }
        dial_context.group_underlying = effective_underlying;
        self.dial_http_inner(member, target_host, target_port, chain, dial_context)
            .await
    }

    async fn dial_http_inner_impl(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
        mut chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<HttpDial> {
        if chain.len() >= usize::from(MAX_POLICY_CHAIN_HOPS) {
            bail!("policy group nesting too deep at `{policy}`");
        }
        if let Some(cycle_start) = chain
            .iter()
            .position(|visited| visited.eq_ignore_ascii_case(policy))
        {
            let mut cycle = chain[cycle_start..].to_vec();
            cycle.push(policy.to_string());
            if cycle
                .iter()
                .any(|candidate| self.table.find_group(candidate).is_some())
            {
                self.warn_cyclic_group_substitute(&cycle);
                chain.push(CYCLIC_GROUP_SUBSTITUTE.into());
                let reject = self.cyclic_group_reject_leaf()?;
                let stream = self
                    .dial_leaf(
                        CYCLIC_GROUP_SUBSTITUTE,
                        &reject,
                        target_host,
                        target_port,
                        chain,
                        dial_context,
                    )
                    .await?;
                return Ok(HttpDial {
                    stream,
                    forward: None,
                });
            }
            bail!("policy chain cycle: {}", cycle.join(" -> "));
        }
        chain.push(policy.to_string());

        if let Some(leaf) = self.table.find_leaf(policy).cloned() {
            return self
                .dial_http_leaf(policy, &leaf, target_host, target_port, chain, dial_context)
                .await;
        }

        let group = self
            .table
            .find_group(policy)
            .with_context(|| format!("http: unknown policy `{policy}`"))?;
        if group.members.is_empty() && group.default_member.is_none() {
            return self
                .dial_http_empty_group_substitute(
                    group,
                    target_host,
                    target_port,
                    chain,
                    dial_context,
                )
                .await;
        }
        if let Some(member) = self.manual_override(group).await {
            debug!(group = %group.name, %member, "automatic group manual override");
            return self
                .dial_http_group_member(
                    &member,
                    group.underlying.as_deref(),
                    target_host,
                    target_port,
                    chain,
                    dial_context,
                )
                .await
                .with_context(|| {
                    format!("policy group `{}` manual override `{member}`", group.name)
                });
        }
        match group.kind {
            GroupKind::Select | GroupKind::Other | GroupKind::Subnet => {
                let member = self.pick_select_or_heuristic(group).await?;
                self.dial_http_group_member(
                    &member,
                    group.underlying.as_deref(),
                    target_host,
                    target_port,
                    chain,
                    dial_context,
                )
                .await
                .with_context(|| {
                    format!(
                        "selection group `{}` selected member `{member}`",
                        group.name
                    )
                })
            }
            GroupKind::Smart => {
                self.prepare_group_probes(group, dial_context.probe_resolver.clone())
                    .await;
                self.dial_http_smart(group, target_host, target_port, chain, dial_context)
                    .await
            }
            GroupKind::UrlTest | GroupKind::Fallback | GroupKind::LoadBalance => {
                let resolved = self
                    .resolve_udp_leaf_with_resolver(
                        policy,
                        target_host,
                        dial_context.probe_resolver.clone(),
                    )
                    .await?;
                self.dial_http_leaf(
                    &resolved.leaf_name,
                    &resolved.leaf,
                    target_host,
                    target_port,
                    chain,
                    dial_context,
                )
                .await
            }
        }
    }

    async fn dial_http_empty_group_substitute(
        self: &Arc<Self>,
        group: &GroupDef,
        target_host: &str,
        target_port: u16,
        mut chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<HttpDial> {
        self.warn_empty_group_substitute(group);
        chain.push(EMPTY_GROUP_SUBSTITUTE.to_string());
        let direct = self
            .table
            .find_leaf("DIRECT")
            .context("built-in DIRECT policy is unavailable")?
            .clone();
        let stream = self
            .dial_leaf(
                EMPTY_GROUP_SUBSTITUTE,
                &direct,
                target_host,
                target_port,
                chain,
                dial_context,
            )
            .await?;
        Ok(HttpDial {
            stream,
            forward: None,
        })
    }

    async fn dial_http_leaf(
        self: &Arc<Self>,
        leaf_name: &str,
        leaf: &LeafPolicy,
        target_host: &str,
        target_port: u16,
        mut chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<HttpDial> {
        let leaf_dial_opts = leaf.physical_dial_options(self.dial_options());
        if !chain
            .last()
            .is_some_and(|policy| policy.eq_ignore_ascii_case(leaf_name))
        {
            if chain
                .iter()
                .any(|policy| policy.eq_ignore_ascii_case(leaf_name))
            {
                chain.push(leaf_name.to_string());
                bail!("policy chain cycle: {}", chain.join(" -> "));
            }
            chain.push(leaf_name.to_string());
        }
        if let Outbound::Http {
            server,
            port,
            username,
            password,
            always_use_connect: false,
            headers,
            ..
        } = &leaf.outbound
        {
            let headers = proxy_headers::parse_and_expand(headers.as_deref())?;
            let (transport, route_chain) = if let Some(underlying) = &leaf.underlying {
                let transport = self
                    .dial_inner(
                        underlying,
                        server,
                        *port,
                        chain.clone(),
                        DialContext::unresolved(dial_context.probe_resolver.clone()),
                    )
                    .await
                    .with_context(|| {
                        format!("underlying-proxy `{underlying}` to {server}:{port}")
                    })?;
                let route_chain = transport
                    .outbound_route()
                    .map(|route| route.policy_chain.clone())
                    .unwrap_or_else(|| chain.clone());
                (Some(transport), route_chain)
            } else {
                (None, chain.clone())
            };
            let stream = finish_outbound_route(
                outbound::dial_http_forward(&leaf.outbound, transport, leaf_dial_opts).await,
                leaf_name,
                route_chain,
            )?;
            return Ok(HttpDial {
                stream,
                forward: Some(HttpForwardMetadata {
                    username: username.clone(),
                    password: password.clone(),
                    headers,
                    proxy_target: dial_context.proxy_target,
                }),
            });
        }

        let stream = self
            .dial_leaf(
                leaf_name,
                leaf,
                target_host,
                target_port,
                chain,
                dial_context,
            )
            .await?;
        Ok(HttpDial {
            stream,
            forward: None,
        })
    }

    /// Continue a dial from a datagram/stream mixed policy chain while
    /// preserving cycle detection and the shared depth bound.
    pub(crate) async fn dial_chained(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
        probe_resolver: Option<Arc<DnsResolver>>,
    ) -> Result<AnyStream> {
        self.dial_inner(
            policy,
            target_host,
            target_port,
            chain,
            DialContext::unresolved(probe_resolver),
        )
        .await
    }

    /// Resolve a policy group to the concrete leaf a datagram session should
    /// use. Returning the leaf name lets callers replace an existing session
    /// when a manual selection or health-based winner changes.
    #[cfg(test)]
    pub(crate) async fn resolve_udp_leaf(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
    ) -> Result<ResolvedUdpLeaf> {
        self.resolve_udp_leaf_with_resolver(policy, target_host, None)
            .await
    }

    #[cfg(test)]
    pub(crate) async fn resolve_datagram_leaf(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
    ) -> Result<ResolvedUdpLeaf> {
        self.resolve_datagram_leaf_with_resolver(policy, target_host, None)
            .await
    }

    pub(crate) async fn resolve_udp_leaf_with_resolver(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<ResolvedUdpLeaf> {
        self.resolve_udp_leaf_inner(policy, target_host, Vec::new(), resolver, None)
            .await
    }

    /// Resolve the configured policy and enforce Surge's global fallback for
    /// a concrete leaf that cannot relay UDP.
    pub(crate) async fn resolve_datagram_leaf_with_resolver(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<ResolvedUdpLeaf> {
        let resolved = self
            .resolve_udp_leaf_with_resolver(policy, target_host, resolver)
            .await?;
        self.enforce_udp_capability(policy, resolved)
    }

    /// Re-resolve an existing UDP route without mutating load-balance or Smart
    /// selection state. Existing choices stay sticky while they remain usable.
    pub(crate) async fn revalidate_udp_leaf(
        &self,
        policy: &str,
        target_host: &str,
        previous: &[UdpGroupChoice],
    ) -> Result<ResolvedUdpLeaf> {
        let state = self.state.read().await;
        let mut current = policy.to_string();
        let mut visited = Vec::new();
        let mut group_choices = Vec::new();
        let mut smart_group = None;
        let mut underlying_override = None;

        loop {
            if visited.len() >= usize::from(MAX_POLICY_CHAIN_HOPS) {
                bail!("policy group nesting too deep at `{current}`");
            }
            if let Some(cycle_start) = visited
                .iter()
                .position(|candidate: &String| candidate.eq_ignore_ascii_case(&current))
            {
                let mut cycle = visited[cycle_start..].to_vec();
                cycle.push(current);
                if cycle
                    .iter()
                    .any(|candidate| self.table.find_group(candidate).is_some())
                {
                    self.warn_cyclic_group_substitute(&cycle);
                    return Ok(ResolvedUdpLeaf {
                        leaf_name: CYCLIC_GROUP_SUBSTITUTE.into(),
                        leaf: self.cyclic_group_reject_leaf()?,
                        smart_group,
                        group_choices,
                    });
                }
                bail!("policy chain cycle: {}", cycle.join(" -> "));
            }

            if let Some(leaf) = self.table.find_leaf(&current) {
                let leaf_name = canonical_policy_name(&self.table, &current)
                    .unwrap_or(&current)
                    .to_string();
                let mut leaf = leaf.clone();
                if !matches!(leaf.outbound, Outbound::Direct | Outbound::Reject(_))
                    && let Some(underlying) = underlying_override
                {
                    leaf.underlying = Some(underlying);
                }
                return Ok(ResolvedUdpLeaf {
                    leaf_name,
                    leaf,
                    smart_group,
                    group_choices,
                });
            }

            let group = self
                .table
                .find_group(&current)
                .with_context(|| format!("udp: unknown policy `{current}`"))?;
            if group.members.is_empty() && group.default_member.is_none() {
                self.warn_empty_group_substitute(group);
                let direct = self
                    .table
                    .find_leaf("DIRECT")
                    .context("built-in DIRECT policy is unavailable")?;
                return Ok(ResolvedUdpLeaf {
                    leaf_name: EMPTY_GROUP_SUBSTITUTE.into(),
                    leaf: direct.clone(),
                    smart_group,
                    group_choices,
                });
            }
            visited.push(group.name.clone());
            let manual =
                group.kind.supports_manual_selection() && state.selected.contains_key(&group.name);
            let preferred = previous
                .iter()
                .find(|choice| choice.group.eq_ignore_ascii_case(&group.name))
                .filter(|choice| !choice.manual)
                .map(|choice| choice.member.as_str());
            let member = self.preview_udp_group_member(group, target_host, &state, preferred)?;
            if group.kind == GroupKind::Smart {
                smart_group = Some(group.name.clone());
            }
            group_choices.push(UdpGroupChoice {
                group: group.name.clone(),
                member: member.clone(),
                manual,
            });
            if underlying_override.is_none() {
                underlying_override.clone_from(&group.underlying);
            }
            current = member;
        }
    }

    /// Revalidate a sticky UDP group choice and apply the same unsupported
    /// policy behavior used during initial session establishment.
    pub(crate) async fn revalidate_datagram_leaf(
        &self,
        policy: &str,
        target_host: &str,
        previous: &[UdpGroupChoice],
    ) -> Result<ResolvedUdpLeaf> {
        let resolved = self
            .revalidate_udp_leaf(policy, target_host, previous)
            .await?;
        self.enforce_udp_capability(policy, resolved)
    }

    fn enforce_udp_capability(
        &self,
        policy: &str,
        mut resolved: ResolvedUdpLeaf,
    ) -> Result<ResolvedUdpLeaf> {
        if resolved.leaf.outbound.is_reject() || resolved.leaf.outbound.udp_capable() {
            return Ok(resolved);
        }

        let selected_policy = resolved.leaf_name.clone();
        match self.udp_policy_not_supported_behaviour {
            UdpPolicyNotSupportedBehaviour::Direct => {
                let direct = self
                    .table
                    .find_leaf("DIRECT")
                    .context("built-in DIRECT policy is unavailable")?;
                warn!(
                    root_policy = %policy,
                    %selected_policy,
                    behaviour = %self.udp_policy_not_supported_behaviour,
                    "selected policy does not support UDP; falling back to DIRECT"
                );
                resolved.leaf_name = "DIRECT".into();
                resolved.leaf = direct.clone();
                // The selected smart member did not carry the resulting
                // traffic, so direct fallback must not affect its telemetry.
                resolved.smart_group = None;
                Ok(resolved)
            }
            UdpPolicyNotSupportedBehaviour::Reject => bail!(
                "UDP policy `{policy}` resolved to `{selected_policy}`, which does not support UDP (udp-policy-not-supported-behaviour=REJECT)"
            ),
        }
    }

    fn preview_udp_group_member(
        &self,
        group: &GroupDef,
        target_host: &str,
        state: &GroupRuntimeState,
        preferred: Option<&str>,
    ) -> Result<String> {
        if group.kind.supports_manual_override()
            && let Some(selected) = state.selected.get(&group.name)
        {
            return Ok(selected.clone());
        }

        if let Some(preferred) = preferred {
            match group.kind {
                GroupKind::LoadBalance => {
                    let alive = group
                        .members
                        .iter()
                        .filter(|member| {
                            state
                                .health
                                .get(&health_key(&group.name, member))
                                .is_none_or(|health| health.alive)
                        })
                        .collect::<Vec<_>>();
                    let pool = if alive.is_empty() {
                        group.members.iter().collect::<Vec<_>>()
                    } else {
                        alive
                    };
                    if pool
                        .iter()
                        .any(|member| member.eq_ignore_ascii_case(preferred))
                    {
                        return Ok(preferred.to_string());
                    }
                }
                GroupKind::Smart => {
                    let configured = group
                        .members
                        .iter()
                        .find(|member| member.eq_ignore_ascii_case(preferred));
                    if let Some(member) = configured
                        && state
                            .health
                            .get(&health_key(&group.name, member))
                            .is_none_or(|health| !health.in_cooldown())
                    {
                        return Ok((*member).clone());
                    }
                }
                _ => {}
            }
        }

        self.preview_group_member(group, target_host, "UDP", state)
            .map(|(member, _)| member)
    }

    fn resolve_udp_leaf_inner<'a>(
        self: &'a Arc<Self>,
        policy: &'a str,
        target_host: &'a str,
        mut visited: Vec<String>,
        resolver: Option<Arc<DnsResolver>>,
        underlying_override: Option<String>,
    ) -> UdpLeafFuture<'a> {
        Box::pin(async move {
            if visited.len() >= usize::from(MAX_POLICY_CHAIN_HOPS) {
                bail!("policy group nesting too deep at `{policy}`");
            }
            if let Some(cycle_start) = visited
                .iter()
                .position(|candidate| candidate.eq_ignore_ascii_case(policy))
            {
                let mut cycle = visited[cycle_start..].to_vec();
                cycle.push(policy.to_string());
                self.warn_cyclic_group_substitute(&cycle);
                return Ok(ResolvedUdpLeaf {
                    leaf_name: CYCLIC_GROUP_SUBSTITUTE.into(),
                    leaf: self.cyclic_group_reject_leaf()?,
                    smart_group: None,
                    group_choices: Vec::new(),
                });
            }
            if let Some(leaf) = self.table.find_leaf(policy) {
                let leaf_name = canonical_policy_name(&self.table, policy)
                    .unwrap_or(policy)
                    .to_string();
                let mut leaf = leaf.clone();
                if !matches!(leaf.outbound, Outbound::Direct | Outbound::Reject(_))
                    && let Some(underlying) = underlying_override
                {
                    leaf.underlying = Some(underlying);
                }
                return Ok(ResolvedUdpLeaf {
                    leaf_name,
                    leaf,
                    smart_group: None,
                    group_choices: Vec::new(),
                });
            }
            let group = self
                .table
                .find_group(policy)
                .with_context(|| format!("udp: unknown policy `{policy}`"))?;
            if group.members.is_empty() && group.default_member.is_none() {
                self.warn_empty_group_substitute(group);
                let direct = self
                    .table
                    .find_leaf("DIRECT")
                    .context("built-in DIRECT policy is unavailable")?;
                return Ok(ResolvedUdpLeaf {
                    leaf_name: EMPTY_GROUP_SUBSTITUTE.into(),
                    leaf: direct.clone(),
                    smart_group: None,
                    group_choices: Vec::new(),
                });
            }
            visited.push(group.name.clone());

            let manual_member = if group.kind.supports_manual_selection() {
                self.state.read().await.selected.get(&group.name).cloned()
            } else {
                None
            };
            let manual = manual_member.is_some();
            let member = if let Some(member) = manual_member {
                member
            } else {
                match group.kind {
                    GroupKind::Select | GroupKind::Other | GroupKind::Subnet => {
                        self.pick_select_or_heuristic(group).await?
                    }
                    GroupKind::Fallback => self
                        .prepare_fallback_order(group, resolver.clone())
                        .await
                        .into_iter()
                        .next()
                        .with_context(|| {
                            format!("fallback group `{}` has no members", group.name)
                        })?,
                    GroupKind::UrlTest => {
                        self.prepare_group_probes(group, resolver.clone()).await;
                        self.url_test_dial_order(group)
                            .await
                            .into_iter()
                            .next()
                            .with_context(|| {
                                format!("url-test group `{}` has no members", group.name)
                            })?
                    }
                    GroupKind::LoadBalance => {
                        self.prepare_group_probes(group, resolver.clone()).await;
                        self.pick_load_balance(group, target_host).await?
                    }
                    GroupKind::Smart => {
                        self.prepare_group_probes(group, resolver.clone()).await;
                        self.smart_dial_order(group, target_host, "UDP")
                            .await
                            .into_iter()
                            .next()
                            .with_context(|| {
                                format!("smart group `{}` has no members", group.name)
                            })?
                    }
                }
            };

            let underlying_override = underlying_override.or_else(|| group.underlying.clone());
            let mut resolved = self
                .resolve_udp_leaf_inner(
                    &member,
                    target_host,
                    visited,
                    resolver,
                    underlying_override,
                )
                .await
                .with_context(|| format!("udp group `{}` member `{member}`", group.name))?;
            resolved.group_choices.insert(
                0,
                UdpGroupChoice {
                    group: group.name.clone(),
                    member,
                    manual,
                },
            );
            if group.kind == GroupKind::Smart {
                resolved.smart_group = Some(group.name.clone());
            }
            Ok(resolved)
        })
    }

    fn dial_leaf<'a>(
        self: &'a Arc<Self>,
        policy: &'a str,
        leaf: &'a crate::runtime::policy::LeafPolicy,
        target_host: &'a str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<AnyStream>> + Send + 'a>> {
        Box::pin(self.dial_leaf_impl(policy, leaf, target_host, target_port, chain, dial_context))
    }

    async fn dial_leaf_impl(
        self: &Arc<Self>,
        policy: &str,
        leaf: &crate::runtime::policy::LeafPolicy,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<AnyStream> {
        let leaf_dial_opts = leaf.physical_dial_options(self.dial_options());
        let proxy_target = (!matches!(leaf.outbound, Outbound::Direct | Outbound::Reject(_)))
            .then(|| dial_context.proxy_target.map(|address| address.to_string()))
            .flatten();
        let target_host = proxy_target.as_deref().unwrap_or(target_host);
        if let Some(underlying) = &leaf.underlying {
            let server = match &leaf.outbound {
                outbound::Outbound::Hysteria2 { server, .. }
                | outbound::Outbound::Tuic { server, .. }
                | outbound::Outbound::H2Connect {
                    server, h3: true, ..
                }
                | outbound::Outbound::Masque { server, .. } => Some(server.as_str()),
                _ => None,
            };
            if let Some(server) = server {
                debug!(
                    %underlying,
                    proxy = %server,
                    "dial QUIC via datagram underlying-proxy"
                );
                let datagram = crate::runtime::udp_relay::open_policy_datagram(
                    self,
                    underlying,
                    server,
                    chain.clone(),
                    crate::runtime::limits::DEFAULT_UDP_SESSION_IDLE_TIMEOUT,
                    leaf_dial_opts,
                    dial_context.probe_resolver.clone(),
                )
                .await
                .with_context(|| format!("datagram underlying-proxy `{underlying}` to {server}"))?;
                let reuse_scope = self.reusable_transport_scope(policy, Some(underlying.as_str()));
                return finish_outbound_route(
                    outbound::dial_with_datagram(
                        &leaf.outbound,
                        datagram,
                        target_host,
                        target_port,
                        leaf_dial_opts,
                        &reuse_scope,
                    )
                    .await,
                    policy,
                    chain,
                );
            }
        }
        if let Outbound::Ssh(config) = &leaf.outbound {
            let underlying = leaf.underlying.clone();
            let shadow_tls = leaf.shadow_tls.clone();
            let transport_scope = format!(
                "{}:shadow={}",
                self.reusable_transport_scope(policy, underlying.as_deref()),
                shadow_tls
                    .as_ref()
                    .map_or(0, |config| config.version().as_u8())
            );
            let route_chain = chain.clone();
            return finish_outbound_route(
                crate::runtime::outbound::ssh::dial_ssh_reused(
                    transport_scope,
                    config,
                    target_host,
                    target_port,
                    leaf_dial_opts.timeout,
                    || async {
                        let transport = if let Some(underlying) = underlying.as_deref() {
                            self.dial_inner(
                                underlying,
                                &config.server,
                                config.port,
                                chain.clone(),
                                DialContext::unresolved(dial_context.probe_resolver.clone()),
                            )
                            .await
                            .with_context(|| {
                                format!(
                                    "underlying-proxy `{underlying}` to {}:{}",
                                    config.server, config.port
                                )
                            })?
                        } else {
                            AnyStream::new(
                                crate::runtime::outbound::tcp_connect(
                                    &config.server,
                                    config.port,
                                    leaf_dial_opts,
                                )
                                .await
                                .with_context(|| {
                                    format!("SSH connect {}:{}", config.server, config.port)
                                })?,
                            )
                        };
                        if let Some(shadow) = shadow_tls.as_ref() {
                            crate::runtime::outbound::shadow_tls::wrap(
                                transport,
                                &config.server,
                                shadow,
                                leaf_dial_opts.timeout,
                            )
                            .await
                            .context("SSH over ShadowTLS")
                        } else {
                            Ok(transport)
                        }
                    },
                )
                .await,
                policy,
                route_chain,
            );
        }
        if let Outbound::WireGuard(config) = &leaf.outbound {
            let underlying = leaf
                .underlying
                .as_deref()
                .filter(|policy| !policy.eq_ignore_ascii_case("DIRECT"))
                .map(str::to_string);
            let scope = self.reusable_transport_scope(policy, underlying.as_deref());
            let route_chain = chain.clone();
            let config = Arc::clone(config);
            let session = crate::runtime::outbound::wireguard::session_reused(
                scope,
                Arc::clone(&config),
                leaf_dial_opts.ecn,
                || async {
                    if let Some(underlying) = underlying.as_deref() {
                        let mut transports = Vec::with_capacity(config.peers().len());
                        for peer in config.peers() {
                            let datagram = crate::runtime::udp_relay::open_policy_datagram(
                                self,
                                underlying,
                                peer.endpoint_host(),
                                chain.clone(),
                                crate::runtime::limits::DEFAULT_UDP_SESSION_IDLE_TIMEOUT,
                                leaf_dial_opts,
                                dial_context.probe_resolver.clone(),
                            )
                            .await
                            .with_context(|| {
                                format!(
                                    "WireGuard underlying-proxy `{underlying}` to {}:{}",
                                    peer.endpoint_host(),
                                    peer.endpoint_port()
                                )
                            })?;
                            transports.push(
                                crate::runtime::outbound::wireguard::PeerTransport::Policy(
                                    datagram,
                                ),
                            );
                        }
                        Ok(transports)
                    } else {
                        crate::runtime::outbound::wireguard::prepare_direct_transports(
                            &config,
                            dial_context.probe_resolver.clone(),
                        )
                        .await
                    }
                },
            )
            .await;
            let result = match session {
                Ok(session) => {
                    session
                        .connect(target_host, target_port, leaf_dial_opts.timeout)
                        .await
                }
                Err(error) => Err(error),
            };
            return finish_outbound_route(result, policy, route_chain);
        }
        if let Outbound::Tailscale(config) = &leaf.outbound {
            if leaf.shadow_tls.is_some() {
                bail!("Tailscale policy `{policy}` cannot use ShadowTLS");
            }
            let underlying = leaf
                .underlying
                .as_deref()
                .filter(|underlying| !underlying.eq_ignore_ascii_case("DIRECT"))
                .map(str::to_string);
            let scope = self.reusable_transport_scope(policy, underlying.as_deref());
            let underlying_dial = underlying.map(|underlying| {
                let engine = Arc::downgrade(self);
                let chain = chain.clone();
                let probe_resolver = dial_context.probe_resolver.clone();
                Arc::new(move |host: String, port: u16| {
                    let engine = engine.clone();
                    let underlying = underlying.clone();
                    let chain = chain.clone();
                    let probe_resolver = probe_resolver.clone();
                    Box::pin(async move {
                        let engine = engine
                            .upgrade()
                            .context("Tailscale policy engine stopped")?;
                        engine
                            .dial_chained(&underlying, &host, port, chain, probe_resolver)
                            .await
                    })
                        as std::pin::Pin<
                            Box<
                                dyn std::future::Future<Output = Result<AnyStream>>
                                    + Send
                                    + 'static,
                            >,
                        >
                }) as crate::runtime::outbound::tailscale::UnderlyingDial
            });
            let route_chain = chain.clone();
            return finish_outbound_route(
                crate::runtime::outbound::tailscale::dial_reused(
                    scope,
                    Arc::clone(config),
                    &self.directories,
                    target_host,
                    target_port,
                    leaf_dial_opts,
                    underlying_dial,
                    self.tailscale_route_sink(policy, config),
                    self.tailscale_control_dial(policy),
                )
                .await,
                policy,
                route_chain,
            );
        }
        if let Outbound::External(config) = &leaf.outbound {
            if leaf.underlying.is_some() {
                bail!("external policy `{policy}` cannot use underlying-proxy");
            }
            if leaf.shadow_tls.is_some() {
                bail!("external policy `{policy}` cannot use ShadowTLS");
            }
            let route_chain = chain.clone();
            return finish_outbound_route(
                crate::runtime::outbound::external::dial_reused(
                    format!("{:p}:{policy}", Arc::as_ptr(self)),
                    Arc::clone(config),
                    &self.directories,
                    target_host,
                    target_port,
                    leaf_dial_opts.timeout,
                )
                .await,
                policy,
                route_chain,
            );
        }
        if let Outbound::AnyTls {
            server,
            port,
            password,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            reuse: true,
        } = &leaf.outbound
            && (leaf.underlying.is_some() || leaf.shadow_tls.is_some())
        {
            let underlying = leaf.underlying.clone();
            let shadow_tls = leaf.shadow_tls.clone();
            let transport_scope = format!(
                "{}:shadow={}",
                self.reusable_transport_scope(policy, underlying.as_deref()),
                shadow_tls
                    .as_ref()
                    .map_or(0, |config| config.version().as_u8())
            );
            let route_chain = chain.clone();
            return finish_outbound_route(
                crate::runtime::outbound::anytls::dial_anytls_over_reused(
                    transport_scope,
                    server,
                    *port,
                    password,
                    sni.as_deref(),
                    *skip_cert_verify,
                    *server_cert_fingerprint_sha256,
                    alpn,
                    server_cert_verify_name.as_deref(),
                    client_identity.as_deref(),
                    target_host,
                    target_port,
                    || async {
                        let transport = if let Some(underlying) = underlying.as_deref() {
                            self.dial_inner(
                                underlying,
                                server,
                                *port,
                                chain.clone(),
                                DialContext::unresolved(dial_context.probe_resolver.clone()),
                            )
                            .await
                            .with_context(|| {
                                format!("underlying-proxy `{underlying}` to {server}:{port}")
                            })?
                        } else {
                            AnyStream::new(
                                crate::runtime::outbound::tcp_connect(
                                    server,
                                    *port,
                                    leaf_dial_opts,
                                )
                                .await
                                .with_context(|| {
                                    format!("ShadowTLS connect {server}:{port}")
                                })?,
                            )
                        };
                        let transport = if let Some(config) = shadow_tls.as_ref() {
                            crate::runtime::outbound::shadow_tls::wrap(
                                transport,
                                server,
                                config,
                                leaf_dial_opts.timeout,
                            )
                            .await
                            .context("AnyTLS over ShadowTLS")?
                        } else {
                            transport
                        };
                        crate::runtime::outbound::trojan::wrap_tls_stream_proxy_configured_with_identity(
                            transport,
                            server,
                            sni.as_deref(),
                            *skip_cert_verify,
                            *server_cert_fingerprint_sha256,
                            alpn,
                            server_cert_verify_name.as_deref(),
                            client_identity.as_deref(),
                        )
                        .await
                        .context("anytls TLS over underlying-proxy")
                    },
                )
                .await,
                policy,
                route_chain,
            );
        }
        // Snell v6 reuse is sequential CONNECTs on one physical TCP. Consult
        // the node-scoped pool before dialing underlying-proxy so a hit does
        // not open a fresh hop that is then discarded.
        if let Outbound::SnellV6 {
            server,
            port,
            psk,
            user_key,
            mode,
            reuse: true,
            ..
        } = &leaf.outbound
        {
            let underlying = leaf.underlying.clone();
            let shadow_tls = leaf.shadow_tls.clone();
            let server = server.clone();
            let port = *port;
            let via_scope = if let Some(und) = underlying.as_deref() {
                let explained = self.explain_policy(und, &server, "TCP").await;
                if explained.policy_chain.is_empty() {
                    und.to_string()
                } else {
                    explained.policy_chain.join("::")
                }
            } else {
                "DIRECT".to_string()
            };
            let reuse_scope = format!(
                "{:p}:{policy}:{via_scope}:shadow={}",
                Arc::as_ptr(self),
                shadow_tls
                    .as_ref()
                    .map_or(0, |config| config.version().as_u8())
            );
            let client = crate::runtime::outbound::snell::v6::client::SnellV6Client::new(
                psk.as_bytes().to_vec(),
                user_key.as_bytes().to_vec(),
                *mode,
            );
            // The lookup scope predicts the underlying path; the stored scope
            // must come from the chain the transport actually took so a
            // selection switch between explain and dial cannot pool the
            // session under the wrong hop.
            let chain_len = chain.len();
            let store_scope = |actual: &[String]| {
                underlying.as_deref()?;
                let via = actual
                    .get(chain_len..)
                    .filter(|hops| !hops.is_empty())?
                    .join("::");
                Some(format!(
                    "{:p}:{policy}:{via}:shadow={}",
                    Arc::as_ptr(self),
                    shadow_tls
                        .as_ref()
                        .map_or(0, |config| config.version().as_u8())
                ))
            };
            let result = crate::runtime::outbound::snell::v6::reuse::dial_reused(
                client,
                &reuse_scope,
                &server,
                port,
                target_host,
                target_port,
                leaf_dial_opts.timeout,
                store_scope,
                || async {
                    let transport = if let Some(und) = underlying.as_deref() {
                        self.dial_inner(
                            und,
                            &server,
                            port,
                            chain.clone(),
                            DialContext::unresolved(dial_context.probe_resolver.clone()),
                        )
                        .await
                        .with_context(|| format!("underlying-proxy `{und}` to {server}:{port}"))?
                    } else {
                        AnyStream::new(
                            crate::runtime::outbound::tcp_connect(&server, port, leaf_dial_opts)
                                .await
                                .with_context(|| format!("snell v6 connect {server}:{port}"))?,
                        )
                    };
                    if let Some(config) = shadow_tls.as_ref() {
                        crate::runtime::outbound::shadow_tls::wrap(
                            transport,
                            &server,
                            config,
                            leaf_dial_opts.timeout,
                        )
                        .await
                        .with_context(|| {
                            format!("ShadowTLS v{} for `{policy}`", config.version().as_u8())
                        })
                    } else {
                        Ok(transport)
                    }
                },
            )
            .await;
            let route_chain = match &result {
                Ok(stream) => stream
                    .outbound_route()
                    .map(|route| route.policy_chain.clone())
                    .filter(|hops| !hops.is_empty())
                    .unwrap_or_else(|| chain.clone()),
                Err(_) => chain.clone(),
            };
            return finish_outbound_route(result, policy, route_chain);
        }
        // underlying-proxy: first reach the proxy server via another policy.
        let (mut transport, route_chain) = if let Some(und) = &leaf.underlying {
            let (srv, port) = leaf.outbound.proxy_endpoint().with_context(|| {
                "underlying-proxy set but outbound has no remote endpoint".to_string()
            })?;
            debug!(
                underlying = %und,
                proxy = %srv,
                port,
                "dial via underlying-proxy"
            );
            let transport = self
                .dial_inner(
                    und,
                    srv,
                    port,
                    chain.clone(),
                    DialContext::unresolved(dial_context.probe_resolver.clone()),
                )
                .await
                .with_context(|| format!("underlying-proxy `{und}` to {srv}:{port}"))?;
            let route_chain = transport
                .outbound_route()
                .map(|route| route.policy_chain.clone())
                .unwrap_or_else(|| chain.clone());
            (Some(transport), route_chain)
        } else {
            (None, chain)
        };
        if let Some(config) = leaf.shadow_tls.as_ref() {
            let (server, port) = leaf.outbound.proxy_endpoint().with_context(|| {
                "ShadowTLS configured but outbound has no TCP proxy endpoint".to_string()
            })?;
            let raw = match transport.take() {
                Some(stream) => stream,
                None => AnyStream::new(
                    crate::runtime::outbound::tcp_connect(server, port, leaf_dial_opts)
                        .await
                        .with_context(|| format!("ShadowTLS connect {server}:{port}"))?,
                ),
            };
            transport = Some(
                crate::runtime::outbound::shadow_tls::wrap(
                    raw,
                    server,
                    config,
                    leaf_dial_opts.timeout,
                )
                .await
                .with_context(|| {
                    format!("ShadowTLS v{} for `{policy}`", config.version().as_u8())
                })?,
            );
        }
        finish_outbound_route(
            outbound::dial_with_transport(
                &leaf.outbound,
                transport,
                target_host,
                target_port,
                leaf_dial_opts,
                dial_context.target_addresses,
                &self.reusable_transport_scope(policy, leaf.underlying.as_deref()),
            )
            .await,
            policy,
            route_chain,
        )
    }

    fn dial_inner<'a>(
        self: &'a Arc<Self>,
        policy: &'a str,
        target_host: &'a str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<AnyStream>> + Send + 'a>> {
        let engine = Arc::clone(self);
        Box::pin(async move {
            engine
                .dial_inner_impl(policy, target_host, target_port, chain, dial_context)
                .await
        })
    }

    async fn dial_group_member(
        self: &Arc<Self>,
        member: &str,
        underlying: Option<&str>,
        target_host: &str,
        target_port: u16,
        mut chain: Vec<String>,
        mut dial_context: DialContext,
    ) -> Result<AnyStream> {
        let effective_underlying = dial_context
            .group_underlying
            .clone()
            .or_else(|| underlying.map(str::to_string));
        if let Some((leaf_name, leaf)) =
            self.concrete_member_with_underlying(member, effective_underlying.as_deref())
        {
            if chain
                .iter()
                .any(|policy| policy.eq_ignore_ascii_case(&leaf_name))
            {
                chain.push(leaf_name);
                bail!("policy chain cycle: {}", chain.join(" -> "));
            }
            chain.push(leaf_name.clone());
            return self
                .dial_leaf(
                    &leaf_name,
                    &leaf,
                    target_host,
                    target_port,
                    chain,
                    dial_context,
                )
                .await;
        }
        dial_context.group_underlying = effective_underlying;
        self.dial_inner(member, target_host, target_port, chain, dial_context)
            .await
    }

    async fn dial_inner_impl(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
        mut chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<AnyStream> {
        if chain.len() >= usize::from(MAX_POLICY_CHAIN_HOPS) {
            bail!("policy group nesting too deep at `{policy}`");
        }
        if let Some(cycle_start) = chain
            .iter()
            .position(|visited| visited.eq_ignore_ascii_case(policy))
        {
            let mut cycle = chain[cycle_start..].to_vec();
            cycle.push(policy.to_string());
            if cycle
                .iter()
                .any(|candidate| self.table.find_group(candidate).is_some())
            {
                self.warn_cyclic_group_substitute(&cycle);
                chain.push(CYCLIC_GROUP_SUBSTITUTE.into());
                let reject = self.cyclic_group_reject_leaf()?;
                return self
                    .dial_leaf(
                        CYCLIC_GROUP_SUBSTITUTE,
                        &reject,
                        target_host,
                        target_port,
                        chain,
                        dial_context,
                    )
                    .await;
            }
            bail!("policy chain cycle: {}", cycle.join(" -> "));
        }
        chain.push(policy.to_string());

        if let Some(leaf) = self.table.find_leaf(policy) {
            let leaf = leaf.clone();
            return self
                .dial_leaf(policy, &leaf, target_host, target_port, chain, dial_context)
                .await
                .with_context(|| format!("dial leaf `{policy}` -> {target_host}:{target_port}"));
        }

        let Some(group) = self.table.find_group(policy) else {
            bail!("unknown policy `{policy}`");
        };
        if group.members.is_empty() && group.default_member.is_none() {
            return self
                .dial_empty_group_substitute(group, target_host, target_port, chain, dial_context)
                .await;
        }

        if let Some(member) = self.manual_override(group).await {
            debug!(group = %group.name, %member, "automatic group manual override");
            return self
                .dial_group_member(
                    &member,
                    group.underlying.as_deref(),
                    target_host,
                    target_port,
                    chain,
                    dial_context,
                )
                .await
                .with_context(|| {
                    format!("policy group `{}` manual override `{member}`", group.name)
                });
        }

        match group.kind {
            GroupKind::Select | GroupKind::Other | GroupKind::Subnet => {
                // Selection groups are strict: a failed selected member must not
                // silently change the configured policy (especially to DIRECT).
                let member = self
                    .pick_select_or_heuristic(group)
                    .await
                    .with_context(|| format!("selection group `{}`", group.name))?;
                debug!(group = %group.name, %member, "selection group member");
                self.dial_group_member(
                    &member,
                    group.underlying.as_deref(),
                    target_host,
                    target_port,
                    chain,
                    dial_context,
                )
                .await
                .with_context(|| {
                    format!(
                        "selection group `{}` selected member `{member}`",
                        group.name
                    )
                })
            }
            GroupKind::Fallback => {
                let order = self
                    .prepare_fallback_order(group, dial_context.probe_resolver.clone())
                    .await;
                let mut last_err = None;
                for member in order {
                    match self
                        .dial_group_member(
                            &member,
                            group.underlying.as_deref(),
                            target_host,
                            target_port,
                            chain.clone(),
                            dial_context.clone(),
                        )
                        .await
                    {
                        Ok(s) => {
                            self.mark_alive(&group.name, &member, None).await;
                            return Ok(s);
                        }
                        Err(e) => {
                            debug!(group = %group.name, %member, error = %e, "fallback try failed");
                            self.mark_dead_for_dial_error(&group.name, &member, &e)
                                .await;
                            last_err = Some(e);
                        }
                    }
                }
                Err(last_err.unwrap_or_else(|| anyhow::anyhow!("fallback group empty")))
                    .with_context(|| format!("fallback group `{}`", group.name))
            }
            GroupKind::UrlTest => {
                self.prepare_group_probes(group, dial_context.probe_resolver.clone())
                    .await;
                let order = self.url_test_dial_order(group).await;
                debug!(group = %group.name, ?order, "url-test dial order");
                let mut last_err = None;
                for member in order {
                    match self
                        .dial_group_member(
                            &member,
                            group.underlying.as_deref(),
                            target_host,
                            target_port,
                            chain.clone(),
                            dial_context.clone(),
                        )
                        .await
                    {
                        Ok(s) => {
                            self.set_url_test_winner(&group.name, &member).await;
                            self.mark_alive(&group.name, &member, None).await;
                            return Ok(s);
                        }
                        Err(e) => {
                            debug!(group = %group.name, %member, error = %e, "url-test try failed");
                            self.mark_dead_for_dial_error(&group.name, &member, &e)
                                .await;
                            last_err = Some(e);
                        }
                    }
                }
                Err(last_err.unwrap_or_else(|| anyhow::anyhow!("url-test group empty")))
                    .with_context(|| format!("url-test group `{}`", group.name))
            }
            GroupKind::LoadBalance => {
                self.prepare_group_probes(group, dial_context.probe_resolver.clone())
                    .await;
                let member = self
                    .pick_load_balance(group, target_host)
                    .await
                    .with_context(|| format!("load-balance group `{}`", group.name))?;
                debug!(group = %group.name, %member, host = %target_host, "load-balance");
                match self
                    .dial_group_member(
                        &member,
                        group.underlying.as_deref(),
                        target_host,
                        target_port,
                        chain.clone(),
                        dial_context.clone(),
                    )
                    .await
                {
                    Ok(s) => Ok(s),
                    Err(e) => {
                        self.mark_dead_for_dial_error(&group.name, &member, &e)
                            .await;
                        // Try remaining members (alive first, then others)
                        let mut rest = self.url_test_dial_order(group).await;
                        rest.retain(|m| !m.eq_ignore_ascii_case(&member));
                        for alt in rest {
                            if let Ok(s) = self
                                .dial_group_member(
                                    &alt,
                                    group.underlying.as_deref(),
                                    target_host,
                                    target_port,
                                    chain.clone(),
                                    dial_context.clone(),
                                )
                                .await
                            {
                                return Ok(s);
                            }
                        }
                        Err(e).context(format!("load-balance group `{}`", group.name))
                    }
                }
            }
            GroupKind::Smart => {
                self.prepare_group_probes(group, dial_context.probe_resolver.clone())
                    .await;
                self.dial_smart(group, target_host, target_port, chain, dial_context)
                    .await
            }
        }
    }

    async fn dial_empty_group_substitute(
        self: &Arc<Self>,
        group: &GroupDef,
        target_host: &str,
        target_port: u16,
        mut chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<AnyStream> {
        self.warn_empty_group_substitute(group);
        chain.push(EMPTY_GROUP_SUBSTITUTE.to_string());
        let direct = self
            .table
            .find_leaf("DIRECT")
            .context("built-in DIRECT policy is unavailable")?
            .clone();
        self.dial_leaf(
            EMPTY_GROUP_SUBSTITUTE,
            &direct,
            target_host,
            target_port,
            chain,
            dial_context,
        )
        .await
    }

    async fn smart_dial_order(
        &self,
        group: &GroupDef,
        target_host: &str,
        protocol: &str,
    ) -> Vec<String> {
        let now = Instant::now();
        // The expired-site sweep is periodic; only it needs the write lock.
        if self.state.read().await.smart_site_prune_due(now) {
            self.state
                .write()
                .await
                .prune_expired_smart_sites_if_due(now);
        }
        let state = self.state.read().await;
        let cursor = state
            .smart_cursor
            .get(&group.name)
            .map(|cursor| cursor.load(Ordering::Relaxed))
            .unwrap_or(0);
        let (order, advance_cursor) =
            smart_order(group, target_host, protocol, &state, now, cursor);
        if advance_cursor {
            if let Some(cursor) = state.smart_cursor.get(&group.name) {
                cursor.fetch_add(1, Ordering::Relaxed);
            } else {
                drop(state);
                self.state
                    .write()
                    .await
                    .smart_cursor
                    .entry(group.name.clone())
                    .or_default()
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        order
    }

    async fn smart_backup_delay(&self, group: &GroupDef, primary: &str) -> Duration {
        let state = self.state.read().await;
        let observed = state
            .health
            .get(&health_key(&group.name, primary))
            .and_then(|health| health.handshake_ms);
        observed.map_or(self.dial_opts.timeout, |milliseconds| {
            Duration::from_secs_f64((milliseconds * 1.5 / 1_000.0).max(0.05))
                .min(self.dial_opts.timeout)
        })
    }

    async fn dial_smart(
        self: &Arc<Self>,
        group: &GroupDef,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<AnyStream> {
        use tokio::task::JoinSet;

        let order = self.smart_dial_order(group, target_host, "TCP").await;
        let mut pending = order.into_iter();
        let primary = pending
            .next()
            .with_context(|| format!("smart group `{}` has no members", group.name))?;
        let backup_delay = self.smart_backup_delay(group, &primary).await;
        let mut attempts = JoinSet::new();
        spawn_smart_dial(
            &mut attempts,
            self,
            primary,
            target_host,
            target_port,
            chain.clone(),
            group.underlying.clone(),
            self.dial_opts.timeout,
            dial_context.clone(),
        );
        let delay = tokio::time::sleep(backup_delay);
        tokio::pin!(delay);
        let mut backup_started = false;
        let mut last_error = None;

        loop {
            tokio::select! {
                attempt = attempts.join_next(), if !attempts.is_empty() => {
                    let Some(attempt) = attempt else { continue; };
                    let (member, elapsed, result, mut telemetry) =
                        attempt.context("smart connector task failed")?;
                    match result {
                        Ok(stream) => {
                            attempts.abort_all();
                            self.record_smart_handshake_success(
                                &group.name,
                                &member,
                                elapsed,
                            ).await;
                            debug!(
                                group = %group.name,
                                %member,
                                handshake_ms = elapsed.as_millis(),
                                "smart group connector selected"
                            );
                            return Ok(self.observe_smart_stream(
                                stream,
                                &group.name,
                                &member,
                                target_host,
                                "TCP",
                                telemetry,
                            ));
                        }
                        Err(error) => {
                            debug!(group = %group.name, %member, error = %error, "smart connector failed");
                            self.record_smart_dial_failure(
                                &group.name,
                                &member,
                                target_host,
                                "TCP",
                                &error,
                            ).await;
                            self.record_smart_tcp_retransmission(
                                &group.name,
                                &member,
                                telemetry.observe(),
                            ).await;
                            last_error = Some(error);
                            if let Some(next) = pending.next() {
                                backup_started = true;
                                spawn_smart_dial(
                                    &mut attempts,
                                    self,
                                    next,
                                    target_host,
                                    target_port,
                                    chain.clone(),
                                    group.underlying.clone(),
                                    self.dial_opts.timeout,
                                    dial_context.clone(),
                                );
                            }
                        }
                    }
                }
                _ = &mut delay, if !backup_started => {
                    backup_started = true;
                    if let Some(next) = pending.next() {
                        debug!(group = %group.name, %next, "start smart group backup connector");
                        spawn_smart_dial(
                            &mut attempts,
                            self,
                            next,
                            target_host,
                            target_port,
                            chain.clone(),
                            group.underlying.clone(),
                            self.dial_opts.timeout,
                            dial_context.clone(),
                        );
                    }
                }
            }

            if attempts.is_empty() {
                if let Some(next) = pending.next() {
                    spawn_smart_dial(
                        &mut attempts,
                        self,
                        next,
                        target_host,
                        target_port,
                        chain.clone(),
                        group.underlying.clone(),
                        self.dial_opts.timeout,
                        dial_context.clone(),
                    );
                } else {
                    return Err(last_error
                        .unwrap_or_else(|| anyhow::anyhow!("smart group has no usable members")))
                    .with_context(|| format!("smart group `{}`", group.name));
                }
            }
        }
    }

    async fn dial_http_smart(
        self: &Arc<Self>,
        group: &GroupDef,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<HttpDial> {
        use tokio::task::JoinSet;

        let order = self.smart_dial_order(group, target_host, "TCP").await;
        let mut pending = order.into_iter();
        let primary = pending
            .next()
            .with_context(|| format!("smart group `{}` has no members", group.name))?;
        let backup_delay = self.smart_backup_delay(group, &primary).await;
        let mut attempts = JoinSet::new();
        spawn_smart_http_dial(
            &mut attempts,
            self,
            primary,
            target_host,
            target_port,
            chain.clone(),
            group.underlying.clone(),
            self.dial_opts.timeout,
            dial_context.clone(),
        );
        let delay = tokio::time::sleep(backup_delay);
        tokio::pin!(delay);
        let mut backup_started = false;
        let mut last_error = None;

        loop {
            tokio::select! {
                attempt = attempts.join_next(), if !attempts.is_empty() => {
                    let Some(attempt) = attempt else { continue; };
                    let (member, elapsed, result, mut telemetry) =
                        attempt.context("smart HTTP connector task failed")?;
                    match result {
                        Ok(mut dial) => {
                            attempts.abort_all();
                            self.record_smart_handshake_success(
                                &group.name,
                                &member,
                                elapsed,
                            ).await;
                            dial.stream = self.observe_smart_stream(
                                dial.stream,
                                &group.name,
                                &member,
                                target_host,
                                "TCP",
                                telemetry,
                            );
                            return Ok(dial);
                        }
                        Err(error) => {
                            self.record_smart_dial_failure(
                                &group.name,
                                &member,
                                target_host,
                                "TCP",
                                &error,
                            ).await;
                            self.record_smart_tcp_retransmission(
                                &group.name,
                                &member,
                                telemetry.observe(),
                            ).await;
                            last_error = Some(error);
                            if let Some(next) = pending.next() {
                                backup_started = true;
                                spawn_smart_http_dial(
                                    &mut attempts,
                                    self,
                                    next,
                                    target_host,
                                    target_port,
                                    chain.clone(),
                                    group.underlying.clone(),
                                    self.dial_opts.timeout,
                                    dial_context.clone(),
                                );
                            }
                        }
                    }
                }
                _ = &mut delay, if !backup_started => {
                    backup_started = true;
                    if let Some(next) = pending.next() {
                        spawn_smart_http_dial(
                            &mut attempts,
                            self,
                            next,
                            target_host,
                            target_port,
                            chain.clone(),
                            group.underlying.clone(),
                            self.dial_opts.timeout,
                            dial_context.clone(),
                        );
                    }
                }
            }

            if attempts.is_empty() {
                if let Some(next) = pending.next() {
                    spawn_smart_http_dial(
                        &mut attempts,
                        self,
                        next,
                        target_host,
                        target_port,
                        chain.clone(),
                        group.underlying.clone(),
                        self.dial_opts.timeout,
                        dial_context.clone(),
                    );
                } else {
                    return Err(last_error
                        .unwrap_or_else(|| anyhow::anyhow!("smart group has no usable members")))
                    .with_context(|| format!("smart group `{}`", group.name));
                }
            }
        }
    }

    async fn record_smart_handshake_success(&self, group: &str, member: &str, elapsed: Duration) {
        let now = Instant::now();
        let mut state = self.state.write().await;
        let health = state.health.entry(health_key(group, member)).or_default();
        let route_changed = !health.alive;
        health.alive = true;
        health.checked_at = Some(now);
        health.handshake_ms = Some(ewma(
            health.handshake_ms,
            elapsed.as_secs_f64() * 1_000.0,
            0.2,
        ));
        health.use_score = health.decayed_use_score(now) + 1.0;
        health.use_score_updated_at = Some(now);
        state
            .smart_last_selected
            .insert(group.to_string(), member.to_string());
        drop(state);
        self.mark_group_runtime_dirty();
        if route_changed {
            self.bump_policy_generation(group);
        }
    }

    pub(crate) async fn record_smart_first_rx(
        &self,
        group: &str,
        member: &str,
        target_host: &str,
        protocol: &str,
        delay: Duration,
    ) {
        let now = Instant::now();
        let delay_ms = delay.as_secs_f64() * 1_000.0;
        let mut state = self.state.write().await;
        let health = state.health.entry(health_key(group, member)).or_default();
        let route_changed = !health.alive;
        health.alive = true;
        health.fail_streak = 0;
        health.checked_at = Some(now);
        health.first_data_delay_ms = Some(ewma(health.first_data_delay_ms, delay_ms, 0.2));
        health.packet_loss_avg *= 0.5;
        if protocol.eq_ignore_ascii_case("UDP") {
            health.use_score = health.decayed_use_score(now) + 1.0;
            health.use_score_updated_at = Some(now);
            state
                .smart_last_selected
                .insert(group.to_string(), member.to_string());
        }
        state.insert_smart_site(
            smart_site_key(group, target_host, protocol),
            SmartSiteRecord {
                member: member.to_string(),
                success: true,
                delay_ms: Some(delay.as_millis().min(u128::from(u64::MAX)) as u64),
                recorded_at: now,
            },
        );
        drop(state);
        self.mark_group_runtime_dirty();
        if route_changed {
            self.bump_policy_generation(group);
        }
    }

    pub(crate) async fn record_smart_failure(
        &self,
        group: &str,
        member: &str,
        target_host: &str,
        protocol: &str,
    ) {
        let now = Instant::now();
        let mut state = self.state.write().await;
        let health = state.health.entry(health_key(group, member)).or_default();
        let route_changed = health.alive;
        health.alive = false;
        health.fail_streak = health.fail_streak.saturating_add(1);
        health.checked_at = Some(now);
        if health.first_data_delay_ms.is_none() {
            health.first_data_delay_ms = Some(10_000.0);
        }
        let failure_weight =
            (0.2 * 2_f64.powi((health.fail_streak.saturating_sub(1)).min(2) as i32)).min(0.8);
        health.packet_loss_avg += (1.0 - health.packet_loss_avg) * failure_weight;
        state.insert_smart_site(
            smart_site_key(group, target_host, protocol),
            SmartSiteRecord {
                member: member.to_string(),
                success: false,
                delay_ms: None,
                recorded_at: now,
            },
        );
        drop(state);
        self.mark_group_runtime_dirty();
        if route_changed {
            self.bump_policy_generation(group);
        }
    }

    async fn record_smart_dial_failure(
        &self,
        group: &str,
        member: &str,
        target_host: &str,
        protocol: &str,
        error: &anyhow::Error,
    ) {
        if !outbound::is_target_dial_rejection(error) {
            self.record_smart_failure(group, member, target_host, protocol)
                .await;
        }
    }

    pub(crate) async fn record_smart_tcp_retransmission(
        &self,
        group: &str,
        member: &str,
        observation: TcpRetransmissionObservation,
    ) {
        let mut state = self.state.write().await;
        let health = state.health.entry(health_key(group, member)).or_default();
        health.tcp_retransmission_source = observation.source;
        self.metrics
            .observe_smart_tcp_retransmission(observation.source, observation.sample);
        let Some(sample) = observation.sample else {
            drop(state);
            self.mark_group_runtime_dirty();
            return;
        };
        health.tcp_retransmission_avg =
            Some(ewma(health.tcp_retransmission_avg, sample.ratio, 0.2));
        health.tcp_retransmission_samples = health.tcp_retransmission_samples.saturating_add(1);
        health.tcp_retransmitted_segments = health
            .tcp_retransmitted_segments
            .saturating_add(sample.retransmitted_segments);
        health.tcp_segments_out = health.tcp_segments_out.saturating_add(sample.segments_out);
        drop(state);
        self.mark_group_runtime_dirty();
    }

    fn observe_smart_stream(
        self: &Arc<Self>,
        stream: AnyStream,
        group: &str,
        member: &str,
        target_host: &str,
        protocol: &'static str,
        telemetry: TcpRetransmissionTelemetry,
    ) -> AnyStream {
        let route = stream.outbound_route().cloned();
        let mut observed = AnyStream::new(SmartObservedStream {
            inner: stream,
            engine: Arc::downgrade(self),
            group: group.to_string(),
            member: member.to_string(),
            target_host: target_host.to_string(),
            protocol,
            connected_at: Instant::now(),
            first_write_at: None,
            silent_deadline: None,
            feedback_reported: false,
            telemetry: Some(telemetry),
        });
        if let Some(route) = route {
            observed.set_outbound_route(route.policy_chain, route.node);
        }
        observed
    }

    async fn pick_select_or_heuristic(&self, group: &GroupDef) -> Result<String> {
        let st = self.state.read().await;
        if let Some(sel) = st.selected.get(&group.name)
            && self
                .table
                .validate_group_member_underlying(&group.name, sel)
                .is_ok()
        {
            return Ok(sel.clone());
        }
        drop(st);
        if group.kind == GroupKind::Subnet {
            let member = subnet_group_member(group)
                .with_context(|| format!("subnet group `{}` has no default", group.name))?;
            self.table
                .validate_group_member_underlying(&group.name, &member)?;
            return Ok(member);
        }
        group
            .default_member
            .iter()
            .chain(&group.members)
            .find(|member| {
                self.table
                    .validate_group_member_underlying(&group.name, member)
                    .is_ok()
            })
            .cloned()
            .with_context(|| format!("policy group `{}` has no usable members", group.name))
    }

    async fn fallback_decision(&self, group: &GroupDef) -> FallbackDecision {
        let st = self.state.read().await;
        let mut alive = Vec::new();
        let mut dead = Vec::new();
        for m in &group.members {
            if self
                .table
                .validate_group_member_underlying(&group.name, m)
                .is_err()
            {
                continue;
            }
            if group_member_is_available(group, &st, m) {
                alive.push(m.clone());
            } else {
                dead.push(m.clone());
            }
        }
        let available_count = alive.len();
        // Prefer known-alive in list order, then retry dead
        alive.extend(dead);
        if alive.is_empty()
            && let Some(d) = &group.default_member
        {
            alive.push(d.clone());
        }
        FallbackDecision {
            order: alive,
            available_count,
        }
    }

    async fn prepare_fallback_order(
        self: &Arc<Self>,
        group: &GroupDef,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Vec<String> {
        let cache = if tracing::enabled!(tracing::Level::DEBUG) {
            let state = self.state.read().await;
            Some(GroupProbeCacheSnapshot::new(
                state.last_eval.get(&group.name).copied(),
                group.interval,
                Instant::now(),
            ))
        } else {
            None
        };

        self.prepare_group_probes(group, resolver).await;
        let decision = self.fallback_decision(group).await;
        if let Some(cache) = cache {
            let selected_index = decision.order.first().and_then(|selected| {
                group
                    .members
                    .iter()
                    .position(|member| member.eq_ignore_ascii_case(selected))
            });
            debug!(
                group = %group.name,
                health_cache = cache.state.as_str(),
                health_age_ms = ?cache.age.map(duration_millis),
                probe_interval_ms = duration_millis(group.interval),
                probe_due_in_ms = ?cache.due_in.map(duration_millis),
                probe_mode = cache.probe_mode(group.evaluate_before_use),
                evaluate_before_use = group.evaluate_before_use,
                candidate_count = decision.order.len(),
                available_candidates = decision.available_count,
                unavailable_candidates = decision
                    .order
                    .len()
                    .saturating_sub(decision.available_count),
                selected_index,
                "fallback decision"
            );
        }
        decision.order
    }

    /// Order for url-test **dialing**: known-good by RTT, then unprobed, then
    /// cooled-down failures last. Never empty if the group has members.
    async fn url_test_dial_order(&self, group: &GroupDef) -> Vec<String> {
        let state = self.state.read().await;
        url_test_order(group, &state)
    }

    async fn pick_load_balance(&self, group: &GroupDef, host: &str) -> Result<String> {
        let alive = self.alive_members(group).await;
        let pool = if alive.is_empty() {
            group.members.clone()
        } else {
            alive
        };
        if pool.is_empty() {
            return group
                .default_member
                .clone()
                .with_context(|| format!("policy group `{}` has no members", group.name));
        }
        if group.persistent {
            let sticky_key = format!("{}\\0{}", group.name, host.to_ascii_lowercase());
            let st = self.state.read().await;
            if let Some(affinity) = st.sticky.get(&sticky_key)
                && pool
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(&affinity.member))
            {
                let access = self.sticky_clock.fetch_add(1, Ordering::Relaxed);
                affinity.last_access.store(access, Ordering::Relaxed);
                self.sticky_eviction
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .record(&st.sticky, &sticky_key, access, MAX_STICKY_AFFINITIES);
                return Ok(affinity.member.clone());
            }
            drop(st);
            // hash host into pool
            let idx = fnv_hash(host) as usize % pool.len();
            let chosen = pool[idx].clone();
            let mut st = self.state.write().await;
            let access = self.sticky_clock.fetch_add(1, Ordering::Relaxed);
            let mut eviction = self
                .sticky_eviction
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            insert_sticky_affinity(
                &mut st.sticky,
                &mut eviction,
                sticky_key,
                chosen.clone(),
                access,
                MAX_STICKY_AFFINITIES,
            );
            return Ok(chosen);
        }
        Ok(
            choose_random_load_balance_member(&pool, |len| rand::random_range(0..len))
                .expect("non-empty load-balance candidate pool"),
        )
    }

    async fn alive_members(&self, group: &GroupDef) -> Vec<String> {
        let st = self.state.read().await;
        group
            .members
            .iter()
            .filter(|member| group_member_is_available(group, &st, member))
            .cloned()
            .collect()
    }

    async fn smart_probe_members(&self, group: &GroupDef) -> Vec<String> {
        const REGULAR_PROBE_LIMIT: usize = 12;
        const MOST_USED_LIMIT: usize = REGULAR_PROBE_LIMIT / 2;

        if group.members.len() <= REGULAR_PROBE_LIMIT {
            return group.members.clone();
        }
        let now = Instant::now();
        let state = self.state.read().await;
        let snapshots = group
            .members
            .iter()
            .map(|member| {
                let health = state.health.get(&health_key(&group.name, member));
                let use_score = health.map_or(0.0, |health| health.decayed_use_score(now));
                let checked_at = health.and_then(|health| health.checked_at);
                (member.clone(), use_score, checked_at)
            })
            .collect::<Vec<_>>();

        let mut most_used = snapshots.clone();
        most_used.sort_by(|left, right| {
            right
                .1
                .total_cmp(&left.1)
                .then_with(|| left.0.cmp(&right.0))
        });
        let mut selected = Vec::with_capacity(REGULAR_PROBE_LIMIT);
        let mut selected_keys = HashSet::with_capacity(REGULAR_PROBE_LIMIT);
        for (member, use_score, _) in most_used.into_iter().take(MOST_USED_LIMIT) {
            if use_score <= 0.0 {
                break;
            }
            selected_keys.insert(member.to_ascii_lowercase());
            selected.push(member);
        }

        let mut least_recently_tested = snapshots;
        least_recently_tested
            .sort_by(|left, right| left.2.cmp(&right.2).then_with(|| left.0.cmp(&right.0)));
        for (member, _, _) in least_recently_tested {
            if selected.len() >= REGULAR_PROBE_LIMIT {
                break;
            }
            if selected_keys.insert(member.to_ascii_lowercase()) {
                selected.push(member);
            }
        }
        selected
    }

    async fn prepare_group_probes(
        self: &Arc<Self>,
        group: &GroupDef,
        resolver: Option<Arc<DnsResolver>>,
    ) {
        if group.evaluate_before_use {
            self.run_probes_parallel(group, resolver).await;
        } else {
            self.kick_background_probes(group, resolver);
        }
    }

    /// Fire-and-forget health probes (parallel, capped). Never blocks dial path
    /// unless `evaluate_before_use` is set (caller awaits `run_probes_parallel`).
    fn kick_background_probes(
        self: &Arc<Self>,
        group: &GroupDef,
        resolver: Option<Arc<DnsResolver>>,
    ) {
        let group = self.table.find_group(&group.name).unwrap_or(group);
        if group.evaluate_before_use {
            return; // handled synchronously on dial path
        }
        let should = {
            if let Ok(st) = self.state.try_read() {
                match st.last_eval.get(&group.name) {
                    None => true,
                    Some(t) => t.elapsed() >= group.interval,
                }
            } else {
                false
            }
        };
        if !should {
            return;
        }
        let ProbeFlightRole::Leader(mut flight_guard) = self.begin_probe_flight(&group.name) else {
            return;
        };
        let engine = Arc::clone(self);
        let group = Arc::new(group.clone());
        tokio::spawn(async move {
            if engine.group_probe_due(group.as_ref()).await {
                engine.run_probe_batch(group, resolver).await;
            }
            flight_guard.complete();
        });
    }

    fn begin_probe_flight(self: &Arc<Self>, group: &str) -> ProbeFlightRole {
        let group_key = policy_identity_key(group);
        let mut flights = self
            .probe_flights
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(flight) = flights.get(&group_key) {
            #[cfg(test)]
            flight.record_follower();
            return ProbeFlightRole::Follower(Arc::clone(flight));
        }

        let flight = ProbeFlight::new();
        flights.insert(group_key.clone(), Arc::clone(&flight));
        ProbeFlightRole::Leader(ProbeFlightGuard {
            engine: Arc::clone(self),
            group_key,
            flight,
            outcome: ProbeFlightOutcome::Interrupted,
        })
    }

    async fn group_probe_due(&self, group: &GroupDef) -> bool {
        let group = self.table.find_group(&group.name).unwrap_or(group);
        self.state
            .read()
            .await
            .last_eval
            .get(&group.name)
            .map(|checked| checked.elapsed() >= group.interval)
            .unwrap_or(true)
    }

    async fn run_probes_parallel(
        self: &Arc<Self>,
        group: &GroupDef,
        resolver: Option<Arc<DnsResolver>>,
    ) {
        let group = self.table.find_group(&group.name).unwrap_or(group);
        loop {
            if !self.group_probe_due(group).await {
                return;
            }
            match self.begin_probe_flight(&group.name) {
                ProbeFlightRole::Leader(mut flight_guard) => {
                    if self.group_probe_due(group).await {
                        self.run_probe_batch(Arc::new(group.clone()), resolver)
                            .await;
                    }
                    flight_guard.complete();
                    return;
                }
                ProbeFlightRole::Follower(flight) => {
                    if flight.wait().await == ProbeFlightOutcome::Completed {
                        return;
                    }
                }
            }
        }
    }

    async fn run_probe_batch(
        self: &Arc<Self>,
        group: Arc<GroupDef>,
        resolver: Option<Arc<DnsResolver>>,
    ) {
        #[cfg(test)]
        {
            let hook = self
                .probe_batch_test_hook
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            if let Some(hook) = hook {
                hook.before_batch().await;
            }
        }

        use tokio::task::JoinSet;
        let mut set = JoinSet::new();
        let members = if group.kind == GroupKind::Smart {
            self.smart_probe_members(group.as_ref()).await
        } else {
            self.expand_probe_targets(group.members.clone()).await
        };
        let mut iter = members.into_iter();
        // Background health probes share the global leaf concurrency pool.
        for _ in 0..GROUP_PROBE_CONCURRENCY {
            if let Some(m) = iter.next() {
                let eng = Arc::clone(self);
                let group = Arc::clone(&group);
                let resolver = resolver.clone();
                set.spawn(async move {
                    #[cfg(test)]
                    eng.record_probe_group_instance(&group);
                    let _ = eng.probe_member_health(group.as_ref(), &m, resolver).await;
                });
            }
        }
        while set.join_next().await.is_some() {
            if let Some(m) = iter.next() {
                let eng = Arc::clone(self);
                let group = Arc::clone(&group);
                let resolver = resolver.clone();
                set.spawn(async move {
                    #[cfg(test)]
                    eng.record_probe_group_instance(&group);
                    let _ = eng.probe_member_health(group.as_ref(), &m, resolver).await;
                });
            }
        }
        self.finalize_group_test(group.as_ref()).await;
    }

    #[cfg(test)]
    fn record_probe_group_instance(&self, group: &Arc<GroupDef>) {
        let hook = self
            .probe_batch_test_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook.record_group_instance(group);
        }
    }

    /// Probe one policy name under a group's test-url/timeout settings.
    /// The name need not be a direct member (expanded nested leaves are allowed).
    #[cfg(test)]
    pub(crate) async fn probe_member(
        self: &Arc<Self>,
        group: &GroupDef,
        member: &str,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<u64> {
        let _permit = self
            .probe_permits
            .acquire()
            .await
            .expect("group probe semaphore closed");
        self.probe_member_unlimited(group, member, resolver).await
    }

    async fn probe_member_unlimited(
        self: &Arc<Self>,
        group: &GroupDef,
        member: &str,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<u64> {
        let started = Instant::now();
        let result = self.probe_member_inner(group, member, resolver).await;
        let elapsed = started.elapsed();
        self.metrics.observe_group_probe(elapsed);
        let snapshot = match &result {
            Ok(latency_ms) => GroupProbeSnapshot {
                ok: true,
                latency_ms: Some(*latency_ms),
                checked_at_unix_ms: unix_time_ms(),
            },
            Err(_) => GroupProbeSnapshot {
                ok: false,
                latency_ms: Some(elapsed.as_millis().min(u128::from(u64::MAX)) as u64),
                checked_at_unix_ms: unix_time_ms(),
            },
        };
        self.record_probe_snapshot(group, member, snapshot).await;
        result
    }

    /// Run the normal TCP latency probe and, when configured, a UDP DNS
    /// round-trip in parallel. The UDP outcome is deliberately observational:
    /// it never changes TCP health or group selection.
    pub(crate) async fn probe_member_health(
        self: &Arc<Self>,
        group: &GroupDef,
        member: &str,
        resolver: Option<Arc<DnsResolver>>,
    ) -> (Result<u64>, Option<GroupUdpProbeResult>) {
        let _permit = self
            .probe_permits
            .acquire()
            .await
            .expect("group probe semaphore closed");
        let udp_config = self.table.find_leaf(member).cloned().and_then(|leaf| {
            if uses_native_tailscale_probe(&leaf) || uses_native_wireguard_probe(&leaf) {
                return None;
            }
            leaf.test_udp
                .clone()
                .or_else(|| self.table.proxy_test_udp.clone())
                .map(|target| (target, probe_timeout(&leaf, self.table.test_timeout)))
        });
        let tcp_resolver = resolver.clone();
        let tcp = self.probe_member_unlimited(group, member, tcp_resolver);
        let udp = async {
            let (target, udp_timeout) = udp_config?;
            let started = Instant::now();
            let outcome = timeout(
                udp_timeout,
                probe_udp_policy(self, group, member, &target, udp_timeout, resolver),
            )
            .await;
            let elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
            let result = match outcome {
                Ok(Ok(latency_ms)) => GroupUdpProbeResult {
                    ok: true,
                    latency_ms: Some(latency_ms),
                    error: None,
                },
                Ok(Err(error)) => GroupUdpProbeResult {
                    ok: false,
                    latency_ms: Some(elapsed_ms),
                    error: Some(probe_error_detail(&error)),
                },
                Err(_) => GroupUdpProbeResult {
                    ok: false,
                    latency_ms: Some(elapsed_ms),
                    error: Some("UDP probe timeout".into()),
                },
            };
            self.record_udp_probe_snapshot(
                group,
                member,
                GroupUdpProbeSnapshot {
                    ok: result.ok,
                    latency_ms: result.latency_ms,
                    checked_at_unix_ms: unix_time_ms(),
                },
            )
            .await;
            Some(result)
        };
        let (tcp, udp) = tokio::join!(tcp, udp);
        (tcp, udp)
    }

    async fn record_probe_snapshot(
        &self,
        group: &GroupDef,
        member: &str,
        snapshot: GroupProbeSnapshot,
    ) {
        let Ok((route, _)) = self.resolve_probe_leaf(group, member) else {
            return;
        };
        let mut owners = self.probe_owner_names(member, &route);
        if !owners
            .iter()
            .any(|owner| owner.eq_ignore_ascii_case(&group.name))
        {
            owners.push(group.name.clone());
        }
        let mut state = self.state.write().await;
        for owner in owners {
            state
                .health
                .entry(health_key(&owner, member))
                .or_default()
                .last_probe = Some(snapshot.clone());
        }
        drop(state);
        self.mark_group_runtime_dirty();
    }

    async fn record_udp_probe_snapshot(
        &self,
        group: &GroupDef,
        member: &str,
        snapshot: GroupUdpProbeSnapshot,
    ) {
        let Ok((route, _)) = self.resolve_probe_leaf(group, member) else {
            return;
        };
        let mut owners = self.probe_owner_names(member, &route);
        if !owners
            .iter()
            .any(|owner| owner.eq_ignore_ascii_case(&group.name))
        {
            owners.push(group.name.clone());
        }
        let mut state = self.state.write().await;
        for owner in owners {
            state
                .health
                .entry(health_key(&owner, member))
                .or_default()
                .last_udp_probe = Some(snapshot.clone());
        }
        drop(state);
        self.mark_group_runtime_dirty();
    }

    async fn probe_member_inner(
        self: &Arc<Self>,
        group: &GroupDef,
        member: &str,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<u64> {
        if let Err(error) = self
            .table
            .validate_group_member_underlying(&group.name, member)
        {
            self.mark_dead(&group.name, member).await;
            self.fanout_probe_health(&group.name, member, false, None)
                .await;
            warn!(group = %group.name, %member, error = %error, "probe rejected invalid underlying chain");
            return Err(error);
        }
        let leaf = match self.resolve_probe_leaf(group, member) {
            Ok((_, leaf)) => leaf,
            Err(e) => {
                self.mark_dead(&group.name, member).await;
                self.fanout_probe_health(&group.name, member, false, None)
                    .await;
                return Err(e);
            }
        };
        if leaf.outbound.is_reject() {
            self.mark_dead(&group.name, member).await;
            self.fanout_probe_health(&group.name, member, false, None)
                .await;
            bail!("reject");
        }

        let test_url = probe_test_url(&leaf, &self.table.proxy_test_url);
        let to = probe_timeout(&leaf, self.table.test_timeout);
        let result = if let Outbound::WireGuard(config) = &leaf.outbound
            && uses_native_wireguard_probe(&leaf)
        {
            self.probe_wireguard_native(group, member, &leaf, config, to, resolver)
                .await
        } else if let Outbound::Tailscale(config) = &leaf.outbound
            && uses_native_tailscale_probe(&leaf)
        {
            self.probe_tailscale_native(group, member, &leaf, config, to, resolver)
                .await
        } else {
            // Wall-clock budget covers dial + two HEAD rounds. Reported RTT is
            // the second keep-alive HEAD when reuse works.
            timeout(to, probe_policy(self, group, member, test_url, resolver))
                .await
                .map_err(|_| anyhow::anyhow!("probe timeout"))?
        };
        match result {
            Ok(rtt) => {
                self.mark_alive(&group.name, member, Some(rtt)).await;
                self.fanout_probe_health(&group.name, member, true, Some(rtt))
                    .await;
                debug!(group = %group.name, %member, %rtt, "probe ok");
                Ok(rtt)
            }
            Err(e) => {
                warn!(group = %group.name, %member, error = %e, "probe failed");
                self.mark_dead(&group.name, member).await;
                self.fanout_probe_health(&group.name, member, false, None)
                    .await;
                Err(e)
            }
        }
    }

    async fn probe_wireguard_native(
        self: &Arc<Self>,
        group: &GroupDef,
        policy: &str,
        leaf: &LeafPolicy,
        config: &Arc<crate::runtime::outbound::wireguard::WireGuardConfig>,
        probe_timeout: Duration,
        probe_resolver: Option<Arc<DnsResolver>>,
    ) -> Result<u64> {
        let underlying = leaf
            .underlying
            .as_deref()
            .filter(|underlying| !underlying.eq_ignore_ascii_case("DIRECT"))
            .map(str::to_string);
        let scope = self.reusable_transport_scope(policy, underlying.as_deref());
        let config = Arc::clone(config);
        let chain = vec![group.name.clone(), policy.to_string()];
        crate::runtime::outbound::wireguard::native_probe_reused(
            scope,
            Arc::clone(&config),
            leaf.physical_dial_options(self.dial_options()).ecn,
            || async {
                if let Some(underlying) = underlying.as_deref() {
                    let mut transports = Vec::with_capacity(config.peers().len());
                    for peer in config.peers() {
                        let datagram = crate::runtime::udp_relay::open_policy_datagram(
                            self,
                            underlying,
                            peer.endpoint_host(),
                            chain.clone(),
                            crate::runtime::limits::DEFAULT_UDP_SESSION_IDLE_TIMEOUT,
                            leaf.physical_dial_options(self.dial_options()),
                            probe_resolver.clone(),
                        )
                        .await
                        .with_context(|| {
                            format!(
                                "WireGuard underlying-proxy `{underlying}` to {}:{}",
                                peer.endpoint_host(),
                                peer.endpoint_port()
                            )
                        })?;
                        transports.push(
                            crate::runtime::outbound::wireguard::PeerTransport::Policy(datagram),
                        );
                    }
                    Ok(transports)
                } else {
                    crate::runtime::outbound::wireguard::prepare_direct_transports(
                        &config,
                        probe_resolver,
                    )
                    .await
                }
            },
            probe_timeout,
        )
        .await
    }

    async fn probe_tailscale_native(
        self: &Arc<Self>,
        group: &GroupDef,
        policy: &str,
        leaf: &LeafPolicy,
        config: &Arc<crate::runtime::outbound::tailscale::TailscaleConfig>,
        probe_timeout: Duration,
        probe_resolver: Option<Arc<DnsResolver>>,
    ) -> Result<u64> {
        let underlying = leaf
            .underlying
            .as_deref()
            .filter(|underlying| !underlying.eq_ignore_ascii_case("DIRECT"))
            .map(str::to_string);
        let scope = format!(
            "{:p}:{policy}:{}",
            Arc::as_ptr(self),
            underlying.as_deref().unwrap_or("DIRECT")
        );
        let chain = vec![group.name.clone(), policy.to_string()];
        let underlying_dial = underlying.map(|underlying| {
            let engine = Arc::downgrade(self);
            let chain = chain.clone();
            let probe_resolver = probe_resolver.clone();
            Arc::new(move |host: String, port: u16| {
                let engine = engine.clone();
                let underlying = underlying.clone();
                let chain = chain.clone();
                let probe_resolver = probe_resolver.clone();
                Box::pin(async move {
                    let engine = engine
                        .upgrade()
                        .context("Tailscale policy engine stopped")?;
                    engine
                        .dial_chained(&underlying, &host, port, chain, probe_resolver)
                        .await
                })
                    as std::pin::Pin<
                        Box<dyn std::future::Future<Output = Result<AnyStream>> + Send + 'static>,
                    >
            }) as crate::runtime::outbound::tailscale::UnderlyingDial
        });
        crate::runtime::outbound::tailscale::native_probe_reused(
            scope,
            Arc::clone(config),
            &self.directories,
            leaf.physical_dial_options(self.dial_options()),
            underlying_dial,
            self.tailscale_route_sink(policy, config),
            self.tailscale_control_dial(policy),
            probe_timeout,
        )
        .await
    }

    /// Mirror leaf probe health into every group that lists `member` directly.
    /// Parent "Test all" stores health under the parent key; nested auto groups
    /// need the same sample under their own keys to reselect.
    async fn fanout_probe_health(
        &self,
        probe_group: &str,
        member: &str,
        alive: bool,
        rtt: Option<u64>,
    ) {
        let Some(probe_group_def) = self.table.find_group(probe_group) else {
            return;
        };
        let Ok((route, _)) = self.resolve_probe_leaf(probe_group_def, member) else {
            return;
        };
        let owners = self
            .probe_owner_names(member, &route)
            .into_iter()
            .filter(|owner| !owner.eq_ignore_ascii_case(probe_group))
            .collect::<Vec<_>>();
        if owners.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut changed = Vec::new();
        let mut state = self.state.write().await;
        for owner in &owners {
            let health = state.health.entry(health_key(owner, member)).or_default();
            let route_changed = health.alive != alive;
            health.alive = alive;
            health.checked_at = Some(now);
            if alive {
                health.fail_streak = 0;
                if let Some(rtt) = rtt {
                    health.rtt_ms = Some(rtt);
                    if self
                        .table
                        .find_group(owner)
                        .is_some_and(|group| group.kind == GroupKind::Smart)
                    {
                        health.first_data_delay_ms =
                            Some(ewma(health.first_data_delay_ms, rtt.max(1) as f64, 0.2));
                    }
                }
            } else {
                health.fail_streak = health.fail_streak.saturating_add(1);
            }
            if route_changed {
                changed.push(owner.clone());
            }
        }
        drop(state);
        self.mark_group_runtime_dirty();
        for owner in changed {
            self.bump_policy_generation(&owner);
        }
    }

    fn probe_owner_names(&self, member: &str, route: &ProbeRouteIdentity) -> Vec<String> {
        self.probe_owners
            .get_or_init(|| {
                let mut owners = HashMap::<(String, ProbeRouteIdentity), Vec<String>>::new();
                for group in self.table.groups.values() {
                    let mut seen = HashSet::new();
                    for member in group.members.iter().chain(group.default_member.iter()) {
                        let member_key = policy_identity_key(member);
                        if !seen.insert(member_key.clone()) {
                            continue;
                        }
                        let Ok((route, _)) = self.resolve_probe_leaf(group, member) else {
                            continue;
                        };
                        owners
                            .entry((member_key, route))
                            .or_default()
                            .push(group.name.clone());
                    }
                }
                owners
            })
            .get(&(policy_identity_key(member), route.clone()))
            .cloned()
            .unwrap_or_default()
    }

    fn resolve_probe_leaf(
        &self,
        group: &GroupDef,
        member: &str,
    ) -> Result<(ProbeRouteIdentity, LeafPolicy)> {
        let (leaf_name, mut leaf) = self.resolve_to_named_leaf(member, 0)?;
        if !matches!(leaf.outbound, Outbound::Direct | Outbound::Reject(_))
            && let Some(underlying) = &group.underlying
        {
            leaf.underlying = Some(underlying.clone());
        }
        let identity = ProbeRouteIdentity {
            leaf: policy_identity_key(&leaf_name),
            underlying_entry: leaf.underlying.as_deref().map(policy_identity_key),
        };
        Ok((identity, leaf))
    }

    fn resolve_to_named_leaf(&self, policy: &str, depth: u8) -> Result<(String, LeafPolicy)> {
        if depth >= MAX_POLICY_CHAIN_HOPS {
            bail!("too deep resolving `{policy}`");
        }
        if let Some(l) = self.table.find_leaf(policy) {
            let name = canonical_policy_name(&self.table, policy)
                .unwrap_or(policy)
                .to_string();
            return Ok((name, l.clone()));
        }
        if let Some(g) = self.table.find_group(policy) {
            let m = g
                .members
                .first()
                .or(g.default_member.as_ref())
                .context("empty group")?;
            return self.resolve_to_named_leaf(m, depth + 1);
        }
        bail!("unknown policy `{policy}`");
    }

    async fn mark_alive(&self, group: &str, member: &str, rtt: Option<u64>) {
        let mut st = self.state.write().await;
        let h = st.health.entry(health_key(group, member)).or_default();
        let route_changed = !h.alive;
        h.alive = true;
        h.fail_streak = 0;
        h.checked_at = Some(Instant::now());
        if let Some(rtt) = rtt {
            h.rtt_ms = Some(rtt);
            if self
                .table
                .find_group(group)
                .is_some_and(|group| group.kind == GroupKind::Smart)
            {
                h.first_data_delay_ms = Some(ewma(h.first_data_delay_ms, rtt.max(1) as f64, 0.2));
            }
        }
        drop(st);
        self.mark_group_runtime_dirty();
        if route_changed {
            self.bump_policy_generation(group);
        }
    }

    async fn mark_dead(&self, group: &str, member: &str) {
        let mut st = self.state.write().await;
        let h = st.health.entry(health_key(group, member)).or_default();
        let route_changed = h.alive;
        h.alive = false;
        h.fail_streak = h.fail_streak.saturating_add(1);
        h.checked_at = Some(Instant::now());
        drop(st);
        self.mark_group_runtime_dirty();
        if route_changed {
            self.bump_policy_generation(group);
        }
    }

    async fn mark_dead_for_dial_error(&self, group: &str, member: &str, error: &anyhow::Error) {
        if !outbound::is_target_dial_rejection(error) {
            self.mark_dead(group, member).await;
        }
    }

    #[cfg(test)]
    pub(crate) async fn mark_member_dead_for_test(&self, group: &str, member: &str) {
        self.mark_dead(group, member).await;
    }
}

impl Drop for PolicyEngine {
    fn drop(&mut self) {
        self.clear_policy_scoped_sessions();
    }
}

fn attach_outbound_route(
    mut stream: AnyStream,
    node: &str,
    policy_chain: Vec<String>,
) -> AnyStream {
    stream.set_outbound_route(policy_chain, node.to_string());
    stream
}

fn finish_outbound_route(
    result: Result<AnyStream>,
    node: &str,
    policy_chain: Vec<String>,
) -> Result<AnyStream> {
    match result {
        Ok(stream) => Ok(attach_outbound_route(stream, node, policy_chain)),
        Err(error) => Err(error),
    }
}

type SmartDialOutcome = (
    String,
    Duration,
    Result<AnyStream>,
    TcpRetransmissionTelemetry,
);
type SmartHttpDialOutcome = (
    String,
    Duration,
    Result<HttpDial>,
    TcpRetransmissionTelemetry,
);

#[allow(clippy::too_many_arguments)]
fn spawn_smart_dial(
    attempts: &mut tokio::task::JoinSet<SmartDialOutcome>,
    engine: &Arc<PolicyEngine>,
    member: String,
    target_host: &str,
    target_port: u16,
    chain: Vec<String>,
    underlying: Option<String>,
    attempt_timeout: Duration,
    dial_context: DialContext,
) {
    let engine = Arc::clone(engine);
    let target_host = target_host.to_string();
    attempts.spawn(async move {
        let started = Instant::now();
        let (result, telemetry) = outbound::tcp_retransmission::collect(async {
            timeout(
                attempt_timeout,
                engine.dial_group_member(
                    &member,
                    underlying.as_deref(),
                    &target_host,
                    target_port,
                    chain,
                    dial_context,
                ),
            )
            .await
            .map_err(|_| anyhow::anyhow!("smart connector timed out after {attempt_timeout:?}"))
            .and_then(|result| result)
        })
        .await;
        (member, started.elapsed(), result, telemetry)
    });
}

#[allow(clippy::too_many_arguments)]
fn spawn_smart_http_dial(
    attempts: &mut tokio::task::JoinSet<SmartHttpDialOutcome>,
    engine: &Arc<PolicyEngine>,
    member: String,
    target_host: &str,
    target_port: u16,
    chain: Vec<String>,
    underlying: Option<String>,
    attempt_timeout: Duration,
    dial_context: DialContext,
) {
    let engine = Arc::clone(engine);
    let target_host = target_host.to_string();
    attempts.spawn(async move {
        let started = Instant::now();
        let (result, telemetry) = outbound::tcp_retransmission::collect(async {
            match engine.table.find_leaf(&member) {
                Some(_) => timeout(
                    attempt_timeout,
                    engine.dial_http_group_member(
                        &member,
                        underlying.as_deref(),
                        &target_host,
                        target_port,
                        chain,
                        dial_context,
                    ),
                )
                .await
                .map_err(|_| {
                    anyhow::anyhow!("smart HTTP connector timed out after {attempt_timeout:?}")
                })
                .and_then(|result| result),
                None => Err(anyhow::anyhow!(
                    "smart group member `{member}` is not a leaf policy"
                )),
            }
        })
        .await;
        (member, started.elapsed(), result, telemetry)
    });
}

fn push_unique_member(
    members: &mut Vec<String>,
    ordered_members: &mut HashSet<String>,
    member: String,
) {
    if ordered_members.insert(policy_identity_key(&member)) {
        members.push(member);
    }
}

fn smart_site_key(group: &str, target_host: &str, protocol: &str) -> String {
    format!(
        "{}\0{}\0{}",
        group.to_ascii_lowercase(),
        protocol.to_ascii_uppercase(),
        target_host.to_ascii_lowercase()
    )
}

fn ewma(previous: Option<f64>, sample: f64, alpha: f64) -> f64 {
    previous.map_or(sample, |previous| previous * (1.0 - alpha) + sample * alpha)
}

fn round_metric(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

struct SmartObservedStream {
    inner: AnyStream,
    engine: std::sync::Weak<PolicyEngine>,
    group: String,
    member: String,
    target_host: String,
    protocol: &'static str,
    connected_at: Instant,
    first_write_at: Option<Instant>,
    silent_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    feedback_reported: bool,
    telemetry: Option<TcpRetransmissionTelemetry>,
}

impl SmartObservedStream {
    fn take_retransmission_observation(&mut self) -> Option<TcpRetransmissionObservation> {
        self.telemetry
            .take()
            .map(|mut telemetry| telemetry.observe())
    }

    fn report_success(&mut self) {
        if self.feedback_reported {
            return;
        }
        self.feedback_reported = true;
        let delay = self.first_write_at.unwrap_or(self.connected_at).elapsed();
        let Some(engine) = self.engine.upgrade() else {
            return;
        };
        let group = self.group.clone();
        let member = self.member.clone();
        let target_host = self.target_host.clone();
        let protocol = self.protocol;
        let retransmission = self.take_retransmission_observation();
        tokio::spawn(async move {
            engine
                .record_smart_first_rx(&group, &member, &target_host, protocol, delay)
                .await;
            if let Some(observation) = retransmission {
                engine
                    .record_smart_tcp_retransmission(&group, &member, observation)
                    .await;
            }
        });
    }

    fn report_failure(&mut self) {
        if self.feedback_reported {
            return;
        }
        self.feedback_reported = true;
        let Some(engine) = self.engine.upgrade() else {
            return;
        };
        let group = self.group.clone();
        let member = self.member.clone();
        let target_host = self.target_host.clone();
        let protocol = self.protocol;
        let retransmission = self.take_retransmission_observation();
        tokio::spawn(async move {
            engine
                .record_smart_failure(&group, &member, &target_host, protocol)
                .await;
            if let Some(observation) = retransmission {
                engine
                    .record_smart_tcp_retransmission(&group, &member, observation)
                    .await;
            }
        });
    }
}

impl AsyncRead for SmartObservedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let filled_before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > filled_before {
                    self.report_success();
                } else if self.first_write_at.is_some() {
                    self.report_failure();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                self.report_failure();
                Poll::Ready(Err(error))
            }
            Poll::Pending => {
                if !self.feedback_reported
                    && let Some(deadline) = self.silent_deadline.as_mut()
                    && deadline.as_mut().poll(cx).is_ready()
                {
                    self.report_failure();
                }
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for SmartObservedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(written)) => {
                if written > 0 && self.first_write_at.is_none() {
                    self.first_write_at = Some(Instant::now());
                    self.silent_deadline =
                        Some(Box::pin(tokio::time::sleep(SMART_SILENT_RESPONSE_TIMEOUT)));
                }
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(error)) => {
                self.report_failure();
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Recursively collect effective leaf policies for probing.
fn expand_probe_target(
    table: &PolicyTable,
    state: &GroupRuntimeState,
    name: &str,
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
    visiting: &mut HashSet<String>,
    depth: u8,
) {
    if depth > MAX_POLICY_CHAIN_HOPS {
        return;
    }
    if let Some(nested) = table.find_group(name) {
        let identity = policy_identity_key(&nested.name);
        if !visiting.insert(identity.clone()) {
            return;
        }
        if matches!(
            nested.kind,
            GroupKind::Select | GroupKind::Subnet | GroupKind::Other
        ) {
            if let Some(member) = current_probe_choice(nested, state) {
                expand_probe_target(
                    table,
                    state,
                    &member,
                    out,
                    seen,
                    visiting,
                    depth.saturating_add(1),
                );
            }
        } else {
            for member in nested.members.iter().chain(nested.default_member.iter()) {
                expand_probe_target(
                    table,
                    state,
                    member,
                    out,
                    seen,
                    visiting,
                    depth.saturating_add(1),
                );
            }
        }
        visiting.remove(&identity);
        return;
    }
    if seen.insert(policy_identity_key(name)) {
        out.push(name.to_string());
    }
}

fn is_auto_group_kind(kind: GroupKind) -> bool {
    matches!(
        kind,
        GroupKind::UrlTest | GroupKind::Fallback | GroupKind::LoadBalance | GroupKind::Smart
    )
}

#[derive(Clone)]
struct EffectiveGroupProbeHealth {
    alive: bool,
    rtt_ms: Option<u64>,
    checked_at: Option<Instant>,
    last_probe: Option<GroupProbeSnapshot>,
    last_udp_probe: Option<GroupUdpProbeSnapshot>,
}

fn effective_group_probe_health(
    group: &GroupDef,
    state: &GroupRuntimeState,
) -> Option<EffectiveGroupProbeHealth> {
    if let Some(selected) = state.selected.get(&group.name)
        && let Some(health) = state.health.get(&health_key(&group.name, selected))
    {
        return Some(EffectiveGroupProbeHealth {
            alive: health.alive,
            rtt_ms: health.rtt_ms,
            checked_at: health.checked_at,
            last_probe: health.last_probe.clone(),
            last_udp_probe: health.last_udp_probe.clone(),
        });
    }
    if group.kind != GroupKind::LoadBalance {
        let member = current_probe_choice(group, state)?;
        let health = state.health.get(&health_key(&group.name, &member))?;
        return Some(EffectiveGroupProbeHealth {
            alive: health.alive,
            rtt_ms: health.rtt_ms,
            checked_at: health.checked_at,
            last_probe: health.last_probe.clone(),
            last_udp_probe: health.last_udp_probe.clone(),
        });
    }

    let available = group
        .members
        .iter()
        .filter_map(|member| state.health.get(&health_key(&group.name, member)))
        .filter(|health| {
            health.checked_at.is_some()
                && health.alive
                && health
                    .rtt_ms
                    .is_none_or(|rtt| group_accepts_probe_score(group, rtt))
        })
        .collect::<Vec<_>>();
    let checked_at = group
        .members
        .iter()
        .filter_map(|member| state.health.get(&health_key(&group.name, member)))
        .filter_map(|health| health.checked_at)
        .max()?;
    let rtts = available
        .iter()
        .filter_map(|health| health.rtt_ms)
        .collect::<Vec<_>>();
    let rtt_ms = (!rtts.is_empty()).then(|| {
        let total = rtts.iter().map(|rtt| u128::from(*rtt)).sum::<u128>();
        u64::try_from(total / rtts.len() as u128).unwrap_or(u64::MAX)
    });
    let checked_at_unix_ms = available
        .iter()
        .filter_map(|health| health.last_probe.as_ref())
        .map(|snapshot| snapshot.checked_at_unix_ms)
        .max()
        .unwrap_or_else(unix_time_ms);
    let udp_rtts = available
        .iter()
        .filter_map(|health| health.last_udp_probe.as_ref())
        .filter(|snapshot| snapshot.ok)
        .filter_map(|snapshot| snapshot.latency_ms)
        .collect::<Vec<_>>();
    let udp_latency_ms = (!udp_rtts.is_empty()).then(|| {
        let total = udp_rtts.iter().map(|rtt| u128::from(*rtt)).sum::<u128>();
        u64::try_from(total / udp_rtts.len() as u128).unwrap_or(u64::MAX)
    });
    Some(EffectiveGroupProbeHealth {
        alive: !available.is_empty(),
        rtt_ms,
        checked_at: Some(checked_at),
        last_probe: Some(GroupProbeSnapshot {
            ok: !available.is_empty(),
            latency_ms: rtt_ms,
            checked_at_unix_ms,
        }),
        last_udp_probe: (!udp_rtts.is_empty()).then_some(GroupUdpProbeSnapshot {
            ok: true,
            latency_ms: udp_latency_ms,
            checked_at_unix_ms,
        }),
    })
}

/// Nested groups under `root`, children before parents (post-order).
fn collect_nested_groups(
    table: &PolicyTable,
    state: &GroupRuntimeState,
    root: &GroupDef,
) -> Vec<GroupDef> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for member in root.members.iter().chain(root.default_member.iter()) {
        collect_nested_groups_into(table, state, member, &mut out, &mut seen, 0);
    }
    out
}

fn collect_nested_groups_into(
    table: &PolicyTable,
    state: &GroupRuntimeState,
    name: &str,
    out: &mut Vec<GroupDef>,
    seen: &mut HashSet<String>,
    depth: u8,
) {
    if depth > MAX_POLICY_CHAIN_HOPS {
        return;
    }
    let Some(group) = table.find_group(name) else {
        return;
    };
    let key = group.name.to_ascii_lowercase();
    if !seen.insert(key) {
        return;
    }
    if matches!(
        group.kind,
        GroupKind::Select | GroupKind::Subnet | GroupKind::Other
    ) {
        if let Some(member) = current_probe_choice(group, state) {
            collect_nested_groups_into(table, state, &member, out, seen, depth.saturating_add(1));
        }
    } else {
        for member in group.members.iter().chain(group.default_member.iter()) {
            collect_nested_groups_into(table, state, member, out, seen, depth.saturating_add(1));
        }
    }
    out.push(group.clone());
}

fn group_has_probe_samples(group: &GroupDef, state: &GroupRuntimeState) -> bool {
    group.members.iter().any(|member| {
        state
            .health
            .get(&health_key(&group.name, member))
            .is_some_and(|health| health.checked_at.is_some())
    })
}

/// Pick the best member for smart reselection from probe health.
/// Returns `None` when no member has a real probe sample yet.
fn probe_based_winner(group: &GroupDef, state: &GroupRuntimeState) -> Option<String> {
    let mut scored: Vec<(u64, &str)> = Vec::new();
    let mut alive_without_rtt: Vec<&str> = Vec::new();
    let mut any_checked = false;
    for member in &group.members {
        let health = state.health.get(&health_key(&group.name, member));
        if let Some(snapshot) = health.and_then(|health| health.last_probe.as_ref()) {
            any_checked = true;
            if !snapshot.ok {
                continue;
            }
            if let Some(rtt) = snapshot.latency_ms {
                let priority = group.smart_priority_adjustment(member);
                let adjusted = ((rtt as f64) * priority).round() as u64;
                scored.push((adjusted, member.as_str()));
            } else {
                alive_without_rtt.push(member.as_str());
            }
            continue;
        }
        match health {
            Some(h) if h.checked_at.is_some() && !h.alive => {
                any_checked = true;
            }
            Some(h) if h.checked_at.is_some() && h.rtt_ms.is_some() => {
                any_checked = true;
                let priority = group.smart_priority_adjustment(member);
                let rtt = h.rtt_ms.unwrap_or(u64::MAX);
                let adjusted = ((rtt as f64) * priority).round() as u64;
                scored.push((adjusted, member.as_str()));
            }
            Some(h) if h.checked_at.is_some() => {
                any_checked = true;
                if h.alive {
                    alive_without_rtt.push(member.as_str());
                }
            }
            _ => {}
        }
    }
    if !any_checked {
        return None;
    }
    scored.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(right.1)));
    scored
        .first()
        .map(|(_, member)| (*member).to_string())
        .or_else(|| {
            alive_without_rtt
                .first()
                .map(|member| (*member).to_string())
        })
        .or_else(|| group.members.first().cloned())
}

/// Flat global leaf pool: up to [`GROUP_PROBE_CONCURRENCY`] probes in flight.
///
/// When `on_result` is set it is invoked as each leaf finishes (unordered).
pub(crate) async fn probe_leaves_pooled(
    engine: &Arc<PolicyEngine>,
    group: &Arc<GroupDef>,
    leaves: Vec<String>,
    resolver: Option<Arc<DnsResolver>>,
    mut on_result: Option<&mut (dyn FnMut(GroupProbeResult) + Send)>,
) -> Result<Vec<GroupProbeResult>> {
    if leaves.is_empty() {
        return Ok(Vec::new());
    }

    let mut pending = leaves.into_iter().enumerate();
    let mut probes = tokio::task::JoinSet::new();
    let mut indexed_results = Vec::new();

    for _ in 0..GROUP_PROBE_CONCURRENCY {
        let Some((index, member)) = pending.next() else {
            break;
        };
        spawn_indexed_probe(&mut probes, engine, group, index, member, resolver.clone());
    }

    while let Some(joined) = probes.join_next().await {
        let (index, result) =
            joined.map_err(|error| anyhow::anyhow!("group probe task failed: {error}"))?;
        if let Some(cb) = on_result.as_mut() {
            cb(result.clone());
        }
        indexed_results.push((index, result));
        if let Some((index, member)) = pending.next() {
            spawn_indexed_probe(&mut probes, engine, group, index, member, resolver.clone());
        }
    }

    indexed_results.sort_by_key(|(index, _)| *index);
    Ok(indexed_results
        .into_iter()
        .map(|(_, result)| result)
        .collect())
}

fn spawn_indexed_probe(
    probes: &mut tokio::task::JoinSet<(usize, GroupProbeResult)>,
    engine: &Arc<PolicyEngine>,
    group: &Arc<GroupDef>,
    index: usize,
    member: String,
    resolver: Option<Arc<DnsResolver>>,
) {
    let engine = Arc::clone(engine);
    let group = Arc::clone(group);
    probes.spawn(async move {
        let started = Instant::now();
        let (outcome, udp) = engine
            .probe_member_health(group.as_ref(), &member, resolver)
            .await;
        let result = match outcome {
            Ok(latency_ms) => GroupProbeResult {
                member,
                ok: true,
                latency_ms: Some(latency_ms),
                error: None,
                udp,
            },
            Err(error) => GroupProbeResult {
                member,
                ok: false,
                latency_ms: Some(started.elapsed().as_millis() as u64),
                error: Some(probe_error_detail(&error)),
                udp,
            },
        };
        (index, result)
    });
}

fn probe_error_detail(error: &anyhow::Error) -> String {
    format!("{error:#}")
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(512)
        .collect()
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn duration_millis(duration: Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}

fn instant_from_unix_ms(saved: u64, now: Instant, now_unix_ms: u64) -> Option<Instant> {
    now.checked_sub(Duration::from_millis(now_unix_ms.saturating_sub(saved)))
}

fn unix_ms_for_instant(at: Instant, now: Instant, now_unix_ms: u64) -> u64 {
    now_unix_ms.saturating_sub(now.saturating_duration_since(at).as_millis() as u64)
}

fn configured_group_member<'a>(group: &'a GroupDef, member: &str) -> Option<&'a str> {
    group
        .members
        .iter()
        .chain(group.default_member.iter())
        .find(|candidate| candidate.eq_ignore_ascii_case(member))
        .map(String::as_str)
}

fn restore_group_choice(
    choices: &mut HashMap<String, String>,
    group: &GroupDef,
    saved: Option<&str>,
) {
    if let Some(member) = saved.and_then(|member| configured_group_member(group, member)) {
        choices.insert(group.name.clone(), member.to_string());
    }
}

fn retransmission_source_from_str(value: &str) -> TcpRetransmissionSource {
    match value {
        "linux-tcp-info" => TcpRetransmissionSource::LinuxTcpInfo,
        "unsupported-platform" => TcpRetransmissionSource::UnsupportedPlatform,
        "unsupported-transport" => TcpRetransmissionSource::UnsupportedTransport,
        "sampling-error" => TcpRetransmissionSource::SamplingError,
        _ => TcpRetransmissionSource::NotObserved,
    }
}

fn health_key(group: &str, member: &str) -> String {
    format!("{group}\\0{member}")
}

fn resolve_member_probe_snapshot(
    table: &PolicyTable,
    state: &GroupRuntimeState,
    group: &GroupDef,
    member: &str,
    visited: &mut HashSet<String>,
    depth: u8,
) -> Option<GroupProbeSnapshot> {
    if let Some(snapshot) = state
        .health
        .get(&health_key(&group.name, member))
        .and_then(|health| health.last_probe.clone())
    {
        return Some(snapshot);
    }
    if depth >= MAX_POLICY_CHAIN_HOPS {
        return None;
    }

    let nested = table.find_group(member)?;
    let identity = policy_identity_key(&nested.name);
    if !visited.insert(identity.clone()) {
        return None;
    }

    if let Some(selected) = current_probe_choice(nested, state)
        && let Some(snapshot) = resolve_member_probe_snapshot(
            table,
            state,
            nested,
            &selected,
            visited,
            depth.saturating_add(1),
        )
    {
        visited.remove(&identity);
        return Some(snapshot);
    }

    let mut best = None;
    for candidate in nested.members.iter().chain(nested.default_member.iter()) {
        let Some(snapshot) = resolve_member_probe_snapshot(
            table,
            state,
            nested,
            candidate,
            visited,
            depth.saturating_add(1),
        ) else {
            continue;
        };
        if probe_snapshot_is_better(best.as_ref(), &snapshot) {
            best = Some(snapshot);
        }
    }
    visited.remove(&identity);
    best
}

fn resolve_member_udp_probe_snapshot(
    table: &PolicyTable,
    state: &GroupRuntimeState,
    group: &GroupDef,
    member: &str,
    visited: &mut HashSet<String>,
    depth: u8,
) -> Option<GroupUdpProbeSnapshot> {
    if let Some(snapshot) = state
        .health
        .get(&health_key(&group.name, member))
        .and_then(|health| health.last_udp_probe.clone())
    {
        return Some(snapshot);
    }
    if depth >= MAX_POLICY_CHAIN_HOPS {
        return None;
    }

    let nested = table.find_group(member)?;
    let identity = policy_identity_key(&nested.name);
    if !visited.insert(identity.clone()) {
        return None;
    }
    if let Some(selected) = current_probe_choice(nested, state)
        && let Some(snapshot) = resolve_member_udp_probe_snapshot(
            table,
            state,
            nested,
            &selected,
            visited,
            depth.saturating_add(1),
        )
    {
        visited.remove(&identity);
        return Some(snapshot);
    }

    let mut best = None;
    for candidate in nested.members.iter().chain(nested.default_member.iter()) {
        let Some(snapshot) = resolve_member_udp_probe_snapshot(
            table,
            state,
            nested,
            candidate,
            visited,
            depth.saturating_add(1),
        ) else {
            continue;
        };
        if udp_probe_snapshot_is_better(best.as_ref(), &snapshot) {
            best = Some(snapshot);
        }
    }
    visited.remove(&identity);
    best
}

fn current_probe_choice(group: &GroupDef, state: &GroupRuntimeState) -> Option<String> {
    if let Some(selected) = state.selected.get(&group.name) {
        return Some(selected.clone());
    }
    match group.kind {
        GroupKind::Select | GroupKind::Other => group
            .default_member
            .clone()
            .or_else(|| group.members.first().cloned()),
        GroupKind::Subnet => subnet_group_member(group),
        GroupKind::Fallback => group
            .members
            .iter()
            .find(|member| {
                state
                    .health
                    .get(&health_key(&group.name, member))
                    .is_none_or(|health| health.alive)
            })
            .cloned()
            .or_else(|| group.members.first().cloned())
            .or_else(|| group.default_member.clone()),
        GroupKind::UrlTest => url_test_order(group, state)
            .into_iter()
            .next()
            .or_else(|| group.default_member.clone()),
        GroupKind::Smart => state
            .smart_last_selected
            .get(&group.name)
            .cloned()
            .or_else(|| group.members.first().cloned())
            .or_else(|| group.default_member.clone()),
        GroupKind::LoadBalance => None,
    }
}

fn probe_snapshot_is_better(
    current: Option<&GroupProbeSnapshot>,
    candidate: &GroupProbeSnapshot,
) -> bool {
    let Some(current) = current else {
        return true;
    };
    match (current.ok, candidate.ok) {
        (false, true) => true,
        (true, false) => false,
        (true, true) => {
            candidate.latency_ms.unwrap_or(u64::MAX) < current.latency_ms.unwrap_or(u64::MAX)
        }
        (false, false) => candidate.checked_at_unix_ms > current.checked_at_unix_ms,
    }
}

fn udp_probe_snapshot_is_better(
    current: Option<&GroupUdpProbeSnapshot>,
    candidate: &GroupUdpProbeSnapshot,
) -> bool {
    let Some(current) = current else {
        return true;
    };
    match (current.ok, candidate.ok) {
        (false, true) => true,
        (true, false) => false,
        (true, true) => {
            candidate.latency_ms.unwrap_or(u64::MAX) < current.latency_ms.unwrap_or(u64::MAX)
        }
        (false, false) => candidate.checked_at_unix_ms > current.checked_at_unix_ms,
    }
}

fn migrate_group_choice(
    previous_choices: &HashMap<String, String>,
    choices: &mut HashMap<String, String>,
    previous_group: &GroupDef,
    group: &GroupDef,
) {
    let Some(previous_choice) = previous_choices.get(&previous_group.name) else {
        return;
    };
    let Some(choice) = group
        .members
        .iter()
        .chain(group.default_member.iter())
        .find(|candidate| candidate.eq_ignore_ascii_case(previous_choice))
    else {
        return;
    };
    choices.insert(group.name.clone(), choice.clone());
}

fn probe_test_url<'a>(leaf: &'a LeafPolicy, global: &'a str) -> &'a str {
    leaf.test_url.as_deref().unwrap_or(global)
}

fn uses_native_tailscale_probe(leaf: &LeafPolicy) -> bool {
    matches!(
        &leaf.outbound,
        Outbound::Tailscale(config) if leaf.test_url.is_none() && config.uses_native_probe()
    )
}

fn uses_native_wireguard_probe(leaf: &LeafPolicy) -> bool {
    matches!(
        &leaf.outbound,
        Outbound::WireGuard(config) if leaf.test_url.is_none() && config.uses_native_probe()
    )
}

fn probe_timeout(leaf: &LeafPolicy, global: Duration) -> Duration {
    // Group `timeout=` filters candidates by their measured score; it never
    // changes the wall-clock budget of an individual probe.
    leaf.test_timeout.unwrap_or(global)
}

fn fnv_hash(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn choose_random_load_balance_member(
    pool: &[String],
    mut sample_index: impl FnMut(usize) -> usize,
) -> Option<String> {
    if pool.is_empty() {
        return None;
    }
    let index = sample_index(pool.len());
    debug_assert!(
        index < pool.len(),
        "random source returned an invalid index"
    );
    pool.get(index).cloned()
}

/// Probe through the same policy resolution path as real traffic, including
/// nested groups and `underlying-proxy`. A direct HTTP proxy keeps its native
/// absolute-form request behavior for plain HTTP test URLs.
///
/// Timing matches Surge `SGProxyTest` standard URL test (policy list /
/// “重新测速”), recovered from 6.8.0:
///
/// 1. Dial/TLS/protocol handshake (connector setup) — **not** scored.
/// 2. **First** `HEAD` on the ready connector (warm-up / `round-one-total`).
/// 3. If the response allows keep-alive reuse → **“Start second test”**:
///    second `HEAD` on the same stream; score = that exchange only.
/// 4. If reuse is impossible → fall back to the first HEAD timing (Surge also
///    warns the result is inaccurate without reuse).
/// 5. Any HTTP status counts; floor 1 ms.
///
/// See `docs/notes/024-proxy-test-rtt-alignment.md`.
async fn probe_policy_url(
    engine: &Arc<PolicyEngine>,
    policy: &str,
    test_url: &str,
    resolver: Option<Arc<DnsResolver>>,
) -> Result<u64> {
    if engine
        .table
        .find_leaf(policy)
        .is_some_and(|leaf| leaf.outbound.is_reject())
    {
        bail!("reject");
    }
    probe_policy_without_group(engine, policy, test_url, resolver).await
}

async fn probe_policy_without_group(
    engine: &Arc<PolicyEngine>,
    policy: &str,
    test_url: &str,
    resolver: Option<Arc<DnsResolver>>,
) -> Result<u64> {
    let (host, port, path, is_https_url) = parse_http_url_ex(test_url)?;
    let resolved_addresses = resolver.clone().map_or_else(
        || ResolvedAddresses::Unresolved,
        ResolvedAddresses::deferred,
    );
    let (mut stream, forward) = if is_https_url {
        let stream = engine
            .dial_with_resolution(
                policy,
                &host,
                port,
                resolved_addresses,
                resolver.clone(),
                None,
            )
            .await
            .with_context(|| format!("probe policy `{policy}`"))?;
        (stream, None)
    } else {
        let dial = engine
            .dial_http_with_resolution(policy, &host, port, resolved_addresses, resolver, None)
            .await
            .with_context(|| format!("probe policy `{policy}`"))?;
        (dial.stream, dial.forward)
    };
    let target = if forward.is_some() { test_url } else { &path };
    let req = build_probe_request(target, &host, forward.as_ref());
    let round1_start = Instant::now();
    stream.write_all(req.as_bytes()).await?;
    let _ = stream.flush().await;
    let round1_headers = read_http_response_headers(&mut stream).await?;
    let round1_ms = (round1_start.elapsed().as_millis() as u64).max(1);
    if !response_allows_connection_reuse(&round1_headers) {
        return Ok(round1_ms);
    }
    let round2_start = Instant::now();
    stream.write_all(req.as_bytes()).await?;
    let _ = stream.flush().await;
    let _ = read_http_response_headers(&mut stream).await?;
    Ok((round2_start.elapsed().as_millis() as u64).max(1))
}

async fn probe_policy(
    engine: &Arc<PolicyEngine>,
    group: &GroupDef,
    policy: &str,
    test_url: &str,
    resolver: Option<Arc<DnsResolver>>,
) -> Result<u64> {
    let (host, port, path, is_https_url) = parse_http_url_ex(test_url)?;
    let resolved_addresses = resolver.clone().map_or_else(
        || ResolvedAddresses::Unresolved,
        ResolvedAddresses::deferred,
    );
    let group_underlying = group
        .members
        .iter()
        .any(|member| member.eq_ignore_ascii_case(policy))
        .then_some(group.underlying.as_deref())
        .flatten();
    // Connector setup (TCP/TLS/proxy handshake) — outside measured RTT.
    let (mut stream, forward) = if is_https_url {
        let stream = if group_underlying.is_some() {
            engine
                .dial_group_member(
                    policy,
                    group_underlying,
                    &host,
                    port,
                    vec![group.name.clone()],
                    DialContext {
                        target_addresses: resolved_addresses,
                        probe_resolver: resolver.clone(),
                        proxy_target: None,
                        group_underlying: None,
                    },
                )
                .await
        } else {
            engine
                .dial_with_resolution(
                    policy,
                    &host,
                    port,
                    resolved_addresses,
                    resolver.clone(),
                    None,
                )
                .await
        };
        (
            stream.with_context(|| format!("probe policy `{policy}`"))?,
            None,
        )
    } else {
        let dial = if group_underlying.is_some() {
            engine
                .dial_http_group_member(
                    policy,
                    group_underlying,
                    &host,
                    port,
                    vec![group.name.clone()],
                    DialContext {
                        target_addresses: resolved_addresses,
                        probe_resolver: resolver,
                        proxy_target: None,
                        group_underlying: None,
                    },
                )
                .await
        } else {
            engine
                .dial_http_with_resolution(policy, &host, port, resolved_addresses, resolver, None)
                .await
        }
        .with_context(|| format!("probe policy `{policy}`"))?;
        (dial.stream, dial.forward)
    };
    let target = if forward.is_some() { test_url } else { &path };
    let req = build_probe_request(target, &host, forward.as_ref());

    // Round 1: warm-up HEAD (may pay remote DNS / origin connect / cold path).
    let round1_start = Instant::now();
    stream.write_all(req.as_bytes()).await?;
    let _ = stream.flush().await;
    let round1_headers = read_http_response_headers(&mut stream).await?;
    let round1_ms = (round1_start.elapsed().as_millis() as u64).max(1);
    if !response_allows_connection_reuse(&round1_headers) {
        debug!(%policy, "probe: no keep-alive after first HEAD; using round-1 RTT");
        return Ok(round1_ms);
    }

    // Round 2: Surge "Start second test" on the reused connector — reported score.
    // Bound reuse tightly: some tunnels advertise keep-alive but hang on a second
    // request; burning the whole test-timeout would mark a healthy node dead.
    let round2_budget = Duration::from_millis(round1_ms.saturating_mul(5).clamp(800, 5_000));
    let round2 = timeout(round2_budget, async {
        let started = Instant::now();
        stream.write_all(req.as_bytes()).await?;
        let _ = stream.flush().await;
        read_http_response_headers(&mut stream).await?;
        Ok::<u64, anyhow::Error>((started.elapsed().as_millis() as u64).max(1))
    })
    .await;
    match round2 {
        Ok(Ok(ms)) => Ok(ms),
        Ok(Err(error)) => {
            debug!(%policy, %error, "probe: second HEAD failed; using round-1 RTT");
            Ok(round1_ms)
        }
        Err(_) => {
            debug!(
                %policy,
                round1_ms,
                budget_ms = round2_budget.as_millis(),
                "probe: second HEAD timed out; using round-1 RTT"
            );
            Ok(round1_ms)
        }
    }
}

async fn probe_udp_policy(
    engine: &Arc<PolicyEngine>,
    group: &GroupDef,
    policy: &str,
    target: &crate::runtime::general::UdpProbeTarget,
    probe_timeout: Duration,
    resolver: Option<Arc<DnsResolver>>,
) -> Result<u64> {
    probe_udp_policy_at_port(
        engine,
        Some(group),
        policy,
        target,
        53,
        probe_timeout,
        resolver,
    )
    .await
}

async fn probe_udp_policy_at_port(
    engine: &Arc<PolicyEngine>,
    group: Option<&GroupDef>,
    policy: &str,
    target: &crate::runtime::general::UdpProbeTarget,
    server_port: u16,
    probe_timeout: Duration,
    resolver: Option<Arc<DnsResolver>>,
) -> Result<u64> {
    let server = target.server.to_string();
    let query = crate::runtime::dns::build_probe_query(&target.hostname)?;
    let override_leaf = group.and_then(|group| {
        group
            .members
            .iter()
            .any(|member| member.eq_ignore_ascii_case(policy))
            .then(|| engine.concrete_member_with_underlying(policy, group.underlying.as_deref()))
            .flatten()
            .map(|leaf| (group.name.clone(), leaf))
    });
    let datagram = if let Some((group_name, (leaf_name, leaf))) = override_leaf {
        crate::runtime::udp_relay::open_leaf_probe_datagram(
            engine,
            &leaf_name,
            leaf,
            vec![group_name],
            probe_timeout,
            engine.dial_options(),
            resolver,
        )
        .await
    } else {
        crate::runtime::udp_relay::open_policy_probe_datagram(
            engine,
            policy,
            &server,
            Vec::new(),
            probe_timeout,
            engine.dial_options(),
            resolver,
        )
        .await
    };
    let mut datagram = datagram.with_context(|| format!("open UDP probe policy `{policy}`"))?;

    let started = Instant::now();
    datagram
        .send(server, server_port, query.clone())
        .await
        .with_context(|| format!("send UDP DNS probe through policy `{policy}`"))?;
    loop {
        let (_, port, response) = datagram
            .recv()
            .await
            .with_context(|| format!("receive UDP DNS probe through policy `{policy}`"))?;
        if port != server_port {
            continue;
        }
        crate::runtime::dns::validate_probe_response(&query, &response)
            .with_context(|| format!("invalid UDP DNS response through policy `{policy}`"))?;
        return Ok((started.elapsed().as_millis() as u64).max(1));
    }
}

fn build_probe_request(target: &str, host: &str, forward: Option<&HttpForwardMetadata>) -> String {
    let configured_headers = forward.map_or(&[][..], |forward| forward.headers.as_slice());
    let replaces = |name: &str| {
        configured_headers
            .iter()
            .any(|header| header.name.eq_ignore_ascii_case(name))
    };
    // Surge binary CFStrings: `HEAD %@ HTTP/1.1\r\n`, `Host: %@\r\n`,
    // `Accept: */*\r\n`, `Connection: keep-alive\r\n`.
    let mut req = format!("HEAD {target} HTTP/1.1\r\n");
    if !replaces("host") {
        req.push_str(&format!("Host: {host}\r\n"));
    }
    if !replaces("user-agent") {
        // Keep a short UA; Surge uses CFNetwork on Apple platforms.
        req.push_str("User-Agent: Surge iOS/3020\r\n");
    }
    if !replaces("accept") {
        req.push_str("Accept: */*\r\n");
    }
    if !replaces("connection") {
        req.push_str("Connection: keep-alive\r\n");
    }
    if !replaces("proxy-authorization")
        && let Some(forward) = forward
        && let (Some(u), Some(p)) = (forward.username.as_deref(), forward.password.as_deref())
    {
        // reuse outbound base64 via simple inline
        let token = {
            use crate::runtime::outbound::base64_encode_basic;
            base64_encode_basic(&format!("{u}:{p}"))
        };
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    for header in configured_headers {
        req.push_str(&header.name);
        req.push_str(": ");
        req.push_str(&header.value);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    req
}

/// Read a full HTTP/1.x response header block (through CRLFCRLF) and validate
/// the status line. Required so keep-alive reuse can issue a second HEAD.
async fn read_http_response_headers<S>(stream: &mut S) -> Result<String>
where
    S: AsyncRead + Unpin,
{
    const MAX_HEADERS: usize = 16 * 1024;
    let mut buf = Vec::with_capacity(256);
    loop {
        let mut byte = [0u8; 1];
        let read = stream.read(&mut byte).await?;
        if read == 0 {
            bail!("probe response ended before complete headers");
        }
        buf.push(byte[0]);
        if buf.len() > MAX_HEADERS {
            bail!("probe HTTP headers too large");
        }
        if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
            break;
        }
        // Also accept bare LF-separated headers from lenient test servers.
        if buf.len() >= 2 && &buf[buf.len() - 2..] == b"\n\n" {
            break;
        }
    }
    let headers = String::from_utf8(buf).context("probe headers are not UTF-8")?;
    let status_line = headers
        .lines()
        .next()
        .context("probe response missing status line")?;
    validate_http_status_line(status_line)?;
    Ok(headers)
}

/// Whether the origin/proxy response permits a second HEAD on the same stream.
/// Surge only starts the scored second test when connection reuse is available.
fn response_allows_connection_reuse(headers: &str) -> bool {
    let mut connection_close = false;
    let mut http10 = false;
    for (idx, line) in headers.lines().enumerate() {
        let line = line.trim_end_matches('\r');
        if idx == 0 {
            http10 = line.starts_with("HTTP/1.0");
            continue;
        }
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("connection")
        {
            let value = value.trim();
            if value.eq_ignore_ascii_case("close") {
                connection_close = true;
            }
            // explicit keep-alive always allows reuse when not close
            if value.eq_ignore_ascii_case("keep-alive") {
                return true;
            }
        }
    }
    // HTTP/1.1 defaults to persistent connections unless Connection: close.
    !connection_close && !http10
}

fn validate_http_status_line(line: &str) -> Result<()> {
    let mut parts = line.trim_end_matches(['\r', '\n']).split_whitespace();
    let version = parts.next().context("probe status line missing version")?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        bail!("invalid probe HTTP version `{version}`");
    }
    let raw_status = parts.next().context("probe status line missing status")?;
    if raw_status.len() != 3 || !raw_status.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("invalid probe HTTP status `{raw_status}`");
    }
    // Parse for shape only. Surge accepts any HTTP response, including errors:
    // "The test only cares about whether receiving a response data, even if
    // the response is an HTTP error."
    let _status: u16 = raw_status.parse()?;
    Ok(())
}

fn parse_http_url_ex(url: &str) -> Result<(String, u16, String, bool)> {
    let url = url.trim();
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http", r)
    } else {
        ("http", url)
    };
    let is_https = scheme == "https";
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let default_port = if is_https { 443 } else { 80 };
    if let Some((h, p)) = hostport.rsplit_once(':')
        && p.chars().all(|c| c.is_ascii_digit())
    {
        return Ok((
            h.to_string(),
            p.parse().unwrap_or(default_port),
            path.to_string(),
            is_https,
        ));
    }
    Ok((
        hostport.to_string(),
        default_port,
        path.to_string(),
        is_https,
    ))
}

/// Pure helpers for unit tests.
#[cfg(test)]
pub fn order_by_rtt(members: &[(String, Option<u64>, bool)]) -> Vec<String> {
    let mut v: Vec<_> = members
        .iter()
        .filter(|(_, _, alive)| *alive)
        .map(|(m, rtt, _)| (m.clone(), rtt.unwrap_or(u64::MAX / 4)))
        .collect();
    v.sort_by_key(|(_, rtt)| *rtt);
    v.into_iter().map(|(m, _)| m).collect()
}

#[cfg(test)]
pub fn sticky_index(host: &str, n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    (fnv_hash(host) as usize) % n
}

#[cfg(test)]
mod tests;
