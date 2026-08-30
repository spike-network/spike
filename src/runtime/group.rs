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
mod tests {
    use super::*;
    use crate::profile::{BUILTIN_REJECT_POLICIES, ParseOptions, parse_str};
    use crate::runtime::router::{RequestMeta, Router};
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use tokio::net::TcpListener;

    fn engine_from_profile(source: &str) -> Arc<PolicyEngine> {
        let profile = parse_str(
            source,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap())
    }

    #[test]
    fn capture_interface_updates_without_overriding_leaf_binding() {
        let profile = parse_str(
            "[Proxy]\nBound = direct, interface=en2\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let initial = outbound::InterfaceBinding::new("en0", false, true).unwrap();
        let engine = PolicyEngine::with_dial_opts(
            PolicyTable::from_profile(&profile).unwrap(),
            outbound::DialOptions::default().with_interface(Some(initial)),
        );
        assert_eq!(engine.dial_options().interface, Some(initial));

        let updated = outbound::InterfaceBinding::new("en1", false, true).unwrap();
        engine.update_capture_interface(Some(updated));
        assert_eq!(engine.dial_options().interface, Some(updated));
        let leaf = engine.table().find_leaf("Bound").unwrap();
        assert_eq!(
            leaf.physical_dial_options(engine.dial_options())
                .interface
                .unwrap()
                .name(),
            "en2"
        );
    }

    #[tokio::test]
    async fn compatible_probe_state_survives_engine_reload() {
        let previous = engine_from_profile(
            "[Proxy]\n\
             Keep = direct\n\
             Remove = direct\n\
             [Proxy Group]\n\
             Auto = url-test, Keep, Remove\n",
        );
        let previous_group = previous.table().find_group("Auto").unwrap().clone();
        previous.mark_alive("Auto", "Keep", Some(42)).await;
        previous
            .record_probe_snapshot(
                &previous_group,
                "Keep",
                GroupProbeSnapshot {
                    ok: true,
                    latency_ms: Some(42),
                    checked_at_unix_ms: 123,
                },
            )
            .await;
        previous
            .record_udp_probe_snapshot(
                &previous_group,
                "Keep",
                GroupUdpProbeSnapshot {
                    ok: true,
                    latency_ms: Some(61),
                    checked_at_unix_ms: 124,
                },
            )
            .await;
        previous.set_url_test_winner("Auto", "Keep").await;
        previous
            .state
            .write()
            .await
            .last_eval
            .insert("Auto".into(), Instant::now());

        let current = engine_from_profile(
            "[Proxy]\n\
             Keep = direct\n\
             New = direct\n\
             [Proxy Group]\n\
             Auto = url-test, Keep, New\n",
        );
        current
            .inherit_compatible_group_state(previous.as_ref())
            .await;

        let current_group = current.table().find_group("Auto").unwrap();
        let snapshots = current.group_probe_snapshots(current_group).await;
        assert_eq!(
            snapshots.get("Keep"),
            Some(&GroupProbeSnapshot {
                ok: true,
                latency_ms: Some(42),
                checked_at_unix_ms: 123,
            })
        );
        assert!(!snapshots.contains_key("New"));
        assert_eq!(
            current
                .group_udp_probe_snapshots(current_group)
                .await
                .get("Keep")
                .and_then(|snapshot| snapshot.latency_ms),
            Some(61)
        );
        assert_eq!(
            current.current_selection("Auto").await.as_deref(),
            Some("Keep")
        );
        let state = current.state.read().await;
        assert!(state.last_eval.contains_key("Auto"));
        assert_eq!(
            state
                .health
                .get(&health_key("Auto", "Keep"))
                .and_then(|health| health.rtt_ms),
            Some(42)
        );
        assert!(!state.health.contains_key(&health_key("Auto", "Remove")));
    }

    #[tokio::test]
    async fn automatic_group_runtime_state_survives_process_restart() {
        let source = "[Proxy]\nLeaf = direct\n[Proxy Group]\nSmart = smart, Leaf\n";
        let previous = engine_from_profile(source);
        let group = previous.table().find_group("Smart").unwrap().clone();
        previous.mark_alive("Smart", "Leaf", Some(42)).await;
        previous
            .record_probe_snapshot(
                &group,
                "Leaf",
                GroupProbeSnapshot {
                    ok: true,
                    latency_ms: Some(42),
                    checked_at_unix_ms: unix_time_ms(),
                },
            )
            .await;
        previous
            .record_smart_handshake_success("Smart", "Leaf", Duration::from_millis(8))
            .await;
        previous
            .record_smart_first_rx(
                "Smart",
                "Leaf",
                "site.example.test",
                "TCP",
                Duration::from_millis(19),
            )
            .await;
        previous
            .state
            .write()
            .await
            .last_eval
            .insert("Smart".into(), Instant::now());

        let persisted = previous.group_runtime_state().await;
        let current = engine_from_profile(source);
        current.restore_group_runtime_state(&persisted).await;

        let report = current.smart_group_report(&group).await.unwrap();
        assert_eq!(report.last_selected.as_deref(), Some("Leaf"));
        assert_eq!(report.site_records, 1);
        assert_eq!(report.members[0].last_test_ms, Some(42));
        assert!(report.members[0].first_data_delay_ms.is_some());
        assert!(report.members[0].use_score > 0.0);
        assert!(current.state.read().await.last_eval.contains_key("Smart"));
    }

    #[tokio::test]
    async fn nested_group_probe_snapshot_resolves_through_multiple_groups() {
        let engine = engine_from_profile(
            "[Proxy]\n\
             LeafA = direct\n\
             LeafB = direct\n\
             [Proxy Group]\n\
             Bottom = select, LeafA, LeafB\n\
             Middle = select, Bottom\n\
             Top = select, Middle\n",
        );
        let top = engine.table().find_group("Top").unwrap().clone();
        engine
            .record_probe_snapshot(
                &top,
                "LeafA",
                GroupProbeSnapshot {
                    ok: true,
                    latency_ms: Some(17),
                    checked_at_unix_ms: 456,
                },
            )
            .await;

        let top_snapshots = engine.group_probe_snapshots(&top).await;
        assert_eq!(
            top_snapshots.get("Middle"),
            Some(&GroupProbeSnapshot {
                ok: true,
                latency_ms: Some(17),
                checked_at_unix_ms: 456,
            })
        );
        let middle = engine.table().find_group("Middle").unwrap();
        assert_eq!(
            engine
                .group_probe_snapshots(middle)
                .await
                .get("Bottom")
                .and_then(|snapshot| snapshot.latency_ms),
            Some(17)
        );
    }

    #[tokio::test]
    async fn expand_probe_targets_uses_select_choice_and_all_automatic_members() {
        let engine = engine_from_profile(
            "[Proxy]\n\
             LeafA = direct\n\
             LeafB = direct\n\
             LeafC = direct\n\
             [Proxy Group]\n\
             Chosen = select, LeafA, LeafB\n\
             Automatic = load-balance, LeafB, LeafC\n\
             Parent = select, Chosen, Automatic\n",
        );
        engine.select_member("Chosen", "LeafB").await.unwrap();
        engine.select_member("Parent", "Automatic").await.unwrap();

        let expanded = engine.expand_probe_targets(vec!["Parent".into()]).await;
        assert_eq!(expanded, vec!["LeafB", "LeafC"]);
        let selected = engine.expand_probe_targets(vec!["Chosen".into()]).await;
        assert_eq!(selected, vec!["LeafB"]);
        let leaf = engine.expand_probe_targets(vec!["LeafA".into()]).await;
        assert_eq!(leaf, vec!["LeafA"]);
    }

    #[tokio::test]
    async fn nested_auto_groups_keep_manual_override_after_parent_finalize() {
        let engine = engine_from_profile(
            "[Proxy]\n\
             Dead = direct\n\
             Fast = direct\n\
             Slow = direct\n\
             [Proxy Group]\n\
             NestedSmart = smart, Dead, Fast, Slow\n\
             NestedUrl = url-test, Dead, Fast, Slow\n\
             NestedFallback = fallback, Dead, Fast, Slow\n\
             Parent = select, NestedSmart, NestedUrl, NestedFallback\n",
        );

        // Simulate a prior sticky/failed selection on nested auto groups.
        engine.set_smart_last_selected("NestedSmart", "Dead").await;
        engine.set_url_test_winner("NestedUrl", "Dead").await;
        engine.select_member("NestedSmart", "Dead").await.unwrap();
        engine.select_member("NestedUrl", "Dead").await.unwrap();
        engine
            .select_member("NestedFallback", "Dead")
            .await
            .unwrap();

        // Parent-scoped probe results (as Test all stores them) plus fan-out.
        engine.mark_dead("Parent", "Dead").await;
        engine
            .fanout_probe_health("Parent", "Dead", false, None)
            .await;
        engine.mark_alive("Parent", "Fast", Some(40)).await;
        engine
            .fanout_probe_health("Parent", "Fast", true, Some(40))
            .await;
        engine.mark_alive("Parent", "Slow", Some(200)).await;
        engine
            .fanout_probe_health("Parent", "Slow", true, Some(200))
            .await;

        let parent = engine.table().find_group("Parent").unwrap().clone();
        engine.finalize_group_test(&parent).await;

        for group in ["NestedSmart", "NestedUrl", "NestedFallback"] {
            assert_eq!(
                engine.current_override(group).await.as_deref(),
                Some("Dead"),
                "{group} dropped its strict override after a failed probe"
            );
            assert_eq!(
                engine.current_selection(group).await.as_deref(),
                Some("Dead"),
                "{group} silently fell back after a failed probe"
            );
            let error = engine
                .dial(group, "127.0.0.1", 1)
                .await
                .err()
                .expect("strict override must fail instead of trying another member");
            assert!(
                !error.to_string().is_empty(),
                "strict override error was empty"
            );
        }
    }

    #[tokio::test]
    async fn nested_group_health_uses_selected_policy_or_load_balance_mean() {
        let engine = engine_from_profile(
            "[Proxy]\n\
             A = direct\n\
             B = direct\n\
             [Proxy Group]\n\
             Selected = select, A, B\n\
             Balanced = load-balance, A, B\n\
             Parent = url-test, Selected, Balanced\n",
        );
        engine.select_member("Selected", "B").await.unwrap();
        engine.mark_alive("Selected", "A", Some(10)).await;
        engine.mark_alive("Selected", "B", Some(40)).await;
        engine.mark_alive("Balanced", "A", Some(20)).await;
        engine.mark_alive("Balanced", "B", Some(60)).await;

        let parent = engine.table().find_group("Parent").unwrap();
        engine.finalize_group_test(parent).await;
        let state = engine.state.read().await;
        assert_eq!(
            state
                .health
                .get(&health_key("Parent", "Selected"))
                .and_then(|health| health.rtt_ms),
            Some(40)
        );
        assert_eq!(
            state
                .health
                .get(&health_key("Parent", "Balanced"))
                .and_then(|health| health.rtt_ms),
            Some(40)
        );
    }

    fn smart_site_record(
        member: &str,
        success: bool,
        delay_ms: Option<u64>,
        recorded_at: Instant,
    ) -> SmartSiteRecord {
        SmartSiteRecord {
            member: member.to_string(),
            success,
            delay_ms,
            recorded_at,
        }
    }

    fn install_probe_batch_hook(engine: &PolicyEngine) -> Arc<ProbeBatchTestHook> {
        let hook = Arc::new(ProbeBatchTestHook::default());
        *engine
            .probe_batch_test_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::clone(&hook));
        hook
    }

    async fn wait_for_probe_starts(hook: &ProbeBatchTestHook, expected: u64) {
        tokio::time::timeout(Duration::from_secs(1), hook.wait_for_starts(expected))
            .await
            .expect("probe batch did not start");
    }

    async fn wait_for_probe_flight(engine: &PolicyEngine, group: &str) {
        let flight = engine
            .probe_flights
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&policy_identity_key(group))
            .cloned();
        if let Some(flight) = flight {
            tokio::time::timeout(Duration::from_secs(1), flight.wait())
                .await
                .expect("probe flight did not complete");
        }
    }

    #[test]
    fn group_probe_cache_snapshot_reports_freshness_and_deadline() {
        let now = Instant::now();
        let interval = Duration::from_secs(60);

        let missing = GroupProbeCacheSnapshot::new(None, interval, now);
        assert_eq!(missing.state, GroupProbeCacheState::Missing);
        assert_eq!(missing.age, None);
        assert_eq!(missing.due_in, None);

        let fresh =
            GroupProbeCacheSnapshot::new(now.checked_sub(Duration::from_secs(15)), interval, now);
        assert_eq!(fresh.state, GroupProbeCacheState::Fresh);
        assert_eq!(fresh.age, Some(Duration::from_secs(15)));
        assert_eq!(fresh.due_in, Some(Duration::from_secs(45)));
        assert_eq!(fresh.probe_mode(true), "reuse_cached_health");

        let due =
            GroupProbeCacheSnapshot::new(now.checked_sub(Duration::from_secs(61)), interval, now);
        assert_eq!(due.state, GroupProbeCacheState::Due);
        assert_eq!(due.age, Some(Duration::from_secs(61)));
        assert_eq!(due.due_in, Some(Duration::ZERO));
        assert_eq!(due.probe_mode(true), "wait_for_probe");
        assert_eq!(due.probe_mode(false), "request_background_probe");
    }

    #[tokio::test]
    async fn background_probe_kicks_are_single_flight_and_respect_interval() {
        let engine = engine_from_profile("[Proxy Group]\nAuto = url-test, REJECT, interval=60\n");
        let group = engine.table().find_group("auto").unwrap().clone();
        let hook = install_probe_batch_hook(&engine);

        for _ in 0..32 {
            engine.kick_background_probes(&group, None);
        }
        wait_for_probe_starts(&hook, 1).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(hook.starts.load(Ordering::SeqCst), 1);

        hook.release();
        wait_for_probe_flight(&engine, "AUTO").await;
        assert!(engine.state.read().await.last_eval.contains_key("Auto"));

        for _ in 0..8 {
            engine.kick_background_probes(&group, None);
        }
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(hook.starts.load(Ordering::SeqCst), 1);

        let expired = Instant::now()
            .checked_sub(group.interval + Duration::from_secs(1))
            .unwrap();
        engine
            .state
            .write()
            .await
            .last_eval
            .insert(group.name.clone(), expired);
        engine.kick_background_probes(&group, None);
        wait_for_probe_starts(&hook, 2).await;
        wait_for_probe_flight(&engine, "Auto").await;
        assert_eq!(hook.starts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn smart_scheduler_starts_due_group_once_without_business_traffic() {
        let engine = engine_from_profile(
            "[Proxy]\nLeaf = http, 127.0.0.1, 1\n[Proxy Group]\nSmart = smart, Leaf\n",
        );
        let hook = install_probe_batch_hook(&engine);

        engine.schedule_smart_probes(None).await;
        wait_for_probe_starts(&hook, 1).await;
        for _ in 0..8 {
            engine.schedule_smart_probes(None).await;
        }
        assert_eq!(hook.starts.load(Ordering::SeqCst), 1);

        hook.release();
        wait_for_probe_flight(&engine, "Smart").await;
        assert!(engine.state.read().await.last_eval.contains_key("Smart"));
        engine.schedule_smart_probes(None).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(hook.starts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn dial_deadline_caps_the_complete_operation() {
        let error = with_dial_deadline(
            Duration::from_millis(10),
            "Proxy",
            "example.test",
            443,
            std::future::pending::<Result<()>>(),
        )
        .await
        .unwrap_err();

        let message = format!("{error:#}");
        assert!(message.contains("dial `Proxy` to example.test:443 timed out"));
    }

    #[tokio::test]
    async fn concurrent_evaluate_before_use_callers_wait_for_one_probe_batch() {
        const CALLERS: usize = 24;
        let engine = engine_from_profile(
            "[Proxy Group]\nAuto = url-test, REJECT, interval=60, evaluate-before-use=true\n",
        );
        let hook = install_probe_batch_hook(&engine);
        let barrier = Arc::new(tokio::sync::Barrier::new(CALLERS + 1));
        let mut callers = Vec::new();
        for _ in 0..CALLERS {
            let engine = Arc::clone(&engine);
            let barrier = Arc::clone(&barrier);
            callers.push(tokio::spawn(async move {
                barrier.wait().await;
                engine.resolve_udp_leaf("auto", "example.test").await
            }));
        }

        barrier.wait().await;
        wait_for_probe_starts(&hook, 1).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(hook.starts.load(Ordering::SeqCst), 1);
        assert!(callers.iter().all(|caller| !caller.is_finished()));

        hook.release();
        for caller in callers {
            let resolved = caller.await.unwrap().unwrap();
            assert_eq!(resolved.leaf_name, "REJECT");
        }
        assert!(engine.state.read().await.last_eval.contains_key("Auto"));
    }

    #[tokio::test]
    async fn every_automatic_group_waits_for_evaluation_before_udp_selection() {
        for kind in ["fallback", "load-balance", "smart"] {
            let engine = engine_from_profile(&format!(
                "[Proxy]\nNode = http, 127.0.0.1, 1\n[Proxy Group]\nAuto = {kind}, Node, interval=60, evaluate-before-use=true\n"
            ));
            let hook = install_probe_batch_hook(&engine);
            let resolve = {
                let engine = Arc::clone(&engine);
                tokio::spawn(async move { engine.resolve_udp_leaf("Auto", "example.test").await })
            };

            wait_for_probe_starts(&hook, 1).await;
            assert!(!resolve.is_finished(), "{kind} selected before evaluation");
            hook.release();

            assert_eq!(resolve.await.unwrap().unwrap().leaf_name, "Node");
            assert!(engine.state.read().await.last_eval.contains_key("Auto"));
        }
    }

    #[tokio::test]
    async fn fallback_and_load_balance_wait_for_evaluation_before_tcp_dial() {
        for kind in ["fallback", "load-balance"] {
            let engine = engine_from_profile(&format!(
                "[Proxy Group]\nAuto = {kind}, REJECT, interval=60, evaluate-before-use=true\n"
            ));
            let hook = install_probe_batch_hook(&engine);
            let dial = {
                let engine = Arc::clone(&engine);
                tokio::spawn(async move { engine.dial("Auto", "example.test", 443).await })
            };

            wait_for_probe_starts(&hook, 1).await;
            assert!(!dial.is_finished(), "{kind} dialed before evaluation");
            hook.release();

            assert!(dial.await.unwrap().is_err());
            assert!(engine.state.read().await.last_eval.contains_key("Auto"));
        }
    }

    #[tokio::test]
    async fn fallback_waits_for_evaluation_before_http_dial() {
        let engine = engine_from_profile(
            "[Proxy Group]\nAuto = fallback, REJECT, interval=60, evaluate-before-use=true\n",
        );
        let hook = install_probe_batch_hook(&engine);
        let dial = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move { engine.dial_http("Auto", "example.test", 80).await })
        };

        wait_for_probe_starts(&hook, 1).await;
        assert!(!dial.is_finished());
        hook.release();

        assert!(dial.await.unwrap().is_err());
        assert!(engine.state.read().await.last_eval.contains_key("Auto"));
    }

    #[tokio::test]
    async fn zero_interval_evaluate_followers_share_the_completed_probe_batch() {
        const FOLLOWERS: usize = 16;
        let engine = engine_from_profile(
            "[Proxy Group]\nAuto = url-test, REJECT, interval=0, evaluate-before-use=true\n",
        );
        let hook = install_probe_batch_hook(&engine);
        let leader = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move { engine.resolve_udp_leaf("Auto", "leader.test").await })
        };
        wait_for_probe_starts(&hook, 1).await;
        let flight = engine
            .probe_flights
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&policy_identity_key("Auto"))
            .cloned()
            .expect("leader probe flight");

        let mut followers = Vec::new();
        for index in 0..FOLLOWERS {
            let engine = Arc::clone(&engine);
            followers.push(tokio::spawn(async move {
                engine
                    .resolve_udp_leaf("auto", &format!("follower-{index}.test"))
                    .await
            }));
        }
        tokio::time::timeout(
            Duration::from_secs(1),
            flight.wait_for_followers(FOLLOWERS as u64),
        )
        .await
        .expect("evaluate followers did not join the leader flight");
        assert_eq!(hook.starts.load(Ordering::SeqCst), 1);

        hook.release();
        assert_eq!(leader.await.unwrap().unwrap().leaf_name, "REJECT");
        for follower in followers {
            assert_eq!(follower.await.unwrap().unwrap().leaf_name, "REJECT");
        }
        assert_eq!(hook.starts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn synchronous_probe_caller_waits_for_background_leader() {
        let engine = engine_from_profile("[Proxy Group]\nAuto = url-test, REJECT, interval=60\n");
        let group = engine.table().find_group("Auto").unwrap().clone();
        let hook = install_probe_batch_hook(&engine);
        engine.kick_background_probes(&group, None);
        wait_for_probe_starts(&hook, 1).await;

        let follower = {
            let engine = Arc::clone(&engine);
            let group = group.clone();
            tokio::spawn(async move { engine.run_probes_parallel(&group, None).await })
        };
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(!follower.is_finished());
        assert_eq!(hook.starts.load(Ordering::SeqCst), 1);

        hook.release();
        follower.await.unwrap();
        assert_eq!(hook.starts.load(Ordering::SeqCst), 1);
        assert!(engine.state.read().await.last_eval.contains_key("Auto"));
    }

    #[tokio::test]
    async fn scheduled_probe_batches_for_different_groups_run_in_parallel() {
        let engine = engine_from_profile(
            r#"
[Proxy Group]
First = url-test, REJECT, interval=60, evaluate-before-use=true
Second = url-test, REJECT, interval=60, evaluate-before-use=true
"#,
        );
        let first = engine.table().find_group("First").unwrap().clone();
        let second = engine.table().find_group("Second").unwrap().clone();
        let hook = install_probe_batch_hook(&engine);
        let first_task = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move { engine.run_probes_parallel(&first, None).await })
        };
        let second_task = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move { engine.run_probes_parallel(&second, None).await })
        };

        wait_for_probe_starts(&hook, 2).await;
        assert!(!first_task.is_finished());
        assert!(!second_task.is_finished());
        assert_eq!(
            engine
                .probe_flights
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len(),
            2
        );

        hook.release();
        first_task.await.unwrap();
        second_task.await.unwrap();
    }

    #[tokio::test]
    async fn probe_entry_points_share_the_engine_wide_limit() {
        let engine = engine_from_profile("[Proxy Group]\nAuto = url-test, REJECT\n");
        let group = engine.table().find_group("Auto").unwrap().clone();
        let mut held = Vec::new();
        for _ in 0..GROUP_PROBE_CONCURRENCY {
            held.push(engine.probe_permits.acquire().await.unwrap());
        }
        let blocked = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move { engine.probe_member_health(&group, "REJECT", None).await })
        };
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(!blocked.is_finished());

        held.pop();
        let (result, _) = tokio::time::timeout(Duration::from_secs(1), blocked)
            .await
            .expect("probe did not start after a global permit was released")
            .unwrap();
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn large_probe_batch_shares_one_group_snapshot() {
        const MEMBERS: usize = 64;
        let mut source = String::from("[Proxy]\n");
        let mut names = Vec::with_capacity(MEMBERS);
        for index in 0..MEMBERS {
            let name = format!("Node{index:02}");
            source.push_str(&format!("{name} = http, 127.0.0.1, 1\n"));
            names.push(name);
        }
        source.push_str("[Proxy Group]\nAuto = url-test");
        for name in &names {
            source.push_str(", ");
            source.push_str(name);
        }
        source.push_str(", timeout=0.01\n");

        let engine = engine_from_profile(&source);
        let group = engine.table().find_group("Auto").unwrap();
        let hook = install_probe_batch_hook(&engine);
        hook.release();
        tokio::time::timeout(
            Duration::from_secs(2),
            engine.run_probe_batch(Arc::new(group.clone()), None),
        )
        .await
        .expect("large probe batch timed out");

        assert_eq!(hook.starts.load(Ordering::SeqCst), 1);
        assert_eq!(
            hook.group_instances
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len(),
            1
        );
        assert_eq!(engine.state.read().await.health.len(), MEMBERS);
    }

    #[tokio::test]
    async fn differently_cased_group_names_share_one_probe_flight() {
        let engine = engine_from_profile(
            "[Proxy Group]\nAuto = url-test, REJECT, interval=60, evaluate-before-use=true\n",
        );
        let canonical = engine.table().find_group("Auto").unwrap().clone();
        let mut differently_cased = canonical.clone();
        differently_cased.name = "aUtO".into();
        let hook = install_probe_batch_hook(&engine);
        let first = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move {
                engine.run_probes_parallel(&canonical, None).await;
            })
        };
        let second = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move {
                engine.run_probes_parallel(&differently_cased, None).await;
            })
        };

        wait_for_probe_starts(&hook, 1).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(hook.starts.load(Ordering::SeqCst), 1);
        assert!(!first.is_finished());
        assert!(!second.is_finished());

        hook.release();
        first.await.unwrap();
        second.await.unwrap();
        assert_eq!(hook.starts.load(Ordering::SeqCst), 1);
        assert!(engine.state.read().await.last_eval.contains_key("Auto"));
    }

    #[tokio::test]
    async fn cancelled_probe_leader_wakes_follower_to_retry_before_last_eval() {
        let engine = engine_from_profile(
            "[Proxy Group]\nAuto = url-test, REJECT, interval=60, evaluate-before-use=true\n",
        );
        let group = engine.table().find_group("Auto").unwrap().clone();
        let hook = install_probe_batch_hook(&engine);
        let leader = {
            let engine = Arc::clone(&engine);
            let group = group.clone();
            tokio::spawn(async move { engine.run_probes_parallel(&group, None).await })
        };

        wait_for_probe_starts(&hook, 1).await;
        let follower = {
            let engine = Arc::clone(&engine);
            let group = group.clone();
            tokio::spawn(async move { engine.run_probes_parallel(&group, None).await })
        };
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(!follower.is_finished());

        leader.abort();
        assert!(leader.await.unwrap_err().is_cancelled());
        wait_for_probe_starts(&hook, 2).await;
        assert!(!engine.state.read().await.last_eval.contains_key("Auto"));

        hook.release();
        follower.await.unwrap();
        assert_eq!(hook.starts.load(Ordering::SeqCst), 2);
        assert!(
            engine
                .probe_flights
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_empty()
        );
        assert!(engine.state.read().await.last_eval.contains_key("Auto"));
    }

    #[tokio::test]
    async fn panicking_probe_leader_clears_flight_without_updating_last_eval() {
        let engine = engine_from_profile(
            "[Proxy Group]\nAuto = url-test, REJECT, interval=60, evaluate-before-use=true\n",
        );
        let group = engine.table().find_group("Auto").unwrap().clone();
        let hook = install_probe_batch_hook(&engine);
        hook.panic_on_start.store(true, Ordering::SeqCst);
        let leader = {
            let engine = Arc::clone(&engine);
            let group = group.clone();
            tokio::spawn(async move { engine.run_probes_parallel(&group, None).await })
        };

        assert!(leader.await.unwrap_err().is_panic());
        assert!(
            engine
                .probe_flights
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_empty()
        );
        assert!(!engine.state.read().await.last_eval.contains_key("Auto"));

        hook.panic_on_start.store(false, Ordering::SeqCst);
        hook.release();
        engine.run_probes_parallel(&group, None).await;
        assert_eq!(hook.starts.load(Ordering::SeqCst), 2);
        assert!(engine.state.read().await.last_eval.contains_key("Auto"));
    }

    #[tokio::test]
    async fn route_explanation_resolves_nested_groups_and_underlying_chain() {
        let engine = engine_from_profile(
            r#"
[Proxy]
Exit = http, 127.0.0.1, 8080, underlying-proxy=Transport
Transport = socks5, 127.0.0.1, 1080, underlying-proxy=Foundation
Foundation = http, 127.0.0.1, 8081
[Proxy Group]
Outer = select, Inner
Inner = select, Exit
"#,
        );

        let explanation = engine.explain_policy("Outer", "example.com", "TCP").await;
        assert_eq!(
            explanation.policy_chain,
            ["Outer", "Inner", "Exit", "Transport", "Foundation"]
        );
        assert_eq!(explanation.underlying_chain, ["Transport", "Foundation"]);
        assert_eq!(explanation.final_node.as_deref(), Some("Exit"));
        assert_eq!(explanation.outbound_type.as_deref(), Some("http"));
        assert_eq!(explanation.builtin_action, None);
        assert_eq!(explanation.error, None);
        assert_eq!(explanation.groups.len(), 2);
        assert!(explanation.groups.iter().all(|step| step.stage == "policy"));
        assert_eq!(
            crate::runtime::stream::format_route_chain(
                &explanation.policy_chain,
                explanation.final_node.as_deref().unwrap_or_default(),
            ),
            "Outer -> Inner -> Exit (via Transport::Foundation)"
        );
    }

    #[tokio::test]
    async fn group_underlying_reaches_nested_concrete_members() {
        let engine = engine_from_profile(
            r#"
[Proxy]
Leaf = http, leaf.example.test, 8080, underlying-proxy=LeafEntry
LeafEntry = socks5, leaf-entry.example.test, 1080
GroupEntry = socks5, group-entry.example.test, 1080
[Proxy Group]
DirectGroup = select, Leaf, underlying-proxy=GroupEntry
Inner = select, Leaf
Outer = select, Inner, underlying-proxy=GroupEntry
"#,
        );

        let direct = engine
            .explain_policy("DirectGroup", "example.com", "TCP")
            .await;
        assert_eq!(direct.policy_chain, ["DirectGroup", "Leaf", "GroupEntry"]);
        assert_eq!(direct.underlying_chain, ["GroupEntry"]);

        let leaf = engine.explain_policy("Leaf", "example.com", "TCP").await;
        assert_eq!(leaf.policy_chain, ["Leaf", "LeafEntry"]);
        assert_eq!(leaf.underlying_chain, ["LeafEntry"]);

        let nested = engine.explain_policy("Outer", "example.com", "TCP").await;
        assert_eq!(
            nested.policy_chain,
            ["Outer", "Inner", "Leaf", "GroupEntry"]
        );
        assert_eq!(nested.underlying_chain, ["GroupEntry"]);
    }

    #[tokio::test]
    async fn udp_resolution_applies_group_underlying_to_direct_leaf() {
        let engine = engine_from_profile(
            r#"
[Proxy]
Leaf = socks5, leaf.example.test, 1080, udp-relay=true, underlying-proxy=LeafEntry
LeafEntry = socks5, leaf-entry.example.test, 1080, udp-relay=true
GroupEntry = socks5, group-entry.example.test, 1080, udp-relay=true
[Proxy Group]
G = select, Leaf, underlying-proxy=GroupEntry
Inner = select, Leaf
Outer = select, Inner, underlying-proxy=GroupEntry
"#,
        );

        let resolved = engine.resolve_udp_leaf("G", "example.com").await.unwrap();
        assert_eq!(resolved.leaf_name, "Leaf");
        assert_eq!(resolved.leaf.underlying.as_deref(), Some("GroupEntry"));
        let revalidated = engine
            .revalidate_udp_leaf("G", "example.com", &resolved.group_choices)
            .await
            .unwrap();
        assert_eq!(revalidated.leaf.underlying.as_deref(), Some("GroupEntry"));

        let nested = engine
            .resolve_udp_leaf("Outer", "example.com")
            .await
            .unwrap();
        assert_eq!(nested.leaf_name, "Leaf");
        assert_eq!(nested.leaf.underlying.as_deref(), Some("GroupEntry"));
        let nested_revalidated = engine
            .revalidate_udp_leaf("Outer", "example.com", &nested.group_choices)
            .await
            .unwrap();
        assert_eq!(
            nested_revalidated.leaf.underlying.as_deref(),
            Some("GroupEntry")
        );
    }

    #[tokio::test]
    async fn probe_health_isolated_by_effective_underlying_route() {
        let engine = engine_from_profile(
            r#"
[Proxy]
Leaf = http, leaf.example.test, 8080
EntryA = socks5, entry-a.example.test, 1080
EntryB = socks5, entry-b.example.test, 1080
[Proxy Group]
A = select, Leaf, underlying-proxy=EntryA
B = select, Leaf, underlying-proxy=EntryB
C = select, Leaf, underlying-proxy=EntryA
"#,
        );

        engine.mark_alive("A", "Leaf", Some(10)).await;
        engine
            .fanout_probe_health("A", "Leaf", true, Some(10))
            .await;

        let state = engine.state.read().await;
        assert!(state.health.contains_key(&health_key("A", "Leaf")));
        assert!(state.health.contains_key(&health_key("C", "Leaf")));
        assert!(!state.health.contains_key(&health_key("B", "Leaf")));
    }

    #[test]
    fn group_underlying_cycle_rejects_the_member_selection() {
        let profile = parse_str(
            r#"
[Proxy]
Leaf = http, leaf.example.test, 8080
[Proxy Group]
G = select, Leaf, underlying-proxy=G
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
        let error = engine.canonical_selection("G", "Leaf").unwrap_err();

        assert!(
            format!("{error:#}").contains("G -> Leaf -> G"),
            "unexpected error: {error:#}"
        );
    }

    #[tokio::test]
    async fn current_selection_snapshot_reports_the_runtime_decision_basis() {
        let engine = engine_from_profile(
            "[Proxy]\n\
             A = direct\n\
             B = direct\n\
             [Proxy Group]\n\
             Manual = select, A, B\n\
             Fallback = fallback, A, B\n\
             Url = url-test, A, B\n\
             Smart = smart, A, B\n\
             Balanced = load-balance, A, B\n",
        );

        assert_eq!(
            engine.current_selection_snapshot("Manual").await.unwrap(),
            GroupSelectionSnapshot {
                selected: Some("A".into()),
                basis: "first_usable_member",
            }
        );
        engine.select_member("Manual", "B").await.unwrap();
        engine.mark_dead("Fallback", "A").await;
        engine.mark_alive("Fallback", "B", Some(20)).await;
        {
            let mut state = engine.state.write().await;
            state.url_test_winner.insert("Url".into(), "B".into());
            state.smart_last_selected.insert("Smart".into(), "B".into());
        }

        for (group, selected, basis) in [
            ("Manual", "B", "manual_override"),
            ("Fallback", "B", "first_available_member"),
            ("Url", "B", "url_test_winner"),
            ("Smart", "B", "last_smart_selection"),
            ("Balanced", "A", "per_connection_preview"),
        ] {
            assert_eq!(
                engine.current_selection_snapshot(group).await.unwrap(),
                GroupSelectionSnapshot {
                    selected: Some(selected.into()),
                    basis,
                },
                "unexpected selection snapshot for {group}"
            );
        }
    }

    #[tokio::test]
    async fn conditional_underlying_cycle_skips_invalid_default_member() {
        let engine = engine_from_profile(
            r#"
[Proxy]
Loop = http, loop.example.test, 8080, underlying-proxy=Relay
Safe = direct
[Proxy Group]
Relay = select, Loop, Safe
"#,
        );

        assert_eq!(
            engine.current_selection("Relay").await.as_deref(),
            Some("Safe")
        );
        let error = engine.select_member("Relay", "Loop").await.unwrap_err();
        assert!(
            format!("{error:#}").contains("Relay -> Loop -> Relay"),
            "unexpected error: {error:#}"
        );
    }

    #[tokio::test]
    async fn cyclic_groups_use_failed_reject_for_tcp_http_udp_and_explain() {
        let engine = engine_from_profile("[Proxy Group]\nA = select, B\nB = select, A\n");

        let explanation = engine.explain_policy("A", "example.test", "TCP").await;
        assert_eq!(explanation.policy_chain, ["A", "B", "FAILED"]);
        assert_eq!(explanation.builtin_action.as_deref(), Some("reject"));
        assert!(explanation.error.is_none());
        assert_eq!(explanation.groups.last().unwrap().selected, "FAILED");
        assert_eq!(
            engine.current_selection("A").await.as_deref(),
            Some("FAILED")
        );

        let tcp = match engine.dial("A", "example.test", 443).await {
            Ok(_) => panic!("cyclic group unexpectedly dialed"),
            Err(error) => error,
        };
        assert!(format!("{tcp:#}").contains("rejected by policy"));
        let http = match engine.dial_http("A", "example.test", 80).await {
            Ok(_) => panic!("cyclic group unexpectedly dialed over HTTP"),
            Err(error) => error,
        };
        assert!(format!("{http:#}").contains("rejected by policy"));
        let udp = engine.resolve_udp_leaf("A", "example.test").await.unwrap();
        assert_eq!(udp.leaf_name, "FAILED");
        assert!(udp.leaf.outbound.is_reject());

        assert_eq!(
            engine
                .cyclic_group_warnings
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn select_change_keeps_established_entry_routes() {
        use crate::runtime::stats::ConnectionLog;

        let engine = engine_from_profile(
            r#"
[Proxy]
A = http, 127.0.0.1, 8080
B = http, 127.0.0.1, 8081
[Proxy Group]
Foo = select, A, B
Bar = select, A, B
"#,
        );
        let conn_log = ConnectionLog::new(16);
        engine.attach_connection_log(Arc::clone(&conn_log));
        engine.select_member("Foo", "A").await.unwrap();
        engine.select_member("Bar", "A").await.unwrap();

        // Simulate dialed tunnels: Foo→A→x and Bar→A→y.
        let foo_conn = conn_log
            .start(
                "127.0.0.1:1".into(),
                "x.example".into(),
                443,
                "Foo".into(),
                "connect",
            )
            .await;
        let _ = conn_log
            .record_resolved_route(
                foo_conn.id(),
                ResolvedRouteIdentity {
                    policy_chain: vec!["Foo".to_string(), "A".to_string()],
                    node: "A".to_string(),
                },
                "Foo -> A".to_string(),
            )
            .await;
        let bar_conn = conn_log
            .start(
                "127.0.0.1:2".into(),
                "y.example".into(),
                443,
                "Bar".into(),
                "connect",
            )
            .await;
        let _ = conn_log
            .record_resolved_route(
                bar_conn.id(),
                ResolvedRouteIdentity {
                    policy_chain: vec!["Bar".to_string(), "A".to_string()],
                    node: "A".to_string(),
                },
                "Bar -> A".to_string(),
            )
            .await;
        // Switch only Foo A→B: established tunnels keep their original routes.
        engine.select_member("Foo", "B").await.unwrap();
        assert!(
            !foo_conn.kill_requested(),
            "Foo→A tunnel must survive after Foo selects B"
        );
        assert!(
            !bar_conn.kill_requested(),
            "Bar→A tunnel must survive when only Foo changes"
        );
        assert_eq!(
            engine.current_selection("Foo").await.as_deref(),
            Some("B"),
            "new Foo connections must observe the updated selection"
        );
    }

    #[tokio::test]
    async fn explicit_group_retest_only_kills_mismatched_routes() {
        use crate::runtime::stats::ConnectionLog;

        let engine = engine_from_profile(
            r#"
[Proxy]
A = http, 127.0.0.1, 8080
B = http, 127.0.0.1, 8081
[Proxy Group]
Foo = select, A, B
Bar = select, A, B
Smart = smart, A, B
"#,
        );
        let conn_log = ConnectionLog::new(16);
        engine.attach_connection_log(Arc::clone(&conn_log));
        engine.select_member("Foo", "A").await.unwrap();
        engine.select_member("Bar", "A").await.unwrap();

        let foo_conn = conn_log
            .start(
                "127.0.0.1:1".into(),
                "x.example".into(),
                443,
                "Foo".into(),
                "connect",
            )
            .await;
        let _ = conn_log
            .record_resolved_route(
                foo_conn.id(),
                ResolvedRouteIdentity {
                    policy_chain: vec!["Foo".to_string(), "A".to_string()],
                    node: "A".to_string(),
                },
                "Foo -> A".to_string(),
            )
            .await;
        let bar_conn = conn_log
            .start(
                "127.0.0.1:2".into(),
                "y.example".into(),
                443,
                "Bar".into(),
                "connect",
            )
            .await;
        let _ = conn_log
            .record_resolved_route(
                bar_conn.id(),
                ResolvedRouteIdentity {
                    policy_chain: vec!["Bar".to_string(), "A".to_string()],
                    node: "A".to_string(),
                },
                "Bar -> A".to_string(),
            )
            .await;
        let smart_conn = conn_log
            .start(
                "127.0.0.1:3".into(),
                "z.example".into(),
                443,
                "Smart".into(),
                "connect",
            )
            .await;
        let _ = conn_log
            .record_resolved_route(
                smart_conn.id(),
                ResolvedRouteIdentity {
                    policy_chain: vec!["Smart".to_string(), "A".to_string()],
                    node: "A".to_string(),
                },
                "Smart -> A".to_string(),
            )
            .await;

        engine.select_member("Foo", "B").await.unwrap();
        assert!(!foo_conn.kill_requested());
        assert!(!bar_conn.kill_requested());
        assert!(!smart_conn.kill_requested());

        let smart_summary = engine
            .retest_active_routes_for_group("Smart")
            .await
            .expect("Smart active-route retest");
        assert_eq!(smart_summary.examined, 3);
        assert_eq!(smart_summary.unaffected, 2);
        assert_eq!(smart_summary.indeterminate, 1);
        assert_eq!(smart_summary.kill_requested, 0);
        assert!(!smart_conn.kill_requested());

        let summary = engine
            .retest_active_routes_for_group("foo")
            .await
            .expect("explicit active-route retest");
        assert_eq!(summary.examined, 3);
        assert_eq!(summary.pending, 0);
        assert_eq!(summary.unaffected, 2);
        assert_eq!(summary.unchanged, 0);
        assert_eq!(summary.kill_requested, 1);
        assert_eq!(summary.indeterminate, 0);
        assert!(foo_conn.kill_requested());
        assert!(!bar_conn.kill_requested());
        assert!(!smart_conn.kill_requested());
    }

    #[tokio::test]
    async fn data_plane_chain_format_matches_nested_select_and_underlying() {
        // Mirrors surge.conf: Google -> Proxy -> Neo (via Relay::HK::leaf).
        let engine = engine_from_profile(
            r#"
[Proxy]
Leaf = http, 127.0.0.1, 8080
Neo = http, 127.0.0.1, 8081, underlying-proxy=Relay
[Proxy Group]
HK = select, Leaf
Relay = select, HK
Proxy = select, Neo
Google = select, Proxy
"#,
        );
        engine.select_member("Google", "Proxy").await.unwrap();
        engine.select_member("Proxy", "Neo").await.unwrap();
        engine.select_member("Relay", "HK").await.unwrap();
        engine.select_member("HK", "Leaf").await.unwrap();

        let explanation = engine.explain_policy("Google", "google.com", "TCP").await;
        assert_eq!(
            crate::runtime::stream::format_route_chain(
                &explanation.policy_chain,
                explanation.final_node.as_deref().unwrap_or_default(),
            ),
            "Google -> Proxy -> Neo (via Relay::HK::Leaf)"
        );
    }

    #[tokio::test]
    async fn snell_v6_reuse_keeps_via_chain_and_isolates_underlying_members() {
        use crate::runtime::stream::format_route_chain;
        use std::sync::atomic::Ordering;

        let (snell_port, snell_task) = start_snell_v6_raw_reuse_listener().await;
        let (hop_a_port, hop_a_accepts, hop_a_task) = start_repeating_http_connect_proxy().await;
        let (hop_b_port, hop_b_accepts, hop_b_task) = start_repeating_http_connect_proxy().await;
        let engine = engine_from_profile(&format!(
            r#"
[Proxy]
HopA = http, 127.0.0.1, {hop_a_port}
HopB = http, 127.0.0.1, {hop_b_port}
Neo = snell, 127.0.0.1, {snell_port}, psk=mock-secret, version=6, mode=unsafe-raw, reuse=true, underlying-proxy=Relay
[Proxy Group]
Relay = select, HopA, HopB
Proxy = select, Neo
"#
        ));
        engine.select_member("Proxy", "Neo").await.unwrap();
        engine.select_member("Relay", "HopA").await.unwrap();

        let mut first = engine
            .dial("Proxy", "alpha.example.test", 443)
            .await
            .unwrap();
        let first_route = first.outbound_route().unwrap().clone();
        assert_eq!(first_route.node, "Neo");
        assert_eq!(
            format_route_chain(&first_route.policy_chain, &first_route.node),
            "Proxy -> Neo (via Relay::HopA)"
        );
        first.write_all(b"one").await.unwrap();
        let mut got = [0u8; 3];
        first.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"one");
        first.shutdown().await.unwrap();
        let _ = first.read_to_end(&mut Vec::new()).await;
        drop(first);

        let mut second = engine.dial("Proxy", "beta.example.test", 80).await.unwrap();
        let second_route = second.outbound_route().unwrap().clone();
        assert_eq!(
            format_route_chain(&second_route.policy_chain, &second_route.node),
            "Proxy -> Neo (via Relay::HopA)"
        );
        second.write_all(b"two").await.unwrap();
        let mut got = [0u8; 3];
        second.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"two");
        second.shutdown().await.unwrap();
        let _ = second.read_to_end(&mut Vec::new()).await;
        drop(second);
        assert_eq!(
            hop_a_accepts.load(Ordering::SeqCst),
            1,
            "pool hit must not open a second underlying CONNECT"
        );
        assert_eq!(hop_b_accepts.load(Ordering::SeqCst), 0);

        engine.select_member("Relay", "HopB").await.unwrap();
        let mut third = engine
            .dial("Proxy", "gamma.example.test", 443)
            .await
            .unwrap();
        let third_route = third.outbound_route().unwrap().clone();
        assert_eq!(
            format_route_chain(&third_route.policy_chain, &third_route.node),
            "Proxy -> Neo (via Relay::HopB)"
        );
        third.write_all(b"tri").await.unwrap();
        let mut got = [0u8; 3];
        third.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"tri");
        drop(third);
        assert_eq!(hop_b_accepts.load(Ordering::SeqCst), 1);
        assert_eq!(
            hop_a_accepts.load(Ordering::SeqCst),
            1,
            "switching Relay must not reuse the previous hop"
        );

        hop_a_task.abort();
        hop_b_task.abort();
        snell_task.abort();
    }

    #[tokio::test]
    async fn route_explanation_reports_builtin_and_unresolved_paths() {
        let engine = engine_from_profile("");
        let direct = engine.explain_policy("DIRECT", "example.com", "TCP").await;
        assert_eq!(direct.builtin_action.as_deref(), Some("direct"));
        assert_eq!(direct.policy_chain, ["DIRECT"]);

        let reject = engine
            .explain_policy("REJECT-DROP", "example.com", "TCP")
            .await;
        assert_eq!(reject.builtin_action.as_deref(), Some("reject"));
        assert_eq!(reject.policy_chain, ["REJECT-DROP"]);

        let unknown = engine.explain_policy("Missing", "example.com", "TCP").await;
        assert_eq!(unknown.policy_chain.len(), 0);
        assert!(unknown.error.as_deref().unwrap().contains("unknown policy"));
    }

    #[tokio::test]
    async fn route_explanation_does_not_advance_group_runtime_state() {
        let engine = engine_from_profile(
            r#"
[Proxy]
A = http, 127.0.0.1, 8080
B = http, 127.0.0.1, 8081
[Proxy Group]
Balance = load-balance, A, B
"#,
        );

        let first = engine.explain_policy("Balance", "example.com", "TCP").await;
        let second = engine.explain_policy("Balance", "example.com", "TCP").await;
        assert_eq!(first, second);
        let state = engine.state.read().await;
        assert!(state.sticky.is_empty());
        assert!(state.last_eval.is_empty());
    }

    async fn start_http_connect_proxy() -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            loop {
                let mut chunk = [0u8; 1024];
                let read = client.read(&mut chunk).await.unwrap();
                assert!(read > 0, "CONNECT client closed before request headers");
                request.extend_from_slice(&chunk[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let request = String::from_utf8(request).unwrap();
            let authority = request
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .expect("CONNECT authority");
            let mut upstream = tokio::net::TcpStream::connect(authority).await.unwrap();
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });
        (port, task)
    }

    async fn start_repeating_http_connect_proxy() -> (
        u16,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&accepts);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    break;
                };
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    loop {
                        let mut chunk = [0u8; 1024];
                        let Ok(read) = client.read(&mut chunk).await else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        request.extend_from_slice(&chunk[..read]);
                        if request.windows(4).any(|window| window == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let request = String::from_utf8(request).unwrap();
                    let Some(authority) = request
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                    else {
                        return;
                    };
                    let Ok(mut upstream) = tokio::net::TcpStream::connect(authority).await else {
                        return;
                    };
                    if client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        (port, accepts, task)
    }

    async fn start_snell_v6_raw_reuse_listener() -> (u16, tokio::task::JoinHandle<()>) {
        use crate::runtime::outbound::snell::v6::record::{RawReader, RawWriter};
        use crate::runtime::outbound::snell::v6::{CMD_CONNECT_V2, REPLY_TUNNEL, REQUEST_VERSION};
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let (read, write) = tokio::io::split(AnyStream::new(stream));
                    let mut reader = RawReader::new(read);
                    let mut writer = RawWriter::new(write);
                    for _ in 0..8 {
                        let request = match reader.read_record().await {
                            Ok(Some(record)) if !record.is_empty() => record,
                            _ => return,
                        };
                        assert_eq!(request.first().copied(), Some(REQUEST_VERSION));
                        assert_eq!(request.get(1).copied(), Some(CMD_CONNECT_V2));
                        if writer.write_bytes(&[REPLY_TUNNEL]).await.is_err() {
                            return;
                        }
                        loop {
                            match reader.read_record().await {
                                Ok(Some(record)) if record.is_empty() => break,
                                Ok(Some(record)) => {
                                    if writer.write_bytes(&record).await.is_err() {
                                        return;
                                    }
                                }
                                _ => return,
                            }
                        }
                        if writer.write_zero_chunk().await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (port, task)
    }

    async fn start_connect_recorder() -> (
        u16,
        tokio::sync::oneshot::Receiver<String>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (authority_tx, authority_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            loop {
                let mut chunk = [0u8; 1024];
                let read = client.read(&mut chunk).await.unwrap();
                assert!(read > 0, "CONNECT client closed before request headers");
                request.extend_from_slice(&chunk[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let authority = String::from_utf8(request)
                .unwrap()
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap()
                .to_string();
            let _ = authority_tx.send(authority);
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
        });
        (port, authority_rx, task)
    }

    async fn start_http_forward_proxy() -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            loop {
                let mut chunk = [0u8; 1024];
                let read = client.read(&mut chunk).await.unwrap();
                assert!(read > 0, "HTTP client closed before request headers");
                request.extend_from_slice(&chunk[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            assert!(request.starts_with(b"GET http://origin.test/ HTTP/1.1\r\n"));
            client
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        (port, task)
    }

    async fn suppress_background_probe(engine: &PolicyEngine, group: &str) {
        engine
            .state
            .write()
            .await
            .last_eval
            .insert(group.to_string(), Instant::now());
    }

    #[test]
    fn rtt_order() {
        let members = vec![
            ("A".into(), Some(50), true),
            ("B".into(), Some(20), true),
            ("C".into(), Some(10), false),
            ("D".into(), None, true),
        ];
        let order = order_by_rtt(&members);
        assert_eq!(order[0], "B");
        assert_eq!(order[1], "A");
        assert!(order.contains(&"D".to_string()));
        assert!(!order.contains(&"C".to_string()));
    }

    #[test]
    fn sticky_stable() {
        let i1 = sticky_index("example.com", 3);
        let i2 = sticky_index("example.com", 3);
        assert_eq!(i1, i2);
    }

    #[tokio::test]
    async fn fallback_current_selection_tracks_first_alive_member() {
        let engine = engine_from_profile(
            r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Home = fallback, A, B
"#,
        );

        assert_eq!(engine.current_selection("Home").await.as_deref(), Some("A"));
        engine.mark_dead("Home", "A").await;
        engine.mark_alive("Home", "B", Some(12)).await;
        assert_eq!(engine.current_selection("Home").await.as_deref(), Some("B"));
    }

    #[tokio::test]
    async fn url_test_and_fallback_overrides_are_strict_until_cleared() {
        for kind in ["url-test", "fallback"] {
            let target = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let target_port = target.local_addr().unwrap().port();
            let engine = engine_from_profile(&format!(
                r#"
[Proxy Group]
Automatic = {kind}, REJECT, DIRECT
"#,
            ));

            engine.select_member("Automatic", "REJECT").await.unwrap();
            assert_eq!(
                engine.current_override("Automatic").await.as_deref(),
                Some("REJECT")
            );
            assert_eq!(
                engine.current_selection("Automatic").await.as_deref(),
                Some("REJECT")
            );
            let explanation = engine.explain_policy("Automatic", "127.0.0.1", "TCP").await;
            assert_eq!(explanation.groups[0].basis, "manual_override");
            let error = engine
                .dial("Automatic", "127.0.0.1", target_port)
                .await
                .err()
                .expect("strict override must fail instead of trying another member");
            assert!(error.to_string().contains("manual override"));
            assert!(
                timeout(Duration::from_millis(50), target.accept())
                    .await
                    .is_err(),
                "{kind} ignored its strict override"
            );

            engine.clear_member_selection("Automatic").await.unwrap();
            assert_eq!(engine.current_override("Automatic").await, None);
            let stream = engine
                .dial("Automatic", "127.0.0.1", target_port)
                .await
                .unwrap();
            let route = stream.outbound_route().unwrap();
            assert_eq!(route.node, "DIRECT");
            let _ = timeout(Duration::from_secs(1), target.accept())
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn proxy_target_override_changes_only_the_wire_destination() {
        let (proxy_port, authority, proxy_task) = start_connect_recorder().await;
        let engine = engine_from_profile(&format!(
            "[Proxy]\nTunnel = http, 127.0.0.1, {proxy_port}\n"
        ));

        let stream = engine
            .dial_with_resolution(
                "Tunnel",
                "origin.example.test",
                443,
                ResolvedAddresses::Unresolved,
                None,
                Some("192.0.2.44".parse().unwrap()),
            )
            .await
            .unwrap();
        assert_eq!(
            authority.await.unwrap(),
            "192.0.2.44:443",
            "the proxy protocol must receive the mapped IP"
        );
        assert_eq!(stream.outbound_route().unwrap().node, "Tunnel");
        proxy_task.abort();
    }

    #[tokio::test]
    async fn direct_ignores_proxy_target_override() {
        let target = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = target.local_addr().unwrap().port();
        let engine = engine_from_profile("");

        let stream = engine
            .dial_with_resolution(
                "DIRECT",
                "127.0.0.1",
                port,
                ResolvedAddresses::Unresolved,
                None,
                Some("192.0.2.45".parse().unwrap()),
            )
            .await
            .unwrap();
        let _accepted = timeout(Duration::from_secs(1), target.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stream.outbound_route().unwrap().node, "DIRECT");
    }

    #[tokio::test]
    async fn smart_override_does_not_start_backup_connectors() {
        let target = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let (proxy_port, proxy_task) = start_http_connect_proxy().await;
        let engine = engine_from_profile(&format!(
            r#"
[Proxy]
Bad = http, 127.0.0.1, 1
Good = http, 127.0.0.1, {proxy_port}
[Proxy Group]
Adaptive = smart, Bad, Good, timeout=1
"#,
        ));
        engine.select_member("Adaptive", "Bad").await.unwrap();

        let error = engine
            .dial("Adaptive", "127.0.0.1", target_port)
            .await
            .err()
            .expect("smart override must fail instead of starting a backup connector");
        assert!(error.to_string().contains("manual override"), "{error:#}");
        assert!(
            timeout(Duration::from_millis(50), target.accept())
                .await
                .is_err()
        );
        assert_eq!(
            engine
                .resolve_udp_leaf("Adaptive", "example.com")
                .await
                .unwrap()
                .leaf_name,
            "Bad"
        );
        proxy_task.abort();
    }

    #[tokio::test]
    async fn automatic_group_override_applies_to_udp_resolution() {
        let engine = engine_from_profile(
            r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Fast = url-test, A, B
Home = fallback, A, B
Adaptive = smart, A, B
Balance = load-balance, A, B
"#,
        );

        for group in ["Fast", "Home", "Adaptive", "Balance"] {
            engine.select_member(group, "B").await.unwrap();
            let resolved = engine.resolve_udp_leaf(group, "example.com").await.unwrap();
            assert_eq!(resolved.leaf_name, "B", "group={group}");
        }
    }

    #[test]
    fn smart_score_combines_first_data_loss_and_priority() {
        let health = MemberHealth {
            first_data_delay_ms: Some(100.0),
            packet_loss_avg: 0.1,
            ..Default::default()
        };
        assert_eq!(health.smart_score(1.0), Some(600.0));
        assert_eq!(health.smart_score(0.5), Some(300.0));
        assert_eq!(MemberHealth::default().smart_score(1.0), None);
    }

    #[test]
    fn sticky_affinity_evicts_only_the_least_recent_entry() {
        let mut sticky = HashMap::new();
        let mut eviction = StickyEvictionIndex::default();
        insert_sticky_affinity(&mut sticky, &mut eviction, "first".into(), "A".into(), 1, 2);
        insert_sticky_affinity(
            &mut sticky,
            &mut eviction,
            "second".into(),
            "B".into(),
            2,
            2,
        );
        sticky["first"].last_access.store(3, Ordering::Relaxed);
        eviction.record(&sticky, "first", 3, 2);

        insert_sticky_affinity(&mut sticky, &mut eviction, "third".into(), "C".into(), 4, 2);

        assert_eq!(sticky.len(), 2);
        assert_eq!(sticky["first"].member, "A");
        assert!(!sticky.contains_key("second"));
        assert_eq!(sticky["third"].member, "C");
        assert!(eviction.oldest.len() <= 8);
    }

    #[test]
    fn smart_score_penalizes_tcp_retransmissions_like_surge() {
        let health = MemberHealth {
            first_data_delay_ms: Some(100.0),
            tcp_retransmission_avg: Some(0.01),
            tcp_retransmission_source: TcpRetransmissionSource::LinuxTcpInfo,
            ..Default::default()
        };
        assert_eq!(health.smart_score(1.0), Some(150.0));
        assert_eq!(health.score_loss_ratio(), 0.01);
    }

    #[tokio::test]
    async fn smart_display_selection_does_not_invalidate_active_routes() {
        let engine = engine_from_profile(
            r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
        );
        let generation = engine.policy_generation("Adaptive").unwrap();

        assert!(engine.set_smart_last_selected("Adaptive", "B").await);
        assert_eq!(
            engine.current_selection("Adaptive").await.as_deref(),
            Some("B")
        );
        assert_eq!(engine.policy_generation("Adaptive"), Some(generation));
    }

    #[tokio::test]
    async fn manual_selection_invalidates_only_changed_policy_generation() {
        let engine = engine_from_profile(
            r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Foo = select, A, B
Bar = select, A, B
"#,
        );
        let foo = engine.policy_generation("Foo").unwrap();
        let bar = engine.policy_generation("Bar").unwrap();

        engine.select_member("Foo", "B").await.unwrap();
        let selected = engine.policy_generation("Foo").unwrap();
        assert!(selected > foo);
        assert_eq!(engine.policy_generation("Bar"), Some(bar));

        engine.select_member("Foo", "B").await.unwrap();
        assert_eq!(engine.policy_generation("Foo"), Some(selected));

        engine.clear_member_selection("Foo").await.unwrap();
        let cleared = engine.policy_generation("Foo").unwrap();
        assert!(cleared > selected);
        engine.clear_member_selection("Foo").await.unwrap();
        assert_eq!(engine.policy_generation("Foo"), Some(cleared));
        assert_eq!(engine.policy_generation("Bar"), Some(bar));
    }

    #[tokio::test]
    async fn reusable_transport_scope_tracks_only_its_underlying_generation() {
        let engine = engine_from_profile(
            r#"
[Proxy]
Leaf = http, 127.0.0.1, 8001
A = http, 127.0.0.1, 8002
B = http, 127.0.0.1, 8003
[Proxy Group]
Relay = select, A, B
Other = select, A, B
"#,
        );
        let initial = engine.reusable_transport_scope("Leaf", Some("Relay"));

        engine.select_member("Other", "B").await.unwrap();
        assert_eq!(
            engine.reusable_transport_scope("Leaf", Some("Relay")),
            initial
        );

        engine.select_member("Relay", "B").await.unwrap();
        assert_ne!(
            engine.reusable_transport_scope("Leaf", Some("Relay")),
            initial
        );
    }

    #[tokio::test]
    async fn target_rejection_does_not_poison_group_or_smart_health() {
        let engine = engine_from_profile(
            r#"
[Proxy]
A = http, 127.0.0.1, 8001
[Proxy Group]
Home = fallback, A
Adaptive = smart, A
"#,
        );
        let rejection = outbound::target_dial_rejected("mock", "target unavailable")
            .context("wrapped connector error");

        engine
            .mark_dead_for_dial_error("Home", "A", &rejection)
            .await;
        engine
            .record_smart_dial_failure("Adaptive", "A", "example.com", "TCP", &rejection)
            .await;
        let state = engine.state.read().await;
        assert!(!state.health.contains_key(&health_key("Home", "A")));
        assert!(!state.health.contains_key(&health_key("Adaptive", "A")));
        assert!(state.smart_sites.is_empty());
        drop(state);

        engine
            .mark_dead_for_dial_error("Home", "A", &anyhow::anyhow!("proxy handshake failed"))
            .await;
        assert!(!engine.state.read().await.health[&health_key("Home", "A")].alive);
    }

    #[tokio::test]
    async fn explicit_policy_tests_run_concurrently_and_preserve_order() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let server = tokio::spawn(async move {
            let mut handlers = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let barrier = Arc::clone(&barrier);
                handlers.push(tokio::spawn(async move {
                    barrier.wait().await;
                    let mut buffered = Vec::new();
                    for _ in 0..2 {
                        loop {
                            let mut chunk = [0_u8; 1024];
                            let length = stream.read(&mut chunk).await.unwrap();
                            assert!(length > 0, "probe connection closed before request");
                            buffered.extend_from_slice(&chunk[..length]);
                            if buffered.windows(4).any(|window| window == b"\r\n\r\n") {
                                break;
                            }
                        }
                        stream
                            .write_all(
                                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                            )
                            .await
                            .unwrap();
                        buffered.clear();
                    }
                }));
            }
            for handler in handlers {
                handler.await.unwrap();
            }
        });
        let engine =
            engine_from_profile("[Proxy Group]\nFirst = select, DIRECT\nSecond = select, DIRECT\n");
        let names = vec!["First".to_string(), "Second".to_string()];
        let url = format!("http://{address}/probe");

        let results = tokio::time::timeout(
            Duration::from_secs(2),
            engine.test_policies(&names, &url, None),
        )
        .await
        .expect("policy probes must overlap")
        .unwrap();
        assert_eq!(
            results
                .iter()
                .map(|result| result.member.as_str())
                .collect::<Vec<_>>(),
            ["First", "Second"]
        );
        assert!(results.iter().all(|result| result.ok));
        server.await.unwrap();
    }

    #[test]
    fn smart_order_deduplicates_priority_and_sticky_members() {
        let engine = engine_from_profile(
            r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B, policy-priority="^B$:0.5"
"#,
        );
        let group = engine.table().find_group("Adaptive").unwrap();
        let now = Instant::now();
        let mut state = GroupRuntimeState::default();
        state.insert_smart_site(
            smart_site_key("Adaptive", "example.com", "TCP"),
            smart_site_record("B", true, Some(5), now),
        );

        let order = smart_order(group, "example.com", "TCP", &state, now, 0).0;
        assert_eq!(order.first().map(String::as_str), Some("B"));
        assert_eq!(order.iter().filter(|member| *member == "B").count(), 1);
        assert_eq!(order.len(), group.members.len());
    }

    #[test]
    fn subnet_group_uses_first_matching_condition_then_default() {
        let engine = engine_from_profile(
            r#"
[Proxy]
Wifi = http, wifi.example.test, 8080
Office = http, office.example.test, 8080
Mobile = http, mobile.example.test, 8080
Fallback = http, fallback.example.test, 8080
[Proxy Group]
Network = subnet, default=Fallback, cellular=Mobile, TYPE:WIFI=Wifi, SSID:Office-*=Office
"#,
        );
        let group = engine.table().find_group("Network").unwrap();
        let wifi = crate::runtime::network::NetworkSnapshot {
            ssid: Some("Office-WiFi".into()),
            network_type: Some(crate::runtime::network::NetworkType::Wifi),
            ..Default::default()
        };
        assert_eq!(
            subnet_group_member_for(group, &wifi).as_deref(),
            Some("Wifi")
        );
        let cellular = crate::runtime::network::NetworkSnapshot {
            network_type: Some(crate::runtime::network::NetworkType::Cellular),
            ..Default::default()
        };
        assert_eq!(
            subnet_group_member_for(group, &cellular).as_deref(),
            Some("Mobile")
        );
        assert_eq!(
            subnet_group_member_for(group, &Default::default()).as_deref(),
            Some("Fallback")
        );
    }

    #[test]
    fn smart_site_cache_evicts_only_oldest_records() {
        let started_at = Instant::now();
        let mut state = GroupRuntimeState::default();
        for index in 0..=MAX_SMART_SITE_RECORDS {
            let key = format!("adaptive\0TCP\0site-{index}");
            state.insert_smart_site(
                key,
                smart_site_record(
                    "A",
                    true,
                    Some(index as u64),
                    started_at + Duration::from_millis(index as u64),
                ),
            );
        }

        assert_eq!(state.smart_sites.len(), MAX_SMART_SITE_RECORDS);
        assert_eq!(state.smart_sites_by_age.len(), MAX_SMART_SITE_RECORDS);
        assert!(!state.smart_sites.contains_key("adaptive\0TCP\0site-0"));
        assert!(state.smart_sites.contains_key("adaptive\0TCP\0site-1"));
        assert!(state.smart_sites.contains_key("adaptive\0TCP\0site-10000"));

        let refreshed_key = "adaptive\0TCP\0site-1".to_string();
        state.insert_smart_site(
            refreshed_key.clone(),
            smart_site_record(
                "B",
                true,
                Some(20_001),
                started_at + Duration::from_millis(20_001),
            ),
        );
        state.insert_smart_site(
            "adaptive\0TCP\0site-new".to_string(),
            smart_site_record(
                "A",
                true,
                Some(20_002),
                started_at + Duration::from_millis(20_002),
            ),
        );

        assert_eq!(state.smart_sites.len(), MAX_SMART_SITE_RECORDS);
        assert_eq!(state.smart_sites_by_age.len(), MAX_SMART_SITE_RECORDS);
        assert!(state.smart_sites.contains_key(&refreshed_key));
        assert!(!state.smart_sites.contains_key("adaptive\0TCP\0site-2"));
        assert!(state.smart_sites.contains_key("adaptive\0TCP\0site-new"));
    }

    #[test]
    fn smart_site_expiry_cleanup_is_interval_throttled() {
        let now = Instant::now();
        let mut state = GroupRuntimeState::default();
        state.insert_smart_site(
            "adaptive\0TCP\0expired".to_string(),
            smart_site_record("A", true, Some(1), now - SMART_SITE_TTL),
        );
        state.insert_smart_site(
            "adaptive\0TCP\0boundary-fresh".to_string(),
            smart_site_record(
                "B",
                true,
                Some(2),
                now - SMART_SITE_TTL + Duration::from_millis(1),
            ),
        );
        state.insert_smart_site(
            "adaptive\0TCP\0fresh".to_string(),
            smart_site_record("B", true, Some(3), now),
        );

        state.prune_expired_smart_sites_if_due(now);
        assert!(!state.smart_sites.contains_key("adaptive\0TCP\0expired"));
        assert!(
            state
                .smart_sites
                .contains_key("adaptive\0TCP\0boundary-fresh")
        );
        assert!(state.smart_sites.contains_key("adaptive\0TCP\0fresh"));

        state.insert_smart_site(
            "adaptive\0TCP\0late-expired".to_string(),
            smart_site_record("A", true, Some(4), now - SMART_SITE_TTL),
        );
        state.prune_expired_smart_sites_if_due(
            now + SMART_SITE_CLEANUP_INTERVAL - Duration::from_millis(1),
        );
        assert!(
            state
                .smart_sites
                .contains_key("adaptive\0TCP\0late-expired")
        );

        state.prune_expired_smart_sites_if_due(now + SMART_SITE_CLEANUP_INTERVAL);
        assert!(
            !state
                .smart_sites
                .contains_key("adaptive\0TCP\0late-expired")
        );
        assert!(state.smart_sites.contains_key("adaptive\0TCP\0fresh"));
        assert_eq!(state.smart_sites.len(), state.smart_sites_by_age.len());
    }

    #[test]
    fn smart_site_affinity_keeps_case_and_strict_ttl_semantics() {
        let engine = engine_from_profile(
            r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
        );
        let group = engine.table().find_group("Adaptive").unwrap();
        let now = Instant::now();
        let mut state = GroupRuntimeState::default();
        state.insert_smart_site(
            smart_site_key("aDaPtIvE", "EXAMPLE.COM", "tcp"),
            smart_site_record(
                "b",
                true,
                Some(5),
                now - SMART_SITE_TTL + Duration::from_millis(1),
            ),
        );

        let within_ttl = smart_order(group, "example.com", "TCP", &state, now, 0).0;
        assert!(within_ttl[0].eq_ignore_ascii_case("B"));

        let at_ttl = smart_order(
            group,
            "EXAMPLE.COM",
            "tcp",
            &state,
            now + Duration::from_millis(1),
            0,
        )
        .0;
        assert_eq!(at_ttl.first().map(String::as_str), Some("A"));
    }

    #[tokio::test]
    async fn smart_group_report_aggregates_sites_once_without_changing_semantics() {
        let engine = engine_from_profile(
            r#"
[Proxy]
Alpha = http, 127.0.0.1, 8001
Beta = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, Alpha, Beta
AdaptiveExtra = smart, Alpha, Beta
"#,
        );
        let now = Instant::now();
        {
            let mut state = engine.state.write().await;
            state.insert_smart_site(
                smart_site_key("ADAPTIVE", "old.example", "tcp"),
                smart_site_record("aLpHa", true, Some(11), now - Duration::from_secs(3)),
            );
            state.insert_smart_site(
                smart_site_key("adaptive", "new.example", "TCP"),
                smart_site_record("ALPHA", true, Some(22), now - Duration::from_secs(2)),
            );
            state.insert_smart_site(
                smart_site_key("Adaptive", "failed.example", "Tcp"),
                smart_site_record("Alpha", false, None, now - Duration::from_secs(1)),
            );
            state.insert_smart_site(
                smart_site_key("AdaptiveExtra", "other.example", "TCP"),
                smart_site_record("Alpha", true, Some(99), now),
            );
        }

        let group = engine.table().find_group("Adaptive").unwrap();
        let report = engine.smart_group_report(group).await.unwrap();
        assert_eq!(report.site_records, 3);
        let alpha = report
            .members
            .iter()
            .find(|member| member.member == "Alpha")
            .unwrap();
        assert_eq!(alpha.last_site_delay_ms, Some(22));
        let beta = report
            .members
            .iter()
            .find(|member| member.member == "Beta")
            .unwrap();
        assert_eq!(beta.last_site_delay_ms, None);
    }

    #[tokio::test]
    async fn smart_group_report_ignores_expired_site_records() {
        let engine = engine_from_profile(
            r#"
[Proxy]
Alpha = http, 127.0.0.1, 8001
Beta = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, Alpha, Beta
"#,
        );
        let now = Instant::now();
        {
            let mut state = engine.state.write().await;
            state.insert_smart_site(
                smart_site_key("Adaptive", "expired.example", "TCP"),
                smart_site_record("Alpha", true, Some(99), now - SMART_SITE_TTL),
            );
            state.insert_smart_site(
                smart_site_key("Adaptive", "fresh.example", "TCP"),
                smart_site_record("Beta", true, Some(7), now),
            );
        }

        let group = engine.table().find_group("Adaptive").unwrap();
        let report = engine.smart_group_report(group).await.unwrap();
        assert_eq!(report.site_records, 1);
        let alpha = report
            .members
            .iter()
            .find(|member| member.member == "Alpha")
            .unwrap();
        assert_eq!(alpha.last_site_delay_ms, None);
        let beta = report
            .members
            .iter()
            .find(|member| member.member == "Beta")
            .unwrap();
        assert_eq!(beta.last_site_delay_ms, Some(7));
    }

    #[tokio::test(start_paused = true)]
    async fn smart_tcp_silence_is_reported_once_after_first_write() {
        let engine = engine_from_profile(
            r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
        );
        let (client, _server) = tokio::io::duplex(64);
        let mut stream = engine.observe_smart_stream(
            AnyStream::new(client),
            "Adaptive",
            "A",
            "silent.example",
            "TCP",
            TcpRetransmissionTelemetry::unavailable_for_test(),
        );

        stream.write_all(b"request").await.unwrap();
        let read_task = tokio::spawn(async move {
            let mut byte = [0_u8; 1];
            stream.read(&mut byte).await
        });
        tokio::time::advance(SMART_SILENT_RESPONSE_TIMEOUT).await;
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;

        let group = engine.table().find_group("Adaptive").unwrap();
        let report = engine.smart_group_report(group).await.unwrap();
        let member = report
            .members
            .iter()
            .find(|member| member.member == "A")
            .unwrap();
        assert!(!member.alive);
        assert_eq!(member.fail_streak, 1);
        assert_eq!(report.site_records, 1);

        tokio::time::advance(SMART_SILENT_RESPONSE_TIMEOUT).await;
        tokio::task::yield_now().await;
        let report = engine.smart_group_report(group).await.unwrap();
        let member = report
            .members
            .iter()
            .find(|member| member.member == "A")
            .unwrap();
        assert_eq!(member.fail_streak, 1);
        read_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn smart_tcp_idle_before_first_write_is_not_a_failure() {
        let engine = engine_from_profile(
            r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
        );
        let (client, _server) = tokio::io::duplex(64);
        let mut stream = engine.observe_smart_stream(
            AnyStream::new(client),
            "Adaptive",
            "A",
            "idle.example",
            "TCP",
            TcpRetransmissionTelemetry::unavailable_for_test(),
        );
        let read_task = tokio::spawn(async move {
            let mut byte = [0_u8; 1];
            stream.read(&mut byte).await
        });

        tokio::time::advance(SMART_SILENT_RESPONSE_TIMEOUT * 2).await;
        tokio::task::yield_now().await;
        let group = engine.table().find_group("Adaptive").unwrap();
        let report = engine.smart_group_report(group).await.unwrap();
        let member = report
            .members
            .iter()
            .find(|member| member.member == "A")
            .unwrap();
        assert!(member.alive);
        assert_eq!(member.fail_streak, 0);
        assert_eq!(report.site_records, 0);
        read_task.abort();
    }

    #[tokio::test]
    async fn smart_regular_probe_wave_is_sparse_for_large_groups() {
        let mut source = String::from("[Proxy]\n");
        let mut members = Vec::new();
        for index in 0..16 {
            let member = format!("P{index:02}");
            source.push_str(&format!("{member} = http, 127.0.0.1, {}\n", 8100 + index));
            members.push(member);
        }
        source.push_str("[Proxy Group]\nAdaptive = smart");
        for member in &members {
            source.push_str(", ");
            source.push_str(member);
        }
        source.push('\n');
        let engine = engine_from_profile(&source);
        let group = engine.table().find_group("Adaptive").unwrap();

        let now = Instant::now();
        {
            let mut state = engine.state.write().await;
            for (index, member) in members.iter().enumerate() {
                let health = state
                    .health
                    .entry(health_key("Adaptive", member))
                    .or_default();
                health.checked_at = Some(now - Duration::from_secs((index + 1) as u64));
            }
            for (member, score) in [("P00", 100.0), ("P01", 50.0)] {
                let health = state
                    .health
                    .get_mut(&health_key("Adaptive", member))
                    .unwrap();
                health.use_score = score;
                health.use_score_updated_at = Some(now);
            }
        }

        let probed = engine.smart_probe_members(group).await;
        assert_eq!(probed.len(), 12);
        assert!(probed.iter().all(|member| members.contains(member)));
        assert!(probed.iter().any(|member| member == "P00"));
        assert!(probed.iter().any(|member| member == "P01"));
        for least_recently_tested in ["P15", "P14", "P13", "P12", "P11", "P10"] {
            assert!(
                probed.iter().any(|member| member == least_recently_tested),
                "missing least-recently-tested member {least_recently_tested}: {probed:?}"
            );
        }
    }

    #[test]
    fn smart_interval_is_fixed_to_five_minutes() {
        let engine = engine_from_profile(
            "[Proxy]\nA = http, 127.0.0.1, 8001\n[Proxy Group]\nAdaptive = smart, A, interval=17\n",
        );
        let group = engine.table().find_group("Adaptive").unwrap();
        assert_eq!(group.interval, crate::runtime::policy::SMART_PROBE_INTERVAL);
    }

    #[tokio::test]
    async fn smart_tcp_falls_back_and_reports_real_traffic() {
        let target = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let target_task = tokio::spawn(async move {
            let (mut stream, _) = target.accept().await.unwrap();
            let mut payload = [0u8; 4];
            stream.read_exact(&mut payload).await.unwrap();
            stream.write_all(&payload).await.unwrap();
        });
        let (proxy_port, proxy_task) = start_http_connect_proxy().await;
        let engine = engine_from_profile(&format!(
            r#"
[Proxy]
Bad = http, 127.0.0.1, 1
Good = http, 127.0.0.1, {proxy_port}
[Proxy Group]
Adaptive = smart, Bad, Good, timeout=1
"#
        ));
        suppress_background_probe(&engine, "Adaptive").await;

        let mut stream = engine
            .dial("Adaptive", "127.0.0.1", target_port)
            .await
            .unwrap();
        let route = stream.outbound_route().unwrap();
        assert_eq!(route.node, "Good");
        assert_eq!(route.policy_chain, ["Adaptive", "Good"]);
        stream.write_all(b"ping").await.unwrap();
        let mut response = [0u8; 4];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"ping");
        tokio::task::yield_now().await;

        let group = engine.table().find_group("Adaptive").unwrap();
        let report = engine.smart_group_report(group).await.unwrap();
        assert_eq!(report.last_selected.as_deref(), Some("Good"));
        assert_eq!(report.site_records, 1);
        let good = report
            .members
            .iter()
            .find(|member| member.member == "Good")
            .unwrap();
        assert!(good.first_data_delay_ms.is_some());
        assert!(good.handshake_ms.is_some());

        drop(stream);
        target_task.abort();
        proxy_task.abort();
    }

    #[tokio::test]
    async fn smart_http_forward_falls_back_and_observes_response() {
        let (proxy_port, proxy_task) = start_http_forward_proxy().await;
        let engine = engine_from_profile(&format!(
            r#"
[Proxy]
Bad = http, 127.0.0.1, 1
Good = http, 127.0.0.1, {proxy_port}
[Proxy Group]
Adaptive = smart, Bad, Good, timeout=1
"#
        ));
        suppress_background_probe(&engine, "Adaptive").await;

        let mut dial = engine
            .dial_http("Adaptive", "origin.test", 80)
            .await
            .unwrap();
        assert!(dial.forward.is_some());
        dial.stream
            .write_all(b"GET http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\n\r\n")
            .await
            .unwrap();
        read_http_response_headers(&mut dial.stream).await.unwrap();
        tokio::task::yield_now().await;

        let group = engine.table().find_group("Adaptive").unwrap();
        let report = engine.smart_group_report(group).await.unwrap();
        assert_eq!(report.last_selected.as_deref(), Some("Good"));
        assert_eq!(report.site_records, 1);

        proxy_task.abort();
    }

    #[test]
    fn probe_accepts_any_http_status_like_surge() {
        assert!(validate_http_status_line("HTTP/1.1 204 No Content\r\n").is_ok());
        assert!(validate_http_status_line("HTTP/1.0 302 Found\r\n").is_ok());
        // Surge counts HTTP errors as a successful probe (response data received).
        assert!(validate_http_status_line("HTTP/1.1 503 Unavailable\r\n").is_ok());
        assert!(validate_http_status_line("HTTP/1.1 404 Not Found\r\n").is_ok());
        assert!(validate_http_status_line("not http\r\n").is_err());
        assert!(validate_http_status_line("HTTP/1.1 nope\r\n").is_err());
    }

    #[test]
    fn proxy_probe_uses_absolute_form_and_configured_headers() {
        let forward = HttpForwardMetadata {
            username: Some("alice".into()),
            password: Some("secret".into()),
            headers: proxy_headers::parse_and_expand(Some(
                "Host: camouflage.example;X-Padding:<random-string(8)>",
            ))
            .unwrap(),
            proxy_target: None,
        };
        let request = build_probe_request(
            "http://origin.example/generate_204",
            "origin.example",
            Some(&forward),
        );

        assert!(request.starts_with("HEAD http://origin.example/generate_204 HTTP/1.1\r\n"));
        assert!(request.contains("Host: camouflage.example\r\n"));
        assert!(request.contains("Connection: keep-alive\r\n"));
        assert!(request.contains("Accept: */*\r\n"));
        assert!(request.contains("Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n"));
        assert_eq!(
            request
                .lines()
                .find_map(|line| line.strip_prefix("X-Padding: "))
                .unwrap()
                .len(),
            8
        );
    }

    #[test]
    fn probe_request_matches_surge_head_headers() {
        let request = build_probe_request("/generate_204", "www.gstatic.com", None);
        assert!(request.starts_with("HEAD /generate_204 HTTP/1.1\r\n"));
        assert!(request.contains("Host: www.gstatic.com\r\n"));
        assert!(request.contains("Accept: */*\r\n"));
        // Surge CFString: `Connection: keep-alive\r\n` (not close).
        assert!(request.contains("Connection: keep-alive\r\n"));
        assert!(!request.contains("Connection: close"));
    }

    #[test]
    fn probe_reuses_http11_unless_connection_close() {
        assert!(response_allows_connection_reuse(
            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"
        ));
        assert!(response_allows_connection_reuse(
            "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n"
        ));
        assert!(!response_allows_connection_reuse(
            "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
        ));
        // HTTP/1.0 defaults to close unless keep-alive is explicit.
        assert!(!response_allows_connection_reuse(
            "HTTP/1.0 204 No Content\r\nContent-Length: 0\r\n\r\n"
        ));
        assert!(response_allows_connection_reuse(
            "HTTP/1.0 204 No Content\r\nConnection: keep-alive\r\n\r\n"
        ));
    }

    #[tokio::test]
    async fn probe_scores_second_head_on_keep_alive_reuse() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut heads = 0u8;
            let mut pending = Vec::new();
            let mut buf = vec![0u8; 4096];
            while heads < 2 {
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0, "client closed before second HEAD");
                pending.extend_from_slice(&buf[..n]);
                while let Some(end) = pending.windows(4).position(|window| window == b"\r\n\r\n") {
                    let _request: Vec<u8> = pending.drain(..=end + 3).collect();
                    heads += 1;
                    stream
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await
                        .unwrap();
                    if heads >= 2 {
                        break;
                    }
                }
            }
            assert_eq!(heads, 2);
        });

        let engine = engine_from_profile(&format!(
            r#"
[General]
proxy-test-url = http://127.0.0.1:{port}/probe
test-timeout = 2
[Proxy Group]
G = url-test, DIRECT
"#
        ));
        let results = engine.test_group("G", Some("DIRECT"), None).await.unwrap();
        assert_eq!(results.len(), 1);
        assert!(results[0].ok, "{:?}", results[0].error);
        assert!(results[0].latency_ms.is_some());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn udp_probe_round_trip_is_reported_without_changing_tcp_health() {
        let udp_server = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let udp_port = udp_server.local_addr().unwrap().port();
        let udp_task = tokio::spawn(async move {
            let mut buffer = [0_u8; 512];
            let (length, peer) = udp_server.recv_from(&mut buffer).await.unwrap();
            let mut response = buffer[..length].to_vec();
            response[2] |= 0x80;
            udp_server.send_to(&response, peer).await.unwrap();
        });
        let http_server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let http_port = http_server.local_addr().unwrap().port();
        let http_task = tokio::spawn(async move {
            let (mut stream, _) = http_server.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });

        let engine = engine_from_profile(&format!(
            "[General]\nproxy-test-url=http://127.0.0.1:{http_port}/probe\ntest-timeout=2\n[Proxy Group]\nG=url-test,DIRECT\n"
        ));
        let group = engine.table().find_group("G").unwrap();
        let target = crate::runtime::general::UdpProbeTarget {
            hostname: "probe.example.test".into(),
            server: Ipv4Addr::LOCALHOST,
        };
        let tcp = engine.probe_member(group, "DIRECT", None);
        let udp = probe_udp_policy_at_port(
            &engine,
            None,
            "DIRECT",
            &target,
            udp_port,
            Duration::from_secs(2),
            None,
        );
        let (tcp, udp) = tokio::join!(tcp, udp);
        assert!(tcp.is_ok(), "{tcp:?}");
        assert!(udp.is_ok(), "{udp:?}");

        let failed_udp = tokio::time::timeout(
            Duration::from_millis(20),
            probe_udp_policy_at_port(
                &engine,
                None,
                "DIRECT",
                &target,
                0,
                Duration::from_millis(20),
                None,
            ),
        )
        .await;
        assert!(failed_udp.is_err());
        let health = engine.state.read().await;
        let direct = health.health.get(&health_key("G", "DIRECT")).unwrap();
        assert!(direct.alive);
        assert_eq!(direct.fail_streak, 0);
        assert!(direct.rtt_ms.is_some());

        udp_task.await.unwrap();
        http_task.await.unwrap();
    }

    #[tokio::test]
    async fn udp_probe_snapshot_is_stored_separately_from_tcp_snapshot() {
        let engine = engine_from_profile("[Proxy]\nLeaf=direct\n[Proxy Group]\nG=url-test,Leaf\n");
        let group = engine.table().find_group("G").unwrap();
        engine
            .record_probe_snapshot(
                group,
                "Leaf",
                GroupProbeSnapshot {
                    ok: true,
                    latency_ms: Some(31),
                    checked_at_unix_ms: 100,
                },
            )
            .await;
        engine
            .record_udp_probe_snapshot(
                group,
                "Leaf",
                GroupUdpProbeSnapshot {
                    ok: false,
                    latency_ms: Some(900),
                    checked_at_unix_ms: 101,
                },
            )
            .await;

        assert_eq!(
            engine
                .group_probe_snapshots(group)
                .await
                .get("Leaf")
                .and_then(|snapshot| snapshot.latency_ms),
            Some(31)
        );
        assert_eq!(
            engine.group_udp_probe_snapshots(group).await.get("Leaf"),
            Some(&GroupUdpProbeSnapshot {
                ok: false,
                latency_ms: Some(900),
                checked_at_unix_ms: 101,
            })
        );
    }

    #[test]
    fn per_policy_probe_settings_override_group_and_general_defaults() {
        let engine = engine_from_profile(
            r#"
[General]
proxy-test-url = http://general.example.test/204
test-timeout = 2
[Proxy]
Leaf = http, 127.0.0.1, 8080, test-url=http://leaf.example.test/204, test-timeout=45
[Proxy Group]
G = url-test, Leaf, url=http://group.example.test/204, timeout=5
"#,
        );
        let leaf = engine.table().find_leaf("Leaf").unwrap();
        assert_eq!(
            probe_test_url(leaf, &engine.table().proxy_test_url),
            "http://leaf.example.test/204"
        );
        assert_eq!(
            probe_timeout(leaf, engine.table().test_timeout),
            Duration::from_secs(45)
        );
    }

    #[test]
    fn legacy_group_probe_url_is_ignored() {
        let engine = engine_from_profile(
            r#"
[General]
proxy-test-url = http://general.example.test/204
test-timeout = 2
[Proxy]
Leaf = http, 127.0.0.1, 8080
[Proxy Group]
G = url-test, Leaf, url=http://group.example.test/204, timeout=5
"#,
        );
        let leaf = engine.table().find_leaf("Leaf").unwrap();
        assert_eq!(
            probe_test_url(leaf, &engine.table().proxy_test_url),
            "http://general.example.test/204"
        );
        assert_eq!(
            probe_timeout(leaf, engine.table().test_timeout),
            Duration::from_secs(2)
        );
    }

    #[test]
    fn probe_timeout_priority_is_leaf_then_global() {
        let engine = engine_from_profile(
            r#"
[General]
test-timeout = 2
[Proxy]
Leaf = http, 127.0.0.1, 8080
LeafExplicit = http, 127.0.0.1, 8080, test-timeout=9
[Proxy Group]
NoTimeout = url-test, Leaf
WithTimeout = url-test, Leaf, LeafExplicit, timeout=7
"#,
        );
        let global = engine.table().test_timeout;
        assert_eq!(global, Duration::from_secs(2));

        let with_timeout = engine.table().find_group("WithTimeout").unwrap();
        let leaf = engine.table().find_leaf("Leaf").unwrap();
        let leaf_explicit = engine.table().find_leaf("LeafExplicit").unwrap();

        // Group timeout= filters candidates and does not change a probe's budget.
        assert_eq!(probe_timeout(leaf, global), Duration::from_secs(2));
        // Leaf test-timeout beats group and global.
        assert_eq!(probe_timeout(leaf_explicit, global), Duration::from_secs(9));
        assert_eq!(with_timeout.timeout, Some(Duration::from_secs(7)));
    }

    #[tokio::test]
    async fn group_timeout_filters_automatic_group_candidates_by_probe_score() {
        let engine = engine_from_profile(
            r#"
[Proxy]
Fast = http, 127.0.0.1, 8001
Slow = http, 127.0.0.1, 8002
[Proxy Group]
Auto = url-test, Slow, Fast, timeout=1
Fallback = fallback, Slow, Fast, timeout=1
Balance = load-balance, Slow, Fast, timeout=1
"#,
        );
        for group in ["Auto", "Fallback", "Balance"] {
            engine.mark_alive(group, "Slow", Some(1_000)).await;
            engine.mark_alive(group, "Fast", Some(999)).await;
        }

        let auto = engine.table().find_group("Auto").unwrap();
        assert_eq!(
            engine
                .url_test_dial_order(auto)
                .await
                .first()
                .map(String::as_str),
            Some("Fast")
        );
        assert_eq!(
            engine
                .fallback_decision(engine.table().find_group("Fallback").unwrap())
                .await
                .order
                .first()
                .map(String::as_str),
            Some("Fast")
        );
        assert_eq!(
            engine
                .alive_members(engine.table().find_group("Balance").unwrap())
                .await,
            vec!["Fast"]
        );

        engine.mark_alive("Auto", "Fast", Some(1_000)).await;
        assert_eq!(
            engine
                .url_test_dial_order(auto)
                .await
                .first()
                .map(String::as_str),
            Some("Slow"),
            "when no tested member qualifies, configured order remains the fallback"
        );
    }

    #[tokio::test]
    async fn network_change_invalidates_automatic_state_but_keeps_manual_selection() {
        let engine = engine_from_profile(
            "[Proxy Group]\nChosen = select, DIRECT, REJECT\nAuto = url-test, DIRECT, REJECT\n",
        );
        engine.select_member("Chosen", "REJECT").await.unwrap();
        engine.select_member("Auto", "REJECT").await.unwrap();
        engine.mark_alive("Auto", "DIRECT", Some(20)).await;
        engine
            .state
            .write()
            .await
            .last_eval
            .insert("Auto".into(), Instant::now());
        let generation = engine.policy_generation("Auto").unwrap();

        engine.invalidate_network_state().await;

        let state = engine.state.read().await;
        assert!(!state.health.contains_key(&health_key("Auto", "DIRECT")));
        assert!(!state.last_eval.contains_key("Auto"));
        assert_eq!(
            state.selected.get("Chosen").map(String::as_str),
            Some("REJECT")
        );
        assert_eq!(
            state.selected.get("Auto").map(String::as_str),
            Some("REJECT")
        );
        assert_ne!(engine.policy_generation("Auto").unwrap(), generation);
    }

    #[tokio::test]
    async fn group_probe_honors_underlying_proxy() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mock_proxy = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0u8; 1024];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let engine = engine_from_profile(&format!(
            r#"
[Proxy]
Leaf = http, 127.0.0.1, {port}, underlying-proxy=REJECT, test-url=http://probe.example.test/204
[Proxy Group]
G = url-test, Leaf, timeout=1
"#
        ));

        let results = engine.test_group("G", Some("Leaf"), None).await.unwrap();
        mock_proxy.abort();
        assert_eq!(results.len(), 1);
        assert!(!results[0].ok);
        let error = results[0].error.as_deref().unwrap();
        assert!(error.contains("underlying-proxy"));
        assert!(error.contains("rejected by policy"));
        assert_eq!(engine.metrics.latency_snapshot().group_probe.count, 1);
    }

    #[tokio::test]
    async fn direct_group_probe_does_not_fall_back_after_configured_dns_failure() {
        let trap = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let trap_port = trap.local_addr().unwrap().port();
        let engine = engine_from_profile(&format!(
            r#"
[General]
proxy-test-url = http://unresolved.example.test:{trap_port}/probe
test-timeout = 0.2
[Proxy Group]
G = url-test, DIRECT
"#
        ));
        let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig {
            encrypted_configured: true,
            read_etc_hosts: false,
            ..Default::default()
        });

        let results = engine
            .test_group("G", Some("DIRECT"), Some(resolver))
            .await
            .unwrap();

        assert_eq!(results.len(), 1);
        assert!(!results[0].ok);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), trap.accept())
                .await
                .is_err(),
            "DIRECT probe fell back to the system resolver"
        );
    }

    #[tokio::test]
    async fn proxy_group_probe_keeps_target_hostname_for_remote_resolution() {
        let proxy = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        // Surge-style probe issues two HEADs on keep-alive; answer both.
        let proxy_task = tokio::spawn(async move {
            let (mut stream, _) = proxy.accept().await.unwrap();
            let mut pending = Vec::new();
            let mut heads = 0u8;
            let mut buf = [0u8; 256];
            while heads < 2 {
                let length = stream.read(&mut buf).await.unwrap();
                assert!(length > 0, "probe closed before request headers");
                pending.extend_from_slice(&buf[..length]);
                while let Some(end) = pending.windows(4).position(|window| window == b"\r\n\r\n") {
                    let request: Vec<u8> = pending.drain(..=end + 3).collect();
                    heads += 1;
                    if heads == 1 {
                        assert!(
                            request.starts_with(b"HEAD http://localhost:9/probe HTTP/1.1\r\n"),
                            "{}",
                            String::from_utf8_lossy(&request)
                        );
                    }
                    stream
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await
                        .unwrap();
                    if heads >= 2 {
                        break;
                    }
                }
            }
        });
        let engine = engine_from_profile(&format!(
            r#"
[Proxy]
Leaf = http, 127.0.0.1, {proxy_port}, test-url=http://localhost:9/probe
[Proxy Group]
G = url-test, Leaf, timeout=1
"#
        ));
        let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig {
            encrypted_configured: true,
            read_etc_hosts: false,
            ..Default::default()
        });

        let results = engine
            .test_group("G", Some("Leaf"), Some(resolver))
            .await
            .unwrap();

        assert_eq!(results.len(), 1);
        assert!(results[0].ok, "{:?}", results[0].error);
        proxy_task.await.unwrap();
    }

    #[tokio::test]
    async fn quic_datagram_underlying_keeps_probe_resolver() {
        let trap = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let trap_port = trap.local_addr().unwrap().port();
        let engine = engine_from_profile(&format!(
            r#"
[Proxy]
Outer = hysteria2, 127.0.0.1, 1, password=x, skip-cert-verify=true, underlying-proxy=Transport
[Proxy Group]
Transport = url-test, DIRECT, url=http://localhost:{trap_port}/probe, timeout=0.05, evaluate-before-use=true
"#
        ));
        let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig {
            encrypted_configured: true,
            read_etc_hosts: false,
            ..Default::default()
        });

        let _ = tokio::time::timeout(
            Duration::from_millis(200),
            engine.dial_with_resolution(
                "Outer",
                "origin.test",
                443,
                ResolvedAddresses::Unresolved,
                Some(resolver),
                None,
            ),
        )
        .await;

        assert!(
            tokio::time::timeout(Duration::from_millis(100), trap.accept())
                .await
                .is_err(),
            "QUIC underlying group probe fell back to the system localhost mapping"
        );
    }

    #[tokio::test]
    async fn timed_out_group_probe_is_included_in_latency_histogram() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let stalled_proxy = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = stream.read(&mut request).await.unwrap();
            std::future::pending::<()>().await;
        });
        let engine = engine_from_profile(&format!(
            r#"
[Proxy]
Leaf = http, 127.0.0.1, {port}, test-url=http://probe.example.test/204, test-timeout=0.05
[Proxy Group]
G = url-test, Leaf
"#
        ));

        let results = engine.test_group("G", Some("Leaf"), None).await.unwrap();
        stalled_proxy.abort();
        assert_eq!(results.len(), 1);
        assert!(!results[0].ok);
        assert!(
            results[0]
                .error
                .as_deref()
                .unwrap()
                .contains("probe timeout")
        );
        let latency = engine.metrics.latency_snapshot();
        assert_eq!(latency.group_probe.count, 1);
        assert_eq!(latency.group_probe.buckets.last().copied(), Some(1));
        assert_eq!(latency.outbound_connect.count, 1);
    }

    #[tokio::test]
    async fn five_http_proxy_layers_reach_the_target() {
        let target = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let target_task = tokio::spawn(async move {
            let (mut stream, _) = target.accept().await.unwrap();
            let mut payload = [0u8; 12];
            stream.read_exact(&mut payload).await.unwrap();
            stream.write_all(&payload).await.unwrap();
        });
        let (bottom_port, bottom_task) = start_http_connect_proxy().await;
        let (fourth_port, fourth_task) = start_http_connect_proxy().await;
        let (third_port, third_task) = start_http_connect_proxy().await;
        let (second_port, second_task) = start_http_connect_proxy().await;
        let (top_port, top_task) = start_http_connect_proxy().await;
        let engine = engine_from_profile(&format!(
            r#"
[Proxy]
Bottom = http, 127.0.0.1, {bottom_port}
Fourth = http, 127.0.0.1, {fourth_port}, underlying-proxy=Bottom
Third = http, 127.0.0.1, {third_port}, underlying-proxy=Fourth
Second = http, 127.0.0.1, {second_port}, underlying-proxy=Third
Top = http, 127.0.0.1, {top_port}, underlying-proxy=Second
"#
        ));

        let mut stream = engine.dial("Top", "127.0.0.1", target_port).await.unwrap();
        stream.write_all(b"nested-chain").await.unwrap();
        let mut echoed = [0u8; 12];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"nested-chain");

        drop(stream);
        for task in [
            target_task,
            bottom_task,
            fourth_task,
            third_task,
            second_task,
            top_task,
        ] {
            task.abort();
        }
    }

    #[tokio::test]
    async fn group_underlying_proxy_reaches_the_target() {
        let target = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let target_task = tokio::spawn(async move {
            let (mut stream, _) = target.accept().await.unwrap();
            let mut payload = [0_u8; 11];
            stream.read_exact(&mut payload).await.unwrap();
            stream.write_all(&payload).await.unwrap();
        });
        let (leaf_port, leaf_task) = start_http_connect_proxy().await;
        let (entry_port, entry_task) = start_http_connect_proxy().await;
        let engine = engine_from_profile(&format!(
            r#"
[Proxy]
Leaf = http, 127.0.0.1, {leaf_port}
Entry = http, 127.0.0.1, {entry_port}
[Proxy Group]
G = select, Leaf, underlying-proxy=Entry
"#
        ));

        let mut stream = engine.dial("G", "127.0.0.1", target_port).await.unwrap();
        stream.write_all(b"group-chain").await.unwrap();
        let mut echoed = [0_u8; 11];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"group-chain");
        assert_eq!(
            stream
                .outbound_route()
                .map(|route| route.policy_chain.clone()),
            Some(vec!["G".into(), "Leaf".into(), "Entry".into()])
        );

        drop(stream);
        target_task.abort();
        leaf_task.abort();
        entry_task.abort();
    }

    #[test]
    fn underlying_cycle_is_rejected_with_the_full_path() {
        let profile = parse_str(
            r#"
[Proxy]
A = http, 127.0.0.1, 1, underlying-proxy=B
B = http, 127.0.0.1, 2, underlying-proxy=A
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let error = PolicyTable::from_profile(&profile).unwrap_err();

        assert!(
            format!("{error:#}").contains("policy underlying-proxy cycle detected: A -> B -> A"),
            "unexpected error: {error:#}"
        );
    }

    #[tokio::test]
    async fn tailscale_control_dial_uses_router_and_rejects_recursion() {
        let profile = parse_str(
            r#"
[Proxy]
Tailnet = tailscale, section-name=mock-tailnet
[Tailscale mock-tailnet]
auth-key = mock-secret
[Rule]
FINAL,Tailnet
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
        let router = Arc::new(Router::from_profile(&profile, PathBuf::from(".")));
        let geoip = crate::runtime::geoip::GeoDb::empty();
        engine.attach_runtime_router(&router, &geoip);

        let dial = engine.tailscale_control_dial("Tailnet").unwrap();
        let error = match dial("127.0.0.1".into(), 443).await {
            Ok(_) => panic!("recursive control route unexpectedly dialed"),
            Err(error) => error,
        };
        assert!(
            format!("{error:#}").contains("policy chain cycle: Tailnet -> Tailnet"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn wireguard_native_probe_requires_peer_to_peer_defaults() {
        let engine = engine_from_profile(
            r#"
[General]
proxy-test-url = http://probe.example.test/
[Proxy]
Peer = wireguard, section-name=peer
Gateway = wireguard, section-name=gateway
Explicit = wireguard, section-name=peer, test-url=http://inside.example.test/
[WireGuard peer]
private-key = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
self-ip = 192.0.2.2
peer = (public-key = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips = 192.0.2.0/24, endpoint = 203.0.113.2:51820)
[WireGuard gateway]
private-key = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
self-ip = 198.51.100.2
dns-server = 198.51.100.1
peer = (public-key = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips = 0.0.0.0/0, endpoint = 203.0.113.3:51820)
"#,
        );
        assert!(uses_native_wireguard_probe(
            engine.table().find_leaf("Peer").unwrap()
        ));
        assert!(!uses_native_wireguard_probe(
            engine.table().find_leaf("Gateway").unwrap()
        ));
        assert!(!uses_native_wireguard_probe(
            engine.table().find_leaf("Explicit").unwrap()
        ));
    }

    #[tokio::test]
    async fn tailscale_control_dial_applies_resolved_ip_rules() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let profile = parse_str(
            r#"
[Proxy]
Tailnet = tailscale, section-name=mock-tailnet
[Tailscale mock-tailnet]
auth-key = mock-secret
[Rule]
IP-CIDR,127.0.0.1/32,DIRECT
FINAL,REJECT
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
        let router = Arc::new(Router::from_profile(&profile, PathBuf::from(".")));
        let geoip = crate::runtime::geoip::GeoDb::empty();
        engine.attach_runtime_router(&router, &geoip);

        let accept = listener.accept();
        let dial = engine.tailscale_control_dial("Tailnet").unwrap();
        let (stream, accepted) = tokio::join!(dial("127.0.0.1".into(), port), accept);
        assert!(stream.is_ok());
        assert!(accepted.is_ok());
    }

    #[test]
    fn underlying_cycle_through_a_group_rejects_the_member_selection() {
        let profile = parse_str(
            r#"
[Proxy]
A = http, 127.0.0.1, 1, underlying-proxy=G
[Proxy Group]
G = select, A
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
        let error = engine.canonical_selection("G", "A").unwrap_err();

        assert!(
            format!("{error:#}").contains("G -> A -> G"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn mixed_stream_datagram_cycle_is_rejected_before_runtime() {
        let profile = parse_str(
            r#"
[Proxy]
A = hysteria2, 127.0.0.1, 10001, password=x, skip-cert-verify=true, underlying-proxy=B
B = trojan, 127.0.0.1, 10002, password=x, skip-cert-verify=true, underlying-proxy=A
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let error = PolicyTable::from_profile(&profile).unwrap_err();

        assert!(
            format!("{error:#}").contains("policy underlying-proxy cycle detected: A -> B -> A"),
            "unexpected error: {error:#}"
        );
    }

    #[tokio::test]
    async fn select_does_not_fall_through_to_another_member() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let engine = engine_from_profile(
            r#"
[Proxy Group]
G = select, REJECT, DIRECT
"#,
        );

        let err = match engine.dial("G", "127.0.0.1", port).await {
            Ok(_) => panic!("selected REJECT unexpectedly fell through to DIRECT"),
            Err(err) => err,
        };
        assert!(format!("{err:#}").contains("selected member `REJECT`"));
    }

    #[tokio::test]
    async fn every_builtin_reject_is_terminal_from_rules_and_groups() {
        let members = BUILTIN_REJECT_POLICIES.join(", ");
        let rules = BUILTIN_REJECT_POLICIES
            .iter()
            .enumerate()
            .map(|(index, policy)| format!("DOMAIN,reject-{index}.test,{policy}\n"))
            .collect::<String>();
        let profile = parse_str(
            &format!("[Proxy Group]\nRejects = select, {members}\n[Rule]\n{rules}FINAL,DIRECT\n"),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let router = Router::from_profile(&profile, PathBuf::from("."));
        let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());

        for (index, expected) in BUILTIN_REJECT_POLICIES.iter().enumerate() {
            let policy = router.match_policy(&RequestMeta {
                host: format!("reject-{index}.test"),
                port: 443,
                ..Default::default()
            });
            assert_eq!(&policy, expected);
            let error = match engine.dial(&policy, "127.0.0.1", 9).await {
                Ok(_) => panic!("rule policy `{policy}` did not reject"),
                Err(error) => error,
            };
            assert!(format!("{error:#}").contains("rejected by policy"));

            engine.select_member("Rejects", expected).await.unwrap();
            let error = match engine.dial("Rejects", "127.0.0.1", 9).await {
                Ok(_) => panic!("group member `{expected}` did not reject"),
                Err(error) => error,
            };
            assert!(format!("{error:#}").contains("rejected by policy"));
        }
    }

    #[tokio::test]
    async fn empty_groups_use_direct_substitute() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();

        for kind in ["select", "load-balance"] {
            let source =
                format!("[Proxy Group]\nG = {kind}, policy-path=https://example.invalid/list\n");
            let engine = engine_from_profile(&source);
            let accept = listener.accept();
            let dial = engine.dial("G", "127.0.0.1", port);
            let (stream, accepted) = tokio::join!(dial, accept);
            let stream = stream.unwrap();
            let _ = accepted.unwrap();
            let route = stream.outbound_route().unwrap();
            assert_eq!(route.node, EMPTY_GROUP_SUBSTITUTE);
            assert_eq!(route.policy_chain, ["G", EMPTY_GROUP_SUBSTITUTE]);

            let explanation = engine.explain_policy("G", "example.test", "TCP").await;
            assert_eq!(explanation.policy_chain, ["G", EMPTY_GROUP_SUBSTITUTE]);
            assert_eq!(explanation.builtin_action.as_deref(), Some("direct"));
            assert_eq!(explanation.groups[0].selected, EMPTY_GROUP_SUBSTITUTE);
            assert_eq!(explanation.groups[0].basis, "empty_group_substitute");

            let udp = engine.resolve_udp_leaf("G", "example.test").await.unwrap();
            assert_eq!(udp.leaf_name, EMPTY_GROUP_SUBSTITUTE);
            assert!(matches!(udp.leaf.outbound, Outbound::Direct));
            assert_eq!(
                engine
                    .empty_group_warnings
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .len(),
                1,
                "the group should emit only one runtime substitution warning"
            );
        }
    }

    #[tokio::test]
    async fn configured_member_dial_failure_does_not_substitute_direct() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let engine = engine_from_profile(
            "[Proxy]\nBroken = http, 127.0.0.1, 1\n[Proxy Group]\nG = select, Broken\n",
        );

        assert!(engine.dial("G", "127.0.0.1", port).await.is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err(),
            "a configured member failure must not leak through DIRECT"
        );
    }

    #[tokio::test]
    async fn selection_rejects_policies_outside_the_group() {
        let engine = engine_from_profile(
            r#"
[Proxy Group]
G = select, DIRECT
"#,
        );

        let err = engine.select_member("G", "REJECT").await.unwrap_err();
        assert!(err.to_string().contains("is not a member"));
    }

    #[tokio::test]
    async fn udp_resolution_honors_the_selected_member() {
        let engine = engine_from_profile(
            r#"
[Proxy Group]
G = select, DIRECT, REJECT
U = url-test, DIRECT, REJECT
"#,
        );
        engine.select_member("G", "REJECT").await.unwrap();

        let resolved = engine.resolve_udp_leaf("G", "example.com").await.unwrap();
        assert_eq!(resolved.leaf_name, "REJECT");
        assert!(matches!(resolved.leaf.outbound, Outbound::Reject(_)));
    }

    #[tokio::test]
    async fn policy_generation_tracks_only_related_route_state_changes() {
        let engine = engine_from_profile(
            r#"
[Proxy Group]
G = select, DIRECT, REJECT
U = url-test, DIRECT, REJECT
"#,
        );

        let initial = engine.policy_generation("G").unwrap();
        let initial_u = engine.policy_generation("U").unwrap();
        engine.select_member("G", "DIRECT").await.unwrap();
        let selected = engine.policy_generation("G").unwrap();
        assert_ne!(selected, initial);
        assert_eq!(engine.policy_generation("U").unwrap(), initial_u);

        engine.select_member("G", "DIRECT").await.unwrap();
        assert_eq!(engine.policy_generation("G").unwrap(), selected);

        engine.mark_dead("G", "DIRECT").await;
        let unhealthy = engine.policy_generation("G").unwrap();
        assert_ne!(unhealthy, selected);
        engine.mark_dead("G", "DIRECT").await;
        assert_eq!(engine.policy_generation("G").unwrap(), unhealthy);

        engine
            .record_smart_first_rx(
                "G",
                "DIRECT",
                "example.com",
                "UDP",
                Duration::from_millis(1),
            )
            .await;
        let smart_feedback = engine.policy_generation("G").unwrap();
        assert_ne!(smart_feedback, unhealthy);
        engine
            .record_smart_first_rx(
                "G",
                "DIRECT",
                "example.com",
                "UDP",
                Duration::from_millis(2),
            )
            .await;
        assert_eq!(engine.policy_generation("G").unwrap(), smart_feedback);

        engine.mark_alive("G", "DIRECT", None).await;
        assert_eq!(engine.policy_generation("G").unwrap(), smart_feedback);
        engine.mark_alive("G", "DIRECT", Some(10)).await;
        assert_eq!(engine.policy_generation("G").unwrap(), smart_feedback);
        engine.mark_alive("G", "DIRECT", Some(10)).await;
        assert_eq!(engine.policy_generation("G").unwrap(), smart_feedback);

        assert!(engine.set_url_test_winner("U", "DIRECT").await);
        let winner = engine.policy_generation("U").unwrap();
        assert_ne!(winner, initial_u);
        assert_eq!(engine.policy_generation("G").unwrap(), smart_feedback);
        assert!(!engine.set_url_test_winner("U", "DIRECT").await);
        assert_eq!(engine.policy_generation("U").unwrap(), winner);
        assert!(engine.set_url_test_winner("U", "REJECT").await);
        assert_ne!(engine.policy_generation("U").unwrap(), winner);

        let before_clear = engine.policy_generation("G").unwrap();
        engine.clear_member_selection("G").await.unwrap();
        assert_ne!(engine.policy_generation("G").unwrap(), before_clear);
    }

    #[tokio::test]
    async fn normalized_generation_index_is_constant_time_for_mixed_case_large_tables() {
        let mut source = String::from("[Proxy]\n");
        for index in 0..512 {
            source.push_str(&format!(
                "Node{index} = http, 127.0.0.1, {}\n",
                10_000 + index
            ));
        }
        source.push_str(
            "[Proxy Group]\nMixedCaseGroup = select, Node0, Node511\nOuterGroup = select, mixedcasegroup\n",
        );
        let engine = engine_from_profile(&source);
        let key = policy_identity_key("MixedCaseGroup");

        assert!(engine.policy_generations.contains_key(&key));
        assert!(
            engine
                .policy_generations
                .keys()
                .all(|name| *name == policy_identity_key(name))
        );
        let initial = engine.policy_generation_by_key(&key).unwrap();
        assert_eq!(engine.policy_generation("MIXEDCASEGROUP"), Some(initial));
        engine
            .select_member("mixedcasegroup", "node511")
            .await
            .unwrap();
        assert_ne!(engine.policy_generation_by_key(&key), Some(initial));
        assert_eq!(
            engine.policy_generation("OUTERGROUP"),
            engine.policy_generation_by_key("outergroup")
        );
    }

    #[tokio::test]
    async fn policy_generation_propagates_only_through_policy_dependencies() {
        let engine = engine_from_profile(
            r#"
[Proxy]
Outer = ss, 127.0.0.1, 10001, encrypt-method=aes-128-gcm, password=x, udp-relay=true, underlying-proxy=Under
[Proxy Group]
Under = select, DIRECT, REJECT
A = select, Outer
B = select, DIRECT, REJECT
"#,
        );
        let a = engine.policy_generation("A").unwrap();
        let b = engine.policy_generation("B").unwrap();
        let outer = engine.policy_generation("Outer").unwrap();
        let under = engine.policy_generation("Under").unwrap();

        engine.select_member("B", "REJECT").await.unwrap();
        assert_eq!(engine.policy_generation("A").unwrap(), a);
        assert_ne!(engine.policy_generation("B").unwrap(), b);
        assert_eq!(engine.policy_generation("Outer").unwrap(), outer);
        assert_eq!(engine.policy_generation("Under").unwrap(), under);

        let b = engine.policy_generation("B").unwrap();
        engine.select_member("Under", "REJECT").await.unwrap();
        assert_ne!(engine.policy_generation("Under").unwrap(), under);
        assert_ne!(engine.policy_generation("Outer").unwrap(), outer);
        assert_ne!(engine.policy_generation("A").unwrap(), a);
        assert_eq!(engine.policy_generation("B").unwrap(), b);
    }

    #[tokio::test]
    async fn fallback_full_test_reapplies_probe_batch_after_live_dial_health() {
        let engine = engine_from_profile(
            "[Proxy]\n\
             A = http, 127.0.0.1, 10001\n\
             B = http, 127.0.0.1, 10002\n\
             [Proxy Group]\n\
             Home = fallback, A, B\n",
        );
        let group = engine.table().find_group("Home").unwrap().clone();

        engine.mark_dead("Home", "A").await;
        engine
            .record_probe_snapshot(
                &group,
                "A",
                GroupProbeSnapshot {
                    ok: false,
                    latency_ms: Some(500),
                    checked_at_unix_ms: unix_time_ms(),
                },
            )
            .await;
        // A live dial completes while the remaining members are still being
        // probed and would otherwise make the failed first member win again.
        engine.mark_alive("Home", "A", None).await;
        engine.mark_alive("Home", "B", Some(8)).await;
        engine
            .record_probe_snapshot(
                &group,
                "B",
                GroupProbeSnapshot {
                    ok: true,
                    latency_ms: Some(8),
                    checked_at_unix_ms: unix_time_ms(),
                },
            )
            .await;
        assert_eq!(engine.current_selection("Home").await.as_deref(), Some("A"));

        engine.finalize_group_test(&group).await;

        assert_eq!(engine.current_selection("Home").await.as_deref(), Some("B"));
        let state = engine.state.read().await;
        assert!(!state.health[&health_key("Home", "A")].alive);
        assert!(state.health[&health_key("Home", "B")].alive);
        drop(state);

        engine.select_member("Home", "A").await.unwrap();
        engine.mark_alive("Home", "A", None).await;
        engine.finalize_group_test(&group).await;
        assert_eq!(engine.current_override("Home").await.as_deref(), Some("A"));
        assert_eq!(engine.current_selection("Home").await.as_deref(), Some("A"));
        assert!(!engine.state.read().await.health[&health_key("Home", "A")].alive);
    }

    #[tokio::test]
    async fn url_test_reapplies_probe_batch_before_selecting_winner() {
        let engine = engine_from_profile(
            "[Proxy]\n\
             A = http, 127.0.0.1, 10001\n\
             B = http, 127.0.0.1, 10002\n\
             [Proxy Group]\n\
             Auto = url-test, A, B\n",
        );
        let group = engine.table().find_group("Auto").unwrap().clone();

        engine
            .record_probe_snapshot(
                &group,
                "A",
                GroupProbeSnapshot {
                    ok: false,
                    latency_ms: Some(500),
                    checked_at_unix_ms: unix_time_ms(),
                },
            )
            .await;
        engine
            .record_probe_snapshot(
                &group,
                "B",
                GroupProbeSnapshot {
                    ok: true,
                    latency_ms: Some(8),
                    checked_at_unix_ms: unix_time_ms(),
                },
            )
            .await;
        engine.mark_alive("Auto", "A", Some(1)).await;
        engine.mark_alive("Auto", "B", Some(8)).await;

        engine.finalize_group_test(&group).await;

        assert_eq!(engine.current_selection("Auto").await.as_deref(), Some("B"));
        let state = engine.state.read().await;
        assert!(!state.health[&health_key("Auto", "A")].alive);
        assert!(state.health[&health_key("Auto", "B")].alive);
    }

    #[tokio::test]
    async fn load_balance_reapplies_probe_batch_before_building_candidate_pool() {
        let engine = engine_from_profile(
            "[Proxy]\n\
             A = http, 127.0.0.1, 10001\n\
             B = http, 127.0.0.1, 10002\n\
             [Proxy Group]\n\
             Pool = load-balance, A, B\n",
        );
        let group = engine.table().find_group("Pool").unwrap().clone();

        engine
            .record_probe_snapshot(
                &group,
                "A",
                GroupProbeSnapshot {
                    ok: false,
                    latency_ms: Some(500),
                    checked_at_unix_ms: unix_time_ms(),
                },
            )
            .await;
        engine
            .record_probe_snapshot(
                &group,
                "B",
                GroupProbeSnapshot {
                    ok: true,
                    latency_ms: Some(8),
                    checked_at_unix_ms: unix_time_ms(),
                },
            )
            .await;
        engine.mark_alive("Pool", "A", Some(1)).await;
        engine.mark_alive("Pool", "B", Some(8)).await;

        engine.finalize_group_test(&group).await;

        let state = engine.state.read().await;
        assert!(!state.health[&health_key("Pool", "A")].alive);
        assert!(state.health[&health_key("Pool", "B")].alive);
        drop(state);
        assert_eq!(engine.alive_members(&group).await, vec!["B"]);
    }

    #[tokio::test]
    async fn smart_probe_batch_reselects_shared_parent_after_live_health_race() {
        let engine = engine_from_profile(
            "[Proxy]\n\
             A = http, 127.0.0.1, 10001\n\
             B = http, 127.0.0.1, 10002\n\
             [Proxy Group]\n\
             Child = smart, A, B\n\
             Parent = smart, A, B\n",
        );
        let child = engine.table().find_group("Child").unwrap().clone();
        engine.set_smart_last_selected("Child", "A").await;
        engine.set_smart_last_selected("Parent", "A").await;

        engine
            .record_probe_snapshot(
                &child,
                "A",
                GroupProbeSnapshot {
                    ok: false,
                    latency_ms: Some(500),
                    checked_at_unix_ms: unix_time_ms(),
                },
            )
            .await;
        engine
            .record_probe_snapshot(
                &child,
                "B",
                GroupProbeSnapshot {
                    ok: true,
                    latency_ms: Some(8),
                    checked_at_unix_ms: unix_time_ms(),
                },
            )
            .await;

        // Concurrent live dials can make the failed member look healthier
        // than the successful end-to-end probe before the batch finalizes.
        engine.mark_alive("Child", "A", Some(1)).await;
        engine.mark_alive("Parent", "A", Some(1)).await;
        engine.finalize_group_test(&child).await;

        assert_eq!(
            engine.current_selection("Child").await.as_deref(),
            Some("B")
        );
        assert_eq!(
            engine.current_selection("Parent").await.as_deref(),
            Some("B")
        );
        assert!(engine.state.read().await.last_eval.contains_key("Child"));
        assert!(!engine.state.read().await.last_eval.contains_key("Parent"));
    }

    #[tokio::test]
    async fn health_and_selection_events_cross_only_policy_dependency_edges() {
        let engine = engine_from_profile(
            r#"
[Proxy]
Outer = ss, 127.0.0.1, 10001, encrypt-method=aes-128-gcm, password=x, udp-relay=true, underlying-proxy=Under
WinnerOuter = ss, 127.0.0.1, 10002, encrypt-method=aes-128-gcm, password=x, udp-relay=true, underlying-proxy=Winner
[Proxy Group]
Under = fallback, DIRECT, REJECT
Winner = url-test, DIRECT, REJECT
Top = select, Outer
WinnerTop = select, WinnerOuter
Unrelated = select, DIRECT, REJECT
"#,
        );
        let under = engine.policy_generation("Under").unwrap();
        let outer = engine.policy_generation("Outer").unwrap();
        let top = engine.policy_generation("Top").unwrap();
        let unrelated = engine.policy_generation("Unrelated").unwrap();

        engine.mark_dead("Under", "DIRECT").await;
        assert_ne!(engine.policy_generation("Under").unwrap(), under);
        assert_ne!(engine.policy_generation("Outer").unwrap(), outer);
        assert_ne!(engine.policy_generation("Top").unwrap(), top);
        assert_eq!(engine.policy_generation("Unrelated").unwrap(), unrelated);

        let outer_after_health = engine.policy_generation("Outer").unwrap();
        let top_after_health = engine.policy_generation("Top").unwrap();
        engine.select_member("Under", "REJECT").await.unwrap();
        assert_ne!(
            engine.policy_generation("Outer").unwrap(),
            outer_after_health
        );
        assert_ne!(engine.policy_generation("Top").unwrap(), top_after_health);
        assert_eq!(engine.policy_generation("Unrelated").unwrap(), unrelated);

        let winner_outer = engine.policy_generation("WinnerOuter").unwrap();
        let winner_top = engine.policy_generation("WinnerTop").unwrap();
        assert!(engine.set_url_test_winner("Winner", "REJECT").await);
        assert_ne!(
            engine.policy_generation("WinnerOuter").unwrap(),
            winner_outer
        );
        assert_ne!(engine.policy_generation("WinnerTop").unwrap(), winner_top);
    }

    #[tokio::test]
    async fn udp_revalidation_uses_live_url_test_and_smart_ordering() {
        let url_test = engine_from_profile(
            "[Proxy Group]\nAuto = url-test, DIRECT, REJECT, evaluate-before-use=true\n",
        );
        url_test.mark_dead("Auto", "DIRECT").await;
        let group = url_test.table().find_group("Auto").unwrap();
        assert_eq!(
            url_test.url_test_dial_order(group).await,
            ["REJECT", "DIRECT"]
        );
        let resolved = url_test
            .revalidate_udp_leaf(
                "Auto",
                "example.com",
                &[UdpGroupChoice {
                    group: "Auto".into(),
                    member: "DIRECT".into(),
                    manual: false,
                }],
            )
            .await
            .unwrap();
        assert_eq!(resolved.leaf_name, "REJECT");

        let smart = engine_from_profile(
            r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
        );
        smart
            .record_smart_first_rx(
                "Adaptive",
                "A",
                "example.com",
                "UDP",
                Duration::from_millis(2),
            )
            .await;
        smart.mark_dead("Adaptive", "A").await;
        let resolved = smart
            .revalidate_udp_leaf("Adaptive", "example.com", &[])
            .await
            .unwrap();
        assert_eq!(resolved.leaf_name, "B");
        assert_eq!(
            smart
                .smart_dial_order(
                    smart.table().find_group("Adaptive").unwrap(),
                    "example.com",
                    "UDP"
                )
                .await
                .first()
                .map(String::as_str),
            Some("B")
        );
    }

    #[tokio::test]
    async fn clearing_manual_choice_does_not_pin_existing_udp_flow() {
        let engine = engine_from_profile(
            r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Select = select, DIRECT, REJECT
Adaptive = smart, A, B
"#,
        );

        engine.select_member("Select", "REJECT").await.unwrap();
        let selected = engine
            .resolve_udp_leaf("Select", "example.com")
            .await
            .unwrap();
        assert!(selected.group_choices[0].manual);
        engine.clear_member_selection("Select").await.unwrap();
        let automatic = engine
            .revalidate_udp_leaf("Select", "example.com", &selected.group_choices)
            .await
            .unwrap();
        assert_eq!(automatic.leaf_name, "DIRECT");
        assert!(!automatic.group_choices[0].manual);

        engine.select_member("Adaptive", "B").await.unwrap();
        let selected = engine
            .resolve_udp_leaf("Adaptive", "example.com")
            .await
            .unwrap();
        assert_eq!(selected.leaf_name, "B");
        assert!(selected.group_choices[0].manual);
        engine.clear_member_selection("Adaptive").await.unwrap();
        let automatic = engine
            .revalidate_udp_leaf("Adaptive", "example.com", &selected.group_choices)
            .await
            .unwrap();
        assert_eq!(automatic.leaf_name, "A");
        assert!(!automatic.group_choices[0].manual);
    }

    #[tokio::test]
    async fn udp_revalidation_does_not_advance_load_balance_or_smart_cursors() {
        let balance =
            engine_from_profile("[Proxy Group]\nBalance = load-balance, DIRECT, REJECT\n");
        balance
            .state
            .write()
            .await
            .last_eval
            .insert("Balance".into(), Instant::now());
        let initial = balance
            .resolve_udp_leaf("Balance", "example.com")
            .await
            .unwrap();
        balance.mark_alive("Balance", "REJECT", Some(10)).await;
        let revalidated = balance
            .revalidate_udp_leaf("Balance", "example.com", &initial.group_choices)
            .await
            .unwrap();
        assert_eq!(revalidated.leaf_name, initial.leaf_name);
        assert!(balance.state.read().await.sticky.is_empty());

        let smart = engine_from_profile(
            r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
        );
        smart
            .state
            .write()
            .await
            .last_eval
            .insert("Adaptive".into(), Instant::now());
        let initial = smart
            .resolve_udp_leaf("Adaptive", "example.com")
            .await
            .unwrap();
        let smart_cursor = smart
            .state
            .read()
            .await
            .smart_cursor
            .get("Adaptive")
            .map(|cursor| cursor.load(Ordering::Relaxed));
        smart
            .record_smart_handshake_success("Adaptive", "B", Duration::from_millis(5))
            .await;
        let revalidated = smart
            .revalidate_udp_leaf("Adaptive", "example.com", &initial.group_choices)
            .await
            .unwrap();
        assert_eq!(revalidated.leaf_name, initial.leaf_name);
        assert_eq!(
            smart
                .state
                .read()
                .await
                .smart_cursor
                .get("Adaptive")
                .map(|cursor| cursor.load(Ordering::Relaxed)),
            smart_cursor
        );
    }

    #[tokio::test]
    async fn unsupported_udp_rejects_by_default_through_nested_groups() {
        let engine = engine_from_profile(
            r#"
[Proxy]
StreamOnly = http, proxy.example.test, 8080
[Proxy Group]
Inner = select, StreamOnly
Outer = select, Inner
"#,
        );

        let error = match engine
            .resolve_datagram_leaf("Outer", "origin.example.test")
            .await
        {
            Ok(_) => panic!("stream-only nested policy unexpectedly accepted UDP"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "UDP policy `Outer` resolved to `StreamOnly`, which does not support UDP (udp-policy-not-supported-behaviour=REJECT)"
        );
    }

    #[tokio::test]
    async fn unsupported_udp_can_fall_back_to_direct_through_nested_groups() {
        let engine = engine_from_profile(
            r#"
[General]
udp-policy-not-supported-behaviour = DIRECT
[Proxy]
StreamOnly = http, proxy.example.test, 8080
[Proxy Group]
Inner = select, StreamOnly
Outer = select, Inner
"#,
        );

        let resolved = engine
            .resolve_datagram_leaf("Outer", "origin.example.test")
            .await
            .unwrap();
        assert_eq!(resolved.leaf_name, "DIRECT");
        assert!(matches!(resolved.leaf.outbound, Outbound::Direct));
        assert_eq!(
            resolved.group_choices,
            [
                UdpGroupChoice {
                    group: "Outer".into(),
                    member: "Inner".into(),
                    manual: false,
                },
                UdpGroupChoice {
                    group: "Inner".into(),
                    member: "StreamOnly".into(),
                    manual: false,
                },
            ]
        );
    }

    #[test]
    fn nonpersistent_load_balance_samples_uniformly_from_candidates() {
        use rand::{RngExt as _, SeedableRng as _};

        let pool = vec!["A".to_string(), "B".to_string(), "C".to_string()];
        let mut rng = rand::rngs::SmallRng::seed_from_u64(0x5eed);
        let mut counts = HashMap::new();
        for _ in 0..60_000 {
            let member =
                choose_random_load_balance_member(&pool, |len| rng.random_range(0..len)).unwrap();
            *counts.entry(member).or_insert(0_u64) += 1;
        }

        assert_eq!(counts.len(), pool.len(), "selection escaped candidate pool");
        for member in &pool {
            let count = counts[member];
            assert!(
                (19_000..=21_000).contains(&count),
                "{member} was selected {count} times"
            );
        }
    }
}
