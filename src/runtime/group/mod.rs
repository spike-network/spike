//! Proxy group runtime: select / url-test / fallback / load-balance.

mod dial;
mod engine;
#[path = "state/history.rs"]
mod history;
mod probe;
#[path = "state/projection.rs"]
mod projection;
#[path = "state/selection.rs"]
mod selection;
#[path = "state/session_adoption.rs"]
mod session_adoption;
#[path = "state/smart_retry.rs"]
mod smart_retry;
#[path = "state/smart_transfer.rs"]
mod smart_transfer;
#[path = "state/state.rs"]
mod state;
mod stun;
mod test_capability;

#[cfg(test)]
use engine::probe_udp_policy_at_port;
pub(crate) use engine::{
    BoxPolicyDatagramFuture, PolicyDatagramOpenParams, PolicyDatagramOpener, RuntimePolicyRouter,
};
pub use engine::{PolicyAvoidanceAction, PolicyEngine, http_probe_once};
pub(crate) use test_capability::{
    PolicyTestKind, is_unsupported_policy_test, policy_test_capabilities,
};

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
    PersistedProbeRouteState, PersistedProbeSnapshot, PersistedSmartSiteState,
};
use crate::runtime::stats::{
    ConnectionLog, RecordedResolvedRoute, ResolvedRouteIdentity, RuntimeMetrics,
};
use crate::runtime::{ControlRouteGroupStep, ControlRouteResolution};
use anyhow::{Context, Result, bail, ensure};
use arc_swap::ArcSwapOption;
use dial::*;
pub(crate) use probe::HTTP_PROBE_USER_AGENT;
pub(crate) use probe::ProbeTarget;
pub(crate) use probe::selection_first;
pub(crate) use probe::validate_probe_url;
use probe::{
    ProbeAdmission, ProbeUrl, build_probe_owner_index, build_probe_request,
    build_probe_request_with_user_agent, choose_random_load_balance_member, collect_nested_groups,
    configured_group_member, contextual_member_probe_health, duration_millis, fnv_hash,
    group_has_probe_samples, is_auto_group_kind, measure_probe_rounds, measure_udp_dns_probe,
    parse_http_url_ex, prepare_probe_stream, probe_based_winner, probe_test_url, probe_timeout,
    read_http_response_headers, resume_probe, retransmission_source_from_str,
    uses_native_tailscale_probe, uses_native_wireguard_probe, waiting_for_probe,
};
#[cfg(test)]
use probe::{probe_route_identity, response_allows_connection_reuse, validate_http_status_line};
use projection::{ProbeProjection, ProjectionPlan};
#[cfg(test)]
use selection::subnet_group_member_for;
use selection::{
    avoidance_view, group_accepts_probe_score, group_member_is_available, prefer_unavoided,
    smart_order, subnet_group_member, url_test_first, url_test_order,
};
use smart_retry::{SmartBackupTimer, smart_backup_interval};
use smart_transfer::*;
use spike_transport::AnyStream;
use state::*;
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use stun::{StunProbeResult, probe_nat_behavior};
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
const SMART_FEEDBACK_QUEUE_CAPACITY: usize = 1024;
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
    proxy_target: Option<crate::runtime::dns::LocalProxyTarget>,
}

impl DialContext {
    fn unresolved(probe_resolver: Option<Arc<DnsResolver>>) -> Self {
        Self {
            target_addresses: ResolvedAddresses::Unresolved,
            probe_resolver,
            proxy_target: None,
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
    pub proxy_target: Option<crate::runtime::dns::LocalProxyTarget>,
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
pub struct GroupProbeResult {
    pub member: String,
    pub paths: Vec<Vec<String>>,
    pub underlying: Option<String>,
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
    pub udp: Option<GroupUdpProbeResult>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupProbeSnapshot {
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub checked_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupUdpProbeResult {
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

pub(crate) struct ExternalIpProbeResult {
    pub ip: Option<IpAddr>,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GroupUdpProbeSnapshot {
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub checked_at_unix_ms: u64,
}

struct PolicyExplainContext<'a> {
    target_host: &'a str,
    protocol: &'a str,
    state: &'a GroupRuntimeState,
}

fn canonical_policy_name<'a>(table: &'a PolicyTable, policy: &str) -> Option<&'a str> {
    if let Some(name) = table.leaf_key(policy) {
        return Some(name);
    }
    table.find_group(policy).map(|group| group.name.as_str())
}

pub(crate) fn policy_identity_key(policy: &str) -> String {
    policy.to_string()
}

pub(crate) async fn with_dial_deadline<T>(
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
    let host = target_host.to_ascii_lowercase();
    format!(
        "{}\0{}\0{}",
        group,
        protocol.to_ascii_uppercase(),
        if is_google_site(&host) {
            GOOGLE_SITE
        } else {
            &host
        }
    )
}

/// Google judges a proxy address across its search country domains and
/// YouTube, so Smart records all of them as this one site.
const GOOGLE_SITE: &str = "google.com";

/// Google domains other than `google.<country>`, matched with their subdomains.
const GOOGLE_SITE_DOMAINS: &[&str] = &[
    "youtube.com",
    "youtu.be",
    "youtube-nocookie.com",
    "ytimg.com",
    "googlevideo.com",
    "ggpht.com",
    "gstatic.com",
    "googleapis.com",
    "googleusercontent.com",
    "gvt1.com",
    "gvt2.com",
    "withgoogle.com",
    "g.co",
    "goo.gl",
];

/// Whether lowercase `host` is a Google site: `google.<tld>`,
/// `google.com.<cc>` or `google.co.<cc>`, a domain in
/// [`GOOGLE_SITE_DOMAINS`], or a subdomain of one.
fn is_google_site(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    if GOOGLE_SITE_DOMAINS.iter().any(|domain| {
        host.strip_suffix(domain)
            .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
    }) {
        return true;
    }
    let labels = host.split('.').collect::<Vec<_>>();
    let alphabetic = |label: &str| label.bytes().all(|byte| byte.is_ascii_alphabetic());
    labels
        .iter()
        .rposition(|label| *label == "google")
        .is_some_and(|index| match &labels[index + 1..] {
            [tld] => tld.len() >= 2 && alphabetic(tld),
            [second, country] => {
                matches!(*second, "com" | "co") && country.len() == 2 && alphabetic(country)
            }
            _ => false,
        })
}

/// Destination records are kept per member, so one destination can hold a
/// failed observation for one member and successful ones for others.
fn smart_site_member_key(site_key: &str, member: &str) -> String {
    format!("{site_key}\0{}", member)
}

fn ewma(previous: Option<f64>, sample: f64, alpha: f64) -> f64 {
    previous.map_or(sample, |previous| previous * (1.0 - alpha) + sample * alpha)
}

fn round_metric(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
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

fn instant_from_unix_ms(saved: u64, now: Instant, now_unix_ms: u64) -> Option<Instant> {
    now.checked_sub(Duration::from_millis(now_unix_ms.saturating_sub(saved)))
}

fn unix_ms_for_instant(at: Instant, now: Instant, now_unix_ms: u64) -> u64 {
    now_unix_ms.saturating_sub(now.saturating_duration_since(at).as_millis() as u64)
}

fn health_key(group: &str, member: &str) -> String {
    format!("{group}\\0{member}")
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
    // Readers treat a missing dependents entry as none, so only policies
    // that something depends on get one.
    for name in table.policy_names() {
        generations.insert(policy_identity_key(name), AtomicU64::new(1));
    }

    for group in table.group_values() {
        for member in group.members.iter().chain(group.default_member.iter()) {
            if let Some(member) = canonical_policy_name(table, member) {
                group_dependents
                    .entry(policy_identity_key(member))
                    .or_default()
                    .push(policy_identity_key(&group.name));
            }
        }
    }
    for (leaf_name, leaf) in table.leaf_entries() {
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
    Completed((u64, u64, u64)),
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

pub(crate) struct ProbeBatchCoverage {
    routes: HashMap<ProbeRouteIdentity, u64>,
    valid: bool,
    network_epoch: Option<u64>,
}

impl ProbeBatchCoverage {
    pub(crate) fn from_targets(targets: &[ProbeTarget]) -> Self {
        let network_epoch = targets.first().map(|target| target.network_epoch);
        Self {
            network_epoch,
            routes: targets
                .iter()
                .filter(|target| target.validation_error.is_none())
                .map(|target| (target.route.clone(), target.transport_revision))
                .collect(),
            valid: !targets.is_empty()
                && targets.iter().all(|target| {
                    target.validation_error.is_none() && Some(target.network_epoch) == network_epoch
                }),
        }
    }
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

    fn finish(&self, outcome: ProbeFlightOutcome) {
        self.outcome.send_replace(outcome);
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
    flights: Arc<StdMutex<HashMap<String, Arc<ProbeFlight>>>>,
    group_key: String,
    flight: Arc<ProbeFlight>,
    outcome: ProbeFlightOutcome,
}

impl ProbeFlightGuard {
    fn complete(&mut self, stamp: (u64, u64, u64)) {
        self.outcome = ProbeFlightOutcome::Completed(stamp);
    }
}

impl Drop for ProbeFlightGuard {
    fn drop(&mut self) {
        let mut flights = self
            .flights
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if flights
            .get(&self.group_key)
            .is_some_and(|current| Arc::ptr_eq(current, &self.flight))
        {
            flights.remove(&self.group_key);
        }
        drop(flights);
        self.flight.finish(self.outcome);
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

#[cfg(test)]
mod tests;
