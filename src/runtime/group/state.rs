use super::*;

#[derive(Debug, Clone, Default)]
pub(super) struct DisplayedTestResult {
    pub(super) tcp: Option<GroupProbeSnapshot>,
    pub(super) udp: Option<GroupUdpProbeSnapshot>,
}

#[derive(Debug, Clone)]
pub(super) struct DecisionHealth {
    /// Last successful probe RTT in ms.
    pub(super) rtt_ms: Option<u64>,
    /// Last probe time (success or fail).
    pub(super) checked_at: Option<Instant>,
    /// Last explicit latency probe, kept separately from dial health so
    /// successful real traffic cannot overwrite the controller result.
    pub(super) last_probe: Option<GroupProbeSnapshot>,
    /// Last explicit UDP DNS round-trip. This does not influence TCP health,
    /// latency ordering, fail streaks, or automatic group selection.
    pub(super) last_udp_probe: Option<GroupUdpProbeSnapshot>,
    pub(super) last_udp_probe_observed_at: Option<Instant>,
    pub(super) alive: bool,
    /// Consecutive failures (probe or dial).
    pub(super) fail_streak: u32,
    /// Smart-group EWMA of real-traffic first-response delay.
    pub(super) first_data_delay_ms: Option<f64>,
    /// Smart-group loss/failure EWMA in the 0.0..=1.0 range.
    pub(super) packet_loss_avg: f64,
    /// TCP retransmission EWMA sampled from native socket counters. Kept separate
    /// from application failures so unsupported transports never fake loss.
    pub(super) tcp_retransmission_avg: Option<f64>,
    pub(super) tcp_retransmission_source: TcpRetransmissionSource,
    pub(super) tcp_retransmission_samples: u64,
    pub(super) tcp_retransmitted_segments: u64,
    pub(super) tcp_segments_out: u64,
    /// Smart-group EWMA of connector handshake time.
    pub(super) handshake_ms: Option<f64>,
    /// Decaying recent-use counter and its update point.
    pub(super) use_score: f64,
    pub(super) use_score_updated_at: Option<Instant>,
}

impl Default for DecisionHealth {
    fn default() -> Self {
        Self {
            rtt_ms: None,
            checked_at: None,
            last_probe: None,
            last_udp_probe: None,
            last_udp_probe_observed_at: None,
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

impl DecisionHealth {
    pub(super) fn persist_probe_route(
        &self,
        route: &ProbeRouteIdentity,
        fingerprint: [u8; 32],
        now: Instant,
        now_unix_ms: u64,
    ) -> PersistedProbeRouteState {
        PersistedProbeRouteState {
            member: route.leaf.clone(),
            underlying: route.underlying_entry.clone(),
            history_fingerprint: Some(fingerprint),
            rtt_ms: self.rtt_ms,
            checked_at_unix_ms: self
                .checked_at
                .map(|at| unix_ms_for_instant(at, now, now_unix_ms)),
            alive: self.alive,
            fail_streak: self.fail_streak,
            tcp: self
                .last_probe
                .as_ref()
                .map(|probe| PersistedProbeSnapshot {
                    ok: probe.ok,
                    latency_ms: probe.latency_ms,
                    checked_at_unix_ms: probe.checked_at_unix_ms,
                }),
            udp: self
                .last_udp_probe
                .as_ref()
                .map(|probe| PersistedProbeSnapshot {
                    ok: probe.ok,
                    latency_ms: probe.latency_ms,
                    checked_at_unix_ms: probe.checked_at_unix_ms,
                }),
        }
    }

    pub(super) fn restore_probe_route(
        saved: &PersistedProbeRouteState,
        now: Instant,
        now_unix_ms: u64,
    ) -> Self {
        Self {
            rtt_ms: saved.rtt_ms,
            checked_at: saved
                .checked_at_unix_ms
                .and_then(|at| instant_from_unix_ms(at, now, now_unix_ms)),
            alive: saved.alive,
            fail_streak: saved.fail_streak,
            last_probe: saved.tcp.as_ref().map(|probe| GroupProbeSnapshot {
                ok: probe.ok,
                latency_ms: probe.latency_ms,
                checked_at_unix_ms: probe.checked_at_unix_ms,
            }),
            last_udp_probe: saved.udp.as_ref().map(|probe| GroupUdpProbeSnapshot {
                ok: probe.ok,
                latency_ms: probe.latency_ms,
                checked_at_unix_ms: probe.checked_at_unix_ms,
            }),
            last_udp_probe_observed_at: saved
                .udp
                .as_ref()
                .and_then(|probe| instant_from_unix_ms(probe.checked_at_unix_ms, now, now_unix_ms)),
            ..Self::default()
        }
    }

    pub(super) fn record_reachability(
        &mut self,
        alive: bool,
        rtt: Option<u64>,
        checked_at: Instant,
        smart: bool,
    ) -> bool {
        let changed = self.alive != alive;
        self.alive = alive;
        self.checked_at = Some(checked_at);
        if alive {
            self.fail_streak = 0;
            if let Some(rtt) = rtt {
                self.rtt_ms = Some(rtt);
                if smart {
                    self.first_data_delay_ms =
                        Some(ewma(self.first_data_delay_ms, rtt.max(1) as f64, 0.2));
                }
            }
        } else {
            self.fail_streak = self.fail_streak.saturating_add(1);
        }
        changed
    }

    pub(super) fn in_cooldown(&self) -> bool {
        if self.alive {
            return false;
        }
        match self.checked_at {
            Some(t) => t.elapsed() < FAIL_COOLDOWN.saturating_mul(self.fail_streak.clamp(1, 4)),
            None => false,
        }
    }

    pub(super) fn decayed_use_score(&self, now: Instant) -> f64 {
        let Some(updated_at) = self.use_score_updated_at else {
            return 0.0;
        };
        let factor = (1.0 - now.duration_since(updated_at).as_secs_f64() / 7_200.0).max(0.0);
        self.use_score * factor
    }

    pub(super) fn smart_score(&self, priority_adjustment: f64) -> Option<f64> {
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

    pub(super) fn score_loss_ratio(&self) -> f64 {
        (self.packet_loss_avg + self.tcp_retransmission_avg.unwrap_or(0.0)).clamp(0.0, 1.0)
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct MemberHealth {
    pub(super) decision: DecisionHealth,
    /// Presentation-only probe results. This layer is copied during a compatible
    /// in-process reload, but it is never serialized or restored from disk.
    pub(super) displayed_test: DisplayedTestResult,
}

impl std::ops::Deref for MemberHealth {
    type Target = DecisionHealth;

    fn deref(&self) -> &Self::Target {
        &self.decision
    }
}

impl std::ops::DerefMut for MemberHealth {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.decision
    }
}

impl MemberHealth {
    pub(super) fn restore_probe_route(
        saved: &PersistedProbeRouteState,
        now: Instant,
        now_unix_ms: u64,
    ) -> Self {
        Self {
            decision: DecisionHealth::restore_probe_route(saved, now, now_unix_ms),
            displayed_test: DisplayedTestResult::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct SmartSiteRecord {
    pub(super) member: String,
    pub(super) success: bool,
    pub(super) delay_ms: Option<u64>,
    pub(super) recorded_at: Instant,
}

pub(super) const MAX_STICKY_AFFINITIES: usize = 10_000;

#[derive(Debug)]
pub(super) struct StickyAffinity {
    pub(super) member: String,
    pub(super) last_access: AtomicU64,
}

#[derive(Debug, Default)]
pub(super) struct StickyEvictionIndex {
    pub(super) oldest: std::collections::BinaryHeap<std::cmp::Reverse<(u64, String)>>,
}

impl StickyEvictionIndex {
    pub(super) fn record(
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

    pub(super) fn evict_oldest(&mut self, sticky: &mut HashMap<String, StickyAffinity>) {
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

pub(super) fn insert_sticky_affinity(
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
pub(super) struct GroupRuntimeState {
    /// Invalidates observations from probes started on an earlier network.
    pub(super) network_epoch: u64,
    /// select: currently chosen member
    pub(super) selected: HashMap<String, String>,
    /// url-test / fallback health keyed by "group\\0member"
    pub(super) health: HashMap<String, MemberHealth>,
    /// Concrete probe observations, bounded by configured leaf/underlying pairs.
    pub(super) probe_health: HashMap<ProbeRouteIdentity, MemberHealth>,
    /// Manual transport changes, bounded by configured policy identities.
    pub(super) probe_transport_revisions: HashMap<String, u64>,
    pub(super) automatic_probe_transport_revisions: HashMap<String, u64>,
    /// url-test: last full evaluation
    pub(super) last_eval: HashMap<String, Instant>,
    /// url-test: current winner
    pub(super) url_test_winner: HashMap<String, String>,
    /// load-balance sticky host -> member
    pub(super) sticky: HashMap<String, StickyAffinity>,
    /// Smart-group per-(group, protocol, hostname) affinity and feedback.
    pub(super) smart_sites: HashMap<String, SmartSiteRecord>,
    /// Smart destination keys ordered by feedback time for bounded eviction.
    pub(super) smart_sites_by_age: BTreeSet<(Instant, String)>,
    /// Last expired-record sweep; capacity eviction is enforced on every insert.
    pub(super) last_smart_site_cleanup: Option<Instant>,
    /// Smart-group exploration cursor per group; atomic so dials advance it
    /// under the shared read lock.
    pub(super) smart_cursor: HashMap<String, AtomicU64>,
    /// Last connector selected successfully by each smart group.
    pub(super) smart_last_selected: HashMap<String, String>,
    /// Canonical policy names automatic groups skip while another member is
    /// usable. Runtime-only: cleared on restart, kept across reloads.
    pub(super) avoided: BTreeSet<String>,
    /// Folded names of every policy matching `avoided`, including policies
    /// derived from an avoided base through a group underlying.
    pub(super) avoided_members: HashSet<String>,
}

impl GroupRuntimeState {
    pub(super) fn is_avoided(&self, member: &str) -> bool {
        !self.avoided_members.is_empty()
            && self.avoided_members.contains(&member.to_ascii_lowercase())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum GroupProbeCacheState {
    Missing,
    Fresh,
    Due,
}

impl GroupProbeCacheState {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Fresh => "fresh",
            Self::Due => "due",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct GroupProbeCacheSnapshot {
    pub(super) state: GroupProbeCacheState,
    pub(super) age: Option<Duration>,
    pub(super) due_in: Option<Duration>,
}

impl GroupProbeCacheSnapshot {
    pub(super) fn new(last_eval: Option<Instant>, interval: Duration, now: Instant) -> Self {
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

    pub(super) fn probe_mode(self, evaluate_before_use: bool) -> &'static str {
        match (self.state, evaluate_before_use) {
            (GroupProbeCacheState::Fresh, _) => "reuse_cached_health",
            (_, true) => "wait_for_probe",
            (_, false) => "request_background_probe",
        }
    }
}

#[derive(Debug)]
pub(super) struct FallbackDecision {
    pub(super) order: Vec<String>,
    pub(super) available_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GroupSelectionSnapshot {
    pub(crate) selected: Option<String>,
    pub(crate) basis: &'static str,
}

impl GroupRuntimeState {
    pub(super) fn fork_for_editor(&self) -> Self {
        let decision_only = |health: &MemberHealth| MemberHealth {
            decision: health.decision.clone(),
            displayed_test: DisplayedTestResult::default(),
        };
        Self {
            network_epoch: self.network_epoch,
            selected: self.selected.clone(),
            health: self
                .health
                .iter()
                .map(|(key, health)| (key.clone(), decision_only(health)))
                .collect(),
            probe_health: self
                .probe_health
                .iter()
                .map(|(key, health)| (key.clone(), decision_only(health)))
                .collect(),
            probe_transport_revisions: self.probe_transport_revisions.clone(),
            automatic_probe_transport_revisions: self.automatic_probe_transport_revisions.clone(),
            last_eval: self.last_eval.clone(),
            url_test_winner: self.url_test_winner.clone(),
            sticky: self
                .sticky
                .iter()
                .map(|(key, affinity)| {
                    (
                        key.clone(),
                        StickyAffinity {
                            member: affinity.member.clone(),
                            last_access: AtomicU64::new(
                                affinity.last_access.load(Ordering::Relaxed),
                            ),
                        },
                    )
                })
                .collect(),
            smart_sites: self.smart_sites.clone(),
            smart_sites_by_age: self.smart_sites_by_age.clone(),
            last_smart_site_cleanup: self.last_smart_site_cleanup,
            smart_cursor: self
                .smart_cursor
                .iter()
                .map(|(key, cursor)| (key.clone(), AtomicU64::new(cursor.load(Ordering::Relaxed))))
                .collect(),
            smart_last_selected: self.smart_last_selected.clone(),
            avoided: self.avoided.clone(),
            avoided_members: self.avoided_members.clone(),
        }
    }

    pub(super) fn automatic_probe_route_revision(&self, route: &ProbeRouteIdentity) -> u64 {
        route
            .underlying_entry
            .as_ref()
            .and_then(|entry| self.automatic_probe_transport_revisions.get(entry))
            .copied()
            .unwrap_or(0)
    }

    pub(super) fn probe_route_revision(&self, route: &ProbeRouteIdentity) -> u64 {
        route
            .underlying_entry
            .as_ref()
            .and_then(|entry| self.probe_transport_revisions.get(entry))
            .copied()
            .unwrap_or(0)
    }

    /// Stores `record` as `record.member`'s observation for `site_key`.
    pub(super) fn insert_smart_site(&mut self, site_key: String, record: SmartSiteRecord) {
        let key = smart_site_member_key(&site_key, &record.member);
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

    pub(super) fn smart_site(
        &self,
        site_key: &str,
        member: &str,
        now: Instant,
    ) -> Option<&SmartSiteRecord> {
        self.smart_sites
            .get(&smart_site_member_key(site_key, member))
            .filter(|record| now.duration_since(record.recorded_at) < SMART_SITE_TTL)
    }

    pub(super) fn prune_expired_smart_sites_if_due(&mut self, now: Instant) {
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
