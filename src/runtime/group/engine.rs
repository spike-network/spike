mod probe_exec;
mod session_adoption;
mod udp;

pub use probe_exec::http_probe_once;
#[cfg(test)]
pub(super) use probe_exec::probe_udp_policy_at_port;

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
        .position(|segment| segment == group)
    else {
        return ActiveRouteRetestDecision::Unaffected;
    };
    let Some(actual_member) = route.policy_chain.get(group_index + 1) else {
        return ActiveRouteRetestDecision::Indeterminate;
    };
    let Some(current_member) = current_member else {
        return ActiveRouteRetestDecision::Indeterminate;
    };
    if actual_member == current_member {
        ActiveRouteRetestDecision::Unchanged
    } else {
        ActiveRouteRetestDecision::Mismatch
    }
}

/// How a request changes the set of policies automatic groups avoid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyAvoidanceAction {
    Add,
    Remove,
    Clear,
}

pub(crate) type BoxPolicyDatagramFuture<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<crate::runtime::transport::PolicyDatagram>>
            + Send
            + 'a,
    >,
>;

pub(crate) struct PolicyDatagramOpenParams {
    pub(crate) chain: Vec<String>,
    pub(crate) idle_timeout: Duration,
    pub(crate) dial_options: outbound::DialOptions,
    pub(crate) probe_resolver: Option<Arc<DnsResolver>>,
}

pub(crate) trait PolicyDatagramOpener: Send + Sync {
    fn open_policy_datagram<'a>(
        &'a self,
        engine: &'a Arc<PolicyEngine>,
        policy: &'a str,
        target_host: &'a str,
        params: PolicyDatagramOpenParams,
    ) -> BoxPolicyDatagramFuture<'a>;

    fn open_leaf_probe_datagram<'a>(
        &'a self,
        engine: &'a Arc<PolicyEngine>,
        leaf_name: &'a str,
        leaf: LeafPolicy,
        params: PolicyDatagramOpenParams,
    ) -> BoxPolicyDatagramFuture<'a>;
}

pub(crate) trait RuntimePolicyRouter: Send + Sync {
    fn match_policy_with_resolved(
        &self,
        meta: &crate::runtime::network::RequestMeta,
        resolved: ResolvedAddresses,
    ) -> Option<(String, ResolvedAddresses)>;

    fn dynamic_route_target(
        &self,
    ) -> Option<std::sync::Weak<dyn crate::runtime::network::DynamicRouteTarget>>;
}

impl crate::runtime::dns::EditorPhysicalEngine for Arc<PolicyEngine> {
    fn engine_identity(&self) -> usize {
        Arc::as_ptr(self) as usize
    }

    fn physical_interface(&self) -> Option<spike_transport::InterfaceBinding> {
        self.dial_options().interface
    }
}

pub struct PolicyEngine {
    pub(in crate::runtime::group) table: PolicyTable,
    pub(in crate::runtime::group) history: history::HistoryIdentities,
    pub(in crate::runtime::group) state: RwLock<GroupRuntimeState>,
    /// Serialize multi-step finalization with health writes and invalidation.
    /// Never held while performing a probe.
    pub(in crate::runtime::group) probe_finalization_gate: RwLock<()>,
    pub(in crate::runtime::group) probe_flights: Arc<StdMutex<HashMap<String, Arc<ProbeFlight>>>>,
    pub(in crate::runtime::group) probe_permits: Arc<tokio::sync::Semaphore>,
    pub(in crate::runtime::group) probe_owners: HashMap<(String, ProbeRouteIdentity), Vec<String>>,
    pub(in crate::runtime::group) probe_projection: ProjectionPlan,
    pub(in crate::runtime::group) smart_feedback_tx: tokio::sync::mpsc::Sender<SmartStreamFeedback>,
    pub(in crate::runtime::group) smart_feedback_rx:
        StdMutex<Option<tokio::sync::mpsc::Receiver<SmartStreamFeedback>>>,
    pub(in crate::runtime::group) smart_feedback_worker:
        StdMutex<Option<tokio::task::JoinHandle<()>>>,
    pub(in crate::runtime::group) empty_group_warnings: StdMutex<HashSet<String>>,
    pub(in crate::runtime::group) cyclic_group_warnings: StdMutex<HashSet<String>>,
    #[cfg(test)]
    pub(in crate::runtime::group) probe_batch_test_hook: StdMutex<Option<Arc<ProbeBatchTestHook>>>,
    pub(in crate::runtime::group) policy_generations: HashMap<String, AtomicU64>,
    pub(in crate::runtime::group) group_dependents: HashMap<String, Vec<String>>,
    pub(in crate::runtime::group) underlying_dependents: HashMap<String, Vec<String>>,
    pub(in crate::runtime::group) group_runtime_revision: AtomicU64,
    pub(in crate::runtime::group) sticky_clock: AtomicU64,
    pub(in crate::runtime::group) sticky_eviction: StdMutex<StickyEvictionIndex>,
    pub(in crate::runtime::group) dial_opts: outbound::DialOptions,
    pub(in crate::runtime::group) capture_interface: ArcSwapOption<outbound::InterfaceBinding>,
    pub(in crate::runtime::group) udp_policy_not_supported_behaviour:
        UdpPolicyNotSupportedBehaviour,
    pub(in crate::runtime::group) directories: crate::runtime::RuntimeDirectories,
    editor_storage: std::sync::OnceLock<crate::runtime::ProxyEditorStorageLease>,
    pub(in crate::runtime::group) metrics: Arc<RuntimeMetrics>,
    /// Optional live connection table used by explicit active-route retests.
    pub(in crate::runtime::group) connection_log: StdMutex<Option<Arc<ConnectionLog>>>,
    pub(in crate::runtime::group) runtime_router: StdMutex<Option<Arc<dyn RuntimePolicyRouter>>>,
    datagram_opener: StdMutex<Option<Arc<dyn PolicyDatagramOpener>>>,
    /// Routes connections that WireGuard peers open through this node.
    peer_inbound: tokio::sync::watch::Sender<
        Option<Arc<dyn crate::runtime::outbound::wireguard::PeerInboundHandler>>,
    >,
    /// Cancelled once a newer runtime snapshot replaces this engine.
    retired: tokio_util::sync::CancellationToken,
    /// Tunnel sessions taken over from the engine this one replaces,
    /// bound to this engine when its snapshot becomes active.
    pub(in crate::runtime::group) adopted_sessions:
        StdMutex<Vec<super::session_adoption::AdoptedSession>>,
}

impl PolicyEngine {
    pub(crate) fn runtime_metrics(&self) -> Arc<RuntimeMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Retain directory ownership in addition to constructing the draft engine.
    #[cfg(unix)]
    #[doc(hidden)]
    pub async fn fork_proxy_editor_draft_with_storage(
        self: &Arc<Self>,
        definition: &crate::profile::ProxyDefinition,
        profile: &crate::profile::Profile,
        storage: crate::runtime::ProxyEditorStorageLease,
    ) -> Result<(Arc<Self>, String)> {
        storage.verify()?;
        let result = self
            .fork_proxy_editor_draft(definition, profile, storage.directories().clone())
            .await?;
        storage.verify()?;
        result.0.bind_editor_storage(storage)?;
        Ok(result)
    }

    /// Bind ownership before a source-built private graph can admit workers.
    /// A lease for another private graph must never authorize this engine.
    pub fn bind_editor_storage(
        &self,
        storage: crate::runtime::ProxyEditorStorageLease,
    ) -> Result<()> {
        storage.verify()?;
        anyhow::ensure!(
            self.runtime_directories() == storage.directories(),
            "Editor storage does not belong to this policy engine"
        );
        self.editor_storage
            .set(storage)
            .map_err(|_| anyhow::anyhow!("Editor storage already configured"))
    }

    pub fn editor_storage_lease(&self) -> Option<&crate::runtime::ProxyEditorStorageLease> {
        self.editor_storage.get()
    }

    /// Build an independent draft engine using a copy of current dependency
    /// decisions. The caller owns stable private test directories and must
    /// verify editor source/revision bindings and manage execution/teardown.
    /// This does not start probes or publish a snapshot. Live router, per-engine metrics,
    /// connection-log attachments, probe flights and transport pools are not
    /// shared; displayed test results are not inherited.
    #[doc(hidden)]
    pub async fn fork_proxy_editor_draft(
        self: &Arc<Self>,
        definition: &crate::profile::ProxyDefinition,
        profile: &crate::profile::Profile,
        directories: crate::runtime::RuntimeDirectories,
    ) -> Result<(Arc<Self>, String)> {
        directories.validate_editor_isolation(&self.directories)?;
        let (table, target) = self.table.with_proxy_editor_draft(definition, profile)?;
        let engine = Self::with_runtime_context(
            table,
            self.dial_options(),
            RuntimeMetrics::new(),
            directories,
        );
        let state = self.state.read().await.fork_for_editor();
        let oldest = state
            .sticky
            .iter()
            .map(|(key, affinity)| {
                std::cmp::Reverse((affinity.last_access.load(Ordering::Relaxed), key.clone()))
            })
            .collect();
        let clock = state
            .sticky
            .values()
            .map(|affinity| affinity.last_access.load(Ordering::Relaxed))
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        engine.sticky_clock.store(clock, Ordering::Relaxed);
        *engine
            .sticky_eviction
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = StickyEvictionIndex { oldest };
        *engine.state.write().await = state;
        Ok((engine, target))
    }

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
        let history_options = dial_opts;
        let capture_interface = dial_opts.interface.map(Arc::new);
        let dial_opts = dial_opts.with_interface(None);
        let PolicyGenerationIndex {
            generations: policy_generations,
            group_dependents,
            underlying_dependents,
        } = policy_generation_index(&table);
        let probe_owners = build_probe_owner_index(&table);
        let probe_projection = ProjectionPlan::new(&table);
        let history = history::HistoryIdentities::new(
            &table,
            history_options,
            probe_owners.keys().map(|(_, route)| route),
        );
        let mut initial_state = GroupRuntimeState::default();
        for group in table
            .groups
            .values()
            .filter(|group| group.kind == GroupKind::Smart)
        {
            initial_state
                .smart_cursor
                .insert(group.name.clone(), AtomicU64::new(0));
        }
        let (smart_feedback_tx, smart_feedback_rx) =
            tokio::sync::mpsc::channel(SMART_FEEDBACK_QUEUE_CAPACITY);
        Arc::new(Self {
            table,
            history,
            state: RwLock::new(initial_state),
            probe_finalization_gate: RwLock::new(()),
            probe_flights: Arc::new(StdMutex::new(HashMap::new())),
            probe_permits: Arc::new(tokio::sync::Semaphore::new(GROUP_PROBE_CONCURRENCY)),
            probe_owners,
            probe_projection,
            smart_feedback_tx,
            smart_feedback_rx: StdMutex::new(Some(smart_feedback_rx)),
            smart_feedback_worker: StdMutex::new(None),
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
            editor_storage: std::sync::OnceLock::new(),
            metrics,
            connection_log: StdMutex::new(None),
            runtime_router: StdMutex::new(None),
            datagram_opener: StdMutex::new(None),
            peer_inbound: tokio::sync::watch::Sender::new(None),
            retired: tokio_util::sync::CancellationToken::new(),
            adopted_sessions: StdMutex::new(Vec::new()),
        })
    }

    /// Carry volatile group health across an in-process profile reload.
    ///
    /// Only matching effective member identities are copied. Group decisions
    /// additionally require the same complete candidate/configuration scope.
    /// The control plane checks canonical Profile identity and applies manual
    /// selections separately.
    pub(crate) async fn inherit_compatible_group_state(&self, previous: &PolicyEngine) {
        let previous_state = previous.state.read().await;
        self.inherit_compatible_group_state_from(previous, &previous_state)
            .await;
    }

    /// Freeze current dependency decisions without presentation samples or
    /// shared mutable state, then filter them against the edited policy table.
    pub async fn inherit_compatible_editor_state(&self, previous: &PolicyEngine) {
        let previous_state = previous.state.read().await.fork_for_editor();
        for (group, member) in &previous_state.selected {
            // Obsolete manual choices are handled as during ordinary reload.
            let _ = self.select_member(group, member).await;
        }
        self.inherit_compatible_group_state_from(previous, &previous_state)
            .await;
    }

    async fn inherit_compatible_group_state_from(
        &self,
        previous: &PolicyEngine,
        previous_state: &GroupRuntimeState,
    ) {
        let mut state = self.state.write().await;
        let history = self.history.bind(&state);
        let previous_history = previous.history.bind(previous_state);
        for (route, sample) in &previous_state.probe_health {
            if history
                .route(route)
                .is_some_and(|fingerprint| Some(fingerprint) == previous_history.route(route))
            {
                state.probe_health.insert(route.clone(), sample.clone());
            }
        }
        let mut sticky_affinities = Vec::new();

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
                    .find(|candidate| *candidate == member)
                else {
                    continue;
                };
                if !history.compatible_member(
                    &previous_history,
                    group,
                    previous_group,
                    member,
                    previous_member,
                ) {
                    continue;
                }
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

            let compatible_group = history.group(&group.name).is_some_and(|fingerprint| {
                Some(fingerprint) == previous_history.group(&previous_group.name)
            });
            if compatible_group {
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
            }
            if group.kind == GroupKind::LoadBalance && group.persistent && previous_group.persistent
            {
                let previous_prefix = format!("{}\\0", previous_group.name);
                for (key, affinity) in &previous_state.sticky {
                    let Some(host) = key.strip_prefix(&previous_prefix) else {
                        continue;
                    };
                    let Some(member) = configured_group_member(group, &affinity.member) else {
                        continue;
                    };
                    if !history.compatible_member(
                        &previous_history,
                        group,
                        previous_group,
                        member,
                        &affinity.member,
                    ) {
                        continue;
                    }
                    sticky_affinities.push((
                        affinity.last_access.load(Ordering::Relaxed),
                        format!("{}\\0{host}", group.name),
                        member.to_string(),
                    ));
                }
            }
            if group.kind == GroupKind::Smart {
                if compatible_group
                    && let Some(cursor) = previous_state.smart_cursor.get(&previous_group.name)
                {
                    state.smart_cursor.insert(
                        group.name.clone(),
                        AtomicU64::new(cursor.load(Ordering::Relaxed)),
                    );
                }
                let previous_prefix = format!("{}\0", previous_group.name);
                for (key, record) in &previous_state.smart_sites {
                    let Some((rest, _)) = key
                        .strip_prefix(&previous_prefix)
                        .and_then(|rest| rest.rsplit_once('\0'))
                    else {
                        continue;
                    };
                    let Some(member) = configured_group_member(group, &record.member) else {
                        continue;
                    };
                    if !history.compatible_member(
                        &previous_history,
                        group,
                        previous_group,
                        member,
                        &record.member,
                    ) {
                        continue;
                    }
                    if record.recorded_at.elapsed() >= SMART_SITE_TTL {
                        continue;
                    }
                    state.insert_smart_site(
                        format!("{}\0{rest}", group.name),
                        SmartSiteRecord {
                            member: member.to_string(),
                            ..record.clone()
                        },
                    );
                }
            }
        }

        state.avoided = previous_state
            .avoided
            .iter()
            .filter_map(|policy| self.table.canonical_policy_name(policy))
            .collect();
        self.rebuild_avoided_members(&mut state);

        sticky_affinities.sort_unstable_by(|left, right| {
            left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1))
        });
        let mut sticky_eviction = self
            .sticky_eviction
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (_, key, member) in sticky_affinities {
            let access = self.sticky_clock.fetch_add(1, Ordering::Relaxed);
            insert_sticky_affinity(
                &mut state.sticky,
                &mut sticky_eviction,
                key,
                member,
                access,
                MAX_STICKY_AFFINITIES,
            );
        }
        self.invalidate_missing_probe_history(&mut state);
        drop(state);
        self.mark_group_runtime_dirty();
    }

    pub async fn restore_group_runtime_state(&self, persisted: &PersistedGroupRuntimeState) {
        let now = Instant::now();
        let now_unix_ms = unix_time_ms();
        let mut state = self.state.write().await;
        let history = self.history.bind(&state);
        for saved in &persisted.probe_routes {
            let route = ProbeRouteIdentity {
                leaf: policy_identity_key(&saved.member),
                underlying_entry: saved.underlying.as_deref().map(policy_identity_key),
            };
            if saved
                .history_fingerprint
                .is_some_and(|fingerprint| Some(fingerprint) == history.route(&route))
            {
                state.probe_health.insert(
                    route,
                    MemberHealth::restore_probe_route(saved, now, now_unix_ms),
                );
            }
        }
        for saved_group in &persisted.groups {
            let Some(group) = self.table.find_group(&saved_group.name) else {
                continue;
            };
            if group.kind.as_str() != saved_group.kind || !is_auto_group_kind(group.kind) {
                continue;
            }

            let compatible = saved_group
                .history_fingerprint
                .is_some_and(|fingerprint| Some(fingerprint) == history.group(&group.name));
            if compatible {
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
            }

            let mut compatible_members = HashSet::new();
            for saved_member in &saved_group.members {
                let Some(member) = configured_group_member(group, &saved_member.name) else {
                    continue;
                };
                if !saved_member.history_fingerprint.is_some_and(|fingerprint| {
                    Some(fingerprint) == history.member(&group.name, member)
                }) {
                    continue;
                }
                compatible_members.insert(member);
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
                        decision: DecisionHealth {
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
                            last_udp_probe_observed_at: saved_member
                                .last_udp_probe_checked_at_unix_ms
                                .and_then(|at| instant_from_unix_ms(at, now, now_unix_ms)),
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
                        displayed_test: DisplayedTestResult::default(),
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
                if !compatible_members.contains(member) {
                    continue;
                }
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
        self.invalidate_missing_probe_history(&mut state);
        drop(state);
        self.mark_group_runtime_dirty();
    }

    pub async fn group_runtime_state(&self) -> PersistedGroupRuntimeState {
        let now = Instant::now();
        let now_unix_ms = unix_time_ms();
        let state = self.state.read().await;
        let history = self.history.bind(&state);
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
                        history_fingerprint: history.member(&group.name, member),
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
            let group_prefix = format!("{}\0", group.name);
            let smart_sites = if group.kind == GroupKind::Smart {
                state
                    .smart_sites
                    .iter()
                    .filter_map(|(key, record)| {
                        let (site, _) = key.strip_prefix(&group_prefix)?.rsplit_once('\0')?;
                        let (protocol, host) = site.split_once('\0')?;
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
                history_fingerprint: history.group(&group.name),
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
        let probe_routes = state
            .probe_health
            .iter()
            .filter_map(|(route, sample)| {
                Some(sample.persist_probe_route(route, history.route(route)?, now, now_unix_ms))
            })
            .collect();
        PersistedGroupRuntimeState {
            groups,
            probe_routes,
        }
    }

    pub(crate) fn group_runtime_revision(&self) -> u64 {
        self.group_runtime_revision.load(Ordering::Acquire)
    }

    pub(in crate::runtime::group) fn mark_group_runtime_dirty(&self) {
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
            crate::runtime::dns::spawn_connector_task(crate::runtime::dns::inherit_connector_dns(
                async move {
                    let mut stamp = engine.probe_flight_stamp(&group.name).await;
                    if engine.group_probe_due(group.as_ref()).await {
                        stamp = engine.run_probe_batch(group, resolver).await;
                    }
                    flight_guard.complete(stamp);
                },
            ));
        }
    }

    pub async fn group_probe_snapshots(
        &self,
        group: &GroupDef,
    ) -> HashMap<String, GroupProbeSnapshot> {
        let state = self.state.read().await;
        let mut projection = ProbeProjection::new(&self.probe_projection, &state);
        group
            .members
            .iter()
            .filter_map(|member| {
                contextual_member_probe_health(&self.table, group, member, &mut projection)
                    .and_then(|health| health.displayed_test.tcp)
                    .map(|snapshot| (member.clone(), snapshot))
            })
            .collect()
    }

    pub(crate) async fn group_udp_probe_snapshots(
        &self,
        group: &GroupDef,
    ) -> HashMap<String, GroupUdpProbeSnapshot> {
        let state = self.state.read().await;
        let mut projection = ProbeProjection::new(&self.probe_projection, &state);
        group
            .members
            .iter()
            .filter_map(|member| {
                contextual_member_probe_health(&self.table, group, member, &mut projection)
                    .and_then(|health| health.displayed_test.udp)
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

    /// Attach the runtime handler for connections WireGuard peers open
    /// through this node. Sessions started earlier attach once it is set.
    pub(crate) fn attach_peer_inbound(
        &self,
        handler: Arc<dyn crate::runtime::outbound::wireguard::PeerInboundHandler>,
    ) {
        self.peer_inbound.send_replace(Some(handler));
    }

    pub(crate) fn peer_inbound(
        &self,
    ) -> Option<Arc<dyn crate::runtime::outbound::wireguard::PeerInboundHandler>> {
        self.peer_inbound.borrow().clone()
    }

    pub(crate) fn peer_inbound_slot(&self) -> crate::runtime::outbound::wireguard::PeerInboundSlot {
        self.peer_inbound.subscribe()
    }

    pub(in crate::runtime::group) async fn active_route_retest_member(
        &self,
        group: &GroupDef,
    ) -> Option<String> {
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

    pub(crate) fn attach_datagram_opener(&self, opener: Arc<dyn PolicyDatagramOpener>) {
        if let Ok(mut slot) = self.datagram_opener.lock() {
            *slot = Some(opener);
        }
    }

    fn datagram_opener(&self) -> Result<Arc<dyn PolicyDatagramOpener>> {
        if let Ok(slot) = self.datagram_opener.lock()
            && let Some(opener) = slot.as_ref()
        {
            return Ok(Arc::clone(opener));
        }
        anyhow::bail!("UDP datagram opener is not attached to policy engine")
    }

    pub(in crate::runtime::group) async fn open_policy_datagram(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        chain: Vec<String>,
        idle_timeout: Duration,
        dial_options: outbound::DialOptions,
        probe_resolver: Option<Arc<DnsResolver>>,
    ) -> Result<crate::runtime::transport::PolicyDatagram> {
        let opener = self.datagram_opener()?;
        opener
            .open_policy_datagram(
                self,
                policy,
                target_host,
                PolicyDatagramOpenParams {
                    chain,
                    idle_timeout,
                    dial_options,
                    probe_resolver,
                },
            )
            .await
    }

    pub(in crate::runtime::group) async fn open_leaf_probe_datagram(
        self: &Arc<Self>,
        leaf_name: &str,
        leaf: LeafPolicy,
        chain: Vec<String>,
        idle_timeout: Duration,
        dial_options: outbound::DialOptions,
        probe_resolver: Option<Arc<DnsResolver>>,
    ) -> Result<crate::runtime::transport::PolicyDatagram> {
        let opener = self.datagram_opener()?;
        opener
            .open_leaf_probe_datagram(
                self,
                leaf_name,
                leaf,
                PolicyDatagramOpenParams {
                    chain,
                    idle_timeout,
                    dial_options,
                    probe_resolver,
                },
            )
            .await
    }

    pub(crate) fn attach_runtime_router(&self, router: Arc<dyn RuntimePolicyRouter>) {
        if let Ok(mut slot) = self.runtime_router.lock() {
            *slot = Some(router);
        }
    }

    pub(crate) fn tailscale_control_dial(
        self: &Arc<Self>,
        policy: &str,
        config: &crate::runtime::outbound::tailscale::TailscaleConfig,
        underlying: Option<&str>,
    ) -> Option<crate::runtime::outbound::tailscale::UnderlyingDial> {
        if config.bound_interface && underlying.is_none() {
            return None;
        }
        let router = self.runtime_router_handle()?;
        let engine = Arc::downgrade(self);
        let entry_policy = policy.to_string();
        Some(Arc::new(move |host: String, port: u16| {
            let engine = engine.clone();
            let router = Arc::clone(&router);
            let entry_policy = entry_policy.clone();
            Box::pin(async move {
                let engine = engine
                    .upgrade()
                    .context("Tailscale policy engine stopped")?;
                let addresses =
                    crate::runtime::outbound::resolve_addresses(&host, port, engine.dial_options())
                        .await?;
                let resolved = ResolvedAddresses::resolved(addresses.iter().map(SocketAddr::ip));
                let meta = crate::runtime::network::RequestMeta {
                    host: host.clone(),
                    port,
                    ip: addresses.first().map(SocketAddr::ip),
                    protocol: Some("TCP".into()),
                    ..Default::default()
                };
                let (matched_policy, resolved_addresses) = router
                    .match_policy_with_resolved(&meta, resolved)
                    .context("Tailscale runtime router stopped")?;
                engine
                    .dial_inner(
                        &matched_policy,
                        &host,
                        port,
                        vec![entry_policy],
                        DialContext {
                            target_addresses: resolved_addresses,
                            probe_resolver: None,
                            proxy_target: None,
                        },
                    )
                    .await
            })
        }))
    }

    /// Dial a Tailscale session's DERP and control connections through
    /// `underlying`.
    pub(crate) fn tailscale_underlying_dial(
        self: &Arc<Self>,
        underlying: String,
        chain: Vec<String>,
        probe_resolver: Option<Arc<DnsResolver>>,
    ) -> crate::runtime::outbound::tailscale::UnderlyingDial {
        let engine = Arc::downgrade(self);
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
        })
    }

    /// Pool scope of a Tailscale session started before traffic arrives.
    pub(in crate::runtime::group) fn tailscale_warm_scope(
        self: &Arc<Self>,
        policy: &str,
        underlying: Option<&str>,
    ) -> String {
        format!(
            "{:p}:{policy}:{}",
            Arc::as_ptr(self),
            underlying.unwrap_or("DIRECT")
        )
    }

    pub(in crate::runtime::group) fn runtime_router_handle(
        &self,
    ) -> Option<Arc<dyn RuntimePolicyRouter>> {
        self.runtime_router
            .lock()
            .ok()
            .and_then(|router| router.clone())
    }

    pub(in crate::runtime::group) fn runtime_dynamic_route_target(
        &self,
    ) -> Option<std::sync::Weak<dyn crate::runtime::network::DynamicRouteTarget>> {
        self.runtime_router_handle()?.dynamic_route_target()
    }

    pub(crate) fn tailscale_route_sink(
        &self,
        policy: &str,
        config: &crate::runtime::outbound::tailscale::TailscaleConfig,
    ) -> Option<crate::runtime::outbound::tailscale::DynamicRouteSink> {
        if !config.auto_add_magic_dns_rule() {
            return None;
        }
        let router = self.runtime_dynamic_route_target()?;
        Some(crate::runtime::outbound::tailscale::DynamicRouteSink::new(
            router, policy,
        ))
    }

    /// Start policies which must discover dynamic routes before traffic is
    /// matched, or which accept connections from tailnet or WireGuard peers.
    /// Other Tailscale and WireGuard policies remain lazy.
    pub async fn warm_dynamic_policy_routes(self: &Arc<Self>, probe_resolver: Arc<DnsResolver>) {
        for (policy, leaf) in &self.table.leaves {
            if let Outbound::WireGuard(config) = &leaf.outbound {
                if !config.peer_access() || self.table.derived_leaf(policy).is_some() {
                    continue;
                }
                if let Err(error) = self
                    .metrics
                    .outbound_traffic_context()
                    .scope(self.wireguard_session(
                        policy,
                        config,
                        leaf.underlying.as_deref(),
                        Vec::new(),
                        leaf.physical_dial_options(self.dial_options()),
                        Some(Arc::clone(&probe_resolver)),
                    ))
                    .await
                {
                    warn!(
                        policy,
                        error = %format!("{error:#}"),
                        "WireGuard peer access start failed; policy remains available on demand"
                    );
                }
                continue;
            }
            let Outbound::Tailscale(config) = &leaf.outbound else {
                continue;
            };
            // Derived group members share the declared policy's tailnet; they
            // start on demand instead of adding another warm session.
            if self.table.derived_leaf(policy).is_some() {
                continue;
            }
            let route_sink = self.tailscale_route_sink(policy, config);
            if route_sink.is_none() && !config.peer_access() {
                continue;
            }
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
                .filter(|underlying| *underlying != "DIRECT")
                .map(str::to_string);
            let scope = self.tailscale_warm_scope(policy, underlying.as_deref());
            let control = self.tailscale_control_dial(policy, config, underlying.as_deref());
            let underlying_dial = underlying.map(|underlying| {
                self.tailscale_underlying_dial(
                    underlying,
                    Vec::new(),
                    Some(Arc::clone(&probe_resolver)),
                )
            });
            if let Err(error) = self
                .metrics
                .outbound_traffic_context()
                .scope(crate::runtime::outbound::tailscale::session_reused(
                    crate::runtime::outbound::tailscale::SessionRequest {
                        scope,
                        config: Arc::clone(config),
                        dial_options: leaf.physical_dial_options(self.dial_options()),
                        transport: crate::runtime::outbound::tailscale::PolicyTransportDials {
                            derp: underlying_dial,
                            control,
                        },
                        dynamic_route_sink: route_sink,
                        host_resolver: Some(Arc::clone(&probe_resolver)),
                    },
                    &self.directories,
                ))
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

    pub fn dial_options(&self) -> outbound::DialOptions {
        self.dial_opts
            .with_interface(self.capture_interface.load().as_deref().copied())
    }

    #[cfg(any(target_os = "macos", windows, test, feature = "test-support"))]
    pub fn update_capture_interface(&self, interface: Option<outbound::InterfaceBinding>) {
        self.capture_interface.store(interface.map(Arc::new));
    }

    pub fn runtime_directories(&self) -> &crate::runtime::RuntimeDirectories {
        &self.directories
    }

    pub(in crate::runtime::group) fn clear_policy_scoped_sessions_with_wireguard(
        &self,
        clear_wireguard: bool,
    ) {
        let prefix = format!("{:p}:", self);
        self.clear_transport_scope_prefix(&prefix, clear_wireguard);
    }

    #[cfg(any(target_os = "macos", windows, test))]
    pub(crate) fn clear_retired_wake_transports(&self, epoch: u64) {
        self.clear_transport_scope_prefix(&format!("{:p}:wake={epoch}:", self), true);
    }

    fn clear_transport_scope_prefix(&self, prefix: &str, clear_wireguard: bool) {
        crate::runtime::outbound::anytls::clear_reused_transport_scopes(prefix);
        crate::runtime::outbound::h2_connect::clear_session_scopes(prefix);
        crate::runtime::outbound::snell::v6::reuse::clear_scope(prefix);
        crate::runtime::outbound::snell::ech::clear_scope(prefix);
        crate::runtime::outbound::hysteria2::clear_session_scopes(prefix);
        crate::runtime::outbound::tuic::clear_session_scopes(prefix);
        crate::runtime::outbound::h3_connect::clear_session_scopes(prefix);
        crate::runtime::outbound::ssh::clear_session_scopes(prefix);
        if clear_wireguard {
            crate::runtime::outbound::wireguard::clear_session_scopes(prefix);
        }
        crate::runtime::outbound::tailscale::clear_session_scopes(prefix);
        crate::runtime::outbound::external::clear_process_scopes(prefix);
    }

    pub(crate) fn clear_policy_scoped_sessions(&self) {
        self.clear_policy_scoped_sessions_with_wireguard(true);
    }

    /// Mark this engine as replaced by a newer snapshot. Live connections
    /// may still hold it, so its pooled transports are released now rather
    /// than when the last connection closes.
    pub(crate) fn retire(&self) {
        self.retired.cancel();
        self.clear_policy_scoped_sessions();
    }

    /// Resolves once [`Self::retire`] has been called.
    pub(crate) async fn retired(&self) {
        self.retired.cancelled().await;
    }

    pub(crate) fn is_retired(&self) -> bool {
        self.retired.is_cancelled()
    }

    /// Invalidate decisions and long-lived transports tied to the previous
    /// network path while preserving explicit operator selections.
    #[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
    pub(crate) async fn invalidate_network_state(&self) {
        self.invalidate_network_state_inner(true).await;
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
    pub(crate) async fn invalidate_after_system_wake(&self) {
        self.invalidate_network_state_inner(false).await;
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
    async fn invalidate_network_state_inner(&self, clear_transports: bool) {
        let _finalization = self.probe_finalization_gate.write().await;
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
        state.network_epoch = state.network_epoch.wrapping_add(1);
        state.probe_health.clear();
        state.health.clear();
        state.last_eval.clear();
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
        if clear_transports {
            self.clear_policy_scoped_sessions_with_wireguard(false);
        }
    }

    pub(in crate::runtime::group) fn bump_policy_generation(&self, group: &str) {
        for policy in self.dependent_policy_keys(group) {
            if let Some(generation) = self.policy_generations.get(&policy) {
                generation.fetch_add(1, Ordering::Release);
            }
        }
    }

    pub(in crate::runtime::group) fn dependent_policy_keys(&self, group: &str) -> HashSet<String> {
        let root = policy_identity_key(group);
        if !self.policy_generations.contains_key(&root) {
            return HashSet::new();
        }
        let mut pending = VecDeque::from([root]);
        let mut visited = HashSet::new();
        while let Some(policy) = pending.pop_front() {
            if !visited.insert(policy.clone()) {
                continue;
            }
            if let Some(dependents) = self.group_dependents.get(&policy) {
                pending.extend(dependents.iter().cloned());
            }
            if let Some(dependents) = self.underlying_dependents.get(&policy) {
                pending.extend(dependents.iter().cloned());
            }
        }
        visited
    }

    pub(in crate::runtime::group) fn invalidate_manual_underlying_history(
        &self,
        group: &str,
        state: &mut GroupRuntimeState,
    ) {
        self.invalidate_underlying_history(group, state, true);
    }

    pub(in crate::runtime::group) fn stable_automatic_probe_choice(
        &self,
        group: &str,
        state: &GroupRuntimeState,
    ) -> Option<String> {
        let group = self.table.find_group(group)?;
        if !self.history.is_probe_transport_group(&group.name)
            || state.selected.contains_key(&group.name)
        {
            return None;
        }
        let view = avoidance_view(group, state);
        let group: &GroupDef = &view;
        let valid = |member: &&String| {
            self.table
                .validate_group_member_underlying(&group.name, member)
                .is_ok()
        };
        match group.kind {
            GroupKind::UrlTest => {
                let first = url_test_first(group, state)?;
                if valid(&first) {
                    Some(first.clone())
                } else {
                    url_test_order(group, state)
                        .iter()
                        .skip(1)
                        .find(valid)
                        .cloned()
                }
            }
            GroupKind::Fallback => group
                .members
                .iter()
                .filter(valid)
                .find(|member| group_member_is_available(group, state, member))
                .or_else(|| group.members.iter().find(valid))
                .or(group.default_member.as_ref())
                .cloned(),
            _ => None,
        }
    }

    pub(in crate::runtime::group) fn invalidate_changed_automatic_underlying(
        &self,
        group: &str,
        previous: Option<String>,
        state: &mut GroupRuntimeState,
    ) {
        if previous != self.stable_automatic_probe_choice(group, state) {
            self.invalidate_underlying_history(group, state, false);
            self.bump_policy_generation(group);
        }
    }

    pub(in crate::runtime::group) fn invalidate_underlying_history(
        &self,
        group: &str,
        state: &mut GroupRuntimeState,
        manual: bool,
    ) {
        let changed = self.dependent_policy_keys(group);
        for policy in &changed {
            let revisions = if manual {
                &mut state.probe_transport_revisions
            } else {
                &mut state.automatic_probe_transport_revisions
            };
            let revision = revisions.entry(policy.clone()).or_default();
            *revision = revision.wrapping_add(1);
        }
        let mut affected = HashSet::new();
        for ((member, route), owners) in &self.probe_owners {
            if !route
                .underlying_entry
                .as_ref()
                .is_some_and(|entry| changed.contains(entry))
            {
                continue;
            }
            state.probe_health.remove(route);
            let member = canonical_policy_name(self.table(), member).unwrap_or(member);
            for owner in self.probe_direct_owner_names(member, route) {
                state.health.remove(&health_key(&owner, member));
            }
            affected.extend(owners.iter().cloned());
        }
        for owner in &affected {
            state.last_eval.remove(owner);
            state.url_test_winner.remove(owner);
            state.smart_last_selected.remove(owner);
        }
        let affected = affected
            .iter()
            .map(|name| policy_identity_key(name))
            .collect::<HashSet<_>>();
        state.smart_sites.retain(|key, _| {
            key.split_once('\0')
                .is_none_or(|(group, _)| !affected.contains(group))
        });
        state
            .smart_sites_by_age
            .retain(|(_, key)| state.smart_sites.contains_key(key));
        state.sticky.retain(|key, _| {
            key.split_once("\\0")
                .is_none_or(|(group, _)| !affected.contains(&policy_identity_key(group)))
        });
        self.sticky_eviction
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .oldest
            .retain(|entry| state.sticky.contains_key(&entry.0.1));
        self.invalidate_missing_probe_history(state);
        self.mark_group_runtime_dirty();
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
                    .eq(EMPTY_GROUP_SUBSTITUTE)
                    .then(|| self.policy_generations.get(&policy_identity_key("DIRECT")))
                    .flatten()
            })
            .or_else(|| {
                policy_key
                    .eq(CYCLIC_GROUP_SUBSTITUTE)
                    .then(|| self.policy_generations.get(&policy_identity_key("REJECT")))
                    .flatten()
            })
            .map(|generation| generation.load(Ordering::Acquire))
    }

    /// Start or reuse the WireGuard session of `policy`.
    async fn wireguard_session(
        self: &Arc<Self>,
        policy: &str,
        config: &Arc<crate::runtime::outbound::wireguard::WireGuardConfig>,
        underlying: Option<&str>,
        chain: Vec<String>,
        dial_options: crate::runtime::outbound::DialOptions,
        probe_resolver: Option<Arc<DnsResolver>>,
    ) -> Result<Arc<crate::runtime::outbound::wireguard::WireGuardSession>> {
        let underlying = config.transport_underlying(underlying);
        let scope = self.reusable_transport_scope(policy, underlying);
        let session = crate::runtime::outbound::wireguard::session_reused(
            scope,
            Arc::clone(config),
            dial_options.physical_identity(),
            dial_options.ecn,
            Some(self.peer_inbound_slot()),
            || async {
                if let Some(underlying) = underlying {
                    let mut transports = Vec::with_capacity(config.peers().len());
                    for peer in config.peers() {
                        let datagram = self
                            .open_policy_datagram(
                                underlying,
                                peer.endpoint_host(),
                                chain.clone(),
                                crate::runtime::limits::DEFAULT_UDP_SESSION_IDLE_TIMEOUT,
                                dial_options,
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
                        config,
                        probe_resolver.clone(),
                        self.runtime_metrics(),
                    )
                    .await
                }
            },
        )
        .await?;
        // A reused session keeps serving later requests; bind the current
        // snapshot's resolver so session DNS honours its `[Host]` section.
        session.rebind_endpoint_resolver(probe_resolver);
        Ok(session)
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
            "{:p}:wake={}:p={}:{}@{policy_generation}:u={}:{}@{underlying_generation}",
            Arc::as_ptr(self),
            crate::runtime::network::transport_wake_epoch(),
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
        let member = self
            .table
            .group_member(group, member)
            .with_context(|| format!("`{member}` is not a member of group `{}`", group.name))?;
        self.table
            .validate_group_member_underlying(&group.name, &member)?;
        Ok((group.name.clone(), member))
    }

    /// Manually select a configured member for a group.
    /// Policies automatic groups currently avoid, in canonical spelling.
    pub async fn avoided_policies(&self) -> Vec<String> {
        self.state.read().await.avoided.iter().cloned().collect()
    }

    /// Change the avoided policy set and return the resulting list. Unknown
    /// names reject the whole request so a typo never half-applies.
    pub async fn update_policy_avoidance(
        &self,
        action: PolicyAvoidanceAction,
        policies: &[String],
    ) -> Result<Vec<String>> {
        let names = policies
            .iter()
            .map(|policy| {
                self.table
                    .canonical_policy_name(policy)
                    .with_context(|| format!("unknown policy `{policy}`"))
            })
            .collect::<Result<Vec<_>>>()?;
        let _finalization = self.probe_finalization_gate.write().await;
        let mut state = self.state.write().await;
        let mut avoided = state.avoided.clone();
        match action {
            PolicyAvoidanceAction::Add => avoided.extend(names),
            PolicyAvoidanceAction::Remove => {
                for name in &names {
                    avoided.remove(name);
                }
            }
            PolicyAvoidanceAction::Clear => avoided.clear(),
        }
        if avoided != state.avoided {
            let affected = self
                .table
                .groups
                .values()
                .filter(|group| group.kind.honors_avoidance())
                .map(|group| group.name.clone())
                .collect::<Vec<_>>();
            let previous_choices = affected
                .iter()
                .map(|group| self.stable_automatic_probe_choice(group, &state))
                .collect::<Vec<_>>();
            let previous_members = std::mem::take(&mut state.avoided_members);
            state.avoided = avoided;
            self.rebuild_avoided_members(&mut state);
            for (group, previous) in affected.iter().zip(previous_choices) {
                let touches = self.table.find_group(group).is_some_and(|group| {
                    group.members.iter().any(|member| {
                        previous_members.contains(member) || state.avoided_members.contains(member)
                    })
                });
                if touches {
                    self.invalidate_changed_automatic_underlying(group, previous, &mut state);
                    self.bump_policy_generation(group);
                }
            }
        }
        Ok(state.avoided.iter().cloned().collect())
    }

    /// Members of an automatic group that are marked avoided.
    pub(crate) async fn group_avoided_members(&self, group: &GroupDef) -> HashSet<String> {
        if !group.kind.honors_avoidance() {
            return HashSet::new();
        }
        let state = self.state.read().await;
        group
            .members
            .iter()
            .filter(|member| state.is_avoided(member))
            .cloned()
            .collect()
    }

    fn rebuild_avoided_members(&self, state: &mut GroupRuntimeState) {
        state.avoided_members.clear();
        if state.avoided.is_empty() {
            return;
        }
        for name in self.table.leaves.keys().chain(self.table.groups.keys()) {
            let avoided = state.avoided.contains(name)
                || self
                    .table
                    .derived_leaf(name)
                    .is_some_and(|derived| state.avoided.contains(&derived.base));
            if avoided {
                state.avoided_members.insert(name.to_string());
            }
        }
    }

    pub async fn select_member(&self, group: &str, member: &str) -> Result<(String, String)> {
        let (group, member) = self.canonical_selection(group, member)?;
        let _finalization = self.probe_finalization_gate.write().await;
        let mut st = self.state.write().await;
        let changed = st.selected.get(&group) != Some(&member);
        if changed {
            st.selected.insert(group.clone(), member.clone());
            self.invalidate_manual_underlying_history(&group, &mut st);
            self.bump_policy_generation(&group);
        }
        drop(st);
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
        let _finalization = self.probe_finalization_gate.write().await;
        let mut state = self.state.write().await;
        let changed = state.selected.remove(&group).is_some();
        if changed {
            self.invalidate_manual_underlying_history(&group, &mut state);
            self.bump_policy_generation(&group);
        }
        drop(state);
        Ok(group)
    }

    pub async fn current_override(&self, group: &str) -> Option<String> {
        let group = self.table.find_group(group)?;
        if !group.kind.supports_manual_override() {
            return None;
        }
        self.state.read().await.selected.get(&group.name).cloned()
    }

    pub(in crate::runtime::group) async fn manual_override(
        &self,
        group: &GroupDef,
    ) -> Option<String> {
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
        let view = avoidance_view(g, &st);
        let avoiding = matches!(view, Cow::Owned(_));
        let g: &GroupDef = &view;
        let kept = |member: &String| !avoiding || !st.is_avoided(member);
        let first_usable = || {
            g.default_member
                .iter()
                .chain(&g.members)
                .filter(|member| kept(member))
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
                let winner = st
                    .url_test_winner
                    .get(&g.name)
                    .cloned()
                    .filter(kept)
                    .filter(|member| {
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
                    .filter(kept)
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

    /// The group followed by its current selection through selected nested
    /// groups, matching the membership paths of probe targets.
    pub(crate) async fn current_selection_path(&self, group: &GroupDef) -> Vec<String> {
        let mut path = vec![group.name.clone()];
        while path.len() < usize::from(MAX_POLICY_CHAIN_HOPS) {
            let Some(selected) = self.current_selection(&path[path.len() - 1]).await else {
                break;
            };
            if path.iter().any(|ancestor| ancestor == &selected) {
                break;
            }
            let nested = self.table.find_group(&selected).is_some();
            path.push(selected);
            if !nested {
                break;
            }
        }
        path
    }

    pub(in crate::runtime::group) fn selected_group_cycle(
        &self,
        root: &GroupDef,
        state: &GroupRuntimeState,
    ) -> Option<Vec<String>> {
        let mut current = root.name.clone();
        let mut visited = Vec::new();
        loop {
            if let Some(cycle_start) = visited
                .iter()
                .position(|candidate: &String| candidate == &current)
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
        ) {
            resolution.error = Some(error.to_string());
        }
        resolution
    }

    pub(in crate::runtime::group) fn explain_policy_inner(
        &self,
        policy: &str,
        stage: &str,
        context: &PolicyExplainContext<'_>,
        visited: &mut Vec<String>,
        resolution: &mut ControlRouteResolution,
    ) -> Result<()> {
        if visited.len() >= usize::from(MAX_POLICY_CHAIN_HOPS) {
            bail!("policy group nesting too deep at `{policy}`");
        }
        if let Some(cycle_start) = visited.iter().position(|candidate| candidate == policy) {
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
            self.explain_policy_inner(&selected, stage, context, visited, resolution)?;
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
                    .find(|(name, _)| name.as_str() == policy)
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
            && let Some(underlying) = leaf.underlying.as_deref()
        {
            let underlying_start = resolution.policy_chain.len();
            let underlying_result =
                self.explain_policy_inner(underlying, "underlying", context, visited, resolution);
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

    pub(in crate::runtime::group) fn preview_group_member<'a>(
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
        let view = avoidance_view(group, state);
        let group: &GroupDef = &view;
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
                let basis = if selected == "DIRECT"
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
                let member = url_test_first(group, state)
                    .cloned()
                    .unwrap_or_else(|| "DIRECT".to_string());
                let basis = if member == "DIRECT"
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
                        && pool.iter().any(|candidate| candidate == &affinity.member)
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
                let basis = if member == "DIRECT"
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
        let group_prefix = format!("{}\0", group.name);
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
                .entry(record.member.to_string())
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
                    .get(member)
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
                    .is_some_and(|most_used| most_used == &member)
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
    /// that appear on child group panels. Leaves on the current selection
    /// path are probed first so the active choice reports soonest.
    pub async fn test_group(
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
        let configured =
            if let Some(member) = member {
                vec![self.table.group_member(&group, member).with_context(|| {
                    format!("`{member}` is not a member of group `{}`", group.name)
                })?]
            } else {
                let mut members = group.members.clone();
                if let Some(default) = &group.default_member
                    && !members.iter().any(|member| member == default)
                {
                    members.push(default.clone());
                }
                members
            };
        let leaves = self.expand_group_probe_targets(&group, configured).await?;
        if leaves.is_empty() {
            bail!("group `{}` has no members", group.name);
        }

        let coverage = ProbeBatchCoverage::from_targets(&leaves);
        let selection = self.current_selection_path(&group).await;
        let results = self
            .probe_leaves_pooled(&group, leaves, &selection, resolver, None)
            .await?;

        if testing_all {
            self.finalize_probe_batch(group.as_ref(), &coverage).await;
        }

        Ok(results)
    }

    pub fn prepare_editor_tailscale_authorization(
        self: &Arc<Self>,
        name: &str,
        resolver: Arc<DnsResolver>,
    ) -> Result<crate::runtime::outbound::tailscale::authorization::DraftAuthorization> {
        ensure!(
            self.editor_storage_lease().is_some(),
            "Draft authorization requires a private engine"
        );
        let leaf = self
            .table
            .find_leaf(name)
            .context("Draft authorization target is not a leaf")?;
        let Outbound::Tailscale(config) = &leaf.outbound else {
            bail!("Draft authorization requires a Tailscale leaf");
        };
        ensure!(
            leaf.shadow_tls.is_none(),
            "Draft Tailscale authorization cannot use ShadowTLS"
        );
        let underlying = leaf.underlying.as_deref().filter(|name| *name != "DIRECT");
        let control = self.tailscale_control_dial(name, config, underlying);
        let derp = underlying.map(|underlying| {
            let engine = Arc::downgrade(self);
            let underlying = underlying.to_string();
            let chain = vec![name.to_string()];
            Arc::new(move |host: String, port: u16| {
                let engine = engine.clone();
                let underlying = underlying.clone();
                let chain = chain.clone();
                let resolver = Arc::clone(&resolver);
                Box::pin(async move {
                    engine
                        .upgrade()
                        .context("Draft policy engine stopped")?
                        .dial_chained(&underlying, &host, port, chain, Some(resolver))
                        .await
                })
                    as std::pin::Pin<
                        Box<dyn std::future::Future<Output = Result<AnyStream>> + Send + 'static>,
                    >
            }) as crate::runtime::outbound::tailscale::UnderlyingDial
        });
        crate::runtime::outbound::tailscale::authorization::DraftAuthorization::new(
            Arc::clone(config),
            self.directories.clone(),
            leaf.physical_dial_options(self.dial_options()),
            derp,
            control,
        )
    }

    /// Use the ordinary protocol probe for one private editor leaf.
    pub async fn test_editor_leaf(
        self: &Arc<Self>,
        name: &str,
        resolver: Arc<DnsResolver>,
    ) -> Result<GroupProbeResult> {
        ensure!(
            self.editor_storage_lease().is_some(),
            "Editor protocol test requires a private engine"
        );
        ensure!(
            self.table.find_leaf(name).is_some(),
            "Editor target is not a leaf"
        );
        let mut ordinal = 0usize;
        let group_name = loop {
            let candidate = format!("__spike_editor_probe_{ordinal}");
            if !self.table.has_policy(&candidate) {
                break candidate;
            }
            ordinal += 1;
        };
        // An ephemeral group supplies the existing probe path and semantics;
        // it is never inserted into the source or private policy table.
        let group = Arc::new(crate::runtime::policy::group_def_from_parsed(
            &group_name,
            &crate::profile::ParsedGroup {
                type_name: "select".into(),
                members: vec![name.to_string()],
                params: Default::default(),
                ordered_params: Vec::new(),
            },
            &[name.to_string()],
        )?);
        let targets = self
            .expand_group_probe_targets(&group, vec![name.to_string()])
            .await?;
        ensure!(
            targets.len() == 1,
            "Editor target did not resolve to one leaf"
        );
        let mut results = self
            .probe_leaves_pooled(&group, targets, &[], Some(resolver), None)
            .await?;
        ensure!(results.len() == 1, "Editor probe returned no result");
        Ok(results.remove(0))
    }

    /// Probe named leaves or groups with an explicit HTTP URL.
    pub(crate) async fn test_policies(
        self: &Arc<Self>,
        names: &[String],
        url: &str,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<Vec<GroupProbeResult>> {
        ensure!(
            names.len() <= 16,
            "at most 16 policies can be tested at once"
        );
        self.probe_policies(names, url, resolver).await
    }

    pub(crate) async fn test_all_policies(
        self: &Arc<Self>,
        url: &str,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<Vec<GroupProbeResult>> {
        let mut names = self.table.leaves.keys().cloned().collect::<Vec<_>>();
        names.sort_by(|left, right| {
            left.to_ascii_lowercase()
                .cmp(&right.to_ascii_lowercase())
                .then_with(|| left.cmp(right))
        });
        if names.is_empty() {
            return Ok(Vec::new());
        }
        self.probe_policies(&names, url, resolver).await
    }

    pub(crate) async fn test_policy_udp(
        self: &Arc<Self>,
        name: &str,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<(String, GroupUdpProbeResult)> {
        self.test_policy_udp_at_port(name, resolver, 53).await
    }

    pub(crate) async fn test_policy_nat_type(
        self: &Arc<Self>,
        name: &str,
        server: &str,
        server_port: u16,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<(String, StunProbeResult)> {
        let name = name.trim();
        ensure!(!name.is_empty(), "policy name is required");
        ensure!(
            self.table.find_leaf(name).is_some() || self.table.find_group(name).is_some(),
            "unknown policy `{name}`"
        );
        let resolved = self
            .resolve_datagram_leaf_with_resolver(name, server, resolver.clone())
            .await?;
        if let Some(error) = super::test_capability::unsupported_policy_test(
            &resolved.leaf_name,
            &resolved.leaf,
            super::PolicyTestKind::NatType,
            None,
        ) {
            return Err(error.into());
        }
        let probe_timeout = probe_timeout(&resolved.leaf, self.table.test_timeout);
        let leaf_name = resolved.leaf_name;
        let outcome = timeout(
            probe_timeout.saturating_mul(5).min(Duration::from_secs(15)),
            ProbeAdmission::new(&self.probe_permits).run(async {
                let datagram = self
                    .open_leaf_probe_datagram(
                        &leaf_name,
                        resolved.leaf,
                        vec![leaf_name.clone()],
                        probe_timeout,
                        self.dial_options(),
                        resolver,
                    )
                    .await?;
                Ok::<_, anyhow::Error>(
                    probe_nat_behavior(datagram, server, server_port, probe_timeout).await,
                )
            }),
        )
        .await;
        let result = match outcome {
            Ok(Ok(result)) => result,
            Ok(Err(error)) => StunProbeResult {
                mapped_address: None,
                mapping_behavior: None,
                filtering_behavior: None,
                rfc5780_supported: false,
                latency_ms: None,
                error: Some(probe_error_detail(&error)),
            },
            Err(_) => StunProbeResult {
                mapped_address: None,
                mapping_behavior: None,
                filtering_behavior: None,
                rfc5780_supported: false,
                latency_ms: None,
                error: Some("STUN probe timeout".into()),
            },
        };
        Ok((leaf_name, result))
    }

    pub(super) async fn test_policy_udp_at_port(
        self: &Arc<Self>,
        name: &str,
        resolver: Option<Arc<DnsResolver>>,
        server_port: u16,
    ) -> Result<(String, GroupUdpProbeResult)> {
        let name = name.trim();
        ensure!(!name.is_empty(), "policy name is required");
        ensure!(
            self.table.find_leaf(name).is_some() || self.table.find_group(name).is_some(),
            "unknown policy `{name}`"
        );
        let configured_target = self.table.configured_udp_test_target(name);
        let probe_host = configured_target
            .map(|target| target.server.to_string())
            .unwrap_or_else(|| "0.0.0.0".into());
        let resolved = self
            .resolve_datagram_leaf_with_resolver(name, &probe_host, resolver.clone())
            .await?;
        let target = self
            .table
            .effective_udp_test_target(&resolved.leaf)
            .cloned()
            .context("UDP test target is not configured; set proxy-test-udp or leaf test-udp")?;
        if let Some(error) = super::test_capability::unsupported_policy_test(
            &resolved.leaf_name,
            &resolved.leaf,
            super::PolicyTestKind::UdpRelay,
            Some(IpAddr::V4(target.server)),
        ) {
            return Err(error.into());
        }
        let probe_timeout = probe_timeout(&resolved.leaf, self.table.test_timeout);
        let leaf_name = resolved.leaf_name;
        let started = Instant::now();
        let outcome = timeout(
            probe_timeout,
            ProbeAdmission::new(&self.probe_permits).run(self.probe_udp_resolved_policy(
                &leaf_name,
                resolved.leaf,
                &target,
                server_port,
                probe_timeout,
                resolver,
            )),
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
        Ok((leaf_name, result))
    }

    pub(crate) async fn test_policy_external_ip(
        self: &Arc<Self>,
        name: &str,
        url: &str,
        resolver: Arc<DnsResolver>,
    ) -> Result<ExternalIpProbeResult> {
        let name = name.trim();
        ensure!(!name.is_empty(), "policy name is required");
        ensure!(
            self.table.find_leaf(name).is_some() || self.table.find_group(name).is_some(),
            "unknown policy `{name}`"
        );
        parse_http_url_ex(url).context("target must be an absolute http or https URL")?;
        self.ensure_policy_test_supported(name, super::PolicyTestKind::ExternalIp)
            .await?;
        let started = Instant::now();
        let outcome = timeout(
            self.table.test_timeout,
            ProbeAdmission::new(&self.probe_permits)
                .run(self.fetch_policy_external_ip(name, url, resolver)),
        )
        .await;
        let elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        Ok(match outcome {
            Ok(Ok((ip, latency_ms))) => ExternalIpProbeResult {
                ip: Some(ip),
                latency_ms: Some(latency_ms),
                error: None,
            },
            Ok(Err(error)) => ExternalIpProbeResult {
                ip: None,
                latency_ms: Some(elapsed_ms),
                error: Some(probe_error_detail(&error)),
            },
            Err(_) => ExternalIpProbeResult {
                ip: None,
                latency_ms: Some(elapsed_ms),
                error: Some("external IP probe timeout".into()),
            },
        })
    }

    async fn probe_policies(
        self: &Arc<Self>,
        names: &[String],
        url: &str,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<Vec<GroupProbeResult>> {
        ensure!(!names.is_empty(), "policy_names is required");
        parse_http_url_ex(url).context("url must be an absolute http or https URL")?;
        let mut unique = HashSet::new();
        for name in names {
            let name = name.trim();
            ensure!(!name.is_empty(), "policy names must be non-empty");
            ensure!(unique.insert(name.to_string()), "duplicate policy `{name}`");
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
                        ProbeAdmission::new(&self.probe_permits)
                            .run(self.probe_policy_url(&name, url, resolver))
                            .await
                    })
                    .await;
                    let result = match probed {
                        Ok(Ok(latency_ms)) => GroupProbeResult {
                            member: name.clone(),
                            paths: Vec::new(),
                            underlying: None,
                            ok: true,
                            latency_ms: Some(latency_ms),
                            error: None,
                            udp: None,
                        },
                        Ok(Err(error)) => GroupProbeResult {
                            member: name.clone(),
                            paths: Vec::new(),
                            underlying: None,
                            ok: false,
                            latency_ms: None,
                            error: Some(error.to_string()),
                            udp: None,
                        },
                        Err(_) => GroupProbeResult {
                            member: name,
                            paths: Vec::new(),
                            underlying: None,
                            ok: false,
                            latency_ms: None,
                            error: Some("probe timeout".into()),
                            udp: None,
                        },
                    };
                    (index, result)
                }
            })
            .buffer_unordered(names.len().min(16))
            .collect::<Vec<_>>()
            .await;
        results.sort_unstable_by_key(|(index, _)| *index);
        Ok(results.into_iter().map(|(_, result)| result).collect())
    }

    /// Expand group-typed members to effective leaf probe targets.
    ///
    /// Selection groups contribute only their current member. Automatic groups
    /// contribute their whole member set and are aggregated after the probe.
    pub(crate) async fn expand_group_probe_targets(
        &self,
        group: &GroupDef,
        names: Vec<String>,
    ) -> Result<Vec<ProbeTarget>> {
        let state = self.state.read().await;
        probe::collect_group_probe_targets(self.table(), &state, group, &names)
    }

    /// After a full group test, reselect automatic groups from probe health.
    ///
    /// Nested `url-test` / `fallback` / `smart` members expanded during the
    /// parent test also reselect: leaf health is fanned out during probing, and
    /// intermediate group-typed members get an aggregated health sample here.
    #[cfg(test)]
    pub(crate) async fn finalize_group_test(&self, group: &GroupDef) {
        let targets = self
            .expand_group_probe_targets(
                group,
                group
                    .members
                    .iter()
                    .chain(group.default_member.iter())
                    .cloned()
                    .collect(),
            )
            .await
            .expect("valid synthetic probe batch");
        self.finalize_probe_batch(group, &ProbeBatchCoverage::from_targets(&targets))
            .await;
    }

    pub(in crate::runtime::group) async fn group_probe_coverage(
        &self,
        group: &GroupDef,
        coverage: &ProbeBatchCoverage,
    ) -> (bool, bool) {
        let targets = self
            .expand_group_probe_targets(
                group,
                group
                    .members
                    .iter()
                    .chain(group.default_member.iter())
                    .cloned()
                    .collect(),
            )
            .await;
        let Ok(targets) = targets else {
            return (false, false);
        };
        let state = self.state.read().await;
        let covered = |target: &ProbeTarget| {
            target.validation_error.is_none()
                && coverage.routes.get(&target.route) == Some(&target.transport_revision)
                && state
                    .probe_health
                    .get(&target.route)
                    .is_some_and(|health| health.last_probe.is_some())
        };
        (
            targets.iter().any(covered),
            !targets.is_empty() && targets.iter().all(covered),
        )
    }

    pub(crate) async fn finalize_probe_batch(
        &self,
        group: &GroupDef,
        coverage: &ProbeBatchCoverage,
    ) {
        let _finalization = self.probe_finalization_gate.write().await;
        let mut state = self.state.write().await;
        if coverage.network_epoch != Some(state.network_epoch)
            || coverage
                .routes
                .iter()
                .any(|(route, revision)| state.probe_route_revision(route) != *revision)
        {
            return;
        }
        state.last_eval.remove(&group.name);
        drop(state);

        // Children first so every group-typed member has an effective health
        // sample before its parent performs automatic selection.
        let nested = {
            let state = self.state.read().await;
            collect_nested_groups(self.table(), &state, group)
        };
        for nested_group in nested {
            let (affected, complete) = self.group_probe_coverage(&nested_group, coverage).await;
            if !affected {
                continue;
            }
            self.sync_group_member_health(&nested_group).await;
            if is_auto_group_kind(nested_group.kind) {
                self.finalize_auto_group_selection(&nested_group).await;
            }
            if complete && is_auto_group_kind(nested_group.kind) {
                self.state
                    .write()
                    .await
                    .last_eval
                    .insert(nested_group.name.clone(), Instant::now());
            }
        }
        self.sync_group_member_health(group).await;
        self.finalize_auto_group_selection(group).await;
        let sampled_scope_complete = {
            let state = self.state.read().await;
            coverage.valid
                && coverage.routes.keys().all(|route| {
                    state
                        .probe_health
                        .get(route)
                        .is_some_and(|health| health.last_probe.is_some())
                })
        };
        if (group.kind == GroupKind::Smart && sampled_scope_complete)
            || self.group_probe_coverage(group, coverage).await.1
        {
            self.state
                .write()
                .await
                .last_eval
                .insert(group.name.clone(), Instant::now());
        }

        // A child group test can update probe snapshots for other automatic
        // groups that share the same leaf and route (for example through
        // include-other-group). Refresh their cached winner without marking
        // their own full probe interval as completed.
        let mut shared_groups = HashSet::new();
        for route in coverage.routes.keys() {
            for owner in self.probe_owner_names(&route.leaf, route) {
                if *owner != group.name {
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
            if !self.group_probe_coverage(&shared, coverage).await.0 {
                continue;
            }
            self.sync_group_member_health(&shared).await;
            self.finalize_auto_group_selection(&shared).await;
        }

        self.mark_group_runtime_dirty();
    }

    /// Apply probe-driven selection for url-test / fallback / load-balance / smart.
    /// Returns true when the active route for the group changed.
    pub(in crate::runtime::group) async fn finalize_auto_group_selection(
        &self,
        group: &GroupDef,
    ) -> bool {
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
                let previous = self.stable_automatic_probe_choice(&group.name, &state);
                Self::reapply_completed_probe_batch(group, &mut state);
                self.invalidate_changed_automatic_underlying(&group.name, previous, &mut state);
                drop(state);

                if let Some(winner) = self.url_test_dial_order(group).await.first().cloned() {
                    self.set_url_test_winner_locked(&group.name, &winner).await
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

    pub(in crate::runtime::group) fn reapply_completed_probe_batch(
        group: &GroupDef,
        state: &mut GroupRuntimeState,
    ) {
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
    pub(in crate::runtime::group) async fn finalize_fallback_probe_health(
        &self,
        group: &GroupDef,
    ) -> bool {
        let mut state = self.state.write().await;
        let previous_probe_choice = self.stable_automatic_probe_choice(&group.name, &state);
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
        self.invalidate_changed_automatic_underlying(
            &group.name,
            previous_probe_choice,
            &mut state,
        );
        drop(state);
        if active_changed {
            self.bump_policy_generation(&group.name);
        }
        active_changed
    }

    /// Synthesize health for group-typed members from each nested group's
    /// effective test result after its leaves have been probed.
    pub(in crate::runtime::group) async fn sync_group_member_health(&self, group: &GroupDef) {
        let mut state = self.state.write().await;
        let mut projection = ProbeProjection::new(&self.probe_projection, &state);
        let previous_probe_choice = self.stable_automatic_probe_choice(&group.name, &state);
        let updates = group
            .members
            .iter()
            .chain(group.default_member.iter())
            .filter_map(|member| {
                self.table.find_group(member)?;
                Some((
                    member.clone(),
                    contextual_member_probe_health(self.table(), group, member, &mut projection),
                ))
            })
            .collect::<Vec<_>>();
        let mut changed = false;
        let has_updates = !updates.is_empty();
        for (member, health) in updates {
            let Some(health) = health else {
                if let Some(previous) = state.health.get_mut(&health_key(&group.name, &member)) {
                    previous.last_probe = None;
                    previous.last_udp_probe = None;
                    previous.displayed_test = DisplayedTestResult::default();
                    previous.rtt_ms = None;
                    previous.checked_at = None;
                }
                continue;
            };
            let member_health = state
                .health
                .entry(health_key(&group.name, &member))
                .or_default();
            changed |= member_health.record_reachability(
                health.alive,
                health.rtt_ms,
                health.checked_at.unwrap_or_else(Instant::now),
                group.kind == GroupKind::Smart,
            );
            member_health.last_probe = health.last_probe;
            member_health.last_udp_probe = health.last_udp_probe;
            member_health.displayed_test = health.displayed_test;
        }
        self.invalidate_changed_automatic_underlying(
            &group.name,
            previous_probe_choice,
            &mut state,
        );
        drop(state);
        if changed {
            self.bump_policy_generation(&group.name);
        }
        if has_updates {
            self.mark_group_runtime_dirty();
        }
    }

    pub(in crate::runtime::group) async fn set_url_test_winner(
        &self,
        group: &str,
        winner: &str,
    ) -> bool {
        let _finalization = self.probe_finalization_gate.write().await;
        self.set_url_test_winner_locked(group, winner).await
    }

    pub(in crate::runtime::group) async fn set_url_test_winner_locked(
        &self,
        group: &str,
        winner: &str,
    ) -> bool {
        let mut state = self.state.write().await;
        let previous = self.stable_automatic_probe_choice(group, &state);
        let changed = state
            .url_test_winner
            .get(group)
            .is_none_or(|current| current != winner);
        if changed {
            state
                .url_test_winner
                .insert(group.to_string(), winner.to_string());
        }
        self.invalidate_changed_automatic_underlying(group, previous, &mut state);
        drop(state);
        if changed {
            self.bump_policy_generation(group);
            self.mark_group_runtime_dirty();
        }
        changed
    }

    pub(in crate::runtime::group) async fn set_smart_last_selected(
        &self,
        group: &str,
        member: &str,
    ) -> bool {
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

    #[cfg_attr(not(feature = "scripting"), allow(dead_code))]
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
        proxy_target: Option<crate::runtime::dns::LocalProxyTarget>,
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
        proxy_target: Option<crate::runtime::dns::LocalProxyTarget>,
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
                },
            ),
        )
        .await;
        self.metrics.observe_outbound_connect(started.elapsed());
        result
    }

    pub(in crate::runtime::group) fn dial_http_inner<'a>(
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

    pub(in crate::runtime::group) fn warn_empty_group_substitute(&self, group: &GroupDef) {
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

    pub(in crate::runtime::group) fn warn_cyclic_group_substitute(&self, cycle: &[String]) {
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

    pub(in crate::runtime::group) fn cyclic_group_reject_leaf(&self) -> Result<LeafPolicy> {
        self.table
            .find_leaf("REJECT")
            .cloned()
            .context("built-in REJECT policy is unavailable")
    }

    pub(in crate::runtime::group) async fn dial_http_group_member(
        self: &Arc<Self>,
        member: &str,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<HttpDial> {
        self.dial_http_inner(member, target_host, target_port, chain, dial_context)
            .await
    }

    pub(in crate::runtime::group) async fn dial_http_inner_impl(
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
        if let Some(cycle_start) = chain.iter().position(|visited| visited == policy) {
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
                .dial_http_group_member(&member, target_host, target_port, chain, dial_context)
                .await
                .with_context(|| {
                    format!("policy group `{}` manual override `{member}`", group.name)
                });
        }
        match group.kind {
            GroupKind::Select | GroupKind::Other | GroupKind::Subnet => {
                let member = self.pick_select_or_heuristic(group).await?;
                self.dial_http_group_member(&member, target_host, target_port, chain, dial_context)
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
                waiting_for_probe(self.dial_http_smart(
                    group,
                    target_host,
                    target_port,
                    chain,
                    dial_context,
                ))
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

    pub(in crate::runtime::group) async fn dial_http_empty_group_substitute(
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

    pub(in crate::runtime::group) async fn dial_http_leaf(
        self: &Arc<Self>,
        leaf_name: &str,
        leaf: &LeafPolicy,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<HttpDial> {
        crate::runtime::dns::DnsResolver::scope_proxy_resolver(
            dial_context.probe_resolver.clone(),
            self.metrics
                .outbound_traffic_context()
                .scope(self.dial_http_leaf_transport(
                    leaf_name,
                    leaf,
                    target_host,
                    target_port,
                    chain,
                    dial_context,
                )),
        )
        .await
    }

    async fn dial_http_leaf_transport(
        self: &Arc<Self>,
        leaf_name: &str,
        leaf: &LeafPolicy,
        target_host: &str,
        target_port: u16,
        mut chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<HttpDial> {
        probe::resume_probe().await;
        let leaf_dial_opts = leaf.physical_dial_options(self.dial_options());
        if !chain.last().is_some_and(|policy| policy == leaf_name) {
            if chain.iter().any(|policy| policy == leaf_name) {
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
                    .map(|route| route.policy_chain().to_vec())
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

    pub(in crate::runtime::group) fn dial_leaf<'a>(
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

    pub(in crate::runtime::group) async fn dial_leaf_impl(
        self: &Arc<Self>,
        policy: &str,
        leaf: &crate::runtime::policy::LeafPolicy,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<AnyStream> {
        crate::runtime::dns::DnsResolver::scope_proxy_resolver(
            dial_context.probe_resolver.clone(),
            self.metrics
                .outbound_traffic_context()
                .scope(self.dial_leaf_transport(
                    policy,
                    leaf,
                    target_host,
                    target_port,
                    chain,
                    dial_context,
                )),
        )
        .await
    }

    async fn dial_leaf_transport(
        self: &Arc<Self>,
        policy: &str,
        leaf: &crate::runtime::policy::LeafPolicy,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<AnyStream> {
        probe::resume_probe().await;
        let leaf_dial_opts = leaf.physical_dial_options(self.dial_options());
        let proxy_target = (!matches!(leaf.outbound, Outbound::Direct | Outbound::Reject(_)))
            .then(|| dial_context.proxy_target.as_ref().map(ToString::to_string))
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
                let datagram = self
                    .open_policy_datagram(
                        underlying,
                        server,
                        chain.clone(),
                        crate::runtime::limits::DEFAULT_UDP_SESSION_IDLE_TIMEOUT,
                        leaf_dial_opts,
                        dial_context.probe_resolver.clone(),
                    )
                    .await
                    .with_context(|| {
                        format!("datagram underlying-proxy `{underlying}` to {server}")
                    })?;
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
            let route_chain = chain.clone();
            let session = self
                .wireguard_session(
                    policy,
                    config,
                    leaf.underlying.as_deref(),
                    chain,
                    leaf_dial_opts,
                    dial_context.probe_resolver.clone(),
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
                .filter(|underlying| *underlying != "DIRECT")
                .map(str::to_string);
            let scope = self.reusable_transport_scope(policy, underlying.as_deref());
            let control = self.tailscale_control_dial(policy, config, underlying.as_deref());
            let underlying_dial = underlying.map(|underlying| {
                self.tailscale_underlying_dial(
                    underlying,
                    chain.clone(),
                    dial_context.probe_resolver.clone(),
                )
            });
            let route_chain = chain.clone();
            return finish_outbound_route(
                crate::runtime::outbound::tailscale::dial_reused(
                    crate::runtime::outbound::tailscale::SessionRequest {
                        scope,
                        config: Arc::clone(config),
                        dial_options: leaf_dial_opts,
                        transport: crate::runtime::outbound::tailscale::PolicyTransportDials {
                            derp: underlying_dial,
                            control,
                        },
                        dynamic_route_sink: self.tailscale_route_sink(policy, config),
                        host_resolver: dial_context.probe_resolver.clone(),
                    },
                    &self.directories,
                    target_host,
                    target_port,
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
            cdn,
            udp_relay: _,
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
            let endpoint = crate::runtime::outbound::anytls::AnyTlsEndpoint {
                server,
                port: *port,
                password,
                cdn: cdn.as_ref(),
                tls: crate::runtime::transport::tls::TlsSettings {
                    sni: sni.as_deref(),
                    skip_cert_verify: *skip_cert_verify,
                    fingerprint: *server_cert_fingerprint_sha256,
                    alpn,
                    verify_name: server_cert_verify_name.as_deref(),
                    client_identity: client_identity.as_deref(),
                },
            };
            return finish_outbound_route(
                crate::runtime::outbound::anytls::dial_anytls_over_reused(
                    transport_scope,
                    &endpoint,
                    target_host,
                    target_port,
                    leaf_dial_opts.timeout,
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
                                .with_context(|| format!("ShadowTLS connect {server}:{port}"))?,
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
                        crate::runtime::outbound::anytls::wrap_carrier(
                            transport,
                            &endpoint,
                            leaf_dial_opts.timeout,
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
        if let Outbound::Snell {
            server,
            port,
            psk,
            reuse,
            obfs_host,
            ech_config: Some(config),
            ..
        } = &leaf.outbound
        {
            let underlying = leaf.underlying.clone();
            let shadow_tls = leaf.shadow_tls.clone();
            let via = if let Some(und) = underlying.as_deref() {
                let explained = self.explain_policy(und, server, "TCP").await;
                if explained.policy_chain.is_empty() {
                    und.to_owned()
                } else {
                    explained.policy_chain.join("::")
                }
            } else {
                "DIRECT".into()
            };
            let base_scope = self.reusable_transport_scope(policy, underlying.as_deref());
            let shadow_identity = shadow_tls
                .as_ref()
                .map(|config| config.history_fingerprint());
            let scope = format!("{base_scope}:via={via}:shadow={shadow_identity:?}");
            let chain_len = chain.len();
            let store_scope = |actual: &[String]| {
                underlying.as_deref()?;
                let via = actual
                    .get(chain_len..)
                    .filter(|hops| !hops.is_empty())?
                    .join("::");
                Some(format!("{base_scope}:via={via}:shadow={shadow_identity:?}"))
            };
            let options = crate::runtime::outbound::snell::ech::Options {
                scope: &scope,
                server,
                port: *port,
                psk,
                sni: obfs_host.as_deref().unwrap_or(server),
                config,
                reuse: *reuse,
                physical: leaf_dial_opts.physical_identity(),
                timeout: leaf_dial_opts.timeout,
            };
            let result = crate::runtime::outbound::snell::ech::dial(
                options,
                target_host,
                target_port,
                store_scope,
                || async {
                    let transport = if let Some(und) = underlying.as_deref() {
                        self.dial_inner(
                            und,
                            server,
                            *port,
                            chain.clone(),
                            DialContext::unresolved(dial_context.probe_resolver.clone()),
                        )
                        .await?
                    } else {
                        AnyStream::new(
                            crate::runtime::outbound::tcp_connect(server, *port, leaf_dial_opts)
                                .await?,
                        )
                    };
                    if let Some(config) = shadow_tls.as_ref() {
                        let route = transport.outbound_route().cloned();
                        let mut wrapped = crate::runtime::outbound::shadow_tls::wrap(
                            transport,
                            server,
                            config,
                            leaf_dial_opts.timeout,
                        )
                        .await?;
                        if let Some(route) = route {
                            let (chain, node) = route.into_parts();
                            wrapped.set_outbound_route(chain, node);
                        }
                        Ok(wrapped)
                    } else {
                        Ok(transport)
                    }
                },
            )
            .await;
            let route_chain = result
                .as_ref()
                .ok()
                .and_then(|stream| stream.outbound_route())
                .map(|route| route.policy_chain().to_vec())
                .filter(|hops| !hops.is_empty())
                .unwrap_or_else(|| chain.clone());
            return finish_outbound_route(result, policy, route_chain);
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
            let result =
                crate::runtime::outbound::snell::v6::reuse::dial_reused_with_physical_identity(
                    client,
                    &reuse_scope,
                    crate::runtime::outbound::snell::v6::reuse::V6Node {
                        server: &server,
                        server_port: port,
                        physical_dial: leaf_dial_opts.physical_identity(),
                    },
                    crate::runtime::outbound::snell::v6::reuse::V6Target {
                        host: target_host,
                        port: target_port,
                        deadline: leaf_dial_opts.timeout,
                    },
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
                            .with_context(|| {
                                format!("underlying-proxy `{und}` to {server}:{port}")
                            })?
                        } else {
                            AnyStream::new(
                                crate::runtime::outbound::tcp_connect(
                                    &server,
                                    port,
                                    leaf_dial_opts,
                                )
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
                    .map(|route| route.policy_chain().to_vec())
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
                .map(|route| route.policy_chain().to_vec())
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

    pub(in crate::runtime::group) fn dial_inner<'a>(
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

    pub(in crate::runtime::group) async fn dial_group_member(
        self: &Arc<Self>,
        member: &str,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<AnyStream> {
        self.dial_inner(member, target_host, target_port, chain, dial_context)
            .await
    }

    pub(in crate::runtime::group) async fn dial_inner_impl(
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
        if let Some(cycle_start) = chain.iter().position(|visited| visited == policy) {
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
                .dial_group_member(&member, target_host, target_port, chain, dial_context)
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
                self.dial_group_member(&member, target_host, target_port, chain, dial_context)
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
                        rest.retain(|m| m != &member);
                        for alt in rest {
                            if let Ok(s) = self
                                .dial_group_member(
                                    &alt,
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
                waiting_for_probe(self.dial_smart(
                    group,
                    target_host,
                    target_port,
                    chain,
                    dial_context,
                ))
                .await
            }
        }
    }

    pub(in crate::runtime::group) async fn dial_empty_group_substitute(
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

    pub(in crate::runtime::group) async fn smart_dial_order(
        &self,
        group: &GroupDef,
        target_host: &str,
        protocol: &str,
    ) -> Vec<String> {
        let now = Instant::now();
        let state = self.state.read().await;
        let cursor = state
            .smart_cursor
            .get(&group.name)
            .map(|cursor| cursor.load(Ordering::Relaxed))
            .unwrap_or(0);
        let (order, advance_cursor) =
            smart_order(group, target_host, protocol, &state, now, cursor);
        if advance_cursor && let Some(cursor) = state.smart_cursor.get(&group.name) {
            cursor.fetch_add(1, Ordering::Relaxed);
        }
        order
    }

    pub(in crate::runtime::group) async fn smart_backup_delay(
        &self,
        group: &GroupDef,
        primary: &str,
        target_host: &str,
    ) -> Duration {
        let state = self.state.read().await;
        // The fastest successful record is the destination's preferred member;
        // its delay sets the interval only when that member is dialled first.
        let site_key = smart_site_key(&group.name, target_host, "TCP");
        let now = Instant::now();
        let (avoided, active): (Vec<&String>, Vec<&String>) = if group.kind.honors_avoidance() {
            group
                .members
                .iter()
                .partition(|member| state.is_avoided(member))
        } else {
            (Vec::new(), group.members.iter().collect())
        };
        let candidates = if active.is_empty() { avoided } else { active };
        let site_delay = candidates
            .into_iter()
            .filter_map(|member| state.smart_site(&site_key, member, now))
            .filter(|record| record.success)
            .filter_map(|record| record.delay_ms.map(|delay| (record, delay)))
            .min_by_key(|(_, delay)| *delay)
            .filter(|(record, _)| record.member == primary)
            .map(|(_, delay)| delay as f64);
        let primary_delay = state
            .health
            .get(&health_key(&group.name, primary))
            .and_then(|health| health.first_data_delay_ms);
        smart_backup_interval(site_delay, primary_delay)
    }

    pub(in crate::runtime::group) async fn dial_smart(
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
        let backup_delay = self.smart_backup_delay(group, &primary, target_host).await;
        let mut attempts = JoinSet::new();
        let request = SmartDialRequest {
            target_host,
            target_port,
            chain: &chain,
            attempt_timeout: self.dial_opts.timeout,
            dial_context: &dial_context,
        };
        self.spawn_smart_dial(&mut attempts, primary, &request);
        let mut backups = SmartBackupTimer::new(backup_delay);
        let mut last_error = None;

        loop {
            tokio::select! {
                attempt = attempts.join_next(), if !attempts.is_empty() => {
                    let Some(attempt) = attempt else { continue; };
                    let (member, elapsed, result, mut telemetry) =
                        attempt.context("smart connector task failed")?;
                    match result {
                        Ok(stream) => {
                            // Losers are aborted, not awaited, so the winner
                            // is returned without waiting for them to unwind.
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
                                self.spawn_smart_dial(&mut attempts, next, &request);
                            }
                        }
                    }
                }
                _ = backups.tick(), if !pending.as_slice().is_empty() => {
                    if let Some(next) = pending.next() {
                        debug!(group = %group.name, %next, "start smart group backup connector");
                        self.spawn_smart_dial(&mut attempts, next, &request);
                    }
                }
            }

            if attempts.is_empty() {
                if let Some(next) = pending.next() {
                    self.spawn_smart_dial(&mut attempts, next, &request);
                } else {
                    return Err(last_error
                        .unwrap_or_else(|| anyhow::anyhow!("smart group has no usable members")))
                    .with_context(|| format!("smart group `{}`", group.name));
                }
            }
        }
    }

    pub(in crate::runtime::group) async fn dial_http_smart(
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
        let backup_delay = self.smart_backup_delay(group, &primary, target_host).await;
        let mut attempts = JoinSet::new();
        let request = SmartDialRequest {
            target_host,
            target_port,
            chain: &chain,
            attempt_timeout: self.dial_opts.timeout,
            dial_context: &dial_context,
        };
        self.spawn_smart_http_dial(&mut attempts, primary, &request);
        let mut backups = SmartBackupTimer::new(backup_delay);
        let mut last_error = None;

        loop {
            tokio::select! {
                attempt = attempts.join_next(), if !attempts.is_empty() => {
                    let Some(attempt) = attempt else { continue; };
                    let (member, elapsed, result, mut telemetry) =
                        attempt.context("smart HTTP connector task failed")?;
                    match result {
                        Ok(mut dial) => {
                            // Losers are aborted, not awaited, so the winner
                            // is returned without waiting for them to unwind.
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
                                self.spawn_smart_http_dial(&mut attempts, next, &request);
                            }
                        }
                    }
                }
                _ = backups.tick(), if !pending.as_slice().is_empty() => {
                    if let Some(next) = pending.next() {
                        self.spawn_smart_http_dial(&mut attempts, next, &request);
                    }
                }
            }

            if attempts.is_empty() {
                if let Some(next) = pending.next() {
                    self.spawn_smart_http_dial(&mut attempts, next, &request);
                } else {
                    return Err(last_error
                        .unwrap_or_else(|| anyhow::anyhow!("smart group has no usable members")))
                    .with_context(|| format!("smart group `{}`", group.name));
                }
            }
        }
    }

    pub(in crate::runtime::group) async fn record_smart_handshake_success(
        &self,
        group: &str,
        member: &str,
        elapsed: Duration,
    ) {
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
        state.prune_expired_smart_sites_if_due(now);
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
        state.prune_expired_smart_sites_if_due(now);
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

    pub(in crate::runtime::group) async fn record_smart_dial_failure(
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

    pub(in crate::runtime::group) fn observe_smart_stream(
        self: &Arc<Self>,
        stream: AnyStream,
        group: &str,
        member: &str,
        target_host: &str,
        protocol: &'static str,
        telemetry: TcpRetransmissionTelemetry,
    ) -> AnyStream {
        self.start_smart_feedback_worker();
        let route = stream.outbound_route().cloned();
        let mut observed = AnyStream::new(SmartObservedStream {
            inner: stream,
            feedback: self.smart_feedback_tx.clone(),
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
            let (policy_chain, node) = route.into_parts();
            observed.set_outbound_route(policy_chain, node);
        }
        observed
    }

    pub(in crate::runtime::group) fn start_smart_feedback_worker(self: &Arc<Self>) {
        let Ok(_runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let receiver = self
            .smart_feedback_rx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        let Some(mut receiver) = receiver else {
            return;
        };
        let engine = Arc::downgrade(self);
        let worker = crate::runtime::dns::spawn_connector_task(async move {
            while let Some(feedback) = receiver.recv().await {
                let Some(engine) = engine.upgrade() else {
                    break;
                };
                engine.apply_smart_stream_feedback(feedback).await;
            }
        });
        *self
            .smart_feedback_worker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(worker);
    }

    pub(in crate::runtime::group) async fn apply_smart_stream_feedback(
        &self,
        feedback: SmartStreamFeedback,
    ) {
        match feedback {
            SmartStreamFeedback::Success {
                group,
                member,
                target_host,
                protocol,
                delay,
                retransmission,
            } => {
                self.record_smart_first_rx(&group, &member, &target_host, protocol, delay)
                    .await;
                if let Some(observation) = retransmission {
                    self.record_smart_tcp_retransmission(&group, &member, observation)
                        .await;
                }
            }
            SmartStreamFeedback::Failure {
                group,
                member,
                target_host,
                protocol,
                retransmission,
            } => {
                self.record_smart_failure(&group, &member, &target_host, protocol)
                    .await;
                if let Some(observation) = retransmission {
                    self.record_smart_tcp_retransmission(&group, &member, observation)
                        .await;
                }
            }
        }
    }

    pub(in crate::runtime::group) async fn pick_select_or_heuristic(
        &self,
        group: &GroupDef,
    ) -> Result<String> {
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

    pub(in crate::runtime::group) async fn fallback_decision(
        &self,
        group: &GroupDef,
    ) -> FallbackDecision {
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
        let mut alive = prefer_unavoided(group, &st, alive);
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

    pub(in crate::runtime::group) async fn prepare_fallback_order(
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
            let selected_index = decision
                .order
                .first()
                .and_then(|selected| group.members.iter().position(|member| member == selected));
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
    pub(in crate::runtime::group) async fn url_test_dial_order(
        &self,
        group: &GroupDef,
    ) -> Vec<String> {
        let state = self.state.read().await;
        prefer_unavoided(group, &state, url_test_order(group, &state))
    }

    pub(in crate::runtime::group) async fn pick_load_balance(
        &self,
        group: &GroupDef,
        host: &str,
    ) -> Result<String> {
        let view = avoidance_view(group, &*self.state.read().await);
        let group: &GroupDef = &view;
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
                && pool.iter().any(|candidate| candidate == &affinity.member)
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

    pub(in crate::runtime::group) async fn alive_members(&self, group: &GroupDef) -> Vec<String> {
        let st = self.state.read().await;
        group
            .members
            .iter()
            .filter(|member| group_member_is_available(group, &st, member))
            .cloned()
            .collect()
    }

    pub(in crate::runtime::group) async fn smart_probe_members(
        &self,
        group: &GroupDef,
    ) -> Vec<String> {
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
            selected_keys.insert(member.to_string());
            selected.push(member);
        }

        let mut least_recently_tested = snapshots;
        least_recently_tested
            .sort_by(|left, right| left.2.cmp(&right.2).then_with(|| left.0.cmp(&right.0)));
        for (member, _, _) in least_recently_tested {
            if selected.len() >= REGULAR_PROBE_LIMIT {
                break;
            }
            if selected_keys.insert(member.to_string()) {
                selected.push(member);
            }
        }
        selected
    }

    pub(in crate::runtime::group) async fn prepare_group_probes(
        self: &Arc<Self>,
        group: &GroupDef,
        resolver: Option<Arc<DnsResolver>>,
    ) {
        if group.evaluate_before_use {
            waiting_for_probe(self.run_probes_parallel(group, resolver)).await;
        } else {
            self.kick_background_probes(group, resolver);
        }
    }

    /// Fire-and-forget health probes (parallel, capped). Never blocks dial path
    /// unless `evaluate_before_use` is set (caller awaits `run_probes_parallel`).
    pub(in crate::runtime::group) fn kick_background_probes(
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
        crate::runtime::dns::spawn_connector_task(crate::runtime::dns::inherit_connector_dns(
            async move {
                let mut stamp = engine.probe_flight_stamp(&group.name).await;
                if engine.group_probe_due(group.as_ref()).await {
                    stamp = engine.run_probe_batch(group, resolver).await;
                }
                flight_guard.complete(stamp);
            },
        ));
    }

    pub(in crate::runtime::group) fn begin_probe_flight(
        self: &Arc<Self>,
        group: &str,
    ) -> ProbeFlightRole {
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
            flights: Arc::clone(&self.probe_flights),
            group_key,
            flight,
            outcome: ProbeFlightOutcome::Interrupted,
        })
    }

    pub(in crate::runtime::group) async fn group_probe_due(&self, group: &GroupDef) -> bool {
        let group = self.table.find_group(&group.name).unwrap_or(group);
        self.state
            .read()
            .await
            .last_eval
            .get(&group.name)
            .map(|checked| checked.elapsed() >= group.interval)
            .unwrap_or(true)
    }

    pub(in crate::runtime::group) async fn probe_flight_stamp(
        &self,
        group: &str,
    ) -> (u64, u64, u64) {
        let state = self.state.read().await;
        (
            state.network_epoch,
            state
                .probe_transport_revisions
                .get(&policy_identity_key(group))
                .copied()
                .unwrap_or(0),
            state
                .automatic_probe_transport_revisions
                .get(&policy_identity_key(group))
                .copied()
                .unwrap_or(0),
        )
    }

    pub(in crate::runtime::group) async fn run_probes_parallel(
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
                    let mut stamp = self.probe_flight_stamp(&group.name).await;
                    if self.group_probe_due(group).await {
                        stamp = self
                            .run_probe_batch(Arc::new(group.clone()), resolver.clone())
                            .await;
                    }
                    flight_guard.complete(stamp);
                    if stamp == self.probe_flight_stamp(&group.name).await {
                        return;
                    }
                }
                ProbeFlightRole::Follower(flight) => {
                    if let ProbeFlightOutcome::Completed(stamp) = flight.wait().await
                        && stamp == self.probe_flight_stamp(&group.name).await
                    {
                        return;
                    }
                }
            }
        }
    }

    pub(in crate::runtime::group) async fn run_probe_batch(
        self: &Arc<Self>,
        group: Arc<GroupDef>,
        resolver: Option<Arc<DnsResolver>>,
    ) -> (u64, u64, u64) {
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
        let stamp = self.probe_flight_stamp(&group.name).await;
        let mut set = JoinSet::new();
        let configured = if group.kind == GroupKind::Smart {
            self.smart_probe_members(group.as_ref()).await
        } else {
            group
                .members
                .iter()
                .chain(group.default_member.iter())
                .cloned()
                .collect()
        };
        let members = match self.expand_group_probe_targets(&group, configured).await {
            Ok(members) => members,
            Err(error) => {
                warn!(group = %group.name, %error, "group probe expansion failed");
                return stamp;
            }
        };
        let coverage = ProbeBatchCoverage::from_targets(&members);
        let mut iter = members.into_iter();
        // Background health probes share the global leaf concurrency pool.
        for _ in 0..GROUP_PROBE_CONCURRENCY {
            if let Some(m) = iter.next() {
                let eng = Arc::clone(self);
                let group = Arc::clone(&group);
                let resolver = resolver.clone();
                crate::runtime::dns::spawn_connector_task_in(
                    &mut set,
                    crate::runtime::dns::inherit_connector_dns(async move {
                        #[cfg(test)]
                        eng.record_probe_group_instance(&group);
                        let _ = eng.probe_target_health(group.as_ref(), &m, resolver).await;
                    }),
                );
            }
        }
        while set.join_next().await.is_some() {
            if let Some(m) = iter.next() {
                let eng = Arc::clone(self);
                let group = Arc::clone(&group);
                let resolver = resolver.clone();
                crate::runtime::dns::spawn_connector_task_in(
                    &mut set,
                    crate::runtime::dns::inherit_connector_dns(async move {
                        #[cfg(test)]
                        eng.record_probe_group_instance(&group);
                        let _ = eng.probe_target_health(group.as_ref(), &m, resolver).await;
                    }),
                );
            }
        }
        self.finalize_probe_batch(group.as_ref(), &coverage).await;
        (coverage.network_epoch.unwrap_or(stamp.0), stamp.1, stamp.2)
    }

    #[cfg(test)]
    pub(in crate::runtime::group) fn record_probe_group_instance(&self, group: &Arc<GroupDef>) {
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
        let target = self.direct_probe_target(group, member).await?;
        ProbeAdmission::new(&self.probe_permits)
            .run(self.probe_member_unlimited(group, &target, resolver))
            .await
    }

    /// Resolves `member` as a probe of `group` would, without the rest of
    /// the group's membership.
    #[cfg(test)]
    pub(in crate::runtime::group) async fn direct_probe_target(
        &self,
        group: &GroupDef,
        member: &str,
    ) -> Result<ProbeTarget> {
        let mut targets = self
            .expand_group_probe_targets(group, vec![member.to_string()])
            .await?;
        anyhow::ensure!(
            targets.len() == 1,
            "probe target `{member}` expands to {} leaves",
            targets.len()
        );
        Ok(targets.remove(0))
    }

    pub(in crate::runtime::group) async fn probe_member_unlimited(
        self: &Arc<Self>,
        group: &GroupDef,
        target: &ProbeTarget,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<u64> {
        let started = Instant::now();
        let result = self.probe_member_inner(group, target, resolver).await;
        let observed_at = Instant::now();
        let elapsed = observed_at.duration_since(started);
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
        if target.validation_error.is_none()
            && !self
                .record_target_probe_result(target, snapshot, observed_at)
                .await
        {
            let state = self.state.read().await;
            let reason = target
                .invalidation_reason(&state)
                .unwrap_or("probe target changed");
            bail!("{reason} during group probe");
        }
        result
    }

    /// Run the normal TCP latency probe and, when configured, a UDP DNS
    /// round-trip in parallel. The UDP outcome is deliberately observational:
    /// it never changes TCP health or group selection.
    pub(crate) async fn probe_target_health(
        self: &Arc<Self>,
        group: &GroupDef,
        target: &ProbeTarget,
        resolver: Option<Arc<DnsResolver>>,
    ) -> (Result<u64>, Option<GroupUdpProbeResult>) {
        // Resolving an automatic underlying can itself evaluate and change its
        // winner. Retry that transition within the original probe time budget;
        // manual changes and network changes remain explicit invalidations.
        let deadline = Instant::now() + probe_timeout(&target.leaf, self.table.test_timeout);
        let mut current = target.clone();
        let mut result = (
            Err(anyhow::anyhow!(
                "automatic underlying selection did not stabilize"
            )),
            None,
        );
        for _ in 0..3 {
            let state = self.state.read().await;
            if current.network_epoch != state.network_epoch
                || current.transport_revision != state.probe_route_revision(&current.route)
            {
                drop(state);
                return self
                    .probe_target_health_once(group, &current, resolver)
                    .await;
            }
            current.automatic_transport_revision =
                state.automatic_probe_route_revision(&current.route);
            drop(state);
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            current.leaf.test_timeout = Some(remaining);
            result = self
                .probe_target_health_once(group, &current, resolver.clone())
                .await;
            let state = self.state.read().await;
            let Some(reason) = current.invalidation_reason(&state) else {
                return result;
            };
            result = (
                Err(anyhow::anyhow!("{reason} during group probe")),
                result.1.map(|_| GroupUdpProbeResult {
                    ok: false,
                    latency_ms: None,
                    error: Some(format!("{reason} during group probe")),
                }),
            );
            if current.network_epoch != state.network_epoch
                || current.transport_revision != state.probe_route_revision(&current.route)
            {
                return result;
            }
        }
        result
    }

    pub(in crate::runtime::group) async fn probe_target_health_once(
        self: &Arc<Self>,
        group: &GroupDef,
        target: &ProbeTarget,
        resolver: Option<Arc<DnsResolver>>,
    ) -> (Result<u64>, Option<GroupUdpProbeResult>) {
        let state = self.state.read().await;
        if let Some(reason) = target.invalidation_reason(&state) {
            return (Err(anyhow::anyhow!("{reason} before group probe")), None);
        }
        drop(state);
        let udp_config = Some(&target.leaf).and_then(|leaf| {
            if target.validation_error.is_some() {
                return None;
            }
            if uses_native_tailscale_probe(leaf) || uses_native_wireguard_probe(leaf) {
                return None;
            }
            leaf.test_udp
                .clone()
                .or_else(|| self.table.proxy_test_udp.clone())
                .map(|target| (target, probe_timeout(leaf, self.table.test_timeout)))
        });
        let tcp_resolver = resolver.clone();
        let tcp = self.probe_member_unlimited(group, target, tcp_resolver);
        let udp = async {
            let (udp_target, udp_timeout) = udp_config?;
            let state = self.state.read().await;
            if let Some(reason) = target.invalidation_reason(&state) {
                return Some(GroupUdpProbeResult {
                    ok: false,
                    latency_ms: None,
                    error: Some(format!("{reason} before group probe")),
                });
            }
            drop(state);
            let started = Instant::now();
            let outcome = timeout(
                udp_timeout,
                self.probe_udp_policy(target, &udp_target, udp_timeout, resolver),
            )
            .await;
            let observed_at = Instant::now();
            let elapsed_ms = observed_at
                .duration_since(started)
                .as_millis()
                .min(u128::from(u64::MAX)) as u64;
            let mut result = match outcome {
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
            let current = self
                .record_target_udp_probe_result(
                    target,
                    GroupUdpProbeSnapshot {
                        ok: result.ok,
                        latency_ms: result.latency_ms,
                        checked_at_unix_ms: unix_time_ms(),
                    },
                    observed_at,
                )
                .await;
            if !current {
                let state = self.state.read().await;
                let reason = target
                    .invalidation_reason(&state)
                    .unwrap_or("probe target changed");
                result = GroupUdpProbeResult {
                    ok: false,
                    latency_ms: None,
                    error: Some(format!("{reason} during group probe")),
                };
            }
            Some(result)
        };
        let admission = ProbeAdmission::new(&self.probe_permits);
        let (tcp, udp) = tokio::join!(admission.run(tcp), admission.run(udp));
        let state = self.state.read().await;
        if let Some(reason) = target.invalidation_reason(&state) {
            return (
                Err(anyhow::anyhow!("{reason} during group probe")),
                udp.map(|_| GroupUdpProbeResult {
                    ok: false,
                    latency_ms: None,
                    error: Some(format!("{reason} during group probe")),
                }),
            );
        }
        (tcp, udp)
    }

    #[cfg(test)]
    pub(crate) async fn probe_member_health(
        self: &Arc<Self>,
        group: &GroupDef,
        member: &str,
        resolver: Option<Arc<DnsResolver>>,
    ) -> (Result<u64>, Option<GroupUdpProbeResult>) {
        match self.direct_probe_target(group, member).await {
            Ok(target) => self.probe_target_health(group, &target, resolver).await,
            Err(error) => (Err(error), None),
        }
    }

    #[cfg(test)]
    pub(in crate::runtime::group) async fn record_probe_snapshot(
        &self,
        group: &GroupDef,
        member: &str,
        snapshot: GroupProbeSnapshot,
    ) {
        let Ok(target) = self.direct_probe_target(group, member).await else {
            return;
        };
        self.record_target_probe_snapshot(&target, snapshot).await;
    }

    #[cfg(test)]
    pub(in crate::runtime::group) async fn record_target_probe_snapshot(
        &self,
        target: &ProbeTarget,
        snapshot: GroupProbeSnapshot,
    ) {
        let owners = self.probe_direct_owner_names(&target.member, &target.route);
        let mut state = self.state.write().await;
        let sample = state.probe_health.entry(target.route.clone()).or_default();
        sample.last_probe = Some(snapshot.clone());
        sample.displayed_test.tcp = Some(snapshot.clone());
        for owner in owners {
            let health = state
                .health
                .entry(health_key(&owner, &target.member))
                .or_default();
            health.last_probe = Some(snapshot.clone());
            health.displayed_test.tcp = Some(snapshot.clone());
        }
        drop(state);
        self.mark_group_runtime_dirty();
    }

    #[cfg(test)]
    pub(in crate::runtime::group) async fn record_udp_probe_snapshot(
        &self,
        group: &GroupDef,
        member: &str,
        snapshot: GroupUdpProbeSnapshot,
    ) {
        let Ok(target) = self.direct_probe_target(group, member).await else {
            return;
        };
        self.record_target_udp_probe_snapshot(&target, snapshot)
            .await;
    }

    #[cfg(test)]
    pub(in crate::runtime::group) async fn record_target_udp_probe_snapshot(
        &self,
        target: &ProbeTarget,
        snapshot: GroupUdpProbeSnapshot,
    ) -> bool {
        self.record_target_udp_probe_result(target, snapshot, Instant::now())
            .await
    }

    pub(in crate::runtime::group) async fn record_target_udp_probe_result(
        &self,
        target: &ProbeTarget,
        snapshot: GroupUdpProbeSnapshot,
        observed_at: Instant,
    ) -> bool {
        let owners = self.probe_direct_owner_names(&target.member, &target.route);
        let mut state = self.state.write().await;
        if target.validation_error.is_some() || target.invalidation_reason(&state).is_some() {
            return false;
        }
        let sample = state.probe_health.entry(target.route.clone()).or_default();
        if sample
            .last_udp_probe_observed_at
            .is_some_and(|at| at > observed_at)
        {
            return true;
        }
        sample.last_udp_probe = Some(snapshot.clone());
        sample.last_udp_probe_observed_at = Some(observed_at);
        sample.displayed_test.udp = Some(snapshot.clone());
        for owner in owners {
            let health = state
                .health
                .entry(health_key(&owner, &target.member))
                .or_default();
            health.last_udp_probe = Some(snapshot.clone());
            health.last_udp_probe_observed_at = Some(observed_at);
            health.displayed_test.udp = Some(snapshot.clone());
        }
        drop(state);
        self.mark_group_runtime_dirty();
        true
    }

    pub(in crate::runtime::group) async fn probe_member_inner(
        self: &Arc<Self>,
        group: &GroupDef,
        target: &ProbeTarget,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<u64> {
        let member = &target.member;
        let leaf = &target.leaf;
        let state = self.state.read().await;
        if let Some(reason) = target.invalidation_reason(&state) {
            bail!("{reason} before group probe");
        }
        drop(state);
        if let Some(error) = &target.validation_error {
            bail!("{error}");
        }
        if leaf.outbound.is_reject() {
            bail!("reject");
        }

        let test_url = probe_test_url(leaf, &self.table.proxy_test_url);
        let to = probe_timeout(leaf, self.table.test_timeout);
        let result = if let Outbound::WireGuard(config) = &leaf.outbound
            && uses_native_wireguard_probe(leaf)
        {
            self.probe_wireguard_native(target, config, to, resolver)
                .await
        } else if let Outbound::Tailscale(config) = &leaf.outbound
            && uses_native_tailscale_probe(leaf)
        {
            self.probe_tailscale_native(target, config, to, resolver)
                .await
        } else {
            // Wall-clock budget covers dial + two HEAD rounds. Reported RTT is
            // the second keep-alive HEAD when reuse works.
            timeout(to, self.probe_policy(target, test_url, resolver))
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("probe timeout")))
        };
        match result {
            Ok(rtt) => {
                debug!(group = %group.name, %member, %rtt, "probe ok");
                Ok(rtt)
            }
            Err(e) => {
                debug!(group = %group.name, %member, error = %e, "probe failed");
                Err(e)
            }
        }
    }

    pub(in crate::runtime::group) async fn probe_wireguard_native(
        self: &Arc<Self>,
        target: &ProbeTarget,
        config: &Arc<crate::runtime::outbound::wireguard::WireGuardConfig>,
        probe_timeout: Duration,
        probe_resolver: Option<Arc<DnsResolver>>,
    ) -> Result<u64> {
        let policy = &target.member;
        let leaf = &target.leaf;
        let underlying = config
            .transport_underlying(leaf.underlying.as_deref())
            .map(str::to_string);
        let scope = self.reusable_transport_scope(policy, underlying.as_deref());
        let config = Arc::clone(config);
        let chain = target
            .paths
            .first()
            .cloned()
            .context("probe target has no membership path")?;
        crate::runtime::outbound::wireguard::native_probe_reused(
            scope,
            Arc::clone(&config),
            leaf.physical_dial_options(self.dial_options())
                .physical_identity(),
            leaf.physical_dial_options(self.dial_options()).ecn,
            Some(self.peer_inbound_slot()),
            || async {
                if let Some(underlying) = underlying.as_deref() {
                    let mut transports = Vec::with_capacity(config.peers().len());
                    for peer in config.peers() {
                        let datagram = self
                            .open_policy_datagram(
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
                        self.runtime_metrics(),
                    )
                    .await
                }
            },
            probe_timeout,
        )
        .await
    }

    pub(in crate::runtime::group) async fn probe_tailscale_native(
        self: &Arc<Self>,
        target: &ProbeTarget,
        config: &Arc<crate::runtime::outbound::tailscale::TailscaleConfig>,
        probe_timeout: Duration,
        probe_resolver: Option<Arc<DnsResolver>>,
    ) -> Result<u64> {
        let policy = &target.member;
        let leaf = &target.leaf;
        let underlying = leaf
            .underlying
            .as_deref()
            .filter(|underlying| *underlying != "DIRECT")
            .map(str::to_string);
        let scope = format!(
            "{:p}:{policy}:{}",
            Arc::as_ptr(self),
            underlying.as_deref().unwrap_or("DIRECT")
        );
        let chain = target
            .paths
            .first()
            .cloned()
            .context("probe target has no membership path")?;
        let control = self.tailscale_control_dial(policy, config, underlying.as_deref());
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
        self.metrics
            .outbound_traffic_context()
            .scope(crate::runtime::outbound::tailscale::native_probe_reused(
                crate::runtime::outbound::tailscale::SessionRequest {
                    scope,
                    config: Arc::clone(config),
                    dial_options: leaf.physical_dial_options(self.dial_options()),
                    transport: crate::runtime::outbound::tailscale::PolicyTransportDials {
                        derp: underlying_dial,
                        control,
                    },
                    dynamic_route_sink: self.tailscale_route_sink(policy, config),
                    // A native probe resolves no destination name.
                    host_resolver: None,
                },
                &self.directories,
                probe_timeout,
            ))
            .await
    }

    pub(in crate::runtime::group) async fn record_target_probe_result(
        &self,
        target: &ProbeTarget,
        snapshot: GroupProbeSnapshot,
        observed_at: Instant,
    ) -> bool {
        if target.validation_error.is_some() {
            return false;
        }
        let owners = self.probe_direct_owner_names(&target.member, &target.route);
        let _finalization = self.probe_finalization_gate.write().await;
        let mut state = self.state.write().await;
        if target.invalidation_reason(&state).is_some() {
            return false;
        }
        let mut changed = Vec::new();
        let previous_choices = owners
            .iter()
            .map(|owner| {
                (
                    owner.clone(),
                    self.stable_automatic_probe_choice(owner, &state),
                )
            })
            .collect::<Vec<_>>();
        let sample = state.probe_health.entry(target.route.clone()).or_default();
        // A completed probe can be delayed before publication by another worker.
        // Keep its health and UI snapshot together, without replacing newer evidence.
        if sample.checked_at.is_some_and(|at| at > observed_at) {
            return true;
        }
        let alive = snapshot.ok;
        let rtt = snapshot.latency_ms.filter(|_| alive);
        sample.record_reachability(alive, rtt, observed_at, false);
        sample.rtt_ms = rtt;
        sample.last_probe = Some(snapshot.clone());
        sample.displayed_test.tcp = Some(snapshot.clone());
        for owner in owners {
            let health = state
                .health
                .entry(health_key(&owner, &target.member))
                .or_default();
            let smart = self
                .table
                .find_group(&owner)
                .is_some_and(|group| group.kind == GroupKind::Smart);
            if health.record_reachability(alive, rtt, observed_at, smart) {
                changed.push(owner.clone());
            }
            health.last_probe = Some(snapshot.clone());
            health.displayed_test.tcp = Some(snapshot.clone());
        }
        for (owner, previous) in previous_choices {
            self.invalidate_changed_automatic_underlying(&owner, previous, &mut state);
        }
        drop(state);
        for owner in changed {
            self.bump_policy_generation(&owner);
        }
        self.mark_group_runtime_dirty();
        true
    }

    pub(in crate::runtime::group) fn probe_direct_owner_names(
        &self,
        member: &str,
        route: &ProbeRouteIdentity,
    ) -> Vec<String> {
        self.probe_owner_names(member, route)
            .into_iter()
            .filter(|owner| {
                self.table.find_group(owner).is_some_and(|group| {
                    group
                        .members
                        .iter()
                        .chain(group.default_member.iter())
                        .any(|configured| configured == member)
                        && probe::probe_route_identity(self.table(), member).as_ref() == Some(route)
                        && self
                            .table
                            .validate_probe_leaf_underlying(
                                member,
                                &[group.name.clone(), member.to_string()],
                            )
                            .is_ok()
                })
            })
            .collect()
    }

    pub(in crate::runtime::group) fn probe_owner_names(
        &self,
        member: &str,
        route: &ProbeRouteIdentity,
    ) -> Vec<String> {
        self.probe_owners
            .get(&(policy_identity_key(member), route.clone()))
            .cloned()
            .unwrap_or_default()
    }

    pub(in crate::runtime::group) async fn mark_alive(
        &self,
        group: &str,
        member: &str,
        rtt: Option<u64>,
    ) {
        let _finalization = self.probe_finalization_gate.write().await;
        let mut st = self.state.write().await;
        let previous = self.stable_automatic_probe_choice(group, &st);
        let h = st.health.entry(health_key(group, member)).or_default();
        let smart = self
            .table
            .find_group(group)
            .is_some_and(|group| group.kind == GroupKind::Smart);
        let route_changed = h.record_reachability(true, rtt, Instant::now(), smart);
        self.invalidate_changed_automatic_underlying(group, previous, &mut st);
        drop(st);
        self.mark_group_runtime_dirty();
        if route_changed {
            self.bump_policy_generation(group);
        }
    }

    pub(in crate::runtime::group) async fn mark_dead(&self, group: &str, member: &str) {
        let _finalization = self.probe_finalization_gate.write().await;
        let mut st = self.state.write().await;
        let previous = self.stable_automatic_probe_choice(group, &st);
        let h = st.health.entry(health_key(group, member)).or_default();
        let route_changed = h.record_reachability(false, None, Instant::now(), false);
        self.invalidate_changed_automatic_underlying(group, previous, &mut st);
        drop(st);
        self.mark_group_runtime_dirty();
        if route_changed {
            self.bump_policy_generation(group);
        }
    }

    pub(in crate::runtime::group) async fn mark_dead_for_dial_error(
        &self,
        group: &str,
        member: &str,
        error: &anyhow::Error,
    ) {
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
        if let Some(worker) = self
            .smart_feedback_worker
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            worker.abort();
        }
        self.clear_policy_scoped_sessions();
    }
}
use super::*;
