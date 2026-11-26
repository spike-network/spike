//! Background probe scheduling, execution, and batch finalization.

use super::super::*;

impl PolicyEngine {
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
                let health = state.member_health(&group.name, member);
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
                st.is_probe_due(&group.name, group.interval)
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
            .is_probe_due(&group.name, group.interval)
    }

    pub(in crate::runtime::group) async fn probe_flight_stamp(
        &self,
        group: &str,
    ) -> (u64, u64, u64) {
        self.state.read().await.probe_stamp(group)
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
            if !state.matches_network_epoch(current.network_epoch)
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
            if !state.matches_network_epoch(current.network_epoch)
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
        let sample = state.route_probe_health_or_default(&target.route);
        sample.last_probe = Some(snapshot.clone());
        sample.displayed_test.tcp = Some(snapshot.clone());
        for owner in owners {
            let health = state.member_health_or_default(&owner, &target.member);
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
        let sample = state.route_probe_health_or_default(&target.route);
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
            let health = state.member_health_or_default(&owner, &target.member);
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
                        leaf.physical_dial_options(self.dial_options()),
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
        let sample = state.route_probe_health_or_default(&target.route);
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
            let health = state.member_health_or_default(&owner, &target.member);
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
                && state.route_has_probe(&target.route)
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
        if !coverage
            .network_epoch
            .is_some_and(|epoch| state.matches_network_epoch(epoch))
            || coverage
                .routes
                .iter()
                .any(|(route, revision)| state.probe_route_revision(route) != *revision)
        {
            return;
        }
        state.clear_last_eval(&group.name);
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
                    .record_last_eval(&nested_group.name, Instant::now());
            }
        }
        self.sync_group_member_health(group).await;
        self.finalize_auto_group_selection(group).await;
        let sampled_scope_complete = {
            let state = self.state.read().await;
            coverage.valid
                && coverage
                    .routes
                    .keys()
                    .all(|route| state.route_has_probe(route))
        };
        if (group.kind == GroupKind::Smart && sampled_scope_complete)
            || self.group_probe_coverage(group, coverage).await.1
        {
            self.state
                .write()
                .await
                .record_last_eval(&group.name, Instant::now());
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
            let Some(snapshot) = state
                .member_health(&group.name, member)
                .and_then(|health| health.last_probe.clone())
            else {
                continue;
            };
            let health = state.member_health_or_default(&group.name, member);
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
        let override_active = state.has_selection(&group.name);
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
                if let Some(previous) = state.member_health_mut(&group.name, &member) {
                    previous.last_probe = None;
                    previous.last_udp_probe = None;
                    previous.displayed_test = DisplayedTestResult::default();
                    previous.rtt_ms = None;
                    previous.checked_at = None;
                }
                continue;
            };
            let member_health = state.member_health_or_default(&group.name, &member);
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
}
