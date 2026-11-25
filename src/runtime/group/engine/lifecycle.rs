//! Engine draft forking, state inheritance/persistence, route retesting, and dynamic route warming.

use super::super::*;
use super::ActiveRouteRetestSummary;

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

impl PolicyEngine {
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
        let (eviction_index, clock) = state.sticky_eviction_snapshot();
        engine.sticky_clock.store(clock, Ordering::Relaxed);
        *engine
            .sticky_eviction
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = eviction_index;
        *engine.state.write().await = state;
        Ok((engine, target))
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
        for (group, member) in previous_state.selected_entries() {
            // Obsolete manual choices are handled as during ordinary reload.
            let _ = self.select_member(&group, &member).await;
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
        for (route, sample) in previous_state.route_probe_entries() {
            if history
                .route(route)
                .is_some_and(|fingerprint| Some(fingerprint) == previous_history.route(route))
            {
                state.set_route_probe_health(route.clone(), sample.clone());
            }
        }
        let mut sticky_affinities = Vec::new();

        for group in self.table.group_values() {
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
                let Some(health) =
                    previous_state.member_health(&previous_group.name, previous_member)
                else {
                    continue;
                };
                state.set_member_health(&group.name, member, health.clone());
            }

            let compatible_group = history.group(&group.name).is_some_and(|fingerprint| {
                Some(fingerprint) == previous_history.group(&previous_group.name)
            });
            if compatible_group {
                state.migrate_group_evaluation(previous_state, previous_group, group);
            }
            if group.kind == GroupKind::LoadBalance && group.persistent && previous_group.persistent
            {
                for (host, affinity_member, last_access) in
                    previous_state.sticky_entries_for_group(&previous_group.name)
                {
                    let Some(member) = configured_group_member(group, affinity_member) else {
                        continue;
                    };
                    if !history.compatible_member(
                        &previous_history,
                        group,
                        previous_group,
                        member,
                        affinity_member,
                    ) {
                        continue;
                    }
                    sticky_affinities.push((
                        last_access,
                        format!("{}\\0{host}", group.name),
                        member.to_string(),
                    ));
                }
            }
            if group.kind == GroupKind::Smart {
                if compatible_group {
                    state.migrate_smart_cursor(previous_state, &previous_group.name, &group.name);
                }
                for (rest, record) in previous_state.smart_sites_for_group(&previous_group.name) {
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

        let inherited_avoided = previous_state.inherited_avoided_policies(&self.table);
        state.set_inherited_avoided_policies(inherited_avoided, &self.table);

        sticky_affinities.sort_unstable_by(|left, right| {
            left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1))
        });
        let mut sticky_eviction = self
            .sticky_eviction
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (_, key, member) in sticky_affinities {
            let access = self.sticky_clock.fetch_add(1, Ordering::Relaxed);
            state.record_sticky_member(key, member, access, &mut sticky_eviction);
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
                state.set_route_probe_health(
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
                let last_eval = saved_group.last_eval_unix_ms.and_then(|saved| {
                    (now_unix_ms.saturating_sub(saved) < duration_millis(group.interval))
                        .then(|| instant_from_unix_ms(saved, now, now_unix_ms))
                        .flatten()
                });
                state.restore_group_evaluation(
                    group,
                    last_eval,
                    saved_group.url_test_winner.as_deref(),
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
                state.set_member_health(
                    &group.name,
                    member,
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
            .group_values()
            .filter(|group| is_auto_group_kind(group.kind))
        {
            let members = group
                .members
                .iter()
                .chain(group.default_member.iter())
                .filter_map(|member| {
                    let health = state.member_health(&group.name, member)?;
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
            let smart_sites = if group.kind == GroupKind::Smart {
                state
                    .smart_sites_for_group(&group.name)
                    .into_iter()
                    .filter_map(|(site, record)| {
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
                    .last_eval_at(&group.name)
                    .map(|at| unix_ms_for_instant(at, now, now_unix_ms)),
                url_test_winner: state.url_test_winner_for(&group.name).map(str::to_owned),
                smart_last_selected: state
                    .smart_last_selected_for(&group.name)
                    .map(str::to_owned),
                members,
                smart_sites,
            });
        }
        let probe_routes = state
            .route_probe_entries()
            .filter_map(|(route, sample)| {
                Some(sample.persist_probe_route(route, history.route(route)?, now, now_unix_ms))
            })
            .collect();
        PersistedGroupRuntimeState {
            groups,
            probe_routes,
        }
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

    /// Start policies which must discover dynamic routes before traffic is
    /// matched, or which accept connections from tailnet or WireGuard peers.
    /// Other Tailscale and WireGuard policies remain lazy.
    pub async fn warm_dynamic_policy_routes(self: &Arc<Self>, probe_resolver: Arc<DnsResolver>) {
        for (policy, leaf) in self.table.leaf_entries() {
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
}
