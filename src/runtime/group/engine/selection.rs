//! Group selection, avoidance, explanation, and fallback ordering.

use super::super::*;

impl PolicyEngine {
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
        self.state.read().await.avoided_policies_list()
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
        let avoided = state.compute_avoided_update(action, &names);
        let affected = self
            .table
            .group_values()
            .filter(|group| group.kind.honors_avoidance())
            .map(|group| group.name.clone())
            .collect::<Vec<_>>();
        let previous_choices = affected
            .iter()
            .map(|group| self.stable_automatic_probe_choice(group, &state))
            .collect::<Vec<_>>();
        if let Some(previous_members) = state.replace_avoided_policies(avoided, &self.table) {
            for (group, previous) in affected.iter().zip(previous_choices) {
                let touches = self.table.find_group(group).is_some_and(|group| {
                    group
                        .members
                        .iter()
                        .any(|member| previous_members.contains(member) || state.is_avoided(member))
                });
                if touches {
                    self.invalidate_changed_automatic_underlying(group, previous, &mut state);
                    self.bump_policy_generation(group);
                }
            }
        }
        Ok(state.avoided_policies_list())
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

    pub async fn select_member(&self, group: &str, member: &str) -> Result<(String, String)> {
        let (group, member) = self.canonical_selection(group, member)?;
        let _finalization = self.probe_finalization_gate.write().await;
        let mut st = self.state.write().await;
        if st.set_selection(&group, &member) {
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
        if state.clear_selection(&group) {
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
        self.state
            .read()
            .await
            .selected_member(&group.name)
            .map(str::to_owned)
    }

    pub(in crate::runtime::group) async fn manual_override(
        &self,
        group: &GroupDef,
    ) -> Option<String> {
        if !group.kind.supports_manual_override() {
            return None;
        }
        self.state
            .read()
            .await
            .selected_member(&group.name)
            .map(str::to_owned)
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
        if let Some(selected) = state.selected_member(&g.name).map(str::to_owned)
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
                    .url_test_winner_for(&g.name)
                    .map(str::to_owned)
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
                    .smart_last_selected_for(&g.name)
                    .map(str::to_owned)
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
            .find_leaf_entry(policy)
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
            && let Some(selected) = state.selected_member(&group.name)
        {
            return Ok((selected.to_string(), "manual_override"));
        }
        let view = avoidance_view(group, state);
        let group: &GroupDef = &view;
        match group.kind {
            GroupKind::Select | GroupKind::Other => {
                if let Some(selected) = state.selected_member(&group.name) {
                    return Ok((selected.to_string(), "manual_selection"));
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
                    if let Some(member) = state.sticky_member(&sticky_key)
                        && pool.iter().any(|candidate| candidate == member)
                    {
                        return Ok((member.to_string(), "existing_host_affinity"));
                    }
                    let index = fnv_hash(target_host) as usize % pool.len();
                    return Ok((pool[index].clone(), "host_hash_preview"));
                }
                Ok((pool[0].clone(), "random_candidate_preview"))
            }
            GroupKind::Smart => {
                let cursor = state.smart_cursor_value(&group.name);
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
        let mut latest_site_delay_by_member = HashMap::new();
        let mut site_records = 0;
        for (_, record) in state.smart_sites_for_group(&group.name) {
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
                    .member_health(&group.name, member)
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
            last_selected: state
                .smart_last_selected_for(&group.name)
                .map(str::to_owned),
            site_records,
            members,
        })
    }

    pub(in crate::runtime::group) async fn pick_select_or_heuristic(
        &self,
        group: &GroupDef,
    ) -> Result<String> {
        let st = self.state.read().await;
        if let Some(sel) = st.selected_member(&group.name)
            && self
                .table
                .validate_group_member_underlying(&group.name, sel)
                .is_ok()
        {
            return Ok(sel.to_string());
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
                state.last_eval_at(&group.name),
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
            if let Some(member) = st.touch_sticky_member(
                &sticky_key,
                &pool,
                &self.sticky_clock,
                &self.sticky_eviction,
            ) {
                return Ok(member);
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
            st.record_sticky_member(sticky_key, chosen.clone(), access, &mut eviction);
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
    pub(in crate::runtime::group) async fn smart_dial_order(
        &self,
        group: &GroupDef,
        target_host: &str,
        protocol: &str,
    ) -> Vec<String> {
        let now = Instant::now();
        let state = self.state.read().await;
        let cursor = state.smart_cursor_value(&group.name);
        let (order, advance_cursor) =
            smart_order(group, target_host, protocol, &state, now, cursor);
        if advance_cursor {
            state.advance_smart_cursor(&group.name);
        }
        order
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
        let changed = state.set_url_test_winner(group, winner);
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
        let changed = state.set_smart_last_selected(group, member);
        drop(state);
        if changed {
            self.mark_group_runtime_dirty();
        }
        changed
    }
}
