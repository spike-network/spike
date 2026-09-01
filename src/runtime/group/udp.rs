use super::*;

impl PolicyEngine {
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
}
