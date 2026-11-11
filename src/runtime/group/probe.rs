use super::*;

pub(crate) const HTTP_PROBE_USER_AGENT: &str = concat!("Spike/", env!("CARGO_PKG_VERSION"));

mod admission;
mod targets;
pub(super) use admission::{
    Admission as ProbeAdmission, resume as resume_probe, waiting as waiting_for_probe,
};
pub(crate) use targets::ProbeTarget;
pub(super) use targets::collect_group_probe_targets;

pub(super) fn build_probe_owner_index(
    table: &PolicyTable,
) -> HashMap<(String, ProbeRouteIdentity), Vec<String>> {
    let mut owners = HashMap::new();
    for group in table.groups.values() {
        let mut seen = HashSet::new();
        let mut expanded = HashSet::new();
        let mut pending = group
            .members
            .iter()
            .chain(group.default_member.iter())
            .map(|name| (name.as_str(), 0u8))
            .collect::<VecDeque<_>>();
        // This is a conservative owner index, not a validated membership path.
        // Breadth-first traversal visits each group at its shortest depth;
        // target expansion and direct-owner projection still validate ancestry.
        while let Some((name, depth)) = pending.pop_front() {
            if depth >= MAX_POLICY_CHAIN_HOPS {
                continue;
            }
            if let Some(route) = probe_route_identity(table, name) {
                if seen.insert(route.clone()) {
                    owners
                        .entry((route.leaf.clone(), route))
                        .or_insert_with(Vec::new)
                        .push(group.name.clone());
                }
                continue;
            }
            let Some(nested) = table.find_group(name) else {
                continue;
            };
            if !expanded.insert(policy_identity_key(&nested.name)) {
                continue;
            }
            pending.extend(
                nested
                    .members
                    .iter()
                    .chain(nested.default_member.iter())
                    .map(|member| (member.as_str(), depth + 1)),
            );
        }
    }
    owners
}

pub(super) fn is_auto_group_kind(kind: GroupKind) -> bool {
    matches!(
        kind,
        GroupKind::UrlTest | GroupKind::Fallback | GroupKind::LoadBalance | GroupKind::Smart
    )
}

#[derive(Clone)]
pub(super) struct EffectiveGroupProbeHealth {
    pub(super) alive: bool,
    pub(super) rtt_ms: Option<u64>,
    pub(super) checked_at: Option<Instant>,
    pub(super) last_probe: Option<GroupProbeSnapshot>,
    pub(super) last_udp_probe: Option<GroupUdpProbeSnapshot>,
    pub(super) displayed_test: DisplayedTestResult,
}

pub(super) fn probe_route_identity(
    table: &PolicyTable,
    member: &str,
) -> Option<ProbeRouteIdentity> {
    let member = canonical_policy_name(table, member)?;
    let leaf = table.find_leaf(member)?;
    let underlying_entry = if matches!(leaf.outbound, Outbound::Direct | Outbound::Reject(_)) {
        None
    } else {
        leaf.underlying.as_deref().map(policy_identity_key)
    };
    Some(ProbeRouteIdentity {
        leaf: policy_identity_key(member),
        underlying_entry,
    })
}

pub(super) fn contextual_member_probe_health(
    table: &PolicyTable,
    group: &GroupDef,
    member: &str,
    cache: &mut ProbeProjection<'_>,
) -> Option<EffectiveGroupProbeHealth> {
    let mut visiting = vec![group.name.clone()];
    contextual_member_health(table, cache.state, group, member, &mut visiting, cache).map(
        |health| EffectiveGroupProbeHealth {
            alive: health.alive,
            rtt_ms: health.rtt_ms,
            checked_at: health.checked_at,
            last_probe: health.last_probe.clone(),
            last_udp_probe: health.last_udp_probe.clone(),
            displayed_test: health.displayed_test,
        },
    )
}

fn contextual_member_health(
    table: &PolicyTable,
    state: &GroupRuntimeState,
    owner: &GroupDef,
    member: &str,
    visiting: &mut Vec<String>,
    cache: &mut ProbeProjection<'_>,
) -> Option<MemberHealth> {
    if let Some(route) = probe_route_identity(table, member) {
        let mut path = visiting.clone();
        path.push(member.to_string());
        table.validate_probe_leaf_underlying(member, &path).ok()?;
        return state
            .health
            .get(&health_key(&owner.name, member))
            .or_else(|| state.probe_health.get(&route))
            .cloned();
    }
    let nested = table.find_group(member)?;
    if visiting.len() >= usize::from(MAX_POLICY_CHAIN_HOPS)
        || visiting
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&nested.name))
    {
        return None;
    }
    let key = cache.key(&nested.name, visiting);
    if let Some(health) = key.as_ref().and_then(|key| cache.get(key)) {
        return health;
    }
    #[cfg(test)]
    {
        cache.computed_groups += 1;
    }
    visiting.push(nested.name.clone());
    let mut projection = GroupRuntimeState::default();
    // Keep the nested group's actual choice without altering the child's state.
    let chosen = current_probe_choice(nested, state);
    if let Some(chosen) = &chosen {
        projection
            .selected
            .insert(nested.name.clone(), chosen.clone());
    }
    for candidate in nested.members.iter().chain(nested.default_member.iter()) {
        if chosen
            .as_ref()
            .is_some_and(|chosen| !chosen.eq_ignore_ascii_case(candidate))
        {
            continue;
        }
        if let Some(health) =
            contextual_member_health(table, state, nested, candidate, visiting, cache)
        {
            projection
                .health
                .insert(health_key(&nested.name, candidate), health);
        }
    }
    visiting.pop();
    let health = effective_group_probe_health(nested, &projection).map(|health| MemberHealth {
        decision: DecisionHealth {
            alive: health.alive,
            rtt_ms: health.rtt_ms,
            checked_at: health.checked_at,
            last_probe: health.last_probe,
            last_udp_probe: health.last_udp_probe,
            ..DecisionHealth::default()
        },
        displayed_test: health.displayed_test,
    });
    if let Some(key) = key {
        cache.insert(key, health.clone());
    }
    health
}

pub(super) fn effective_group_probe_health(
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
            displayed_test: health.displayed_test.clone(),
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
            displayed_test: health.displayed_test.clone(),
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
    let displayed_test = aggregate_displayed_tests(
        group
            .members
            .iter()
            .filter_map(|member| state.health.get(&health_key(&group.name, member)))
            .map(|health| &health.displayed_test),
    );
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
        displayed_test,
    })
}

fn aggregate_displayed_tests<'a>(
    tests: impl Iterator<Item = &'a DisplayedTestResult>,
) -> DisplayedTestResult {
    let tests = tests.collect::<Vec<_>>();
    DisplayedTestResult {
        tcp: aggregate_tcp_snapshots(tests.iter().filter_map(|test| test.tcp.as_ref())),
        udp: aggregate_udp_snapshots(tests.iter().filter_map(|test| test.udp.as_ref())),
    }
}

fn aggregate_tcp_snapshots<'a>(
    snapshots: impl Iterator<Item = &'a GroupProbeSnapshot>,
) -> Option<GroupProbeSnapshot> {
    let snapshots = snapshots.collect::<Vec<_>>();
    let checked_at_unix_ms = snapshots
        .iter()
        .map(|snapshot| snapshot.checked_at_unix_ms)
        .max()?;
    let successful = snapshots
        .iter()
        .filter(|snapshot| snapshot.ok)
        .filter_map(|snapshot| snapshot.latency_ms)
        .collect::<Vec<_>>();
    Some(GroupProbeSnapshot {
        ok: snapshots.iter().any(|snapshot| snapshot.ok),
        latency_ms: average_latency(&successful),
        checked_at_unix_ms,
    })
}

fn aggregate_udp_snapshots<'a>(
    snapshots: impl Iterator<Item = &'a GroupUdpProbeSnapshot>,
) -> Option<GroupUdpProbeSnapshot> {
    let snapshots = snapshots.collect::<Vec<_>>();
    let checked_at_unix_ms = snapshots
        .iter()
        .map(|snapshot| snapshot.checked_at_unix_ms)
        .max()?;
    let successful = snapshots
        .iter()
        .filter(|snapshot| snapshot.ok)
        .filter_map(|snapshot| snapshot.latency_ms)
        .collect::<Vec<_>>();
    Some(GroupUdpProbeSnapshot {
        ok: snapshots.iter().any(|snapshot| snapshot.ok),
        latency_ms: average_latency(&successful),
        checked_at_unix_ms,
    })
}

fn average_latency(samples: &[u64]) -> Option<u64> {
    (!samples.is_empty()).then(|| {
        let total = samples
            .iter()
            .map(|sample| u128::from(*sample))
            .sum::<u128>();
        u64::try_from(total / samples.len() as u128).unwrap_or(u64::MAX)
    })
}

/// Nested groups under `root`, children before parents (post-order).
pub(super) fn collect_nested_groups(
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

pub(super) fn collect_nested_groups_into(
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

pub(super) fn group_has_probe_samples(group: &GroupDef, state: &GroupRuntimeState) -> bool {
    group.members.iter().any(|member| {
        state
            .health
            .get(&health_key(&group.name, member))
            .is_some_and(|health| health.checked_at.is_some())
    })
}

/// Pick the best member for smart reselection from probe health.
/// Returns `None` when no member has a real probe sample yet.
pub(super) fn probe_based_winner(group: &GroupDef, state: &GroupRuntimeState) -> Option<String> {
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

/// Probe order for a batch: targets on the current selection path start first,
/// deepest match first; the rest keep their configured order. The indexes are
/// the configured positions, so results can still be reported in that order.
pub(crate) fn selection_first(
    targets: Vec<ProbeTarget>,
    selection: &[String],
) -> Vec<(usize, ProbeTarget)> {
    let mut ordered = targets.into_iter().enumerate().collect::<Vec<_>>();
    ordered.sort_by_key(|(_, target)| {
        std::cmp::Reverse(
            target
                .paths
                .iter()
                .map(|path| {
                    path.iter()
                        .zip(selection)
                        .take_while(|(step, selected)| step.eq_ignore_ascii_case(selected))
                        .count()
                })
                .max()
                .unwrap_or(0),
        )
    });
    ordered
}

/// Flat global leaf pool: up to [`GROUP_PROBE_CONCURRENCY`] probes in flight.
///
/// When `on_result` is set it is invoked as each leaf finishes (unordered).
pub(crate) async fn probe_leaves_pooled(
    engine: &Arc<PolicyEngine>,
    group: &Arc<GroupDef>,
    leaves: Vec<ProbeTarget>,
    selection: &[String],
    resolver: Option<Arc<DnsResolver>>,
    mut on_result: Option<&mut (dyn FnMut(GroupProbeResult) + Send)>,
) -> Result<Vec<GroupProbeResult>> {
    if leaves.is_empty() {
        return Ok(Vec::new());
    }

    let mut pending = selection_first(leaves, selection).into_iter();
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
    target: ProbeTarget,
    resolver: Option<Arc<DnsResolver>>,
) {
    let engine = Arc::clone(engine);
    let group = Arc::clone(group);
    crate::runtime::dns::spawn_connector_task_in(
        probes,
        crate::runtime::dns::inherit_connector_dns(async move {
            let started = Instant::now();
            let (outcome, udp) = engine
                .probe_target_health(group.as_ref(), &target, resolver)
                .await;
            let member = target.member;
            let result = match outcome {
                Ok(latency_ms) => GroupProbeResult {
                    member,
                    paths: target.paths,
                    underlying: target.leaf.underlying,
                    ok: true,
                    latency_ms: Some(latency_ms),
                    error: None,
                    udp,
                },
                Err(error) => GroupProbeResult {
                    member,
                    paths: target.paths,
                    underlying: target.leaf.underlying,
                    ok: false,
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                    error: Some(probe_error_detail(&error)),
                    udp,
                },
            };
            (index, result)
        }),
    );
}

pub(super) fn probe_error_detail(error: &anyhow::Error) -> String {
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

pub(super) fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub(super) fn duration_millis(duration: Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}

pub(super) fn instant_from_unix_ms(saved: u64, now: Instant, now_unix_ms: u64) -> Option<Instant> {
    now.checked_sub(Duration::from_millis(now_unix_ms.saturating_sub(saved)))
}

pub(super) fn unix_ms_for_instant(at: Instant, now: Instant, now_unix_ms: u64) -> u64 {
    now_unix_ms.saturating_sub(now.saturating_duration_since(at).as_millis() as u64)
}

pub(super) fn configured_group_member<'a>(group: &'a GroupDef, member: &str) -> Option<&'a str> {
    group
        .members
        .iter()
        .chain(group.default_member.iter())
        .find(|candidate| candidate.eq_ignore_ascii_case(member))
        .map(String::as_str)
}

pub(super) fn restore_group_choice(
    choices: &mut HashMap<String, String>,
    group: &GroupDef,
    saved: Option<&str>,
) {
    if let Some(member) = saved.and_then(|member| configured_group_member(group, member)) {
        choices.insert(group.name.clone(), member.to_string());
    }
}

pub(super) fn retransmission_source_from_str(value: &str) -> TcpRetransmissionSource {
    match value {
        "linux-tcp-info" => TcpRetransmissionSource::LinuxTcpInfo,
        "macos-tcp-connection-info" => TcpRetransmissionSource::MacosTcpConnectionInfo,
        "windows-tcp-info" => TcpRetransmissionSource::WindowsTcpInfo,
        "unsupported-platform" => TcpRetransmissionSource::UnsupportedPlatform,
        "unsupported-transport" => TcpRetransmissionSource::UnsupportedTransport,
        "sampling-error" => TcpRetransmissionSource::SamplingError,
        _ => TcpRetransmissionSource::NotObserved,
    }
}

pub(super) fn health_key(group: &str, member: &str) -> String {
    format!("{group}\\0{member}")
}

fn current_probe_choice(group: &GroupDef, state: &GroupRuntimeState) -> Option<String> {
    if let Some(selected) = state.selected.get(&group.name) {
        return Some(selected.clone());
    }
    let view = avoidance_view(group, state);
    let avoiding = matches!(view, Cow::Owned(_));
    let group: &GroupDef = &view;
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
        GroupKind::UrlTest => url_test_first(group, state).cloned(),
        GroupKind::Smart => state
            .smart_last_selected
            .get(&group.name)
            .filter(|member| !avoiding || !state.is_avoided(member))
            .cloned()
            .or_else(|| group.members.first().cloned())
            .or_else(|| group.default_member.clone()),
        GroupKind::LoadBalance => None,
    }
}

pub(super) fn migrate_group_choice(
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

pub(super) fn probe_test_url<'a>(leaf: &'a LeafPolicy, global: &'a str) -> &'a str {
    leaf.test_url.as_deref().unwrap_or(global)
}

pub(super) fn uses_native_tailscale_probe(leaf: &LeafPolicy) -> bool {
    matches!(
        &leaf.outbound,
        Outbound::Tailscale(config) if leaf.test_url.is_none() && config.uses_native_probe()
    )
}

pub(super) fn uses_native_wireguard_probe(leaf: &LeafPolicy) -> bool {
    matches!(
        &leaf.outbound,
        Outbound::WireGuard(config) if leaf.test_url.is_none() && config.uses_native_probe()
    )
}

pub(super) fn probe_timeout(leaf: &LeafPolicy, global: Duration) -> Duration {
    // Group `timeout=` filters candidates by their measured score; it never
    // changes the wall-clock budget of an individual probe.
    leaf.test_timeout.unwrap_or(global)
}

pub(super) fn fnv_hash(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub(super) fn choose_random_load_balance_member(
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
/// See `docs/decisions/004-proxy-test-semantics.md`.
pub(super) async fn probe_policy_url(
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

pub(super) async fn probe_policy_without_group(
    engine: &Arc<PolicyEngine>,
    policy: &str,
    test_url: &str,
    resolver: Option<Arc<DnsResolver>>,
) -> Result<u64> {
    let ProbeUrl {
        host,
        port,
        path,
        authority,
        absolute,
        https: is_https_url,
    } = ProbeUrl::parse(test_url)?;
    let resolved_addresses = resolver.clone().map_or_else(
        || ResolvedAddresses::Unresolved,
        ResolvedAddresses::deferred,
    );
    let (stream, forward) = if is_https_url {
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
    let target = if forward.is_some() { &absolute } else { &path };
    let req = build_probe_request(target, &authority, forward.as_ref());
    measure_probe_rounds(
        prepare_probe_stream(stream, &host, is_https_url),
        &req,
        policy,
    )
    .await
}

pub(crate) async fn http_probe_once(
    engine: &Arc<PolicyEngine>,
    policy: &str,
    url: &str,
    resolver: Arc<DnsResolver>,
) -> Result<(u16, u64, Vec<(String, String)>)> {
    let ProbeUrl {
        host,
        port,
        path,
        authority,
        absolute,
        https,
    } = ProbeUrl::parse(url)?;
    let started = Instant::now();
    let addresses = ResolvedAddresses::deferred(resolver.clone());
    let (stream, forward) = if https {
        let stream = engine
            .dial_with_resolution(policy, &host, port, addresses, Some(resolver), None)
            .await?;
        (stream, None)
    } else {
        let dial = engine
            .dial_http_with_resolution(policy, &host, port, addresses, Some(resolver), None)
            .await?;
        (dial.stream, dial.forward)
    };
    let target = if forward.is_some() { &absolute } else { &path };
    let request = build_probe_request_with_user_agent(
        target,
        &authority,
        forward.as_ref(),
        HTTP_PROBE_USER_AGENT,
    );
    let mut stream = prepare_probe_stream(stream, &host, https).await?;
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let raw_headers = read_http_response_headers(&mut stream).await?;
    let latency_ms = (started.elapsed().as_millis() as u64).max(1);
    let mut lines = raw_headers.lines();
    let status_line = lines.next().context("probe response missing status line")?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .context("probe response missing status")?
        .parse()?;
    let headers = lines
        .take_while(|line| !line.trim().is_empty())
        .filter_map(|line| line.trim_end_matches('\r').split_once(':'))
        .map(|(name, value)| (name.to_string(), value.trim_start().to_string()))
        .collect();
    Ok((status, latency_ms, headers))
}

pub(super) async fn fetch_policy_external_ip(
    engine: &Arc<PolicyEngine>,
    policy: &str,
    url: &str,
    resolver: Arc<DnsResolver>,
) -> Result<(IpAddr, u64)> {
    use http_body_util::{BodyExt, Empty};
    use hyper_util::rt::TokioIo;

    const MAX_IP_BODY: usize = 64;
    let ProbeUrl {
        host,
        port,
        path,
        authority,
        absolute,
        https,
    } = ProbeUrl::parse(url)?;
    let started = Instant::now();
    let addresses = ResolvedAddresses::deferred(Arc::clone(&resolver));
    let (stream, forward) = if https {
        let stream = engine
            .dial_with_resolution(policy, &host, port, addresses, Some(resolver), None)
            .await?;
        (stream, None)
    } else {
        let dial = engine
            .dial_http_with_resolution(policy, &host, port, addresses, Some(resolver), None)
            .await?;
        (dial.stream, dial.forward)
    };
    let stream = prepare_probe_stream(stream, &host, https).await?;
    let target = if forward.is_some() { &absolute } else { &path };
    let configured_headers = forward
        .as_ref()
        .map_or(&[][..], |item| item.headers.as_slice());
    let replaces = |name: &str| {
        configured_headers
            .iter()
            .any(|header| header.name.eq_ignore_ascii_case(name))
    };
    let mut request = hyper::Request::builder()
        .method(hyper::Method::GET)
        .uri(target.as_str());
    if !replaces("host") {
        request = request.header(hyper::header::HOST, authority.as_str());
    }
    if !replaces("user-agent") {
        request = request.header(hyper::header::USER_AGENT, HTTP_PROBE_USER_AGENT);
    }
    if !replaces("accept") {
        request = request.header(hyper::header::ACCEPT, "text/plain");
    }
    if !replaces("connection") {
        request = request.header(hyper::header::CONNECTION, "close");
    }
    if !replaces("proxy-authorization")
        && let Some(forward) = &forward
        && let (Some(username), Some(password)) =
            (forward.username.as_deref(), forward.password.as_deref())
    {
        let token =
            crate::runtime::outbound::base64_encode_basic(&format!("{username}:{password}"));
        request = request.header(hyper::header::PROXY_AUTHORIZATION, format!("Basic {token}"));
    }
    for header in configured_headers {
        request = request.header(header.name.as_str(), header.value.as_str());
    }
    let request = request
        .body(Empty::<bytes::Bytes>::new())
        .context("build external IP request")?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .context("external IP HTTP handshake")?;
    let _connection = AbortHttpConnection(crate::runtime::dns::spawn_connector_task(async move {
        let _ = connection.await;
    }));
    let response = sender
        .send_request(request)
        .await
        .context("external IP response")?;
    ensure!(
        response.status() == hyper::StatusCode::OK,
        "external IP endpoint returned {}",
        response.status()
    );
    let mut body = Vec::new();
    let mut incoming = response.into_body();
    while let Some(frame) = incoming.frame().await {
        let frame = frame.context("external IP body")?;
        if let Some(data) = frame.data_ref() {
            ensure!(
                body.len().saturating_add(data.len()) <= MAX_IP_BODY,
                "external IP response exceeds {MAX_IP_BODY} bytes"
            );
            body.extend_from_slice(data);
        }
    }
    let ip = std::str::from_utf8(&body)
        .context("external IP response is not UTF-8")?
        .trim()
        .parse::<IpAddr>()
        .context("external IP response is not an IP address")?;
    Ok((ip, (started.elapsed().as_millis() as u64).max(1)))
}

struct AbortHttpConnection(tokio::task::JoinHandle<()>);

impl Drop for AbortHttpConnection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) async fn probe_policy(
    engine: &Arc<PolicyEngine>,
    target: &ProbeTarget,
    test_url: &str,
    resolver: Option<Arc<DnsResolver>>,
) -> Result<u64> {
    let policy = &target.member;
    let ProbeUrl {
        host,
        port,
        path,
        authority,
        absolute,
        https: is_https_url,
    } = ProbeUrl::parse(test_url)?;
    let resolved_addresses = resolver.clone().map_or_else(
        || ResolvedAddresses::Unresolved,
        ResolvedAddresses::deferred,
    );
    let chain = target
        .paths
        .first()
        .cloned()
        .context("probe target has no membership path")?;
    let context = DialContext {
        target_addresses: resolved_addresses,
        probe_resolver: resolver,
        proxy_target: None,
    };
    // Connector setup (TCP/TLS/proxy handshake) — outside measured RTT.
    let started = Instant::now();
    let dial = with_dial_deadline(engine.dial_options().timeout, policy, &host, port, async {
        if is_https_url {
            engine
                .dial_leaf(policy, &target.leaf, &host, port, chain, context)
                .await
                .map(|stream| HttpDial {
                    stream,
                    forward: None,
                })
        } else {
            engine
                .dial_http_leaf(policy, &target.leaf, &host, port, chain, context)
                .await
        }
    })
    .await;
    engine.metrics.observe_outbound_connect(started.elapsed());
    let dial = dial.with_context(|| format!("probe policy `{policy}`"))?;
    let (stream, forward) = (dial.stream, dial.forward);
    let target = if forward.is_some() { &absolute } else { &path };
    let req = build_probe_request(target, &authority, forward.as_ref());
    measure_probe_rounds(
        prepare_probe_stream(stream, &host, is_https_url),
        &req,
        policy,
    )
    .await
}

async fn prepare_probe_stream(stream: AnyStream, host: &str, https: bool) -> Result<AnyStream> {
    if https {
        wrap_probe_tls(stream, host).await
    } else {
        Ok(stream)
    }
}

async fn measure_probe_rounds(
    setup: impl std::future::Future<Output = Result<AnyStream>>,
    req: &str,
    policy: &str,
) -> Result<u64> {
    // Await TLS setup inside the caller's total timeout, before starting the RTT clock.
    let mut stream = setup.await?;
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

pub(super) async fn probe_udp_policy(
    engine: &Arc<PolicyEngine>,
    policy: &ProbeTarget,
    target: &crate::runtime::general::UdpProbeTarget,
    probe_timeout: Duration,
    resolver: Option<Arc<DnsResolver>>,
) -> Result<u64> {
    probe_udp_target_at_port(engine, policy, target, 53, probe_timeout, resolver).await
}

pub(super) async fn probe_udp_resolved_policy(
    engine: &Arc<PolicyEngine>,
    policy: &str,
    leaf: LeafPolicy,
    target: &crate::runtime::general::UdpProbeTarget,
    server_port: u16,
    probe_timeout: Duration,
    resolver: Option<Arc<DnsResolver>>,
) -> Result<u64> {
    resume_probe().await;
    let datagram = crate::runtime::udp_relay::open_leaf_probe_datagram(
        engine,
        policy,
        leaf,
        vec![policy.to_string()],
        probe_timeout,
        engine.dial_options(),
        resolver,
    )
    .await
    .with_context(|| format!("open UDP probe policy `{policy}`"))?;
    measure_udp_dns_probe(datagram, policy, target, server_port).await
}

async fn probe_udp_target_at_port(
    engine: &Arc<PolicyEngine>,
    policy: &ProbeTarget,
    target: &crate::runtime::general::UdpProbeTarget,
    server_port: u16,
    probe_timeout: Duration,
    resolver: Option<Arc<DnsResolver>>,
) -> Result<u64> {
    resume_probe().await;
    let datagram = crate::runtime::udp_relay::open_leaf_probe_datagram(
        engine,
        &policy.member,
        policy.leaf.clone(),
        policy
            .paths
            .first()
            .cloned()
            .context("probe target has no membership path")?,
        probe_timeout,
        engine.dial_options(),
        resolver,
    )
    .await;
    let policy = &policy.member;
    let datagram = datagram.with_context(|| format!("open UDP probe policy `{policy}`"))?;
    measure_udp_dns_probe(datagram, policy, target, server_port).await
}

async fn measure_udp_dns_probe(
    mut datagram: crate::runtime::udp_relay::PolicyDatagram,
    policy: &str,
    target: &crate::runtime::general::UdpProbeTarget,
    server_port: u16,
) -> Result<u64> {
    let server = target.server.to_string();
    let query = crate::runtime::dns::build_probe_query(&target.hostname)?;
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

#[cfg(test)]
pub(super) async fn probe_udp_policy_at_port(
    engine: &Arc<PolicyEngine>,
    group: Option<&GroupDef>,
    policy: &str,
    target: &crate::runtime::general::UdpProbeTarget,
    server_port: u16,
    probe_timeout: Duration,
    resolver: Option<Arc<DnsResolver>>,
) -> Result<u64> {
    let resolved = if let Some(group) = group {
        let targets = engine
            .expand_group_probe_targets(
                group,
                group
                    .members
                    .iter()
                    .chain(group.default_member.iter())
                    .cloned()
                    .collect(),
            )
            .await?;
        let mut candidates = targets
            .into_iter()
            .filter(|target| target.member.eq_ignore_ascii_case(policy));
        let resolved = candidates.next().context("unknown UDP probe target")?;
        ensure!(candidates.next().is_none(), "ambiguous UDP probe target");
        resolved
    } else {
        let member = canonical_policy_name(engine.table(), policy)
            .context("unknown UDP probe policy")?
            .to_string();
        let leaf = engine
            .table()
            .find_leaf(&member)
            .context("UDP probe policy is not a leaf")?
            .clone();
        let route = probe_route_identity(engine.table(), &member)
            .context("UDP probe policy is not a leaf")?;
        let state = engine.state.read().await;
        ProbeTarget {
            network_epoch: state.network_epoch,
            transport_revision: state.probe_route_revision(&route),
            automatic_transport_revision: state.automatic_probe_route_revision(&route),
            route,
            paths: vec![vec![member.clone()]],
            member,
            leaf,
            validation_error: None,
        }
    };
    probe_udp_target_at_port(
        engine,
        &resolved,
        target,
        server_port,
        probe_timeout,
        resolver,
    )
    .await
}

pub(super) fn build_probe_request(
    target: &str,
    host: &str,
    forward: Option<&HttpForwardMetadata>,
) -> String {
    build_probe_request_with_user_agent(target, host, forward, "Surge iOS/3020")
}

fn build_probe_request_with_user_agent(
    target: &str,
    host: &str,
    forward: Option<&HttpForwardMetadata>,
    user_agent: &str,
) -> String {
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
        req.push_str(&format!("User-Agent: {user_agent}\r\n"));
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
pub(super) async fn read_http_response_headers<S>(stream: &mut S) -> Result<String>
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
pub(super) fn response_allows_connection_reuse(headers: &str) -> bool {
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

pub(super) fn validate_http_status_line(line: &str) -> Result<()> {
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

async fn wrap_probe_tls(stream: AnyStream, host: &str) -> Result<AnyStream> {
    // Origin verification is independent of the proxy's TLS settings.
    crate::runtime::transport::tls::wrap_tls_stream_proxy_configured(
        stream,
        host,
        None,
        false,
        None,
        &["http/1.1".to_string()],
        None,
    )
    .await
    .context("probe origin TLS handshake")
}

struct ProbeUrl {
    host: String,
    port: u16,
    path: String,
    authority: String,
    absolute: String,
    https: bool,
}

impl ProbeUrl {
    fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        ensure!(
            !input
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '\\'),
            "probe URL contains whitespace, a control character or a backslash"
        );
        let (_, rest) = input
            .split_once("://")
            .context("probe URL must be absolute")?;
        ensure!(
            !rest.is_empty() && !rest.starts_with(['/', '?', '#']),
            "probe URL is missing its authority"
        );
        // Do not include the input in errors: it may contain credentials.
        let mut url = reqwest::Url::parse(input).context("invalid probe URL")?;
        ensure!(
            matches!(url.scheme(), "http" | "https"),
            "probe URL must use HTTP or HTTPS"
        );
        ensure!(
            url.username().is_empty() && url.password().is_none(),
            "probe URL must not contain credentials"
        );
        let https = url.scheme() == "https";
        let raw_host = url.host_str().context("probe URL is missing its host")?;
        let host = raw_host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = url
            .port_or_known_default()
            .context("probe URL is missing its port")?;
        ensure!(port != 0, "probe URL port must be nonzero");
        let mut authority = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        if port != if https { 443 } else { 80 } {
            authority.push_str(&format!(":{port}"));
        }
        let mut path = url.path().to_string();
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        url.set_fragment(None);
        Ok(Self {
            host,
            port,
            path,
            authority,
            absolute: url.to_string(),
            https,
        })
    }
}

pub(super) fn parse_http_url_ex(url: &str) -> Result<(String, u16, String, bool)> {
    let url = ProbeUrl::parse(url)?;
    Ok((url.host, url.port, url.path, url.https))
}

pub(crate) fn validate_probe_url(url: &str) -> Result<()> {
    ProbeUrl::parse(url).map(|_| ())
}

#[cfg(test)]
mod round_tests {
    use super::*;

    #[tokio::test]
    async fn trusted_https_rounds_measure_http_rtt_not_tls_setup() {
        let certificate =
            rcgen::generate_simple_self_signed(vec!["probe.example.test".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.cert.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut client_config = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.cert.der().clone()],
                rustls_pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let client_config = Arc::new(client_config);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let url = ProbeUrl::parse("https://probe.example.test:8443/probe?check=1").unwrap();
        let request = build_probe_request(&url.path, &url.authority, None);
        for reuse in [false, true] {
            let (client, server) = tokio::io::duplex(16 * 1024);
            let acceptor = acceptor.clone();
            let expected = request.clone();
            let server = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(750)).await;
                let mut stream = acceptor.accept(server).await.unwrap();
                assert_eq!(
                    stream.get_ref().1.alpn_protocol(),
                    Some(b"http/1.1".as_slice())
                );
                for round in 0..if reuse { 2 } else { 1 } {
                    let mut received = vec![0; expected.len()];
                    stream.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, expected.as_bytes());
                    tokio::time::sleep(Duration::from_millis(if round == 0 { 400 } else { 75 }))
                        .await;
                    let response = if reuse {
                        b"HTTP/1.1 204 No Content\r\n\r\n".as_slice()
                    } else {
                        b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".as_slice()
                    };
                    stream.write_all(response).await.unwrap();
                    stream.flush().await.unwrap();
                }
            });
            let started = Instant::now();
            let setup = async {
                let connector = tokio_rustls::TlsConnector::from(client_config.clone());
                let stream = connector
                    .connect(
                        rustls_pki_types::ServerName::try_from(url.host.clone()).unwrap(),
                        client,
                    )
                    .await?;
                Ok(AnyStream::new(stream))
            };
            let result = timeout(
                Duration::from_secs(3),
                measure_probe_rounds(setup, &request, "mock-policy"),
            )
            .await
            .unwrap()
            .unwrap();
            let expected_rtt = if reuse { 75 } else { 400 };
            assert!(
                (expected_rtt..expected_rtt + 200).contains(&result),
                "RTT: {result}"
            );
            assert!(started.elapsed() >= Duration::from_millis(if reuse { 1225 } else { 1150 }));
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn https_handshake_is_bounded_by_total_probe_timeout() {
        let (client, mut server) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move {
            // A stalled TLS peer must receive ClientHello, never a plaintext HEAD.
            assert_eq!(server.read_u8().await.unwrap(), 0x16);
            std::future::pending::<()>().await;
        });
        let started = Instant::now();
        assert!(
            timeout(
                Duration::from_millis(100),
                measure_probe_rounds(
                    prepare_probe_stream(AnyStream::new(client), "probe.example.test", true),
                    "HEAD / HTTP/1.1\r\n\r\n",
                    "mock-policy",
                )
            )
            .await
            .is_err()
        );
        assert!(started.elapsed() >= Duration::from_millis(100));
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn successful_first_round_survives_second_round_eof_or_timeout() {
        const REQUEST: &[u8] = b"HEAD / HTTP/1.1\r\nHost: probe.example.test\r\n\r\n";
        for stalled in [false, true] {
            let (client, mut server) = tokio::io::duplex(1024);
            let task = tokio::spawn(async move {
                let mut request = vec![0; REQUEST.len()];
                server.read_exact(&mut request).await.unwrap();
                assert_eq!(request, REQUEST);
                server
                    .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                    .await
                    .unwrap();
                server.read_exact(&mut request).await.unwrap();
                assert_eq!(request, REQUEST);
                if stalled {
                    server.write_all(b"HTTP/1.1").await.unwrap();
                    std::future::pending::<()>().await;
                }
            });
            let result = timeout(
                Duration::from_secs(7),
                measure_probe_rounds(
                    std::future::ready(Ok(AnyStream::new(client))),
                    std::str::from_utf8(REQUEST).unwrap(),
                    "mock-policy",
                ),
            )
            .await
            .unwrap();
            assert!(result.unwrap() >= 1);
            if stalled {
                task.abort();
                let _ = task.await;
            } else {
                task.await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn failed_first_round_remains_a_failure() {
        let (client, server) = tokio::io::duplex(1024);
        drop(server);
        assert!(
            measure_probe_rounds(
                std::future::ready(Ok(AnyStream::new(client))),
                "HEAD / HTTP/1.1\r\n\r\n",
                "mock-policy"
            )
            .await
            .is_err()
        );
    }
}

#[cfg(test)]
mod url_tests {
    use super::*;

    #[test]
    fn probe_url_preserves_query_and_authority_without_fragment() {
        for (input, host, port, authority, path) in [
            (
                "https://probe.example.test?check=1#client",
                "probe.example.test",
                443,
                "probe.example.test",
                "/?check=1",
            ),
            (
                "http://probe.example.test:8080/check",
                "probe.example.test",
                8080,
                "probe.example.test:8080",
                "/check",
            ),
            (
                "https://[2001:db8::1]:8443/?a=b",
                "2001:db8::1",
                8443,
                "[2001:db8::1]:8443",
                "/?a=b",
            ),
            ("http://[::1]/", "::1", 80, "[::1]", "/"),
        ] {
            let parsed = ProbeUrl::parse(input).unwrap();
            assert_eq!(parsed.host, host);
            assert_eq!(parsed.port, port);
            assert_eq!(parsed.authority, authority);
            assert_eq!(parsed.path, path);
            assert!(!parsed.absolute.contains('#'));
            let request = build_probe_request(&parsed.path, &parsed.authority, None);
            assert!(request.starts_with(&format!("HEAD {path} HTTP/1.1\r\n")));
            assert!(request.contains(&format!("\r\nHost: {authority}\r\n")));
        }
    }

    #[test]
    fn probe_url_rejects_invalid_or_credentialed_inputs() {
        for input in [
            "probe.example.test/check",
            "ftp://probe.example.test/check",
            "http:///check",
            "https://",
            "https://probe.example.test:65536/",
            "http://probe.example.test:0/",
            "http://probe.example.test:invalid/",
            "http://mock-user:mock-secret@probe.example.test/",
            "http://probe.example.test/a b",
            "http://probe.example.test/\r\nInjected: true",
            "http://probe.example.test\\path",
        ] {
            let error = ProbeUrl::parse(input).err().expect("invalid URL accepted");
            assert!(!format!("{error:#}").contains("mock-secret"));
        }
    }
}

#[cfg(test)]
mod tls_tests {
    use super::*;

    #[tokio::test]
    async fn probe_origin_starts_tls_and_rejects_plaintext_http() {
        let (client, mut server) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move {
            let mut header = [0u8; 5];
            server.read_exact(&mut header).await.unwrap();
            assert_eq!(header[0], 22, "expected TLS handshake, not a HEAD request");
            assert_eq!(header[1], 3);
            server
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
        });
        let result = timeout(
            Duration::from_secs(2),
            wrap_probe_tls(AnyStream::new(client), "probe.example.test"),
        )
        .await
        .unwrap();
        assert!(result.is_err());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn probe_origin_rejects_untrusted_certificate() {
        let certified =
            rcgen::generate_simple_self_signed(vec!["probe.example.test".into()]).unwrap();
        let key = rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key.into())
        .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let (client, server) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move { acceptor.accept(server).await });
        let result = timeout(
            Duration::from_secs(2),
            wrap_probe_tls(AnyStream::new(client), "probe.example.test"),
        )
        .await
        .unwrap();
        let error = result.err().expect("untrusted origin accepted");
        assert!(format!("{error:#}").contains("certificate"), "{error:#}");
        server.abort();
        let _ = server.await;
    }
}
