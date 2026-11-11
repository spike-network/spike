use super::*;

#[derive(Debug, Clone)]
struct SmartCandidate {
    member: String,
    score: Option<f64>,
    priority: f64,
    use_score: f64,
    probe_rtt: Option<u64>,
    cooling: bool,
}

enum UrlTestRank {
    Healthy(u64),
    Unknown,
    Unavailable,
}

fn url_test_rank(group: &GroupDef, health: Option<&MemberHealth>) -> UrlTestRank {
    match health {
        Some(health)
            if health.alive
                && health
                    .rtt_ms
                    .is_some_and(|rtt| group_accepts_probe_score(group, rtt)) =>
        {
            UrlTestRank::Healthy(health.rtt_ms.unwrap())
        }
        Some(health) if health.rtt_ms.is_some() || health.in_cooldown() || !health.alive => {
            UrlTestRank::Unavailable
        }
        _ => UrlTestRank::Unknown,
    }
}

pub(super) fn url_test_first<'a>(
    group: &'a GroupDef,
    state: &GroupRuntimeState,
) -> Option<&'a String> {
    let mut best: Option<(&String, u64)> = None;
    let mut current = None;
    let mut unknown = None;
    let mut unavailable = None;
    let winner = state.url_test_winner.get(&group.name);
    let mut key = health_key(&group.name, "");
    let prefix_len = key.len();
    for member in &group.members {
        key.truncate(prefix_len);
        key.push_str(member);
        match url_test_rank(group, state.health.get(&key)) {
            UrlTestRank::Healthy(rtt) => {
                if best.is_none_or(|(_, best_rtt)| rtt < best_rtt) {
                    best = Some((member, rtt));
                }
                if winner == Some(member) {
                    current = Some((member, rtt));
                }
            }
            UrlTestRank::Unknown => {
                unknown.get_or_insert(member);
            }
            UrlTestRank::Unavailable => {
                unavailable.get_or_insert(member);
            }
        }
    }
    if let Some((member, rtt)) = current
        && best.is_some_and(|(_, best_rtt)| rtt <= best_rtt.saturating_add(group.tolerance_ms))
    {
        return Some(member);
    }
    best.map(|(member, _)| member)
        .or(unknown)
        .or(unavailable)
        .or(group.default_member.as_ref())
}

pub(super) fn url_test_order(group: &GroupDef, state: &GroupRuntimeState) -> Vec<String> {
    let mut good: Vec<(String, u64)> = Vec::new();
    let mut unknown: Vec<String> = Vec::new();
    let mut unavailable: Vec<String> = Vec::new();
    for member in &group.members {
        let key = health_key(&group.name, member);
        match url_test_rank(group, state.health.get(&key)) {
            UrlTestRank::Healthy(rtt) => {
                good.push((member.clone(), rtt));
            }
            UrlTestRank::Unavailable => {
                unavailable.push(member.clone());
            }
            UrlTestRank::Unknown => unknown.push(member.clone()),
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

pub(super) fn group_accepts_probe_score(group: &GroupDef, rtt_ms: u64) -> bool {
    group
        .timeout
        .is_none_or(|limit| Duration::from_millis(rtt_ms) < limit)
}

pub(super) fn subnet_group_member(group: &GroupDef) -> Option<String> {
    match group.subnet_network.as_deref() {
        Some(network) => subnet_group_member_for(group, network),
        None => subnet_group_member_for(group, &crate::runtime::network::current()),
    }
}

pub(super) fn subnet_group_member_for(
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

/// The members an automatic group may choose from while avoidance applies.
/// Avoided members drop out only when another member is still usable; with
/// nothing else left the group keeps its full membership.
pub(super) fn avoidance_view<'a>(
    group: &'a GroupDef,
    state: &GroupRuntimeState,
) -> Cow<'a, GroupDef> {
    if state.avoided_members.is_empty() || !group.kind.honors_avoidance() {
        return Cow::Borrowed(group);
    }
    let (avoided, kept): (Vec<&String>, Vec<&String>) = group
        .members
        .iter()
        .partition(|member| state.is_avoided(member));
    if avoided.is_empty()
        || !kept
            .iter()
            .any(|member| group_member_is_available(group, state, member))
    {
        return Cow::Borrowed(group);
    }
    let mut view = group.clone();
    view.members = kept.into_iter().cloned().collect();
    Cow::Owned(view)
}

/// Move usable, non-avoided members ahead of everything else while keeping
/// the relative order, so avoided members remain a last resort for dialing.
pub(super) fn prefer_unavoided(
    group: &GroupDef,
    state: &GroupRuntimeState,
    order: Vec<String>,
) -> Vec<String> {
    if !matches!(avoidance_view(group, state), Cow::Owned(_)) {
        return order;
    }
    let (preferred, rest): (Vec<String>, Vec<String>) = order.into_iter().partition(|member| {
        !state.is_avoided(member) && group_member_is_available(group, state, member)
    });
    preferred.into_iter().chain(rest).collect()
}

pub(super) fn group_member_is_available(
    group: &GroupDef,
    state: &GroupRuntimeState,
    member: &str,
) -> bool {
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

pub(super) fn smart_order(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    fn test_group() -> GroupDef {
        let profile = parse_str(
            "[Proxy]\nA=direct\nB=direct\nC=direct\n[Proxy Group]\nAuto=url-test,A,B,C\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        PolicyTable::from_profile(&profile)
            .unwrap()
            .find_group("Auto")
            .unwrap()
            .clone()
    }

    #[test]
    #[ignore = "release-only local cost measurement; no network I/O"]
    fn url_test_first_cost() {
        for size in [500, 2000] {
            let mut group = test_group();
            group.members = (0..size).map(|index| format!("Node{index:04}")).collect();
            let mut state = GroupRuntimeState::default();
            for (index, member) in group.members.iter().enumerate() {
                state.health.insert(
                    health_key(&group.name, member),
                    MemberHealth {
                        decision: DecisionHealth {
                            rtt_ms: Some((index * 37 % 127 + 1) as u64),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                );
            }
            assert_eq!(
                url_test_first(&group, &state),
                url_test_order(&group, &state).first()
            );
            let mut sorted = Vec::new();
            let mut scanned = Vec::new();
            for _ in 0..5 {
                for (full_order, samples) in [(true, &mut sorted), (false, &mut scanned)] {
                    let started = Instant::now();
                    for _ in 0..1000 {
                        let group = std::hint::black_box(&group);
                        let state = std::hint::black_box(&state);
                        let selected = if full_order {
                            url_test_order(group, state).into_iter().next()
                        } else {
                            url_test_first(group, state).cloned()
                        };
                        std::hint::black_box(selected);
                    }
                    samples.push(started.elapsed().as_nanos() / 1000);
                }
            }
            sorted.sort_unstable();
            scanned.sort_unstable();
            eprintln!(
                "url_test_first members={size} sort_median_ns={} scan_median_ns={} sort_samples_ns={sorted:?} scan_samples_ns={scanned:?}",
                sorted[2], scanned[2]
            );
        }
    }

    #[test]
    fn url_test_first_matches_complete_order() {
        let mut group = test_group();
        // Vary key lengths to exercise reuse of the health-key buffer.
        group.name = "Auto\\0Group".into();
        group.members = vec!["LongMemberName".into(), "B".into(), "CC".into()];
        let mut states = vec![None, Some(MemberHealth::default())];
        for rtt in [0, 10, 11, 20, u64::MAX] {
            states.push(Some(MemberHealth {
                decision: DecisionHealth {
                    rtt_ms: Some(rtt),
                    ..Default::default()
                },
                ..Default::default()
            }));
        }
        for rtt_ms in [None, Some(1)] {
            states.push(Some(MemberHealth {
                decision: DecisionHealth {
                    alive: false,
                    rtt_ms,
                    checked_at: Some(Instant::now()),
                    fail_streak: 4,
                    ..Default::default()
                },
                ..Default::default()
            }));
        }
        let mut state = GroupRuntimeState::default();
        for timeout in [
            None,
            Some(Duration::from_millis(10)),
            Some(Duration::from_millis(20)),
        ] {
            group.timeout = timeout;
            for tolerance in [0, 1, u64::MAX] {
                group.tolerance_ms = tolerance;
                for combination in 0..states.len().pow(3) {
                    let mut remaining = combination;
                    state.health.clear();
                    for member in &group.members {
                        if let Some(health) = &states[remaining % states.len()] {
                            state
                                .health
                                .insert(health_key(&group.name, member), health.clone());
                        }
                        remaining /= states.len();
                    }
                    for winner in [
                        None,
                        Some("LongMemberName"),
                        Some("B"),
                        Some("CC"),
                        Some("Missing"),
                    ] {
                        state.url_test_winner.clear();
                        if let Some(winner) = winner {
                            state
                                .url_test_winner
                                .insert(group.name.clone(), winner.into());
                        }
                        assert_eq!(
                            url_test_first(&group, &state),
                            url_test_order(&group, &state).first(),
                            "timeout={timeout:?} tolerance={tolerance} state={combination} winner={winner:?}",
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn url_test_first_preserves_tiers_ties_and_empty_default() {
        let mut group = test_group();
        group.members = vec!["C".into(), "B".into(), "A".into()];
        group.tolerance_ms = 1;
        group.timeout = Some(Duration::from_millis(20));
        let mut state = GroupRuntimeState::default();
        let first = |group: &GroupDef, state: &GroupRuntimeState| {
            url_test_first(group, state)
                .map(String::as_str)
                .map(str::to_owned)
        };
        assert_eq!(first(&group, &state).as_deref(), Some("C"));
        for member in &group.members {
            state.health.insert(
                health_key(&group.name, member),
                MemberHealth {
                    decision: DecisionHealth {
                        rtt_ms: Some(10),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            );
        }
        assert_eq!(first(&group, &state).as_deref(), Some("C"));
        state.url_test_winner.insert(group.name.clone(), "A".into());
        state
            .health
            .get_mut(&health_key(&group.name, "A"))
            .unwrap()
            .rtt_ms = Some(11);
        assert_eq!(first(&group, &state).as_deref(), Some("A"));
        state
            .health
            .get_mut(&health_key(&group.name, "A"))
            .unwrap()
            .rtt_ms = Some(12);
        assert_eq!(first(&group, &state).as_deref(), Some("C"));
        state
            .health
            .get_mut(&health_key(&group.name, "C"))
            .unwrap()
            .alive = false;
        assert_eq!(first(&group, &state).as_deref(), Some("B"));
        state
            .health
            .get_mut(&health_key(&group.name, "B"))
            .unwrap()
            .rtt_ms = Some(20);
        assert_eq!(first(&group, &state).as_deref(), Some("A"));
        state
            .health
            .get_mut(&health_key(&group.name, "A"))
            .unwrap()
            .rtt_ms = None;
        assert_eq!(first(&group, &state).as_deref(), Some("A"));
        state
            .health
            .get_mut(&health_key(&group.name, "A"))
            .unwrap()
            .alive = false;
        assert_eq!(first(&group, &state).as_deref(), Some("C"));
        group.default_member = Some("Default".into());
        assert_eq!(first(&group, &state).as_deref(), Some("C"));
        group.members.clear();
        assert_eq!(first(&group, &state).as_deref(), Some("Default"));
        assert_eq!(
            url_test_first(&group, &state),
            url_test_order(&group, &state).first()
        );
        group.default_member = None;
        assert_eq!(first(&group, &state), None);
    }
}
