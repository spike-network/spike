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

pub(super) fn url_test_order(group: &GroupDef, state: &GroupRuntimeState) -> Vec<String> {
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

pub(super) fn group_accepts_probe_score(group: &GroupDef, rtt_ms: u64) -> bool {
    group
        .timeout
        .is_none_or(|limit| Duration::from_millis(rtt_ms) < limit)
}

pub(super) fn subnet_group_member(group: &GroupDef) -> Option<String> {
    let network = crate::runtime::network::current();
    subnet_group_member_for(group, &network)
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
