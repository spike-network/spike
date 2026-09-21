use super::*;

fn shared_profile(depth: usize) -> String {
    let mut source = String::from(
        "[Proxy]\nLeaf=http,leaf.example.test,8080\n[Proxy Group]\n\
         A0=load-balance,Leaf\nB0=load-balance,Leaf\n",
    );
    for level in 1..=depth {
        let previous = level - 1;
        source.push_str(&format!(
            "A{level}=load-balance,A{previous},B{previous}\n\
             B{level}=load-balance,A{previous},B{previous}\n"
        ));
    }
    source.push_str(&format!("Root=select,A{depth}\n"));
    source
}

fn flat_profile(size: usize) -> String {
    let names = (0..size).map(|i| format!("Leaf{i}")).collect::<Vec<_>>();
    let mut source = String::from("[Proxy]\n");
    for name in &names {
        source.push_str(&format!("{name}=http,leaf.example.test,8080\n"));
    }
    source.push_str(&format!(
        "[Proxy Group]\nShared=load-balance,{}\nRoot=select,Shared\n",
        names.join(",")
    ));
    source
}

async fn seeded_projection_engine(source: &str) -> Arc<PolicyEngine> {
    let engine = engine_from_profile(source);
    let mut state = engine.state.write().await;
    for group in engine.table().groups.values() {
        for member in &group.members {
            if engine.table().find_leaf(member).is_some() {
                let health = state
                    .health
                    .entry(health_key(&group.name, member))
                    .or_default();
                health.alive = true;
                health.rtt_ms = Some(17);
                health.checked_at = Some(Instant::now());
                health.last_probe = Some(GroupProbeSnapshot {
                    ok: true,
                    latency_ms: Some(17),
                    checked_at_unix_ms: 1,
                });
                health.displayed_test.tcp = health.last_probe.clone();
            }
        }
    }
    drop(state);
    engine
}

#[tokio::test]
async fn shared_subtrees_are_computed_once_per_context_not_membership_path() {
    let engine = seeded_projection_engine(&shared_profile(12)).await;
    let state = engine.state.read().await;
    let group = engine.table().find_group("Root").unwrap();
    let mut cached = ProbeProjection::new(&engine.probe_projection, &state);
    let result =
        contextual_member_probe_health(engine.table(), group, &group.members[0], &mut cached)
            .unwrap();
    assert_eq!(result.rtt_ms, Some(17));
    assert!(
        cached.computed_groups <= 26,
        "computed {} groups",
        cached.computed_groups
    );
    let disabled = ProjectionPlan::with_budget(engine.table(), 0);
    let mut uncached = ProbeProjection::new(&disabled, &state);
    let reference =
        contextual_member_probe_health(engine.table(), group, &group.members[0], &mut uncached)
            .unwrap();
    assert_eq!(result.last_probe, reference.last_probe);
    assert_eq!(result.last_udp_probe, reference.last_udp_probe);
    assert_eq!(result.checked_at, reference.checked_at);
    assert_eq!(uncached.computed_groups, 8191);
    for budget in [1, 16, 32] {
        let limited = ProjectionPlan::with_budget(engine.table(), budget);
        let mut limited = ProbeProjection::new(&limited, &state);
        let health =
            contextual_member_probe_health(engine.table(), group, &group.members[0], &mut limited)
                .unwrap();
        assert_eq!(health.last_probe, result.last_probe, "budget={budget}");
        assert_eq!(health.checked_at, result.checked_at, "budget={budget}");
    }
}

#[tokio::test]
async fn cached_projection_retains_underlying_and_ancestor_identity() {
    let source = "[Proxy]\nLeaf=http,leaf.example.test,8080,underlying-proxy=Loop\nSpare=http,spare.example.test,8080\n\
        [Proxy Group]\nShared=select,Leaf\nLoop=select,Shared,Spare\nLeft=select,Shared\n";
    let engine = seeded_projection_engine(source).await;
    let state = engine.state.read().await;
    let mut cache = ProbeProjection::new(&engine.probe_projection, &state);
    let left = engine.table().find_group("Left").unwrap();
    let loop_group = engine.table().find_group("Loop").unwrap();
    assert_eq!(
        contextual_member_probe_health(engine.table(), left, "Shared", &mut cache)
            .unwrap()
            .rtt_ms,
        Some(17)
    );
    assert!(
        contextual_member_probe_health(engine.table(), loop_group, "Shared", &mut cache).is_none()
    );
    // Inherited transport dependencies matter even when they are not part of
    // the nested group's own configured dependency graph.
    let source = source.replace(",underlying-proxy=Loop", "");
    let plain = seeded_projection_engine(&source).await;
    let plain_state = plain.state.read().await;
    let plain_cache = ProbeProjection::new(&plain.probe_projection, &plain_state);
    assert!(
        plain_cache
            .key("Shared", Some("Loop"), &["Left".into()])
            .is_none()
    );
    // Loop is no longer a configured underlying entry, so an unprepared context
    // safely falls back rather than constructing an incomplete cache key.
    drop(state);
    let source = source + "Via=select,Shared,underlying-proxy=Loop\n";
    let inherited = seeded_projection_engine(&source).await;
    let state = inherited.state.read().await;
    let cache = ProbeProjection::new(&inherited.probe_projection, &state);
    assert!(
        cache.key("Shared", Some("Loop"), &["Left".into()])
            != cache.key("Shared", Some("Loop"), &["Loop".into()])
    );
}

#[tokio::test]
async fn cached_projection_keeps_distinct_inherited_tcp_udp_samples() {
    let engine = engine_from_profile(
        "[Proxy]\nLeaf=http,leaf.example.test,8080\nRelayA=http,a.example.test,8080\nRelayB=http,b.example.test,8080\n\
        [Proxy Group]\nShared=select,Leaf\nLeft=select,Shared,underlying-proxy=RelayA\nRight=select,sHaReD,underlying-proxy=RelayB\nRoot=load-balance,Left,Right\n",
    );
    let now = Instant::now();
    {
        let mut state = engine.state.write().await;
        for (entry, rtt) in [("RelayA", 17), ("RelayB", 37)] {
            let route = probe::probe_route_identity(engine.table(), "Leaf", Some(entry)).unwrap();
            state.probe_health.insert(
                route,
                MemberHealth {
                    decision: DecisionHealth {
                        alive: true,
                        rtt_ms: Some(rtt),
                        checked_at: Some(now),
                        last_probe: Some(GroupProbeSnapshot {
                            ok: true,
                            latency_ms: Some(rtt),
                            checked_at_unix_ms: 1,
                        }),
                        last_udp_probe: Some(GroupUdpProbeSnapshot {
                            ok: true,
                            latency_ms: Some(rtt + 5),
                            checked_at_unix_ms: 1,
                        }),
                        ..DecisionHealth::default()
                    },
                    displayed_test: DisplayedTestResult {
                        tcp: Some(GroupProbeSnapshot {
                            ok: true,
                            latency_ms: Some(rtt),
                            checked_at_unix_ms: 1,
                        }),
                        udp: Some(GroupUdpProbeSnapshot {
                            ok: true,
                            latency_ms: Some(rtt + 5),
                            checked_at_unix_ms: 1,
                        }),
                    },
                },
            );
        }
    }
    let root = engine.table().find_group("Root").unwrap();
    let tcp = engine.group_probe_snapshots(root).await;
    let udp = engine.group_udp_probe_snapshots(root).await;
    assert_eq!(tcp["Left"].latency_ms, Some(17));
    assert_eq!(tcp["Right"].latency_ms, Some(37));
    assert_eq!(udp["Left"].latency_ms, Some(22));
    assert_eq!(udp["Right"].latency_ms, Some(42));
}

#[tokio::test]
async fn cached_projection_does_not_cross_hop_limits_or_state_reads() {
    let mut source = String::from(
        "[Proxy]\nLeaf=http,leaf.example.test,8080\nOther=http,other.example.test,8080\n[Proxy Group]\nTail=select,Leaf,Other\nShared=select,Tail\nShort=select,Shared\n",
    );
    for index in 0..62 {
        let next = if index == 61 {
            "Shared".to_string()
        } else {
            format!("N{}", index + 1)
        };
        source.push_str(&format!("N{index}=select,{next}\n"));
    }
    source.push_str("Long=select,N0\n");
    let engine = seeded_projection_engine(&source).await;
    let short = engine.table().find_group("Short").unwrap();
    {
        let state = engine.state.read().await;
        let mut cache = ProbeProjection::new(&engine.probe_projection, &state);
        assert!(
            contextual_member_probe_health(engine.table(), short, "Shared", &mut cache).is_some()
        );
        let long = engine.table().find_group("Long").unwrap();
        assert!(contextual_member_probe_health(engine.table(), long, "N0", &mut cache).is_none());
    }
    engine.select_member("Tail", "Other").await.unwrap();
    let mut state = engine.state.write().await;
    let health = state.health.get_mut(&health_key("Tail", "Other")).unwrap();
    health.last_probe = None;
    health.displayed_test.tcp = None;
    drop(state);
    let result = engine.group_probe_snapshots(short).await;
    assert!(
        result.is_empty(),
        "a new state read reused the old leaf sample"
    );
}

#[tokio::test]
#[ignore = "release-only local projection cost measurement; no network I/O"]
async fn contextual_group_projection_cost() {
    for (label, source) in [
        ("flat500", flat_profile(500)),
        ("flat2000", flat_profile(2000)),
        ("shared8", shared_profile(8)),
        ("shared12", shared_profile(12)),
    ] {
        let engine = seeded_projection_engine(&source).await;
        let group = engine.table().find_group("Root").unwrap();
        let mut samples = Vec::new();
        for _ in 0..5 {
            let started = Instant::now();
            for _ in 0..20 {
                let snapshots = engine.group_probe_snapshots(group).await;
                assert_eq!(snapshots.len(), 1);
                assert_eq!(snapshots[&group.members[0]].latency_ms, Some(17));
                std::hint::black_box(snapshots);
            }
            samples.push(started.elapsed().as_nanos() / 20);
        }
        samples.sort_unstable();
        eprintln!(
            "group_projection {label} median_ns={} samples_ns={samples:?}",
            samples[2]
        );
    }
}
