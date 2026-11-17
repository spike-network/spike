use super::*;

const PROFILE: &str = "[General]\nproxy-test-url=http://probe.example.test/one\ntest-timeout=2\n\
    [Proxy]\nLeaf=http,first.example.test,8080,username=mock-user,password=mock-pass\n\
    Other=http,other.example.test,8080\nRelay=http,relay.example.test,8080\n\
    [Proxy Group]\nGroup=url-test,Leaf,Other,evaluate-before-use=true,interval=600\n\
    Outer=url-test,Group\n";

const ROUTED_PROFILE: &str = "[General]\nproxy-test-udp=probe.example.test@203.0.113.53\n\
    [Proxy]\nLeaf=socks5,leaf.example.test,1080,udp-relay=true\n\
    RelayA=socks5,relay-a.example.test,1080,udp-relay=true\n\
    RelayB=socks5,relay-b.example.test,1080,udp-relay=true\n\
    [Proxy Group]\nInner=select,Leaf\n\
    InnerA=select,Leaf,underlying-proxy=RelayA\nInnerB=select,Leaf,underlying-proxy=RelayB\n\
    Plain=url-test,Inner,evaluate-before-use=true,interval=600\n\
    ViaA=url-test,InnerA,evaluate-before-use=true,interval=600\n\
    ViaB=url-test,InnerB,evaluate-before-use=true,interval=600\n\
    Grand=url-test,ViaA,ViaB,evaluate-before-use=true,interval=600\n";

#[tokio::test]
#[ignore = "release-only local cost measurement; no network I/O"]
async fn automatic_transport_health_update_cost() {
    for size in [500, 2000] {
        let names = (0..size)
            .map(|index| format!("Node{index:04}"))
            .collect::<Vec<_>>();
        let mut profile = String::from("[Proxy]\nLeaf=http,leaf.example.test,8080\n");
        for name in &names {
            profile.push_str(&format!("{name}=http,relay.example.test,8080\n"));
        }
        profile.push_str(&format!(
            "[Proxy Group]\nTransport=url-test,{}\nOuter=url-test,Leaf,underlying-proxy=Transport\n",
            names.join(","),
        ));
        let engine = engine_from_profile(&profile);
        {
            let mut state = engine.state.write().await;
            for (index, member) in names.iter().enumerate() {
                let health = state
                    .health
                    .entry(health_key("Transport", member))
                    .or_default();
                health.alive = true;
                health.rtt_ms = Some((index * 37 % 127 + 1) as u64);
            }
        }
        let member = names.last().unwrap();
        let rtt = ((size - 1) * 37 % 127 + 1) as u64;
        let mut samples = Vec::new();
        for _ in 0..5 {
            let started = Instant::now();
            for _ in 0..1000 {
                engine
                    .mark_alive("Transport", std::hint::black_box(member), Some(rtt))
                    .await;
            }
            samples.push(started.elapsed().as_nanos() / 1000);
        }
        samples.sort_unstable();
        eprintln!(
            "transport_health_update members={size} median_ns={} samples_ns={samples:?}",
            samples[2]
        );
    }
}

#[tokio::test]
async fn probe_transport_group_index_excludes_membership_only_parents() {
    let source = ROUTED_PROFILE.replace("underlying-proxy=RelayA", "underlying-proxy=Transport")
        + "Transport=select,Next\nNext=url-test,RelayA,RelayB\n";
    let engine = engine_from_profile(&source);
    for name in ["Transport", "Next"] {
        assert!(engine.history.is_probe_transport_group(name), "{name}");
    }
    let state = engine.state.read().await;
    for name in ["Inner", "Plain", "ViaA", "ViaB", "Grand"] {
        assert!(!engine.history.is_probe_transport_group(name), "{name}");
        assert_eq!(
            engine.stable_automatic_probe_choice(name, &state),
            None,
            "{name}"
        );
    }
    assert_eq!(
        engine
            .stable_automatic_probe_choice("Next", &state)
            .as_deref(),
        Some("RelayA")
    );
}

#[tokio::test]
async fn automatic_underlying_winner_invalidates_dependent_probe_history() {
    let source = ROUTED_PROFILE.replace("underlying-proxy=RelayA", "underlying-proxy=Transport")
        + "Transport=url-test,RelayA,RelayB\n";
    let engine = engine_from_profile(&source);
    engine.mark_alive("Transport", "RelayA", Some(17)).await;
    engine.mark_alive("Transport", "RelayB", Some(17)).await;
    engine.set_url_test_winner("Transport", "RelayA").await;
    let group = engine.table().find_group("ViaA").unwrap();
    let target = engine
        .expand_group_probe_targets(group, group.members.clone())
        .await
        .unwrap()
        .remove(0);
    engine
        .record_target_probe_result(
            &target,
            GroupProbeSnapshot {
                ok: true,
                latency_ms: Some(19),
                checked_at_unix_ms: unix_time_ms(),
            },
            Instant::now(),
        )
        .await;
    engine.finalize_group_test(group).await;
    assert!(!engine.group_probe_due(group).await);
    engine.set_url_test_winner("Transport", "RelayB").await;
    assert!(engine.group_probe_snapshots(group).await.is_empty());
    assert!(engine.group_probe_due(group).await);
    assert!(
        !engine
            .record_target_probe_result(
                &target,
                GroupProbeSnapshot {
                    ok: true,
                    latency_ms: Some(20),
                    checked_at_unix_ms: unix_time_ms(),
                },
                Instant::now()
            )
            .await
    );
}

#[tokio::test]
async fn automatic_underlying_choice_retains_invalid_candidate_filtering() {
    let engine = engine_from_profile(
        "[Proxy]\nLoop=socks5,loop.example.test,1080,underlying-proxy=Transport\n\
        Entry=socks5,entry.example.test,1080\nExit=socks5,exit.example.test,1080\n\
        [Proxy Group]\nTransport=url-test,Loop,Entry,Exit,tolerance=0\n",
    );
    let group = engine.table().find_group("Transport").unwrap();
    assert!(engine.history.is_probe_transport_group(&group.name));
    let mut state = engine.state.write().await;
    for (name, rtt) in [("Loop", 1), ("Entry", 10), ("Exit", 20)] {
        state.health.insert(
            health_key(&group.name, name),
            MemberHealth {
                decision: DecisionHealth {
                    rtt_ms: Some(rtt),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
    }
    assert_eq!(
        url_test_first(group, &state).map(String::as_str),
        Some("Loop")
    );
    assert_eq!(
        engine
            .stable_automatic_probe_choice(&group.name, &state)
            .as_deref(),
        Some("Entry")
    );
    state
        .health
        .get_mut(&health_key(&group.name, "Entry"))
        .unwrap()
        .alive = false;
    assert_eq!(
        engine
            .stable_automatic_probe_choice(&group.name, &state)
            .as_deref(),
        Some("Exit")
    );
    state.selected.insert(group.name.clone(), "Entry".into());
    assert_eq!(
        engine.stable_automatic_probe_choice(&group.name, &state),
        None
    );
}

#[tokio::test]
async fn automatic_underlying_health_change_preserves_unrelated_history() {
    for kind in ["url-test", "fallback"] {
        let source = ROUTED_PROFILE
            .replace("underlying-proxy=RelayA", "underlying-proxy=Transport")
            + &format!("Transport={kind},RelayA,RelayB\n");
        let engine = engine_from_profile(&source);
        engine.mark_alive("Transport", "RelayA", Some(17)).await;
        engine.mark_alive("Transport", "RelayB", Some(23)).await;
        let mut target = None;
        for name in ["ViaA", "ViaB"] {
            let group = engine.table().find_group(name).unwrap();
            let resolved = engine
                .expand_group_probe_targets(group, group.members.clone())
                .await
                .unwrap()
                .remove(0);
            assert!(
                engine
                    .record_target_probe_result(
                        &resolved,
                        GroupProbeSnapshot {
                            ok: true,
                            latency_ms: Some(31),
                            checked_at_unix_ms: unix_time_ms()
                        },
                        Instant::now(),
                    )
                    .await
            );
            engine.finalize_group_test(group).await;
            assert!(!engine.group_probe_due(group).await);
            if name == "ViaA" {
                target = Some(resolved);
            }
        }
        let affected = engine.table().find_group("ViaA").unwrap();
        let unrelated = engine.table().find_group("ViaB").unwrap();
        let target = target.unwrap();
        for alive in [false, true] {
            if alive {
                engine.mark_alive("Transport", "RelayA", Some(17)).await;
            } else {
                engine.mark_dead("Transport", "RelayA").await;
            }
            assert!(
                engine.group_probe_snapshots(affected).await.is_empty(),
                "{kind}"
            );
            assert!(engine.group_probe_due(affected).await, "{kind}");
            assert!(!engine.group_probe_due(unrelated).await, "{kind}");
            assert!(engine.group_probe_snapshots(unrelated).await[&unrelated.members[0]].ok);
            assert!(
                !engine
                    .record_target_probe_result(
                        &target,
                        GroupProbeSnapshot {
                            ok: true,
                            latency_ms: Some(31),
                            checked_at_unix_ms: unix_time_ms()
                        },
                        Instant::now(),
                    )
                    .await,
                "{kind}: late observation survived a transport transition"
            );
        }
    }
}

#[tokio::test]
async fn underlying_manual_switch_invalidates_only_dependent_probe_history() {
    let source = ROUTED_PROFILE.replace("underlying-proxy=RelayA", "underlying-proxy=Transport")
        + "Transport=select,RelayA,RelayB\nDirectVia=url-test,Leaf,underlying-proxy=Transport\n";
    let engine = engine_from_profile(&source);
    let sample = GroupProbeSnapshot {
        ok: true,
        latency_ms: Some(17),
        checked_at_unix_ms: unix_time_ms(),
    };
    let udp_sample = GroupUdpProbeSnapshot {
        ok: true,
        latency_ms: Some(23),
        checked_at_unix_ms: unix_time_ms(),
    };
    let mut old_target = None;
    for name in ["Plain", "ViaA", "ViaB", "DirectVia"] {
        let group = engine.table().find_group(name).unwrap();
        let targets = engine
            .expand_group_probe_targets(group, group.members.clone())
            .await
            .unwrap();
        engine
            .record_target_probe_result(&targets[0], sample.clone(), Instant::now())
            .await;
        engine
            .record_target_udp_probe_snapshot(&targets[0], udp_sample.clone())
            .await;
        engine.finalize_group_test(group).await;
        if name == "ViaA" {
            old_target = Some(targets[0].clone());
        }
    }
    let affected = engine.table().find_group("ViaA").unwrap();
    let old_target = old_target.unwrap();
    let coverage = ProbeBatchCoverage::from_targets(std::slice::from_ref(&old_target));
    assert!(!engine.group_probe_due(affected).await);
    engine.select_member("Transport", "RelayB").await.unwrap();
    for clear in [false, true] {
        if clear {
            // Returning to the original choice must not admit an old in-flight sample.
            engine.clear_member_selection("Transport").await.unwrap();
        }
        assert!(engine.group_probe_snapshots(affected).await.is_empty());
        assert!(engine.group_udp_probe_snapshots(affected).await.is_empty());
        assert!(engine.group_probe_due(affected).await);
        let direct = engine.table().find_group("DirectVia").unwrap();
        assert!(engine.group_probe_snapshots(direct).await.is_empty());
        assert!(engine.group_udp_probe_snapshots(direct).await.is_empty());
        assert!(engine.group_probe_due(direct).await);
        assert!(
            !engine
                .record_target_probe_result(&old_target, sample.clone(), Instant::now())
                .await
        );
        assert!(
            !engine
                .record_target_udp_probe_snapshot(&old_target, udp_sample.clone())
                .await
        );
        engine.finalize_probe_batch(affected, &coverage).await;
        assert!(engine.group_probe_due(affected).await);
        for name in ["Plain", "ViaB"] {
            let group = engine.table().find_group(name).unwrap();
            let member = &group.members[0];
            assert_eq!(engine.group_probe_snapshots(group).await[member], sample);
            assert_eq!(
                engine.group_udp_probe_snapshots(group).await[member],
                udp_sample
            );
            assert!(!engine.group_probe_due(group).await);
        }
    }
    let targets = engine
        .expand_group_probe_targets(affected, affected.members.clone())
        .await
        .unwrap();
    assert!(
        engine
            .record_target_probe_result(&targets[0], sample, Instant::now())
            .await
    );
    engine.finalize_group_test(affected).await;
    assert!(!engine.group_probe_due(affected).await);
}

async fn seeded_routes() -> Arc<PolicyEngine> {
    let engine = engine_from_profile(ROUTED_PROFILE);
    for (name, latency) in [("Plain", 10), ("ViaA", 20), ("ViaB", 30)] {
        let group = engine.table().find_group(name).unwrap();
        let targets = engine
            .expand_group_probe_targets(group, group.members.clone())
            .await
            .unwrap();
        assert_eq!(targets.len(), 1);
        assert!(
            engine
                .record_target_probe_result(
                    &targets[0],
                    GroupProbeSnapshot {
                        ok: true,
                        latency_ms: Some(latency),
                        checked_at_unix_ms: unix_time_ms(),
                    },
                    Instant::now()
                )
                .await
        );
        assert!(
            engine
                .record_target_udp_probe_snapshot(
                    &targets[0],
                    GroupUdpProbeSnapshot {
                        ok: true,
                        latency_ms: Some(latency + 1),
                        checked_at_unix_ms: unix_time_ms(),
                    }
                )
                .await
        );
        engine.finalize_group_test(group).await;
    }
    engine
        .finalize_group_test(engine.table().find_group("Grand").unwrap())
        .await;
    assert_eq!(engine.state.read().await.probe_health.len(), 3);
    engine
}

async fn assert_route_history(engine: &PolicyEngine, name: &str, latency: u64, displayed: bool) {
    let group = engine.table().find_group(name).unwrap();
    let member = group.members[0].as_str();
    let state = engine.state.read().await;
    let mut projection = ProbeProjection::new(&engine.probe_projection, &state);
    let health =
        contextual_member_probe_health(engine.table(), group, member, &mut projection).unwrap();
    assert_eq!(health.last_probe.unwrap().latency_ms, Some(latency));
    assert_eq!(health.last_udp_probe.unwrap().latency_ms, Some(latency + 1));
    drop(state);
    let tcp = engine.group_probe_snapshots(group).await;
    let udp = engine.group_udp_probe_snapshots(group).await;
    assert_eq!(
        tcp.get(member).and_then(|result| result.latency_ms),
        displayed.then_some(latency)
    );
    assert_eq!(
        udp.get(member).and_then(|result| result.latency_ms),
        displayed.then_some(latency + 1)
    );
    assert!(
        !engine.group_probe_due(group).await,
        "compatible {name} lost its evaluation"
    );
}

#[tokio::test]
async fn route_history_survives_reload_and_real_state_file_reopen() {
    let previous = seeded_routes().await;
    let persisted = previous.group_runtime_state().await;
    assert_eq!(persisted.probe_routes.len(), 3);
    let encoded = serde_json::to_value(&persisted).unwrap();
    for route in encoded["probe_routes"].as_array().unwrap() {
        assert!(
            route["history_fingerprint"]
                .as_str()
                .is_some_and(|value| value.len() == 64)
        );
        assert!(
            route.get("first_data_delay_ms").is_none(),
            "route observations are not Smart traffic records"
        );
    }
    let directory = HistoryDirectory::new();
    let profile = directory.0.join("routed.conf");
    std::fs::write(&profile, ROUTED_PROFILE).unwrap();
    let state_path = directory.0.join("state");
    let store = crate::runtime::state::GroupRuntimeStore::open(&profile, &state_path).await;
    store.replace(persisted).await.unwrap();
    drop(store);
    let reopened = crate::runtime::state::GroupRuntimeStore::open(&profile, &state_path).await;
    assert!(reopened.take_load_warning().is_none());
    for restore in [false, true] {
        let next = engine_from_profile(ROUTED_PROFILE);
        if restore {
            next.restore_group_runtime_state(&reopened.snapshot().await)
                .await;
        } else {
            next.inherit_compatible_group_state(&previous).await;
        }
        assert_route_history(&next, "Plain", 10, !restore).await;
        assert_route_history(&next, "ViaA", 20, !restore).await;
        assert_route_history(&next, "ViaB", 30, !restore).await;
        let grand = next.table().find_group("Grand").unwrap();
        let displayed = next.group_probe_snapshots(grand).await;
        assert_eq!(
            displayed.get("ViaA").and_then(|result| result.latency_ms),
            (!restore).then_some(20)
        );
        assert_eq!(
            displayed.get("ViaB").and_then(|result| result.latency_ms),
            (!restore).then_some(30)
        );
        assert!(!next.group_probe_due(grand).await);
    }
}

#[tokio::test]
async fn changing_one_underlying_invalidates_only_its_route_history() {
    let previous = seeded_routes().await;
    let persisted = previous.group_runtime_state().await;
    for restore in [false, true] {
        let next = engine_from_profile(
            &ROUTED_PROFILE.replace("relay-a.example.test", "changed.example.test"),
        );
        if restore {
            next.restore_group_runtime_state(&persisted).await;
        } else {
            next.inherit_compatible_group_state(&previous).await;
        }
        assert_route_history(&next, "Plain", 10, !restore).await;
        assert_route_history(&next, "ViaB", 30, !restore).await;
        let via_a = next.table().find_group("ViaA").unwrap();
        assert!(next.group_probe_snapshots(via_a).await.is_empty());
        assert!(next.group_udp_probe_snapshots(via_a).await.is_empty());
        assert!(next.group_probe_due(via_a).await);
        assert!(
            next.group_probe_due(next.table().find_group("Grand").unwrap())
                .await
        );
        assert_eq!(next.state.read().await.probe_health.len(), 2);
    }
}

#[tokio::test]
async fn missing_or_unproven_routes_do_not_restore_parent_freshness() {
    let previous = seeded_routes().await;
    let persisted = previous.group_runtime_state().await;
    for remove in [false, true] {
        let mut saved = persisted.clone();
        if remove {
            saved
                .probe_routes
                .retain(|route| route.underlying.as_deref() != Some("relaya"));
        } else {
            saved
                .probe_routes
                .iter_mut()
                .find(|route| route.underlying.as_deref() == Some("relaya"))
                .unwrap()
                .history_fingerprint = None;
        }
        let next = engine_from_profile(ROUTED_PROFILE);
        next.restore_group_runtime_state(&saved).await;
        assert_route_history(&next, "Plain", 10, false).await;
        assert_route_history(&next, "ViaB", 30, false).await;
        let via_a = next.table().find_group("ViaA").unwrap();
        assert!(next.group_probe_snapshots(via_a).await.is_empty());
        assert!(next.group_probe_due(via_a).await);
        assert!(
            next.group_probe_due(next.table().find_group("Grand").unwrap())
                .await
        );
        let state = next.state.read().await;
        assert!(!state.health.contains_key(&health_key("ViaA", "InnerA")));
        assert!(!state.health.contains_key(&health_key("Grand", "ViaA")));
        assert_eq!(state.health[&health_key("Grand", "ViaB")].rtt_ms, Some(30));
        assert!(!state.url_test_winner.contains_key("ViaA"));
        assert!(!state.url_test_winner.contains_key("Grand"));
    }
}

#[tokio::test]
async fn missing_in_memory_route_invalidates_dependent_evaluations_only() {
    let previous = seeded_routes().await;
    {
        let mut state = previous.state.write().await;
        state
            .probe_health
            .retain(|route, _| route.underlying_entry.as_deref() != Some("relaya"));
        // The nested group owns the derived route directly; drop its copy too.
        state
            .health
            .remove(&health_key("InnerA", "Leaf (via RelayA)"));
    }
    let next = engine_from_profile(ROUTED_PROFILE);
    next.inherit_compatible_group_state(&previous).await;
    assert_route_history(&next, "Plain", 10, true).await;
    assert_route_history(&next, "ViaB", 30, true).await;
    for name in ["ViaA", "Grand"] {
        assert!(
            next.group_probe_due(next.table().find_group(name).unwrap())
                .await
        );
    }
    let state = next.state.read().await;
    assert!(!state.health.contains_key(&health_key("ViaA", "InnerA")));
    assert!(!state.health.contains_key(&health_key("Grand", "ViaA")));
    assert_eq!(state.health[&health_key("Grand", "ViaB")].rtt_ms, Some(30));
}

pub(super) struct HistoryDirectory(pub(super) std::path::PathBuf);

#[tokio::test]
async fn activation_reconciles_removed_candidate_selections() {
    let directory = HistoryDirectory::new();
    let path = directory.0.join("profile.conf");
    std::fs::write(&path, PROFILE).unwrap();
    let store = crate::runtime::state::SelectionStore::open(&path, &directory.0).await;
    store.set("Group".into(), "Other".into()).await.unwrap();
    let engine = engine_from_profile(PROFILE);
    let apply = || crate::runtime::snapshot::apply_group_selections(&engine, &store, Vec::new());
    assert!(apply().await.is_empty());
    assert_eq!(
        engine.current_override("Group").await.as_deref(),
        Some("Other")
    );
    store.remove("Group").await.unwrap();
    assert!(apply().await.is_empty());
    assert!(engine.current_override("Group").await.is_none());
    assert!(store.snapshot().await.is_empty());
}

#[tokio::test]
async fn underlying_manual_switch_clears_only_dependent_affinity() {
    let source = "[Proxy]\nLeaf=http,leaf.example.test,8080\nA=http,a.example.test,8080\nB=http,b.example.test,8080\n\
        [Proxy Group]\nTransport=select,A,B\n\
        ChangedSmart=smart,Leaf,underlying-proxy=Transport\nKeptSmart=smart,Leaf\n\
        ChangedSticky=load-balance,Leaf,persistent=true,underlying-proxy=Transport\nKeptSticky=load-balance,Leaf,persistent=true\n";
    let engine = engine_from_profile(source);
    {
        let mut state = engine.state.write().await;
        for group in ["ChangedSmart", "KeptSmart"] {
            state.insert_smart_site(
                smart_site_key(group, "target.example.test", "TCP"),
                SmartSiteRecord {
                    member: "Leaf".into(),
                    success: true,
                    delay_ms: Some(17),
                    recorded_at: Instant::now(),
                },
            );
        }
        let mut eviction = engine.sticky_eviction.lock().unwrap();
        for group in ["ChangedSticky", "KeptSticky"] {
            insert_sticky_affinity(
                &mut state.sticky,
                &mut eviction,
                format!("{group}\\0target.example.test"),
                "Leaf".into(),
                1,
                MAX_STICKY_AFFINITIES,
            );
        }
    }
    engine.select_member("Transport", "B").await.unwrap();
    let state = engine.state.read().await;
    assert_eq!(state.smart_sites.len(), 1);
    assert!(
        state
            .smart_site(
                &smart_site_key("KeptSmart", "target.example.test", "TCP"),
                "Leaf",
                Instant::now()
            )
            .is_some()
    );
    assert_eq!(state.smart_sites_by_age.len(), 1);
    assert_eq!(state.sticky.len(), 1);
    assert!(
        state
            .sticky
            .contains_key("KeptSticky\\0target.example.test")
    );
    assert_eq!(engine.sticky_eviction.lock().unwrap().oldest.len(), 1);
}

#[tokio::test]
async fn manual_underlying_identity_gates_reload_and_persisted_health() {
    let source = ROUTED_PROFILE.replace("underlying-proxy=RelayA", "underlying-proxy=Transport")
        + "Transport=select,RelayA,RelayB\n";
    let previous = engine_from_profile(&source);
    previous.select_member("Transport", "RelayA").await.unwrap();
    for name in ["Plain", "ViaA", "ViaB"] {
        let group = previous.table().find_group(name).unwrap();
        let targets = previous
            .expand_group_probe_targets(group, group.members.clone())
            .await
            .unwrap();
        previous
            .record_target_probe_result(
                &targets[0],
                GroupProbeSnapshot {
                    ok: true,
                    latency_ms: Some(17),
                    checked_at_unix_ms: unix_time_ms(),
                },
                Instant::now(),
            )
            .await;
        previous.finalize_group_test(group).await;
    }
    let persisted = previous.group_runtime_state().await;
    for choice in [Some("RelayA"), Some("RelayB"), None] {
        for restore in [false, true] {
            let next = engine_from_profile(&source);
            if let Some(choice) = choice {
                next.select_member("Transport", choice).await.unwrap();
            }
            if restore {
                next.restore_group_runtime_state(&persisted).await;
            } else {
                next.inherit_compatible_group_state(&previous).await;
            }
            for name in ["Plain", "ViaA", "ViaB"] {
                let group = next.table().find_group(name).unwrap();
                let compatible = name != "ViaA" || choice == Some("RelayA");
                assert_eq!(
                    !next.group_probe_snapshots(group).await.is_empty(),
                    compatible && !restore,
                    "{name}, {choice:?}, restore={restore}"
                );
                assert_eq!(!next.group_probe_due(group).await, compatible);
            }
        }
    }
}

impl HistoryDirectory {
    pub(super) fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "spike-history-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for HistoryDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn seeded_engine(profile: &str) -> Arc<PolicyEngine> {
    let engine = engine_from_profile(profile);
    let group = engine.table().find_group("Group").unwrap();
    for (member, latency) in [("Leaf", 17), ("Other", 41)] {
        let target = engine.direct_probe_target(group, member).await.unwrap();
        assert!(
            engine
                .record_target_probe_result(
                    &target,
                    GroupProbeSnapshot {
                        ok: true,
                        latency_ms: Some(latency),
                        checked_at_unix_ms: unix_time_ms(),
                    },
                    Instant::now()
                )
                .await
        );
    }
    engine.finalize_group_test(group).await;
    engine
        .finalize_group_test(engine.table().find_group("Outer").unwrap())
        .await;
    assert!(!engine.group_probe_due(group).await);
    engine
}

#[tokio::test]
async fn effective_member_changes_invalidate_only_dependent_history() {
    let previous = seeded_engine(PROFILE).await;
    let persisted = previous.group_runtime_state().await;
    let changes = [
        (
            PROFILE.replace("first.example.test", "second.example.test"),
            true,
        ),
        (PROFILE.replace("mock-pass", "mock-next-pass"), true),
        (
            PROFILE.replace("username=mock-user", "username=mock-next-user"),
            true,
        ),
        (PROFILE.replace("Leaf=http", "Leaf=https"), true),
        (
            PROFILE.replace(
                "password=mock-pass",
                "password=mock-pass,underlying-proxy=Relay",
            ),
            true,
        ),
        (
            PROFILE.replace(
                "password=mock-pass",
                "password=mock-pass,test-url=http://probe.example.test/two",
            ),
            true,
        ),
        (
            PROFILE.replace("password=mock-pass", "password=mock-pass,test-timeout=3"),
            true,
        ),
        (
            PROFILE.replace(
                "password=mock-pass",
                "password=mock-pass,test-udp=probe.example.test@203.0.113.53",
            ),
            true,
        ),
        (PROFILE.replace("/one", "/two"), false),
        (
            PROFILE.replace("interval=600", "interval=600,underlying-proxy=Relay"),
            false,
        ),
    ];
    for (source, other_compatible) in changes {
        for restore in [false, true] {
            let next = engine_from_profile(&source);
            if restore {
                let encoded = serde_json::to_vec(&persisted).unwrap();
                next.restore_group_runtime_state(&serde_json::from_slice(&encoded).unwrap())
                    .await;
            } else {
                next.inherit_compatible_group_state(&previous).await;
            }
            let state = next.state.read().await;
            assert!(
                !state.health.contains_key(&health_key("Group", "Leaf")),
                "restore={restore}, {source}"
            );
            assert_eq!(
                state.health.contains_key(&health_key("Group", "Other")),
                other_compatible,
                "restore={restore}, {source}"
            );
            assert!(
                !state.health.contains_key(&health_key("Outer", "Group")),
                "changed nested configuration was inherited"
            );
            assert!(!state.last_eval.contains_key("Group"));
            assert!(!state.last_eval.contains_key("Outer"));
            assert!(!state.url_test_winner.contains_key("Group"));
            drop(state);
            assert!(
                next.group_probe_due(next.table().find_group("Group").unwrap())
                    .await
            );
        }
    }
}

#[tokio::test]
async fn presentation_and_unreferenced_configuration_keep_history() {
    let previous = seeded_engine(PROFILE).await;
    let persisted = previous.group_runtime_state().await;
    for source in [
        PROFILE.to_string(),
        PROFILE.replace("interval=600", "interval=600,hidden=true"),
        PROFILE.replace("relay.example.test", "unused.example.test"),
        PROFILE.replace(
            "password=mock-pass",
            "password=mock-pass,test-url=http://probe.example.test/one,test-timeout=2",
        ),
    ] {
        for restore in [false, true] {
            let next = engine_from_profile(&source);
            if restore {
                next.restore_group_runtime_state(&persisted).await;
            } else {
                next.inherit_compatible_group_state(&previous).await;
            }
            let state = next.state.read().await;
            assert_eq!(state.health[&health_key("Group", "Leaf")].rtt_ms, Some(17));
            assert_eq!(state.health[&health_key("Group", "Other")].rtt_ms, Some(41));
            assert_eq!(state.url_test_winner["Group"], "Leaf");
            assert!(state.last_eval.contains_key("Group"));
            assert!(state.last_eval.contains_key("Outer"));
        }
    }
}

#[tokio::test]
async fn group_selection_settings_invalidate_decisions_not_compatible_leaf_samples() {
    let previous = seeded_engine(PROFILE).await;
    let persisted = previous.group_runtime_state().await;
    for source in [
        PROFILE.replace("interval=600", "interval=601"),
        PROFILE.replace("interval=600", "interval=600,tolerance=20"),
        PROFILE.replace("Group=url-test,Leaf,Other", "Group=url-test,Other,Leaf"),
    ] {
        for restore in [false, true] {
            let next = engine_from_profile(&source);
            if restore {
                next.restore_group_runtime_state(&persisted).await;
            } else {
                next.inherit_compatible_group_state(&previous).await;
            }
            let state = next.state.read().await;
            assert_eq!(state.health[&health_key("Group", "Leaf")].rtt_ms, Some(17));
            assert!(!state.last_eval.contains_key("Group"));
            assert!(!state.url_test_winner.contains_key("Group"));
        }
    }
}

#[tokio::test]
async fn legacy_history_without_configuration_identity_is_not_restored() {
    let previous = seeded_engine(PROFILE).await;
    let mut legacy = serde_json::to_value(previous.group_runtime_state().await).unwrap();
    legacy.as_object_mut().unwrap().remove("probe_routes");
    for group in legacy["groups"].as_array_mut().unwrap() {
        group.as_object_mut().unwrap().remove("history_fingerprint");
        for member in group["members"].as_array_mut().unwrap() {
            member
                .as_object_mut()
                .unwrap()
                .remove("history_fingerprint");
        }
    }
    let next = engine_from_profile(PROFILE);
    next.restore_group_runtime_state(&serde_json::from_value(legacy).unwrap())
        .await;
    let state = next.state.read().await;
    assert!(state.health.is_empty());
    assert!(state.last_eval.is_empty());
    assert!(state.url_test_winner.is_empty());
    assert!(state.probe_health.is_empty());
}

#[tokio::test]
async fn smart_site_history_is_filtered_by_member_identity() {
    let source = PROFILE
        .replace("Group=url-test", "Group=smart")
        .replace("Outer=url-test", "Outer=select");
    let previous = seeded_engine(&source).await;
    {
        let mut state = previous.state.write().await;
        for (member, host) in [
            ("Leaf", "changed.example.test"),
            ("Other", "kept.example.test"),
        ] {
            state.insert_smart_site(
                smart_site_key("Group", host, "TCP"),
                SmartSiteRecord {
                    member: member.into(),
                    success: true,
                    delay_ms: Some(19),
                    recorded_at: Instant::now(),
                },
            );
        }
    }
    let persisted = previous.group_runtime_state().await;
    for restore in [false, true] {
        let next = engine_from_profile(&source.replace("mock-pass", "mock-next-pass"));
        if restore {
            next.restore_group_runtime_state(&persisted).await;
        } else {
            next.inherit_compatible_group_state(&previous).await;
        }
        let state = next.state.read().await;
        let now = Instant::now();
        assert!(
            state
                .smart_site(
                    &smart_site_key("Group", "changed.example.test", "TCP"),
                    "Leaf",
                    now
                )
                .is_none()
        );
        assert_eq!(state.smart_sites.len(), 1);
        assert_eq!(
            state
                .smart_site(
                    &smart_site_key("Group", "kept.example.test", "TCP"),
                    "Other",
                    now
                )
                .unwrap()
                .member,
            "Other"
        );
        assert!(!state.last_eval.contains_key("Group"));
    }
}

#[tokio::test]
async fn changed_member_cannot_keep_load_balance_affinity() {
    let source = PROFILE
        .replace("Group=url-test", "Group=load-balance")
        .replace("interval=600", "interval=600,persistent=true");
    let previous = engine_from_profile(&source);
    {
        let mut state = previous.state.write().await;
        let mut eviction = previous.sticky_eviction.lock().unwrap();
        for (member, host) in [
            ("Leaf", "changed.example.test"),
            ("Other", "kept.example.test"),
        ] {
            insert_sticky_affinity(
                &mut state.sticky,
                &mut eviction,
                format!("Group\\0{host}"),
                member.into(),
                1,
                MAX_STICKY_AFFINITIES,
            );
        }
    }
    let next = engine_from_profile(&source.replace("mock-pass", "mock-next-pass"));
    next.inherit_compatible_group_state(&previous).await;
    let state = next.state.read().await;
    assert!(!state.sticky.contains_key("Group\\0changed.example.test"));
    assert_eq!(state.sticky["Group\\0kept.example.test"].member, "Other");
}

#[tokio::test]
async fn persisted_identity_survives_store_reopen_and_same_path_config_changes() {
    let directory = HistoryDirectory::new();
    let profile_path = directory.0.join("profile.conf");
    let state_path = directory.0.join("state");
    std::fs::write(&profile_path, PROFILE).unwrap();
    let previous = seeded_engine(PROFILE).await;
    let store = crate::runtime::state::GroupRuntimeStore::open(&profile_path, &state_path).await;
    store
        .replace(previous.group_runtime_state().await)
        .await
        .unwrap();
    drop(store);
    drop(previous);
    for (source, compatible) in [
        (
            PROFILE.replace("interval=600", "interval=600,hidden=true"),
            true,
        ),
        (
            PROFILE.replace("first.example.test", "changed.example.test"),
            false,
        ),
    ] {
        std::fs::write(&profile_path, &source).unwrap();
        let reopened =
            crate::runtime::state::GroupRuntimeStore::open(&profile_path, &state_path).await;
        assert!(reopened.take_load_warning().is_none());
        let next = engine_from_profile(&source);
        next.restore_group_runtime_state(&reopened.snapshot().await)
            .await;
        let state = next.state.read().await;
        assert_eq!(
            state.health.contains_key(&health_key("Group", "Leaf")),
            compatible
        );
        assert_eq!(state.last_eval.contains_key("Group"), compatible);
        assert_eq!(state.health[&health_key("Group", "Other")].rtt_ms, Some(41));
    }
}

#[tokio::test]
async fn replacing_client_keystore_material_invalidates_unchanged_proxy_definition() {
    let template = PROFILE.replace("Leaf=http", "Leaf=https").replace(
        "password=mock-pass",
        "password=mock-pass,client-cert=Client",
    );
    let source = |encoded: String| {
        format!("{template}[Keystore]\nClient=type=p12,base64={encoded},password=mock-pass\n")
    };
    let previous = seeded_engine(&source(crate::runtime::policy::test_client_pkcs12(
        "mock-pass",
    )))
    .await;
    let changed = source(crate::runtime::policy::test_client_pkcs12("mock-pass"));
    let persisted = previous.group_runtime_state().await;
    for restore in [false, true] {
        let next = engine_from_profile(&changed);
        if restore {
            next.restore_group_runtime_state(&persisted).await;
        } else {
            next.inherit_compatible_group_state(&previous).await;
        }
        let state = next.state.read().await;
        assert!(!state.health.contains_key(&health_key("Group", "Leaf")));
        assert!(state.health.contains_key(&health_key("Group", "Other")));
        assert!(!state.last_eval.contains_key("Group"));
    }
}

#[tokio::test]
async fn referenced_transport_configuration_and_choice_gate_history() {
    let source = PROFILE.replace(
        "password=mock-pass",
        "password=mock-pass,underlying-proxy=Transport",
    ) + "Transport=select,Relay,Other\n";
    let previous = engine_from_profile(&source);
    previous.select_member("Transport", "Relay").await.unwrap();
    let group = previous.table().find_group("Group").unwrap();
    for (member, latency) in [("Leaf", 17), ("Other", 41)] {
        previous.mark_alive("Group", member, Some(latency)).await;
        previous
            .record_probe_snapshot(
                group,
                member,
                GroupProbeSnapshot {
                    ok: true,
                    latency_ms: Some(latency),
                    checked_at_unix_ms: unix_time_ms(),
                },
            )
            .await;
    }
    previous.finalize_group_test(group).await;
    let persisted = previous.group_runtime_state().await;
    for changed_endpoint in [false, true] {
        let next_source = if changed_endpoint {
            source.replace("relay.example.test", "changed.example.test")
        } else {
            source.clone()
        };
        for choice in [Some("Relay"), Some("Other"), None] {
            for restore in [false, true] {
                let next = engine_from_profile(&next_source);
                if let Some(choice) = choice {
                    next.select_member("Transport", choice).await.unwrap();
                }
                if restore {
                    next.restore_group_runtime_state(&persisted).await;
                } else {
                    next.inherit_compatible_group_state(&previous).await;
                }
                let compatible = !changed_endpoint && choice == Some("Relay");
                let state = next.state.read().await;
                assert_eq!(
                    state.health.contains_key(&health_key("Group", "Leaf")),
                    compatible,
                    "endpoint={changed_endpoint} choice={choice:?} restore={restore}",
                );
                assert_eq!(state.health[&health_key("Group", "Other")].rtt_ms, Some(41));
                assert_eq!(state.last_eval.contains_key("Group"), compatible);
            }
        }
    }
}

#[test]
fn native_and_external_outbound_identity_includes_hidden_configuration_material() {
    // Windows paths need a drive to be absolute.
    let helper = if cfg!(windows) {
        "C:/mock-helper"
    } else {
        "/usr/bin/mock-helper"
    };
    let external =
        format!("[Proxy]\nLeaf=external,exec={helper},local-port=1080,args=mock-secret\n");
    let cases = [
        (
            "[Proxy]\nLeaf=tailscale,section-name=mock-tailnet\n[Tailscale mock-tailnet]\nauth-key=mock-secret\n",
            "mock-secret",
            "mock-next-secret",
        ),
        (external.as_str(), "mock-secret", "mock-next-secret"),
        (
            "[Proxy]\nLeaf=wireguard,section-name=mock-tunnel\n[WireGuard mock-tunnel]\n\
            private-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nself-ip=192.0.2.2\n\
            peer=(public-key=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=,allowed-ips=192.0.2.0/24,endpoint=203.0.113.2:51820)\n",
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
        ),
    ];
    for (source, original, replacement) in cases {
        let first = engine_from_profile(source);
        let second = engine_from_profile(&source.replace(original, replacement));
        let first = &first.table().find_leaf("Leaf").unwrap().outbound;
        let second = &second.table().find_leaf("Leaf").unwrap().outbound;
        assert_eq!(format!("{first:?}"), format!("{second:?}"));
        assert!(first.history_fingerprint().is_some());
        assert_ne!(first.history_fingerprint(), second.history_fingerprint());
    }
}
