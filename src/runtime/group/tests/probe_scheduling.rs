use super::*;

#[test]
fn group_probe_cache_snapshot_reports_freshness_and_deadline() {
    let now = Instant::now();
    let interval = Duration::from_secs(60);

    let missing = GroupProbeCacheSnapshot::new(None, interval, now);
    assert_eq!(missing.state, GroupProbeCacheState::Missing);
    assert_eq!(missing.age, None);
    assert_eq!(missing.due_in, None);

    let fresh =
        GroupProbeCacheSnapshot::new(now.checked_sub(Duration::from_secs(15)), interval, now);
    assert_eq!(fresh.state, GroupProbeCacheState::Fresh);
    assert_eq!(fresh.age, Some(Duration::from_secs(15)));
    assert_eq!(fresh.due_in, Some(Duration::from_secs(45)));
    assert_eq!(fresh.probe_mode(true), "reuse_cached_health");

    let due = GroupProbeCacheSnapshot::new(now.checked_sub(Duration::from_secs(61)), interval, now);
    assert_eq!(due.state, GroupProbeCacheState::Due);
    assert_eq!(due.age, Some(Duration::from_secs(61)));
    assert_eq!(due.due_in, Some(Duration::ZERO));
    assert_eq!(due.probe_mode(true), "wait_for_probe");
    assert_eq!(due.probe_mode(false), "request_background_probe");
}

#[tokio::test]
async fn background_probe_kicks_are_single_flight_and_respect_interval() {
    let engine = engine_from_profile("[Proxy Group]\nAuto = url-test, REJECT, interval=60\n");
    let group = engine.table().find_group("Auto").unwrap().clone();
    let hook = install_probe_batch_hook(&engine);

    for _ in 0..32 {
        engine.kick_background_probes(&group, None);
    }
    wait_for_probe_starts(&hook, 1).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(hook.starts.load(Ordering::SeqCst), 1);

    hook.release();
    wait_for_probe_flight(&engine, "Auto").await;
    assert!(engine.state.read().await.last_eval.contains_key("Auto"));

    for _ in 0..8 {
        engine.kick_background_probes(&group, None);
    }
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(hook.starts.load(Ordering::SeqCst), 1);

    let expired = Instant::now()
        .checked_sub(group.interval + Duration::from_secs(1))
        .unwrap();
    engine
        .state
        .write()
        .await
        .last_eval
        .insert(group.name.clone(), expired);
    engine.kick_background_probes(&group, None);
    wait_for_probe_starts(&hook, 2).await;
    wait_for_probe_flight(&engine, "Auto").await;
    assert_eq!(hook.starts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn smart_scheduler_starts_due_group_once_without_business_traffic() {
    let engine = engine_from_profile(
        "[Proxy]\nLeaf = http, 127.0.0.1, 1, test-timeout=0.05\n[Proxy Group]\nSmart = smart, Leaf\n",
    );
    let hook = install_probe_batch_hook(&engine);

    engine.schedule_smart_probes(None).await;
    wait_for_probe_starts(&hook, 1).await;
    for _ in 0..8 {
        engine.schedule_smart_probes(None).await;
    }
    assert_eq!(hook.starts.load(Ordering::SeqCst), 1);

    hook.release();
    wait_for_probe_flight(&engine, "Smart").await;
    assert!(engine.state.read().await.last_eval.contains_key("Smart"));
    engine.schedule_smart_probes(None).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(hook.starts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn dial_deadline_caps_the_complete_operation() {
    let error = with_dial_deadline(
        Duration::from_millis(10),
        "Proxy",
        "example.test",
        443,
        std::future::pending::<Result<()>>(),
    )
    .await
    .unwrap_err();

    let message = format!("{error:#}");
    assert!(message.contains("dial `Proxy` to example.test:443 timed out"));
}

#[tokio::test]
async fn concurrent_evaluate_before_use_callers_wait_for_one_probe_batch() {
    const CALLERS: usize = 24;
    let engine = engine_from_profile(
        "[Proxy Group]\nAuto = url-test, REJECT, interval=60, evaluate-before-use=true\n",
    );
    let hook = install_probe_batch_hook(&engine);
    let barrier = Arc::new(tokio::sync::Barrier::new(CALLERS + 1));
    let mut callers = Vec::new();
    for _ in 0..CALLERS {
        let engine = Arc::clone(&engine);
        let barrier = Arc::clone(&barrier);
        callers.push(tokio::spawn(async move {
            barrier.wait().await;
            engine.resolve_udp_leaf("Auto", "example.test").await
        }));
    }

    barrier.wait().await;
    wait_for_probe_starts(&hook, 1).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(hook.starts.load(Ordering::SeqCst), 1);
    assert!(callers.iter().all(|caller| !caller.is_finished()));

    hook.release();
    for caller in callers {
        let resolved = caller.await.unwrap().unwrap();
        assert_eq!(resolved.leaf_name, "REJECT");
    }
    assert!(engine.state.read().await.last_eval.contains_key("Auto"));
}

#[tokio::test]
async fn every_automatic_group_waits_for_evaluation_before_udp_selection() {
    for kind in ["fallback", "load-balance", "smart"] {
        let engine = engine_from_profile(&format!(
            "[Proxy]\nNode = http, 127.0.0.1, 1\n[Proxy Group]\nAuto = {kind}, Node, interval=60, evaluate-before-use=true\n"
        ));
        let hook = install_probe_batch_hook(&engine);
        let resolve = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move { engine.resolve_udp_leaf("Auto", "example.test").await })
        };

        wait_for_probe_starts(&hook, 1).await;
        assert!(!resolve.is_finished(), "{kind} selected before evaluation");
        hook.release();

        assert_eq!(resolve.await.unwrap().unwrap().leaf_name, "Node");
        assert!(engine.state.read().await.last_eval.contains_key("Auto"));
    }
}

#[tokio::test]
async fn fallback_and_load_balance_wait_for_evaluation_before_tcp_dial() {
    for kind in ["fallback", "load-balance"] {
        let engine = engine_from_profile(&format!(
            "[Proxy Group]\nAuto = {kind}, REJECT, interval=60, evaluate-before-use=true\n"
        ));
        let hook = install_probe_batch_hook(&engine);
        let dial = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move { engine.dial("Auto", "example.test", 443).await })
        };

        wait_for_probe_starts(&hook, 1).await;
        assert!(!dial.is_finished(), "{kind} dialed before evaluation");
        hook.release();

        assert!(dial.await.unwrap().is_err());
        assert!(engine.state.read().await.last_eval.contains_key("Auto"));
    }
}

#[tokio::test]
async fn fallback_waits_for_evaluation_before_http_dial() {
    let engine = engine_from_profile(
        "[Proxy Group]\nAuto = fallback, REJECT, interval=60, evaluate-before-use=true\n",
    );
    let hook = install_probe_batch_hook(&engine);
    let dial = {
        let engine = Arc::clone(&engine);
        tokio::spawn(async move { engine.dial_http("Auto", "example.test", 80).await })
    };

    wait_for_probe_starts(&hook, 1).await;
    assert!(!dial.is_finished());
    hook.release();

    assert!(dial.await.unwrap().is_err());
    assert!(engine.state.read().await.last_eval.contains_key("Auto"));
}

#[tokio::test]
async fn zero_interval_evaluate_followers_share_the_completed_probe_batch() {
    const FOLLOWERS: usize = 16;
    let engine = engine_from_profile(
        "[Proxy Group]\nAuto = url-test, REJECT, interval=0, evaluate-before-use=true\n",
    );
    let hook = install_probe_batch_hook(&engine);
    let leader = {
        let engine = Arc::clone(&engine);
        tokio::spawn(async move { engine.resolve_udp_leaf("Auto", "leader.test").await })
    };
    wait_for_probe_starts(&hook, 1).await;
    let flight = engine
        .probe_flights
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&policy_identity_key("Auto"))
        .cloned()
        .expect("leader probe flight");

    let mut followers = Vec::new();
    for index in 0..FOLLOWERS {
        let engine = Arc::clone(&engine);
        followers.push(tokio::spawn(async move {
            engine
                .resolve_udp_leaf("Auto", &format!("follower-{index}.test"))
                .await
        }));
    }
    tokio::time::timeout(
        Duration::from_secs(1),
        flight.wait_for_followers(FOLLOWERS as u64),
    )
    .await
    .expect("evaluate followers did not join the leader flight");
    assert_eq!(hook.starts.load(Ordering::SeqCst), 1);

    hook.release();
    assert_eq!(leader.await.unwrap().unwrap().leaf_name, "REJECT");
    for follower in followers {
        assert_eq!(follower.await.unwrap().unwrap().leaf_name, "REJECT");
    }
    assert_eq!(hook.starts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn synchronous_probe_caller_waits_for_background_leader() {
    let engine = engine_from_profile("[Proxy Group]\nAuto = url-test, REJECT, interval=60\n");
    let group = engine.table().find_group("Auto").unwrap().clone();
    let hook = install_probe_batch_hook(&engine);
    engine.kick_background_probes(&group, None);
    wait_for_probe_starts(&hook, 1).await;

    let follower = {
        let engine = Arc::clone(&engine);
        let group = group.clone();
        tokio::spawn(async move { engine.run_probes_parallel(&group, None).await })
    };
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(!follower.is_finished());
    assert_eq!(hook.starts.load(Ordering::SeqCst), 1);

    hook.release();
    follower.await.unwrap();
    assert_eq!(hook.starts.load(Ordering::SeqCst), 1);
    assert!(engine.state.read().await.last_eval.contains_key("Auto"));
}

#[tokio::test]
async fn scheduled_probe_batches_for_different_groups_run_in_parallel() {
    let engine = engine_from_profile(
        r#"
[Proxy Group]
First = url-test, REJECT, interval=60, evaluate-before-use=true
Second = url-test, REJECT, interval=60, evaluate-before-use=true
"#,
    );
    let first = engine.table().find_group("First").unwrap().clone();
    let second = engine.table().find_group("Second").unwrap().clone();
    let hook = install_probe_batch_hook(&engine);
    let first_task = {
        let engine = Arc::clone(&engine);
        tokio::spawn(async move { engine.run_probes_parallel(&first, None).await })
    };
    let second_task = {
        let engine = Arc::clone(&engine);
        tokio::spawn(async move { engine.run_probes_parallel(&second, None).await })
    };

    wait_for_probe_starts(&hook, 2).await;
    assert!(!first_task.is_finished());
    assert!(!second_task.is_finished());
    assert_eq!(
        engine
            .probe_flights
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len(),
        2
    );

    hook.release();
    first_task.await.unwrap();
    second_task.await.unwrap();
}

#[tokio::test]
async fn probe_entry_points_share_the_engine_wide_limit() {
    let engine = engine_from_profile("[Proxy Group]\nAuto = url-test, REJECT\n");
    let group = engine.table().find_group("Auto").unwrap().clone();
    let mut held = Vec::new();
    for _ in 0..GROUP_PROBE_CONCURRENCY {
        held.push(engine.probe_permits.acquire().await.unwrap());
    }
    let blocked = {
        let engine = Arc::clone(&engine);
        tokio::spawn(async move { engine.probe_member_health(&group, "REJECT", None).await })
    };
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(!blocked.is_finished());

    held.pop();
    let (result, _) = tokio::time::timeout(Duration::from_secs(1), blocked)
        .await
        .expect("probe did not start after a global permit was released")
        .unwrap();
    assert!(result.is_err());
}

#[tokio::test]
async fn nested_probe_groups_do_not_deadlock_when_permits_are_saturated() {
    let inner_groups = (0..GROUP_PROBE_CONCURRENCY)
        .map(|index| {
            format!("Inner{index} = url-test, REJECT, interval=60, evaluate-before-use=true")
        })
        .collect::<Vec<_>>()
        .join("\n");
    let members = (0..GROUP_PROBE_CONCURRENCY)
        .map(|index| format!("Inner{index}"))
        .collect::<Vec<_>>()
        .join(", ");
    let engine = engine_from_profile(&format!(
        "[Proxy Group]\n{inner_groups}\nOuter = url-test, {members}, interval=60, evaluate-before-use=true\n"
    ));
    let outer = engine.table().find_group("Outer").unwrap().clone();

    tokio::time::timeout(
        Duration::from_secs(2),
        engine.run_probes_parallel(&outer, None),
    )
    .await
    .expect("nested group probes exhausted the engine-wide permit pool");
}

#[tokio::test]
async fn large_probe_batch_shares_one_group_snapshot() {
    const MEMBERS: usize = 64;
    let mut source = String::from("[Proxy]\n");
    let mut names = Vec::with_capacity(MEMBERS);
    for index in 0..MEMBERS {
        let name = format!("Node{index:02}");
        // Windows retries a refused loopback SYN for about a second.
        source.push_str(&format!("{name} = http, 127.0.0.1, 1, test-timeout=0.05\n"));
        names.push(name);
    }
    source.push_str("[Proxy Group]\nAuto = url-test");
    for name in &names {
        source.push_str(", ");
        source.push_str(name);
    }
    source.push_str(", timeout=0.01\n");

    let engine = engine_from_profile(&source);
    let group = engine.table().find_group("Auto").unwrap();
    let hook = install_probe_batch_hook(&engine);
    hook.release();
    tokio::time::timeout(
        Duration::from_secs(2),
        engine.run_probe_batch(Arc::new(group.clone()), None),
    )
    .await
    .expect("large probe batch timed out");

    assert_eq!(hook.starts.load(Ordering::SeqCst), 1);
    assert_eq!(
        hook.group_instances
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len(),
        1
    );
    assert_eq!(engine.state.read().await.health.len(), MEMBERS);
}

#[tokio::test]
async fn cancelled_probe_leader_wakes_follower_to_retry_before_last_eval() {
    let engine = engine_from_profile(
        "[Proxy Group]\nAuto = url-test, REJECT, interval=60, evaluate-before-use=true\n",
    );
    let group = engine.table().find_group("Auto").unwrap().clone();
    let hook = install_probe_batch_hook(&engine);
    let leader = {
        let engine = Arc::clone(&engine);
        let group = group.clone();
        tokio::spawn(async move { engine.run_probes_parallel(&group, None).await })
    };

    wait_for_probe_starts(&hook, 1).await;
    let follower = {
        let engine = Arc::clone(&engine);
        let group = group.clone();
        tokio::spawn(async move { engine.run_probes_parallel(&group, None).await })
    };
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(!follower.is_finished());

    leader.abort();
    assert!(leader.await.unwrap_err().is_cancelled());
    wait_for_probe_starts(&hook, 2).await;
    assert!(!engine.state.read().await.last_eval.contains_key("Auto"));

    hook.release();
    follower.await.unwrap();
    assert_eq!(hook.starts.load(Ordering::SeqCst), 2);
    assert!(
        engine
            .probe_flights
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty()
    );
    assert!(engine.state.read().await.last_eval.contains_key("Auto"));
}

#[tokio::test]
async fn panicking_probe_leader_clears_flight_without_updating_last_eval() {
    let engine = engine_from_profile(
        "[Proxy Group]\nAuto = url-test, REJECT, interval=60, evaluate-before-use=true\n",
    );
    let group = engine.table().find_group("Auto").unwrap().clone();
    let hook = install_probe_batch_hook(&engine);
    hook.panic_on_start.store(true, Ordering::SeqCst);
    let leader = {
        let engine = Arc::clone(&engine);
        let group = group.clone();
        tokio::spawn(async move { engine.run_probes_parallel(&group, None).await })
    };

    assert!(leader.await.unwrap_err().is_panic());
    assert!(
        engine
            .probe_flights
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty()
    );
    assert!(!engine.state.read().await.last_eval.contains_key("Auto"));

    hook.panic_on_start.store(false, Ordering::SeqCst);
    hook.release();
    engine.run_probes_parallel(&group, None).await;
    assert_eq!(hook.starts.load(Ordering::SeqCst), 2);
    assert!(engine.state.read().await.last_eval.contains_key("Auto"));
}

#[tokio::test]
async fn route_explanation_resolves_nested_groups_and_underlying_chain() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Exit = http, 127.0.0.1, 8080, underlying-proxy=Transport
Transport = socks5, 127.0.0.1, 1080, underlying-proxy=Foundation
Foundation = http, 127.0.0.1, 8081
[Proxy Group]
Outer = select, Inner
Inner = select, Exit
"#,
    );

    let explanation = engine.explain_policy("Outer", "example.com", "TCP").await;
    assert_eq!(
        explanation.policy_chain,
        ["Outer", "Inner", "Exit", "Transport", "Foundation"]
    );
    assert_eq!(explanation.underlying_chain, ["Transport", "Foundation"]);
    assert_eq!(explanation.final_node.as_deref(), Some("Exit"));
    assert_eq!(explanation.outbound_type.as_deref(), Some("http"));
    assert_eq!(explanation.builtin_action, None);
    assert_eq!(explanation.error, None);
    assert_eq!(explanation.groups.len(), 2);
    assert!(explanation.groups.iter().all(|step| step.stage == "policy"));
    assert_eq!(
        spike_transport::format_route_chain(
            &explanation.policy_chain,
            explanation.final_node.as_deref().unwrap_or_default(),
        ),
        "Outer -> Inner -> Exit (via Transport::Foundation)"
    );
}

#[tokio::test]
async fn group_underlying_applies_to_direct_members_only() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Leaf = http, leaf.example.test, 8080, underlying-proxy=LeafEntry
LeafEntry = socks5, leaf-entry.example.test, 1080
GroupEntry = socks5, group-entry.example.test, 1080
[Proxy Group]
DirectGroup = select, Leaf, DIRECT, REJECT, underlying-proxy=GroupEntry
Inner = select, Leaf
Chained = select, Leaf, underlying-proxy=LeafEntry
Outer = select, Inner, Chained, underlying-proxy=GroupEntry
"#,
    );

    let direct_group = engine.table().find_group("DirectGroup").unwrap();
    assert_eq!(
        direct_group.members,
        ["Leaf (via GroupEntry)", "DIRECT", "REJECT"]
    );
    let direct = engine
        .explain_policy("DirectGroup", "example.com", "TCP")
        .await;
    assert_eq!(
        direct.policy_chain,
        ["DirectGroup", "Leaf (via GroupEntry)", "GroupEntry"]
    );
    assert_eq!(direct.underlying_chain, ["GroupEntry"]);

    let leaf = engine.explain_policy("Leaf", "example.com", "TCP").await;
    assert_eq!(leaf.policy_chain, ["Leaf", "LeafEntry"]);
    assert_eq!(leaf.underlying_chain, ["LeafEntry"]);

    // Nested groups keep their own configuration.
    let outer = engine.table().find_group("Outer").unwrap();
    assert_eq!(outer.members, ["Inner", "Chained"]);
    let nested = engine.explain_policy("Outer", "example.com", "TCP").await;
    assert_eq!(nested.policy_chain, ["Outer", "Inner", "Leaf", "LeafEntry"]);
    assert_eq!(nested.underlying_chain, ["LeafEntry"]);
    engine.select_member("Outer", "Chained").await.unwrap();
    let chained = engine.explain_policy("Outer", "example.com", "TCP").await;
    assert_eq!(
        chained.policy_chain,
        ["Outer", "Chained", "Leaf (via LeafEntry)", "LeafEntry"]
    );

    // Selections saved with the declared name map to the derived member.
    assert_eq!(
        engine.select_member("DirectGroup", "Leaf").await.unwrap(),
        ("DirectGroup".into(), "Leaf (via GroupEntry)".into())
    );
    assert!(engine.select_member("Outer", "Leaf").await.is_err());
    // Group tests resolve member names the same way.
    let table = engine.table();
    let direct_group = table.find_group("DirectGroup").unwrap();
    for requested in ["Leaf", "Leaf (via GroupEntry)"] {
        assert_eq!(
            table.group_member(direct_group, requested).as_deref(),
            Some("Leaf (via GroupEntry)")
        );
    }
    for requested in ["leaf", "leaf (via groupentry)"] {
        assert_eq!(table.group_member(direct_group, requested), None);
    }
    assert_eq!(table.group_member(direct_group, "Chained"), None);
    assert_eq!(
        table.group_member(table.find_group("Outer").unwrap(), "Leaf"),
        None
    );
}

#[tokio::test]
async fn udp_resolution_uses_derived_member_for_group_underlying() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Leaf = socks5, leaf.example.test, 1080, udp-relay=true, underlying-proxy=LeafEntry
LeafEntry = socks5, leaf-entry.example.test, 1080, udp-relay=true
GroupEntry = socks5, group-entry.example.test, 1080, udp-relay=true
[Proxy Group]
G = select, Leaf, underlying-proxy=GroupEntry
Inner = select, Leaf
Outer = select, Inner, underlying-proxy=GroupEntry
"#,
    );

    let resolved = engine.resolve_udp_leaf("G", "example.com").await.unwrap();
    assert_eq!(resolved.leaf_name, "Leaf (via GroupEntry)");
    assert_eq!(resolved.leaf.underlying.as_deref(), Some("GroupEntry"));
    let revalidated = engine
        .revalidate_udp_leaf("G", "example.com", &resolved.group_choices)
        .await
        .unwrap();
    assert_eq!(revalidated.leaf.underlying.as_deref(), Some("GroupEntry"));

    let nested = engine
        .resolve_udp_leaf("Outer", "example.com")
        .await
        .unwrap();
    assert_eq!(nested.leaf_name, "Leaf");
    assert_eq!(nested.leaf.underlying.as_deref(), Some("LeafEntry"));
    let nested_revalidated = engine
        .revalidate_udp_leaf("Outer", "example.com", &nested.group_choices)
        .await
        .unwrap();
    assert_eq!(
        nested_revalidated.leaf.underlying.as_deref(),
        Some("LeafEntry")
    );
}

#[tokio::test]
async fn probe_health_isolated_by_effective_underlying_route() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Leaf = http, leaf.example.test, 8080
EntryA = socks5, entry-a.example.test, 1080
EntryB = socks5, entry-b.example.test, 1080
[Proxy Group]
A = select, Leaf, underlying-proxy=EntryA
B = select, Leaf, underlying-proxy=EntryB
C = select, Leaf, underlying-proxy=EntryA
"#,
    );

    let group = engine.table().find_group("A").unwrap();
    let target = engine
        .direct_probe_target(group, "Leaf (via EntryA)")
        .await
        .unwrap();
    let snapshot = probe_ok(10);
    assert!(
        engine
            .record_target_probe_result(&target, snapshot, Instant::now())
            .await
    );

    let state = engine.state.read().await;
    assert!(
        state
            .health
            .contains_key(&health_key("A", "Leaf (via EntryA)"))
    );
    assert!(
        state
            .health
            .contains_key(&health_key("C", "Leaf (via EntryA)"))
    );
    assert!(
        !state
            .health
            .contains_key(&health_key("B", "Leaf (via EntryB)"))
    );
}

#[tokio::test]
async fn probe_owner_index_covers_every_nested_leaf() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, a.example.test, 8080
B = http, b.example.test, 8080
[Proxy Group]
Nested = url-test, A, B
Parent = select, Nested
"#,
    );
    let parent = engine.table().find_group("Parent").unwrap();

    for member in ["A", "B"] {
        let target = engine.direct_probe_target(parent, member).await.unwrap();
        let owners = engine.probe_owner_names(member, &target.route);
        assert!(owners.iter().any(|owner| owner == "Nested"));
        assert!(owners.iter().any(|owner| owner == "Parent"));
    }
}

#[tokio::test]
async fn smart_feedback_uses_one_owned_worker() {
    let engine =
        engine_from_profile("[Proxy]\nLeaf = direct\n[Proxy Group]\nSmart = smart, Leaf\n");
    assert!(engine.state.read().await.smart_cursor.contains_key("Smart"));

    engine.start_smart_feedback_worker();
    engine
        .smart_feedback_tx
        .send(SmartStreamFeedback::Success {
            group: "Smart".into(),
            member: "Leaf".into(),
            target_host: "service.example.test".into(),
            protocol: "TCP",
            delay: Duration::from_millis(12),
            retransmission: None,
        })
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if engine
                .state
                .read()
                .await
                .health
                .get(&health_key("Smart", "Leaf"))
                .and_then(|health| health.first_data_delay_ms)
                .is_some()
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("smart feedback worker did not apply feedback");

    assert!(
        engine
            .smart_feedback_worker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    );
}

#[test]
fn group_underlying_cycle_rejects_the_member_selection() {
    let parse = |source: &str| {
        parse_str(
            source,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap()
    };
    let error = PolicyTable::from_profile(&parse(
        "[Proxy]\nLeaf = http, leaf.example.test, 8080\n[Proxy Group]\nG = select, Leaf, underlying-proxy=G\n",
    ))
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("proxy group `G` cannot use itself as underlying-proxy"),
        "unexpected error: {error:#}"
    );

    let profile = parse(
        "[Proxy]\nLeaf = http, leaf.example.test, 8080\n[Proxy Group]\nG = select, Leaf, underlying-proxy=H\nH = select, G\n",
    );
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
    let error = engine.canonical_selection("G", "Leaf").unwrap_err();
    assert!(
        format!("{error:#}").contains("G -> Leaf (via H) -> H -> G"),
        "unexpected error: {error:#}"
    );
}

#[tokio::test]
async fn current_selection_snapshot_reports_the_runtime_decision_basis() {
    let engine = engine_from_profile(
        "[Proxy]\n\
             A = direct\n\
             B = direct\n\
             [Proxy Group]\n\
             Manual = select, A, B\n\
             Fallback = fallback, A, B\n\
             Url = url-test, A, B\n\
             Smart = smart, A, B\n\
             Balanced = load-balance, A, B\n",
    );

    assert_eq!(
        engine.current_selection_snapshot("Manual").await.unwrap(),
        GroupSelectionSnapshot {
            selected: Some("A".into()),
            basis: "first_usable_member",
        }
    );
    engine.select_member("Manual", "B").await.unwrap();
    engine.mark_dead("Fallback", "A").await;
    engine.mark_alive("Fallback", "B", Some(20)).await;
    {
        let mut state = engine.state.write().await;
        state.url_test_winner.insert("Url".into(), "B".into());
        state.smart_last_selected.insert("Smart".into(), "B".into());
    }

    for (group, selected, basis) in [
        ("Manual", "B", "manual_override"),
        ("Fallback", "B", "first_available_member"),
        ("Url", "B", "url_test_winner"),
        ("Smart", "B", "last_smart_selection"),
        ("Balanced", "A", "per_connection_preview"),
    ] {
        assert_eq!(
            engine.current_selection_snapshot(group).await.unwrap(),
            GroupSelectionSnapshot {
                selected: Some(selected.into()),
                basis,
            },
            "unexpected selection snapshot for {group}"
        );
    }
}

#[tokio::test]
async fn conditional_underlying_cycle_skips_invalid_default_member() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Loop = http, loop.example.test, 8080, underlying-proxy=Relay
Safe = direct
[Proxy Group]
Relay = select, Loop, Safe
"#,
    );

    assert_eq!(
        engine.current_selection("Relay").await.as_deref(),
        Some("Safe")
    );
    let error = engine.select_member("Relay", "Loop").await.unwrap_err();
    assert!(
        format!("{error:#}").contains("Relay -> Loop -> Relay"),
        "unexpected error: {error:#}"
    );
}

#[tokio::test]
async fn cyclic_groups_use_failed_reject_for_tcp_http_udp_and_explain() {
    let engine = engine_from_profile("[Proxy Group]\nA = select, B\nB = select, A\n");

    let explanation = engine.explain_policy("A", "example.test", "TCP").await;
    assert_eq!(explanation.policy_chain, ["A", "B", "FAILED"]);
    assert_eq!(explanation.builtin_action.as_deref(), Some("reject"));
    assert!(explanation.error.is_none());
    assert_eq!(explanation.groups.last().unwrap().selected, "FAILED");
    assert_eq!(
        engine.current_selection("A").await.as_deref(),
        Some("FAILED")
    );

    let tcp = match engine.dial("A", "example.test", 443).await {
        Ok(_) => panic!("cyclic group unexpectedly dialed"),
        Err(error) => error,
    };
    assert!(format!("{tcp:#}").contains("rejected by policy"));
    let http = match engine.dial_http("A", "example.test", 80).await {
        Ok(_) => panic!("cyclic group unexpectedly dialed over HTTP"),
        Err(error) => error,
    };
    assert!(format!("{http:#}").contains("rejected by policy"));
    let udp = engine.resolve_udp_leaf("A", "example.test").await.unwrap();
    assert_eq!(udp.leaf_name, "FAILED");
    assert!(udp.leaf.outbound.is_reject());

    assert_eq!(
        engine
            .cyclic_group_warnings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len(),
        1
    );
}

#[tokio::test]
async fn select_change_keeps_established_entry_routes() {
    use crate::runtime::stats::ConnectionLog;

    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8080
B = http, 127.0.0.1, 8081
[Proxy Group]
Foo = select, A, B
Bar = select, A, B
"#,
    );
    let conn_log = ConnectionLog::new(16);
    engine.attach_connection_log(Arc::clone(&conn_log));
    engine.select_member("Foo", "A").await.unwrap();
    engine.select_member("Bar", "A").await.unwrap();

    // Simulate dialed tunnels: Foo→A→x and Bar→A→y.
    let foo_conn = conn_log
        .start(
            "127.0.0.1:1".into(),
            "x.example".into(),
            443,
            "Foo".into(),
            "connect",
        )
        .await;
    let _ = conn_log
        .record_resolved_route(
            foo_conn.id(),
            ResolvedRouteIdentity {
                policy_chain: vec!["Foo".to_string(), "A".to_string()],
                node: "A".to_string(),
            },
            "Foo -> A".to_string(),
            None,
        )
        .await;
    let bar_conn = conn_log
        .start(
            "127.0.0.1:2".into(),
            "y.example".into(),
            443,
            "Bar".into(),
            "connect",
        )
        .await;
    let _ = conn_log
        .record_resolved_route(
            bar_conn.id(),
            ResolvedRouteIdentity {
                policy_chain: vec!["Bar".to_string(), "A".to_string()],
                node: "A".to_string(),
            },
            "Bar -> A".to_string(),
            None,
        )
        .await;
    // Switch only Foo A→B: established tunnels keep their original routes.
    engine.select_member("Foo", "B").await.unwrap();
    assert!(
        !foo_conn.kill_requested(),
        "Foo→A tunnel must survive after Foo selects B"
    );
    assert!(
        !bar_conn.kill_requested(),
        "Bar→A tunnel must survive when only Foo changes"
    );
    assert_eq!(
        engine.current_selection("Foo").await.as_deref(),
        Some("B"),
        "new Foo connections must observe the updated selection"
    );
}

#[tokio::test]
async fn explicit_group_retest_only_kills_mismatched_routes() {
    use crate::runtime::stats::ConnectionLog;

    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8080
B = http, 127.0.0.1, 8081
[Proxy Group]
Foo = select, A, B
Bar = select, A, B
Smart = smart, A, B
"#,
    );
    let conn_log = ConnectionLog::new(16);
    engine.attach_connection_log(Arc::clone(&conn_log));
    engine.select_member("Foo", "A").await.unwrap();
    engine.select_member("Bar", "A").await.unwrap();

    let foo_conn = conn_log
        .start(
            "127.0.0.1:1".into(),
            "x.example".into(),
            443,
            "Foo".into(),
            "connect",
        )
        .await;
    let _ = conn_log
        .record_resolved_route(
            foo_conn.id(),
            ResolvedRouteIdentity {
                policy_chain: vec!["Foo".to_string(), "A".to_string()],
                node: "A".to_string(),
            },
            "Foo -> A".to_string(),
            None,
        )
        .await;
    let bar_conn = conn_log
        .start(
            "127.0.0.1:2".into(),
            "y.example".into(),
            443,
            "Bar".into(),
            "connect",
        )
        .await;
    let _ = conn_log
        .record_resolved_route(
            bar_conn.id(),
            ResolvedRouteIdentity {
                policy_chain: vec!["Bar".to_string(), "A".to_string()],
                node: "A".to_string(),
            },
            "Bar -> A".to_string(),
            None,
        )
        .await;
    let smart_conn = conn_log
        .start(
            "127.0.0.1:3".into(),
            "z.example".into(),
            443,
            "Smart".into(),
            "connect",
        )
        .await;
    let _ = conn_log
        .record_resolved_route(
            smart_conn.id(),
            ResolvedRouteIdentity {
                policy_chain: vec!["Smart".to_string(), "A".to_string()],
                node: "A".to_string(),
            },
            "Smart -> A".to_string(),
            None,
        )
        .await;

    engine.select_member("Foo", "B").await.unwrap();
    assert!(!foo_conn.kill_requested());
    assert!(!bar_conn.kill_requested());
    assert!(!smart_conn.kill_requested());

    let smart_summary = engine
        .retest_active_routes_for_group("Smart")
        .await
        .expect("Smart active-route retest");
    assert_eq!(smart_summary.examined, 3);
    assert_eq!(smart_summary.unaffected, 2);
    assert_eq!(smart_summary.indeterminate, 1);
    assert_eq!(smart_summary.kill_requested, 0);
    assert!(!smart_conn.kill_requested());

    let summary = engine
        .retest_active_routes_for_group("Foo")
        .await
        .expect("explicit active-route retest");
    assert_eq!(summary.examined, 3);
    assert_eq!(summary.pending, 0);
    assert_eq!(summary.unaffected, 2);
    assert_eq!(summary.unchanged, 0);
    assert_eq!(summary.kill_requested, 1);
    assert_eq!(summary.indeterminate, 0);
    assert!(foo_conn.kill_requested());
    assert!(!bar_conn.kill_requested());
    assert!(!smart_conn.kill_requested());
}

#[tokio::test]
async fn data_plane_chain_format_matches_nested_select_and_underlying() {
    // Mirrors surge.conf: Google -> Proxy -> Neo (via Relay::HK::leaf).
    let engine = engine_from_profile(
        r#"
[Proxy]
Leaf = http, 127.0.0.1, 8080
Neo = http, 127.0.0.1, 8081, underlying-proxy=Relay
[Proxy Group]
HK = select, Leaf
Relay = select, HK
Proxy = select, Neo
Google = select, Proxy
"#,
    );
    engine.select_member("Google", "Proxy").await.unwrap();
    engine.select_member("Proxy", "Neo").await.unwrap();
    engine.select_member("Relay", "HK").await.unwrap();
    engine.select_member("HK", "Leaf").await.unwrap();

    let explanation = engine.explain_policy("Google", "google.com", "TCP").await;
    assert_eq!(
        spike_transport::format_route_chain(
            &explanation.policy_chain,
            explanation.final_node.as_deref().unwrap_or_default(),
        ),
        "Google -> Proxy -> Neo (via Relay::HK::Leaf)"
    );
}

#[tokio::test]
async fn snell_v6_reuse_keeps_via_chain_and_isolates_underlying_members() {
    use spike_transport::format_route_chain;
    use std::sync::atomic::Ordering;

    let (snell_port, snell_task) = start_snell_v6_raw_reuse_listener().await;
    let (hop_a_port, hop_a_accepts, hop_a_task) = start_repeating_http_connect_proxy().await;
    let (hop_b_port, hop_b_accepts, hop_b_task) = start_repeating_http_connect_proxy().await;
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
HopA = http, 127.0.0.1, {hop_a_port}
HopB = http, 127.0.0.1, {hop_b_port}
Neo = snell, 127.0.0.1, {snell_port}, psk=mock-secret, version=6, mode=unsafe-raw, reuse=true, underlying-proxy=Relay
[Proxy Group]
Relay = select, HopA, HopB
Proxy = select, Neo
"#
    ));
    engine.select_member("Proxy", "Neo").await.unwrap();
    engine.select_member("Relay", "HopA").await.unwrap();

    let mut first = engine
        .dial("Proxy", "alpha.example.test", 443)
        .await
        .unwrap();
    let first_route = first.outbound_route().unwrap().clone();
    assert_eq!(first_route.node(), "Neo");
    assert_eq!(
        format_route_chain(first_route.policy_chain(), first_route.node()),
        "Proxy -> Neo (via Relay::HopA)"
    );
    first.write_all(b"one").await.unwrap();
    let mut got = [0u8; 3];
    first.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"one");
    first.shutdown().await.unwrap();
    let _ = first.read_to_end(&mut Vec::new()).await;
    drop(first);

    let mut second = engine.dial("Proxy", "beta.example.test", 80).await.unwrap();
    let second_route = second.outbound_route().unwrap().clone();
    assert_eq!(
        format_route_chain(second_route.policy_chain(), second_route.node()),
        "Proxy -> Neo (via Relay::HopA)"
    );
    second.write_all(b"two").await.unwrap();
    let mut got = [0u8; 3];
    second.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"two");
    second.shutdown().await.unwrap();
    let _ = second.read_to_end(&mut Vec::new()).await;
    drop(second);
    assert_eq!(
        hop_a_accepts.load(Ordering::SeqCst),
        1,
        "pool hit must not open a second underlying CONNECT"
    );
    assert_eq!(hop_b_accepts.load(Ordering::SeqCst), 0);

    engine.select_member("Relay", "HopB").await.unwrap();
    let mut third = engine
        .dial("Proxy", "gamma.example.test", 443)
        .await
        .unwrap();
    let third_route = third.outbound_route().unwrap().clone();
    assert_eq!(
        format_route_chain(third_route.policy_chain(), third_route.node()),
        "Proxy -> Neo (via Relay::HopB)"
    );
    third.write_all(b"tri").await.unwrap();
    let mut got = [0u8; 3];
    third.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"tri");
    drop(third);
    assert_eq!(hop_b_accepts.load(Ordering::SeqCst), 1);
    assert_eq!(
        hop_a_accepts.load(Ordering::SeqCst),
        1,
        "switching Relay must not reuse the previous hop"
    );

    hop_a_task.abort();
    hop_b_task.abort();
    snell_task.abort();
}

#[tokio::test]
async fn route_explanation_reports_builtin_and_unresolved_paths() {
    let engine = engine_from_profile("");
    let direct = engine.explain_policy("DIRECT", "example.com", "TCP").await;
    assert_eq!(direct.builtin_action.as_deref(), Some("direct"));
    assert_eq!(direct.policy_chain, ["DIRECT"]);

    let reject = engine
        .explain_policy("REJECT-DROP", "example.com", "TCP")
        .await;
    assert_eq!(reject.builtin_action.as_deref(), Some("reject"));
    assert_eq!(reject.policy_chain, ["REJECT-DROP"]);

    let unknown = engine.explain_policy("Missing", "example.com", "TCP").await;
    assert_eq!(unknown.policy_chain.len(), 0);
    assert!(unknown.error.as_deref().unwrap().contains("unknown policy"));
}

#[tokio::test]
async fn route_explanation_does_not_advance_group_runtime_state() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8080
B = http, 127.0.0.1, 8081
[Proxy Group]
Balance = load-balance, A, B
"#,
    );

    let first = engine.explain_policy("Balance", "example.com", "TCP").await;
    let second = engine.explain_policy("Balance", "example.com", "TCP").await;
    assert_eq!(first, second);
    let state = engine.state.read().await;
    assert!(state.sticky.is_empty());
    assert!(state.last_eval.is_empty());
}
