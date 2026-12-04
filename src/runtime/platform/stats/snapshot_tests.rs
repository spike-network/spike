use super::*;

#[tokio::test]
async fn connection_timeline_survives_completion_and_json_roundtrip() {
    let log = ConnectionLog::new(16);
    let connection = log
        .start(
            "127.0.0.1:10000".into(),
            "example.test".into(),
            443,
            "DIRECT".into(),
            "connect",
        )
        .await;
    let id = connection.id();
    log.record_rule_timing(id, Duration::from_micros(10400))
        .await;
    log.record_decision_trace(
        id,
        crate::runtime::ControlConnectionDecisionTrace {
            rule: "FINAL".into(),
            rule_value: None,
            matched_sub_rules: vec!["DOMAIN,example.test".into(), "PROTOCOL,TCP".into()],
            rule_policy: "DIRECT".into(),
            pre_matching: false,
            dns: crate::runtime::ControlConnectionDnsDecision {
                mode: "resolved".into(),
                addresses: vec!["203.0.113.1".into()],
            },
            route: crate::runtime::ControlConnectionRouteDecision::from_policy_chain(
                vec!["DIRECT".into()],
                None,
            ),
        },
    )
    .await;
    let before = log.snapshot().await;
    let sub_rules = before.1[0]
        .timeline
        .iter()
        .filter(|event| event.message.starts_with("Sub-rule"))
        .map(|event| event.message.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        sub_rules,
        [
            "Sub-rule matched: DOMAIN,example.test",
            "Sub-rule matched: PROTOCOL,TCP"
        ]
    );
    log.record_resolved_route(
        id,
        ResolvedRouteIdentity {
            node: "DIRECT".into(),
            policy_chain: vec!["DIRECT".into()],
        },
        "DIRECT".into(),
        None,
    )
    .await;
    assert!(log.snapshot().await.0 > before.0);
    assert!(
        !before.1[0]
            .timeline
            .iter()
            .any(|event| event.phase.as_deref() == Some("establish"))
    );
    log.kill(id).await;
    log.finish(id, true, None).await;
    let (_, live, recent) = log.snapshot().await;
    assert!(live.is_empty());
    let record = &recent[0];
    let json = serde_json::to_value(record).unwrap();
    let decoded: ControlConnection = serde_json::from_value(json).unwrap();
    assert_eq!(&decoded, record);
    assert!(
        record
            .timeline
            .windows(2)
            .all(|pair| pair[0].elapsed_us <= pair[1].elapsed_us)
    );
    assert_eq!(
        record
            .timeline
            .iter()
            .find(|event| event.phase.as_deref() == Some("rule_dns"))
            .unwrap()
            .duration_us,
        Some(10400)
    );
    assert!(
        record
            .timeline
            .iter()
            .any(|event| event.message.contains("203.0.113.1"))
    );
    assert!(
        record
            .timeline
            .iter()
            .any(|event| event.phase.as_deref() == Some("establish"))
    );
    let last = record.timeline.last().unwrap();
    assert_eq!(last.message, "Disconnect: killed");
    assert_eq!(last.phase.as_deref(), Some("active"));
}

#[tokio::test]
async fn connection_timeline_is_bounded_and_preserves_terminal_event() {
    let log = ConnectionLog::new(16);
    let connection = log
        .start(
            "127.0.0.1:10000".into(),
            "example.test".into(),
            443,
            "DIRECT".into(),
            "connect",
        )
        .await;
    for _ in 0..100 {
        log.record_rule_timing(connection.id(), Duration::from_micros(100))
            .await;
    }
    log.finish(connection.id(), false, Some("dial failed".into()))
        .await;
    let record = log.snapshot().await.2.remove(0);
    assert_eq!(record.timeline.len(), 64);
    assert_eq!(record.timeline[0].elapsed_us, 0);
    assert_eq!(
        record.timeline.last().unwrap().message,
        "Disconnect: dial failed"
    );
    assert!(
        !record
            .timeline
            .iter()
            .any(|event| event.phase.as_deref() == Some("active"))
    );
}

#[tokio::test]
async fn queued_snapshot_cancellation_does_not_block_writes_or_leak_permits() {
    let log = ConnectionLog::new(16);
    let permits = log.snapshot_permits.acquire_many(2).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(5), log.snapshot())
            .await
            .is_err()
    );
    let connection = tokio::time::timeout(
        Duration::from_secs(1),
        log.start(
            "127.0.0.1:10000".into(),
            "queued.example.test".into(),
            443,
            "DIRECT".into(),
            "test",
        ),
    )
    .await
    .expect("queued snapshots must not hold the connection table lock");
    log.finish(connection.id(), true, None).await;
    drop(permits);
    let (_, live, recent) = tokio::time::timeout(Duration::from_secs(1), log.snapshot())
        .await
        .expect("cancelled reader must release its queue position");
    assert!(live.is_empty());
    assert_eq!(recent.len(), 1);
    assert_eq!(log.snapshot_permits.available_permits(), 2);
}

fn process(name: &str) -> crate::runtime::ControlProcessMetadata {
    crate::runtime::ControlProcessMetadata {
        pid: Some(42),
        uid: None,
        name: Some(name.into()),
        path: None,
        cgroup: None,
        container: None,
        lookup: "matched".into(),
    }
}

#[tokio::test]
async fn captured_snapshot_retains_metadata_counters_and_lifecycle_version() {
    let log = ConnectionLog::new(16);
    let connection = log
        .start(
            "127.0.0.1:10000".into(),
            "snapshot.example.test".into(),
            443,
            "DIRECT".into(),
            "test",
        )
        .await;
    let id = connection.id();
    log.set_process_metadata(id, Some(process("before"))).await;
    let activity = connection.activity_marker();
    activity.add_upload_bytes(5);
    let (sequence, captured) = {
        let state = log.state.read().await;
        (state.sequence, snapshot_live_connections(&state))
    };
    log.set_process_metadata(id, Some(process("after"))).await;
    activity.add_upload_bytes(7);
    log.kill(id).await;
    log.finish(id, true, None).await;

    let old = materialize_live_connections(captured);
    assert_eq!(old.len(), 1);
    assert_eq!(
        old[0].process.as_ref().unwrap().name.as_deref(),
        Some("before")
    );
    assert_eq!(old[0].upload_bytes, 5);
    assert!(!old[0].kill_requested);
    assert!(old[0].ok);
    let (next_sequence, live, recent) = log.snapshot().await;
    assert!(next_sequence > sequence);
    assert!(live.is_empty());
    assert_eq!(
        recent[0].process.as_ref().unwrap().name.as_deref(),
        Some("after")
    );
    assert_eq!(recent[0].upload_bytes, 12);
    assert!(recent[0].kill_requested);
    assert!(!recent[0].ok);
}

#[tokio::test]
async fn route_update_does_not_mutate_an_already_captured_trace() {
    let log = ConnectionLog::new(16);
    let connection = log
        .start(
            "127.0.0.1:10000".into(),
            "trace.example.test".into(),
            443,
            "Mock Group".into(),
            "test",
        )
        .await;
    let id = connection.id();
    {
        let mut state = log.state.write().await;
        let view = Arc::make_mut(&mut state.live.get_mut(&id).unwrap().view);
        view.decision_trace = Some(
            serde_json::from_value(serde_json::json!({
                "rule": "FINAL#1", "rule_policy": "Mock Group", "pre_matching": false,
                "dns": {"mode": "real-ip", "addresses": ["203.0.113.1"]},
                "route": {"policy_chain": ["Mock Group"], "node": null,
                          "group_steps": [], "underlying_chain": []}
            }))
            .unwrap(),
        );
    }
    let captured = {
        let state = log.state.read().await;
        snapshot_live_connections(&state)
    };
    log.record_resolved_route(
        id,
        ResolvedRouteIdentity {
            policy_chain: vec!["Mock Group".into(), "Mock Leaf".into()],
            node: "Mock Leaf".into(),
        },
        "Mock Group -> Mock Leaf".into(),
        None,
    )
    .await
    .unwrap();
    let old = materialize_live_connections(captured);
    assert!(old[0].decision_trace.as_ref().unwrap().route.node.is_none());
    let (_, live) = log.snapshot_live().await;
    assert_eq!(
        live[0]
            .decision_trace
            .as_ref()
            .unwrap()
            .route
            .node
            .as_deref(),
        Some("Mock Leaf")
    );
    log.finish(id, true, None).await;
}
