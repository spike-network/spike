use super::*;

async fn start(log: &Arc<ConnectionLog>, policy: &str, kind: &str) -> TrackedConnection {
    log.start(
        "127.0.0.1:10000".into(),
        "example.test".into(),
        443,
        policy.into(),
        kind,
    )
    .await
}

fn totals(
    label: &str,
    upload_bytes: u64,
    download_bytes: u64,
) -> crate::runtime::ControlTrafficRank {
    crate::runtime::ControlTrafficRank {
        label: label.into(),
        upload_bytes,
        download_bytes,
    }
}

#[tokio::test]
async fn policy_totals_do_not_restore_from_persisted_history() {
    struct Directory(PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let root = Directory(std::env::temp_dir().join(format!(
        "spike-policy-totals-{:032x}",
        rand::random::<u128>()
    )));
    let path = root.0.join("traffic.json");
    let metrics = RuntimeMetrics::new_persistent(path.clone()).await;
    let now = unix_time_millis();
    metrics.flush_traffic_history(now).await;
    let log = ConnectionLog::new_inner(0, None, Arc::clone(&metrics));
    let connection = start(&log, "DIRECT", "connect").await;
    connection.activity_marker().add_upload_bytes(10);
    connection.activity_marker().add_download_bytes(20);
    log.finish(connection.id(), true, None).await;
    metrics.flush_traffic_history(now).await;
    let restored = RuntimeMetrics::new_persistent(path).await;
    let history = restored.traffic_history.snapshot(TrafficMetricsSnapshot {
        sampled_at_unix_ms: now,
        ..Default::default()
    });
    assert_eq!(history.rankings.policies[0].label, "DIRECT");
    assert_eq!(history.rankings.policies[0].download_bytes, 20);
    let restarted = ConnectionLog::new_inner(0, None, restored);
    assert!(restarted.policy_traffic_totals().await.is_empty());
    assert_eq!(
        log.policy_traffic_totals().await,
        vec![totals("DIRECT", 10, 20)]
    );
}

#[tokio::test]
async fn policy_totals_include_live_bytes_and_survive_completion_and_recent_eviction() {
    let log = ConnectionLog::new(0);
    let connection = start(&log, "Mock Group", "connect").await;
    let marker = connection.activity_marker();
    marker.add_upload_bytes(12);
    marker.add_download_bytes(34);
    log.record_resolved_route(
        connection.id(),
        ResolvedRouteIdentity {
            policy_chain: vec!["Mock Group".into(), "Mock Leaf".into()],
            node: "Mock Leaf".into(),
        },
        "Mock Group -> Mock Leaf".into(),
        None,
    )
    .await
    .unwrap();
    let expected = vec![totals("Mock Group", 12, 34)];
    assert_eq!(log.policy_traffic_totals().await, expected);
    log.finish(connection.id(), true, None).await;
    assert_eq!(log.policy_traffic_totals().await, expected);
    for _ in 0..log.max_recent {
        let later = start(&log, "Mock Group", "connect").await;
        log.finish(later.id(), true, None).await;
    }
    assert!(
        log.snapshot()
            .await
            .2
            .iter()
            .all(|record| record.id != connection.id())
    );
    log.finish(connection.id(), true, None).await;
    assert_eq!(log.policy_traffic_totals().await, expected);
}

#[tokio::test]
async fn tcp_and_udp_bytes_aggregate_by_entry_policy_and_keep_labels_sorted() {
    let log = ConnectionLog::new(0);
    let tcp = start(&log, "Proxy", "connect").await;
    let udp = start(&log, "Proxy", "socks-udp").await;
    let direct = start(&log, "DIRECT", "tun-tcp").await;
    tcp.activity_marker().add_upload_bytes(10);
    tcp.activity_marker().add_download_bytes(20);
    udp.activity_marker().add_upload_bytes(30);
    udp.activity_marker().add_download_bytes(40);
    direct.activity_marker().add_download_bytes(50);
    let expected = vec![totals("DIRECT", 0, 50), totals("Proxy", 40, 60)];
    assert_eq!(log.policy_traffic_totals().await, expected);
    log.finish(udp.id(), false, Some("mock failure".into()))
        .await;
    assert_eq!(log.policy_traffic_totals().await, expected);
    log.finish(tcp.id(), true, None).await;
    log.finish(direct.id(), true, None).await;
    assert_eq!(log.policy_traffic_totals().await, expected);
}

#[test]
fn policy_label_capacity_retains_old_counters_and_aggregates_new_labels() {
    let labels = PolicyTrafficLabels::default();
    let mut totals = HashMap::<String, TrafficRankValue>::new();
    for index in 0..MAX_POLICY_TRAFFIC_KEYS {
        let label = format!("Mock-{index}");
        assert_eq!(labels.reserve(&label), label);
        totals.entry(label).or_default();
    }
    let existing = totals.get_mut("Mock-0").unwrap();
    add_traffic(existing, 10, 20);
    assert_eq!(labels.reserve("Mock-New"), "Other");
    assert_eq!(labels.reserve("Mock-Next"), "Other");
    assert_eq!(labels.reserve("Mock-0"), "Mock-0");
    assert_eq!(labels.snapshot_labels().len(), MAX_POLICY_TRAFFIC_KEYS + 1);
    assert_eq!(totals["Mock-0"].upload_bytes, 10);
    assert_eq!(totals["Mock-0"].download_bytes, 20);
}

#[tokio::test]
async fn policy_totals_saturate_instead_of_wrapping() {
    let log = ConnectionLog::new(0);
    let connection = start(&log, "DIRECT", "connect").await;
    {
        let mut shard = log.shard(connection.id()).write().await;
        shard.finished_policy_traffic.insert(
            "DIRECT".to_owned(),
            TrafficRankValue {
                upload_bytes: u64::MAX,
                download_bytes: u64::MAX - 1,
            },
        );
    }
    connection.activity_marker().add_upload_bytes(2);
    connection.activity_marker().add_download_bytes(2);
    let expected = vec![totals("DIRECT", u64::MAX, u64::MAX)];
    assert_eq!(log.policy_traffic_totals().await, expected);
    log.finish(connection.id(), true, None).await;
    assert_eq!(log.policy_traffic_totals().await, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_finish_and_scrape_do_not_drop_or_double_count_bytes() {
    let log = ConnectionLog::new(0);
    let mut connections = Vec::new();
    for _ in 0..64 {
        let connection = start(&log, "DIRECT", "connect").await;
        connection.activity_marker().add_upload_bytes(10);
        connection.activity_marker().add_download_bytes(20);
        connections.push(connection);
    }
    let finishing = Arc::clone(&log);
    let task = tokio::spawn(async move {
        for connection in connections {
            finishing.finish(connection.id(), true, None).await;
            tokio::task::yield_now().await;
        }
    });
    for _ in 0..128 {
        assert_eq!(
            log.policy_traffic_totals().await,
            vec![totals("DIRECT", 640, 1280)]
        );
        tokio::task::yield_now().await;
    }
    task.await.unwrap();
    assert_eq!(
        log.policy_traffic_totals().await,
        vec![totals("DIRECT", 640, 1280)]
    );
}
