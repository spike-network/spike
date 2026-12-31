use super::connection_log::{ConnectionMetricsSnapshot, ShutdownConnectionSnapshot};
use super::*;

#[tokio::test]
async fn ip_rewrite_counts_are_process_local_not_traffic_history() {
    use crate::profile::IpRewriteAction;
    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let fixture = Fixture(std::env::temp_dir().join(format!(
        "spike-ip-rewrite-metrics-{:032x}",
        rand::random::<u128>()
    )));
    std::fs::create_dir(&fixture.0).unwrap();
    let path = fixture.0.join("traffic.json");
    let metrics = RuntimeMetrics::new_persistent(path.clone()).await;
    metrics.record_ip_rewrite(IpRewriteAction::Reflect);
    metrics.record_ip_rewrite(IpRewriteAction::Reject);
    metrics.record_ip_rewrite(IpRewriteAction::Drop);
    metrics.record_ip_rewrite_response_drop();
    let snapshot = metrics.ip_rewrite_snapshot();
    assert_eq!(
        snapshot,
        crate::runtime::ControlIpRewriteMetrics {
            reflect_packets_total: 1,
            reject_packets_total: 1,
            drop_packets_total: 1,
            response_drops_total: 1,
        }
    );
    assert_eq!(Arc::clone(&metrics).ip_rewrite_snapshot(), snapshot);
    assert_eq!(metrics.traffic_snapshot().upload_bytes_total, 0);
    assert_eq!(metrics.traffic_snapshot().download_bytes_total, 0);
    let restarted = RuntimeMetrics::new_persistent(path).await;
    assert_eq!(
        restarted.ip_rewrite_snapshot(),
        crate::runtime::ControlIpRewriteMetrics::default()
    );
}

#[test]
fn ip_rewrite_counters_saturate() {
    let metrics = RuntimeMetrics::default();
    metrics.ip_rewrite_drop.store(u64::MAX, Ordering::Relaxed);
    metrics.record_ip_rewrite(crate::profile::IpRewriteAction::Drop);
    assert_eq!(metrics.ip_rewrite_snapshot().drop_packets_total, u64::MAX);
}

#[test]
fn format_error_chain_keeps_causes() {
    let error = anyhow::anyhow!("snell v6 server error 101: Remote EOF")
        .context("snell v6 reuse dial 203.0.113.10:443")
        .context("selection group `Proxy` selected member `Neo`");
    assert_eq!(
        error.to_string(),
        "selection group `Proxy` selected member `Neo`"
    );
    let chain = format_error_chain(&error);
    assert!(
        chain.contains("selection group `Proxy` selected member `Neo`"),
        "{chain}"
    );
    assert!(chain.contains("snell v6 reuse dial"), "{chain}");
    assert!(chain.contains("Remote EOF"), "{chain}");
}

#[tokio::test]
async fn tracked_connection_drop_finishes_abandoned_once() {
    let log = ConnectionLog::new(16);
    let abandoned = log
        .start(
            "127.0.0.1:1000".into(),
            "example.test".into(),
            443,
            "DIRECT".into(),
            "test",
        )
        .await;
    drop(abandoned);
    tokio::time::timeout(Duration::from_secs(1), async {
        while log.metrics().await.live != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("drop cleanup should remove the abandoned connection");

    let completed = log
        .start(
            "127.0.0.1:1001".into(),
            "example.test".into(),
            80,
            "DIRECT".into(),
            "test",
        )
        .await;
    log.finish(completed.id(), true, None).await;
    drop(completed);
    tokio::task::yield_now().await;

    let metrics = log.metrics().await;
    assert_eq!(metrics.live, 0);
    assert_eq!(metrics.started_total, 2);
    assert_eq!(metrics.finished_total, 2);
    assert_eq!(metrics.succeeded_total, 1);
    assert_eq!(metrics.failed_total, 1);
}

#[tokio::test]
async fn concurrent_kills_are_idempotent_and_snapshots_are_atomic() {
    let log = ConnectionLog::new(16);
    let mut connection = log
        .start(
            "127.0.0.1:1000".into(),
            "example.test".into(),
            443,
            "DIRECT".into(),
            "connect",
        )
        .await;
    let id = connection.id();
    let (sequence, live, recent) = log.snapshot().await;
    assert_eq!(sequence, 1);
    assert_eq!(live.len(), 1);
    assert!(recent.is_empty());

    let (left, right) = tokio::join!(log.kill(id), log.kill(id));
    assert!(matches!(
        (left, right),
        (
            KillConnectionStatus::Requested,
            KillConnectionStatus::AlreadyRequested
        ) | (
            KillConnectionStatus::AlreadyRequested,
            KillConnectionStatus::Requested
        )
    ));
    let error = connection
        .run(std::future::pending::<anyhow::Result<()>>())
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), CONNECTION_KILLED_ERROR);
    log.finish(id, true, None).await;

    let (sequence, live, recent) = log.snapshot().await;
    assert_eq!(sequence, 3);
    assert!(live.is_empty());
    assert_eq!(recent.len(), 1);
    assert!(!recent[0].ok);
    assert!(recent[0].kill_requested);
    assert_eq!(recent[0].error.as_deref(), Some(CONNECTION_KILLED_ERROR));
    assert_eq!(recent[0].end_reason.as_deref(), Some("killed"));
    assert_eq!(
        log.metrics().await,
        ConnectionMetricsSnapshot {
            live: 0,
            started_total: 1,
            finished_total: 1,
            succeeded_total: 0,
            failed_total: 1,
            idle_timeouts_total: 0,
            kill_requests_total: 1,
            active_upload_bytes: 0,
            active_download_bytes: 0,
        }
    );
    assert_eq!(log.kill(id).await, KillConnectionStatus::AlreadyRequested);
    assert_eq!(log.kill(id + 1).await, KillConnectionStatus::NotFound);
}

#[tokio::test]
async fn resolved_route_recorded_before_retest_is_returned_in_batch() {
    let log = ConnectionLog::new(16);
    let connection = log
        .start(
            "127.0.0.1:1000".into(),
            "example.test".into(),
            443,
            "Foo".into(),
            "connect",
        )
        .await;
    let id = connection.id();
    let route = ResolvedRouteIdentity {
        policy_chain: vec!["Foo".into(), "A".into()],
        node: "A".into(),
    };

    let recorded = log
        .record_resolved_route(id, route.clone(), "Foo -> A".into(), None)
        .await
        .unwrap();
    assert!(recorded.pending_groups.is_empty());
    let batch = log.begin_active_route_retest("Foo").await;
    assert_eq!(batch.pending, 0);
    assert_eq!(batch.routes, vec![LiveRouteSnapshot { id, route }]);
}

#[tokio::test]
async fn retest_started_before_route_recording_is_returned_as_pending() {
    let log = ConnectionLog::new(16);
    let connection = log
        .start(
            "127.0.0.1:1000".into(),
            "example.test".into(),
            443,
            "Foo".into(),
            "connect",
        )
        .await;
    let id = connection.id();

    let batch = log.begin_active_route_retest("Foo").await;
    assert!(batch.routes.is_empty());
    assert_eq!(batch.pending, 1);
    let duplicate = log.begin_active_route_retest("Foo").await;
    assert!(duplicate.routes.is_empty());
    assert_eq!(duplicate.pending, 0);

    let route = ResolvedRouteIdentity {
        policy_chain: vec!["Foo".into(), "A".into()],
        node: "A".into(),
    };
    let recorded = log
        .record_resolved_route(id, route.clone(), "Foo -> A".into(), None)
        .await
        .unwrap();
    assert_eq!(recorded.snapshot, LiveRouteSnapshot { id, route });
    assert_eq!(
        recorded.pending_groups.into_iter().collect::<Vec<_>>(),
        vec!["Foo"]
    );
}

#[tokio::test]
async fn idle_timeout_is_a_successful_terminal_state() {
    let log = ConnectionLog::new(16);
    let connection = log
        .start(
            "127.0.0.1:1000".into(),
            "push.example".into(),
            443,
            "DIRECT".into(),
            "connect",
        )
        .await;
    let id = connection.id();

    log.finish_idle_timeout(id).await;

    let (_, live, recent) = log.snapshot().await;
    assert!(live.is_empty());
    assert_eq!(recent.len(), 1);
    assert!(recent[0].ok);
    assert!(recent[0].error.is_none());
    assert_eq!(recent[0].end_reason.as_deref(), Some("idle_timeout"));
    assert_eq!(
        log.metrics().await,
        ConnectionMetricsSnapshot {
            live: 0,
            started_total: 1,
            finished_total: 1,
            succeeded_total: 1,
            failed_total: 0,
            idle_timeouts_total: 1,
            kill_requests_total: 0,
            active_upload_bytes: 0,
            active_download_bytes: 0,
        }
    );
}

#[tokio::test]
async fn process_metadata_survives_connection_completion() {
    let log = ConnectionLog::new(16);
    let connection = log
        .start(
            "127.0.0.1:10000".into(),
            "example.test".into(),
            443,
            "DIRECT".into(),
            "tun-tcp",
        )
        .await;
    let id = connection.id();
    log.set_process_metadata(
        id,
        Some(crate::runtime::ControlProcessMetadata {
            pid: Some(42),
            uid: Some(1000),
            name: Some("mock-client".into()),
            path: Some("/usr/bin/mock-client".into()),
            cgroup: Some("/mock.slice".into()),
            container: None,
            lookup: "matched".into(),
        }),
    )
    .await;
    assert_eq!(
        log.snapshot().await.1[0]
            .process
            .as_ref()
            .and_then(|process| process.name.as_deref()),
        Some("mock-client")
    );
    log.finish(id, true, None).await;
    let (_, live, recent) = log.snapshot().await;
    assert!(live.is_empty());
    assert_eq!(recent[0].process.as_ref().unwrap().lookup, "matched");
}

#[tokio::test]
async fn connection_changes_leave_the_event_journal_alone() {
    let events = RuntimeEventLog::new(64);
    let log = ConnectionLog::new_inner(16, Some(Arc::clone(&events)), RuntimeMetrics::new());
    let connection = log
        .start(
            "127.0.0.1:10000".into(),
            "example.test".into(),
            443,
            "DIRECT".into(),
            "tun-tcp",
        )
        .await;
    let id = connection.id();
    let (sequence, _) = events.metrics();
    let retained = events.snapshot(0, 100, None).events.len();
    let mut refresh = log.refresh_changes();
    for index in 0..200 {
        log.record_http_request(id, "GET".into(), format!("http://example.test/{index}"))
            .await;
    }
    let newest = log.snapshot_shared().await.sequence;
    tokio::time::timeout(
        Duration::from_secs(5),
        refresh.wait_for(|revisions| revisions.connections == newest),
    )
    .await
    .expect("announcement")
    .unwrap();
    assert_eq!(events.metrics().0, sequence);
    assert_eq!(events.snapshot(0, 100, None).events.len(), retained);
}

#[tokio::test]
async fn lifecycle_events_publish_connection_metadata() {
    let events = RuntimeEventLog::new(64);
    let mut receiver = events.subscribe();
    let log = ConnectionLog::new_inner(16, Some(Arc::clone(&events)), RuntimeMetrics::new());
    let connection = log
        .start(
            "127.0.0.1:10000".into(),
            "example.test".into(),
            443,
            "DIRECT".into(),
            "tun-tcp",
        )
        .await;
    let id = connection.id();
    let started_unix_ms = log.snapshot().await.1[0].started_unix_ms;
    log.set_process_metadata(
        id,
        Some(crate::runtime::ControlProcessMetadata {
            pid: Some(42),
            uid: None,
            name: Some("mock-client".into()),
            path: None,
            cgroup: None,
            container: None,
            lookup: "matched".into(),
        }),
    )
    .await;
    log.set_process_metadata(id, None).await;
    log.set_client_metadata(
        id,
        Some(crate::runtime::ControlClientMetadata {
            mac_address: None,
            device_name: None,
            lookup: "local".into(),
        }),
    )
    .await;
    log.finish(id, true, None).await;
    // Metadata that arrives after the connection finished is not published.
    log.set_client_metadata(id, None).await;

    let mut published = Vec::new();
    while let Ok(event) = receiver.try_recv() {
        let event = event.control().into_owned();
        published.push((event.kind, event.data));
    }
    assert_eq!(published.len(), 5, "{published:?}");
    assert_eq!(
        published[..4],
        [
            (
                "connection.started".to_owned(),
                serde_json::json!({
                    "id": id,
                    "peer": "127.0.0.1:10000",
                    "host": "example.test",
                    "port": 443,
                    "policy": "DIRECT",
                    "kind": "tun-tcp",
                    "started_unix_ms": started_unix_ms,
                }),
            ),
            (
                "connection.process-resolved".to_owned(),
                serde_json::json!({
                    "id": id,
                    "process": { "pid": 42, "name": "mock-client", "lookup": "matched" },
                }),
            ),
            (
                "connection.process-resolved".to_owned(),
                serde_json::json!({ "id": id, "process": null }),
            ),
            (
                "connection.client-resolved".to_owned(),
                serde_json::json!({ "id": id, "client": { "lookup": "local" } }),
            ),
        ]
    );
    let finished = log.snapshot().await.2.remove(0);
    assert_eq!(
        published[4],
        (
            "connection.finished".to_owned(),
            serde_json::to_value(finished).unwrap()
        )
    );
}

#[tokio::test]
async fn http_metadata_survives_connection_completion() {
    let log = ConnectionLog::new(16);
    let connection = log
        .start(
            "127.0.0.1:10000".into(),
            "example.test".into(),
            80,
            "DIRECT".into(),
            "http",
        )
        .await;
    let id = connection.id();
    log.record_http_request(id, "GET".into(), "http://example.test/path".into())
        .await;
    assert_eq!(
        log.snapshot().await.1[0].http.as_ref().unwrap().method,
        "GET"
    );
    log.finish(id, true, None).await;
    let (_, live, recent) = log.snapshot().await;
    assert!(live.is_empty());
    assert_eq!(
        recent[0].http.as_ref().unwrap().url,
        "http://example.test/path"
    );
}

#[tokio::test]
async fn live_index_preserves_snapshot_order_and_finish_accounting() {
    let log = ConnectionLog::new(16);
    let first = log
        .start(
            "127.0.0.1:1000".into(),
            "first.example".into(),
            443,
            "DIRECT".into(),
            "connect",
        )
        .await;
    let second = log
        .start(
            "127.0.0.1:1001".into(),
            "second.example".into(),
            443,
            "DIRECT".into(),
            "connect",
        )
        .await;
    let third = log
        .start(
            "127.0.0.1:1002".into(),
            "third.example".into(),
            443,
            "DIRECT".into(),
            "connect",
        )
        .await;

    log.finish(second.id(), true, None).await;
    let (_, live, recent) = log.snapshot().await;
    assert_eq!(
        live.iter()
            .map(|connection| connection.id)
            .collect::<Vec<_>>(),
        [first.id(), third.id()]
    );
    assert_eq!(
        recent
            .iter()
            .map(|connection| connection.id)
            .collect::<Vec<_>>(),
        [second.id()]
    );
    let metrics = log.metrics().await;
    assert_eq!(metrics.live, 2);
    assert_eq!(metrics.started_total, 3);
    assert_eq!(metrics.finished_total, 1);
    assert_eq!(metrics.succeeded_total, 1);
}

#[tokio::test(start_paused = true)]
async fn shutdown_cancels_idle_connections_but_preserves_recent_activity() {
    let log = ConnectionLog::new(16);
    let mut idle = log
        .start(
            "127.0.0.1:1000".into(),
            "idle.example".into(),
            443,
            "Proxy".into(),
            "connect",
        )
        .await;
    tokio::time::advance(Duration::from_millis(5)).await;
    let mut active = log
        .start(
            "127.0.0.1:1001".into(),
            "active.example".into(),
            443,
            "Proxy".into(),
            "connect",
        )
        .await;

    assert_eq!(
        log.cancel_idle_for_shutdown(Duration::from_millis(2)).await,
        ShutdownConnectionSnapshot {
            live: 2,
            idle: 1,
            recently_active: 1,
            cancelled_idle: 1,
        }
    );
    let idle_error = idle
        .run(std::future::pending::<Result<()>>())
        .await
        .unwrap_err();
    assert_eq!(idle_error.to_string(), CONNECTION_SHUTDOWN_ERROR);
    assert_eq!(log.kill(active.id()).await, KillConnectionStatus::Requested);
    let active_error = active
        .run(std::future::pending::<Result<()>>())
        .await
        .unwrap_err();
    assert_eq!(active_error.to_string(), CONNECTION_KILLED_ERROR);
}

#[tokio::test]
async fn split_snapshots_match_the_atomic_full_view() {
    let log = ConnectionLog::new(16);
    let live = log
        .start(
            "127.0.0.1:1000".into(),
            "live.example".into(),
            443,
            "DIRECT".into(),
            "connect",
        )
        .await;
    let completed = log
        .start(
            "127.0.0.1:1001".into(),
            "recent.example".into(),
            443,
            "DIRECT".into(),
            "connect",
        )
        .await;
    log.finish(completed.id(), true, None).await;

    let (full_sequence, full_live, full_recent) = log.snapshot().await;
    let (live_sequence, live_only) = log.snapshot_live().await;
    let (recent_sequence, recent_only) = log.snapshot_recent().await;

    assert_eq!(live_sequence, full_sequence);
    assert_eq!(recent_sequence, full_sequence);
    assert_eq!(
        live_only.iter().map(|entry| entry.id).collect::<Vec<_>>(),
        full_live.iter().map(|entry| entry.id).collect::<Vec<_>>()
    );
    assert_eq!(
        recent_only.iter().map(|entry| entry.id).collect::<Vec<_>>(),
        full_recent.iter().map(|entry| entry.id).collect::<Vec<_>>()
    );
    drop(live);
}

#[test]
fn byte_counters_saturate_without_wrapping() {
    let metrics = RuntimeMetrics::new();
    let marker = ConnectionActivityMarker::new(Arc::clone(&metrics));
    marker
        .counters
        .upload_bytes
        .0
        .store(u64::MAX - 2, Ordering::Relaxed);
    marker
        .counters
        .download_bytes
        .0
        .store(u64::MAX - 2, Ordering::Relaxed);
    metrics.add_upload_bytes(u64::MAX - 2);
    metrics.add_download_bytes(u64::MAX - 2);

    marker.add_upload_bytes(10);
    marker.add_download_bytes(10);
    assert_eq!(marker.bytes(), (u64::MAX, u64::MAX));
    // A pinned counter stays pinned instead of wrapping on the next add.
    marker.add_upload_bytes(10);
    marker.add_download_bytes(10);

    assert_eq!(marker.bytes(), (u64::MAX, u64::MAX));
    assert_eq!(
        metrics.traffic_snapshot(),
        TrafficMetricsSnapshot {
            upload_bytes_total: u64::MAX,
            download_bytes_total: u64::MAX,
            ..TrafficMetricsSnapshot::default()
        }
    );
}

#[test]
fn traffic_totals_count_every_thread_and_saturate_across_shards() {
    const THREADS: u64 = TRAFFIC_TOTAL_SHARDS as u64 + 8;
    const ADDS: u64 = 1_000;

    let metrics = RuntimeMetrics::new();
    std::thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                for _ in 0..ADDS {
                    metrics.add_upload_bytes(1);
                    metrics.add_download_bytes(2);
                }
            });
        }
    });
    let traffic = metrics.traffic_snapshot();
    assert_eq!(traffic.upload_bytes_total, THREADS * ADDS);
    assert_eq!(traffic.download_bytes_total, THREADS * ADDS * 2);

    let total = ShardedTotal::default();
    total.shards[0].0.store(u64::MAX - 2, Ordering::Relaxed);
    total.shards[1].0.store(10, Ordering::Relaxed);
    assert_eq!(total.load(), u64::MAX);
}

#[test]
fn out_of_order_marks_do_not_make_shutdown_activity_older() {
    let marker = ConnectionActivityMarker::new(RuntimeMetrics::new());
    let initial = marker.counters.last_activity_millis.load(Ordering::Relaxed);
    marker.record_activity_millis(initial + 2);
    marker.record_activity_millis(initial + 1);

    assert_eq!(
        marker.counters.last_activity_millis.load(Ordering::Relaxed),
        initial + 2
    );
}

#[tokio::test]
async fn concurrent_traffic_and_histogram_snapshots_are_consistent() {
    const TASKS: u64 = 8;
    const OBSERVATIONS: u64 = 1_000;

    let log = ConnectionLog::new(16);
    let connection = log
        .start(
            "127.0.0.1:1000".into(),
            "stream.example".into(),
            443,
            "DIRECT".into(),
            "connect",
        )
        .await;
    let marker = connection.activity_marker();
    let metrics = log.runtime_metrics();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..TASKS {
        let marker = marker.clone();
        let metrics = Arc::clone(&metrics);
        tasks.spawn(async move {
            for _ in 0..OBSERVATIONS {
                marker.add_upload_bytes(1);
                marker.add_download_bytes(2);
                metrics.observe_outbound_connect(Duration::from_millis(50));
            }
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }

    let expected = TASKS * OBSERVATIONS;
    let connection_metrics = log.metrics().await;
    assert_eq!(connection_metrics.active_upload_bytes, expected);
    assert_eq!(connection_metrics.active_download_bytes, expected * 2);
    assert_eq!(
        metrics.traffic_snapshot(),
        TrafficMetricsSnapshot {
            upload_bytes_total: expected,
            download_bytes_total: expected * 2,
            ..TrafficMetricsSnapshot::default()
        }
    );
    let histogram = metrics.latency_snapshot().outbound_connect;
    assert_eq!(histogram.count, expected);
    assert_eq!(histogram.sum_microseconds, expected * 50_000);
    assert_eq!(histogram.buckets.last().copied(), Some(expected));
    assert!(histogram.buckets.windows(2).all(|pair| pair[0] <= pair[1]));
}

#[test]
fn traffic_rate_uses_windowed_byte_delta() {
    let metrics = RuntimeMetrics::new();
    let start = Instant::now();
    metrics.sample_traffic_rate(start, 1_000);
    assert_eq!(
        metrics.traffic_snapshot(),
        TrafficMetricsSnapshot {
            sampled_at_unix_ms: 1_000,
            ..TrafficMetricsSnapshot::default()
        }
    );

    metrics.add_upload_bytes(2_000);
    metrics.add_download_bytes(4_000);
    metrics.sample_traffic_rate(start + Duration::from_millis(100), 1_500);
    assert_eq!(
        metrics.traffic_snapshot().upload_bytes_per_second,
        0,
        "sub-window samples must not change the published rate"
    );

    metrics.sample_traffic_rate(start + Duration::from_secs(2), 3_000);
    assert_eq!(
        metrics.traffic_snapshot(),
        TrafficMetricsSnapshot {
            upload_bytes_total: 2_000,
            download_bytes_total: 4_000,
            upload_bytes_per_second: 1_000,
            download_bytes_per_second: 2_000,
            sampled_at_unix_ms: 3_000,
        }
    );
}

#[test]
fn traffic_speed_history_keeps_the_last_minute_of_rates_oldest_first() {
    let metrics = RuntimeMetrics::new();
    let initial = metrics.traffic_speed_snapshot();
    assert_eq!(
        initial.upload_history,
        vec![0; TRAFFIC_SPEED_HISTORY_SAMPLES]
    );
    assert_eq!(
        initial.download_history,
        vec![0; TRAFFIC_SPEED_HISTORY_SAMPLES]
    );

    let start = Instant::now();
    metrics.sample_traffic_rate(start, 0);
    let samples = TRAFFIC_SPEED_HISTORY_SAMPLES as u64 + 5;
    for second in 1..=samples {
        metrics.add_upload_bytes(second);
        metrics.add_download_bytes(second * 10);
        metrics.sample_traffic_rate(start + Duration::from_secs(second), second * 1_000);
    }
    // A sample inside the minimum window publishes no rate and adds nothing.
    metrics.sample_traffic_rate(
        start + Duration::from_secs(samples) + Duration::from_millis(50),
        samples * 1_000 + 50,
    );

    let speed = metrics.traffic_speed_snapshot();
    let oldest = samples - TRAFFIC_SPEED_HISTORY_SAMPLES as u64 + 1;
    assert_eq!(speed.upload_history, (oldest..=samples).collect::<Vec<_>>());
    assert_eq!(
        speed.download_history,
        (oldest..=samples).map(|rate| rate * 10).collect::<Vec<_>>()
    );
    assert_eq!(speed.upload_bytes_per_second, samples);
    assert_eq!(speed.download_bytes_per_second, samples * 10);
}

#[test]
fn traffic_history_aggregates_periods_routes_and_rankings() {
    let history = TrafficHistory::default();
    history.observe_totals(TrafficMetricsSnapshot {
        upload_bytes_total: 1_000,
        download_bytes_total: 4_000,
        sampled_at_unix_ms: 1_700_000_000_000,
        ..TrafficMetricsSnapshot::default()
    });
    history.record_connection_at(
        &traffic_connection(1, "DIRECT", "direct.example", 400, 600),
        1_700_000_000_000,
    );
    history.record_connection_at(
        &traffic_connection(2, "Proxy", "proxy.example", 100, 300),
        1_700_000_000_000,
    );

    let overview = history.snapshot(TrafficMetricsSnapshot {
        upload_bytes_total: 1_000,
        download_bytes_total: 4_000,
        sampled_at_unix_ms: 1_700_000_000_000,
        ..TrafficMetricsSnapshot::default()
    });
    assert_eq!(overview.today.totals.upload_bytes, 1_000);
    assert_eq!(overview.week.totals.upload_bytes, 1_000);
    assert_eq!(overview.month.totals.download_bytes, 4_000);
    assert_eq!(overview.direct.download_bytes, 600);
    assert_eq!(overview.proxied.upload_bytes, 100);
    assert_eq!(overview.history.len(), 1);
    assert_eq!(overview.rankings.domains[0].label, "direct.example");
    assert_eq!(overview.rankings.policies.len(), 2);
}

#[test]
fn traffic_history_counts_plain_direct_aliases_without_renaming_them() {
    let history = TrafficHistory::default();
    let mut connection = traffic_connection(1, "mock-direct", "example.test", 100, 300);
    let mut route = crate::runtime::ControlConnectionRouteDecision::from_policy_chain(
        vec!["mock-direct".into()],
        Some("mock-direct".into()),
    );
    route.direct = Some(true);
    connection.decision_trace = Some(crate::runtime::ControlConnectionDecisionTrace {
        rule: "FINAL".into(),
        rule_value: None,
        matched_sub_rules: Vec::new(),
        rule_policy: connection.policy.clone(),
        pre_matching: false,
        dns: crate::runtime::ControlConnectionDnsDecision {
            mode: "none".into(),
            addresses: Vec::new(),
        },
        route,
    });
    history.record_connection_at(&connection, 1_700_000_000_000);
    let overview = history.snapshot(TrafficMetricsSnapshot {
        sampled_at_unix_ms: 1_700_000_000_000,
        ..Default::default()
    });
    assert_eq!(overview.direct.download_bytes, 300);
    assert_eq!(overview.proxied.download_bytes, 0);
    assert_eq!(overview.rankings.policies[0].label, "mock-direct");
}

#[tokio::test]
async fn traffic_history_persists_and_restores_bounded_state() {
    let directory = std::env::temp_dir().join(format!(
        "spike-traffic-history-{}-{}",
        std::process::id(),
        unix_time_millis()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("traffic.json");
    let history = TrafficHistory::open(path.clone()).await;
    history.observe_totals(TrafficMetricsSnapshot {
        upload_bytes_total: 25,
        download_bytes_total: 75,
        sampled_at_unix_ms: 1_700_000_000_000,
        ..TrafficMetricsSnapshot::default()
    });
    history.flush().await;

    let restored = TrafficHistory::open(path).await;
    let overview = restored.snapshot(TrafficMetricsSnapshot {
        sampled_at_unix_ms: 1_700_000_001_000,
        ..TrafficMetricsSnapshot::default()
    });
    assert_eq!(overview.today.totals.upload_bytes, 25);
    assert_eq!(overview.week.totals.upload_bytes, 25);
    assert_eq!(overview.today.totals.download_bytes, 75);
    assert_eq!(overview.history.len(), 1);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn final_traffic_flush_persists_unsampled_totals_and_connections() {
    let directory = std::env::temp_dir().join(format!(
        "spike-traffic-final-flush-{}-{}",
        std::process::id(),
        unix_time_millis()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("traffic.json");
    let now = unix_time_millis();
    let metrics = RuntimeMetrics::new_persistent(path.clone()).await;
    metrics.add_upload_bytes(10);
    metrics.add_download_bytes(20);
    metrics.flush_traffic_history(now).await;
    metrics.add_upload_bytes(30);
    metrics.add_download_bytes(140);
    metrics.record_finished_connection(&traffic_connection(1, "DIRECT", "direct.example", 40, 160));

    metrics.flush_traffic_history(now + 500).await;

    let restored = TrafficHistory::open(path).await;
    let overview = restored.snapshot(TrafficMetricsSnapshot {
        sampled_at_unix_ms: now + 1_000,
        ..TrafficMetricsSnapshot::default()
    });
    assert_eq!(overview.today.totals.upload_bytes, 40);
    assert_eq!(overview.today.totals.download_bytes, 160);
    assert_eq!(overview.direct.download_bytes, 160);
    assert_eq!(overview.rankings.domains[0].label, "direct.example");
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn traffic_stat_records_merge_by_host_and_policy_and_roll_months() {
    use crate::runtime::ControlTrafficStatPeriod;
    let at = |month, day| {
        jiff::civil::datetime(2024, month, day, 12, 0, 0, 0)
            .to_zoned_datetime(jiff::tz::TimeZone::system())
            .unwrap()
            .timestamp()
            .as_millisecond() as u64
    };
    let observe = |history: &TrafficHistory, now: u64| {
        history.observe_totals(TrafficMetricsSnapshot {
            sampled_at_unix_ms: now,
            ..TrafficMetricsSnapshot::default()
        });
    };
    let history = TrafficHistory::default();
    observe(&history, at(1, 30));
    history.record_connection_at(
        &traffic_connection(1, "DIRECT", "a.example.test", 1, 2),
        at(1, 30),
    );
    observe(&history, at(1, 31));
    history.record_connection_at(
        &traffic_connection(2, "DIRECT", "a.example.test", 10, 20),
        at(1, 31),
    );
    history.record_connection_at(
        &traffic_connection(3, "Proxy", "a.example.test", 300, 0),
        at(1, 31),
    );
    history.record_connection_at(
        &traffic_connection(4, "DIRECT", "b.example.test", 0, 0),
        at(1, 31),
    );

    let today = history.stat_records(ControlTrafficStatPeriod::Today, at(1, 31));
    assert_eq!(
        today.started_at_unix,
        traffic_period_starts(at(1, 31) / 1_000).0
    );
    assert_eq!(
        today
            .records
            .iter()
            .map(|record| (
                record.host.as_str(),
                record.policy.as_str(),
                record.upload_bytes,
                record.download_bytes
            ))
            .collect::<Vec<_>>(),
        vec![
            ("a.example.test", "Proxy", 300, 0),
            ("a.example.test", "DIRECT", 10, 20),
        ]
    );
    let month = history.stat_records(ControlTrafficStatPeriod::ThisMonth, at(1, 31));
    assert_eq!(month.records[1].upload_bytes, 11);
    assert_eq!(month.records[1].download_bytes, 22);
    assert!(
        history
            .stat_records(ControlTrafficStatPeriod::LastMonth, at(1, 31))
            .records
            .is_empty()
    );

    let last = history.stat_records(ControlTrafficStatPeriod::LastMonth, at(2, 1));
    assert_eq!(
        last.started_at_unix,
        traffic_period_starts(at(1, 31) / 1_000).2
    );
    assert_eq!(last.records.len(), 2);
    assert!(
        history
            .stat_records(ControlTrafficStatPeriod::ThisMonth, at(2, 1))
            .records
            .is_empty()
    );

    let skipped = history.stat_records(ControlTrafficStatPeriod::LastMonth, at(4, 1));
    assert!(
        skipped.records.is_empty(),
        "a gap month must not report stale records"
    );
    assert_eq!(
        skipped.started_at_unix,
        traffic_period_starts(at(3, 1) / 1_000).2
    );
}

#[test]
fn connection_recorded_before_first_observe_totals_survives_subsequent_observations() {
    use crate::runtime::ControlTrafficStatPeriod;

    let now = jiff::civil::datetime(2024, 6, 15, 12, 0, 0, 0)
        .to_zoned_datetime(jiff::tz::TimeZone::system())
        .unwrap()
        .timestamp()
        .as_millisecond() as u64;
    let history = TrafficHistory::default();
    history.record_connection_at(
        &traffic_connection(1, "Proxy", "early.example.test", 120, 480),
        now,
    );
    history.observe_totals(TrafficMetricsSnapshot {
        upload_bytes_total: 120,
        download_bytes_total: 480,
        sampled_at_unix_ms: now + 1_000,
        ..TrafficMetricsSnapshot::default()
    });
    let overview = history.snapshot(TrafficMetricsSnapshot {
        upload_bytes_total: 120,
        download_bytes_total: 480,
        sampled_at_unix_ms: now + 2_000,
        ..TrafficMetricsSnapshot::default()
    });
    assert_eq!(overview.proxied.upload_bytes, 120);
    assert_eq!(overview.proxied.download_bytes, 480);
    assert_eq!(overview.rankings.domains[0].label, "early.example.test");

    let today = history.stat_records(ControlTrafficStatPeriod::Today, now + 2_000);
    assert_eq!(today.records.len(), 1);
    assert_eq!(today.records[0].host, "early.example.test");
    assert_eq!(today.records[0].upload_bytes, 120);
    assert_eq!(today.records[0].download_bytes, 480);
}

#[test]
fn traffic_stat_records_stay_bounded() {
    let mut records = TrafficStatRecords::new();
    for index in 0..MAX_TRAFFIC_STAT_RECORDS + 10 {
        add_stat_record(
            &mut records,
            &format!("h{index}.example.test"),
            "DIRECT",
            1,
            1,
        );
    }
    add_stat_record(&mut records, "late.example.test", "Proxy", 1, 1);
    assert_eq!(
        records.values().map(BTreeMap::len).sum::<usize>(),
        MAX_TRAFFIC_STAT_RECORDS + 1
    );
    assert_eq!(records["Other"]["Other"].upload_bytes, 11);
}

#[test]
fn traffic_history_rolls_week_at_local_monday() {
    let at = |day| {
        jiff::civil::datetime(2024, 2, day, 12, 0, 0, 0)
            .to_zoned_datetime(jiff::tz::TimeZone::system())
            .unwrap()
            .timestamp()
            .as_millisecond() as u64
    };
    let sunday = at(18);
    let monday = at(19);
    let history = TrafficHistory::default();
    history.observe_totals(TrafficMetricsSnapshot {
        upload_bytes_total: 100,
        download_bytes_total: 200,
        sampled_at_unix_ms: sunday,
        ..TrafficMetricsSnapshot::default()
    });
    history.observe_totals(TrafficMetricsSnapshot {
        upload_bytes_total: 130,
        download_bytes_total: 260,
        sampled_at_unix_ms: monday,
        ..TrafficMetricsSnapshot::default()
    });

    let overview = history.snapshot(TrafficMetricsSnapshot {
        sampled_at_unix_ms: monday,
        ..TrafficMetricsSnapshot::default()
    });
    assert_eq!(overview.week.totals.upload_bytes, 30);
    assert_eq!(overview.week.totals.download_bytes, 60);
    assert_eq!(overview.month.totals.download_bytes, 260);
    assert_eq!(
        overview.week.started_at_unix,
        traffic_period_starts(monday / 1_000).1
    );
}

#[test]
fn traffic_history_backfills_week_from_legacy_buckets() {
    let now = 1_700_000_000_u64;
    let week_start = traffic_period_starts(now).1;
    let mut legacy = PersistedTrafficHistory::default();
    legacy
        .history
        .push_back(crate::runtime::ControlTrafficHistoryBucket {
            started_at_unix: week_start.saturating_sub(60),
            upload_bytes: 100,
            download_bytes: 200,
        });
    legacy
        .history
        .push_back(crate::runtime::ControlTrafficHistoryBucket {
            started_at_unix: now,
            upload_bytes: 30,
            download_bytes: 60,
        });
    let mut json = serde_json::to_value(legacy).unwrap();
    let object = json.as_object_mut().unwrap();
    object.remove("week_started_at_unix");
    object.remove("week");
    let restored = serde_json::from_value(json).unwrap();
    let history = TrafficHistory {
        state: StdMutex::new(restored),
        ..TrafficHistory::default()
    };

    let overview = history.snapshot(TrafficMetricsSnapshot {
        sampled_at_unix_ms: now * 1_000,
        ..TrafficMetricsSnapshot::default()
    });
    assert_eq!(overview.week.totals.upload_bytes, 30);
    assert_eq!(overview.week.totals.download_bytes, 60);
}

fn traffic_connection(
    id: u64,
    policy: &str,
    host: &str,
    upload_bytes: u64,
    download_bytes: u64,
) -> ControlConnection {
    ControlConnection {
        id,
        peer: "127.0.0.1:1234".into(),
        host: host.into(),
        port: 443,
        policy: policy.into(),
        kind: "tcp".into(),
        ok: true,
        error: None,
        error_code: None,
        end_reason: None,
        started_unix_ms: 1,
        duration_ms: Some(10),
        kill_requested: false,
        modified: false,
        upload_bytes,
        download_bytes,
        process: Some(crate::runtime::ControlProcessMetadata {
            pid: Some(1),
            uid: None,
            name: Some("Browser".into()),
            path: None,
            cgroup: None,
            container: None,
            lookup: "matched".into(),
        }),
        client: Some(crate::runtime::ControlClientMetadata {
            mac_address: Some("02:00:00:00:00:01".into()),
            device_name: Some("Laptop".into()),
            lookup: "matched".into(),
        }),
        http: None,
        protocol: None,
        application: None,
        decision_trace: None,
        timeline: Vec::new(),
    }
}
