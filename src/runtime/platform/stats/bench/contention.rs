//! Isolated snapshot-reader versus lifecycle-writer measurement.
//! Fixture setup, pacing and cleanup are excluded from lifecycle timings.

use super::*;
use std::hint::black_box;

#[derive(Debug, serde::Serialize)]
pub struct Report {
    pub live_connections: usize,
    pub readers: usize,
    pub operations: usize,
    pub poll_interval_ms: u128,
    pub completed_snapshots: usize,
    pub lifecycle_p50_us: f64,
    pub lifecycle_p95_us: f64,
    pub lifecycle_p99_us: f64,
    pub lifecycle_max_us: f64,
}

pub fn run(live_count: usize, readers: usize, operations: usize) -> Report {
    assert!((1..=50_000).contains(&live_count));
    assert!(readers <= 10);
    assert!((1..=10_000).contains(&operations));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("build contention benchmark runtime");
    runtime.block_on(measure(live_count, readers, operations))
}

async fn measure(live_count: usize, readers: usize, operations: usize) -> Report {
    let log = ConnectionLog::new_inner(200, None, RuntimeMetrics::new());
    let mut live = Vec::with_capacity(live_count);
    let trace: crate::runtime::ControlConnectionDecisionTrace =
        serde_json::from_value(serde_json::json!({
            "rule": "DOMAIN-SUFFIX#100",
            "rule_policy": "Benchmark Group",
            "pre_matching": false,
            "dns": {
                "mode": "real-ip",
                "addresses": ["203.0.113.1", "203.0.113.2", "2001:db8::1", "2001:db8::2"]
            },
            "route": {
                "policy_chain": ["Benchmark Group", "Regional Group", "Mock Leaf", "Relay Group", "Mock Relay"],
                "node": "Mock Leaf",
                "group_steps": [
                    {"group": "Benchmark Group", "selected": "Regional Group", "stage": "policy", "manual": false},
                    {"group": "Regional Group", "selected": "Mock Leaf", "stage": "policy", "manual": false},
                    {"group": "Relay Group", "selected": "Mock Relay", "stage": "underlying", "manual": false}
                ],
                "underlying_chain": ["Relay Group", "Mock Relay"]
            }
        }))
        .expect("benchmark decision trace matches the control schema");
    for index in 0..live_count {
        live.push(
            log.start(
                "127.0.0.1:10000".into(),
                format!("connection-{index}.example.test"),
                443,
                "Benchmark Group".into(),
                "benchmark",
            )
            .await,
        );
    }
    {
        let mut state = log.state.write().await;
        for connection in state.live.values_mut() {
            let view = Arc::make_mut(&mut connection.view);
            view.decision_trace = Some(trace.clone());
            view.process = Some(crate::runtime::ControlProcessMetadata {
                pid: Some(42),
                uid: Some(1000),
                name: Some("mock-client".into()),
                path: Some("/usr/bin/mock-client".into()),
                cgroup: Some("/mock.slice".into()),
                container: None,
                lookup: "matched".into(),
            });
        }
    }
    black_box(log.snapshot().await);

    let poll_interval = Duration::from_millis(100);
    let barrier = Arc::new(tokio::sync::Barrier::new(readers + 1));
    let stop = tokio_util::sync::CancellationToken::new();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..readers {
        let log = Arc::clone(&log);
        let barrier = Arc::clone(&barrier);
        let stop = stop.clone();
        tasks.spawn(async move {
            let mut interval = tokio::time::interval(poll_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            barrier.wait().await;
            let mut count = 0;
            loop {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    _ = interval.tick() => {}
                }
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    snapshot = log.snapshot() => { black_box(snapshot); }
                }
                count += 1;
            }
            count
        });
    }
    let mut samples = Vec::with_capacity(operations);
    barrier.wait().await;
    for index in 0..operations {
        // Pace independently of the measured operation; do not charge timer
        // granularity or fixture string formatting to the lock/clone path.
        tokio::time::sleep(Duration::from_millis(2)).await;
        let host = format!("churn-{index}.example.test");
        let peer = "127.0.0.1:10001".to_owned();
        let policy = "Benchmark Group".to_owned();
        let started = Instant::now();
        let connection = log.start(peer, host, 443, policy, "benchmark").await;
        log.finish(connection.id(), true, None).await;
        samples.push(started.elapsed());
        drop(connection);
    }
    stop.cancel();
    let mut completed_snapshots = 0;
    while let Some(result) = tasks.join_next().await {
        completed_snapshots += result.expect("snapshot benchmark task");
    }
    assert_eq!(log.metrics().await.live, live_count);
    for connection in &live {
        log.finish(connection.id(), true, None).await;
    }
    assert_eq!(log.metrics().await.live, 0);
    drop(live);

    samples.sort_unstable();
    let percentile = |percent: usize| {
        samples[(samples.len() * percent).div_ceil(100) - 1].as_secs_f64() * 1_000_000.0
    };
    Report {
        live_connections: live_count,
        readers,
        operations,
        poll_interval_ms: poll_interval.as_millis(),
        completed_snapshots,
        lifecycle_p50_us: percentile(50),
        lifecycle_p95_us: percentile(95),
        lifecycle_p99_us: percentile(99),
        lifecycle_max_us: samples.last().unwrap().as_secs_f64() * 1_000_000.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contention_fixture_finishes_readers_and_cleans_up_connections() {
        let report = run(16, 1, 4);
        assert_eq!(report.operations, 4);
        assert!(report.completed_snapshots > 0);
        assert!(report.lifecycle_p50_us <= report.lifecycle_p99_us);
        assert!(report.lifecycle_p99_us <= report.lifecycle_max_us);
    }
}
