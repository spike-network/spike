use super::*;
use crate::runtime::group::smart_retry::{SmartBackupTimer, smart_backup_interval};
use std::sync::atomic::AtomicBool;

fn selection_fixture() -> Arc<PolicyEngine> {
    engine_from_profile(
        "[Proxy]\nmock-fast=http,192.0.2.1,443\n\
         mock-unknown=http,192.0.2.2,443\nmock-failed=http,192.0.2.3,443\n\
         [Proxy Group]\nmock-group=smart,mock-fast,mock-unknown,mock-failed\n",
    )
}

#[test]
fn known_failed_and_unknown_members_do_not_displace_a_healthy_choice() {
    let engine = selection_fixture();
    let group = engine.table().find_group("mock-group").unwrap();
    let mut state = GroupRuntimeState::default();
    state.health.insert(
        health_key(&group.name, "mock-fast"),
        MemberHealth {
            decision: DecisionHealth {
                first_data_delay_ms: Some(30.0),
                ..Default::default()
            },
            ..Default::default()
        },
    );
    state.health.insert(
        health_key(&group.name, "mock-failed"),
        MemberHealth {
            decision: DecisionHealth {
                alive: false,
                fail_streak: 2,
                checked_at: Some(Instant::now() - FAIL_COOLDOWN * 5),
                last_probe: Some(failed_probe()),
                ..Default::default()
            },
            ..Default::default()
        },
    );
    for cursor in 0..100 {
        let order = smart_order(group, "example.test", "TCP", &state, Instant::now(), cursor).0;
        assert_eq!(order, ["mock-fast", "mock-unknown", "mock-failed"]);
    }
    // A near score recovers the candidate even before a new test succeeds.
    let health = state
        .health
        .get_mut(&health_key(&group.name, "mock-failed"))
        .unwrap();
    health.first_data_delay_ms = Some(1.0);
    state.insert_smart_site(
        smart_site_key(&group.name, "example.test", "TCP"),
        smart_site_record("mock-failed", true, Some(1), Instant::now()),
    );
    assert_eq!(
        smart_order(group, "example.test", "TCP", &state, Instant::now(), 0).0[0],
        "mock-failed"
    );
}

fn failed_probe() -> GroupProbeSnapshot {
    GroupProbeSnapshot {
        ok: false,
        latency_ms: None,
        checked_at_unix_ms: 1,
    }
}

#[test]
fn connection_failures_rank_by_score_while_failed_tests_go_last() {
    let engine = selection_fixture();
    let group = engine.table().find_group("mock-group").unwrap();
    let mut state = GroupRuntimeState::default();
    for (member, delay, probe) in [
        ("mock-fast", 30.0, None),
        // A connection failure without a failed test keeps its scored place.
        ("mock-unknown", 10_000.0, None),
        ("mock-failed", 10_000.0, Some(failed_probe())),
    ] {
        state.health.insert(
            health_key(&group.name, member),
            MemberHealth {
                decision: DecisionHealth {
                    alive: member == "mock-fast",
                    first_data_delay_ms: Some(delay),
                    last_probe: probe,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
    }
    for cursor in 0..20 {
        assert_eq!(
            smart_order(group, "example.test", "TCP", &state, Instant::now(), cursor).0,
            ["mock-fast", "mock-unknown", "mock-failed"]
        );
    }
    // The best score includes members whose test failed, and a near member
    // stays in the first tier regardless of that test.
    let failed = state
        .health
        .get_mut(&health_key(&group.name, "mock-failed"))
        .unwrap();
    failed.first_data_delay_ms = Some(20.0);
    let mut first = HashSet::new();
    for cursor in 0..50 {
        let order = smart_order(group, "example.test", "TCP", &state, Instant::now(), cursor).0;
        assert_eq!(order[2], "mock-unknown");
        first.insert(order[0].clone());
    }
    assert_eq!(first.len(), 2);
}

#[tokio::test]
async fn an_invalidated_underlying_sample_reenters_after_healthy_candidates() {
    let engine = engine_from_profile(
        "[Proxy]\nmock-fast=http,192.0.2.1,443\n\
         mock-failed=http,192.0.2.2,443,underlying-proxy=mock-transport\n\
         mock-hop=direct\n[Proxy Group]\nmock-transport=select,mock-hop\n\
         mock-group=smart,mock-fast,mock-failed\n",
    );
    let group = engine.table().find_group("mock-group").unwrap();
    let mut state = engine.state.write().await;
    state.health.insert(
        health_key(&group.name, "mock-fast"),
        MemberHealth {
            decision: DecisionHealth {
                first_data_delay_ms: Some(30.0),
                ..Default::default()
            },
            ..Default::default()
        },
    );
    state.health.insert(
        health_key(&group.name, "mock-failed"),
        MemberHealth {
            decision: DecisionHealth {
                alive: false,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    engine.invalidate_manual_underlying_history("mock-transport", &mut state);
    assert!(
        !state
            .health
            .contains_key(&health_key(&group.name, "mock-failed"))
    );
    assert_eq!(
        smart_order(group, "example.test", "TCP", &state, Instant::now(), 0).0,
        ["mock-fast", "mock-failed"]
    );
}

#[test]
fn candidate_tiers_shuffle_without_advancing_a_read_only_preview() {
    let engine = engine_from_profile(
        "[Proxy]\nmock-a=http,192.0.2.1,443\nmock-b=http,192.0.2.2,443\n\
         mock-c=http,192.0.2.3,443\n[Proxy Group]\n\
         mock-group=smart,mock-a,mock-b,mock-c,policy-priority=\"mock-a:0.5\"\n",
    );
    let group = engine.table().find_group("mock-group").unwrap();
    let mut state = GroupRuntimeState::default();
    for (member, delay) in [("mock-a", 20.0), ("mock-b", 30.0), ("mock-c", 60.0)] {
        state.health.insert(
            health_key(&group.name, member),
            MemberHealth {
                decision: DecisionHealth {
                    first_data_delay_ms: Some(delay),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
    }
    let mut choices = HashSet::new();
    for cursor in 0..100 {
        let now = Instant::now();
        let first = smart_order(group, "example.test", "TCP", &state, now, cursor);
        assert_eq!(
            first,
            smart_order(group, "example.test", "TCP", &state, now, cursor)
        );
        assert_eq!(first.0[2], "mock-c");
        choices.insert(first.0[0].clone());
    }
    assert_eq!(choices.len(), 2);
    state.insert_smart_site(
        smart_site_key(&group.name, "example.test", "TCP"),
        smart_site_record("mock-a", false, None, Instant::now()),
    );
    assert_eq!(
        smart_order(group, "example.test", "TCP", &state, Instant::now(), 0).0[0],
        "mock-b"
    );
}

#[test]
fn cold_or_invalid_backup_observations_use_half_a_second() {
    for sample in [
        None,
        Some(0.0),
        Some(f64::NAN),
        Some(f64::INFINITY),
        Some(10_000.0),
    ] {
        assert_eq!(
            smart_backup_interval(None, sample),
            Duration::from_millis(500)
        );
        assert_eq!(
            smart_backup_interval(
                sample.filter(|value| !value.is_finite() || *value <= 0.0),
                None
            ),
            Duration::from_millis(500)
        );
    }
    assert_eq!(
        smart_backup_interval(None, Some(40.0)),
        Duration::from_millis(60)
    );
}

#[test]
fn destination_delay_takes_precedence_and_is_not_capped() {
    assert_eq!(
        smart_backup_interval(Some(20.0), Some(400.0)),
        Duration::from_millis(30)
    );
    // A slow destination record is used as observed, unlike a slow member
    // average, and the interval is not shortened to fit the dial deadline.
    assert_eq!(
        smart_backup_interval(Some(12_000.0), Some(40.0)),
        Duration::from_millis(18_000)
    );
    assert_eq!(
        smart_backup_interval(Some(0.0), Some(40.0)),
        Duration::from_millis(60)
    );
}

#[tokio::test(start_paused = true)]
async fn backup_timer_keeps_starting_candidates_with_capped_exponential_intervals() {
    let mut timer = SmartBackupTimer::new(Duration::from_millis(500));
    let started = tokio::time::Instant::now();
    let mut elapsed = Duration::ZERO;
    for interval in [500, 1_000, 2_000, 4_000, 8_000, 16_000, 16_000] {
        timer.tick().await;
        elapsed += Duration::from_millis(interval);
        assert_eq!(started.elapsed(), elapsed);
    }
}

struct MockConnectServers(Vec<tokio::task::JoinHandle<()>>);

impl Drop for MockConnectServers {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

async fn hanging_candidates_reach_a_third_backup(http: bool) {
    let mut servers = MockConnectServers(Vec::new());
    let mut profile = String::from("[Proxy]\n");
    let mut flags = HashMap::new();
    let (accepted, mut observations) = tokio::sync::mpsc::channel(3);
    for member in ["mock-a", "mock-b", "mock-c"] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        profile.push_str(&format!(
            "{member}=http,127.0.0.1,{},always-use-connect=true\n",
            listener.local_addr().unwrap().port()
        ));
        let good = Arc::new(AtomicBool::new(false));
        flags.insert(member, good.clone());
        let accepted = accepted.clone();
        servers.0.push(tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") {
                headers.push(socket.read_u8().await.unwrap());
                assert!(headers.len() < 4096);
            }
            accepted.send(member).await.unwrap();
            if good.load(Ordering::Relaxed) {
                socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            }
            // Abandoned attempts must close even though these peers never reply.
            assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
        }));
    }
    profile.push_str("[Proxy Group]\nmock-group=smart,mock-a,mock-b,mock-c\n");
    let engine = engine_from_profile(&profile);
    engine
        .state
        .write()
        .await
        .last_eval
        .insert("mock-group".into(), Instant::now());
    let group = engine.table().find_group("mock-group").unwrap();
    let expected = {
        let state = engine.state.read().await;
        smart_order(group, "example.test", "TCP", &state, Instant::now(), 0).0
    };
    flags[expected[2].as_str()].store(true, Ordering::Relaxed);
    let stream = timeout(Duration::from_secs(4), async {
        if http {
            engine
                .dial_http("mock-group", "example.test", 443)
                .await
                .map(|dial| dial.stream)
        } else {
            engine.dial("mock-group", "example.test", 443).await
        }
    })
    .await
    .expect("two stalled candidates must not exhaust the outer dial deadline")
    .unwrap();
    assert_eq!(stream.outbound_route().unwrap().node(), expected[2]);
    drop(stream);
    for member in expected {
        assert_eq!(observations.recv().await.unwrap(), member);
    }
    for task in &mut servers.0 {
        timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn cold_tcp_candidates_can_reach_a_third_backup_and_close_losers() {
    hanging_candidates_reach_a_third_backup(false).await;
}

#[tokio::test]
async fn cold_http_candidates_can_reach_a_third_backup_and_close_losers() {
    hanging_candidates_reach_a_third_backup(true).await;
}
