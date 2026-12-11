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

fn scored_state(group: &GroupDef, scores: &[(&str, f64)]) -> GroupRuntimeState {
    let mut state = GroupRuntimeState::default();
    for (member, delay) in scores {
        state.health.insert(
            health_key(&group.name, member),
            MemberHealth {
                decision: DecisionHealth {
                    first_data_delay_ms: Some(*delay),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
    }
    state
}

#[test]
fn destination_records_are_kept_per_member() {
    let engine = engine_from_profile(
        "[Proxy]\nmock-a=http,192.0.2.1,443\nmock-b=http,192.0.2.2,443\n\
         mock-c=http,192.0.2.3,443\n[Proxy Group]\nmock-group=smart,mock-a,mock-b,mock-c\n",
    );
    let group = engine.table().find_group("mock-group").unwrap();
    let mut state = scored_state(
        group,
        &[("mock-a", 20.0), ("mock-b", 30.0), ("mock-c", 40.0)],
    );
    let site = smart_site_key(&group.name, "example.test", "TCP");
    let now = Instant::now();
    for member in ["mock-a", "mock-b"] {
        state.insert_smart_site(site.clone(), smart_site_record(member, false, None, now));
    }
    state.insert_smart_site(
        site.clone(),
        smart_site_record("mock-c", true, Some(40), now),
    );
    assert_eq!(state.smart_sites.len(), 3);
    for cursor in 0..20 {
        let order = smart_order(group, "example.test", "TCP", &state, now, cursor).0;
        // Both near members failed here and leave the first tier; the
        // successful record keeps its member first.
        assert_eq!(order[0], "mock-c");
    }
}

#[test]
fn sticky_margin_widens_with_successful_records_until_most_are_covered() {
    let engine = engine_from_profile(
        "[Proxy]\nmock-a=http,192.0.2.1,443\nmock-b=http,192.0.2.2,443\n\
         mock-c=http,192.0.2.3,443\nmock-d=http,192.0.2.4,443\n\
         [Proxy Group]\nmock-group=smart,mock-a,mock-b,mock-c,mock-d\n",
    );
    let group = engine.table().find_group("mock-group").unwrap();
    let mut state = scored_state(
        group,
        &[
            ("mock-a", 20.0),
            ("mock-b", 200.0),
            ("mock-c", 300.0),
            ("mock-d", 400.0),
        ],
    );
    let site = smart_site_key(&group.name, "example.test", "TCP");
    let now = Instant::now();
    let first = |state: &GroupRuntimeState| {
        smart_order(group, "example.test", "TCP", state, now, 0).0[0].clone()
    };
    // One record: 140 ms exceeds the best score by more than 40 + 50 ms.
    state.insert_smart_site(
        site.clone(),
        smart_site_record("mock-b", true, Some(140), now),
    );
    assert_eq!(first(&state), "mock-a");
    // Two records widen the margin to 40 × 4 + 50 ms.
    state.insert_smart_site(
        site.clone(),
        smart_site_record("mock-c", true, Some(300), now),
    );
    assert_eq!(first(&state), "mock-b");
    // Once records cover at least 70% of the candidates the margin is not
    // checked, so even a slow fastest record stays first.
    for (member, delay) in [("mock-b", 1_000), ("mock-c", 2_000), ("mock-d", 3_000)] {
        state.insert_smart_site(
            site.clone(),
            smart_site_record(member, true, Some(delay), now),
        );
    }
    assert_eq!(first(&state), "mock-b");
}

#[tokio::test]
async fn backup_interval_uses_the_fastest_record_only_for_its_member() {
    let engine = selection_fixture();
    let group = engine.table().find_group("mock-group").unwrap().clone();
    {
        let mut state = engine.state.write().await;
        let site = smart_site_key(&group.name, "example.test", "TCP");
        for (member, delay) in [("mock-fast", 40), ("mock-unknown", 20)] {
            state.insert_smart_site(
                site.clone(),
                smart_site_record(member, true, Some(delay), Instant::now()),
            );
        }
    }
    assert_eq!(
        engine
            .smart_backup_delay(&group, "mock-unknown", "example.test")
            .await,
        Duration::from_millis(30)
    );
    // A slower record of another member does not set the interval.
    assert_eq!(
        engine
            .smart_backup_delay(&group, "mock-fast", "example.test")
            .await,
        Duration::from_millis(500)
    );
}

#[test]
fn the_fastest_record_can_lift_a_member_whose_test_failed() {
    let engine = engine_from_profile(
        "[Proxy]\nmock-a=http,192.0.2.1,443\nmock-b=http,192.0.2.2,443\n\
         [Proxy Group]\nmock-group=smart,mock-a,mock-b\n",
    );
    let group = engine.table().find_group("mock-group").unwrap();
    let mut state = scored_state(group, &[("mock-a", 20.0), ("mock-b", 400.0)]);
    state
        .health
        .get_mut(&health_key(&group.name, "mock-b"))
        .unwrap()
        .last_probe = Some(failed_probe());
    let now = Instant::now();
    assert_eq!(
        smart_order(group, "example.test", "TCP", &state, now, 0).0,
        ["mock-a", "mock-b"]
    );
    state.insert_smart_site(
        smart_site_key(&group.name, "example.test", "TCP"),
        smart_site_record("mock-b", true, Some(30), now),
    );
    assert_eq!(
        smart_order(group, "example.test", "TCP", &state, now, 0).0,
        ["mock-b", "mock-a"]
    );
}

#[test]
fn avoided_members_do_not_set_the_best_score_and_go_last() {
    let engine = engine_from_profile(
        "[Proxy]\nmock-a=http,192.0.2.1,443\nmock-b=http,192.0.2.2,443\n\
         mock-c=http,192.0.2.3,443\n[Proxy Group]\nmock-group=smart,mock-a,mock-b,mock-c\n",
    );
    let group = engine.table().find_group("mock-group").unwrap();
    let mut state = scored_state(
        group,
        &[("mock-a", 10.0), ("mock-b", 100.0), ("mock-c", 120.0)],
    );
    state.avoided_members.insert("mock-a".into());
    let now = Instant::now();
    // A successful record cannot move the avoided member forward either.
    state.insert_smart_site(
        smart_site_key(&group.name, "example.test", "TCP"),
        smart_site_record("mock-a", true, Some(1), now),
    );
    let mut first = HashSet::new();
    for cursor in 0..50 {
        let order = smart_order(group, "example.test", "TCP", &state, now, cursor).0;
        assert_eq!(order[2], "mock-a");
        first.insert(order[0].clone());
    }
    // Without the avoided score, both remaining members are near the best.
    assert_eq!(first.len(), 2);
    for member in ["mock-b", "mock-c"] {
        state.avoided_members.insert(member.into());
    }
    assert_eq!(
        smart_order(group, "example.test", "TCP", &state, now, 0).0[0],
        "mock-a",
        "with every member avoided the order is computed normally"
    );
}

/// Google judges a proxy across its country domains and YouTube, so a record
/// for one of them applies to all.
#[test]
fn google_country_domains_and_youtube_share_one_site() {
    let site = |host: &str| smart_site_key("mock-group", host, "TCP");
    for host in [
        "www.google.de",
        "Google.co.jp",
        "www.google.com.hk",
        "google.com.",
        "m.youtube.com",
        "youtu.be",
        "i.ytimg.com",
        "rr1---sn-mock.googlevideo.com",
        "fonts.gstatic.com",
    ] {
        assert_eq!(site(host), site("www.google.com"), "{host}");
    }
    for host in [
        "google.example.test",
        "notyoutube.com",
        "youtube.com.example.test",
        "mock-google.com",
        "example.test",
    ] {
        assert_ne!(site(host), site("www.google.com"), "{host}");
    }
    assert_ne!(site("a.example.test"), site("b.example.test"));
    assert_ne!(
        smart_site_key("mock-group", "www.google.de", "UDP"),
        site("www.google.de")
    );

    let mut state = GroupRuntimeState::default();
    let now = Instant::now();
    state.insert_smart_site(
        site("www.google.de"),
        smart_site_record("mock-fast", false, None, now),
    );
    let record = state
        .smart_site(&site("www.youtube.com"), "mock-fast", now)
        .unwrap();
    assert!(!record.success);
}
