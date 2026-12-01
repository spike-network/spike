use super::*;

const MIB: usize = 1024 * 1024;

fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

/// Feeds one read that started waiting at `requested` and got `len` bytes at `at`.
fn read(
    meter: &mut SmartTransferMeter,
    requested: Instant,
    at: Instant,
    len: usize,
) -> Option<Duration> {
    meter.read_requested(|| requested);
    meter.data_received(len, at)
}

#[test]
fn transfer_meter_times_the_first_mib_of_each_burst() {
    let t0 = Instant::now();
    let mut meter = SmartTransferMeter::default();
    // The first data waited 30 ms, so the burst starts when it arrives.
    assert_eq!(read(&mut meter, t0, t0 + ms(30), 64 * 1024), None);
    // A later poll of a pending read keeps the time the read started waiting:
    // the data waited 5 ms and counts, rather than 0.5 ms, which would restart
    // the burst.
    meter.read_requested(|| t0 + ms(30));
    meter.read_requested(|| t0 + Duration::from_micros(34_500));
    assert_eq!(meter.data_received(MIB / 2, t0 + ms(35)), None);
    assert_eq!(
        read(&mut meter, t0 + ms(35), t0 + ms(40), MIB / 2),
        Some(ms(10))
    );
    // Each burst is reported once; more data needs a new burst first.
    assert_eq!(read(&mut meter, t0 + ms(40), t0 + ms(41), 2 * MIB), None);
    // A read that waited over 499 ms starts the next burst.
    assert_eq!(read(&mut meter, t0 + ms(41), t0 + ms(541), MIB), None);
    // Time the reader spent not reading does not start a burst, but it
    // counts toward the burst already under way.
    assert_eq!(
        read(&mut meter, t0 + ms(2_539), t0 + ms(2_541), MIB),
        Some(ms(2_000))
    );
}

#[test]
fn transfer_meter_skips_queued_data_and_quick_first_data() {
    let t0 = Instant::now();
    let mut meter = SmartTransferMeter::default();
    // First data within 19 ms of the read does not start a burst, and neither
    // do short waits after it.
    assert_eq!(read(&mut meter, t0, t0 + ms(19), MIB), None);
    assert_eq!(read(&mut meter, t0 + ms(19), t0 + ms(518), 2 * MIB), None);
    // First data that waited 20 ms starts one.
    let mut meter = SmartTransferMeter::default();
    assert_eq!(read(&mut meter, t0, t0 + ms(20), 1024), None);
    assert_eq!(read(&mut meter, t0 + ms(20), t0 + ms(25), MIB), Some(ms(5)));
    let mut meter = SmartTransferMeter::default();
    assert_eq!(read(&mut meter, t0, t0 + ms(19), MIB), None);
    assert_eq!(read(&mut meter, t0 + ms(19), t0 + ms(518), 2 * MIB), None);
    // A stall starts one; data queued right behind it restarts the timing
    // without counting, until data arrives that had to be waited for.
    assert_eq!(read(&mut meter, t0 + ms(518), t0 + ms(1_018), MIB), None);
    assert_eq!(read(&mut meter, t0 + ms(1_018), t0 + ms(1_019), MIB), None);
    assert_eq!(read(&mut meter, t0 + ms(1_019), t0 + ms(1_020), MIB), None);
    assert_eq!(
        read(&mut meter, t0 + ms(1_020), t0 + ms(1_028), MIB),
        Some(ms(8))
    );
}

fn judge(
    state: &mut GroupRuntimeState,
    member: &str,
    elapsed_ms: u64,
    at: Instant,
) -> SmartTransferJudgement {
    state.judge_smart_transfer(
        &smart_site_key("mock-group", "example.test", "TCP"),
        member,
        ms(elapsed_ms),
        at,
    )
}

fn verdict(state: &mut GroupRuntimeState, member: &str, elapsed_ms: u64, at: Instant) -> u8 {
    judge(state, member, elapsed_ms, at).verdict as u8
}

fn site_record(state: &GroupRuntimeState, member: &str, now: Instant) -> Option<bool> {
    state
        .smart_site(
            &smart_site_key("mock-group", "example.test", "TCP"),
            member,
            now,
        )
        .map(|record| record.success)
}

#[test]
fn transfer_verdicts_follow_the_destination_baseline() {
    let t0 = Instant::now();
    let mut state = GroupRuntimeState::default();
    let first = judge(&mut state, "mock-a", 500, t0);
    assert_eq!(
        first,
        SmartTransferJudgement {
            verdict: SmartTransferVerdict::Normal,
            baseline_ms: None,
            records_changed: false,
        }
    );
    // A faster burst lowers the baseline.
    assert_eq!(judge(&mut state, "mock-a", 300, t0).baseline_ms, Some(500));
    assert_eq!(judge(&mut state, "mock-a", 300, t0).baseline_ms, Some(300));
    // Four times the baseline is slow only from two seconds on.
    assert_eq!(verdict(&mut state, "mock-a", 1_999, t0), 0);
    assert_eq!(verdict(&mut state, "mock-a", 2_000, t0 + ms(1)), 1);
    assert_eq!(verdict(&mut state, "mock-a", 2_000, t0 + ms(2)), 1);
    let demoted = judge(&mut state, "mock-a", 2_000, t0 + ms(3));
    assert_eq!(demoted.verdict, SmartTransferVerdict::MemberSlow);
    assert_eq!(demoted.baseline_ms, Some(300));
    assert!(demoted.records_changed);
    assert_eq!(site_record(&state, "mock-a", t0 + ms(3)), Some(false));
    // Another member's normal burst leaves the demotion in place; the demoted
    // member's own normal burst withdraws it.
    assert_eq!(verdict(&mut state, "mock-b", 400, t0 + ms(4)), 0);
    assert_eq!(site_record(&state, "mock-a", t0 + ms(4)), Some(false));
    let recovered = judge(&mut state, "mock-a", 350, t0 + ms(5));
    assert_eq!(recovered.verdict, SmartTransferVerdict::Normal);
    assert!(recovered.records_changed);
    assert_eq!(site_record(&state, "mock-a", t0 + ms(5)), None);
}

#[test]
fn slow_bursts_need_four_times_the_baseline_and_two_seconds() {
    let t0 = Instant::now();
    for (baseline, sample, slow) in [
        (500, 2_000, true),
        (500, 1_999, false),
        (600, 2_400, true),
        (600, 2_399, false),
    ] {
        let mut state = GroupRuntimeState::default();
        judge(&mut state, "mock-a", baseline, t0);
        let judged = judge(&mut state, "mock-a", sample, t0 + ms(1));
        assert_eq!(
            judged.verdict == SmartTransferVerdict::Slow,
            slow,
            "{baseline} ms then {sample} ms"
        );
        // Neither is faster than the baseline, which stays.
        assert_eq!(
            judge(&mut state, "mock-a", baseline, t0 + ms(2)).baseline_ms,
            Some(baseline)
        );
    }
    // A burst as fast as the baseline is normal and ends a streak.
    let mut state = GroupRuntimeState::default();
    judge(&mut state, "mock-a", 700, t0);
    assert_eq!(verdict(&mut state, "mock-a", 2_800, t0), 1);
    assert_eq!(verdict(&mut state, "mock-a", 2_800, t0), 1);
    assert_eq!(verdict(&mut state, "mock-a", 700, t0), 0);
    assert_eq!(verdict(&mut state, "mock-a", 2_800, t0), 1);
}

#[test]
fn slow_streaks_need_one_member_within_ten_minutes() {
    let t0 = Instant::now();
    let mut state = GroupRuntimeState::default();
    judge(&mut state, "mock-a", 100, t0);
    // Another member's slow burst restarts the streak.
    for (member, expected) in [("mock-a", 1), ("mock-b", 1), ("mock-a", 1), ("mock-a", 1)] {
        assert_eq!(verdict(&mut state, member, 3_000, t0), expected);
    }
    assert_eq!(verdict(&mut state, "mock-a", 3_000, t0), 2);

    let mut state = GroupRuntimeState::default();
    judge(&mut state, "mock-a", 100, t0);
    assert_eq!(verdict(&mut state, "mock-a", 3_000, t0), 1);
    assert_eq!(verdict(&mut state, "mock-a", 3_000, t0 + ms(300_000)), 1);
    // Ten minutes after the previous slow burst the streak starts over.
    assert_eq!(verdict(&mut state, "mock-a", 3_000, t0 + ms(900_000)), 1);
    assert_eq!(verdict(&mut state, "mock-a", 3_000, t0 + ms(900_001)), 1);
    // A burst that is not slow, through any member, also ends it.
    assert_eq!(verdict(&mut state, "mock-b", 150, t0 + ms(900_002)), 0);
    assert_eq!(verdict(&mut state, "mock-a", 3_000, t0 + ms(900_003)), 1);
    assert_eq!(verdict(&mut state, "mock-a", 3_000, t0 + ms(900_004)), 1);
    assert_eq!(verdict(&mut state, "mock-a", 3_000, t0 + ms(900_005)), 2);
}

#[test]
fn a_lapsed_demotion_leaves_later_failures_in_place() {
    let t0 = Instant::now();
    let mut state = GroupRuntimeState::default();
    judge(&mut state, "mock-a", 100, t0);
    for _ in 0..3 {
        verdict(&mut state, "mock-a", 3_000, t0);
    }
    // An hour later the demotion has lapsed, and the member then fails for
    // the destination on its own.
    let later = t0 + SMART_SITE_TTL;
    state.insert_smart_site(
        smart_site_key("mock-group", "example.test", "TCP"),
        SmartSiteRecord {
            member: "mock-a".into(),
            success: false,
            delay_ms: None,
            recorded_at: later,
        },
    );
    let normal = judge(&mut state, "mock-a", 100, later);
    assert_eq!(normal.verdict, SmartTransferVerdict::Normal);
    assert!(!normal.records_changed);
    assert_eq!(site_record(&state, "mock-a", later), Some(false));
}

#[test]
fn a_second_slow_member_marks_the_destination_slow() {
    let t0 = Instant::now();
    let mut state = GroupRuntimeState::default();
    judge(&mut state, "mock-a", 100, t0);
    for _ in 0..3 {
        verdict(&mut state, "mock-a", 3_000, t0);
    }
    assert_eq!(site_record(&state, "mock-a", t0), Some(false));
    let late = t0 + ms(1_799_999);
    assert_eq!(verdict(&mut state, "mock-b", 4_000, late), 1);
    assert_eq!(verdict(&mut state, "mock-b", 4_000, late), 1);
    let site_slow = judge(&mut state, "mock-b", 4_000, late);
    assert_eq!(site_slow.verdict, SmartTransferVerdict::SiteSlow);
    assert!(site_slow.records_changed);
    // The earlier demotion is withdrawn and the slow time is the new baseline.
    assert_eq!(site_record(&state, "mock-a", late), None);
    assert_eq!(site_record(&state, "mock-b", late), None);
    assert_eq!(
        judge(&mut state, "mock-b", 4_000, late).baseline_ms,
        Some(4_000)
    );

    // Once 30 minutes have passed, the second member is demoted on its own.
    let mut state = GroupRuntimeState::default();
    judge(&mut state, "mock-a", 100, t0);
    for _ in 0..3 {
        verdict(&mut state, "mock-a", 3_000, t0);
    }
    let later = t0 + ms(1_800_000);
    for expected in [1, 1, 2] {
        assert_eq!(verdict(&mut state, "mock-b", 4_000, later), expected);
    }
    assert_eq!(site_record(&state, "mock-a", later), Some(false));
    assert_eq!(site_record(&state, "mock-b", later), Some(false));
}

#[test]
fn transfer_baselines_expire_after_a_day_and_sites_are_bounded() {
    let t0 = Instant::now();
    let mut state = GroupRuntimeState::default();
    judge(&mut state, "mock-a", 100, t0);
    let day = SMART_TRANSFER_BASELINE_TTL;
    assert_eq!(
        judge(&mut state, "mock-a", 5_000, t0 + day - ms(1)).verdict as u8,
        1
    );
    let expired = judge(&mut state, "mock-a", 5_000, t0 + day);
    assert_eq!(expired.verdict, SmartTransferVerdict::Normal);
    assert_eq!(expired.baseline_ms, None);
    assert_eq!(
        judge(&mut state, "mock-a", 6_000, t0 + day).baseline_ms,
        Some(5_000)
    );

    // A time equal to the baseline sets it again, so it lives another day.
    let mut state = GroupRuntimeState::default();
    judge(&mut state, "mock-a", 100, t0);
    judge(&mut state, "mock-a", 100, t0 + day - ms(1));
    assert_eq!(
        judge(&mut state, "mock-a", 100, t0 + day).baseline_ms,
        Some(100)
    );

    // The first time after a baseline expires is not slow: it becomes the
    // baseline, ends the streak and withdraws a demotion still in force.
    let mut state = GroupRuntimeState::default();
    judge(&mut state, "mock-a", 100, t0);
    let demoted_at = t0 + day - ms(1_800_000);
    for expected in [1, 1, 2] {
        assert_eq!(verdict(&mut state, "mock-a", 3_000, demoted_at), expected);
    }
    assert_eq!(verdict(&mut state, "mock-a", 3_000, demoted_at), 1);
    let renewed = judge(&mut state, "mock-a", 5_000, t0 + day);
    assert_eq!(renewed.verdict, SmartTransferVerdict::Normal);
    assert_eq!(renewed.baseline_ms, None);
    assert!(renewed.records_changed);
    assert_eq!(site_record(&state, "mock-a", t0 + day), None);
    assert_eq!(
        judge(&mut state, "mock-a", 5_000, t0 + day).baseline_ms,
        Some(5_000)
    );

    let mut state = GroupRuntimeState::default();
    for index in 0..MAX_SMART_TRANSFER_SITES {
        state.judge_smart_transfer(
            &smart_site_key("mock-group", &format!("site-{index}.example.test"), "TCP"),
            "mock-a",
            ms(100),
            t0 + ms(index as u64),
        );
    }
    let newest = t0 + ms(MAX_SMART_TRANSFER_SITES as u64);
    state.judge_smart_transfer(
        &smart_site_key("mock-group", "new.example.test", "TCP"),
        "mock-a",
        ms(100),
        newest,
    );
    // A full table drops its least recently updated tenth.
    let evicted = MAX_SMART_TRANSFER_SITES / 10;
    assert_eq!(
        state.smart_transfers.len(),
        MAX_SMART_TRANSFER_SITES - evicted + 1
    );
    let tracked = |index: usize| {
        state.smart_transfers.contains_key(&smart_site_key(
            "mock-group",
            &format!("site-{index}.example.test"),
            "TCP",
        ))
    };
    assert!(!tracked(0));
    assert!(!tracked(evicted - 1));
    assert!(tracked(evicted));
    assert!(state.smart_transfers.contains_key(&smart_site_key(
        "mock-group",
        "new.example.test",
        "TCP"
    )));
    // Destinations idle for a day are swept with the destination records.
    state.prune_expired_smart_sites_if_due(newest + day - ms(1));
    assert_eq!(state.smart_transfers.len(), 1);
}

#[test]
fn a_demoted_member_leaves_the_front_for_the_destination() {
    let engine = engine_from_profile(
        "[Proxy]\nmock-a=http,192.0.2.1,443\nmock-b=http,192.0.2.2,443\n\
         [Proxy Group]\nmock-group=smart,mock-a,mock-b\n",
    );
    let group = engine.table().find_group("mock-group").unwrap();
    let mut state = GroupRuntimeState::default();
    for (member, delay) in [("mock-a", 30.0), ("mock-b", 35.0)] {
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
    let t0 = Instant::now();
    judge(&mut state, "mock-a", 100, t0);
    for _ in 0..3 {
        verdict(&mut state, "mock-a", 3_000, t0);
    }
    let mut other_first = HashSet::new();
    for cursor in 0..50 {
        let order = smart_order(group, "example.test", "TCP", &state, t0, cursor).0;
        assert_eq!(order, ["mock-b", "mock-a"]);
        // Other destinations keep both members in the first tier.
        let other = smart_order(group, "other.example.test", "TCP", &state, t0, cursor).0;
        other_first.insert(other[0].clone());
    }
    assert_eq!(other_first.len(), 2);
}

#[tokio::test]
async fn first_data_does_not_undo_a_slow_transfer_demotion() {
    let engine = engine_from_profile(
        "[Proxy]\nmock-a=http,192.0.2.1,443\nmock-b=http,192.0.2.2,443\n\
         [Proxy Group]\nmock-group=smart,mock-a,mock-b\n",
    );
    let transfer = async |elapsed_ms| {
        engine
            .record_smart_transfer(
                "mock-group",
                "mock-a",
                "example.test",
                "TCP",
                ms(elapsed_ms),
            )
            .await;
    };
    let first_data = async |host: &str| {
        engine
            .record_smart_first_rx("mock-group", "mock-a", host, "TCP", ms(5))
            .await;
    };
    let record = async |host: &str| {
        engine
            .state
            .read()
            .await
            .smart_site(
                &smart_site_key("mock-group", host, "TCP"),
                "mock-a",
                Instant::now(),
            )
            .map(|record| record.success)
    };
    transfer(100).await;
    for _ in 0..3 {
        transfer(3_000).await;
    }
    assert_eq!(record("example.test").await, Some(false));
    // A connection that only got its first data keeps the demotion in place;
    // other destinations record it as usual.
    first_data("example.test").await;
    assert_eq!(record("example.test").await, Some(false));
    first_data("other.example.test").await;
    assert_eq!(record("other.example.test").await, Some(true));
    // A burst that is not slow withdraws the demotion, and first data counts again.
    transfer(100).await;
    assert_eq!(record("example.test").await, None);
    first_data("example.test").await;
    assert_eq!(record("example.test").await, Some(true));

    // A second member that keeps being slow makes the destination slow, which
    // withdraws the first member's record and changes the group's runtime state.
    let slow_b = async || {
        for _ in 0..3 {
            engine
                .record_smart_transfer("mock-group", "mock-b", "example.test", "TCP", ms(3_000))
                .await;
        }
    };
    for _ in 0..3 {
        transfer(3_000).await;
    }
    assert_eq!(record("example.test").await, Some(false));
    let revision = engine.group_runtime_revision.load(Ordering::Acquire);
    slow_b().await;
    assert_eq!(record("example.test").await, None);
    assert!(engine.group_runtime_revision.load(Ordering::Acquire) > revision);

    // A demotion stops shielding its record once the record would have expired.
    let t0 = Instant::now();
    let mut state = GroupRuntimeState::default();
    judge(&mut state, "mock-a", 100, t0);
    for _ in 0..3 {
        verdict(&mut state, "mock-a", 3_000, t0);
    }
    let site = smart_site_key("mock-group", "example.test", "TCP");
    assert!(state.smart_transfer_demoted(&site, "mock-a", t0 + SMART_SITE_TTL - ms(1)));
    assert!(!state.smart_transfer_demoted(&site, "mock-a", t0 + SMART_SITE_TTL));
    assert!(!state.smart_transfer_demoted(&site, "mock-b", t0));
}

#[test]
fn transfer_state_is_cleared_with_the_group_observations() {
    let t0 = Instant::now();
    let sticky = StdMutex::new(StickyEvictionIndex::default());
    let populated = || {
        let mut state = GroupRuntimeState::default();
        for group in ["mock-group", "mock-other"] {
            let site = smart_site_key(group, "example.test", "TCP");
            state.judge_smart_transfer(&site, "mock-a", ms(100), t0);
        }
        state
    };
    let tracked = |state: &GroupRuntimeState, group: &str| {
        state
            .smart_transfers
            .contains_key(&smart_site_key(group, "example.test", "TCP"))
    };
    let groups = HashSet::from(["mock-group".to_string()]);

    let mut state = populated();
    state.invalidate_for_network_change(&groups, &sticky);
    assert!(!tracked(&state, "mock-group"));
    assert!(tracked(&state, "mock-other"));

    let mut state = populated();
    state.invalidate_for_affected_groups(&groups, &sticky);
    assert!(!tracked(&state, "mock-group"));
    assert!(tracked(&state, "mock-other"));
}

fn observed(
    inner: AnyStream,
) -> (
    SmartObservedStream,
    tokio::sync::mpsc::Receiver<SmartStreamFeedback>,
) {
    let (feedback, feedback_rx) = tokio::sync::mpsc::channel(8);
    let stream = SmartObservedStream {
        inner,
        feedback,
        group: "mock-group".into(),
        member: "mock-a".into(),
        target_host: "example.test".into(),
        protocol: "TCP",
        connected_at: Instant::now(),
        client_wrote: false,
        first_write_at: None,
        silent_deadline: None,
        feedback_reported: false,
        telemetry: None,
        transfer: SmartTransferMeter::default(),
    };
    (stream, feedback_rx)
}

#[tokio::test]
async fn observed_streams_report_the_first_mib_of_a_burst() {
    let (client, mut server) = tokio::io::duplex(4 * MIB);
    let (mut stream, mut feedback_rx) = observed(AnyStream::new(client));
    // The burst arrives in paced chunks: even if a stalled reader finds some
    // of them queued, later ones are waited for, and a MiB spans at least
    // eight pauses.
    const CHUNK: usize = 128 * 1024;
    let writer = tokio::spawn(async move {
        tokio::time::sleep(ms(40)).await;
        server.write_all(&[1; 1024]).await.unwrap();
        for _ in 0..16 {
            tokio::time::sleep(ms(5)).await;
            server.write_all(&[2; CHUNK]).await.unwrap();
        }
        server
    });
    let mut received = 0;
    let mut buf = vec![0; 64 * 1024];
    while received < 1024 + 16 * CHUNK {
        received += stream.read(&mut buf).await.unwrap();
    }
    drop(writer.await.unwrap());
    assert!(matches!(
        feedback_rx.try_recv(),
        Ok(SmartStreamFeedback::Success { .. })
    ));
    match feedback_rx.try_recv().ok() {
        Some(SmartStreamFeedback::Transfer {
            group,
            member,
            target_host,
            protocol,
            elapsed,
        }) => {
            assert_eq!(
                (
                    group.as_str(),
                    member.as_str(),
                    target_host.as_str(),
                    protocol
                ),
                ("mock-group", "mock-a", "example.test", "TCP")
            );
            // The burst starts no later than the first chunk that is waited
            // for, and the MiB ends seven chunks later, each written at least
            // 5 ms after the one before.
            assert!(elapsed >= ms(35), "{elapsed:?}");
        }
        _ => panic!("expected a transfer report"),
    }
    assert!(feedback_rx.try_recv().is_err());
}

/// Fails every read; writes are accepted.
struct FailingStream;

impl tokio::io::AsyncRead for FailingStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()))
    }
}

impl tokio::io::AsyncWrite for FailingStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn observed_streams_report_no_transfer_at_eof_or_on_errors() {
    // A burst cut short by EOF is not reported.
    let (client, mut server) = tokio::io::duplex(MIB);
    let (mut stream, mut feedback_rx) = observed(AnyStream::new(client));
    let writer = tokio::spawn(async move {
        tokio::time::sleep(ms(40)).await;
        server.write_all(&[1; 1024]).await.unwrap();
        server.write_all(&[2; 64 * 1024]).await.unwrap();
    });
    let mut buf = vec![0; 64 * 1024];
    let mut received = 0;
    loop {
        let read = stream.read(&mut buf).await.unwrap();
        if read == 0 {
            break;
        }
        received += read;
    }
    writer.await.unwrap();
    assert_eq!(received, 1024 + 64 * 1024);
    assert!(matches!(
        feedback_rx.try_recv(),
        Ok(SmartStreamFeedback::Success { .. })
    ));
    assert!(feedback_rx.try_recv().is_err());

    // A read error reports a failure once the client has written, never a transfer.
    let (mut stream, mut feedback_rx) = observed(AnyStream::new(FailingStream));
    assert!(stream.read(&mut buf).await.is_err());
    assert!(feedback_rx.try_recv().is_err());
    stream.client_wrote = true;
    assert!(stream.read(&mut buf).await.is_err());
    assert!(matches!(
        feedback_rx.try_recv(),
        Ok(SmartStreamFeedback::Failure { .. })
    ));
    assert!(feedback_rx.try_recv().is_err());
}
