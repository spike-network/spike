use super::*;
use crate::profile::{BUILTIN_REJECT_POLICIES, ParseOptions, parse_str};
use crate::runtime::dns::LocalProxyTarget;
use crate::runtime::router::{RequestMeta, Router};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use tokio::net::TcpListener;

mod avoidance;
mod history;
mod probe_paths;
mod probe_scheduling;
mod projection;
mod routing_and_revalidation;
mod smart_and_probes;
mod smart_retry;
mod smart_transfer;

pub(super) fn probe_ok(latency_ms: u64) -> GroupProbeSnapshot {
    probe_ok_at(latency_ms, unix_time_ms())
}

pub(super) fn probe_ok_at(latency_ms: u64, checked_at_unix_ms: u64) -> GroupProbeSnapshot {
    GroupProbeSnapshot {
        ok: true,
        latency_ms: Some(latency_ms),
        checked_at_unix_ms,
    }
}

pub(super) fn probe_fail(latency_ms: Option<u64>) -> GroupProbeSnapshot {
    probe_fail_at(latency_ms, unix_time_ms())
}

pub(super) fn probe_fail_at(
    latency_ms: Option<u64>,
    checked_at_unix_ms: u64,
) -> GroupProbeSnapshot {
    GroupProbeSnapshot {
        ok: false,
        latency_ms,
        checked_at_unix_ms,
    }
}

pub(super) async fn spawn_silent_listener() -> (u16, TcpListener) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (port, listener)
}

pub(super) async fn spawn_tcp_echo_once(len: usize) -> (u16, tokio::task::JoinHandle<()>) {
    let (port, listener) = spawn_silent_listener().await;
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.unwrap();
        stream.write_all(&payload).await.unwrap();
    });
    (port, task)
}

async fn read_http_head<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
    let mut request = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        request.extend_from_slice(&chunk[..read]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            return Some(request);
        }
    }
}

pub(super) async fn spawn_http_probe_server(
    requests: usize,
    response: &'static [u8],
) -> (u16, tokio::task::JoinHandle<Vec<Vec<u8>>>) {
    let (port, listener) = spawn_silent_listener().await;
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut pending = Vec::new();
        let mut seen = Vec::with_capacity(requests);
        let mut buf = [0u8; 4096];
        while seen.len() < requests {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "client closed before request {}", seen.len() + 1);
            pending.extend_from_slice(&buf[..n]);
            while let Some(end) = pending.windows(4).position(|window| window == b"\r\n\r\n") {
                let request: Vec<u8> = pending.drain(..=end + 3).collect();
                seen.push(request);
                stream.write_all(response).await.unwrap();
                if seen.len() >= requests {
                    break;
                }
            }
        }
        seen
    });
    (port, task)
}

async fn spawn_udp_probe_echo_once() -> (u16, tokio::task::JoinHandle<()>) {
    let udp_server = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let udp_port = udp_server.local_addr().unwrap().port();
    let udp_task = tokio::spawn(async move {
        let mut buffer = [0_u8; 512];
        let (length, peer) = udp_server.recv_from(&mut buffer).await.unwrap();
        let mut response = buffer[..length].to_vec();
        response[2] |= 0x80;
        udp_server.send_to(&response, peer).await.unwrap();
    });
    (udp_port, udp_task)
}

const EDITOR_FORK_PROFILE: &str = "[Proxy]\nA = direct\nB = reject\n[Proxy Group]\nManual = select,A,B\nAuto = url-test,A,B,interval=600\nSmart = smart,A,B\nSticky = load-balance,A,B,persistent=true\n";

struct EditorForkFixture {
    root: PathBuf,
    active: crate::runtime::RuntimeDirectories,
    editor: crate::runtime::RuntimeDirectories,
}

impl EditorForkFixture {
    fn new() -> Self {
        let root =
            std::env::temp_dir().join(format!("spike-editor-fork-{:032x}", rand::random::<u128>()));
        std::fs::create_dir(&root).unwrap();
        let directories = |name: &str| crate::runtime::RuntimeDirectories {
            cache_dir: root.join(format!("{name}-cache")),
            state_dir: root.join(format!("{name}-state")),
            runtime_dir: root.join(format!("{name}-runtime")),
        };
        let active = directories("active");
        let editor = directories("editor");
        active.prepare().unwrap();
        editor.prepare().unwrap();
        Self {
            root,
            active,
            editor,
        }
    }
}

impl Drop for EditorForkFixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).unwrap();
    }
}

async fn seed_editor_fork_source(
    fixture: &EditorForkFixture,
    text: &str,
    auto_member: &str,
    network_epoch: Option<u64>,
) -> (crate::profile::Profile, Arc<PolicyEngine>) {
    let profile = parse_str(text, &ParseOptions::default()).unwrap();
    let source = PolicyEngine::with_runtime_context(
        PolicyTable::from_profile(&profile).unwrap(),
        outbound::DialOptions::default(),
        RuntimeMetrics::new(),
        fixture.active.clone(),
    );
    source.select_member("Manual", "B").await.unwrap();
    source.mark_alive("Auto", auto_member, Some(42)).await;
    let group = source.table().find_group("Auto").unwrap().clone();
    source
        .record_probe_snapshot(&group, auto_member, probe_ok(42))
        .await;
    {
        let mut state = source.state.write().await;
        if let Some(epoch) = network_epoch {
            state.network_epoch = epoch;
        }
        state
            .url_test_winner
            .insert("Auto".into(), auto_member.into());
        state.last_eval.insert("Auto".into(), Instant::now());
        state
            .smart_cursor
            .get("Smart")
            .unwrap()
            .store(7, Ordering::Relaxed);
        state.sticky.insert(
            "Sticky\\0probe.example.test".into(),
            StickyAffinity {
                member: auto_member.into(),
                last_access: AtomicU64::new(11),
            },
        );
    }
    (profile, source)
}

#[tokio::test]
async fn editor_state_inheritance_filters_changed_dependencies_and_omits_displayed_results() {
    let fixture = EditorForkFixture::new();
    let text = EDITOR_FORK_PROFILE;
    let (_, source) = seed_editor_fork_source(&fixture, text, "B", None).await;
    for changed in [false, true] {
        let edited = parse_str(
            &if changed {
                text.replace("B = reject", "B = direct")
            } else {
                text.into()
            },
            &ParseOptions::default(),
        )
        .unwrap();
        let engine = PolicyEngine::with_runtime_context(
            PolicyTable::from_profile(&edited).unwrap(),
            outbound::DialOptions::default(),
            RuntimeMetrics::new(),
            fixture.editor.clone(),
        );
        engine.inherit_compatible_editor_state(&source).await;
        assert_eq!(
            engine.current_selection("Manual").await.as_deref(),
            Some("B")
        );
        {
            let state = engine.state.read().await;
            assert_eq!(
                state.health.contains_key(&health_key("Auto", "B")),
                !changed
            );
            assert_eq!(state.url_test_winner.contains_key("Auto"), !changed);
            assert_eq!(
                state.sticky.contains_key("Sticky\\0probe.example.test"),
                !changed
            );
            if !changed {
                let health = state.health.get(&health_key("Auto", "B")).unwrap();
                assert_eq!(health.rtt_ms, Some(42));
                assert!(health.displayed_test.tcp.is_none());
                assert_eq!(
                    state
                        .smart_cursor
                        .get("Smart")
                        .unwrap()
                        .load(Ordering::Relaxed),
                    7
                );
                state
                    .smart_cursor
                    .get("Smart")
                    .unwrap()
                    .store(99, Ordering::Relaxed);
                state
                    .sticky
                    .get("Sticky\\0probe.example.test")
                    .unwrap()
                    .last_access
                    .store(20, Ordering::Relaxed);
            }
        }
        engine.select_member("Manual", "A").await.unwrap();
        engine.mark_dead("Auto", "B").await;
        assert_eq!(
            source.current_selection("Manual").await.as_deref(),
            Some("B")
        );
        let state = source.state.read().await;
        assert!(state.health.get(&health_key("Auto", "B")).unwrap().alive);
        assert!(
            state
                .health
                .get(&health_key("Auto", "B"))
                .unwrap()
                .displayed_test
                .tcp
                .is_some()
        );
        assert_eq!(
            state
                .smart_cursor
                .get("Smart")
                .unwrap()
                .load(Ordering::Relaxed),
            7
        );
        assert_eq!(
            state
                .sticky
                .get("Sticky\\0probe.example.test")
                .unwrap()
                .last_access
                .load(Ordering::Relaxed),
            11
        );
    }
}

#[tokio::test]
async fn proxy_editor_fork_preserves_dependency_decisions_without_shared_state() {
    let fixture = EditorForkFixture::new();
    let (profile, source) =
        seed_editor_fork_source(&fixture, EDITOR_FORK_PROFILE, "A", Some(5)).await;
    let sentinel = fixture.active.state_dir.join("untouched");
    std::fs::write(&sentinel, "mock-state").unwrap();
    let definition = crate::profile::parse_proxy_definition(
        "http, draft.example.test, 8080, underlying-proxy=Manual",
    )
    .unwrap();
    let (fork, target) = source
        .fork_proxy_editor_draft(&definition, &profile, fixture.editor.clone())
        .await
        .unwrap();
    assert!(!source.table().has_policy(&target));
    assert_eq!(fork.current_selection("Manual").await.as_deref(), Some("B"));
    assert!(!Arc::ptr_eq(&source.metrics, &fork.metrics));
    assert!(fork.connection_log.lock().unwrap().is_none());
    assert!(fork.runtime_router.lock().unwrap().is_none());
    assert_ne!(
        source.reusable_transport_scope("A", None),
        fork.reusable_transport_scope("A", None)
    );
    {
        let state = fork.state.read().await;
        assert_eq!(state.network_epoch, 5);
        assert_eq!(
            state.url_test_winner.get("Auto").map(String::as_str),
            Some("A")
        );
        assert!(state.last_eval.contains_key("Auto"));
        let health = state.health.get(&health_key("Auto", "A")).unwrap();
        assert_eq!(health.rtt_ms, Some(42));
        assert!(health.displayed_test.tcp.is_none());
        assert_eq!(
            state
                .smart_cursor
                .get("Smart")
                .unwrap()
                .load(Ordering::Relaxed),
            7
        );
        assert_eq!(
            state
                .sticky
                .get("Sticky\\0probe.example.test")
                .unwrap()
                .last_access
                .load(Ordering::Relaxed),
            11
        );
    }
    fork.select_member("Manual", "A").await.unwrap();
    fork.mark_dead("Auto", "A").await;
    {
        let state = fork.state.read().await;
        state
            .smart_cursor
            .get("Smart")
            .unwrap()
            .store(99, Ordering::Relaxed);
        state
            .sticky
            .get("Sticky\\0probe.example.test")
            .unwrap()
            .last_access
            .store(20, Ordering::Relaxed);
    }
    assert_eq!(
        source.current_selection("Manual").await.as_deref(),
        Some("B")
    );
    let state = source.state.read().await;
    let health = state.health.get(&health_key("Auto", "A")).unwrap();
    assert!(health.alive);
    assert_eq!(health.fail_streak, 0);
    assert!(health.displayed_test.tcp.is_some());
    assert_eq!(
        state
            .smart_cursor
            .get("Smart")
            .unwrap()
            .load(Ordering::Relaxed),
        7
    );
    assert_eq!(
        state
            .sticky
            .get("Sticky\\0probe.example.test")
            .unwrap()
            .last_access
            .load(Ordering::Relaxed),
        11
    );
    assert_eq!(std::fs::read_to_string(sentinel).unwrap(), "mock-state");
    drop(state);
    drop(fork);
    drop(source);
}

#[tokio::test]
async fn proxy_editor_fork_rejects_overlapping_or_unavailable_storage() {
    let fixture = EditorForkFixture::new();
    let profile = parse_str("[Proxy]\nA = direct\n", &ParseOptions::default()).unwrap();
    let source = PolicyEngine::with_runtime_context(
        PolicyTable::from_profile(&profile).unwrap(),
        outbound::DialOptions::default(),
        RuntimeMetrics::new(),
        fixture.active.clone(),
    );
    let definition = crate::profile::parse_proxy_definition("direct").unwrap();
    let mut overlapping = fixture.editor.clone();
    overlapping.state_dir = fixture.active.cache_dir.clone();
    assert!(
        source
            .fork_proxy_editor_draft(&definition, &profile, overlapping)
            .await
            .is_err()
    );
    let mut nested = fixture.editor.clone();
    nested.state_dir = fixture.active.state_dir.join("nested");
    crate::runtime::directories::ensure_private_directory(&nested.state_dir).unwrap();
    assert!(
        source
            .fork_proxy_editor_draft(&definition, &profile, nested)
            .await
            .is_err()
    );
    let mut unavailable = fixture.editor.clone();
    unavailable.cache_dir = fixture.root.join("absent");
    assert!(
        source
            .fork_proxy_editor_draft(&definition, &profile, unavailable)
            .await
            .is_err()
    );
    assert!(!fixture.root.join("absent").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let mut alias = fixture.editor.clone();
        alias.cache_dir = fixture.root.join("alias");
        symlink(&fixture.active.cache_dir, &alias.cache_dir).unwrap();
        assert!(
            source
                .fork_proxy_editor_draft(&definition, &profile, alias)
                .await
                .is_err()
        );
        std::fs::set_permissions(
            &fixture.editor.state_dir,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        assert!(
            source
                .fork_proxy_editor_draft(&definition, &profile, fixture.editor.clone())
                .await
                .is_err()
        );
    }
}

fn engine_from_profile(source: &str) -> Arc<PolicyEngine> {
    let profile = parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
    engine.attach_datagram_opener(crate::runtime::udp_relay::datagram_opener());
    engine
}

#[test]
fn capture_interface_updates_without_overriding_leaf_binding() {
    let profile = parse_str(
        "[Proxy]\nBound = direct, interface=en2\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let initial = outbound::InterfaceBinding::new("en0", false, true).unwrap();
    let engine = PolicyEngine::with_dial_opts(
        PolicyTable::from_profile(&profile).unwrap(),
        outbound::DialOptions::default().with_interface(Some(initial)),
    );
    assert_eq!(engine.dial_options().interface, Some(initial));

    let updated = outbound::InterfaceBinding::new("en1", false, true).unwrap();
    engine.update_capture_interface(Some(updated));
    assert_eq!(engine.dial_options().interface, Some(updated));
    let leaf = engine.table().find_leaf("Bound").unwrap();
    assert_eq!(
        leaf.physical_dial_options(engine.dial_options())
            .interface
            .unwrap()
            .name(),
        "en2"
    );
}

#[tokio::test]
async fn compatible_probe_state_survives_engine_reload() {
    let previous = engine_from_profile(
        "[Proxy]\n\
             Keep = direct\n\
             Remove = direct\n\
             [Proxy Group]\n\
             Auto = url-test, Keep, Remove\n",
    );
    let previous_group = previous.table().find_group("Auto").unwrap().clone();
    previous.mark_alive("Auto", "Keep", Some(42)).await;
    previous
        .record_probe_snapshot(&previous_group, "Keep", probe_ok_at(42, 123))
        .await;
    previous
        .record_udp_probe_snapshot(
            &previous_group,
            "Keep",
            GroupUdpProbeSnapshot {
                ok: true,
                latency_ms: Some(61),
                checked_at_unix_ms: 124,
            },
        )
        .await;
    previous.set_url_test_winner("Auto", "Keep").await;
    previous
        .state
        .write()
        .await
        .last_eval
        .insert("Auto".into(), Instant::now());

    let current = engine_from_profile(
        "[Proxy]\n\
             Keep = direct\n\
             New = direct\n\
             [Proxy Group]\n\
             Auto = url-test, Keep, New\n",
    );
    current
        .inherit_compatible_group_state(previous.as_ref())
        .await;

    let current_group = current.table().find_group("Auto").unwrap();
    let snapshots = current.group_probe_snapshots(current_group).await;
    assert_eq!(snapshots.get("Keep"), Some(&probe_ok_at(42, 123)));
    assert!(!snapshots.contains_key("New"));
    assert_eq!(
        current
            .group_udp_probe_snapshots(current_group)
            .await
            .get("Keep")
            .and_then(|snapshot| snapshot.latency_ms),
        Some(61)
    );
    assert_eq!(
        current.current_selection("Auto").await.as_deref(),
        Some("Keep")
    );
    let state = current.state.read().await;
    assert!(
        !state.last_eval.contains_key("Auto"),
        "the new candidate has not been probed"
    );
    assert_eq!(
        state
            .health
            .get(&health_key("Auto", "Keep"))
            .and_then(|health| health.rtt_ms),
        Some(42)
    );
    assert!(!state.health.contains_key(&health_key("Auto", "Remove")));
}

#[tokio::test]
async fn compatible_load_balance_affinity_survives_engine_reload() {
    let previous = engine_from_profile(
        "[Proxy]\n\
             Keep = direct\n\
             Remove = direct\n\
             [Proxy Group]\n\
             Balance = load-balance, Keep, Remove, persistent=true\n",
    );
    {
        let mut state = previous.state.write().await;
        let mut eviction = previous
            .sticky_eviction
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        insert_sticky_affinity(
            &mut state.sticky,
            &mut eviction,
            "Balance\\0example.test".into(),
            "Keep".into(),
            2,
            MAX_STICKY_AFFINITIES,
        );
        insert_sticky_affinity(
            &mut state.sticky,
            &mut eviction,
            "Balance\\0removed.example.test".into(),
            "Remove".into(),
            1,
            MAX_STICKY_AFFINITIES,
        );
    }

    let current = engine_from_profile(
        "[Proxy]\n\
             Keep = direct\n\
             New = direct\n\
             [Proxy Group]\n\
             Balance = load-balance, New, Keep, persistent=true\n",
    );
    current
        .inherit_compatible_group_state(previous.as_ref())
        .await;

    let state = current.state.read().await;
    assert_eq!(
        state
            .sticky
            .get("Balance\\0example.test")
            .map(|affinity| affinity.member.as_str()),
        Some("Keep")
    );
    assert!(!state.sticky.contains_key("Balance\\0removed.example.test"));
    assert_eq!(state.sticky.len(), 1);
}

#[tokio::test]
async fn compatible_smart_exploration_cursor_survives_engine_reload() {
    let source = "[Proxy]\nA = direct\nB = direct\n[Proxy Group]\nAdaptive = smart, A, B\n";
    let previous = engine_from_profile(source);
    previous
        .state
        .write()
        .await
        .smart_cursor
        .insert("Adaptive".into(), AtomicU64::new(7));

    let current = engine_from_profile(source);
    current
        .inherit_compatible_group_state(previous.as_ref())
        .await;

    assert_eq!(
        current
            .state
            .read()
            .await
            .smart_cursor
            .get("Adaptive")
            .map(|cursor| cursor.load(Ordering::Relaxed)),
        Some(7)
    );
}

#[tokio::test]
async fn automatic_group_runtime_state_survives_process_restart() {
    let source = "[Proxy]\nLeaf = direct\n[Proxy Group]\nSmart = smart, Leaf\n";
    let previous = engine_from_profile(source);
    let group = previous.table().find_group("Smart").unwrap().clone();
    previous.mark_alive("Smart", "Leaf", Some(42)).await;
    previous
        .record_probe_snapshot(&group, "Leaf", probe_ok(42))
        .await;
    previous
        .record_smart_handshake_success("Smart", "Leaf", Duration::from_millis(8))
        .await;
    previous
        .record_smart_first_rx(
            "Smart",
            "Leaf",
            "site.example.test",
            "TCP",
            Duration::from_millis(19),
        )
        .await;
    previous
        .state
        .write()
        .await
        .last_eval
        .insert("Smart".into(), Instant::now());

    let persisted = previous.group_runtime_state().await;
    let current = engine_from_profile(source);
    current.restore_group_runtime_state(&persisted).await;

    let report = current.smart_group_report(&group).await.unwrap();
    assert_eq!(report.last_selected.as_deref(), Some("Leaf"));
    assert_eq!(report.site_records, 1);
    assert_eq!(report.members[0].last_test_ms, Some(42));
    assert!(report.members[0].first_data_delay_ms.is_some());
    assert!(report.members[0].use_score > 0.0);
    assert!(current.state.read().await.last_eval.contains_key("Smart"));
    assert!(current.group_probe_snapshots(&group).await.is_empty());
}

#[tokio::test]
async fn nested_group_probe_snapshot_resolves_through_multiple_groups() {
    let engine = engine_from_profile(
        "[Proxy]\n\
             LeafA = direct\n\
             LeafB = direct\n\
             [Proxy Group]\n\
             Bottom = select, LeafA, LeafB\n\
             Middle = select, Bottom\n\
             Top = select, Middle\n",
    );
    let top = engine.table().find_group("Top").unwrap().clone();
    engine
        .record_probe_snapshot(&top, "LeafA", probe_ok_at(17, 456))
        .await;

    let top_snapshots = engine.group_probe_snapshots(&top).await;
    assert_eq!(top_snapshots.get("Middle"), Some(&probe_ok_at(17, 456)));
    let middle = engine.table().find_group("Middle").unwrap();
    assert_eq!(
        engine
            .group_probe_snapshots(middle)
            .await
            .get("Bottom")
            .and_then(|snapshot| snapshot.latency_ms),
        Some(17)
    );
}

#[tokio::test]
async fn group_test_probes_the_current_selection_first() {
    let engine = engine_from_profile(
        "[Proxy]\n\
             Other = direct\n\
             First = direct\n\
             Second = direct\n\
             Third = direct\n\
             [Proxy Group]\n\
             Inner = url-test, First, Second, Third, url=http://example.test/\n\
             Top = select, Other, Inner\n",
    );
    let top = engine.table().find_group("Top").unwrap().clone();
    engine.select_member("Top", "Inner").await.unwrap();

    let selection = engine.current_selection_path(&top).await;
    assert_eq!(selection, ["Top", "Inner", "First"]);

    let targets = engine
        .expand_group_probe_targets(&top, top.members.clone())
        .await
        .unwrap();
    let order = selection_first(targets, &selection)
        .into_iter()
        .map(|(index, target)| (index, target.member))
        .collect::<Vec<_>>();
    assert_eq!(
        order,
        [
            (1, "First".to_string()),
            (2, "Second".to_string()),
            (3, "Third".to_string()),
            (0, "Other".to_string()),
        ]
    );
}

#[tokio::test]
async fn nested_group_probe_snapshot_follows_current_override() {
    let engine = engine_from_profile(
        "[Proxy]\n\
             Old = direct\n\
             Current = direct\n\
             [Proxy Group]\n\
             Child = smart, Old, Current\n\
             Parent = select, Child\n",
    );
    let child = engine.table().find_group("Child").unwrap().clone();
    let parent = engine.table().find_group("Parent").unwrap().clone();
    engine.select_member("Child", "Current").await.unwrap();

    {
        let mut state = engine.state.write().await;
        let parent_health = state
            .health
            .entry(health_key("Parent", "Child"))
            .or_default();
        parent_health.last_probe = Some(probe_ok_at(196, 100));
        parent_health.last_udp_probe = Some(GroupUdpProbeSnapshot {
            ok: true,
            latency_ms: Some(190),
            checked_at_unix_ms: 100,
        });
    }

    assert!(
        !engine
            .group_probe_snapshots(&parent)
            .await
            .contains_key("Child")
    );
    assert!(
        !engine
            .group_udp_probe_snapshots(&parent)
            .await
            .contains_key("Child")
    );

    engine
        .record_probe_snapshot(&child, "Current", probe_ok_at(48, 200))
        .await;
    engine
        .record_udp_probe_snapshot(
            &child,
            "Current",
            GroupUdpProbeSnapshot {
                ok: true,
                latency_ms: Some(45),
                checked_at_unix_ms: 200,
            },
        )
        .await;

    assert_eq!(
        engine
            .group_probe_snapshots(&parent)
            .await
            .get("Child")
            .and_then(|snapshot| snapshot.latency_ms),
        Some(48)
    );
    assert_eq!(
        engine
            .group_udp_probe_snapshots(&parent)
            .await
            .get("Child")
            .and_then(|snapshot| snapshot.latency_ms),
        Some(45)
    );
}

#[tokio::test]
async fn expand_probe_targets_uses_select_choice_and_all_automatic_members() {
    let engine = engine_from_profile(
        "[Proxy]\n\
             LeafA = direct\n\
             LeafB = direct\n\
             LeafC = direct\n\
             [Proxy Group]\n\
             Chosen = select, LeafA, LeafB\n\
             Automatic = load-balance, LeafB, LeafC\n\
             Parent = select, Chosen, Automatic\n\
             Root = select, Parent, Chosen, LeafA\n",
    );
    engine.select_member("Chosen", "LeafB").await.unwrap();
    engine.select_member("Parent", "Automatic").await.unwrap();

    let root = engine.table().find_group("Root").unwrap();
    let names = |targets: Vec<ProbeTarget>| {
        targets
            .into_iter()
            .map(|target| target.member)
            .collect::<Vec<_>>()
    };
    let expanded = names(
        engine
            .expand_group_probe_targets(root, vec!["Parent".into()])
            .await
            .unwrap(),
    );
    assert_eq!(expanded, vec!["LeafB", "LeafC"]);
    let selected = names(
        engine
            .expand_group_probe_targets(root, vec!["Chosen".into()])
            .await
            .unwrap(),
    );
    assert_eq!(selected, vec!["LeafB"]);
    let leaf = names(
        engine
            .expand_group_probe_targets(root, vec!["LeafA".into()])
            .await
            .unwrap(),
    );
    assert_eq!(leaf, vec!["LeafA"]);
}

#[tokio::test]
async fn nested_auto_groups_keep_manual_override_after_parent_finalize() {
    let engine = engine_from_profile(
        "[Proxy]\n\
             Dead = direct\n\
             Fast = direct\n\
             Slow = direct\n\
             [Proxy Group]\n\
             NestedSmart = smart, Dead, Fast, Slow\n\
             NestedUrl = url-test, Dead, Fast, Slow\n\
             NestedFallback = fallback, Dead, Fast, Slow\n\
             Parent = select, NestedSmart, NestedUrl, NestedFallback\n",
    );

    // Simulate a prior sticky/failed selection on nested auto groups.
    engine.set_smart_last_selected("NestedSmart", "Dead").await;
    engine.set_url_test_winner("NestedUrl", "Dead").await;
    engine.select_member("NestedSmart", "Dead").await.unwrap();
    engine.select_member("NestedUrl", "Dead").await.unwrap();
    engine
        .select_member("NestedFallback", "Dead")
        .await
        .unwrap();

    // Record a parent "Test all" through the production probe result path.
    let parent = engine.table().find_group("Parent").unwrap().clone();
    let targets = engine
        .expand_group_probe_targets(&parent, parent.members.clone())
        .await
        .unwrap();
    assert_eq!(targets.len(), 3);
    for target in targets {
        let latency_ms = match target.member.as_str() {
            "Fast" => Some(40),
            "Slow" => Some(200),
            _ => None,
        };
        let snapshot = match latency_ms {
            Some(ms) => probe_ok(ms),
            None => probe_fail(None),
        };
        assert!(
            engine
                .record_target_probe_result(&target, snapshot, Instant::now())
                .await
        );
    }
    engine.finalize_group_test(&parent).await;

    for group in ["NestedSmart", "NestedUrl", "NestedFallback"] {
        assert_eq!(
            engine.current_override(group).await.as_deref(),
            Some("Dead"),
            "{group} dropped its strict override after a failed probe"
        );
        assert_eq!(
            engine.current_selection(group).await.as_deref(),
            Some("Dead"),
            "{group} silently fell back after a failed probe"
        );
        let error = engine
            .dial(group, "127.0.0.1", 1)
            .await
            .err()
            .expect("strict override must fail instead of trying another member");
        assert!(
            !error.to_string().is_empty(),
            "strict override error was empty"
        );
    }
}

#[tokio::test]
async fn nested_group_health_uses_selected_policy_or_load_balance_mean() {
    let engine = engine_from_profile(
        "[Proxy]\n\
             A = direct\n\
             B = direct\n\
             [Proxy Group]\n\
             Selected = select, A, B\n\
             Balanced = load-balance, A, B\n\
             Parent = url-test, Selected, Balanced\n",
    );
    engine.select_member("Selected", "B").await.unwrap();
    engine.mark_alive("Selected", "A", Some(10)).await;
    engine.mark_alive("Selected", "B", Some(40)).await;
    engine.mark_alive("Balanced", "A", Some(20)).await;
    engine.mark_alive("Balanced", "B", Some(60)).await;

    let parent = engine.table().find_group("Parent").unwrap();
    engine.finalize_group_test(parent).await;
    let state = engine.state.read().await;
    assert_eq!(
        state
            .health
            .get(&health_key("Parent", "Selected"))
            .and_then(|health| health.rtt_ms),
        Some(40)
    );
    assert_eq!(
        state
            .health
            .get(&health_key("Parent", "Balanced"))
            .and_then(|health| health.rtt_ms),
        Some(40)
    );
}

fn smart_site_record(
    member: &str,
    success: bool,
    delay_ms: Option<u64>,
    recorded_at: Instant,
) -> SmartSiteRecord {
    SmartSiteRecord {
        member: member.to_string(),
        success,
        delay_ms,
        recorded_at,
    }
}

fn install_probe_batch_hook(engine: &PolicyEngine) -> Arc<ProbeBatchTestHook> {
    let hook = Arc::new(ProbeBatchTestHook::default());
    *engine
        .probe_batch_test_hook
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::clone(&hook));
    hook
}

async fn wait_for_probe_starts(hook: &ProbeBatchTestHook, expected: u64) {
    tokio::time::timeout(Duration::from_secs(1), hook.wait_for_starts(expected))
        .await
        .expect("probe batch did not start");
}

async fn wait_for_probe_flight(engine: &PolicyEngine, group: &str) {
    let flight = engine
        .probe_flights
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&policy_identity_key(group))
        .cloned();
    if let Some(flight) = flight {
        tokio::time::timeout(Duration::from_secs(1), flight.wait())
            .await
            .expect("probe flight did not complete");
    }
}

async fn start_http_connect_proxy() -> (u16, tokio::task::JoinHandle<()>) {
    let (port, _, task) = start_counted_http_connect_proxy().await;
    (port, task)
}

async fn start_counted_http_connect_proxy() -> (
    u16,
    Arc<spike_transport::PhysicalTrafficCounters>,
    tokio::task::JoinHandle<()>,
) {
    let (port, listener) = spawn_silent_listener().await;
    let counters = Arc::new(spike_transport::PhysicalTrafficCounters::default());
    let observed = Arc::clone(&counters);
    let task = tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let mut client = spike_transport::MeteredStream::new(client, observed);
        let request = read_http_head(&mut client)
            .await
            .expect("CONNECT client closed before request headers");
        let request = String::from_utf8(request).unwrap();
        let authority = request
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .expect("CONNECT authority");
        let mut upstream = tokio::net::TcpStream::connect(authority).await.unwrap();
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    });
    (port, counters, task)
}

async fn start_repeating_http_connect_proxy() -> (
    u16,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let (port, listener) = spawn_silent_listener().await;
    let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&accepts);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let Some(request) = read_http_head(&mut client).await else {
                    return;
                };
                let request = String::from_utf8(request).unwrap();
                let Some(authority) = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                else {
                    return;
                };
                let Ok(mut upstream) = tokio::net::TcpStream::connect(authority).await else {
                    return;
                };
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (port, accepts, task)
}

async fn start_snell_v6_raw_reuse_listener() -> (u16, tokio::task::JoinHandle<()>) {
    use crate::runtime::outbound::snell::v6::record::{RawReader, RawWriter};
    use crate::runtime::outbound::snell::v6::{CMD_CONNECT_V2, REPLY_TUNNEL, REQUEST_VERSION};
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (read, write) = tokio::io::split(AnyStream::new(stream));
                let mut reader = RawReader::new(read);
                let mut writer = RawWriter::new(write);
                for _ in 0..8 {
                    let request = match reader.read_record().await {
                        Ok(Some(record)) if !record.is_empty() => record,
                        _ => return,
                    };
                    assert_eq!(request.first().copied(), Some(REQUEST_VERSION));
                    assert_eq!(request.get(1).copied(), Some(CMD_CONNECT_V2));
                    if writer.write_bytes(&[REPLY_TUNNEL]).await.is_err() {
                        return;
                    }
                    loop {
                        match reader.read_record().await {
                            Ok(Some(record)) if record.is_empty() => break,
                            Ok(Some(record)) => {
                                if writer.write_bytes(&record).await.is_err() {
                                    return;
                                }
                            }
                            _ => return,
                        }
                    }
                    if writer.write_zero_chunk().await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, task)
}

async fn start_connect_recorder() -> (
    u16,
    tokio::sync::oneshot::Receiver<String>,
    tokio::task::JoinHandle<()>,
) {
    start_connect_recorder_on(TcpListener::bind(("127.0.0.1", 0)).await.unwrap())
}

async fn bind_reserved_test_listener() -> TcpListener {
    for port in 19_400..19_500 {
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await {
            return listener;
        }
    }
    panic!("no free reserved test port");
}

fn start_connect_recorder_on(
    listener: TcpListener,
) -> (
    u16,
    tokio::sync::oneshot::Receiver<String>,
    tokio::task::JoinHandle<()>,
) {
    let port = listener.local_addr().unwrap().port();
    let (authority_tx, authority_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let request = read_http_head(&mut client)
            .await
            .expect("CONNECT client closed before request headers");
        let authority = String::from_utf8(request)
            .unwrap()
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .unwrap()
            .to_string();
        let _ = authority_tx.send(authority);
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
    });
    (port, authority_rx, task)
}

async fn start_http_forward_proxy() -> (u16, tokio::task::JoinHandle<()>) {
    let (port, server) =
        spawn_http_probe_server(1, b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").await;
    let task = tokio::spawn(async move {
        let requests = server.await.unwrap();
        assert!(requests[0].starts_with(b"GET http://origin.test/ HTTP/1.1\r\n"));
    });
    (port, task)
}

async fn suppress_background_probe(engine: &PolicyEngine, group: &str) {
    engine
        .state
        .write()
        .await
        .last_eval
        .insert(group.to_string(), Instant::now());
}
