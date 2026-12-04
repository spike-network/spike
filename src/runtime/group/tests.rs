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
mod projection;
mod smart_retry;
mod smart_transfer;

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

#[tokio::test]
async fn editor_state_inheritance_filters_changed_dependencies_and_omits_displayed_results() {
    let fixture = EditorForkFixture::new();
    let text = "[Proxy]\nA = direct\nB = reject\n[Proxy Group]\nManual = select,A,B\nAuto = url-test,A,B,interval=600\nSmart = smart,A,B\nSticky = load-balance,A,B,persistent=true\n";
    let profile = parse_str(text, &ParseOptions::default()).unwrap();
    let source = PolicyEngine::with_runtime_context(
        PolicyTable::from_profile(&profile).unwrap(),
        outbound::DialOptions::default(),
        RuntimeMetrics::new(),
        fixture.active.clone(),
    );
    source.select_member("Manual", "B").await.unwrap();
    source.mark_alive("Auto", "B", Some(42)).await;
    source
        .record_probe_snapshot(
            source.table().find_group("Auto").unwrap(),
            "B",
            GroupProbeSnapshot {
                ok: true,
                latency_ms: Some(42),
                checked_at_unix_ms: unix_time_ms(),
            },
        )
        .await;
    {
        let mut state = source.state.write().await;
        state.url_test_winner.insert("Auto".into(), "B".into());
        state.last_eval.insert("Auto".into(), Instant::now());
        state
            .smart_cursor
            .get("Smart")
            .unwrap()
            .store(7, Ordering::Relaxed);
        state.sticky.insert(
            "Sticky\\0probe.example.test".into(),
            StickyAffinity {
                member: "B".into(),
                last_access: AtomicU64::new(11),
            },
        );
    }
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
    let profile = parse_str(
        "[Proxy]\nA = direct\nB = reject\n[Proxy Group]\nManual = select,A,B\nAuto = url-test,A,B,interval=600\nSmart = smart,A,B\nSticky = load-balance,A,B,persistent=true\n",
        &ParseOptions::default(),
    ).unwrap();
    let source = PolicyEngine::with_runtime_context(
        PolicyTable::from_profile(&profile).unwrap(),
        outbound::DialOptions::default(),
        RuntimeMetrics::new(),
        fixture.active.clone(),
    );
    source.select_member("Manual", "B").await.unwrap();
    source.mark_alive("Auto", "A", Some(42)).await;
    let group = source.table().find_group("Auto").unwrap().clone();
    source
        .record_probe_snapshot(
            &group,
            "A",
            GroupProbeSnapshot {
                ok: true,
                latency_ms: Some(42),
                checked_at_unix_ms: unix_time_ms(),
            },
        )
        .await;
    {
        let mut state = source.state.write().await;
        state.network_epoch = 5;
        state.url_test_winner.insert("Auto".into(), "A".into());
        state.last_eval.insert("Auto".into(), Instant::now());
        state
            .smart_cursor
            .get("Smart")
            .unwrap()
            .store(7, Ordering::Relaxed);
        state.sticky.insert(
            "Sticky\\0probe.example.test".into(),
            StickyAffinity {
                member: "A".into(),
                last_access: AtomicU64::new(11),
            },
        );
    }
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
        .record_probe_snapshot(
            &previous_group,
            "Keep",
            GroupProbeSnapshot {
                ok: true,
                latency_ms: Some(42),
                checked_at_unix_ms: 123,
            },
        )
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
    assert_eq!(
        snapshots.get("Keep"),
        Some(&GroupProbeSnapshot {
            ok: true,
            latency_ms: Some(42),
            checked_at_unix_ms: 123,
        })
    );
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
        .record_probe_snapshot(
            &group,
            "Leaf",
            GroupProbeSnapshot {
                ok: true,
                latency_ms: Some(42),
                checked_at_unix_ms: unix_time_ms(),
            },
        )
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
        .record_probe_snapshot(
            &top,
            "LeafA",
            GroupProbeSnapshot {
                ok: true,
                latency_ms: Some(17),
                checked_at_unix_ms: 456,
            },
        )
        .await;

    let top_snapshots = engine.group_probe_snapshots(&top).await;
    assert_eq!(
        top_snapshots.get("Middle"),
        Some(&GroupProbeSnapshot {
            ok: true,
            latency_ms: Some(17),
            checked_at_unix_ms: 456,
        })
    );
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
        parent_health.last_probe = Some(GroupProbeSnapshot {
            ok: true,
            latency_ms: Some(196),
            checked_at_unix_ms: 100,
        });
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
        .record_probe_snapshot(
            &child,
            "Current",
            GroupProbeSnapshot {
                ok: true,
                latency_ms: Some(48),
                checked_at_unix_ms: 200,
            },
        )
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
        let snapshot = GroupProbeSnapshot {
            ok: latency_ms.is_some(),
            latency_ms,
            checked_at_unix_ms: unix_time_ms(),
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
    let snapshot = GroupProbeSnapshot {
        ok: true,
        latency_ms: Some(10),
        checked_at_unix_ms: unix_time_ms(),
    };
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

async fn start_http_connect_proxy() -> (u16, tokio::task::JoinHandle<()>) {
    let (port, _, task) = start_counted_http_connect_proxy().await;
    (port, task)
}

async fn start_counted_http_connect_proxy() -> (
    u16,
    Arc<spike_transport::PhysicalTrafficCounters>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let counters = Arc::new(spike_transport::PhysicalTrafficCounters::default());
    let observed = Arc::clone(&counters);
    let task = tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let mut client = spike_transport::MeteredStream::new(client, observed);
        let mut request = Vec::new();
        loop {
            let mut chunk = [0u8; 1024];
            let read = client.read(&mut chunk).await.unwrap();
            assert!(read > 0, "CONNECT client closed before request headers");
            request.extend_from_slice(&chunk[..read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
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
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&accepts);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let mut request = Vec::new();
                loop {
                    let mut chunk = [0u8; 1024];
                    let Ok(read) = client.read(&mut chunk).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    request.extend_from_slice(&chunk[..read]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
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
        let mut request = Vec::new();
        loop {
            let mut chunk = [0u8; 1024];
            let read = client.read(&mut chunk).await.unwrap();
            assert!(read > 0, "CONNECT client closed before request headers");
            request.extend_from_slice(&chunk[..read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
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
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        loop {
            let mut chunk = [0u8; 1024];
            let read = client.read(&mut chunk).await.unwrap();
            assert!(read > 0, "HTTP client closed before request headers");
            request.extend_from_slice(&chunk[..read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        assert!(request.starts_with(b"GET http://origin.test/ HTTP/1.1\r\n"));
        client
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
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

#[tokio::test]
async fn fallback_current_selection_tracks_first_alive_member() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Home = fallback, A, B
"#,
    );

    assert_eq!(engine.current_selection("Home").await.as_deref(), Some("A"));
    engine.mark_dead("Home", "A").await;
    engine.mark_alive("Home", "B", Some(12)).await;
    assert_eq!(engine.current_selection("Home").await.as_deref(), Some("B"));
}

#[tokio::test]
async fn url_test_and_fallback_overrides_are_strict_until_cleared() {
    for kind in ["url-test", "fallback"] {
        let target = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let engine = engine_from_profile(&format!(
            r#"
[Proxy Group]
Automatic = {kind}, REJECT, DIRECT
"#,
        ));

        engine.select_member("Automatic", "REJECT").await.unwrap();
        assert_eq!(
            engine.current_override("Automatic").await.as_deref(),
            Some("REJECT")
        );
        assert_eq!(
            engine.current_selection("Automatic").await.as_deref(),
            Some("REJECT")
        );
        let explanation = engine.explain_policy("Automatic", "127.0.0.1", "TCP").await;
        assert_eq!(explanation.groups[0].basis, "manual_override");
        let error = engine
            .dial("Automatic", "127.0.0.1", target_port)
            .await
            .err()
            .expect("strict override must fail instead of trying another member");
        assert!(error.to_string().contains("manual override"));
        assert!(
            timeout(Duration::from_millis(50), target.accept())
                .await
                .is_err(),
            "{kind} ignored its strict override"
        );

        engine.clear_member_selection("Automatic").await.unwrap();
        assert_eq!(engine.current_override("Automatic").await, None);
        let stream = engine
            .dial("Automatic", "127.0.0.1", target_port)
            .await
            .unwrap();
        let route = stream.outbound_route().unwrap();
        assert_eq!(route.node(), "DIRECT");
        let _ = timeout(Duration::from_secs(1), target.accept())
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn proxy_target_override_changes_only_the_wire_destination() {
    let (proxy_port, authority, proxy_task) = start_connect_recorder().await;
    let engine = engine_from_profile(&format!(
        "[Proxy]\nTunnel = http, 127.0.0.1, {proxy_port}\n"
    ));

    let stream = engine
        .dial_with_resolution(
            "Tunnel",
            "origin.example.test",
            443,
            ResolvedAddresses::Unresolved,
            None,
            Some(LocalProxyTarget::Address("192.0.2.44".parse().unwrap())),
        )
        .await
        .unwrap();
    assert_eq!(
        authority.await.unwrap(),
        "192.0.2.44:443",
        "the proxy protocol must receive the mapped IP"
    );
    assert_eq!(stream.outbound_route().unwrap().node(), "Tunnel");
    proxy_task.abort();
}

#[tokio::test]
async fn alias_proxy_target_sends_the_alias_hostname() {
    let (proxy_port, authority, proxy_task) =
        start_connect_recorder_on(bind_reserved_test_listener().await);
    let engine = engine_from_profile(&format!(
        "[Proxy]\nTunnel = http, 127.0.0.1, {proxy_port}\n"
    ));

    let stream = engine
        .dial_with_resolution(
            "Tunnel",
            "origin.example.test",
            443,
            ResolvedAddresses::Unresolved,
            None,
            Some(LocalProxyTarget::Hostname("target.example.test".into())),
        )
        .await
        .unwrap();
    assert_eq!(
        authority.await.unwrap(),
        "target.example.test:443",
        "the proxy protocol must receive the alias target for remote resolution"
    );
    assert_eq!(stream.outbound_route().unwrap().node(), "Tunnel");
    proxy_task.abort();
}

#[tokio::test]
async fn direct_ignores_proxy_target_override() {
    let target = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = target.local_addr().unwrap().port();
    let engine = engine_from_profile("");

    let stream = engine
        .dial_with_resolution(
            "DIRECT",
            "127.0.0.1",
            port,
            ResolvedAddresses::Unresolved,
            None,
            Some(LocalProxyTarget::Hostname("target.example.test".into())),
        )
        .await
        .unwrap();
    let _accepted = timeout(Duration::from_secs(1), target.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stream.outbound_route().unwrap().node(), "DIRECT");
}

#[tokio::test]
async fn smart_override_does_not_start_backup_connectors() {
    let target = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let (proxy_port, proxy_task) = start_http_connect_proxy().await;
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Bad = http, 127.0.0.1, 1
Good = http, 127.0.0.1, {proxy_port}
[Proxy Group]
Adaptive = smart, Bad, Good, timeout=1
"#,
    ));
    engine.select_member("Adaptive", "Bad").await.unwrap();

    let error = engine
        .dial("Adaptive", "127.0.0.1", target_port)
        .await
        .err()
        .expect("smart override must fail instead of starting a backup connector");
    assert!(error.to_string().contains("manual override"), "{error:#}");
    assert!(
        timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err()
    );
    assert_eq!(
        engine
            .resolve_udp_leaf("Adaptive", "example.com")
            .await
            .unwrap()
            .leaf_name,
        "Bad"
    );
    proxy_task.abort();
}

#[tokio::test]
async fn automatic_group_override_applies_to_udp_resolution() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Fast = url-test, A, B
Home = fallback, A, B
Adaptive = smart, A, B
Balance = load-balance, A, B
"#,
    );

    for group in ["Fast", "Home", "Adaptive", "Balance"] {
        engine.select_member(group, "B").await.unwrap();
        let resolved = engine.resolve_udp_leaf(group, "example.com").await.unwrap();
        assert_eq!(resolved.leaf_name, "B", "group={group}");
    }
}

#[test]
fn smart_score_combines_first_data_loss_and_priority() {
    let health = MemberHealth {
        decision: DecisionHealth {
            first_data_delay_ms: Some(100.0),
            packet_loss_avg: 0.1,
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(health.smart_score(1.0), Some(600.0));
    assert_eq!(health.smart_score(0.5), Some(300.0));
    assert_eq!(MemberHealth::default().smart_score(1.0), None);
}

#[test]
fn sticky_affinity_evicts_only_the_least_recent_entry() {
    let mut sticky = HashMap::new();
    let mut eviction = StickyEvictionIndex::default();
    insert_sticky_affinity(&mut sticky, &mut eviction, "first".into(), "A".into(), 1, 2);
    insert_sticky_affinity(
        &mut sticky,
        &mut eviction,
        "second".into(),
        "B".into(),
        2,
        2,
    );
    sticky["first"].last_access.store(3, Ordering::Relaxed);
    eviction.record(&sticky, "first", 3, 2);

    insert_sticky_affinity(&mut sticky, &mut eviction, "third".into(), "C".into(), 4, 2);

    assert_eq!(sticky.len(), 2);
    assert_eq!(sticky["first"].member, "A");
    assert!(!sticky.contains_key("second"));
    assert_eq!(sticky["third"].member, "C");
    assert!(eviction.oldest.len() <= 8);
}

#[test]
fn smart_score_penalizes_tcp_retransmissions_like_surge() {
    let health = MemberHealth {
        decision: DecisionHealth {
            first_data_delay_ms: Some(100.0),
            tcp_retransmission_avg: Some(0.01),
            tcp_retransmission_source: TcpRetransmissionSource::LinuxTcpInfo,
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(health.smart_score(1.0), Some(150.0));
    assert_eq!(health.score_loss_ratio(), 0.01);
}

#[tokio::test]
async fn smart_display_selection_does_not_invalidate_active_routes() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
    );
    let generation = engine.policy_generation("Adaptive").unwrap();

    assert!(engine.set_smart_last_selected("Adaptive", "B").await);
    assert_eq!(
        engine.current_selection("Adaptive").await.as_deref(),
        Some("B")
    );
    assert_eq!(engine.policy_generation("Adaptive"), Some(generation));
}

#[tokio::test]
async fn manual_selection_invalidates_only_changed_policy_generation() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Foo = select, A, B
Bar = select, A, B
"#,
    );
    let foo = engine.policy_generation("Foo").unwrap();
    let bar = engine.policy_generation("Bar").unwrap();

    engine.select_member("Foo", "B").await.unwrap();
    let selected = engine.policy_generation("Foo").unwrap();
    assert!(selected > foo);
    assert_eq!(engine.policy_generation("Bar"), Some(bar));

    engine.select_member("Foo", "B").await.unwrap();
    assert_eq!(engine.policy_generation("Foo"), Some(selected));

    engine.clear_member_selection("Foo").await.unwrap();
    let cleared = engine.policy_generation("Foo").unwrap();
    assert!(cleared > selected);
    engine.clear_member_selection("Foo").await.unwrap();
    assert_eq!(engine.policy_generation("Foo"), Some(cleared));
    assert_eq!(engine.policy_generation("Bar"), Some(bar));
}

#[tokio::test]
async fn reusable_transport_scope_tracks_only_its_underlying_generation() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Leaf = http, 127.0.0.1, 8001
A = http, 127.0.0.1, 8002
B = http, 127.0.0.1, 8003
[Proxy Group]
Relay = select, A, B
Other = select, A, B
"#,
    );
    let initial = engine.reusable_transport_scope("Leaf", Some("Relay"));

    engine.select_member("Other", "B").await.unwrap();
    assert_eq!(
        engine.reusable_transport_scope("Leaf", Some("Relay")),
        initial
    );

    engine.select_member("Relay", "B").await.unwrap();
    assert_ne!(
        engine.reusable_transport_scope("Leaf", Some("Relay")),
        initial
    );
}

#[tokio::test]
async fn target_rejection_does_not_poison_group_or_smart_health() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
[Proxy Group]
Home = fallback, A
Adaptive = smart, A
"#,
    );
    let rejection = outbound::target_dial_rejected("mock", "target unavailable")
        .context("wrapped connector error");

    engine
        .mark_dead_for_dial_error("Home", "A", &rejection)
        .await;
    engine
        .record_smart_dial_failure("Adaptive", "A", "example.com", "TCP", &rejection)
        .await;
    let state = engine.state.read().await;
    assert!(!state.health.contains_key(&health_key("Home", "A")));
    assert!(!state.health.contains_key(&health_key("Adaptive", "A")));
    assert!(state.smart_sites.is_empty());
    drop(state);

    engine
        .mark_dead_for_dial_error("Home", "A", &anyhow::anyhow!("proxy handshake failed"))
        .await;
    assert!(!engine.state.read().await.health[&health_key("Home", "A")].alive);
}

#[tokio::test]
async fn explicit_policy_tests_run_concurrently_and_preserve_order() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let server = tokio::spawn(async move {
        let mut handlers = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let barrier = Arc::clone(&barrier);
            handlers.push(tokio::spawn(async move {
                    barrier.wait().await;
                    let mut buffered = Vec::new();
                    for _ in 0..2 {
                        loop {
                            let mut chunk = [0_u8; 1024];
                            let length = stream.read(&mut chunk).await.unwrap();
                            assert!(length > 0, "probe connection closed before request");
                            buffered.extend_from_slice(&chunk[..length]);
                            if buffered.windows(4).any(|window| window == b"\r\n\r\n") {
                                break;
                            }
                        }
                        stream
                            .write_all(
                                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                            )
                            .await
                            .unwrap();
                        buffered.clear();
                    }
                }));
        }
        for handler in handlers {
            handler.await.unwrap();
        }
    });
    let engine =
        engine_from_profile("[Proxy Group]\nFirst = select, DIRECT\nSecond = select, DIRECT\n");
    let names = vec!["First".to_string(), "Second".to_string()];
    let url = format!("http://{address}/probe");

    let results = tokio::time::timeout(
        Duration::from_secs(2),
        engine.test_policies(&names, &url, None),
    )
    .await
    .expect("policy probes must overlap")
    .unwrap();
    assert_eq!(
        results
            .iter()
            .map(|result| result.member.as_str())
            .collect::<Vec<_>>(),
        ["First", "Second"]
    );
    assert!(results.iter().all(|result| result.ok));
    server.await.unwrap();
}

#[tokio::test]
async fn test_all_policies_probes_more_than_one_named_batch() {
    let mut profile = String::from("[Proxy]\n");
    for index in 0..17 {
        profile.push_str(&format!("P{index} = http, 127.0.0.1, 9\n"));
    }
    let engine = engine_from_profile(&profile);
    let names = (0..17).map(|index| format!("P{index}")).collect::<Vec<_>>();
    assert!(
        engine
            .test_policies(&names, "http://127.0.0.1:9/", None)
            .await
            .unwrap_err()
            .to_string()
            .contains("at most 16")
    );

    let results = tokio::time::timeout(
        Duration::from_secs(10),
        engine.test_all_policies("http://127.0.0.1:9/", None),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(results.len(), engine.table().leaves.len());
    assert!(
        names
            .iter()
            .all(|name| results.iter().any(|result| result.member == *name))
    );
    assert!(results.iter().all(|result| !result.ok));
}

#[test]
fn smart_order_deduplicates_priority_and_sticky_members() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B, policy-priority="^B$:0.5"
"#,
    );
    let group = engine.table().find_group("Adaptive").unwrap();
    let now = Instant::now();
    let mut state = GroupRuntimeState::default();
    state.insert_smart_site(
        smart_site_key("Adaptive", "example.com", "TCP"),
        smart_site_record("B", true, Some(5), now),
    );

    let order = smart_order(group, "example.com", "TCP", &state, now, 0).0;
    assert_eq!(order.first().map(String::as_str), Some("B"));
    assert_eq!(order.iter().filter(|member| *member == "B").count(), 1);
    assert_eq!(order.len(), group.members.len());
}

#[test]
fn subnet_group_uses_first_matching_condition_then_default() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Wifi = http, wifi.example.test, 8080
Office = http, office.example.test, 8080
Mobile = http, mobile.example.test, 8080
Fallback = http, fallback.example.test, 8080
[Proxy Group]
Network = subnet, default=Fallback, cellular=Mobile, TYPE:WIFI=Wifi, SSID:Office-*=Office
"#,
    );
    let group = engine.table().find_group("Network").unwrap();
    let wifi = crate::runtime::network::NetworkSnapshot {
        ssid: Some("Office-WiFi".into()),
        network_type: Some(crate::runtime::network::NetworkType::Wifi),
        ..Default::default()
    };
    assert_eq!(
        subnet_group_member_for(group, &wifi).as_deref(),
        Some("Wifi")
    );
    let cellular = crate::runtime::network::NetworkSnapshot {
        network_type: Some(crate::runtime::network::NetworkType::Cellular),
        ..Default::default()
    };
    assert_eq!(
        subnet_group_member_for(group, &cellular).as_deref(),
        Some("Mobile")
    );
    assert_eq!(
        subnet_group_member_for(group, &Default::default()).as_deref(),
        Some("Fallback")
    );
}

#[test]
fn smart_site_cache_evicts_only_oldest_records() {
    let started_at = Instant::now();
    let mut state = GroupRuntimeState::default();
    for index in 0..=MAX_SMART_SITE_RECORDS {
        let key = format!("adaptive\0TCP\0site-{index}");
        state.insert_smart_site(
            key,
            smart_site_record(
                "A",
                true,
                Some(index as u64),
                started_at + Duration::from_millis(index as u64),
            ),
        );
    }

    assert_eq!(state.smart_sites.len(), MAX_SMART_SITE_RECORDS);
    assert_eq!(state.smart_sites_by_age.len(), MAX_SMART_SITE_RECORDS);
    assert!(
        !state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0site-0", "A"))
    );
    assert!(
        state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0site-1", "A"))
    );
    assert!(
        state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0site-10000", "A"))
    );

    let refreshed_key = "adaptive\0TCP\0site-1".to_string();
    state.insert_smart_site(
        refreshed_key.clone(),
        smart_site_record(
            "A",
            true,
            Some(20_001),
            started_at + Duration::from_millis(20_001),
        ),
    );
    state.insert_smart_site(
        "adaptive\0TCP\0site-new".to_string(),
        smart_site_record(
            "A",
            true,
            Some(20_002),
            started_at + Duration::from_millis(20_002),
        ),
    );

    assert_eq!(state.smart_sites.len(), MAX_SMART_SITE_RECORDS);
    assert_eq!(state.smart_sites_by_age.len(), MAX_SMART_SITE_RECORDS);
    assert!(
        state
            .smart_sites
            .contains_key(&smart_site_member_key(&refreshed_key, "A"))
    );
    assert!(
        !state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0site-2", "A"))
    );
    assert!(
        state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0site-new", "A"))
    );
}

#[test]
fn smart_site_expiry_cleanup_is_interval_throttled() {
    let now = Instant::now();
    let mut state = GroupRuntimeState::default();
    state.insert_smart_site(
        "adaptive\0TCP\0expired".to_string(),
        smart_site_record("A", true, Some(1), now - SMART_SITE_TTL),
    );
    state.insert_smart_site(
        "adaptive\0TCP\0boundary-fresh".to_string(),
        smart_site_record(
            "B",
            true,
            Some(2),
            now - SMART_SITE_TTL + Duration::from_millis(1),
        ),
    );
    state.insert_smart_site(
        "adaptive\0TCP\0fresh".to_string(),
        smart_site_record("B", true, Some(3), now),
    );

    state.prune_expired_smart_sites_if_due(now);
    assert!(
        !state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0expired", "A"))
    );
    assert!(
        state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0boundary-fresh", "B"))
    );
    assert!(
        state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0fresh", "B"))
    );

    state.insert_smart_site(
        "adaptive\0TCP\0late-expired".to_string(),
        smart_site_record("A", true, Some(4), now - SMART_SITE_TTL),
    );
    state.prune_expired_smart_sites_if_due(
        now + SMART_SITE_CLEANUP_INTERVAL - Duration::from_millis(1),
    );
    assert!(
        state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0late-expired", "A"))
    );

    state.prune_expired_smart_sites_if_due(now + SMART_SITE_CLEANUP_INTERVAL);
    assert!(
        !state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0late-expired", "A"))
    );
    assert!(
        state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0fresh", "B"))
    );
    assert_eq!(state.smart_sites.len(), state.smart_sites_by_age.len());
}

#[test]
fn smart_site_affinity_folds_host_case_and_keeps_strict_ttl_semantics() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
    );
    let group = engine.table().find_group("Adaptive").unwrap();
    let now = Instant::now();
    let mut state = GroupRuntimeState::default();
    for (member, delay) in [("A", 10.0), ("B", 100.0)] {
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
    state.insert_smart_site(
        smart_site_key("Adaptive", "EXAMPLE.COM", "tcp"),
        smart_site_record(
            "B",
            true,
            Some(5),
            now - SMART_SITE_TTL + Duration::from_millis(1),
        ),
    );

    let within_ttl = smart_order(group, "example.com", "TCP", &state, now, 0).0;
    assert_eq!(within_ttl[0], "B");

    let at_ttl = smart_order(
        group,
        "EXAMPLE.COM",
        "tcp",
        &state,
        now + Duration::from_millis(1),
        0,
    )
    .0;
    assert_eq!(at_ttl.first().map(String::as_str), Some("A"));
}

#[tokio::test]
async fn smart_group_report_aggregates_sites_once_without_changing_semantics() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Alpha = http, 127.0.0.1, 8001
Beta = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, Alpha, Beta
AdaptiveExtra = smart, Alpha, Beta
"#,
    );
    let now = Instant::now();
    {
        let mut state = engine.state.write().await;
        state.insert_smart_site(
            smart_site_key("Adaptive", "old.example", "tcp"),
            smart_site_record("Alpha", true, Some(11), now - Duration::from_secs(3)),
        );
        state.insert_smart_site(
            smart_site_key("Adaptive", "new.example", "TCP"),
            smart_site_record("Alpha", true, Some(22), now - Duration::from_secs(2)),
        );
        state.insert_smart_site(
            smart_site_key("Adaptive", "failed.example", "Tcp"),
            smart_site_record("Alpha", false, None, now - Duration::from_secs(1)),
        );
        state.insert_smart_site(
            smart_site_key("AdaptiveExtra", "other.example", "TCP"),
            smart_site_record("Alpha", true, Some(99), now),
        );
    }

    let group = engine.table().find_group("Adaptive").unwrap();
    let report = engine.smart_group_report(group).await.unwrap();
    assert_eq!(report.site_records, 3);
    let alpha = report
        .members
        .iter()
        .find(|member| member.member == "Alpha")
        .unwrap();
    assert_eq!(alpha.last_site_delay_ms, Some(22));
    let beta = report
        .members
        .iter()
        .find(|member| member.member == "Beta")
        .unwrap();
    assert_eq!(beta.last_site_delay_ms, None);
}

#[tokio::test]
async fn smart_group_report_ignores_expired_site_records() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Alpha = http, 127.0.0.1, 8001
Beta = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, Alpha, Beta
"#,
    );
    let now = Instant::now();
    {
        let mut state = engine.state.write().await;
        state.insert_smart_site(
            smart_site_key("Adaptive", "expired.example", "TCP"),
            smart_site_record("Alpha", true, Some(99), now - SMART_SITE_TTL),
        );
        state.insert_smart_site(
            smart_site_key("Adaptive", "fresh.example", "TCP"),
            smart_site_record("Beta", true, Some(7), now),
        );
    }

    let group = engine.table().find_group("Adaptive").unwrap();
    let report = engine.smart_group_report(group).await.unwrap();
    assert_eq!(report.site_records, 1);
    let alpha = report
        .members
        .iter()
        .find(|member| member.member == "Alpha")
        .unwrap();
    assert_eq!(alpha.last_site_delay_ms, None);
    let beta = report
        .members
        .iter()
        .find(|member| member.member == "Beta")
        .unwrap();
    assert_eq!(beta.last_site_delay_ms, Some(7));
}

#[tokio::test(start_paused = true)]
async fn smart_tcp_silence_is_reported_once_after_first_write() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
    );
    let (client, _server) = tokio::io::duplex(64);
    let mut stream = engine.observe_smart_stream(
        AnyStream::new(client),
        "Adaptive",
        "A",
        "silent.example",
        "TCP",
        TcpRetransmissionTelemetry::unavailable_for_test(),
    );

    stream.write_all(b"request").await.unwrap();
    let read_task = tokio::spawn(async move {
        let mut byte = [0_u8; 1];
        stream.read(&mut byte).await
    });
    tokio::time::advance(SMART_SILENT_RESPONSE_TIMEOUT).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;

    let group = engine.table().find_group("Adaptive").unwrap();
    let report = engine.smart_group_report(group).await.unwrap();
    let member = report
        .members
        .iter()
        .find(|member| member.member == "A")
        .unwrap();
    assert!(!member.alive);
    assert_eq!(member.fail_streak, 1);
    assert_eq!(report.site_records, 1);

    tokio::time::advance(SMART_SILENT_RESPONSE_TIMEOUT).await;
    tokio::task::yield_now().await;
    let report = engine.smart_group_report(group).await.unwrap();
    let member = report
        .members
        .iter()
        .find(|member| member.member == "A")
        .unwrap();
    assert_eq!(member.fail_streak, 1);
    read_task.abort();
}

#[tokio::test(start_paused = true)]
async fn smart_tcp_idle_before_first_write_is_not_a_failure() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
    );
    let (client, _server) = tokio::io::duplex(64);
    let mut stream = engine.observe_smart_stream(
        AnyStream::new(client),
        "Adaptive",
        "A",
        "idle.example",
        "TCP",
        TcpRetransmissionTelemetry::unavailable_for_test(),
    );
    let read_task = tokio::spawn(async move {
        let mut byte = [0_u8; 1];
        stream.read(&mut byte).await
    });

    tokio::time::advance(SMART_SILENT_RESPONSE_TIMEOUT * 2).await;
    tokio::task::yield_now().await;
    let group = engine.table().find_group("Adaptive").unwrap();
    let report = engine.smart_group_report(group).await.unwrap();
    let member = report
        .members
        .iter()
        .find(|member| member.member == "A")
        .unwrap();
    assert!(member.alive);
    assert_eq!(member.fail_streak, 0);
    assert_eq!(report.site_records, 0);
    read_task.abort();
}

/// Fails every read with a connection reset. Writes are accepted, or stay
/// pending like a deferred fast-open connect when `write_pending` is set.
struct ResetOnReadStream {
    write_pending: bool,
}

impl tokio::io::AsyncRead for ResetOnReadStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()))
    }
}

impl tokio::io::AsyncWrite for ResetOnReadStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.write_pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(Ok(buf.len()))
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn smart_tcp_read_error_counts_only_after_the_client_wrote() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
    );
    let group = engine.table().find_group("Adaptive").unwrap();
    let member_a = |report: &crate::runtime::ControlSmartGroup| {
        report
            .members
            .iter()
            .find(|member| member.member == "A")
            .map(|member| (member.alive, member.fail_streak))
            .unwrap()
    };
    let settle = || async {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    };

    let mut unused = engine.observe_smart_stream(
        AnyStream::new(ResetOnReadStream {
            write_pending: false,
        }),
        "Adaptive",
        "A",
        "preconnect.example",
        "TCP",
        TcpRetransmissionTelemetry::unavailable_for_test(),
    );
    let mut byte = [0_u8; 1];
    assert!(unused.read(&mut byte).await.is_err());
    drop(unused);
    settle().await;
    let report = engine.smart_group_report(group).await.unwrap();
    assert_eq!(member_a(&report), (true, 0));
    assert_eq!(report.site_records, 0);

    let mut used = engine.observe_smart_stream(
        AnyStream::new(ResetOnReadStream {
            write_pending: false,
        }),
        "Adaptive",
        "A",
        "request.example",
        "TCP",
        TcpRetransmissionTelemetry::unavailable_for_test(),
    );
    used.write_all(b"request").await.unwrap();
    assert!(used.read(&mut byte).await.is_err());
    settle().await;
    let report = engine.smart_group_report(group).await.unwrap();
    assert_eq!(member_a(&report), (false, 1));
    assert_eq!(report.site_records, 1);

    // A request still waiting on its first write was offered by the client,
    // so the reset counts too.
    let mut pending = engine.observe_smart_stream(
        AnyStream::new(ResetOnReadStream {
            write_pending: true,
        }),
        "Adaptive",
        "A",
        "pending.example",
        "TCP",
        TcpRetransmissionTelemetry::unavailable_for_test(),
    );
    let write = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::pin::Pin::new(&mut pending).poll_write(cx, b"request"))
    })
    .await;
    assert!(write.is_pending());
    assert!(pending.read(&mut byte).await.is_err());
    settle().await;
    let report = engine.smart_group_report(group).await.unwrap();
    assert_eq!(member_a(&report).1, 2);
    assert_eq!(report.site_records, 2);
}

#[tokio::test]
async fn smart_regular_probe_wave_is_sparse_for_large_groups() {
    let mut source = String::from("[Proxy]\n");
    let mut members = Vec::new();
    for index in 0..16 {
        let member = format!("P{index:02}");
        source.push_str(&format!("{member} = http, 127.0.0.1, {}\n", 8100 + index));
        members.push(member);
    }
    source.push_str("[Proxy Group]\nAdaptive = smart");
    for member in &members {
        source.push_str(", ");
        source.push_str(member);
    }
    source.push('\n');
    let engine = engine_from_profile(&source);
    let group = engine.table().find_group("Adaptive").unwrap();

    let now = Instant::now();
    {
        let mut state = engine.state.write().await;
        for (index, member) in members.iter().enumerate() {
            let health = state
                .health
                .entry(health_key("Adaptive", member))
                .or_default();
            health.checked_at = Some(now - Duration::from_secs((index + 1) as u64));
        }
        for (member, score) in [("P00", 100.0), ("P01", 50.0)] {
            let health = state
                .health
                .get_mut(&health_key("Adaptive", member))
                .unwrap();
            health.use_score = score;
            health.use_score_updated_at = Some(now);
        }
    }

    let probed = engine.smart_probe_members(group).await;
    assert_eq!(probed.len(), 12);
    assert!(probed.iter().all(|member| members.contains(member)));
    assert!(probed.iter().any(|member| member == "P00"));
    assert!(probed.iter().any(|member| member == "P01"));
    for least_recently_tested in ["P15", "P14", "P13", "P12", "P11", "P10"] {
        assert!(
            probed.iter().any(|member| member == least_recently_tested),
            "missing least-recently-tested member {least_recently_tested}: {probed:?}"
        );
    }
}

#[test]
fn smart_interval_is_fixed_to_five_minutes() {
    let engine = engine_from_profile(
        "[Proxy]\nA = http, 127.0.0.1, 8001\n[Proxy Group]\nAdaptive = smart, A, interval=17\n",
    );
    let group = engine.table().find_group("Adaptive").unwrap();
    assert_eq!(group.interval, crate::runtime::policy::SMART_PROBE_INTERVAL);
}

#[tokio::test]
async fn smart_tcp_falls_back_and_reports_real_traffic() {
    let target = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut payload = [0u8; 4];
        stream.read_exact(&mut payload).await.unwrap();
        stream.write_all(&payload).await.unwrap();
    });
    let (proxy_port, proxy_task) = start_http_connect_proxy().await;
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Bad = http, 127.0.0.1, 1
Good = http, 127.0.0.1, {proxy_port}
[Proxy Group]
Adaptive = smart, Bad, Good, timeout=1
"#
    ));
    suppress_background_probe(&engine, "Adaptive").await;

    let mut stream = engine
        .dial("Adaptive", "127.0.0.1", target_port)
        .await
        .unwrap();
    let route = stream.outbound_route().unwrap();
    assert_eq!(route.node(), "Good");
    assert_eq!(route.policy_chain(), ["Adaptive", "Good"]);
    stream.write_all(b"ping").await.unwrap();
    let mut response = [0u8; 4];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"ping");
    tokio::task::yield_now().await;

    let group = engine.table().find_group("Adaptive").unwrap();
    let report = engine.smart_group_report(group).await.unwrap();
    assert_eq!(report.last_selected.as_deref(), Some("Good"));
    assert_eq!(report.site_records, 1);
    let good = report
        .members
        .iter()
        .find(|member| member.member == "Good")
        .unwrap();
    assert!(good.first_data_delay_ms.is_some());
    assert!(good.handshake_ms.is_some());

    drop(stream);
    target_task.abort();
    proxy_task.abort();
}

#[tokio::test]
async fn smart_tcp_fails_over_from_an_unreachable_ipv6_only_member() {
    let target = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    // A literal IPv6 server with IPv6 disabled, a refused IPv6 loopback, and a
    // name restricted to IPv6 all fail at once and must hand over to `Good`.
    for (general, bad) in [
        ("ipv6 = false", "::1, 1"),
        ("ipv6 = true", "::1, 1"),
        ("ipv6 = true", "localhost, 1, ip-version=v6-only"),
    ] {
        let (proxy_port, proxy_task) = start_http_connect_proxy().await;
        let engine = engine_from_profile(&format!(
            r#"
[General]
{general}
[Proxy]
Bad = http, {bad}
Good = http, 127.0.0.1, {proxy_port}
[Proxy Group]
Adaptive = smart, Bad, Good, timeout=1
"#
        ));
        suppress_background_probe(&engine, "Adaptive").await;
        let stream = engine
            .dial("Adaptive", "127.0.0.1", target_port)
            .await
            .unwrap_or_else(|error| panic!("{general}, {bad}: {error:#}"));
        assert_eq!(
            stream.outbound_route().unwrap().node(),
            "Good",
            "{general}, {bad}"
        );
        let group = engine.table().find_group("Adaptive").unwrap();
        assert_eq!(
            engine.smart_dial_order(group, "127.0.0.1", "TCP").await,
            ["Good", "Bad"],
            "{general}, {bad}"
        );
        drop(stream);
        proxy_task.abort();
    }
}

#[tokio::test]
async fn smart_http_forward_falls_back_and_observes_response() {
    let (proxy_port, proxy_task) = start_http_forward_proxy().await;
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Bad = http, 127.0.0.1, 1
Good = http, 127.0.0.1, {proxy_port}
[Proxy Group]
Adaptive = smart, Bad, Good, timeout=1
"#
    ));
    suppress_background_probe(&engine, "Adaptive").await;

    let mut dial = engine
        .dial_http("Adaptive", "origin.test", 80)
        .await
        .unwrap();
    assert!(dial.forward.is_some());
    dial.stream
        .write_all(b"GET http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\n\r\n")
        .await
        .unwrap();
    read_http_response_headers(&mut dial.stream).await.unwrap();
    tokio::task::yield_now().await;

    let group = engine.table().find_group("Adaptive").unwrap();
    let report = engine.smart_group_report(group).await.unwrap();
    assert_eq!(report.last_selected.as_deref(), Some("Good"));
    assert_eq!(report.site_records, 1);

    proxy_task.abort();
}

#[test]
fn probe_accepts_any_http_status_like_surge() {
    assert!(validate_http_status_line("HTTP/1.1 204 No Content\r\n").is_ok());
    assert!(validate_http_status_line("HTTP/1.0 302 Found\r\n").is_ok());
    // Surge counts HTTP errors as a successful probe (response data received).
    assert!(validate_http_status_line("HTTP/1.1 503 Unavailable\r\n").is_ok());
    assert!(validate_http_status_line("HTTP/1.1 404 Not Found\r\n").is_ok());
    assert!(validate_http_status_line("not http\r\n").is_err());
    assert!(validate_http_status_line("HTTP/1.1 nope\r\n").is_err());
}

#[test]
fn proxy_probe_uses_absolute_form_and_configured_headers() {
    let forward = HttpForwardMetadata {
        username: Some("alice".into()),
        password: Some("secret".into()),
        headers: proxy_headers::parse_and_expand(Some(
            "Host: camouflage.example;X-Padding:<random-string(8)>",
        ))
        .unwrap(),
        proxy_target: None,
    };
    let request = build_probe_request(
        "http://origin.example/generate_204",
        "origin.example",
        Some(&forward),
    );

    assert!(request.starts_with("HEAD http://origin.example/generate_204 HTTP/1.1\r\n"));
    assert!(request.contains("Host: camouflage.example\r\n"));
    assert!(request.contains("Connection: keep-alive\r\n"));
    assert!(request.contains("Accept: */*\r\n"));
    assert!(request.contains("Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n"));
    assert_eq!(
        request
            .lines()
            .find_map(|line| line.strip_prefix("X-Padding: "))
            .unwrap()
            .len(),
        8
    );
}

#[test]
fn probe_request_matches_surge_head_headers() {
    let request = build_probe_request("/generate_204", "www.gstatic.com", None);
    assert!(request.starts_with("HEAD /generate_204 HTTP/1.1\r\n"));
    assert!(request.contains("Host: www.gstatic.com\r\n"));
    assert!(request.contains("Accept: */*\r\n"));
    // Surge CFString: `Connection: keep-alive\r\n` (not close).
    assert!(request.contains("Connection: keep-alive\r\n"));
    assert!(!request.contains("Connection: close"));
}

#[test]
fn probe_reuses_http11_unless_connection_close() {
    assert!(response_allows_connection_reuse(
        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"
    ));
    assert!(response_allows_connection_reuse(
        "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n"
    ));
    assert!(!response_allows_connection_reuse(
        "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
    ));
    // HTTP/1.0 defaults to close unless keep-alive is explicit.
    assert!(!response_allows_connection_reuse(
        "HTTP/1.0 204 No Content\r\nContent-Length: 0\r\n\r\n"
    ));
    assert!(response_allows_connection_reuse(
        "HTTP/1.0 204 No Content\r\nConnection: keep-alive\r\n\r\n"
    ));
}

#[tokio::test]
async fn probe_scores_second_head_on_keep_alive_reuse() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut heads = 0u8;
        let mut pending = Vec::new();
        let mut buf = vec![0u8; 4096];
        while heads < 2 {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "client closed before second HEAD");
            pending.extend_from_slice(&buf[..n]);
            while let Some(end) = pending.windows(4).position(|window| window == b"\r\n\r\n") {
                let _request: Vec<u8> = pending.drain(..=end + 3).collect();
                heads += 1;
                stream
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await
                        .unwrap();
                if heads >= 2 {
                    break;
                }
            }
        }
        assert_eq!(heads, 2);
    });

    let engine = engine_from_profile(&format!(
        r#"
[General]
proxy-test-url = http://127.0.0.1:{port}/probe
test-timeout = 2
[Proxy Group]
G = url-test, DIRECT
"#
    ));
    let results = engine.test_group("G", Some("DIRECT"), None).await.unwrap();
    assert_eq!(results.len(), 1);
    assert!(results[0].ok, "{:?}", results[0].error);
    assert!(results[0].latency_ms.is_some());
    server.await.unwrap();
}

#[tokio::test]
async fn udp_probe_round_trip_is_reported_without_changing_tcp_health() {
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
    let http_server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let http_port = http_server.local_addr().unwrap().port();
    let http_task = tokio::spawn(async move {
        let (mut stream, _) = http_server.accept().await.unwrap();
        let mut request = [0_u8; 1024];
        let _ = stream.read(&mut request).await.unwrap();
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });

    let engine = engine_from_profile(&format!(
        "[General]\nproxy-test-url=http://127.0.0.1:{http_port}/probe\ntest-timeout=2\n[Proxy Group]\nG=url-test,DIRECT\n"
    ));
    let group = engine.table().find_group("G").unwrap();
    let target = crate::runtime::general::UdpProbeTarget {
        hostname: "probe.example.test".into(),
        server: Ipv4Addr::LOCALHOST,
    };
    let tcp = engine.probe_member(group, "DIRECT", None);
    let udp = probe_udp_policy_at_port(
        &engine,
        None,
        "DIRECT",
        &target,
        udp_port,
        Duration::from_secs(2),
        None,
    );
    let (tcp, udp) = tokio::join!(tcp, udp);
    assert!(tcp.is_ok(), "{tcp:?}");
    assert!(udp.is_ok(), "{udp:?}");

    let failed_udp = tokio::time::timeout(
        Duration::from_millis(20),
        probe_udp_policy_at_port(
            &engine,
            None,
            "DIRECT",
            &target,
            0,
            Duration::from_millis(20),
            None,
        ),
    )
    .await;
    // Windows rejects port 0 at send time; other platforms wait for the reply.
    assert!(!matches!(failed_udp, Ok(Ok(_))), "{failed_udp:?}");
    let health = engine.state.read().await;
    let direct = health.health.get(&health_key("G", "DIRECT")).unwrap();
    assert!(direct.alive);
    assert_eq!(direct.fail_streak, 0);
    assert!(direct.rtt_ms.is_some());

    udp_task.await.unwrap();
    http_task.await.unwrap();
}

#[tokio::test]
async fn named_udp_policy_test_uses_selected_leaf_and_configured_target() {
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
    let engine = engine_from_profile(
        "[General]\nproxy-test-udp=probe.example.test@127.0.0.1\ntest-timeout=2\n[Proxy Group]\nG=select,DIRECT\n",
    );

    let (underlying, result) = engine
        .test_policy_udp_at_port("G", None, udp_port)
        .await
        .unwrap();
    assert_eq!(underlying, "DIRECT");
    assert!(result.ok, "{:?}", result.error);
    assert!(result.latency_ms.is_some());
    udp_task.await.unwrap();

    let missing_target = engine_from_profile("[Proxy Group]\nG=select,DIRECT\n")
        .test_policy_udp_at_port("G", None, udp_port)
        .await;
    assert!(missing_target.is_err());
    let unknown = engine
        .test_policy_udp_at_port("missing", None, udp_port)
        .await;
    assert!(unknown.is_err());
}

#[tokio::test]
async fn nat_type_test_uses_policy_udp_and_keeps_unsupported_classification_unknown() {
    let server = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = server.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let mut buffer = [0u8; 512];
        let (length, peer) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..2], &1u16.to_be_bytes());
        assert_eq!(&buffer[4..8], &[0x21, 0x12, 0xa4, 0x42]);
        assert_eq!(length, 20);
        let mut response = Vec::from(0x0101u16.to_be_bytes());
        response.extend_from_slice(&12u16.to_be_bytes());
        response.extend_from_slice(&buffer[4..20]);
        response.extend_from_slice(&0x0020u16.to_be_bytes());
        response.extend_from_slice(&8u16.to_be_bytes());
        response.extend_from_slice(&[0, 1]);
        response.extend_from_slice(&(peer.port() ^ 0x2112).to_be_bytes());
        let IpAddr::V4(ip) = peer.ip() else {
            panic!("expected IPv4 peer");
        };
        for (byte, key) in ip.octets().into_iter().zip([0x21, 0x12, 0xa4, 0x42]) {
            response.push(byte ^ key);
        }
        server.send_to(&response, peer).await.unwrap();
    });
    let engine = engine_from_profile("[General]\ntest-timeout=2\n[Proxy Group]\nG=select,DIRECT\n");
    let (underlying, result) = engine
        .test_policy_nat_type("G", "127.0.0.1", port, None)
        .await
        .unwrap();
    assert_eq!(underlying, "DIRECT");
    assert_eq!(
        result.mapped_address.unwrap().ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    assert!(result.error.is_none(), "{:?}", result.error);
    assert!(!result.rfc5780_supported);
    assert!(result.mapping_behavior.is_none());
    assert!(result.filtering_behavior.is_none());
    task.await.unwrap();
}

#[tokio::test]
async fn nat_type_test_reports_a_rejected_http_upgrade_promptly() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:19471").await.unwrap();
    let server = tokio::spawn(async move {
        let mut requests = 0usize;
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return requests;
            };
            requests += 1;
            let mut request = Vec::new();
            let mut buffer = [0u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                match stream.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(count) => request.extend_from_slice(&buffer[..count]),
                }
            }
            assert!(request.starts_with(b"GET /up HTTP/1.1\r\n"));
            let _ = stream
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    });
    let engine = engine_from_profile(
        "[General]\ntest-timeout=5\n[Proxy]\nV = vless, 127.0.0.1, 19471, username=00000000-0000-4000-8000-000000000001, ws=true, ws-path=/up, ws-http-upgrade=true, encryption=none\n[Proxy Group]\nG=select,V\n",
    );
    let started = Instant::now();
    let (leaf, result) = engine
        .test_policy_nat_type("G", "192.0.2.10", 19472, None)
        .await
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(leaf, "V");
    assert!(
        elapsed < Duration::from_secs(4),
        "rejected HTTPUpgrade must fail fast, took {elapsed:?}"
    );
    let error = result
        .error
        .expect("rejected HTTPUpgrade must report an error");
    assert!(error.contains("403"), "{error}");
    assert!(result.mapped_address.is_none());
    server.abort();
}

#[tokio::test]
async fn nat_type_test_classifies_rfc5780_responses_before_mapping_probes() {
    fn response(
        request: &[u8],
        mapped: SocketAddr,
        origin: SocketAddr,
        other: SocketAddr,
    ) -> Vec<u8> {
        fn address(address: SocketAddr) -> [u8; 8] {
            let IpAddr::V4(ip) = address.ip() else {
                panic!("expected IPv4 address");
            };
            let mut value = [0u8; 8];
            value[1] = 1;
            value[2..4].copy_from_slice(&address.port().to_be_bytes());
            value[4..8].copy_from_slice(&ip.octets());
            value
        }
        let mut reply = Vec::from(0x0101u16.to_be_bytes());
        reply.extend_from_slice(&36u16.to_be_bytes());
        reply.extend_from_slice(&request[4..20]);
        for (kind, value) in [
            (0x0001u16, address(mapped)),
            (0x802bu16, address(origin)),
            (0x802cu16, address(other)),
        ] {
            reply.extend_from_slice(&kind.to_be_bytes());
            reply.extend_from_slice(&8u16.to_be_bytes());
            reply.extend_from_slice(&value);
        }
        reply
    }

    let primary = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let alternate = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let primary_address = primary.local_addr().unwrap();
    let alternate_address = alternate.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buffer = [0u8; 512];
        for expected_change in [0u32, 6, 0] {
            let (length, peer) = primary.recv_from(&mut buffer).await.unwrap();
            assert_eq!(length, if expected_change == 0 { 20 } else { 28 });
            if expected_change != 0 {
                assert_eq!(
                    u32::from_be_bytes(buffer[24..28].try_into().unwrap()),
                    expected_change
                );
            }
            let source = if expected_change == 6 {
                &alternate
            } else {
                &primary
            };
            let origin = if expected_change == 6 {
                alternate_address
            } else {
                primary_address
            };
            source
                .send_to(&response(&buffer, peer, origin, alternate_address), peer)
                .await
                .unwrap();
        }
    });
    let engine = engine_from_profile("[General]\ntest-timeout=2\n[Proxy Group]\nG=select,DIRECT\n");
    let (underlying, result) = engine
        .test_policy_nat_type("G", "127.0.0.1", primary_address.port(), None)
        .await
        .unwrap();
    assert_eq!(underlying, "DIRECT");
    assert!(result.error.is_none(), "{:?}", result.error);
    assert!(result.rfc5780_supported);
    assert_eq!(result.mapping_behavior, Some("endpoint-independent"));
    assert_eq!(result.filtering_behavior, Some("endpoint-independent"));
    task.await.unwrap();
}

#[tokio::test]
async fn external_ip_test_reads_bounded_response_through_named_policy() {
    async fn serve_body(body: String) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let url = format!("http://{}/ip", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let length = stream.read(&mut request).await.unwrap();
            assert!(request[..length].starts_with(b"GET /ip HTTP/1.1"));
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        });
        (url, task)
    }

    let engine = engine_from_profile("[General]\ntest-timeout=2\n[Proxy Group]\nG=select,DIRECT\n");
    let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig::default());
    let (url, task) = serve_body("203.0.113.42\n".into()).await;
    let result = engine
        .test_policy_external_ip("G", &url, Arc::clone(&resolver))
        .await
        .unwrap();
    assert_eq!(result.ip.unwrap().to_string(), "203.0.113.42");
    assert!(result.error.is_none());
    task.await.unwrap();

    let (url, task) = serve_body("not an IP".into()).await;
    let invalid = engine
        .test_policy_external_ip("G", &url, Arc::clone(&resolver))
        .await
        .unwrap();
    assert!(invalid.ip.is_none());
    assert!(invalid.error.unwrap().contains("not an IP address"));
    task.await.unwrap();

    let (url, task) = serve_body("x".repeat(65)).await;
    let oversized = engine
        .test_policy_external_ip("G", &url, resolver)
        .await
        .unwrap();
    assert!(oversized.ip.is_none());
    assert!(oversized.error.unwrap().contains("exceeds 64 bytes"));
    task.await.unwrap();
}

#[tokio::test]
async fn external_ip_test_uses_http_forward_proxy() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0_u8; 1024];
        let length = stream.read(&mut request).await.unwrap();
        assert!(request[..length].starts_with(b"GET http://origin.example.test/ip HTTP/1.1"));
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n198.51.100.9",
            )
            .await
            .unwrap();
    });
    let engine = engine_from_profile(&format!(
        "[General]\ntest-timeout=2\n[Proxy]\nForward=http,127.0.0.1,{port}\n"
    ));
    let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig::default());
    let result = engine
        .test_policy_external_ip("Forward", "http://origin.example.test/ip", resolver)
        .await
        .unwrap();
    assert_eq!(result.ip.unwrap().to_string(), "198.51.100.9");
    task.await.unwrap();
}

#[tokio::test]
async fn udp_probe_snapshot_is_stored_separately_from_tcp_snapshot() {
    let engine = engine_from_profile("[Proxy]\nLeaf=direct\n[Proxy Group]\nG=url-test,Leaf\n");
    let group = engine.table().find_group("G").unwrap();
    engine
        .record_probe_snapshot(
            group,
            "Leaf",
            GroupProbeSnapshot {
                ok: true,
                latency_ms: Some(31),
                checked_at_unix_ms: 100,
            },
        )
        .await;
    engine
        .record_udp_probe_snapshot(
            group,
            "Leaf",
            GroupUdpProbeSnapshot {
                ok: false,
                latency_ms: Some(900),
                checked_at_unix_ms: 101,
            },
        )
        .await;

    assert_eq!(
        engine
            .group_probe_snapshots(group)
            .await
            .get("Leaf")
            .and_then(|snapshot| snapshot.latency_ms),
        Some(31)
    );
    assert_eq!(
        engine.group_udp_probe_snapshots(group).await.get("Leaf"),
        Some(&GroupUdpProbeSnapshot {
            ok: false,
            latency_ms: Some(900),
            checked_at_unix_ms: 101,
        })
    );
}

#[test]
fn per_policy_probe_settings_override_group_and_general_defaults() {
    let engine = engine_from_profile(
        r#"
[General]
proxy-test-url = http://general.example.test/204
test-timeout = 2
[Proxy]
Leaf = http, 127.0.0.1, 8080, test-url=http://leaf.example.test/204, test-timeout=45
[Proxy Group]
G = url-test, Leaf, url=http://group.example.test/204, timeout=5
"#,
    );
    let leaf = engine.table().find_leaf("Leaf").unwrap();
    assert_eq!(
        probe_test_url(leaf, &engine.table().proxy_test_url),
        "http://leaf.example.test/204"
    );
    assert_eq!(
        probe_timeout(leaf, engine.table().test_timeout),
        Duration::from_secs(45)
    );
}

#[test]
fn https_probe_defaults_and_policy_overrides_share_url_selection() {
    for key in ["proxy-test-url", "internet-test-url"] {
        let engine = engine_from_profile(&format!(
            "[General]\n{key}=https://general.example.test/204\n\
             [Proxy]\nDefault=http,127.0.0.1,8080\n\
             Explicit=http,127.0.0.1,8080,test-url=https://leaf.example.test:8443/204\n\
             [Proxy Group]\nG=url-test,Default,Explicit,url=https://ignored.example.test/204\n"
        ));
        for (name, expected) in [
            ("Default", "https://general.example.test/204"),
            ("Explicit", "https://leaf.example.test:8443/204"),
        ] {
            let leaf = engine.table().find_leaf(name).unwrap();
            assert_eq!(
                probe_test_url(leaf, &engine.table().proxy_test_url),
                expected
            );
        }
    }
}

#[test]
fn legacy_group_probe_url_is_ignored() {
    let engine = engine_from_profile(
        r#"
[General]
proxy-test-url = http://general.example.test/204
test-timeout = 2
[Proxy]
Leaf = http, 127.0.0.1, 8080
[Proxy Group]
G = url-test, Leaf, url=http://group.example.test/204, timeout=5
"#,
    );
    let leaf = engine.table().find_leaf("Leaf").unwrap();
    assert_eq!(
        probe_test_url(leaf, &engine.table().proxy_test_url),
        "http://general.example.test/204"
    );
    assert_eq!(
        probe_timeout(leaf, engine.table().test_timeout),
        Duration::from_secs(2)
    );
}

#[test]
fn probe_timeout_priority_is_leaf_then_global() {
    let engine = engine_from_profile(
        r#"
[General]
test-timeout = 2
[Proxy]
Leaf = http, 127.0.0.1, 8080
LeafExplicit = http, 127.0.0.1, 8080, test-timeout=9
[Proxy Group]
NoTimeout = url-test, Leaf
WithTimeout = url-test, Leaf, LeafExplicit, timeout=7
"#,
    );
    let global = engine.table().test_timeout;
    assert_eq!(global, Duration::from_secs(2));

    let with_timeout = engine.table().find_group("WithTimeout").unwrap();
    let leaf = engine.table().find_leaf("Leaf").unwrap();
    let leaf_explicit = engine.table().find_leaf("LeafExplicit").unwrap();

    // Group timeout= filters candidates and does not change a probe's budget.
    assert_eq!(probe_timeout(leaf, global), Duration::from_secs(2));
    // Leaf test-timeout beats group and global.
    assert_eq!(probe_timeout(leaf_explicit, global), Duration::from_secs(9));
    assert_eq!(with_timeout.timeout, Some(Duration::from_secs(7)));
}

#[test]
fn quic_dials_use_explicit_policy_timeout_then_general_timeout() {
    let engine = engine_from_profile(
        "[General]\ntest-timeout=12\n[Proxy]\n\
         Default = hysteria2, proxy.example.test, 443, password=mock-pass\n\
         Override = hysteria2, proxy.example.test, 443, password=mock-pass, test-timeout=4\n\
         Stream = http, proxy.example.test, 443, test-timeout=30\n",
    );
    let options = |name| {
        engine.leaf_quic_dial_options(
            engine.find_leaf(name).unwrap(),
            outbound::DialOptions::default(),
        )
    };
    assert_eq!(
        options("Default").quic_handshake_timeout,
        Some(Duration::from_secs(12))
    );
    assert_eq!(options("Default").timeout, Duration::from_secs(12));
    assert_eq!(
        options("Override").quic_handshake_timeout,
        Some(Duration::from_secs(4))
    );
    assert_eq!(options("Stream").quic_handshake_timeout, None);
}

#[tokio::test]
async fn group_timeout_filters_automatic_group_candidates_by_probe_score() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Fast = http, 127.0.0.1, 8001
Slow = http, 127.0.0.1, 8002
[Proxy Group]
Auto = url-test, Slow, Fast, timeout=1
Fallback = fallback, Slow, Fast, timeout=1
Balance = load-balance, Slow, Fast, timeout=1
"#,
    );
    for group in ["Auto", "Fallback", "Balance"] {
        engine.mark_alive(group, "Slow", Some(1_000)).await;
        engine.mark_alive(group, "Fast", Some(999)).await;
    }

    let auto = engine.table().find_group("Auto").unwrap();
    assert_eq!(
        engine
            .url_test_dial_order(auto)
            .await
            .first()
            .map(String::as_str),
        Some("Fast")
    );
    assert_eq!(
        engine
            .fallback_decision(engine.table().find_group("Fallback").unwrap())
            .await
            .order
            .first()
            .map(String::as_str),
        Some("Fast")
    );
    assert_eq!(
        engine
            .alive_members(engine.table().find_group("Balance").unwrap())
            .await,
        vec!["Fast"]
    );

    engine.mark_alive("Auto", "Fast", Some(1_000)).await;
    assert_eq!(
        engine
            .url_test_dial_order(auto)
            .await
            .first()
            .map(String::as_str),
        Some("Slow"),
        "when no tested member qualifies, configured order remains the fallback"
    );
}

#[tokio::test]
async fn network_change_invalidates_automatic_state_but_keeps_manual_selection() {
    let engine = engine_from_profile(
        "[Proxy Group]\nChosen = select, DIRECT, REJECT\nAuto = url-test, DIRECT, REJECT\n",
    );
    engine.select_member("Chosen", "REJECT").await.unwrap();
    engine.select_member("Auto", "REJECT").await.unwrap();
    engine.mark_alive("Auto", "DIRECT", Some(20)).await;
    let chosen = engine.table().find_group("Chosen").unwrap();
    engine.mark_alive("Chosen", "DIRECT", Some(23)).await;
    engine
        .record_probe_snapshot(
            chosen,
            "DIRECT",
            GroupProbeSnapshot {
                ok: true,
                latency_ms: Some(23),
                checked_at_unix_ms: unix_time_ms(),
            },
        )
        .await;
    assert!(
        engine
            .group_probe_snapshots(chosen)
            .await
            .contains_key("DIRECT")
    );
    engine
        .state
        .write()
        .await
        .last_eval
        .insert("Auto".into(), Instant::now());
    let generation = engine.policy_generation("Auto").unwrap();

    engine.invalidate_network_state().await;

    assert!(engine.group_probe_snapshots(chosen).await.is_empty());
    let state = engine.state.read().await;
    assert!(!state.health.contains_key(&health_key("Chosen", "DIRECT")));
    assert!(!state.health.contains_key(&health_key("Auto", "DIRECT")));
    assert!(!state.last_eval.contains_key("Auto"));
    assert_eq!(
        state.selected.get("Chosen").map(String::as_str),
        Some("REJECT")
    );
    assert_eq!(
        state.selected.get("Auto").map(String::as_str),
        Some("REJECT")
    );
    assert_ne!(engine.policy_generation("Auto").unwrap(), generation);
}

#[tokio::test]
async fn system_wake_keeps_manual_overrides_and_retires_only_old_transport_prefix() {
    let engine = engine_from_profile(
        "[Proxy Group]\nChosen = select, DIRECT, REJECT\nAuto = url-test, DIRECT, REJECT\n",
    );
    engine.select_member("Chosen", "REJECT").await.unwrap();
    engine.select_member("Auto", "REJECT").await.unwrap();
    engine.mark_alive("Auto", "DIRECT", Some(20)).await;
    let scope = engine.reusable_transport_scope("DIRECT", None);
    let epoch = crate::runtime::network::transport_wake_epoch();
    assert!(scope.starts_with(&format!("{:p}:wake={epoch}:", Arc::as_ptr(&engine))));
    engine.clear_retired_wake_transports(epoch.wrapping_sub(1));
    engine.invalidate_after_system_wake().await;
    assert_eq!(engine.reusable_transport_scope("DIRECT", None), scope);
    let state = engine.state.read().await;
    assert_eq!(
        state.selected.get("Chosen").map(String::as_str),
        Some("REJECT")
    );
    assert_eq!(
        state.selected.get("Auto").map(String::as_str),
        Some("REJECT")
    );
    assert!(state.health.is_empty());
}

#[tokio::test]
async fn group_probe_honors_underlying_proxy() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mock_proxy = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0u8; 1024];
        let _ = stream.read(&mut request).await.unwrap();
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    });
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Leaf = http, 127.0.0.1, {port}, underlying-proxy=REJECT, test-url=http://probe.example.test/204
[Proxy Group]
G = url-test, Leaf, timeout=1
"#
    ));

    let results = engine.test_group("G", Some("Leaf"), None).await.unwrap();
    mock_proxy.abort();
    assert_eq!(results.len(), 1);
    assert!(!results[0].ok);
    let error = results[0].error.as_deref().unwrap();
    assert!(error.contains("underlying-proxy"));
    assert!(error.contains("rejected by policy"));
    assert_eq!(engine.metrics.latency_snapshot().group_probe.count, 1);
}

#[tokio::test]
async fn direct_group_probe_does_not_fall_back_after_configured_dns_failure() {
    let trap = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let trap_port = trap.local_addr().unwrap().port();
    let engine = engine_from_profile(&format!(
        r#"
[General]
proxy-test-url = http://unresolved.example.test:{trap_port}/probe
test-timeout = 0.2
[Proxy Group]
G = url-test, DIRECT
"#
    ));
    let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    });

    let results = engine
        .test_group("G", Some("DIRECT"), Some(resolver))
        .await
        .unwrap();

    assert_eq!(results.len(), 1);
    assert!(!results[0].ok);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), trap.accept())
            .await
            .is_err(),
        "DIRECT probe fell back to the system resolver"
    );
}

#[tokio::test]
async fn proxy_group_probe_keeps_target_hostname_for_remote_resolution() {
    let proxy = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    // Surge-style probe issues two HEADs on keep-alive; answer both.
    let proxy_task = tokio::spawn(async move {
        let (mut stream, _) = proxy.accept().await.unwrap();
        let mut pending = Vec::new();
        let mut heads = 0u8;
        let mut buf = [0u8; 256];
        while heads < 2 {
            let length = stream.read(&mut buf).await.unwrap();
            assert!(length > 0, "probe closed before request headers");
            pending.extend_from_slice(&buf[..length]);
            while let Some(end) = pending.windows(4).position(|window| window == b"\r\n\r\n") {
                let request: Vec<u8> = pending.drain(..=end + 3).collect();
                heads += 1;
                if heads == 1 {
                    assert!(
                        request.starts_with(b"HEAD http://localhost:9/probe HTTP/1.1\r\n"),
                        "{}",
                        String::from_utf8_lossy(&request)
                    );
                }
                stream
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await
                        .unwrap();
                if heads >= 2 {
                    break;
                }
            }
        }
    });
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Leaf = http, 127.0.0.1, {proxy_port}, test-url=http://localhost:9/probe
[Proxy Group]
G = url-test, Leaf, timeout=1
"#
    ));
    let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    });

    let results = engine
        .test_group("G", Some("Leaf"), Some(resolver))
        .await
        .unwrap();

    assert_eq!(results.len(), 1);
    assert!(results[0].ok, "{:?}", results[0].error);
    proxy_task.await.unwrap();
}

#[tokio::test]
async fn quic_datagram_underlying_keeps_probe_resolver() {
    let trap = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let trap_port = trap.local_addr().unwrap().port();
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Outer = hysteria2, 127.0.0.1, 1, password=x, skip-cert-verify=true, underlying-proxy=Transport
[Proxy Group]
Transport = url-test, DIRECT, url=http://localhost:{trap_port}/probe, timeout=0.05, evaluate-before-use=true
"#
    ));
    let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    });

    let _ = tokio::time::timeout(
        Duration::from_millis(200),
        engine.dial_with_resolution(
            "Outer",
            "origin.test",
            443,
            ResolvedAddresses::Unresolved,
            Some(resolver),
            None,
        ),
    )
    .await;

    assert!(
        tokio::time::timeout(Duration::from_millis(100), trap.accept())
            .await
            .is_err(),
        "QUIC underlying group probe fell back to the system localhost mapping"
    );
}

#[tokio::test]
async fn timed_out_group_probe_is_included_in_latency_histogram() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let stalled_proxy = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0_u8; 1024];
        let _ = stream.read(&mut request).await.unwrap();
        std::future::pending::<()>().await;
    });
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Leaf = http, 127.0.0.1, {port}, test-url=http://probe.example.test/204, test-timeout=0.05
[Proxy Group]
G = url-test, Leaf
Other = fallback, Leaf
"#
    ));

    engine.mark_alive("G", "Leaf", Some(10)).await;
    engine.mark_alive("Other", "Leaf", Some(10)).await;
    let results = engine.test_group("G", Some("Leaf"), None).await.unwrap();
    stalled_proxy.abort();
    assert_eq!(results.len(), 1);
    assert!(!results[0].ok);
    assert!(
        results[0]
            .error
            .as_deref()
            .unwrap()
            .contains("probe timeout")
    );
    let latency = engine.metrics.latency_snapshot();
    assert_eq!(latency.group_probe.count, 1);
    assert_eq!(latency.group_probe.buckets.last().copied(), Some(1));
    assert_eq!(latency.outbound_connect.count, 1);
    let state = engine.state.read().await;
    for owner in ["G", "Other"] {
        let health = &state.health[&health_key(owner, "Leaf")];
        assert!(!health.alive, "timeout retained healthy state in {owner}");
        assert!(health.checked_at.is_some());
        assert_eq!(health.fail_streak, 1);
        assert!(!health.last_probe.as_ref().unwrap().ok);
    }
}

#[tokio::test]
async fn five_http_proxy_layers_reach_the_target() {
    let target = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut payload = [0u8; 12];
        stream.read_exact(&mut payload).await.unwrap();
        stream.write_all(&payload).await.unwrap();
    });
    let (bottom_port, bottom_traffic, bottom_task) = start_counted_http_connect_proxy().await;
    let (fourth_port, fourth_task) = start_http_connect_proxy().await;
    let (third_port, third_task) = start_http_connect_proxy().await;
    let (second_port, second_task) = start_http_connect_proxy().await;
    let (top_port, top_task) = start_http_connect_proxy().await;
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Bottom = http, 127.0.0.1, {bottom_port}
Fourth = http, 127.0.0.1, {fourth_port}, underlying-proxy=Bottom
Third = http, 127.0.0.1, {third_port}, underlying-proxy=Fourth
Second = http, 127.0.0.1, {second_port}, underlying-proxy=Third
Top = http, 127.0.0.1, {top_port}, underlying-proxy=Second
"#
    ));

    let mut stream = engine.dial("Top", "127.0.0.1", target_port).await.unwrap();
    stream.write_all(b"nested-chain").await.unwrap();
    let mut echoed = [0u8; 12];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"nested-chain");

    #[cfg(target_os = "macos")]
    {
        let traffic = engine.metrics.interface_traffic_snapshot();
        assert_eq!(traffic.interfaces.len(), 1);
        assert_eq!(traffic.interfaces[0].0, "lo0");
        let physical = bottom_traffic.snapshot();
        assert!(
            physical.received_bytes > 12,
            "proxy framing must count below decoding"
        );
        assert_eq!(traffic.interfaces[0].1.sent_bytes, physical.received_bytes);
        assert_eq!(traffic.interfaces[0].1.received_bytes, physical.sent_bytes);
        assert_eq!(
            traffic.unattributed,
            spike_transport::PhysicalTrafficSnapshot::default()
        );
    }
    #[cfg(not(target_os = "macos"))]
    let _ = bottom_traffic;

    drop(stream);
    for task in [
        target_task,
        bottom_task,
        fourth_task,
        third_task,
        second_task,
        top_task,
    ] {
        task.abort();
        let _ = task.await;
    }
}

#[tokio::test]
async fn group_underlying_proxy_reaches_the_target() {
    let target = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut payload = [0_u8; 11];
        stream.read_exact(&mut payload).await.unwrap();
        stream.write_all(&payload).await.unwrap();
    });
    let (leaf_port, leaf_task) = start_http_connect_proxy().await;
    let (entry_port, entry_task) = start_http_connect_proxy().await;
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Leaf = http, 127.0.0.1, {leaf_port}
Entry = http, 127.0.0.1, {entry_port}
[Proxy Group]
G = select, Leaf, underlying-proxy=Entry
"#
    ));

    let mut stream = engine.dial("G", "127.0.0.1", target_port).await.unwrap();
    stream.write_all(b"group-chain").await.unwrap();
    let mut echoed = [0_u8; 11];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"group-chain");
    assert_eq!(
        stream
            .outbound_route()
            .map(|route| route.policy_chain().to_vec()),
        Some(vec!["G".into(), "Leaf (via Entry)".into(), "Entry".into()])
    );

    drop(stream);
    target_task.abort();
    leaf_task.abort();
    entry_task.abort();
}

#[test]
fn underlying_cycle_is_rejected_with_the_full_path() {
    let profile = parse_str(
        r#"
[Proxy]
A = http, 127.0.0.1, 1, underlying-proxy=B
B = http, 127.0.0.1, 2, underlying-proxy=A
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let error = PolicyTable::from_profile(&profile).unwrap_err();

    assert!(
        format!("{error:#}").contains("underlying-proxy cycle: A -> B -> A"),
        "unexpected error: {error:#}"
    );
}

#[tokio::test]
async fn tailscale_control_dial_uses_router_and_rejects_recursion() {
    let profile = parse_str(
        r#"
[Proxy]
Tailnet = tailscale, section-name=mock-tailnet
[Tailscale mock-tailnet]
auth-key = mock-secret
[Rule]
FINAL,Tailnet
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
    let router = Arc::new(Router::from_profile(&profile, PathBuf::from(".")));
    let geoip = crate::runtime::geoip::GeoDb::empty();
    engine.attach_runtime_router(crate::runtime::snapshot::policy_router(&router, &geoip));

    let Outbound::Tailscale(config) = &engine.table().find_leaf("Tailnet").unwrap().outbound else {
        panic!("expected Tailscale leaf");
    };
    let dial = engine
        .tailscale_control_dial("Tailnet", config, None)
        .unwrap();
    let error = match dial("127.0.0.1".into(), 443).await {
        Ok(_) => panic!("recursive control route unexpectedly dialed"),
        Err(error) => error,
    };
    assert!(
        format!("{error:#}").contains("policy chain cycle: Tailnet -> Tailnet"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn layer3_native_probe_selection_respects_explicit_https_and_ignores_global_https() {
    let engine = engine_from_profile(
        r#"
[General]
proxy-test-url = https://probe.example.test/
[Proxy]
Peer = wireguard, section-name=peer
Gateway = wireguard, section-name=gateway
Explicit = wireguard, section-name=peer, test-url=http://inside.example.test/
Secure = wireguard, section-name=peer, test-url=https://inside.example.test/
Tailnet = tailscale, section-name=mock-tailnet
SecureTailnet = tailscale, section-name=mock-tailnet, test-url=https://inside.example.test/
[Tailscale mock-tailnet]
auth-key = mock-secret
[WireGuard peer]
private-key = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
self-ip = 192.0.2.2
peer = (public-key = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips = 192.0.2.0/24, endpoint = 203.0.113.2:51820)
[WireGuard gateway]
private-key = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
self-ip = 198.51.100.2
dns-server = 198.51.100.1
peer = (public-key = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips = 0.0.0.0/0, endpoint = 203.0.113.3:51820)
"#,
    );
    assert!(uses_native_wireguard_probe(
        engine.table().find_leaf("Peer").unwrap()
    ));
    assert!(!uses_native_wireguard_probe(
        engine.table().find_leaf("Gateway").unwrap()
    ));
    assert!(!uses_native_wireguard_probe(
        engine.table().find_leaf("Explicit").unwrap()
    ));
    assert!(!uses_native_wireguard_probe(
        engine.table().find_leaf("Secure").unwrap()
    ));
    assert!(uses_native_tailscale_probe(
        engine.table().find_leaf("Tailnet").unwrap()
    ));
    assert!(!uses_native_tailscale_probe(
        engine.table().find_leaf("SecureTailnet").unwrap()
    ));
}

#[tokio::test]
async fn tailscale_control_dial_applies_resolved_ip_rules() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let profile = parse_str(
        r#"
[Proxy]
Tailnet = tailscale, section-name=mock-tailnet
[Tailscale mock-tailnet]
auth-key = mock-secret
[Rule]
IP-CIDR,127.0.0.1/32,DIRECT
FINAL,REJECT
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
    let router = Arc::new(Router::from_profile(&profile, PathBuf::from(".")));
    let geoip = crate::runtime::geoip::GeoDb::empty();
    engine.attach_runtime_router(crate::runtime::snapshot::policy_router(&router, &geoip));

    let accept = listener.accept();
    let Outbound::Tailscale(config) = &engine.table().find_leaf("Tailnet").unwrap().outbound else {
        panic!("expected Tailscale leaf");
    };
    let dial = engine
        .tailscale_control_dial("Tailnet", config, None)
        .unwrap();
    let (stream, accepted) = tokio::join!(dial("127.0.0.1".into(), port), accept);
    assert!(stream.is_ok());
    assert!(accepted.is_ok());
}

#[test]
fn tailscale_control_dial_returns_none_for_bound_interface_without_underlying() {
    let profile = parse_str(
        r#"
[Proxy]
Upstream = http, 192.0.2.10, 8080
Tailnet = tailscale, section-name=mock-tailnet, interface=eth0
TailnetVia = tailscale, section-name=mock-tailnet, interface=eth0, underlying-proxy=Upstream
[Tailscale mock-tailnet]
auth-key = mock-secret
[Rule]
FINAL,DIRECT
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
    let router = Arc::new(Router::from_profile(&profile, PathBuf::from(".")));
    let geoip = crate::runtime::geoip::GeoDb::empty();
    engine.attach_runtime_router(crate::runtime::snapshot::policy_router(&router, &geoip));

    let Outbound::Tailscale(bound_cfg) = &engine.table().find_leaf("Tailnet").unwrap().outbound
    else {
        panic!("expected Tailscale leaf");
    };
    assert!(bound_cfg.bound_interface);
    assert!(
        engine
            .tailscale_control_dial("Tailnet", bound_cfg, None)
            .is_none()
    );
    assert!(
        engine
            .tailscale_control_dial("TailnetVia", bound_cfg, Some("Upstream"))
            .is_some()
    );
}

#[test]
fn tailscale_routes_reach_the_router_only_with_auto_add_magic_dns_rule() {
    let profile = parse_str(
        r#"
[Proxy]
Routed = tailscale, section-name=mock-routed
Unrouted = tailscale, section-name=mock-unrouted
[Tailscale mock-routed]
auth-key = mock-secret
magic-dns-short-name = true
[Tailscale mock-unrouted]
auth-key = mock-secret
auto-add-magic-dns-rule = false
magic-dns-short-name = true
[Rule]
FINAL,DIRECT
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
    let router = Arc::new(Router::from_profile(&profile, PathBuf::from(".")));
    let geoip = crate::runtime::geoip::GeoDb::empty();
    engine.attach_runtime_router(crate::runtime::snapshot::policy_router(&router, &geoip));

    let config = |policy: &str| {
        let Outbound::Tailscale(config) = &engine.table().find_leaf(policy).unwrap().outbound
        else {
            panic!("expected Tailscale leaf");
        };
        config.clone()
    };
    assert!(
        engine
            .tailscale_route_sink("Routed", &config("Routed"))
            .is_some()
    );
    // Short names still resolve inside the session, but no routes are
    // published to the router.
    assert!(
        engine
            .tailscale_route_sink("Unrouted", &config("Unrouted"))
            .is_none()
    );
}

#[tokio::test]
async fn smart_backup_delay_ignores_avoided_members_unless_all_are_avoided() {
    let engine = engine_from_profile(
        r#"
[Proxy]
AvoidedFast = direct
ActiveSlow = direct
[Proxy Group]
Smart = smart, AvoidedFast, ActiveSlow
"#,
    );
    let group = engine.table().find_group("Smart").unwrap().clone();
    {
        let mut state = engine.state.write().await;
        let site_key = smart_site_key(&group.name, "example.test", "TCP");
        let now = Instant::now();
        state.insert_smart_site(
            site_key.clone(),
            SmartSiteRecord {
                member: "AvoidedFast".into(),
                delay_ms: Some(10),
                success: true,
                recorded_at: now,
            },
        );
        state.insert_smart_site(
            site_key,
            SmartSiteRecord {
                member: "ActiveSlow".into(),
                delay_ms: Some(200),
                success: true,
                recorded_at: now,
            },
        );
    }
    engine
        .update_policy_avoidance(
            crate::runtime::PolicyAvoidanceAction::Add,
            &["AvoidedFast".to_string()],
        )
        .await
        .unwrap();
    let delay_active = engine
        .smart_backup_delay(&group, "ActiveSlow", "example.test")
        .await;
    assert_eq!(delay_active, smart_backup_interval(Some(200.0), None));

    // When all members are avoided, AvoidedFast becomes eligible again.
    engine
        .update_policy_avoidance(
            crate::runtime::PolicyAvoidanceAction::Add,
            &["ActiveSlow".to_string()],
        )
        .await
        .unwrap();
    let delay_all_avoided = engine
        .smart_backup_delay(&group, "AvoidedFast", "example.test")
        .await;
    assert_eq!(delay_all_avoided, smart_backup_interval(Some(10.0), None));
}

#[test]
fn underlying_cycle_through_a_group_rejects_the_member_selection() {
    let profile = parse_str(
        r#"
[Proxy]
A = http, 127.0.0.1, 1, underlying-proxy=G
[Proxy Group]
G = select, A
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
    let error = engine.canonical_selection("G", "A").unwrap_err();

    assert!(
        format!("{error:#}").contains("G -> A -> G"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn mixed_stream_datagram_cycle_is_rejected_before_runtime() {
    let profile = parse_str(
        r#"
[Proxy]
A = hysteria2, 127.0.0.1, 10001, password=x, skip-cert-verify=true, underlying-proxy=B
B = trojan, 127.0.0.1, 10002, password=x, skip-cert-verify=true, underlying-proxy=A
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let error = PolicyTable::from_profile(&profile).unwrap_err();

    assert!(
        format!("{error:#}").contains("underlying-proxy cycle: A -> B -> A"),
        "unexpected error: {error:#}"
    );
}

#[tokio::test]
async fn select_does_not_fall_through_to_another_member() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let engine = engine_from_profile(
        r#"
[Proxy Group]
G = select, REJECT, DIRECT
"#,
    );

    let err = match engine.dial("G", "127.0.0.1", port).await {
        Ok(_) => panic!("selected REJECT unexpectedly fell through to DIRECT"),
        Err(err) => err,
    };
    assert!(format!("{err:#}").contains("selected member `REJECT`"));
}

#[tokio::test]
async fn every_builtin_reject_is_terminal_from_rules_and_groups() {
    let members = BUILTIN_REJECT_POLICIES.join(", ");
    let rules = BUILTIN_REJECT_POLICIES
        .iter()
        .enumerate()
        .map(|(index, policy)| format!("DOMAIN,reject-{index}.test,{policy}\n"))
        .collect::<String>();
    let profile = parse_str(
        &format!("[Proxy Group]\nRejects = select, {members}\n[Rule]\n{rules}FINAL,DIRECT\n"),
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let router = Router::from_profile(&profile, PathBuf::from("."));
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());

    for (index, expected) in BUILTIN_REJECT_POLICIES.iter().enumerate() {
        let policy = router.match_policy(&RequestMeta {
            host: format!("reject-{index}.test"),
            port: 443,
            ..Default::default()
        });
        assert_eq!(&policy, expected);
        let error = match engine.dial(&policy, "127.0.0.1", 9).await {
            Ok(_) => panic!("rule policy `{policy}` did not reject"),
            Err(error) => error,
        };
        assert!(format!("{error:#}").contains("rejected by policy"));

        engine.select_member("Rejects", expected).await.unwrap();
        let error = match engine.dial("Rejects", "127.0.0.1", 9).await {
            Ok(_) => panic!("group member `{expected}` did not reject"),
            Err(error) => error,
        };
        assert!(format!("{error:#}").contains("rejected by policy"));
    }
}

#[tokio::test]
async fn empty_groups_use_direct_substitute() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();

    for kind in ["select", "load-balance"] {
        let source =
            format!("[Proxy Group]\nG = {kind}, policy-path=https://example.invalid/list\n");
        let engine = engine_from_profile(&source);
        let accept = listener.accept();
        let dial = engine.dial("G", "127.0.0.1", port);
        let (stream, accepted) = tokio::join!(dial, accept);
        let stream = stream.unwrap();
        let _ = accepted.unwrap();
        let route = stream.outbound_route().unwrap();
        assert_eq!(route.node(), EMPTY_GROUP_SUBSTITUTE);
        assert_eq!(route.policy_chain(), ["G", EMPTY_GROUP_SUBSTITUTE]);

        let explanation = engine.explain_policy("G", "example.test", "TCP").await;
        assert_eq!(explanation.policy_chain, ["G", EMPTY_GROUP_SUBSTITUTE]);
        assert_eq!(explanation.builtin_action.as_deref(), Some("direct"));
        assert_eq!(explanation.groups[0].selected, EMPTY_GROUP_SUBSTITUTE);
        assert_eq!(explanation.groups[0].basis, "empty_group_substitute");

        let udp = engine.resolve_udp_leaf("G", "example.test").await.unwrap();
        assert_eq!(udp.leaf_name, EMPTY_GROUP_SUBSTITUTE);
        assert!(matches!(udp.leaf.outbound, Outbound::Direct));
        assert_eq!(
            engine
                .empty_group_warnings
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len(),
            1,
            "the group should emit only one runtime substitution warning"
        );
    }
}

#[tokio::test]
async fn configured_member_dial_failure_does_not_substitute_direct() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let engine = engine_from_profile(
        "[Proxy]\nBroken = http, 127.0.0.1, 1\n[Proxy Group]\nG = select, Broken\n",
    );

    assert!(engine.dial("G", "127.0.0.1", port).await.is_err());
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "a configured member failure must not leak through DIRECT"
    );
}

#[tokio::test]
async fn selection_rejects_policies_outside_the_group() {
    let engine = engine_from_profile(
        r#"
[Proxy Group]
G = select, DIRECT
"#,
    );

    let err = engine.select_member("G", "REJECT").await.unwrap_err();
    assert!(err.to_string().contains("is not a member"));
}

#[tokio::test]
async fn udp_resolution_honors_the_selected_member() {
    let engine = engine_from_profile(
        r#"
[Proxy Group]
G = select, DIRECT, REJECT
U = url-test, DIRECT, REJECT
"#,
    );
    engine.select_member("G", "REJECT").await.unwrap();

    let resolved = engine.resolve_udp_leaf("G", "example.com").await.unwrap();
    assert_eq!(resolved.leaf_name, "REJECT");
    assert!(matches!(resolved.leaf.outbound, Outbound::Reject(_)));
}

#[tokio::test]
async fn policy_generation_tracks_only_related_route_state_changes() {
    let engine = engine_from_profile(
        r#"
[Proxy Group]
G = select, DIRECT, REJECT
U = url-test, DIRECT, REJECT
"#,
    );

    let initial = engine.policy_generation("G").unwrap();
    let initial_u = engine.policy_generation("U").unwrap();
    engine.select_member("G", "DIRECT").await.unwrap();
    let selected = engine.policy_generation("G").unwrap();
    assert_ne!(selected, initial);
    assert_eq!(engine.policy_generation("U").unwrap(), initial_u);

    engine.select_member("G", "DIRECT").await.unwrap();
    assert_eq!(engine.policy_generation("G").unwrap(), selected);

    engine.mark_dead("G", "DIRECT").await;
    let unhealthy = engine.policy_generation("G").unwrap();
    assert_ne!(unhealthy, selected);
    engine.mark_dead("G", "DIRECT").await;
    assert_eq!(engine.policy_generation("G").unwrap(), unhealthy);

    engine
        .record_smart_first_rx(
            "G",
            "DIRECT",
            "example.com",
            "UDP",
            Duration::from_millis(1),
        )
        .await;
    let smart_feedback = engine.policy_generation("G").unwrap();
    assert_ne!(smart_feedback, unhealthy);
    engine
        .record_smart_first_rx(
            "G",
            "DIRECT",
            "example.com",
            "UDP",
            Duration::from_millis(2),
        )
        .await;
    assert_eq!(engine.policy_generation("G").unwrap(), smart_feedback);

    engine.mark_alive("G", "DIRECT", None).await;
    assert_eq!(engine.policy_generation("G").unwrap(), smart_feedback);
    engine.mark_alive("G", "DIRECT", Some(10)).await;
    assert_eq!(engine.policy_generation("G").unwrap(), smart_feedback);
    engine.mark_alive("G", "DIRECT", Some(10)).await;
    assert_eq!(engine.policy_generation("G").unwrap(), smart_feedback);

    assert!(engine.set_url_test_winner("U", "DIRECT").await);
    let winner = engine.policy_generation("U").unwrap();
    assert_ne!(winner, initial_u);
    assert_eq!(engine.policy_generation("G").unwrap(), smart_feedback);
    assert!(!engine.set_url_test_winner("U", "DIRECT").await);
    assert_eq!(engine.policy_generation("U").unwrap(), winner);
    assert!(engine.set_url_test_winner("U", "REJECT").await);
    assert_ne!(engine.policy_generation("U").unwrap(), winner);

    let before_clear = engine.policy_generation("G").unwrap();
    engine.clear_member_selection("G").await.unwrap();
    assert_ne!(engine.policy_generation("G").unwrap(), before_clear);
}

#[tokio::test]
async fn generation_index_is_keyed_by_exact_policy_names_for_large_tables() {
    let mut source = String::from("[Proxy]\n");
    for index in 0..512 {
        source.push_str(&format!(
            "Node{index} = http, 127.0.0.1, {}\n",
            10_000 + index
        ));
    }
    source.push_str(
        "[Proxy Group]\nMixedCaseGroup = select, Node0, Node511\nOuterGroup = select, MixedCaseGroup\n\
         mixedcasegroup = select, Node0\n",
    );
    let engine = engine_from_profile(&source);
    let key = policy_identity_key("MixedCaseGroup");

    assert!(engine.policy_generations.contains_key(&key));
    assert!(
        engine
            .policy_generations
            .keys()
            .all(|name| *name == policy_identity_key(name))
    );
    let initial = engine.policy_generation_by_key(&key).unwrap();
    let lowercase = engine.policy_generation("mixedcasegroup").unwrap();
    assert_eq!(engine.policy_generation("MIXEDCASEGROUP"), None);
    engine
        .select_member("MixedCaseGroup", "Node511")
        .await
        .unwrap();
    assert_ne!(engine.policy_generation_by_key(&key), Some(initial));
    assert_eq!(engine.policy_generation("mixedcasegroup"), Some(lowercase));
    assert_eq!(
        engine.policy_generation("OuterGroup"),
        engine.policy_generation_by_key("OuterGroup")
    );
    assert_eq!(engine.policy_generation("OUTERGROUP"), None);
}

#[tokio::test]
async fn policy_generation_propagates_only_through_policy_dependencies() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Outer = ss, 127.0.0.1, 10001, encrypt-method=aes-128-gcm, password=x, udp-relay=true, underlying-proxy=Under
[Proxy Group]
Under = select, DIRECT, REJECT
A = select, Outer
B = select, DIRECT, REJECT
"#,
    );
    let a = engine.policy_generation("A").unwrap();
    let b = engine.policy_generation("B").unwrap();
    let outer = engine.policy_generation("Outer").unwrap();
    let under = engine.policy_generation("Under").unwrap();

    engine.select_member("B", "REJECT").await.unwrap();
    assert_eq!(engine.policy_generation("A").unwrap(), a);
    assert_ne!(engine.policy_generation("B").unwrap(), b);
    assert_eq!(engine.policy_generation("Outer").unwrap(), outer);
    assert_eq!(engine.policy_generation("Under").unwrap(), under);

    let b = engine.policy_generation("B").unwrap();
    engine.select_member("Under", "REJECT").await.unwrap();
    assert_ne!(engine.policy_generation("Under").unwrap(), under);
    assert_ne!(engine.policy_generation("Outer").unwrap(), outer);
    assert_ne!(engine.policy_generation("A").unwrap(), a);
    assert_eq!(engine.policy_generation("B").unwrap(), b);
}

#[tokio::test]
async fn fallback_full_test_reapplies_probe_batch_after_live_dial_health() {
    let engine = engine_from_profile(
        "[Proxy]\n\
             A = http, 127.0.0.1, 10001\n\
             B = http, 127.0.0.1, 10002\n\
             [Proxy Group]\n\
             Home = fallback, A, B\n",
    );
    let group = engine.table().find_group("Home").unwrap().clone();

    engine.mark_dead("Home", "A").await;
    engine
        .record_probe_snapshot(
            &group,
            "A",
            GroupProbeSnapshot {
                ok: false,
                latency_ms: Some(500),
                checked_at_unix_ms: unix_time_ms(),
            },
        )
        .await;
    // A live dial completes while the remaining members are still being
    // probed and would otherwise make the failed first member win again.
    engine.mark_alive("Home", "A", None).await;
    engine.mark_alive("Home", "B", Some(8)).await;
    engine
        .record_probe_snapshot(
            &group,
            "B",
            GroupProbeSnapshot {
                ok: true,
                latency_ms: Some(8),
                checked_at_unix_ms: unix_time_ms(),
            },
        )
        .await;
    assert_eq!(engine.current_selection("Home").await.as_deref(), Some("A"));

    engine.finalize_group_test(&group).await;

    assert_eq!(engine.current_selection("Home").await.as_deref(), Some("B"));
    let state = engine.state.read().await;
    assert!(!state.health[&health_key("Home", "A")].alive);
    assert!(state.health[&health_key("Home", "B")].alive);
    drop(state);

    engine.select_member("Home", "A").await.unwrap();
    engine.mark_alive("Home", "A", None).await;
    engine.finalize_group_test(&group).await;
    assert_eq!(engine.current_override("Home").await.as_deref(), Some("A"));
    assert_eq!(engine.current_selection("Home").await.as_deref(), Some("A"));
    assert!(!engine.state.read().await.health[&health_key("Home", "A")].alive);
}

#[tokio::test]
async fn url_test_reapplies_probe_batch_before_selecting_winner() {
    let engine = engine_from_profile(
        "[Proxy]\n\
             A = http, 127.0.0.1, 10001\n\
             B = http, 127.0.0.1, 10002\n\
             [Proxy Group]\n\
             Auto = url-test, A, B\n",
    );
    let group = engine.table().find_group("Auto").unwrap().clone();

    engine
        .record_probe_snapshot(
            &group,
            "A",
            GroupProbeSnapshot {
                ok: false,
                latency_ms: Some(500),
                checked_at_unix_ms: unix_time_ms(),
            },
        )
        .await;
    engine
        .record_probe_snapshot(
            &group,
            "B",
            GroupProbeSnapshot {
                ok: true,
                latency_ms: Some(8),
                checked_at_unix_ms: unix_time_ms(),
            },
        )
        .await;
    engine.mark_alive("Auto", "A", Some(1)).await;
    engine.mark_alive("Auto", "B", Some(8)).await;

    engine.finalize_group_test(&group).await;

    assert_eq!(engine.current_selection("Auto").await.as_deref(), Some("B"));
    let state = engine.state.read().await;
    assert!(!state.health[&health_key("Auto", "A")].alive);
    assert!(state.health[&health_key("Auto", "B")].alive);
}

#[tokio::test]
async fn load_balance_reapplies_probe_batch_before_building_candidate_pool() {
    let engine = engine_from_profile(
        "[Proxy]\n\
             A = http, 127.0.0.1, 10001\n\
             B = http, 127.0.0.1, 10002\n\
             [Proxy Group]\n\
             Pool = load-balance, A, B\n",
    );
    let group = engine.table().find_group("Pool").unwrap().clone();

    engine
        .record_probe_snapshot(
            &group,
            "A",
            GroupProbeSnapshot {
                ok: false,
                latency_ms: Some(500),
                checked_at_unix_ms: unix_time_ms(),
            },
        )
        .await;
    engine
        .record_probe_snapshot(
            &group,
            "B",
            GroupProbeSnapshot {
                ok: true,
                latency_ms: Some(8),
                checked_at_unix_ms: unix_time_ms(),
            },
        )
        .await;
    engine.mark_alive("Pool", "A", Some(1)).await;
    engine.mark_alive("Pool", "B", Some(8)).await;

    engine.finalize_group_test(&group).await;

    let state = engine.state.read().await;
    assert!(!state.health[&health_key("Pool", "A")].alive);
    assert!(state.health[&health_key("Pool", "B")].alive);
    drop(state);
    assert_eq!(engine.alive_members(&group).await, vec!["B"]);
}

#[tokio::test]
async fn smart_probe_batch_reselects_shared_parent_after_live_health_race() {
    let engine = engine_from_profile(
        "[Proxy]\n\
             A = http, 127.0.0.1, 10001\n\
             B = http, 127.0.0.1, 10002\n\
             [Proxy Group]\n\
             Child = smart, A, B\n\
             Parent = smart, A, B\n",
    );
    let child = engine.table().find_group("Child").unwrap().clone();
    engine.set_smart_last_selected("Child", "A").await;
    engine.set_smart_last_selected("Parent", "A").await;

    engine
        .record_probe_snapshot(
            &child,
            "A",
            GroupProbeSnapshot {
                ok: false,
                latency_ms: Some(500),
                checked_at_unix_ms: unix_time_ms(),
            },
        )
        .await;
    engine
        .record_probe_snapshot(
            &child,
            "B",
            GroupProbeSnapshot {
                ok: true,
                latency_ms: Some(8),
                checked_at_unix_ms: unix_time_ms(),
            },
        )
        .await;

    // Concurrent live dials can make the failed member look healthier
    // than the successful end-to-end probe before the batch finalizes.
    engine.mark_alive("Child", "A", Some(1)).await;
    engine.mark_alive("Parent", "A", Some(1)).await;
    engine.finalize_group_test(&child).await;

    assert_eq!(
        engine.current_selection("Child").await.as_deref(),
        Some("B")
    );
    assert_eq!(
        engine.current_selection("Parent").await.as_deref(),
        Some("B")
    );
    assert!(engine.state.read().await.last_eval.contains_key("Child"));
    assert!(!engine.state.read().await.last_eval.contains_key("Parent"));
}

#[tokio::test]
async fn health_and_selection_events_cross_only_policy_dependency_edges() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Outer = ss, 127.0.0.1, 10001, encrypt-method=aes-128-gcm, password=x, udp-relay=true, underlying-proxy=Under
WinnerOuter = ss, 127.0.0.1, 10002, encrypt-method=aes-128-gcm, password=x, udp-relay=true, underlying-proxy=Winner
[Proxy Group]
Under = fallback, DIRECT, REJECT
Winner = url-test, DIRECT, REJECT
Top = select, Outer
WinnerTop = select, WinnerOuter
Unrelated = select, DIRECT, REJECT
"#,
    );
    let under = engine.policy_generation("Under").unwrap();
    let outer = engine.policy_generation("Outer").unwrap();
    let top = engine.policy_generation("Top").unwrap();
    let unrelated = engine.policy_generation("Unrelated").unwrap();

    engine.mark_dead("Under", "DIRECT").await;
    assert_ne!(engine.policy_generation("Under").unwrap(), under);
    assert_ne!(engine.policy_generation("Outer").unwrap(), outer);
    assert_ne!(engine.policy_generation("Top").unwrap(), top);
    assert_eq!(engine.policy_generation("Unrelated").unwrap(), unrelated);

    let outer_after_health = engine.policy_generation("Outer").unwrap();
    let top_after_health = engine.policy_generation("Top").unwrap();
    engine.select_member("Under", "REJECT").await.unwrap();
    assert_ne!(
        engine.policy_generation("Outer").unwrap(),
        outer_after_health
    );
    assert_ne!(engine.policy_generation("Top").unwrap(), top_after_health);
    assert_eq!(engine.policy_generation("Unrelated").unwrap(), unrelated);

    let winner_outer = engine.policy_generation("WinnerOuter").unwrap();
    let winner_top = engine.policy_generation("WinnerTop").unwrap();
    assert!(engine.set_url_test_winner("Winner", "REJECT").await);
    assert_ne!(
        engine.policy_generation("WinnerOuter").unwrap(),
        winner_outer
    );
    assert_ne!(engine.policy_generation("WinnerTop").unwrap(), winner_top);
}

#[tokio::test]
async fn udp_revalidation_uses_live_url_test_and_smart_ordering() {
    let url_test = engine_from_profile(
        "[Proxy Group]\nAuto = url-test, DIRECT, REJECT, evaluate-before-use=true\n",
    );
    url_test.mark_dead("Auto", "DIRECT").await;
    let group = url_test.table().find_group("Auto").unwrap();
    assert_eq!(
        url_test.url_test_dial_order(group).await,
        ["REJECT", "DIRECT"]
    );
    let resolved = url_test
        .revalidate_udp_leaf(
            "Auto",
            "example.com",
            &[UdpGroupChoice {
                group: "Auto".into(),
                member: "DIRECT".into(),
                manual: false,
            }],
        )
        .await
        .unwrap();
    assert_eq!(resolved.leaf_name, "REJECT");

    let smart = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
    );
    smart
        .record_smart_first_rx(
            "Adaptive",
            "A",
            "example.com",
            "UDP",
            Duration::from_millis(2),
        )
        .await;
    smart
        .record_smart_first_rx(
            "Adaptive",
            "B",
            "other.example.com",
            "UDP",
            Duration::from_millis(5),
        )
        .await;
    // A connection failure lowers A's score and its destination record.
    smart
        .record_smart_failure("Adaptive", "A", "example.com", "UDP")
        .await;
    let resolved = smart
        .revalidate_udp_leaf("Adaptive", "example.com", &[])
        .await
        .unwrap();
    assert_eq!(resolved.leaf_name, "B");
    assert_eq!(
        smart
            .smart_dial_order(
                smart.table().find_group("Adaptive").unwrap(),
                "example.com",
                "UDP"
            )
            .await
            .first()
            .map(String::as_str),
        Some("B")
    );
}

#[tokio::test]
async fn clearing_manual_choice_does_not_pin_existing_udp_flow() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Select = select, DIRECT, REJECT
Adaptive = smart, A, B
"#,
    );

    engine.select_member("Select", "REJECT").await.unwrap();
    let selected = engine
        .resolve_udp_leaf("Select", "example.com")
        .await
        .unwrap();
    assert!(selected.group_choices[0].manual);
    engine.clear_member_selection("Select").await.unwrap();
    let automatic = engine
        .revalidate_udp_leaf("Select", "example.com", &selected.group_choices)
        .await
        .unwrap();
    assert_eq!(automatic.leaf_name, "DIRECT");
    assert!(!automatic.group_choices[0].manual);

    engine.mark_alive("Adaptive", "A", Some(10)).await;
    engine.select_member("Adaptive", "B").await.unwrap();
    let selected = engine
        .resolve_udp_leaf("Adaptive", "example.com")
        .await
        .unwrap();
    assert_eq!(selected.leaf_name, "B");
    assert!(selected.group_choices[0].manual);
    engine.clear_member_selection("Adaptive").await.unwrap();
    let automatic = engine
        .revalidate_udp_leaf("Adaptive", "example.com", &selected.group_choices)
        .await
        .unwrap();
    assert_eq!(automatic.leaf_name, "A");
    assert!(!automatic.group_choices[0].manual);
}

#[tokio::test]
async fn udp_revalidation_does_not_advance_load_balance_or_smart_cursors() {
    let balance = engine_from_profile("[Proxy Group]\nBalance = load-balance, DIRECT, REJECT\n");
    balance
        .state
        .write()
        .await
        .last_eval
        .insert("Balance".into(), Instant::now());
    let initial = balance
        .resolve_udp_leaf("Balance", "example.com")
        .await
        .unwrap();
    balance.mark_alive("Balance", "REJECT", Some(10)).await;
    let revalidated = balance
        .revalidate_udp_leaf("Balance", "example.com", &initial.group_choices)
        .await
        .unwrap();
    assert_eq!(revalidated.leaf_name, initial.leaf_name);
    assert!(balance.state.read().await.sticky.is_empty());

    let smart = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
    );
    smart
        .state
        .write()
        .await
        .last_eval
        .insert("Adaptive".into(), Instant::now());
    let initial = smart
        .resolve_udp_leaf("Adaptive", "example.com")
        .await
        .unwrap();
    let smart_cursor = smart
        .state
        .read()
        .await
        .smart_cursor
        .get("Adaptive")
        .map(|cursor| cursor.load(Ordering::Relaxed));
    smart
        .record_smart_handshake_success("Adaptive", "B", Duration::from_millis(5))
        .await;
    let revalidated = smart
        .revalidate_udp_leaf("Adaptive", "example.com", &initial.group_choices)
        .await
        .unwrap();
    assert_eq!(revalidated.leaf_name, initial.leaf_name);
    assert_eq!(
        smart
            .state
            .read()
            .await
            .smart_cursor
            .get("Adaptive")
            .map(|cursor| cursor.load(Ordering::Relaxed)),
        smart_cursor
    );
}

#[tokio::test]
async fn unsupported_udp_rejects_by_default_through_nested_groups() {
    let engine = engine_from_profile(
        r#"
[Proxy]
StreamOnly = http, proxy.example.test, 8080
[Proxy Group]
Inner = select, StreamOnly
Outer = select, Inner
"#,
    );

    let error = match engine
        .resolve_datagram_leaf("Outer", "origin.example.test")
        .await
    {
        Ok(_) => panic!("stream-only nested policy unexpectedly accepted UDP"),
        Err(error) => error,
    };
    assert_eq!(
        error.to_string(),
        "UDP policy `Outer` resolved to `StreamOnly`, which does not support UDP (udp-policy-not-supported-behaviour=REJECT)"
    );
}

#[tokio::test]
async fn unsupported_udp_can_fall_back_to_direct_through_nested_groups() {
    let engine = engine_from_profile(
        r#"
[General]
udp-policy-not-supported-behaviour = DIRECT
[Proxy]
StreamOnly = http, proxy.example.test, 8080
[Proxy Group]
Inner = select, StreamOnly
Outer = select, Inner
"#,
    );

    let resolved = engine
        .resolve_datagram_leaf("Outer", "origin.example.test")
        .await
        .unwrap();
    assert_eq!(resolved.leaf_name, "DIRECT");
    assert!(matches!(resolved.leaf.outbound, Outbound::Direct));
    assert_eq!(
        resolved.group_choices,
        [
            UdpGroupChoice {
                group: "Outer".into(),
                member: "Inner".into(),
                manual: false,
            },
            UdpGroupChoice {
                group: "Inner".into(),
                member: "StreamOnly".into(),
                manual: false,
            },
        ]
    );
}

#[test]
fn nonpersistent_load_balance_samples_uniformly_from_candidates() {
    use rand::{RngExt as _, SeedableRng as _};

    let pool = vec!["A".to_string(), "B".to_string(), "C".to_string()];
    let mut rng = rand::rngs::SmallRng::seed_from_u64(0x5eed);
    let mut counts = HashMap::new();
    for _ in 0..60_000 {
        let member =
            choose_random_load_balance_member(&pool, |len| rng.random_range(0..len)).unwrap();
        *counts.entry(member).or_insert(0_u64) += 1;
    }

    assert_eq!(counts.len(), pool.len(), "selection escaped candidate pool");
    for member in &pool {
        let count = counts[member];
        assert!(
            (19_000..=21_000).contains(&count),
            "{member} was selected {count} times"
        );
    }
}
