use super::*;

const PROFILE: &str = "[General]\nproxy-test-url=http://probe.example.test/one\ntest-timeout=2\n\
    [Proxy]\nLeaf=http,first.example.test,8080,username=mock-user,password=mock-pass\n\
    Other=http,other.example.test,8080\nRelay=http,relay.example.test,8080\n\
    [Proxy Group]\nGroup=url-test,Leaf,Other,evaluate-before-use=true,interval=600\n\
    Outer=url-test,Group\n";

pub(super) struct HistoryDirectory(pub(super) std::path::PathBuf);

impl HistoryDirectory {
    pub(super) fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "spike-history-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for HistoryDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn seeded_engine(profile: &str) -> Arc<PolicyEngine> {
    let engine = engine_from_profile(profile);
    let group = engine.table().find_group("Group").unwrap();
    for (member, latency) in [("Leaf", 17), ("Other", 41)] {
        engine.mark_alive(&group.name, member, Some(latency)).await;
        engine
            .record_probe_snapshot(
                group,
                member,
                GroupProbeSnapshot {
                    ok: true,
                    latency_ms: Some(latency),
                    checked_at_unix_ms: unix_time_ms(),
                },
            )
            .await;
    }
    engine.finalize_group_test(group).await;
    engine
        .finalize_group_test(engine.table().find_group("Outer").unwrap())
        .await;
    assert!(!engine.group_probe_due(group).await);
    engine
}

#[tokio::test]
async fn effective_member_changes_invalidate_only_dependent_history() {
    let previous = seeded_engine(PROFILE).await;
    let persisted = previous.group_runtime_state().await;
    let changes = [
        (
            PROFILE.replace("first.example.test", "second.example.test"),
            true,
        ),
        (PROFILE.replace("mock-pass", "mock-next-pass"), true),
        (
            PROFILE.replace("username=mock-user", "username=mock-next-user"),
            true,
        ),
        (PROFILE.replace("Leaf=http", "Leaf=https"), true),
        (
            PROFILE.replace(
                "password=mock-pass",
                "password=mock-pass,underlying-proxy=Relay",
            ),
            true,
        ),
        (
            PROFILE.replace(
                "password=mock-pass",
                "password=mock-pass,test-url=http://probe.example.test/two",
            ),
            true,
        ),
        (
            PROFILE.replace("password=mock-pass", "password=mock-pass,test-timeout=3"),
            true,
        ),
        (
            PROFILE.replace(
                "password=mock-pass",
                "password=mock-pass,test-udp=probe.example.test@203.0.113.53",
            ),
            true,
        ),
        (PROFILE.replace("/one", "/two"), false),
        (
            PROFILE.replace("interval=600", "interval=600,underlying-proxy=Relay"),
            false,
        ),
    ];
    for (source, other_compatible) in changes {
        for restore in [false, true] {
            let next = engine_from_profile(&source);
            if restore {
                let encoded = serde_json::to_vec(&persisted).unwrap();
                next.restore_group_runtime_state(&serde_json::from_slice(&encoded).unwrap())
                    .await;
            } else {
                next.inherit_compatible_group_state(&previous).await;
            }
            let state = next.state.read().await;
            assert!(
                !state.health.contains_key(&health_key("Group", "Leaf")),
                "restore={restore}, {source}"
            );
            assert_eq!(
                state.health.contains_key(&health_key("Group", "Other")),
                other_compatible,
                "restore={restore}, {source}"
            );
            assert!(
                !state.health.contains_key(&health_key("Outer", "Group")),
                "changed nested configuration was inherited"
            );
            assert!(!state.last_eval.contains_key("Group"));
            assert!(!state.last_eval.contains_key("Outer"));
            assert!(!state.url_test_winner.contains_key("Group"));
            drop(state);
            assert!(
                next.group_probe_due(next.table().find_group("Group").unwrap())
                    .await
            );
        }
    }
}

#[tokio::test]
async fn presentation_and_unreferenced_configuration_keep_history() {
    let previous = seeded_engine(PROFILE).await;
    let persisted = previous.group_runtime_state().await;
    for source in [
        PROFILE.to_string(),
        PROFILE.replace("interval=600", "interval=600,hidden=true"),
        PROFILE.replace("relay.example.test", "unused.example.test"),
        PROFILE.replace(
            "password=mock-pass",
            "password=mock-pass,test-url=http://probe.example.test/one,test-timeout=2",
        ),
    ] {
        for restore in [false, true] {
            let next = engine_from_profile(&source);
            if restore {
                next.restore_group_runtime_state(&persisted).await;
            } else {
                next.inherit_compatible_group_state(&previous).await;
            }
            let state = next.state.read().await;
            assert_eq!(state.health[&health_key("Group", "Leaf")].rtt_ms, Some(17));
            assert_eq!(state.health[&health_key("Group", "Other")].rtt_ms, Some(41));
            assert_eq!(state.url_test_winner["Group"], "Leaf");
            assert!(state.last_eval.contains_key("Group"));
            assert!(state.last_eval.contains_key("Outer"));
        }
    }
}

#[tokio::test]
async fn group_selection_settings_invalidate_decisions_not_compatible_leaf_samples() {
    let previous = seeded_engine(PROFILE).await;
    let persisted = previous.group_runtime_state().await;
    for source in [
        PROFILE.replace("interval=600", "interval=601"),
        PROFILE.replace("interval=600", "interval=600,tolerance=20"),
        PROFILE.replace("Group=url-test,Leaf,Other", "Group=url-test,Other,Leaf"),
    ] {
        for restore in [false, true] {
            let next = engine_from_profile(&source);
            if restore {
                next.restore_group_runtime_state(&persisted).await;
            } else {
                next.inherit_compatible_group_state(&previous).await;
            }
            let state = next.state.read().await;
            assert_eq!(state.health[&health_key("Group", "Leaf")].rtt_ms, Some(17));
            assert!(!state.last_eval.contains_key("Group"));
            assert!(!state.url_test_winner.contains_key("Group"));
        }
    }
}

#[tokio::test]
async fn legacy_history_without_configuration_identity_is_not_restored() {
    let previous = seeded_engine(PROFILE).await;
    let mut legacy = serde_json::to_value(previous.group_runtime_state().await).unwrap();
    for group in legacy["groups"].as_array_mut().unwrap() {
        group.as_object_mut().unwrap().remove("history_fingerprint");
        for member in group["members"].as_array_mut().unwrap() {
            member
                .as_object_mut()
                .unwrap()
                .remove("history_fingerprint");
        }
    }
    let next = engine_from_profile(PROFILE);
    next.restore_group_runtime_state(&serde_json::from_value(legacy).unwrap())
        .await;
    let state = next.state.read().await;
    assert!(state.health.is_empty());
    assert!(state.last_eval.is_empty());
    assert!(state.url_test_winner.is_empty());
}

#[tokio::test]
async fn smart_site_history_is_filtered_by_member_identity() {
    let source = PROFILE
        .replace("Group=url-test", "Group=smart")
        .replace("Outer=url-test", "Outer=select");
    let previous = seeded_engine(&source).await;
    {
        let mut state = previous.state.write().await;
        for (member, host) in [
            ("Leaf", "changed.example.test"),
            ("Other", "kept.example.test"),
        ] {
            state.insert_smart_site(
                smart_site_key("Group", host, "TCP"),
                SmartSiteRecord {
                    member: member.into(),
                    success: true,
                    delay_ms: Some(19),
                    recorded_at: Instant::now(),
                },
            );
        }
    }
    let persisted = previous.group_runtime_state().await;
    for restore in [false, true] {
        let next = engine_from_profile(&source.replace("mock-pass", "mock-next-pass"));
        if restore {
            next.restore_group_runtime_state(&persisted).await;
        } else {
            next.inherit_compatible_group_state(&previous).await;
        }
        let state = next.state.read().await;
        assert!(!state.smart_sites.contains_key(&smart_site_key(
            "Group",
            "changed.example.test",
            "TCP"
        )));
        assert_eq!(
            state.smart_sites[&smart_site_key("Group", "kept.example.test", "TCP")].member,
            "Other"
        );
        assert!(!state.last_eval.contains_key("Group"));
    }
}

#[tokio::test]
async fn changed_member_cannot_keep_load_balance_affinity() {
    let source = PROFILE
        .replace("Group=url-test", "Group=load-balance")
        .replace("interval=600", "interval=600,persistent=true");
    let previous = engine_from_profile(&source);
    {
        let mut state = previous.state.write().await;
        let mut eviction = previous.sticky_eviction.lock().unwrap();
        for (member, host) in [
            ("Leaf", "changed.example.test"),
            ("Other", "kept.example.test"),
        ] {
            insert_sticky_affinity(
                &mut state.sticky,
                &mut eviction,
                format!("Group\\0{host}"),
                member.into(),
                1,
                MAX_STICKY_AFFINITIES,
            );
        }
    }
    let next = engine_from_profile(&source.replace("mock-pass", "mock-next-pass"));
    next.inherit_compatible_group_state(&previous).await;
    let state = next.state.read().await;
    assert!(!state.sticky.contains_key("Group\\0changed.example.test"));
    assert_eq!(state.sticky["Group\\0kept.example.test"].member, "Other");
}

#[tokio::test]
async fn persisted_identity_survives_store_reopen_and_same_path_config_changes() {
    let directory = HistoryDirectory::new();
    let profile_path = directory.0.join("profile.conf");
    let state_path = directory.0.join("state");
    std::fs::write(&profile_path, PROFILE).unwrap();
    let previous = seeded_engine(PROFILE).await;
    let store = crate::runtime::state::GroupRuntimeStore::open(&profile_path, &state_path).await;
    store
        .replace(previous.group_runtime_state().await)
        .await
        .unwrap();
    drop(store);
    drop(previous);
    for (source, compatible) in [
        (
            PROFILE.replace("interval=600", "interval=600,hidden=true"),
            true,
        ),
        (
            PROFILE.replace("first.example.test", "changed.example.test"),
            false,
        ),
    ] {
        std::fs::write(&profile_path, &source).unwrap();
        let reopened =
            crate::runtime::state::GroupRuntimeStore::open(&profile_path, &state_path).await;
        assert!(reopened.take_load_warning().is_none());
        let next = engine_from_profile(&source);
        next.restore_group_runtime_state(&reopened.snapshot().await)
            .await;
        let state = next.state.read().await;
        assert_eq!(
            state.health.contains_key(&health_key("Group", "Leaf")),
            compatible
        );
        assert_eq!(state.last_eval.contains_key("Group"), compatible);
        assert_eq!(state.health[&health_key("Group", "Other")].rtt_ms, Some(41));
    }
}

#[tokio::test]
async fn replacing_client_keystore_material_invalidates_unchanged_proxy_definition() {
    let template = PROFILE.replace("Leaf=http", "Leaf=https").replace(
        "password=mock-pass",
        "password=mock-pass,client-cert=Client",
    );
    let source = |encoded: String| {
        format!("{template}[Keystore]\nClient=type=p12,base64={encoded},password=mock-pass\n")
    };
    let previous = seeded_engine(&source(crate::runtime::policy::test_client_pkcs12(
        "mock-pass",
    )))
    .await;
    let changed = source(crate::runtime::policy::test_client_pkcs12("mock-pass"));
    let persisted = previous.group_runtime_state().await;
    for restore in [false, true] {
        let next = engine_from_profile(&changed);
        if restore {
            next.restore_group_runtime_state(&persisted).await;
        } else {
            next.inherit_compatible_group_state(&previous).await;
        }
        let state = next.state.read().await;
        assert!(!state.health.contains_key(&health_key("Group", "Leaf")));
        assert!(state.health.contains_key(&health_key("Group", "Other")));
        assert!(!state.last_eval.contains_key("Group"));
    }
}

#[tokio::test]
async fn referenced_transport_configuration_and_choice_gate_history() {
    let source = PROFILE.replace(
        "password=mock-pass",
        "password=mock-pass,underlying-proxy=Transport",
    ) + "Transport=select,Relay,Other\n";
    let previous = engine_from_profile(&source);
    previous.select_member("Transport", "Relay").await.unwrap();
    let group = previous.table().find_group("Group").unwrap();
    for (member, latency) in [("Leaf", 17), ("Other", 41)] {
        previous.mark_alive("Group", member, Some(latency)).await;
        previous
            .record_probe_snapshot(
                group,
                member,
                GroupProbeSnapshot {
                    ok: true,
                    latency_ms: Some(latency),
                    checked_at_unix_ms: unix_time_ms(),
                },
            )
            .await;
    }
    previous.finalize_group_test(group).await;
    let persisted = previous.group_runtime_state().await;
    for changed_endpoint in [false, true] {
        let next_source = if changed_endpoint {
            source.replace("relay.example.test", "changed.example.test")
        } else {
            source.clone()
        };
        for choice in [Some("Relay"), Some("Other"), None] {
            for restore in [false, true] {
                let next = engine_from_profile(&next_source);
                if let Some(choice) = choice {
                    next.select_member("Transport", choice).await.unwrap();
                }
                if restore {
                    next.restore_group_runtime_state(&persisted).await;
                } else {
                    next.inherit_compatible_group_state(&previous).await;
                }
                let compatible = !changed_endpoint && choice == Some("Relay");
                let state = next.state.read().await;
                assert_eq!(
                    state.health.contains_key(&health_key("Group", "Leaf")),
                    compatible,
                    "endpoint={changed_endpoint} choice={choice:?} restore={restore}",
                );
                assert_eq!(state.health[&health_key("Group", "Other")].rtt_ms, Some(41));
                assert_eq!(state.last_eval.contains_key("Group"), compatible);
            }
        }
    }
}

#[test]
fn native_and_external_outbound_identity_includes_hidden_configuration_material() {
    let cases = [
        (
            "[Proxy]\nLeaf=tailscale,section-name=mock-tailnet\n[Tailscale mock-tailnet]\nauth-key=mock-secret\n",
            "mock-secret",
            "mock-next-secret",
        ),
        (
            "[Proxy]\nLeaf=external,exec=/usr/bin/mock-helper,local-port=1080,args=mock-secret\n",
            "mock-secret",
            "mock-next-secret",
        ),
        (
            "[Proxy]\nLeaf=wireguard,section-name=mock-tunnel\n[WireGuard mock-tunnel]\n\
            private-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nself-ip=192.0.2.2\n\
            peer=(public-key=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=,allowed-ips=192.0.2.0/24,endpoint=203.0.113.2:51820)\n",
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
        ),
    ];
    for (source, original, replacement) in cases {
        let first = engine_from_profile(source);
        let second = engine_from_profile(&source.replace(original, replacement));
        let first = &first.table().find_leaf("Leaf").unwrap().outbound;
        let second = &second.table().find_leaf("Leaf").unwrap().outbound;
        assert_eq!(format!("{first:?}"), format!("{second:?}"));
        assert!(first.history_fingerprint().is_some());
        assert_ne!(first.history_fingerprint(), second.history_fingerprint());
    }
}
