use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_root(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "spike-selection-state-{name}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[tokio::test]
async fn selection_state_is_atomic_private_and_reloadable() {
    let root = temp_root("roundtrip");
    let profile = root.join("profile.conf");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let store = SelectionStore::open_at(&profile, root.join("state")).await;
    store.set("Ops".into(), "REJECT".into()).await.unwrap();
    store.set("Other".into(), "DIRECT".into()).await.unwrap();

    let bytes = std::fs::read(&store.path).unwrap();
    let decoded: SelectionStateFile = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(decoded.schema_version, SELECTION_STATE_SCHEMA_VERSION);
    assert_eq!(decoded.selections["Ops"], "REJECT");
    assert_eq!(decoded.selections["Other"], "DIRECT");
    let leftovers: Vec<_> = std::fs::read_dir(store.path.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().contains(".tmp-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "temporary files remain: {leftovers:?}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&store.path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let reopened = SelectionStore::open_at(&profile, root.join("state")).await;
    assert_eq!(reopened.snapshot().await, decoded.selections);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn corrupt_or_incompatible_state_warns_and_falls_back_empty() {
    let root = temp_root("invalid");
    let profile = root.join("profile.conf");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let path = selection_state_path(&profile, &root.join("state"));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, br#"{"schema_version":99,"selections":{}}"#).unwrap();

    let store = SelectionStore::open_at(&profile, root.join("state")).await;
    assert!(store.snapshot().await.is_empty());
    assert!(
        store
            .take_load_warning()
            .unwrap()
            .contains("unsupported schema version 99")
    );
    assert!(store.take_load_warning().is_none());
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn group_runtime_state_is_atomic_private_bounded_and_reloadable() {
    let root = temp_root("group-runtime-roundtrip");
    let profile = root.join("profile.conf");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let store = GroupRuntimeStore::open_at(&profile, root.join("state")).await;
    let state = PersistedGroupRuntimeState {
        groups: vec![PersistedGroupState {
            name: "Automatic".into(),
            kind: "smart".into(),
            last_eval_unix_ms: Some(123),
            url_test_winner: None,
            smart_last_selected: Some("Leaf".into()),
            members: vec![PersistedGroupMemberState {
                name: "Leaf".into(),
                rtt_ms: Some(42),
                checked_at_unix_ms: Some(123),
                alive: true,
                fail_streak: 0,
                first_data_delay_ms: Some(19.5),
                packet_loss_avg: 0.01,
                tcp_retransmission_avg: Some(0.02),
                tcp_retransmission_source: "linux-tcp-info".into(),
                tcp_retransmission_samples: 3,
                tcp_retransmitted_segments: 1,
                tcp_segments_out: 50,
                handshake_ms: Some(8.0),
                use_score: 7.0,
                use_score_updated_at_unix_ms: Some(123),
                last_probe_ok: Some(true),
                last_probe_latency_ms: Some(42),
                last_probe_checked_at_unix_ms: Some(123),
                last_udp_probe_ok: None,
                last_udp_probe_latency_ms: None,
                last_udp_probe_checked_at_unix_ms: None,
            }],
            smart_sites: vec![PersistedSmartSiteState {
                protocol: "TCP".into(),
                host: "site.example.test".into(),
                member: "Leaf".into(),
                success: true,
                delay_ms: Some(20),
                recorded_at_unix_ms: 123,
            }],
        }],
    };
    store.replace(state.clone()).await.unwrap();
    assert_eq!(store.snapshot().await, state);

    let reopened = GroupRuntimeStore::open_at(&profile, root.join("state")).await;
    assert_eq!(reopened.snapshot().await, state);
    let decoded: GroupRuntimeStateFile =
        serde_json::from_slice(&std::fs::read(&store.path).unwrap()).unwrap();
    assert_eq!(decoded.schema_version, GROUP_RUNTIME_STATE_SCHEMA_VERSION);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&store.path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn corrupt_group_runtime_state_warns_and_falls_back_empty() {
    let root = temp_root("group-runtime-invalid");
    let profile = root.join("profile.conf");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let path = group_runtime_state_path(&profile, &root.join("state"));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, br#"{"schema_version":99,"groups":[]}"#).unwrap();

    let store = GroupRuntimeStore::open_at(&profile, root.join("state")).await;
    assert!(store.snapshot().await.groups.is_empty());
    assert!(
        store
            .take_load_warning()
            .unwrap()
            .contains("unsupported schema version 99")
    );
    store.replace(Default::default()).await.unwrap();
    let reopened = GroupRuntimeStore::open_at(&profile, root.join("state")).await;
    assert!(reopened.take_load_warning().is_none());
    assert!(reopened.snapshot().await.groups.is_empty());
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn device_overrides_are_atomic_private_and_reloadable() {
    let root = temp_root("device-roundtrip");
    let profile = root.join("profile.conf");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let store = DeviceStore::open_at(&profile, root.join("state")).await;
    let overrides = BTreeMap::from([
        ("02:00:00:00:00:10".into(), "Living Room".into()),
        ("02:00:00:00:00:11".into(), "Office".into()),
    ]);
    store.replace(overrides.clone()).await.unwrap();
    assert_eq!(store.snapshot().await, overrides);

    let reopened = DeviceStore::open_at(&profile, root.join("state")).await;
    assert_eq!(reopened.snapshot().await, overrides);
    let decoded: DeviceStateFile =
        serde_json::from_slice(&std::fs::read(&store.path).unwrap()).unwrap();
    assert_eq!(decoded.schema_version, DEVICE_STATE_SCHEMA_VERSION);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&store.path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(
        store
            .replace(BTreeMap::from([
                ("02:00:00:00:00:10".into(), "Duplicate".into()),
                ("02:00:00:00:00:11".into(), "Duplicate".into()),
            ]))
            .await
            .is_err()
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn fake_ip_state_is_atomic_private_bounded_and_clearable() {
    let root = temp_root("fake-ip-roundtrip");
    let profile = root.join("profile.conf");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let store = FakeIpStore::open_at(&profile, &root.join("state")).await;
    let expiry = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 60;
    let leases = vec![
        PersistedFakeIpLease {
            name: "persisted.example".into(),
            address: "198.18.0.2".parse().unwrap(),
            expires_at_unix: expiry,
        },
        PersistedFakeIpLease {
            name: "persisted.example".into(),
            address: "fd00:6152::2".parse().unwrap(),
            expires_at_unix: expiry,
        },
    ];
    store.replace(&leases).await.unwrap();

    assert_eq!(store.snapshot().await, leases);
    let bytes = std::fs::read(&store.path).unwrap();
    assert!(bytes.len() <= MAX_FAKE_IP_STATE_BYTES);
    let leftovers: Vec<_> = std::fs::read_dir(store.path.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().contains(".tmp-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "temporary files remain: {leftovers:?}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&store.path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    store.clear().await.unwrap();
    assert!(!store.path.exists());
    assert!(store.snapshot().await.is_empty());
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn fake_ip_deferred_updates_are_coalesced() {
    let root = temp_root("fake-ip-coalesced");
    let profile = root.join("profile.conf");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let store = FakeIpStore::open_at(&profile, &root.join("state")).await;
    let expiry = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 60;

    for index in 0..100_u8 {
        store
            .upsert_deferred(PersistedFakeIpLease {
                name: format!("host-{index}.example"),
                address: std::net::Ipv4Addr::new(198, 18, 1, index + 1).into(),
                expires_at_unix: expiry,
            })
            .await
            .unwrap();
    }
    for _ in 0..50 {
        if store.deferred_writes.load(Ordering::Relaxed) != 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(store.deferred_writes.load(Ordering::Relaxed), 1);

    let restored = FakeIpStore::open_at(&profile, &root.join("state")).await;
    assert_eq!(restored.snapshot().await.len(), 100);
    drop(restored);
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn fake_ip_drop_flushes_pending_deferred_update() {
    let root = temp_root("fake-ip-drop-flush");
    let profile = root.join("profile.conf");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let store = FakeIpStore::open_at(&profile, &root.join("state")).await;
    let path = store.path.clone();
    store
        .upsert_deferred(PersistedFakeIpLease {
            name: "pending.example".into(),
            address: "198.18.1.2".parse().unwrap(),
            expires_at_unix: u64::MAX,
        })
        .await
        .unwrap();
    drop(store);

    let mut restored = Vec::new();
    for _ in 0..50 {
        restored = read_fake_ip_state(&path).await.unwrap();
        if !restored.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].name, "pending.example");
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn fake_ip_state_migrates_legacy_ipv4_schema() {
    let root = temp_root("fake-ip-v1");
    let profile = root.join("profile.conf");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let path = fake_ip_state_path(&profile, &root.join("state"));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let expiry = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 60;
    std::fs::write(
        &path,
        format!(
            "{{\"schema_version\":1,\"leases\":[{{\"name\":\"legacy.example\",\"address\":\"198.18.0.2\",\"expires_at_unix\":{expiry}}}]}}"
        ),
    )
    .unwrap();
    let store = FakeIpStore::open_at(&profile, &root.join("state")).await;
    assert_eq!(
        store.snapshot().await[0].address,
        "198.18.0.2".parse::<IpAddr>().unwrap()
    );
    store.replace(&store.snapshot().await).await.unwrap();
    let decoded: FakeIpStateFile = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(decoded.schema_version, FAKE_IP_STATE_SCHEMA_VERSION);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn fake_ip_state_rejects_corruption_version_and_excess_entries() {
    let root = temp_root("fake-ip-invalid");
    let profile = root.join("profile.conf");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let store = FakeIpStore::open_at(&profile, &root.join("state")).await;
    std::fs::create_dir_all(store.path.parent().unwrap()).unwrap();

    std::fs::write(&store.path, b"not-json").unwrap();
    let corrupt = FakeIpStore::open_at(&profile, &root.join("state")).await;
    assert!(corrupt.take_load_warning().is_some());
    std::fs::write(&store.path, br#"{"schema_version":99,"leases":[]}"#).unwrap();
    let incompatible = FakeIpStore::open_at(&profile, &root.join("state")).await;
    assert!(
        incompatible
            .take_load_warning()
            .unwrap()
            .contains("unsupported schema version 99")
    );
    let oversized = vec![
        PersistedFakeIpLease {
            name: "entry.example".into(),
            address: "198.18.0.2".parse().unwrap(),
            expires_at_unix: u64::MAX,
        };
        MAX_FAKE_IP_STATE_ENTRIES + 1
    ];
    assert!(store.replace(&oversized).await.is_err());
    std::fs::remove_dir_all(root).unwrap();
}
