use spike_state::{DeviceStore, FakeIpStore, PersistedFakeIpLease, SelectionStore};
use std::collections::BTreeMap;
use std::path::PathBuf;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "spike-state-contract-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&root).unwrap();
        Self(root)
    }

    fn profile(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, "[Rule]\nFINAL,DIRECT\n").unwrap();
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[tokio::test]
async fn selections_are_isolated_by_canonical_profile_not_contents() {
    let fixture = Fixture::new();
    let first = fixture.profile("first.conf");
    let second = fixture.profile("second.conf");
    let root = fixture.0.join("state");
    let store = SelectionStore::open(&first, &root).await;
    store.set("Group".into(), "DIRECT".into()).await.unwrap();
    assert!(
        SelectionStore::open(&second, &root)
            .await
            .snapshot()
            .await
            .is_empty()
    );

    #[cfg(unix)]
    {
        let alias = fixture.0.join("alias.conf");
        std::os::unix::fs::symlink(&first, &alias).unwrap();
        assert_eq!(
            SelectionStore::open(&alias, &root).await.snapshot().await,
            store.snapshot().await
        );
    }
}

#[tokio::test]
async fn failed_device_write_retains_previous_in_memory_state() {
    let fixture = Fixture::new();
    let profile = fixture.profile("profile.conf");
    let root = fixture.0.join("state");
    let store = DeviceStore::open(&profile, &root).await;
    let previous = BTreeMap::from([("02:00:00:00:00:01".into(), "Office".into())]);
    store.replace(previous.clone()).await.unwrap();
    let devices = root.join("devices");
    let preserved = root.join("preserved-devices");
    std::fs::rename(&devices, &preserved).unwrap();
    std::fs::write(&devices, b"not a directory").unwrap();
    assert!(store.replace(BTreeMap::new()).await.is_err());
    assert_eq!(store.snapshot().await, previous);
    std::fs::remove_file(&devices).unwrap();
    std::fs::rename(&preserved, &devices).unwrap();
    assert_eq!(
        DeviceStore::open(&profile, &root).await.snapshot().await,
        previous
    );
}

#[tokio::test]
async fn explicit_flush_and_clear_preserve_lease_file_contract() {
    let fixture = Fixture::new();
    let profile = fixture.profile("profile.conf");
    let store = FakeIpStore::open(&profile, &fixture.0.join("state")).await;
    let lease = PersistedFakeIpLease {
        name: "lease.example.test".into(),
        address: "198.18.0.2".parse().unwrap(),
        expires_at_unix: u64::MAX,
        retired: false,
    };
    store.upsert_deferred(lease.clone()).await.unwrap();
    store.flush().await.unwrap();
    let encoded: serde_json::Value =
        serde_json::from_slice(&std::fs::read(store.path()).unwrap()).unwrap();
    assert_eq!(encoded["schema_version"], 3);
    assert_eq!(encoded["leases"][0]["name"], lease.name);
    store.clear().await.unwrap();
    store.flush().await.unwrap();
    assert!(!store.path().exists());
    assert!(store.snapshot().await.is_empty());
}

#[cfg(unix)]
#[test]
fn private_directory_rejects_leaf_symlinks_and_preserves_existing_modes() {
    use spike_state::directory::ensure_private_directory;
    use std::os::unix::fs::{PermissionsExt, symlink};

    let fixture = Fixture::new();
    let target = fixture.0.join("private");
    ensure_private_directory(&target).unwrap();
    assert_eq!(
        std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o700
    );
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o750)).unwrap();
    ensure_private_directory(&target).unwrap();
    assert_eq!(
        std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o750
    );
    let alias = fixture.0.join("alias");
    symlink(&target, &alias).unwrap();
    assert!(ensure_private_directory(&alias).is_err());
    assert!(target.is_dir());
}
