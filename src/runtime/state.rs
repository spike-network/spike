//! Persistent runtime state stored outside the Surge Profile directory.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

const SELECTION_STATE_SCHEMA_VERSION: u32 = 1;
const MAX_SELECTION_STATE_BYTES: usize = 1024 * 1024;
const FAKE_IP_STATE_SCHEMA_VERSION: u32 = 2;
const LEGACY_FAKE_IP_STATE_SCHEMA_VERSION: u32 = 1;
const MAX_FAKE_IP_STATE_BYTES: usize = 8 * 1024 * 1024;
const MAX_FAKE_IP_STATE_ENTRIES: usize = 65_536;

#[derive(Debug, Default, Serialize, Deserialize)]
struct SelectionStateFile {
    schema_version: u32,
    #[serde(default)]
    selections: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PersistedFakeIpLease {
    pub name: String,
    pub address: IpAddr,
    pub expires_at_unix: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct FakeIpStateFile {
    schema_version: u32,
    #[serde(default)]
    leases: Vec<PersistedFakeIpLease>,
}

#[derive(Debug)]
pub(crate) struct FakeIpStore {
    pub(crate) path: PathBuf,
    leases: Mutex<Vec<PersistedFakeIpLease>>,
    load_warning: StdMutex<Option<String>>,
}

impl FakeIpStore {
    pub(crate) async fn open(profile: &Path, state_root: &Path) -> Arc<Self> {
        let path = fake_ip_state_path(profile, state_root);
        let (leases, load_warning) = match read_fake_ip_state(&path).await {
            Ok(leases) => (leases, None),
            Err(error) => (Vec::new(), Some(format!("{error:#}"))),
        };
        Arc::new(Self {
            path,
            leases: Mutex::new(leases),
            load_warning: StdMutex::new(load_warning),
        })
    }

    #[cfg(test)]
    async fn open_at(profile: &Path, state_root: &Path) -> Arc<Self> {
        Self::open(profile, state_root).await
    }

    pub(crate) fn take_load_warning(&self) -> Option<String> {
        self.load_warning
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    pub(crate) async fn snapshot(&self) -> Vec<PersistedFakeIpLease> {
        self.leases.lock().await.clone()
    }

    pub(crate) async fn replace(&self, leases: &[PersistedFakeIpLease]) -> Result<()> {
        let mut state = self.leases.lock().await;
        write_fake_ip_state(&self.path, leases)
            .await
            .map(|()| *state = leases.to_vec())
    }

    pub(crate) async fn clear(&self) -> Result<()> {
        let mut state = self.leases.lock().await;
        let result = match tokio::fs::remove_file(&self.path).await {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| format!("remove {}", self.path.display())),
        };
        if result.is_ok() {
            state.clear();
        }
        result
    }
}

#[derive(Debug)]
pub(crate) struct SelectionStore {
    path: PathBuf,
    selections: Mutex<BTreeMap<String, String>>,
    load_warning: StdMutex<Option<String>>,
}

impl SelectionStore {
    pub(crate) async fn open(profile: &Path, state_root: &Path) -> Arc<Self> {
        Self::open_at(profile, state_root.to_path_buf()).await
    }

    async fn open_at(profile: &Path, state_root: PathBuf) -> Arc<Self> {
        let path = selection_state_path(profile, &state_root);
        let (selections, load_warning) = match read_selection_state(&path).await {
            Ok(selections) => (selections, None),
            Err(error) => (BTreeMap::new(), Some(format!("{error:#}"))),
        };
        Arc::new(Self {
            path,
            selections: Mutex::new(selections),
            load_warning: StdMutex::new(load_warning),
        })
    }

    pub(crate) fn take_load_warning(&self) -> Option<String> {
        self.load_warning
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    pub(crate) async fn snapshot(&self) -> BTreeMap<String, String> {
        self.selections.lock().await.clone()
    }

    pub(crate) async fn set(&self, group: String, member: String) -> Result<()> {
        let mut state = self.selections.lock().await;
        let mut next = state.clone();
        next.insert(group, member);
        write_selection_state(&self.path, &next).await?;
        *state = next;
        Ok(())
    }

    pub(crate) async fn remove(&self, group: &str) -> Result<()> {
        let mut state = self.selections.lock().await;
        let Some(canonical) = state
            .keys()
            .find(|candidate| candidate.eq_ignore_ascii_case(group))
            .cloned()
        else {
            return Ok(());
        };
        let mut next = state.clone();
        next.remove(&canonical);
        write_selection_state(&self.path, &next).await?;
        *state = next;
        Ok(())
    }

    pub(crate) async fn replace(&self, next: BTreeMap<String, String>) -> Result<()> {
        let mut state = self.selections.lock().await;
        if *state == next {
            return Ok(());
        }
        write_selection_state(&self.path, &next).await?;
        *state = next;
        Ok(())
    }
}

fn selection_state_path(profile: &Path, state_root: &Path) -> PathBuf {
    let identity = profile_state_identity(profile, b"spike-group-selection-v1\0");
    state_root
        .join("selections")
        .join(format!("{identity}.json"))
}

fn fake_ip_state_path(profile: &Path, state_root: &Path) -> PathBuf {
    let identity = profile_state_identity(profile, b"spike-fake-ip-v1\0");
    state_root.join("fake-ip").join(format!("{identity}.json"))
}

fn profile_state_identity(profile: &Path, namespace: &[u8]) -> String {
    let identity = std::fs::canonicalize(profile).unwrap_or_else(|_| profile.to_path_buf());
    let mut hasher = blake3::Hasher::new();
    hasher.update(namespace);
    hasher.update(identity.to_string_lossy().as_bytes());
    hasher.finalize().to_hex().to_string()
}

async fn read_selection_state(path: &Path) -> Result<BTreeMap<String, String>> {
    let bytes = match tokio::fs::read(path).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    if bytes.len() > MAX_SELECTION_STATE_BYTES {
        bail!(
            "selection state {} is too large ({} bytes, max {MAX_SELECTION_STATE_BYTES})",
            path.display(),
            bytes.len()
        );
    }
    let state: SelectionStateFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse selection state {}", path.display()))?;
    if state.schema_version != SELECTION_STATE_SCHEMA_VERSION {
        bail!(
            "selection state {} has unsupported schema version {}",
            path.display(),
            state.schema_version
        );
    }
    Ok(state.selections)
}

async fn write_selection_state(path: &Path, selections: &BTreeMap<String, String>) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(&SelectionStateFile {
        schema_version: SELECTION_STATE_SCHEMA_VERSION,
        selections: selections.clone(),
    })?;
    bytes.push(b'\n');
    if bytes.len() > MAX_SELECTION_STATE_BYTES {
        bail!("selection state exceeds {MAX_SELECTION_STATE_BYTES} bytes");
    }
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || write_selection_state_sync(&path, &bytes))
        .await
        .context("selection state writer task failed")?
}

async fn read_fake_ip_state(path: &Path) -> Result<Vec<PersistedFakeIpLease>> {
    let bytes = match tokio::fs::read(path).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    if bytes.len() > MAX_FAKE_IP_STATE_BYTES {
        bail!(
            "fake-IP state {} is too large ({} bytes, max {MAX_FAKE_IP_STATE_BYTES})",
            path.display(),
            bytes.len()
        );
    }
    let state: FakeIpStateFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse fake-IP state {}", path.display()))?;
    if !matches!(
        state.schema_version,
        LEGACY_FAKE_IP_STATE_SCHEMA_VERSION | FAKE_IP_STATE_SCHEMA_VERSION
    ) {
        bail!(
            "fake-IP state {} has unsupported schema version {}",
            path.display(),
            state.schema_version
        );
    }
    if state.leases.len() > MAX_FAKE_IP_STATE_ENTRIES {
        bail!(
            "fake-IP state {} has too many leases ({}, max {MAX_FAKE_IP_STATE_ENTRIES})",
            path.display(),
            state.leases.len()
        );
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    Ok(state
        .leases
        .into_iter()
        .filter(|lease| lease.expires_at_unix > now)
        .collect())
}

async fn write_fake_ip_state(path: &Path, leases: &[PersistedFakeIpLease]) -> Result<()> {
    if leases.len() > MAX_FAKE_IP_STATE_ENTRIES {
        bail!("fake-IP state exceeds {MAX_FAKE_IP_STATE_ENTRIES} leases");
    }
    let mut leases = leases.to_vec();
    leases.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.address.cmp(&right.address))
    });
    let mut bytes = serde_json::to_vec_pretty(&FakeIpStateFile {
        schema_version: FAKE_IP_STATE_SCHEMA_VERSION,
        leases,
    })?;
    bytes.push(b'\n');
    if bytes.len() > MAX_FAKE_IP_STATE_BYTES {
        bail!("fake-IP state exceeds {MAX_FAKE_IP_STATE_BYTES} bytes");
    }
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || write_state_file_sync(&path, &bytes, "fake-IP"))
        .await
        .context("fake-IP state writer task failed")?
}

fn write_selection_state_sync(path: &Path, bytes: &[u8]) -> Result<()> {
    write_state_file_sync(path, bytes, "selection")
}

fn write_state_file_sync(path: &Path, bytes: &[u8], kind: &str) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("{kind} state path has no parent directory"))?;
    crate::runtime::directories::ensure_private_directory(parent)
        .with_context(|| format!("create {kind} state directory {}", parent.display()))?;

    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("selection state filename is not valid UTF-8")?;
    let temp = parent.join(format!(
        ".{filename}.tmp-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| -> Result<()> {
        let mut file = options
            .open(&temp)
            .with_context(|| format!("create temporary {kind} state {}", temp.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("write temporary {kind} state {}", temp.display()))?;
        file.sync_all()
            .with_context(|| format!("sync temporary {kind} state {}", temp.display()))?;
        std::fs::rename(&temp, path).with_context(|| {
            format!(
                "replace {kind} state {} with {}",
                path.display(),
                temp.display()
            )
        })?;
        if let Ok(directory) = std::fs::File::open(parent) {
            let _ = directory.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
mod tests {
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
        let decoded: FakeIpStateFile =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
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
}
