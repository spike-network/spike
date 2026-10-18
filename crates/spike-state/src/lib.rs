//! Persistent runtime state stored outside the Surge Profile directory.

pub mod directory;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinHandle;

const SELECTION_STATE_SCHEMA_VERSION: u32 = 1;
const MAX_SELECTION_STATE_BYTES: usize = 1024 * 1024;
const GROUP_RUNTIME_STATE_SCHEMA_VERSION: u32 = 1;
const MAX_GROUP_RUNTIME_STATE_BYTES: usize = 8 * 1024 * 1024;
const MAX_GROUP_RUNTIME_GROUPS: usize = 4_096;
const MAX_GROUP_RUNTIME_MEMBERS: usize = 65_536;
const MAX_GROUP_RUNTIME_SITES: usize = 10_000;
const FAKE_IP_STATE_SCHEMA_VERSION: u32 = 3;
const LEGACY_FAKE_IP_STATE_SCHEMA_VERSION: u32 = 1;
const MAX_FAKE_IP_STATE_BYTES: usize = 8 * 1024 * 1024;
const MAX_FAKE_IP_STATE_ENTRIES: usize = 65_536;
#[cfg(not(test))]
const FAKE_IP_WRITE_DEBOUNCE: Duration = Duration::from_secs(1);
#[cfg(test)]
const FAKE_IP_WRITE_DEBOUNCE: Duration = Duration::from_millis(50);
const DEVICE_STATE_SCHEMA_VERSION: u32 = 1;
const MAX_DEVICE_STATE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Default, Serialize, Deserialize)]
struct SelectionStateFile {
    schema_version: u32,
    #[serde(default)]
    selections: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PersistedGroupRuntimeState {
    #[serde(default)]
    pub groups: Vec<PersistedGroupState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probe_routes: Vec<PersistedProbeRouteState>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistedProbeSnapshot {
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub checked_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistedProbeRouteState {
    pub member: String,
    pub underlying: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "history_fingerprint"
    )]
    pub history_fingerprint: Option<[u8; 32]>,
    pub rtt_ms: Option<u64>,
    pub checked_at_unix_ms: Option<u64>,
    pub alive: bool,
    pub fail_streak: u32,
    pub tcp: Option<PersistedProbeSnapshot>,
    pub udp: Option<PersistedProbeSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistedGroupState {
    pub name: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "history_fingerprint"
    )]
    pub history_fingerprint: Option<[u8; 32]>,
    pub kind: String,
    pub last_eval_unix_ms: Option<u64>,
    pub url_test_winner: Option<String>,
    pub smart_last_selected: Option<String>,
    #[serde(default)]
    pub members: Vec<PersistedGroupMemberState>,
    #[serde(default)]
    pub smart_sites: Vec<PersistedSmartSiteState>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistedGroupMemberState {
    pub name: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "history_fingerprint"
    )]
    pub history_fingerprint: Option<[u8; 32]>,
    pub rtt_ms: Option<u64>,
    pub checked_at_unix_ms: Option<u64>,
    pub alive: bool,
    pub fail_streak: u32,
    pub first_data_delay_ms: Option<f64>,
    pub packet_loss_avg: f64,
    pub tcp_retransmission_avg: Option<f64>,
    pub tcp_retransmission_source: String,
    pub tcp_retransmission_samples: u64,
    pub tcp_retransmitted_segments: u64,
    pub tcp_segments_out: u64,
    pub handshake_ms: Option<f64>,
    pub use_score: f64,
    pub use_score_updated_at_unix_ms: Option<u64>,
    pub last_probe_ok: Option<bool>,
    pub last_probe_latency_ms: Option<u64>,
    pub last_probe_checked_at_unix_ms: Option<u64>,
    pub last_udp_probe_ok: Option<bool>,
    pub last_udp_probe_latency_ms: Option<u64>,
    pub last_udp_probe_checked_at_unix_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistedSmartSiteState {
    pub protocol: String,
    pub host: String,
    pub member: String,
    pub success: bool,
    pub delay_ms: Option<u64>,
    pub recorded_at_unix_ms: u64,
}

mod history_fingerprint {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        fingerprint: &Option<[u8; 32]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match fingerprint {
            Some(bytes) => {
                serializer.serialize_some(blake3::Hash::from_bytes(*bytes).to_hex().as_str())
            }
            None => serializer.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|value| blake3::Hash::from_hex(value).map(|hash| *hash.as_bytes()))
            .transpose()
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct GroupRuntimeStateFile {
    schema_version: u32,
    #[serde(default)]
    groups: Vec<PersistedGroupState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    probe_routes: Vec<PersistedProbeRouteState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedFakeIpLease {
    pub name: String,
    pub address: IpAddr,
    pub expires_at_unix: u64,
    /// An anonymous reservation left by an explicit cache flush.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retired: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct FakeIpStateFile {
    schema_version: u32,
    #[serde(default)]
    leases: Vec<PersistedFakeIpLease>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct DeviceStateFile {
    schema_version: u32,
    #[serde(default)]
    overrides: BTreeMap<String, String>,
}

#[derive(Debug)]
pub struct DeviceStore {
    path: PathBuf,
    overrides: Mutex<BTreeMap<String, String>>,
    load_warning: StdMutex<Option<String>>,
}

impl DeviceStore {
    pub async fn open(profile: &Path, state_root: &Path) -> Arc<Self> {
        Self::open_at(profile, state_root.to_path_buf()).await
    }

    async fn open_at(profile: &Path, state_root: PathBuf) -> Arc<Self> {
        let path = device_state_path(profile, &state_root);
        let (overrides, load_warning) = match read_device_state(&path).await {
            Ok(overrides) => (overrides, None),
            Err(error) => (BTreeMap::new(), Some(format!("{error:#}"))),
        };
        Arc::new(Self {
            path,
            overrides: Mutex::new(overrides),
            load_warning: StdMutex::new(load_warning),
        })
    }

    pub fn take_load_warning(&self) -> Option<String> {
        self.load_warning
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    pub async fn snapshot(&self) -> BTreeMap<String, String> {
        self.overrides.lock().await.clone()
    }

    pub async fn replace(&self, next: BTreeMap<String, String>) -> Result<()> {
        validate_device_overrides(&next)?;
        let mut state = self.overrides.lock().await;
        if *state == next {
            return Ok(());
        }
        write_device_state(&self.path, &next).await?;
        *state = next;
        Ok(())
    }
}

#[derive(Debug)]
pub struct FakeIpStore {
    path: PathBuf,
    leases: Arc<Mutex<BTreeMap<IpAddr, PersistedFakeIpLease>>>,
    load_warning: StdMutex<Option<String>>,
    revision: Arc<AtomicU64>,
    notify: Arc<Notify>,
    stopping: Arc<AtomicBool>,
    write_lock: Arc<Mutex<()>>,
    active: Arc<AtomicBool>,
    retired: AtomicBool,
    writer: StdMutex<Option<JoinHandle<()>>>,
    #[cfg(test)]
    deferred_writes: Arc<AtomicU64>,
}

/// Quiesces a previous projection without retiring it until activation commits.
pub struct FakeIpStoreRetirement {
    store: Arc<FakeIpStore>,
    _write: tokio::sync::OwnedMutexGuard<()>,
}

impl FakeIpStoreRetirement {
    pub fn commit(self) {
        self.store.retired.store(true, Ordering::Release);
        self.store.active.store(false, Ordering::Release);
    }
}

const FAKE_IP_REVISION_RETRY_MIN: Duration = Duration::from_millis(5);
const FAKE_IP_REVISION_RETRY_MAX: Duration = Duration::from_millis(200);

enum FakeIpStoreMode {
    Active,
    Inactive,
    ReadOnly,
}

impl FakeIpStore {
    /// Location of the profile-scoped persisted lease file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub async fn open(profile: &Path, state_root: &Path) -> Arc<Self> {
        Self::open_with_mode(profile, state_root, FakeIpStoreMode::Active).await
    }

    /// A reload candidate must not flush stale loaded state when it is dropped.
    pub async fn open_inactive(profile: &Path, state_root: &Path) -> Arc<Self> {
        Self::open_with_mode(profile, state_root, FakeIpStoreMode::Inactive).await
    }

    /// Read a projection without starting a writer or allowing activation.
    /// Unlike a reload candidate, this view can never publish state changes.
    pub async fn open_read_only(profile: &Path, state_root: &Path) -> Arc<Self> {
        Self::open_with_mode(profile, state_root, FakeIpStoreMode::ReadOnly).await
    }

    async fn open_with_mode(profile: &Path, state_root: &Path, mode: FakeIpStoreMode) -> Arc<Self> {
        let path = fake_ip_state_path(profile, state_root);
        let (leases, load_warning) = match read_fake_ip_state(&path).await {
            Ok(leases) => (leases, None),
            Err(error) => (Vec::new(), Some(format!("{error:#}"))),
        };
        let leases = Arc::new(Mutex::new(
            leases
                .into_iter()
                .map(|lease| (lease.address, lease))
                .collect(),
        ));
        let revision = Arc::new(AtomicU64::new(0));
        let notify = Arc::new(Notify::new());
        let stopping = Arc::new(AtomicBool::new(false));
        let write_lock = Arc::new(Mutex::new(()));
        let active = Arc::new(AtomicBool::new(matches!(mode, FakeIpStoreMode::Active)));
        let read_only = matches!(mode, FakeIpStoreMode::ReadOnly);
        let deferred_writes = Arc::new(AtomicU64::new(0));
        let store = Arc::new(Self {
            path,
            leases: Arc::clone(&leases),
            load_warning: StdMutex::new(load_warning),
            revision: Arc::clone(&revision),
            notify: Arc::clone(&notify),
            stopping: Arc::clone(&stopping),
            write_lock: Arc::clone(&write_lock),
            active: Arc::clone(&active),
            retired: AtomicBool::new(read_only),
            writer: StdMutex::new(None),
            #[cfg(test)]
            deferred_writes: Arc::clone(&deferred_writes),
        });
        if read_only {
            return store;
        }
        let writer_path = store.path.clone();
        let writer = tokio::spawn(async move {
            loop {
                notify.notified().await;
                if !stopping.load(Ordering::Acquire) {
                    tokio::time::sleep(FAKE_IP_WRITE_DEBOUNCE).await;
                }
                let mut retry_delay = FAKE_IP_REVISION_RETRY_MIN;
                loop {
                    let target_revision = revision.load(Ordering::Acquire);
                    let snapshot: Vec<_> = leases.lock().await.values().cloned().collect();
                    let _write = write_lock.lock().await;
                    if !active.load(Ordering::Acquire) {
                        break;
                    }
                    if revision.load(Ordering::Acquire) != target_revision {
                        drop(_write);
                        tokio::time::sleep(retry_delay).await;
                        retry_delay = (retry_delay * 2).min(FAKE_IP_REVISION_RETRY_MAX);
                        continue;
                    }
                    match persist_fake_ip_snapshot(&writer_path, &snapshot).await {
                        Ok(()) => {
                            deferred_writes.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(error) => {
                            tracing::warn!(
                                %error,
                                "persist fake-IP state failed; keeping in-memory mapping"
                            );
                        }
                    }
                    break;
                }
                if stopping.load(Ordering::Acquire) {
                    break;
                }
            }
        });
        *store
            .writer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(writer);
        store
    }

    #[cfg(test)]
    async fn open_at(profile: &Path, state_root: &Path) -> Arc<Self> {
        Self::open(profile, state_root).await
    }

    pub fn take_load_warning(&self) -> Option<String> {
        self.load_warning
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    pub async fn snapshot(&self) -> Vec<PersistedFakeIpLease> {
        self.leases.lock().await.values().cloned().collect()
    }

    pub async fn prepare_retirement(self: &Arc<Self>) -> FakeIpStoreRetirement {
        FakeIpStoreRetirement {
            store: Arc::clone(self),
            _write: Arc::clone(&self.write_lock).lock_owned().await,
        }
    }

    pub fn activate(&self) {
        if !self.retired.load(Ordering::Acquire) {
            self.active.store(true, Ordering::Release);
        }
    }

    pub async fn replace(&self, leases: &[PersistedFakeIpLease]) -> Result<()> {
        let mut state = self.leases.lock().await;
        let _write = self.write_lock.lock().await;
        if self.retired.load(Ordering::Acquire) {
            bail!("fake-IP projection is retired");
        }
        persist_fake_ip_snapshot(&self.path, leases).await?;
        *state = leases
            .iter()
            .cloned()
            .map(|lease| (lease.address, lease))
            .collect();
        self.revision.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// Writes `leases` without changing the in-memory projection, so a caller
    /// can persist before it commits the matching in-memory change.
    pub async fn persist(&self, leases: &[PersistedFakeIpLease]) -> Result<()> {
        let _write = self.write_lock.lock().await;
        if !self.active.load(Ordering::Acquire) {
            bail!("fake-IP projection is retired");
        }
        persist_fake_ip_snapshot(&self.path, leases).await
    }

    /// Replaces the in-memory projection without disk I/O; `flush` or the
    /// background writer persists it.
    pub async fn replace_deferred(&self, leases: &[PersistedFakeIpLease]) -> Result<()> {
        let mut state = self.leases.lock().await;
        if !self.active.load(Ordering::Acquire) {
            bail!("fake-IP projection is retired");
        }
        *state = leases
            .iter()
            .cloned()
            .map(|lease| (lease.address, lease))
            .collect();
        self.revision.fetch_add(1, Ordering::Release);
        drop(state);
        self.notify.notify_one();
        Ok(())
    }

    pub async fn upsert_deferred(&self, lease: PersistedFakeIpLease) -> Result<()> {
        let mut state = self.leases.lock().await;
        if !self.active.load(Ordering::Acquire) {
            bail!("fake-IP projection is retired");
        }
        if state.get(&lease.address) == Some(&lease) {
            return Ok(());
        }
        if !state.contains_key(&lease.address) && state.len() >= MAX_FAKE_IP_STATE_ENTRIES {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            state.retain(|_, lease| lease.expires_at_unix > now);
        }
        if !state.contains_key(&lease.address) && state.len() >= MAX_FAKE_IP_STATE_ENTRIES {
            bail!("fake-IP state exceeds {MAX_FAKE_IP_STATE_ENTRIES} leases");
        }
        state.insert(lease.address, lease);
        self.revision.fetch_add(1, Ordering::Release);
        drop(state);
        self.notify.notify_one();
        Ok(())
    }

    pub async fn clear(&self) -> Result<()> {
        let mut state = self.leases.lock().await;
        let _write = self.write_lock.lock().await;
        if !self.active.load(Ordering::Acquire) {
            bail!("fake-IP projection is retired");
        }
        let result = match tokio::fs::remove_file(&self.path).await {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| format!("remove {}", self.path.display())),
        };
        if result.is_ok() {
            state.clear();
            self.revision.fetch_add(1, Ordering::Release);
        }
        result
    }

    pub async fn flush(&self) -> Result<()> {
        let mut retry_delay = FAKE_IP_REVISION_RETRY_MIN;
        loop {
            let target_revision = self.revision.load(Ordering::Acquire);
            let snapshot: Vec<_> = self.leases.lock().await.values().cloned().collect();
            let _write = self.write_lock.lock().await;
            if !self.active.load(Ordering::Acquire) {
                return Ok(());
            }
            if self.revision.load(Ordering::Acquire) != target_revision {
                drop(_write);
                tokio::time::sleep(retry_delay).await;
                retry_delay = (retry_delay * 2).min(FAKE_IP_REVISION_RETRY_MAX);
                continue;
            }
            return persist_fake_ip_snapshot(&self.path, &snapshot).await;
        }
    }
}

impl Drop for FakeIpStore {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        self.notify.notify_one();
        let _ = self
            .writer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
    }
}

#[derive(Debug)]
pub struct SelectionStore {
    path: PathBuf,
    selections: Mutex<BTreeMap<String, String>>,
    load_warning: StdMutex<Option<String>>,
}

#[derive(Debug)]
pub struct GroupRuntimeStore {
    path: PathBuf,
    state: Mutex<PersistedGroupRuntimeState>,
    load_warning: StdMutex<Option<String>>,
    rewrite_required: AtomicBool,
}

impl GroupRuntimeStore {
    pub async fn open(profile: &Path, state_root: &Path) -> Arc<Self> {
        Self::open_at(profile, state_root.to_path_buf()).await
    }

    async fn open_at(profile: &Path, state_root: PathBuf) -> Arc<Self> {
        let path = group_runtime_state_path(profile, &state_root);
        let (state, load_warning) = match read_group_runtime_state(&path).await {
            Ok(state) => (state, None),
            Err(error) => (
                PersistedGroupRuntimeState::default(),
                Some(format!("{error:#}")),
            ),
        };
        let rewrite_required = load_warning.is_some();
        Arc::new(Self {
            path,
            state: Mutex::new(state),
            load_warning: StdMutex::new(load_warning),
            rewrite_required: AtomicBool::new(rewrite_required),
        })
    }

    pub fn take_load_warning(&self) -> Option<String> {
        self.load_warning
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    pub async fn snapshot(&self) -> PersistedGroupRuntimeState {
        self.state.lock().await.clone()
    }

    pub async fn replace(&self, next: PersistedGroupRuntimeState) -> Result<()> {
        let mut state = self.state.lock().await;
        if *state == next && !self.rewrite_required.load(Ordering::Acquire) {
            return Ok(());
        }
        let next = write_group_runtime_state(&self.path, next).await?;
        *state = next;
        self.rewrite_required.store(false, Ordering::Release);
        Ok(())
    }
}

impl SelectionStore {
    pub async fn open(profile: &Path, state_root: &Path) -> Arc<Self> {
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

    pub fn take_load_warning(&self) -> Option<String> {
        self.load_warning
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    pub async fn snapshot(&self) -> BTreeMap<String, String> {
        self.selections.lock().await.clone()
    }

    pub async fn set(&self, group: String, member: String) -> Result<()> {
        let mut state = self.selections.lock().await;
        let mut next = state.clone();
        next.insert(group, member);
        write_selection_state(&self.path, &next).await?;
        *state = next;
        Ok(())
    }

    pub async fn remove(&self, group: &str) -> Result<()> {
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

    pub async fn replace(&self, next: BTreeMap<String, String>) -> Result<()> {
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

fn group_runtime_state_path(profile: &Path, state_root: &Path) -> PathBuf {
    let identity = profile_state_identity(profile, b"spike-group-runtime-v1\0");
    state_root
        .join("group-runtime")
        .join(format!("{identity}.json"))
}

fn fake_ip_state_path(profile: &Path, state_root: &Path) -> PathBuf {
    let identity = profile_state_identity(profile, b"spike-fake-ip-v1\0");
    state_root.join("fake-ip").join(format!("{identity}.json"))
}

fn device_state_path(profile: &Path, state_root: &Path) -> PathBuf {
    let identity = profile_state_identity(profile, b"spike-device-state-v1\0");
    state_root.join("devices").join(format!("{identity}.json"))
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

async fn read_device_state(path: &Path) -> Result<BTreeMap<String, String>> {
    let bytes = match tokio::fs::read(path).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    if bytes.len() > MAX_DEVICE_STATE_BYTES {
        bail!(
            "device state {} is too large ({} bytes, max {MAX_DEVICE_STATE_BYTES})",
            path.display(),
            bytes.len()
        );
    }
    let state: DeviceStateFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse device state {}", path.display()))?;
    if state.schema_version != DEVICE_STATE_SCHEMA_VERSION {
        bail!(
            "device state {} has unsupported schema version {}",
            path.display(),
            state.schema_version
        );
    }
    validate_device_overrides(&state.overrides)?;
    Ok(state.overrides)
}

async fn write_device_state(path: &Path, overrides: &BTreeMap<String, String>) -> Result<()> {
    validate_device_overrides(overrides)?;
    let mut bytes = serde_json::to_vec_pretty(&DeviceStateFile {
        schema_version: DEVICE_STATE_SCHEMA_VERSION,
        overrides: overrides.clone(),
    })?;
    bytes.push(b'\n');
    if bytes.len() > MAX_DEVICE_STATE_BYTES {
        bail!("device state exceeds {MAX_DEVICE_STATE_BYTES} bytes");
    }
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || write_state_file_sync(&path, &bytes, "device"))
        .await
        .context("device state writer task failed")?
}

fn validate_device_overrides(overrides: &BTreeMap<String, String>) -> Result<()> {
    if overrides.len() > spike_profile::profile::MAX_DEVICES {
        bail!(
            "device state exceeds {} entries",
            spike_profile::profile::MAX_DEVICES
        );
    }
    let mut names = std::collections::BTreeSet::new();
    for (address, name) in overrides {
        if spike_profile::profile::normalize_mac_address(address).as_deref()
            != Some(address.as_str())
        {
            bail!("device state contains invalid canonical MAC address `{address}`");
        }
        spike_profile::profile::validate_device_name(name)?;
        if !names.insert(name) {
            bail!("device state contains duplicate name `{name}`");
        }
    }
    Ok(())
}

async fn read_group_runtime_state(path: &Path) -> Result<PersistedGroupRuntimeState> {
    let bytes = match tokio::fs::read(path).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PersistedGroupRuntimeState::default());
        }
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    if bytes.len() > MAX_GROUP_RUNTIME_STATE_BYTES {
        bail!(
            "group runtime state {} is too large ({} bytes, max {MAX_GROUP_RUNTIME_STATE_BYTES})",
            path.display(),
            bytes.len()
        );
    }
    let state: GroupRuntimeStateFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse group runtime state {}", path.display()))?;
    if state.schema_version != GROUP_RUNTIME_STATE_SCHEMA_VERSION {
        bail!(
            "group runtime state {} has unsupported schema version {}",
            path.display(),
            state.schema_version
        );
    }
    let state = PersistedGroupRuntimeState {
        groups: state.groups,
        probe_routes: state.probe_routes,
    };
    validate_group_runtime_state(&state)?;
    Ok(state)
}

async fn write_group_runtime_state(
    path: &Path,
    state: PersistedGroupRuntimeState,
) -> Result<PersistedGroupRuntimeState> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        validate_group_runtime_state(&state)?;
        let mut groups = state.groups.clone();
        let mut probe_routes = state.probe_routes.clone();
        probe_routes.sort_by(|left, right| {
            left.member
                .cmp(&right.member)
                .then_with(|| left.underlying.cmp(&right.underlying))
        });
        groups.sort_by(|left, right| left.name.cmp(&right.name));
        for group in &mut groups {
            group
                .members
                .sort_by(|left, right| left.name.cmp(&right.name));
            group.smart_sites.sort_by(|left, right| {
                left.protocol
                    .cmp(&right.protocol)
                    .then_with(|| left.host.cmp(&right.host))
            });
        }
        let mut bytes = serde_json::to_vec_pretty(&GroupRuntimeStateFile {
            schema_version: GROUP_RUNTIME_STATE_SCHEMA_VERSION,
            groups,
            probe_routes,
        })?;
        bytes.push(b'\n');
        if bytes.len() > MAX_GROUP_RUNTIME_STATE_BYTES {
            bail!("group runtime state exceeds {MAX_GROUP_RUNTIME_STATE_BYTES} bytes");
        }
        write_state_file_sync(&path, &bytes, "group runtime")?;
        Ok(state)
    })
    .await
    .context("group runtime state writer task failed")?
}

fn validate_group_runtime_state(state: &PersistedGroupRuntimeState) -> Result<()> {
    if state.groups.len() > MAX_GROUP_RUNTIME_GROUPS {
        bail!("group runtime state exceeds {MAX_GROUP_RUNTIME_GROUPS} groups");
    }
    let members = state
        .groups
        .iter()
        .map(|group| group.members.len())
        .sum::<usize>()
        .saturating_add(state.probe_routes.len());
    if members > MAX_GROUP_RUNTIME_MEMBERS {
        bail!("group runtime state exceeds {MAX_GROUP_RUNTIME_MEMBERS} members");
    }
    let mut routes = std::collections::HashSet::new();
    for route in &state.probe_routes {
        if route.member.trim().is_empty()
            || route
                .underlying
                .as_deref()
                .is_some_and(|name| name.trim().is_empty())
        {
            bail!("group runtime state contains an empty probe route identity");
        }
        if !routes.insert((
            route.member.to_ascii_lowercase(),
            route
                .underlying
                .as_ref()
                .map(|name| name.to_ascii_lowercase()),
        )) {
            bail!("group runtime state contains a duplicate probe route identity");
        }
    }
    let sites = state
        .groups
        .iter()
        .map(|group| group.smart_sites.len())
        .sum::<usize>();
    if sites > MAX_GROUP_RUNTIME_SITES {
        bail!("group runtime state exceeds {MAX_GROUP_RUNTIME_SITES} Smart sites");
    }
    for group in &state.groups {
        for member in &group.members {
            for value in [
                member.first_data_delay_ms,
                member.handshake_ms,
                Some(member.use_score),
            ]
            .into_iter()
            .flatten()
            {
                if !value.is_finite() || value < 0.0 {
                    bail!("group runtime state contains an invalid metric");
                }
            }
            for ratio in [Some(member.packet_loss_avg), member.tcp_retransmission_avg]
                .into_iter()
                .flatten()
            {
                if !ratio.is_finite() || !(0.0..=1.0).contains(&ratio) {
                    bail!("group runtime state contains an invalid ratio");
                }
            }
        }
    }
    Ok(())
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
        LEGACY_FAKE_IP_STATE_SCHEMA_VERSION | 2 | FAKE_IP_STATE_SCHEMA_VERSION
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

async fn persist_fake_ip_snapshot(path: &Path, leases: &[PersistedFakeIpLease]) -> Result<()> {
    if leases.is_empty() {
        return match tokio::fs::remove_file(path).await {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| format!("remove {}", path.display())),
        };
    }
    write_fake_ip_state(path, leases).await
}

fn write_selection_state_sync(path: &Path, bytes: &[u8]) -> Result<()> {
    write_state_file_sync(path, bytes, "selection")
}

fn write_state_file_sync(path: &Path, bytes: &[u8], kind: &str) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("{kind} state path has no parent directory"))?;
    directory::ensure_private_directory(parent)
        .with_context(|| format!("create {kind} state directory {}", parent.display()))?;

    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("selection state filename is not valid UTF-8")?;
    let temp_prefix = format!(".{filename}.tmp-");
    let _ = spike_profile::atomic_file::cleanup_stale_temps(parent, &temp_prefix, "");
    let temp = parent.join(format!(
        "{temp_prefix}{}-{:016x}",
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
mod tests;
