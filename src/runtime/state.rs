//! Persistent runtime state stored outside the Surge Profile directory.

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
const FAKE_IP_STATE_SCHEMA_VERSION: u32 = 2;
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
pub(crate) struct PersistedGroupRuntimeState {
    #[serde(default)]
    pub groups: Vec<PersistedGroupState>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct PersistedGroupState {
    pub name: String,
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
pub(crate) struct PersistedGroupMemberState {
    pub name: String,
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
pub(crate) struct PersistedSmartSiteState {
    pub protocol: String,
    pub host: String,
    pub member: String,
    pub success: bool,
    pub delay_ms: Option<u64>,
    pub recorded_at_unix_ms: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct GroupRuntimeStateFile {
    schema_version: u32,
    #[serde(default)]
    groups: Vec<PersistedGroupState>,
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

#[derive(Debug, Default, Serialize, Deserialize)]
struct DeviceStateFile {
    schema_version: u32,
    #[serde(default)]
    overrides: BTreeMap<String, String>,
}

#[derive(Debug)]
pub(crate) struct DeviceStore {
    path: PathBuf,
    overrides: Mutex<BTreeMap<String, String>>,
    load_warning: StdMutex<Option<String>>,
}

impl DeviceStore {
    pub(crate) async fn open(profile: &Path, state_root: &Path) -> Arc<Self> {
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

    pub(crate) fn take_load_warning(&self) -> Option<String> {
        self.load_warning
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    pub(crate) async fn snapshot(&self) -> BTreeMap<String, String> {
        self.overrides.lock().await.clone()
    }

    pub(crate) async fn replace(&self, next: BTreeMap<String, String>) -> Result<()> {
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
pub(crate) struct FakeIpStore {
    pub(crate) path: PathBuf,
    leases: Arc<Mutex<BTreeMap<IpAddr, PersistedFakeIpLease>>>,
    load_warning: StdMutex<Option<String>>,
    revision: Arc<AtomicU64>,
    notify: Arc<Notify>,
    stopping: Arc<AtomicBool>,
    write_lock: Arc<Mutex<()>>,
    writer: StdMutex<Option<JoinHandle<()>>>,
    #[cfg(test)]
    deferred_writes: Arc<AtomicU64>,
}

const FAKE_IP_REVISION_RETRY_MIN: Duration = Duration::from_millis(5);
const FAKE_IP_REVISION_RETRY_MAX: Duration = Duration::from_millis(200);

impl FakeIpStore {
    pub(crate) async fn open(profile: &Path, state_root: &Path) -> Arc<Self> {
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
        let deferred_writes = Arc::new(AtomicU64::new(0));
        let store = Arc::new(Self {
            path,
            leases: Arc::clone(&leases),
            load_warning: StdMutex::new(load_warning),
            revision: Arc::clone(&revision),
            notify: Arc::clone(&notify),
            stopping: Arc::clone(&stopping),
            write_lock: Arc::clone(&write_lock),
            writer: StdMutex::new(None),
            #[cfg(test)]
            deferred_writes: Arc::clone(&deferred_writes),
        });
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

    pub(crate) fn take_load_warning(&self) -> Option<String> {
        self.load_warning
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    pub(crate) async fn snapshot(&self) -> Vec<PersistedFakeIpLease> {
        self.leases.lock().await.values().cloned().collect()
    }

    #[cfg(test)]
    pub(crate) async fn replace(&self, leases: &[PersistedFakeIpLease]) -> Result<()> {
        let mut state = self.leases.lock().await;
        let _write = self.write_lock.lock().await;
        write_fake_ip_state(&self.path, leases).await?;
        *state = leases
            .iter()
            .cloned()
            .map(|lease| (lease.address, lease))
            .collect();
        self.revision.fetch_add(1, Ordering::Release);
        Ok(())
    }

    pub(crate) async fn upsert_deferred(&self, lease: PersistedFakeIpLease) -> Result<()> {
        let mut state = self.leases.lock().await;
        if !state.contains_key(&lease.address) && state.len() >= MAX_FAKE_IP_STATE_ENTRIES {
            bail!("fake-IP state exceeds {MAX_FAKE_IP_STATE_ENTRIES} leases");
        }
        state.insert(lease.address, lease);
        self.revision.fetch_add(1, Ordering::Release);
        drop(state);
        self.notify.notify_one();
        Ok(())
    }

    pub(crate) async fn clear(&self) -> Result<()> {
        let mut state = self.leases.lock().await;
        let _write = self.write_lock.lock().await;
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

    pub(crate) async fn flush(&self) -> Result<()> {
        let mut retry_delay = FAKE_IP_REVISION_RETRY_MIN;
        loop {
            let target_revision = self.revision.load(Ordering::Acquire);
            let snapshot: Vec<_> = self.leases.lock().await.values().cloned().collect();
            let _write = self.write_lock.lock().await;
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
pub(crate) struct SelectionStore {
    path: PathBuf,
    selections: Mutex<BTreeMap<String, String>>,
    load_warning: StdMutex<Option<String>>,
}

#[derive(Debug)]
pub(crate) struct GroupRuntimeStore {
    path: PathBuf,
    state: Mutex<PersistedGroupRuntimeState>,
    load_warning: StdMutex<Option<String>>,
    rewrite_required: AtomicBool,
}

impl GroupRuntimeStore {
    pub(crate) async fn open(profile: &Path, state_root: &Path) -> Arc<Self> {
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

    pub(crate) fn take_load_warning(&self) -> Option<String> {
        self.load_warning
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    pub(crate) async fn snapshot(&self) -> PersistedGroupRuntimeState {
        self.state.lock().await.clone()
    }

    pub(crate) async fn replace(&self, next: PersistedGroupRuntimeState) -> Result<()> {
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
    if overrides.len() > crate::profile::MAX_DEVICES {
        bail!(
            "device state exceeds {} entries",
            crate::profile::MAX_DEVICES
        );
    }
    let mut names = std::collections::BTreeSet::new();
    for (address, name) in overrides {
        if crate::profile::normalize_mac_address(address).as_deref() != Some(address.as_str()) {
            bail!("device state contains invalid canonical MAC address `{address}`");
        }
        crate::profile::validate_device_name(name)?;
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
        .sum::<usize>();
    if members > MAX_GROUP_RUNTIME_MEMBERS {
        bail!("group runtime state exceeds {MAX_GROUP_RUNTIME_MEMBERS} members");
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
    crate::runtime::directories::ensure_private_directory(parent)
        .with_context(|| format!("create {kind} state directory {}", parent.display()))?;

    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("selection state filename is not valid UTF-8")?;
    let temp_prefix = format!(".{filename}.tmp-");
    let _ = crate::atomic_file::cleanup_stale_temps(parent, &temp_prefix, "");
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
