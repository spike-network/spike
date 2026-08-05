//! Transactional, opt-in Linux policy routing for the managed TUN device.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_variables))]

use crate::profile::Profile;
use crate::runtime::capture::gateway::GatewayPlan;
use crate::runtime::capture::tun::TunDeviceConfig;
use crate::runtime::capture::{CaptureIpv6Mode, CapturePlanReport};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::{Command, Output};
use std::str::FromStr;

pub const DEFAULT_LINUX_ROUTE_TABLE: u32 = 20_260;
pub const DEFAULT_LINUX_ROUTE_PRIORITY: u32 = 10_000;
const MAIN_ROUTE_TABLE: u32 = 254;
// Unassigned in the iproute2 protocol registry; used only as Spike's owner tag.
const SPIKE_ROUTE_PROTOCOL: u8 = 242;
const ROUTE_STATE_SCHEMA_VERSION: u32 = 1;
const MAX_MANAGED_RULES: usize = 1024;
const MAX_ROUTE_STATE_BYTES: usize = 1024 * 1024;
const MAX_DELETE_ATTEMPTS: usize = 16;
const LAST_POLICY_PRIORITY: u32 = 32_765;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxRouteConfig {
    pub table: u32,
    pub priority: u32,
}

impl Default for LinuxRouteConfig {
    fn default() -> Self {
        Self {
            table: DEFAULT_LINUX_ROUTE_TABLE,
            priority: DEFAULT_LINUX_ROUTE_PRIORITY,
        }
    }
}

impl LinuxRouteConfig {
    pub fn validate(self) -> Result<()> {
        ensure!(
            self.table > 0 && !matches!(self.table, 253..=255),
            "TUN route table must be non-zero and must not replace Linux default/main/local tables"
        );
        ensure!(
            (1..=LAST_POLICY_PRIORITY).contains(&self.priority),
            "TUN route priority must be between 1 and {LAST_POLICY_PRIORITY}"
        );
        Ok(())
    }
}

fn ensure_valid_interface(interface: &str, context: &str) -> Result<()> {
    ensure!(
        !interface.is_empty()
            && interface.len() < 16
            && !interface.starts_with('-')
            && interface
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')),
        "{context} contains an invalid interface name"
    );
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ManagedRoutePlan {
    objects: Vec<ManagedObject>,
}

impl ManagedRoutePlan {
    fn compile(
        profile: &Profile,
        tun: &TunDeviceConfig,
        config: LinuxRouteConfig,
        effective_uid: u32,
        gateway: &GatewayPlan,
    ) -> Result<Self> {
        config.validate()?;
        ensure!(
            !tun.name.starts_with('-'),
            "TUN auto-route does not accept an interface name beginning with '-'"
        );
        let report = CapturePlanReport::compile(profile);
        let Some(capture) = report.plan else {
            let issues = report
                .issues
                .iter()
                .map(|issue| {
                    format!(
                        "{} line {} value {:?}: {}",
                        issue.key, issue.line, issue.value, issue.message
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            bail!("cannot apply invalid Linux capture plan: {issues}");
        };
        ensure!(
            capture.ipv6.mode == CaptureIpv6Mode::Off
                && capture.ipv6.included_routes.is_empty()
                && capture.ipv6.excluded_routes.is_empty(),
            "TUN auto-route currently supports IPv4 only; set ipv6-vif=off"
        );

        let mut specific = Vec::new();
        for route in &capture.ipv4.included_routes {
            specific.push((Ipv4Prefix::from_str(route)?, config.table));
        }
        for route in &capture.ipv4.excluded_routes {
            specific.push((Ipv4Prefix::from_str(route)?, MAIN_ROUTE_TABLE));
        }
        specific.sort_by(|(left, left_table), (right, right_table)| {
            right
                .prefix
                .cmp(&left.prefix)
                .then_with(|| left.network.cmp(&right.network))
                .then_with(|| left_table.cmp(right_table))
        });
        let rules_per_scope = specific.len().saturating_add(1);
        let gateway_scopes = gateway
            .interfaces
            .len()
            .saturating_mul(gateway.client_cidrs.len());
        let scope_count = 1_usize.saturating_add(gateway_scopes);
        let managed_rules = 1_usize.saturating_add(rules_per_scope.saturating_mul(scope_count));
        ensure!(
            managed_rules <= MAX_MANAGED_RULES,
            "TUN auto-route gateway plan needs {managed_rules} policy rules; maximum is {MAX_MANAGED_RULES}"
        );
        let last_priority = config
            .priority
            .checked_add(u32::try_from(managed_rules.saturating_sub(1))?)
            .context("TUN route priority range overflow")?;
        ensure!(
            last_priority <= LAST_POLICY_PRIORITY,
            "TUN route priority range {}..={} would run after Linux's main-table rule",
            config.priority,
            last_priority
        );

        let mut objects = Vec::with_capacity(managed_rules + 1);
        objects.push(ManagedObject::Route {
            table: config.table,
            destination: Ipv4Prefix::DEFAULT.to_string(),
            interface: tun.name.clone(),
            protocol: SPIKE_ROUTE_PROTOCOL,
        });
        objects.push(ManagedObject::UidRule {
            priority: config.priority,
            uid_start: effective_uid,
            uid_end: effective_uid,
            lookup: MAIN_ROUTE_TABLE,
            protocol: SPIKE_ROUTE_PROTOCOL,
        });
        let mut scopes = vec![("lo".to_string(), None)];
        for interface in &gateway.interfaces {
            for source in &gateway.client_cidrs {
                scopes.push((
                    interface.clone(),
                    (source != "0.0.0.0/0").then(|| source.clone()),
                ));
            }
        }
        let mut priority = config.priority + 1;
        for (incoming_interface, source) in scopes {
            for (destination, lookup) in &specific {
                objects.push(ManagedObject::Rule {
                    priority,
                    source: source.clone(),
                    destination: destination.to_string(),
                    incoming_interface: Some(incoming_interface.clone()),
                    lookup: *lookup,
                    protocol: SPIKE_ROUTE_PROTOCOL,
                });
                priority += 1;
            }
            objects.push(ManagedObject::Rule {
                priority,
                source,
                destination: Ipv4Prefix::DEFAULT.to_string(),
                incoming_interface: Some(incoming_interface),
                lookup: config.table,
                protocol: SPIKE_ROUTE_PROTOCOL,
            });
            priority += 1;
        }
        debug_assert_eq!(priority - 1, last_priority);
        Ok(Self { objects })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum ManagedObject {
    Route {
        table: u32,
        destination: String,
        interface: String,
        protocol: u8,
    },
    Rule {
        priority: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<String>,
        destination: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        incoming_interface: Option<String>,
        lookup: u32,
        protocol: u8,
    },
    UidRule {
        priority: u32,
        uid_start: u32,
        uid_end: u32,
        lookup: u32,
        protocol: u8,
    },
}

impl ManagedObject {
    fn validate(&self) -> Result<()> {
        match self {
            Self::Route {
                table,
                destination,
                interface,
                protocol,
            } => {
                ensure!(
                    *table > 0 && !matches!(*table, 253..=255),
                    "route journal contains an invalid managed table"
                );
                ensure!(
                    *protocol == SPIKE_ROUTE_PROTOCOL,
                    "route journal contains a foreign route protocol"
                );
                ensure!(
                    destination.parse::<Ipv4Prefix>()?.to_string() == *destination,
                    "route journal contains a non-canonical destination"
                );
                ensure!(
                    !interface.is_empty()
                        && interface.len() < 16
                        && !interface.starts_with('-')
                        && interface.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
                        }),
                    "route journal contains an invalid interface name"
                );
            }
            Self::Rule {
                priority,
                source,
                destination,
                incoming_interface,
                lookup,
                protocol,
            } => {
                ensure!(
                    (1..=LAST_POLICY_PRIORITY).contains(priority),
                    "route journal contains an invalid rule priority"
                );
                ensure!(*lookup > 0, "route journal contains table zero");
                ensure!(
                    *protocol == SPIKE_ROUTE_PROTOCOL,
                    "route journal contains a foreign rule protocol"
                );
                ensure!(
                    destination.parse::<Ipv4Prefix>()?.to_string() == *destination,
                    "route journal contains a non-canonical destination"
                );
                if let Some(source) = source {
                    ensure!(
                        source.parse::<Ipv4Prefix>()?.to_string() == *source,
                        "route journal contains a non-canonical source"
                    );
                }
                if let Some(interface) = incoming_interface {
                    ensure_valid_interface(interface, "route journal rule")?;
                }
            }
            Self::UidRule {
                priority,
                uid_start,
                uid_end,
                lookup,
                protocol,
            } => {
                ensure!(
                    (1..=LAST_POLICY_PRIORITY).contains(priority),
                    "route journal contains an invalid rule priority"
                );
                ensure!(uid_start == uid_end, "route journal contains a UID range");
                ensure!(
                    *lookup == MAIN_ROUTE_TABLE,
                    "route journal UID rule does not target the main table"
                );
                ensure!(
                    *protocol == SPIKE_ROUTE_PROTOCOL,
                    "route journal contains a foreign rule protocol"
                );
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Ipv4Prefix {
    network: u32,
    prefix: u8,
}

impl Ipv4Prefix {
    const DEFAULT: Self = Self {
        network: 0,
        prefix: 0,
    };
}

impl FromStr for Ipv4Prefix {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let (address, prefix) = value
            .trim()
            .split_once('/')
            .context("managed route must use IPv4 CIDR notation")?;
        let address = address
            .parse::<Ipv4Addr>()
            .with_context(|| format!("managed route `{value}` is not IPv4"))?;
        let prefix = prefix
            .parse::<u8>()
            .with_context(|| format!("managed route `{value}` has an invalid prefix"))?;
        ensure!(prefix <= 32, "managed route prefix exceeds 32");
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        let address = u32::from(address);
        ensure!(
            address & mask == address,
            "managed route `{value}` is not canonical"
        );
        Ok(Self {
            network: address,
            prefix,
        })
    }
}

impl fmt::Display for Ipv4Prefix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}/{}",
            Ipv4Addr::from(self.network),
            self.prefix
        )
    }
}

trait RouteOps: Send + Sync {
    fn check_available(
        &self,
        desired: &[ManagedObject],
        currently_owned: &[ManagedObject],
    ) -> Result<()>;
    fn add(&self, object: &ManagedObject) -> Result<()>;
    fn delete(&self, object: &ManagedObject) -> Result<()>;
}

pub(crate) struct LinuxRouteManager {
    profile_path: PathBuf,
    state_path: PathBuf,
    namespace_inode: u64,
    effective_uid: u32,
    tun: TunDeviceConfig,
    config: LinuxRouteConfig,
    ops: Box<dyn RouteOps>,
    current: Option<ManagedRoutePlan>,
    _state_lock: Option<std::fs::File>,
}

impl LinuxRouteManager {
    pub(crate) fn activate(
        profile_path: &Path,
        state_root: &Path,
        profile: &Profile,
        tun: TunDeviceConfig,
        config: LinuxRouteConfig,
        gateway: &GatewayPlan,
    ) -> Result<Self> {
        #[cfg(not(target_os = "linux"))]
        bail!("TUN auto-route is supported only on Linux");
        #[cfg(target_os = "linux")]
        {
            let namespace_inode = network_namespace_inode()?;
            let effective_uid = effective_uid();
            let state_path =
                route_state_path(profile_path, state_root, namespace_inode, effective_uid);
            let state_lock = acquire_state_lock(&state_path)?;
            let mut manager = Self {
                profile_path: profile_path.to_path_buf(),
                state_path,
                namespace_inode,
                effective_uid,
                tun,
                config,
                ops: Box::new(IpRouteOps),
                current: None,
                _state_lock: Some(state_lock),
            };
            manager.recover_stale()?;
            let plan = ManagedRoutePlan::compile(
                profile,
                &manager.tun,
                manager.config,
                manager.effective_uid,
                gateway,
            )?;
            manager.apply_initial(plan)?;
            tracing::info!(
                interface = %manager.tun.name,
                table = manager.config.table,
                priority = manager.config.priority,
                protocol = SPIKE_ROUTE_PROTOCOL,
                journal = %manager.state_path.display(),
                "Linux TUN route plan applied"
            );
            tracing::warn!(
                uid = manager.effective_uid,
                "Linux TUN loop exclusion bypasses capture for every IPv4 socket owned by the effective UID"
            );
            Ok(manager)
        }
    }

    pub(crate) fn reconcile(&mut self, profile: &Profile, gateway: &GatewayPlan) -> Result<()> {
        let desired = ManagedRoutePlan::compile(
            profile,
            &self.tun,
            self.config,
            self.effective_uid,
            gateway,
        )?;
        if self.current.as_ref() == Some(&desired) {
            return Ok(());
        }
        let old = self
            .current
            .clone()
            .context("Linux route manager has no active plan")?;
        self.ops
            .check_available(&desired.objects, &old.objects)
            .context("preflight reloaded Linux route plan")?;
        let cleanup = union_objects(&old.objects, &desired.objects);
        self.write_journal(&cleanup)?;

        if let Err(error) = self.delete_objects(&old.objects) {
            return self.restore_previous(&old, &cleanup, error);
        }
        if let Err(error) = self.add_objects(&desired.objects) {
            return self.restore_previous(&old, &cleanup, error);
        }
        if let Err(error) = self.write_journal(&desired.objects) {
            return self.restore_previous(&old, &cleanup, error);
        }
        self.current = Some(desired);
        tracing::info!(
            interface = %self.tun.name,
            table = self.config.table,
            priority = self.config.priority,
            "Linux TUN route plan reloaded"
        );
        Ok(())
    }

    pub(crate) fn rollback(&mut self) -> Result<()> {
        let Some(current) = self.current.clone() else {
            return Ok(());
        };
        self.delete_objects(&current.objects)
            .context("roll back Linux route plan")?;
        remove_state_file(&self.state_path)?;
        self.current = None;
        tracing::info!(
            interface = %self.tun.name,
            table = self.config.table,
            "Linux TUN route plan rolled back"
        );
        Ok(())
    }

    fn apply_initial(&mut self, plan: ManagedRoutePlan) -> Result<()> {
        self.ops
            .check_available(&plan.objects, &[])
            .context("preflight Linux route plan")?;
        self.write_journal(&plan.objects)?;
        if let Err(error) = self.add_objects(&plan.objects) {
            let rollback = self.delete_objects(&plan.objects);
            if rollback.is_ok() {
                remove_state_file(&self.state_path)?;
                return Err(error).context("apply Linux route plan; partial plan rolled back");
            }
            return Err(error).context(format!(
                "apply Linux route plan; rollback also failed: {:#}",
                rollback.unwrap_err()
            ));
        }
        self.current = Some(plan);
        Ok(())
    }

    fn restore_previous(
        &mut self,
        previous: &ManagedRoutePlan,
        cleanup: &[ManagedObject],
        cause: anyhow::Error,
    ) -> Result<()> {
        let cleanup_result = self.delete_objects(cleanup);
        let restore_result = cleanup_result
            .and_then(|()| self.add_objects(&previous.objects))
            .and_then(|()| self.write_journal(&previous.objects));
        match restore_result {
            Ok(()) => {
                self.current = Some(previous.clone());
                Err(cause).context("reload Linux route plan; restored previous plan")
            }
            Err(restore_error) => {
                self.current = None;
                Err(cause).context(format!(
                    "reload Linux route plan and restore previous plan: {restore_error:#}; recovery journal retained at {}",
                    self.state_path.display()
                ))
            }
        }
    }

    fn recover_stale(&mut self) -> Result<()> {
        let Some(journal) = read_journal(&self.state_path)? else {
            return Ok(());
        };
        ensure!(
            journal.namespace_inode == self.namespace_inode,
            "route recovery journal belongs to network namespace inode {}, current is {}",
            journal.namespace_inode,
            self.namespace_inode
        );
        ensure!(
            journal.effective_uid == self.effective_uid,
            "route recovery journal belongs to uid {}, current is {}",
            journal.effective_uid,
            self.effective_uid
        );
        for object in &journal.objects {
            object.validate()?;
            if let ManagedObject::UidRule {
                uid_start, uid_end, ..
            } = object
            {
                ensure!(
                    *uid_start == self.effective_uid && *uid_end == self.effective_uid,
                    "route recovery journal contains a foreign UID rule"
                );
            }
        }
        self.delete_objects(&journal.objects)
            .with_context(|| format!("recover stale routes from {}", self.state_path.display()))?;
        remove_state_file(&self.state_path)?;
        tracing::warn!(
            profile = %self.profile_path.display(),
            journal = %self.state_path.display(),
            objects = journal.objects.len(),
            "recovered stale Linux route plan"
        );
        Ok(())
    }

    fn add_objects(&self, objects: &[ManagedObject]) -> Result<()> {
        for object in objects {
            self.ops.add(object)?;
        }
        Ok(())
    }

    fn delete_objects(&self, objects: &[ManagedObject]) -> Result<()> {
        let mut first_error = None;
        for object in objects.iter().rev() {
            if let Err(error) = self.ops.delete(object)
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        if let Some(error) = first_error {
            Err(error)
        } else {
            Ok(())
        }
    }

    fn write_journal(&self, objects: &[ManagedObject]) -> Result<()> {
        write_journal(
            &self.state_path,
            &RouteJournal {
                schema_version: ROUTE_STATE_SCHEMA_VERSION,
                namespace_inode: self.namespace_inode,
                effective_uid: self.effective_uid,
                objects: objects.to_vec(),
            },
        )
    }
}

fn union_objects(left: &[ManagedObject], right: &[ManagedObject]) -> Vec<ManagedObject> {
    let mut seen = BTreeSet::new();
    left.iter()
        .chain(right)
        .filter(|object| seen.insert((*object).clone()))
        .cloned()
        .collect()
}

#[derive(Debug, Serialize, Deserialize)]
struct RouteJournal {
    schema_version: u32,
    namespace_inode: u64,
    effective_uid: u32,
    objects: Vec<ManagedObject>,
}

fn route_state_path(
    profile: &Path,
    state_root: &Path,
    namespace_inode: u64,
    effective_uid: u32,
) -> PathBuf {
    let identity = std::fs::canonicalize(profile).unwrap_or_else(|_| profile.to_path_buf());
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"spike-linux-route-v1\0");
    hasher.update(identity.to_string_lossy().as_bytes());
    hasher.update(&namespace_inode.to_le_bytes());
    hasher.update(&effective_uid.to_le_bytes());
    state_root
        .join("linux-routes")
        .join(format!("{}.json", hasher.finalize().to_hex()))
}

#[cfg(target_os = "linux")]
fn acquire_state_lock(state_path: &Path) -> Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let parent = state_path
        .parent()
        .context("route state path has no parent")?;
    crate::runtime::directories::ensure_private_directory(parent)?;
    let lock_path = state_path.with_extension("lock");
    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options
        .open(&lock_path)
        .with_context(|| format!("open Linux route lock {}", lock_path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect Linux route lock {}", lock_path.display()))?;
    ensure!(
        metadata.file_type().is_file(),
        "Linux route lock {} is not a regular file",
        lock_path.display()
    );
    ensure!(
        metadata.uid() == effective_uid(),
        "Linux route lock {} is not owned by the effective uid",
        lock_path.display()
    );
    ensure!(
        metadata.mode() & 0o077 == 0,
        "Linux route lock {} is accessible by group or other users",
        lock_path.display()
    );
    // SAFETY: flock only reads the valid file descriptor and does not outlive it.
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            bail!(
                "another Spike process owns Linux route state {}",
                state_path.display()
            );
        }
        return Err(error)
            .with_context(|| format!("lock Linux route state {}", state_path.display()));
    }
    Ok(file)
}

fn read_journal(path: &Path) -> Result<Option<RouteJournal>> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("inspect {}", path.display())),
    };
    ensure!(
        metadata.file_type().is_file(),
        "route state {} is not a regular file",
        path.display()
    );
    ensure!(
        metadata.len() as usize <= MAX_ROUTE_STATE_BYTES,
        "route state {} exceeds {MAX_ROUTE_STATE_BYTES} bytes",
        path.display()
    );
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let journal: RouteJournal =
        serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
    ensure!(
        journal.schema_version == ROUTE_STATE_SCHEMA_VERSION,
        "route state {} has unsupported schema version {}",
        path.display(),
        journal.schema_version
    );
    ensure!(
        journal.objects.len() <= MAX_MANAGED_RULES.saturating_mul(2).saturating_add(2),
        "route state contains too many objects"
    );
    Ok(Some(journal))
}

fn write_journal(path: &Path, journal: &RouteJournal) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(journal)?;
    bytes.push(b'\n');
    ensure!(
        bytes.len() <= MAX_ROUTE_STATE_BYTES,
        "route state exceeds {MAX_ROUTE_STATE_BYTES} bytes"
    );
    let parent = path.parent().context("route state path has no parent")?;
    crate::runtime::directories::ensure_private_directory(parent)?;
    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("route state filename is not valid UTF-8")?;
    let temporary = parent.join(format!(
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
            .open(&temporary)
            .with_context(|| format!("create {}", temporary.display()))?;
        file.write_all(&bytes)
            .with_context(|| format!("write {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("sync {}", temporary.display()))?;
        std::fs::rename(&temporary, path).with_context(|| format!("replace {}", path.display()))?;
        sync_parent(parent);
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

fn remove_state_file(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {
            if let Some(parent) = path.parent() {
                sync_parent(parent);
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("remove {}", path.display())),
    }
}

fn sync_parent(parent: &Path) {
    if let Ok(directory) = std::fs::File::open(parent) {
        let _ = directory.sync_all();
    }
}

#[cfg(target_os = "linux")]
fn network_namespace_inode() -> Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::metadata("/proc/self/ns/net")
        .context("inspect current Linux network namespace")?
        .ino())
}

#[cfg(target_os = "linux")]
fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and does not mutate process state.
    unsafe { libc::geteuid() }
}

#[cfg(target_os = "linux")]
struct IpRouteOps;

#[cfg(target_os = "linux")]
impl RouteOps for IpRouteOps {
    fn check_available(
        &self,
        desired: &[ManagedObject],
        currently_owned: &[ManagedObject],
    ) -> Result<()> {
        let table = desired.iter().find_map(|object| match object {
            ManagedObject::Route { table, .. } => Some(*table),
            ManagedObject::Rule { .. } | ManagedObject::UidRule { .. } => None,
        });
        if let Some(table) = table {
            for route in list_routes(table)? {
                ensure!(
                    currently_owned.iter().any(|object| route.matches(object)),
                    "route table {table} contains a non-Spike route; choose another --tun-route-table"
                );
            }
        }
        let priorities = desired
            .iter()
            .filter_map(|object| match object {
                ManagedObject::Rule { priority, .. } | ManagedObject::UidRule { priority, .. } => {
                    Some(*priority)
                }
                ManagedObject::Route { .. } => None,
            })
            .collect::<BTreeSet<_>>();
        for rule in list_rules()? {
            if priorities.contains(&rule.priority) {
                ensure!(
                    currently_owned.iter().any(|object| rule.matches(object)),
                    "policy rule priority {} is occupied; choose another --tun-route-priority",
                    rule.priority
                );
            }
        }
        Ok(())
    }

    fn add(&self, object: &ManagedObject) -> Result<()> {
        if object_exists(object)? {
            return Ok(());
        }
        let arguments = add_arguments(object);
        run_ip(&arguments).with_context(|| format!("add managed {}", display_object(object)))?;
        Ok(())
    }

    fn delete(&self, object: &ManagedObject) -> Result<()> {
        for _ in 0..MAX_DELETE_ATTEMPTS {
            if !object_exists(object)? {
                return Ok(());
            }
            let arguments = delete_arguments(object);
            run_ip(&arguments)
                .with_context(|| format!("delete managed {}", display_object(object)))?;
        }
        bail!(
            "managed {} still exists after {MAX_DELETE_ATTEMPTS} delete attempts",
            display_object(object)
        )
    }
}

#[cfg(target_os = "linux")]
fn object_exists(object: &ManagedObject) -> Result<bool> {
    match object {
        ManagedObject::Route { table, .. } => Ok(list_routes(*table)?
            .iter()
            .any(|route| route.matches(object))),
        ManagedObject::Rule { .. } | ManagedObject::UidRule { .. } => {
            Ok(list_rules()?.iter().any(|rule| rule.matches(object)))
        }
    }
}

#[cfg(target_os = "linux")]
fn add_arguments(object: &ManagedObject) -> Vec<String> {
    match object {
        ManagedObject::Route {
            table,
            destination,
            interface,
            protocol,
        } => vec![
            "-4".into(),
            "route".into(),
            "add".into(),
            "table".into(),
            table.to_string(),
            route_destination(destination).into(),
            "dev".into(),
            interface.clone(),
            "proto".into(),
            protocol.to_string(),
        ],
        ManagedObject::Rule {
            priority,
            source,
            destination,
            incoming_interface,
            lookup,
            protocol,
        } => {
            let mut arguments = vec![
                "-4".into(),
                "rule".into(),
                "add".into(),
                "priority".into(),
                priority.to_string(),
            ];
            if let Some(source) = source {
                arguments.extend(["from".into(), source.clone()]);
            }
            if let Some(interface) = incoming_interface {
                arguments.extend(["iif".into(), interface.clone()]);
            }
            arguments.extend([
                "to".into(),
                destination.clone(),
                "lookup".into(),
                lookup.to_string(),
                "protocol".into(),
                protocol.to_string(),
            ]);
            arguments
        }
        ManagedObject::UidRule {
            priority,
            uid_start,
            uid_end,
            lookup,
            protocol,
        } => vec![
            "-4".into(),
            "rule".into(),
            "add".into(),
            "priority".into(),
            priority.to_string(),
            "uidrange".into(),
            format!("{uid_start}-{uid_end}"),
            "lookup".into(),
            lookup.to_string(),
            "protocol".into(),
            protocol.to_string(),
        ],
    }
}

#[cfg(target_os = "linux")]
fn delete_arguments(object: &ManagedObject) -> Vec<String> {
    let mut arguments = add_arguments(object);
    if let Some(operation) = arguments.get_mut(2) {
        *operation = "del".into();
    }
    arguments
}

#[cfg(target_os = "linux")]
fn route_destination(destination: &str) -> &str {
    if destination == "0.0.0.0/0" {
        "default"
    } else {
        destination
    }
}

#[cfg(target_os = "linux")]
fn display_object(object: &ManagedObject) -> String {
    match object {
        ManagedObject::Route {
            table,
            destination,
            interface,
            protocol,
        } => format!("route table {table} {destination} dev {interface} protocol {protocol}"),
        ManagedObject::Rule {
            priority,
            source,
            destination,
            incoming_interface,
            lookup,
            protocol,
        } => {
            format!(
                "rule priority {priority} from {} iif {} to {destination} lookup {lookup} protocol {protocol}",
                source.as_deref().unwrap_or("all"),
                incoming_interface.as_deref().unwrap_or("any")
            )
        }
        ManagedObject::UidRule {
            priority,
            uid_start,
            uid_end,
            lookup,
            protocol,
        } => format!(
            "rule priority {priority} uidrange {uid_start}-{uid_end} lookup {lookup} protocol {protocol}"
        ),
    }
}

#[cfg(target_os = "linux")]
fn run_ip(arguments: &[String]) -> Result<Output> {
    let output = invoke_ip(arguments)?;
    ensure!(
        output.status.success(),
        "ip {} failed ({}): stdout={} stderr={}",
        arguments.join(" "),
        output.status,
        bounded_output(&output.stdout),
        bounded_output(&output.stderr)
    );
    Ok(output)
}

#[cfg(target_os = "linux")]
fn invoke_ip(arguments: &[String]) -> Result<Output> {
    Command::new("ip")
        .env("LC_ALL", "C")
        .args(arguments)
        .output()
        .with_context(|| format!("run ip {} (install iproute2)", arguments.join(" ")))
}

#[cfg(target_os = "linux")]
fn run_ip_json(arguments: &[String]) -> Result<Vec<serde_json::Value>> {
    let output = run_ip(arguments)?;
    serde_json::from_slice(&output.stdout)
        .with_context(|| format!("parse ip {} JSON", arguments.join(" ")))
}

#[cfg(target_os = "linux")]
fn list_route_table_json(arguments: &[String]) -> Result<Vec<serde_json::Value>> {
    let output = invoke_ip(arguments)?;
    if !output.status.success()
        && output.status.code() == Some(2)
        && bounded_output(&output.stderr).contains("FIB table does not exist")
    {
        return Ok(Vec::new());
    }
    ensure!(
        output.status.success(),
        "ip {} failed ({}): stdout={} stderr={}",
        arguments.join(" "),
        output.status,
        bounded_output(&output.stdout),
        bounded_output(&output.stderr)
    );
    serde_json::from_slice(&output.stdout)
        .with_context(|| format!("parse ip {} JSON", arguments.join(" ")))
}

#[cfg(target_os = "linux")]
fn bounded_output(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(4096)])
        .trim()
        .to_string()
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct KernelRoute {
    table: u32,
    destination: String,
    interface: Option<String>,
    protocol: Option<u32>,
}

#[cfg(target_os = "linux")]
impl KernelRoute {
    fn matches(&self, object: &ManagedObject) -> bool {
        matches!(
            object,
            ManagedObject::Route {
                table,
                destination,
                interface,
                protocol,
            } if self.table == *table
                && self.destination == *destination
                && self.interface.as_deref() == Some(interface)
                && self.protocol == Some(u32::from(*protocol))
        )
    }
}

#[cfg(target_os = "linux")]
fn list_routes(table: u32) -> Result<Vec<KernelRoute>> {
    let arguments = vec![
        "-json".into(),
        "-4".into(),
        "route".into(),
        "show".into(),
        "table".into(),
        table.to_string(),
    ];
    let values = list_route_table_json(&arguments)?;
    Ok(values
        .into_iter()
        .map(|value| KernelRoute {
            table,
            destination: match value.get("dst").and_then(serde_json::Value::as_str) {
                Some("default") | None => "0.0.0.0/0".into(),
                Some(destination) => destination.into(),
            },
            interface: value
                .get("dev")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
            protocol: numeric_value(value.get("protocol")),
        })
        .collect())
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct KernelRule {
    priority: u32,
    source: String,
    destination: String,
    incoming_interface: Option<String>,
    uid_start: Option<u32>,
    uid_end: Option<u32>,
    lookup: Option<u32>,
    protocol: Option<u32>,
}

#[cfg(target_os = "linux")]
impl KernelRule {
    fn matches(&self, object: &ManagedObject) -> bool {
        match object {
            ManagedObject::Rule {
                priority,
                source,
                destination,
                incoming_interface,
                lookup,
                protocol,
            } => {
                self.priority == *priority
                    && self.source == source.as_deref().unwrap_or("0.0.0.0/0")
                    && self.destination == *destination
                    && self.incoming_interface.as_deref() == incoming_interface.as_deref()
                    && self.uid_start.is_none()
                    && self.uid_end.is_none()
                    && self.lookup == Some(*lookup)
                    && self.protocol == Some(u32::from(*protocol))
            }
            ManagedObject::UidRule {
                priority,
                uid_start,
                uid_end,
                lookup,
                protocol,
            } => {
                self.priority == *priority
                    && self.uid_start == Some(*uid_start)
                    && self.uid_end == Some(*uid_end)
                    && self.lookup == Some(*lookup)
                    && self.protocol == Some(u32::from(*protocol))
            }
            ManagedObject::Route { .. } => false,
        }
    }
}

#[cfg(target_os = "linux")]
fn list_rules() -> Result<Vec<KernelRule>> {
    let arguments = vec!["-json".into(), "-4".into(), "rule".into(), "show".into()];
    let values = run_ip_json(&arguments)?;
    Ok(values
        .into_iter()
        .filter_map(|value| {
            Some(KernelRule {
                priority: numeric_value(value.get("priority"))?,
                source: rule_prefix(&value, "src", "srclen"),
                destination: rule_destination(&value),
                incoming_interface: value
                    .get("iif")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string),
                uid_start: numeric_value(value.get("uid_start")),
                uid_end: numeric_value(value.get("uid_end")),
                lookup: table_value(value.get("table")),
                protocol: numeric_value(value.get("protocol")),
            })
        })
        .collect())
}

#[cfg(target_os = "linux")]
fn rule_destination(value: &serde_json::Value) -> String {
    rule_prefix(value, "dst", "dstlen")
}

#[cfg(target_os = "linux")]
fn rule_prefix(value: &serde_json::Value, address_key: &str, length_key: &str) -> String {
    let Some(address) = value.get(address_key).and_then(serde_json::Value::as_str) else {
        return "0.0.0.0/0".into();
    };
    if address == "all" {
        return "0.0.0.0/0".into();
    }
    if address.contains('/') {
        return address.into();
    }
    let prefix = numeric_value(value.get(length_key)).unwrap_or(32);
    format!("{address}/{prefix}")
}

#[cfg(target_os = "linux")]
fn numeric_value(value: Option<&serde_json::Value>) -> Option<u32> {
    value.and_then(|value| match value {
        serde_json::Value::Number(number) => {
            number.as_u64().and_then(|value| value.try_into().ok())
        }
        serde_json::Value::String(value) => value.parse().ok(),
        _ => None,
    })
}

#[cfg(target_os = "linux")]
fn table_value(value: Option<&serde_json::Value>) -> Option<u32> {
    match value? {
        serde_json::Value::Number(number) => number.as_u64()?.try_into().ok(),
        serde_json::Value::String(value) if value == "main" => Some(MAIN_ROUTE_TABLE),
        serde_json::Value::String(value) if value == "local" => Some(255),
        serde_json::Value::String(value) if value == "default" => Some(253),
        serde_json::Value::String(value) => value.parse().ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    use crate::runtime::capture::gateway::GatewayConfig;
    use std::collections::BTreeSet;
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[derive(Default)]
    struct FakeState {
        objects: BTreeSet<ManagedObject>,
        add_calls: usize,
        delete_calls: usize,
        fail_add_call: Option<usize>,
    }

    #[derive(Clone, Default)]
    struct FakeOps(Arc<Mutex<FakeState>>);

    impl RouteOps for FakeOps {
        fn check_available(
            &self,
            _desired: &[ManagedObject],
            _currently_owned: &[ManagedObject],
        ) -> Result<()> {
            Ok(())
        }

        fn add(&self, object: &ManagedObject) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            state.add_calls += 1;
            if state.fail_add_call == Some(state.add_calls) {
                bail!("injected add failure");
            }
            state.objects.insert(object.clone());
            Ok(())
        }

        fn delete(&self, object: &ManagedObject) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            state.delete_calls += 1;
            state.objects.remove(object);
            Ok(())
        }
    }

    fn profile(general: &str) -> Profile {
        parse_str(
            &format!("[General]\n{general}\n[Rule]\nFINAL,DIRECT\n"),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap()
    }

    fn temp_root(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "spike-linux-route-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn gateway(profile: &Profile) -> GatewayPlan {
        GatewayPlan::compile(profile, &GatewayConfig::default()).unwrap()
    }

    fn test_manager(root: &Path, profile: &Profile, ops: FakeOps) -> Result<LinuxRouteManager> {
        let profile_path = root.join("Profile.conf");
        std::fs::create_dir_all(root)?;
        std::fs::write(&profile_path, "[Rule]\nFINAL,DIRECT\n")?;
        let tun = TunDeviceConfig::default();
        let config = LinuxRouteConfig::default();
        let namespace_inode = 7;
        let effective_uid = 1000;
        let mut manager = LinuxRouteManager {
            profile_path: profile_path.clone(),
            state_path: route_state_path(
                &profile_path,
                &root.join("state"),
                namespace_inode,
                effective_uid,
            ),
            namespace_inode,
            effective_uid,
            tun,
            config,
            ops: Box::new(ops),
            current: None,
            _state_lock: None,
        };
        manager.recover_stale()?;
        let plan = ManagedRoutePlan::compile(
            profile,
            &manager.tun,
            manager.config,
            manager.effective_uid,
            &gateway(profile),
        )?;
        manager.apply_initial(plan)?;
        Ok(manager)
    }

    #[test]
    fn route_plan_orders_longest_prefix_and_preserves_include_override() {
        let profile = profile(
            "tun-excluded-routes = 10.0.0.0/8, 0.0.0.0/0\n\
                 tun-included-routes = 10.1.0.0/16",
        );
        let plan = ManagedRoutePlan::compile(
            &profile,
            &TunDeviceConfig::default(),
            LinuxRouteConfig::default(),
            1000,
            &gateway(&profile),
        )
        .unwrap();
        assert!(matches!(plan.objects[0], ManagedObject::Route { .. }));
        assert!(matches!(
            plan.objects[1],
            ManagedObject::UidRule {
                priority: DEFAULT_LINUX_ROUTE_PRIORITY,
                uid_start: 1000,
                uid_end: 1000,
                lookup: MAIN_ROUTE_TABLE,
                ..
            }
        ));
        let rules = plan
            .objects
            .iter()
            .filter_map(|object| match object {
                ManagedObject::Rule {
                    destination,
                    lookup,
                    ..
                } => Some((destination.as_str(), *lookup)),
                ManagedObject::Route { .. } | ManagedObject::UidRule { .. } => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            rules,
            vec![
                ("10.1.0.0/16", DEFAULT_LINUX_ROUTE_TABLE),
                ("10.0.0.0/8", MAIN_ROUTE_TABLE),
                ("0.0.0.0/0", MAIN_ROUTE_TABLE),
                ("0.0.0.0/0", DEFAULT_LINUX_ROUTE_TABLE),
            ]
        );
    }

    #[test]
    fn route_plan_scopes_forwarding_to_allowed_interfaces_and_sources() {
        let profile = profile("");
        let gateway = GatewayPlan::compile(
            &profile,
            &GatewayConfig {
                interfaces: vec!["eth0".into()],
                client_cidrs: vec!["192.168.0.0/16".into(), "10.0.0.0/8".into()],
            },
        )
        .unwrap();
        let plan = ManagedRoutePlan::compile(
            &profile,
            &TunDeviceConfig::default(),
            LinuxRouteConfig::default(),
            1000,
            &gateway,
        )
        .unwrap();
        let rules = plan
            .objects
            .iter()
            .filter_map(|object| match object {
                ManagedObject::Rule {
                    priority,
                    source,
                    destination,
                    incoming_interface,
                    lookup,
                    ..
                } => Some((
                    *priority,
                    source.as_deref(),
                    destination.as_str(),
                    incoming_interface.as_deref(),
                    *lookup,
                )),
                ManagedObject::Route { .. } | ManagedObject::UidRule { .. } => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            rules,
            vec![
                (
                    DEFAULT_LINUX_ROUTE_PRIORITY + 1,
                    None,
                    "0.0.0.0/0",
                    Some("lo"),
                    DEFAULT_LINUX_ROUTE_TABLE,
                ),
                (
                    DEFAULT_LINUX_ROUTE_PRIORITY + 2,
                    Some("10.0.0.0/8"),
                    "0.0.0.0/0",
                    Some("eth0"),
                    DEFAULT_LINUX_ROUTE_TABLE,
                ),
                (
                    DEFAULT_LINUX_ROUTE_PRIORITY + 3,
                    Some("192.168.0.0/16"),
                    "0.0.0.0/0",
                    Some("eth0"),
                    DEFAULT_LINUX_ROUTE_TABLE,
                ),
            ]
        );
    }

    #[test]
    fn route_journal_accepts_rules_written_before_gateway_scoping() {
        let object: ManagedObject = serde_json::from_str(
            r#"{
                "kind": "rule",
                "priority": 10001,
                "destination": "0.0.0.0/0",
                "lookup": 20260,
                "protocol": 242
            }"#,
        )
        .unwrap();
        assert!(matches!(
            object,
            ManagedObject::Rule {
                source: None,
                incoming_interface: None,
                ..
            }
        ));
        object.validate().unwrap();
    }

    #[test]
    fn route_journal_rejects_uid_rule_for_a_foreign_table() {
        let error = ManagedObject::UidRule {
            priority: DEFAULT_LINUX_ROUTE_PRIORITY,
            uid_start: 1000,
            uid_end: 1000,
            lookup: DEFAULT_LINUX_ROUTE_TABLE,
            protocol: SPIKE_ROUTE_PROTOCOL,
        }
        .validate()
        .unwrap_err();
        assert!(error.to_string().contains("main table"));
    }

    #[test]
    fn partial_initial_apply_is_rolled_back_and_journal_removed() {
        let root = temp_root("initial-failure");
        let ops = FakeOps::default();
        ops.0.lock().unwrap().fail_add_call = Some(2);
        let result = test_manager(&root, &profile(""), ops.clone());
        assert!(result.is_err());
        assert!(ops.0.lock().unwrap().objects.is_empty());
        let state_dir = root.join("state/linux-routes");
        assert!(!state_dir.exists() || std::fs::read_dir(state_dir).unwrap().next().is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_reload_restores_previous_kernel_plan() {
        let root = temp_root("reload-failure");
        let ops = FakeOps::default();
        let mut manager = test_manager(&root, &profile(""), ops.clone()).unwrap();
        let previous = ops.0.lock().unwrap().objects.clone();
        let next_add = ops.0.lock().unwrap().add_calls + 2;
        ops.0.lock().unwrap().fail_add_call = Some(next_add);
        let reloaded = profile("tun-excluded-routes = 10.0.0.0/8");
        let error = manager
            .reconcile(&reloaded, &gateway(&reloaded))
            .unwrap_err();
        assert!(error.to_string().contains("restored previous plan"));
        assert_eq!(ops.0.lock().unwrap().objects, previous);
        manager.rollback().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stale_journal_is_cleaned_before_idempotent_reapply() {
        let root = temp_root("recovery");
        let ops = FakeOps::default();
        let mut first = test_manager(&root, &profile(""), ops.clone()).unwrap();
        let active = first.current.take().unwrap();
        drop(first);
        assert_eq!(ops.0.lock().unwrap().objects.len(), active.objects.len());

        let mut recovered = test_manager(&root, &profile(""), ops.clone()).unwrap();
        assert!(ops.0.lock().unwrap().delete_calls >= active.objects.len());
        assert_eq!(ops.0.lock().unwrap().objects.len(), active.objects.len());
        recovered.rollback().unwrap();
        assert!(ops.0.lock().unwrap().objects.is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_route_state_lock_rejects_a_second_owner() {
        let root = temp_root("state-lock");
        let state_path = root.join("state/linux-routes/route.json");
        let first = acquire_state_lock(&state_path).unwrap();
        let error = acquire_state_lock(&state_path).unwrap_err();
        assert!(error.to_string().contains("another Spike process"));
        drop(first);
        let recovered = acquire_state_lock(&state_path).unwrap();
        drop(recovered);
        std::fs::remove_dir_all(root).unwrap();
    }
}
