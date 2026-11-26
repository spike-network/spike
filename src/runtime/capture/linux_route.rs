//! Transactional, opt-in Linux policy routing for the managed TUN device.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_variables))]

use crate::profile::Profile;
use crate::runtime::capture::CapturePlanReport;
use crate::runtime::capture::gateway::GatewayPlan;
use crate::runtime::capture::tun::TunDeviceConfig;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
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
        let mut ipv4_specific = Vec::new();
        for route in &capture.ipv4.included_routes {
            ipv4_specific.push((IpPrefix::from_str(route)?, config.table));
        }
        for route in &capture.ipv4.excluded_routes {
            ipv4_specific.push((IpPrefix::from_str(route)?, MAIN_ROUTE_TABLE));
        }
        sort_specific_routes(&mut ipv4_specific);
        let mut ipv6_specific = Vec::new();
        if tun.ipv6_address.is_some() {
            for route in &capture.ipv6.included_routes {
                ipv6_specific.push((IpPrefix::from_str(route)?, config.table));
            }
            for route in &capture.ipv6.excluded_routes {
                ipv6_specific.push((IpPrefix::from_str(route)?, MAIN_ROUTE_TABLE));
            }
            sort_specific_routes(&mut ipv6_specific);
        }

        let ipv4_rules_per_scope = ipv4_specific.len().saturating_add(1);
        let ipv4_gateway_scopes = gateway
            .interfaces
            .len()
            .saturating_mul(gateway.ipv4_client_cidrs().count());
        let ipv4_scope_count = 1_usize.saturating_add(ipv4_gateway_scopes);
        let ipv4_rules =
            1_usize.saturating_add(ipv4_rules_per_scope.saturating_mul(ipv4_scope_count));
        let ipv6_rules = if tun.ipv6_address.is_some() {
            let ipv6_rules_per_scope = ipv6_specific.len().saturating_add(1);
            let ipv6_gateway_scopes = gateway
                .interfaces
                .len()
                .saturating_mul(gateway.ipv6_client_cidrs().count());
            1_usize
                .saturating_add(ipv6_rules_per_scope.saturating_mul(1_usize + ipv6_gateway_scopes))
        } else {
            0
        };
        let managed_rules = ipv4_rules.saturating_add(ipv6_rules);
        ensure!(
            managed_rules <= MAX_MANAGED_RULES,
            "TUN auto-route gateway plan needs {managed_rules} policy rules; maximum is {MAX_MANAGED_RULES}"
        );
        let ipv4_last_priority = config
            .priority
            .checked_add(u32::try_from(ipv4_rules.saturating_sub(1))?)
            .context("TUN route priority range overflow")?;
        let ipv6_last_priority = config
            .priority
            .checked_add(u32::try_from(ipv6_rules.saturating_sub(1))?)
            .context("TUN IPv6 route priority range overflow")?;
        ensure!(
            ipv4_last_priority <= LAST_POLICY_PRIORITY
                && ipv6_last_priority <= LAST_POLICY_PRIORITY,
            "TUN route priority range {}..={} would run after Linux's main-table rule",
            config.priority,
            ipv4_last_priority.max(ipv6_last_priority)
        );

        let mut objects = Vec::with_capacity(managed_rules + 2);
        objects.push(ManagedObject::Route {
            family: AddressFamily::Ipv4,
            table: config.table,
            destination: IpPrefix::IPV4_DEFAULT.to_string(),
            interface: tun.name.clone(),
            protocol: SPIKE_ROUTE_PROTOCOL,
        });
        objects.push(ManagedObject::UidRule {
            family: AddressFamily::Ipv4,
            priority: config.priority,
            uid_start: effective_uid,
            uid_end: effective_uid,
            incoming_interface: Some("lo".into()),
            lookup: MAIN_ROUTE_TABLE,
            protocol: SPIKE_ROUTE_PROTOCOL,
        });
        let mut scopes = vec![("lo".to_string(), None)];
        for interface in &gateway.interfaces {
            for source in gateway.ipv4_client_cidrs() {
                scopes.push((
                    interface.clone(),
                    (source != "0.0.0.0/0").then(|| source.to_string()),
                ));
            }
        }
        let mut ipv4_priority = config.priority + 1;
        for (incoming_interface, source) in scopes {
            for (destination, lookup) in &ipv4_specific {
                objects.push(ManagedObject::Rule {
                    family: AddressFamily::Ipv4,
                    priority: ipv4_priority,
                    source: source.clone(),
                    destination: destination.to_string(),
                    incoming_interface: Some(incoming_interface.clone()),
                    lookup: *lookup,
                    protocol: SPIKE_ROUTE_PROTOCOL,
                });
                ipv4_priority += 1;
            }
            objects.push(ManagedObject::Rule {
                family: AddressFamily::Ipv4,
                priority: ipv4_priority,
                source,
                destination: IpPrefix::IPV4_DEFAULT.to_string(),
                incoming_interface: Some(incoming_interface),
                lookup: config.table,
                protocol: SPIKE_ROUTE_PROTOCOL,
            });
            ipv4_priority += 1;
        }
        debug_assert_eq!(ipv4_priority - 1, ipv4_last_priority);

        if tun.ipv6_address.is_some() {
            objects.push(ManagedObject::Route {
                family: AddressFamily::Ipv6,
                table: config.table,
                destination: IpPrefix::IPV6_DEFAULT.to_string(),
                interface: tun.name.clone(),
                protocol: SPIKE_ROUTE_PROTOCOL,
            });
            objects.push(ManagedObject::UidRule {
                family: AddressFamily::Ipv6,
                priority: config.priority,
                uid_start: effective_uid,
                uid_end: effective_uid,
                incoming_interface: Some("lo".into()),
                lookup: MAIN_ROUTE_TABLE,
                protocol: SPIKE_ROUTE_PROTOCOL,
            });
            let mut scopes = vec![("lo".to_string(), None)];
            for interface in &gateway.interfaces {
                for source in gateway.ipv6_client_cidrs() {
                    scopes.push((
                        interface.clone(),
                        (source != "::/0").then(|| source.to_string()),
                    ));
                }
            }
            let mut ipv6_priority = config.priority + 1;
            for (incoming_interface, source) in scopes {
                for (destination, lookup) in &ipv6_specific {
                    objects.push(ManagedObject::Rule {
                        family: AddressFamily::Ipv6,
                        priority: ipv6_priority,
                        source: source.clone(),
                        destination: destination.to_string(),
                        incoming_interface: Some(incoming_interface.clone()),
                        lookup: *lookup,
                        protocol: SPIKE_ROUTE_PROTOCOL,
                    });
                    ipv6_priority += 1;
                }
                objects.push(ManagedObject::Rule {
                    family: AddressFamily::Ipv6,
                    priority: ipv6_priority,
                    source,
                    destination: IpPrefix::IPV6_DEFAULT.to_string(),
                    incoming_interface: Some(incoming_interface),
                    lookup: config.table,
                    protocol: SPIKE_ROUTE_PROTOCOL,
                });
                ipv6_priority += 1;
            }
            debug_assert_eq!(ipv6_priority - 1, ipv6_last_priority);
        }
        Ok(Self { objects })
    }
}

fn sort_specific_routes(routes: &mut [(IpPrefix, u32)]) {
    routes.sort_by(|(left, left_table), (right, right_table)| {
        right
            .prefix()
            .cmp(&left.prefix())
            .then_with(|| left.cmp(right))
            .then_with(|| left_table.cmp(right_table))
    });
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum AddressFamily {
    #[default]
    Ipv4,
    Ipv6,
}

impl AddressFamily {
    fn ip_flag(self) -> &'static str {
        match self {
            Self::Ipv4 => "-4",
            Self::Ipv6 => "-6",
        }
    }

    fn default_prefix(self) -> &'static str {
        match self {
            Self::Ipv4 => "0.0.0.0/0",
            Self::Ipv6 => "::/0",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum ManagedObject {
    Route {
        #[serde(default)]
        family: AddressFamily,
        table: u32,
        destination: String,
        interface: String,
        protocol: u8,
    },
    Rule {
        #[serde(default)]
        family: AddressFamily,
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
        #[serde(default)]
        family: AddressFamily,
        priority: u32,
        uid_start: u32,
        uid_end: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        incoming_interface: Option<String>,
        lookup: u32,
        protocol: u8,
    },
}

impl ManagedObject {
    fn family(&self) -> AddressFamily {
        match self {
            Self::Route { family, .. }
            | Self::Rule { family, .. }
            | Self::UidRule { family, .. } => *family,
        }
    }

    fn validate(&self) -> Result<()> {
        match self {
            Self::Route {
                family,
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
                    destination.parse::<IpPrefix>()?.family() == *family
                        && destination.parse::<IpPrefix>()?.to_string() == *destination,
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
                family,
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
                    destination.parse::<IpPrefix>()?.family() == *family
                        && destination.parse::<IpPrefix>()?.to_string() == *destination,
                    "route journal contains a non-canonical destination"
                );
                if let Some(source) = source {
                    ensure!(
                        source.parse::<IpPrefix>()?.family() == *family
                            && source.parse::<IpPrefix>()?.to_string() == *source,
                        "route journal contains a non-canonical source"
                    );
                }
                if let Some(interface) = incoming_interface {
                    ensure_valid_interface(interface, "route journal rule")?;
                }
            }
            Self::UidRule {
                family: _,
                priority,
                uid_start,
                uid_end,
                incoming_interface,
                lookup,
                protocol,
            } => {
                ensure!(
                    (1..=LAST_POLICY_PRIORITY).contains(priority),
                    "route journal contains an invalid rule priority"
                );
                ensure!(uid_start == uid_end, "route journal contains a UID range");
                ensure!(
                    incoming_interface
                        .as_deref()
                        .is_none_or(|interface| interface == "lo"),
                    "route journal UID rule contains a non-loopback input interface"
                );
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
struct IpPrefix {
    network: IpAddr,
    prefix: u8,
}

impl IpPrefix {
    const IPV4_DEFAULT: Self = Self {
        network: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        prefix: 0,
    };

    const IPV6_DEFAULT: Self = Self {
        network: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        prefix: 0,
    };

    fn family(self) -> AddressFamily {
        match self.network {
            IpAddr::V4(_) => AddressFamily::Ipv4,
            IpAddr::V6(_) => AddressFamily::Ipv6,
        }
    }

    fn prefix(self) -> u8 {
        self.prefix
    }
}

impl FromStr for IpPrefix {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let (address, prefix) = value
            .trim()
            .split_once('/')
            .context("managed route must use IP CIDR notation")?;
        let address = address
            .parse::<IpAddr>()
            .with_context(|| format!("managed route `{value}` is not an IP address"))?;
        let prefix = prefix
            .parse::<u8>()
            .with_context(|| format!("managed route `{value}` has an invalid prefix"))?;
        let max_prefix = if address.is_ipv4() { 32 } else { 128 };
        ensure!(
            prefix <= max_prefix,
            "managed route prefix exceeds {max_prefix}"
        );
        let canonical = match address {
            IpAddr::V4(address) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                IpAddr::V4(Ipv4Addr::from(u32::from(address) & mask))
            }
            IpAddr::V6(address) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                IpAddr::V6(Ipv6Addr::from(u128::from(address) & mask))
            }
        };
        ensure!(
            canonical == address,
            "managed route `{value}` is not canonical"
        );
        Ok(Self {
            network: canonical,
            prefix,
        })
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.network, self.prefix)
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

    fn add_all(&self, objects: &[ManagedObject]) -> Result<()> {
        for object in objects {
            self.add(object)?;
        }
        Ok(())
    }

    fn delete_all(&self, objects: &[ManagedObject]) -> Result<()> {
        let mut first_error = None;
        for object in objects.iter().rev() {
            if let Err(error) = self.delete(object)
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
}

pub struct LinuxRouteManager {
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
    pub(crate) fn recover_owned_state(profile_path: &Path, state_root: &Path) -> Result<bool> {
        #[cfg(not(target_os = "linux"))]
        bail!("Linux TUN route recovery is supported only on Linux");
        #[cfg(target_os = "linux")]
        {
            let namespace_inode = network_namespace_inode()?;
            let effective_uid = effective_uid();
            let state_path =
                route_state_path(profile_path, state_root, namespace_inode, effective_uid);
            let _state_lock = acquire_state_lock(&state_path)?;
            recover_route_state(
                profile_path,
                &state_path,
                namespace_inode,
                effective_uid,
                &IpRouteOps,
            )
        }
    }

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
        let removed = difference_objects(&old.objects, &desired.objects);
        let added = difference_objects(&desired.objects, &old.objects);
        self.write_journal(&cleanup)?;

        if let Err(error) = self.delete_objects(&removed) {
            return self.restore_previous(&old, &cleanup, error);
        }
        if let Err(error) = self.add_objects(&added) {
            return self.restore_previous(&old, &cleanup, error);
        }
        if let Err(error) = self.write_journal(&desired.objects) {
            return self.restore_previous(&old, &cleanup, error);
        }
        let removed_count = removed.len();
        let added_count = added.len();
        let unchanged_count = desired.objects.len().saturating_sub(added_count);
        self.current = Some(desired);
        tracing::info!(
            interface = %self.tun.name,
            table = self.config.table,
            priority = self.config.priority,
            removed = removed_count,
            added = added_count,
            unchanged = unchanged_count,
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
        recover_route_state(
            &self.profile_path,
            &self.state_path,
            self.namespace_inode,
            self.effective_uid,
            self.ops.as_ref(),
        )?;
        Ok(())
    }

    fn add_objects(&self, objects: &[ManagedObject]) -> Result<()> {
        self.ops.add_all(objects)
    }

    fn delete_objects(&self, objects: &[ManagedObject]) -> Result<()> {
        delete_route_objects(self.ops.as_ref(), objects)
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

fn recover_route_state(
    profile_path: &Path,
    state_path: &Path,
    namespace_inode: u64,
    effective_uid: u32,
    ops: &dyn RouteOps,
) -> Result<bool> {
    let Some(journal) = read_journal(state_path)? else {
        return Ok(false);
    };
    ensure!(
        journal.namespace_inode == namespace_inode,
        "route recovery journal belongs to network namespace inode {}, current is {}",
        journal.namespace_inode,
        namespace_inode
    );
    ensure!(
        journal.effective_uid == effective_uid,
        "route recovery journal belongs to uid {}, current is {}",
        journal.effective_uid,
        effective_uid
    );
    for object in &journal.objects {
        object.validate()?;
        if let ManagedObject::UidRule {
            uid_start, uid_end, ..
        } = object
        {
            ensure!(
                *uid_start == effective_uid && *uid_end == effective_uid,
                "route recovery journal contains a foreign UID rule"
            );
        }
    }
    delete_route_objects(ops, &journal.objects)
        .with_context(|| format!("recover stale routes from {}", state_path.display()))?;
    remove_state_file(state_path)?;
    tracing::warn!(
        profile = %profile_path.display(),
        journal = %state_path.display(),
        objects = journal.objects.len(),
        "recovered stale Linux route plan"
    );
    Ok(true)
}

fn delete_route_objects(ops: &dyn RouteOps, objects: &[ManagedObject]) -> Result<()> {
    ops.delete_all(objects)
}

fn union_objects(left: &[ManagedObject], right: &[ManagedObject]) -> Vec<ManagedObject> {
    let mut seen = BTreeSet::new();
    left.iter()
        .chain(right)
        .filter(|object| seen.insert((*object).clone()))
        .cloned()
        .collect()
}

fn difference_objects(left: &[ManagedObject], right: &[ManagedObject]) -> Vec<ManagedObject> {
    let right = right.iter().collect::<BTreeSet<_>>();
    left.iter()
        .filter(|object| !right.contains(object))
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
mod ip_ops;
#[cfg(target_os = "linux")]
use ip_ops::*;

#[cfg(test)]
mod tests;
