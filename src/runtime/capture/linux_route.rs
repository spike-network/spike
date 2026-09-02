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
#[cfg(target_os = "linux")]
use std::process::{Command, Output, Stdio};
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
struct IpRouteOps;

#[cfg(target_os = "linux")]
impl RouteOps for IpRouteOps {
    fn check_available(
        &self,
        desired: &[ManagedObject],
        currently_owned: &[ManagedObject],
    ) -> Result<()> {
        let route_tables = desired
            .iter()
            .filter_map(|object| match object {
                ManagedObject::Route { family, table, .. } => Some((*family, *table)),
                ManagedObject::Rule { .. } | ManagedObject::UidRule { .. } => None,
            })
            .collect::<BTreeSet<_>>();
        for (family, table) in route_tables {
            for route in list_routes(family, table)? {
                ensure!(
                    currently_owned.iter().any(|object| route.matches(object)),
                    "{} route table {table} contains a non-Spike route; choose another --tun-route-table",
                    family.ip_flag()
                );
            }
        }
        let priorities = desired
            .iter()
            .filter_map(|object| match object {
                ManagedObject::Rule {
                    family, priority, ..
                }
                | ManagedObject::UidRule {
                    family, priority, ..
                } => Some((*family, *priority)),
                ManagedObject::Route { .. } => None,
            })
            .collect::<BTreeSet<_>>();
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            for rule in list_rules(family)? {
                if priorities.contains(&(family, rule.priority)) {
                    ensure!(
                        currently_owned.iter().any(|object| rule.matches(object)),
                        "{} policy rule priority {} is occupied; choose another --tun-route-priority",
                        family.ip_flag(),
                        rule.priority
                    );
                }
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

    fn add_all(&self, objects: &[ManagedObject]) -> Result<()> {
        let existing = existing_managed_objects(objects)?;
        let missing = objects
            .iter()
            .filter(|object| !existing.contains(*object))
            .cloned()
            .collect::<Vec<_>>();
        run_ip_batch(&missing, add_arguments, "add")
    }

    fn delete_all(&self, objects: &[ManagedObject]) -> Result<()> {
        for _ in 0..MAX_DELETE_ATTEMPTS {
            let existing = existing_managed_objects(objects)?;
            if existing.is_empty() {
                return Ok(());
            }
            let existing = objects
                .iter()
                .rev()
                .filter(|object| existing.contains(*object))
                .cloned()
                .collect::<Vec<_>>();
            run_ip_batch(&existing, delete_arguments, "delete")?;
        }
        let remaining = existing_managed_objects(objects)?;
        bail!(
            "{} managed route objects still exist after {MAX_DELETE_ATTEMPTS} delete attempts",
            remaining.len()
        )
    }
}

#[cfg(target_os = "linux")]
fn existing_managed_objects(objects: &[ManagedObject]) -> Result<BTreeSet<ManagedObject>> {
    let route_tables = objects
        .iter()
        .filter_map(|object| match object {
            ManagedObject::Route { family, table, .. } => Some((*family, *table)),
            ManagedObject::Rule { .. } | ManagedObject::UidRule { .. } => None,
        })
        .collect::<BTreeSet<_>>();
    let mut routes = Vec::new();
    for (family, table) in route_tables {
        routes.extend(list_routes(family, table)?);
    }
    let rule_families = objects
        .iter()
        .filter_map(|object| match object {
            ManagedObject::Rule { family, .. } | ManagedObject::UidRule { family, .. } => {
                Some(*family)
            }
            ManagedObject::Route { .. } => None,
        })
        .collect::<BTreeSet<_>>();
    let mut rules = Vec::new();
    for family in rule_families {
        rules.extend(list_rules(family)?);
    }
    Ok(objects
        .iter()
        .filter(|object| {
            routes.iter().any(|route| route.matches(object))
                || rules.iter().any(|rule| rule.matches(object))
        })
        .cloned()
        .collect())
}

#[cfg(target_os = "linux")]
fn object_exists(object: &ManagedObject) -> Result<bool> {
    match object {
        ManagedObject::Route { family, table, .. } => Ok(list_routes(*family, *table)?
            .iter()
            .any(|route| route.matches(object))),
        ManagedObject::Rule { family, .. } | ManagedObject::UidRule { family, .. } => {
            Ok(list_rules(*family)?.iter().any(|rule| rule.matches(object)))
        }
    }
}

#[cfg(target_os = "linux")]
fn add_arguments(object: &ManagedObject) -> Vec<String> {
    match object {
        ManagedObject::Route {
            family,
            table,
            destination,
            interface,
            protocol,
        } => vec![
            family.ip_flag().into(),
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
            family,
            priority,
            source,
            destination,
            incoming_interface,
            lookup,
            protocol,
        } => {
            let mut arguments = vec![
                family.ip_flag().into(),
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
            family,
            priority,
            uid_start,
            uid_end,
            incoming_interface,
            lookup,
            protocol,
        } => {
            let mut arguments = vec![
                family.ip_flag().into(),
                "rule".into(),
                "add".into(),
                "priority".into(),
                priority.to_string(),
            ];
            if let Some(interface) = incoming_interface {
                arguments.extend(["iif".into(), interface.clone()]);
            }
            arguments.extend([
                "uidrange".into(),
                format!("{uid_start}-{uid_end}"),
                "lookup".into(),
                lookup.to_string(),
                "protocol".into(),
                protocol.to_string(),
            ]);
            arguments
        }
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
    if matches!(destination, "0.0.0.0/0" | "::/0") {
        "default"
    } else {
        destination
    }
}

#[cfg(target_os = "linux")]
fn display_object(object: &ManagedObject) -> String {
    match object {
        ManagedObject::Route {
            family,
            table,
            destination,
            interface,
            protocol,
        } => format!(
            "{} route table {table} {destination} dev {interface} protocol {protocol}",
            family.ip_flag()
        ),
        ManagedObject::Rule {
            family,
            priority,
            source,
            destination,
            incoming_interface,
            lookup,
            protocol,
        } => {
            format!(
                "{} rule priority {priority} from {} iif {} to {destination} lookup {lookup} protocol {protocol}",
                family.ip_flag(),
                source.as_deref().unwrap_or("all"),
                incoming_interface.as_deref().unwrap_or("any")
            )
        }
        ManagedObject::UidRule {
            family,
            priority,
            uid_start,
            uid_end,
            incoming_interface,
            lookup,
            protocol,
        } => format!(
            "{} rule priority {priority} iif {} uidrange {uid_start}-{uid_end} lookup {lookup} protocol {protocol}",
            family.ip_flag(),
            incoming_interface.as_deref().unwrap_or("any")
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
fn run_ip_batch(
    objects: &[ManagedObject],
    build_arguments: fn(&ManagedObject) -> Vec<String>,
    operation: &str,
) -> Result<()> {
    if objects.is_empty() {
        return Ok(());
    }

    let mut start = 0;
    while start < objects.len() {
        let family = objects[start].family();
        let end = objects[start..]
            .iter()
            .position(|object| object.family() != family)
            .map_or(objects.len(), |offset| start + offset);
        run_ip_family_batch(family, &objects[start..end], build_arguments, operation)?;
        start = end;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_ip_family_batch(
    family: AddressFamily,
    objects: &[ManagedObject],
    build_arguments: fn(&ManagedObject) -> Vec<String>,
    operation: &str,
) -> Result<()> {
    let mut script = String::new();
    for object in objects {
        let arguments = build_arguments(object);
        ensure!(
            arguments.first().map(String::as_str) == Some(family.ip_flag()),
            "ip batch contains mixed address families"
        );
        let line = arguments
            .into_iter()
            .skip(1)
            .map(|argument| quote_ip_batch_argument(&argument))
            .collect::<Result<Vec<_>>>()?
            .join(" ");
        script.push_str(&line);
        script.push('\n');
    }
    let mut child = Command::new("ip")
        .env("LC_ALL", "C")
        .args([family.ip_flag(), "-force", "-batch", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("run ip batch {operation} (install iproute2)"))?;
    child
        .stdin
        .take()
        .context("ip batch stdin is unavailable")?
        .write_all(script.as_bytes())
        .with_context(|| format!("write ip batch {operation}"))?;
    let output = child
        .wait_with_output()
        .with_context(|| format!("wait for ip batch {operation}"))?;
    ensure!(
        output.status.success(),
        "ip batch {operation} failed ({}): stdout={} stderr={}",
        output.status,
        bounded_output(&output.stdout),
        bounded_output(&output.stderr)
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn quote_ip_batch_argument(argument: &str) -> Result<String> {
    ensure!(
        !argument.contains(['\n', '\r', '\0']),
        "ip batch argument contains a line delimiter"
    );
    Ok(format!(
        "\"{}\"",
        argument.replace('\\', "\\\\").replace('"', "\\\"")
    ))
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
    family: AddressFamily,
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
                family,
                table,
                destination,
                interface,
                protocol,
            } if self.family == *family
                && self.table == *table
                && self.destination == *destination
                && self.interface.as_deref() == Some(interface)
                && self.protocol == Some(u32::from(*protocol))
        )
    }
}

#[cfg(target_os = "linux")]
fn list_routes(family: AddressFamily, table: u32) -> Result<Vec<KernelRoute>> {
    let arguments = vec![
        "-json".into(),
        family.ip_flag().into(),
        "route".into(),
        "show".into(),
        "table".into(),
        table.to_string(),
    ];
    let values = list_route_table_json(&arguments)?;
    Ok(values
        .into_iter()
        .map(|value| KernelRoute {
            family,
            table,
            destination: match value.get("dst").and_then(serde_json::Value::as_str) {
                Some("default") | None => family.default_prefix().into(),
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
    family: AddressFamily,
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
                family,
                priority,
                source,
                destination,
                incoming_interface,
                lookup,
                protocol,
            } => {
                self.family == *family
                    && self.priority == *priority
                    && self.source == source.as_deref().unwrap_or(family.default_prefix())
                    && self.destination == *destination
                    && self.incoming_interface.as_deref() == incoming_interface.as_deref()
                    && self.uid_start.is_none()
                    && self.uid_end.is_none()
                    && self.lookup == Some(*lookup)
                    && self.protocol == Some(u32::from(*protocol))
            }
            ManagedObject::UidRule {
                family,
                priority,
                uid_start,
                uid_end,
                incoming_interface,
                lookup,
                protocol,
            } => {
                self.family == *family
                    && self.priority == *priority
                    && self.source == family.default_prefix()
                    && self.destination == family.default_prefix()
                    && self.incoming_interface.as_deref() == incoming_interface.as_deref()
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
fn list_rules(family: AddressFamily) -> Result<Vec<KernelRule>> {
    let arguments = vec![
        "-json".into(),
        family.ip_flag().into(),
        "rule".into(),
        "show".into(),
    ];
    let values = run_ip_json(&arguments)?;
    Ok(values
        .into_iter()
        .filter_map(|value| {
            Some(KernelRule {
                family,
                priority: numeric_value(value.get("priority"))?,
                source: rule_prefix(family, &value, "src", "srclen"),
                destination: rule_destination(family, &value),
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
fn rule_destination(family: AddressFamily, value: &serde_json::Value) -> String {
    rule_prefix(family, value, "dst", "dstlen")
}

#[cfg(target_os = "linux")]
fn rule_prefix(
    family: AddressFamily,
    value: &serde_json::Value,
    address_key: &str,
    length_key: &str,
) -> String {
    let Some(address) = value.get(address_key).and_then(serde_json::Value::as_str) else {
        return family.default_prefix().into();
    };
    if address == "all" {
        return family.default_prefix().into();
    }
    if address.contains('/') {
        return address.into();
    }
    let prefix = numeric_value(value.get(length_key)).unwrap_or(match family {
        AddressFamily::Ipv4 => 32,
        AddressFamily::Ipv6 => 128,
    });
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
            &plan.objects[1],
            ManagedObject::UidRule {
                priority: DEFAULT_LINUX_ROUTE_PRIORITY,
                uid_start: 1000,
                uid_end: 1000,
                incoming_interface: Some(interface),
                lookup: MAIN_ROUTE_TABLE,
                ..
            } if interface == "lo"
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
    fn route_plan_adds_family_scoped_ipv6_route_rules_and_uid_exclusion() {
        let profile = profile(
            "ipv6-vif=always\n\
             tun-included-routes=2001:db8:1::/48\n\
             tun-excluded-routes=2001:db8::/32",
        );
        let tun = TunDeviceConfig {
            ipv6_address: Some("fd00:6152::1/64".parse().unwrap()),
            ..TunDeviceConfig::default()
        };
        let plan = ManagedRoutePlan::compile(
            &profile,
            &tun,
            LinuxRouteConfig::default(),
            1000,
            &gateway(&profile),
        )
        .unwrap();
        let ipv6 = plan
            .objects
            .iter()
            .filter(|object| match object {
                ManagedObject::Route { family, .. }
                | ManagedObject::Rule { family, .. }
                | ManagedObject::UidRule { family, .. } => *family == AddressFamily::Ipv6,
            })
            .collect::<Vec<_>>();
        assert!(matches!(
            ipv6[0],
            ManagedObject::Route {
                destination,
                ..
            } if destination == "::/0"
        ));
        assert!(matches!(
            ipv6[1],
            ManagedObject::UidRule {
                priority: DEFAULT_LINUX_ROUTE_PRIORITY,
                uid_start: 1000,
                uid_end: 1000,
                incoming_interface: Some(interface),
                lookup: MAIN_ROUTE_TABLE,
                ..
            } if interface == "lo"
        ));
        let rules = ipv6
            .iter()
            .filter_map(|object| match object {
                ManagedObject::Rule {
                    priority,
                    destination,
                    incoming_interface,
                    lookup,
                    ..
                } => Some((
                    *priority,
                    destination.as_str(),
                    incoming_interface.as_deref(),
                    *lookup,
                )),
                ManagedObject::Route { .. } | ManagedObject::UidRule { .. } => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            rules,
            [
                (
                    DEFAULT_LINUX_ROUTE_PRIORITY + 1,
                    "2001:db8:1::/48",
                    Some("lo"),
                    DEFAULT_LINUX_ROUTE_TABLE,
                ),
                (
                    DEFAULT_LINUX_ROUTE_PRIORITY + 2,
                    "2001:db8::/32",
                    Some("lo"),
                    MAIN_ROUTE_TABLE,
                ),
                (
                    DEFAULT_LINUX_ROUTE_PRIORITY + 3,
                    "::/0",
                    Some("lo"),
                    DEFAULT_LINUX_ROUTE_TABLE,
                ),
            ]
        );
    }

    #[test]
    fn route_plan_scopes_ipv6_forwarding_to_allowed_clients() {
        let profile = profile("ipv6-vif=always");
        let tun = TunDeviceConfig {
            ipv6_address: Some("fd00:6152::1/64".parse().unwrap()),
            ..TunDeviceConfig::default()
        };
        let gateway = GatewayPlan::compile(
            &profile,
            &GatewayConfig {
                interfaces: vec!["eth0".into()],
                client_cidrs: vec!["2001:db8:1::/64".into()],
            },
        )
        .unwrap();
        let plan =
            ManagedRoutePlan::compile(&profile, &tun, LinuxRouteConfig::default(), 1000, &gateway)
                .unwrap();
        assert!(plan.objects.iter().any(|object| matches!(
            object,
            ManagedObject::Rule {
                family: AddressFamily::Ipv6,
                source: Some(source),
                incoming_interface: Some(interface),
                destination,
                lookup: DEFAULT_LINUX_ROUTE_TABLE,
                ..
            } if source == "2001:db8:1::/64" && interface == "eth0" && destination == "::/0"
        )));
        assert!(!plan.objects.iter().any(|object| matches!(
            object,
            ManagedObject::Rule {
                family: AddressFamily::Ipv4,
                incoming_interface: Some(interface),
                ..
            } if interface == "eth0"
        )));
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
                family: AddressFamily::Ipv4,
                source: None,
                incoming_interface: None,
                ..
            }
        ));
        object.validate().unwrap();
    }

    #[test]
    fn route_journal_validates_ipv6_family_and_canonical_prefixes() {
        let object: ManagedObject = serde_json::from_str(
            r#"{
                "kind": "rule",
                "family": "ipv6",
                "priority": 10001,
                "destination": "2001:db8::/32",
                "lookup": 20260,
                "protocol": 242
            }"#,
        )
        .unwrap();
        object.validate().unwrap();

        let mismatched = ManagedObject::Rule {
            family: AddressFamily::Ipv6,
            priority: 10001,
            source: None,
            destination: "0.0.0.0/0".into(),
            incoming_interface: None,
            lookup: DEFAULT_LINUX_ROUTE_TABLE,
            protocol: SPIKE_ROUTE_PROTOCOL,
        };
        assert!(mismatched.validate().is_err());
    }

    #[test]
    fn route_journal_rejects_uid_rule_for_a_foreign_table() {
        let error = ManagedObject::UidRule {
            family: AddressFamily::Ipv4,
            priority: DEFAULT_LINUX_ROUTE_PRIORITY,
            uid_start: 1000,
            uid_end: 1000,
            incoming_interface: Some("lo".into()),
            lookup: DEFAULT_LINUX_ROUTE_TABLE,
            protocol: SPIKE_ROUTE_PROTOCOL,
        }
        .validate()
        .unwrap_err();
        assert!(error.to_string().contains("main table"));
    }

    #[test]
    fn route_journal_accepts_legacy_unscoped_uid_rule_for_recovery() {
        let object: ManagedObject = serde_json::from_str(
            r#"{
                "kind": "uid-rule",
                "priority": 10000,
                "uid_start": 1000,
                "uid_end": 1000,
                "lookup": 254,
                "protocol": 242
            }"#,
        )
        .unwrap();
        assert!(matches!(
            object,
            ManagedObject::UidRule {
                incoming_interface: None,
                ..
            }
        ));
        object.validate().unwrap();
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
    fn successful_reload_only_mutates_changed_route_objects() {
        let root = temp_root("incremental-reload");
        let ops = FakeOps::default();
        let mut manager = test_manager(&root, &profile(""), ops.clone()).unwrap();
        let (initial_adds, initial_deletes) = {
            let state = ops.0.lock().unwrap();
            (state.add_calls, state.delete_calls)
        };

        let reloaded = profile("tun-excluded-routes = 10.0.0.0/8");
        manager.reconcile(&reloaded, &gateway(&reloaded)).unwrap();

        let state = ops.0.lock().unwrap();
        assert_eq!(state.delete_calls - initial_deletes, 1);
        assert_eq!(state.add_calls - initial_adds, 2);
        drop(state);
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
