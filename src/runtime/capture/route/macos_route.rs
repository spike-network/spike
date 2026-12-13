//! Transactional, opt-in macOS routes for the managed utun device.
#![cfg(target_os = "macos")]

use crate::profile::Profile;
use crate::runtime::capture::CapturePlanReport;
use crate::runtime::capture::gateway::GatewayPlan;
use crate::runtime::capture::linux_route::LinuxRouteConfig;
use crate::runtime::capture::state_journal::{
    AddressFamily, IpPrefix, ParentSync, acquire_state_lock as acquire_journal_lock, effective_uid,
    ensure_valid_interface, read_private_json_journal, remove_state_file_strict,
    write_json_journal,
};
use crate::runtime::capture::tun::TunDeviceConfig;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::File;
use std::net::IpAddr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tracing::info;

const ROUTE_STATE_SCHEMA_VERSION: u32 = 1;
const MAX_MANAGED_ROUTES: usize = 1024;
const MAX_ROUTE_STATE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum RouteNextHop {
    Interface { interface: String },
    Gateway { gateway: IpAddr, interface: String },
}

impl RouteNextHop {
    fn interface(&self) -> &str {
        match self {
            Self::Interface { interface } | Self::Gateway { interface, .. } => interface,
        }
    }

    fn validate(&self, family: AddressFamily) -> Result<()> {
        ensure_valid_interface(self.interface(), "route journal")?;
        if let Self::Gateway { gateway, .. } = self {
            ensure!(
                matches!(
                    (family, gateway),
                    (AddressFamily::Ipv4, IpAddr::V4(_)) | (AddressFamily::Ipv6, IpAddr::V6(_))
                ),
                "route journal contains a gateway from another address family"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct ManagedRoute {
    #[serde(default)]
    family: AddressFamily,
    destination: String,
    next_hop: RouteNextHop,
}

impl ManagedRoute {
    fn new(destination: IpPrefix, next_hop: RouteNextHop) -> Self {
        Self {
            family: destination.family(),
            destination: destination.to_string(),
            next_hop,
        }
    }

    fn prefix(&self) -> Result<IpPrefix> {
        self.destination.parse()
    }

    fn validate(&self) -> Result<()> {
        let destination = self.prefix()?;
        ensure!(
            destination.family() == self.family && destination.to_string() == self.destination,
            "route journal contains a non-canonical destination"
        );
        self.next_hop.validate(self.family)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DefaultRoute {
    family: AddressFamily,
    gateway: Option<IpAddr>,
    interface: String,
}

impl DefaultRoute {
    fn query(family: AddressFamily, physical_interface: &str) -> Result<Self> {
        let (gateway, interface) = crate::runtime::network::macos_scoped_default_route(
            family.route_flag(),
            physical_interface,
        )
        .with_context(|| {
            format!(
                "query macOS {} default route scoped to `{physical_interface}`",
                family.netstat_name()
            )
        })?;
        ensure_valid_interface(&interface, "macOS default route")?;
        ensure!(
            interface == physical_interface && !interface.starts_with("utun"),
            "macOS scoped default route resolved to unexpected interface `{interface}`"
        );
        if let Some(gateway) = gateway {
            ensure!(
                matches!(
                    (family, gateway),
                    (AddressFamily::Ipv4, IpAddr::V4(_)) | (AddressFamily::Ipv6, IpAddr::V6(_))
                ),
                "macOS default route gateway uses another address family"
            );
        }
        Ok(Self {
            family,
            gateway,
            interface,
        })
    }

    fn next_hop(&self) -> RouteNextHop {
        match self.gateway {
            Some(gateway) => RouteNextHop::Gateway {
                gateway,
                interface: self.interface.clone(),
            },
            None => RouteNextHop::Interface {
                interface: self.interface.clone(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ManagedRoutePlan {
    routes: Vec<ManagedRoute>,
}

impl ManagedRoutePlan {
    fn compile(
        profile: &Profile,
        tun: &TunDeviceConfig,
        config: LinuxRouteConfig,
        gateway: &GatewayPlan,
        physical_interface: &str,
    ) -> Result<Self> {
        ensure!(
            config == LinuxRouteConfig::default(),
            "--tun-route-table and --tun-route-priority are supported only on Linux"
        );
        ensure!(
            !gateway.forwarding_enabled && gateway.interfaces.is_empty(),
            "macOS TUN auto-route does not support gateway forwarding"
        );
        ensure_valid_interface(&tun.name, "macOS TUN")?;
        ensure!(
            tun.name.starts_with("utun"),
            "macOS TUN auto-route requires the allocated utun interface name"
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
            bail!("cannot apply invalid macOS capture plan: {issues}");
        };

        let ipv4_default = DefaultRoute::query(AddressFamily::Ipv4, physical_interface)?;
        let ipv6_default = tun
            .ipv6_address
            .is_some()
            .then(|| DefaultRoute::query(AddressFamily::Ipv6, physical_interface))
            .transpose()?;
        if let Some(ipv6_default) = &ipv6_default {
            ensure!(
                ipv4_default.interface == ipv6_default.interface,
                "macOS IPv4 and IPv6 defaults use different physical interfaces; refusing ambiguous TUN capture"
            );
        }

        let mut routes = BTreeSet::new();
        compile_family_routes(
            &mut routes,
            AddressFamily::Ipv4,
            &capture.ipv4.included_routes,
            &capture.ipv4.excluded_routes,
            &tun.name,
            &ipv4_default,
        )?;
        if let Some(ipv6_default) = &ipv6_default {
            compile_family_routes(
                &mut routes,
                AddressFamily::Ipv6,
                &capture.ipv6.included_routes,
                &capture.ipv6.excluded_routes,
                &tun.name,
                ipv6_default,
            )?;
        }
        ensure!(
            routes.len() <= MAX_MANAGED_ROUTES,
            "macOS TUN auto-route needs {} routes; maximum is {MAX_MANAGED_ROUTES}",
            routes.len()
        );
        Ok(Self {
            routes: routes.into_iter().collect(),
        })
    }
}

fn compile_family_routes(
    routes: &mut BTreeSet<ManagedRoute>,
    family: AddressFamily,
    included: &[String],
    excluded: &[String],
    tun_interface: &str,
    physical_default: &DefaultRoute,
) -> Result<()> {
    debug_assert_eq!(family, physical_default.family);
    let mut excludes_default = false;
    for destination in excluded {
        let destination = destination.parse::<IpPrefix>()?;
        ensure!(
            destination.family() == family,
            "capture plan contains a route from another address family"
        );
        if destination.is_default() {
            excludes_default = true;
        } else {
            routes.insert(ManagedRoute::new(destination, physical_default.next_hop()));
        }
    }
    for destination in included {
        let destination = destination.parse::<IpPrefix>()?;
        ensure!(
            destination.family() == family,
            "capture plan contains a route from another address family"
        );
        if !destination.is_default() {
            routes.insert(ManagedRoute::new(
                destination,
                RouteNextHop::Interface {
                    interface: tun_interface.to_string(),
                },
            ));
        }
    }
    if !excludes_default {
        let halves = match family {
            AddressFamily::Ipv4 => [IpPrefix::IPV4_LOW_HALF, IpPrefix::IPV4_HIGH_HALF],
            AddressFamily::Ipv6 => [IpPrefix::IPV6_LOW_HALF, IpPrefix::IPV6_HIGH_HALF],
        };
        for destination in halves {
            routes.insert(ManagedRoute::new(
                destination,
                RouteNextHop::Interface {
                    interface: tun_interface.to_string(),
                },
            ));
        }
    }
    Ok(())
}

trait RouteOps: Send + Sync {
    fn check_available(
        &self,
        desired: &[ManagedRoute],
        currently_owned: &[ManagedRoute],
    ) -> Result<()>;
    fn add(&self, route: &ManagedRoute) -> Result<()>;
    fn delete(&self, route: &ManagedRoute) -> Result<()>;
    fn is_owned(&self, route: &ManagedRoute) -> Result<bool>;
}

struct SystemRouteOps;

impl RouteOps for SystemRouteOps {
    fn check_available(
        &self,
        desired: &[ManagedRoute],
        currently_owned: &[ManagedRoute],
    ) -> Result<()> {
        for route in desired {
            if currently_owned.contains(route) {
                ensure!(
                    self.is_owned(route)?,
                    "managed macOS route `{}` lost its ownership marker or next hop",
                    route.destination
                );
                continue;
            }
            if let Some(previous) = currently_owned.iter().find(|previous| {
                previous.family == route.family && previous.destination == route.destination
            }) {
                ensure!(
                    self.is_owned(previous)?,
                    "managed macOS route `{}` lost its ownership marker or next hop",
                    previous.destination
                );
                continue;
            }
            ensure!(
                find_exact_route(route.family, &route.destination)?.is_none(),
                "macOS route `{}` already exists and is not owned by this instance",
                route.destination
            );
        }
        Ok(())
    }

    fn add(&self, route: &ManagedRoute) -> Result<()> {
        run_route_command("add", route)
    }

    fn delete(&self, route: &ManagedRoute) -> Result<()> {
        ensure!(
            self.is_owned(route)?,
            "refusing to delete macOS route `{}` after its ownership changed",
            route.destination
        );
        run_route_command("delete", route)
    }

    fn is_owned(&self, route: &ManagedRoute) -> Result<bool> {
        let Some(existing) = find_exact_route(route.family, &route.destination)? else {
            return Ok(false);
        };
        if !existing.flags.contains('1') || existing.interface != route.next_hop.interface() {
            return Ok(false);
        }
        match &route.next_hop {
            RouteNextHop::Interface { .. } => Ok(true),
            RouteNextHop::Gateway { gateway, .. } => Ok(existing
                .gateway
                .split('%')
                .next()
                .and_then(|value| value.parse::<IpAddr>().ok())
                == Some(*gateway)),
        }
    }
}

#[derive(Debug)]
struct RouteTableEntry {
    gateway: String,
    flags: String,
    interface: String,
}

fn find_exact_route(family: AddressFamily, expected: &str) -> Result<Option<RouteTableEntry>> {
    let output = Command::new("/usr/sbin/netstat")
        .env("LC_ALL", "C")
        .args(["-rn", "-f", family.netstat_name()])
        .output()
        .with_context(|| format!("list macOS {} routes", family.netstat_name()))?;
    ensure_command_success(&output, "list macOS routes")?;
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 4 || fields[0] == "Destination" {
            continue;
        }
        let Some(destination) = normalize_netstat_destination(fields[0], family) else {
            continue;
        };
        if destination == expected {
            return Ok(Some(RouteTableEntry {
                gateway: fields[1].trim_end_matches('%').to_string(),
                flags: fields[2].to_string(),
                interface: fields[3].to_string(),
            }));
        }
    }
    Ok(None)
}

fn normalize_netstat_destination(value: &str, family: AddressFamily) -> Option<String> {
    if value == "default" {
        return Some(
            match family {
                AddressFamily::Ipv4 => "0.0.0.0/0",
                AddressFamily::Ipv6 => "::/0",
            }
            .to_string(),
        );
    }
    let (address, explicit_prefix) = value
        .split_once('/')
        .map_or((value, None), |(address, prefix)| (address, Some(prefix)));
    let (address, prefix) = match family {
        AddressFamily::Ipv4 => {
            let octets = address.split('.').count();
            let prefix = explicit_prefix
                .map(str::to_string)
                .unwrap_or_else(|| (octets * 8).to_string());
            (expand_ipv4(address)?, prefix)
        }
        AddressFamily::Ipv6 => (
            address.split('%').next()?.to_string(),
            explicit_prefix.unwrap_or("128").to_string(),
        ),
    };
    format!("{address}/{prefix}")
        .parse::<IpPrefix>()
        .ok()
        .map(|prefix| prefix.to_string())
}

fn expand_ipv4(value: &str) -> Option<String> {
    let parts = value.split('.').collect::<Vec<_>>();
    if parts.is_empty() || parts.len() > 4 || parts.iter().any(|part| part.parse::<u8>().is_err()) {
        return None;
    }
    let mut expanded = parts
        .iter()
        .map(|part| (*part).to_string())
        .collect::<Vec<_>>();
    expanded.resize(4, "0".to_string());
    Some(expanded.join("."))
}

fn run_route_command(action: &str, route: &ManagedRoute) -> Result<()> {
    let mut command = Command::new("/sbin/route");
    command.env("LC_ALL", "C");
    command.args(["-n", action, route.family.route_flag(), "-net", "-proto1"]);
    match &route.next_hop {
        RouteNextHop::Interface { interface } => {
            command.args([&route.destination, "-interface", interface]);
        }
        RouteNextHop::Gateway { gateway, interface } => {
            command.args([
                "-ifscope",
                interface,
                &route.destination,
                &gateway.to_string(),
            ]);
        }
    }
    let output = command
        .output()
        .with_context(|| format!("{action} macOS route `{}`", route.destination))?;
    ensure_command_success(
        &output,
        &format!("{action} macOS route `{}`", route.destination),
    )
}

fn ensure_command_success(output: &Output, context: &str) -> Result<()> {
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    bail!(
        "{context} failed with status {}: {}",
        output.status,
        if stderr.is_empty() {
            "no stderr"
        } else {
            &stderr
        }
    )
}

pub struct MacosRouteManager {
    profile_path: PathBuf,
    state_path: PathBuf,
    effective_uid: u32,
    tun: TunDeviceConfig,
    config: LinuxRouteConfig,
    physical_interface: String,
    ops: Box<dyn RouteOps>,
    current: Option<ManagedRoutePlan>,
    _state_lock: File,
}

impl MacosRouteManager {
    pub(crate) fn activate(
        profile_path: &Path,
        state_root: &Path,
        profile: &Profile,
        tun: TunDeviceConfig,
        config: LinuxRouteConfig,
        gateway: &GatewayPlan,
        physical_interface: &str,
    ) -> Result<Self> {
        let effective_uid = effective_uid();
        let state_path = route_state_path(profile_path, state_root, effective_uid)?;
        let state_lock = acquire_state_lock(&state_path, effective_uid)?;
        let mut manager = Self {
            profile_path: profile_path.to_path_buf(),
            state_path,
            effective_uid,
            tun,
            config,
            physical_interface: physical_interface.to_string(),
            ops: Box::new(SystemRouteOps),
            current: None,
            _state_lock: state_lock,
        };
        manager.recover_stale()?;
        let plan = ManagedRoutePlan::compile(
            profile,
            &manager.tun,
            manager.config,
            gateway,
            &manager.physical_interface,
        )?;
        manager.apply_initial(plan)?;
        info!(
            interface = %manager.tun.name,
            routes = manager.current.as_ref().map_or(0, |plan| plan.routes.len()),
            "macOS TUN route plan active"
        );
        Ok(manager)
    }

    pub(crate) fn reconcile(&mut self, profile: &Profile, gateway: &GatewayPlan) -> Result<()> {
        let physical_interface = self.physical_interface.clone();
        self.reconcile_with_physical(profile, gateway, &physical_interface)
    }

    pub(crate) fn rebind(
        &mut self,
        profile: &Profile,
        gateway: &GatewayPlan,
        physical_interface: &str,
    ) -> Result<()> {
        self.reconcile_with_physical(profile, gateway, physical_interface)
    }

    fn reconcile_with_physical(
        &mut self,
        profile: &Profile,
        gateway: &GatewayPlan,
        physical_interface: &str,
    ) -> Result<()> {
        let desired = ManagedRoutePlan::compile(
            profile,
            &self.tun,
            self.config,
            gateway,
            physical_interface,
        )?;
        if self.current.as_ref() == Some(&desired) {
            self.physical_interface = physical_interface.to_string();
            return Ok(());
        }
        let current = self
            .current
            .as_ref()
            .context("macOS route manager is not active")?
            .clone();
        self.ops.check_available(&desired.routes, &current.routes)?;

        let journal_routes = current
            .routes
            .iter()
            .chain(&desired.routes)
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        self.write_journal(&journal_routes)?;

        let removed = current
            .routes
            .iter()
            .filter(|route| !desired.routes.contains(route))
            .cloned()
            .collect::<Vec<_>>();
        let added = desired
            .routes
            .iter()
            .filter(|route| !current.routes.contains(route))
            .cloned()
            .collect::<Vec<_>>();
        let mut actually_removed = Vec::new();
        let mut actually_added = Vec::new();
        let mut apply_error = None;
        for route in removed.iter().rev() {
            if let Err(error) = self.ops.delete(route) {
                apply_error = Some(error);
                break;
            }
            actually_removed.push(route.clone());
        }
        if apply_error.is_none() {
            for route in &added {
                if let Err(error) = self.ops.add(route) {
                    apply_error = Some(error);
                    break;
                }
                actually_added.push(route.clone());
            }
        }
        if let Some(error) = apply_error {
            if let Err(rollback_error) = self.restore_routes(&actually_removed, &actually_added) {
                bail!(
                    "apply reloaded macOS TUN route plan: {error:#}; rollback also failed: {rollback_error:#}"
                );
            }
            self.write_journal(&current.routes)?;
            return Err(error.context("apply reloaded macOS TUN route plan"));
        }
        self.write_journal(&desired.routes)?;
        info!(
            interface = %self.tun.name,
            physical_interface,
            routes = desired.routes.len(),
            "macOS TUN route plan reconciled"
        );
        self.current = Some(desired);
        self.physical_interface = physical_interface.to_string();
        Ok(())
    }

    pub(crate) fn rollback(&mut self) -> Result<()> {
        let Some(current) = self.current.take() else {
            return Ok(());
        };
        let mut errors = Vec::new();
        for route in current.routes.iter().rev() {
            if let Err(error) = self.ops.delete(route) {
                errors.push(error);
            }
        }
        if errors.is_empty() {
            self.clear_journal()?;
            info!(interface = %self.tun.name, "macOS TUN route plan rolled back");
            Ok(())
        } else {
            self.current = Some(current);
            bail!(
                "failed to remove macOS TUN routes: {}",
                join_errors(&errors)
            );
        }
    }

    fn recover_stale(&self) -> Result<()> {
        let Some(journal) = read_journal(&self.state_path, self.effective_uid)? else {
            return Ok(());
        };
        let mut errors = Vec::new();
        for route in journal.routes.iter().rev() {
            match self.ops.is_owned(route) {
                Ok(true) => {
                    if let Err(error) = self.ops.delete(route) {
                        errors.push(error);
                    }
                }
                Ok(false) => {}
                Err(error) => errors.push(error),
            }
        }
        if errors.is_empty() {
            self.clear_journal()?;
            info!(
                interface = %journal.tun_name,
                routes = journal.routes.len(),
                "recovered stale macOS TUN route plan"
            );
            Ok(())
        } else {
            bail!(
                "failed to recover stale macOS TUN routes: {}",
                join_errors(&errors)
            );
        }
    }

    fn apply_initial(&mut self, plan: ManagedRoutePlan) -> Result<()> {
        self.ops.check_available(&plan.routes, &[])?;
        self.write_journal(&plan.routes)?;
        let mut added = Vec::new();
        for route in &plan.routes {
            if let Err(error) = self.ops.add(route) {
                let mut rollback_errors = Vec::new();
                for added_route in added.iter().rev() {
                    if let Err(rollback_error) = self.ops.delete(added_route) {
                        rollback_errors.push(rollback_error);
                    }
                }
                if rollback_errors.is_empty() {
                    self.clear_journal()?;
                    return Err(error.context("install macOS TUN route plan"));
                }
                bail!(
                    "install macOS TUN route plan: {error:#}; rollback also failed: {}",
                    join_errors(&rollback_errors)
                );
            }
            added.push(route.clone());
        }
        self.current = Some(plan);
        Ok(())
    }

    fn restore_routes(&self, removed: &[ManagedRoute], added: &[ManagedRoute]) -> Result<()> {
        let mut errors = Vec::new();
        for route in added.iter().rev() {
            match self.ops.is_owned(route) {
                Ok(true) => {
                    if let Err(error) = self.ops.delete(route) {
                        errors.push(error);
                    }
                }
                Ok(false) => {}
                Err(error) => errors.push(error),
            }
        }
        for route in removed {
            if let Err(error) = self.ops.add(route) {
                errors.push(error);
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            bail!(
                "restore previous macOS TUN routes: {}",
                join_errors(&errors)
            );
        }
    }

    fn write_journal(&self, routes: &[ManagedRoute]) -> Result<()> {
        write_journal(
            &self.state_path,
            &RouteJournal {
                schema_version: ROUTE_STATE_SCHEMA_VERSION,
                effective_uid: self.effective_uid,
                profile_path: self.profile_path.clone(),
                tun_name: self.tun.name.clone(),
                routes: routes.to_vec(),
            },
        )
    }

    fn clear_journal(&self) -> Result<()> {
        remove_state_file_strict(&self.state_path, "macOS route")
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct RouteJournal {
    schema_version: u32,
    effective_uid: u32,
    profile_path: PathBuf,
    tun_name: String,
    routes: Vec<ManagedRoute>,
}

fn route_state_path(profile_path: &Path, state_root: &Path, uid: u32) -> Result<PathBuf> {
    let directory = state_root.join("macos-routes");
    ensure_private_directory(&directory, uid)?;
    let canonical_profile =
        std::fs::canonicalize(profile_path).unwrap_or_else(|_| profile_path.to_path_buf());
    let fingerprint = blake3::hash(canonical_profile.as_os_str().as_bytes());
    let name = fingerprint
        .as_bytes()
        .iter()
        .take(16)
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok(directory.join(format!("{name}-{uid}.json")))
}

fn ensure_private_directory(path: &Path, uid: u32) -> Result<()> {
    std::fs::create_dir_all(path)
        .with_context(|| format!("create macOS route state directory `{}`", path.display()))?;
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspect macOS route state directory `{}`", path.display()))?;
    ensure!(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "macOS route state path is not a directory"
    );
    ensure!(
        metadata.uid() == uid,
        "macOS route state directory is owned by another user"
    );
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .context("secure macOS route state directory")?;
    Ok(())
}

fn acquire_state_lock(state_path: &Path, uid: u32) -> Result<File> {
    acquire_journal_lock(state_path, uid, "macOS route")
}

fn read_journal(path: &Path, uid: u32) -> Result<Option<RouteJournal>> {
    let Some(journal) = read_private_json_journal::<RouteJournal>(
        path,
        uid,
        MAX_ROUTE_STATE_BYTES,
        "macOS route journal",
    )?
    else {
        return Ok(None);
    };
    ensure!(
        journal.schema_version == ROUTE_STATE_SCHEMA_VERSION,
        "unsupported macOS route journal schema"
    );
    ensure!(
        journal.effective_uid == uid,
        "macOS route journal belongs to another effective user"
    );
    ensure!(
        journal.routes.len() <= MAX_MANAGED_ROUTES,
        "macOS route journal contains too many routes"
    );
    ensure_valid_interface(&journal.tun_name, "macOS route journal")?;
    for route in &journal.routes {
        route.validate()?;
    }
    Ok(Some(journal))
}

fn write_journal(path: &Path, journal: &RouteJournal) -> Result<()> {
    write_json_journal(
        path,
        journal,
        MAX_ROUTE_STATE_BYTES,
        false,
        "macOS route journal",
        ParentSync::Strict,
    )
}

fn join_errors(errors: &[anyhow::Error]) -> String {
    errors
        .iter()
        .map(|error| format!("{error:#}"))
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_compact_netstat_destinations() {
        assert_eq!(
            normalize_netstat_destination("10/8", AddressFamily::Ipv4).as_deref(),
            Some("10.0.0.0/8")
        );
        assert_eq!(
            normalize_netstat_destination("192.0.2/24", AddressFamily::Ipv4).as_deref(),
            Some("192.0.2.0/24")
        );
        assert_eq!(
            normalize_netstat_destination("8000::/1", AddressFamily::Ipv6).as_deref(),
            Some("8000::/1")
        );
    }

    #[test]
    fn rejects_noncanonical_route_prefixes() {
        assert!("192.0.2.1/24".parse::<IpPrefix>().is_err());
        assert!("2001:db8::1/64".parse::<IpPrefix>().is_err());
    }
}
