//! Transactional, owner-scoped Linux nftables and policy routing for TPROXY.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_variables))]

use crate::profile::Profile;
use crate::runtime::capture::gateway::GatewayPlan;
#[cfg(target_os = "linux")]
use crate::runtime::capture::linux_ip::{
    ensure_command_success, list_route_table_json, numeric_value, parse_bounded_json, run_ip,
    table_value,
};
#[cfg(target_os = "linux")]
use crate::runtime::capture::state_journal::{
    AddressFamily, acquire_state_lock as acquire_journal_lock, effective_uid,
    network_namespace_inode,
};
use crate::runtime::capture::state_journal::{
    ParentSync, linux_scoped_state_path, read_json_journal, remove_state_file, write_json_journal,
};
use crate::runtime::capture::tproxy::{
    TPROXY_MARK_MASK, TPROXY_ROUTE_PROTOCOL, TproxyConfig, TproxyMode, TproxyPlanReport,
    tproxy_owner_id,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::{Command, Output, Stdio};

const TPROXY_STATE_SCHEMA_VERSION: u32 = 3;
const MAX_TPROXY_STATE_BYTES: usize = 64 * 1024;
const MAX_DELETE_ATTEMPTS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ManagedTproxyPlan {
    resources: ManagedTproxyResources,
    nft_script: String,
}

impl ManagedTproxyPlan {
    fn compile(
        profile: &Profile,
        profile_path: &Path,
        config: TproxyConfig,
        gateway: &GatewayPlan,
        effective_uid: u32,
    ) -> Result<Self> {
        let report =
            TproxyPlanReport::compile(profile, profile_path, config, gateway, effective_uid);
        let Some(plan) = report.plan else {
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
            bail!("cannot apply invalid Linux TPROXY plan: {issues}");
        };
        let resources = ManagedTproxyResources {
            owner: plan.owner,
            table: plan.nftables.table,
            nft_family: plan.nftables.family,
            comment: plan.nftables.comment,
            listener_port: plan.listener_port,
            dns_redirect_port: plan.dns_redirect_port,
            mark: plan.policy_routing.mark,
            mask: plan.policy_routing.mask,
            route_table: plan.policy_routing.table,
            rule_priority: plan.policy_routing.priority,
            protocol: plan.policy_routing.protocol,
            ipv6_enabled: plan.ipv6_enabled,
        };
        resources.validate(profile_path, effective_uid)?;
        Ok(Self {
            resources,
            nft_script: plan.nftables.script,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ManagedTproxyResources {
    owner: String,
    table: String,
    #[serde(default = "default_nft_family")]
    nft_family: String,
    comment: String,
    listener_port: u16,
    #[serde(default)]
    dns_redirect_port: Option<u16>,
    mark: u32,
    mask: u32,
    route_table: u32,
    rule_priority: u32,
    protocol: u8,
    #[serde(default)]
    ipv6_enabled: bool,
}

fn default_nft_family() -> String {
    "ip".into()
}

impl ManagedTproxyResources {
    fn config(&self) -> TproxyConfig {
        TproxyConfig {
            port: self.listener_port,
            dns_redirect_port: self.dns_redirect_port,
            mark: self.mark,
            route_table: self.route_table,
            rule_priority: self.rule_priority,
            mode: TproxyMode::Managed,
        }
    }

    fn validate(&self, profile_path: &Path, effective_uid: u32) -> Result<()> {
        self.config().validate()?;
        ensure!(
            self.mask == TPROXY_MARK_MASK,
            "TPROXY journal contains a foreign packet-mark mask"
        );
        ensure!(
            self.protocol == TPROXY_ROUTE_PROTOCOL,
            "TPROXY journal contains a foreign route protocol"
        );
        let expected_owner = tproxy_owner_id(profile_path, self.config(), effective_uid);
        ensure!(
            self.owner == expected_owner,
            "TPROXY journal owner does not match this profile and runtime configuration"
        );
        ensure!(
            self.table == format!("spike_{}", &self.owner[..16]),
            "TPROXY journal contains a foreign nftables table"
        );
        ensure!(
            self.nft_family == if self.ipv6_enabled { "inet" } else { "ip" },
            "TPROXY journal contains an inconsistent nftables family"
        );
        ensure!(
            self.comment == format!("spike:{}", self.owner),
            "TPROXY journal contains a foreign nftables owner comment"
        );
        Ok(())
    }
}

trait TproxyOps: Send + Sync {
    fn check_available(
        &self,
        desired: &ManagedTproxyPlan,
        currently_owned: Option<&ManagedTproxyResources>,
    ) -> Result<()>;
    fn add_route(&self, resources: &ManagedTproxyResources) -> Result<()>;
    fn add_rule(&self, resources: &ManagedTproxyResources) -> Result<()>;
    fn add_table(&self, plan: &ManagedTproxyPlan) -> Result<()>;
    fn replace_table(&self, current: &ManagedTproxyPlan, desired: &ManagedTproxyPlan)
    -> Result<()>;
    fn delete_table(&self, resources: &ManagedTproxyResources) -> Result<()>;
    fn delete_rule(&self, resources: &ManagedTproxyResources) -> Result<()>;
    fn delete_route(&self, resources: &ManagedTproxyResources) -> Result<()>;
}

pub struct LinuxTproxyManager {
    profile_path: PathBuf,
    state_path: PathBuf,
    namespace_inode: u64,
    effective_uid: u32,
    config: TproxyConfig,
    ops: Box<dyn TproxyOps>,
    current: Option<ManagedTproxyPlan>,
    _state_lock: Option<std::fs::File>,
}

impl LinuxTproxyManager {
    pub(crate) fn recover_owned_state(profile_path: &Path, state_root: &Path) -> Result<bool> {
        #[cfg(not(target_os = "linux"))]
        bail!("Linux TPROXY recovery is supported only on Linux");
        #[cfg(target_os = "linux")]
        {
            let namespace_inode = network_namespace_inode()?;
            let effective_uid = effective_uid();
            let state_path =
                tproxy_state_path(profile_path, state_root, namespace_inode, effective_uid);
            let _state_lock = acquire_state_lock(&state_path)?;
            recover_tproxy_state(
                profile_path,
                &state_path,
                namespace_inode,
                effective_uid,
                &SystemTproxyOps,
            )
        }
    }

    pub(crate) fn activate(
        profile_path: &Path,
        state_root: &Path,
        profile: &Profile,
        config: TproxyConfig,
        gateway: &GatewayPlan,
    ) -> Result<Self> {
        #[cfg(not(target_os = "linux"))]
        bail!("managed TPROXY is supported only on Linux");
        #[cfg(target_os = "linux")]
        {
            config.validate()?;
            let namespace_inode = network_namespace_inode()?;
            let effective_uid = effective_uid();
            let state_path =
                tproxy_state_path(profile_path, state_root, namespace_inode, effective_uid);
            let state_lock = acquire_state_lock(&state_path)?;
            let mut manager = Self {
                profile_path: profile_path.to_path_buf(),
                state_path,
                namespace_inode,
                effective_uid,
                config,
                ops: Box::new(SystemTproxyOps),
                current: None,
                _state_lock: Some(state_lock),
            };
            manager.recover_stale()?;
            let plan = ManagedTproxyPlan::compile(
                profile,
                &manager.profile_path,
                manager.config,
                gateway,
                manager.effective_uid,
            )?;
            manager.apply_initial(plan)?;
            let current = manager
                .current
                .as_ref()
                .context("managed TPROXY plan disappeared after activation")?;
            tracing::info!(
                owner = %current.resources.owner,
                table = %current.resources.table,
                mark = format_args!("{:#010x}", current.resources.mark),
                route_table = current.resources.route_table,
                priority = current.resources.rule_priority,
                dns_redirect_port = ?current.resources.dns_redirect_port,
                journal = %manager.state_path.display(),
                "Linux TPROXY capture plan applied"
            );
            tracing::warn!(
                uid = manager.effective_uid,
                "Linux TPROXY loop exclusion bypasses capture for every IPv4/IPv6 socket owned by the effective UID"
            );
            Ok(manager)
        }
    }

    pub(crate) fn reconcile(&mut self, profile: &Profile, gateway: &GatewayPlan) -> Result<()> {
        let desired = ManagedTproxyPlan::compile(
            profile,
            &self.profile_path,
            self.config,
            gateway,
            self.effective_uid,
        )?;
        if self.current.as_ref() == Some(&desired) {
            return Ok(());
        }
        let current = self
            .current
            .clone()
            .context("Linux TPROXY manager has no active plan")?;
        ensure!(
            current.resources == desired.resources,
            "Linux TPROXY reload changed immutable ownership identifiers"
        );
        self.ops
            .check_available(&desired, Some(&current.resources))
            .context("preflight reloaded Linux TPROXY plan")?;
        self.write_journal(&desired.resources)?;
        self.ops
            .replace_table(&current, &desired)
            .context("atomically reload Linux TPROXY nftables plan")?;
        self.current = Some(desired);
        tracing::info!(
            table = %current.resources.table,
            "Linux TPROXY capture plan reloaded"
        );
        Ok(())
    }

    pub(crate) fn rollback(&mut self) -> Result<()> {
        let Some(current) = self.current.clone() else {
            return Ok(());
        };
        self.delete_resources(&current.resources)
            .context("roll back Linux TPROXY plan")?;
        remove_state_file(&self.state_path)?;
        self.current = None;
        tracing::info!(
            owner = %current.resources.owner,
            table = %current.resources.table,
            "Linux TPROXY capture plan rolled back"
        );
        Ok(())
    }

    fn apply_initial(&mut self, plan: ManagedTproxyPlan) -> Result<()> {
        self.ops
            .check_available(&plan, None)
            .context("preflight Linux TPROXY plan")?;
        self.write_journal(&plan.resources)?;
        let apply = self
            .ops
            .add_route(&plan.resources)
            .and_then(|()| self.ops.add_rule(&plan.resources))
            .and_then(|()| self.ops.add_table(&plan));
        if let Err(error) = apply {
            let rollback = self.delete_resources(&plan.resources);
            if rollback.is_ok() {
                remove_state_file(&self.state_path)?;
                return Err(error).context("apply Linux TPROXY plan; partial plan rolled back");
            }
            return Err(error).context(format!(
                "apply Linux TPROXY plan; rollback also failed: {:#}; recovery journal retained at {}",
                rollback.unwrap_err(),
                self.state_path.display()
            ));
        }
        self.current = Some(plan);
        Ok(())
    }

    fn recover_stale(&mut self) -> Result<()> {
        recover_tproxy_state(
            &self.profile_path,
            &self.state_path,
            self.namespace_inode,
            self.effective_uid,
            self.ops.as_ref(),
        )?;
        Ok(())
    }

    fn delete_resources(&self, resources: &ManagedTproxyResources) -> Result<()> {
        delete_tproxy_resources(self.ops.as_ref(), resources)
    }

    fn write_journal(&self, resources: &ManagedTproxyResources) -> Result<()> {
        write_journal(
            &self.state_path,
            &TproxyJournal {
                schema_version: TPROXY_STATE_SCHEMA_VERSION,
                namespace_inode: self.namespace_inode,
                effective_uid: self.effective_uid,
                resources: resources.clone(),
            },
        )
    }
}

fn recover_tproxy_state(
    profile_path: &Path,
    state_path: &Path,
    namespace_inode: u64,
    effective_uid: u32,
    ops: &dyn TproxyOps,
) -> Result<bool> {
    let Some(journal) = read_journal(state_path)? else {
        return Ok(false);
    };
    ensure!(
        journal.namespace_inode == namespace_inode,
        "TPROXY recovery journal belongs to network namespace inode {}, current is {}",
        journal.namespace_inode,
        namespace_inode
    );
    ensure!(
        journal.effective_uid == effective_uid,
        "TPROXY recovery journal belongs to uid {}, current is {}",
        journal.effective_uid,
        effective_uid
    );
    journal.resources.validate(profile_path, effective_uid)?;
    delete_tproxy_resources(ops, &journal.resources)
        .with_context(|| format!("recover stale TPROXY state from {}", state_path.display()))?;
    remove_state_file(state_path)?;
    tracing::warn!(
        profile = %profile_path.display(),
        owner = %journal.resources.owner,
        journal = %state_path.display(),
        "recovered stale Linux TPROXY plan"
    );
    Ok(true)
}

fn delete_tproxy_resources(ops: &dyn TproxyOps, resources: &ManagedTproxyResources) -> Result<()> {
    let mut first_error = None;
    for result in [
        ops.delete_table(resources),
        ops.delete_rule(resources),
        ops.delete_route(resources),
    ] {
        if let Err(error) = result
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

#[derive(Debug, Serialize, Deserialize)]
struct TproxyJournal {
    schema_version: u32,
    namespace_inode: u64,
    effective_uid: u32,
    resources: ManagedTproxyResources,
}

fn tproxy_state_path(
    profile: &Path,
    state_root: &Path,
    namespace_inode: u64,
    effective_uid: u32,
) -> PathBuf {
    linux_scoped_state_path(
        profile,
        state_root,
        "linux-tproxy",
        b"spike-linux-tproxy-v1\0",
        namespace_inode,
        effective_uid,
    )
}

#[cfg(target_os = "linux")]
fn acquire_state_lock(state_path: &Path) -> Result<std::fs::File> {
    acquire_journal_lock(state_path, effective_uid(), "Linux TPROXY")
}

fn read_journal(path: &Path) -> Result<Option<TproxyJournal>> {
    let Some(journal) =
        read_json_journal::<TproxyJournal>(path, MAX_TPROXY_STATE_BYTES, "TPROXY state")?
    else {
        return Ok(None);
    };
    ensure!(
        matches!(journal.schema_version, 1 | 2 | TPROXY_STATE_SCHEMA_VERSION),
        "TPROXY state {} has unsupported schema version {}",
        path.display(),
        journal.schema_version
    );
    Ok(Some(journal))
}

fn write_journal(path: &Path, journal: &TproxyJournal) -> Result<()> {
    write_json_journal(
        path,
        journal,
        MAX_TPROXY_STATE_BYTES,
        true,
        "TPROXY state",
        ParentSync::BestEffort,
    )
}

#[cfg(target_os = "linux")]
fn managed_families(resources: &ManagedTproxyResources) -> &'static [AddressFamily] {
    if resources.ipv6_enabled {
        &[AddressFamily::Ipv4, AddressFamily::Ipv6]
    } else {
        &[AddressFamily::Ipv4]
    }
}

#[cfg(target_os = "linux")]
fn family_label(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Ipv4 => "",
        AddressFamily::Ipv6 => "IPv6 ",
    }
}

#[cfg(target_os = "linux")]
struct SystemTproxyOps;

#[cfg(target_os = "linux")]
impl TproxyOps for SystemTproxyOps {
    fn check_available(
        &self,
        desired: &ManagedTproxyPlan,
        currently_owned: Option<&ManagedTproxyResources>,
    ) -> Result<()> {
        let resources = &desired.resources;
        match nft_table_comment(&resources.nft_family, &resources.table)? {
            None => ensure!(
                currently_owned.is_none(),
                "owned nftables table {} disappeared",
                resources.table
            ),
            Some(comment) => {
                let current = currently_owned.context(format!(
                    "nftables table {} already exists; refusing to adopt it",
                    resources.table
                ))?;
                ensure!(
                    current == resources && comment == resources.comment,
                    "nftables table {} has foreign ownership comment {:?}",
                    resources.table,
                    comment
                );
            }
        }

        for &family in managed_families(resources) {
            let prefix = family_label(family);
            for route in list_routes(family, resources.route_table)? {
                ensure!(
                    currently_owned.is_some_and(|current| route.matches(current)),
                    "{prefix}route table {} contains a non-Spike route; choose another --tproxy-route-table",
                    resources.route_table
                );
            }
            for rule in list_rules(family)? {
                if rule.priority == resources.rule_priority {
                    ensure!(
                        currently_owned.is_some_and(|current| rule.matches(current)),
                        "{prefix}policy rule priority {} is occupied; choose another --tproxy-rule-priority",
                        rule.priority
                    );
                } else if rule.priority < resources.rule_priority
                    && rule.matches_mark(resources.mark)
                {
                    bail!(
                        "{prefix}policy rule priority {} already captures TPROXY mark {:#010x}; choose an earlier --tproxy-rule-priority or another --tproxy-mark",
                        rule.priority,
                        resources.mark
                    );
                }
            }
        }

        let script = match currently_owned {
            Some(current) => replace_nft_script(current, desired)?,
            None => desired.nft_script.clone(),
        };
        run_nft_script(&script, true).context("validate nftables TPROXY transaction")?;
        Ok(())
    }

    fn add_route(&self, resources: &ManagedTproxyResources) -> Result<()> {
        for &family in managed_families(resources) {
            let prefix = family_label(family);
            if !list_routes(family, resources.route_table)?
                .iter()
                .any(|route| route.matches(resources))
            {
                run_ip(&route_arguments(family, "add", resources))
                    .with_context(|| format!("add managed {prefix}TPROXY local route"))?;
            }
        }
        Ok(())
    }

    fn add_rule(&self, resources: &ManagedTproxyResources) -> Result<()> {
        for &family in managed_families(resources) {
            let prefix = family_label(family);
            if !list_rules(family)?
                .iter()
                .any(|rule| rule.matches(resources))
            {
                run_ip(&rule_arguments(family, "add", resources))
                    .with_context(|| format!("add managed {prefix}TPROXY mark rule"))?;
            }
        }
        Ok(())
    }

    fn add_table(&self, plan: &ManagedTproxyPlan) -> Result<()> {
        run_nft_script(&plan.nft_script, false).context("add managed TPROXY nftables table")?;
        ensure_table_owner(&plan.resources)
    }

    fn replace_table(
        &self,
        current: &ManagedTproxyPlan,
        desired: &ManagedTproxyPlan,
    ) -> Result<()> {
        let script = replace_nft_script(&current.resources, desired)?;
        run_nft_script(&script, false).context("replace managed TPROXY nftables table")?;
        ensure_table_owner(&desired.resources)
    }

    fn delete_table(&self, resources: &ManagedTproxyResources) -> Result<()> {
        for _ in 0..MAX_DELETE_ATTEMPTS {
            let Some(comment) = nft_table_comment(&resources.nft_family, &resources.table)? else {
                return Ok(());
            };
            ensure!(
                comment == resources.comment,
                "refusing to delete nftables table {} with foreign ownership comment {:?}",
                resources.table,
                comment
            );
            run_nft(&[
                "delete".into(),
                "table".into(),
                resources.nft_family.clone(),
                resources.table.clone(),
            ])
            .context("delete managed TPROXY nftables table")?;
        }
        bail!(
            "managed nftables table {} still exists after {MAX_DELETE_ATTEMPTS} delete attempts",
            resources.table
        )
    }

    fn delete_rule(&self, resources: &ManagedTproxyResources) -> Result<()> {
        for &family in managed_families(resources).iter().rev() {
            let prefix = family_label(family);
            for _ in 0..MAX_DELETE_ATTEMPTS {
                if !list_rules(family)?
                    .iter()
                    .any(|rule| rule.matches(resources))
                {
                    break;
                }
                run_ip(&rule_arguments(family, "del", resources))
                    .with_context(|| format!("delete managed {prefix}TPROXY mark rule"))?;
            }
            ensure!(
                !list_rules(family)?
                    .iter()
                    .any(|rule| rule.matches(resources)),
                "managed {prefix}TPROXY policy rule still exists after {MAX_DELETE_ATTEMPTS} delete attempts"
            );
        }
        Ok(())
    }

    fn delete_route(&self, resources: &ManagedTproxyResources) -> Result<()> {
        for &family in managed_families(resources).iter().rev() {
            let prefix = family_label(family);
            for _ in 0..MAX_DELETE_ATTEMPTS {
                if !list_routes(family, resources.route_table)?
                    .iter()
                    .any(|route| route.matches(resources))
                {
                    break;
                }
                run_ip(&route_arguments(family, "del", resources))
                    .with_context(|| format!("delete managed {prefix}TPROXY local route"))?;
            }
            ensure!(
                !list_routes(family, resources.route_table)?
                    .iter()
                    .any(|route| route.matches(resources)),
                "managed {prefix}TPROXY local route still exists after {MAX_DELETE_ATTEMPTS} delete attempts"
            );
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn replace_nft_script(
    current: &ManagedTproxyResources,
    desired: &ManagedTproxyPlan,
) -> Result<String> {
    ensure!(
        current == &desired.resources,
        "cannot atomically replace a TPROXY table with different ownership identifiers"
    );
    Ok(format!(
        "delete table {} {}\n{}",
        current.nft_family, current.table, desired.nft_script
    ))
}

#[cfg(target_os = "linux")]
fn ensure_table_owner(resources: &ManagedTproxyResources) -> Result<()> {
    let comment = nft_table_comment(&resources.nft_family, &resources.table)?
        .with_context(|| format!("nftables table {} was not created", resources.table))?;
    ensure!(
        comment == resources.comment,
        "nftables table {} has foreign ownership comment {:?}",
        resources.table,
        comment
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn route_arguments(
    family: AddressFamily,
    operation: &str,
    resources: &ManagedTproxyResources,
) -> Vec<String> {
    vec![
        family.ip_flag().into(),
        "route".into(),
        operation.into(),
        "local".into(),
        family.default_prefix().into(),
        "dev".into(),
        "lo".into(),
        "table".into(),
        resources.route_table.to_string(),
        "proto".into(),
        resources.protocol.to_string(),
    ]
}

#[cfg(target_os = "linux")]
fn rule_arguments(
    family: AddressFamily,
    operation: &str,
    resources: &ManagedTproxyResources,
) -> Vec<String> {
    vec![
        family.ip_flag().into(),
        "rule".into(),
        operation.into(),
        "priority".into(),
        resources.rule_priority.to_string(),
        "fwmark".into(),
        format!("{:#010x}/{:#010x}", resources.mark, resources.mask),
        "lookup".into(),
        resources.route_table.to_string(),
        "protocol".into(),
        resources.protocol.to_string(),
    ]
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct KernelRoute {
    kind: Option<String>,
    destination: String,
    interface: Option<String>,
    protocol: Option<u32>,
}

#[cfg(target_os = "linux")]
impl KernelRoute {
    fn matches(&self, resources: &ManagedTproxyResources) -> bool {
        self.kind.as_deref() == Some("local")
            && (self.destination == "0.0.0.0/0" || self.destination == "::/0")
            && self.interface.as_deref() == Some("lo")
            && self.protocol == Some(u32::from(resources.protocol))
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
            kind: value
                .get("type")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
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
    priority: u32,
    mark: Option<u32>,
    mask: Option<u32>,
    lookup: Option<u32>,
    protocol: Option<u32>,
}

#[cfg(target_os = "linux")]
impl KernelRule {
    fn matches(&self, resources: &ManagedTproxyResources) -> bool {
        self.priority == resources.rule_priority
            && self.mark == Some(resources.mark)
            && self.mask.unwrap_or(u32::MAX) == resources.mask
            && self.lookup == Some(resources.route_table)
            && self.protocol == Some(u32::from(resources.protocol))
    }

    fn matches_mark(&self, mark: u32) -> bool {
        self.mark
            .is_some_and(|rule_mark| (mark ^ rule_mark) & self.mask.unwrap_or(u32::MAX) == 0)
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
    let output = run_ip(&arguments)?;
    let values: Vec<serde_json::Value> = parse_bounded_json(&output.stdout, "ip rule JSON")?;
    Ok(values
        .into_iter()
        .filter_map(|value| {
            Some(KernelRule {
                priority: numeric_value(value.get("priority"))?,
                mark: numeric_value(value.get("fwmark")),
                mask: numeric_value(value.get("fwmask")),
                lookup: table_value(value.get("table")),
                protocol: numeric_value(value.get("protocol")),
            })
        })
        .collect())
}

#[cfg(target_os = "linux")]
fn nft_table_comment(family: &str, table: &str) -> Result<Option<String>> {
    let tables = run_nft(&["--json".into(), "list".into(), "tables".into()])?;
    let document: serde_json::Value = parse_bounded_json(&tables.stdout, "nft list tables JSON")?;
    let exists = document
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("table"))
        .any(|entry| {
            entry.get("family").and_then(serde_json::Value::as_str) == Some(family)
                && entry.get("name").and_then(serde_json::Value::as_str) == Some(table)
        });
    if !exists {
        return Ok(None);
    }
    // nftables 1.0.6 omits a table's comment from its JSON form even though
    // the text form retains it. Parse only the table header, before any chain
    // or rule comment, under LC_ALL=C.
    let output = run_nft(&["list".into(), "table".into(), family.into(), table.into()])?;
    let text = std::str::from_utf8(&output.stdout).context("nft table output is not UTF-8")?;
    let declaration = format!("table {family} {table} {{");
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    ensure!(
        lines.next() == Some(declaration.as_str()),
        "nftables returned an unexpected declaration for table {table}"
    );
    let owner_line = lines
        .next()
        .with_context(|| format!("nftables table {table} has no ownership comment"))?;
    let comment = owner_line
        .strip_prefix("comment \"")
        .and_then(|value| value.strip_suffix('"'))
        .map(str::to_string)
        .with_context(|| format!("nftables table {table} has no ownership comment"))?;
    Ok(Some(comment))
}

#[cfg(target_os = "linux")]
fn run_nft(arguments: &[String]) -> Result<Output> {
    let output = Command::new("nft")
        .env("LC_ALL", "C")
        .args(arguments)
        .output()
        .with_context(|| format!("run nft {} (install nftables)", arguments.join(" ")))?;
    ensure_command_success("nft", arguments, &output)?;
    Ok(output)
}

#[cfg(target_os = "linux")]
fn run_nft_script(script: &str, check: bool) -> Result<Output> {
    let mut command = Command::new("nft");
    command.env("LC_ALL", "C");
    if check {
        command.arg("--check");
    }
    command
        .args(["--file", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().context("start nft (install nftables)")?;
    child
        .stdin
        .take()
        .context("open nft stdin")?
        .write_all(script.as_bytes())
        .context("write nftables transaction")?;
    let output = child
        .wait_with_output()
        .context("wait for nft transaction")?;
    let arguments = if check {
        vec!["--check".into(), "--file".into(), "-".into()]
    } else {
        vec!["--file".into(), "-".into()]
    };
    ensure_command_success("nft", &arguments, &output)?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    use crate::runtime::capture::gateway::{GatewayConfig, GatewayPlan};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Failure {
        Route,
        Rule,
        Table,
        Replace,
    }

    #[derive(Default)]
    struct FakeState {
        route: Option<ManagedTproxyResources>,
        rule: Option<ManagedTproxyResources>,
        table: Option<ManagedTproxyPlan>,
        failure: Option<Failure>,
        replacements: usize,
        deletes: Vec<&'static str>,
    }

    #[derive(Clone, Default)]
    struct FakeOps(Arc<Mutex<FakeState>>);

    impl TproxyOps for FakeOps {
        fn check_available(
            &self,
            _desired: &ManagedTproxyPlan,
            _currently_owned: Option<&ManagedTproxyResources>,
        ) -> Result<()> {
            Ok(())
        }

        fn add_route(&self, resources: &ManagedTproxyResources) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            if state.failure == Some(Failure::Route) {
                bail!("injected route failure");
            }
            state.route = Some(resources.clone());
            Ok(())
        }

        fn add_rule(&self, resources: &ManagedTproxyResources) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            if state.failure == Some(Failure::Rule) {
                bail!("injected rule failure");
            }
            state.rule = Some(resources.clone());
            Ok(())
        }

        fn add_table(&self, plan: &ManagedTproxyPlan) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            if state.failure == Some(Failure::Table) {
                bail!("injected table failure");
            }
            state.table = Some(plan.clone());
            Ok(())
        }

        fn replace_table(
            &self,
            _current: &ManagedTproxyPlan,
            desired: &ManagedTproxyPlan,
        ) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            if state.failure == Some(Failure::Replace) {
                bail!("injected atomic replace failure");
            }
            state.table = Some(desired.clone());
            state.replacements += 1;
            Ok(())
        }

        fn delete_table(&self, _resources: &ManagedTproxyResources) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            state.table = None;
            state.deletes.push("table");
            Ok(())
        }

        fn delete_rule(&self, _resources: &ManagedTproxyResources) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            state.rule = None;
            state.deletes.push("rule");
            Ok(())
        }

        fn delete_route(&self, _resources: &ManagedTproxyResources) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            state.route = None;
            state.deletes.push("route");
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

    fn gateway(profile: &Profile) -> GatewayPlan {
        GatewayPlan::compile(profile, &GatewayConfig::default()).unwrap()
    }

    fn temp_root(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "spike-linux-tproxy-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn test_manager(root: &Path, profile: &Profile, ops: FakeOps) -> Result<LinuxTproxyManager> {
        let profile_path = root.join("Profile.conf");
        std::fs::create_dir_all(root)?;
        std::fs::write(&profile_path, "[Rule]\nFINAL,DIRECT\n")?;
        let namespace_inode = 7;
        let effective_uid = 1000;
        let mut manager = LinuxTproxyManager {
            profile_path: profile_path.clone(),
            state_path: tproxy_state_path(
                &profile_path,
                &root.join("state"),
                namespace_inode,
                effective_uid,
            ),
            namespace_inode,
            effective_uid,
            config: TproxyConfig::default(),
            ops: Box::new(ops),
            current: None,
            _state_lock: None,
        };
        manager.recover_stale()?;
        let gateway = gateway(profile);
        let plan = ManagedTproxyPlan::compile(
            profile,
            &manager.profile_path,
            manager.config,
            &gateway,
            manager.effective_uid,
        )?;
        manager.apply_initial(plan)?;
        Ok(manager)
    }

    #[test]
    fn partial_initial_apply_is_rolled_back_in_capture_order() {
        let root = temp_root("initial-failure");
        let ops = FakeOps::default();
        ops.0.lock().unwrap().failure = Some(Failure::Table);
        let result = test_manager(&root, &profile(""), ops.clone());
        assert!(result.is_err());
        let state = ops.0.lock().unwrap();
        assert!(state.route.is_none());
        assert!(state.rule.is_none());
        assert!(state.table.is_none());
        assert_eq!(state.deletes, ["table", "rule", "route"]);
        drop(state);
        let state_dir = root.join("state/linux-tproxy");
        assert!(!state_dir.exists() || std::fs::read_dir(state_dir).unwrap().next().is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reload_replaces_only_the_owned_table_atomically() {
        let root = temp_root("reload");
        let ops = FakeOps::default();
        let mut manager = test_manager(&root, &profile(""), ops.clone()).unwrap();
        let reloaded = profile("tun-excluded-routes = 10.0.0.0/8");
        manager.reconcile(&reloaded, &gateway(&reloaded)).unwrap();
        let state = ops.0.lock().unwrap();
        assert_eq!(state.replacements, 1);
        assert!(
            state
                .table
                .as_ref()
                .unwrap()
                .nft_script
                .contains("ip daddr 10.0.0.0/8 return")
        );
        assert!(state.deletes.is_empty());
        drop(state);
        manager.rollback().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_atomic_reload_keeps_the_previous_plan() {
        let root = temp_root("reload-failure");
        let ops = FakeOps::default();
        let mut manager = test_manager(&root, &profile(""), ops.clone()).unwrap();
        let previous = ops.0.lock().unwrap().table.clone();
        ops.0.lock().unwrap().failure = Some(Failure::Replace);
        let reloaded = profile("tun-excluded-routes = 10.0.0.0/8");
        let error = manager
            .reconcile(&reloaded, &gateway(&reloaded))
            .unwrap_err();
        assert!(error.to_string().contains("atomically reload"));
        assert_eq!(ops.0.lock().unwrap().table, previous);
        ops.0.lock().unwrap().failure = None;
        manager.rollback().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stale_journal_is_cleaned_before_idempotent_reapply() {
        let root = temp_root("recovery");
        let ops = FakeOps::default();
        let mut first = test_manager(&root, &profile(""), ops.clone()).unwrap();
        first.current.take().unwrap();
        drop(first);

        let mut recovered = test_manager(&root, &profile(""), ops.clone()).unwrap();
        assert_eq!(
            &ops.0.lock().unwrap().deletes[..3],
            ["table", "rule", "route"]
        );
        assert!(ops.0.lock().unwrap().table.is_some());
        recovered.rollback().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn journal_rejects_a_foreign_nftables_owner() {
        let root = temp_root("foreign-owner");
        let profile_path = root.join("Profile.conf");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&profile_path, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let source = profile("");
        let plan = ManagedTproxyPlan::compile(
            &source,
            &profile_path,
            TproxyConfig::default(),
            &gateway(&source),
            1000,
        )
        .unwrap();
        let mut foreign = plan.resources;
        foreign.comment = "spike:foreign".into();
        let error = foreign.validate(&profile_path, 1000).unwrap_err();
        assert!(error.to_string().contains("owner comment"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn version_one_journal_defaults_to_ipv4_resources() {
        let root = temp_root("journal-v1");
        let profile_path = root.join("Profile.conf");
        let state_path = root.join("state/linux-tproxy/owner.json");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&profile_path, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let source = profile("");
        let plan = ManagedTproxyPlan::compile(
            &source,
            &profile_path,
            TproxyConfig::default(),
            &gateway(&source),
            1000,
        )
        .unwrap();
        let mut value = serde_json::to_value(TproxyJournal {
            schema_version: 1,
            namespace_inode: 7,
            effective_uid: 1000,
            resources: plan.resources,
        })
        .unwrap();
        let resources = value["resources"].as_object_mut().unwrap();
        resources.remove("nft_family");
        resources.remove("ipv6_enabled");
        std::fs::create_dir_all(state_path.parent().unwrap()).unwrap();
        std::fs::write(&state_path, serde_json::to_vec(&value).unwrap()).unwrap();
        let journal = read_journal(&state_path).unwrap().unwrap();
        assert_eq!(journal.resources.nft_family, "ip");
        assert!(!journal.resources.ipv6_enabled);
        journal.resources.validate(&profile_path, 1000).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn dual_stack_resources_use_inet_table_and_ipv6_lifecycle() {
        let root = temp_root("dual-stack");
        let profile_path = root.join("Profile.conf");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&profile_path, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let source = profile("ipv6-vif = always");
        let plan = ManagedTproxyPlan::compile(
            &source,
            &profile_path,
            TproxyConfig {
                mode: crate::runtime::capture::tproxy::TproxyMode::Managed,
                ..TproxyConfig::default()
            },
            &gateway(&source),
            1000,
        )
        .unwrap();
        assert_eq!(plan.resources.nft_family, "inet");
        assert!(plan.resources.ipv6_enabled);
        assert!(plan.nft_script.contains("table inet"));
        assert!(plan.nft_script.contains("ip6 daddr ::/0"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn all_partial_apply_boundaries_are_recoverable() {
        for failure in [Failure::Route, Failure::Rule, Failure::Table] {
            let root = temp_root("all-boundaries");
            let ops = FakeOps::default();
            ops.0.lock().unwrap().failure = Some(failure);
            assert!(test_manager(&root, &profile(""), ops.clone()).is_err());
            let state = ops.0.lock().unwrap();
            assert!(state.route.is_none() && state.rule.is_none() && state.table.is_none());
            drop(state);
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_state_lock_rejects_a_second_owner() {
        let root = temp_root("state-lock");
        let state_path = root.join("state/linux-tproxy/owner.json");
        let first = acquire_state_lock(&state_path).unwrap();
        let error = acquire_state_lock(&state_path).unwrap_err();
        assert!(error.to_string().contains("another Spike process"));
        drop(first);
        let recovered = acquire_state_lock(&state_path).unwrap();
        drop(recovered);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn earlier_policy_rule_conflicts_use_kernel_mask_semantics() {
        let rule = KernelRule {
            priority: 9000,
            mark: Some(0x0101),
            mask: Some(0x00ff),
            lookup: Some(100),
            protocol: Some(99),
        };
        assert!(rule.matches_mark(0x0001));
        assert!(rule.matches_mark(0x0201));
        assert!(!rule.matches_mark(0x0002));
    }
}
