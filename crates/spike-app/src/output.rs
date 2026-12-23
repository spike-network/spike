use anyhow::{Context, Result};
use clap::Args;
use spike_control_client::{ControlApiClient, ControlClientError, ControlFailureKind};
use spike_control_types::{
    ControlConnectionKill, ControlConnections, ControlDnsFlush, ControlDnsQuery,
    ControlGeoIpLookup, ControlGroup, ControlGroupSelection, ControlGroupTest, ControlGroups,
    ControlHttpProbe, ControlLogs, ControlOutbound, ControlPerformance, ControlPolicies,
    ControlPolicyAvoidance, ControlReload, ControlReloadPreview, ControlRouteExplanation,
    ControlRuleUsage, ControlStatus, ControlThroughputTestTask, ControlThroughputTestTasks,
    ControlTrafficStatRecords, ControlVirtualIpLookup,
};
use spike_core::profile::{ParseOptions, Profile};
use spike_core::runtime::{
    CapabilityCategory, CapabilityFinding, CapabilityStatus, CapturePlanReport,
    CaptureRecoveryReport, CompatReport, DoctorReport, RuntimeDirectories, TproxyPlanReport,
    load_profile_with_modules,
};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::{
    CONTROL_EXIT_AUTHENTICATION, CONTROL_EXIT_ERROR, CONTROL_EXIT_UNAVAILABLE, CompatPartialPolicy,
    ControlClientArgs, raw_requested,
};

#[derive(Args, Debug)]
pub(crate) struct QueryArgs {
    #[command(flatten)]
    pub(crate) client: ControlClientArgs,
    /// Print the complete response as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

pub(crate) trait ControlOutput {
    fn to_pretty_json(&self) -> serde_json::Result<String>;
}

macro_rules! impl_control_output {
    ($($ty:ty),* $(,)?) => {
        $(
            impl ControlOutput for $ty {
                fn to_pretty_json(&self) -> serde_json::Result<String> {
                    serde_json::to_string_pretty(self)
                }
            }
        )*
    };
}

impl_control_output!(
    serde_json::Value,
    ControlConnectionKill,
    ControlConnections,
    ControlDnsFlush,
    ControlGeoIpLookup,
    ControlGroup,
    ControlGroupSelection,
    ControlGroupTest,
    ControlGroups,
    ControlHttpProbe,
    ControlLogs,
    ControlOutbound,
    ControlPerformance,
    ControlPolicies,
    ControlPolicyAvoidance,
    ControlReload,
    ControlReloadPreview,
    ControlRouteExplanation,
    ControlRuleUsage,
    ControlStatus,
    ControlThroughputTestTasks,
    ControlTrafficStatRecords,
    ControlVirtualIpLookup,
);

pub(crate) fn with_control_client(
    client: ControlClientArgs,
    runtime_dir: &Path,
    action: impl FnOnce(ControlApiClient) -> Result<ExitCode>,
) -> Result<ExitCode> {
    match client.into_client(runtime_dir) {
        Ok(client) => action(client),
        Err(error) => Ok(report_control_error(error)),
    }
}

pub(crate) fn run_control_with_exit<T: ControlOutput>(
    query: QueryArgs,
    runtime_dir: &Path,
    request: impl FnOnce(&ControlApiClient) -> Result<T, ControlClientError>,
    render: impl FnOnce(&T),
    exit_code: impl FnOnce(&T) -> ExitCode,
) -> Result<ExitCode> {
    match query
        .client
        .into_client(runtime_dir)
        .and_then(|client| request(&client))
    {
        Ok(value) => {
            if raw_requested(query.json) {
                println!("{}", value.to_pretty_json()?);
            } else {
                render(&value);
            }
            Ok(exit_code(&value))
        }
        Err(error) => Ok(report_control_error(error)),
    }
}

pub(crate) fn run_control<T: ControlOutput>(
    query: QueryArgs,
    runtime_dir: &Path,
    request: impl FnOnce(&ControlApiClient) -> Result<T, ControlClientError>,
    render: impl FnOnce(&T),
) -> Result<ExitCode> {
    run_control_with_exit(query, runtime_dir, request, render, |_| ExitCode::SUCCESS)
}

#[derive(Clone, Copy, Debug)]
pub(super) enum CompatDiagnosticSeverity {
    Warning,
    Error,
}

#[derive(Default)]
pub(super) struct CompatDiagnosticCounts {
    warning_count: usize,
    error_count: usize,
}

impl CompatDiagnosticCounts {
    pub(super) fn error_count(&self) -> usize {
        self.error_count
    }

    pub(super) fn warning_count(&self) -> usize {
        self.warning_count
    }
}

pub(super) fn print_control_route_explanation(explanation: &ControlRouteExplanation) {
    let context = &explanation.context;
    println!(
        "route: {}:{} protocol={} revision={}",
        context.host, context.port, context.protocol, explanation.revision
    );
    if let Some(source_ip) = context.source_ip {
        match context.source_port {
            Some(port) => println!("source: {source_ip}:{port}"),
            None => println!("source: {source_ip}"),
        }
    } else if let Some(source_port) = context.source_port {
        println!("source-port: {source_port}");
    }
    println!(
        "rule: {}{} -> {}",
        explanation.matched_rule.id,
        explanation
            .matched_rule
            .value
            .as_deref()
            .map(|value| format!(" ({})", single_line(value)))
            .unwrap_or_default(),
        single_line(&explanation.rule_policy)
    );
    if let Some(source) = &explanation.matched_rule.source {
        let origin = match (&source.module, &source.file) {
            (Some(module), _) => format!("module {}", single_line(module)),
            (None, Some(file)) => single_line(file),
            (None, None) => "profile".into(),
        };
        println!("rule-source: {origin}:{}", source.line);
        for set in &source.sets {
            println!(
                "set: {} {}{} matched {}",
                set.set_type,
                single_line(&set.source),
                set.line.map(|line| format!(":{line}")).unwrap_or_default(),
                single_line(&set.entry)
            );
        }
    }
    for group in &explanation.resolution.groups {
        println!(
            "group: {} [{}; {}; {}] -> {}",
            single_line(&group.name),
            group.kind,
            group.stage,
            group.basis,
            single_line(&group.selected)
        );
    }
    if !explanation.resolution.policy_chain.is_empty() {
        println!(
            "chain: {}",
            explanation
                .resolution
                .policy_chain
                .iter()
                .map(|policy| single_line(policy))
                .collect::<Vec<_>>()
                .join(" -> ")
        );
    }
    if let Some(action) = &explanation.resolution.builtin_action {
        println!("action: {action}");
    } else if let Some(node) = &explanation.resolution.final_node {
        println!(
            "node: {} ({})",
            single_line(node),
            explanation
                .resolution
                .outbound_type
                .as_deref()
                .unwrap_or("unknown")
        );
    }
    if let Some(error) = &explanation.resolution.error {
        println!("unresolved: {}", single_line(error));
    }
}

pub(super) fn print_doctor_report(report: &DoctorReport) {
    let outcome = if report.summary.failures > 0 {
        "FAILED"
    } else if report.summary.warnings > 0 {
        "WARNING"
    } else {
        "OK"
    };
    println!(
        "doctor: {outcome} (pass={} warning={} fail={} skipped={})",
        report.summary.passed,
        report.summary.warnings,
        report.summary.failures,
        report.summary.skipped
    );
    for check in &report.checks {
        for line in check.format_cli_lines() {
            println!("{line}");
        }
    }
}

fn join_or_dash(items: &[String]) -> String {
    if items.is_empty() {
        "-".to_string()
    } else {
        items.join(", ")
    }
}

pub(super) fn print_capture_plan_report(report: &CapturePlanReport) {
    if let Some(plan) = &report.plan {
        println!("capture-plan: OK");
        for detail in plan.summary_lines() {
            println!("  {detail}");
        }
        return;
    }

    println!("capture-plan: FAILED ({} error(s))", report.issues.len());
    for issue in &report.issues {
        println!(
            "[ERROR] {} line {} value={}: {}",
            issue.key, issue.line, issue.value, issue.message
        );
    }
}

pub(super) fn print_capture_recovery_report(report: &CaptureRecoveryReport) {
    println!(
        "capture-recover: {}",
        if report.recovered {
            "RECOVERED"
        } else {
            "NO OWNED STATE"
        }
    );
    println!("tun-routes: {}", report.tun_routes.as_str());
    println!("tproxy: {}", report.tproxy.as_str());
}

pub(super) fn print_tproxy_plan_report(report: &TproxyPlanReport) {
    let Some(plan) = &report.plan else {
        println!("tproxy-plan: FAILED ({} error(s))", report.issues.len());
        for issue in &report.issues {
            println!(
                "[ERROR] {} line {} value={}: {}",
                issue.key, issue.line, issue.value, issue.message
            );
        }
        return;
    };

    println!("tproxy-plan: OK");
    for detail in plan.summary_lines() {
        println!("  {detail}");
    }
    println!("apply policy routing:");
    for command in &plan.policy_routing.apply_commands {
        println!("  {command}");
    }
    println!("apply nftables (validate with `nft --check --file PLAN` first):");
    print!("{}", plan.nftables.script);
    println!("rollback:");
    println!("  {}", plan.nftables.rollback_command);
    for command in &plan.policy_routing.rollback_commands {
        println!("  {command}");
    }
}

pub(super) fn print_control_connections(connections: &ControlConnections) {
    println!("sequence: {}", connections.sequence);
    println!("live: {}", connections.live.len());
    for connection in &connections.live {
        print_control_connection(connection, "live");
    }
    println!("recent: {}", connections.recent.len());
    for connection in &connections.recent {
        let status = if connection.kill_requested {
            "killed"
        } else if connection.ok {
            "ok"
        } else {
            "failed"
        };
        print_control_connection(connection, status);
    }
}

pub(super) fn print_control_connection(
    connection: &spike_core::runtime::ControlConnection,
    status: &str,
) {
    println!(
        "#{}  status={}  peer={}  destination={}:{}  policy={}  kind={}  duration_ms={}  upload_bytes={}  download_bytes={}{}",
        connection.id,
        if connection.kill_requested && status == "live" {
            "kill-requested"
        } else {
            status
        },
        single_line(&connection.peer),
        single_line(&connection.host),
        connection.port,
        single_line(&connection.policy),
        single_line(&connection.kind),
        connection
            .duration_ms
            .map(|duration| duration.to_string())
            .unwrap_or_else(|| "-".into()),
        connection.upload_bytes,
        connection.download_bytes,
        connection
            .error
            .as_deref()
            .map(|error| format!("  error={}", single_line(error)))
            .unwrap_or_default(),
    );
}

pub(super) fn print_control_connection_kill(killed: &ControlConnectionKill) {
    println!("connection: {}", killed.id);
    println!(
        "kill: {}",
        if killed.already_requested {
            "already-requested"
        } else {
            "requested"
        }
    );
}

pub(super) fn print_control_dns_query(query: &ControlDnsQuery, show_trace: bool) {
    println!("revision: {}", query.revision);
    println!("name: {}", query.name);
    println!("type: {}", query.qtype);
    println!("mode: {}", query.mode);
    println!("ok: {}", query.ok);
    println!("source: {}", query.source);
    println!("cached: {}", query.cached);
    println!("elapsed_ms: {}", query.elapsed_ms);
    if let Some(ttl) = query.cache_ttl_secs {
        println!("cache_ttl_secs: {ttl}");
    }
    if let Some(server) = &query.server {
        println!("server: {server}");
    }
    if let Some(interface) = &query.interface {
        println!("interface: {interface}");
    }
    if query.qtype == "ALL" {
        for (label, is_family) in [("A", true), ("AAAA", false)] {
            let addresses = query
                .addresses
                .iter()
                .filter(|address| {
                    address
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_ipv4() == is_family)
                })
                .cloned()
                .collect::<Vec<_>>();
            println!("{label}: {}", join_or_dash(&addresses));
        }
    } else {
        println!("addresses: {}", join_or_dash(&query.addresses));
    }
    if show_trace {
        for step in &query.steps {
            println!(
                "step: {}  status={}  latency_ms={}",
                step.stage, step.status, step.latency_ms
            );
        }
    }
}

pub(super) fn print_control_dns_flush(flushed: &ControlDnsFlush) {
    println!("revision: {}", flushed.revision);
    println!("flush: ok");
    println!("cache_entries_removed: {}", flushed.cache_entries_removed);
    println!(
        "fake_ip_entries_removed: {}",
        flushed.fake_ip_entries_removed
    );
    println!(
        "real_ip_mappings_removed: {}",
        flushed.real_ip_mappings_removed
    );
}

pub(super) fn list_profile_groups(
    file: PathBuf,
    refresh: bool,
    json: bool,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    directories.validate_for_profile(&file)?;
    let runtime = tokio::runtime::Runtime::new()?;
    let installed_dir = directories.state_dir.join("modules");
    let profile = runtime.block_on(load_profile_with_modules(
        &file,
        &ParseOptions {
            expand_includes: true,
            current_platform_only: true,
            yaml_config: true,
            ..Default::default()
        },
        &directories.cache_dir,
        Some(installed_dir.as_path()),
    ))?;
    let base_dir = file
        .parent()
        .map(|path| path.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let mut table = spike_core::runtime::PolicyTable::from_profile(&profile)?;
    let report = runtime.block_on(table.load_policy_paths(
        &profile,
        spike_core::runtime::PolicyPathLoadOptions {
            base_dir,
            cache_dir: directories.cache_dir.join("policy-path"),
            force_refresh: refresh,
            ..Default::default()
        },
    ))?;
    for source in &report.sources {
        eprintln!("info: {source}");
    }
    for error in &report.errors {
        eprintln!("error: {error}");
    }

    let names = table.sorted_group_names();
    if raw_requested(json) {
        let groups: Vec<_> = names
            .iter()
            .filter_map(|name| {
                let group = table.find_group(name)?;
                Some(serde_json::json!({
                    "name": name,
                    "kind": group.kind.as_str(),
                    "members": group.members,
                    "default_member": group.default_member,
                    "policy_path": group.policy_path.as_deref().map(display_policy_path),
                }))
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": 1,
                "ok": report.errors.is_empty(),
                "source": file.display().to_string(),
                "groups": groups,
                "leaves": table.leaf_count(),
                "policy_path_proxies_added": report.proxies_added,
            }))?
        );
    } else {
        for name in names {
            let Some(group) = table.find_group(&name) else {
                continue;
            };
            let path_note = group
                .policy_path
                .as_deref()
                .map(display_policy_path)
                .map(|path| format!("  policy-path={path}"))
                .unwrap_or_default();
            println!(
                "{name}  type={}  members={} [{}]{}",
                group.kind.as_str(),
                group.members.len(),
                display_members(&group.members),
                path_note
            );
        }
        if !table.has_groups() {
            eprintln!("(no proxy groups)");
        }
        eprintln!(
            "leaves={}  policy-path proxies_added={}",
            table.leaf_count(),
            report.proxies_added
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub(super) fn load_profile_sync(
    file: &std::path::Path,
    options: &ParseOptions,
    directories: &RuntimeDirectories,
) -> Result<Profile> {
    let runtime = tokio::runtime::Runtime::new()?;
    let installed_dir = directories.state_dir.join("modules");
    runtime
        .block_on(load_profile_with_modules(
            file,
            options,
            &directories.cache_dir,
            Some(installed_dir.as_path()),
        ))
        .with_context(|| format!("load {}", file.display()))
}

pub(super) fn display_policy_path(path: &str) -> String {
    if path.to_ascii_lowercase().starts_with("http://")
        || path.to_ascii_lowercase().starts_with("https://")
    {
        spike_core::runtime::display_remote_resource(path)
    } else {
        path.to_string()
    }
}

pub(super) fn display_members(members: &[String]) -> String {
    if members.len() > 8 {
        format!(
            "{}, … (+{} more)",
            members[..8].join(", "),
            members.len() - 8
        )
    } else {
        members.join(", ")
    }
}

pub(super) fn print_control_groups(groups: &ControlGroups) {
    println!("revision: {}", groups.revision);
    println!("groups: {}", groups.groups.len());
    for group in &groups.groups {
        println!(
            "{}  type={}  selected={}  override={}  members={} [{}]",
            group.name,
            group.kind,
            group.selected.as_deref().unwrap_or("-"),
            group.override_member.as_deref().unwrap_or("-"),
            group.members.len(),
            display_members(&group.members)
        );
    }
}

pub(super) fn print_control_policies(policies: &ControlPolicies) {
    println!("revision: {}", policies.revision);
    println!("policies: {}", policies.policies.len());
    for policy in &policies.policies {
        if let Some(status) = &policy.wireguard {
            println!(
                "{}  type={}  udp={}  underlying={}  state={}  transport={}  tcp={}  udp_sessions={}  peers={}{}",
                policy.name,
                policy.r#type,
                policy.udp,
                policy.underlying_proxy.as_deref().unwrap_or("DIRECT"),
                status.state,
                status.transport,
                status.active_tcp,
                status.active_udp,
                status.peers.len(),
                status
                    .error
                    .as_deref()
                    .map(|error| format!("  error={}", single_line(error)))
                    .unwrap_or_default()
            );
        } else if let Some(status) = &policy.tailscale {
            println!(
                "{}  type={}  udp={}  underlying={}  state={}  transport={}  active={}  peers={}{}{}",
                policy.name,
                policy.r#type,
                policy.udp,
                policy.underlying_proxy.as_deref().unwrap_or("DIRECT"),
                status.state,
                status.transport,
                status.active_connections,
                status.peers.len(),
                status
                    .auth_warning
                    .as_deref()
                    .map(|warning| format!("  auth-key={warning}"))
                    .unwrap_or_default(),
                status
                    .error
                    .as_deref()
                    .map(|error| format!("  error={}", single_line(error)))
                    .unwrap_or_default()
            );
        } else {
            println!(
                "{}  type={}  udp={}  underlying={}",
                policy.name,
                policy.r#type,
                policy.udp,
                policy.underlying_proxy.as_deref().unwrap_or("DIRECT")
            );
        }
    }
}

pub(super) fn print_control_group_selection(selection: &ControlGroupSelection) {
    println!("revision: {}", selection.revision);
    println!("group: {}", selection.group);
    println!("selected: {}", selection.member);
    println!("override: {}", selection.override_active);
    if let Some(retest) = &selection.active_retest {
        println!(
            "active retest: examined={} pending={} unaffected={} unchanged={} kill_requested={} indeterminate={}",
            retest.examined,
            retest.pending,
            retest.unaffected,
            retest.unchanged,
            retest.kill_requested,
            retest.indeterminate
        );
    }
}

pub(super) fn print_control_group_test(test: &ControlGroupTest) {
    println!("revision: {}", test.revision);
    println!("group: {}", test.group);
    println!("ok: {}", test.ok);
    for result in &test.results {
        println!(
            "{}  status={}  latency_ms={}  udp_status={}  udp_latency_ms={}{}{}",
            result.member,
            if result.ok { "ok" } else { "failed" },
            result
                .latency_ms
                .map(|latency| latency.to_string())
                .unwrap_or_else(|| "-".into()),
            result
                .udp_ok
                .map(|ok| if ok { "ok" } else { "failed" })
                .unwrap_or("-"),
            result
                .udp_latency_ms
                .map(|latency| latency.to_string())
                .unwrap_or_else(|| "-".into()),
            result
                .error
                .as_deref()
                .map(|error| format!("  error={}", single_line(error)))
                .unwrap_or_default(),
            result
                .udp_error
                .as_deref()
                .map(|error| format!("  udp_error={}", single_line(error)))
                .unwrap_or_default()
        );
    }
}

pub(super) fn print_control_throughput_task(task: &ControlThroughputTestTask) {
    println!(
        "id={} status={:?} direction={:?} policy={} bytes={} rate_Bps={} concurrency={} url={}{}",
        task.id,
        task.status,
        task.direction,
        task.policy,
        task.bytes,
        task.bytes_per_second,
        task.concurrency,
        task.url,
        task.error
            .as_deref()
            .map(|error| format!(" error={}", single_line(error)))
            .unwrap_or_default(),
    );
}

pub(super) fn single_line(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(512)
        .collect()
}

pub(super) fn print_control_status(status: &ControlStatus) {
    println!("status: running");
    if let Some(revision) = status.revision {
        println!("revision: {revision}");
    }
    println!("profile: {}", status.profile);
    println!("loaded_at_unix: {}", status.loaded_at_unix);
    if let Some(uptime) = status.uptime_seconds {
        println!("uptime_seconds: {uptime}");
    }
    if let Some(version) = &status.core_version {
        println!("core_version: {version}");
    }
    println!("groups: {}", status.groups);
    println!("leaves: {}", status.leaves);
    println!("rules: {}", status.rules);
    println!("geoip_loaded: {}", status.geoip_loaded);
    if let Some(outbound) = &status.outbound {
        print_control_outbound(outbound);
    }
    for feature in &status.features {
        println!(
            "feature {}: {}{}",
            feature.name,
            if feature.enabled { "on" } else { "off" },
            if feature.available {
                ""
            } else {
                " (unavailable)"
            }
        );
    }
    println!("dns_servers: {}", join_or_dash(&status.dns_servers));
    println!(
        "listeners: {}",
        if status.listeners.is_empty() {
            "-".to_string()
        } else {
            status
                .listeners
                .iter()
                .map(|listener| format!("{}://{}", listener.kind, listener.address))
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    if let Some(gateway) = &status.gateway {
        println!("gateway_forwarding: {}", gateway.forwarding_enabled);
        println!("gateway_interfaces: {}", join_or_dash(&gateway.interfaces));
        println!(
            "gateway_clients: {} ({})",
            join_or_dash(&gateway.client_cidrs),
            gateway.client_restriction.as_str()
        );
    }
    if let Some(refresh) = &status.provider_refresh {
        println!(
            "provider_refresh: {} policy={} ruleset={} refreshing={}",
            if refresh.enabled {
                "enabled"
            } else {
                "disabled"
            },
            refresh.policy_providers,
            refresh.ruleset_providers,
            refresh.refreshing
        );
        println!(
            "provider_refresh_metrics: attempts={} successes={} failures={} consecutive_failures={}",
            refresh.attempts_total,
            refresh.successes_total,
            refresh.failures_total,
            refresh.consecutive_failures
        );
        if let Some(next_attempt_unix) = refresh.next_attempt_unix {
            println!("provider_refresh_next_attempt_unix: {next_attempt_unix}");
        }
        if let Some(backoff_seconds) = refresh.backoff_seconds {
            println!("provider_refresh_backoff_seconds: {backoff_seconds}");
        }
        if let Some(last_result) = &refresh.last_result {
            println!("provider_refresh_last_result: {last_result}");
        }
        if let Some(last_attempt_unix) = refresh.last_attempt_unix {
            println!("provider_refresh_last_attempt_unix: {last_attempt_unix}");
        }
        if let Some(last_success_unix) = refresh.last_success_unix {
            println!("provider_refresh_last_success_unix: {last_success_unix}");
        }
    }
    if let Some(network) = &status.network_change {
        println!(
            "network_change: {} events={}",
            if network.supported {
                "supported"
            } else {
                "unsupported"
            },
            network.events_total
        );
        if let Some(changed_at) = network.last_changed_unix_ms {
            println!("network_change_last_unix_ms: {changed_at}");
        }
        if let Some(source) = &network.last_source {
            println!("network_change_source: {source}");
        }
    }
}

pub(super) fn print_control_outbound(outbound: &ControlOutbound) {
    println!("outbound_mode: {}", outbound.mode.as_str());
    println!(
        "global_policy: {}",
        outbound.global_policy.as_deref().unwrap_or("-")
    );
}

pub(super) fn print_control_reload(reload: &ControlReload) {
    println!("reload: ok");
    println!("revision: {}", reload.revision);
    println!("profile: {}", reload.profile);
    println!("loaded_at_unix: {}", reload.loaded_at_unix);
    println!("groups: {}", reload.groups);
    println!("leaves: {}", reload.leaves);
    println!("rules: {}", reload.rules);
    println!(
        "classification: {}",
        reload_classification_name(reload.classification)
    );
    print_reload_changes("hot_applied", &reload.hot_applied);
    print_reload_changes("restart_required", &reload.restart_required);
}

pub(super) fn print_control_reload_preview(preview: &ControlReloadPreview) {
    println!(
        "reload preview: {}",
        if preview.ok { "ok" } else { "invalid" }
    );
    println!("current_revision: {}", preview.current_revision);
    if let Some(candidate_revision) = preview.candidate_revision {
        println!("candidate_revision: {candidate_revision}");
    }
    println!(
        "classification: {}",
        reload_classification_name(preview.classification)
    );
    print_reload_changes("hot_applied", &preview.hot_applied);
    print_reload_changes("restart_required", &preview.restart_required);
    for error in &preview.errors {
        println!("error: {}: {}", error.code, error.message);
    }
}

pub(super) fn print_reload_changes(
    label: &str,
    changes: &[spike_core::runtime::ControlReloadChange],
) {
    if changes.is_empty() {
        println!("{label}: none");
        return;
    }
    println!("{label}:");
    for change in changes {
        println!("  {}: {} -> {}", change.field, change.before, change.after);
    }
}

pub(super) fn reload_classification_name(
    classification: spike_core::runtime::ControlReloadClassification,
) -> &'static str {
    use spike_core::runtime::ControlReloadClassification::{
        HotApply, Invalid, Mixed, NoChange, RestartRequired,
    };
    match classification {
        NoChange => "no_change",
        HotApply => "hot_apply",
        RestartRequired => "restart_required",
        Mixed => "mixed",
        Invalid => "invalid",
    }
}

pub(super) fn report_control_error(error: ControlClientError) -> ExitCode {
    eprintln!("error: {error}");
    ExitCode::from(match error.kind() {
        ControlFailureKind::Unavailable => CONTROL_EXIT_UNAVAILABLE,
        ControlFailureKind::Authentication => CONTROL_EXIT_AUTHENTICATION,
        ControlFailureKind::Error => CONTROL_EXIT_ERROR,
    })
}

pub(super) fn legacy_endpoint_base_url(url: &str, endpoint: &str) -> String {
    let suffix = format!("/{endpoint}");
    url.strip_suffix(&suffix).unwrap_or(url).to_string()
}

pub(super) fn parse_selects(selects: Vec<String>) -> Result<Vec<(String, String)>> {
    selects
        .into_iter()
        .map(|select| {
            let (group, member) = select
                .split_once('=')
                .with_context(|| format!("--select expects GROUP=MEMBER, got `{select}`"))?;
            Ok((group.trim().to_string(), member.trim().to_string()))
        })
        .collect()
}

pub(super) fn emit_compat_diagnostics(
    report: &CompatReport,
    strict: bool,
    partial: CompatPartialPolicy,
) -> CompatDiagnosticCounts {
    let mut counts = CompatDiagnosticCounts::default();
    for finding in &report.capabilities {
        let severity = match finding.status {
            CapabilityStatus::ParseOnly | CapabilityStatus::Unsupported if strict => {
                Some(CompatDiagnosticSeverity::Error)
            }
            CapabilityStatus::Partial => match partial {
                CompatPartialPolicy::Ignore => None,
                CompatPartialPolicy::Warn => Some(CompatDiagnosticSeverity::Warning),
                CompatPartialPolicy::Error => Some(CompatDiagnosticSeverity::Error),
            },
            _ => None,
        };
        let Some(severity) = severity else {
            continue;
        };

        match severity {
            CompatDiagnosticSeverity::Warning => counts.warning_count += 1,
            CompatDiagnosticSeverity::Error => counts.error_count += 1,
        }
        print_compat_diagnostic(finding, severity);
    }
    counts
}

pub(super) fn print_compat_diagnostic(
    finding: &CapabilityFinding,
    severity: CompatDiagnosticSeverity,
) {
    let location = match (&finding.source, finding.line) {
        (Some(source), Some(line)) => format!("{source}:{line}: "),
        (Some(source), None) => format!("{source}: "),
        (None, Some(line)) => format!("{line}: "),
        (None, None) => String::new(),
    };
    let severity = match severity {
        CompatDiagnosticSeverity::Warning => "warning",
        CompatDiagnosticSeverity::Error => "error",
    };
    let category = match finding.category {
        CapabilityCategory::Directive => "directive",
        CapabilityCategory::Section => "section",
        CapabilityCategory::GeneralKey => "General key",
        CapabilityCategory::Rule => "rule",
        CapabilityCategory::RuleModifier => "rule modifier",
        CapabilityCategory::Group => "group",
        CapabilityCategory::GroupParameter => "group parameter",
        CapabilityCategory::ProxyType => "proxy type",
        CapabilityCategory::ProxyParameter => "proxy parameter",
    };
    let subject = finding
        .subject
        .as_deref()
        .map(|subject| format!(" ({subject})"))
        .unwrap_or_default();
    eprintln!(
        "{location}compat {severity}: {category} `{}`{subject}: {}",
        finding.name, finding.reason
    );
}
