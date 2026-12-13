use anyhow::{Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use spike_control_client::{ControlApiClient, ControlClientError};
use spike_control_types::{
    ControlConnectionKill, ControlConnections, ControlDnsFlush, ControlGeoIpLookup, ControlGroup,
    ControlGroupSelection, ControlGroupTest, ControlGroups, ControlHttpProbe, ControlLogs,
    ControlOutbound, ControlOutboundRequest, ControlPerformance, ControlPolicies,
    ControlPolicyAvoidance, ControlPolicyAvoidanceAction, ControlPolicyAvoidanceRequest,
    ControlReload, ControlReloadPreview, ControlRouteExplainRequest, ControlRouteExplanation,
    ControlRuleUsage, ControlStatus, ControlThroughputDirection, ControlThroughputTestRequest,
    ControlThroughputTestStatus, ControlThroughputTestTask, ControlThroughputTestTasks,
    ControlTrafficStatRecords, ControlVirtualIpLookup,
};
use spike_core::runtime::{OutboundMode, RuntimeDirectories};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use super::management_cli::{self, QueryArgs};
use super::output::*;
use super::{CONTROL_EXIT_ERROR, ControlClientArgs, raw_requested};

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

fn print_probe_value(
    response: &serde_json::Value,
    json: bool,
    ok_context: &str,
    render: impl FnOnce(&serde_json::Value, bool) -> Result<()>,
) -> Result<ExitCode> {
    let ok = response
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .with_context(|| format!("{ok_context} response is missing `ok`"))?;
    if raw_requested(json) {
        println!("{}", serde_json::to_string_pretty(response)?);
    } else {
        render(response, ok)?;
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn run_post_probe(
    query: QueryArgs,
    runtime_dir: &Path,
    path: &str,
    body: &serde_json::Value,
    render: impl FnOnce(&serde_json::Value, bool) -> Result<ExitCode>,
) -> Result<ExitCode> {
    let json = query.json;
    match query
        .client
        .into_client(runtime_dir)
        .and_then(|client| client.post_json_body::<serde_json::Value, _>(path, body))
    {
        Ok(response) => render(&response, json),
        Err(error) => Ok(report_control_error(error)),
    }
}

#[derive(Subcommand, Debug)]
pub(super) enum GroupCmd {
    /// List runtime groups, or inspect a profile offline with `--file`
    List {
        /// Profile to inspect offline; omit to query a running instance
        #[arg(
            short = 'f',
            long = "file",
            conflicts_with_all = ["url", "socket", "bearer", "basic", "timeout"]
        )]
        file: Option<PathBuf>,
        /// Force re-fetch remote policy-path in offline profile mode
        #[arg(long, requires = "file")]
        refresh: bool,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Show one runtime group and its current selection
    Get {
        #[arg(value_name = "GROUP")]
        group: String,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Select a group member, or use `auto` to clear a manual override
    Set {
        #[arg(value_name = "GROUP")]
        group: String,
        #[arg(value_name = "POLICY|auto")]
        member: String,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Select one member in a running group
    Select {
        #[arg(value_name = "GROUP")]
        group: String,
        #[arg(value_name = "MEMBER")]
        member: String,
        /// Keep active connections on their existing policy paths
        #[arg(long)]
        keep_active: bool,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Clear a manual choice and resume the group's configured/automatic behavior
    Auto {
        #[arg(value_name = "GROUP")]
        group: String,
        /// Keep active connections on their existing policy paths
        #[arg(long)]
        keep_active: bool,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Probe every member in a running group, or one optional member
    Test {
        #[arg(value_name = "GROUP")]
        group: String,
        #[arg(value_name = "MEMBER")]
        member: Option<String>,
        #[command(flatten)]
        query: QueryArgs,
    },
}

#[derive(Args, Debug)]
pub(super) struct ThroughputTransferArgs {
    /// Override the configured [Testing] URL
    #[arg(long, value_name = "URL")]
    target: Option<String>,
    /// Transfer connection count (1-8)
    #[arg(long)]
    concurrency: Option<usize>,
    /// Wall-clock limit in seconds (1-60)
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=60))]
    duration: Option<u64>,
    /// Total transfer cap in bytes (maximum 4 GiB)
    #[arg(long, value_name = "BYTES")]
    byte_limit: Option<u64>,
    /// Progress polling interval in milliseconds
    #[arg(long, default_value_t = 250, value_parser = clap::value_parser!(u64).range(100..))]
    interval: u64,
    #[command(flatten)]
    query: QueryArgs,
}

#[derive(Args, Debug)]
pub(super) struct ThroughputStartArgs {
    /// Policy or group used for every transfer connection
    #[arg(long, value_name = "POLICY")]
    policy: String,
    /// Return after queueing instead of following progress
    #[arg(long)]
    no_follow: bool,
    #[command(flatten)]
    transfer: ThroughputTransferArgs,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(super) enum BandwidthDirectionArg {
    Download,
    Upload,
}

#[derive(Args, Debug)]
pub(super) struct TestPolicyBandwidthArgs {
    #[arg(value_enum)]
    direction: BandwidthDirectionArg,
    policy: String,
    #[command(flatten)]
    transfer: ThroughputTransferArgs,
}

#[derive(Args, Debug)]
pub(super) struct TestPolicyArgs {
    #[arg(value_name = "POLICY")]
    policy: String,
    /// Override the configured proxy-test URL
    #[arg(long, value_name = "URL")]
    target: Option<String>,
    #[command(flatten)]
    query: QueryArgs,
}

#[derive(Args, Debug)]
pub(super) struct TestPolicyUdpArgs {
    #[arg(value_name = "POLICY")]
    policy: String,
    #[command(flatten)]
    query: QueryArgs,
}

#[derive(Args, Debug)]
pub(super) struct TestPolicyNatTypeArgs {
    #[arg(value_name = "POLICY")]
    policy: String,
    /// STUN server (default: stun.cloudflare.com:3478)
    #[arg(long, value_name = "HOST:PORT")]
    server: Option<String>,
    #[command(flatten)]
    query: QueryArgs,
}

#[derive(Args, Debug)]
pub(super) struct TestPolicyExternalIpArgs {
    #[arg(value_name = "POLICY")]
    policy: String,
    /// Override the default IP echo endpoint
    #[arg(long, value_name = "URL")]
    target: Option<String>,
    #[command(flatten)]
    query: QueryArgs,
}

#[derive(Subcommand, Debug)]
pub(super) enum NetworkTestCmd {
    /// Determine the public IP address selected by current routing rules
    ExternalIp(NetworkExternalIpArgs),
    /// Discover UDP NAT behavior through the current routing rules
    NatType(NetworkNatTypeArgs),
    /// Measure each configured DNS upstream independently
    Dns(QueryArgs),
    /// Measure each configured encrypted DNS upstream independently
    EncryptedDns(QueryArgs),
    /// Ping the active IPv4 default router once
    V4Router(QueryArgs),
}

#[derive(Args, Debug)]
pub(super) struct NetworkExternalIpArgs {
    /// Override the default IP echo endpoint
    #[arg(long, value_name = "URL")]
    target: Option<String>,
    #[command(flatten)]
    query: QueryArgs,
}

#[derive(Args, Debug)]
pub(super) struct NetworkNatTypeArgs {
    /// STUN server (default: stun.cloudflare.com:3478)
    #[arg(long, value_name = "HOST:PORT")]
    server: Option<String>,
    #[command(flatten)]
    query: QueryArgs,
}

#[derive(Args, Debug)]
pub(super) struct TestAllPoliciesArgs {
    /// Override the configured proxy-test URL
    #[arg(long, value_name = "URL")]
    target: Option<String>,
    #[command(flatten)]
    query: QueryArgs,
}

#[derive(Subcommand, Debug)]
pub(super) enum ThroughputCmd {
    /// Start a bounded download test
    Download(ThroughputStartArgs),
    /// Start a bounded upload test
    Upload(ThroughputStartArgs),
    /// Show one throughput task
    Get {
        id: u64,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// List recent throughput tasks
    List {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Cancel a queued or running throughput task
    Cancel {
        id: u64,
        #[command(flatten)]
        query: QueryArgs,
    },
}

#[derive(Subcommand, Debug)]
pub(super) enum PolicyCmd {
    /// List policies and protocol-specific runtime diagnostics
    List(QueryArgs),
    /// Show or change the policies automatic groups avoid while another member
    /// is usable; the set clears when the core restarts
    Avoid {
        #[arg(value_enum, default_value = "list")]
        action: PolicyAvoidArg,
        /// Policy names for `add` and `remove`
        #[arg(value_name = "POLICY")]
        policies: Vec<String>,
        #[command(flatten)]
        query: QueryArgs,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(super) enum PolicyAvoidArg {
    List,
    Add,
    Remove,
    Clear,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(super) enum OutboundModeArg {
    Direct,
    #[value(alias = "proxy")]
    Global,
    Rule,
}

impl From<OutboundModeArg> for OutboundMode {
    fn from(value: OutboundModeArg) -> Self {
        match value {
            OutboundModeArg::Direct => Self::Direct,
            OutboundModeArg::Global => Self::Global,
            OutboundModeArg::Rule => Self::Rule,
        }
    }
}

#[derive(Subcommand, Debug)]
pub(super) enum OutboundCmd {
    /// Show the current outbound mode
    Get(QueryArgs),
    /// Switch to direct, global, or rule mode
    Set {
        #[arg(value_enum)]
        mode: OutboundModeArg,
        /// Policy used by global mode; the previous value is reused when omitted
        #[arg(long, value_name = "POLICY")]
        policy: Option<String>,
        #[command(flatten)]
        query: QueryArgs,
    },
}

#[derive(Subcommand, Debug)]
pub(super) enum GlobalPolicyCmd {
    /// Show the policy selected for Global Proxy mode
    Get(QueryArgs),
    /// Select a policy without changing the active outbound mode
    Set {
        policy: String,
        #[command(flatten)]
        query: QueryArgs,
    },
}

#[derive(Subcommand, Debug)]
pub(super) enum ConnectionCmd {
    /// List the current live and recent connection snapshot
    List(QueryArgs),
    /// Poll connection snapshots until interrupted or `--count` is reached
    Watch {
        /// Poll interval in milliseconds (minimum 50)
        #[arg(
            long,
            value_name = "MILLISECONDS",
            default_value = "1000",
            value_parser = clap::value_parser!(u64).range(50..)
        )]
        interval: u64,
        /// Stop after this many snapshots; zero watches until interrupted
        #[arg(long, default_value_t = 0)]
        count: usize,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Request cancellation of one live connection ID
    Kill {
        #[arg(value_name = "ID")]
        id: u64,
        #[command(flatten)]
        query: QueryArgs,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(super) enum DnsRecordType {
    A,
    Aaaa,
    All,
}

impl DnsRecordType {
    fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::All => "ALL",
        }
    }
}

#[derive(Subcommand, Debug)]
pub(super) enum DnsCmd {
    /// Resolve a name through the running instance
    Lookup(DnsResolveArgs),
    /// Resolve a name and show each DNS pipeline stage
    Trace(DnsResolveArgs),
    /// Legacy spelling of `dns trace`
    Query(DnsResolveArgs),
    /// Clear the running instance's DNS cache and fake-IP mappings
    Flush(QueryArgs),
}

#[derive(Args, Debug)]
pub(super) struct DnsResolveArgs {
    #[arg(value_name = "NAME")]
    name: String,
    /// DNS record type
    #[arg(long = "type", value_enum, ignore_case = true)]
    qtype: Option<DnsRecordType>,
    /// Apply the client-facing fake-IP behavior used by DNS hijack
    #[arg(long = "client")]
    client_mode: bool,
    /// Force the DNS pipeline to use this network interface
    #[arg(long, conflicts_with = "client_mode")]
    interface: Option<String>,
    /// Surge-compatible spelling for --interface
    #[arg(value_name = "interface=NAME", conflicts_with_all = ["interface", "client_mode"])]
    interface_argument: Option<String>,
    #[command(flatten)]
    query: QueryArgs,
}

#[derive(Subcommand, Debug)]
pub(super) enum RuleCmd {
    /// Explain the current rule, group, and underlying-proxy route
    #[command(visible_alias = "explain")]
    Match(Box<RuleMatchArgs>),
    /// Manage process-local rules that precede profile rules
    Temp {
        #[command(subcommand)]
        command: Box<management_cli::TemporaryRuleCmd>,
    },
}

#[derive(Args, Debug)]
pub(super) struct RuleMatchArgs {
    #[arg(value_name = "HOST_OR_URL")]
    host: String,
    /// Destination port
    #[arg(long)]
    port: Option<u16>,
    /// Router protocol tag such as TCP, UDP, HTTP, HTTPS, or QUIC
    #[arg(long)]
    protocol: Option<String>,
    /// Client/source IP used by SRC-IP rules
    #[arg(long = "source", visible_alias = "client", value_name = "IP")]
    source_ip: Option<std::net::IpAddr>,
    /// Client/source port used by SRC-PORT rules
    #[arg(long, value_name = "PORT")]
    source_port: Option<u16>,
    /// Inbound listener port used by IN-PORT rules
    #[arg(long, value_name = "PORT")]
    in_port: Option<u16>,
    /// Known destination IP; avoids DNS resolution for IP-based rules
    #[arg(long, value_name = "IP")]
    destination_ip: Option<std::net::IpAddr>,
    /// User-Agent context used by USER-AGENT rules
    #[arg(long, value_name = "VALUE")]
    user_agent: Option<String>,
    /// Full request URL used by URL-REGEX rules
    #[arg(long = "request-url", value_name = "URL")]
    request_url: Option<String>,
    /// TLS server name used by extended domain matching
    #[arg(long, value_name = "HOST")]
    sni: Option<String>,
    /// HTTP Host or :authority used by extended domain matching
    #[arg(long, value_name = "HOST")]
    http_host: Option<String>,
    /// Gateway client MAC address
    #[arg(long, value_name = "MAC")]
    client_mac: Option<String>,
    /// Gateway client device name
    #[arg(long, value_name = "NAME")]
    device_name: Option<String>,
    /// Originating executable name used by process rules
    #[arg(long, value_name = "NAME")]
    process_name: Option<String>,
    /// Originating executable path used by process rules
    #[arg(long, value_name = "PATH")]
    process_path: Option<String>,
    /// Originating Linux cgroup path used by process rules
    #[arg(long, value_name = "PATH")]
    process_cgroup: Option<String>,
    /// Positional port or routing context overrides such as source-address=192.0.2.10
    #[arg(value_name = "PORT_OR_KEY=VALUE")]
    overrides: Vec<String>,
    #[command(flatten)]
    query: QueryArgs,
}

#[derive(Clone)]
pub(super) struct SecretString(String);

impl SecretString {
    pub(super) fn into_inner(self) -> String {
        self.0
    }
}

impl std::str::FromStr for SecretString {
    type Err = std::convert::Infallible;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self(value.to_string()))
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("<redacted>")
    }
}

pub(super) fn run_policy_command(
    command: PolicyCmd,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    match command {
        PolicyCmd::List(query) => run_control(
            query,
            &directories.runtime_dir,
            |client| client.policies(),
            print_control_policies,
        ),
        PolicyCmd::Avoid {
            action,
            policies,
            query,
        } => {
            let action = match action {
                PolicyAvoidArg::List => None,
                PolicyAvoidArg::Add => Some(ControlPolicyAvoidanceAction::Add),
                PolicyAvoidArg::Remove => Some(ControlPolicyAvoidanceAction::Remove),
                PolicyAvoidArg::Clear => Some(ControlPolicyAvoidanceAction::Clear),
            };
            let needs_names = matches!(
                action,
                Some(ControlPolicyAvoidanceAction::Add | ControlPolicyAvoidanceAction::Remove)
            );
            if needs_names == policies.is_empty() {
                eprintln!(
                    "error: {}",
                    if needs_names {
                        "add and remove need at least one POLICY"
                    } else {
                        "list and clear take no POLICY"
                    }
                );
                return Ok(ExitCode::from(2));
            }
            run_control(
                query,
                &directories.runtime_dir,
                |client| match action {
                    None => client.avoided_policies(),
                    Some(action) => {
                        client.update_policy_avoidance(&ControlPolicyAvoidanceRequest {
                            action,
                            policies,
                        })
                    }
                },
                |avoidance| {
                    if avoidance.policies.is_empty() {
                        println!("no avoided policies");
                    } else {
                        for policy in &avoidance.policies {
                            println!("{policy}");
                        }
                    }
                },
            )
        }
    }
}

pub(super) fn run_test_policy(
    args: TestPolicyArgs,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    let TestPolicyArgs {
        policy,
        target,
        query,
    } = args;
    run_post_probe(
        query,
        &directories.runtime_dir,
        "policies/test",
        &serde_json::json!({ "policy_names": [policy], "url": target }),
        |response, json| {
            let results = response
                .get("results")
                .and_then(serde_json::Value::as_array)
                .context("policy test response is missing `results`")?;
            anyhow::ensure!(
                results.len() == 1 && results[0]["policy"] == policy,
                "policy test response does not match the requested policy"
            );
            print_policy_test_result(response, json)
        },
    )
}

pub(super) fn run_test_policy_udp(
    args: TestPolicyUdpArgs,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    let policy = args.policy;
    run_post_probe(
        args.query,
        &directories.runtime_dir,
        "policies/test-udp",
        &serde_json::json!({ "policy": policy }),
        |response, json| {
            print_probe_value(response, json, "UDP policy test", |response, ok| {
                println!("policy: {policy}");
                if let Some(underlying) = response
                    .get("underlying")
                    .and_then(serde_json::Value::as_str)
                {
                    println!("underlying: {underlying}");
                }
                println!("ok: {ok}");
                if let Some(latency) = response
                    .get("latency_ms")
                    .and_then(serde_json::Value::as_u64)
                {
                    println!("latency_ms: {latency}");
                }
                if let Some(error) = response.get("error").and_then(serde_json::Value::as_str) {
                    println!("error: {error}");
                }
                Ok(())
            })
        },
    )
}

pub(super) fn run_test_policy_nat_type(
    args: TestPolicyNatTypeArgs,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    run_post_probe(
        args.query,
        &directories.runtime_dir,
        "policies/test-nat-type",
        &serde_json::json!({ "policy": args.policy, "server": args.server }),
        print_nat_type_result,
    )
}

pub(super) fn print_nat_type_result(response: &serde_json::Value, json: bool) -> Result<ExitCode> {
    print_probe_value(response, json, "NAT test", |response, _| {
        for field in [
            "policy",
            "matched_rule",
            "underlying",
            "mapped_address",
            "mapping_behavior",
            "filtering_behavior",
        ] {
            if let Some(value) = response.get(field).and_then(serde_json::Value::as_str) {
                println!("{field}: {value}");
            }
        }
        println!(
            "nat_type: {}",
            response["nat_type"].as_str().unwrap_or("unknown")
        );
        if let Some(supported) = response
            .get("rfc5780_supported")
            .and_then(serde_json::Value::as_bool)
        {
            println!("rfc5780_supported: {supported}");
        }
        if let Some(error) = response.get("error").and_then(serde_json::Value::as_str) {
            println!("error: {error}");
        }
        Ok(())
    })
}

pub(super) fn run_test_policy_external_ip(
    args: TestPolicyExternalIpArgs,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    run_post_probe(
        args.query,
        &directories.runtime_dir,
        "policies/test-external-ip",
        &serde_json::json!({ "policy": args.policy, "url": args.target }),
        print_external_ip_result,
    )
}

pub(super) fn run_network_test(
    command: NetworkTestCmd,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    let runtime_dir = &directories.runtime_dir;
    match command {
        NetworkTestCmd::ExternalIp(args) => run_post_probe(
            args.query,
            runtime_dir,
            "network/test-external-ip",
            &serde_json::json!({ "url": args.target }),
            print_external_ip_result,
        ),
        NetworkTestCmd::NatType(args) => run_post_probe(
            args.query,
            runtime_dir,
            "network/test-nat-type",
            &serde_json::json!({ "server": args.server }),
            print_nat_type_result,
        ),
        NetworkTestCmd::Dns(query) => run_post_probe(
            query,
            runtime_dir,
            "network/test-dns",
            &serde_json::json!({}),
            |response, json| print_dns_test_result(response, json, "DNS"),
        ),
        NetworkTestCmd::EncryptedDns(query) => run_post_probe(
            query,
            runtime_dir,
            "network/test-encrypted-dns",
            &serde_json::json!({}),
            |response, json| print_dns_test_result(response, json, "encrypted DNS"),
        ),
        NetworkTestCmd::V4Router(query) => run_post_probe(
            query,
            runtime_dir,
            "network/test-v4-router",
            &serde_json::json!({}),
            |response, json| {
                print_probe_value(response, json, "router test", |response, _| {
                    if let Some(router) = response["router"].as_str() {
                        println!("router: {router}");
                    }
                    if let Some(ping) = response["ping"].as_u64() {
                        println!("ping: {ping} ms");
                    }
                    if let Some(error) = response["error"].as_str() {
                        println!("error: {error}");
                    }
                    Ok(())
                })
            },
        ),
    }
}

pub(super) fn print_dns_test_result(
    response: &serde_json::Value,
    json: bool,
    kind: &str,
) -> Result<ExitCode> {
    print_probe_value(response, json, "DNS test", |response, _| {
        let delays = response["delay"]
            .as_object()
            .context("DNS test response is missing `delay`")?;
        let errors = response["errors"]
            .as_object()
            .context("DNS test response is missing `errors`")?;
        if delays.is_empty() && errors.is_empty() {
            println!("no {kind} upstreams are configured");
        }
        for (server, delay) in delays {
            let micros = delay.as_u64().context("invalid DNS delay")?;
            println!("{server}: {:.2} ms", micros as f64 / 1_000.0);
        }
        for (server, error) in errors {
            println!(
                "{server}: failed ({})",
                error.as_str().unwrap_or("unknown error")
            );
        }
        Ok(())
    })
}

pub(super) fn print_external_ip_result(
    response: &serde_json::Value,
    json: bool,
) -> Result<ExitCode> {
    print_probe_value(response, json, "external IP test", |response, ok| {
        for field in ["policy", "matched_rule"] {
            if let Some(value) = response.get(field).and_then(serde_json::Value::as_str) {
                println!("{field}: {value}");
            }
        }
        println!("ok: {ok}");
        if let Some(ip) = response.get("ip").and_then(serde_json::Value::as_str) {
            println!("ip: {ip}");
        }
        if let Some(latency) = response
            .get("latency_ms")
            .and_then(serde_json::Value::as_u64)
        {
            println!("latency_ms: {latency}");
        }
        if let Some(error) = response.get("error").and_then(serde_json::Value::as_str) {
            println!("error: {error}");
        }
        Ok(())
    })
}

pub(super) fn run_test_all_policies(
    args: TestAllPoliciesArgs,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    run_post_probe(
        args.query,
        &directories.runtime_dir,
        "policies/test-all",
        &serde_json::json!({ "url": args.target }),
        print_policy_test_result,
    )
}

pub(super) fn print_policy_test_result(
    response: &serde_json::Value,
    json: bool,
) -> Result<ExitCode> {
    print_probe_value(response, json, "policy test", |response, _| {
        let results = response
            .get("results")
            .and_then(serde_json::Value::as_array)
            .context("policy test response is missing `results`")?;
        for result in results {
            let name = result["policy"].as_str().unwrap_or("-");
            if result["ok"] == true {
                println!("{}: {} ms", name, result["latency_ms"]);
            } else {
                println!(
                    "{}: failed ({})",
                    name,
                    result["error"].as_str().unwrap_or("unknown error")
                );
            }
        }
        Ok(())
    })
}

pub(super) fn run_outbound_command(
    command: OutboundCmd,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    let (query, request) = match command {
        OutboundCmd::Get(query) => (query, None),
        OutboundCmd::Set {
            mode,
            policy,
            query,
        } => (
            query,
            Some(ControlOutboundRequest {
                mode: mode.into(),
                policy,
            }),
        ),
    };
    run_control(
        query,
        &directories.runtime_dir,
        |client| match request {
            Some(request) => client.set_outbound(&request),
            None => client.outbound(),
        },
        print_control_outbound,
    )
}

pub(super) fn run_global_policy_command(
    command: GlobalPolicyCmd,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    let (query, policy) = match command {
        GlobalPolicyCmd::Get(query) => (query, None),
        GlobalPolicyCmd::Set { policy, query } => (query, Some(policy)),
    };
    run_control(
        query,
        &directories.runtime_dir,
        |client| {
            let outbound = match policy {
                Some(policy) => client.set_global_policy(&policy)?,
                None => client.outbound()?,
            };
            Ok(serde_json::json!({
                "mode": outbound.mode,
                "policy": outbound.global_policy,
            }))
        },
        |value| {
            println!(
                "{}",
                value["policy"]
                    .as_str()
                    .unwrap_or("no global policy selected")
            );
        },
    )
}

pub(super) fn run_group_command(
    command: GroupCmd,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    let command = match command {
        GroupCmd::Set {
            group,
            member,
            query,
        } if member.eq_ignore_ascii_case("auto") => GroupCmd::Auto {
            group,
            keep_active: false,
            query,
        },
        GroupCmd::Set {
            group,
            member,
            query,
        } => GroupCmd::Select {
            group,
            member,
            keep_active: false,
            query,
        },
        command => command,
    };
    let runtime_dir = &directories.runtime_dir;
    match command {
        GroupCmd::List {
            file: Some(file),
            refresh,
            query,
        } => list_profile_groups(file, refresh, query.json, directories),
        GroupCmd::List {
            file: None, query, ..
        } => run_control(
            query,
            runtime_dir,
            |client| client.groups(),
            print_control_groups,
        ),
        GroupCmd::Get { group, query } => run_control(
            query,
            runtime_dir,
            |client| {
                client.groups().and_then(|groups| {
                    groups
                        .groups
                        .into_iter()
                        .find(|candidate| candidate.name == group)
                        .ok_or_else(|| {
                            ControlClientError::InvalidGroup(format!("unknown group `{group}`"))
                        })
                })
            },
            |group| {
                println!("group: {}", group.name);
                println!("kind: {}", group.kind);
                println!("selected: {}", group.selected.as_deref().unwrap_or("-"));
                if let Some(member) = &group.override_member {
                    println!("override: {member}");
                }
            },
        ),
        GroupCmd::Select {
            group,
            member,
            keep_active,
            query,
        } => run_control(
            query,
            runtime_dir,
            |client| client.select_group_with_options(&group, &member, !keep_active),
            print_control_group_selection,
        ),
        GroupCmd::Auto {
            group,
            keep_active,
            query,
        } => run_control(
            query,
            runtime_dir,
            |client| client.clear_group_selection_with_options(&group, !keep_active),
            print_control_group_selection,
        ),
        GroupCmd::Test {
            group,
            member,
            query,
        } => run_control_with_exit(
            query,
            runtime_dir,
            |client| client.test_group(&group, member.as_deref()),
            print_control_group_test,
            |test| {
                if test.ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                }
            },
        ),
        GroupCmd::Set { .. } => unreachable!("set is normalized to select or auto"),
    }
}

pub(super) fn run_throughput_command(
    command: ThroughputCmd,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    let runtime_dir = &directories.runtime_dir;
    match command {
        ThroughputCmd::Download(args) => start_throughput(
            ControlThroughputDirection::Download,
            args,
            directories,
            false,
        ),
        ThroughputCmd::Upload(args) => {
            start_throughput(ControlThroughputDirection::Upload, args, directories, false)
        }
        ThroughputCmd::Get { id, query } => {
            with_control_client(query.client, runtime_dir, |client| {
                match client.throughput_test(id) {
                    Ok(task) => {
                        print_throughput_task(&task, query.json)?;
                        Ok(throughput_exit_code(&task))
                    }
                    Err(error) => Ok(report_control_error(error)),
                }
            })
        }
        ThroughputCmd::List { limit, query } => run_control(
            query,
            runtime_dir,
            |client| client.throughput_tests(limit),
            |tasks| {
                for task in &tasks.tasks {
                    print_control_throughput_task(task);
                }
            },
        ),
        ThroughputCmd::Cancel { id, query } => {
            with_control_client(query.client, runtime_dir, |client| {
                match client.cancel_throughput_test(id) {
                    Ok(task) => {
                        print_throughput_task(&task, query.json)?;
                        Ok(ExitCode::SUCCESS)
                    }
                    Err(error) => Ok(report_control_error(error)),
                }
            })
        }
    }
}

pub(super) fn run_test_policy_bandwidth(
    args: TestPolicyBandwidthArgs,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    let direction = match args.direction {
        BandwidthDirectionArg::Download => ControlThroughputDirection::Download,
        BandwidthDirectionArg::Upload => ControlThroughputDirection::Upload,
    };
    start_throughput(
        direction,
        ThroughputStartArgs {
            policy: args.policy,
            no_follow: false,
            transfer: args.transfer,
        },
        directories,
        true,
    )
}

pub(super) fn start_throughput(
    direction: ControlThroughputDirection,
    args: ThroughputStartArgs,
    directories: &RuntimeDirectories,
    final_only: bool,
) -> Result<ExitCode> {
    let ThroughputStartArgs {
        policy,
        no_follow,
        transfer:
            ThroughputTransferArgs {
                target,
                concurrency,
                duration,
                byte_limit,
                interval,
                query,
            },
    } = args;
    with_control_client(query.client, &directories.runtime_dir, |client| {
        let request = ControlThroughputTestRequest {
            direction,
            policy,
            url: target,
            concurrency,
            duration_ms: duration.map(|seconds| seconds.saturating_mul(1_000)),
            byte_limit,
        };
        let mut task = match client.start_throughput_test(&request) {
            Ok(task) => task,
            Err(error) => return Ok(report_control_error(error)),
        };
        if !final_only {
            print_throughput_task(&task, query.json)?;
        }
        if no_follow {
            return Ok(ExitCode::SUCCESS);
        }
        while !task.status.is_terminal() {
            std::thread::sleep(Duration::from_millis(interval));
            task = match client.throughput_test(task.id) {
                Ok(task) => task,
                Err(error) => return Ok(report_control_error(error)),
            };
            if !final_only {
                print_throughput_task(&task, query.json)?;
                std::io::stdout()
                    .flush()
                    .context("flush throughput progress")?;
            }
        }
        if final_only {
            print_throughput_task(&task, query.json)?;
        }
        Ok(throughput_exit_code(&task))
    })
}

pub(super) fn throughput_exit_code(task: &ControlThroughputTestTask) -> ExitCode {
    match task.status {
        ControlThroughputTestStatus::Completed
        | ControlThroughputTestStatus::Queued
        | ControlThroughputTestStatus::Running => ExitCode::SUCCESS,
        ControlThroughputTestStatus::Cancelled | ControlThroughputTestStatus::Failed => {
            ExitCode::from(CONTROL_EXIT_ERROR)
        }
    }
}

pub(super) fn print_throughput_task(task: &ControlThroughputTestTask, json: bool) -> Result<()> {
    if raw_requested(json) {
        println!("{}", serde_json::to_string(task)?);
    } else {
        print_control_throughput_task(task);
    }
    Ok(())
}

pub(super) fn run_connection_command(
    command: ConnectionCmd,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    let runtime_dir = &directories.runtime_dir;
    match command {
        ConnectionCmd::List(query) => run_control(
            query,
            runtime_dir,
            |client| client.connections(),
            print_control_connections,
        ),
        ConnectionCmd::Watch {
            interval,
            count,
            query,
        } => with_control_client(query.client, runtime_dir, |client| {
            let mut poll = 0usize;
            loop {
                let connections = match client.connections() {
                    Ok(connections) => connections,
                    Err(error) => return Ok(report_control_error(error)),
                };
                poll += 1;
                if raw_requested(query.json) {
                    println!("{}", serde_json::to_string(&connections)?);
                } else {
                    println!("poll: {poll}");
                    print_control_connections(&connections);
                }
                std::io::stdout()
                    .flush()
                    .context("flush connection watch")?;
                if count != 0 && poll >= count {
                    return Ok(ExitCode::SUCCESS);
                }
                std::thread::sleep(Duration::from_millis(interval));
            }
        }),
        ConnectionCmd::Kill { id, query } => run_control(
            query,
            runtime_dir,
            |client| client.kill_connection(id),
            print_control_connection_kill,
        ),
    }
}

pub(super) fn run_dns_command(
    command: DnsCmd,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    match command {
        DnsCmd::Lookup(args) => run_dns_resolve(args, directories, false),
        DnsCmd::Trace(args) | DnsCmd::Query(args) => run_dns_resolve(args, directories, true),
        DnsCmd::Flush(query) => run_control(
            query,
            &directories.runtime_dir,
            |client| client.flush_dns(),
            print_control_dns_flush,
        ),
    }
}

pub(super) fn run_dns_resolve(
    args: DnsResolveArgs,
    directories: &RuntimeDirectories,
    show_trace: bool,
) -> Result<ExitCode> {
    let DnsResolveArgs {
        name,
        qtype,
        client_mode,
        interface,
        interface_argument,
        query,
    } = args;
    let interface = match interface_argument {
        Some(argument) => Some(
            argument
                .strip_prefix("interface=")
                .filter(|name| !name.is_empty())
                .ok_or_else(|| anyhow::anyhow!("expected interface=<network-interface>"))?
                .to_owned(),
        ),
        None => interface,
    };
    let qtype = qtype.unwrap_or(if client_mode {
        DnsRecordType::A
    } else {
        DnsRecordType::All
    });
    with_control_client(query.client, &directories.runtime_dir, |client| {
        let result =
            match client.query_dns(&name, qtype.as_str(), client_mode, interface.as_deref()) {
                Ok(result) => result,
                Err(error) => return Ok(report_control_error(error)),
            };
        if raw_requested(query.json) {
            let mut value = serde_json::to_value(&result)?;
            if !show_trace {
                value
                    .as_object_mut()
                    .expect("DNS query is an object")
                    .remove("steps");
            }
            println!("{}", serde_json::to_string_pretty(&value)?);
        } else {
            print_control_dns_query(&result, show_trace);
        }
        Ok(if result.ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        })
    })
}

pub(super) fn route_target(
    target: String,
    port: Option<u16>,
    protocol: Option<String>,
    request_url: Option<String>,
) -> Result<(String, u16, String, Option<String>)> {
    if !target.contains("://") {
        return Ok((
            target,
            port.unwrap_or(443),
            protocol.unwrap_or_else(|| "TCP".into()),
            request_url,
        ));
    }
    let parsed = url::Url::parse(&target).context("invalid route target URL")?;
    if !matches!(parsed.scheme(), "http" | "https") {
        anyhow::bail!("route target URL must use HTTP or HTTPS");
    }
    let host = parsed
        .host_str()
        .context("route target URL has no host")?
        .to_owned();
    let port = port
        .or_else(|| parsed.port_or_known_default())
        .context("route target URL has no port")?;
    let protocol = protocol.unwrap_or_else(|| parsed.scheme().to_ascii_uppercase());
    Ok((host, port, protocol, request_url.or(Some(target))))
}

pub(super) fn apply_route_overrides(
    request: &mut ControlRouteExplainRequest,
    overrides: &[String],
) -> Result<()> {
    for (index, override_) in overrides.iter().enumerate() {
        let Some((key, value)) = override_.split_once('=') else {
            if index == 0 {
                request.port = override_
                    .parse()
                    .context("invalid positional destination port")?;
                continue;
            }
            anyhow::bail!("route override must be key=value: {override_}");
        };
        match key {
            "hostname" => {
                if value.is_empty() {
                    anyhow::bail!("hostname override cannot be empty");
                }
                request.host = value.into();
            }
            "dest-port" | "port" => {
                request.port = value.parse().context("invalid destination port")?
            }
            "protocol" => {
                if value.is_empty() {
                    anyhow::bail!("protocol override cannot be empty");
                }
                request.protocol = value.into();
            }
            "source-address" => {
                request.source_ip = if value.is_empty() {
                    None
                } else {
                    Some(value.parse().context("invalid source address")?)
                }
            }
            "source-port" => {
                request.source_port = if value.is_empty() {
                    None
                } else {
                    Some(value.parse().context("invalid source port")?)
                }
            }
            "listen-port" => {
                request.in_port = if value.is_empty() {
                    None
                } else {
                    Some(value.parse().context("invalid listener port")?)
                }
            }
            "destination-ip" => {
                request.destination_ip = if value.is_empty() {
                    None
                } else {
                    Some(value.parse().context("invalid destination IP")?)
                }
            }
            "user-agent" => request.user_agent = (!value.is_empty()).then(|| value.into()),
            "url" => request.url = (!value.is_empty()).then(|| value.into()),
            "sni" => request.tls_sni = (!value.is_empty()).then(|| value.into()),
            "http-host" => request.http_host = (!value.is_empty()).then(|| value.into()),
            "client-mac" => request.source_mac = (!value.is_empty()).then(|| value.into()),
            "device-name" => request.source_device = (!value.is_empty()).then(|| value.into()),
            "process-name" => request.process_name = (!value.is_empty()).then(|| value.into()),
            "process-path" => request.process_path = (!value.is_empty()).then(|| value.into()),
            "process-cgroup" => request.process_cgroup = (!value.is_empty()).then(|| value.into()),
            _ => anyhow::bail!("unsupported route context override: {key}"),
        }
    }
    Ok(())
}

pub(super) fn run_rule_command(
    command: RuleCmd,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    match command {
        RuleCmd::Match(args) => {
            let RuleMatchArgs {
                host,
                port,
                protocol,
                source_ip,
                source_port,
                in_port,
                destination_ip,
                user_agent,
                request_url,
                sni,
                http_host,
                client_mac,
                device_name,
                process_name,
                process_path,
                process_cgroup,
                overrides,
                query,
            } = *args;
            let (host, port, protocol, request_url) =
                route_target(host, port, protocol, request_url)?;
            let mut request = ControlRouteExplainRequest {
                host,
                port,
                protocol,
                source_ip,
                source_port,
                in_port,
                destination_ip,
                user_agent,
                url: request_url,
                tls_sni: sni,
                http_host,
                source_mac: client_mac,
                source_device: device_name,
                process_name,
                process_path,
                process_cgroup,
            };
            apply_route_overrides(&mut request, &overrides)?;
            run_control_with_exit(
                query,
                &directories.runtime_dir,
                |client| client.explain_route(&request),
                print_control_route_explanation,
                |explanation| {
                    if explanation.ok {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                },
            )
        }
        RuleCmd::Temp { command } => {
            management_cli::run_temporary_rule(*command, &directories.runtime_dir)
        }
    }
}
