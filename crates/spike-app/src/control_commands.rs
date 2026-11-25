use anyhow::{Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use spike_control_client::ControlClientError;
use spike_control_types::{
    ControlOutboundRequest, ControlPolicyAvoidanceAction, ControlPolicyAvoidanceRequest,
    ControlRouteExplainRequest, ControlThroughputDirection, ControlThroughputTestRequest,
    ControlThroughputTestStatus, ControlThroughputTestTask,
};
use spike_core::runtime::{OutboundMode, RuntimeDirectories};
use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use super::management_cli;
use super::output::*;
use super::{CONTROL_EXIT_ERROR, ControlClientArgs, raw_requested};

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
        client: ControlClientArgs,
        /// Print a stable JSON object
        #[arg(long)]
        json: bool,
    },
    /// Show one runtime group and its current selection
    Get {
        #[arg(value_name = "GROUP")]
        group: String,
        #[command(flatten)]
        client: ControlClientArgs,
        #[arg(long)]
        json: bool,
    },
    /// Select a group member, or use `auto` to clear a manual override
    Set {
        #[arg(value_name = "GROUP")]
        group: String,
        #[arg(value_name = "POLICY|auto")]
        member: String,
        #[command(flatten)]
        client: ControlClientArgs,
        #[arg(long)]
        json: bool,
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
        client: ControlClientArgs,
        /// Print a stable JSON object
        #[arg(long)]
        json: bool,
    },
    /// Clear a manual choice and resume the group's configured/automatic behavior
    Auto {
        #[arg(value_name = "GROUP")]
        group: String,
        /// Keep active connections on their existing policy paths
        #[arg(long)]
        keep_active: bool,
        #[command(flatten)]
        client: ControlClientArgs,
        /// Print a stable JSON object
        #[arg(long)]
        json: bool,
    },
    /// Probe every member in a running group, or one optional member
    Test {
        #[arg(value_name = "GROUP")]
        group: String,
        #[arg(value_name = "MEMBER")]
        member: Option<String>,
        #[command(flatten)]
        client: ControlClientArgs,
        /// Print a stable JSON object
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Debug)]
pub(super) struct ThroughputStartArgs {
    /// Policy or group used for every transfer connection
    #[arg(long, value_name = "POLICY")]
    policy: String,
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
    /// Return after queueing instead of following progress
    #[arg(long)]
    no_follow: bool,
    /// Progress polling interval in milliseconds
    #[arg(long, default_value_t = 250, value_parser = clap::value_parser!(u64).range(100..))]
    interval: u64,
    #[command(flatten)]
    client: ControlClientArgs,
    /// Print JSON; followed tests emit one object per line
    #[arg(long)]
    json: bool,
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
    client: ControlClientArgs,
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
pub(super) struct TestPolicyArgs {
    #[arg(value_name = "POLICY")]
    policy: String,
    /// Override the configured proxy-test URL
    #[arg(long, value_name = "URL")]
    target: Option<String>,
    #[command(flatten)]
    client: ControlClientArgs,
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
pub(super) struct TestPolicyUdpArgs {
    #[arg(value_name = "POLICY")]
    policy: String,
    #[command(flatten)]
    client: ControlClientArgs,
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
pub(super) struct TestPolicyNatTypeArgs {
    #[arg(value_name = "POLICY")]
    policy: String,
    /// STUN server (default: stun.cloudflare.com:3478)
    #[arg(long, value_name = "HOST:PORT")]
    server: Option<String>,
    #[command(flatten)]
    client: ControlClientArgs,
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
pub(super) struct TestPolicyExternalIpArgs {
    #[arg(value_name = "POLICY")]
    policy: String,
    /// Override the default IP echo endpoint
    #[arg(long, value_name = "URL")]
    target: Option<String>,
    #[command(flatten)]
    client: ControlClientArgs,
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand, Debug)]
pub(super) enum NetworkTestCmd {
    /// Determine the public IP address selected by current routing rules
    ExternalIp(NetworkExternalIpArgs),
    /// Discover UDP NAT behavior through the current routing rules
    NatType(NetworkNatTypeArgs),
    /// Measure each configured DNS upstream independently
    Dns(NetworkProbeArgs),
    /// Measure each configured encrypted DNS upstream independently
    EncryptedDns(NetworkProbeArgs),
    /// Ping the active IPv4 default router once
    V4Router(NetworkProbeArgs),
}

#[derive(Args, Debug)]
pub(super) struct NetworkProbeArgs {
    #[command(flatten)]
    client: ControlClientArgs,
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
pub(super) struct NetworkExternalIpArgs {
    /// Override the default IP echo endpoint
    #[arg(long, value_name = "URL")]
    target: Option<String>,
    #[command(flatten)]
    client: ControlClientArgs,
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
pub(super) struct NetworkNatTypeArgs {
    /// STUN server (default: stun.cloudflare.com:3478)
    #[arg(long, value_name = "HOST:PORT")]
    server: Option<String>,
    #[command(flatten)]
    client: ControlClientArgs,
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
pub(super) struct TestAllPoliciesArgs {
    /// Override the configured proxy-test URL
    #[arg(long, value_name = "URL")]
    target: Option<String>,
    #[command(flatten)]
    client: ControlClientArgs,
    #[arg(long)]
    json: bool,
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
        client: ControlClientArgs,
        #[arg(long)]
        json: bool,
    },
    /// List recent throughput tasks
    List {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[command(flatten)]
        client: ControlClientArgs,
        #[arg(long)]
        json: bool,
    },
    /// Cancel a queued or running throughput task
    Cancel {
        id: u64,
        #[command(flatten)]
        client: ControlClientArgs,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub(super) enum PolicyCmd {
    /// List policies and protocol-specific runtime diagnostics
    List {
        #[command(flatten)]
        client: ControlClientArgs,
        /// Print the stable policy inventory as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show or change the policies automatic groups avoid while another member
    /// is usable; the set clears when the core restarts
    Avoid {
        #[arg(value_enum, default_value = "list")]
        action: PolicyAvoidArg,
        /// Policy names for `add` and `remove`
        #[arg(value_name = "POLICY")]
        policies: Vec<String>,
        #[command(flatten)]
        client: ControlClientArgs,
        #[arg(long)]
        json: bool,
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
    Get {
        #[command(flatten)]
        client: ControlClientArgs,
        #[arg(long)]
        json: bool,
    },
    /// Switch to direct, global, or rule mode
    Set {
        #[arg(value_enum)]
        mode: OutboundModeArg,
        /// Policy used by global mode; the previous value is reused when omitted
        #[arg(long, value_name = "POLICY")]
        policy: Option<String>,
        #[command(flatten)]
        client: ControlClientArgs,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub(super) enum GlobalPolicyCmd {
    /// Show the policy selected for Global Proxy mode
    Get {
        #[command(flatten)]
        client: ControlClientArgs,
        #[arg(long)]
        json: bool,
    },
    /// Select a policy without changing the active outbound mode
    Set {
        policy: String,
        #[command(flatten)]
        client: ControlClientArgs,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub(super) enum ConnectionCmd {
    /// List the current live and recent connection snapshot
    List {
        #[command(flatten)]
        client: ControlClientArgs,
        /// Print the stable connection snapshot as JSON
        #[arg(long)]
        json: bool,
    },
    /// Poll connection snapshots until interrupted or `--count` is reached
    Watch {
        #[command(flatten)]
        client: ControlClientArgs,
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
        /// Emit one compact JSON object per line
        #[arg(long)]
        json: bool,
    },
    /// Request cancellation of one live connection ID
    Kill {
        #[arg(value_name = "ID")]
        id: u64,
        #[command(flatten)]
        client: ControlClientArgs,
        /// Print the stable kill result as JSON
        #[arg(long)]
        json: bool,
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
    Flush {
        #[command(flatten)]
        client: ControlClientArgs,
        /// Print the stable DNS flush result as JSON
        #[arg(long)]
        json: bool,
    },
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
    client: ControlClientArgs,
    /// Print the DNS result as JSON
    #[arg(long)]
    json: bool,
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
    client: ControlClientArgs,
    /// Print the stable route explanation as JSON
    #[arg(long)]
    json: bool,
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
        PolicyCmd::List { client, json } => match client
            .into_client(&directories.runtime_dir)
            .and_then(|client| client.policies())
        {
            Ok(policies) => {
                if raw_requested(json) {
                    println!("{}", serde_json::to_string_pretty(&policies)?);
                } else {
                    print_control_policies(&policies);
                }
                Ok(ExitCode::SUCCESS)
            }
            Err(error) => Ok(report_control_error(error)),
        },
        PolicyCmd::Avoid {
            action,
            policies,
            client,
            json,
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
            match client
                .into_client(&directories.runtime_dir)
                .and_then(|client| match action {
                    None => client.avoided_policies(),
                    Some(action) => {
                        client.update_policy_avoidance(&ControlPolicyAvoidanceRequest {
                            action,
                            policies,
                        })
                    }
                }) {
                Ok(avoidance) => {
                    if raw_requested(json) {
                        println!("{}", serde_json::to_string_pretty(&avoidance)?);
                    } else if avoidance.policies.is_empty() {
                        println!("no avoided policies");
                    } else {
                        for policy in &avoidance.policies {
                            println!("{policy}");
                        }
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(error) => Ok(report_control_error(error)),
            }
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
        client,
        json,
    } = args;
    let response: serde_json::Value =
        match client
            .into_client(&directories.runtime_dir)
            .and_then(|client| {
                client.post_json_body(
                    "policies/test",
                    &serde_json::json!({ "policy_names": [policy], "url": target }),
                )
            }) {
            Ok(response) => response,
            Err(error) => return Ok(report_control_error(error)),
        };
    let results = response
        .get("results")
        .and_then(serde_json::Value::as_array)
        .context("policy test response is missing `results`")?;
    anyhow::ensure!(
        results.len() == 1 && results[0]["policy"] == policy,
        "policy test response does not match the requested policy"
    );
    print_policy_test_result(&response, json)
}

pub(super) fn run_test_policy_udp(
    args: TestPolicyUdpArgs,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    let response: serde_json::Value = match args
        .client
        .into_client(&directories.runtime_dir)
        .and_then(|client| {
            client.post_json_body(
                "policies/test-udp",
                &serde_json::json!({ "policy": args.policy }),
            )
        }) {
        Ok(response) => response,
        Err(error) => return Ok(report_control_error(error)),
    };
    let ok = response
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .context("UDP policy test response is missing `ok`")?;
    if raw_requested(args.json) {
        println!("{}", serde_json::to_string_pretty(&response)?);
    } else {
        println!("policy: {}", args.policy);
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
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

pub(super) fn run_test_policy_nat_type(
    args: TestPolicyNatTypeArgs,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    let response: serde_json::Value = match args
        .client
        .into_client(&directories.runtime_dir)
        .and_then(|client| {
            client.post_json_body(
                "policies/test-nat-type",
                &serde_json::json!({ "policy": args.policy, "server": args.server }),
            )
        }) {
        Ok(response) => response,
        Err(error) => return Ok(report_control_error(error)),
    };
    print_nat_type_result(&response, args.json)
}

pub(super) fn print_nat_type_result(response: &serde_json::Value, json: bool) -> Result<ExitCode> {
    let ok = response
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .context("NAT test response is missing `ok`")?;
    if raw_requested(json) {
        println!("{}", serde_json::to_string_pretty(&response)?);
    } else {
        if let Some(policy) = response.get("policy").and_then(serde_json::Value::as_str) {
            println!("policy: {policy}");
        }
        if let Some(rule) = response
            .get("matched_rule")
            .and_then(serde_json::Value::as_str)
        {
            println!("matched_rule: {rule}");
        }
        if let Some(underlying) = response
            .get("underlying")
            .and_then(serde_json::Value::as_str)
        {
            println!("underlying: {underlying}");
        }
        if let Some(mapped) = response
            .get("mapped_address")
            .and_then(serde_json::Value::as_str)
        {
            println!("mapped_address: {mapped}");
        }
        if let Some(mapping) = response
            .get("mapping_behavior")
            .and_then(serde_json::Value::as_str)
        {
            println!("mapping_behavior: {mapping}");
        }
        if let Some(filtering) = response
            .get("filtering_behavior")
            .and_then(serde_json::Value::as_str)
        {
            println!("filtering_behavior: {filtering}");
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
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

pub(super) fn run_test_policy_external_ip(
    args: TestPolicyExternalIpArgs,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    let response: serde_json::Value = match args
        .client
        .into_client(&directories.runtime_dir)
        .and_then(|client| {
            client.post_json_body(
                "policies/test-external-ip",
                &serde_json::json!({ "policy": args.policy, "url": args.target }),
            )
        }) {
        Ok(response) => response,
        Err(error) => return Ok(report_control_error(error)),
    };
    print_external_ip_result(&response, args.json)
}

pub(super) fn run_network_test(
    command: NetworkTestCmd,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    match command {
        NetworkTestCmd::ExternalIp(args) => {
            let response: serde_json::Value = match args
                .client
                .into_client(&directories.runtime_dir)
                .and_then(|client| {
                    client.post_json_body(
                        "network/test-external-ip",
                        &serde_json::json!({ "url": args.target }),
                    )
                }) {
                Ok(response) => response,
                Err(error) => return Ok(report_control_error(error)),
            };
            print_external_ip_result(&response, args.json)
        }
        NetworkTestCmd::NatType(args) => {
            let response: serde_json::Value = match args
                .client
                .into_client(&directories.runtime_dir)
                .and_then(|client| {
                    client.post_json_body(
                        "network/test-nat-type",
                        &serde_json::json!({ "server": args.server }),
                    )
                }) {
                Ok(response) => response,
                Err(error) => return Ok(report_control_error(error)),
            };
            print_nat_type_result(&response, args.json)
        }
        NetworkTestCmd::Dns(args) => {
            let response: serde_json::Value = match args
                .client
                .into_client(&directories.runtime_dir)
                .and_then(|client| {
                    client.post_json_body("network/test-dns", &serde_json::json!({}))
                }) {
                Ok(response) => response,
                Err(error) => return Ok(report_control_error(error)),
            };
            print_dns_test_result(&response, args.json, "DNS")
        }
        NetworkTestCmd::EncryptedDns(args) => {
            let response: serde_json::Value = match args
                .client
                .into_client(&directories.runtime_dir)
                .and_then(|client| {
                    client.post_json_body("network/test-encrypted-dns", &serde_json::json!({}))
                }) {
                Ok(response) => response,
                Err(error) => return Ok(report_control_error(error)),
            };
            print_dns_test_result(&response, args.json, "encrypted DNS")
        }
        NetworkTestCmd::V4Router(args) => {
            let response: serde_json::Value = match args
                .client
                .into_client(&directories.runtime_dir)
                .and_then(|client| {
                    client.post_json_body("network/test-v4-router", &serde_json::json!({}))
                }) {
                Ok(response) => response,
                Err(error) => return Ok(report_control_error(error)),
            };
            let ok = response["ok"]
                .as_bool()
                .context("router test response is missing `ok`")?;
            if raw_requested(args.json) {
                println!("{}", serde_json::to_string_pretty(&response)?);
            } else {
                if let Some(router) = response["router"].as_str() {
                    println!("router: {router}");
                }
                if let Some(ping) = response["ping"].as_u64() {
                    println!("ping: {ping} ms");
                }
                if let Some(error) = response["error"].as_str() {
                    println!("error: {error}");
                }
            }
            Ok(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
    }
}

pub(super) fn print_dns_test_result(
    response: &serde_json::Value,
    json: bool,
    kind: &str,
) -> Result<ExitCode> {
    let ok = response["ok"]
        .as_bool()
        .context("DNS test response is missing `ok`")?;
    if raw_requested(json) {
        println!("{}", serde_json::to_string_pretty(response)?);
    } else {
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
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

pub(super) fn print_external_ip_result(
    response: &serde_json::Value,
    json: bool,
) -> Result<ExitCode> {
    let ok = response
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .context("external IP test response is missing `ok`")?;
    if raw_requested(json) {
        println!("{}", serde_json::to_string_pretty(&response)?);
    } else {
        if let Some(policy) = response.get("policy").and_then(serde_json::Value::as_str) {
            println!("policy: {policy}");
        }
        if let Some(rule) = response
            .get("matched_rule")
            .and_then(serde_json::Value::as_str)
        {
            println!("matched_rule: {rule}");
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
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

pub(super) fn run_test_all_policies(
    args: TestAllPoliciesArgs,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    let response: serde_json::Value = match args
        .client
        .into_client(&directories.runtime_dir)
        .and_then(|client| {
            client.post_json_body(
                "policies/test-all",
                &serde_json::json!({ "url": args.target }),
            )
        }) {
        Ok(response) => response,
        Err(error) => return Ok(report_control_error(error)),
    };
    print_policy_test_result(&response, args.json)
}

pub(super) fn print_policy_test_result(
    response: &serde_json::Value,
    json: bool,
) -> Result<ExitCode> {
    let ok = response
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .context("policy test response is missing `ok`")?;
    if raw_requested(json) {
        println!("{}", serde_json::to_string_pretty(&response)?);
    } else {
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
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

pub(super) fn run_outbound_command(
    command: OutboundCmd,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    let (client, request, json) = match command {
        OutboundCmd::Get { client, json } => (client, None, json),
        OutboundCmd::Set {
            mode,
            policy,
            client,
            json,
        } => (
            client,
            Some(ControlOutboundRequest {
                mode: mode.into(),
                policy,
            }),
            json,
        ),
    };
    let result = client
        .into_client(&directories.runtime_dir)
        .and_then(|client| match request {
            Some(request) => client.set_outbound(&request),
            None => client.outbound(),
        });
    match result {
        Ok(outbound) => {
            if raw_requested(json) {
                println!("{}", serde_json::to_string_pretty(&outbound)?);
            } else {
                print_control_outbound(&outbound);
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => Ok(report_control_error(error)),
    }
}

pub(super) fn run_global_policy_command(
    command: GlobalPolicyCmd,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    let (client_args, policy, json) = match command {
        GlobalPolicyCmd::Get { client, json } => (client, None, json),
        GlobalPolicyCmd::Set {
            policy,
            client,
            json,
        } => (client, Some(policy), json),
    };
    let result =
        client_args
            .into_client(&directories.runtime_dir)
            .and_then(|client| match policy {
                Some(policy) => client.set_global_policy(&policy),
                None => client.outbound(),
            });
    match result {
        Ok(outbound) => {
            if raw_requested(json) {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "mode": outbound.mode,
                        "policy": outbound.global_policy,
                    }))?
                );
            } else {
                println!(
                    "{}",
                    outbound
                        .global_policy
                        .as_deref()
                        .unwrap_or("no global policy selected")
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => Ok(report_control_error(error)),
    }
}

pub(super) fn run_group_command(
    command: GroupCmd,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    let command = match command {
        GroupCmd::Set {
            group,
            member,
            client,
            json,
        } if member.eq_ignore_ascii_case("auto") => GroupCmd::Auto {
            group,
            keep_active: false,
            client,
            json,
        },
        GroupCmd::Set {
            group,
            member,
            client,
            json,
        } => GroupCmd::Select {
            group,
            member,
            keep_active: false,
            client,
            json,
        },
        command => command,
    };
    match command {
        GroupCmd::List {
            file: Some(file),
            refresh,
            json,
            ..
        } => list_profile_groups(file, refresh, json, directories),
        GroupCmd::List {
            file: None,
            client,
            json,
            ..
        } => match client
            .into_client(&directories.runtime_dir)
            .and_then(|client| client.groups())
        {
            Ok(groups) => {
                if raw_requested(json) {
                    println!("{}", serde_json::to_string_pretty(&groups)?);
                } else {
                    print_control_groups(&groups);
                }
                Ok(ExitCode::SUCCESS)
            }
            Err(error) => Ok(report_control_error(error)),
        },
        GroupCmd::Get {
            group,
            client,
            json,
        } => match client
            .into_client(&directories.runtime_dir)
            .and_then(|client| {
                client.groups().and_then(|groups| {
                    groups
                        .groups
                        .into_iter()
                        .find(|candidate| candidate.name == group)
                        .ok_or_else(|| {
                            ControlClientError::InvalidGroup(format!("unknown group `{group}`"))
                        })
                })
            }) {
            Ok(group) => {
                if raw_requested(json) {
                    println!("{}", serde_json::to_string_pretty(&group)?);
                } else {
                    println!("group: {}", group.name);
                    println!("kind: {}", group.kind);
                    println!("selected: {}", group.selected.as_deref().unwrap_or("-"));
                    if let Some(member) = &group.override_member {
                        println!("override: {member}");
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
            Err(error) => Ok(report_control_error(error)),
        },
        GroupCmd::Select {
            group,
            member,
            keep_active,
            client,
            json,
        } => match client
            .into_client(&directories.runtime_dir)
            .and_then(|client| client.select_group_with_options(&group, &member, !keep_active))
        {
            Ok(selection) => {
                if raw_requested(json) {
                    println!("{}", serde_json::to_string_pretty(&selection)?);
                } else {
                    print_control_group_selection(&selection);
                }
                Ok(ExitCode::SUCCESS)
            }
            Err(error) => Ok(report_control_error(error)),
        },
        GroupCmd::Auto {
            group,
            keep_active,
            client,
            json,
        } => match client
            .into_client(&directories.runtime_dir)
            .and_then(|client| client.clear_group_selection_with_options(&group, !keep_active))
        {
            Ok(selection) => {
                if raw_requested(json) {
                    println!("{}", serde_json::to_string_pretty(&selection)?);
                } else {
                    print_control_group_selection(&selection);
                }
                Ok(ExitCode::SUCCESS)
            }
            Err(error) => Ok(report_control_error(error)),
        },
        GroupCmd::Test {
            group,
            member,
            client,
            json,
        } => match client
            .into_client(&directories.runtime_dir)
            .and_then(|client| client.test_group(&group, member.as_deref()))
        {
            Ok(test) => {
                if raw_requested(json) {
                    println!("{}", serde_json::to_string_pretty(&test)?);
                } else {
                    print_control_group_test(&test);
                }
                Ok(if test.ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                })
            }
            Err(error) => Ok(report_control_error(error)),
        },
        GroupCmd::Set { .. } => unreachable!("set is normalized to select or auto"),
    }
}

pub(super) fn run_throughput_command(
    command: ThroughputCmd,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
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
        ThroughputCmd::Get { id, client, json } => match client
            .into_client(&directories.runtime_dir)
            .and_then(|client| client.throughput_test(id))
        {
            Ok(task) => {
                print_throughput_task(&task, json)?;
                Ok(throughput_exit_code(&task))
            }
            Err(error) => Ok(report_control_error(error)),
        },
        ThroughputCmd::List {
            limit,
            client,
            json,
        } => match client
            .into_client(&directories.runtime_dir)
            .and_then(|client| client.throughput_tests(limit))
        {
            Ok(tasks) => {
                if raw_requested(json) {
                    println!("{}", serde_json::to_string_pretty(&tasks)?);
                } else {
                    for task in &tasks.tasks {
                        print_control_throughput_task(task);
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
            Err(error) => Ok(report_control_error(error)),
        },
        ThroughputCmd::Cancel { id, client, json } => match client
            .into_client(&directories.runtime_dir)
            .and_then(|client| client.cancel_throughput_test(id))
        {
            Ok(task) => {
                print_throughput_task(&task, json)?;
                Ok(ExitCode::SUCCESS)
            }
            Err(error) => Ok(report_control_error(error)),
        },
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
            target: args.target,
            concurrency: args.concurrency,
            duration: args.duration,
            byte_limit: args.byte_limit,
            no_follow: false,
            interval: args.interval,
            client: args.client,
            json: args.json,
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
        target,
        concurrency,
        duration,
        byte_limit,
        no_follow,
        interval,
        client,
        json,
    } = args;
    let client = match client.into_client(&directories.runtime_dir) {
        Ok(client) => client,
        Err(error) => return Ok(report_control_error(error)),
    };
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
        print_throughput_task(&task, json)?;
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
            print_throughput_task(&task, json)?;
            std::io::stdout()
                .flush()
                .context("flush throughput progress")?;
        }
    }
    if final_only {
        print_throughput_task(&task, json)?;
    }
    Ok(throughput_exit_code(&task))
}

pub(super) fn throughput_exit_code(task: &ControlThroughputTestTask) -> ExitCode {
    match task.status {
        ControlThroughputTestStatus::Completed => ExitCode::SUCCESS,
        ControlThroughputTestStatus::Queued | ControlThroughputTestStatus::Running => {
            ExitCode::SUCCESS
        }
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
    match command {
        ConnectionCmd::List { client, json } => {
            match client
                .into_client(&directories.runtime_dir)
                .and_then(|client| client.connections())
            {
                Ok(connections) => {
                    if raw_requested(json) {
                        println!("{}", serde_json::to_string_pretty(&connections)?);
                    } else {
                        print_control_connections(&connections);
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(error) => Ok(report_control_error(error)),
            }
        }
        ConnectionCmd::Watch {
            client,
            interval,
            count,
            json,
        } => {
            let client = match client.into_client(&directories.runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let mut poll = 0usize;
            loop {
                let connections = match client.connections() {
                    Ok(connections) => connections,
                    Err(error) => return Ok(report_control_error(error)),
                };
                poll += 1;
                if raw_requested(json) {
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
        }
        ConnectionCmd::Kill { id, client, json } => {
            match client
                .into_client(&directories.runtime_dir)
                .and_then(|client| client.kill_connection(id))
            {
                Ok(killed) => {
                    if raw_requested(json) {
                        println!("{}", serde_json::to_string_pretty(&killed)?);
                    } else {
                        print_control_connection_kill(&killed);
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(error) => Ok(report_control_error(error)),
            }
        }
    }
}

pub(super) fn run_dns_command(
    command: DnsCmd,
    directories: &RuntimeDirectories,
) -> Result<ExitCode> {
    match command {
        DnsCmd::Lookup(args) => run_dns_resolve(args, directories, false),
        DnsCmd::Trace(args) | DnsCmd::Query(args) => run_dns_resolve(args, directories, true),
        DnsCmd::Flush { client, json } => {
            match client
                .into_client(&directories.runtime_dir)
                .and_then(|client| client.flush_dns())
            {
                Ok(flushed) => {
                    if raw_requested(json) {
                        println!("{}", serde_json::to_string_pretty(&flushed)?);
                    } else {
                        print_control_dns_flush(&flushed);
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(error) => Ok(report_control_error(error)),
            }
        }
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
        client,
        json,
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
    match client
        .into_client(&directories.runtime_dir)
        .and_then(|client| {
            client.query_dns(&name, qtype.as_str(), client_mode, interface.as_deref())
        }) {
        Ok(query) => {
            if raw_requested(json) {
                let mut value = serde_json::to_value(&query)?;
                if !show_trace {
                    value
                        .as_object_mut()
                        .expect("DNS query is an object")
                        .remove("steps");
                }
                println!("{}", serde_json::to_string_pretty(&value)?);
            } else {
                print_control_dns_query(&query, show_trace);
            }
            Ok(if query.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Err(error) => Ok(report_control_error(error)),
    }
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
                client,
                json,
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
            match client
                .into_client(&directories.runtime_dir)
                .and_then(|client| client.explain_route(&request))
            {
                Ok(explanation) => {
                    if raw_requested(json) {
                        println!("{}", serde_json::to_string_pretty(&explanation)?);
                    } else {
                        print_control_route_explanation(&explanation);
                    }
                    Ok(if explanation.ok {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    })
                }
                Err(error) => Ok(report_control_error(error)),
            }
        }
        RuleCmd::Temp { command } => management_cli::run_resource_action(
            management_cli::ResourceAction::TemporaryRule(*command),
            &directories.runtime_dir,
        ),
    }
}
