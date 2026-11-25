use super::{ControlClientArgs, raw_requested, report_control_error};
#[cfg(target_os = "macos")]
use anyhow::ensure;
use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use serde_json::{Value, json};
use spike_control_client::{ControlApiClient, ControlClientError};
use spike_control_types::{
    ControlApiInfo, ControlFeatures, ControlHttpCaptureEdit, ControlHttpCaptureFilter,
    ControlHttpCaptureFilterMode, ControlHttpCaptureStatus, ControlHttpProbeRequest, ControlLogs,
    ControlModuleUpdateRequest, ControlModuleUpdateStatus, ControlModuleUpdateTask,
    ControlModuleUpdateTasks, ControlOutboundRequest, ControlProviderRefreshRequest,
    ControlProviderRefreshTaskStatus, ControlRuleMatchingBenchmarkRequest, ControlStatus,
    ControlTrafficOverview, OutboundMode,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
#[cfg(target_os = "macos")]
use std::{
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
};

type JsonRequest = Box<dyn FnOnce(&ControlApiClient) -> Result<Value, ControlClientError>>;

#[derive(Args, Debug)]
pub(super) struct QueryArgs {
    #[command(flatten)]
    pub(super) client: ControlClientArgs,
    /// Print the complete response as JSON
    #[arg(long)]
    pub(super) json: bool,
}

#[derive(Args, Debug)]
pub(super) struct SetArgs {
    /// Settings to change, such as outbound.mode=rule or group_selection.Proxy=Node
    #[arg(required = true, value_name = "KEY=VALUE")]
    assignments: Vec<String>,
    #[command(flatten)]
    query: QueryArgs,
}

#[derive(Subcommand, Debug)]
pub(super) enum ProfileCmd {
    /// List profiles known to the running instance
    List(QueryArgs),
    /// Print the active profile text
    Current(QueryArgs),
    /// Compare the original profile with the effective profile after modules
    Diff(QueryArgs),
    /// Validate a named profile without switching
    Check {
        name: String,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Validate and activate a named profile
    Switch {
        name: String,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Print or replace one section in the local file that holds it
    Section {
        /// Profile file; a section whose body is one local #!include is edited there
        #[arg(short = 'f', long = "file")]
        file: PathBuf,
        /// Section name, for example "Rule" or "WireGuard office"
        section: String,
        /// Replace the section body with this file's text ("-" reads stdin)
        #[arg(long, value_name = "FILE")]
        replace: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
pub(super) enum ManagedProfileCmd {
    /// Force an update of the active managed profile
    Update(QueryArgs),
}

#[derive(Subcommand, Debug)]
pub(super) enum BenchmarkCmd {
    /// Measure bounded matching latency for the active rules (including scripts)
    RuleMatching {
        /// Use a fixed hostname instead of random hostnames
        #[arg(long)]
        host: Option<String>,
        #[arg(long, default_value_t = 443)]
        port: u16,
        #[arg(long, default_value_t = 1_000)]
        iterations: u32,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Measure AEAD encryption and decryption throughput on the running device
    Encryption {
        /// Data size per algorithm in MiB (1-1024)
        #[arg(default_value_t = 100, value_parser = clap::value_parser!(u16).range(1..=1024))]
        data_size_mib: u16,
        #[command(flatten)]
        query: QueryArgs,
    },
}

pub(super) fn run_benchmark(command: BenchmarkCmd, runtime_dir: &Path) -> Result<ExitCode> {
    match command {
        BenchmarkCmd::RuleMatching {
            host,
            port,
            iterations,
            query,
        } => run_value(
            query,
            runtime_dir,
            |client| {
                client.post_json_body(
                    "benchmarks/rule-matching",
                    &ControlRuleMatchingBenchmarkRequest {
                        host,
                        port,
                        iterations,
                    },
                )
            },
            |value| {
                let count = value["iterations"].as_u64().unwrap_or(0);
                let requested = value["requested_iterations"].as_u64().unwrap_or(0);
                let target = value["host"].as_str().unwrap_or("random hosts");
                format!(
                    "rule matching ({target}): {count}/{requested} samples, average {} ns, min {} ns, max {} ns{}",
                    value["average_ns"],
                    value["minimum_ns"],
                    value["maximum_ns"],
                    if value["truncated"].as_bool().unwrap_or(false) {
                        " (time limit reached)"
                    } else {
                        ""
                    }
                )
            },
        ),
        BenchmarkCmd::Encryption {
            data_size_mib,
            mut query,
        } => {
            query.client.timeout.get_or_insert(120);
            run_value(
                query,
                runtime_dir,
                |client| {
                    client.post_json_body(
                        "benchmarks/encryption",
                        &json!({ "data_size_mib": data_size_mib }),
                    )
                },
                |value| {
                    let mut lines = vec![format!("{} MiB per algorithm", value["data_size_mib"])];
                    if let Some(algorithms) = value["algorithms"].as_array() {
                        for algorithm in algorithms {
                            lines.push(format!(
                                "{}: encrypt {:.1} MiB/s, decrypt {:.1} MiB/s, verified {}",
                                algorithm["algorithm"].as_str().unwrap_or("unknown"),
                                algorithm["encrypt_mib_per_s"].as_f64().unwrap_or(0.0),
                                algorithm["decrypt_mib_per_s"].as_f64().unwrap_or(0.0),
                                algorithm["verified"]
                            ));
                        }
                    }
                    lines.join("\n")
                },
            )
        }
    }
}

pub(super) fn run_managed_profile(
    command: ManagedProfileCmd,
    runtime_dir: &Path,
) -> Result<ExitCode> {
    match command {
        ManagedProfileCmd::Update(query) => run_value(
            query,
            runtime_dir,
            |client| client.post_json("managed-profile/update"),
            |value| format!("managed profile updated (revision {})", value["revision"]),
        ),
    }
}

#[derive(Subcommand, Debug)]
pub(super) enum ModuleCmd {
    /// List available and enabled modules
    List(QueryArgs),
    /// Show one module's headers, arguments, loaded sections and source text
    Show {
        name: String,
        /// Pick `installed` or `local` when both kinds share the name
        #[arg(long, value_parser = ["installed", "local"])]
        source: Option<String>,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Enable one or more modules
    Enable(ModuleChangeArgs),
    /// Disable one or more modules
    Disable(ModuleChangeArgs),
    /// Inspect an asynchronous module update by task ID
    Task {
        id: String,
        /// Expected runtime namespace from the scheduled task
        #[arg(long)]
        namespace: Option<String>,
        #[command(flatten)]
        query: QueryArgs,
    },
}

#[derive(Args, Debug)]
pub(super) struct ModuleChangeArgs {
    #[arg(required = true)]
    names: Vec<String>,
    /// Return after scheduling instead of waiting for activation
    #[arg(long)]
    no_follow: bool,
    #[command(flatten)]
    query: QueryArgs,
}

#[derive(Subcommand, Debug)]
pub(super) enum ResourceCmd {
    /// List external policy and ruleset resources
    List(QueryArgs),
    /// Refresh one resource by ID, or all resources when omitted
    Update {
        id: Option<String>,
        /// Return after scheduling instead of waiting for activation
        #[arg(long)]
        no_follow: bool,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Inspect an asynchronous resource update by task ID
    Task {
        id: u64,
        /// Expected runtime namespace from the scheduled task
        #[arg(long)]
        namespace: Option<String>,
        #[command(flatten)]
        query: QueryArgs,
    },
}

#[derive(Subcommand, Debug)]
pub(super) enum ScriptCmd {
    /// List configured scripts
    List(QueryArgs),
    /// Run a configured cron script by name
    Run {
        name: String,
        #[command(flatten)]
        query: QueryArgs,
    },
}

#[derive(Subcommand, Debug)]
pub(super) enum LogCmd {
    /// Read recent runtime log entries
    List {
        #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u64).range(1..=1000))]
        limit: u64,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Poll new runtime log entries until interrupted
    Watch {
        #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(100..))]
        interval: u64,
        /// Stop after this many polls; zero keeps watching
        #[arg(long, default_value_t = 0)]
        count: usize,
        #[command(flatten)]
        query: QueryArgs,
    },
}

#[derive(Subcommand, Debug)]
pub(super) enum WatchCmd {
    /// Show upload and download rates computed from runtime traffic counters
    Speed {
        #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(100..))]
        interval: u64,
        /// Stop after this many rate samples; zero keeps watching
        #[arg(long, default_value_t = 0)]
        count: usize,
        #[command(flatten)]
        query: QueryArgs,
    },
}

#[derive(Subcommand, Debug)]
pub(super) enum DumpCmd {
    /// Show the passive network environment (legacy spelling of `summary`)
    Summary(QueryArgs),
    /// Show process memory, uptime, active connections, and cache sizes
    Performance(QueryArgs),
    /// Show data-plane match counts for every configured rule
    RuleUsage {
        /// Only include rules that have not matched
        #[arg(long)]
        unused: bool,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Show bytes carried by each entry policy since the engine started
    PolicyUsage(QueryArgs),
    /// Inspect an active virtual IP lease by address or domain
    VirtualIp {
        target: String,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Show one period's finished-connection traffic merged by host and policy
    TrafficStatRecords {
        #[arg(value_enum)]
        period: TrafficStatPeriodArg,
        #[command(flatten)]
        query: QueryArgs,
    },
}

#[derive(clap::ValueEnum, Clone, Copy, Debug)]
pub(super) enum TrafficStatPeriodArg {
    Today,
    ThisMonth,
    LastMonth,
}

impl From<TrafficStatPeriodArg> for spike_control_types::ControlTrafficStatPeriod {
    fn from(period: TrafficStatPeriodArg) -> Self {
        match period {
            TrafficStatPeriodArg::Today => Self::Today,
            TrafficStatPeriodArg::ThisMonth => Self::ThisMonth,
            TrafficStatPeriodArg::LastMonth => Self::LastMonth,
        }
    }
}

pub(super) fn run_dump(command: DumpCmd, runtime_dir: &Path) -> Result<ExitCode> {
    match command {
        DumpCmd::Summary(query) => run_summary(query, runtime_dir),
        DumpCmd::Performance(query) => {
            let client = match query.client.into_client(runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let performance = match client.performance() {
                Ok(performance) => performance,
                Err(error) => return Ok(report_control_error(error)),
            };
            if raw_requested(query.json) {
                println!("{}", serde_json::to_string_pretty(&performance)?);
            } else {
                println!("revision: {}", performance.revision);
                println!("uptime_seconds: {}", performance.uptime_seconds);
                println!(
                    "process_resident_bytes: {}",
                    performance
                        .resident_bytes
                        .map_or_else(|| "unavailable".into(), |bytes| bytes.to_string())
                );
                println!(
                    "process_footprint_bytes: {}",
                    performance
                        .physical_footprint_bytes
                        .map_or_else(|| "unavailable".into(), |bytes| bytes.to_string())
                );
                println!("active_connections: {}", performance.active_connections);
                println!("dns_cache_entries: {}", performance.dns_cache_entries);
                println!("virtual_ip_entries: {}", performance.virtual_ip_entries);
                println!(
                    "temporary_rule_entries: {}",
                    performance.temporary_rule_entries
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        DumpCmd::PolicyUsage(query) => {
            let client = match query.client.into_client(runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let policies = match client.metrics() {
                Ok(metrics) => metrics.policy_traffic_totals,
                Err(error) => return Ok(report_control_error(error)),
            };
            if raw_requested(query.json) {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "policies": policies }))?
                );
            } else {
                println!("upload_bytes\tdownload_bytes\tpolicy");
                for policy in policies {
                    println!(
                        "{}\t{}\t{}",
                        policy.upload_bytes, policy.download_bytes, policy.label
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        DumpCmd::RuleUsage { unused, query } => {
            let client = match query.client.into_client(runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let mut usage = match client.rule_usage() {
                Ok(usage) => usage,
                Err(error) => return Ok(report_control_error(error)),
            };
            if unused {
                usage.rules.retain(|rule| rule.hits == 0);
            }
            if raw_requested(query.json) {
                println!("{}", serde_json::to_string_pretty(&usage)?);
            } else {
                println!("hits\tid\trule");
                for rule in usage.rules {
                    println!("{}\t{}\t{}", rule.hits, rule.id, rule.rule);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        DumpCmd::VirtualIp { target, query } => {
            let client = match query.client.into_client(runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let result = match client.virtual_ip_lookup(&target) {
                Ok(result) => result,
                Err(error) => return Ok(report_control_error(error)),
            };
            if raw_requested(query.json) {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!("query: {}", result.query);
                println!("fake_ip_enabled: {}", result.enabled);
                if result.entries.is_empty() {
                    println!("no active virtual IP mapping");
                } else {
                    for entry in result.entries {
                        println!(
                            "{} -> {} ({} ms remaining)",
                            entry.domain, entry.address, entry.expires_in_ms
                        );
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        DumpCmd::TrafficStatRecords { period, query } => {
            let client = match query.client.into_client(runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let records = match client.traffic_stat_records(period.into()) {
                Ok(records) => records,
                Err(error) => return Ok(report_control_error(error)),
            };
            if raw_requested(query.json) {
                println!("{}", serde_json::to_string_pretty(&records)?);
            } else {
                println!("period: {}", records.period.as_str());
                println!("started_at_unix: {}", records.started_at_unix);
                println!("upload_bytes\tdownload_bytes\tpolicy\thost");
                for record in records.records {
                    println!(
                        "{}\t{}\t{}\t{}",
                        record.upload_bytes, record.download_bytes, record.policy, record.host
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[derive(Args, Debug)]
pub(super) struct GeoIpArgs {
    ip: std::net::IpAddr,
    #[command(flatten)]
    query: QueryArgs,
}

#[derive(Subcommand, Debug)]
pub(super) enum FeatureCmd {
    /// List runtime features and whether each one is active
    List(QueryArgs),
    /// Inspect one runtime feature
    Get {
        name: String,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Enable or disable one runtime feature
    Set {
        name: String,
        /// `on` or `off`
        state: String,
        #[command(flatten)]
        query: QueryArgs,
    },
}

#[derive(Subcommand, Debug)]
pub(super) enum SecurityCmd {
    /// Inspect or clear repeated unauthorized-access bans
    Ban {
        #[command(subcommand)]
        command: SecurityBanCmd,
    },
}

#[derive(Subcommand, Debug)]
pub(super) enum SecurityBanCmd {
    /// List active bans
    List(QueryArgs),
    /// Clear all ban and failure-count state
    Clear(QueryArgs),
}

pub(super) fn run_security(command: SecurityCmd, runtime_dir: &Path) -> Result<ExitCode> {
    match command {
        SecurityCmd::Ban { command } => match command {
            SecurityBanCmd::List(query) => run_value(
                query,
                runtime_dir,
                |client| client.get_json("security/bans"),
                |value| {
                    value["bans"].as_array().map_or_else(
                        || value.to_string(),
                        |bans| {
                            if bans.is_empty() {
                                "no active bans".to_owned()
                            } else {
                                bans.iter()
                                    .map(|ban| {
                                        format!(
                                            "{}\texpires_at_unix_ms={}",
                                            ban["address"].as_str().unwrap_or("?"),
                                            ban["expires_at_unix_ms"].as_u64().unwrap_or(0)
                                        )
                                    })
                                    .collect::<Vec<_>>()
                                    .join("\n")
                            }
                        },
                    )
                },
            ),
            SecurityBanCmd::Clear(query) => run_value(
                query,
                runtime_dir,
                |client| client.delete_json("security/bans"),
                |value| {
                    format!(
                        "cleared {} unauthorized-access records",
                        value["cleared"].as_u64().unwrap_or(0)
                    )
                },
            ),
        },
    }
}

#[derive(Args, Debug)]
pub(super) struct ScriptLogArgs {
    /// Restrict records to one script name
    #[arg(long)]
    script: Option<String>,
    #[arg(long, default_value_t = 100)]
    limit: usize,
    #[command(flatten)]
    query: QueryArgs,
}

#[derive(Args, Debug)]
pub(super) struct ProxyRuntimeStatusArgs {
    /// Inspect only this policy; omit to list protocol-specific policies
    name: Option<String>,
    #[command(flatten)]
    query: QueryArgs,
}

#[derive(Subcommand, Debug)]
pub(super) enum CaptureCmd {
    /// Show HTTP capture settings and counters
    Status(QueryArgs),
    /// Start a capture session with the current settings
    Start(QueryArgs),
    /// Stop the current capture session
    Stop(QueryArgs),
    /// Remove captured records and body files
    Clear(QueryArgs),
    /// List captured request summaries
    Records {
        /// Page forward from this record ID (0 starts at the oldest)
        #[arg(long)]
        after: Option<u64>,
        #[arg(long, default_value_t = 200, value_parser = clap::value_parser!(u64).range(1..=500))]
        limit: u64,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Show or edit the capture filter (or the display filter with --memory)
    Filter(CaptureFilterArgs),
}

#[derive(Args, Debug)]
pub(super) struct CaptureFilterArgs {
    /// Edit the display filter instead of the capture filter
    #[arg(long)]
    memory: bool,
    #[arg(long, value_enum)]
    mode: Option<CaptureFilterModeArg>,
    /// Keyword for the wildcard, include or exclude mode; repeat to set several
    #[arg(long = "keyword", value_name = "KEYWORD")]
    keywords: Vec<String>,
    /// Remove every keyword
    #[arg(long, conflicts_with = "keywords")]
    clear_keywords: bool,
    #[arg(long, value_name = "BOOL")]
    hide_crash_reporters: Option<bool>,
    #[arg(long, value_name = "BOOL")]
    hide_udp: Option<bool>,
    #[arg(long, value_name = "BOOL")]
    only_http: Option<bool>,
    #[arg(long, value_name = "BOOL")]
    hide_apple: Option<bool>,
    #[command(flatten)]
    query: QueryArgs,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug)]
enum CaptureFilterModeArg {
    None,
    Wildcard,
    Include,
    Exclude,
}

impl From<CaptureFilterModeArg> for ControlHttpCaptureFilterMode {
    fn from(mode: CaptureFilterModeArg) -> Self {
        match mode {
            CaptureFilterModeArg::None => Self::None,
            CaptureFilterModeArg::Wildcard => Self::Wildcard,
            CaptureFilterModeArg::Include => Self::Include,
            CaptureFilterModeArg::Exclude => Self::Exclude,
        }
    }
}

impl CaptureFilterArgs {
    /// Apply the requested changes; `false` when nothing was requested.
    fn apply(&self, filter: &mut ControlHttpCaptureFilter) -> bool {
        let mut changed = false;
        let mut set = |field: &mut bool, value: Option<bool>| {
            if let Some(value) = value {
                *field = value;
                changed = true;
            }
        };
        set(&mut filter.hide_crash_reporters, self.hide_crash_reporters);
        set(&mut filter.hide_udp, self.hide_udp);
        set(&mut filter.only_http, self.only_http);
        set(&mut filter.hide_apple, self.hide_apple);
        if let Some(mode) = self.mode {
            filter.mode = mode.into();
            changed = true;
        }
        if self.clear_keywords {
            filter.keywords.clear();
            changed = true;
        } else if !self.keywords.is_empty() {
            filter.keywords = self.keywords.clone();
            changed = true;
        }
        changed
    }
}

fn print_capture_filter(filter: &ControlHttpCaptureFilter) {
    let mode = match filter.mode {
        ControlHttpCaptureFilterMode::None => "none",
        ControlHttpCaptureFilterMode::Wildcard => "wildcard",
        ControlHttpCaptureFilterMode::Include => "include",
        ControlHttpCaptureFilterMode::Exclude => "exclude",
    };
    println!("mode: {mode}");
    println!("keywords: {}", filter.keywords.join(", "));
    println!("hide_crash_reporters: {}", filter.hide_crash_reporters);
    println!("hide_udp: {}", filter.hide_udp);
    println!("only_http: {}", filter.only_http);
    println!("hide_apple: {}", filter.hide_apple);
}

fn print_capture_status(status: &ControlHttpCaptureStatus) {
    println!("enabled: {}", status.settings.enabled);
    println!("requests: {}", status.captured_requests);
    println!("bytes: {}", status.captured_bytes);
    if let Some(reason) = &status.stop_reason {
        println!("stop_reason: {reason}");
    }
}

pub(super) fn run_capture(command: CaptureCmd, runtime_dir: &Path) -> Result<ExitCode> {
    let query = match &command {
        CaptureCmd::Status(query)
        | CaptureCmd::Start(query)
        | CaptureCmd::Stop(query)
        | CaptureCmd::Clear(query)
        | CaptureCmd::Records { query, .. } => query,
        CaptureCmd::Filter(args) => &args.query,
    };
    let json = raw_requested(query.json);
    let client = match query.client.clone().into_client(runtime_dir) {
        Ok(client) => client,
        Err(error) => return Ok(report_control_error(error)),
    };
    let result = match &command {
        CaptureCmd::Records { after, limit, .. } => {
            let records = match client.http_capture_records(*after, *limit as usize) {
                Ok(records) => records,
                Err(error) => return Ok(report_control_error(error)),
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&records)?);
            } else if records.records.is_empty() {
                println!("no captured requests");
            } else {
                println!("id\tstatus\tmethod\turl");
                for record in &records.records {
                    let status = record
                        .status_code
                        .map_or_else(|| "-".to_owned(), |code| code.to_string());
                    println!("{}\t{status}\t{}\t{}", record.id, record.method, record.url);
                }
            }
            return Ok(ExitCode::SUCCESS);
        }
        CaptureCmd::Status(_) => client.http_capture_status(),
        CaptureCmd::Clear(_) => client.clear_http_capture(),
        CaptureCmd::Start(_) | CaptureCmd::Stop(_) => {
            let enabled = matches!(command, CaptureCmd::Start(_));
            client.http_capture_status().and_then(|status| {
                let mut settings = status.settings;
                settings.enabled = enabled;
                client.configure_http_capture(&settings)
            })
        }
        CaptureCmd::Filter(args) => client.http_capture_status().and_then(|status| {
            let mut filter = if args.memory {
                status.settings.memory_filter.clone()
            } else {
                status.settings.capture_filter.clone()
            };
            if !args.apply(&mut filter) {
                return Ok(status);
            }
            client.edit_http_capture(&if args.memory {
                ControlHttpCaptureEdit::MemoryFilter { filter }
            } else {
                ControlHttpCaptureEdit::CaptureFilter { filter }
            })
        }),
    };
    let status = match result {
        Ok(status) => status,
        Err(error) => return Ok(report_control_error(error)),
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&status)?);
    } else if let CaptureCmd::Filter(args) = &command {
        print_capture_filter(if args.memory {
            &status.settings.memory_filter
        } else {
            &status.settings.capture_filter
        });
    } else {
        print_capture_status(&status);
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Subcommand, Debug)]
pub(super) enum DeviceCmd {
    /// List configured device names and their source
    List(QueryArgs),
    /// Inspect one known device by MAC address
    Show {
        mac: String,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Set a device name override
    Set {
        mac: String,
        name: String,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Clear a device name override
    Clear {
        mac: String,
        #[command(flatten)]
        query: QueryArgs,
    },
}

pub(super) fn run_device(command: DeviceCmd, runtime_dir: &Path) -> Result<ExitCode> {
    let (query, mac, operation) = match command {
        DeviceCmd::List(query) => (query, None, None),
        DeviceCmd::Show { mac, query } => (query, Some(mac), None),
        DeviceCmd::Set { mac, name, query } => (query, Some(mac), Some(Some(name))),
        DeviceCmd::Clear { mac, query } => (query, Some(mac), Some(None)),
    };
    let client = match query.client.into_client(runtime_dir) {
        Ok(client) => client,
        Err(error) => return Ok(report_control_error(error)),
    };
    let inspect = mac.is_some() && operation.is_none();
    let devices = match (&mac, operation) {
        (Some(mac), Some(Some(name))) => client.set_device(mac, &name),
        (Some(mac), Some(None)) => client.clear_device(mac),
        _ => client.devices(),
    };
    let devices = match devices {
        Ok(devices) => devices,
        Err(error) => return Ok(report_control_error(error)),
    };
    if let Some(mac) = mac.filter(|_| inspect) {
        let Some(device) = devices
            .devices
            .iter()
            .find(|device| device.mac_address.eq_ignore_ascii_case(&mac))
        else {
            eprintln!("device not found: {mac}");
            return Ok(ExitCode::FAILURE);
        };
        if raw_requested(query.json) {
            println!("{}", serde_json::to_string_pretty(device)?);
        } else {
            println!("{}\t{}\t{}", device.mac_address, device.name, device.source);
        }
    } else if raw_requested(query.json) {
        println!("{}", serde_json::to_string_pretty(&devices)?);
    } else if devices.devices.is_empty() {
        println!("no known devices");
    } else {
        println!("mac\tname\tsource");
        for device in devices.devices {
            println!("{}\t{}\t{}", device.mac_address, device.name, device.source);
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(super) fn run_proxy_runtime_status(
    args: ProxyRuntimeStatusArgs,
    runtime_dir: &Path,
) -> Result<ExitCode> {
    let client = match args.query.client.into_client(runtime_dir) {
        Ok(client) => client,
        Err(error) => return Ok(report_control_error(error)),
    };
    let mut policies = match client.policies() {
        Ok(policies) => policies,
        Err(error) => return Ok(report_control_error(error)),
    };
    if let Some(name) = args.name {
        policies.policies.retain(|policy| policy.name == name);
        if policies.policies.is_empty() {
            eprintln!("policy not found: {name}");
            return Ok(ExitCode::FAILURE);
        }
        if policies.policies[0].tailscale.is_none() && policies.policies[0].wireguard.is_none() {
            eprintln!("policy has no protocol runtime status: {name}");
            return Ok(ExitCode::FAILURE);
        }
    } else {
        policies
            .policies
            .retain(|policy| policy.tailscale.is_some() || policy.wireguard.is_some());
    }
    if raw_requested(args.query.json) {
        println!("{}", serde_json::to_string_pretty(&policies)?);
    } else if policies.policies.is_empty() {
        println!("no policies with protocol runtime status");
    } else {
        for policy in policies.policies {
            if let Some(status) = policy.tailscale {
                println!(
                    "{}\ttailscale\t{}\t{} active connections\t{} health issues",
                    policy.name, status.state, status.active_connections, status.health_issues
                );
                println!("  transport: {}", status.transport);
                if let Some(backend) = status.backend_state {
                    println!("  backend: {backend}");
                }
                if let Some(hostname) = status.hostname {
                    println!("  hostname: {hostname}");
                }
                if !status.addresses.is_empty() {
                    println!("  addresses: {}", status.addresses.join(", "));
                }
                if let Some(exit_node) = status.selected_exit_node {
                    println!("  exit node: {exit_node}");
                }
                if let Some(error) = status.error {
                    println!("  error: {error}");
                }
                if let Some(warning) = status.auth_warning {
                    println!("  auth key: {warning}");
                }
                for peer in status.peers {
                    println!(
                        "  peer: {}\t{}\t{}",
                        peer.name,
                        if peer.online { "online" } else { "offline" },
                        peer.path
                    );
                }
            }
            if let Some(status) = policy.wireguard {
                println!(
                    "{}\twireguard\t{}\t{} active TCP\t{} active UDP",
                    policy.name, status.state, status.active_tcp, status.active_udp
                );
                println!("  transport: {}", status.transport);
                if !status.local_addresses.is_empty() {
                    println!("  addresses: {}", status.local_addresses.join(", "));
                }
                if !status.dns_servers.is_empty() {
                    println!("  DNS: {}", status.dns_servers.join(", "));
                }
                if let Some(error) = status.error {
                    println!("  error: {error}");
                }
                for peer in status.peers {
                    println!("  peer: {}\t{}", peer.endpoint, peer.handshake_state);
                    if let Some(age_ms) = peer.last_handshake_age_ms {
                        println!("    last handshake: {age_ms} ms ago");
                    }
                    if let Some(error) = peer.error {
                        println!("    error: {error}");
                    }
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(super) fn run_feature(command: FeatureCmd, runtime_dir: &Path) -> Result<ExitCode> {
    match command {
        FeatureCmd::List(query) => {
            let local_host = local_mac_host_control(&query);
            run_value(
                query,
                runtime_dir,
                |client| client.get_json("features"),
                move |value| {
                    value["features"].as_array().map_or_else(
                        || value.to_string(),
                        |features| {
                            features
                                .iter()
                                .map(|feature| {
                                    format!(
                                        "{}\t{}\t{}\t{}",
                                        feature["name"].as_str().unwrap_or("?"),
                                        if feature["enabled"].as_bool().unwrap_or(false) {
                                            "on"
                                        } else {
                                            "off"
                                        },
                                        feature_changeability(feature, local_host),
                                        if feature["available"].as_bool().unwrap_or(false) {
                                            "available"
                                        } else {
                                            "unavailable"
                                        },
                                    )
                                })
                                .collect::<Vec<_>>()
                                .join("\n")
                        },
                    )
                },
            )
        }
        FeatureCmd::Get { name, query } => {
            let name = canonical_feature_name(&name);
            let local_host = local_mac_host_control(&query);
            run_value(
                query,
                runtime_dir,
                |client| {
                    let value: Value = client.get_json("features")?;
                    value["features"]
                        .as_array()
                        .and_then(|features| {
                            features.iter().find(|feature| feature["name"] == name)
                        })
                        .cloned()
                        .ok_or_else(|| {
                            ControlClientError::InvalidStatus(format!(
                                "unknown runtime feature: {name}"
                            ))
                        })
                },
                |value| {
                    format!(
                        "{}: {} ({}, {})",
                        value["name"].as_str().unwrap_or("?"),
                        if value["enabled"].as_bool().unwrap_or(false) {
                            "on"
                        } else {
                            "off"
                        },
                        feature_changeability(value, local_host),
                        if value["available"].as_bool().unwrap_or(false) {
                            "available"
                        } else {
                            "unavailable"
                        }
                    )
                },
            )
        }
        FeatureCmd::Set { name, state, query } => {
            let name = canonical_feature_name(&name);
            let enabled = match state.to_ascii_lowercase().as_str() {
                "on" | "true" | "enable" | "enabled" => true,
                "off" | "false" | "disable" | "disabled" => false,
                _ => anyhow::bail!("feature state must be on or off"),
            };
            #[cfg(target_os = "macos")]
            if name == "enhanced_mode" && uses_local_mac_app(&query.client) {
                return run_mac_enhanced_mode(enabled, query);
            }
            let label = name.clone();
            run_value(
                query,
                runtime_dir,
                move |client| {
                    client.post_json_body("features", &json!({"name": name, "enabled": enabled}))
                },
                move |value| {
                    format!(
                        "{}: {}",
                        value["name"].as_str().unwrap_or(&label),
                        if value["enabled"].as_bool().unwrap_or(false) {
                            "on"
                        } else {
                            "off"
                        }
                    )
                },
            )
        }
    }
}

fn local_mac_host_control(query: &QueryArgs) -> bool {
    #[cfg(target_os = "macos")]
    {
        uses_local_mac_app(&query.client)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = query;
        false
    }
}

fn feature_changeability(feature: &Value, local_host: bool) -> &'static str {
    if feature["mutable"].as_bool().unwrap_or(false) {
        "mutable"
    } else if local_host
        && feature["name"] == "enhanced_mode"
        && feature["available"].as_bool().unwrap_or(false)
    {
        "host-managed"
    } else {
        "fixed"
    }
}

#[cfg(target_os = "macos")]
fn uses_local_mac_app(args: &super::ControlClientArgs) -> bool {
    let defaults = super::CLIENT_DEFAULTS.lock().unwrap();
    defaults.remote.is_none()
        && !defaults.password_stdin
        && args.client_config.is_none()
        && args.url.is_none()
        && args.socket.is_none()
        && args.bearer.is_none()
        && args.basic.is_none()
}

#[cfg(target_os = "macos")]
fn run_mac_enhanced_mode(enabled: bool, query: QueryArgs) -> Result<ExitCode> {
    let result = (|| -> Result<Value> {
        let home = std::env::var_os("HOME").context("HOME is not set")?;
        let path = PathBuf::from(home).join("Library/Caches/Spike/HostControl/command.sock");
        let mut stream = UnixStream::connect(&path)
            .with_context(|| format!("connect to Spike Mac host at {}", path.display()))?;
        stream.set_read_timeout(Some(Duration::from_secs(90)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        serde_json::to_writer(
            &mut stream,
            &json!({
                "command": "set_enhanced_mode", "enabled": enabled
            }),
        )?;
        stream.write_all(b"\n")?;
        let mut response = String::new();
        BufReader::new(stream).read_line(&mut response)?;
        ensure!(
            !response.is_empty(),
            "Spike Mac closed the host control connection"
        );
        let value: Value = serde_json::from_str(&response)?;
        ensure!(
            value["ok"] == true,
            "{}",
            value["error"].as_str().unwrap_or("Enhanced Mode failed")
        );
        ensure!(
            value["enabled"] == enabled,
            "Spike Mac returned a mismatched Enhanced Mode state"
        );
        Ok(json!({"ok": true, "name": "enhanced_mode", "enabled": enabled}))
    })();
    match result {
        Ok(value) => {
            if raw_requested(query.json) {
                println!("{}", serde_json::to_string_pretty(&value)?);
            } else {
                println!("enhanced_mode: {}", if enabled { "on" } else { "off" });
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => {
            eprintln!("Enhanced Mode update failed: {error:#}");
            Ok(ExitCode::from(super::CONTROL_EXIT_ERROR))
        }
    }
}

fn canonical_feature_name(name: &str) -> String {
    let normalized = name.replace('-', "_");
    if normalized == "capture" {
        "http_capture".into()
    } else {
        normalized
    }
}

pub(super) fn run_environment(query: QueryArgs, runtime_dir: &Path) -> Result<ExitCode> {
    run_value(
        query,
        runtime_dir,
        |client| {
            let status = client.status()?;
            let outbound = client.outbound()?;
            let groups = client.groups()?;
            let features: ControlFeatures = client.get_json("features")?;
            let group_selection = groups
                .groups
                .into_iter()
                .filter_map(|group| group.selected.map(|selected| (group.name, selected)))
                .collect::<BTreeMap<_, _>>();
            let features = features
                .features
                .into_iter()
                .map(|feature| (feature.name, feature.enabled))
                .collect::<BTreeMap<_, _>>();
            Ok(json!({
                "schema_version": 1,
                "profile": status.profile,
                "profile_revision": status.revision,
                "outbound": outbound,
                "group_revision": groups.revision,
                "group_selection": group_selection,
                "features": features,
            }))
        },
        |value| {
            let mut lines = vec![format!(
                "profile: {}",
                value["profile"].as_str().unwrap_or("?")
            )];
            let outbound = &value["outbound"];
            lines.push(format!(
                "mode: {}",
                outbound["mode"].as_str().unwrap_or("?")
            ));
            if let Some(policy) = outbound["global_policy"].as_str() {
                lines.push(format!("global policy: {policy}"));
            }
            if let Some(groups) = value["group_selection"].as_object() {
                lines.extend(groups.iter().map(|(name, selected)| {
                    format!("group {name}: {}", selected.as_str().unwrap_or("?"))
                }));
            }
            if let Some(features) = value["features"].as_object() {
                lines.extend(features.iter().map(|(name, enabled)| {
                    format!(
                        "feature {name}: {}",
                        if enabled.as_bool().unwrap_or(false) {
                            "on"
                        } else {
                            "off"
                        }
                    )
                }));
            }
            lines.join("\n")
        },
    )
}

enum SetAction {
    Mode(OutboundMode),
    GlobalPolicy(String),
    GroupSelection { group: String, member: String },
    Feature { name: String, enabled: bool },
}

struct SetChange {
    key: String,
    action: SetAction,
}

fn parse_set_change(assignment: &str) -> Result<SetChange> {
    let (key, value) = assignment
        .split_once('=')
        .ok_or_else(|| anyhow::anyhow!("setting must be KEY=VALUE: {assignment}"))?;
    if key.is_empty() || value.is_empty() {
        anyhow::bail!("setting key and value must not be empty: {assignment}");
    }
    let (key, action) = if matches!(key, "outbound.mode" | "ProxyMode") {
        let mode = match value.to_ascii_lowercase().as_str() {
            "direct" | "0" => OutboundMode::Direct,
            "global" | "proxy" | "1" => OutboundMode::Global,
            "rule" | "2" => OutboundMode::Rule,
            _ => anyhow::bail!("outbound mode must be direct, global, or rule"),
        };
        ("outbound.mode".to_owned(), SetAction::Mode(mode))
    } else if matches!(key, "outbound.global_policy" | "AllProxyModePolicyNameKey") {
        (
            "outbound.global_policy".to_owned(),
            SetAction::GlobalPolicy(value.to_owned()),
        )
    } else if let Some(group) = key
        .strip_prefix("group_selection.")
        .or_else(|| key.strip_prefix("ProxyGroupSelection."))
    {
        if group.is_empty() {
            anyhow::bail!("group selection requires a group name");
        }
        (
            format!("group_selection.{group}"),
            SetAction::GroupSelection {
                group: group.to_owned(),
                member: value.to_owned(),
            },
        )
    } else {
        let feature = key.strip_prefix("features.").or(match key {
            "MitMEnabled" => Some("mitm"),
            "RewriteEnabled" => Some("rewrite"),
            "ScriptingEnabled" => Some("scripting"),
            _ => None,
        });
        let Some(feature) = feature
            .filter(|name| !name.is_empty())
            .map(canonical_feature_name)
        else {
            anyhow::bail!("unsupported environment setting: {key}");
        };
        let enabled = match value.to_ascii_lowercase().as_str() {
            "on" | "true" | "1" => true,
            "off" | "false" | "0" => false,
            _ => anyhow::bail!("feature setting must be on or off: {key}"),
        };
        (
            format!("features.{feature}"),
            SetAction::Feature {
                name: feature,
                enabled,
            },
        )
    };
    Ok(SetChange { key, action })
}

/// Checks every key path against the running engine before anything is
/// applied: the policy group must exist and the feature must be one the
/// engine reports as mutable. Values are left to the routes that apply them.
fn unassignable_settings(
    client: &ControlApiClient,
    changes: &[SetChange],
) -> Result<Vec<String>, ControlClientError> {
    let wants = |group: bool| {
        changes.iter().any(|change| match change.action {
            SetAction::GroupSelection { .. } => group,
            SetAction::Feature { .. } => !group,
            _ => false,
        })
    };
    let groups = wants(true).then(|| client.groups()).transpose()?;
    let features = wants(false)
        .then(|| client.get_json::<ControlFeatures>("features"))
        .transpose()?;
    Ok(changes
        .iter()
        .filter_map(|change| match &change.action {
            SetAction::GroupSelection { group, .. } => groups
                .as_ref()?
                .groups
                .iter()
                .all(|known| known.name != *group)
                .then(|| format!("{} (unknown policy group)", change.key)),
            SetAction::Feature { name, .. } => {
                match features.as_ref()?.features.iter().find(|f| f.name == *name) {
                    None => Some(format!("{} (unknown feature)", change.key)),
                    Some(feature) if !feature.mutable => {
                        Some(format!("{} (not changeable)", change.key))
                    }
                    Some(_) => None,
                }
            }
            _ => None,
        })
        .collect())
}

pub(super) fn run_set(args: SetArgs, runtime_dir: &Path) -> Result<ExitCode> {
    let mut seen = BTreeSet::new();
    let changes = args
        .assignments
        .iter()
        .map(|assignment| {
            let change = parse_set_change(assignment)?;
            if !seen.insert(change.key.clone()) {
                anyhow::bail!("setting is specified more than once: {}", change.key);
            }
            Ok(change)
        })
        .collect::<Result<Vec<_>>>()?;
    let client = match args.query.client.into_client(runtime_dir) {
        Ok(client) => client,
        Err(error) => return Ok(report_control_error(error)),
    };
    match unassignable_settings(&client, &changes) {
        Ok(rejected) if rejected.is_empty() => {}
        Ok(rejected) => anyhow::bail!(
            "no settings were applied; cannot assign {}",
            rejected.join(", ")
        ),
        Err(error) => return Ok(report_control_error(error)),
    }
    let mode = changes.iter().find_map(|change| match change.action {
        SetAction::Mode(mode) => Some(mode),
        _ => None,
    });
    let policy = changes.iter().find_map(|change| match &change.action {
        SetAction::GlobalPolicy(policy) => Some(policy.clone()),
        _ => None,
    });
    let combined_outbound = mode.zip(policy);
    let mut combined_outbound_applied = false;
    let mut applied = Vec::with_capacity(changes.len());
    for change in changes {
        if let Some((mode, policy)) = &combined_outbound
            && matches!(
                change.action,
                SetAction::Mode(_) | SetAction::GlobalPolicy(_)
            )
        {
            if combined_outbound_applied {
                continue;
            }
            combined_outbound_applied = true;
            match client.set_outbound(&ControlOutboundRequest {
                mode: *mode,
                policy: Some(policy.clone()),
            }) {
                Ok(outbound) => {
                    applied.push(json!({"key": "outbound.mode", "value": outbound.mode}));
                    applied.push(
                        json!({"key": "outbound.global_policy", "value": outbound.global_policy}),
                    );
                    continue;
                }
                Err(error) => {
                    if !applied.is_empty() {
                        eprintln!(
                            "{} setting(s) were applied before this failure; changes are not atomic",
                            applied.len()
                        );
                    }
                    return Ok(report_control_error(error));
                }
            }
        }
        let result = match change.action {
            SetAction::Mode(mode) => client
                .set_outbound(&ControlOutboundRequest { mode, policy: None })
                .map(|outbound| json!(outbound.mode)),
            SetAction::GlobalPolicy(policy) => client
                .set_global_policy(&policy)
                .map(|outbound| json!(outbound.global_policy)),
            SetAction::GroupSelection { group, member } => client
                .select_group_with_options(&group, &member, false)
                .map(|selection| json!(selection.member)),
            SetAction::Feature { name, enabled } => client
                .post_json_body::<Value, _>("features", &json!({"name": name, "enabled": enabled}))
                .and_then(|response| {
                    if response["ok"].as_bool() == Some(true)
                        && response["enabled"].as_bool() == Some(enabled)
                    {
                        Ok(json!(enabled))
                    } else {
                        Err(ControlClientError::InvalidStatus(
                            "feature update response is inconsistent".into(),
                        ))
                    }
                }),
        };
        match result {
            Ok(value) => applied.push(json!({"key": change.key, "value": value})),
            Err(error) => {
                if !applied.is_empty() {
                    eprintln!(
                        "{} setting(s) were applied before this failure; changes are not atomic",
                        applied.len()
                    );
                }
                return Ok(report_control_error(error));
            }
        }
    }
    if raw_requested(args.query.json) {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema_version": 1,
                "ok": true,
                "applied": applied,
            }))?
        );
    } else {
        for setting in applied {
            println!(
                "{}={}",
                setting["key"].as_str().unwrap_or("?"),
                setting["value"]
                    .as_str()
                    .map_or_else(|| setting["value"].to_string(), str::to_owned)
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(super) fn run_summary(query: QueryArgs, runtime_dir: &Path) -> Result<ExitCode> {
    run_value(
        query,
        runtime_dir,
        |client| client.get_json("summary"),
        |value| {
            format!(
                "interfaces: {}\naddresses: {}\nnetwork_type: {}\nssid: {}\nrouters: {}\ndns: {}\nwarnings: {}",
                join_strings(&value["interfaces"]),
                join_strings(&value["addresses"]),
                value["network_type"].as_str().unwrap_or("-"),
                value["ssid"].as_str().unwrap_or("-"),
                join_strings(&value["routers"]),
                join_strings(&value["dns_servers"]),
                join_strings(&value["warnings"]),
            )
        },
    )
}

pub(super) fn run_profile_diff(query: QueryArgs, runtime_dir: &Path) -> Result<ExitCode> {
    run_value(
        query,
        runtime_dir,
        |client| client.get_json("profiles/diff"),
        |value| {
            if let Some(diff) = value["diff"].as_str() {
                return if diff.is_empty() {
                    "no profile changes".into()
                } else {
                    diff.trim_end_matches('\n').into()
                };
            }
            value["changes"].as_array().map_or_else(
                || "no profile changes".into(),
                |changes| {
                    if changes.is_empty() {
                        "no profile changes".into()
                    } else {
                        changes
                            .iter()
                            .map(|change| {
                                format!(
                                    "{} {}",
                                    change["op"].as_str().unwrap_or("?"),
                                    change["text"].as_str().unwrap_or("")
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    }
                },
            )
        },
    )
}

pub(super) fn run_script_log(args: ScriptLogArgs, runtime_dir: &Path) -> Result<ExitCode> {
    run_script_records(args, runtime_dir, "script-log", "no script records")
}

pub(super) fn run_logbook(args: ScriptLogArgs, runtime_dir: &Path) -> Result<ExitCode> {
    run_script_records(args, runtime_dir, "logbook", "no Logbook records")
}

fn run_script_records(
    args: ScriptLogArgs,
    runtime_dir: &Path,
    endpoint: &str,
    empty_message: &str,
) -> Result<ExitCode> {
    let script = args.script.clone();
    let limit = args.limit;
    run_value(
        args.query,
        runtime_dir,
        |client| {
            let mut path = format!("{endpoint}?limit={limit}");
            if let Some(script) = script {
                path.push_str("&script=");
                path.push_str(&urlencoding_query(&script));
            }
            client.get_json(&path)
        },
        |value| {
            value["events"].as_array().map_or_else(
                || empty_message.into(),
                |events| {
                    if events.is_empty() {
                        empty_message.into()
                    } else {
                        events
                            .iter()
                            .map(|event| {
                                format!(
                                    "{}\t{}\t{}",
                                    event["kind"].as_str().unwrap_or("?"),
                                    event["data"]["script"].as_str().unwrap_or("-"),
                                    event["data"]["content"].as_str().unwrap_or("")
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    }
                },
            )
        },
    )
}

fn join_strings(value: &Value) -> String {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "-".into())
}

fn describe_module_line(module: &Value) -> String {
    let mut line = format!(
        "{} {} ({}, {})",
        if module["effective_enabled"] == true {
            "[on] "
        } else {
            "[off]"
        },
        module["name"].as_str().unwrap_or("?"),
        module["source"].as_str().unwrap_or("?"),
        module["type"].as_str().unwrap_or("?"),
    );
    if module["shadowed"] == true {
        line.push_str(" [shadowed]");
    }
    if let Some(version) = module["headers"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|header| header["key"].as_str() == Some("version"))
        .and_then(|header| header["value"].as_str())
    {
        line.push_str(" version=");
        line.push_str(version);
    }
    if let Some(modified) = module["modified_unix"].as_u64() {
        line.push_str(&format!(" modified={modified}"));
    }
    if let Some(error) = module["load_error"].as_str() {
        line.push_str(" error=");
        line.push_str(error);
    } else if let Some(sections) = module["sections"].as_array() {
        let counts = sections
            .iter()
            .map(|section| {
                format!(
                    "{}:{}",
                    section["name"].as_str().unwrap_or("?"),
                    section["lines"].as_array().map_or(0, Vec::len)
                )
            })
            .collect::<Vec<_>>();
        if !counts.is_empty() {
            line.push_str(" sections=");
            line.push_str(&counts.join(","));
        }
    }
    if let Some(description) = module["description"]
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
    {
        line.push_str(" - ");
        line.push_str(description);
    }
    line
}

fn describe_module(module: &Value) -> String {
    let mut lines = vec![format!(
        "{} ({}, {})",
        module["name"].as_str().unwrap_or("?"),
        module["type"].as_str().unwrap_or("?"),
        if module["effective_enabled"] == true {
            "on"
        } else {
            "off"
        }
    )];
    for header in module["headers"].as_array().into_iter().flatten() {
        lines.push(format!(
            "#!{}={}",
            header["key"].as_str().unwrap_or(""),
            header["value"].as_str().unwrap_or("")
        ));
    }
    if let Some(names) = module["argument_names"]
        .as_array()
        .filter(|names| !names.is_empty())
    {
        lines.push(format!(
            "arguments: {}",
            join_strings(&Value::from(names.clone()))
        ));
    }
    if let Some(modified) = module["modified_unix"].as_u64() {
        lines.push(format!("modified: {modified}"));
    }
    if let Some(error) = module["load_error"].as_str() {
        lines.push(format!("load error: {error}"));
    }
    for section in module["sections"].as_array().into_iter().flatten() {
        lines.push(format!("[{}]", section["name"].as_str().unwrap_or("")));
        lines.extend(
            section["lines"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(|line| format!("  {line}")),
        );
    }
    if let Some(text) = module["text"].as_str() {
        lines.push("--- source ---".into());
        lines.push(text.trim_end().into());
    }
    lines.join("\n")
}

fn urlencoding_query(value: &str) -> String {
    value
        .bytes()
        .flat_map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                vec![byte as char]
            }
            _ => format!("%{byte:02X}").chars().collect(),
        })
        .collect()
}

pub(super) fn run_geoip(args: GeoIpArgs, runtime_dir: &Path) -> Result<ExitCode> {
    let client = match args.query.client.into_client(runtime_dir) {
        Ok(client) => client,
        Err(error) => return Ok(report_control_error(error)),
    };
    let lookup = match client.geoip_lookup(args.ip) {
        Ok(lookup) => lookup,
        Err(error) => return Ok(report_control_error(error)),
    };
    if raw_requested(args.query.json) {
        println!("{}", serde_json::to_string_pretty(&lookup)?);
    } else {
        println!("ip: {}", lookup.ip);
        println!(
            "database: {}",
            lookup.database_type.as_deref().unwrap_or("unavailable")
        );
        if let Some(build) = lookup.database_build_unix {
            println!("database_build: {}", format_database_date(build));
        }
        println!(
            "asn_database: {}",
            lookup.asn_database_type.as_deref().unwrap_or("unavailable")
        );
        if let Some(build) = lookup.asn_database_build_unix {
            println!("asn_database_build: {}", format_database_date(build));
        }
        println!("country: {}", lookup.country_code.as_deref().unwrap_or("-"));
        println!(
            "asn: {}",
            lookup.asn.map_or_else(|| "-".into(), |asn| asn.to_string())
        );
        println!(
            "organization: {}",
            lookup.organization.as_deref().unwrap_or("-")
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn format_database_date(build_unix: u64) -> String {
    i64::try_from(build_unix)
        .ok()
        .and_then(|timestamp| jiff::Timestamp::from_second(timestamp).ok())
        .map(|date| date.strftime("%Y-%m-%d").to_string())
        .unwrap_or_else(|| build_unix.to_string())
}

#[derive(Subcommand, Debug)]
pub(super) enum HttpCmd {
    /// Send one HTTP HEAD through a policy or the active rules
    Probe {
        target: String,
        #[arg(long)]
        policy: Option<String>,
        #[command(flatten)]
        query: QueryArgs,
    },
}

pub(super) fn run_http(command: HttpCmd, runtime_dir: &Path) -> Result<ExitCode> {
    match command {
        HttpCmd::Probe {
            target,
            policy,
            query,
        } => {
            let timeout_seconds = query
                .client
                .timeout
                .unwrap_or(5)
                .saturating_sub(1)
                .clamp(1, 30);
            let client = match query.client.into_client(runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let result = match client.http_probe(&ControlHttpProbeRequest {
                url: target,
                policy,
                timeout_seconds: Some(timeout_seconds),
            }) {
                Ok(result) => result,
                Err(error) => return Ok(report_control_error(error)),
            };
            if raw_requested(query.json) {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!("policy: {}", result.policy);
                if let Some(rule) = &result.matched_rule {
                    println!("matched_rule: {}", rule.id);
                }
                if let Some(status) = result.status {
                    println!("status: {status}");
                }
                if let Some(latency_ms) = result.latency_ms {
                    println!("latency_ms: {latency_ms}");
                }
                for (name, value) in &result.headers {
                    println!("{name}: {value}");
                }
                if let Some(error) = &result.error {
                    eprintln!("probe failed: {error}");
                }
            }
            Ok(if result.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
    }
}

#[derive(Subcommand, Debug)]
pub(super) enum TemporaryRuleCmd {
    /// List active temporary rules
    List(QueryArgs),
    /// Prepend a runtime rule ahead of profile rules
    Add {
        rule: String,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Replace a temporary rule without changing its position
    Modify {
        id: u64,
        rule: String,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Remove a temporary rule by ID
    Remove {
        id: u64,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Remove all temporary rules
    Clear(QueryArgs),
}

pub(super) fn run_temporary_rule(
    command: TemporaryRuleCmd,
    runtime_dir: &Path,
) -> Result<ExitCode> {
    let (query, request): (QueryArgs, JsonRequest) = match command {
        TemporaryRuleCmd::List(query) => (query, Box::new(|client| client.get_json("rules/temp"))),
        TemporaryRuleCmd::Add { rule, query } => (
            query,
            Box::new(move |client| client.post_json_body("rules/temp", &json!({"rule": rule}))),
        ),
        TemporaryRuleCmd::Modify { id, rule, query } => (
            query,
            Box::new(move |client| {
                client.put_json_body(&format!("rules/temp/{id}"), &json!({"rule": rule}))
            }),
        ),
        TemporaryRuleCmd::Remove { id, query } => (
            query,
            Box::new(move |client| client.delete_json(&format!("rules/temp/{id}"))),
        ),
        TemporaryRuleCmd::Clear(query) => {
            (query, Box::new(|client| client.delete_json("rules/temp")))
        }
    };
    run_value(query, runtime_dir, request, |value| {
        value["rules"].as_array().map_or_else(
            || value.to_string(),
            |rules| {
                rules
                    .iter()
                    .map(|rule| format!("{}\t{}", rule["id"], rule["rule"].as_str().unwrap_or("?")))
                    .collect::<Vec<_>>()
                    .join("\n")
            },
        )
    })
}

fn run_value(
    query: QueryArgs,
    runtime_dir: &Path,
    request: impl FnOnce(&ControlApiClient) -> Result<Value, ControlClientError>,
    describe: impl FnOnce(&Value) -> String,
) -> Result<ExitCode> {
    match query
        .client
        .into_client(runtime_dir)
        .and_then(|client| request(&client))
    {
        Ok(value) => {
            if raw_requested(query.json) {
                println!("{}", serde_json::to_string_pretty(&value)?);
            } else {
                println!("{}", describe(&value));
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => Ok(report_control_error(error)),
    }
}

pub(super) fn run_stop(query: QueryArgs, runtime_dir: &Path) -> Result<ExitCode> {
    run_value(
        query,
        runtime_dir,
        |client| {
            let value: Value = client.post_json("stop")?;
            if value["ok"] != true || value["stopping"] != true {
                return Err(ControlClientError::InvalidStatus(
                    "server did not confirm graceful shutdown".into(),
                ));
            }
            Ok(value)
        },
        |_| "shutdown requested".to_owned(),
    )
}

pub(super) fn run_version(
    client_args: ControlClientArgs,
    json_output: bool,
    runtime_dir: &Path,
) -> Result<ExitCode> {
    let client = match client_args.into_client(runtime_dir) {
        Ok(client) => client,
        Err(error) => return Ok(report_control_error(error)),
    };
    let status: ControlStatus = match client.status() {
        Ok(status) => status,
        Err(error) => return Ok(report_control_error(error)),
    };
    let api: ControlApiInfo = match client.get_json("api") {
        Ok(api) => api,
        Err(error) => return Ok(report_control_error(error)),
    };
    if !api.ok || api.api_version < api.minimum_supported_api_version {
        eprintln!("controller version response is invalid");
        return Ok(ExitCode::from(1));
    }
    let version = json!({
        "app_version": status.app_version,
        "core_version": status.core_version,
        "core_commit": status.core_commit,
        "cli_version": env!("CARGO_PKG_VERSION"),
        "cli_commit": env!("SPIKE_BUILD_GIT_REVISION"),
        "controller_api_version": api.api_version,
        "minimum_controller_api_version": api.minimum_supported_api_version,
        "platform_os": status.platform_os,
        "platform_os_version": status.platform_os_version,
        "platform_arch": status.platform_arch,
        "device_model": status.device_model,
    });
    if raw_requested(json_output) {
        println!("{}", serde_json::to_string_pretty(&version)?);
    } else {
        for (label, key) in [
            ("Mac app", "app_version"),
            ("Core", "core_version"),
            ("Core commit", "core_commit"),
            ("CLI", "cli_version"),
            ("CLI commit", "cli_commit"),
            ("Controller API", "controller_api_version"),
            ("OS", "platform_os"),
            ("OS version", "platform_os_version"),
            ("Architecture", "platform_arch"),
            ("Device", "device_model"),
        ] {
            let value = version[key]
                .as_str()
                .map(str::to_owned)
                .or_else(|| version[key].as_u64().map(|value| value.to_string()))
                .unwrap_or_else(|| "unavailable".into());
            println!("{label}: {value}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_profile_section(file: &Path, section: &str, replace: Option<&Path>) -> Result<ExitCode> {
    use spike_core::profile::{
        MAX_PROFILE_DOCUMENT_BYTES, locate_profile_section, plan_profile_section_replacement,
    };
    let Some(replace) = replace else {
        return Ok(match locate_profile_section(file, section) {
            Ok(located) => match located.body {
                Some(body) => {
                    eprintln!("# {}", located.path.display());
                    print!("{body}");
                    ExitCode::SUCCESS
                }
                None => {
                    eprintln!("section not found: [{section}]");
                    ExitCode::FAILURE
                }
            },
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        });
    };
    let body = if replace == Path::new("-") {
        read_bounded_section_input(std::io::stdin(), MAX_PROFILE_DOCUMENT_BYTES)?
    } else {
        let input = std::fs::File::open(replace)
            .with_context(|| format!("cannot read {}", replace.display()))?;
        read_bounded_section_input(input, MAX_PROFILE_DOCUMENT_BYTES)
            .with_context(|| format!("cannot read {}", replace.display()))?
    };
    let plan = match plan_profile_section_replacement(file, section, &body) {
        Ok(plan) => plan,
        Err(error) => {
            eprintln!("{error}");
            return Ok(ExitCode::FAILURE);
        }
    };
    write_replacing(&plan.path, &plan.text)?;
    println!("updated {}", plan.path.display());
    Ok(ExitCode::SUCCESS)
}

fn read_bounded_section_input(mut reader: impl std::io::Read, limit: usize) -> Result<String> {
    use std::io::Read;
    let mut body = String::with_capacity(limit.min(64 * 1024));
    reader
        .by_ref()
        .take(limit.saturating_add(1) as u64)
        .read_to_string(&mut body)?;
    if body.len() > limit {
        anyhow::bail!("section input exceeds {limit} bytes");
    }
    Ok(body)
}

/// Replace `path` through a sibling temporary file, keeping its permissions.
fn write_replacing(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_NONCE: AtomicU64 = AtomicU64::new(0);

    let path = &path
        .canonicalize()
        .with_context(|| format!("cannot open {}", path.display()))?;
    let name = path
        .file_name()
        .context("profile path has no file name")?
        .to_string_lossy();
    let permissions = std::fs::metadata(path)?.permissions();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let nonce = TEMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let temporary = path.with_file_name(format!(
        ".{name}.{}.{nanos:x}.{nonce}.tmp",
        std::process::id()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        options
            .mode(permissions.mode() & 0o777)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options
        .open(&temporary)
        .with_context(|| format!("cannot write {}", path.display()))?;
    let written = (|| -> std::io::Result<()> {
        file.write_all(text.as_bytes())?;
        file.set_permissions(permissions)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written.with_context(|| format!("cannot write {}", path.display()))
}

pub(super) fn run_profile(command: ProfileCmd, runtime_dir: &Path) -> Result<ExitCode> {
    match command {
        ProfileCmd::Section {
            file,
            section,
            replace,
        } => run_profile_section(&file, &section, replace.as_deref()),
        ProfileCmd::List(query) => run_value(
            query,
            runtime_dir,
            |client| client.get_json("profiles"),
            |value| {
                value["profiles"].as_array().map_or_else(
                    || value.to_string(),
                    |profiles| {
                        profiles
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join("\n")
                    },
                )
            },
        ),
        ProfileCmd::Current(query) => run_value(
            query,
            runtime_dir,
            |client| client.get_json("profiles/current"),
            |value| value["profile"].as_str().unwrap_or("").to_owned(),
        ),
        ProfileCmd::Diff(query) => run_profile_diff(query, runtime_dir),
        ProfileCmd::Check { name, query } => run_value(
            query,
            runtime_dir,
            |client| client.post_json_body("profiles/check", &json!({"name": name})),
            |_| format!("{name}: valid"),
        ),
        ProfileCmd::Switch { name, query } => run_value(
            query,
            runtime_dir,
            |client| client.post_json_body("profiles/switch", &json!({"name": name})),
            |value| format!("active profile: {name} (revision {})", value["revision"]),
        ),
    }
}

pub(super) fn run_module(command: ModuleCmd, runtime_dir: &Path) -> Result<ExitCode> {
    match command {
        ModuleCmd::List(query) => run_value(
            query,
            runtime_dir,
            |client| client.get_json("modules"),
            |value| {
                if let Some(modules) = value["modules"].as_array() {
                    return modules
                        .iter()
                        .map(describe_module_line)
                        .collect::<Vec<_>>()
                        .join("\n");
                }
                let enabled = value["enabled"].as_array();
                value["available"].as_array().map_or_else(
                    || value.to_string(),
                    |names| {
                        names
                            .iter()
                            .filter_map(Value::as_str)
                            .map(|name| {
                                let active = enabled.is_some_and(|items| {
                                    items.iter().any(|item| item.as_str() == Some(name))
                                });
                                format!("{} {name}", if active { "[on] " } else { "[off]" })
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    },
                )
            },
        ),
        ModuleCmd::Show {
            name,
            source,
            query,
        } => run_value(
            query,
            runtime_dir,
            |client| {
                let mut path = format!("modules/detail?name={}", urlencoding_query(&name));
                if let Some(source) = source {
                    path.push_str("&source=");
                    path.push_str(&source);
                }
                client.get_json(&path)
            },
            |value| describe_module(&value["module"]),
        ),
        ModuleCmd::Enable(args) => change_modules(args, runtime_dir, true),
        ModuleCmd::Disable(args) => change_modules(args, runtime_dir, false),
        ModuleCmd::Task {
            id,
            namespace,
            query,
        } => {
            if !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            {
                eprintln!("invalid module task ID");
                return Ok(ExitCode::from(1));
            }
            let json = query.json;
            let client = match query.client.into_client(runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let task: ControlModuleUpdateTask =
                match client.get_json(&format!("module-updates/{id}")) {
                    Ok(task) => task,
                    Err(error) => return Ok(report_control_error(error)),
                };
            if namespace.is_some_and(|expected| expected != task.task_namespace) {
                eprintln!("module task belongs to a different runtime namespace");
                return Ok(ExitCode::from(1));
            }
            if raw_requested(json) {
                println!("{}", serde_json::to_string_pretty(&task)?);
            } else {
                println!(
                    "module update {}: {:?} ({})",
                    task.id, task.status, task.task_namespace
                );
                if let Some(error) = &task.error {
                    eprintln!("{error}");
                }
            }
            Ok(if task.status == ControlModuleUpdateStatus::Failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
    }
}

fn change_modules(args: ModuleChangeArgs, runtime_dir: &Path, enabled: bool) -> Result<ExitCode> {
    let client = match args.query.client.into_client(runtime_dir) {
        Ok(client) => client,
        Err(error) => return Ok(report_control_error(error)),
    };
    let task_list: ControlModuleUpdateTasks = match client.get_json("module-updates") {
        Ok(tasks) => tasks,
        Err(error) => return Ok(report_control_error(error)),
    };
    let changes: serde_json::Map<String, Value> = args
        .names
        .into_iter()
        .map(|name| (name, Value::Bool(enabled)))
        .collect();
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let request = ControlModuleUpdateRequest {
        id: format!("cli-{}-{nonce}", std::process::id()),
        task_namespace: task_list.task_namespace.clone(),
        changes: Value::Object(changes),
    };
    let mut task: ControlModuleUpdateTask = match client.post_json_body("module-updates", &request)
    {
        Ok(task) => task,
        Err(error) => return Ok(report_control_error(error)),
    };
    if task.id != request.id || task.task_namespace != request.task_namespace {
        eprintln!("module update response has an unexpected task identity");
        return Ok(ExitCode::from(1));
    }
    if !args.no_follow {
        let started = Instant::now();
        while task.status == ControlModuleUpdateStatus::Running
            && started.elapsed() < Duration::from_secs(120)
        {
            thread::sleep(Duration::from_millis(250));
            task = match client.get_json(&format!("module-updates/{}", request.id)) {
                Ok(task) => task,
                Err(error) => return Ok(report_control_error(error)),
            };
            if task.task_namespace != request.task_namespace {
                eprintln!("module update outcome is unknown after runtime restart");
                return Ok(ExitCode::from(1));
            }
        }
    }
    if raw_requested(args.query.json) {
        println!("{}", serde_json::to_string_pretty(&task)?);
    } else {
        println!("module update {}: {:?}", task.id, task.status);
        if let Some(error) = &task.error {
            eprintln!("{error}");
        }
    }
    Ok(
        if !args.no_follow && task.status == ControlModuleUpdateStatus::Running {
            eprintln!(
                "module update is still running; query task {} for the outcome",
                task.id
            );
            ExitCode::from(1)
        } else if task.status == ControlModuleUpdateStatus::Failed {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        },
    )
}

pub(super) fn run_resource(command: ResourceCmd, runtime_dir: &Path) -> Result<ExitCode> {
    match command {
        ResourceCmd::List(query) => run_value(
            query,
            runtime_dir,
            |client| client.get_json("providers"),
            |value| {
                value["providers"].as_array().map_or_else(
                    || value.to_string(),
                    |items| {
                        items
                            .iter()
                            .map(|item| {
                                format!(
                                    "{}\t{}\t{}",
                                    item["status"].as_str().unwrap_or("?"),
                                    item["id"].as_str().unwrap_or("?"),
                                    item["source"].as_str().unwrap_or("?"),
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    },
                )
            },
        ),
        ResourceCmd::Update {
            id,
            no_follow,
            query,
        } => {
            let client = match query.client.into_client(runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let request = ControlProviderRefreshRequest {
                id: id.filter(|value| value != "all"),
                ids: None,
            };
            let mut task = match client.start_provider_refresh_task(&request) {
                Ok(task) => task,
                Err(error) => return Ok(report_control_error(error)),
            };
            if !no_follow {
                let started = Instant::now();
                while task.status == ControlProviderRefreshTaskStatus::Running
                    && started.elapsed() < Duration::from_secs(120)
                {
                    thread::sleep(Duration::from_millis(250));
                    let next = match client.provider_refresh_task(task.id) {
                        Ok(task) => task,
                        Err(error) => return Ok(report_control_error(error)),
                    };
                    if next.task_namespace != task.task_namespace {
                        eprintln!("resource update outcome is unknown after runtime restart");
                        return Ok(ExitCode::from(1));
                    }
                    task = next;
                }
            }
            if raw_requested(query.json) {
                println!("{}", serde_json::to_string_pretty(&task)?);
            } else {
                println!("resource update {}: {:?}", task.id, task.status);
                for result in &task.provider_results {
                    println!("  {}: {:?}", result.provider_id, result.status);
                }
                if let Some(error) = &task.error {
                    eprintln!("{error}");
                }
            }
            Ok(
                if !no_follow && task.status == ControlProviderRefreshTaskStatus::Running {
                    eprintln!(
                        "resource update is still running; query task {} for the outcome",
                        task.id
                    );
                    ExitCode::from(1)
                } else if task.status == ControlProviderRefreshTaskStatus::Failed {
                    ExitCode::from(1)
                } else {
                    ExitCode::SUCCESS
                },
            )
        }
        ResourceCmd::Task {
            id,
            namespace,
            query,
        } => {
            let json = query.json;
            let client = match query.client.into_client(runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let task = match client.provider_refresh_task(id) {
                Ok(task) => task,
                Err(error) => return Ok(report_control_error(error)),
            };
            if namespace.is_some_and(|expected| expected != task.task_namespace) {
                eprintln!("resource task belongs to a different runtime namespace");
                return Ok(ExitCode::from(1));
            }
            if raw_requested(json) {
                println!("{}", serde_json::to_string_pretty(&task)?);
            } else {
                println!(
                    "resource update {}: {:?} ({})",
                    task.id, task.status, task.task_namespace
                );
                for result in &task.provider_results {
                    println!("  {}: {:?}", result.provider_id, result.status);
                }
                if let Some(error) = &task.error {
                    eprintln!("{error}");
                }
            }
            Ok(if task.status == ControlProviderRefreshTaskStatus::Failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
    }
}

pub(super) fn run_script(command: ScriptCmd, runtime_dir: &Path) -> Result<ExitCode> {
    match command {
        ScriptCmd::List(query) => run_value(
            query,
            runtime_dir,
            |client| client.get_json("scripts"),
            |value| {
                value["scripts"].as_array().map_or_else(
                    || value.to_string(),
                    |scripts| {
                        scripts
                            .iter()
                            .map(|script| {
                                format!(
                                    "{}\t{}",
                                    script["type"].as_str().unwrap_or("?"),
                                    script["name"].as_str().unwrap_or("?"),
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    },
                )
            },
        ),
        ScriptCmd::Run { name, query } => run_value(
            query,
            runtime_dir,
            |client| client.post_json_body("scripts/cron/evaluate", &json!({"script_name": name})),
            |value| serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string()),
        ),
    }
}

pub(super) fn run_set_log_level(
    level: &str,
    client: ControlClientArgs,
    json_output: bool,
    runtime_dir: &Path,
) -> Result<ExitCode> {
    match client.into_client(runtime_dir).and_then(|client| {
        client.post_json_body::<Value, _>("logs/level", &json!({"level": level}))
    }) {
        Ok(value) => {
            if raw_requested(json_output) {
                println!("{}", serde_json::to_string_pretty(&value)?);
            } else {
                println!("log level: {}", value["level"].as_str().unwrap_or(level));
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => Ok(report_control_error(error)),
    }
}

pub(super) fn run_log(command: LogCmd, runtime_dir: &Path) -> Result<ExitCode> {
    match command {
        LogCmd::List { limit, query } => {
            let json = query.json;
            let client = match query.client.into_client(runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let logs: ControlLogs = match client.get_json(&format!("logs?limit={limit}")) {
                Ok(logs) => logs,
                Err(error) => return Ok(report_control_error(error)),
            };
            if raw_requested(json) {
                println!("{}", serde_json::to_string_pretty(&logs)?);
            } else {
                for entry in logs.entries {
                    println!("{}\t{}\t{}", entry.level, entry.target, entry.message);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        LogCmd::Watch {
            interval,
            count,
            query,
        } => {
            let json = query.json;
            let client = match query.client.into_client(runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let mut after = 0;
            let mut namespace = String::new();
            let mut polls = 0;
            loop {
                let path = if namespace.is_empty() {
                    format!("logs?after={after}&limit=500")
                } else {
                    format!("logs?after={after}&namespace={namespace}&limit=500")
                };
                let logs: ControlLogs = match client.get_json(&path) {
                    Ok(logs) => logs,
                    Err(error) => return Ok(report_control_error(error)),
                };
                if !namespace.is_empty() && logs.event_namespace != namespace {
                    eprintln!("Spike restarted; resuming from the new log namespace");
                }
                if logs.truncated {
                    eprintln!("older log entries were evicted before this poll");
                }
                namespace = logs.event_namespace;
                after = logs.next_sequence;
                for entry in logs.entries {
                    if raw_requested(json) {
                        println!("{}", serde_json::to_string(&entry)?);
                    } else {
                        println!("{}\t{}\t{}", entry.level, entry.target, entry.message);
                    }
                }
                polls += 1;
                if count != 0 && polls >= count {
                    return Ok(ExitCode::SUCCESS);
                }
                thread::sleep(Duration::from_millis(interval));
            }
        }
    }
}

pub(super) fn run_watch(command: WatchCmd, runtime_dir: &Path) -> Result<ExitCode> {
    match command {
        WatchCmd::Speed {
            interval,
            count,
            query,
        } => {
            let json = query.json;
            let client = match query.client.into_client(runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let mut previous: ControlTrafficOverview = match client.traffic_overview() {
                Ok(overview) => overview,
                Err(error) => return Ok(report_control_error(error)),
            };
            let mut samples = 0;
            loop {
                thread::sleep(Duration::from_millis(interval));
                let next = match client.traffic_overview() {
                    Ok(overview) => overview,
                    Err(error) => return Ok(report_control_error(error)),
                };
                let elapsed_ms = next
                    .sampled_at_unix_ms
                    .saturating_sub(previous.sampled_at_unix_ms);
                let up = next
                    .session
                    .upload_bytes
                    .saturating_sub(previous.session.upload_bytes);
                let down = next
                    .session
                    .download_bytes
                    .saturating_sub(previous.session.download_bytes);
                let up_rate = up
                    .saturating_mul(1_000)
                    .checked_div(elapsed_ms)
                    .unwrap_or(0);
                let down_rate = down
                    .saturating_mul(1_000)
                    .checked_div(elapsed_ms)
                    .unwrap_or(0);
                if raw_requested(json) {
                    println!(
                        "{}",
                        json!({
                            "sampled_at_unix_ms": next.sampled_at_unix_ms,
                            "upload_bytes_per_second": up_rate,
                            "download_bytes_per_second": down_rate,
                        })
                    );
                } else {
                    println!(
                        "up {}  down {}",
                        format_rate(up_rate),
                        format_rate(down_rate)
                    );
                }
                previous = next;
                samples += 1;
                if count != 0 && samples >= count {
                    return Ok(ExitCode::SUCCESS);
                }
            }
        }
    }
}

fn format_rate(bytes: u64) -> String {
    let (value, unit) = if bytes >= 1_000_000_000 {
        (bytes as f64 / 1_000_000_000.0, "GB/s")
    } else if bytes >= 1_000_000 {
        (bytes as f64 / 1_000_000.0, "MB/s")
    } else if bytes >= 1_000 {
        (bytes as f64 / 1_000.0, "KB/s")
    } else {
        (bytes as f64, "B/s")
    };
    format!("{value:.1} {unit}")
}

#[cfg(test)]
mod feature_label_tests {
    use super::feature_changeability;
    use serde_json::json;

    #[test]
    fn enhanced_mode_label_distinguishes_local_host_from_core_api() {
        let enhanced = json!({"name": "enhanced_mode", "mutable": false, "available": true});
        assert_eq!(feature_changeability(&enhanced, true), "host-managed");
        assert_eq!(feature_changeability(&enhanced, false), "fixed");
        let unavailable = json!({"name": "enhanced_mode", "mutable": false, "available": false});
        assert_eq!(feature_changeability(&unavailable, true), "fixed");
        let system_proxy = json!({"name": "system_proxy", "mutable": true, "available": true});
        assert_eq!(feature_changeability(&system_proxy, true), "mutable");
    }

    #[test]
    fn write_replacing_preserves_permissions_and_rejects_oversized_section_input() {
        let dir = std::env::temp_dir().join(format!(
            "spike-management-cli-replace-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("mock.conf");
        std::fs::write(&target, "[Rule]\nFINAL,DIRECT\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        super::write_replacing(&target, "[Rule]\nFINAL,REJECT\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "[Rule]\nFINAL,REJECT\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            super::read_bounded_section_input(&b"ok"[..], 2).unwrap(),
            "ok"
        );
        assert!(super::read_bounded_section_input(&b"too-long"[..], 2).is_err());
    }
}
