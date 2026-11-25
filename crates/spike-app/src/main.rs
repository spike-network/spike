//! Spike CLI.

use anyhow::{Context, Result};
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use spike_control_client::{ControlApiClient, ControlAuth, ControlClientError, ControlFailureKind};
use spike_control_types::{
    ControlConnectionKill, ControlConnections, ControlDnsFlush, ControlDnsQuery,
    ControlGroupSelection, ControlGroupTest, ControlGroups, ControlOutbound,
    ControlOutboundRequest, ControlPolicies, ControlPolicyAvoidanceAction,
    ControlPolicyAvoidanceRequest, ControlReload, ControlReloadPreview, ControlRouteExplainRequest,
    ControlRouteExplanation, ControlStatus, ControlThroughputDirection,
    ControlThroughputTestRequest, ControlThroughputTestStatus, ControlThroughputTestTask,
};
use spike_core::profile::{ParseOptions, Profile, Severity, ValidateOptions, validate};
use spike_core::runtime::{
    CapabilityCategory, CapabilityFinding, CapabilityStatus, CapturePlanReport,
    CaptureRecoveryReport, CompatReport, ControlSocketConfig, DEFAULT_CONTROL_SOCKET_MODE,
    DEFAULT_CONTROL_SOCKET_NAME, DEFAULT_LINUX_ROUTE_PRIORITY, DEFAULT_LINUX_ROUTE_TABLE,
    DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_CONTROL_CONNECTIONS, DEFAULT_SHUTDOWN_DEADLINE,
    DEFAULT_TCP_IDLE_TIMEOUT, DEFAULT_TPROXY_MARK, DEFAULT_TPROXY_PORT, DEFAULT_TPROXY_ROUTE_TABLE,
    DEFAULT_TPROXY_RULE_PRIORITY, DEFAULT_UDP_SESSION_IDLE_TIMEOUT, DirectoryOverrides,
    DoctorOptions, DoctorReport, EffectiveConfigOptions, GatewayConfig, GatewayPlan,
    LinuxRouteConfig, LogFormat, LogLevel, OutboundMode, ProxyAuth, RunOptions, RuntimeDirectories,
    RuntimeLimits, TproxyConfig, TproxyMode, TproxyPlanReport, TunDeviceConfig, TunIpv4Address,
    TunIpv6Address, current_effective_uid, doctor, effective_config, load_profile_with_modules,
    run_with_dashboard_assets as runtime_run,
};
use std::fmt;
use std::io::IsTerminal;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

mod diagnostics_cli;
mod embedded;
mod interactive_cli;
mod management_cli;

use interactive_cli::run_interactive;

const CONTROL_EXIT_UNAVAILABLE: u8 = 3;
const CONTROL_EXIT_AUTHENTICATION: u8 = 4;
const CONTROL_EXIT_ERROR: u8 = 5;
const DEFAULT_CONTROL_URL: &str = "http://127.0.0.1:6153";

/// Worker stack for runtimes that carry traffic. An HTTP exchange or a group
/// probe nests several large futures on one poll stack, and unoptimized
/// builds overflow the 2 MiB default. The reservation is committed only as it
/// is used. The embedded library uses the same size.
const SERVING_THREAD_STACK: usize = 8 * 1024 * 1024;

fn serving_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(SERVING_THREAD_STACK)
        .build()
}
static RAW_OUTPUT: AtomicBool = AtomicBool::new(false);
static CLIENT_DEFAULTS: Mutex<ClientDefaults> = Mutex::new(ClientDefaults {
    remote: None,
    password_stdin: false,
});

#[derive(Clone)]
struct ClientDefaults {
    remote: Option<String>,
    password_stdin: bool,
}

fn raw_requested(local_json: bool) -> bool {
    local_json || RAW_OUTPUT.load(Ordering::Relaxed)
}

#[derive(Parser, Debug)]
#[command(
    name = "spike",
    version = concat!(
        env!("CARGO_PKG_VERSION"),
        " (",
        env!("SPIKE_BUILD_GIT_REVISION"),
        ")"
    ),
    about = "Spike proxy runtime and control CLI"
)]
struct Cli {
    #[command(flatten)]
    directories: DirectoryArgs,
    /// Output raw JSON instead of the human-readable command format
    #[arg(long, global = true)]
    raw: bool,
    /// Connect to a remote Spike control API at HOST:PORT (IPv6 uses [address]:port)
    #[arg(short = 'r', long, global = true, value_name = "HOST:PORT")]
    remote: Option<String>,
    /// Read the control API password from the first line of standard input
    #[arg(long, global = true)]
    password_stdin: bool,
    /// Check whether a profile is valid
    #[arg(short = 'c', long = "check", value_name = "PATH")]
    check: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Args, Clone, Debug, Default)]
struct DirectoryArgs {
    /// Writable Spike cache root (must be absolute)
    #[arg(long, global = true, value_name = "PATH")]
    cache_dir: Option<PathBuf>,
    /// Writable Spike persistent-state root (must be absolute)
    #[arg(long, global = true, value_name = "PATH")]
    state_dir: Option<PathBuf>,
    /// Writable Spike transient/runtime root (must be absolute)
    #[arg(long, global = true, value_name = "PATH")]
    runtime_dir: Option<PathBuf>,
}

#[derive(Args, Clone, Debug, Default)]
struct GatewayArgs {
    /// Allow forwarded IP clients arriving on this interface (repeatable)
    #[arg(
        long = "gateway-interface",
        value_name = "IFACE",
        value_delimiter = ','
    )]
    interfaces: Vec<String>,
    /// Restrict forwarded clients to this IP CIDR (repeatable; requires an interface)
    #[arg(
        long = "gateway-client-cidr",
        value_name = "CIDR",
        value_delimiter = ','
    )]
    client_cidrs: Vec<String>,
}

impl GatewayArgs {
    fn into_config(self) -> GatewayConfig {
        GatewayConfig {
            interfaces: self.interfaces,
            client_cidrs: self.client_cidrs,
        }
    }
}

impl DirectoryArgs {
    fn resolve(self) -> Result<RuntimeDirectories> {
        RuntimeDirectories::resolve(DirectoryOverrides {
            cache_dir: self.cache_dir,
            state_dir: self.state_dir,
            runtime_dir: self.runtime_dir,
        })
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Print this binary's native API capabilities as JSON without contacting a daemon
    ApiInfo,
    /// Parse a profile and print the AST as JSON
    Parse {
        #[arg(short = 'f', long = "file")]
        file: PathBuf,
        #[arg(long)]
        no_includes: bool,
        #[arg(long)]
        keep_comments: bool,
    },
    /// Parse and validate a profile
    Check {
        #[arg(short = 'f', long = "file")]
        file: PathBuf,
        #[arg(long)]
        no_includes: bool,
        #[arg(long)]
        require_final: bool,
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        strict_general: bool,
        #[arg(long)]
        strict_general_values: bool,
        #[arg(long)]
        no_general_check: bool,
        #[arg(long)]
        no_proxy_schema: bool,
        #[arg(long)]
        strict_proxy_types: bool,
        #[arg(long)]
        soft_proxy_schema: bool,
        #[arg(long)]
        dump: bool,
        /// Print runtime compatibility report (what runs vs parse-only)
        #[arg(long)]
        compat: bool,
        /// Fail when the effective profile uses parse-only or unsupported capabilities
        #[arg(long)]
        compat_strict: bool,
        /// How partial runtime capabilities affect diagnostics and the exit code
        #[arg(long, value_enum, default_value_t = CompatPartialPolicy::Ignore)]
        compat_partial: CompatPartialPolicy,
    },
    /// Compile Profile TUN and gateway settings without changing the host
    CapturePlan {
        #[arg(short = 'f', long = "file")]
        file: PathBuf,
        /// Print the stable capture-plan report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Recover journaled Linux capture resources after an abnormal exit
    CaptureRecover {
        /// Exact Profile path used by the managed runtime
        #[arg(short = 'f', long = "file")]
        file: PathBuf,
        /// Print the stable capture-recovery report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Render the IPv4 nftables and policy-routing transparent-proxy plan
    TproxyPlan {
        #[arg(short = 'f', long = "file")]
        file: PathBuf,
        /// Transparent TCP/UDP listener port
        #[arg(long, default_value_t = DEFAULT_TPROXY_PORT)]
        port: u16,
        /// Redirect standard TCP/UDP DNS to this wildcard hijack-dns listener
        #[arg(long)]
        dns_redirect_port: Option<u16>,
        /// Packet mark used by nftables and policy routing (decimal or 0x...)
        #[arg(long, default_value_t = DEFAULT_TPROXY_MARK, value_parser = parse_u32_auto)]
        mark: u32,
        /// Dedicated local-route table for marked packets
        #[arg(long, default_value_t = DEFAULT_TPROXY_ROUTE_TABLE)]
        route_table: u32,
        /// Policy-rule priority for the marked local route
        #[arg(long, default_value_t = DEFAULT_TPROXY_RULE_PRIORITY)]
        rule_priority: u32,
        /// Runtime UID excluded from local transparent capture
        #[arg(long)]
        uid: Option<u32>,
        #[command(flatten)]
        gateway: GatewayArgs,
        /// Print the stable tproxy-plan report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Diagnose local prerequisites for a Linux runtime deployment
    Doctor {
        /// Profile to validate; omit to inspect host prerequisites with defaults
        #[arg(short = 'f', long = "file")]
        file: Option<PathBuf>,
        /// Listen address (default: Profile address / 127.0.0.1)
        #[arg(long)]
        listen: Option<String>,
        /// Mixed port override
        #[arg(long)]
        mixed_port: Option<u16>,
        /// HTTP proxy port override
        #[arg(long)]
        http_port: Option<u16>,
        /// SOCKS5 port override
        #[arg(long)]
        socks_port: Option<u16>,
        /// Control API port override
        #[arg(long)]
        api_port: Option<u16>,
        /// Shared HTTP Basic / SOCKS5 credentials (`USERNAME:PASSWORD`)
        #[arg(long, value_name = "USERNAME:PASSWORD")]
        proxy_auth: Option<ProxyAuth>,
        /// Require TUN, forwarding, capability, ip, and nft gateway prerequisites
        #[arg(long)]
        gateway: bool,
        /// Allow exact listeners already held by this Linux process
        #[arg(long, value_name = "PID", hide = true)]
        allow_listener_owner_pid: Option<u32>,
        /// Print the stable diagnostic report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Print the redacted effective runtime configuration as JSON
    Effective {
        #[arg(short = 'f', long = "file")]
        file: PathBuf,
        /// Listen address (default: Profile address / 127.0.0.1)
        #[arg(long)]
        listen: Option<String>,
        /// Mixed port override
        #[arg(long)]
        mixed_port: Option<u16>,
        /// HTTP proxy port override
        #[arg(long)]
        http_port: Option<u16>,
        /// SOCKS5 port override
        #[arg(long)]
        socks_port: Option<u16>,
        /// Control API port override
        #[arg(long)]
        api_port: Option<u16>,
        /// Shared HTTP Basic / SOCKS5 credentials (`USERNAME:PASSWORD`)
        #[arg(long, value_name = "USERNAME:PASSWORD")]
        proxy_auth: Option<ProxyAuth>,
        #[command(flatten)]
        limits: RuntimeLimitArgs,
        /// Select group member: `--select PROXY=HK` (repeatable)
        #[arg(long = "select", value_name = "GROUP=MEMBER")]
        selects: Vec<String>,
    },
    /// Run the headless proxy runtime using a profile
    Run(Box<RunArgs>),
    /// Inspect and control proxy groups
    #[command(visible_alias = "policy-group")]
    Group {
        #[command(subcommand)]
        command: GroupCmd,
    },
    /// Inspect configured policies and protocol runtime state
    Policy {
        #[command(subcommand)]
        command: PolicyCmd,
    },
    /// Inspect or change process-wide outbound routing mode
    #[command(visible_alias = "mode")]
    Outbound {
        #[command(subcommand)]
        command: OutboundCmd,
    },
    /// Inspect or change the remembered global proxy policy
    GlobalPolicy {
        #[command(subcommand)]
        command: GlobalPolicyCmd,
    },
    /// Show status from a running Spike control API
    Status {
        #[command(flatten)]
        client: ControlClientArgs,
        /// Print the stable status object as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show application, Core, CLI, and controller protocol versions
    Version {
        #[command(flatten)]
        client: ControlClientArgs,
        #[arg(long)]
        json: bool,
    },
    /// Transactionally reload a running Spike instance
    Reload {
        #[command(flatten)]
        client: ControlClientArgs,
        /// Print the stable reload result as JSON
        #[arg(long)]
        json: bool,
        /// Compile and classify the candidate without changing the runtime
        #[arg(long)]
        preview: bool,
    },
    /// Gracefully shut down the running instance
    Stop(management_cli::QueryArgs),
    /// Fetch live/recent connections from a running spike API
    Connections {
        #[command(flatten)]
        client: ControlClientArgs,
    },
    /// List, watch, or terminate runtime connections
    Connection {
        #[command(subcommand)]
        command: ConnectionCmd,
    },
    /// Terminate an active connection by ID
    Kill {
        id: u64,
        #[command(flatten)]
        client: ControlClientArgs,
        #[arg(long)]
        json: bool,
    },
    /// Query or clear DNS state in a running instance
    Dns {
        #[command(subcommand)]
        command: DnsCmd,
    },
    /// Clear a runtime cache
    Flush {
        #[command(subcommand)]
        command: FlushCmd,
    },
    /// Explain routing decisions made by a running instance
    Rule {
        #[command(subcommand)]
        command: RuleCmd,
    },
    /// Run and inspect explicit bounded throughput tests
    Throughput {
        #[command(subcommand)]
        command: ThroughputCmd,
    },
    /// Run a bounded download or upload test through one policy
    TestPolicyBandwidth(TestPolicyBandwidthArgs),
    /// Measure HTTP latency through one policy
    TestPolicy(TestPolicyArgs),
    /// Measure UDP DNS relay latency through one policy
    TestPolicyUdp(TestPolicyUdpArgs),
    /// Discover the UDP NAT mapping and filtering behavior of one policy
    TestPolicyNatType(TestPolicyNatTypeArgs),
    /// Determine the public IP address used by one policy
    TestPolicyExternalIp(TestPolicyExternalIpArgs),
    /// Run active network diagnostics through the current routing rules
    Test {
        #[command(subcommand)]
        command: NetworkTestCmd,
    },
    /// Run staged configuration, network, DNS, TCP, and UDP diagnostics
    Diagnostics(diagnostics_cli::DiagnosticsArgs),
    /// Measure HTTP latency through every configured leaf policy
    TestAllPolicies(TestAllPoliciesArgs),
    /// Probe every member of one policy group
    TestGroup {
        #[arg(value_name = "GROUP")]
        group: String,
        #[command(flatten)]
        client: ControlClientArgs,
        #[arg(long)]
        json: bool,
    },
    /// Inspect, validate, or switch profiles in the running instance
    Profile {
        #[command(subcommand)]
        command: management_cli::ProfileCmd,
    },
    /// Validate and activate a named profile in the running instance
    SwitchProfile {
        name: String,
        #[command(flatten)]
        client: ControlClientArgs,
        #[arg(long)]
        json: bool,
    },
    /// Force an update of the active managed profile
    ManagedProfile {
        #[command(subcommand)]
        command: management_cli::ManagedProfileCmd,
    },
    /// Run bounded runtime benchmarks
    Benchmark {
        #[command(subcommand)]
        command: management_cli::BenchmarkCmd,
    },
    /// List or toggle active modules
    Module {
        #[command(subcommand)]
        command: management_cli::ModuleCmd,
    },
    /// Inspect or refresh external resources
    #[command(visible_alias = "external-resource")]
    Resource {
        #[command(subcommand)]
        command: management_cli::ResourceCmd,
    },
    /// List or run configured scripts
    Script {
        #[command(subcommand)]
        command: management_cli::ScriptCmd,
    },
    /// Read or follow runtime logs
    Log {
        #[command(subcommand)]
        command: management_cli::LogCmd,
    },
    /// Change the running instance's log level
    SetLogLevel {
        #[arg(value_enum)]
        level: LogLevelArg,
        #[command(flatten)]
        client: ControlClientArgs,
        #[arg(long)]
        json: bool,
    },
    /// Follow live runtime measurements
    Watch {
        #[command(subcommand)]
        command: management_cli::WatchCmd,
    },
    /// Query the active GeoIP and ASN database for an IP address
    Geoip(management_cli::GeoIpArgs),
    /// Probe an HTTP target through the running policy engine
    Http {
        #[command(subcommand)]
        command: management_cli::HttpCmd,
    },
    /// Inspect passive runtime state
    Dump {
        #[command(subcommand)]
        command: management_cli::DumpCmd,
    },
    /// Inspect or toggle runtime features
    Feature {
        #[command(subcommand)]
        command: management_cli::FeatureCmd,
    },
    /// Show the passive network environment
    Summary(management_cli::QueryArgs),
    /// Show active routing, group selections, and feature settings
    Environment(management_cli::QueryArgs),
    /// Change active environment settings (key=value). Every key is checked
    /// first, then the changes are applied in order
    Set(management_cli::SetArgs),
    /// Compare the original profile with the effective profile
    #[command(name = "profile-diff")]
    ProfileDiff(management_cli::QueryArgs),
    /// Read structured script log records
    ScriptLog(management_cli::ScriptLogArgs),
    /// Read structured Logbook records
    Logbook(management_cli::ScriptLogArgs),
    /// Inspect WireGuard and Tailscale protocol runtime state
    ProxyRuntimeStatus(management_cli::ProxyRuntimeStatusArgs),
    /// Inspect or name known gateway devices
    Device {
        #[command(subcommand)]
        command: management_cli::DeviceCmd,
    },
    /// Control HTTP capture sessions and filters
    Capture {
        #[command(subcommand)]
        command: management_cli::CaptureCmd,
    },
    /// Inspect and clear unauthorized control-access bans
    Security {
        #[command(subcommand)]
        command: management_cli::SecurityCmd,
    },
}

#[derive(Args, Debug)]
struct RunArgs {
    #[arg(
        short = 'f',
        long = "file",
        env = "SPIKE_PROFILE",
        hide_env_values = true
    )]
    file: PathBuf,
    /// Listen address (default: Profile address / 127.0.0.1)
    #[arg(long, env = "SPIKE_LISTEN")]
    listen: Option<String>,
    /// Mixed port override (default: Profile mixed-port / 6152)
    #[arg(long, env = "SPIKE_MIXED_PORT")]
    mixed_port: Option<u16>,
    /// HTTP proxy port override (also reads Profile `port` / `http-port`)
    #[arg(long, env = "SPIKE_HTTP_PORT")]
    http_port: Option<u16>,
    /// SOCKS5 port override (also reads Profile `socks-port`)
    #[arg(long, env = "SPIKE_SOCKS_PORT")]
    socks_port: Option<u16>,
    /// Control API port (disabled unless an override or Profile enables it)
    #[arg(long, env = "SPIKE_API_PORT")]
    api_port: Option<u16>,
    /// Control API listen address override
    #[arg(long, env = "SPIKE_API_LISTEN")]
    api_listen: Option<String>,
    /// Ephemeral control API credential supplied by a supervising process
    #[arg(long, env = "SPIKE_API_TOKEN", hide = true, hide_env_values = true)]
    api_token: Option<SecretString>,
    /// Enable or disable extra LAN/Wi-Fi listeners
    #[arg(
        long,
        value_name = "BOOL",
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        env = "SPIKE_WIFI_ACCESS"
    )]
    wifi_access: Option<bool>,
    /// LAN/Wi-Fi HTTP proxy port override
    #[arg(long, env = "SPIKE_WIFI_HTTP_PORT")]
    wifi_http_port: Option<u16>,
    /// LAN/Wi-Fi SOCKS5 proxy port override
    #[arg(long, env = "SPIKE_WIFI_SOCKS_PORT")]
    wifi_socks_port: Option<u16>,
    /// MTProto inbound port override (unused when the profile has no `[MTProto]` section)
    #[arg(long, env = "SPIKE_MTPROTO_PORT")]
    mtproto_port: Option<u16>,
    /// Enable the control API on a Unix socket (default: runtime/control.sock)
    #[arg(
        long,
        value_name = "PATH",
        num_args = 0..=1,
        env = "SPIKE_API_SOCKET",
        hide_env_values = true
    )]
    api_socket: Option<Option<PathBuf>>,
    /// Unix control socket permissions in octal (default: 0600)
    #[arg(
        long,
        value_name = "MODE",
        requires = "api_socket",
        value_parser = parse_socket_mode,
        env = "SPIKE_API_SOCKET_MODE"
    )]
    api_socket_mode: Option<u32>,
    /// Write owner-only socket.client.json with startup credentials for a local supervisor
    #[arg(long, requires = "api_socket")]
    api_client_config: bool,
    /// Opaque supervisor generation recorded in the private local client configuration
    #[arg(long, requires = "api_client_config")]
    api_client_generation: Option<String>,
    /// Disable automatic hot-reload of the profile on file changes
    #[arg(long, env = "SPIKE_NO_PROFILE_WATCH")]
    no_profile_watch: bool,
    /// Ignore `[General] skip-proxy` and evaluate matching traffic through rules
    #[arg(long)]
    disable_skip_proxy: bool,
    /// Runtime log encoding
    #[arg(
        long,
        value_enum,
        default_value_t = LogFormatArg::Text,
        env = "SPIKE_LOG_FORMAT"
    )]
    log_format: LogFormatArg,
    /// Runtime log-level override
    #[arg(
        long = "log-level",
        visible_alias = "loglevel",
        value_enum,
        value_name = "LEVEL"
    )]
    log_level: Option<LogLevelArg>,
    /// Shared HTTP Basic / SOCKS5 credentials (`USERNAME:PASSWORD`)
    #[arg(
        long,
        value_name = "USERNAME:PASSWORD",
        env = "SPIKE_PROXY_AUTH",
        hide_env_values = true
    )]
    proxy_auth: Option<ProxyAuth>,
    /// Create a TUN device (Linux or macOS)
    #[arg(long, env = "SPIKE_TUN")]
    tun: bool,
    /// Removed path bridge option; embedded hosts must attach a connected fd
    #[arg(
        long,
        value_name = "PATH",
        value_parser = reject_packet_tunnel_socket,
        requires = "tun",
        conflicts_with = "tun_auto_route",
        env = "SPIKE_PACKET_TUNNEL_SOCKET",
        hide_env_values = true
    )]
    packet_tunnel_socket: Option<PathBuf>,
    /// TUN interface name (Linux default: spike0; macOS: spike0 auto-allocates utunN)
    #[arg(long, value_name = "NAME", requires = "tun", env = "SPIKE_TUN_NAME")]
    tun_name: Option<String>,
    /// TUN MTU (default: 1500)
    #[arg(long, value_name = "BYTES", requires = "tun", env = "SPIKE_TUN_MTU")]
    tun_mtu: Option<u32>,
    /// TUN IPv4 interface address (default: 198.18.0.1/15)
    #[arg(
        long,
        value_name = "CIDR",
        requires = "tun",
        env = "SPIKE_TUN_ADDRESS",
        hide_env_values = true
    )]
    tun_address: Option<TunIpv4Address>,
    /// TUN IPv6 interface address (overrides ipv6-vif; default: fd00:6152::1/64)
    #[arg(
        long,
        value_name = "CIDR",
        requires = "tun",
        env = "SPIKE_TUN_IPV6_ADDRESS",
        hide_env_values = true
    )]
    tun_ipv6_address: Option<TunIpv6Address>,
    /// Transactionally install the platform TUN route plan
    #[arg(long, requires = "tun", env = "SPIKE_TUN_AUTO_ROUTE")]
    tun_auto_route: bool,
    /// Dedicated route table used by --tun-auto-route (Linux only)
    #[arg(
        long,
        value_name = "TABLE",
        requires = "tun_auto_route",
        env = "SPIKE_TUN_ROUTE_TABLE"
    )]
    tun_route_table: Option<u32>,
    /// First policy-rule priority used by --tun-auto-route (Linux only)
    #[arg(
        long,
        value_name = "PRIORITY",
        requires = "tun_auto_route",
        env = "SPIKE_TUN_ROUTE_PRIORITY"
    )]
    tun_route_priority: Option<u32>,
    /// Bind an IPv4 transparent TCP/UDP listener on this port
    #[arg(
        long,
        value_name = "PORT",
        conflicts_with = "tun",
        env = "SPIKE_TPROXY_PORT"
    )]
    tproxy_port: Option<u16>,
    /// Redirect standard TCP/UDP DNS to this wildcard hijack-dns listener
    #[arg(
        long,
        value_name = "PORT",
        requires = "tproxy_port",
        env = "SPIKE_TPROXY_DNS_REDIRECT_PORT"
    )]
    tproxy_dns_redirect_port: Option<u16>,
    /// Leave nftables external (default) or manage the generated plan
    #[arg(long, value_enum, requires = "tproxy_port", env = "SPIKE_TPROXY_MODE")]
    tproxy_mode: Option<TproxyModeArg>,
    /// Packet mark used by TPROXY policy routing (decimal or 0x...)
    #[arg(
        long,
        value_parser = parse_u32_auto,
        requires = "tproxy_port",
        env = "SPIKE_TPROXY_MARK"
    )]
    tproxy_mark: Option<u32>,
    /// Dedicated local-route table used by TPROXY
    #[arg(long, requires = "tproxy_port", env = "SPIKE_TPROXY_ROUTE_TABLE")]
    tproxy_route_table: Option<u32>,
    /// Policy-rule priority used by TPROXY
    #[arg(long, requires = "tproxy_port", env = "SPIKE_TPROXY_RULE_PRIORITY")]
    tproxy_rule_priority: Option<u32>,
    #[command(flatten)]
    gateway: RunGatewayArgs,
    #[command(flatten)]
    limits: RunRuntimeLimitArgs,
    /// Select group member at start: `--select PROXY=HK` (repeatable)
    #[arg(
        long = "select",
        value_name = "GROUP=MEMBER",
        value_delimiter = ';',
        env = "SPIKE_SELECT"
    )]
    selects: Vec<String>,
}

#[derive(Args, Clone, Debug, Default)]
struct RunGatewayArgs {
    /// Allow forwarded IP clients arriving on this interface (repeatable)
    #[arg(
        long = "gateway-interface",
        value_name = "IFACE",
        value_delimiter = ',',
        env = "SPIKE_GATEWAY_INTERFACE"
    )]
    interfaces: Vec<String>,
    /// Restrict forwarded clients to this IP CIDR (repeatable; requires an interface)
    #[arg(
        long = "gateway-client-cidr",
        value_name = "CIDR",
        value_delimiter = ',',
        env = "SPIKE_GATEWAY_CLIENT_CIDR"
    )]
    client_cidrs: Vec<String>,
}

impl RunGatewayArgs {
    fn into_config(self) -> GatewayConfig {
        GatewayConfig {
            interfaces: self.interfaces,
            client_cidrs: self.client_cidrs,
        }
    }
}

#[derive(Args, Clone, Debug)]
struct ControlClientArgs {
    /// Read endpoint, credentials and runtime identity from a private local client file
    #[arg(long, value_name = "PATH", conflicts_with_all = ["url", "socket", "bearer", "basic"])]
    client_config: Option<PathBuf>,
    /// Use the private connection published by Spike for Mac
    #[cfg(target_os = "macos")]
    #[arg(long, value_name = "PATH", conflicts_with_all = ["client_config", "url", "socket", "bearer", "basic"])]
    app_connection: Option<PathBuf>,
    /// Require this supervisor startup generation in the private client file
    #[arg(long, requires = "client_config")]
    client_generation: Option<String>,
    /// Control API base URL
    #[arg(
        long,
        visible_alias = "api-url",
        value_name = "URL",
        conflicts_with = "socket"
    )]
    url: Option<String>,
    /// Use a Unix control socket (default: runtime/control.sock)
    #[arg(long, value_name = "PATH", num_args = 0..=1)]
    socket: Option<Option<PathBuf>>,
    /// Authenticate with an HTTP Bearer token
    #[arg(long, value_name = "TOKEN", conflicts_with = "basic")]
    bearer: Option<SecretValue>,
    /// Authenticate with HTTP Basic (`USERNAME:PASSWORD`)
    #[arg(long, value_name = "USERNAME:PASSWORD", conflicts_with = "bearer")]
    basic: Option<BasicCredentials>,
    /// Request timeout in whole seconds
    #[arg(long, value_name = "SECONDS")]
    timeout: Option<u64>,
}

impl ControlClientArgs {
    fn into_client(self, runtime_dir: &Path) -> Result<ControlApiClient, ControlClientError> {
        let defaults = CLIENT_DEFAULTS.lock().unwrap().clone();
        #[cfg(target_os = "macos")]
        let app_connection_requested = self.app_connection.is_some();
        #[cfg(not(target_os = "macos"))]
        let app_connection_requested = false;
        if defaults.remote.is_some()
            && (self.client_config.is_some()
                || self.url.is_some()
                || self.socket.is_some()
                || app_connection_requested)
        {
            return Err(ControlClientError::Configuration(
                "--remote cannot be combined with a local connection option".into(),
            ));
        }
        if defaults.password_stdin
            && (self.client_config.is_some()
                || self.bearer.is_some()
                || self.basic.is_some()
                || app_connection_requested)
        {
            return Err(ControlClientError::Configuration(
                "--password-stdin cannot be combined with another credential source".into(),
            ));
        }
        let timeout = Duration::from_secs(self.timeout.unwrap_or(5));
        if let Some(path) = self.client_config {
            #[cfg(unix)]
            return ControlApiClient::from_local_config(
                &path,
                self.client_generation.as_deref(),
                timeout,
            );
            #[cfg(not(unix))]
            return Err(ControlClientError::Configuration(format!(
                "local control client configuration is not supported on this platform: {}",
                path.display()
            )));
        }
        #[cfg(target_os = "macos")]
        {
            let app_connection = self.app_connection.or_else(|| {
                let executable = std::env::current_exe().ok()?;
                let bundled_cli = executable
                    .file_name()
                    .is_some_and(|name| name == "spike-cli");
                if !bundled_cli
                    || self.url.is_some()
                    || defaults.remote.is_some()
                    || self.socket.is_some()
                    || self.bearer.is_some()
                    || self.basic.is_some()
                    || defaults.password_stdin
                {
                    return None;
                }
                std::env::var_os("HOME").map(|home| {
                    PathBuf::from(home)
                        .join("Library/Application Support/Spike/Dashboard/connection.json")
                })
            });
            if let Some(path) = app_connection {
                return ControlApiClient::from_mac_app_connection(&path, timeout);
            }
        }
        let remote = defaults
            .remote
            .as_ref()
            .map(|host| {
                let url = url::Url::parse(&format!("http://{host}")).map_err(|error| {
                    ControlClientError::Configuration(format!("invalid remote endpoint: {error}"))
                })?;
                if url.host_str().is_none()
                    || url.port().is_none()
                    || !url.username().is_empty()
                    || url.password().is_some()
                    || url.path() != "/"
                    || url.query().is_some()
                    || url.fragment().is_some()
                {
                    return Err(ControlClientError::Configuration(
                        "remote endpoint must be HOST:PORT (IPv6 uses [address]:port)".into(),
                    ));
                }
                Ok(url.to_string().trim_end_matches('/').to_owned())
            })
            .transpose()?;
        let stdin_password = if defaults.password_stdin {
            use std::io::BufRead;
            let mut password = String::new();
            std::io::stdin()
                .lock()
                .read_line(&mut password)
                .map_err(|error| {
                    ControlClientError::Configuration(format!("failed to read password: {error}"))
                })?;
            let password = password.trim_end_matches(['\r', '\n']);
            if password.is_empty() {
                return Err(ControlClientError::Configuration(
                    "standard input did not contain a password".into(),
                ));
            }
            Some(password.to_owned())
        } else if remote.is_some() && self.bearer.is_none() && self.basic.is_none() {
            match std::env::var("SPIKE_CLI_PASSWORD") {
                Ok(password) if !password.is_empty() => Some(password),
                // A Windows process with a console prompts there even when
                // its input is redirected, so a scripted run would wait.
                _ if !std::io::stdin().is_terminal() => {
                    return Err(ControlClientError::Configuration(
                        "standard input is not a terminal; use --password-stdin or SPIKE_CLI_PASSWORD in non-interactive sessions".into(),
                    ));
                }
                _ => {
                    let password = rpassword::prompt_password("Remote control password: ")
                        .map_err(|error| {
                            ControlClientError::Configuration(format!(
                                "failed to read remote password from terminal: {error}; use --password-stdin or SPIKE_CLI_PASSWORD in non-interactive sessions"
                            ))
                        })?;
                    if password.is_empty() {
                        return Err(ControlClientError::Configuration(
                            "remote control password must not be empty".into(),
                        ));
                    }
                    Some(password)
                }
            }
        } else {
            None
        };
        let auth = match (self.bearer, self.basic, stdin_password) {
            (Some(token), None, None) => Some(ControlAuth::bearer(token.0)),
            (None, Some(credentials), None) => Some(ControlAuth::basic(
                credentials.username,
                credentials.password,
            )),
            (None, None, Some(password)) => Some(ControlAuth::bearer(password)),
            (None, None, None) => None,
            _ => {
                return Err(ControlClientError::Configuration(
                    "multiple control API authentication sources are not allowed".into(),
                ));
            }
        };
        match resolve_control_socket_path(self.socket, runtime_dir).map_err(|detail| {
            ControlClientError::Configuration(format!("invalid control API socket: {detail}"))
        })? {
            #[cfg(unix)]
            Some(path) => ControlApiClient::new_unix_socket(&path, auth, timeout),
            #[cfg(not(unix))]
            Some(_) => Err(ControlClientError::Configuration(
                "Unix control API sockets are not supported on this platform".into(),
            )),
            None => ControlApiClient::new(
                remote
                    .as_deref()
                    .or(self.url.as_deref())
                    .unwrap_or(DEFAULT_CONTROL_URL),
                auth,
                timeout,
            ),
        }
    }
}

#[derive(Clone)]
struct SecretValue(String);

impl FromStr for SecretValue {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.is_empty() {
            Err("value must not be empty".into())
        } else {
            Ok(Self(value.to_string()))
        }
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

#[derive(Clone)]
struct BasicCredentials {
    username: String,
    password: String,
}

impl FromStr for BasicCredentials {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (username, password) = value
            .split_once(':')
            .ok_or_else(|| "expected USERNAME:PASSWORD".to_string())?;
        if username.is_empty() {
            return Err("Basic username must not be empty".into());
        }
        if password.is_empty() {
            return Err("Basic password must not be empty".into());
        }
        Ok(Self {
            username: username.to_string(),
            password: password.to_string(),
        })
    }
}

impl fmt::Debug for BasicCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BasicCredentials")
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

#[derive(Args, Clone, Copy, Debug)]
struct RuntimeLimitArgs {
    /// Maximum concurrent data connections
    #[arg(long, value_name = "COUNT", default_value_t = DEFAULT_MAX_CONNECTIONS)]
    max_connections: usize,
    /// Maximum concurrent control API connections
    #[arg(
        long,
        value_name = "COUNT",
        default_value_t = DEFAULT_MAX_CONTROL_CONNECTIONS
    )]
    max_control_connections: usize,
    /// Close a TCP data connection after this many idle seconds
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = DEFAULT_TCP_IDLE_TIMEOUT.as_secs()
    )]
    tcp_idle_timeout: u64,
    /// Close an idle SOCKS5 or TUN UDP outbound session after this many seconds
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = DEFAULT_UDP_SESSION_IDLE_TIMEOUT.as_secs()
    )]
    udp_session_idle_timeout: u64,
    /// Wait this many seconds for active data connections during shutdown
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = DEFAULT_SHUTDOWN_DEADLINE.as_secs()
    )]
    shutdown_deadline: u64,
}

#[derive(Args, Clone, Copy, Debug, Default)]
struct RunRuntimeLimitArgs {
    /// Maximum concurrent data connections (default: 4096)
    #[arg(long, value_name = "COUNT", env = "SPIKE_MAX_CONNECTIONS")]
    max_connections: Option<usize>,
    /// Maximum concurrent control API connections (default: 64)
    #[arg(long, value_name = "COUNT", env = "SPIKE_MAX_CONTROL_CONNECTIONS")]
    max_control_connections: Option<usize>,
    /// Close a TCP data connection after this many idle seconds (default: 300)
    #[arg(long, value_name = "SECONDS", env = "SPIKE_TCP_IDLE_TIMEOUT")]
    tcp_idle_timeout: Option<u64>,
    /// Close an idle SOCKS5 or TUN UDP outbound session after this many seconds (default: 120)
    #[arg(long, value_name = "SECONDS", env = "SPIKE_UDP_SESSION_IDLE_TIMEOUT")]
    udp_session_idle_timeout: Option<u64>,
    /// Wait this many seconds for active data connections during shutdown (default: 10)
    #[arg(long, value_name = "SECONDS", env = "SPIKE_SHUTDOWN_DEADLINE")]
    shutdown_deadline: Option<u64>,
}

impl RuntimeLimitArgs {
    fn into_limits(self) -> Result<RuntimeLimits> {
        let limits = RuntimeLimits {
            max_connections: self.max_connections,
            max_control_connections: self.max_control_connections,
            tcp_idle_timeout: Duration::from_secs(self.tcp_idle_timeout),
            udp_session_idle_timeout: Duration::from_secs(self.udp_session_idle_timeout),
            shutdown_deadline: Duration::from_secs(self.shutdown_deadline),
        };
        limits.validate()?;
        Ok(limits)
    }
}

impl RunRuntimeLimitArgs {
    fn into_limits(self) -> Result<RuntimeLimits> {
        RuntimeLimitArgs {
            max_connections: self.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS),
            max_control_connections: self
                .max_control_connections
                .unwrap_or(DEFAULT_MAX_CONTROL_CONNECTIONS),
            tcp_idle_timeout: self
                .tcp_idle_timeout
                .unwrap_or(DEFAULT_TCP_IDLE_TIMEOUT.as_secs()),
            udp_session_idle_timeout: self
                .udp_session_idle_timeout
                .unwrap_or(DEFAULT_UDP_SESSION_IDLE_TIMEOUT.as_secs()),
            shutdown_deadline: self
                .shutdown_deadline
                .unwrap_or(DEFAULT_SHUTDOWN_DEADLINE.as_secs()),
        }
        .into_limits()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum CompatPartialPolicy {
    Ignore,
    Warn,
    Error,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum LogFormatArg {
    #[default]
    Text,
    Json,
}

impl From<LogFormatArg> for LogFormat {
    fn from(value: LogFormatArg) -> Self {
        match value {
            LogFormatArg::Text => Self::Text,
            LogFormatArg::Json => Self::Json,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum LogLevelArg {
    Verbose,
    Info,
    Notify,
    Warning,
}

impl From<LogLevelArg> for LogLevel {
    fn from(value: LogLevelArg) -> Self {
        match value {
            LogLevelArg::Verbose => Self::Verbose,
            LogLevelArg::Info => Self::Info,
            LogLevelArg::Notify => Self::Notify,
            LogLevelArg::Warning => Self::Warning,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum TproxyModeArg {
    #[default]
    Manual,
    Managed,
}

impl From<TproxyModeArg> for TproxyMode {
    fn from(value: TproxyModeArg) -> Self {
        match value {
            TproxyModeArg::Manual => Self::Manual,
            TproxyModeArg::Managed => Self::Managed,
        }
    }
}

fn reject_packet_tunnel_socket(_: &str) -> std::result::Result<PathBuf, String> {
    Err(
        "--packet-tunnel-socket has been removed; attach a connected packet descriptor instead"
            .into(),
    )
}

fn parse_u32_auto(value: &str) -> std::result::Result<u32, String> {
    let value = value.trim();
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).map_err(|_| format!("invalid 32-bit value `{value}`"))
    } else {
        value
            .parse::<u32>()
            .map_err(|_| format!("invalid 32-bit value `{value}`"))
    }
}

fn parse_socket_mode(value: &str) -> std::result::Result<u32, String> {
    let value = value.trim().strip_prefix("0o").unwrap_or(value.trim());
    let mode = u32::from_str_radix(value, 8)
        .map_err(|_| "socket mode must be an octal value such as 0600 or 0660".to_string())?;
    if mode & !0o777 != 0 || mode & 0o600 != 0o600 {
        return Err("socket mode must grant owner read/write and stay within 0777".into());
    }
    Ok(mode)
}

fn resolve_control_socket_path(
    requested: Option<Option<PathBuf>>,
    runtime_dir: &Path,
) -> std::result::Result<Option<PathBuf>, String> {
    match requested {
        None => Ok(None),
        Some(None) => Ok(Some(runtime_dir.join(DEFAULT_CONTROL_SOCKET_NAME))),
        Some(Some(path)) if path.is_absolute() => Ok(Some(path)),
        Some(Some(path)) => Err(format!("path must be absolute: {}", path.display())),
    }
}

#[derive(Clone, Copy, Debug)]
enum CompatDiagnosticSeverity {
    Warning,
    Error,
}

#[derive(Default)]
struct CompatDiagnosticCounts {
    warning_count: usize,
    error_count: usize,
}

#[derive(Subcommand, Debug)]
enum GroupCmd {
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
struct ThroughputStartArgs {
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
enum BandwidthDirectionArg {
    Download,
    Upload,
}

#[derive(Args, Debug)]
struct TestPolicyBandwidthArgs {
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
struct TestPolicyArgs {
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
struct TestPolicyUdpArgs {
    #[arg(value_name = "POLICY")]
    policy: String,
    #[command(flatten)]
    client: ControlClientArgs,
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct TestPolicyNatTypeArgs {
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
struct TestPolicyExternalIpArgs {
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
enum NetworkTestCmd {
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
struct NetworkProbeArgs {
    #[command(flatten)]
    client: ControlClientArgs,
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct NetworkExternalIpArgs {
    /// Override the default IP echo endpoint
    #[arg(long, value_name = "URL")]
    target: Option<String>,
    #[command(flatten)]
    client: ControlClientArgs,
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct NetworkNatTypeArgs {
    /// STUN server (default: stun.cloudflare.com:3478)
    #[arg(long, value_name = "HOST:PORT")]
    server: Option<String>,
    #[command(flatten)]
    client: ControlClientArgs,
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct TestAllPoliciesArgs {
    /// Override the configured proxy-test URL
    #[arg(long, value_name = "URL")]
    target: Option<String>,
    #[command(flatten)]
    client: ControlClientArgs,
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand, Debug)]
enum ThroughputCmd {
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
enum PolicyCmd {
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
enum PolicyAvoidArg {
    List,
    Add,
    Remove,
    Clear,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum OutboundModeArg {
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
enum OutboundCmd {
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
enum GlobalPolicyCmd {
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
enum ConnectionCmd {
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
enum DnsRecordType {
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
enum DnsCmd {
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
struct DnsResolveArgs {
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
enum FlushCmd {
    /// Clear DNS cache and fake-IP mappings
    Dns {
        #[command(flatten)]
        client: ControlClientArgs,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum RuleCmd {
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
struct RuleMatchArgs {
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

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    run_cli(Cli::parse(), true)
}

fn run_cli(cli: Cli, allow_interactive: bool) -> Result<ExitCode> {
    RAW_OUTPUT.store(cli.raw, Ordering::Relaxed);
    *CLIENT_DEFAULTS.lock().unwrap() = ClientDefaults {
        remote: cli.remote.clone(),
        password_stdin: cli.password_stdin,
    };
    let directory_args = cli.directories.clone();
    let directories = cli.directories.resolve()?;
    let command = match (cli.check, cli.command) {
        (Some(file), None) => Commands::Check {
            file,
            no_includes: false,
            require_final: false,
            strict: false,
            strict_general: false,
            strict_general_values: false,
            no_general_check: false,
            no_proxy_schema: false,
            strict_proxy_types: false,
            soft_proxy_schema: false,
            dump: false,
            compat: false,
            compat_strict: false,
            compat_partial: CompatPartialPolicy::Ignore,
        },
        (None, Some(command)) => command,
        (Some(_), Some(_)) => anyhow::bail!("--check cannot be combined with a command"),
        (None, None) if allow_interactive && std::io::stdin().is_terminal() => {
            return run_interactive(directory_args, |cli| run_cli(cli, false));
        }
        (None, None) => {
            Cli::command().print_help()?;
            println!();
            return Ok(ExitCode::from(2));
        }
    };
    match command {
        Commands::ApiInfo => {
            println!(
                "{}",
                serde_json::to_string_pretty(&spike_control_types::ControlApiInfo::current())?
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Parse {
            file,
            no_includes,
            keep_comments,
        } => {
            directories.validate_for_profile(&file)?;
            let opts = ParseOptions {
                expand_includes: !no_includes,
                keep_comments,
                ..Default::default()
            };
            let profile = load_profile_sync(&file, &opts, &directories)?;
            println!("{}", serde_json::to_string_pretty(&profile)?);
            Ok(ExitCode::SUCCESS)
        }
        Commands::Check {
            file,
            no_includes,
            require_final,
            strict,
            strict_general,
            strict_general_values,
            no_general_check,
            no_proxy_schema,
            strict_proxy_types,
            soft_proxy_schema,
            dump,
            compat,
            compat_strict,
            compat_partial,
        } => {
            directories.validate_for_profile(&file)?;
            let opts = ParseOptions {
                expand_includes: !no_includes,
                current_platform_only: true,
                ..Default::default()
            };
            let profile = match load_profile_sync(&file, &opts, &directories) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("{}: parse error: {e}", file.display());
                    return Ok(ExitCode::from(1));
                }
            };

            let vopts = ValidateOptions {
                strict_unknown_sections: strict,
                require_final,
                check_general_keys: !no_general_check,
                strict_general_keys: strict_general,
                strict_general_values,
                check_proxy_schema: !no_proxy_schema,
                strict_proxy_types,
                strict_proxy_schema: !soft_proxy_schema,
                ..Default::default()
            };
            let report = validate(&profile, &vopts);

            for d in &report.diagnostics {
                let loc = match (d.file.as_ref(), d.line) {
                    (Some(f), Some(l)) => format!("{}:{l}: ", f.display()),
                    (None, Some(l)) => format!("{l}: "),
                    (Some(f), None) => format!("{}: ", f.display()),
                    (None, None) => String::new(),
                };
                let tag = match d.severity {
                    Severity::Error => "error",
                    Severity::Warning => "warning",
                    Severity::Info => "info",
                };
                eprintln!("{loc}{tag}: {}", d.message);
            }

            let compat_report =
                (compat || compat_strict || compat_partial != CompatPartialPolicy::Ignore)
                    .then(|| spike_core::runtime::compat_report(&profile, &file));
            let compat_counts = compat_report
                .as_ref()
                .map(|report| emit_compat_diagnostics(report, compat_strict, compat_partial))
                .unwrap_or_default();

            if compat && let Some(report) = &compat_report {
                println!("{}", serde_json::to_string_pretty(report)?);
            }

            let error_count = report.error_count + compat_counts.error_count;
            let warning_count = report.warning_count + compat_counts.warning_count;

            if error_count == 0 {
                eprintln!("{}: OK ({} warning(s))", file.display(), warning_count);
                if dump {
                    println!("{}", serde_json::to_string_pretty(&profile)?);
                }
                Ok(ExitCode::SUCCESS)
            } else {
                eprintln!(
                    "{}: FAILED ({} error(s), {} warning(s))",
                    file.display(),
                    error_count,
                    warning_count
                );
                if dump {
                    println!("{}", serde_json::to_string_pretty(&profile)?);
                }
                Ok(ExitCode::from(1))
            }
        }
        Commands::CapturePlan { file, json } => {
            directories.validate_for_profile(&file)?;
            let profile = match load_profile_sync(
                &file,
                &ParseOptions {
                    expand_includes: true,
                    current_platform_only: true,
                    ..Default::default()
                },
                &directories,
            ) {
                Ok(profile) => profile,
                Err(error) => {
                    eprintln!("{}: parse error: {error}", file.display());
                    return Ok(ExitCode::from(1));
                }
            };
            let report = CapturePlanReport::compile(&profile);
            if raw_requested(json) {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_capture_plan_report(&report);
            }
            Ok(if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Commands::CaptureRecover { file, json } => {
            let report = spike_core::runtime::recover_linux_capture(&file, &directories.state_dir)?;
            if raw_requested(json) {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_capture_recovery_report(&report);
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::TproxyPlan {
            file,
            port,
            dns_redirect_port,
            mark,
            route_table,
            rule_priority,
            uid,
            gateway,
            json,
        } => {
            directories.validate_for_profile(&file)?;
            let profile = match load_profile_sync(
                &file,
                &ParseOptions {
                    expand_includes: true,
                    current_platform_only: true,
                    ..Default::default()
                },
                &directories,
            ) {
                Ok(profile) => profile,
                Err(error) => {
                    eprintln!("{}: parse error: {error}", file.display());
                    return Ok(ExitCode::from(1));
                }
            };
            let gateway = GatewayPlan::compile(&profile, &gateway.into_config())?;
            let report = TproxyPlanReport::compile(
                &profile,
                &file,
                TproxyConfig {
                    port,
                    dns_redirect_port,
                    mark,
                    route_table,
                    rule_priority,
                    mode: TproxyMode::Managed,
                },
                &gateway,
                uid.unwrap_or_else(current_effective_uid),
            );
            if raw_requested(json) {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_tproxy_plan_report(&report);
            }
            Ok(if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Commands::Doctor {
            file,
            listen,
            mixed_port,
            http_port,
            socks_port,
            api_port,
            proxy_auth,
            gateway,
            allow_listener_owner_pid,
            json,
        } => {
            let runtime = serving_runtime()?;
            let report = runtime.block_on(doctor(DoctorOptions {
                profile: file,
                directories,
                listen,
                mixed_port,
                http_port,
                socks_port,
                api_port,
                proxy_auth,
                gateway,
                allow_listener_owner_pid,
            }));
            if raw_requested(json) {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_doctor_report(&report);
            }
            Ok(if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Commands::Effective {
            file,
            listen,
            mixed_port,
            http_port,
            socks_port,
            api_port,
            proxy_auth,
            limits,
            selects,
        } => {
            directories.validate_for_profile(&file)?;
            let profile = load_profile_sync(
                &file,
                &ParseOptions {
                    expand_includes: true,
                    current_platform_only: true,
                    ..Default::default()
                },
                &directories,
            )?;
            let config = effective_config(
                &profile,
                &file,
                &EffectiveConfigOptions {
                    listen,
                    mixed_port,
                    disable_default_mixed_listener: false,
                    http_port,
                    socks_port,
                    api_port,
                    api_listen: None,
                    api_token: None,
                    disable_control_listener: false,
                    disable_control_web_dashboard: false,
                    disable_control_tls: false,
                    wifi_access: None,
                    wifi_http_port: None,
                    wifi_socks_port: None,
                    mtproto_port: None,
                    proxy_auth,
                    limits: limits.into_limits()?,
                    selects: parse_selects(selects)?,
                    directories: directories.clone(),
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&config)?);
            Ok(ExitCode::SUCCESS)
        }
        Commands::Run(args) => {
            let RunArgs {
                file,
                listen,
                mixed_port,
                http_port,
                socks_port,
                api_port,
                api_listen,
                api_token,
                wifi_access,
                wifi_http_port,
                wifi_socks_port,
                mtproto_port,
                api_socket,
                api_socket_mode,
                api_client_config,
                api_client_generation,
                no_profile_watch,
                disable_skip_proxy,
                log_format,
                log_level,
                proxy_auth,
                tun,
                packet_tunnel_socket,
                tun_name,
                tun_mtu,
                tun_address,
                tun_ipv6_address,
                tun_auto_route,
                tun_route_table,
                tun_route_priority,
                tproxy_port,
                tproxy_dns_redirect_port,
                tproxy_mode,
                tproxy_mark,
                tproxy_route_table,
                tproxy_rule_priority,
                gateway,
                limits,
                selects,
            } = *args;
            // Tracing is initialised inside runtime after reading [General] loglevel.
            let parsed_selects = parse_selects(selects)?;
            let tun = if tun {
                let mut config = TunDeviceConfig::default();
                if let Some(name) = tun_name {
                    config.name = name;
                }
                if let Some(mtu) = tun_mtu {
                    config.mtu = mtu;
                }
                if let Some(address) = tun_address {
                    config.ipv4_address = address;
                }
                if let Some(address) = tun_ipv6_address {
                    config.ipv6_address = Some(address);
                }
                config.validate().map_err(anyhow::Error::msg)?;
                Some(config)
            } else {
                None
            };
            let routes = tun_auto_route
                .then(|| LinuxRouteConfig {
                    table: tun_route_table.unwrap_or(DEFAULT_LINUX_ROUTE_TABLE),
                    priority: tun_route_priority.unwrap_or(DEFAULT_LINUX_ROUTE_PRIORITY),
                })
                .map(|config| {
                    config.validate()?;
                    Ok::<_, anyhow::Error>(config)
                })
                .transpose()?;
            let tproxy = tproxy_port
                .map(|port| TproxyConfig {
                    port,
                    dns_redirect_port: tproxy_dns_redirect_port,
                    mark: tproxy_mark.unwrap_or(DEFAULT_TPROXY_MARK),
                    route_table: tproxy_route_table.unwrap_or(DEFAULT_TPROXY_ROUTE_TABLE),
                    rule_priority: tproxy_rule_priority.unwrap_or(DEFAULT_TPROXY_RULE_PRIORITY),
                    mode: tproxy_mode.unwrap_or_default().into(),
                })
                .map(|config| {
                    config.validate()?;
                    Ok::<_, anyhow::Error>(config)
                })
                .transpose()?;
            let api_socket = resolve_control_socket_path(api_socket, &directories.runtime_dir)
                .map_err(anyhow::Error::msg)?
                .map(|path| {
                    let config = ControlSocketConfig::new(
                        path,
                        api_socket_mode.unwrap_or(DEFAULT_CONTROL_SOCKET_MODE),
                    )?;
                    if api_client_config {
                        config.with_client_config(api_client_generation.unwrap_or_default())
                    } else {
                        Ok(config)
                    }
                })
                .transpose()?;

            let rt = serving_runtime()?;
            rt.block_on(runtime_run(
                RunOptions {
                    profile: file,
                    listen,
                    mixed_port,
                    disable_default_mixed_listener: false,
                    http_port,
                    socks_port,
                    api_port,
                    api_listen,
                    api_token: api_token.map(SecretString::into_inner),
                    disable_control_listener: false,
                    disable_control_web_dashboard: false,
                    disable_control_tls: false,
                    wifi_access,
                    wifi_http_port,
                    wifi_socks_port,
                    mtproto_port,
                    api_socket,
                    profile_watch: !no_profile_watch,
                    disable_skip_proxy,
                    log_level: log_level.map(Into::into),
                    log_format: log_format.into(),
                    log_directory: None,
                    directories,
                    bundled_geodata: Default::default(),
                    proxy_auth,
                    tun,
                    packet_tunnel_socket,
                    routes,
                    tproxy,
                    gateway: gateway.into_config(),
                    limits: limits.into_limits()?,
                    selects: parsed_selects,
                },
                Some(embedded::ui::assets()),
            ))?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Status { client, json } => {
            match client
                .into_client(&directories.runtime_dir)
                .and_then(|client| client.status())
            {
                Ok(status) => {
                    if raw_requested(json) {
                        println!("{}", serde_json::to_string_pretty(&status)?);
                    } else {
                        print_control_status(&status);
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(error) => Ok(report_control_error(error)),
            }
        }
        Commands::Version { client, json } => {
            management_cli::run_version(client, json, &directories.runtime_dir)
        }
        Commands::Stop(query) => management_cli::run_stop(query, &directories.runtime_dir),
        Commands::Reload {
            client,
            json,
            preview,
        } => {
            let client = match client.into_client(&directories.runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            if preview {
                match client.preview_reload() {
                    Ok(result) => {
                        if raw_requested(json) {
                            println!("{}", serde_json::to_string_pretty(&result)?);
                        } else {
                            print_control_reload_preview(&result);
                        }
                        Ok(if result.ok {
                            ExitCode::SUCCESS
                        } else {
                            ExitCode::from(CONTROL_EXIT_ERROR)
                        })
                    }
                    Err(error) => Ok(report_control_error(error)),
                }
            } else {
                match client.reload() {
                    Ok(reload) => {
                        if raw_requested(json) {
                            println!("{}", serde_json::to_string_pretty(&reload)?);
                        } else {
                            print_control_reload(&reload);
                        }
                        Ok(ExitCode::SUCCESS)
                    }
                    Err(error) => Ok(report_control_error(error)),
                }
            }
        }
        Commands::Connections { mut client } => {
            if let Some(url) = client.url.as_mut() {
                *url = legacy_endpoint_base_url(url, "connections");
            }
            match client
                .into_client(&directories.runtime_dir)
                .and_then(|client| client.connections())
            {
                Ok(connections) => {
                    println!("{}", serde_json::to_string_pretty(&connections)?);
                    Ok(ExitCode::SUCCESS)
                }
                Err(error) => Ok(report_control_error(error)),
            }
        }
        Commands::Connection { command } => run_connection_command(command, &directories),
        Commands::Kill { id, client, json } => {
            run_connection_command(ConnectionCmd::Kill { id, client, json }, &directories)
        }
        Commands::Group { command } => run_group_command(command, &directories),
        Commands::Policy { command } => run_policy_command(command, &directories),
        Commands::Outbound { command } => run_outbound_command(command, &directories),
        Commands::GlobalPolicy { command } => run_global_policy_command(command, &directories),
        Commands::Dns { command } => run_dns_command(command, &directories),
        Commands::Flush { command } => match command {
            FlushCmd::Dns { client, json } => {
                run_dns_command(DnsCmd::Flush { client, json }, &directories)
            }
        },
        Commands::Rule { command } => run_rule_command(command, &directories),
        Commands::Throughput { command } => run_throughput_command(command, &directories),
        Commands::TestPolicyBandwidth(args) => run_test_policy_bandwidth(args, &directories),
        Commands::TestPolicy(args) => run_test_policy(args, &directories),
        Commands::TestPolicyUdp(args) => run_test_policy_udp(args, &directories),
        Commands::TestPolicyNatType(args) => run_test_policy_nat_type(args, &directories),
        Commands::TestPolicyExternalIp(args) => run_test_policy_external_ip(args, &directories),
        Commands::Test { command } => run_network_test(command, &directories),
        Commands::Diagnostics(args) => diagnostics_cli::run(args, &directories.runtime_dir),
        Commands::TestAllPolicies(args) => run_test_all_policies(args, &directories),
        Commands::TestGroup {
            group,
            client,
            json,
        } => run_group_command(
            GroupCmd::Test {
                group,
                member: None,
                client,
                json,
            },
            &directories,
        ),
        Commands::Profile { command } => {
            management_cli::run_profile(command, &directories.runtime_dir)
        }
        Commands::SwitchProfile { name, client, json } => management_cli::run_profile(
            management_cli::ProfileCmd::Switch {
                name,
                query: management_cli::QueryArgs { client, json },
            },
            &directories.runtime_dir,
        ),
        Commands::ManagedProfile { command } => {
            management_cli::run_managed_profile(command, &directories.runtime_dir)
        }
        Commands::Benchmark { command } => {
            management_cli::run_benchmark(command, &directories.runtime_dir)
        }
        Commands::Module { command } => {
            management_cli::run_module(command, &directories.runtime_dir)
        }
        Commands::Resource { command } => {
            management_cli::run_resource(command, &directories.runtime_dir)
        }
        Commands::Script { command } => {
            management_cli::run_script(command, &directories.runtime_dir)
        }
        Commands::Log { command } => management_cli::run_log(command, &directories.runtime_dir),
        Commands::SetLogLevel {
            level,
            client,
            json,
        } => management_cli::run_set_log_level(
            match level {
                LogLevelArg::Verbose => "verbose",
                LogLevelArg::Info => "info",
                LogLevelArg::Notify => "notify",
                LogLevelArg::Warning => "warning",
            },
            client,
            json,
            &directories.runtime_dir,
        ),
        Commands::Watch { command } => management_cli::run_watch(command, &directories.runtime_dir),
        Commands::Geoip(args) => management_cli::run_geoip(args, &directories.runtime_dir),
        Commands::Http { command } => management_cli::run_http(command, &directories.runtime_dir),
        Commands::Dump { command } => management_cli::run_dump(command, &directories.runtime_dir),
        Commands::Feature { command } => {
            management_cli::run_feature(command, &directories.runtime_dir)
        }
        Commands::Summary(query) => management_cli::run_summary(query, &directories.runtime_dir),
        Commands::Environment(query) => {
            management_cli::run_environment(query, &directories.runtime_dir)
        }
        Commands::Set(args) => management_cli::run_set(args, &directories.runtime_dir),
        Commands::ProfileDiff(query) => {
            management_cli::run_profile_diff(query, &directories.runtime_dir)
        }
        Commands::ScriptLog(args) => management_cli::run_script_log(args, &directories.runtime_dir),
        Commands::Logbook(args) => management_cli::run_logbook(args, &directories.runtime_dir),
        Commands::ProxyRuntimeStatus(args) => {
            management_cli::run_proxy_runtime_status(args, &directories.runtime_dir)
        }
        Commands::Device { command } => {
            management_cli::run_device(command, &directories.runtime_dir)
        }
        Commands::Capture { command } => {
            management_cli::run_capture(command, &directories.runtime_dir)
        }
        Commands::Security { command } => {
            management_cli::run_security(command, &directories.runtime_dir)
        }
    }
}

#[derive(Clone)]
struct SecretString(String);

impl SecretString {
    fn into_inner(self) -> String {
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

fn run_policy_command(command: PolicyCmd, directories: &RuntimeDirectories) -> Result<ExitCode> {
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

fn run_test_policy(args: TestPolicyArgs, directories: &RuntimeDirectories) -> Result<ExitCode> {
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

fn run_test_policy_udp(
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

fn run_test_policy_nat_type(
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

fn print_nat_type_result(response: &serde_json::Value, json: bool) -> Result<ExitCode> {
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

fn run_test_policy_external_ip(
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

fn run_network_test(command: NetworkTestCmd, directories: &RuntimeDirectories) -> Result<ExitCode> {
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

fn print_dns_test_result(response: &serde_json::Value, json: bool, kind: &str) -> Result<ExitCode> {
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

fn print_external_ip_result(response: &serde_json::Value, json: bool) -> Result<ExitCode> {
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

fn run_test_all_policies(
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

fn print_policy_test_result(response: &serde_json::Value, json: bool) -> Result<ExitCode> {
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

fn run_outbound_command(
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

fn run_global_policy_command(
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

fn run_group_command(command: GroupCmd, directories: &RuntimeDirectories) -> Result<ExitCode> {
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

fn run_throughput_command(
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

fn run_test_policy_bandwidth(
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

fn start_throughput(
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

fn throughput_exit_code(task: &ControlThroughputTestTask) -> ExitCode {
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

fn print_throughput_task(task: &ControlThroughputTestTask, json: bool) -> Result<()> {
    if raw_requested(json) {
        println!("{}", serde_json::to_string(task)?);
    } else {
        print_control_throughput_task(task);
    }
    Ok(())
}

fn run_connection_command(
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

fn run_dns_command(command: DnsCmd, directories: &RuntimeDirectories) -> Result<ExitCode> {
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

fn run_dns_resolve(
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

fn route_target(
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

fn apply_route_overrides(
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

fn run_rule_command(command: RuleCmd, directories: &RuntimeDirectories) -> Result<ExitCode> {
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
        RuleCmd::Temp { command } => {
            management_cli::run_temporary_rule(*command, &directories.runtime_dir)
        }
    }
}

fn print_control_route_explanation(explanation: &ControlRouteExplanation) {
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

fn print_doctor_report(report: &DoctorReport) {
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
        println!(
            "[{}] {}: {}",
            check.status.as_str().to_ascii_uppercase(),
            check.id,
            check.summary
        );
        for detail in &check.details {
            println!("  detail: {detail}");
        }
        for remediation in &check.remediation {
            println!("  fix: {remediation}");
        }
    }
}

fn print_capture_plan_report(report: &CapturePlanReport) {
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

fn print_capture_recovery_report(report: &CaptureRecoveryReport) {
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

fn print_tproxy_plan_report(report: &TproxyPlanReport) {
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

fn print_control_connections(connections: &ControlConnections) {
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

fn print_control_connection(connection: &spike_core::runtime::ControlConnection, status: &str) {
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

fn print_control_connection_kill(killed: &ControlConnectionKill) {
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

fn print_control_dns_query(query: &ControlDnsQuery, show_trace: bool) {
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
            println!(
                "{label}: {}",
                if addresses.is_empty() {
                    "-".into()
                } else {
                    addresses.join(", ")
                }
            );
        }
    } else {
        println!(
            "addresses: {}",
            if query.addresses.is_empty() {
                "-".into()
            } else {
                query.addresses.join(", ")
            }
        );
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

fn print_control_dns_flush(flushed: &ControlDnsFlush) {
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

fn list_profile_groups(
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

fn load_profile_sync(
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

fn display_policy_path(path: &str) -> String {
    if path.to_ascii_lowercase().starts_with("http://")
        || path.to_ascii_lowercase().starts_with("https://")
    {
        spike_core::runtime::display_remote_resource(path)
    } else {
        path.to_string()
    }
}

fn display_members(members: &[String]) -> String {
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

fn print_control_groups(groups: &ControlGroups) {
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

fn print_control_policies(policies: &ControlPolicies) {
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

fn print_control_group_selection(selection: &ControlGroupSelection) {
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

fn print_control_group_test(test: &ControlGroupTest) {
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

fn print_control_throughput_task(task: &ControlThroughputTestTask) {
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

fn single_line(value: &str) -> String {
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

fn print_control_status(status: &ControlStatus) {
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
    println!(
        "dns_servers: {}",
        if status.dns_servers.is_empty() {
            "-".to_string()
        } else {
            status.dns_servers.join(", ")
        }
    );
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
        println!(
            "gateway_interfaces: {}",
            if gateway.interfaces.is_empty() {
                "-".to_string()
            } else {
                gateway.interfaces.join(", ")
            }
        );
        println!(
            "gateway_clients: {} ({})",
            if gateway.client_cidrs.is_empty() {
                "-".to_string()
            } else {
                gateway.client_cidrs.join(", ")
            },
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

fn print_control_outbound(outbound: &ControlOutbound) {
    println!("outbound_mode: {}", outbound.mode.as_str());
    println!(
        "global_policy: {}",
        outbound.global_policy.as_deref().unwrap_or("-")
    );
}

fn print_control_reload(reload: &ControlReload) {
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

fn print_control_reload_preview(preview: &ControlReloadPreview) {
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

fn print_reload_changes(label: &str, changes: &[spike_core::runtime::ControlReloadChange]) {
    if changes.is_empty() {
        println!("{label}: none");
        return;
    }
    println!("{label}:");
    for change in changes {
        println!("  {}: {} -> {}", change.field, change.before, change.after);
    }
}

fn reload_classification_name(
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

fn report_control_error(error: ControlClientError) -> ExitCode {
    eprintln!("error: {error}");
    ExitCode::from(match error.kind() {
        ControlFailureKind::Unavailable => CONTROL_EXIT_UNAVAILABLE,
        ControlFailureKind::Authentication => CONTROL_EXIT_AUTHENTICATION,
        ControlFailureKind::Error => CONTROL_EXIT_ERROR,
    })
}

fn legacy_endpoint_base_url(url: &str, endpoint: &str) -> String {
    let suffix = format!("/{endpoint}");
    url.strip_suffix(&suffix).unwrap_or(url).to_string()
}

fn parse_selects(selects: Vec<String>) -> Result<Vec<(String, String)>> {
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

fn emit_compat_diagnostics(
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

fn print_compat_diagnostic(finding: &CapabilityFinding, severity: CompatDiagnosticSeverity) {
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
