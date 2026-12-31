//! Spike CLI.

use anyhow::Result;
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use spike_control_client::{ControlApiClient, ControlAuth, ControlClientError};
use spike_core::profile::{ParseOptions, Severity, ValidateOptions, validate};
use spike_core::runtime::{
    CapturePlanIssue, CapturePlanReport, ControlSocketConfig, DEFAULT_CONTROL_SOCKET_MODE,
    DEFAULT_CONTROL_SOCKET_NAME, DEFAULT_LINUX_ROUTE_PRIORITY, DEFAULT_LINUX_ROUTE_TABLE,
    DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_CONTROL_CONNECTIONS, DEFAULT_SHUTDOWN_DEADLINE,
    DEFAULT_TCP_IDLE_TIMEOUT, DEFAULT_TPROXY_MARK, DEFAULT_TPROXY_PORT, DEFAULT_TPROXY_ROUTE_TABLE,
    DEFAULT_TPROXY_RULE_PRIORITY, DEFAULT_UDP_SESSION_IDLE_TIMEOUT, DirectoryOverrides,
    DoctorOptions, EffectiveConfigOptions, GatewayConfig, GatewayPlan, LinuxRouteConfig, LogFormat,
    LogLevel, ProxyAuth, RunOptions, RuntimeDirectories, RuntimeLimits, TproxyConfig, TproxyMode,
    TproxyPlanReport, TunDeviceConfig, TunIpv4Address, TunIpv6Address, current_effective_uid,
    doctor, effective_config, run_with_dashboard_assets as runtime_run,
};
use std::fmt;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

mod allocator;
mod control_commands;
mod diagnostics_cli;
mod embedded;
mod interactive_cli;
mod management_cli;
mod output;

use interactive_cli::run_interactive;

use control_commands::*;
use output::*;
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

static CLI_VERSION: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{} ({})",
        spike_core::VERSION,
        env!("SPIKE_BUILD_GIT_REVISION")
    )
});

#[derive(Parser, Debug)]
#[command(
    name = "spike",
    version = CLI_VERSION.as_str(),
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
        /// Validate the device name used at startup
        #[arg(long)]
        tun_name: Option<String>,
        /// Validate the device MTU used at startup
        #[arg(long)]
        tun_mtu: Option<u32>,
        /// Enable managed routes for gateway admission
        #[arg(long)]
        tun_auto_route: bool,
        #[command(flatten)]
        gateway: GatewayArgs,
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
        /// Select managed or externally owned capture rules
        #[arg(long, value_enum, default_value_t = TproxyModeArg::Managed)]
        mode: TproxyModeArg,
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
        /// Control API bind address override
        #[arg(long)]
        api_listen: Option<String>,
        /// Disable profile TCP control for a socket-only deployment
        #[arg(long, conflicts_with_all = ["api_port", "api_listen"])]
        no_api_tcp: bool,
        /// Include extra LAN listeners
        #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
        wifi_access: Option<bool>,
        /// LAN HTTP listener port
        #[arg(long)]
        wifi_http_port: Option<u16>,
        /// Read credentials supplied by the service supervisor
        #[arg(long, hide = true, conflicts_with = "proxy_auth")]
        startup_auth_env: bool,
        /// Require TUN, forwarding, capability, ip, and nft gateway prerequisites
        #[arg(long)]
        gateway: bool,
        /// The supervisor plans to enable IP forwarding before starting the gateway
        #[arg(long, hide = true, requires = "gateway")]
        startup_ensure_forwarding: bool,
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
    Status(QueryArgs),
    /// Show application, Core, CLI, and controller protocol versions
    Version(QueryArgs),
    /// Transactionally reload a running Spike instance
    Reload {
        #[command(flatten)]
        query: QueryArgs,
        /// Compile and classify the candidate without changing the runtime
        #[arg(long)]
        preview: bool,
    },
    /// Gracefully shut down the running instance
    Stop(QueryArgs),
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
        query: QueryArgs,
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
        query: QueryArgs,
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
        query: QueryArgs,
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
        query: QueryArgs,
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
    Summary(QueryArgs),
    /// Show active routing, group selections, and feature settings
    Environment(QueryArgs),
    /// Change active environment settings (key=value). Every key is checked
    /// first, then the changes are applied in order
    Set(management_cli::SetArgs),
    /// Compare the original profile with the effective profile
    #[command(name = "profile-diff")]
    ProfileDiff(QueryArgs),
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
    /// Disable TCP control, including a listener supplied by the profile
    #[arg(long, conflicts_with_all = ["api_port", "api_listen"])]
    no_api_tcp: bool,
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
    #[cfg(target_os = "macos")]
    fn has_explicit_target(&self) -> bool {
        self.client_config.is_some()
            || self.url.is_some()
            || self.socket.is_some()
            || self.bearer.is_some()
            || self.basic.is_some()
    }

    fn with_default_timeout(mut self, seconds: u64) -> Self {
        self.timeout.get_or_insert(seconds);
        self
    }

    /// Request timeout in whole seconds, `default` when none was given.
    fn timeout_seconds_or(&self, default: u64) -> u64 {
        self.timeout.unwrap_or(default)
    }

    /// Point an endpoint-specific `--url` back at the control API base.
    fn strip_legacy_endpoint(&mut self, endpoint: &str) {
        if let Some(url) = self.url.as_mut() {
            *url = legacy_endpoint_base_url(url, endpoint);
        }
    }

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

#[derive(Subcommand, Debug)]
enum FlushCmd {
    /// Clear DNS cache and fake-IP mappings
    Dns(QueryArgs),
}

fn main() -> ExitCode {
    allocator::configure();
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
            let mut info = serde_json::to_value(spike_control_types::ControlApiInfo::current())?;
            // Not part of the control API. Updates read it to keep the installed allocator.
            info["allocator"] = allocator::NAME.into();
            println!("{}", serde_json::to_string_pretty(&info)?);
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
                yaml_config: true,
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
                yaml_config: true,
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

            if compat && let Some(compatibility) = &compat_report {
                // validate() starts with the conversion notes. Do not include
                // diagnostic text, which may quote sensitive profile values.
                let warnings = report
                    .diagnostics
                    .iter()
                    .enumerate()
                    .filter(|(_, d)| d.severity == Severity::Warning)
                    .take(64)
                    .map(|(index, d)| {
                        let code = if index < profile.conversion_notes.len() {
                            "yaml_conversion"
                        } else {
                            "profile_warning"
                        };
                        serde_json::json!({ "line": d.line, "code": code })
                    })
                    .collect();
                let mut output = serde_json::to_value(compatibility)?;
                output["validation_warning_count"] = report.warning_count.into();
                output["validation_warnings"] = serde_json::Value::Array(warnings);
                println!("{}", serde_json::to_string_pretty(&output)?);
            }

            let error_count = report.error_count + compat_counts.error_count();
            let warning_count = report.warning_count + compat_counts.warning_count();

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
        Commands::CapturePlan {
            file,
            tun_name,
            tun_mtu,
            tun_auto_route,
            gateway,
            json,
        } => {
            directories.validate_for_profile(&file)?;
            let profile = match load_profile_sync(
                &file,
                &ParseOptions {
                    expand_includes: true,
                    current_platform_only: true,
                    yaml_config: true,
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
            let mut report = CapturePlanReport::compile(&profile);
            let mut device = TunDeviceConfig::default();
            if let Some(name) = tun_name {
                device.name = name;
            }
            if let Some(mtu) = tun_mtu {
                device.mtu = mtu;
            }
            let gateway = gateway.into_config();
            let validation = device.validate().and_then(|()| {
                if !gateway.interfaces.is_empty() && !tun_auto_route {
                    return Err("TUN gateway interfaces require --tun-auto-route".into());
                }
                GatewayPlan::compile(&profile, &gateway)
                    .map(|_| ())
                    .map_err(|error| error.to_string())
            });
            if let Err(message) = validation {
                report.ok = false;
                report.plan = None;
                report.issues.push(CapturePlanIssue {
                    key: "tun".into(),
                    line: 0,
                    value: "runtime options".into(),
                    message,
                });
            }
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
            mode,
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
                    yaml_config: true,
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
                    mode: mode.into(),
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
            api_listen,
            no_api_tcp,
            wifi_access,
            wifi_http_port,
            startup_auth_env,
            gateway,
            startup_ensure_forwarding,
            allow_listener_owner_pid,
            json,
        } => {
            let runtime = serving_runtime()?;
            let proxy_auth = if startup_auth_env {
                std::env::var("SPIKE_PROXY_AUTH")
                    .ok()
                    .filter(|s| !s.is_empty())
                    .map(|s| {
                        s.parse::<ProxyAuth>()
                            .map_err(|_| anyhow::anyhow!("invalid proxy credentials"))
                    })
                    .transpose()?
            } else {
                proxy_auth
            };
            let report = runtime.block_on(doctor(DoctorOptions {
                profile: file,
                directories,
                listen,
                mixed_port,
                http_port,
                socks_port,
                api_port,
                proxy_auth,
                api_listen,
                disable_control_listener: no_api_tcp,
                api_token_configured: startup_auth_env
                    && std::env::var_os("SPIKE_API_TOKEN").is_some_and(|v| !v.is_empty()),
                wifi_access,
                wifi_http_port,
                gateway,
                startup_ensure_forwarding,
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
                    yaml_config: true,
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
                    control_socket: false,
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
                no_api_tcp,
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
                    disable_control_listener: no_api_tcp,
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
        Commands::Status(query) => run_control(
            query,
            &directories.runtime_dir,
            |client| client.status(),
            print_control_status,
        ),
        Commands::Version(query) => management_cli::run_version(query, &directories.runtime_dir),
        Commands::Stop(query) => management_cli::run_stop(query, &directories.runtime_dir),
        Commands::Reload { query, preview } => {
            if preview {
                run_control_with_exit(
                    query,
                    &directories.runtime_dir,
                    |client| client.preview_reload(),
                    print_control_reload_preview,
                    |result| {
                        if result.ok {
                            ExitCode::SUCCESS
                        } else {
                            ExitCode::from(CONTROL_EXIT_ERROR)
                        }
                    },
                )
            } else {
                run_control(
                    query,
                    &directories.runtime_dir,
                    |client| client.reload(),
                    print_control_reload,
                )
            }
        }
        Commands::Connections { mut client } => {
            client.strip_legacy_endpoint("connections");
            with_control_client(client, &directories.runtime_dir, |client| {
                match client.connections() {
                    Ok(connections) => {
                        println!("{}", serde_json::to_string_pretty(&connections)?);
                        Ok(ExitCode::SUCCESS)
                    }
                    Err(error) => Ok(report_control_error(error)),
                }
            })
        }
        Commands::Connection { command } => run_connection_command(command, &directories),
        Commands::Kill { id, query } => {
            run_connection_command(ConnectionCmd::Kill { id, query }, &directories)
        }
        Commands::Group { command } => run_group_command(command, &directories),
        Commands::Policy { command } => run_policy_command(command, &directories),
        Commands::Outbound { command } => run_outbound_command(command, &directories),
        Commands::GlobalPolicy { command } => run_global_policy_command(command, &directories),
        Commands::Dns { command } => run_dns_command(command, &directories),
        Commands::Flush { command } => match command {
            FlushCmd::Dns(query) => run_dns_command(DnsCmd::Flush(query), &directories),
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
        Commands::TestGroup { group, query } => run_group_command(
            GroupCmd::Test {
                group,
                member: None,
                query,
            },
            &directories,
        ),
        Commands::Profile { command } => {
            management_cli::run_profile(command, &directories.runtime_dir)
        }
        Commands::SwitchProfile { name, query } => management_cli::run_profile(
            management_cli::ProfileCmd::Switch { name, query },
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
        Commands::SetLogLevel { level, query } => management_cli::run_set_log_level(
            match level {
                LogLevelArg::Verbose => "verbose",
                LogLevelArg::Info => "info",
                LogLevelArg::Notify => "notify",
                LogLevelArg::Warning => "warning",
            },
            query,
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

#[test]
fn planned_forwarding_is_an_explicit_gateway_preflight_option() {
    let flag = "--startup-ensure-forwarding";
    assert!(Cli::try_parse_from(["spike", "doctor", flag]).is_err());
    for planned in [false, true] {
        let mut args = vec![
            "spike",
            "doctor",
            "--startup-auth-env",
            "--gateway",
            "--json",
        ];
        if planned {
            args.push(flag);
        }
        let command = Cli::try_parse_from(args).unwrap().command;
        assert!(matches!(
            command,
            Some(Commands::Doctor { startup_ensure_forwarding, .. }) if startup_ensure_forwarding == planned
        ));
    }
}
