//! Read-only diagnostics for Linux headless deployments.

use crate::profile::{Entry, ParseOptions, Profile, ValidateOptions, parse_str, validate};
use crate::runtime::ProxyAuth;
use crate::runtime::capture::gateway::parse_reverse_path_filter_mode;
use crate::runtime::capture::{CaptureIpv6Mode, CapturePlanReport};
use crate::runtime::compat::compat_report;
use crate::runtime::directories::{RuntimeDirectories, probe_writable_directory};
use crate::runtime::dns::{DnsConfig, EncryptedUpstream};
use crate::runtime::general::GeneralSettings;
use crate::runtime::listen::ListenPlan;

use serde::Serialize;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

/// Version of the machine-readable `spike doctor --json` contract.
pub const DOCTOR_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Default)]
pub struct DoctorOptions {
    pub profile: Option<PathBuf>,
    pub directories: RuntimeDirectories,
    pub listen: Option<String>,
    pub mixed_port: Option<u16>,
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub api_port: Option<u16>,
    pub proxy_auth: Option<ProxyAuth>,
    /// Treat Linux gateway prerequisites as required instead of advisory.
    pub gateway: bool,
    /// Permit exact listener addresses already held by this Linux process.
    pub allow_listener_owner_pid: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DoctorStatus {
    Pass,
    Warning,
    Fail,
    Skipped,
}

impl DoctorStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warning => "warning",
            Self::Fail => "fail",
            Self::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorCheck {
    pub id: String,
    pub category: String,
    pub status: DoctorStatus,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remediation: Vec<String>,
}

impl DoctorCheck {
    fn new(id: &str, category: &str, status: DoctorStatus, summary: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            category: category.into(),
            status,
            summary: summary.into(),
            details: Vec::new(),
            remediation: Vec::new(),
        }
    }

    fn details(mut self, details: impl IntoIterator<Item = String>) -> Self {
        self.details.extend(details);
        self
    }

    fn remediation(mut self, remediation: impl IntoIterator<Item = String>) -> Self {
        self.remediation.extend(remediation);
        self
    }

    fn has_required_remediation(&self) -> bool {
        !matches!(self.status, DoctorStatus::Warning | DoctorStatus::Fail)
            || !self.remediation.is_empty()
    }

    /// Format this check as human-readable lines for CLI output.
    pub fn format_cli_lines(&self) -> Vec<String> {
        let mut lines = Vec::with_capacity(1 + self.details.len() + self.remediation.len());
        lines.push(format!(
            "[{}] {}: {}",
            self.status.as_str().to_ascii_uppercase(),
            self.id,
            self.summary
        ));
        for detail in &self.details {
            lines.push(format!("  detail: {detail}"));
        }
        for remediation in &self.remediation {
            lines.push(format!("  fix: {remediation}"));
        }
        lines
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct DoctorSummary {
    pub passed: usize,
    pub warnings: usize,
    pub failures: usize,
    pub skipped: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    pub schema_version: u32,
    pub ok: bool,
    pub platform: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    pub gateway: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture_plan: Option<CapturePlanReport>,
    pub summary: DoctorSummary,
    pub checks: Vec<DoctorCheck>,
}

/// Inspect local runtime prerequisites without changing network state.
pub async fn doctor(options: DoctorOptions) -> DoctorReport {
    let mut checks = Vec::new();
    checks.push(check_platform(options.gateway));

    let profile_separated = check_directories(
        &options.directories,
        options.profile.as_deref(),
        &mut checks,
    );
    let loaded_profile = load_and_check_profile(&options, profile_separated, &mut checks).await;
    let profile_available = options.profile.is_none() || loaded_profile.is_some();
    let fallback = minimal_profile();
    let profile = loaded_profile.as_ref().unwrap_or(&fallback);
    let general = GeneralSettings::from_profile(profile);
    let dns = DnsConfig::from_general(profile, &general);
    let plan = ListenPlan::from_profile_and_overrides(
        profile,
        options.listen.as_deref(),
        options.mixed_port,
        options.http_port,
        options.socks_port,
        options.api_port,
    );
    let capture_plan = check_capture_plan(profile, profile_available, &options, &mut checks);
    let listener_owner = options.allow_listener_owner_pid.map(ListenerOwner::load);

    let privileged_ports = check_ports(&plan, &dns, listener_owner.as_ref(), &mut checks);
    check_data_listener_security(
        &plan,
        options.proxy_auth.is_some(),
        general.proxy_restricted_to_lan,
        &mut checks,
    );
    check_dns(&general, &dns, &options, &mut checks);
    check_certificates(profile, &general, &mut checks);
    check_api(profile, &plan, &mut checks);
    let ipv6_gateway = options.gateway
        && capture_plan
            .as_ref()
            .and_then(|report| report.plan.as_ref())
            .is_some_and(|plan| plan.ipv6.mode != CaptureIpv6Mode::Off);
    check_linux(
        &privileged_ports,
        options.gateway,
        ipv6_gateway,
        &mut checks,
    );

    debug_assert!(checks.iter().all(DoctorCheck::has_required_remediation));
    let summary = summarize(&checks);
    DoctorReport {
        schema_version: DOCTOR_SCHEMA_VERSION,
        ok: summary.failures == 0,
        platform: std::env::consts::OS.into(),
        profile: options
            .profile
            .as_ref()
            .map(|path| path.display().to_string()),
        gateway: options.gateway,
        capture_plan,
        summary,
        checks,
    }
}

fn check_capture_plan(
    profile: &Profile,
    profile_available: bool,
    options: &DoctorOptions,
    checks: &mut Vec<DoctorCheck>,
) -> Option<CapturePlanReport> {
    if !options.gateway {
        checks.push(DoctorCheck::new(
            "linux.capture-plan",
            "linux",
            DoctorStatus::Skipped,
            "capture-plan compilation was not requested",
        ));
        return None;
    }
    if !profile_available {
        checks.push(DoctorCheck::new(
            "linux.capture-plan",
            "linux",
            DoctorStatus::Skipped,
            "capture-plan compilation skipped because Profile loading failed",
        ));
        return None;
    }

    let report = CapturePlanReport::compile(profile);
    if let Some(plan) = &report.plan {
        checks.push(
            DoctorCheck::new(
                "linux.capture-plan",
                "linux",
                DoctorStatus::Pass,
                "TUN and gateway settings compile into a valid dry-run plan",
            )
            .details(plan.summary_lines()),
        );
    } else {
        let details = report.issues.iter().map(|issue| {
            format!(
                "{} line {} value={}: {}",
                issue.key, issue.line, issue.value, issue.message
            )
        });
        let mut remediation = vec![
            "use IP addresses or CIDR prefixes in tun-included-routes, tun-excluded-routes, and bypass-tun"
                .into(),
            "remove exact prefixes that occur in both included and excluded route lists".into(),
        ];
        if let Some(path) = &options.profile {
            remediation.push(format!("spike capture-plan -f {}", shell_quote(path)));
        }
        checks.push(
            DoctorCheck::new(
                "linux.capture-plan",
                "linux",
                DoctorStatus::Fail,
                format!(
                    "TUN and gateway settings contain {} capture-plan error(s)",
                    report.issues.len()
                ),
            )
            .details(details)
            .remediation(remediation),
        );
    }
    Some(report)
}

fn check_platform(gateway: bool) -> DoctorCheck {
    if cfg!(target_os = "linux") {
        DoctorCheck::new(
            "platform.linux",
            "platform",
            DoctorStatus::Pass,
            "running on Linux",
        )
    } else {
        DoctorCheck::new(
            "platform.linux",
            "platform",
            if gateway {
                DoctorStatus::Fail
            } else {
                DoctorStatus::Warning
            },
            format!(
                "running on {}; Spike v1 targets Linux",
                std::env::consts::OS
            ),
        )
        .remediation(["run this command on the target Linux host or container".into()])
    }
}

fn check_directories(
    directories: &RuntimeDirectories,
    profile: Option<&Path>,
    checks: &mut Vec<DoctorCheck>,
) -> bool {
    if let Some(profile) = profile
        && let Err(error) = directories.validate_for_profile(profile)
    {
        checks.push(
            DoctorCheck::new(
                "filesystem.runtime-directories",
                "filesystem",
                DoctorStatus::Fail,
                "a writable runtime root is the Profile directory",
            )
            .details([error.to_string()])
            .remediation([
                "set --cache-dir, --state-dir, and --runtime-dir to absolute paths other than the Profile directory".into(),
                "install -d -m 700 \"${XDG_CACHE_HOME:-$HOME/.cache}/spike\" \"${XDG_STATE_HOME:-$HOME/.local/state}/spike\"".into(),
            ]),
        );
        return false;
    }

    let mut failures = Vec::new();
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut unsafe_modes = Vec::new();
    for (kind, path) in [
        ("cache", &directories.cache_dir),
        ("state", &directories.state_dir),
        ("runtime", &directories.runtime_dir),
    ] {
        if let Err(error) = probe_writable_directory(path) {
            failures.push(format!("{kind} {}: {error:#}", path.display()));
        }
        #[cfg(unix)]
        if let Ok(metadata) = std::fs::metadata(path) {
            use std::os::unix::fs::PermissionsExt;
            let mode = metadata.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                unsafe_modes.push(format!("{kind} {} mode={mode:03o}", path.display()));
            }
        }
    }
    if failures.is_empty() && unsafe_modes.is_empty() {
        checks.push(
            DoctorCheck::new(
                "filesystem.runtime-directories",
                "filesystem",
                DoctorStatus::Pass,
                "cache, state, and runtime directories are writable",
            )
            .details([
                format!("cache={}", directories.cache_dir.display()),
                format!("state={}", directories.state_dir.display()),
                format!("runtime={}", directories.runtime_dir.display()),
            ]),
        );
        true
    } else if !failures.is_empty() {
        let remediation = [
            &directories.cache_dir,
            &directories.state_dir,
            &directories.runtime_dir,
        ]
        .into_iter()
        .map(|path| {
            format!(
                "sudo install -d -o \"$(id -un)\" -g \"$(id -gn)\" -m 700 {}",
                shell_quote(path)
            )
        });
        checks.push(
            DoctorCheck::new(
                "filesystem.runtime-directories",
                "filesystem",
                DoctorStatus::Fail,
                "one or more runtime directories are not writable",
            )
            .details(failures)
            .remediation(remediation),
        );
        true
    } else {
        checks.push(
            DoctorCheck::new(
                "filesystem.runtime-directories",
                "filesystem",
                DoctorStatus::Warning,
                "runtime directories are writable but accessible by other users",
            )
            .details(unsafe_modes)
            .remediation([
                format!("chmod 700 {}", shell_quote(&directories.cache_dir)),
                format!("chmod 700 {}", shell_quote(&directories.state_dir)),
                format!("chmod 700 {}", shell_quote(&directories.runtime_dir)),
            ]),
        );
        true
    }
}

async fn load_and_check_profile(
    options: &DoctorOptions,
    profile_separated: bool,
    checks: &mut Vec<DoctorCheck>,
) -> Option<Profile> {
    let Some(path) = options.profile.as_deref() else {
        checks.push(DoctorCheck::new(
            "filesystem.profile",
            "filesystem",
            DoctorStatus::Skipped,
            "no Profile supplied; using default listener settings",
        ));
        checks.push(DoctorCheck::new(
            "profile.validation",
            "profile",
            DoctorStatus::Skipped,
            "profile validation was not requested",
        ));
        checks.push(DoctorCheck::new(
            "profile.compatibility",
            "profile",
            DoctorStatus::Skipped,
            "profile compatibility was not requested",
        ));
        return None;
    };

    if let Err(error) = std::fs::File::open(path) {
        checks.push(
            DoctorCheck::new(
                "filesystem.profile",
                "filesystem",
                DoctorStatus::Fail,
                "Profile is not readable",
            )
            .details([format!("{}: {error}", path.display())])
            .remediation([
                format!("test -r {}", shell_quote(path)),
                format!("chmod u+r {}", shell_quote(path)),
            ]),
        );
        profile_load_skipped(checks);
        return None;
    }

    if !profile_separated {
        checks.push(
            DoctorCheck::new(
                "filesystem.profile",
                "filesystem",
                DoctorStatus::Fail,
                "Profile loading was stopped to avoid writing into its directory",
            )
            .remediation([
                "move writable runtime directories out of the Profile directory and rerun spike doctor"
                    .into(),
            ]),
        );
        profile_load_skipped(checks);
        return None;
    }

    let installed_dir = options.directories.state_dir.join("modules");
    let profile = match crate::runtime::provider::remote_include::load_profile_with_modules(
        path,
        &ParseOptions {
            expand_includes: true,
            current_platform_only: true,
            ..Default::default()
        },
        &options.directories.cache_dir,
        Some(installed_dir.as_path()),
    )
    .await
    {
        Ok(profile) => profile,
        Err(error) => {
            checks.push(
                DoctorCheck::new(
                    "filesystem.profile",
                    "filesystem",
                    DoctorStatus::Fail,
                    "Profile or one of its includes could not be loaded",
                )
                .details([format!("{error:#}")])
                .remediation([
                    format!("spike check --compat-strict -f {}", shell_quote(path)),
                    "make every local include readable and verify remote include HTTPS connectivity".into(),
                ]),
            );
            profile_load_skipped(checks);
            return None;
        }
    };

    check_profile_modes(path, &profile, checks);
    check_profile_validation(path, &profile, checks);
    check_profile_compatibility(path, &profile, checks);
    Some(profile)
}

fn profile_load_skipped(checks: &mut Vec<DoctorCheck>) {
    checks.push(DoctorCheck::new(
        "profile.validation",
        "profile",
        DoctorStatus::Skipped,
        "profile validation skipped because loading failed",
    ));
    checks.push(DoctorCheck::new(
        "profile.compatibility",
        "profile",
        DoctorStatus::Skipped,
        "profile compatibility skipped because loading failed",
    ));
}

fn check_profile_modes(path: &Path, profile: &Profile, checks: &mut Vec<DoctorCheck>) {
    let mut paths = BTreeSet::from([path.to_path_buf()]);
    paths.extend(profile.expanded_includes.iter().cloned());
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut unsafe_modes = Vec::new();
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut remediation = Vec::new();
    for path in paths {
        #[cfg(not(unix))]
        let _ = path;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(metadata) = std::fs::metadata(&path) {
                let mode = metadata.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    unsafe_modes.push(format!("{} mode={mode:03o}", path.display()));
                    remediation.push(format!("chmod 600 {}", shell_quote(&path)));
                }
            }
        }
    }
    if unsafe_modes.is_empty() {
        checks.push(DoctorCheck::new(
            "filesystem.profile",
            "filesystem",
            DoctorStatus::Pass,
            "Profile and local includes are readable with private permissions",
        ));
    } else {
        checks.push(
            DoctorCheck::new(
                "filesystem.profile",
                "filesystem",
                DoctorStatus::Warning,
                "Profile files may expose proxy or API credentials",
            )
            .details(unsafe_modes)
            .remediation(remediation),
        );
    }
}

fn check_profile_validation(path: &Path, profile: &Profile, checks: &mut Vec<DoctorCheck>) {
    let report = validate(
        profile,
        &ValidateOptions {
            ruleset_base_dir: path.parent().map(Path::to_path_buf),
            ..Default::default()
        },
    );
    let status = if report.error_count > 0 {
        DoctorStatus::Fail
    } else if report.warning_count > 0 {
        DoctorStatus::Warning
    } else {
        DoctorStatus::Pass
    };
    let mut check = DoctorCheck::new(
        "profile.validation",
        "profile",
        status,
        format!(
            "profile validation found {} error(s) and {} warning(s)",
            report.error_count, report.warning_count
        ),
    );
    if status != DoctorStatus::Pass {
        check = check.remediation([format!("spike check -f {}", shell_quote(path))]);
    }
    checks.push(check);
}

fn check_profile_compatibility(path: &Path, profile: &Profile, checks: &mut Vec<DoctorCheck>) {
    let report = compat_report(profile, path);
    let incompatible = report.summary.parse_only + report.summary.unsupported;
    let status = if incompatible == 0 {
        DoctorStatus::Pass
    } else {
        DoctorStatus::Warning
    };
    let mut check = DoctorCheck::new(
        "profile.compatibility",
        "profile",
        status,
        format!(
            "profile uses {} parse-only and {} unsupported capability occurrence(s)",
            report.summary.parse_only, report.summary.unsupported
        ),
    )
    .details([format!(
        "active={} partial={} total={}",
        report.summary.active, report.summary.partial, report.summary.total
    )]);
    if status == DoctorStatus::Warning {
        check = check.remediation([format!(
            "spike check --compat --compat-strict -f {}",
            shell_quote(path)
        )]);
    }
    checks.push(check);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ListenerProtocol {
    Tcp,
    Udp,
}

#[derive(Debug)]
struct ListenerOwner {
    pid: u32,
    sockets: BTreeSet<(ListenerProtocol, SocketAddr)>,
}

impl ListenerOwner {
    fn load(pid: u32) -> Self {
        Self {
            pid,
            sockets: owned_listener_sockets(pid),
        }
    }

    fn owns(&self, protocol: ListenerProtocol, address: SocketAddr) -> bool {
        self.sockets.contains(&(protocol, address))
    }
}

fn check_ports(
    plan: &ListenPlan,
    dns: &DnsConfig,
    listener_owner: Option<&ListenerOwner>,
    checks: &mut Vec<DoctorCheck>,
) -> Vec<u16> {
    let mut privileged = BTreeSet::new();
    let mut claimed = BTreeSet::new();
    let data_addrs = plan.data_addrs();
    for (address, _) in &data_addrs {
        if (1..1024).contains(&address.port()) {
            privileged.insert(address.port());
        }
    }
    let data_listeners = check_tcp_ports(
        "port.data",
        "data listeners",
        data_addrs,
        listener_owner,
        &mut claimed,
        checks,
    );

    let api_addrs = plan
        .api_port
        .map(|port| {
            if (1..1024).contains(&port) {
                privileged.insert(port);
            }
            parse_socket_addr(&plan.api_host, port)
                .map(|address| vec![(address, "api")])
                .unwrap_or_default()
        })
        .unwrap_or_default();
    if plan.api_port.is_some() && api_addrs.is_empty() {
        checks.push(
            DoctorCheck::new(
                "port.api",
                "port",
                DoctorStatus::Fail,
                "control API listen address is invalid",
            )
            .details([format!("host={}", plan.api_host)])
            .remediation([
                "use an IPv4 or bracketed IPv6 address for http-api/external-controller-access"
                    .into(),
            ]),
        );
    } else if api_addrs.is_empty() {
        checks.push(DoctorCheck::new(
            "port.api",
            "port",
            DoctorStatus::Skipped,
            "control API is disabled",
        ));
    } else {
        let api_listeners = check_tcp_ports(
            "port.api",
            "control API listener",
            api_addrs,
            listener_owner,
            &mut claimed,
            checks,
        );
        drop(api_listeners);
    }

    for address in &dns.hijack_binds {
        if (1..1024).contains(&address.port()) {
            privileged.insert(address.port());
        }
    }
    check_dns_ports(&dns.hijack_binds, listener_owner, &mut claimed, checks);
    drop(data_listeners);
    privileged.into_iter().collect()
}

fn check_data_listener_security(
    plan: &ListenPlan,
    shared_proxy_auth: bool,
    proxy_restricted_to_lan: bool,
    checks: &mut Vec<DoctorCheck>,
) {
    if let Err(error) = plan.validate_data_addresses() {
        checks.push(
            DoctorCheck::new(
                "data.security",
                "data",
                DoctorStatus::Fail,
                "explicit proxy listener address cannot be evaluated",
            )
            .details([error.to_string()])
            .remediation([
                "use an IPv4 or IPv6 literal with --listen or the Profile listener setting".into(),
            ]),
        );
        return;
    }
    let explicit: Vec<_> = plan
        .data_addrs()
        .into_iter()
        .filter(|(_, kind)| !kind.starts_with("wifi-"))
        .collect();
    let public_explicit: Vec<_> = explicit
        .into_iter()
        .filter(|(address, _)| !address.ip().is_loopback())
        .collect();
    if public_explicit.is_empty() {
        checks.push(DoctorCheck::new(
            "data.security",
            "data",
            DoctorStatus::Pass,
            "explicit proxy listeners are loopback-only",
        ));
        return;
    }

    let details = public_explicit
        .iter()
        .map(|(address, kind)| format!("{kind} tcp://{address}"));
    if shared_proxy_auth {
        checks.push(
            DoctorCheck::new(
                "data.security",
                "data",
                DoctorStatus::Pass,
                "non-loopback explicit proxy listeners require shared authentication",
            )
            .details(details),
        );
    } else if proxy_restricted_to_lan {
        checks.push(
            DoctorCheck::new(
                "data.security",
                "data",
                DoctorStatus::Pass,
                "non-loopback explicit proxy listeners are restricted to LAN clients",
            )
            .details(details),
        );
    } else {
        checks.push(
            DoctorCheck::new(
                "data.security",
                "data",
                DoctorStatus::Fail,
                "non-loopback explicit proxy listeners have no access guard",
            )
            .details(details)
            .remediation([
                "add --proxy-auth USERNAME:PASSWORD, set proxy-restricted-to-lan=true, or bind explicit listeners to 127.0.0.1/[::1]".into(),
            ]),
        );
    }
}

fn check_tcp_ports(
    id: &str,
    label: &str,
    addresses: Vec<(SocketAddr, &'static str)>,
    listener_owner: Option<&ListenerOwner>,
    claimed: &mut BTreeSet<(ListenerProtocol, SocketAddr)>,
    checks: &mut Vec<DoctorCheck>,
) -> Vec<TcpListener> {
    if addresses.is_empty() {
        let status = if id == "port.data" {
            DoctorStatus::Fail
        } else {
            DoctorStatus::Skipped
        };
        let mut check = DoctorCheck::new(
            id,
            "port",
            status,
            if status == DoctorStatus::Fail {
                "no valid data listen address was produced"
            } else {
                "listener is disabled"
            },
        );
        if status == DoctorStatus::Fail {
            check = check.remediation([
                "use --listen 127.0.0.1 and choose a valid non-zero listener port".into(),
            ]);
        }
        checks.push(check);
        return Vec::new();
    }

    let mut held = Vec::new();
    let mut failures = Vec::new();
    let mut remediation = Vec::new();
    let mut details = Vec::new();
    let mut used_listener_owner = false;
    for (address, kind) in addresses {
        if !claimed.insert((ListenerProtocol::Tcp, address)) {
            failures.push(format!(
                "{kind} tcp://{address}: duplicates another candidate listener"
            ));
            remediation
                .push("assign a unique TCP address and port to each configured listener".into());
            continue;
        }
        match TcpListener::bind(address) {
            Ok(listener) => {
                details.push(format!("{kind} tcp://{address}"));
                held.push(listener);
            }
            Err(error)
                if error.kind() == ErrorKind::AddrInUse
                    && listener_owner
                        .is_some_and(|owner| owner.owns(ListenerProtocol::Tcp, address)) =>
            {
                let owner = listener_owner.expect("checked listener owner");
                used_listener_owner = true;
                details.push(format!(
                    "{kind} tcp://{address} (held by listener owner pid {})",
                    owner.pid
                ));
            }
            Err(error) => {
                failures.push(format!("{kind} tcp://{address}: {error}"));
                remediation.extend(port_remediation(address, error.kind(), "tcp"));
            }
        }
    }
    if failures.is_empty() {
        checks.push(
            DoctorCheck::new(
                id,
                "port",
                DoctorStatus::Pass,
                if used_listener_owner {
                    format!("all {label} can bind or belong to the active listener owner")
                } else {
                    format!("all {label} can bind")
                },
            )
            .details(details),
        );
    } else {
        checks.push(
            DoctorCheck::new(
                id,
                "port",
                DoctorStatus::Fail,
                format!("one or more {label} cannot bind"),
            )
            .details(failures)
            .remediation(remediation),
        );
    }
    held
}

fn check_dns_ports(
    addresses: &[SocketAddr],
    listener_owner: Option<&ListenerOwner>,
    claimed: &mut BTreeSet<(ListenerProtocol, SocketAddr)>,
    checks: &mut Vec<DoctorCheck>,
) {
    if addresses.is_empty() {
        checks.push(DoctorCheck::new(
            "port.dns",
            "port",
            DoctorStatus::Skipped,
            "DNS hijack listener is disabled",
        ));
        return;
    }
    let mut held_udp = Vec::new();
    let mut held_tcp = Vec::new();
    let mut failures = Vec::new();
    let mut remediation = Vec::new();
    let mut details = Vec::new();
    let mut used_listener_owner = false;
    for address in addresses {
        let tcp_address = if !claimed.insert((ListenerProtocol::Udp, *address)) {
            failures.push(format!(
                "dns udp://{address}: duplicates another candidate listener"
            ));
            remediation
                .push("assign a unique UDP address and port to each configured listener".into());
            *address
        } else {
            match bind_probe_udp(*address) {
                Ok(socket) => {
                    let local = socket.local_addr().unwrap_or(*address);
                    details.push(format!("dns udp://{local}"));
                    held_udp.push(socket);
                    local
                }
                Err(error)
                    if error.kind() == ErrorKind::AddrInUse
                        && listener_owner
                            .is_some_and(|owner| owner.owns(ListenerProtocol::Udp, *address)) =>
                {
                    let owner = listener_owner.expect("checked listener owner");
                    used_listener_owner = true;
                    details.push(format!(
                        "dns udp://{address} (held by listener owner pid {})",
                        owner.pid
                    ));
                    *address
                }
                Err(error) => {
                    failures.push(format!("dns udp://{address}: {error}"));
                    remediation.extend(port_remediation(*address, error.kind(), "udp"));
                    *address
                }
            }
        };
        if !claimed.insert((ListenerProtocol::Tcp, tcp_address)) {
            failures.push(format!(
                "dns tcp://{tcp_address}: duplicates another candidate listener"
            ));
            remediation
                .push("assign a unique TCP address and port to each configured listener".into());
            continue;
        }
        match bind_probe_tcp(tcp_address) {
            Ok(listener) => {
                details.push(format!("dns tcp://{tcp_address}"));
                held_tcp.push(listener);
            }
            Err(error)
                if error.kind() == ErrorKind::AddrInUse
                    && listener_owner
                        .is_some_and(|owner| owner.owns(ListenerProtocol::Tcp, tcp_address)) =>
            {
                let owner = listener_owner.expect("checked listener owner");
                used_listener_owner = true;
                details.push(format!(
                    "dns tcp://{tcp_address} (held by listener owner pid {})",
                    owner.pid
                ));
            }
            Err(error) => {
                failures.push(format!("dns tcp://{tcp_address}: {error}"));
                remediation.extend(port_remediation(tcp_address, error.kind(), "tcp"));
            }
        }
    }
    drop(held_tcp);
    drop(held_udp);
    if failures.is_empty() {
        checks.push(
            DoctorCheck::new(
                "port.dns",
                "port",
                DoctorStatus::Pass,
                if used_listener_owner {
                    "all DNS hijack listeners can bind or belong to the active listener owner"
                } else {
                    "all DNS hijack listeners can bind"
                },
            )
            .details(details),
        );
    } else {
        checks.push(
            DoctorCheck::new(
                "port.dns",
                "port",
                DoctorStatus::Fail,
                "one or more DNS hijack listeners cannot bind",
            )
            .details(failures)
            .remediation(remediation),
        );
    }
}

fn bind_probe_udp(address: SocketAddr) -> std::io::Result<UdpSocket> {
    let domain = if address.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.bind(&address.into())?;
    Ok(socket.into())
}

fn bind_probe_tcp(address: SocketAddr) -> std::io::Result<TcpListener> {
    let domain = if address.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.bind(&address.into())?;
    socket.listen(1)?;
    Ok(socket.into())
}

#[cfg(target_os = "linux")]
fn owned_listener_sockets(pid: u32) -> BTreeSet<(ListenerProtocol, SocketAddr)> {
    let mut inodes = BTreeSet::new();
    if let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/fd")) {
        for entry in entries.flatten() {
            let Ok(target) = std::fs::read_link(entry.path()) else {
                continue;
            };
            let target = target.to_string_lossy();
            let Some(inode) = target
                .strip_prefix("socket:[")
                .and_then(|value| value.strip_suffix(']'))
                .and_then(|value| value.parse::<u64>().ok())
            else {
                continue;
            };
            inodes.insert(inode);
        }
    }

    let mut sockets = BTreeSet::new();
    for (name, protocol, ipv6) in [
        ("tcp", ListenerProtocol::Tcp, false),
        ("tcp6", ListenerProtocol::Tcp, true),
        ("udp", ListenerProtocol::Udp, false),
        ("udp6", ListenerProtocol::Udp, true),
    ] {
        let Ok(table) = std::fs::read_to_string(format!("/proc/{pid}/net/{name}")) else {
            continue;
        };
        parse_proc_socket_table(&table, protocol, ipv6, &inodes, &mut sockets);
    }
    sockets
}

#[cfg(not(target_os = "linux"))]
fn owned_listener_sockets(_pid: u32) -> BTreeSet<(ListenerProtocol, SocketAddr)> {
    BTreeSet::new()
}

#[cfg(target_os = "linux")]
fn parse_proc_socket_table(
    table: &str,
    protocol: ListenerProtocol,
    ipv6: bool,
    owned_inodes: &BTreeSet<u64>,
    sockets: &mut BTreeSet<(ListenerProtocol, SocketAddr)>,
) {
    for line in table.lines().skip(1) {
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        let Some(state) = fields.get(3) else {
            continue;
        };
        let expected_state = match protocol {
            ListenerProtocol::Tcp => "0A",
            ListenerProtocol::Udp => "07",
        };
        if *state != expected_state {
            continue;
        }
        let Some(inode) = fields.get(9).and_then(|value| value.parse::<u64>().ok()) else {
            continue;
        };
        if !owned_inodes.contains(&inode) {
            continue;
        }
        let Some(address) = fields
            .get(1)
            .and_then(|value| parse_proc_socket_address(value, ipv6))
        else {
            continue;
        };
        sockets.insert((protocol, address));
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_socket_address(value: &str, ipv6: bool) -> Option<SocketAddr> {
    let (address, port) = value.rsplit_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = if ipv6 {
        if address.len() != 32 {
            return None;
        }
        let mut bytes = [0_u8; 16];
        let (chunks, remainder) = address.as_bytes().as_chunks::<8>();
        if !remainder.is_empty() {
            return None;
        }
        for (index, chunk) in chunks.iter().enumerate() {
            let word = u32::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
            bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_ne_bytes());
        }
        IpAddr::V6(Ipv6Addr::from(bytes))
    } else {
        let word = u32::from_str_radix(address, 16).ok()?;
        IpAddr::V4(Ipv4Addr::from(word.to_ne_bytes()))
    };
    Some(SocketAddr::new(ip, port))
}

fn port_remediation(address: SocketAddr, kind: ErrorKind, protocol: &str) -> Vec<String> {
    let mut fixes = vec![format!(
        "sudo ss -ln{}p 'sport = :{}'",
        if protocol == "udp" { "u" } else { "t" },
        address.port()
    )];
    if kind == ErrorKind::PermissionDenied && address.port() < 1024 {
        fixes.push(
            "sudo setcap cap_net_bind_service=+ep \"$(readlink -f \"$(command -v spike)\")\""
                .into(),
        );
    } else if kind == ErrorKind::AddrNotAvailable {
        fixes.push(
            "bind Spike to an address assigned to this host, such as --listen 127.0.0.1".into(),
        );
    } else {
        fixes.push(format!(
            "stop the process holding port {} or configure Spike to use a free port",
            address.port()
        ));
    }
    fixes
}

fn check_dns(
    general: &GeneralSettings,
    dns: &DnsConfig,
    options: &DoctorOptions,
    checks: &mut Vec<DoctorCheck>,
) {
    let plain_raw = general.dns_server.as_deref().unwrap_or_default().trim();
    let encrypted_raw = general
        .encrypted_dns_server
        .as_deref()
        .unwrap_or_default()
        .trim();
    let configured_plain_udp = plain_raw
        .split(',')
        .filter(|part| {
            let part = part.trim();
            !part.is_empty()
                && !part.eq_ignore_ascii_case("system")
                && !part.to_ascii_lowercase().starts_with("tcp://")
        })
        .count();
    let configured_plain_tcp = plain_raw
        .split(',')
        .filter(|part| part.trim().to_ascii_lowercase().starts_with("tcp://"))
        .count();
    let configured_encrypted = encrypted_raw
        .split(',')
        .filter(|part| !part.trim().is_empty())
        .count();
    let tcp_endpoints = dns
        .encrypted
        .iter()
        .filter(|upstream| matches!(upstream, EncryptedUpstream::Tcp { .. }))
        .count();
    let encrypted_endpoints = dns.encrypted.len().saturating_sub(tcp_endpoints);
    let invalid_plain = configured_plain_udp != dns.servers.len();
    let invalid_encrypted = configured_plain_tcp + configured_encrypted != dns.encrypted.len();
    let endpoint_details = || {
        [
            format!("plain_udp_endpoints={}", dns.servers.len()),
            format!("plain_tcp_endpoints={tcp_endpoints}"),
            format!("encrypted_endpoints={encrypted_endpoints}"),
        ]
    };
    if invalid_plain || invalid_encrypted {
        let profile_arg = options
            .profile
            .as_deref()
            .map(|path| format!(" -f {}", shell_quote(path)))
            .unwrap_or_default();
        checks.push(
            DoctorCheck::new(
                "dns.configuration",
                "dns",
                DoctorStatus::Fail,
                "configured DNS endpoints did not produce a runnable resolver",
            )
            .details(endpoint_details())
            .remediation([format!("spike check --strict-general-values{profile_arg}")]),
        );
    } else {
        let insecure_doh = dns.encrypted.iter().any(|upstream| {
            matches!(upstream, EncryptedUpstream::Doh { url } if url.to_ascii_lowercase().starts_with("http://"))
        });
        if insecure_doh {
            checks.push(
                DoctorCheck::new(
                    "dns.configuration",
                    "dns",
                    DoctorStatus::Warning,
                    "an encrypted DNS endpoint uses cleartext HTTP",
                )
                .details(endpoint_details())
                .remediation([
                    "replace every http:// DoH endpoint with its documented https:// URL".into(),
                ]),
            );
        } else {
            checks.push(
                DoctorCheck::new(
                    "dns.configuration",
                    "dns",
                    DoctorStatus::Pass,
                    "DNS resolver configuration is usable",
                )
                .details(endpoint_details()),
            );
        }
    }

    let uses_system = dns.servers.is_empty() && dns.encrypted.is_empty();
    if !uses_system {
        checks.push(DoctorCheck::new(
            "dns.system-resolver",
            "dns",
            DoctorStatus::Skipped,
            "explicit DNS upstreams do not require /etc/resolv.conf",
        ));
        return;
    }
    match std::fs::read_to_string("/etc/resolv.conf") {
        Ok(contents) if contents.lines().any(is_nameserver_line) => checks.push(
            DoctorCheck::new(
                "dns.system-resolver",
                "dns",
                DoctorStatus::Pass,
                "system resolver has at least one nameserver",
            ),
        ),
        Ok(_) => checks.push(
            DoctorCheck::new(
                "dns.system-resolver",
                "dns",
                DoctorStatus::Fail,
                "/etc/resolv.conf has no nameserver",
            )
            .remediation([
                "resolvectl status".into(),
                "configure a nameserver through systemd-resolved, NetworkManager, or the container runtime".into(),
            ]),
        ),
        Err(error) => checks.push(
            DoctorCheck::new(
                "dns.system-resolver",
                "dns",
                DoctorStatus::Fail,
                "/etc/resolv.conf is not readable",
            )
            .details([error.to_string()])
            .remediation([
                "ls -l /etc/resolv.conf".into(),
                "mount a readable resolv.conf into the container or configure explicit dns-server endpoints".into(),
            ]),
        ),
    }
}

fn is_nameserver_line(line: &str) -> bool {
    line.trim_start()
        .strip_prefix("nameserver")
        .is_some_and(|rest| rest.starts_with(char::is_whitespace))
}

fn check_certificates(profile: &Profile, general: &GeneralSettings, checks: &mut Vec<DoctorCheck>) {
    if webpki_roots::TLS_SERVER_ROOTS.is_empty() {
        checks.push(
            DoctorCheck::new(
                "certificate.trust-roots",
                "certificate",
                DoctorStatus::Fail,
                "the compiled TLS trust root bundle is empty",
            )
            .remediation(["reinstall Spike from an official release artifact".into()]),
        );
    } else {
        checks.push(
            DoctorCheck::new(
                "certificate.trust-roots",
                "certificate",
                DoctorStatus::Pass,
                "compiled Mozilla TLS trust roots are available",
            )
            .details([format!("roots={}", webpki_roots::TLS_SERVER_ROOTS.len())]),
        );
    }

    let skip_count = count_skipped_certificate_checks(profile)
        + usize::from(general.encrypted_dns_skip_cert_verify);
    if skip_count == 0 {
        checks.push(DoctorCheck::new(
            "certificate.verification",
            "certificate",
            DoctorStatus::Pass,
            "TLS certificate verification is enabled",
        ));
    } else {
        checks.push(
            DoctorCheck::new(
                "certificate.verification",
                "certificate",
                DoctorStatus::Warning,
                "one or more TLS connections disable certificate verification",
            )
            .details([format!("disabled_verification_occurrences={skip_count}")])
            .remediation([
                "remove skip-cert-verify options and configure the correct SNI or a publicly trusted certificate".into(),
            ]),
        );
    }
}

fn count_skipped_certificate_checks(profile: &Profile) -> usize {
    const NAMES: &[&str] = &[
        "skip-cert-verify",
        "skip-server-cert-verify",
        "skip-common-name-verify",
    ];
    profile
        .sections
        .iter()
        .flat_map(|section| &section.entries)
        .filter(|entry| match entry {
            Entry::Named { body, .. } => body.split(',').any(|parameter| {
                parameter.split_once('=').is_some_and(|(key, value)| {
                    NAMES
                        .iter()
                        .any(|name| key.trim().eq_ignore_ascii_case(name))
                        && is_truthy(value)
                })
            }),
            _ => false,
        })
        .count()
}

fn check_api(profile: &Profile, plan: &ListenPlan, checks: &mut Vec<DoctorCheck>) {
    let Some(port) = plan.api_port else {
        if profile_has_general_key(profile, "http-api")
            || profile_has_general_key(profile, "external-controller-access")
        {
            checks.push(
                DoctorCheck::new(
                    "api.security",
                    "api",
                    DoctorStatus::Fail,
                    "configured control API did not produce a valid listener",
                )
                .remediation([
                    "set http-api to password@127.0.0.1:<port> and rerun spike doctor".into(),
                ]),
            );
        } else {
            checks.push(DoctorCheck::new(
                "api.security",
                "api",
                DoctorStatus::Skipped,
                "control API is disabled",
            ));
        }
        return;
    };
    let Some(address) = parse_socket_addr(&plan.api_host, port) else {
        checks.push(
            DoctorCheck::new(
                "api.security",
                "api",
                DoctorStatus::Fail,
                "control API address cannot be evaluated",
            )
            .remediation([
                "set http-api to password@127.0.0.1:<port> or use --listen 127.0.0.1".into(),
            ]),
        );
        return;
    };
    let authenticated = plan.api_authenticated();
    if !address.ip().is_loopback() && !authenticated {
        checks.push(
            DoctorCheck::new(
                "api.security",
                "api",
                DoctorStatus::Fail,
                "control API is exposed off-loopback without authentication",
            )
            .details([format!("bind={address}")])
            .remediation([
                "set http-api to <strong-password>@127.0.0.1:<port> and use an authenticated reverse proxy for remote access".into(),
            ]),
        );
    } else if profile_general_key_is_truthy(profile, "http-api-tls") {
        match crate::runtime::snapshot::control_tls::control_tls_config(profile, address) {
            Ok(Some(_)) => checks.push(
                DoctorCheck::new(
                    "api.security",
                    "api",
                    DoctorStatus::Pass,
                    "control API TLS is enabled",
                )
                .details([format!("bind={address}")])
                .details(["certificate_source=mitm_ca".into()]),
            ),
            Ok(None) => unreachable!("truthy http-api-tls did not enable TLS"),
            Err(error) => checks.push(
                DoctorCheck::new(
                    "api.security",
                    "api",
                    DoctorStatus::Fail,
                    "control API TLS identity is invalid",
                )
                .details([format!("bind={address}"), format!("error={error}")])
                .remediation([
                    "configure a valid password-protected PKCS#12 CA with [MITM] ca-p12/ca-passphrase or ca-keystore-name".into(),
                ]),
            ),
        }
    } else if address.ip().is_loopback() {
        checks.push(DoctorCheck::new(
            "api.security",
            "api",
            DoctorStatus::Pass,
            if authenticated {
                "control API is loopback-only and authenticated"
            } else {
                "unauthenticated control API is loopback-only"
            },
        ));
    } else {
        checks.push(
            DoctorCheck::new(
                "api.security",
                "api",
                DoctorStatus::Warning,
                "authenticated control API is exposed over cleartext HTTP",
            )
            .details([format!("bind={address}")])
            .remediation([
                "bind the API to 127.0.0.1 and terminate TLS at an authenticated reverse proxy"
                    .into(),
            ]),
        );
    }
}

fn check_linux(
    privileged_ports: &[u16],
    gateway: bool,
    ipv6_gateway: bool,
    checks: &mut Vec<DoctorCheck>,
) {
    if !cfg!(target_os = "linux") {
        for (id, summary) in [
            ("linux.tun", "/dev/net/tun is only checked on Linux"),
            (
                "linux.cap-net-bind-service",
                "Linux network bind capability is not available on this platform",
            ),
            (
                "linux.cap-net-admin",
                "Linux network administration capability is not available on this platform",
            ),
            (
                "linux.route-table",
                "Linux route table is not available on this platform",
            ),
            (
                "linux.ip-command",
                "the ip command is only required on Linux",
            ),
            (
                "linux.nft-command",
                "the nft command is only required on Linux",
            ),
            (
                "linux.ip-forward",
                "IPv4 forwarding is only checked on Linux",
            ),
            (
                "linux.ipv6-forward",
                "IPv6 forwarding is only checked on Linux",
            ),
            (
                "linux.rp-filter",
                "IPv4 reverse-path filtering is only checked on Linux",
            ),
        ] {
            checks.push(DoctorCheck::new(
                id,
                "linux",
                DoctorStatus::Skipped,
                summary,
            ));
        }
        return;
    }

    check_tun(gateway, checks);
    check_capabilities(privileged_ports, gateway, checks);
    check_route_table(gateway, checks);
    check_command(
        "linux.ip-command",
        "ip",
        gateway,
        [
            "sudo apt-get install -y iproute2",
            "sudo dnf install -y iproute",
        ],
        checks,
    );
    check_command(
        "linux.nft-command",
        "nft",
        gateway,
        [
            "sudo apt-get install -y nftables",
            "sudo dnf install -y nftables",
        ],
        checks,
    );
    check_ip_forward(gateway, checks);
    check_ipv6_forward(ipv6_gateway, checks);
    check_reverse_path_filter(gateway, checks);
}

fn check_tun(gateway: bool, checks: &mut Vec<DoctorCheck>) {
    match OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
    {
        Ok(file) => {
            drop(file);
            checks.push(DoctorCheck::new(
                "linux.tun",
                "linux",
                DoctorStatus::Pass,
                "/dev/net/tun can be opened for reading and writing",
            ));
        }
        Err(error) => checks.push(
            DoctorCheck::new(
                "linux.tun",
                "linux",
                gateway_status(gateway),
                "/dev/net/tun is unavailable to Spike",
            )
            .details([error.to_string()])
            .remediation([
                "sudo modprobe tun".into(),
                "docker run --device=/dev/net/tun --cap-add=NET_ADMIN ...".into(),
            ]),
        ),
    }
}

fn check_capabilities(privileged_ports: &[u16], gateway: bool, checks: &mut Vec<DoctorCheck>) {
    let status = std::fs::read_to_string("/proc/self/status");
    let capabilities = status
        .as_deref()
        .ok()
        .and_then(parse_effective_capabilities);

    if privileged_ports.is_empty() {
        checks.push(DoctorCheck::new(
            "linux.cap-net-bind-service",
            "linux",
            DoctorStatus::Skipped,
            "no listener uses a privileged port",
        ));
    } else {
        let unprivileged_start = read_u16("/proc/sys/net/ipv4/ip_unprivileged_port_start");
        let min_port = privileged_ports.iter().copied().min().unwrap_or(1024);
        let allowed_without_capability = unprivileged_start.is_some_and(|start| min_port >= start);
        if capabilities.is_some_and(|caps| capability_is_set(caps, 10))
            || allowed_without_capability
        {
            checks.push(
                DoctorCheck::new(
                    "linux.cap-net-bind-service",
                    "linux",
                    DoctorStatus::Pass,
                    "privileged listener ports are permitted",
                )
                .details([format!("ports={}", join_ports(privileged_ports))]),
            );
        } else {
            checks.push(
                DoctorCheck::new(
                    "linux.cap-net-bind-service",
                    "linux",
                    DoctorStatus::Fail,
                    "CAP_NET_BIND_SERVICE is missing for privileged listener ports",
                )
                .details([format!("ports={}", join_ports(privileged_ports))])
                .remediation([
                    "sudo setcap cap_net_bind_service=+ep \"$(readlink -f \"$(command -v spike)\")\"".into(),
                    "or configure all Spike listeners on ports 1024 or higher".into(),
                ]),
            );
        }
    }

    if capabilities.is_some_and(|caps| capability_is_set(caps, 12)) {
        checks.push(DoctorCheck::new(
            "linux.cap-net-admin",
            "linux",
            DoctorStatus::Pass,
            "CAP_NET_ADMIN is available",
        ));
    } else {
        checks.push(
            DoctorCheck::new(
                "linux.cap-net-admin",
                "linux",
                gateway_status(gateway),
                "CAP_NET_ADMIN is unavailable",
            )
            .remediation([
                "docker run --cap-add=NET_ADMIN --device=/dev/net/tun ...".into(),
                "for systemd, add AmbientCapabilities=CAP_NET_ADMIN and CapabilityBoundingSet=CAP_NET_ADMIN".into(),
            ]),
        );
    }
}

fn check_route_table(gateway: bool, checks: &mut Vec<DoctorCheck>) {
    match std::fs::File::open("/proc/net/route") {
        Ok(file) => {
            drop(file);
            checks.push(DoctorCheck::new(
                "linux.route-table",
                "linux",
                DoctorStatus::Pass,
                "kernel IPv4 route table is readable",
            ));
        }
        Err(error) => checks.push(
            DoctorCheck::new(
                "linux.route-table",
                "linux",
                gateway_status(gateway),
                "kernel IPv4 route table is not readable",
            )
            .details([error.to_string()])
            .remediation([
                "mount procfs at /proc inside the container and verify /proc/net/route is readable"
                    .into(),
            ]),
        ),
    }
}

fn check_command<const N: usize>(
    id: &str,
    command: &str,
    gateway: bool,
    remediation: [&str; N],
    checks: &mut Vec<DoctorCheck>,
) {
    if let Some(path) = find_command(command) {
        checks.push(
            DoctorCheck::new(
                id,
                "linux",
                DoctorStatus::Pass,
                format!("{command} command is installed"),
            )
            .details([path.display().to_string()]),
        );
    } else {
        checks.push(
            DoctorCheck::new(
                id,
                "linux",
                gateway_status(gateway),
                format!("{command} command is not installed"),
            )
            .remediation(remediation.into_iter().map(str::to_string)),
        );
    }
}

fn check_ip_forward(gateway: bool, checks: &mut Vec<DoctorCheck>) {
    match std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward") {
        Ok(value) if value.trim() == "1" => checks.push(DoctorCheck::new(
            "linux.ip-forward",
            "linux",
            DoctorStatus::Pass,
            "IPv4 forwarding is enabled",
        )),
        Ok(_) => checks.push(
            DoctorCheck::new(
                "linux.ip-forward",
                "linux",
                gateway_status(gateway),
                "IPv4 forwarding is disabled",
            )
            .remediation([
                "sudo sysctl -w net.ipv4.ip_forward=1".into(),
                "persist net.ipv4.ip_forward=1 in /etc/sysctl.d/90-spike.conf for gateway deployments".into(),
            ]),
        ),
        Err(error) => checks.push(
            DoctorCheck::new(
                "linux.ip-forward",
                "linux",
                gateway_status(gateway),
                "IPv4 forwarding state could not be read",
            )
            .details([error.to_string()])
            .remediation([
                "mount procfs at /proc and run sysctl net.ipv4.ip_forward".into(),
            ]),
        ),
    }
}

fn check_ipv6_forward(required: bool, checks: &mut Vec<DoctorCheck>) {
    if !required {
        checks.push(DoctorCheck::new(
            "linux.ipv6-forward",
            "linux",
            DoctorStatus::Skipped,
            "IPv6 gateway forwarding is not requested",
        ));
        return;
    }

    match std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding") {
        Ok(value) if value.trim() == "1" => checks.push(DoctorCheck::new(
            "linux.ipv6-forward",
            "linux",
            DoctorStatus::Pass,
            "IPv6 forwarding is enabled",
        )),
        Ok(_) => checks.push(
            DoctorCheck::new(
                "linux.ipv6-forward",
                "linux",
                DoctorStatus::Fail,
                "IPv6 forwarding is disabled",
            )
            .remediation([
                "sudo sysctl -w net.ipv6.conf.all.forwarding=1".into(),
                "persist net.ipv6.conf.all.forwarding=1 in /etc/sysctl.d/90-spike.conf for IPv6 gateway deployments".into(),
            ]),
        ),
        Err(error) => checks.push(
            DoctorCheck::new(
                "linux.ipv6-forward",
                "linux",
                DoctorStatus::Fail,
                "IPv6 forwarding state could not be read",
            )
            .details([error.to_string()])
            .remediation([
                "mount procfs at /proc and run sysctl net.ipv6.conf.all.forwarding".into(),
            ]),
        ),
    }
}

fn check_reverse_path_filter(gateway: bool, checks: &mut Vec<DoctorCheck>) {
    let all_path = "/proc/sys/net/ipv4/conf/all/rp_filter";
    let default_path = "/proc/sys/net/ipv4/conf/default/rp_filter";
    let all = match std::fs::read_to_string(all_path) {
        Ok(value) => value,
        Err(error) => {
            checks.push(reverse_path_filter_read_error(gateway, all_path, error));
            return;
        }
    };
    let default = match std::fs::read_to_string(default_path) {
        Ok(value) => value,
        Err(error) => {
            checks.push(reverse_path_filter_read_error(gateway, default_path, error));
            return;
        }
    };
    checks.push(reverse_path_filter_check(gateway, &all, &default));
}

fn reverse_path_filter_check(gateway: bool, all: &str, default: &str) -> DoctorCheck {
    let all = parse_reverse_path_filter_mode(all, "net.ipv4.conf.all.rp_filter");
    let default = parse_reverse_path_filter_mode(default, "net.ipv4.conf.default.rp_filter");
    match (all, default) {
        (Ok(all), Ok(default)) if all != 1 && default != 1 => DoctorCheck::new(
            "linux.rp-filter",
            "linux",
            DoctorStatus::Pass,
            "IPv4 reverse-path filtering permits asymmetric TUN gateway replies",
        )
        .details([format!("all={all}"), format!("default={default}")]),
        (Ok(all), Ok(default)) => DoctorCheck::new(
            "linux.rp-filter",
            "linux",
            gateway_status(gateway),
            "strict IPv4 reverse-path filtering can drop TUN gateway replies",
        )
        .details([format!("all={all}"), format!("default={default}")])
        .remediation(reverse_path_filter_remediation()),
        (all, default) => DoctorCheck::new(
            "linux.rp-filter",
            "linux",
            gateway_status(gateway),
            "IPv4 reverse-path filtering mode is invalid",
        )
        .details(
            [all.err(), default.err()]
                .into_iter()
                .flatten()
                .map(|error| error.to_string()),
        )
        .remediation(reverse_path_filter_remediation()),
    }
}

fn reverse_path_filter_read_error(gateway: bool, path: &str, error: std::io::Error) -> DoctorCheck {
    DoctorCheck::new(
        "linux.rp-filter",
        "linux",
        gateway_status(gateway),
        "IPv4 reverse-path filtering state could not be read",
    )
    .details([format!("{path}: {error}")])
    .remediation(reverse_path_filter_remediation())
}

fn reverse_path_filter_remediation() -> Vec<String> {
    vec![
        "sudo sysctl -w net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0"
            .into(),
        "persist non-strict rp_filter values (0 or 2) in /etc/sysctl.d/90-spike.conf for IPv4 TUN gateway deployments"
            .into(),
    ]
}

fn gateway_status(required: bool) -> DoctorStatus {
    if required {
        DoctorStatus::Fail
    } else {
        DoctorStatus::Warning
    }
}

fn summarize(checks: &[DoctorCheck]) -> DoctorSummary {
    let mut summary = DoctorSummary::default();
    for check in checks {
        match check.status {
            DoctorStatus::Pass => summary.passed += 1,
            DoctorStatus::Warning => summary.warnings += 1,
            DoctorStatus::Fail => summary.failures += 1,
            DoctorStatus::Skipped => summary.skipped += 1,
        }
    }
    summary
}

fn minimal_profile() -> Profile {
    parse_str(
        "[Rule]\nFINAL,DIRECT\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .expect("built-in doctor profile must parse")
}

fn parse_socket_addr(host: &str, port: u16) -> Option<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    format!("{host}:{port}").parse().ok()
}

fn profile_general_key_is_truthy(profile: &Profile, wanted: &str) -> bool {
    profile
        .sections_named("General")
        .flat_map(|section| &section.entries)
        .any(|entry| {
            matches!(
                entry,
                Entry::KeyValue { key, value, .. }
                    if key.eq_ignore_ascii_case(wanted) && is_truthy(value)
            )
        })
}

fn profile_has_general_key(profile: &Profile, wanted: &str) -> bool {
    profile
        .sections_named("General")
        .flat_map(|section| &section.entries)
        .any(|entry| {
            matches!(entry, Entry::KeyValue { key, .. } if key.eq_ignore_ascii_case(wanted))
        })
}

fn is_truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "true" | "yes" | "on" | "1"
    )
}

fn shell_quote(path: &Path) -> String {
    let value = path.to_string_lossy();
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

fn find_command(command: &str) -> Option<PathBuf> {
    let mut directories = std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).collect::<Vec<_>>())
        .unwrap_or_default();
    directories.extend([PathBuf::from("/usr/sbin"), PathBuf::from("/sbin")]);
    directories
        .into_iter()
        .map(|directory| directory.join(command))
        .find(|path| is_executable_file(path))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        metadata.is_file()
    }
}

fn parse_effective_capabilities(status: &str) -> Option<u64> {
    let value = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))?
        .trim();
    u64::from_str_radix(value, 16).ok()
}

fn capability_is_set(capabilities: u64, bit: u32) -> bool {
    capabilities & (1_u64 << bit) != 0
}

fn read_u16(path: &str) -> Option<u16> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn join_ports(ports: &[u16]) -> String {
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_listener_lists_fail_security_diagnostics_without_echoing_input() {
        for value in [
            "127.0.0.1:18080,",
            "127.0.0.1:18080,proxy.example.test:18081",
            "mock-secret@proxy.example.test:18080",
        ] {
            let profile = crate::profile::parse_str(
                &format!("[General]\nhttp-listen={value}\n"),
                &ParseOptions::default(),
            )
            .unwrap();
            let plan =
                ListenPlan::from_profile_and_overrides(&profile, None, None, None, None, None);
            let mut checks = Vec::new();
            check_data_listener_security(&plan, false, false, &mut checks);
            assert_eq!(checks.len(), 1);
            assert_eq!(checks[0].status, DoctorStatus::Fail);
            assert!(
                !serde_json::to_string(&checks)
                    .unwrap()
                    .contains("mock-secret")
            );
        }
    }

    #[test]
    fn report_summary_counts_every_status() {
        let checks = vec![
            DoctorCheck::new("a", "test", DoctorStatus::Pass, "pass"),
            DoctorCheck::new("b", "test", DoctorStatus::Warning, "warn")
                .remediation(["fix".into()]),
            DoctorCheck::new("c", "test", DoctorStatus::Fail, "fail").remediation(["fix".into()]),
            DoctorCheck::new("d", "test", DoctorStatus::Skipped, "skip"),
        ];
        assert_eq!(
            summarize(&checks),
            DoctorSummary {
                passed: 1,
                warnings: 1,
                failures: 1,
                skipped: 1,
            }
        );
    }

    #[test]
    fn parses_linux_capability_field() {
        let status = "Name:\tspike\nUid:\t1000\t1001\t1000\t1000\nCapEff:\t0000000000001400\n";
        let capabilities = parse_effective_capabilities(status).unwrap();
        assert!(capability_is_set(capabilities, 10));
        assert!(capability_is_set(capabilities, 12));
        assert!(!capability_is_set(capabilities, 13));
    }

    #[test]
    fn detects_certificate_verification_bypasses_without_exposing_values() {
        let profile = parse_str(
            "[Proxy]\nA = trojan, example.com, 443, password=secret, skip-cert-verify=true\nB = https, example.com, 443, skip-cert-verify=false\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(count_skipped_certificate_checks(&profile), 1);
    }

    #[test]
    fn rejects_partially_invalid_dns_endpoint_lists() {
        let profile = minimal_profile();
        let general = GeneralSettings {
            dns_server: Some("127.0.0.1,not-an-address".into()),
            ..Default::default()
        };
        let dns = DnsConfig::from_general(&profile, &general);
        let mut checks = Vec::new();
        check_dns(&general, &dns, &DoctorOptions::default(), &mut checks);
        assert_eq!(checks[0].status, DoctorStatus::Fail);
        assert!(checks[0].summary.contains("did not produce"));
    }

    #[test]
    fn accepts_plain_tcp_dns_endpoints() {
        let profile = minimal_profile();
        let general = GeneralSettings {
            dns_server: Some("192.0.2.53,tcp://dns.example.test:5353".into()),
            ..Default::default()
        };
        let dns = DnsConfig::from_general(&profile, &general);
        let mut checks = Vec::new();
        check_dns(&general, &dns, &DoctorOptions::default(), &mut checks);
        assert_eq!(checks[0].status, DoctorStatus::Pass);
        assert!(
            checks[0]
                .details
                .iter()
                .any(|detail| detail == "plain_tcp_endpoints=1")
        );
    }

    #[test]
    fn shell_quotes_single_quotes() {
        assert_eq!(
            shell_quote(Path::new("/tmp/profile's.conf")),
            "'/tmp/profile'\"'\"'s.conf'"
        );
    }

    #[test]
    fn exposed_unauthenticated_api_fails_even_when_tls_was_requested() {
        let profile = parse_str(
            "[General]\nhttp-api = 0.0.0.0:6170\nhttp-api-tls = true\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let plan =
            ListenPlan::from_profile_and_cli(&profile, "127.0.0.1", Some(0), None, None, None);
        let mut checks = Vec::new();
        check_api(&profile, &plan, &mut checks);
        assert_eq!(checks[0].status, DoctorStatus::Fail);
        assert!(checks[0].summary.contains("without authentication"));
        assert!(!checks[0].remediation.is_empty());
    }

    #[test]
    fn malformed_configured_api_is_not_treated_as_disabled() {
        let profile = parse_str(
            "[General]\nhttp-api = invalid\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let plan =
            ListenPlan::from_profile_and_cli(&profile, "127.0.0.1", Some(0), None, None, None);
        let mut checks = Vec::new();
        check_api(&profile, &plan, &mut checks);
        assert_eq!(checks[0].status, DoctorStatus::Fail);
        assert!(checks[0].summary.contains("did not produce"));
    }

    #[test]
    fn gateway_mode_promotes_linux_prerequisites_to_failures() {
        assert_eq!(gateway_status(false), DoctorStatus::Warning);
        assert_eq!(gateway_status(true), DoctorStatus::Fail);
    }

    #[test]
    fn ipv6_forwarding_is_skipped_when_the_capture_plan_is_ipv4_only() {
        let mut checks = Vec::new();
        check_ipv6_forward(false, &mut checks);
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].id, "linux.ipv6-forward");
        assert_eq!(checks[0].status, DoctorStatus::Skipped);
    }

    #[test]
    fn gateway_mode_rejects_strict_reverse_path_filtering() {
        let strict = reverse_path_filter_check(true, "1\n", "0\n");
        assert_eq!(strict.id, "linux.rp-filter");
        assert_eq!(strict.status, DoctorStatus::Fail);
        assert!(!strict.remediation.is_empty());

        let loose = reverse_path_filter_check(true, "0\n", "2\n");
        assert_eq!(loose.status, DoctorStatus::Pass);
    }

    #[test]
    fn all_concerns_have_remediation() {
        let mut checks = vec![check_platform(false)];
        check_ip_forward(false, &mut checks);
        check_ipv6_forward(false, &mut checks);
        check_reverse_path_filter(false, &mut checks);
        for check in checks {
            if matches!(check.status, DoctorStatus::Warning | DoctorStatus::Fail) {
                assert!(!check.remediation.is_empty(), "{}", check.id);
            }
        }
    }
}
