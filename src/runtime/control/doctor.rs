//! Read-only diagnostics for Linux headless deployments.

use crate::profile::{Entry, ParseOptions, Profile, ValidateOptions, parse_str, validate};
use crate::runtime::ProxyAuth;
use crate::runtime::capture::gateway::parse_reverse_path_filter_mode;
use crate::runtime::capture::{CaptureIpv6Mode, CapturePlanReport};
use crate::runtime::compat::compat_report;
use crate::runtime::directories::{RuntimeDirectories, probe_writable_directory};
use crate::runtime::dns::{DnsConfig, EncryptedUpstream};
use crate::runtime::general::GeneralSettings;
use crate::runtime::listen::{ListenPlan, ListenerOverrides};

use serde::Serialize;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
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
    pub api_listen: Option<String>,
    pub disable_control_listener: bool,
    pub api_token_configured: bool,
    pub wifi_access: Option<bool>,
    pub wifi_http_port: Option<u16>,
    pub proxy_auth: Option<ProxyAuth>,
    /// Treat Linux gateway prerequisites as required instead of advisory.
    pub gateway: bool,
    /// The supervisor will attempt to enable forwarding during gateway startup.
    pub startup_ensure_forwarding: bool,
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
    let plan = ListenPlan::from_profile_and_startup(
        profile,
        &ListenerOverrides {
            host: options.listen.clone(),
            mixed_port: options.mixed_port,
            http_port: options.http_port,
            socks_port: options.socks_port,
            api_port: options.api_port,
            api_host: options.api_listen.clone(),
            disable_control_listener: options.disable_control_listener,
            wifi_access: options.wifi_access,
            wifi_http_port: options.wifi_http_port,
            ..Default::default()
        },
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
    check_api(profile, &plan, &options, &mut checks);
    let ipv6_gateway = options.gateway
        && capture_plan
            .as_ref()
            .and_then(|report| report.plan.as_ref())
            .is_some_and(|plan| plan.ipv6.mode != CaptureIpv6Mode::Off);
    check_linux(&privileged_ports, &options, ipv6_gateway, &mut checks);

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
            yaml_config: true,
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

mod linux;
mod ports;
#[cfg(test)]
mod tests;

use linux::check_linux;
#[cfg(test)]
use linux::{
    check_ip_forward, check_ipv6_forward, check_reverse_path_filter, gateway_status,
    reverse_path_filter_check,
};
use ports::{ListenerOwner, check_data_listener_security, check_ports};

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

fn check_api(
    profile: &Profile,
    plan: &ListenPlan,
    options: &DoctorOptions,
    checks: &mut Vec<DoctorCheck>,
) {
    let Some(port) = plan.api_port else {
        if !options.disable_control_listener
            && (profile_has_general_key(profile, "http-api")
                || profile_has_general_key(profile, "external-controller-access"))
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
    let authenticated = options.api_token_configured || plan.api_authenticated();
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
