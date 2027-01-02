//! Auditable nftables TPROXY planning and dual-stack runtime sockets.

use crate::profile::Profile;
use crate::runtime::capture::gateway::GatewayPlan;
use crate::runtime::capture::{CaptureIpv6Mode, CapturePlanIssue, CapturePlanReport};
use crate::runtime::dns::has_wildcard_hijack_binds;
use crate::runtime::general::GeneralSettings;
#[cfg(not(target_os = "linux"))]
use anyhow::bail;
use anyhow::{Result, ensure};
use serde::Serialize;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};
#[cfg(target_os = "linux")]
use std::net::{SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use tokio::net::{TcpListener, UdpSocket};

/// Version of the machine-readable `spike tproxy-plan --json` contract.
pub const TPROXY_PLAN_SCHEMA_VERSION: u32 = 3;
pub const DEFAULT_TPROXY_PORT: u16 = 6154;
pub const DEFAULT_TPROXY_MARK: u32 = 0x0053_504b;
pub const DEFAULT_TPROXY_ROUTE_TABLE: u32 = 20_261;
pub const DEFAULT_TPROXY_RULE_PRIORITY: u32 = 10_000;
pub(crate) const TPROXY_ROUTE_PROTOCOL: u8 = 242;
pub(crate) const TPROXY_MARK_MASK: u32 = u32::MAX;
const LAST_POLICY_PRIORITY: u32 = 32_765;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TproxyMode {
    #[default]
    Manual,
    Managed,
}

impl TproxyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Managed => "managed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TproxyConfig {
    pub port: u16,
    pub dns_redirect_port: Option<u16>,
    pub mark: u32,
    pub route_table: u32,
    pub rule_priority: u32,
    pub mode: TproxyMode,
}

impl Default for TproxyConfig {
    fn default() -> Self {
        Self {
            port: DEFAULT_TPROXY_PORT,
            dns_redirect_port: None,
            mark: DEFAULT_TPROXY_MARK,
            route_table: DEFAULT_TPROXY_ROUTE_TABLE,
            rule_priority: DEFAULT_TPROXY_RULE_PRIORITY,
            mode: TproxyMode::Manual,
        }
    }
}

impl TproxyConfig {
    pub fn validate(self) -> Result<()> {
        ensure!(self.port != 0, "TPROXY listener port must be non-zero");
        if let Some(port) = self.dns_redirect_port {
            ensure!(port != 0, "TPROXY DNS redirect port must be non-zero");
            ensure!(
                port != self.port,
                "TPROXY DNS redirect port must differ from the transparent listener port"
            );
            ensure!(
                self.mode == TproxyMode::Managed,
                "TPROXY DNS redirect requires managed mode"
            );
        }
        ensure!(self.mark != 0, "TPROXY packet mark must be non-zero");
        ensure!(
            self.route_table > 0 && !matches!(self.route_table, 253..=255),
            "TPROXY route table must be non-zero and must not replace Linux default/main/local tables"
        );
        ensure!(
            (1..=LAST_POLICY_PRIORITY).contains(&self.rule_priority),
            "TPROXY policy-rule priority must be between 1 and {LAST_POLICY_PRIORITY}"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TproxyPlanReport {
    pub schema_version: u32,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<TproxyPlan>,
    pub issues: Vec<CapturePlanIssue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TproxyPlan {
    pub owner: String,
    pub effective_uid: u32,
    pub listener_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_redirect_port: Option<u16>,
    pub ipv6_enabled: bool,
    pub included_routes: Vec<String>,
    pub excluded_routes: Vec<String>,
    pub ipv6_included_routes: Vec<String>,
    pub ipv6_excluded_routes: Vec<String>,
    pub gateway: GatewayPlan,
    pub nftables: TproxyNftPlan,
    pub policy_routing: TproxyPolicyRoutingPlan,
    #[serde(skip)]
    pub(crate) profile_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TproxyNftPlan {
    pub family: String,
    pub table: String,
    pub comment: String,
    pub script: String,
    pub rollback_command: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TproxyPolicyRoutingPlan {
    pub mark: u32,
    pub mask: u32,
    pub table: u32,
    pub priority: u32,
    pub protocol: u8,
    pub apply_commands: Vec<String>,
    pub rollback_commands: Vec<String>,
}

impl TproxyPlanReport {
    /// Compile a dual-stack TPROXY plan without changing nftables or policy routes.
    ///
    /// Requirement and platform markers deliberately retain the capture
    /// compiler's current non-evaluated behavior.
    pub fn compile(
        profile: &Profile,
        profile_path: &Path,
        config: TproxyConfig,
        gateway: &GatewayPlan,
        effective_uid: u32,
    ) -> Self {
        let kernel_supports_ipv6 = tproxy_kernel_supports_ipv6();
        Self::compile_with_ipv6_availability(
            profile,
            profile_path,
            config,
            gateway,
            effective_uid,
            kernel_supports_ipv6,
        )
    }

    fn compile_with_ipv6_availability(
        profile: &Profile,
        profile_path: &Path,
        config: TproxyConfig,
        gateway: &GatewayPlan,
        effective_uid: u32,
        kernel_supports_ipv6: bool,
    ) -> Self {
        let mut issues = Vec::new();
        if let Err(error) = config.validate() {
            issues.push(CapturePlanIssue {
                key: "tproxy".into(),
                line: 0,
                value: "runtime options".into(),
                message: error.to_string(),
            });
        }
        let capture = CapturePlanReport::compile(profile);
        issues.extend(capture.issues);
        let Some(capture) = capture.plan else {
            return Self {
                schema_version: TPROXY_PLAN_SCHEMA_VERSION,
                ok: false,
                plan: None,
                issues,
            };
        };
        let ipv6_enabled = resolve_tproxy_ipv6_enabled(capture.ipv6.mode, kernel_supports_ipv6);
        if capture.ipv6.mode == CaptureIpv6Mode::Auto && !ipv6_enabled {
            tracing::info!(
                "ipv6-vif=auto left TPROXY IPv6 disabled because the kernel does not support IPv6"
            );
        }
        let mut ipv6_dns_redirect_enabled = ipv6_enabled && config.dns_redirect_port.is_some();
        if let Some(port) = config.dns_redirect_port {
            let general = GeneralSettings::from_profile(profile);
            let has_ipv4_hijack =
                has_wildcard_hijack_binds(general.hijack_dns.as_deref(), port, false);
            let has_dual_hijack =
                has_wildcard_hijack_binds(general.hijack_dns.as_deref(), port, true);
            if !has_ipv4_hijack {
                issues.push(CapturePlanIssue {
                    key: "hijack-dns".into(),
                    line: 0,
                    value: format!("redirect to :{port}"),
                    message: if ipv6_enabled {
                        format!(
                            "managed TPROXY DNS redirect requires wildcard hijack listeners on 0.0.0.0:{port} and [::]:{port}"
                        )
                    } else {
                        format!(
                            "managed TPROXY DNS redirect requires a wildcard hijack listener on 0.0.0.0:{port}"
                        )
                    },
                });
            } else if ipv6_enabled && !has_dual_hijack {
                if capture.ipv6.mode == CaptureIpv6Mode::Auto {
                    tracing::warn!(
                        port,
                        "ipv6-vif=auto detected kernel IPv6 support, but hijack-dns has no wildcard [::]:{port} listener; skipping IPv6 DNS redirect rules while keeping IPv6 TPROXY active (add `[::]:{port}` to hijack-dns to enable IPv6 DNS redirect)"
                    );
                    ipv6_dns_redirect_enabled = false;
                } else {
                    issues.push(CapturePlanIssue {
                        key: "hijack-dns".into(),
                        line: 0,
                        value: format!("redirect to :{port}"),
                        message: format!(
                            "managed TPROXY DNS redirect requires wildcard hijack listeners on 0.0.0.0:{port} and [::]:{port}"
                        ),
                    });
                }
            }
        }
        if !issues.is_empty() {
            return Self {
                schema_version: TPROXY_PLAN_SCHEMA_VERSION,
                ok: false,
                plan: None,
                issues,
            };
        }

        let owner = tproxy_owner_id(profile_path, config, effective_uid);
        let table = format!("spike_{}", &owner[..16]);
        let comment = format!("spike:{owner}");
        let script = render_nft_script(
            &table,
            &comment,
            config,
            effective_uid,
            gateway,
            TproxyCaptureRoutes {
                ipv4_included: &capture.ipv4.included_routes,
                ipv4_excluded: &capture.ipv4.excluded_routes,
                ipv6: ipv6_enabled.then_some((
                    capture.ipv6.included_routes.as_slice(),
                    capture.ipv6.excluded_routes.as_slice(),
                )),
                ipv6_dns_redirect: ipv6_dns_redirect_enabled,
            },
        );
        let mark = format_mark(config.mark);
        let mask = format_mark(TPROXY_MARK_MASK);
        let route = format!(
            "ip -4 route add table {} local 0.0.0.0/0 dev lo proto {}",
            config.route_table, TPROXY_ROUTE_PROTOCOL
        );
        let rule = format!(
            "ip -4 rule add priority {} fwmark {mark}/{mask} lookup {} protocol {}",
            config.rule_priority, config.route_table, TPROXY_ROUTE_PROTOCOL
        );
        let mut apply_commands = vec![route.clone(), rule.clone()];
        let mut rollback_commands = vec![
            rule.replacen(" rule add ", " rule del ", 1),
            route.replacen(" route add ", " route del ", 1),
        ];
        if ipv6_enabled {
            let route = format!(
                "ip -6 route add table {} local ::/0 dev lo proto {}",
                config.route_table, TPROXY_ROUTE_PROTOCOL
            );
            let rule = format!(
                "ip -6 rule add priority {} fwmark {mark}/{mask} lookup {} protocol {}",
                config.rule_priority, config.route_table, TPROXY_ROUTE_PROTOCOL
            );
            apply_commands.extend([route.clone(), rule.clone()]);
            rollback_commands.splice(
                0..0,
                [
                    rule.replacen(" rule add ", " rule del ", 1),
                    route.replacen(" route add ", " route del ", 1),
                ],
            );
        }
        let nft_family = if ipv6_enabled { "inet" } else { "ip" };
        Self {
            schema_version: TPROXY_PLAN_SCHEMA_VERSION,
            ok: true,
            plan: Some(TproxyPlan {
                owner,
                effective_uid,
                listener_port: config.port,
                dns_redirect_port: config.dns_redirect_port,
                ipv6_enabled,
                included_routes: capture.ipv4.included_routes,
                excluded_routes: capture.ipv4.excluded_routes,
                ipv6_included_routes: capture.ipv6.included_routes,
                ipv6_excluded_routes: capture.ipv6.excluded_routes,
                gateway: gateway.clone(),
                nftables: TproxyNftPlan {
                    family: nft_family.into(),
                    table: table.clone(),
                    comment,
                    script,
                    rollback_command: format!("nft delete table {nft_family} {table}"),
                },
                policy_routing: TproxyPolicyRoutingPlan {
                    mark: config.mark,
                    mask: TPROXY_MARK_MASK,
                    table: config.route_table,
                    priority: config.rule_priority,
                    protocol: TPROXY_ROUTE_PROTOCOL,
                    apply_commands,
                    rollback_commands,
                },
                profile_path: profile_path.to_path_buf(),
            }),
            issues,
        }
    }
}

fn resolve_tproxy_ipv6_enabled(mode: CaptureIpv6Mode, kernel_supports_ipv6: bool) -> bool {
    match mode {
        CaptureIpv6Mode::Off => false,
        CaptureIpv6Mode::Always => true,
        CaptureIpv6Mode::Auto => kernel_supports_ipv6,
    }
}

fn ipv6_udp_socket_bindable() -> bool {
    let Ok(socket) = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None) else {
        return false;
    };
    if socket.set_only_v6(true).is_err() {
        return false;
    }
    let address = socket2::SockAddr::from(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0));
    socket.bind(&address).is_ok()
}

#[cfg(any(target_os = "linux", test))]
fn parse_ipv6_disabled_sysctl(contents: Option<&str>) -> bool {
    contents.is_some_and(|value| value.trim() == "1")
}

#[cfg(any(target_os = "linux", test))]
fn kernel_supports_ipv6_with(
    all_disable_ipv6: Option<&str>,
    lo_disable_ipv6: Option<&str>,
    can_bind_ipv6_socket: impl FnOnce() -> bool,
) -> bool {
    if parse_ipv6_disabled_sysctl(all_disable_ipv6) || parse_ipv6_disabled_sysctl(lo_disable_ipv6) {
        return false;
    }
    can_bind_ipv6_socket()
}

/// Probes whether the kernel supports IPv6 sockets and loopback IPv6 policy
/// routing, independent of whether a global IPv6 default route is already up.
///
/// Routers often start TPROXY before PPPoE or DHCPv6-PD brings up a WAN IPv6
/// default route; probing kernel capability instead of `::/0` route presence
/// ensures `ipv6-vif=auto` installs IPv6 TPROXY rules at boot.
#[cfg(target_os = "linux")]
pub(crate) fn tproxy_kernel_supports_ipv6() -> bool {
    let all_disable = std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6").ok();
    let lo_disable = std::fs::read_to_string("/proc/sys/net/ipv6/conf/lo/disable_ipv6").ok();
    kernel_supports_ipv6_with(
        all_disable.as_deref(),
        lo_disable.as_deref(),
        ipv6_udp_socket_bindable,
    )
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn tproxy_kernel_supports_ipv6() -> bool {
    ipv6_udp_socket_bindable()
}

impl TproxyPlan {
    pub fn summary_lines(&self) -> Vec<String> {
        let mut lines = vec![
            format!("owner={}", self.owner),
            format!("effective-uid={}", self.effective_uid),
            format!(
                "listener={} tcp+udp",
                if self.ipv6_enabled {
                    format!("0.0.0.0:{},[::]:{}", self.listener_port, self.listener_port)
                } else {
                    format!("0.0.0.0:{}", self.listener_port)
                }
            ),
            format!("ipv4.include={}", format_routes(&self.included_routes)),
            format!("ipv4.exclude={}", format_routes(&self.excluded_routes)),
            format!("ipv6.include={}", format_routes(&self.ipv6_included_routes)),
            format!("ipv6.exclude={}", format_routes(&self.ipv6_excluded_routes)),
            format!(
                "gateway.forwarding={} interfaces={} client-cidrs={}",
                self.gateway.forwarding_enabled,
                format_routes(&self.gateway.interfaces),
                format_routes(&self.gateway.client_cidrs)
            ),
            format!(
                "nftables={}/{} comment={}",
                self.nftables.family, self.nftables.table, self.nftables.comment
            ),
            format!(
                "policy-route=mark {}/{} table {} priority {} protocol {}",
                format_mark(self.policy_routing.mark),
                format_mark(self.policy_routing.mask),
                self.policy_routing.table,
                self.policy_routing.priority,
                self.policy_routing.protocol
            ),
        ];
        if let Some(port) = self.dns_redirect_port {
            lines.insert(3, format!("dns-redirect=53->{port} tcp+udp"));
        }
        lines
    }
}

pub(crate) struct TproxyListeners {
    pub(crate) tcp: Vec<TcpListener>,
    pub(crate) udp: Vec<UdpSocket>,
}

impl TproxyListeners {
    pub(crate) fn bind(config: TproxyConfig, ipv6_enabled: bool) -> Result<Self> {
        config.validate()?;
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (config, ipv6_enabled);
            bail!("TPROXY listeners are supported only on Linux");
        }
        #[cfg(target_os = "linux")]
        {
            let ipv4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, config.port));
            let mut tcp = vec![bind_transparent_tcp(ipv4)?];
            let mut udp = vec![bind_transparent_udp(ipv4)?];
            if ipv6_enabled {
                let ipv6 =
                    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, config.port, 0, 0));
                tcp.push(bind_transparent_tcp(ipv6)?);
                udp.push(bind_transparent_udp(ipv6)?);
            }
            Ok(Self { tcp, udp })
        }
    }
}

pub(crate) use crate::runtime::dns::tproxy_socket::{
    TPROXY_UDP_RECV_BATCH_SIZE, TproxyUdpDatagram, TproxyUdpRecvBatch, TproxyUdpReplyPool,
    recv_tproxy_udp_batch, try_recv_tproxy_udp_batch,
};
#[cfg(target_os = "linux")]
use crate::runtime::dns::tproxy_socket::{bind_transparent_tcp, bind_transparent_udp};

pub fn current_effective_uid() -> u32 {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and does not mutate process state.
        unsafe { libc::geteuid() }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

pub(crate) fn tproxy_owner_id(
    profile_path: &Path,
    config: TproxyConfig,
    effective_uid: u32,
) -> String {
    let identity = std::fs::canonicalize(profile_path).unwrap_or_else(|_| profile_path.into());
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"spike-tproxy-v1\0");
    hasher.update(identity.to_string_lossy().as_bytes());
    hasher.update(&effective_uid.to_le_bytes());
    hasher.update(&config.port.to_le_bytes());
    if let Some(port) = config.dns_redirect_port {
        hasher.update(b"dns-redirect\0");
        hasher.update(&port.to_le_bytes());
    }
    hasher.update(&config.mark.to_le_bytes());
    hasher.update(&config.route_table.to_le_bytes());
    hasher.update(&config.rule_priority.to_le_bytes());
    hasher.finalize().to_hex()[..24].to_string()
}

#[derive(Debug, Clone, Copy)]
struct TproxyCaptureRoutes<'a> {
    ipv4_included: &'a [String],
    ipv4_excluded: &'a [String],
    ipv6: Option<(&'a [String], &'a [String])>,
    ipv6_dns_redirect: bool,
}

fn render_nft_script(
    table: &str,
    owner: &str,
    config: TproxyConfig,
    effective_uid: u32,
    gateway: &GatewayPlan,
    routes: TproxyCaptureRoutes<'_>,
) -> String {
    let TproxyCaptureRoutes {
        ipv4_included,
        ipv4_excluded,
        ipv6,
        ipv6_dns_redirect,
    } = routes;
    let ipv6_dns_redirect_port = ipv6_dns_redirect
        .then_some(config.dns_redirect_port)
        .flatten();
    let mark = format_mark(config.mark);
    let mut ipv4_specific = ipv4_included
        .iter()
        .map(|route| {
            (
                Ipv4Prefix::from_str(route).expect("capture route is canonical"),
                true,
            )
        })
        .chain(ipv4_excluded.iter().map(|route| {
            (
                Ipv4Prefix::from_str(route).expect("capture route is canonical"),
                false,
            )
        }))
        .collect::<Vec<_>>();
    ipv4_specific.sort_by(|(left, left_include), (right, right_include)| {
        right
            .prefix
            .cmp(&left.prefix)
            .then_with(|| left.network.cmp(&right.network))
            .then_with(|| right_include.cmp(left_include))
    });
    let mut ipv6_specific = ipv6.map(|(included, excluded)| {
        included
            .iter()
            .map(|route| {
                (
                    Ipv6Prefix::from_str(route).expect("capture route is canonical"),
                    true,
                )
            })
            .chain(excluded.iter().map(|route| {
                (
                    Ipv6Prefix::from_str(route).expect("capture route is canonical"),
                    false,
                )
            }))
            .collect::<Vec<_>>()
    });
    if let Some(specific) = &mut ipv6_specific {
        specific.sort_by(|(left, left_include), (right, right_include)| {
            right
                .prefix
                .cmp(&left.prefix)
                .then_with(|| left.network.cmp(&right.network))
                .then_with(|| right_include.cmp(left_include))
        });
    }

    let family = if ipv6.is_some() { "inet" } else { "ip" };
    let mut lines = vec![
        format!("table {family} {table} {{"),
        format!("    comment \"{owner}\""),
        "    chain prerouting {".into(),
        "        type filter hook prerouting priority mangle; policy accept;".into(),
    ];
    render_safe_destination_returns(&mut lines, owner, "prerouting", ipv6.is_some());
    render_gateway_prerouting_guard(&mut lines, owner, gateway, ipv6.is_some(), true);
    lines.push(format!(
        "        meta l4proto tcp socket transparent 1 socket wildcard 0 meta mark set {mark} accept comment \"{owner}:divert-tcp\""
    ));
    for (prefix, include) in &ipv4_specific {
        if *include {
            if let Some(port) = config.dns_redirect_port {
                render_dns_tproxy_rules(&mut lines, owner, &prefix.to_string(), port, &mark);
            }
            render_tproxy_rules(&mut lines, owner, &prefix.to_string(), config.port, &mark);
        } else {
            lines.push(format!(
                "        ip daddr {prefix} return comment \"{owner}:exclude:{prefix}\""
            ));
        }
    }
    if let Some(port) = config.dns_redirect_port {
        render_dns_tproxy_rules(&mut lines, owner, "0.0.0.0/0", port, &mark);
    }
    render_tproxy_rules(&mut lines, owner, "0.0.0.0/0", config.port, &mark);
    if let Some(specific) = &ipv6_specific {
        for (prefix, include) in specific {
            if *include {
                if let Some(port) = ipv6_dns_redirect_port {
                    render_dns_tproxy_rules(&mut lines, owner, &prefix.to_string(), port, &mark);
                }
                render_tproxy_rules(&mut lines, owner, &prefix.to_string(), config.port, &mark);
            } else {
                lines.push(format!(
                    "        ip6 daddr {prefix} return comment \"{owner}:exclude:{prefix}\""
                ));
            }
        }
        if let Some(port) = ipv6_dns_redirect_port {
            render_dns_tproxy_rules(&mut lines, owner, "::/0", port, &mark);
        }
        render_tproxy_rules(&mut lines, owner, "::/0", config.port, &mark);
    }
    lines.extend([
        "    }".into(),
        "    chain output {".into(),
        "        type route hook output priority mangle; policy accept;".into(),
        format!("        meta l4proto tcp socket transparent 1 return comment \"{owner}:exclude-transparent-tcp\""),
        format!("        meta skuid {effective_uid} return comment \"{owner}:exclude-owner-uid\""),
    ]);
    render_safe_destination_returns(&mut lines, owner, "output", ipv6.is_some());
    if config.dns_redirect_port.is_some() {
        let family_guard = if ipv6.is_some() && !ipv6_dns_redirect {
            "meta nfproto ipv4 "
        } else {
            ""
        };
        for protocol in ["tcp", "udp"] {
            lines.push(format!(
                "        {family_guard}{protocol} dport 53 return comment \"{owner}:dns-bypass-output-tproxy-{protocol}\""
            ));
        }
    }
    for (prefix, include) in &ipv4_specific {
        if *include {
            lines.push(format!(
                "        ip daddr {prefix} meta l4proto {{ tcp, udp }} meta mark set {mark} accept comment \"{owner}:include-output:{prefix}\""
            ));
        } else {
            lines.push(format!(
                "        ip daddr {prefix} return comment \"{owner}:exclude-output:{prefix}\""
            ));
        }
    }
    if let Some(specific) = &ipv6_specific {
        for (prefix, include) in specific {
            if *include {
                lines.push(format!(
                    "        ip6 daddr {prefix} meta l4proto {{ tcp, udp }} meta mark set {mark} accept comment \"{owner}:include-output:{prefix}\""
                ));
            } else {
                lines.push(format!(
                    "        ip6 daddr {prefix} return comment \"{owner}:exclude-output:{prefix}\""
                ));
            }
        }
    }
    if ipv6.is_some() {
        lines.push(format!(
            "        ip6 daddr ::/0 meta l4proto {{ tcp, udp }} meta mark set {mark} comment \"{owner}:capture-output-ipv6\""
        ));
    }
    lines.extend([
        format!(
            "        ip daddr 0.0.0.0/0 meta l4proto {{ tcp, udp }} meta mark set {mark} comment \"{owner}:capture-output-ipv4\""
        ),
        "    }".into(),
    ]);
    if let Some(port) = config.dns_redirect_port {
        lines.extend([
            "    chain dns_output_redirect {".into(),
            "        type nat hook output priority dstnat; policy accept;".into(),
            format!(
                "        meta skuid {effective_uid} return comment \"{owner}:dns-output-exclude-owner-uid\""
            ),
        ]);
        if ipv6.is_some() && !ipv6_dns_redirect {
            lines.push(format!(
                "        meta nfproto ipv6 return comment \"{owner}:dns-output-skip-ipv6\""
            ));
        }
        render_safe_destination_returns(&mut lines, owner, "dns-output", ipv6_dns_redirect);
        for (prefix, include) in &ipv4_specific {
            if *include {
                for protocol in ["tcp", "udp"] {
                    lines.push(format!(
                        "        ip daddr {prefix} {protocol} dport 53 redirect to :{port} comment \"{owner}:dns-output-include-{protocol}:{prefix}\""
                    ));
                }
            } else {
                lines.push(format!(
                    "        ip daddr {prefix} return comment \"{owner}:dns-output-exclude:{prefix}\""
                ));
            }
        }
        if ipv6_dns_redirect && let Some(specific) = &ipv6_specific {
            for (prefix, include) in specific {
                if *include {
                    for protocol in ["tcp", "udp"] {
                        lines.push(format!(
                            "        ip6 daddr {prefix} {protocol} dport 53 redirect to :{port} comment \"{owner}:dns-output-include-{protocol}:{prefix}\""
                        ));
                    }
                } else {
                    lines.push(format!(
                        "        ip6 daddr {prefix} return comment \"{owner}:dns-output-exclude:{prefix}\""
                    ));
                }
            }
        }
        for protocol in ["tcp", "udp"] {
            lines.push(format!(
                "        {protocol} dport 53 redirect to :{port} comment \"{owner}:dns-output-redirect-{protocol}\""
            ));
        }
        lines.push("    }".into());
    }
    lines.extend(["}".into(), String::new()]);
    lines.join("\n")
}

fn render_gateway_prerouting_guard(
    lines: &mut Vec<String>,
    owner: &str,
    gateway: &GatewayPlan,
    ipv6_enabled: bool,
    log_rejections: bool,
) {
    let mut interfaces = vec!["lo".to_string()];
    interfaces.extend(gateway.interfaces.iter().cloned());
    let interfaces = interfaces
        .iter()
        .map(|interface| format!("\"{interface}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let interface_guard = format!("iifname != {{ {interfaces} }}");
    if log_rejections {
        lines.push(format!(
            "        {interface_guard} limit rate 10/second burst 20 packets log prefix \"spike gateway interface \" level warn comment \"{owner}:reject-interface-log\""
        ));
    }
    lines.push(format!(
        "        {interface_guard} counter return comment \"{owner}:reject-interface\""
    ));
    let ipv4_cidrs = gateway.ipv4_client_cidrs().collect::<Vec<_>>();
    if ipv4_cidrs.is_empty() && gateway.forwarding_enabled {
        lines.push(format!(
            "        iifname != \"lo\" meta nfproto ipv4 counter return comment \"{owner}:reject-source-family4\""
        ));
    } else if ipv4_cidrs != ["0.0.0.0/0"] && !ipv4_cidrs.is_empty() {
        let source_guard = format!(
            "iifname != \"lo\" ip saddr != {{ {} }}",
            ipv4_cidrs.join(", ")
        );
        if log_rejections {
            lines.push(format!(
                "        {source_guard} limit rate 10/second burst 20 packets log prefix \"spike gateway source \" level warn comment \"{owner}:reject-source-log\""
            ));
        }
        lines.push(format!(
            "        {source_guard} counter return comment \"{owner}:reject-source\""
        ));
    }
    let ipv6_cidrs = gateway.ipv6_client_cidrs().collect::<Vec<_>>();
    if ipv6_enabled && ipv6_cidrs.is_empty() && gateway.forwarding_enabled {
        lines.push(format!(
            "        iifname != \"lo\" meta nfproto ipv6 counter return comment \"{owner}:reject-source-family6\""
        ));
    } else if ipv6_enabled && ipv6_cidrs != ["::/0"] && !ipv6_cidrs.is_empty() {
        let source_guard = format!(
            "iifname != \"lo\" ip6 saddr != {{ {} }}",
            ipv6_cidrs.join(", ")
        );
        if log_rejections {
            lines.push(format!(
                "        {source_guard} limit rate 10/second burst 20 packets log prefix \"spike gateway source6 \" level warn comment \"{owner}:reject-source6-log\""
            ));
        }
        lines.push(format!(
            "        {source_guard} counter return comment \"{owner}:reject-source6\""
        ));
    }
}

fn render_safe_destination_returns(
    lines: &mut Vec<String>,
    owner: &str,
    chain: &str,
    ipv6_enabled: bool,
) {
    lines.push(format!(
        "        fib daddr type local return comment \"{owner}:exclude-local-{chain}\""
    ));
    for prefix in [
        "0.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
    ] {
        lines.push(format!(
            "        ip daddr {prefix} return comment \"{owner}:exclude-safe-{chain}:{prefix}\""
        ));
    }
    if ipv6_enabled {
        for prefix in ["::/128", "::1/128", "fe80::/10", "ff00::/8"] {
            lines.push(format!(
                "        ip6 daddr {prefix} return comment \"{owner}:exclude-safe-{chain}:{prefix}\""
            ));
        }
    }
}

fn render_tproxy_rules(lines: &mut Vec<String>, owner: &str, prefix: &str, port: u16, mark: &str) {
    let (address_expression, family) = if prefix.contains(':') {
        ("ip6 daddr", "ip6")
    } else {
        ("ip daddr", "ip")
    };
    for protocol in ["tcp", "udp"] {
        lines.push(format!(
            "        {address_expression} {prefix} meta l4proto {protocol} tproxy {family} to :{port} meta mark set {mark} accept comment \"{owner}:capture-{protocol}:{prefix}\""
        ));
    }
}

fn render_dns_tproxy_rules(
    lines: &mut Vec<String>,
    owner: &str,
    prefix: &str,
    port: u16,
    mark: &str,
) {
    let (address_expression, family) = if prefix.contains(':') {
        ("ip6 daddr", "ip6")
    } else {
        ("ip daddr", "ip")
    };
    for protocol in ["tcp", "udp"] {
        lines.push(format!(
            "        {address_expression} {prefix} {protocol} dport 53 tproxy {family} to :{port} meta mark set {mark} accept comment \"{owner}:dns-capture-{protocol}:{prefix}\""
        ));
    }
}

fn format_mark(mark: u32) -> String {
    format!("0x{mark:08x}")
}

fn format_routes(routes: &[String]) -> String {
    if routes.is_empty() {
        "none".into()
    } else {
        routes.join(",")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ipv4Prefix {
    network: u32,
    prefix: u8,
}

impl FromStr for Ipv4Prefix {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let (address, prefix) = value
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("IPv4 prefix requires CIDR notation"))?;
        let address = address.parse::<Ipv4Addr>()?;
        let prefix = prefix.parse::<u8>()?;
        ensure!(prefix <= 32, "IPv4 prefix exceeds 32");
        Ok(Self {
            network: u32::from(address),
            prefix,
        })
    }
}

impl fmt::Display for Ipv4Prefix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}/{}",
            Ipv4Addr::from(self.network),
            self.prefix
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ipv6Prefix {
    network: u128,
    prefix: u8,
}

impl FromStr for Ipv6Prefix {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let (address, prefix) = value
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("IPv6 prefix requires CIDR notation"))?;
        let address = address.parse::<Ipv6Addr>()?;
        let prefix = prefix.parse::<u8>()?;
        ensure!(prefix <= 128, "IPv6 prefix exceeds 128");
        Ok(Self {
            network: u128::from(address),
            prefix,
        })
    }
}

impl fmt::Display for Ipv6Prefix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}/{}",
            Ipv6Addr::from(self.network),
            self.prefix
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    use crate::runtime::capture::gateway::{GatewayConfig, GatewayPlan};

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

    #[test]
    fn plan_is_owner_scoped_and_orders_specific_prefixes() {
        let source = profile(
            "tun-excluded-routes = 10.0.0.0/8\n\
             tun-included-routes = 10.1.0.0/16",
        );
        let gateway = GatewayPlan::compile(&source, &GatewayConfig::default()).unwrap();
        let report = TproxyPlanReport::compile(
            &source,
            Path::new("/etc/spike/Profile.conf"),
            TproxyConfig::default(),
            &gateway,
            1000,
        );
        assert!(report.ok, "{:?}", report.issues);
        let plan = report.plan.unwrap();
        assert_eq!(plan.owner.len(), 24);
        assert!(plan.nftables.table.starts_with("spike_"));
        assert!(plan.nftables.script.contains(&format!(
            "comment \"{}:exclude-owner-uid\"",
            plan.nftables.comment
        )));
        let include = plan
            .nftables
            .script
            .find("10.1.0.0/16 meta l4proto tcp")
            .unwrap();
        let exclude = plan.nftables.script.find("10.0.0.0/8 return").unwrap();
        assert!(include < exclude);
        assert_eq!(plan.policy_routing.protocol, TPROXY_ROUTE_PROTOCOL);
        assert_eq!(plan.policy_routing.rollback_commands.len(), 2);
    }

    #[test]
    fn prerouting_guard_logs_with_a_limit_but_always_exits_capture() {
        let source = profile("");
        let gateway = GatewayPlan::compile(
            &source,
            &GatewayConfig {
                interfaces: vec!["eth0".into()],
                client_cidrs: vec!["192.168.0.0/16".into()],
            },
        )
        .unwrap();
        let report = TproxyPlanReport::compile(
            &source,
            Path::new("/etc/spike/Profile.conf"),
            TproxyConfig::default(),
            &gateway,
            1000,
        );
        let script = &report.plan.unwrap().nftables.script;
        let interface_log = script
            .find("iifname != { \"lo\", \"eth0\" } limit rate 10/second")
            .unwrap();
        let interface_exit = script
            .find("iifname != { \"lo\", \"eth0\" } counter return")
            .unwrap();
        let source_log = script
            .find("iifname != \"lo\" ip saddr != { 192.168.0.0/16 } limit rate 10/second")
            .unwrap();
        let source_exit = script
            .find("iifname != \"lo\" ip saddr != { 192.168.0.0/16 } counter return")
            .unwrap();
        let capture = script.find("tproxy ip to").unwrap();
        assert!(interface_log < interface_exit);
        assert!(interface_exit < source_log);
        assert!(source_log < source_exit);
        assert!(source_exit < capture);
        assert!(script.contains("level warn"));
        assert!(!script.contains(
            "burst 20 packets log prefix \"spike gateway interface \" level warn counter return"
        ));
    }

    #[test]
    fn output_bypasses_transparent_tcp_before_owner_matching() {
        let source = profile("");
        let gateway = GatewayPlan::compile(&source, &GatewayConfig::default()).unwrap();
        let report = TproxyPlanReport::compile(
            &source,
            Path::new("/etc/spike/Profile.conf"),
            TproxyConfig::default(),
            &gateway,
            1000,
        );
        let script = &report.plan.unwrap().nftables.script;
        let transparent = script
            .find("meta l4proto tcp socket transparent 1 return")
            .unwrap();
        let owner = script.find("meta skuid 1000 return").unwrap();
        assert!(transparent < owner);
    }

    #[test]
    fn managed_dns_capture_uses_prerouting_tproxy_and_owned_output_nat() {
        let source = profile(
            "hijack-dns = *:5353\n\
             tun-included-routes = 203.0.113.53/32\n\
             tun-excluded-routes = 203.0.113.0/24",
        );
        let gateway = GatewayPlan::compile(
            &source,
            &GatewayConfig {
                interfaces: vec!["eth0".into()],
                client_cidrs: vec!["192.0.2.0/24".into()],
            },
        )
        .unwrap();
        let report = TproxyPlanReport::compile(
            &source,
            Path::new("/etc/spike/Profile.conf"),
            TproxyConfig {
                dns_redirect_port: Some(5353),
                mode: TproxyMode::Managed,
                ..TproxyConfig::default()
            },
            &gateway,
            1000,
        );
        assert!(report.ok, "{:?}", report.issues);
        let script = &report.plan.unwrap().nftables.script;
        let divert = script.find("divert-tcp").unwrap();
        let include_dns_tproxy = script.find("dns-capture-tcp:203.0.113.53/32").unwrap();
        let include_tproxy = script.find("capture-tcp:203.0.113.53/32").unwrap();
        let prerouting_exclude = script.find("exclude:203.0.113.0/24").unwrap();
        let catchall_dns_tproxy = script.find("dns-capture-tcp:0.0.0.0/0").unwrap();
        let catchall_tproxy = script.find("capture-tcp:0.0.0.0/0").unwrap();
        let output = script.find("chain output").unwrap();
        let output_bypass = script[output..]
            .find("tcp dport 53 return")
            .map(|offset| output + offset)
            .unwrap();
        let output_capture = script[output..]
            .find("capture-output-ipv4")
            .map(|offset| output + offset)
            .unwrap();
        let output_nat = script.find("chain dns_output_redirect").unwrap();
        assert!(divert < include_dns_tproxy);
        assert!(include_dns_tproxy < include_tproxy);
        assert!(include_tproxy < prerouting_exclude);
        assert!(prerouting_exclude < catchall_dns_tproxy);
        assert!(catchall_dns_tproxy < catchall_tproxy);
        assert!(output_bypass < output_capture);
        assert!(catchall_tproxy < output_nat);
        assert!(script.contains("tcp dport 53 redirect to :5353"));
        assert!(script.contains("udp dport 53 redirect to :5353"));
        assert!(!script.contains("chain dns_redirect"));
        assert!(script.contains("iifname != { \"lo\", \"eth0\" } counter return"));
        let output_nat = &script[output_nat..];
        let owner = output_nat.find("meta skuid 1000 return").unwrap();
        let local = output_nat.find("fib daddr type local return").unwrap();
        let include = output_nat
            .find("dns-output-include-tcp:203.0.113.53/32")
            .unwrap();
        let exclude = output_nat
            .find("dns-output-exclude:203.0.113.0/24")
            .unwrap();
        let redirect = output_nat.find("dns-output-redirect-tcp").unwrap();
        assert!(owner < local);
        assert!(local < include);
        assert!(include < exclude);
        assert!(exclude < redirect);
    }

    #[test]
    fn dual_stack_dns_redirect_requires_both_wildcard_listener_families() {
        let source = profile("ipv6-vif = always\nhijack-dns = *:5353");
        let gateway = GatewayPlan::compile(&source, &GatewayConfig::default()).unwrap();
        let report = TproxyPlanReport::compile(
            &source,
            Path::new("/etc/spike/Profile.conf"),
            TproxyConfig {
                dns_redirect_port: Some(5353),
                mode: TproxyMode::Managed,
                ..TproxyConfig::default()
            },
            &gateway,
            1000,
        );
        assert!(!report.ok);
        assert!(report.plan.is_none());
        assert!(
            report
                .issues
                .iter()
                .any(|issue| { issue.key == "hijack-dns" && issue.message.contains("[::]:5353") })
        );
    }

    #[test]
    fn prerouting_guard_scopes_each_source_address_family() {
        let source = profile("ipv6-vif = always");
        let gateway = GatewayPlan::compile(
            &source,
            &GatewayConfig {
                interfaces: vec!["eth0".into()],
                client_cidrs: vec!["192.0.2.0/24".into(), "2001:db8:1::/64".into()],
            },
        )
        .unwrap();
        let report = TproxyPlanReport::compile(
            &source,
            Path::new("/etc/spike/Profile.conf"),
            TproxyConfig::default(),
            &gateway,
            1000,
        );
        let script = &report.plan.unwrap().nftables.script;
        assert!(script.contains("ip saddr != { 192.0.2.0/24 }"));
        assert!(script.contains("ip6 saddr != { 2001:db8:1::/64 }"));
        assert!(!script.contains("reject-ipv6-forwarded"));
    }

    #[test]
    fn manual_plan_enables_ipv6_without_changing_requirement_behavior() {
        let source = profile(
            "ipv6-vif = always\n\
             tun-included-routes = 203.0.113.0/24 #!REQUIREMENT SYSTEM==\"macOS\"",
        );
        let gateway = GatewayPlan::compile(&source, &GatewayConfig::default()).unwrap();
        let report = TproxyPlanReport::compile(
            &source,
            Path::new("/etc/spike/Profile.conf"),
            TproxyConfig::default(),
            &gateway,
            1000,
        );
        assert!(report.ok, "{:?}", report.issues);
        assert!(report.plan.unwrap().ipv6_enabled);
        assert!(
            !report
                .issues
                .iter()
                .any(|issue| issue.key.contains("REQUIREMENT"))
        );
    }

    #[test]
    fn auto_ipv6_mode_probes_kernel_ipv6_capability() {
        // Kernel supports IPv6 even when no global IPv6 default route exists yet
        // (e.g., router boot before PPPoE / DHCPv6-PD).
        assert!(kernel_supports_ipv6_with(Some("0\n"), Some("0\n"), || true));
        assert!(kernel_supports_ipv6_with(None, None, || true));
        // Kernel IPv6 disabled via sysctl or unbindable AF_INET6 socket.
        assert!(!kernel_supports_ipv6_with(Some("1\n"), Some("0\n"), || {
            true
        }));
        assert!(!kernel_supports_ipv6_with(Some("0\n"), Some("1\n"), || {
            true
        }));
        assert!(!kernel_supports_ipv6_with(Some("0\n"), Some("0\n"), || {
            false
        }));
        assert!(!kernel_supports_ipv6_with(None, None, || false));

        let source = profile("ipv6-vif = auto\nhijack-dns = *:5353");
        let gateway = GatewayPlan::compile(&source, &GatewayConfig::default()).unwrap();
        let config = TproxyConfig {
            dns_redirect_port: Some(5353),
            mode: TproxyMode::Managed,
            ..TproxyConfig::default()
        };

        let kernel_disabled = kernel_supports_ipv6_with(Some("1\n"), Some("0\n"), || true);
        let ipv4_only = TproxyPlanReport::compile_with_ipv6_availability(
            &source,
            Path::new("/etc/spike/Profile.conf"),
            config,
            &gateway,
            1000,
            kernel_disabled,
        );
        assert!(ipv4_only.ok, "{:?}", ipv4_only.issues);
        let plan = ipv4_only.plan.unwrap();
        assert!(!plan.ipv6_enabled);
        assert_eq!(plan.nftables.family, "ip");
        assert_eq!(plan.policy_routing.apply_commands.len(), 2);
        assert!(!plan.nftables.script.contains("ip6 daddr"));

        let kernel_capable = kernel_supports_ipv6_with(Some("0\n"), Some("0\n"), || true);
        let ipv4_only_dns_auto = TproxyPlanReport::compile_with_ipv6_availability(
            &source,
            Path::new("/etc/spike/Profile.conf"),
            config,
            &gateway,
            1000,
            kernel_capable,
        );
        assert!(ipv4_only_dns_auto.ok, "{:?}", ipv4_only_dns_auto.issues);
        let plan = ipv4_only_dns_auto.plan.unwrap();
        assert!(plan.ipv6_enabled);
        assert_eq!(plan.nftables.family, "inet");
        assert_eq!(plan.policy_routing.apply_commands.len(), 4);
        assert!(plan.nftables.script.contains("dns-capture-udp:0.0.0.0/0"));
        assert!(!plan.nftables.script.contains("dns-capture-udp:::/0"));
        assert!(!plan.nftables.script.contains("dns-capture-tcp:::/0"));
        assert!(plan.nftables.script.contains("capture-udp:::/0"));
        assert!(plan.nftables.script.contains("capture-tcp:::/0"));
        assert!(
            plan.nftables
                .script
                .contains("meta nfproto ipv4 udp dport 53 return")
        );
        assert!(
            plan.nftables
                .script
                .contains("meta nfproto ipv6 return comment")
        );

        let dual_source = profile("ipv6-vif = auto\nhijack-dns = *:5353, [::]:5353");
        let dual_stack = TproxyPlanReport::compile_with_ipv6_availability(
            &dual_source,
            Path::new("/etc/spike/Profile.conf"),
            config,
            &gateway,
            1000,
            kernel_capable,
        );
        assert!(dual_stack.ok, "{:?}", dual_stack.issues);
        let plan = dual_stack.plan.unwrap();
        assert!(plan.ipv6_enabled);
        assert_eq!(plan.nftables.family, "inet");
        assert_eq!(plan.policy_routing.apply_commands.len(), 4);
        assert!(plan.nftables.script.contains("ip6 daddr ::/0"));
        assert!(plan.nftables.script.contains("dns-capture-udp:::/0"));
    }

    #[test]
    fn auto_ipv6_skips_only_ipv6_dns_redirect_when_hijack_listener_is_ipv4_only() {
        let source = profile(
            "ipv6-vif = auto\n\
             hijack-dns = *:5353\n\
             tun-included-routes = 203.0.113.53/32, 2001:db8:53::53/128\n\
             tun-excluded-routes = 203.0.113.0/24, 2001:db8:53::/64",
        );
        let gateway = GatewayPlan::compile(&source, &GatewayConfig::default()).unwrap();
        let config = TproxyConfig {
            dns_redirect_port: Some(5353),
            mode: TproxyMode::Managed,
            ..TproxyConfig::default()
        };
        let report = TproxyPlanReport::compile_with_ipv6_availability(
            &source,
            Path::new("/etc/spike/Profile.conf"),
            config,
            &gateway,
            1000,
            true,
        );
        assert!(report.ok, "{:?}", report.issues);
        let plan = report.plan.unwrap();
        assert!(plan.ipv6_enabled);
        assert_eq!(plan.dns_redirect_port, Some(5353));
        let script = &plan.nftables.script;
        // IPv4 DNS redirect rules stay active.
        assert!(script.contains("dns-capture-udp:203.0.113.53/32"));
        assert!(script.contains("dns-capture-udp:0.0.0.0/0"));
        assert!(script.contains("dns-output-include-udp:203.0.113.53/32"));
        // IPv6 DNS redirect rules are skipped, while IPv6 TCP/UDP TPROXY stays active.
        assert!(!script.contains("dns-capture-tcp:2001:db8:53::53/128"));
        assert!(!script.contains("dns-capture-udp:2001:db8:53::53/128"));
        assert!(!script.contains("dns-capture-tcp:::/0"));
        assert!(!script.contains("dns-capture-udp:::/0"));
        assert!(!script.contains("dns-output-include-udp:2001:db8:53::53/128"));
        assert!(!script.contains("dns-output-exclude:2001:db8:53::/64"));
        assert!(script.contains("capture-tcp:2001:db8:53::53/128"));
        assert!(script.contains("capture-udp:2001:db8:53::53/128"));
        assert!(script.contains("capture-tcp:::/0"));
        assert!(script.contains("capture-udp:::/0"));
        assert!(script.contains("dns-output-skip-ipv6"));
        assert!(script.contains("meta nfproto ipv4 tcp dport 53 return"));
        assert!(script.contains("meta nfproto ipv4 udp dport 53 return"));
    }

    #[test]
    fn prerouting_orders_divert_and_dns_exclusions_before_catchall_rules() {
        let source = profile(
            "ipv6-vif = always\n\
             hijack-dns = *:5353, [::]:5353\n\
             tun-included-routes = 203.0.113.53/32, 2001:db8:53::53/128\n\
             tun-excluded-routes = 203.0.113.0/24, 2001:db8:53::/64",
        );
        let gateway = GatewayPlan::compile(&source, &GatewayConfig::default()).unwrap();
        let report = TproxyPlanReport::compile_with_ipv6_availability(
            &source,
            Path::new("/etc/spike/Profile.conf"),
            TproxyConfig {
                dns_redirect_port: Some(5353),
                mode: TproxyMode::Managed,
                ..TproxyConfig::default()
            },
            &gateway,
            1000,
            true,
        );
        assert!(report.ok, "{:?}", report.issues);
        let script = &report.plan.unwrap().nftables.script;
        let output_start = script.find("chain output").unwrap();
        let prerouting = &script[..output_start];

        let divert = prerouting.find("divert-tcp").unwrap();
        let v4_inc_dns = prerouting.find("dns-capture-tcp:203.0.113.53/32").unwrap();
        let v4_inc = prerouting.find("capture-tcp:203.0.113.53/32").unwrap();
        let v4_exc = prerouting.find("exclude:203.0.113.0/24").unwrap();
        let v4_all_dns = prerouting.find("dns-capture-tcp:0.0.0.0/0").unwrap();
        let v4_all = prerouting.find("capture-tcp:0.0.0.0/0").unwrap();
        assert!(divert < v4_inc_dns);
        assert!(v4_inc_dns < v4_inc);
        assert!(v4_inc < v4_exc);
        assert!(v4_exc < v4_all_dns);
        assert!(v4_all_dns < v4_all);

        let v6_inc_dns = prerouting
            .find("dns-capture-tcp:2001:db8:53::53/128")
            .unwrap();
        let v6_inc = prerouting.find("capture-tcp:2001:db8:53::53/128").unwrap();
        let v6_exc = prerouting.find("exclude:2001:db8:53::/64").unwrap();
        let v6_all_dns = prerouting.find("dns-capture-tcp:::/0").unwrap();
        let v6_all = prerouting.find("capture-tcp:::/0").unwrap();
        assert!(divert < v6_inc_dns);
        assert!(v6_inc_dns < v6_inc);
        assert!(v6_inc < v6_exc);
        assert!(v6_exc < v6_all_dns);
        assert!(v6_all_dns < v6_all);

        let output_section = &script[output_start..];
        assert!(
            output_section.contains("meta mark set 0x0053504b accept comment")
                && output_section.contains("include-output:203.0.113.53/32")
                && output_section.contains("include-output:2001:db8:53::53/128")
        );
    }

    #[test]
    fn managed_plan_emits_dual_stack_kernel_lifecycle() {
        let source = profile("ipv6-vif = always");
        let gateway = GatewayPlan::compile(&source, &GatewayConfig::default()).unwrap();
        let report = TproxyPlanReport::compile(
            &source,
            Path::new("/etc/spike/Profile.conf"),
            TproxyConfig {
                mode: TproxyMode::Managed,
                ..TproxyConfig::default()
            },
            &gateway,
            1000,
        );
        assert!(report.ok, "{:?}", report.issues);
        let plan = report.plan.unwrap();
        assert_eq!(plan.nftables.family, "inet");
        assert!(plan.nftables.script.contains("ip6 daddr ::/0"));
        assert!(plan.nftables.script.contains("reject-interface"));
        assert_eq!(plan.policy_routing.apply_commands.len(), 4);
        assert_eq!(plan.policy_routing.rollback_commands.len(), 4);
        assert!(
            plan.policy_routing
                .apply_commands
                .iter()
                .any(|command| command.starts_with("ip -6 route add"))
        );
        assert!(
            plan.policy_routing
                .apply_commands
                .iter()
                .any(|command| command.starts_with("ip -6 rule add"))
        );
    }

    #[test]
    fn config_rejects_reserved_policy_state() {
        let config = TproxyConfig {
            port: 0,
            dns_redirect_port: None,
            mark: 0,
            route_table: 254,
            rule_priority: 0,
            mode: TproxyMode::Managed,
        };
        assert!(config.validate().is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn converts_ipv6_original_destination_with_scope() {
        let expected: Ipv6Addr = "2001:db8::25".parse().unwrap();
        let converted = crate::runtime::dns::tproxy_socket::sockaddr_in_v6(libc::sockaddr_in6 {
            sin6_family: libc::AF_INET6 as libc::sa_family_t,
            sin6_port: 53_u16.to_be(),
            sin6_flowinfo: 17,
            sin6_addr: libc::in6_addr {
                s6_addr: expected.octets(),
            },
            sin6_scope_id: 9,
        })
        .unwrap();
        assert_eq!(converted.ip(), &expected);
        assert_eq!(converted.port(), 53);
        assert_eq!(converted.flowinfo(), 17);
        assert_eq!(converted.scope_id(), 9);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rejects_mismatched_ipv6_sockaddr_family() {
        assert!(
            crate::runtime::dns::tproxy_socket::sockaddr_in_v6(libc::sockaddr_in6 {
                sin6_family: libc::AF_INET as libc::sa_family_t,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr { s6_addr: [0; 16] },
                sin6_scope_id: 0,
            })
            .is_err()
        );
    }
}
