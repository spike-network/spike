//! Auditable nftables TPROXY planning and dual-stack runtime sockets.

use crate::profile::Profile;
use crate::runtime::capture::gateway::GatewayPlan;
use crate::runtime::capture::{CaptureIpv6Mode, CapturePlanIssue, CapturePlanReport};
use crate::runtime::dns::has_wildcard_hijack_binds;
use crate::runtime::general::GeneralSettings;
#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::{Result, bail, ensure};
use serde::Serialize;
#[cfg(target_os = "linux")]
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::fmt;
#[cfg(target_os = "linux")]
use std::net::IpAddr;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::net::{SocketAddrV4, SocketAddrV6};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::str::FromStr;
#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex};
#[cfg(target_os = "linux")]
use tokio::io::Interest;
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
        if let Some(port) = config.dns_redirect_port {
            let general = GeneralSettings::from_profile(profile);
            let ipv6_enabled = capture.ipv6.mode != CaptureIpv6Mode::Off;
            if !has_wildcard_hijack_binds(general.hijack_dns.as_deref(), port, ipv6_enabled) {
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
                ipv6: (capture.ipv6.mode != CaptureIpv6Mode::Off).then_some((
                    capture.ipv6.included_routes.as_slice(),
                    capture.ipv6.excluded_routes.as_slice(),
                )),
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
        if capture.ipv6.mode != CaptureIpv6Mode::Off {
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
        Self {
            schema_version: TPROXY_PLAN_SCHEMA_VERSION,
            ok: true,
            plan: Some(TproxyPlan {
                owner,
                effective_uid,
                listener_port: config.port,
                dns_redirect_port: config.dns_redirect_port,
                ipv6_enabled: capture.ipv6.mode != CaptureIpv6Mode::Off,
                included_routes: capture.ipv4.included_routes,
                excluded_routes: capture.ipv4.excluded_routes,
                ipv6_included_routes: capture.ipv6.included_routes,
                ipv6_excluded_routes: capture.ipv6.excluded_routes,
                gateway: gateway.clone(),
                nftables: TproxyNftPlan {
                    family: if capture.ipv6.mode == CaptureIpv6Mode::Off {
                        "ip"
                    } else {
                        "inet"
                    }
                    .into(),
                    table: table.clone(),
                    comment,
                    script,
                    rollback_command: format!(
                        "nft delete table {} {table}",
                        if capture.ipv6.mode == CaptureIpv6Mode::Off {
                            "ip"
                        } else {
                            "inet"
                        }
                    ),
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

#[derive(Debug)]
pub(crate) struct TproxyUdpDatagram {
    pub(crate) source: SocketAddr,
    pub(crate) destination: SocketAddr,
    #[cfg(target_os = "linux")]
    pub(crate) local_destination: Option<SocketAddr>,
    /// Kernel index of the arrival interface from packet info; 0 if absent.
    #[cfg(target_os = "linux")]
    pub(crate) ingress_interface: u32,
    pub(crate) payload: Vec<u8>,
}

pub(crate) async fn recv_tproxy_udp(
    socket: &UdpSocket,
    scratch: &mut [u8],
    listener_port: u16,
) -> Result<TproxyUdpDatagram> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, scratch, listener_port);
        bail!("TPROXY UDP is supported only on Linux");
    }
    #[cfg(target_os = "linux")]
    {
        let datagram = socket
            .async_io(Interest::READABLE, || {
                recv_tproxy_udp_now(socket.as_raw_fd(), scratch, listener_port)
            })
            .await
            .context("receive transparent UDP datagram")?;
        Ok(datagram)
    }
}

pub(crate) struct TproxyUdpReplySocket {
    #[cfg(target_os = "linux")]
    socket: Arc<TproxyUdpSourceSocket>,
    #[cfg(target_os = "linux")]
    client: SocketAddr,
    #[cfg(target_os = "linux")]
    traffic: spike_transport::UdpTrafficContext,
    #[cfg(not(target_os = "linux"))]
    _private: (),
}

#[cfg(target_os = "linux")]
struct TproxyUdpSourceSocket {
    source: SocketAddr,
    socket: UdpSocket,
}

impl TproxyUdpReplySocket {
    /// Successful replies are counted on the kernel route back to `client`.
    pub(crate) fn bind(
        source: SocketAddr,
        client: SocketAddr,
        traffic: spike_transport::UdpTrafficContext,
    ) -> Result<Self> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (source, client, traffic);
            bail!("TPROXY UDP is supported only on Linux");
        }
        #[cfg(target_os = "linux")]
        {
            ensure!(
                source.is_ipv4() == client.is_ipv4(),
                "transparent UDP reply source and client address families differ"
            );
            Ok(Self {
                socket: Arc::new(TproxyUdpSourceSocket::bind(source)?),
                client,
                traffic,
            })
        }
    }

    pub(crate) fn try_send(&self, payload: &[u8]) -> Result<bool> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (self, payload);
            bail!("TPROXY UDP is supported only on Linux");
        }
        #[cfg(target_os = "linux")]
        {
            let sent = self.socket.socket.try_send_to(payload, self.client);
            if let Ok(written) = sent {
                self.traffic
                    .sent(&self.socket.socket, Some(self.client), written);
            }
            match sent {
                Ok(written) if written == payload.len() => Ok(true),
                Ok(written) => bail!(
                    "short transparent UDP reply from {} to {}: wrote {written} of {} bytes",
                    self.socket.source,
                    self.client,
                    payload.len()
                ),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
                Err(error) => Err(error).with_context(|| {
                    format!(
                        "send transparent UDP reply from {} to {}",
                        self.socket.source, self.client
                    )
                }),
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl TproxyUdpSourceSocket {
    fn bind(source: SocketAddr) -> Result<Self> {
        let socket = transparent_socket(
            if source.is_ipv4() {
                Domain::IPV4
            } else {
                Domain::IPV6
            },
            Type::DGRAM,
            Protocol::UDP,
        )?;
        socket
            .set_reuse_port(true)
            .context("set SO_REUSEPORT on transparent UDP reply socket")?;
        socket
            .bind(&SockAddr::from(source))
            .with_context(|| format!("bind transparent UDP reply source {source}"))?;
        let socket = UdpSocket::from_std(socket.into())
            .context("register transparent UDP reply socket with Tokio")?;
        Ok(Self { source, socket })
    }

    async fn send_to(&self, client: SocketAddr, payload: &[u8]) -> Result<()> {
        self.socket
            .send_to(payload, client)
            .await
            .with_context(|| {
                format!(
                    "send transparent UDP reply from {} to {}",
                    self.source, client
                )
            })?;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
const MAX_TPROXY_UDP_REPLY_SOURCES: usize = 64;

#[derive(Default)]
pub(crate) struct TproxyUdpReplyPool {
    #[cfg(not(target_os = "linux"))]
    _private: (),
    #[cfg(target_os = "linux")]
    state: Mutex<TproxyUdpReplyPoolState>,
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct TproxyUdpReplyPoolState {
    sequence: u64,
    sockets: HashMap<SocketAddr, CachedTproxyUdpReplySocket>,
}

#[cfg(target_os = "linux")]
struct CachedTproxyUdpReplySocket {
    socket: Arc<TproxyUdpSourceSocket>,
    last_used: u64,
}

impl TproxyUdpReplyPool {
    pub(crate) async fn send(
        &self,
        source: SocketAddr,
        client: SocketAddr,
        payload: &[u8],
    ) -> Result<()> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (source, client, payload);
            bail!("TPROXY UDP is supported only on Linux");
        }
        #[cfg(target_os = "linux")]
        {
            ensure!(
                source.is_ipv4() == client.is_ipv4(),
                "transparent UDP reply source and client address families differ"
            );
            let socket = {
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state.sequence = state.sequence.saturating_add(1);
                let sequence = state.sequence;
                if let Some(cached) = state.sockets.get_mut(&source) {
                    cached.last_used = sequence;
                    Arc::clone(&cached.socket)
                } else {
                    if state.sockets.len() >= MAX_TPROXY_UDP_REPLY_SOURCES
                        && let Some(oldest) = state
                            .sockets
                            .iter()
                            .min_by_key(|(_, cached)| cached.last_used)
                            .map(|(source, _)| *source)
                    {
                        state.sockets.remove(&oldest);
                    }
                    let socket = Arc::new(TproxyUdpSourceSocket::bind(source)?);
                    state.sockets.insert(
                        source,
                        CachedTproxyUdpReplySocket {
                            socket: Arc::clone(&socket),
                            last_used: sequence,
                        },
                    );
                    socket
                }
            };
            socket.send_to(client, payload).await
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) async fn send_udp_reply_from(
    socket: &UdpSocket,
    listener_port: u16,
    source: SocketAddr,
    client: SocketAddr,
    payload: &[u8],
) -> Result<()> {
    ensure!(
        source.is_ipv4() == client.is_ipv4(),
        "UDP reply source and client address families differ"
    );
    ensure!(
        source.port() == listener_port,
        "UDP reply source port differs from listener port"
    );
    socket
        .async_io(Interest::WRITABLE, || {
            send_udp_reply_from_now(socket.as_raw_fd(), source, client, payload)
        })
        .await
        .with_context(|| format!("send UDP reply from {source} to {client}"))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn bind_transparent_tcp(address: SocketAddr) -> Result<TcpListener> {
    let socket = transparent_socket(
        if address.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        },
        Type::STREAM,
        Protocol::TCP,
    )?;
    socket
        .bind(&SockAddr::from(address))
        .with_context(|| format!("bind transparent TCP listener at {address}"))?;
    socket
        .listen(1024)
        .context("listen on transparent TCP socket")?;
    TcpListener::from_std(socket.into()).context("register transparent TCP listener with Tokio")
}

#[cfg(target_os = "linux")]
fn bind_transparent_udp(address: SocketAddr) -> Result<UdpSocket> {
    let domain = if address.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = transparent_socket(domain, Type::DGRAM, Protocol::UDP)?;
    // Packet info names each datagram's ingress interface for metering.
    let (level, options) = if address.is_ipv4() {
        (
            libc::IPPROTO_IP,
            [
                (libc::IP_RECVORIGDSTADDR, "IP_RECVORIGDSTADDR"),
                (libc::IP_PKTINFO, "IP_PKTINFO"),
            ],
        )
    } else {
        (
            libc::IPPROTO_IPV6,
            [
                (libc::IPV6_RECVORIGDSTADDR, "IPV6_RECVORIGDSTADDR"),
                (libc::IPV6_RECVPKTINFO, "IPV6_RECVPKTINFO"),
            ],
        )
    };
    for (option, label) in options {
        set_bool_socket_option(socket.as_raw_fd(), level, option, true)
            .with_context(|| format!("enable {label} on transparent UDP listener"))?;
    }
    socket
        .bind(&SockAddr::from(address))
        .with_context(|| format!("bind transparent UDP listener at {address}"))?;
    UdpSocket::from_std(socket.into()).context("register transparent UDP listener with Tokio")
}

#[cfg(target_os = "linux")]
fn transparent_socket(domain: Domain, socket_type: Type, protocol: Protocol) -> Result<Socket> {
    let family = if domain == Domain::IPV4 {
        "IPv4"
    } else {
        "IPv6"
    };
    let socket = Socket::new(domain, socket_type, Some(protocol))
        .with_context(|| format!("create {family} transparent socket"))?;
    socket
        .set_reuse_address(true)
        .context("set SO_REUSEADDR on transparent socket")?;
    if domain == Domain::IPV4 {
        socket
            .set_ip_transparent_v4(true)
            .context("set IP_TRANSPARENT (requires CAP_NET_ADMIN or CAP_NET_RAW)")?;
    } else {
        socket
            .set_only_v6(true)
            .context("set IPV6_V6ONLY on transparent socket")?;
        socket
            .set_ip_transparent_v6(true)
            .context("set IPV6_TRANSPARENT (requires CAP_NET_ADMIN or CAP_NET_RAW)")?;
    }
    socket
        .set_nonblocking(true)
        .context("set transparent socket nonblocking")?;
    Ok(socket)
}

#[cfg(target_os = "linux")]
pub(crate) fn set_bool_socket_option(
    fd: std::os::fd::RawFd,
    level: libc::c_int,
    option: libc::c_int,
    enabled: bool,
) -> std::io::Result<()> {
    let value: libc::c_int = enabled.into();
    // SAFETY: fd is a live socket, and value points to an initialized c_int
    // for the duration of setsockopt.
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            (&raw const value).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn recv_tproxy_udp_now(
    fd: std::os::fd::RawFd,
    payload: &mut [u8],
    local_port: u16,
) -> std::io::Result<TproxyUdpDatagram> {
    let mut source = std::mem::MaybeUninit::<libc::sockaddr_storage>::zeroed();
    let mut control = [0_usize; 32];
    let mut iovec = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_name = source.as_mut_ptr().cast();
    message.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    message.msg_iov = &raw mut iovec;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    #[cfg(target_env = "musl")]
    {
        message.msg_controllen = std::mem::size_of_val(&control)
            .try_into()
            .expect("fixed transparent UDP control buffer fits socklen_t");
    }
    #[cfg(not(target_env = "musl"))]
    {
        message.msg_controllen = std::mem::size_of_val(&control);
    }

    // SAFETY: message points to initialized writable buffers that remain live
    // for the duration of recvmsg; fd belongs to the registered UDP socket.
    let read = unsafe { libc::recvmsg(fd, &raw mut message, 0) };
    if read < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "transparent UDP datagram or original-destination metadata was truncated",
        ));
    }
    let read = usize::try_from(read).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "transparent UDP recvmsg returned a negative length",
        )
    })?;
    // SAFETY: recvmsg initialized msg_name up to msg_namelen on success.
    let source = unsafe { sockaddr_storage(source.assume_init(), message.msg_namelen)? };
    let mut destination = None;
    let mut local_destination = None;
    let mut ingress_interface = 0;
    // SAFETY: recvmsg populated the control buffer and its recorded length;
    // CMSG_* walks only headers within that buffer.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&raw const message);
        while !header.is_null() {
            match ((*header).cmsg_level, (*header).cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_ORIGDSTADDR)
                    if (*header).cmsg_len as u64
                        >= u64::from(libc::CMSG_LEN(
                            std::mem::size_of::<libc::sockaddr_in>() as u32
                        )) =>
                {
                    let address = libc::CMSG_DATA(header)
                        .cast::<libc::sockaddr_in>()
                        .read_unaligned();
                    destination = Some(SocketAddr::V4(sockaddr_in_v4(address)?));
                }
                (libc::IPPROTO_IPV6, libc::IPV6_ORIGDSTADDR)
                    if (*header).cmsg_len as u64
                        >= u64::from(libc::CMSG_LEN(
                            std::mem::size_of::<libc::sockaddr_in6>() as u32
                        )) =>
                {
                    let address = libc::CMSG_DATA(header)
                        .cast::<libc::sockaddr_in6>()
                        .read_unaligned();
                    destination = Some(SocketAddr::V6(sockaddr_in_v6(address)?));
                }
                (libc::IPPROTO_IP, libc::IP_PKTINFO)
                    if (*header).cmsg_len as u64
                        >= u64::from(libc::CMSG_LEN(
                            std::mem::size_of::<libc::in_pktinfo>() as u32
                        )) =>
                {
                    let packet = libc::CMSG_DATA(header)
                        .cast::<libc::in_pktinfo>()
                        .read_unaligned();
                    local_destination = Some(SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::from(u32::from_be(packet.ipi_addr.s_addr))),
                        local_port,
                    ));
                    ingress_interface = u32::try_from(packet.ipi_ifindex).unwrap_or(0);
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO)
                    if (*header).cmsg_len as u64
                        >= u64::from(libc::CMSG_LEN(
                            std::mem::size_of::<libc::in6_pktinfo>() as u32
                        )) =>
                {
                    let packet = libc::CMSG_DATA(header)
                        .cast::<libc::in6_pktinfo>()
                        .read_unaligned();
                    local_destination = Some(SocketAddr::V6(SocketAddrV6::new(
                        Ipv6Addr::from(packet.ipi6_addr.s6_addr),
                        local_port,
                        0,
                        packet.ipi6_ifindex,
                    )));
                    ingress_interface = packet.ipi6_ifindex;
                }
                _ => {}
            }
            header = libc::CMSG_NXTHDR(&raw const message, header);
        }
    }
    let destination = destination.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "transparent UDP datagram omitted original-destination metadata",
        )
    })?;
    if source.is_ipv4() != destination.is_ipv4() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "transparent UDP source and original destination address families differ",
        ));
    }
    Ok(TproxyUdpDatagram {
        source,
        destination,
        local_destination,
        ingress_interface,
        payload: payload[..read].to_vec(),
    })
}

#[cfg(target_os = "linux")]
fn send_udp_reply_from_now(
    fd: std::os::fd::RawFd,
    source: SocketAddr,
    client: SocketAddr,
    payload: &[u8],
) -> std::io::Result<()> {
    let client = SockAddr::from(client);
    let mut iovec = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    let mut control = [0_usize; 8];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_name = client.as_ptr().cast_mut().cast();
    message.msg_namelen = client.len();
    message.msg_iov = &raw mut iovec;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    // SAFETY: CMSG_SPACE only rounds these fixed ancillary payload sizes up
    // to the platform alignment and does not dereference memory.
    let control_length = unsafe {
        match source {
            SocketAddr::V4(_) => libc::CMSG_SPACE(std::mem::size_of::<libc::in_pktinfo>() as u32),
            SocketAddr::V6(_) => libc::CMSG_SPACE(std::mem::size_of::<libc::in6_pktinfo>() as u32),
        }
    };
    #[cfg(target_env = "musl")]
    {
        message.msg_controllen = control_length;
    }
    #[cfg(not(target_env = "musl"))]
    {
        message.msg_controllen = control_length as usize;
    }

    // SAFETY: message owns a sufficiently large aligned control buffer and
    // CMSG_FIRSTHDR returns a header within it while msg_controllen is set.
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&raw const message);
        if header.is_null() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "UDP reply control buffer omitted its first header",
            ));
        }
        match source {
            SocketAddr::V4(source) => {
                (*header).cmsg_level = libc::IPPROTO_IP;
                (*header).cmsg_type = libc::IP_PKTINFO;
                (*header).cmsg_len =
                    libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as u32) as _;
                let packet = libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: libc::in_addr {
                        s_addr: u32::from_ne_bytes(source.ip().octets()),
                    },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                libc::CMSG_DATA(header)
                    .cast::<libc::in_pktinfo>()
                    .write_unaligned(packet);
            }
            SocketAddr::V6(source) => {
                (*header).cmsg_level = libc::IPPROTO_IPV6;
                (*header).cmsg_type = libc::IPV6_PKTINFO;
                (*header).cmsg_len =
                    libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as u32) as _;
                let packet = libc::in6_pktinfo {
                    ipi6_addr: libc::in6_addr {
                        s6_addr: source.ip().octets(),
                    },
                    ipi6_ifindex: source.scope_id(),
                };
                libc::CMSG_DATA(header)
                    .cast::<libc::in6_pktinfo>()
                    .write_unaligned(packet);
            }
        }
    }

    // SAFETY: message references initialized destination, payload, and control
    // buffers that remain live for the duration of sendmsg.
    let sent = unsafe { libc::sendmsg(fd, &raw const message, 0) };
    if sent < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if usize::try_from(sent).ok() != Some(payload.len()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "UDP reply sendmsg wrote a partial datagram",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
unsafe fn sockaddr_storage(
    address: libc::sockaddr_storage,
    length: libc::socklen_t,
) -> std::io::Result<SocketAddr> {
    let length = usize::try_from(length).unwrap_or_default();
    match i32::from(address.ss_family) {
        libc::AF_INET if length >= std::mem::size_of::<libc::sockaddr_in>() => {
            // SAFETY: family and length prove that storage starts with sockaddr_in.
            let address = unsafe {
                (&raw const address)
                    .cast::<libc::sockaddr_in>()
                    .read_unaligned()
            };
            sockaddr_in_v4(address).map(SocketAddr::V4)
        }
        libc::AF_INET6 if length >= std::mem::size_of::<libc::sockaddr_in6>() => {
            // SAFETY: family and length prove that storage starts with sockaddr_in6.
            let address = unsafe {
                (&raw const address)
                    .cast::<libc::sockaddr_in6>()
                    .read_unaligned()
            };
            sockaddr_in_v6(address).map(SocketAddr::V6)
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "transparent UDP source has an unsupported address family",
        )),
    }
}

#[cfg(target_os = "linux")]
fn sockaddr_in_v4(address: libc::sockaddr_in) -> std::io::Result<SocketAddrV4> {
    if i32::from(address.sin_family) != libc::AF_INET {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "transparent UDP address is not IPv4",
        ));
    }
    Ok(SocketAddrV4::new(
        Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)),
        u16::from_be(address.sin_port),
    ))
}

#[cfg(target_os = "linux")]
fn sockaddr_in_v6(address: libc::sockaddr_in6) -> std::io::Result<SocketAddrV6> {
    if i32::from(address.sin6_family) != libc::AF_INET6 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "transparent UDP address is not IPv6",
        ));
    }
    Ok(SocketAddrV6::new(
        Ipv6Addr::from(address.sin6_addr.s6_addr),
        u16::from_be(address.sin6_port),
        address.sin6_flowinfo,
        address.sin6_scope_id,
    ))
}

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
    } = routes;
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
    if let Some(port) = config.dns_redirect_port {
        render_dns_tproxy_rules(&mut lines, owner, port, &mark, ipv6.is_some());
    }
    lines.push(format!(
        "        meta l4proto tcp socket transparent 1 socket wildcard 0 meta mark set {mark} accept comment \"{owner}:divert-tcp\""
    ));
    for (prefix, include) in &ipv4_specific {
        if *include {
            render_tproxy_rules(&mut lines, owner, &prefix.to_string(), config.port, &mark);
        } else {
            lines.push(format!(
                "        ip daddr {prefix} return comment \"{owner}:exclude:{prefix}\""
            ));
        }
    }
    render_tproxy_rules(&mut lines, owner, "0.0.0.0/0", config.port, &mark);
    if let Some(specific) = &ipv6_specific {
        for (prefix, include) in specific {
            if *include {
                render_tproxy_rules(&mut lines, owner, &prefix.to_string(), config.port, &mark);
            } else {
                lines.push(format!(
                    "        ip6 daddr {prefix} return comment \"{owner}:exclude:{prefix}\""
                ));
            }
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
        for protocol in ["tcp", "udp"] {
            lines.push(format!(
                "        {protocol} dport 53 return comment \"{owner}:dns-bypass-output-tproxy-{protocol}\""
            ));
        }
    }
    for (prefix, include) in &ipv4_specific {
        if *include {
            lines.push(format!(
                "        ip daddr {prefix} meta l4proto {{ tcp, udp }} meta mark set {mark} comment \"{owner}:include-output:{prefix}\""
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
                    "        ip6 daddr {prefix} meta l4proto {{ tcp, udp }} meta mark set {mark} comment \"{owner}:include-output:{prefix}\""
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
        render_safe_destination_returns(&mut lines, owner, "dns-output", ipv6.is_some());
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
        if let Some(specific) = &ipv6_specific {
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
    port: u16,
    mark: &str,
    ipv6_enabled: bool,
) {
    for (address_expression, prefix, family) in [("ip daddr", "0.0.0.0/0", "ip")]
        .into_iter()
        .chain(ipv6_enabled.then_some(("ip6 daddr", "::/0", "ip6")))
    {
        for protocol in ["tcp", "udp"] {
            lines.push(format!(
                "        {address_expression} {prefix} {protocol} dport 53 tproxy {family} to :{port} meta mark set {mark} accept comment \"{owner}:dns-capture-{protocol}:{prefix}\""
            ));
        }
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
        let dns_tproxy = script.find("tcp dport 53 tproxy ip to :5353").unwrap();
        let tproxy = script.find("tproxy ip to :6154").unwrap();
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
        assert!(dns_tproxy < tproxy);
        assert!(output_bypass < output_capture);
        assert!(tproxy < output_nat);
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
            "ipv6-vif = auto\n\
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
        let converted = sockaddr_in_v6(libc::sockaddr_in6 {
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
            sockaddr_in_v6(libc::sockaddr_in6 {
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
