use super::*;
#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ListenerProtocol {
    Tcp,
    Udp,
}

#[derive(Debug)]
pub(super) struct ListenerOwner {
    pid: u32,
    sockets: BTreeSet<(ListenerProtocol, SocketAddr)>,
}

impl ListenerOwner {
    pub(super) fn load(pid: u32) -> Self {
        Self {
            pid,
            sockets: owned_listener_sockets(pid),
        }
    }

    fn owns(&self, protocol: ListenerProtocol, address: SocketAddr) -> bool {
        self.sockets.contains(&(protocol, address))
    }
}

pub(super) fn check_ports(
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

pub(super) fn check_data_listener_security(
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
