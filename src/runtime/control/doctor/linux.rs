use super::*;

pub(super) fn check_linux(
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

pub(super) fn check_ip_forward(gateway: bool, checks: &mut Vec<DoctorCheck>) {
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

pub(super) fn check_ipv6_forward(required: bool, checks: &mut Vec<DoctorCheck>) {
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

pub(super) fn check_reverse_path_filter(gateway: bool, checks: &mut Vec<DoctorCheck>) {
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

pub(super) fn reverse_path_filter_check(gateway: bool, all: &str, default: &str) -> DoctorCheck {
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

pub(super) fn gateway_status(required: bool) -> DoctorStatus {
    if required {
        DoctorStatus::Fail
    } else {
        DoctorStatus::Warning
    }
}
