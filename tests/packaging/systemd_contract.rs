//! Static contract checks for the production systemd packaging.

const UNIT: &str = include_str!("../../packaging/systemd/spike.service");
const SYSUSERS: &str = include_str!("../../packaging/systemd/spike.sysusers");
const TMPFILES: &str = include_str!("../../packaging/systemd/spike.tmpfiles");

fn setting(section: &str, key: &str) -> Option<&'static str> {
    let header = format!("[{section}]");
    let mut active = false;

    UNIT.lines().find_map(|line| {
        let line = line.trim();
        if line.starts_with('[') {
            active = line == header;
            return None;
        }
        if !active || line.starts_with('#') {
            return None;
        }
        line.split_once('=')
            .filter(|(name, _)| *name == key)
            .map(|(_, value)| value)
    })
}

#[test]
fn service_runs_in_foreground_and_maps_systemd_lifecycle_events() {
    assert_eq!(setting("Service", "Type"), Some("notify"));
    assert_eq!(setting("Service", "NotifyAccess"), Some("main"));
    assert_eq!(
        setting("Service", "ExecStart"),
        Some(
            "/usr/local/bin/spike --cache-dir /var/cache/spike --state-dir /var/lib/spike --runtime-dir /run/spike run --file /etc/spike/profile.conf --api-socket"
        )
    );
    assert!(!UNIT.contains("--daemon"));
    assert_eq!(
        setting("Service", "ExecReload"),
        Some("/bin/kill -HUP $MAINPID")
    );
    assert_eq!(setting("Service", "Restart"), Some("on-failure"));
    assert_eq!(setting("Service", "RestartSec"), Some("5s"));
    assert_eq!(setting("Service", "KillSignal"), Some("SIGTERM"));
    assert_eq!(setting("Service", "KillMode"), Some("mixed"));
    assert_eq!(setting("Service", "TimeoutStopSec"), Some("20s"));
    assert_eq!(setting("Unit", "StartLimitIntervalSec"), Some("60s"));
    assert_eq!(setting("Unit", "StartLimitBurst"), Some("5"));
}

#[test]
fn service_uses_a_locked_non_root_identity_and_private_writable_roots() {
    assert_eq!(setting("Service", "User"), Some("spike"));
    assert_eq!(setting("Service", "Group"), Some("spike"));
    assert_eq!(setting("Service", "UMask"), Some("0077"));

    for directory in ["RuntimeDirectory", "StateDirectory", "CacheDirectory"] {
        assert_eq!(setting("Service", directory), Some("spike"), "{directory}");
        assert_eq!(
            setting("Service", &format!("{directory}Mode")),
            Some("0700"),
            "{directory}Mode"
        );
    }

    let sysusers = SYSUSERS
        .lines()
        .find(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .expect("missing sysusers declaration");
    assert_eq!(
        sysusers.split_whitespace().collect::<Vec<_>>(),
        [
            "u",
            "spike",
            "-",
            "\"Spike",
            "proxy",
            "runtime\"",
            "/nonexistent"
        ]
    );
    let tmpfiles = TMPFILES
        .lines()
        .find(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .expect("missing tmpfiles declaration");
    assert_eq!(
        tmpfiles.split_whitespace().collect::<Vec<_>>(),
        ["d", "/etc/spike", "0750", "root", "spike", "-", "-"]
    );
}

#[test]
fn explicit_proxy_service_is_hardened_without_gateway_privileges() {
    for (key, expected) in [
        ("NoNewPrivileges", "yes"),
        ("CapabilityBoundingSet", ""),
        ("AmbientCapabilities", ""),
        ("PrivateDevices", "yes"),
        ("PrivateMounts", "yes"),
        ("PrivateTmp", "yes"),
        ("ProtectSystem", "strict"),
        ("ProtectHome", "yes"),
        ("ProtectClock", "yes"),
        ("ProtectControlGroups", "yes"),
        ("ProtectHostname", "yes"),
        ("ProtectKernelLogs", "yes"),
        ("ProtectKernelModules", "yes"),
        ("ProtectKernelTunables", "yes"),
        ("ProtectProc", "invisible"),
        ("ProcSubset", "pid"),
        ("LockPersonality", "yes"),
        ("MemoryDenyWriteExecute", "yes"),
        (
            "RestrictAddressFamilies",
            "AF_UNIX AF_INET AF_INET6 AF_NETLINK",
        ),
        ("RestrictNamespaces", "yes"),
        ("RestrictRealtime", "yes"),
        ("RestrictSUIDSGID", "yes"),
        ("RemoveIPC", "yes"),
        ("SystemCallArchitectures", "native"),
        ("SystemCallFilter", "@system-service"),
        ("SystemCallErrorNumber", "EPERM"),
    ] {
        assert_eq!(setting("Service", key), Some(expected), "{key}");
    }

    for hook in ["ExecStartPre", "ExecStartPost", "ExecStop", "ExecStopPost"] {
        assert_eq!(setting("Service", hook), None, "unexpected {hook}");
    }
    for forbidden in ["CAP_NET_ADMIN", "/dev/net/tun", "ip route", "nft"] {
        assert!(!UNIT.contains(forbidden), "unexpected `{forbidden}` access");
    }
}

#[test]
fn service_installs_into_the_normal_multi_user_boot_target() {
    assert_eq!(setting("Install", "WantedBy"), Some("multi-user.target"));
}
