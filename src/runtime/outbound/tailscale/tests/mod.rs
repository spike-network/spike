use super::*;
use crate::profile::{ParseOptions, parse_str};
use std::sync::atomic::AtomicUsize;

#[cfg(target_os = "macos")]
mod traffic;

#[cfg(unix)]
struct CleanupFixture(PathBuf);

#[cfg(unix)]
impl CleanupFixture {
    fn new() -> Self {
        use std::os::unix::fs::DirBuilderExt;
        let path = std::env::temp_dir().join(format!("sc-{:016x}", rand::random::<u64>()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }
}

#[cfg(unix)]
impl Drop for CleanupFixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn socket_and_fallback_cleanup_wait_for_daemon_exit() {
    let fixture = CleanupFixture::new();
    let context = crate::runtime::dns::ConnectorDnsContext::new(None);
    let directory = fixture.0.join("fallback");
    ensure_private_directory(&directory).unwrap();
    let path = directory.join("daemon.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let mut child = None;
    context
        .scope(async {
            let mut socket = RuntimeSocket::new(path.clone(), Some(directory.clone()));
            let mut command = Command::new("sh");
            command.args(["-c", "exec sleep 10"]);
            child = Some(
                ManagedChild::spawn_with_cleanup(&mut command, false, vec![socket.defer_cleanup()])
                    .unwrap(),
            );
            drop(socket);
            assert!(path.exists());
        })
        .await;
    assert!(
        context
            .children
            .close_and_wait(Duration::from_millis(10))
            .await
            .is_err()
    );
    assert!(path.exists());
    drop(listener);
    drop(child);
    context
        .children
        .close_and_wait(Duration::from_secs(2))
        .await
        .unwrap();
    assert!(!path.exists());
    assert!(!directory.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn cancelled_registration_keeps_auth_file_until_cli_exit() {
    let fixture = CleanupFixture::new();
    let context = crate::runtime::dns::ConnectorDnsContext::new(None);
    let mut path = None;
    context
        .scope(async {
            let auth = AuthKeyFile::create(&fixture.0, "mock-auth-key").unwrap();
            path = Some(auth.path.clone());
            let mut command = Command::new("sh");
            command
                .args(["-c", "test -r \"$SPIKE_MOCK_AUTH_FILE\" && exec sleep 10"])
                .env("SPIKE_MOCK_AUTH_FILE", &auth.path);
            let mut output = Box::pin(registration::run(
                &mut command,
                vec![auth.defer_cleanup()],
                |_| Ok(()),
            ));
            tokio::select! {
                result = &mut output => panic!("mock registration exited early: {result:?}"),
                _ = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
            assert!(path.as_ref().unwrap().exists());
            drop(output);
        })
        .await;
    context
        .children
        .close_and_wait(Duration::from_secs(2))
        .await
        .unwrap();
    assert!(!path.unwrap().exists());
}

#[cfg(unix)]
#[tokio::test]
async fn completed_registration_releases_auth_file_after_cli_exit() {
    let fixture = CleanupFixture::new();
    let context = crate::runtime::dns::ConnectorDnsContext::new(None);
    let mut path = None;
    context
        .scope(async {
            let auth = AuthKeyFile::create(&fixture.0, "mock-auth-key").unwrap();
            path = Some(auth.path.clone());
            let mut command = Command::new("sh");
            command
                .args(["-c", "test -r \"$SPIKE_MOCK_AUTH_FILE\""])
                .env("SPIKE_MOCK_AUTH_FILE", &auth.path);
            let (status, _) =
                registration::run(&mut command, vec![auth.defer_cleanup()], |_| Ok(()))
                    .await
                    .unwrap();
            assert!(status.success());
        })
        .await;
    context
        .children
        .close_and_wait(Duration::from_secs(2))
        .await
        .unwrap();
    assert!(!path.unwrap().exists());
}

#[cfg(unix)]
#[tokio::test]
async fn failed_and_unpolled_registration_release_auth_files() {
    let fixture = CleanupFixture::new();
    let context = crate::runtime::dns::ConnectorDnsContext::new(None);
    context
        .scope(async {
            for poll in [false, true] {
                let auth = AuthKeyFile::create(&fixture.0, "mock-auth-key").unwrap();
                let path = auth.path.clone();
                let mut command = Command::new("/nonexistent-mock-child.example.test");
                let output =
                    registration::run(&mut command, vec![auth.defer_cleanup()], |_| Ok(()));
                if poll {
                    assert!(output.await.is_err());
                } else {
                    drop(output);
                }
                assert!(!path.exists());
            }
        })
        .await;
    context
        .children
        .close_and_wait(Duration::from_secs(2))
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn replaced_socket_is_preserved_and_retirement_fails() {
    for started in [false, true] {
        let fixture = CleanupFixture::new();
        let context = crate::runtime::dns::ConnectorDnsContext::new(None);
        let path = fixture.0.join("daemon.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        context
            .scope(async {
                let mut socket = RuntimeSocket::new(path.clone(), None);
                let child = if started {
                    let mut command = Command::new("sh");
                    command.args(["-c", "exit 0"]);
                    let mut child = ManagedChild::spawn_with_cleanup(
                        &mut command,
                        false,
                        vec![socket.defer_cleanup()],
                    )
                    .unwrap();
                    child.wait().await.unwrap();
                    Some(child)
                } else {
                    None
                };
                drop(listener);
                std::fs::remove_file(&path).unwrap();
                std::fs::write(&path, b"mock-unrelated-file").unwrap();
                drop(child);
                drop(socket);
            })
            .await;
        assert!(
            context
                .children
                .close_and_wait(Duration::from_secs(2))
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"mock-unrelated-file");
    }
}

fn parse_config(section: &str) -> Result<Arc<TailscaleConfig>> {
    let profile = parse_str(
        &format!(
            "[Proxy]\nReference = tailscale, section-name=reference\n\n[Tailscale reference]\n{section}\n"
        ),
        &ParseOptions::default(),
    )?;
    config_from_profile(&profile, "reference")
}

#[test]
fn parses_headless_tailscale_section_without_exposing_auth_key() {
    let config = parse_config(
        "auth-key = mock-auth-key\ncontrol-url = https://control.example.test\nhostname = Spike-Node\nderp-only = true\nexit-node = none\nidle-keepalive = 30\nprefer-ipv6 = true\ndns-server = 100.64.0.53, [fd7a:115c:a1e0::53]:5353\nmtu = 1280",
    )
    .unwrap();
    assert_eq!(config.hostname.as_deref(), Some("spike-node"));
    assert!(config.derp_only);
    assert_eq!(config.exit_node, ExitNodeSelector::None);
    assert_eq!(config.idle_keepalive, Some(Duration::from_secs(30)));
    assert!(config.prefer_ipv6);
    assert_eq!(config.dns_servers.len(), 2);
    assert!(!format!("{config:?}").contains("mock-auth-key"));
}

#[test]
fn peer_access_is_denied_unless_allowed_or_implied() {
    let closed = parse_config("auth-key = mock-auth-key").unwrap();
    assert!(!closed.peer_access());
    assert_eq!(
        peer_access_args(&closed, &RegistrationPurpose::Runtime),
        [
            "--shields-up=true",
            "--advertise-exit-node=false",
            "--advertise-routes="
        ]
    );

    let open = parse_config("auth-key = mock-auth-key\nallow-peer-access = true").unwrap();
    let legacy = parse_config("auth-key = mock-auth-key\naccept-incoming = true").unwrap();
    assert!(open.peer_access() && legacy.peer_access());
    assert_eq!(open.config_digest, legacy.config_digest);
    assert_ne!(open.config_digest, closed.config_digest);
    assert_eq!(
        peer_access_args(&open, &RegistrationPurpose::Runtime)[0],
        "--shields-up=false"
    );
    assert_eq!(
        peer_access_args(&open, &RegistrationPurpose::Authorization)[0],
        "--shields-up=true"
    );
    let duplicate =
        parse_config("auth-key = mock-auth-key\naccept-incoming = true\nallow-peer-access = false")
            .unwrap_err()
            .to_string();
    assert!(duplicate.contains("duplicate"));

    let routes = parse_config(
        "auth-key = mock-auth-key\nadvertise-exit-node = true\nadvertise-routes = 192.0.2.0/24, 2001:db8::/32, 192.0.2.0/24",
    )
    .unwrap();
    assert!(routes.peer_access() && !routes.allow_peer_access);
    assert_eq!(
        peer_access_args(&routes, &RegistrationPurpose::Runtime),
        [
            "--shields-up=false",
            "--advertise-exit-node=true",
            "--advertise-routes=192.0.2.0/24,2001:db8::/32"
        ]
    );
    assert_eq!(
        peer_access_args(&routes, &RegistrationPurpose::Authorization),
        [
            "--shields-up=true",
            "--advertise-exit-node=false",
            "--advertise-routes="
        ]
    );
    let subnet =
        parse_config("auth-key = mock-auth-key\nadvertise-routes = 198.51.100.0/24").unwrap();
    assert!(subnet.peer_access());

    for (value, expected) in [
        ("192.0.2.1/24", "host bits"),
        ("2001:db8::1/32", "host bits"),
        ("0.0.0.0/0", "default route"),
        ("::/0", "default route"),
        ("192.0.2.0", "CIDR"),
        ("192.0.2.0/33", "invalid"),
        ("", "must not be empty"),
    ] {
        let error = parse_config(&format!(
            "auth-key = mock-auth-key\nadvertise-routes = {value}"
        ))
        .unwrap_err();
        assert!(
            format!("{error:#}").contains(expected),
            "{value}: {error:#}"
        );
    }
}

#[test]
fn peer_access_fields_keep_existing_digests_when_unset() {
    let plain = parse_config("auth-key = mock-auth-key").unwrap();
    let explicit = parse_config(
        "auth-key = mock-auth-key\nallow-peer-access = false\nadvertise-exit-node = false",
    )
    .unwrap();
    assert_eq!(plain.config_digest, explicit.config_digest);
    assert_eq!(plain.history_fingerprint(), explicit.history_fingerprint());
    let open = parse_config("auth-key = mock-auth-key\nallow-peer-access = true").unwrap();
    assert_ne!(plain.history_fingerprint(), open.history_fingerprint());
}

#[test]
fn login_methods_are_exclusive_and_required() {
    let both = parse_config("auth-key = mock-auth-key\ninteractive-login = true")
        .unwrap_err()
        .to_string();
    assert!(both.contains("mutually exclusive"));
    let neither = parse_config("hostname = spike-node")
        .unwrap_err()
        .to_string();
    assert!(neither.contains("requires auth-key"));
}

#[test]
fn control_url_diagnostics_preserve_runtime_value_without_echoing_private_parts() {
    let url = "https://control.example.test/mock-secret-path?token=mock-secret-query";
    let config = parse_config(&format!("interactive-login = true\ncontrol-url = {url}")).unwrap();
    assert_eq!(config.control_url, url);
    let debug = format!("{config:?}");
    assert!(debug.contains("control.example.test"));
    assert!(!debug.contains("mock-secret"));
    let error =
        validate_control_url("https://control.example.test/mock-secret invalid").unwrap_err();
    assert!(!format!("{error:#}").contains("mock-secret"));
}

#[tokio::test]
async fn malformed_policy_proxy_targets_do_not_echo_login_material() {
    for request in [
        "GET http://[mock-secret HTTP/1.1\r\n\r\n",
        "CONNECT [mock-secret HTTP/1.1\r\n\r\n",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        let fail_dial: UnderlyingDial =
            Arc::new(|_, _| Box::pin(async { bail!("mock malformed request must not dial") }));
        let error = serve_policy_proxy_connection(
            server,
            Arc::clone(&fail_dial),
            fail_dial,
            "control.example.test",
        )
        .await
        .err()
        .unwrap();
        assert!(format!("{error:#}").contains("invalid Tailscale"));
        assert!(!format!("{error:#}").contains("mock-secret"));
    }
}

#[test]
fn parses_listener_address_from_official_daemon_log() {
    let address =
        parse_socks_listener("2026/08/10 00:00:00 SOCKS5 listening on 127.0.0.1:43123").unwrap();
    assert_eq!(address, "127.0.0.1:43123".parse().unwrap());
}

#[cfg(unix)]
#[test]
fn falls_back_to_a_private_short_runtime_socket_path() {
    let long_directory = std::env::temp_dir().join("x".repeat(120));
    let socket = allocate_socket_path(&long_directory, "0123456789ab").unwrap();
    let fallback_directory = socket
        .fallback_directory
        .as_ref()
        .expect("long path must use a fallback")
        .clone();

    assert_eq!(socket.path, fallback_directory.join("daemon.sock"));
    assert!(socket.path.as_os_str().as_encoded_bytes().len() < 104);
    use std::os::unix::fs::PermissionsExt;
    let permissions = std::fs::metadata(&fallback_directory)
        .unwrap()
        .permissions();
    assert_eq!(permissions.mode() & 0o777, 0o700);

    drop(socket);
    assert!(!fallback_directory.exists());
}

#[cfg(windows)]
#[test]
fn windows_daemons_listen_on_unique_named_pipes() {
    let directory = std::env::temp_dir().join("x".repeat(240));
    let first = allocate_socket_path(&directory, "0123456789ab").unwrap();
    let second = allocate_socket_path(&directory, "0123456789ab").unwrap();
    let name = first.path.to_str().unwrap();
    assert!(name.starts_with(r"\\.\pipe\spike-ts-"));
    assert!(name.contains("-0123456789ab-"));
    assert!(name.len() < 256);
    assert_ne!(first.path, second.path);
    assert!(!directory.exists());
}

#[test]
fn automatic_exit_node_requires_exactly_one_online_candidate() {
    let one = serde_json::json!({
        "Peer": {
            "nodekey:one": {
                "Online": true,
                "ExitNodeOption": true,
                "TailscaleIPs": ["100.64.0.9"]
            },
            "nodekey:offline": {
                "Online": false,
                "ExitNodeOption": true,
                "TailscaleIPs": ["100.64.0.10"]
            }
        }
    });
    assert_eq!(automatic_exit_node(&one).unwrap(), "100.64.0.9");
    assert!(automatic_exit_node(&serde_json::json!({"Peer": {}})).is_err());
    let ambiguous = serde_json::json!({
        "Peer": {
            "nodekey:one": {
                "Online": true,
                "ExitNodeOption": true,
                "TailscaleIPs": ["100.64.0.9"]
            },
            "nodekey:two": {
                "Online": true,
                "ExitNodeOption": true,
                "TailscaleIPs": ["100.64.0.10"]
            }
        }
    });
    assert!(automatic_exit_node(&ambiguous).is_err());
}

#[test]
fn native_probe_is_only_used_without_an_exit_node() {
    assert!(
        parse_config("auth-key = mock-auth-key")
            .unwrap()
            .uses_native_probe()
    );
    assert!(
        !parse_config("auth-key = mock-auth-key\nexit-node = auto")
            .unwrap()
            .uses_native_probe()
    );
    assert!(
        !parse_config("auth-key = mock-auth-key\nexit-node = peer.example.test")
            .unwrap()
            .uses_native_probe()
    );
}

#[test]
fn native_probe_prefers_direct_active_peers_and_requested_family() {
    let status = serde_json::json!({
        "Peer": {
            "nodekey:relay": {
                "Online": true,
                "Active": true,
                "Relay": "mock",
                "TailscaleIPs": ["100.64.0.9", "fd7a:115c:a1e0::9"]
            },
            "nodekey:direct-idle": {
                "Online": true,
                "CurAddr": "203.0.113.9:41641",
                "TailscaleIPs": ["100.64.0.10"]
            },
            "nodekey:direct-active": {
                "Online": true,
                "Active": true,
                "CurAddr": "203.0.113.10:41641",
                "TailscaleIPs": ["100.64.0.11", "fd7a:115c:a1e0::11"]
            },
            "nodekey:offline": {
                "Online": false,
                "TailscaleIPs": ["100.64.0.12"]
            }
        }
    });
    assert_eq!(
        native_probe_targets(&status, false),
        ["100.64.0.11", "100.64.0.10", "100.64.0.9"]
    );
    assert_eq!(native_probe_targets(&status, true)[0], "fd7a:115c:a1e0::11");
}

#[test]
fn runtime_status_exposes_paths_without_identity_material() {
    let config = parse_config(
        "auth-key = mock-auth-key\ncontrol-url = https://control.example.test/path?token=mock-secret\nhostname = spike-node\nexit-node = auto",
    )
    .unwrap();
    let mut report = configured_runtime_status(&config, true);
    populate_runtime_status(
        &mut report,
        &serde_json::json!({
            "BackendState": "Running",
            "TailscaleIPs": ["100.64.0.1"],
            "Self": {
                "HostName": "spike-node",
                "DNSName": "spike-node.example-tailnet.ts.net.",
                "Relay": "mock-relay"
            },
            "CurrentTailnet": { "MagicDNSSuffix": "example-tailnet.ts.net" },
            "ExitNodeStatus": { "TailscaleIPs": ["100.64.0.9"] },
            "Health": ["mock warning"],
            "Peer": {
                "nodekey:private-material": {
                    "DNSName": "direct.example-tailnet.ts.net.",
                    "TailscaleIPs": ["100.64.0.10"],
                    "Online": true,
                    "Active": true,
                    "CurAddr": "203.0.113.10:41641",
                    "ExitNodeOption": true
                },
                "nodekey:also-private": {
                    "HostName": "relay-peer",
                    "TailscaleIPs": ["100.64.0.11"],
                    "Online": true,
                    "Relay": "mock-relay"
                }
            }
        }),
    );
    assert_eq!(report.state, "ready");
    assert_eq!(report.control_host, "control.example.test");
    assert_eq!(report.transport, "derp_only");
    assert_eq!(report.selected_exit_node.as_deref(), Some("100.64.0.9"));
    assert_eq!(report.health_issues, 1);
    assert_eq!(report.peers[0].path, "direct");
    assert_eq!(report.peers[1].path, "relay");
    let debug = format!("{report:?}");
    assert!(!debug.contains("mock-auth-key"));
    assert!(!debug.contains("mock-secret"));
    assert!(!debug.contains("nodekey:"));
}

#[test]
fn runtime_status_cache_expires_and_stays_bounded() {
    let mut cache = RuntimeStatusCache::default();
    let now = Instant::now();
    let config = parse_config("auth-key = mock-auth-key").unwrap();
    let status = configured_runtime_status(&config, false);
    let key = |session| RuntimeStatusCacheKey {
        session,
        scope: format!("scope-{session}"),
        config_digest: config.config_digest,
    };

    cache.insert(key(0), status.clone(), now);
    assert_eq!(cache.get(&key(0), now), Some(status.clone()));
    assert_eq!(cache.get(&key(0), now + RUNTIME_STATUS_CACHE_TTL), None);

    for session in 0..=MAX_RUNTIME_STATUS_CACHE_ENTRIES {
        cache.insert(key(session), status.clone(), now);
    }
    assert_eq!(cache.entries.len(), MAX_RUNTIME_STATUS_CACHE_ENTRIES);
    assert!(
        cache
            .entries
            .contains_key(&key(MAX_RUNTIME_STATUS_CACHE_ENTRIES))
    );
}

#[test]
fn parses_official_ping_latency_units() {
    assert_eq!(
        parse_ping_latency_ms("pong from peer (100.64.0.9) via DERP(mock) in 1.023s\n").unwrap(),
        1023
    );
    assert_eq!(
        parse_ping_latency_ms("pong from peer (100.64.0.9) via 203.0.113.9:41641 in 88.2ms\n")
            .unwrap(),
        89
    );
    assert!(parse_ping_latency_ms("no reply\n").is_err());
}

#[test]
fn split_dns_routes_are_normalized_bounded_and_matched_by_longest_suffix() {
    let value = serde_json::json!({
        "SplitDNSRoutes": {
            "Corp.Example.Test.": [{"Addr": "100.64.0.53"}, {"Addr": "100.64.0.53"}],
            "lab.corp.example.test": [{"Addr": "[2001:db8::53]:5353"}],
            "suppressed.example.test": [],
            "doh.example.test": [{"Addr": "https://dns.example.test/dns-query"}],
            "": [{"Addr": "192.0.2.53"}]
        }
    });
    let routes = split_dns_routes_from_status(&value);
    assert_eq!(
        routes,
        vec![
            SplitDnsRoute {
                domain: "corp.example.test".into(),
                resolvers: vec!["100.64.0.53".into()],
            },
            SplitDnsRoute {
                domain: "doh.example.test".into(),
                resolvers: vec!["https://dns.example.test/dns-query".into()],
            },
            SplitDnsRoute {
                domain: "lab.corp.example.test".into(),
                resolvers: vec!["[2001:db8::53]:5353".into()],
            },
        ]
    );
    assert!(split_dns_routes_from_status(&serde_json::json!({})).is_empty());
    assert_eq!(
        split_dns_route_for(&routes, "host.lab.corp.example.test").map(|r| r.domain.as_str()),
        Some("lab.corp.example.test")
    );
    assert_eq!(
        split_dns_route_for(&routes, "corp.example.test").map(|r| r.domain.as_str()),
        Some("corp.example.test")
    );
    assert!(split_dns_route_for(&routes, "notcorp.example.test").is_none());
    assert_eq!(
        routes[0].socket_resolvers(),
        vec!["100.64.0.53:53".parse::<SocketAddr>().unwrap()]
    );
    assert_eq!(
        routes[2].socket_resolvers(),
        vec!["[2001:db8::53]:5353".parse::<SocketAddr>().unwrap()]
    );
    assert!(routes[1].socket_resolvers().is_empty());
    let many = serde_json::Value::Object(
        (0..MAX_SPLIT_DNS_ROUTES + 5)
            .map(|index| {
                (
                    format!("d{index}.example.test"),
                    serde_json::json!([{"Addr": "192.0.2.53"}]),
                )
            })
            .collect(),
    );
    assert_eq!(
        split_dns_routes_from_status(&serde_json::json!({"SplitDNSRoutes": many})).len(),
        MAX_SPLIT_DNS_ROUTES
    );
}

#[test]
fn extracts_only_magic_dns_suffix_and_visible_peer_addresses() {
    let status = serde_json::json!({
        "CurrentTailnet": { "MagicDNSSuffix": "Example-Tailnet.TS.NET." },
        "Peer": {
            "nodekey:one": {
                "TailscaleIPs": ["100.64.0.9", "fd7a:115c:a1e0::9"],
                "PrimaryRoutes": ["10.20.0.0/16", "0.0.0.0/0"]
            },
            "nodekey:bad": { "TailscaleIPs": ["not-an-ip"] }
        }
    });
    let routes = dynamic_routes_from_status(&status);
    assert_eq!(routes.domain_suffixes, ["example-tailnet.ts.net"]);
    assert_eq!(routes.addresses.len(), 2);
    assert!(routes.addresses.contains(&"100.64.0.9".parse().unwrap()));
    assert!(
        routes
            .addresses
            .contains(&"fd7a:115c:a1e0::9".parse().unwrap())
    );
}

#[test]
fn extracts_magic_dns_records_and_honors_family_preference() {
    let status = serde_json::json!({
        "Self": {
            "DNSName": "client.tailnet.example.test.",
            "TailscaleIPs": ["100.64.0.1"]
        },
        "Peer": {
            "nodekey:one": {
                "DNSName": "peer.tailnet.example.test.",
                "TailscaleIPs": ["100.64.0.9", "fd7a:115c:a1e0::9"]
            }
        }
    });
    let records = magic_dns_from_status(&status);
    let addresses = records.hosts.get("peer.tailnet.example.test").unwrap();
    assert_eq!(order_addresses(addresses.clone(), false)[0], "100.64.0.9");
    assert_eq!(
        order_addresses(addresses.clone(), true)[0],
        "fd7a:115c:a1e0::9"
    );
    assert_eq!(
        records.self_addresses,
        ["100.64.0.1".parse::<IpAddr>().unwrap()]
    );
}

#[test]
fn live_sessions_report_their_own_tailnet_addresses() {
    let own: IpAddr = "100.64.0.77".parse().unwrap();
    assert!(!is_session_self_address(own));
    let records = Arc::new(RwLock::new(magic_dns_from_status(&serde_json::json!({
        "TailscaleIPs": ["100.64.0.77", "fd7a:115c:a1e0::77"]
    }))));
    register_session_records(&records);
    assert!(is_session_self_address(own));
    assert!(is_session_self_address(
        "fd7a:115c:a1e0::77".parse().unwrap()
    ));
    assert!(!is_session_self_address("100.64.0.78".parse().unwrap()));
    drop(records);
    assert!(!is_session_self_address(own));
}

#[test]
fn parses_dns_answers_and_socks5_udp_frames() {
    let id = 0x1234;
    let query = build_dns_query(id, "service.example.test", 1).unwrap();
    let mut response = query.clone();
    response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
    response.extend_from_slice(&60u32.to_be_bytes());
    response.extend_from_slice(&4u16.to_be_bytes());
    response.extend_from_slice(&[100, 64, 0, 9]);
    let parsed = parse_dns_response(&response, id, 1).unwrap();
    assert_eq!(parsed.addresses, ["100.64.0.9".parse::<IpAddr>().unwrap()]);
    assert!(!parsed.truncated);

    let destination: SocketAddr = "100.64.0.53:53".parse().unwrap();
    let packet = encode_socks5_udp(destination, &query);
    let (decoded, payload) = parse_socks5_udp(&packet).unwrap();
    assert_eq!(decoded, destination);
    assert_eq!(payload, query);
}

#[tokio::test]
async fn policy_http_proxy_separates_control_and_derp_dials() {
    let context = crate::runtime::dns::ConnectorDnsContext::new(None);
    let control = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let control_address = control.local_addr().unwrap();
    let derp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let derp_address = derp.local_addr().unwrap();
    let control_task = tokio::spawn(echo_once(control));
    let derp_task = tokio::spawn(echo_once(derp));
    let derp_calls = Arc::new(AtomicUsize::new(0));
    let calls = Arc::clone(&derp_calls);
    let expected = Arc::clone(&context);
    let derp_dial: UnderlyingDial = Arc::new(move |_host, _port| {
        assert!(Arc::ptr_eq(
            &crate::runtime::dns::ConnectorDnsContext::current().unwrap(),
            &expected,
        ));
        calls.fetch_add(1, Ordering::AcqRel);
        Box::pin(async move {
            Ok(AnyStream::new(
                TcpStream::connect(derp_address)
                    .await
                    .context("connect test DERP")?,
            ))
        })
    });
    let control_calls = Arc::new(AtomicUsize::new(0));
    let calls = Arc::clone(&control_calls);
    let expected = Arc::clone(&context);
    let control_dial: UnderlyingDial = Arc::new(move |_host, _port| {
        assert!(Arc::ptr_eq(
            &crate::runtime::dns::ConnectorDnsContext::current().unwrap(),
            &expected,
        ));
        calls.fetch_add(1, Ordering::AcqRel);
        Box::pin(async move {
            Ok(AnyStream::new(
                TcpStream::connect(control_address)
                    .await
                    .context("connect test control plane")?,
            ))
        })
    });
    let proxy = context
        .scope(PolicyHttpProxy::start(
            derp_dial,
            control_dial,
            "control.example.test".to_string(),
        ))
        .await
        .unwrap();
    assert!(crate::runtime::dns::ConnectorDnsContext::current().is_none());

    assert_proxy_echo(proxy.address, "control.example.test:443", b"control-routed").await;
    assert_eq!(control_calls.load(Ordering::Acquire), 1);
    assert_eq!(derp_calls.load(Ordering::Acquire), 0);
    assert_proxy_echo(proxy.address, "derp.example.test:443", b"derp-underlying").await;
    assert_eq!(control_calls.load(Ordering::Acquire), 1);
    assert_eq!(derp_calls.load(Ordering::Acquire), 1);
    control_task.await.unwrap();
    derp_task.await.unwrap();
}

#[tokio::test]
async fn policy_http_proxy_rebinds_only_routed_dials() {
    let listener = || async {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        (address, tokio::spawn(echo_once(listener)))
    };
    let counted = |address: SocketAddr, calls: &Arc<AtomicUsize>| -> UnderlyingDial {
        let calls = Arc::clone(calls);
        Arc::new(move |_host, _port| {
            calls.fetch_add(1, Ordering::AcqRel);
            Box::pin(async move { Ok(AnyStream::new(TcpStream::connect(address).await?)) })
        })
    };
    let (direct_address, direct_task) = listener().await;
    let (first_address, first_task) = listener().await;
    let (second_address, second_task) = listener().await;
    let direct_calls = Arc::new(AtomicUsize::new(0));
    let first_calls = Arc::new(AtomicUsize::new(0));
    let second_calls = Arc::new(AtomicUsize::new(0));
    let proxy = PolicyHttpProxy::for_transport(
        PolicyTransportDials {
            derp: Some(counted(first_address, &first_calls)),
            control: None,
        },
        counted(direct_address, &direct_calls),
        "control.example.test".to_string(),
        false,
    )
    .await
    .unwrap()
    .unwrap();
    let derp_only = PolicyTransportDials {
        derp: Some(counted(second_address, &second_calls)),
        control: None,
    };
    assert!(proxy.accepts(&derp_only));
    assert!(!proxy.accepts(&PolicyTransportDials {
        derp: Some(counted(second_address, &second_calls)),
        control: Some(counted(second_address, &second_calls)),
    }));
    assert!(!proxy.accepts(&PolicyTransportDials {
        derp: None,
        control: None,
    }));
    assert_proxy_echo(proxy.address, "derp.example.test:443", b"before").await;
    proxy.rebind(derp_only);
    assert_proxy_echo(proxy.address, "derp.example.test:443", b"after").await;
    assert_proxy_echo(proxy.address, "control.example.test:443", b"direct").await;
    assert_eq!(first_calls.load(Ordering::Acquire), 1);
    assert_eq!(second_calls.load(Ordering::Acquire), 1);
    assert_eq!(direct_calls.load(Ordering::Acquire), 1);
    for task in [direct_task, first_task, second_task] {
        task.await.unwrap();
    }
    assert!(
        PolicyHttpProxy::for_transport(
            PolicyTransportDials {
                derp: None,
                control: None,
            },
            counted(direct_address, &direct_calls),
            "control.example.test".to_string(),
            false,
        )
        .await
        .unwrap()
        .is_none()
    );

    // A bound policy sends both kinds through its interface-bound direct dial.
    let (derp_address, derp_task) = listener().await;
    let (control_address, control_task) = listener().await;
    let bound_calls = Arc::new(AtomicUsize::new(0));
    let addresses = [derp_address, control_address];
    let bound_dial: UnderlyingDial = {
        let calls = Arc::clone(&bound_calls);
        Arc::new(move |_host, _port| {
            let address = addresses[calls.fetch_add(1, Ordering::AcqRel)];
            Box::pin(async move { Ok(AnyStream::new(TcpStream::connect(address).await?)) })
        })
    };
    let bound = PolicyHttpProxy::for_transport(
        PolicyTransportDials {
            derp: None,
            control: None,
        },
        bound_dial,
        "control.example.test".to_string(),
        true,
    )
    .await
    .unwrap()
    .expect("a bound policy routes through the proxy");
    assert!(bound.accepts(&PolicyTransportDials {
        derp: None,
        control: None,
    }));
    assert_proxy_echo(bound.address, "derp.example.test:443", b"bound-derp").await;
    assert_proxy_echo(bound.address, "control.example.test:443", b"bound-control").await;
    assert_eq!(bound_calls.load(Ordering::Acquire), 2);
    for task in [derp_task, control_task] {
        task.await.unwrap();
    }
}

#[test]
fn dynamic_route_sink_moves_published_routes_to_a_new_router() {
    use crate::runtime::router::{DynamicPolicyRoutes, RequestMeta, Router};
    let router = || {
        let profile = crate::profile::parse_str(
            "[Rule]\nFINAL,REJECT\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        Arc::new(Router::from_profile(&profile, PathBuf::from(".")))
    };
    let peer = RequestMeta {
        host: "peer.tailnet.example.test".into(),
        port: 443,
        ..Default::default()
    };
    let previous = router();
    let current = router();
    let previous_target: Arc<dyn crate::runtime::network::DynamicRouteTarget> = previous.clone();
    let sink = DynamicRouteSink::new(Arc::downgrade(&previous_target), "Tailnet");
    assert!(sink.replace(DynamicPolicyRoutes {
        domain_suffixes: vec!["tailnet.example.test".into()],
        addresses: vec!["100.64.0.9".parse().unwrap()],
    }));
    assert_eq!(current.match_policy(&peer), "REJECT");

    let current_target: Arc<dyn crate::runtime::network::DynamicRouteTarget> = current.clone();
    sink.retarget(Arc::downgrade(&current_target));
    assert_eq!(current.match_policy(&peer), "Tailnet");
    assert_eq!(previous.match_policy(&peer), "Tailnet");
    drop(sink);
    assert_eq!(current.match_policy(&peer), "REJECT");
}

async fn echo_once(listener: TcpListener) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut payload = [0_u8; 64];
    let length = stream.read(&mut payload).await.unwrap();
    stream.write_all(&payload[..length]).await.unwrap();
}

async fn assert_proxy_echo(proxy: SocketAddr, authority: &str, payload: &[u8]) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\n") {
        response.push(stream.read_u8().await.unwrap());
    }
    assert!(response.starts_with(b"HTTP/1.1 200"));
    stream.write_all(payload).await.unwrap();
    let mut echoed = vec![0_u8; payload.len()];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, payload);
}

#[cfg(all(test, target_os = "linux"))]
mod parent_death_tests {
    use super::super::*;

    const HELPER_ENV: &str = "SPIKE_TEST_TAILSCALE_PARENT_DEATH_HELPER";

    #[tokio::test(flavor = "current_thread")]
    async fn tailscale_child_exits_when_runtime_parent_dies() {
        if let Some(pid_file) = std::env::var_os(HELPER_ENV) {
            let mut command = Command::new("sleep");
            command.arg("60");
            crate::runtime::outbound::configure_child_parent_death_signal(&mut command);
            let child = command.spawn().expect("spawn parent-death test child");
            let pid = child.id().expect("test child has a process ID");
            std::fs::write(pid_file, pid.to_string()).expect("publish test child process ID");
            let _child = child;
            std::future::pending::<()>().await;
            unreachable!();
        }

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock follows the Unix epoch")
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "spike-tailscale-parent-death-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).expect("create parent-death test directory");
        let pid_file = directory.join("child.pid");
        let mut helper = std::process::Command::new(
            std::env::current_exe().expect("resolve current test executable"),
        )
        .arg("tailscale_child_exits_when_runtime_parent_dies")
        .arg("--nocapture")
        .env(HELPER_ENV, &pid_file)
        .spawn()
        .expect("spawn parent-death test helper");

        let child_pid = loop {
            if let Ok(value) = std::fs::read_to_string(&pid_file) {
                break value
                    .trim()
                    .parse::<i32>()
                    .expect("parse test child process ID");
            }
            assert!(
                helper.try_wait().expect("inspect test helper").is_none(),
                "parent-death test helper exited before publishing its child"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };

        // SAFETY: helper.id() identifies the owned child process.
        assert_eq!(
            unsafe { libc::kill(helper.id().cast_signed(), libc::SIGKILL) },
            0,
            "kill parent-death test helper"
        );
        helper.wait().expect("reap parent-death test helper");

        for _ in 0..250 {
            // SAFETY: signal zero only checks whether this test-owned PID exists.
            if unsafe { libc::kill(child_pid, 0) } != 0
                && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            {
                std::fs::remove_file(&pid_file).expect("remove parent-death child PID file");
                std::fs::remove_dir(&directory).expect("remove parent-death test directory");
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // SAFETY: best-effort cleanup of the test-owned child before failing.
        unsafe {
            libc::kill(child_pid, libc::SIGKILL);
        }
        let _ = std::fs::remove_file(pid_file);
        let _ = std::fs::remove_dir(directory);
        panic!("Tailscale child {child_pid} survived its runtime parent");
    }
}
