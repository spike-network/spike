use super::*;

#[test]
fn unknown_leaf_underlying_policy_is_rejected() {
    let profile = parse_str(
        "[Proxy]\nEntry = socks5, proxy.example.test, 1080, underlying-proxy=Missing\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let error = PolicyTable::from_profile(&profile).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("references unknown underlying policy `Missing`"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn conditional_underlying_cycle_is_rejected_for_the_group_member_only() {
    let profile = parse_str(
            "[Proxy]\nEntry = socks5, entry.example.test, 1080, underlying-proxy=Relay\nExit = socks5, exit.example.test, 1080\n[Proxy Group]\nRelay = select, Entry, Exit\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    let error = table
        .validate_group_member_underlying("Relay", "Entry")
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("Relay -> Entry -> Relay"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn conditional_underlying_cycle_does_not_reject_safe_nested_group_route() {
    let profile = parse_str(
            "[Proxy]\nExit = snell, exit.example.test, 443, psk=mock-secret, version=5, underlying-proxy=Relay\nLoop = socks5, loop.example.test, 1080, underlying-proxy=Relay\nEntry = socks5, entry.example.test, 1080\n[Proxy Group]\nRelay = select, Loop, Entry\nDestination = select, Exit\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    table
        .validate_group_member_underlying("Destination", "Exit")
        .unwrap();
    let error = table
        .validate_group_member_underlying("Relay", "Loop")
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("Relay -> Loop -> Relay"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn group_underlying_cycle_is_rejected_for_the_group_member_only() {
    let profile = parse_str(
            "[Proxy]\nEntry = socks5, entry.example.test, 1080\n[Proxy Group]\nRelay = select, Entry, DIRECT, underlying-proxy=Hop\nHop = select, Relay\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    let error = table
        .validate_group_member_underlying("Relay", "Entry (via Hop)")
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("Relay -> Entry (via Hop) -> Hop -> Relay"),
        "unexpected error: {error:#}"
    );
    table
        .validate_group_member_underlying("Relay", "DIRECT")
        .unwrap();
}

#[test]
fn underlying_validation_preserves_pure_group_cycle_contract() {
    let profile = parse_str(
            "[Proxy]\nEntry = socks5, entry.example.test, 1080, underlying-proxy=Outer\n[Proxy Group]\nOuter = select, First\nFirst = select, Second\nSecond = select, First\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

    PolicyTable::from_profile(&profile)
        .unwrap()
        .validate_group_policy_references()
        .unwrap();
}

#[test]
fn expanded_group_member_validation_rejects_unknown_members() {
    for kind in ["select", "url-test", "fallback", "load-balance"] {
        let profile = parse_str(
            &format!("[Proxy Group]\nChoice = {kind},DIRECT,Missing\n"),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let error = PolicyTable::from_profile(&profile)
            .unwrap()
            .validate_group_policy_references()
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Policy group Choice references an unavailable policy"
        );
        let detail = crate::runtime::user_error::error_detail(&error).unwrap();
        assert_eq!(detail.code, "profile.group_member_unavailable");
        assert_eq!(detail.args["group"], "Choice");
        assert_eq!(detail.args["member"], "Missing");
    }
    for members in ["node", "direct", "reject", "other"] {
        let profile = parse_str(
            &format!(
                "[Proxy]\nNode = direct\n[Proxy Group]\nChoice = select,{members}\nOther = select,DIRECT\n"
            ),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let error = PolicyTable::from_profile(&profile)
            .unwrap()
            .validate_group_policy_references()
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Policy group Choice references an unavailable policy",
            "{members}"
        );
        let detail = crate::runtime::user_error::error_detail(&error).unwrap();
        assert_eq!(detail.code, "profile.group_member_unavailable", "{members}");
    }
    let profile = parse_str(
        "[Proxy]\nNode = direct\n[Proxy Group]\nChoice = select,Node,DIRECT,REJECT,Other\nOther = select,DIRECT\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    PolicyTable::from_profile(&profile)
        .unwrap()
        .validate_group_policy_references()
        .unwrap();
}

#[test]
fn underlying_proxy_parsed() {
    let leaf = leaf_from_proxy_body(
            "ss, 1.2.3.4, 8388, encrypt-method=aes-128-gcm, password=x, udp-port=8389, underlying-proxy=Relay",
        )
        .unwrap();
    assert_eq!(leaf.underlying.as_deref(), Some("Relay"));
    match leaf.outbound {
        Outbound::Shadowsocks {
            server,
            port,
            udp_port,
            ..
        } => {
            assert_eq!(server, "1.2.3.4");
            assert_eq!(port, 8388);
            assert_eq!(udp_port, Some(8389));
        }
        _ => panic!("expected ss"),
    }
}

#[test]
fn interface_binding_parameters_are_compiled() {
    let leaf = leaf_from_proxy_body(
        "direct, interface=eth0, allow-other-interface=true, dns-follow-interface=true",
    )
    .unwrap();
    let binding = leaf.interface.unwrap();
    assert_eq!(binding.name(), "eth0");
    assert!(binding.allow_other());
    assert!(binding.dns_follow());

    let error = leaf_from_proxy_body("direct, dns-follow-interface=true").unwrap_err();
    assert!(error.to_string().contains("require interface"));
}

#[test]
fn ip_version_parameter_is_compiled_per_policy() {
    for body in [
        "http, proxy.example.test, 8080",
        "ssh, proxy.example.test, 22, username=mock-user, password=mock-pass",
        "direct",
    ] {
        let definition = crate::profile::parse_proxy_definition(body).unwrap();
        let presentation = crate::profile::proxy_editor_presentation(&definition).unwrap();
        let default = presentation.default_values["ip-version"];
        assert_eq!(
            leaf_from_proxy_body(body).unwrap().ip_version,
            crate::runtime::outbound::IpVersion::parse(default).unwrap()
        );
    }
    let leaf =
        leaf_from_proxy_body("http, proxy.example.test, 8080, ip-version=prefer-v6").unwrap();
    assert_eq!(
        leaf.ip_version,
        crate::runtime::outbound::IpVersion::PreferV6
    );
    assert_eq!(
        leaf_from_proxy_body("direct").unwrap().ip_version,
        crate::runtime::outbound::IpVersion::Dual
    );
}

#[test]
fn socket_parameters_are_compiled() {
    let leaf = leaf_from_proxy_body("direct, tfo=true, tos=0xb8").unwrap();
    assert!(leaf.tfo);
    assert_eq!(leaf.tos, Some(184));
    assert_eq!(
        leaf_from_proxy_body("direct, tos=255").unwrap().tos,
        Some(255)
    );
    for body in ["direct, tos=256", "direct, tos=-1", "direct, tos=0x100"] {
        assert!(leaf_from_proxy_body(body).is_err(), "{body}");
    }
}

#[test]
fn leaf_socket_settings_apply_only_to_its_physical_dial() {
    let outer = leaf_from_proxy_body(
        "http, proxy.example.test, 8080, underlying-proxy=Entry, interface=en1, tfo=true, tos=16",
    )
    .unwrap();
    let entry = leaf_from_proxy_body("direct, tfo=false, tos=32").unwrap();
    let capture_interface =
        crate::runtime::outbound::InterfaceBinding::new("en0", false, true).unwrap();
    let base =
        crate::runtime::outbound::DialOptions::default().with_interface(Some(capture_interface));
    let outer_options = outer.physical_dial_options(base);
    let entry_options = entry.physical_dial_options(base);
    assert!(outer_options.tfo);
    assert_eq!(outer_options.tos, Some(16));
    assert_eq!(outer_options.interface.unwrap().name(), "en1");
    assert!(!entry_options.tfo);
    assert_eq!(entry_options.tos, Some(32));
    assert_eq!(entry_options.interface, Some(capture_interface));
}

#[test]
fn trust_tunnel_requires_credentials_while_h2_connect_does_not() {
    for body in [
        "trust-tunnel, 192.0.2.1, 443",
        "trust-tunnel, 192.0.2.1, 443, username=mock-user",
        "trust-tunnel, 192.0.2.1, 443, password=mock-pass",
        "trust-tunnel, 192.0.2.1, 443, username=, password=mock-pass",
        "trust-tunnel, 192.0.2.1, 443, username=mock-user, password=",
    ] {
        assert!(outbound_from_proxy_body(body).is_err(), "{body}");
    }

    assert!(matches!(
        outbound_from_proxy_body(
            "trust-tunnel, 192.0.2.1, 443, username=mock-user, password=mock-pass"
        )
        .unwrap(),
        Outbound::H2Connect {
            username: Some(ref username),
            password: Some(ref password),
            trust_tunnel: true,
            h3: false,
            ..
        } if username == "mock-user" && password == "mock-pass"
    ));
    assert!(matches!(
        outbound_from_proxy_body("h2-connect, 192.0.2.1, 443").unwrap(),
        Outbound::H2Connect {
            username: None,
            password: None,
            trust_tunnel: false,
            h3: false,
            ..
        }
    ));
}

#[test]
fn trust_tunnel_client_random_rules_parse_and_validate() {
    use spike_transport::ClientRandomRule;
    let base = "trust-tunnel, proxy.example.test, 443, username=mock-user, password=mock-pass";
    let rule = |extra: &str| match outbound_from_proxy_body(&format!("{base}, {extra}")) {
        Ok(Outbound::H2Connect { client_random, .. }) => Ok(client_random),
        Ok(other) => panic!("unexpected outbound {other:?}"),
        Err(error) => Err(error.to_string()),
    };

    assert_eq!(
        rule("client-random-auth-key=00FF").unwrap(),
        Some(ClientRandomRule::AuthKey(vec![0x00, 0xff]))
    );
    assert_eq!(
        rule("client-random-prefix=aabb/f00f").unwrap(),
        Some(ClientRandomRule::Prefix {
            prefix: vec![0xaa, 0xbb],
            mask: Some(vec![0xf0, 0x0f]),
        })
    );
    assert_eq!(
        rule("h3=true, client-random-prefix=aabb").unwrap(),
        Some(ClientRandomRule::Prefix {
            prefix: vec![0xaa, 0xbb],
            mask: None,
        })
    );

    for (extra, message) in [
        (
            "client-random-auth-key=0",
            "The value of `client-random-auth-key` is invalid.",
        ),
        (
            "client-random-auth-key=",
            "The value of `client-random-auth-key` is invalid.",
        ),
        (
            "client-random-prefix=aabb/ff",
            "The value of `client-random-prefix` is invalid.",
        ),
        (
            "client-random-prefix=xyz0",
            "The value of `client-random-prefix` is invalid.",
        ),
        (
            "client-random-auth-key=00ff, client-random-prefix=aa",
            "cannot be used together",
        ),
        ("client-random-auth-key=00ff, sni=off", "requires an SNI"),
    ] {
        let error = rule(extra).unwrap_err();
        assert!(error.contains(message), "{extra}: {error}");
    }

    let on_ip = "trust-tunnel, 192.0.2.1, 443, username=mock-user, password=mock-pass, \
                 client-random-auth-key=00ff";
    assert!(
        outbound_from_proxy_body(on_ip)
            .unwrap_err()
            .to_string()
            .contains("requires an SNI")
    );
    assert!(outbound_from_proxy_body(&format!("{on_ip}, sni=proxy.example.test")).is_ok());
    assert!(
        outbound_from_proxy_body("h2-connect, proxy.example.test, 443, client-random-prefix=aa")
            .unwrap_err()
            .to_string()
            .contains("only supported by trust-tunnel")
    );
}

#[test]
fn h2_connect_udp_relay_is_explicit_and_excludes_trust_tunnel() {
    assert!(matches!(
        outbound_from_proxy_body("h2-connect, proxy.example.test, 443, udp-relay=true").unwrap(),
        Outbound::H2Connect {
            udp_relay: true,
            trust_tunnel: false,
            h3: false,
            ..
        }
    ));
    assert!(matches!(
        outbound_from_proxy_body("h2-connect, proxy.example.test, 443").unwrap(),
        Outbound::H2Connect {
            udp_relay: false,
            trust_tunnel: false,
            h3: false,
            ..
        }
    ));
    assert!(outbound_from_proxy_body(
            "trust-tunnel, proxy.example.test, 443, username=mock-user, password=mock-pass, udp-relay=true"
        )
        .is_err());
    assert!(leaf_from_proxy_body(
            "h2-connect, proxy.example.test, 443, udp-relay=true, shadow-tls-password=mock-secret, shadow-tls-sni=cover.example.test"
        )
        .is_err());
}

#[test]
fn trust_tunnel_h3_is_explicit_and_type_scoped() {
    assert!(matches!(
        outbound_from_proxy_body(
            "trust-tunnel, proxy.example.test, 443, username=mock-user, password=mock-pass, h3=true"
        )
        .unwrap(),
        Outbound::H2Connect {
            trust_tunnel: true,
            h3: true,
            ..
        }
    ));
    assert!(matches!(
        outbound_from_proxy_body(
            "trust-tunnel, proxy.example.test, 443, username=mock-user, password=mock-pass"
        )
        .unwrap(),
        Outbound::H2Connect {
            trust_tunnel: true,
            h3: false,
            ..
        }
    ));
    assert!(outbound_from_proxy_body(
            "trust-tunnel, proxy.example.test, 443, username=mock-user, password=mock-pass, h3=maybe"
        )
        .is_err());
    assert!(outbound_from_proxy_body("h2-connect, proxy.example.test, 443, h3=true").is_err());
}

#[test]
fn sip003_plugin_is_parsed_and_rejects_unsupported_stacking() {
    let leaf = leaf_from_proxy_body(
            "ss, 192.0.2.1, 8388, encrypt-method=aes-128-gcm, password=mock-secret, plugin=mock-plugin, plugin-opts=mode=ws",
        )
        .unwrap();
    match leaf.outbound {
        Outbound::Shadowsocks {
            plugin,
            plugin_opts,
            ..
        } => {
            assert_eq!(plugin.as_deref(), Some("mock-plugin"));
            assert_eq!(plugin_opts.as_deref(), Some("mode=ws"));
        }
        _ => panic!("expected Shadowsocks"),
    }

    for body in [
        "ss, 192.0.2.1, 8388, encrypt-method=aes-128-gcm, password=mock-secret, plugin-opts=mode=ws",
        "ss, 192.0.2.1, 8388, encrypt-method=aes-128-gcm, password=mock-secret, plugin=mock-plugin, obfs=http",
        "ss, 192.0.2.1, 8388, encrypt-method=aes-128-gcm, password=mock-secret, plugin=mock-plugin, udp-relay=true",
    ] {
        assert!(outbound_from_proxy_body(body).is_err(), "{body}");
    }
}

#[test]
fn per_policy_probe_settings_are_parsed() {
    let leaf = leaf_from_proxy_body(
            "http, 1.2.3.4, 8080, test-url=https://probe.example.test/204, test-timeout=45, test-udp=dns.example.test@203.0.113.53",
        )
        .unwrap();
    assert_eq!(
        leaf.test_url.as_deref(),
        Some("https://probe.example.test/204")
    );
    assert_eq!(leaf.test_timeout, Some(Duration::from_secs(45)));
    assert_eq!(
        leaf.test_udp
            .as_ref()
            .map(|target| target.hostname.as_str()),
        Some("dns.example.test")
    );
}

#[test]
fn invalid_per_policy_probe_timeout_is_rejected() {
    let error = leaf_from_proxy_body("http, 1.2.3.4, 8080, test-timeout=eventually").unwrap_err();
    assert!(error.to_string().contains("invalid test-timeout"));
}

#[test]
fn tailscale_binds_its_own_interface_while_wireguard_still_rejects_one() {
    let options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let profile = parse_str(
        "[Proxy]\nTailnet = tailscale, section-name=mock-tailnet, interface=en0, dns-follow-interface=true\nPlain = tailscale, section-name=mock-tailnet\n[Tailscale mock-tailnet]\nauth-key=mock-secret\n",
        &options,
    )
    .unwrap();
    let table = PolicyTable::from_profile(&profile).unwrap();
    let bound = table.find_leaf("Tailnet").unwrap();
    let Outbound::Tailscale(config) = &bound.outbound else {
        panic!("expected a Tailscale leaf");
    };
    assert!(config.bound_interface);
    let binding = bound.interface.unwrap();
    assert_eq!(binding.name(), "en0");
    assert!(binding.dns_follow());
    let Outbound::Tailscale(plain) = &table.find_leaf("Plain").unwrap().outbound else {
        panic!("expected a Tailscale leaf");
    };
    assert!(!plain.bound_interface);

    let profile = parse_str(
        "[Proxy]\nTunnel = wireguard, section-name=mock-tunnel, interface=en0\n\
         [WireGuard mock-tunnel]\n\
         private-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n\
         self-ip=192.0.2.2\n\
         peer=(public-key=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips=192.0.2.0/24, endpoint=203.0.113.2:51820)\n",
        &options,
    )
    .unwrap();
    let error = PolicyTable::from_profile(&profile).err().unwrap();
    assert!(format!("{error:#}").contains("not supported by wireguard"));
}

#[test]
fn layer3_test_url_accepts_http_and_https_and_rejects_invalid_urls() {
    for (url, accepted) in [
        ("http://probe.example.test/", true),
        ("https://probe.example.test/", true),
        ("https://[2001:db8::1]:8443/probe?check=1", true),
        ("ftp://probe.example.test/", false),
        ("http://", false),
        ("https://mock-user:mock-secret@probe.example.test/", false),
        ("https://probe.example.test:0/", false),
        ("https://probe.example.test:65536/", false),
        ("/probe", false),
    ] {
        let profile = parse_str(
                &format!(
                    "[Proxy]\nTailnet = tailscale, section-name=mock-tailnet, test-url={url}\n[Tailscale mock-tailnet]\nauth-key=mock-secret\n"
                ),
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            PolicyTable::from_profile(&profile).is_ok(),
            accepted,
            "{url}"
        );

        let profile = parse_str(
                &format!(
                    "[Proxy]\nTunnel = wireguard, section-name=mock-tunnel, test-url={url}\n\
                     [WireGuard mock-tunnel]\n\
                     private-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n\
                     self-ip=192.0.2.2\n\
                     peer=(public-key=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips=192.0.2.0/24, endpoint=203.0.113.2:51820)\n"
                ),
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            PolicyTable::from_profile(&profile).is_ok(),
            accepted,
            "{url}"
        );
    }
}

#[test]
fn policy_test_url_validation_does_not_disclose_credentials() {
    let error = leaf_from_proxy_body(
        "http, proxy.example.test, 8080, test-url=https://mock-user:mock-secret@probe.example.test/",
    )
    .unwrap_err();
    let detail = format!("{error:#}");
    assert!(detail.contains("must not contain credentials"));
    assert!(!detail.contains("mock-secret"));
}

#[test]
fn invalid_per_policy_udp_probe_target_is_rejected() {
    let error = leaf_from_proxy_body("http, 1.2.3.4, 8080, test-udp=dns.example.test@2001:db8::53")
        .unwrap_err();
    assert!(error.to_string().contains("invalid test-udp"));
}
