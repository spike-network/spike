use super::*;

#[tokio::test]
async fn carried_addresses_cannot_change_the_selected_ip_policy() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "mixed.example".into(),
        vec!["10.0.0.1".parse().unwrap(), "192.0.2.1".parse().unwrap()],
    );
    let dns = DnsResolver::new(config);
    let detail = router("[Rule]\nIP-CIDR,10.0.0.0/8,DIRECT\nFINAL,PROXY\n")
        .match_meta_async(
            RequestMeta {
                host: "mixed.example".into(),
                port: 443,
                ..Default::default()
            },
            Some(dns.as_ref()),
            None,
        )
        .await;

    assert_eq!(detail.policy, "DIRECT");
    assert_eq!(
        detail.resolved_addresses.addresses(),
        Some(["10.0.0.1".parse().unwrap()].as_slice())
    );
}

#[tokio::test]
async fn compatibility_scan_does_not_revisit_no_resolve_rules() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "mixed.example".into(),
        vec!["10.0.0.1".parse().unwrap(), "192.0.2.1".parse().unwrap()],
    );
    let dns = DnsResolver::new(config);
    let detail = router(
        "[Rule]\nIP-CIDR,192.0.2.0/24,DIRECT,no-resolve\n\
             IP-CIDR,10.0.0.0/8,DIRECT\nFINAL,PROXY\n",
    )
    .match_meta_async(
        RequestMeta {
            host: "mixed.example".into(),
            port: 443,
            ..Default::default()
        },
        Some(dns.as_ref()),
        None,
    )
    .await;

    assert_eq!(detail.policy, "DIRECT");
    assert_eq!(detail.rule_index, Some(1));
    assert_eq!(
        detail.resolved_addresses.addresses(),
        Some(["10.0.0.1".parse().unwrap()].as_slice())
    );
}

#[tokio::test]
async fn compatibility_scan_always_retains_the_selected_first_address() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "first.example".into(),
        vec!["10.0.0.1".parse().unwrap(), "192.0.2.1".parse().unwrap()],
    );
    let dns = DnsResolver::new(config);
    let detail = router(
        "[Rule]\nIP-CIDR,10.0.0.0/8,PROXY,no-resolve\n\
             IP-CIDR,10.0.0.0/8,DIRECT\nFINAL,PROXY\n",
    )
    .match_meta_async(
        RequestMeta {
            host: "first.example".into(),
            port: 443,
            ..Default::default()
        },
        Some(dns.as_ref()),
        None,
    )
    .await;

    assert_eq!(detail.policy, "DIRECT");
    assert_eq!(detail.rule_index, Some(1));
    assert_eq!(
        detail.resolved_addresses.addresses(),
        Some(["10.0.0.1".parse().unwrap()].as_slice())
    );
}

#[test]
fn compatibility_plan_bounds_borrowed_policy_rule_evaluations() {
    let r = router(
        r#"[Rule]
URL-REGEX,^http://,URL_MISS
IP-CIDR,10.0.0.0/8,PRE_RESOLVE,no-resolve
IP-CIDR,192.0.2.0/24,RESOLVED
DEST-PORT,80,PORT_MISS
AND,((DOMAIN,scan.example),(IP-CIDR,10.0.0.0/8)),AND_MISS
OR,((DOMAIN,nope.example),(IP-CIDR,10.0.0.0/8)),OR_MISS
NOT,((IP-CIDR,0.0.0.0/0)),NOT_MISS
DOMAIN,scan.example,FALLBACK
IP-CIDR,203.0.113.0/24,AFTER_CUTOFF
FINAL,DIRECT
"#,
    );
    let meta = RequestMeta {
        host: "scan.example".into(),
        port: 443,
        ip: Some("203.0.113.1".parse().unwrap()),
        url: Some("https://scan.example/path".into()),
        ..Default::default()
    };
    let host = normalize_host(&meta.host);
    let ctx = MatchCtx::new(&r, &meta, None, meta.ip, &host);
    let plan = r.address_compatibility_plan(&ctx, 2);

    // Index 1 is before resolution, index 8 is after the invariant cutoff,
    // the indexed CIDR at index 2 is kept out of the linear scan, and
    // AND/OR/NOT remain dependent when any child uses destination IP.
    assert_eq!(plan.start_idx, 2);
    assert_eq!(plan.cutoff_idx, 7);
    assert_eq!(plan.dependent_unindexed_rule_indices, &[4, 5, 6]);
    assert_eq!(plan.fallback_policy, "FALLBACK");
    assert_eq!(
        r.match_address_policy(&ctx, &plan, meta.ip.unwrap()),
        "FALLBACK"
    );
    assert_eq!(
        r.match_address_policy(
            &ctx.with_ip("192.0.2.1".parse().unwrap()),
            &plan,
            "192.0.2.1".parse().unwrap(),
        ),
        "RESOLVED"
    );
}

#[tokio::test]
async fn route_compatibility_scan_is_bounded() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "many.example".into(),
        (1..=64)
            .map(|suffix| std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, suffix)))
            .collect(),
    );
    let dns = DnsResolver::new(config);
    let detail = router("[Rule]\nIP-CIDR,192.0.2.0/24,DIRECT\nFINAL,PROXY\n")
        .match_meta_async(
            RequestMeta {
                host: "many.example".into(),
                port: 443,
                ..Default::default()
            },
            Some(dns.as_ref()),
            None,
        )
        .await;

    assert_eq!(detail.policy, "DIRECT");
    assert_eq!(
        detail.resolved_addresses.addresses().unwrap().len(),
        crate::runtime::transport::socket::MAX_TCP_DIAL_CANDIDATES
    );
}

#[test]
fn builtin_system_ruleset_matches_published_entries() {
    let r = router("[Rule]\nRULE-SET,SYSTEM,SYSTEM_DIRECT\nFINAL,PROXY\n");

    for meta in [
        RequestMeta {
            host: "captive.apple.com".into(),
            port: 443,
            ..Default::default()
        },
        RequestMeta {
            host: "courier.push.apple.com".into(),
            port: 5223,
            ..Default::default()
        },
        RequestMeta {
            host: "unrelated.example".into(),
            port: 443,
            process_name: Some("trustd".into()),
            ..Default::default()
        },
        RequestMeta {
            host: "unrelated.example".into(),
            port: 445,
            process_name: Some("netbiosd".into()),
            ..Default::default()
        },
    ] {
        assert_eq!(r.match_policy(&meta), "SYSTEM_DIRECT");
    }

    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "unrelated.example".into(),
            port: 80,
            user_agent: Some("WeatherFoundation/1.0".into()),
            ..Default::default()
        }),
        "PROXY"
    );
}

#[test]
fn unmatched_route_reports_the_default_action() {
    let r = router(
        r#"
[Rule]
DOMAIN,only.example,REJECT
"#,
    );
    let detail = r.match_detail(
        &RequestMeta {
            host: "other.example".into(),
            port: 443,
            protocol: Some("TCP".into()),
            ..Default::default()
        },
        None,
    );
    assert_eq!(detail.policy, "DIRECT");
    assert_eq!(detail.rule_index, None);
    assert_eq!(detail.rule_type, "DEFAULT");
    assert_eq!(detail.rule_value, None);
}

#[test]
fn dest_port() {
    let r = router("[Rule]\nDEST-PORT,443,PROXY\nFINAL,DIRECT\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "x.com".into(),
            port: 443,
            ..Default::default()
        }),
        "PROXY"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "x.com".into(),
            port: 80,
            ..Default::default()
        }),
        "DIRECT"
    );
}

#[test]
fn protocol_tcp_covers_https() {
    let r = router("[Rule]\nPROTOCOL,TCP,PROXY\nFINAL,DIRECT\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "a.com".into(),
            port: 443,
            protocol: Some("HTTPS".into()),
            ..Default::default()
        }),
        "PROXY"
    );
}

#[test]
fn udp_protocol_classifier_identifies_stun_and_quic_conservatively() {
    let mut stun = vec![0u8; 20];
    stun[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    stun[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
    assert_eq!(classify_udp_protocol(&stun, 3478), "STUN");
    stun[2..4].copy_from_slice(&4u16.to_be_bytes());
    assert_eq!(classify_udp_protocol(&stun, 3478), "UDP");

    let quic_long = [0xc0, 0x00, 0x00, 0x00, 0x01, 0x04, 1, 2, 3, 4, 0x02, 5, 6];
    assert_eq!(classify_udp_protocol(&quic_long, 8443), "QUIC");
    let version_negotiation = [0xc0, 0, 0, 0, 0, 0, 0];
    assert_eq!(classify_udp_protocol(&version_negotiation, 443), "UDP");

    assert_eq!(classify_udp_protocol(&[0x41, 0x01], 443), "QUIC");
    assert_eq!(classify_udp_protocol(&[0x41, 0x01], 8443), "UDP");
    assert_eq!(classify_udp_protocol(&[0x00; 32], 443), "UDP");
}

#[test]
fn non_quic_udp_on_port_443_is_not_classified_as_quic() {
    let mut dtls = vec![0x16, 0xfe, 0xfd, 0x00, 0x00];
    dtls.resize(64, 0x00);
    assert_eq!(classify_udp_protocol(&dtls, 443), "UDP");

    for message_type in 1..=4 {
        let mut wireguard = vec![message_type, 0x00, 0x00, 0x00];
        wireguard.resize(148, 0x5a);
        assert_eq!(classify_udp_protocol(&wireguard, 443), "UDP");
    }

    let mut stun = vec![0u8; 20];
    stun[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    stun[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
    assert_eq!(classify_udp_protocol(&stun, 443), "STUN");
}

#[test]
fn udp_rule_covers_classified_quic_and_stun() {
    let r = router(
        "[Rule]\n\
             PROTOCOL,STUN,STUN\n\
             PROTOCOL,QUIC,QUIC\n\
             PROTOCOL,UDP,UDP\n\
             FINAL,DIRECT\n",
    );
    for (protocol, expected) in [("STUN", "STUN"), ("QUIC", "QUIC"), ("UDP", "UDP")] {
        assert_eq!(
            r.match_policy(&RequestMeta {
                host: "example.test".into(),
                port: 443,
                protocol: Some(protocol.into()),
                ..Default::default()
            }),
            expected
        );
    }

    let umbrella = router("[Rule]\nPROTOCOL,UDP,UDP\nFINAL,DIRECT\n");
    for protocol in ["UDP", "QUIC", "STUN"] {
        assert_eq!(
            umbrella.match_policy(&RequestMeta {
                host: "example.test".into(),
                port: 443,
                protocol: Some(protocol.into()),
                ..Default::default()
            }),
            "UDP"
        );
    }
}

#[test]
fn user_agent_glob() {
    let r = router("[Rule]\nUSER-AGENT,*Chrome*,REJECT\nFINAL,DIRECT\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "a.com".into(),
            port: 80,
            user_agent: Some("Mozilla Chrome/120".into()),
            ..Default::default()
        }),
        "REJECT"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "a.com".into(),
            port: 80,
            user_agent: Some("Mozilla chrome/120".into()),
            ..Default::default()
        }),
        "DIRECT"
    );
}

#[test]
fn and_or_not() {
    let r = router(
        r#"
[Rule]
AND,((DOMAIN-SUFFIX,example.com),(DEST-PORT,443)),SPECIAL
OR,((DOMAIN,a.test),(DOMAIN,b.test)),ORHIT
AND,((DOMAIN-KEYWORD,media),(NOT, (DOMAIN-SUFFIX,video.example.test))),MEDIA
DOMAIN-SUFFIX,video.example.test,VIDEO
NOT,((DOMAIN-SUFFIX,blocked.com)),OK
FINAL,DIRECT
"#,
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "www.example.com".into(),
            port: 443,
            ..Default::default()
        }),
        "SPECIAL"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "b.test".into(),
            port: 80,
            ..Default::default()
        }),
        "ORHIT"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "media.example.test".into(),
            port: 80,
            ..Default::default()
        }),
        "MEDIA"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "media.video.example.test".into(),
            port: 80,
            ..Default::default()
        }),
        "VIDEO"
    );
    // NOT matches when domain is NOT blocked.com
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "ok.com".into(),
            port: 80,
            ..Default::default()
        }),
        "OK"
    );
}

#[test]
fn src_ip() {
    let r = router("[Rule]\nSRC-IP,10.0.0.0/8,LAN\nFINAL,DIRECT\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "x.com".into(),
            port: 80,
            src_ip: Some("10.1.2.3".parse().unwrap()),
            ..Default::default()
        }),
        "LAN"
    );
}

#[test]
fn mac_address_matches_only_canonical_client_metadata() {
    let r = router("[Rule]\nMAC-ADDRESS,02:00:00:00:00:10,DEVICE\nFINAL,DIRECT\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 443,
            source_mac: Some("02:00:00:00:00:10".into()),
            ..Default::default()
        }),
        "DEVICE"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 443,
            ..Default::default()
        }),
        "DIRECT"
    );
}

#[test]
fn logical_mac_address_condition_uses_gateway_metadata() {
    let r = router(
        "[Rule]\nAND,((MAC-ADDRESS,02:00:00:00:00:10),(DEST-PORT,443)),MATCH\nFINAL,DIRECT\n",
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 443,
            source_mac: Some("02:00:00:00:00:10".into()),
            ..Default::default()
        }),
        "MATCH"
    );
}

#[test]
fn device_name_matches_case_sensitive_globs() {
    let r = router("[Rule]\nDEVICE-NAME,Living *,DEVICE\nFINAL,DIRECT\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 443,
            source_device: Some("Living Room".into()),
            ..Default::default()
        }),
        "DEVICE"
    );
    for source_device in [None, Some("living room".into())] {
        assert_eq!(
            r.match_policy(&RequestMeta {
                host: "example.test".into(),
                port: 443,
                source_device,
                ..Default::default()
            }),
            "DIRECT"
        );
    }
}

#[test]
fn logical_device_name_condition_uses_gateway_metadata() {
    let r = router("[Rule]\nAND,((DEVICE-NAME,Living *),(DEST-PORT,443)),MATCH\nFINAL,DIRECT\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 443,
            source_device: Some("Living Room".into()),
            ..Default::default()
        }),
        "MATCH"
    );
}

#[test]
fn source_port_matches_all_supported_expressions() {
    for (expression, source_port, expected) in [
        ("50000", Some(50000), true),
        ("49152-65535", Some(50000), true),
        (">50000", Some(50001), true),
        (">=50000", Some(50000), true),
        ("<1024", Some(443), true),
        ("<=443", Some(443), true),
        (">50000", Some(50000), false),
        ("<443", Some(443), false),
        (">=1", None, false),
    ] {
        let r = router(&format!(
            "[Rule]\nSRC-PORT,{expression},MATCH\nFINAL,DIRECT\n"
        ));
        assert_eq!(
            r.match_policy(&RequestMeta {
                host: "example.test".into(),
                port: 443,
                src_port: source_port,
                ..Default::default()
            }),
            if expected { "MATCH" } else { "DIRECT" },
            "expression {expression} with source port {source_port:?}"
        );
    }
}

#[test]
fn source_port_works_in_logical_and_pre_matching_rules() {
    let logical = router(
        "[Rule]\n\
             AND,((SRC-PORT,>=50000),(DEST-PORT,443)),MATCH\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        logical.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 443,
            src_port: Some(50000),
            ..Default::default()
        }),
        "MATCH"
    );

    let early = router(
        "[Rule]\n\
             SRC-PORT,>=50000,REJECT,pre-matching\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        early
            .match_pre_matching(
                &RequestMeta {
                    host: "example.test".into(),
                    port: 443,
                    src_port: Some(50000),
                    ..Default::default()
                },
                None,
            )
            .expect("source-port pre-matching rule should match")
            .rule_type,
        "SRC-PORT"
    );
}

#[test]
fn hostname_type_distinguishes_literals_domains_and_simple_names() {
    for (value, host) in [
        ("IPv4", "192.0.2.1"),
        ("IPv6", "[2001:db8::1]"),
        ("DOMAIN", "service.example.test."),
        ("SIMPLE", "localhost"),
    ] {
        let r = router(&format!(
            "[Rule]\nHOSTNAME-TYPE,{value},MATCH\nFINAL,DIRECT\n"
        ));
        assert_eq!(
            r.match_policy(&RequestMeta {
                host: host.into(),
                port: 443,
                ..Default::default()
            }),
            "MATCH",
            "{value} did not match {host}"
        );
    }
}

#[test]
fn hostname_type_uses_recovered_fake_ip_hostname() {
    let r = router(
        "[Rule]\n\
             HOSTNAME-TYPE,IPv4,IP\n\
             HOSTNAME-TYPE,DOMAIN,NAME\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "restored.example.test".into(),
            port: 443,
            // Transparent capture keeps the original destination address
            // out of `ip` once fake-IP recovery supplies a hostname.
            ip: None,
            ..Default::default()
        }),
        "NAME"
    );
}

#[test]
fn hostname_type_works_in_logical_rules() {
    let r = router(
        "[Rule]\n\
             AND,((HOSTNAME-TYPE,SIMPLE),(DEST-PORT,80)),MATCH\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "localhost".into(),
            port: 80,
            ..Default::default()
        }),
        "MATCH"
    );
}

#[test]
fn windows_process_names_and_paths_ignore_case_and_separator_style() {
    use crate::runtime::process_path::PathStyle;
    let matches = |pattern: &str| {
        super::evaluate::process_name_match_in(
            PathStyle::Windows,
            pattern,
            &RequestMeta {
                host: "example.test".into(),
                port: 443,
                process_name: Some("Mock.exe".into()),
                process_path: Some(r"C:\Program Files\Mock\Mock.exe".into()),
                ..Default::default()
            },
        )
    };
    assert!(matches("mock.EXE"));
    assert!(matches("m?ck.*"));
    assert!(matches(r"c:\program files\"));
    assert!(matches("C:/Program Files/Mock/"));
    assert!(matches(r"C:\Program Files\*\mock.exe"));
    assert!(!matches(r"C:\Program Files\Mock Other\"));
    assert!(!matches(r"D:\"));
    assert!(!matches("mock"));
}

#[cfg(unix)]
#[test]
fn process_name_supports_filename_path_and_bundle_modes() {
    let meta = RequestMeta {
        host: "example.test".into(),
        port: 80,
        process_name: Some("curl".into()),
        process_path: Some("/usr/bin/curl".into()),
        ..Default::default()
    };
    let r = router(
        "[Rule]\nPROCESS-NAME,/opt/*,WRONG_PATH\nPROCESS-NAME,/USR/BIN/,PREFIX\nFINAL,DIRECT\n",
    );
    assert_eq!(r.match_policy(&meta), "PREFIX");

    let name_case = router("[Rule]\nPROCESS-NAME,CU?l*,NAME\nFINAL,DIRECT\n");
    assert_eq!(name_case.match_policy(&meta), "NAME");

    let exact_path = router("[Rule]\nPROCESS-NAME,/USR/*/CURL,PATH\nFINAL,DIRECT\n");
    assert_eq!(exact_path.match_policy(&meta), "PATH");

    let filename = router("[Rule]\nPROCESS-NAME,cu?l,NAME\nFINAL,DIRECT\n");
    assert_eq!(filename.match_policy(&meta), "NAME");
}

#[cfg(unix)]
#[test]
fn include_children_matches_the_processes_a_flow_works_for() {
    let service = RequestMeta {
        host: "example.test".into(),
        port: 443,
        process_name: Some("Mock Networking".into()),
        process_path: Some("/System/Library/Mock/Mock Networking".into()),
        process_origins: vec![crate::runtime::network::ProcessIdentity {
            name: Some("MockBrowser".into()),
            path: Some("/Applications/MockBrowser.app/Contents/MacOS/MockBrowser".into()),
        }],
        ..Default::default()
    };
    for rule in [
        "PROCESS-NAME,MockBrowser,PROXY,include-children",
        "PROCESS-NAME,mock*,PROXY,INCLUDE-CHILDREN",
        "PROCESS-NAME,/Applications/MockBrowser.app/,PROXY,include-children",
        "AND,((PROCESS-NAME,MockBrowser,include-children),(DOMAIN,example.test)),PROXY",
    ] {
        assert_eq!(
            router(&format!("[Rule]\n{rule}\nFINAL,DIRECT\n")).match_policy(&service),
            "PROXY",
            "{rule}"
        );
    }
    for rule in [
        "PROCESS-NAME,MockBrowser,PROXY",
        "PROCESS-NAME,/Applications/MockBrowser.app/,PROXY",
        "PROCESS-NAME,OtherApp,PROXY,include-children",
    ] {
        assert_eq!(
            router(&format!("[Rule]\n{rule}\nFINAL,DIRECT\n")).match_policy(&service),
            "DIRECT",
            "{rule}"
        );
    }
    let shared_daemon = RequestMeta {
        process_origins: Vec::new(),
        ..service
    };
    assert_eq!(
        router("[Rule]\nPROCESS-NAME,MockBrowser,PROXY,include-children\nFINAL,DIRECT\n")
            .match_policy(&shared_daemon),
        "DIRECT"
    );
}

#[cfg(unix)]
#[test]
fn process_paths_ignore_case_without_accepting_posix_backslash_separators() {
    let meta = RequestMeta {
        host: "example.test".into(),
        port: 443,
        process_name: Some("Mock".into()),
        process_path: Some("/opt/Mock/bin/Mock".into()),
        ..Default::default()
    };
    for rule in [
        "PROCESS-PATH,/OPT/MOCK/B?N/MOCK,PROXY",
        "PROCESS-PATH,/OPT/MOCK/*,PROXY",
        "PROCESS-NAME,/OPT/MOCK/,PROXY",
        "PROCESS-NAME,/OPT/MOCK/B?N/MOCK,PROXY",
        "AND,((PROCESS-PATH,/OPT/MOCK/*),(DOMAIN,example.test)),PROXY",
    ] {
        assert_eq!(
            router(&format!("[Rule]\n{rule}\nFINAL,DIRECT\n")).match_policy(&meta),
            "PROXY",
            "{rule}"
        );
    }
    for rule in [
        r"PROCESS-PATH,/OPT\MOCK\*,PROXY",
        r"PROCESS-NAME,/OPT\MOCK\,PROXY",
        r"PROCESS-NAME,C:\OPT\MOCK\,PROXY",
    ] {
        assert_eq!(
            router(&format!("[Rule]\n{rule}\nFINAL,DIRECT\n")).match_policy(&meta),
            "DIRECT",
            "{rule}"
        );
    }
}

#[test]
fn process_cgroup_extension() {
    let r = router("[Rule]\nPROCESS-CGROUP,/workloads/mock*.scope,PROXY\nFINAL,DIRECT\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 443,
            process_cgroup: Some("/workloads/mock.scope".into()),
            ..Default::default()
        }),
        "PROXY"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 443,
            process_cgroup: Some("/workloads/Mock.scope".into()),
            ..Default::default()
        }),
        "DIRECT"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 443,
            ..Default::default()
        }),
        "DIRECT"
    );
}

#[test]
fn url_regex() {
    let r = router(
        r#"[Rule]
URL-REGEX,^https?://evil\.,REJECT
FINAL,DIRECT
"#,
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "evil.example".into(),
            port: 80,
            url: Some("http://evil.example/x".into()),
            ..Default::default()
        }),
        "REJECT"
    );
}

#[test]
fn final_dns_failed_option_does_not_restrict_normal_final_match() {
    let r = router("[Rule]\nGEOIP,CN,DIRECT\nFINAL, 🌐 Proxy, dns-failed\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "bbc.com".into(),
            port: 80,
            dns_failed: false,
            ..Default::default()
        }),
        "🌐 Proxy"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "bbc.com".into(),
            port: 80,
            dns_failed: true,
            ..Default::default()
        }),
        "🌐 Proxy"
    );
}

#[test]
fn failed_dns_uses_only_the_effective_top_level_final() {
    let failed = RequestMeta {
        host: "missing.example.test".into(),
        port: 443,
        dns_failed: true,
        ..Default::default()
    };
    for (last, expected, index) in [
        ("FINAL,RECOVER,dns-failed", "RECOVER", Some(2)),
        ("FINAL,NORMAL", "DIRECT", None),
    ] {
        let r = router(&format!(
            "[Sub Rule child]\n\
             FINAL,CHILD,dns-failed\n\
             [Rule]\n\
             FINAL,SUPERSEDED,dns-failed\n\
             SUB-RULE,(DOMAIN,missing.example.test),child\n\
             {last}\n"
        ));
        assert_eq!(r.rule_count(), 3);
        let detail = r.match_detail(&failed, None);
        assert_eq!(detail.policy, expected);
        assert_eq!(detail.rule_index, index);
        assert_eq!(detail.resolved_addresses.addresses(), Some([].as_slice()));
    }
    let detail =
        router("[Rule]\nDOMAIN,missing.example.test,UNREACHED\n").match_detail(&failed, None);
    assert_eq!(detail.policy, "DIRECT");
    assert_eq!(detail.rule_index, None);
}

#[test]
fn last_final_rule_is_the_effective_fallback() {
    let r = router(
        "[Rule]\n\
             FINAL,FIRST\n\
             DOMAIN,between.example.test,BETWEEN\n\
             FINAL,LAST\n",
    );
    let between = r.match_detail(
        &RequestMeta {
            host: "between.example.test".into(),
            port: 443,
            ..Default::default()
        },
        None,
    );
    assert_eq!(between.policy, "BETWEEN");
    assert_eq!(between.rule_index, Some(1));

    let fallback = r.match_detail(
        &RequestMeta {
            host: "unmatched.example.test".into(),
            port: 443,
            ..Default::default()
        },
        None,
    );
    assert_eq!(fallback.policy, "LAST");
    assert_eq!(fallback.rule_index, Some(2));
}

#[test]
fn script_spike_eval() {
    let r = router(
        r#"
[Script]
hit = spike-eval:host=*.example.com
[Rule]
SCRIPT,hit,PROXY
FINAL,DIRECT
"#,
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "a.example.com".into(),
            port: 80,
            ..Default::default()
        }),
        "PROXY"
    );
}

#[tokio::test]
async fn script_requires_resolve_populates_dns_result() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "script-target.example.test".into(),
        vec!["203.0.113.19".parse().unwrap()],
    );
    let dns = DnsResolver::new(config);
    let detail = router(
            "[Script]\nroute-check = true\n[Rule]\nSCRIPT,route-check,PROXY,requires-resolve\nFINAL,DIRECT\n",
        )
        .match_meta_async(
            RequestMeta {
                host: "script-target.example.test".into(),
                port: 443,
                ..Default::default()
            },
            Some(dns.as_ref()),
            None,
        )
        .await;

    assert_eq!(detail.policy, "PROXY");
    assert_eq!(detail.rule_type, "SCRIPT");
    assert_eq!(detail.resolved_ip.as_deref(), Some("203.0.113.19"));
}

#[test]
fn quoted_url_regex_with_comma_matches_request_url() {
    let r = router(
        r#"[Rule]
URL-REGEX,"^http://example\.test/(a|b),?c$",PROXY
FINAL,DIRECT
"#,
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 80,
            url: Some("http://example.test/a,c".into()),
            ..Default::default()
        }),
        "PROXY"
    );
}

#[test]
fn cellular_rules_match_injected_network_metadata() {
    let network = crate::runtime::network::NetworkSnapshot {
        network_type: Some(crate::runtime::network::NetworkType::Cellular),
        mccmnc: Some("310260".into()),
        cellular_radio: Some("LTE".into()),
        ..Default::default()
    };
    let meta = RequestMeta {
        host: "service.example.test".into(),
        port: 443,
        network: Some(network.clone()),
        ..Default::default()
    };

    let carrier =
        router("[Rule]\nCELLULAR-CARRIER,310260,CARRIER\nCELLULAR-RADIO,LTE,RADIO\nFINAL,DIRECT\n");
    assert_eq!(carrier.match_policy(&meta), "CARRIER");

    let radio = router("[Rule]\nCELLULAR-RADIO,LTE,RADIO\nFINAL,DIRECT\n");
    assert_eq!(radio.match_policy(&meta), "RADIO");

    let logical =
        router("[Rule]\nAND,((CELLULAR-RADIO,LTE),(CELLULAR-CARRIER,310260)),BOTH\nFINAL,DIRECT\n");
    assert_eq!(logical.match_policy(&meta), "BOTH");

    let early = router("[Rule]\nCELLULAR-CARRIER,310260,REJECT,pre-matching\nFINAL,DIRECT\n");
    assert_eq!(
        early.match_pre_matching(&meta, None).unwrap().rule_type,
        "CELLULAR-CARRIER"
    );

    let wifi = RequestMeta {
        network: Some(crate::runtime::network::NetworkSnapshot {
            network_type: Some(crate::runtime::network::NetworkType::Wifi),
            ..network
        }),
        ..meta
    };
    assert_eq!(carrier.match_policy(&wifi), "DIRECT");
}

#[test]
fn port_range() {
    let r = router("[Rule]\nDEST-PORT,8000-9000,P\nFINAL,DIRECT\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "x".into(),
            port: 8080,
            ..Default::default()
        }),
        "P"
    );
}

#[tokio::test]
async fn async_router_rejects_missing_local_ruleset() {
    let profile = parse_str(
        "[Rule]\nRULE-SET,missing.list,REJECT\nFINAL,DIRECT\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let result = Router::from_profile_async(
        &profile,
        std::env::temp_dir().join("spike-router-missing-ruleset"),
        RemoteCacheOptions::default(),
        Duration::from_secs(60),
    )
    .await;
    let err = match result {
        Ok(_) => panic!("router accepted a missing ruleset"),
        Err(err) => err,
    };
    assert!(format!("{err:#}").contains("local path not found"));
}

#[tokio::test]
async fn async_router_rejects_remote_fetch_failure() {
    let profile = parse_str(
        "[Rule]\nDOMAIN-SET,http://,REJECT\nFINAL,DIRECT\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let opts = RemoteCacheOptions {
        cache_dir: std::env::temp_dir().join("spike-router-remote-cache-test"),
        timeout: Duration::from_millis(100),
        ..Default::default()
    };

    let result =
        Router::from_profile_async(&profile, PathBuf::from("."), opts, Duration::from_secs(60))
            .await;
    let err = match result {
        Ok(_) => panic!("router accepted an unfetched remote domain set"),
        Err(err) => err,
    };
    assert!(
        err.to_string()
            .contains("1 remote rule set(s) could not be loaded")
    );
    let detail = crate::runtime::user_error::error_detail(&err).unwrap();
    assert_eq!(detail.code, "profile.ruleset_load_failed");
    assert_eq!(detail.args["count"], "1");
}

#[tokio::test]
async fn async_router_loads_remote_rulesets_concurrently() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let arrived = Arc::new(AtomicUsize::new(0));
    let notify = Arc::new(Notify::new());
    tokio::spawn({
        let arrived = arrived.clone();
        let notify = notify.clone();
        async move {
            for index in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let arrived = arrived.clone();
                let notify = notify.clone();
                tokio::spawn(async move {
                    let mut request = [0u8; 1024];
                    assert!(socket.read(&mut request).await.unwrap() > 0);
                    arrived.fetch_add(1, Ordering::SeqCst);
                    notify.notify_waiters();
                    loop {
                        let notified = notify.notified();
                        if arrived.load(Ordering::SeqCst) == 2 {
                            break;
                        }
                        notified.await;
                    }
                    let body = format!("DOMAIN,source-{index}.example.test\n");
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    socket.write_all(response.as_bytes()).await.unwrap();
                });
            }
        }
    });

    let profile = parse_str(
        &format!(
            "[Rule]\nRULE-SET,http://{address}/one.list,REJECT\n\
                 RULE-SET,http://{address}/two.list,DIRECT\nFINAL,DIRECT\n"
        ),
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let opts = RemoteCacheOptions {
        cache_dir: std::env::temp_dir().join("spike-router-parallel-rulesets"),
        force_refresh: true,
        cache_writes: false,
        allow_stale_on_error: false,
        timeout: Duration::from_secs(2),
        ..Default::default()
    };

    let (_, loaded) = tokio::time::timeout(
        Duration::from_secs(3),
        Router::from_profile_async(&profile, PathBuf::from("."), opts, Duration::ZERO),
    )
    .await
    .expect("parallel ruleset loading stalled")
    .unwrap();
    assert_eq!(loaded, 2);
    assert_eq!(arrived.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn local_named_and_host_lists_discover_nested_remote_dependencies() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let parent = format!("http://{address}/parent.list");
    let child = format!("http://{address}/child.list");
    let child_ref = child.clone();
    let server = tokio::spawn(async move {
        let mut paths = Vec::new();
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 4096];
            let size = socket.read(&mut request).await.unwrap();
            let request = std::str::from_utf8(&request[..size]).unwrap();
            let path = request.split_whitespace().nth(1).unwrap().to_string();
            let body = match path.as_str() {
                "/parent.list" => format!(
                    "DOMAIN,parent.example.test\nDOMAIN-SET,{child_ref},update-interval=20\nDOMAIN-SET,{child_ref},update-interval=-1\n"
                ),
                "/child.list" => ".nested.example.test\n".into(),
                _ => panic!("unexpected fixture request"),
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            paths.push(path);
        }
        paths
    });
    let root = std::env::temp_dir().join(format!(
        "spike-nested-resources-{:016x}",
        rand::random::<u64>()
    ));
    std::fs::create_dir(&root).unwrap();
    std::fs::write(
        root.join("local.list"),
        "DOMAIN,local.example.test\nRULE-SET,Named\n",
    )
    .unwrap();
    std::fs::write(root.join("Named"), "invalid shadow file\n").unwrap();
    let profile = parse_str(
        &format!("[Ruleset Named]\nRULE-SET,{parent}\n[Host]\nRULE-SET:local.list = 192.0.2.53\n[Rule]\nRULE-SET,local.list,REJECT\nDOMAIN,local.example.test,DIRECT\nFINAL,DIRECT\n"),
        &ParseOptions::default(),
    ).unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        resources::load(
            &profile,
            root.clone(),
            RemoteCacheOptions {
                cache_dir: root.join("cache"),
                cache_writes: false,
                force_refresh: true,
                allow_stale_on_error: false,
                timeout: Duration::from_secs(2),
                ..Default::default()
            },
            Duration::from_secs(60),
            &remote_cache::RemoteFetchPolicy::default(),
            None,
        ),
    )
    .await;
    server.abort();
    std::fs::remove_dir_all(root).unwrap();
    let (report, sources, loaded) = result.unwrap().unwrap();
    assert_eq!(loaded, 2);
    assert_eq!(sources.texts.len(), 2);
    assert_eq!(sources.resources.len(), 2);
    assert_eq!(
        sources
            .resources
            .iter()
            .find(|r| r.url == child)
            .unwrap()
            .update_interval,
        Some(Duration::from_secs(20))
    );
    let table = crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap();
    let cache_root =
        std::env::temp_dir().join(format!("spike-nested-plan-{:016x}", rand::random::<u64>()));
    let plan = crate::runtime::provider::refresh::ProviderRefreshPlan::from_resources(
        &sources.resources,
        &table.refresh_specs(),
        &cache_root,
        &cache_root,
        (None, false),
        (None, false),
        false,
    );
    assert_eq!(plan.ruleset_providers, 2);
    assert_eq!(plan.interval, Some(Duration::from_secs(20)));
    let inventory = crate::runtime::provider::refresh::list_external_providers(
        &sources.resources,
        &table.refresh_specs(),
        &cache_root,
        Path::new("."),
        &[],
        &[],
        &sources.source_references,
    );
    assert_eq!(inventory.len(), 3);
    let local = inventory.iter().find(|p| p.source_kind == "local").unwrap();
    assert!(Path::new(&local.source).ends_with("local.list"));
    assert_eq!(local.ruleset_types, ["RULE-SET"]);
    assert!(inventory.iter().any(|p| p.source == child
        && p.update_interval_seconds == 20
        && p.ruleset_types == ["DOMAIN-SET"]));
    let router = Router::from_expand_report(report, &profile);
    for host in [
        "local.example.test",
        "parent.example.test",
        "www.nested.example.test",
    ] {
        assert_eq!(
            router
                .match_detail(
                    &RequestMeta {
                        host: host.into(),
                        ..Default::default()
                    },
                    None
                )
                .policy,
            "REJECT"
        );
    }
}

#[tokio::test]
async fn nested_remote_cycle_fails_after_one_fetch() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let url = format!("http://{address}/cycle.list");
    let body = format!("RULE-SET,{url}\n");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 4096];
        assert!(socket.read(&mut request).await.unwrap() > 0);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(response.as_bytes()).await.unwrap();
    });
    let profile = parse_str(
        &format!("[Ruleset Named]\nRULE-SET,{url}\n[Rule]\nRULE-SET,Named,REJECT\nFINAL,DIRECT\n"),
        &ParseOptions::default(),
    )
    .unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        resources::load(
            &profile,
            PathBuf::from("."),
            RemoteCacheOptions {
                cache_dir: std::env::temp_dir()
                    .join(format!("spike-nested-cycle-{:016x}", rand::random::<u64>())),
                cache_writes: false,
                force_refresh: true,
                allow_stale_on_error: false,
                timeout: Duration::from_secs(2),
                ..Default::default()
            },
            Duration::from_secs(60),
            &remote_cache::RemoteFetchPolicy::default(),
            None,
        ),
    )
    .await;
    server.abort();
    assert!(format!("{:#}", result.unwrap().unwrap_err()).contains("cyclic remote ruleset"));
}

#[tokio::test]
async fn remote_ruleset_discovery_rejects_document_limit_before_fetching() {
    let rules = (0..129)
        .map(|index| format!("DOMAIN-SET,http://127.0.0.1:9/{index}.list,REJECT\n"))
        .collect::<String>();
    let profile = parse_str(
        &format!("[Rule]\n{rules}FINAL,DIRECT\n"),
        &ParseOptions::default(),
    )
    .unwrap();
    let error = resources::load(
        &profile,
        PathBuf::from("."),
        RemoteCacheOptions::default(),
        Duration::from_secs(60),
        &remote_cache::RemoteFetchPolicy::default(),
        None,
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("remote ruleset document limit exceeded")
    );
}

#[tokio::test]
async fn indexed_domain_hit_keeps_first_match_ordering() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "api.example.com".into(),
        vec!["203.0.113.9".parse().unwrap()],
    );
    let dns = DnsResolver::new(config);

    let r = router(
        r#"
[Rule]
IP-CIDR,203.0.113.0/24,BLOCKED
DOMAIN-SUFFIX,example.com,PROXY
FINAL,DIRECT
"#,
    );
    // The resolved address hits the earlier IP rule, so the indexed
    // suffix hit at index 1 must not shadow it.
    let detail = r
        .match_meta_async(
            RequestMeta {
                host: "api.example.com".into(),
                port: 443,
                ..Default::default()
            },
            Some(dns.as_ref()),
            None,
        )
        .await;
    assert_eq!(detail.policy, "BLOCKED");
    assert_eq!(detail.rule_type, "IP-CIDR");
    assert_eq!(detail.rule_index, Some(0));
}

#[test]
fn indexed_cidr_hit_keeps_first_match_ordering() {
    let cidr_first = router(
        r#"
[Rule]
IP-CIDR,203.0.113.0/24,CIDR,no-resolve
DOMAIN,api.example.com,DOMAIN
FINAL,DIRECT
"#,
    );
    let meta = RequestMeta {
        host: "api.example.com".into(),
        port: 443,
        ip: Some("203.0.113.9".parse().unwrap()),
        ..Default::default()
    };
    let detail = cidr_first.match_detail(&meta, None);
    assert_eq!(detail.policy, "CIDR");
    assert_eq!(detail.rule_index, Some(0));

    let domain_first = router(
        r#"
[Rule]
DOMAIN,api.example.com,DOMAIN
IP-CIDR,203.0.113.0/24,CIDR,no-resolve
FINAL,DIRECT
"#,
    );
    let detail = domain_first.match_detail(&meta, None);
    assert_eq!(detail.policy, "DOMAIN");
    assert_eq!(detail.rule_index, Some(0));
}

#[tokio::test]
async fn cidr_index_does_not_retroactively_match_no_resolve_rules() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "api.example.com".into(),
        vec!["203.0.113.9".parse().unwrap()],
    );
    let dns = DnsResolver::new(config);
    let r = router(
        r#"
[Rule]
IP-CIDR,203.0.113.0/24,NO-RESOLVE,no-resolve
IP-CIDR,203.0.113.0/24,RESOLVED
FINAL,DIRECT
"#,
    );
    let detail = r
        .match_meta_async(
            RequestMeta {
                host: "api.example.com".into(),
                port: 443,
                ..Default::default()
            },
            Some(dns.as_ref()),
            None,
        )
        .await;
    assert_eq!(detail.policy, "RESOLVED");
    assert_eq!(detail.rule_index, Some(1));
}

#[test]
fn large_cidr_table_skips_nonmatching_exact_rules() {
    let cidr_count = 10_000;
    let mut config = String::from("[Rule]\nDEST-PORT,8443,EARLY\n");
    for index in 0..cidr_count {
        let high = index >> 16;
        let low = index & 0xffff;
        config.push_str(&format!(
            "IP-CIDR6,2001:db8:{high:x}:{low:x}::1/128,CIDR-{index},no-resolve\n"
        ));
    }
    config.push_str("FINAL,FALLBACK\n");
    let router = router(&config);

    assert_eq!(router.compiled.rule_count(), cidr_count + 2);
    assert_eq!(router.compiled.unindexed_rules(), [0, cidr_count + 1]);
    let address = format!("2001:db8:0:{:x}::1", cidr_count - 1)
        .parse::<IpAddr>()
        .unwrap();
    let detail = router.match_detail(
        &RequestMeta {
            host: address.to_string(),
            port: 443,
            ip: Some(address),
            ..Default::default()
        },
        None,
    );
    assert_eq!(detail.policy, format!("CIDR-{}", cidr_count - 1));
    assert_eq!(detail.rule_index, Some(cidr_count));
}

#[tokio::test]
async fn indexed_domain_hit_skips_resolution() {
    let dns = DnsResolver::new(crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    });
    let r = router(
        r#"
[Rule]
DOMAIN-SUFFIX,example.com,PROXY
IP-CIDR,203.0.113.0/24,BLOCKED
FINAL,DIRECT
"#,
    );
    let detail = r
        .match_meta_async(
            RequestMeta {
                host: "no-such-host.example.com".into(),
                port: 443,
                ..Default::default()
            },
            Some(dns.as_ref()),
            None,
        )
        .await;
    assert_eq!(detail.policy, "PROXY");
    assert_eq!(detail.rule_index, Some(0));
    // The domain hit must short-circuit before the IP rule triggers DNS.
    assert!(detail.resolved_addresses.is_unresolved());
    assert!(detail.resolved_ip.is_none());
}

#[test]
fn indexed_domain_hit_picks_lowest_rule_index() {
    let r = router(
        r#"
[Rule]
DOMAIN,api.example.com,EXACT-POLICY
DOMAIN-SUFFIX,example.com,SUFFIX-POLICY
FINAL,DIRECT
"#,
    );
    // Both indexed rules match; the earlier exact rule must win.
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "api.example.com".into(),
            port: 443,
            ..Default::default()
        }),
        "EXACT-POLICY"
    );
    // Only the suffix rule matches this host.
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "other.example.com".into(),
            port: 443,
            ..Default::default()
        }),
        "SUFFIX-POLICY"
    );
}

#[test]
fn large_domain_table_scans_only_non_indexed_candidates() {
    let domain_count = 10_000;
    let mut config = String::from("[Rule]\nDEST-PORT,8443,EARLY\n");
    for index in 0..domain_count {
        config.push_str(&format!(
            "DOMAIN,host-{index}.example.test,DOMAIN-{index}\n"
        ));
    }
    config.push_str("FINAL,FALLBACK\n");
    let router = router(&config);

    assert_eq!(router.compiled.rule_count(), domain_count + 2);
    assert_eq!(router.compiled.unindexed_rules(), [0, domain_count + 1]);
    let early = router.match_detail(
        &RequestMeta {
            host: format!("host-{}.example.test", domain_count - 1),
            port: 8443,
            ..Default::default()
        },
        None,
    );
    assert_eq!(early.policy, "EARLY");
    assert_eq!(early.rule_index, Some(0));

    let indexed = router.match_detail(
        &RequestMeta {
            host: format!("host-{}.example.test", domain_count - 1),
            port: 443,
            ..Default::default()
        },
        None,
    );
    assert_eq!(indexed.policy, format!("DOMAIN-{}", domain_count - 1));
    assert_eq!(indexed.rule_index, Some(domain_count));

    let fallback = router.match_detail(
        &RequestMeta {
            host: "missing.example.test".into(),
            port: 443,
            ..Default::default()
        },
        None,
    );
    assert_eq!(fallback.policy, "FALLBACK");
    assert_eq!(fallback.rule_index, Some(domain_count + 1));
}

#[test]
fn dotted_suffix_rule_falls_through_to_final() {
    let r = router(
        r#"
[Rule]
DOMAIN-SUFFIX,.example.com,BLOCKED
FINAL,PROXY
"#,
    );
    // ".example.com" does not literally match a normal subdomain; the
    // index must not shadow the FINAL rule.
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "www.example.com".into(),
            port: 443,
            ..Default::default()
        }),
        "PROXY"
    );
    // A host with an empty label matches the literal suffix.
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "www..example.com".into(),
            port: 443,
            ..Default::default()
        }),
        "BLOCKED"
    );
}

#[tokio::test]
async fn async_match_resumes_past_a_failed_index_hit() {
    let r = router(
        r#"
[Rule]
DOMAIN-SUFFIX,.example.com,BLOCKED
FINAL,PROXY
"#,
    );
    let detail = r
        .match_meta_async(
            RequestMeta {
                host: "www.example.com".into(),
                port: 443,
                ..Default::default()
            },
            None,
            None,
        )
        .await;
    assert_eq!(detail.policy, "PROXY");
    let detail = r
        .match_meta_async(
            RequestMeta {
                host: "www..example.com".into(),
                port: 443,
                ..Default::default()
            },
            None,
            None,
        )
        .await;
    assert_eq!(detail.policy, "BLOCKED");
}

#[test]
fn subnet_rule_uses_network_expression_semantics() {
    let router = router(
        "[Rule]\nSUBNET,SSID:Office-*,Proxy\nSUBNET,ROUTER:not-an-ip,REJECT\nFINAL,DIRECT\n",
    );
    assert_eq!(
        router.match_policy(&RequestMeta {
            host: "example.test".into(),
            network_ssid: Some("Office-WiFi".into()),
            ..Default::default()
        }),
        "Proxy"
    );
    assert_eq!(
        router.match_policy(&RequestMeta {
            host: "example.test".into(),
            network_ssid: Some("office-WiFi".into()),
            ..Default::default()
        }),
        "DIRECT"
    );
}

#[test]
fn always_capture_session_is_attached_to_the_matching_rule_detail() {
    let router = router(
        "[Rule]\nDOMAIN,debug.example.test,Proxy,always-capture=diagnostics\nFINAL,DIRECT\n",
    );
    let captured = router.match_detail(
        &RequestMeta {
            host: "debug.example.test".into(),
            ..Default::default()
        },
        None,
    );
    assert_eq!(captured.policy, "Proxy");
    assert_eq!(captured.always_capture.as_deref(), Some("diagnostics"));

    let ordinary = router.match_detail(
        &RequestMeta {
            host: "ordinary.example.test".into(),
            ..Default::default()
        },
        None,
    );
    assert_eq!(ordinary.always_capture, None);
}

#[test]
fn rule_inputs_include_scripts_in_logical_rules_and_sub_rule_guards() {
    let process = router("[Rule]\nPROCESS-NAME,mock-app,DIRECT\nFINAL,REJECT\n");
    assert!(process.observes_process());
    assert!(!process.compiled.uses_scripts);

    for condition in [
        "AND,((DOMAIN,example.test),(NOT,((SCRIPT,mock-gate)))),REJECT",
        "SUB-RULE,(SCRIPT,mock-gate),child",
        "SUB-RULE,(DOMAIN,example.test),scripted",
    ] {
        let r = router(&format!(
            "[Script]\nmock-gate = true\n\
             [Sub Rule child]\nFINAL,REJECT\n\
             [Sub Rule scripted]\nSCRIPT,mock-gate,REJECT\n\
             [Rule]\nPROCESS-NAME,mock-app,DIRECT\n{condition}\nFINAL,DIRECT\n"
        ));
        assert!(r.compiled.uses_scripts, "{condition}");
        assert!(r.observes_process(), "{condition}");
    }
}

#[tokio::test]
async fn literal_routes_keep_the_normal_address_family_policy() {
    let r = router("[Rule]\nFINAL,DIRECT\n");
    for host in ["192.0.2.1", "2001:db8::1"] {
        let meta = RequestMeta {
            host: host.into(),
            port: 443,
            ..Default::default()
        };
        for detail in [
            r.match_detail(&meta, None),
            r.match_meta_async(meta, None, None).await,
        ] {
            let ResolvedAddresses::Resolved {
                addresses,
                allow_selected_ipv6,
            } = detail.resolved_addresses
            else {
                panic!("literal address must be resolved");
            };
            assert_eq!(&*addresses, &[host.parse::<IpAddr>().unwrap()]);
            assert!(!allow_selected_ipv6);
        }
    }
}

#[test]
fn process_observation_covers_nested_script_and_temporary_rules() {
    assert!(!router("[Rule]\nDOMAIN,example.test,REJECT\nFINAL,DIRECT\n").observes_process());
    for rule in [
        "PROCESS-NAME,curl,REJECT",
        "PROCESS-PATH,/usr/bin/curl,REJECT",
        "AND,((DOMAIN,example.test),(NOT,((PROCESS-NAME,curl)))),REJECT",
        "SCRIPT,classify,REJECT",
    ] {
        assert!(
            router(&format!("[Rule]\n{rule}\nFINAL,DIRECT\n")).observes_process(),
            "{rule}"
        );
    }

    let profile = parse_str(
        "[Rule]\nDOMAIN,example.test,REJECT\nFINAL,DIRECT\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let router = Router::from_profile(&profile, PathBuf::from("."));
    router
        .replace_temporary_rules(
            vec![TemporaryRuleEntry {
                id: 1,
                rule: "PROCESS-NAME,curl,DIRECT".into(),
            }],
            1,
            &profile,
        )
        .unwrap();
    assert!(router.observes_process());
    router.replace_temporary_rules(vec![], 1, &profile).unwrap();
    assert!(!router.observes_process());
}

#[test]
fn glob_matching_agrees_with_the_character_vector_reference() {
    fn reference(pattern: &str, text: &str, ascii_case_insensitive: bool) -> bool {
        let p: Vec<char> = pattern.chars().collect();
        let t: Vec<char> = text.chars().collect();
        let (mut i, mut j, mut star, mut match_i) = (0, 0, None, 0);
        while j < t.len() {
            let equal = i < p.len()
                && (p[i] == t[j] || (ascii_case_insensitive && p[i].eq_ignore_ascii_case(&t[j])));
            if i < p.len() && (p[i] == '?' || equal) {
                i += 1;
                j += 1;
            } else if i < p.len() && p[i] == '*' {
                star = Some(i);
                match_i = j;
                i += 1;
            } else if let Some(si) = star {
                i = si + 1;
                match_i += 1;
                j = match_i;
            } else {
                return false;
            }
        }
        while i < p.len() && p[i] == '*' {
            i += 1;
        }
        i == p.len()
    }

    let alphabet = ["a", "B", "é", "字", "*", "?"];
    let mut words = vec![String::new()];
    for _ in 0..3 {
        let longer: Vec<String> = words
            .iter()
            .filter(|word| word.chars().count() == words.last().unwrap().chars().count())
            .flat_map(|word| alphabet.iter().map(move |c| format!("{word}{c}")))
            .collect();
        words.extend(longer);
    }
    for pattern in &words {
        for text in &words {
            for ascii_case_insensitive in [false, true] {
                assert_eq!(
                    evaluate::glob_match_with_case(pattern, text, ascii_case_insensitive),
                    reference(pattern, text, ascii_case_insensitive),
                    "pattern {pattern:?} text {text:?} insensitive {ascii_case_insensitive}"
                );
            }
        }
    }
}

#[test]
fn logical_rules_report_only_sub_rules_of_the_matching_branch() {
    let profile = crate::profile::parse_str(
        "[Rule]\n\
         AND,((DOMAIN-SUFFIX,example.test),(NOT,((PROTOCOL,UDP))),(OR,((DOMAIN,miss.example.test),(DOMAIN-KEYWORD,hit)))),REJECT\n\
         OR,((DOMAIN,first.example.test),(AND,((DOMAIN,second.example.test),(PROTOCOL,TCP)))),DIRECT\n\
         NOT,((DOMAIN,other.example.test)),DIRECT\n\
         FINAL,DIRECT\n",
        &Default::default(),
    )
    .unwrap();
    let router = Router::from_profile(&profile, Default::default());
    let matched = |host: &str| {
        let detail = router.match_detail(
            &RequestMeta {
                host: host.into(),
                protocol: Some("TCP".into()),
                ..Default::default()
            },
            None,
        );
        (detail.rule_type, detail.matched_sub_rules)
    };
    assert_eq!(
        matched("hit.example.test"),
        (
            "AND".into(),
            vec![
                "DOMAIN-SUFFIX,example.test".to_owned(),
                "NOT,((PROTOCOL,UDP))".into(),
                "DOMAIN-KEYWORD,hit".into(),
            ]
        )
    );
    assert_eq!(
        matched("second.example.test"),
        (
            "OR".into(),
            vec![
                "DOMAIN,second.example.test".to_owned(),
                "PROTOCOL,TCP".into()
            ]
        )
    );
    assert_eq!(matched("plain.example.test"), ("NOT".into(), Vec::new()));
}
