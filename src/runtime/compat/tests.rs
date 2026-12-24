use super::*;
use crate::profile::{ParseOptions, parse_str};

#[test]
fn include_conditions_are_reported_without_exposing_expressions() {
    let directory = std::env::temp_dir().join(format!(
        "spike-include-condition-report-{}",
        std::process::id()
    ));
    std::fs::create_dir(&directory).unwrap();
    let root = directory.join("root.conf");
    let child = directory.join("child.conf");
    let source = "[Rule]\n#!include child.conf #!REQUIREMENT mock-secret<0\nFINAL,DIRECT\n";
    std::fs::write(&root, source).unwrap();
    std::fs::write(&child, "[Rule]\nDOMAIN,child.example.test,REJECT\n").unwrap();
    for expand_includes in [false, true] {
        let profile = crate::profile::parse_file_with_local_sources(
            &root,
            &ParseOptions {
                expand_includes,
                ..Default::default()
            },
            std::collections::HashMap::from([
                (root.clone(), source.into()),
                (
                    child.clone(),
                    "[Rule]\nDOMAIN,child.example.test,REJECT\n".into(),
                ),
            ]),
        )
        .unwrap();
        let findings = capability_registry(&profile);
        assert!(
            serde_json::to_value(&profile)
                .unwrap()
                .get("include_requirements")
                .is_none()
        );
        let conditions: Vec<_> = findings
            .iter()
            .filter(|f| f.name == "#!REQUIREMENT")
            .collect();
        assert_eq!(conditions.len(), 1);
        assert_eq!(conditions[0].status, CapabilityStatus::ParseOnly);
        assert_eq!(conditions[0].source, Some(display_path(&root)));
        assert_eq!(conditions[0].line, Some(2));
        assert!(conditions[0].subject.is_none());
        assert!(
            !serde_json::to_string(&findings)
                .unwrap()
                .contains("mock-secret")
        );
        if expand_includes {
            assert_eq!(profile.sections[0].entries.len(), 2);
        }
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn compatibility_report_matches_snapshot() {
    let profile = parse_str(
        r#"#!name=Compatibility fixture
[General]
#!include local.conf, https://token@example.test/general.conf?secret=value
mixed-port = 6152 #!REQUIREMENT CORE_VERSION>=22
hijack-dns = *:53
block-quic = all
future-key = value
[Proxy]
Local = direct
Upstream = http, 127.0.0.1, 8080
Shell = ssh, host.example, 22, username=root, password=secret
Future = future-proxy, host.example, 443
[Proxy Group]
Default = select, Local
Adaptive = smart, Local
[Rule]
DOMAIN,example.com,Default
GEOIP,US,Default
PROCESS-NAME,curl,Default
FUTURE-RULE,value,Default #!MACOS-ONLY
[MITM]
enabled = true
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let report = compat_report(&profile, Path::new("compat-fixture.conf"));
    let actual = serde_json::to_string_pretty(&report).unwrap();
    let expected = include_str!("../../../testdata/snapshots/compat-report.json").trim();
    assert_eq!(actual, expected);
}

#[test]
fn invalid_runnable_proxy_is_reported_as_unsupported() {
    let profile = parse_str(
        "[Proxy]\nBad = ss, 127.0.0.1, 8388, encrypt-method=aes-256-cfb8, password=x\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let findings = capability_registry(&profile);
    let proxy = findings
        .iter()
        .find(|finding| finding.category == CapabilityCategory::ProxyType)
        .unwrap();
    assert_eq!(proxy.name, "ss");
    assert_eq!(proxy.status, CapabilityStatus::Unsupported);
    assert!(proxy.reason.contains("unsupported shadowsocks method"));
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "encrypt-method",
        "Bad",
        CapabilityStatus::Unsupported,
    );
}

#[test]
fn implemented_proxy_variants_are_reported_as_active() {
    let profile = parse_str(
        "[Proxy]\n\
         Aes192 = ss, proxy.example.test, 8388, encrypt-method=aes-192-gcm, password=mock-secret\n\
         Xchacha = ss, proxy.example.test, 8389, encrypt-method=xchacha20-ietf-poly1305, password=mock-secret\n\
         Plain = ss, proxy.example.test, 8390, encrypt-method=none, password=mock-secret\n\
         Legacy = ss, proxy.example.test, 8391, encrypt-method=chacha20-ietf, password=mock-secret\n\
         Snell1 = snell, proxy.example.test, 442, psk=mock-secret, version=1, obfs=tls\n\
         Snell6 = snell, proxy.example.test, 443, psk=mock-secret, version=6\n\
         VmessLegacy = vmess, proxy.example.test, 443, username=0233d11c-15a4-47d3-ade3-48ffca0ce119, vmess-aead=false\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);

    for subject in ["Aes192", "Xchacha", "Plain", "Legacy"] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "encrypt-method",
            subject,
            CapabilityStatus::Active,
        );
    }
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "version",
        "Snell1",
        CapabilityStatus::Active,
    );
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "obfs",
        "Snell1",
        CapabilityStatus::Active,
    );
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "version",
        "Snell6",
        CapabilityStatus::Active,
    );
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "vmess-aead",
        "VmessLegacy",
        CapabilityStatus::Active,
    );
}

#[test]
fn snell_ech_capabilities_remain_experimental_and_fixed_tls_options_are_visible() {
    let config = include_str!("../../../testdata/mock-snell-ech-config.txt").trim();
    let profile = parse_str(
        &format!(
            "[Proxy]\nMock = snell, example.test, 443, psk=mock-secret, version=4, obfs=ech-tls, obfs-host=front.example.test, ech-config={config}, skip-cert-verify=true, udp-relay=false, sni=ignored.example.test, alpn=mock-alpn\n"
        ),
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::ProxyType,
        "snell",
        "Mock",
        CapabilityStatus::Partial,
    );
    for (name, status) in [
        ("obfs", CapabilityStatus::Partial),
        ("ech-config", CapabilityStatus::Partial),
        ("obfs-host", CapabilityStatus::Active),
        ("skip-cert-verify", CapabilityStatus::Active),
        ("udp-relay", CapabilityStatus::Active),
        ("sni", CapabilityStatus::ParseOnly),
        ("alpn", CapabilityStatus::ParseOnly),
    ] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            name,
            "Mock",
            status,
        );
    }
    assert!(
        !findings
            .iter()
            .any(|finding| finding.status == CapabilityStatus::Unsupported)
    );
}

#[test]
fn client_certificate_capabilities_use_keystore_context() {
    let encoded = crate::runtime::policy::test_client_pkcs12("mock-pass");
    let profile = parse_str(
        &format!(
            "[Proxy]\nMtls = https, proxy.example.test, 443, skip-cert-verify=true, client-cert=Client\n\
             [Keystore]\nClient = type=p12, base64={encoded}, password=mock-pass\n"
        ),
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);

    assert_subject_finding_status(
        &findings,
        CapabilityCategory::Section,
        "Keystore",
        "Keystore",
        CapabilityStatus::Active,
    );
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::ProxyType,
        "https",
        "Mtls",
        CapabilityStatus::Active,
    );
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "client-cert",
        "Mtls",
        CapabilityStatus::Active,
    );
}

#[test]
fn shadow_tls_parameters_are_reported_as_active() {
    let profile = parse_str(
        "[Proxy]\nShadow = snell, proxy.example.test, 443, psk=mock-secret, version=4, shadow-tls-password=mock-shadow-secret, shadow-tls-version=3, shadow-tls-sni=camouflage.example.test\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);

    for parameter in [
        "shadow-tls-password",
        "shadow-tls-version",
        "shadow-tls-sni",
    ] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            parameter,
            "Shadow",
            CapabilityStatus::Active,
        );
    }
}

#[test]
fn sip003_parameters_are_reported_as_active() {
    let profile = parse_str(
        "[Proxy]\nPlugin = ss, proxy.example.test, 8388, encrypt-method=aes-128-gcm, password=mock-secret, plugin=mock-plugin, plugin-opts=mode=ws\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);
    for parameter in ["plugin", "plugin-opts"] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            parameter,
            "Plugin",
            CapabilityStatus::Active,
        );
    }
}

#[test]
fn unmatched_include_section_is_reported_as_partial() {
    let mut profile = parse_str(
        "[Proxy]\nLeaf = http, 203.0.113.1, 80\n[Rule]\nFINAL,DIRECT\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    profile.sections[0].entries.push(Entry::Include {
        module: None,
        paths: vec!["https://provider.example.test/private?token=mock-secret".into()],
        line: 2,
        file: None,
        raw: "#!include https://provider.example.test/redacted  # warning: no matching [Proxy] section in included document https://provider.example.test/redacted".into(),
    });

    let findings = capability_registry(&profile);
    let finding = findings
        .iter()
        .find(|finding| {
            finding.category == CapabilityCategory::Directive
                && finding.name == "#!include (remote)"
        })
        .expect("unmatched include must remain visible in compatibility output");
    assert_eq!(finding.status, CapabilityStatus::Partial);
    assert!(finding.reason.contains("no matching [Proxy] section"));
    assert_eq!(
        finding.subject.as_deref(),
        Some("https://provider.example.test/private?token=mock-secret")
    );
}

#[test]
fn rule_notification_parameters_are_active_and_invalid_intervals_are_visible() {
    for rule_type in ["DOMAIN", "RULE-SET", "DOMAIN-SET", "FINAL"] {
        assert_eq!(
            rule_parameter_classification(rule_type, "notification-text", "Matched").status,
            CapabilityStatus::Active
        );
        for interval in ["0", "300"] {
            assert_eq!(
                rule_parameter_classification(rule_type, "notification-interval", interval).status,
                CapabilityStatus::Active
            );
        }
        for interval in ["-1", "invalid"] {
            assert_eq!(
                rule_parameter_classification(rule_type, "notification-interval", interval).status,
                CapabilityStatus::Unsupported
            );
        }
    }
}

#[test]
fn rule_set_payload_format_is_active_only_as_text_on_rule_sets() {
    for value in ["text", "TEXT"] {
        assert_eq!(
            rule_parameter_classification("RULE-SET", "payload-format", value).status,
            CapabilityStatus::Active
        );
    }
    assert_eq!(
        rule_parameter_classification("RULE-SET", "payload-format", "mrs").status,
        CapabilityStatus::Unsupported
    );
    assert_eq!(
        rule_parameter_classification("DOMAIN-SET", "payload-format", "text").status,
        CapabilityStatus::Unsupported
    );
}

#[test]
fn parameter_and_modifier_capabilities_are_reported_per_occurrence() {
    let profile = parse_str(
        "[Proxy]\n\
         Edge = http, proxy.example, 8080, interface=en0, ip-version=prefer-v4, tfo=true, tos=16, ecn=true, block-quic=on, test-udp=probe.example.test@203.0.113.53, test-url=https://example.com/generate_204, underlying-proxy=DIRECT\n\
         [Proxy Group]\n\
         Auto = url-test, Edge, include-all-proxies=true, policy-regex-filter=^Edge$, hidden=true, no-alert=true\n\
         [Rule]\n\
         IP-CIDR,10.0.0.0/8,Auto,no-resolve,pre-matching,force-remote-dns,extended-routing\n\
         FINAL,Auto,dns-failed\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);

    assert_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "block-quic",
        CapabilityStatus::Active,
    );
    assert_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "ecn",
        if cfg!(target_os = "macos") {
            CapabilityStatus::Active
        } else {
            CapabilityStatus::Partial
        },
    );
    assert_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "test-udp",
        CapabilityStatus::Active,
    );
    assert_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "interface",
        CapabilityStatus::Active,
    );
    for parameter in ["tfo", "tos"] {
        assert_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            parameter,
            CapabilityStatus::Active,
        );
    }
    assert_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "ip-version",
        CapabilityStatus::Active,
    );
    for parameter in ["test-url", "underlying-proxy"] {
        assert_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            parameter,
            CapabilityStatus::Active,
        );
    }

    assert_finding_status(
        &findings,
        CapabilityCategory::GroupParameter,
        "policy-regex-filter",
        CapabilityStatus::Active,
    );
    assert_finding_status(
        &findings,
        CapabilityCategory::GroupParameter,
        "hidden",
        CapabilityStatus::Active,
    );
    assert_finding_status(
        &findings,
        CapabilityCategory::GroupParameter,
        "no-alert",
        CapabilityStatus::ParseOnly,
    );

    assert_finding_status(
        &findings,
        CapabilityCategory::RuleModifier,
        "pre-matching",
        CapabilityStatus::Active,
    );
    assert_finding_status(
        &findings,
        CapabilityCategory::RuleModifier,
        "force-remote-dns",
        CapabilityStatus::ParseOnly,
    );
    // An unregistered trailing parameter is ignored and reported, not part of the policy.
    assert_finding_status(
        &findings,
        CapabilityCategory::RuleModifier,
        "extended-routing",
        CapabilityStatus::Unsupported,
    );
    let rule = crate::profile::collect_rules(&profile)
        .into_iter()
        .map(|(rule, _, _)| rule)
        .find(|rule| rule.rtype == "IP-CIDR")
        .unwrap();
    assert_eq!(rule.value.as_deref(), Some("10.0.0.0/8"));
    assert_eq!(rule.policy.as_deref(), Some("Auto"));
    for modifier in ["no-resolve", "dns-failed"] {
        assert_finding_status(
            &findings,
            CapabilityCategory::RuleModifier,
            modifier,
            CapabilityStatus::Active,
        );
    }
}

#[test]
fn remote_set_update_intervals_are_reported_per_occurrence() {
    let profile = parse_str(
        "[Rule]\n\
         RULE-SET,https://sets.example.test/rules.list,DIRECT,update-interval=60\n\
         DOMAIN-SET,https://sets.example.test/domains.list,DIRECT,update-interval=-1\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);
    let matches = findings
        .iter()
        .filter(|finding| {
            finding.category == CapabilityCategory::RuleModifier
                && finding.name == "update-interval"
        })
        .collect::<Vec<_>>();
    assert_eq!(matches.len(), 2);
    assert!(
        matches
            .iter()
            .all(|finding| finding.status == CapabilityStatus::Active)
    );
    assert!(
        matches
            .iter()
            .any(|finding| finding.reason.contains("disables automatic refresh"))
    );
}

#[test]
fn vless_reports_its_transports_and_rejects_unimplemented_features() {
    let profile = parse_str(
        "[Proxy]\n\
         Vless = vless, proxy.example.test, 443, username=00000000-0000-4000-8000-000000000001, sni=cover.example.test, ws=true, ws-path=/up, ws-http-upgrade=true, encryption=none\n\
         VlessPlain = vless, proxy.example.test, 80, uuid=00000000-0000-4000-8000-000000000001, alpn=h2, ws-path=/unused\n\
         VlessVision = vless, proxy.example.test, 443, username=00000000-0000-4000-8000-000000000001, tls=true, flow=xtls-rprx-vision, encryption=mlkem768x25519plus\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);
    for (parameter, subject) in [
        ("username", "Vless"),
        ("sni", "Vless"),
        ("ws-path", "Vless"),
        ("ws-http-upgrade", "Vless"),
        ("encryption", "Vless"),
        ("uuid", "VlessPlain"),
    ] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            parameter,
            subject,
            CapabilityStatus::Active,
        );
    }
    for parameter in ["alpn", "ws-path"] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            parameter,
            "VlessPlain",
            CapabilityStatus::ParseOnly,
        );
    }
    for parameter in ["flow", "encryption"] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            parameter,
            "VlessVision",
            CapabilityStatus::Unsupported,
        );
    }
}

#[test]
fn reality_authentication_parameters_are_active() {
    let profile = parse_str(
        "[Proxy]\nMock = vless, 192.0.2.1, 443, username=mock-user, sni=cover.example.test, reality-public-key=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk, reality-short-id=0102, client-fingerprint=chrome\n",
        &ParseOptions::default(),
    ).unwrap();
    let findings = capability_registry(&profile);
    for parameter in [
        "reality-public-key",
        "reality-short-id",
        "client-fingerprint",
    ] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            parameter,
            "Mock",
            CapabilityStatus::Active,
        );
    }
}

#[test]
fn client_fingerprint_is_active_only_for_tcp_tls_handshakes() {
    let profile = parse_str(
        "[Proxy]\n\
         Https = https, 192.0.2.1, 443, client-fingerprint=apple-26\n\
         Trojan = trojan, 192.0.2.1, 443, password=mock-password, client-fingerprint=none\n\
         VmessTls = vmess, 192.0.2.1, 443, username=mock-user, tls=true, client-fingerprint=chromium-155\n\
         VlessPlain = vless, 192.0.2.1, 80, username=mock-user, client-fingerprint=auto\n\
         Socks = socks5, 192.0.2.1, 1080, client-fingerprint=auto\n\
         Tunnel = trust-tunnel, 192.0.2.1, 443, username=mock-user, password=mock-password, client-fingerprint=auto\n\
         TunnelQuic = trust-tunnel, 192.0.2.1, 443, username=mock-user, password=mock-password, h3=true, client-fingerprint=auto\n\
         Hy2 = hysteria2, 192.0.2.1, 443, password=mock-password, client-fingerprint=auto\n\
         SnellEch = snell, 192.0.2.1, 443, psk=mock-secret, version=4, obfs=ech-tls, obfs-host=front.example.test, client-fingerprint=auto\n\
         Bad = https, 192.0.2.1, 443, client-fingerprint=mock-browser\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);
    for (subject, status) in [
        ("Https", CapabilityStatus::Active),
        ("Trojan", CapabilityStatus::Active),
        ("VmessTls", CapabilityStatus::Active),
        ("Tunnel", CapabilityStatus::Active),
        ("VlessPlain", CapabilityStatus::ParseOnly),
        ("Socks", CapabilityStatus::ParseOnly),
        ("TunnelQuic", CapabilityStatus::ParseOnly),
        ("Hy2", CapabilityStatus::ParseOnly),
        ("SnellEch", CapabilityStatus::ParseOnly),
        ("Bad", CapabilityStatus::Unsupported),
    ] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "client-fingerprint",
            subject,
            status,
        );
    }
    let reason = |subject: &str| {
        findings
            .iter()
            .find(|finding| {
                finding.name == "client-fingerprint" && finding.subject.as_deref() == Some(subject)
            })
            .map(|finding| finding.reason.clone())
            .unwrap()
    };
    assert!(reason("SnellEch").contains("ECH"), "{}", reason("SnellEch"));
    assert!(reason("Socks").contains("no TLS handshake"));
}

#[test]
fn context_sensitive_proxy_parameters_report_effective_runtime_status() {
    let profile = parse_str(
        "[Proxy]\n\
         Tls = https, proxy.example, 443, sni=proxy.example, skip-cert-verify=true, skip-server-cert-verify=true, server-cert-fingerprint-sha256=0000000000000000000000000000000000000000000000000000000000000000, server-cert-verify-name=origin.example, alpn=h2\n\
         Socks = socks5, proxy.example, 1080, udp-relay=true\n\
         H2Udp = h2-connect, proxy.example, 443, udp-relay=true\n\
         SocksTls = socks5-tls, proxy.example, 1081, skip-server-cert-verify=true\n\
         Ss = ss, proxy.example, 8388, encrypt-method=aes-128-gcm, password=secret, udp-relay=true, udp-port=8389\n\
         SsNoUdp = ss, proxy.example, 8388, encrypt-method=aes-128-gcm, password=secret, udp-port=8389\n\
         SsNoObfs = ss, proxy.example, 8388, encrypt-method=aes-128-gcm, password=secret, obfs-host=unused.example, obfs-uri=/unused\n\
         SsTlsObfs = ss, proxy.example, 8388, encrypt-method=aes-128-gcm, password=secret, obfs=tls, obfs-host=tls.example, obfs-uri=/unused\n\
         SsHttpObfs = ss, proxy.example, 8388, encrypt-method=aes-128-gcm, password=secret, obfs=http, obfs-host=http.example, obfs-uri=/active\n\
         Trojan = trojan, proxy.example, 443, password=secret, udp-relay=true, ws-path=/unused, ws-headers=Host:unused.example, ws-http-upgrade=true\n\
         TrojanWs = trojan, proxy.example, 443, password=secret, ws=true, ws-path=/active, ws-headers=Host:active.example, ws-http-upgrade=true\n\
         Snell = snell, proxy.example, 443, psk=secret, version=4, obfs=http, udp-port=444\n\
         Vmess = vmess, proxy.example, 443, username=0233d11c-15a4-47d3-ade3-48ffca0ce119, encrypt-method=auto, vmess-aead=true\n\
         VmessPlain = vmess, proxy.example, 443, username=0233d11c-15a4-47d3-ade3-48ffca0ce119, skip-cert-verify=true, server-cert-fingerprint-sha256=0000000000000000000000000000000000000000000000000000000000000000, alpn=h2, ws-path=/unused, ws-headers=Host:unused.example\n\
         VmessTls = vmess, proxy.example, 443, username=0233d11c-15a4-47d3-ade3-48ffca0ce119, tls=true, skip-cert-verify=true, server-cert-fingerprint-sha256=0000000000000000000000000000000000000000000000000000000000000000, alpn=h2\n\
         VmessWs = vmess, proxy.example, 443, username=0233d11c-15a4-47d3-ade3-48ffca0ce119, ws=true, ws-path=/active, ws-headers=Host:active.example\n\
         HyNoHop = hysteria2, proxy.example, 443, password=secret, port-hopping-interval=15\n\
         HyHop = hysteria2, proxy.example, 443, password=secret, port-hopping=28000;29000, port-hopping-interval=15\n\
         HyHopChain = hysteria2, proxy.example, 443, password=secret, port-hopping=28000;29000, port-hopping-interval=15, underlying-proxy=Tls\n\
         TuicHopChain = tuic, proxy.example, 443, token=secret, port-hopping=28000;29000, underlying-proxy=Tls\n\
         MasqueHopChain = masque, proxy.example, 443, port-hopping=28000;29000, underlying-proxy=Tls\n\
         Shell = ssh, proxy.example, 22, username=root, password=secret, token=invalid\n\
         Plain = direct, sni=unused.example, server-cert-verify-name=unused.example, underlying-proxy=Tls\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);

    for parameter in ["sni", "server-cert-fingerprint-sha256", "alpn"] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            parameter,
            "Tls",
            CapabilityStatus::Active,
        );
    }
    for parameter in [
        "skip-cert-verify",
        "skip-server-cert-verify",
        "server-cert-verify-name",
    ] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            parameter,
            "Tls",
            CapabilityStatus::Partial,
        );
        assert!(findings.iter().any(|finding| {
            finding.category == CapabilityCategory::ProxyParameter
                && finding.name == parameter
                && finding.subject.as_deref() == Some("Tls")
                && finding
                    .reason
                    .contains("fingerprint pinning takes precedence")
        }));
    }
    for subject in ["Socks", "Ss", "H2Udp"] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "udp-relay",
            subject,
            CapabilityStatus::Active,
        );
    }
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "udp-relay",
        "Trojan",
        CapabilityStatus::ParseOnly,
    );
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "sni",
        "Plain",
        CapabilityStatus::ParseOnly,
    );
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "server-cert-verify-name",
        "Plain",
        CapabilityStatus::ParseOnly,
    );
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "underlying-proxy",
        "Plain",
        CapabilityStatus::Unsupported,
    );
    for subject in ["HyHopChain", "TuicHopChain", "MasqueHopChain"] {
        for parameter in ["port-hopping", "underlying-proxy"] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                parameter,
                subject,
                CapabilityStatus::Unsupported,
            );
        }
    }
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "port-hopping-interval",
        "HyHopChain",
        CapabilityStatus::Unsupported,
    );
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "skip-server-cert-verify",
        "SocksTls",
        CapabilityStatus::ParseOnly,
    );
    for (parameter, subject) in [
        ("encrypt-method", "Ss"),
        ("version", "Snell"),
        ("obfs", "Snell"),
        ("encrypt-method", "Vmess"),
        ("vmess-aead", "Vmess"),
    ] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            parameter,
            subject,
            CapabilityStatus::Active,
        );
    }
    for (parameter, subject) in [
        ("skip-cert-verify", "VmessPlain"),
        ("server-cert-fingerprint-sha256", "VmessPlain"),
        ("alpn", "VmessPlain"),
        ("ws-path", "VmessPlain"),
        ("ws-headers", "VmessPlain"),
        ("ws-path", "Trojan"),
        ("ws-headers", "Trojan"),
        ("ws-http-upgrade", "Trojan"),
        ("obfs-host", "SsNoObfs"),
        ("obfs-uri", "SsNoObfs"),
        ("obfs-uri", "SsTlsObfs"),
        ("port-hopping-interval", "HyNoHop"),
        ("udp-port", "SsNoUdp"),
    ] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            parameter,
            subject,
            CapabilityStatus::ParseOnly,
        );
    }
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "skip-cert-verify",
        "VmessTls",
        CapabilityStatus::Partial,
    );
    for (parameter, subject) in [
        ("server-cert-fingerprint-sha256", "VmessTls"),
        ("alpn", "VmessTls"),
        ("ws-path", "VmessWs"),
        ("ws-headers", "VmessWs"),
        ("ws-path", "TrojanWs"),
        ("ws-headers", "TrojanWs"),
        ("ws-http-upgrade", "TrojanWs"),
        ("obfs-host", "SsTlsObfs"),
        ("obfs-host", "SsHttpObfs"),
        ("obfs-uri", "SsHttpObfs"),
        ("port-hopping-interval", "HyHop"),
        ("udp-port", "Ss"),
        ("udp-port", "Snell"),
    ] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            parameter,
            subject,
            CapabilityStatus::Active,
        );
    }
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "token",
        "Shell",
        CapabilityStatus::Unsupported,
    );
}

#[test]
fn context_sensitive_group_parameters_follow_runtime_consumers() {
    let profile = parse_str(
        "[Proxy]\n\
         Leaf = direct\n\
         [Proxy Group]\n\
         Manual = select, Leaf, interval=60, evaluate-before-use=true, url=https://example.com/generate_204, timeout=3, update-interval=120, external-policy-name-prefix=Remote-, external-policy-modifier=password=secret, policy-path-regex-filter=^HK$\n\
         Auto = url-test, Leaf, interval=60, evaluate-before-use=true\n\
         FallbackBlocked = fallback, Leaf, interval=60, evaluate-before-use=true\n\
         LoadBalanceBlocked = load-balance, Leaf, interval=60, evaluate-before-use=true\n\
         Remote = select, Leaf, policy-path=https://provider.example/list, update-interval=120, external-policy-name-prefix=Remote-, external-policy-modifier=password=secret, policy-path-regex-filter=^HK$\n\
         Shadowed = select, Leaf, policy-path=https://provider.example/list, policy-regex-filter=^Preferred$, policy-path-regex-filter=^Ignored$\n\
         Local = select, Leaf, policy-path=local.list, update-interval=120\n\
         Included = select, Leaf, include-all-proxies=true, policy-regex-filter=^Leaf$\n\
         Source = select, Leaf\n\
         Imported = select, Leaf, include-other-group=Source, policy-regex-filter=^Leaf$\n\
         EmptyImport = select, Leaf, include-other-group=\"\", policy-regex-filter=^Leaf$\n\
         UnusedFilter = select, Leaf, policy-regex-filter=^Leaf$\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);

    for parameter in [
        "interval",
        "evaluate-before-use",
        "update-interval",
        "external-policy-name-prefix",
        "external-policy-modifier",
        "policy-path-regex-filter",
    ] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            parameter,
            "Manual",
            CapabilityStatus::ParseOnly,
        );
    }
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::GroupParameter,
        "url",
        "Manual",
        CapabilityStatus::ParseOnly,
    );
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::GroupParameter,
        "timeout",
        "Manual",
        CapabilityStatus::Active,
    );
    for parameter in ["interval", "evaluate-before-use"] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            parameter,
            "Auto",
            CapabilityStatus::Active,
        );
    }
    for subject in ["FallbackBlocked", "LoadBalanceBlocked"] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            "interval",
            subject,
            CapabilityStatus::ParseOnly,
        );
    }
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::GroupParameter,
        "policy-path",
        "Remote",
        CapabilityStatus::Partial,
    );
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::GroupParameter,
        "policy-path-regex-filter",
        "Remote",
        CapabilityStatus::Active,
    );
    for parameter in [
        "update-interval",
        "external-policy-name-prefix",
        "external-policy-modifier",
    ] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            parameter,
            "Remote",
            CapabilityStatus::Active,
        );
    }
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::GroupParameter,
        "policy-path",
        "Local",
        CapabilityStatus::Active,
    );
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::GroupParameter,
        "update-interval",
        "Local",
        CapabilityStatus::ParseOnly,
    );
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::GroupParameter,
        "policy-regex-filter",
        "Included",
        CapabilityStatus::Active,
    );
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::GroupParameter,
        "policy-regex-filter",
        "Imported",
        CapabilityStatus::Active,
    );
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::GroupParameter,
        "policy-regex-filter",
        "EmptyImport",
        CapabilityStatus::ParseOnly,
    );
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::GroupParameter,
        "policy-regex-filter",
        "UnusedFilter",
        CapabilityStatus::ParseOnly,
    );
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::GroupParameter,
        "policy-regex-filter",
        "Shadowed",
        CapabilityStatus::Active,
    );
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::GroupParameter,
        "policy-path-regex-filter",
        "Shadowed",
        CapabilityStatus::ParseOnly,
    );
}

#[test]
fn subnet_conditions_and_cellular_fallback_are_reported_active() {
    let profile = parse_str(
        "[Proxy]\nFallback = direct\nMobile = direct\nWifi = direct\n[Proxy Group]\nNetwork = subnet, default=Fallback, cellular=Mobile, TYPE:WIFI=Wifi, Office-*=Wifi\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);

    for parameter in ["cellular", "type:wifi", "office-*"] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            parameter,
            "Network",
            CapabilityStatus::Active,
        );
    }
}

#[test]
fn set_rule_modifiers_are_partial_until_child_rules_are_known() {
    let profile = parse_str(
        "[Rule]\n\
         RULE-SET,Remote,DIRECT,no-resolve,extended-matching\n\
         DOMAIN-SET,Domains,DIRECT,no-resolve,extended-matching\n\
         IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n\
         DOMAIN-SUFFIX,example.com,DIRECT,extended-matching\n\
         DOMAIN-KEYWORD,edge,DIRECT,extended-matching\n\
         URL-REGEX,^https://example\\.com,DIRECT,extended-matching\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);

    for subject in ["RULE-SET", "DOMAIN-SET"] {
        for modifier in ["no-resolve", "extended-matching"] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::RuleModifier,
                modifier,
                subject,
                CapabilityStatus::Partial,
            );
        }
    }
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::RuleModifier,
        "no-resolve",
        "IP-CIDR",
        CapabilityStatus::Active,
    );
    for subject in ["DOMAIN-KEYWORD", "URL-REGEX"] {
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::RuleModifier,
            "extended-matching",
            subject,
            CapabilityStatus::Active,
        );
    }
    assert_subject_finding_status(
        &findings,
        CapabilityCategory::RuleModifier,
        "extended-matching",
        "DOMAIN-SUFFIX",
        CapabilityStatus::Active,
    );
}

#[test]
fn unknown_parameters_are_reported_as_unsupported() {
    let profile = parse_str(
        "[Proxy]\nEdge = direct, future-option=true\n\
         [Proxy Group]\nDefault = select, Edge, future-group-option=true\n\
         [Rule]\nDOMAIN,example.com,Default,future-rule-option=true\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);

    assert_finding_status(
        &findings,
        CapabilityCategory::ProxyParameter,
        "future-option",
        CapabilityStatus::Unsupported,
    );
    assert_finding_status(
        &findings,
        CapabilityCategory::GroupParameter,
        "future-group-option",
        CapabilityStatus::Unsupported,
    );
    assert_finding_status(
        &findings,
        CapabilityCategory::RuleModifier,
        "future-rule-option",
        CapabilityStatus::Unsupported,
    );
}

#[test]
fn current_platform_settings_are_reported_parse_only() {
    let profile = parse_str(
        "[General]\nallow-hotspot-access=true\nall-hybrid=true\nset-system-socks-proxy=false\nsubnet-exp-wifi-always-match=true\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);

    for key in [
        "allow-hotspot-access",
        "all-hybrid",
        "set-system-socks-proxy",
        "subnet-exp-wifi-always-match",
    ] {
        let finding = findings
            .iter()
            .find(|finding| {
                finding.category == CapabilityCategory::GeneralKey && finding.name == key
            })
            .unwrap_or_else(|| panic!("missing platform capability `{key}`"));
        assert_eq!(finding.status, CapabilityStatus::ParseOnly);
        assert!(
            finding.reason.contains("iOS") || finding.reason.contains("macOS"),
            "parse-only platform reason must identify the platform boundary: {finding:?}"
        );
    }
}

#[test]
fn section_capabilities_report_their_runtime_scope() {
    let profile = parse_str(
        "[Testing]\ndownload-concurrency = 4\n\
         [IP Rewrite]\n192.0.2.1 = reflect\n\
         [Panel]\nStatus = title=Static,content=Text\n\
         [Snell Server]\nport = 6160\n\
         [Ponte]\nclient-proxy-name = DIRECT\n\
         [DHCP]\nmax-lease-time = 86400\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);

    let testing = findings
        .iter()
        .find(|finding| {
            finding.category == CapabilityCategory::Section && finding.name == "Testing"
        })
        .expect("missing Testing section capability");
    assert_eq!(testing.status, CapabilityStatus::Active);

    let ip_rewrite = findings
        .iter()
        .find(|finding| {
            finding.category == CapabilityCategory::Section && finding.name == "IP Rewrite"
        })
        .unwrap();
    assert_eq!(ip_rewrite.status, CapabilityStatus::Active);
    assert!(ip_rewrite.reason.contains("before flow creation"));

    let panel = findings
        .iter()
        .find(|finding| finding.category == CapabilityCategory::Section && finding.name == "Panel")
        .unwrap();
    assert_eq!(panel.status, CapabilityStatus::Partial);
    assert!(panel.reason.contains("on-demand generic script"));
    assert!(
        panel
            .reason
            .contains("macOS host supplies a Panels submenu")
    );

    for (name, reason_fragment) in [
        (
            "Snell Server",
            "not implemented in the current runtime scope",
        ),
        ("Ponte", "outside the CLI/API product shape"),
        ("DHCP", "delegated to Linux service infrastructure"),
    ] {
        let finding = findings
            .iter()
            .find(|finding| finding.category == CapabilityCategory::Section && finding.name == name)
            .unwrap_or_else(|| panic!("missing section capability `{name}`"));
        assert_eq!(finding.status, CapabilityStatus::ParseOnly);
        assert!(
            finding.reason.contains(reason_fragment),
            "section reason must identify its disposition: {finding:?}"
        );
    }
}

#[test]
fn tun_route_keys_are_partial_for_opt_in_ipv4_routing() {
    let profile = parse_str(
        "[General]\n\
         bypass-tun = 10.0.0.0/8\n\
         tun-excluded-routes = 192.168.0.0/16\n\
         tun-included-routes = 192.168.1.0/24\n\
         ipv6-vif = off\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);

    for key in ["bypass-tun", "tun-excluded-routes", "tun-included-routes"] {
        let finding = findings.iter().find(|finding| finding.name == key).unwrap();
        assert_eq!(finding.status, CapabilityStatus::Partial);
        assert!(finding.reason.contains("--tun-auto-route"));
    }
    let ipv6 = findings
        .iter()
        .find(|finding| finding.name == "ipv6-vif")
        .unwrap();
    assert_eq!(ipv6.status, CapabilityStatus::Active);
    assert!(ipv6.reason.contains("TUN IPv6 address"));
}
#[test]
fn builtin_rulesets_report_their_runtime_limits() {
    let profile = parse_str(
        "[Rule]\nRULE-SET,LAN,DIRECT\nRULE-SET,SYSTEM,DIRECT\nFINAL,DIRECT\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);
    let rulesets: Vec<_> = findings
        .iter()
        .filter(|finding| finding.name == "RULE-SET")
        .collect();

    assert_eq!(rulesets.len(), 2);
    assert_eq!(rulesets[0].subject.as_deref(), Some("LAN"));
    assert_eq!(rulesets[0].status, CapabilityStatus::Active);
    assert!(rulesets[0].reason.contains("IPv4/IPv6 local ranges"));
    assert_eq!(rulesets[1].subject.as_deref(), Some("SYSTEM"));
    assert_eq!(rulesets[1].status, CapabilityStatus::Partial);
    assert!(rulesets[1].reason.contains("same-host metadata"));
}

#[test]
fn sub_rule_lists_are_active_and_their_rules_are_scanned() {
    let profile = parse_str(
        "[Rule]\nSUB-RULE,(DEST-PORT,443),media\nFINAL,DIRECT\n\
         [Sub Rule media]\nUNKNOWN-TYPE,example.test,DIRECT\nFINAL,DIRECT\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);

    assert_finding_status(
        &findings,
        CapabilityCategory::Section,
        "Sub Rule",
        CapabilityStatus::Active,
    );
    assert_finding_status(
        &findings,
        CapabilityCategory::Rule,
        "SUB-RULE",
        CapabilityStatus::Active,
    );
    assert_finding_status(
        &findings,
        CapabilityCategory::Rule,
        "UNKNOWN-TYPE",
        CapabilityStatus::Unsupported,
    );
}

#[test]
fn geosite_rules_and_their_database_are_active() {
    let profile = parse_str(
        "[General]\ngeosite-url = https://geo.example.test/geosite.dat\n\
         [Rule]\nGEOSITE,mock,DIRECT,extended-matching\nFINAL,DIRECT\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let findings = capability_registry(&profile);

    assert_finding_status(
        &findings,
        CapabilityCategory::Rule,
        "GEOSITE",
        CapabilityStatus::Active,
    );
    assert_finding_status(
        &findings,
        CapabilityCategory::GeneralKey,
        "geosite-url",
        CapabilityStatus::Active,
    );
    assert_finding_status(
        &findings,
        CapabilityCategory::RuleModifier,
        "extended-matching",
        CapabilityStatus::Active,
    );
}

fn assert_finding_status(
    findings: &[CapabilityFinding],
    category: CapabilityCategory,
    name: &str,
    status: CapabilityStatus,
) {
    let finding = findings
        .iter()
        .find(|finding| finding.category == category && finding.name == name)
        .unwrap_or_else(|| panic!("missing {category:?} capability `{name}`"));
    assert_eq!(finding.status, status, "unexpected finding: {finding:?}");
}

pub(super) fn assert_subject_finding_status(
    findings: &[CapabilityFinding],
    category: CapabilityCategory,
    name: &str,
    subject: &str,
    status: CapabilityStatus,
) {
    let finding = findings
        .iter()
        .find(|finding| {
            finding.category == category
                && finding.name == name
                && finding.subject.as_deref() == Some(subject)
        })
        .unwrap_or_else(|| panic!("missing {category:?} capability `{name}` for `{subject}`"));
    assert_eq!(finding.status, status, "unexpected finding: {finding:?}");
}

#[cfg(test)]
mod anytls_cdn_contract_tests {
    use super::super::*;
    use crate::profile::{ParseOptions, parse_str};

    #[test]
    fn anytls_tls_capability_reports_only_enabled_flags_as_supported() {
        let profile = parse_str(
            "[Proxy]\n\
             Enabled = anytls, 192.0.2.1, 443, password=mock-secret, tls=true\n\
             Disabled = anytls, 192.0.2.2, 443, password=mock-secret, tls=false\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);
        for (subject, status) in [
            ("Enabled", CapabilityStatus::Active),
            ("Disabled", CapabilityStatus::Unsupported),
        ] {
            tests::assert_subject_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                "tls",
                subject,
                status,
            );
        }
    }

    #[test]
    fn anytls_cdn_raw_contract_is_active_without_claiming_reference_interop() {
        let raw = include_str!(
            "../../../crates/spike-profile/src/profile/proxy_schema/anytls-raw-provider.txt"
        );
        let profile = parse_str(&format!("[Proxy]\n{raw}"), &ParseOptions::default()).unwrap();
        let findings = capability_registry(&profile);
        for parameter in ["obfs", "obfs-host", "obfs-uri", "reuse", "udp-relay", "sni"] {
            tests::assert_subject_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                parameter,
                "CDN AnyTLS",
                CapabilityStatus::Active,
            );
        }
        tests::assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyType,
            "anytls",
            "CDN AnyTLS",
            CapabilityStatus::Active,
        );
    }

    #[test]
    fn inferred_tuic_v5_marks_password_as_active_while_v4_remains_parse_only() {
        let profile = parse_str(
            "[Proxy]\n\
             InferredV5 = tuic, 192.0.2.1, 443, uuid=00000000-0000-4000-8000-000000000001, password=mock-pass\n\
             V4 = tuic, 192.0.2.2, 443, token=mock-token, password=mock-pass\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);
        tests::assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "password",
            "InferredV5",
            CapabilityStatus::Active,
        );
        tests::assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "password",
            "V4",
            CapabilityStatus::ParseOnly,
        );
    }
}
