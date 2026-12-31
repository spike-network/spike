use super::*;

#[test]
fn invalid_listener_lists_fail_security_diagnostics_without_echoing_input() {
    for value in [
        "127.0.0.1:18080,",
        "127.0.0.1:18080,proxy.example.test:18081",
        "mock-secret@proxy.example.test:18080",
    ] {
        let profile = crate::profile::parse_str(
            &format!("[General]\nhttp-listen={value}\n"),
            &ParseOptions::default(),
        )
        .unwrap();
        let plan = ListenPlan::from_profile_and_overrides(&profile, None, None, None, None, None);
        let mut checks = Vec::new();
        check_data_listener_security(&plan, false, false, &mut checks);
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].status, DoctorStatus::Fail);
        assert!(
            !serde_json::to_string(&checks)
                .unwrap()
                .contains("mock-secret")
        );
    }
}

#[test]
fn report_summary_counts_every_status() {
    let checks = vec![
        DoctorCheck::new("a", "test", DoctorStatus::Pass, "pass"),
        DoctorCheck::new("b", "test", DoctorStatus::Warning, "warn").remediation(["fix".into()]),
        DoctorCheck::new("c", "test", DoctorStatus::Fail, "fail").remediation(["fix".into()]),
        DoctorCheck::new("d", "test", DoctorStatus::Skipped, "skip"),
    ];
    assert_eq!(
        summarize(&checks),
        DoctorSummary {
            passed: 1,
            warnings: 1,
            failures: 1,
            skipped: 1,
        }
    );
}

#[test]
fn parses_linux_capability_field() {
    let status = "Name:\tspike\nUid:\t1000\t1001\t1000\t1000\nCapEff:\t0000000000001400\n";
    let capabilities = parse_effective_capabilities(status).unwrap();
    assert!(capability_is_set(capabilities, 10));
    assert!(capability_is_set(capabilities, 12));
    assert!(!capability_is_set(capabilities, 13));
}

#[test]
fn detects_certificate_verification_bypasses_without_exposing_values() {
    let profile = parse_str(
        "[Proxy]\nA = trojan, example.com, 443, password=secret, skip-cert-verify=true\nB = https, example.com, 443, skip-cert-verify=false\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(count_skipped_certificate_checks(&profile), 1);
}

#[test]
fn rejects_partially_invalid_dns_endpoint_lists() {
    let profile = minimal_profile();
    let general = GeneralSettings {
        dns_server: Some("127.0.0.1,not-an-address".into()),
        ..Default::default()
    };
    let dns = DnsConfig::from_general(&profile, &general);
    let mut checks = Vec::new();
    check_dns(&general, &dns, &DoctorOptions::default(), &mut checks);
    assert_eq!(checks[0].status, DoctorStatus::Fail);
    assert!(checks[0].summary.contains("did not produce"));
}

#[test]
fn accepts_plain_tcp_dns_endpoints() {
    let profile = minimal_profile();
    let general = GeneralSettings {
        dns_server: Some("192.0.2.53,tcp://dns.example.test:5353".into()),
        ..Default::default()
    };
    let dns = DnsConfig::from_general(&profile, &general);
    let mut checks = Vec::new();
    check_dns(&general, &dns, &DoctorOptions::default(), &mut checks);
    assert_eq!(checks[0].status, DoctorStatus::Pass);
    assert!(
        checks[0]
            .details
            .iter()
            .any(|detail| detail == "plain_tcp_endpoints=1")
    );
}

#[test]
fn shell_quotes_single_quotes() {
    assert_eq!(
        shell_quote(Path::new("/tmp/profile's.conf")),
        "'/tmp/profile'\"'\"'s.conf'"
    );
}

#[test]
fn exposed_unauthenticated_api_fails_even_when_tls_was_requested() {
    let profile = parse_str(
        "[General]\nhttp-api = 0.0.0.0:6170\nhttp-api-tls = true\n[Rule]\nFINAL,DIRECT\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let plan = ListenPlan::from_profile_and_cli(&profile, "127.0.0.1", Some(0), None, None, None);
    let mut checks = Vec::new();
    check_api(&profile, &plan, &DoctorOptions::default(), &mut checks);
    assert_eq!(checks[0].status, DoctorStatus::Fail);
    assert!(checks[0].summary.contains("without authentication"));
    assert!(!checks[0].remediation.is_empty());
}

#[test]
fn malformed_configured_api_is_not_treated_as_disabled() {
    let profile = parse_str(
        "[General]\nhttp-api = invalid\n[Rule]\nFINAL,DIRECT\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let plan = ListenPlan::from_profile_and_cli(&profile, "127.0.0.1", Some(0), None, None, None);
    let mut checks = Vec::new();
    check_api(&profile, &plan, &DoctorOptions::default(), &mut checks);
    assert_eq!(checks[0].status, DoctorStatus::Fail);
    assert!(checks[0].summary.contains("did not produce"));
}

#[test]
fn gateway_mode_promotes_linux_prerequisites_to_failures() {
    assert_eq!(gateway_status(false), DoctorStatus::Warning);
    assert_eq!(gateway_status(true), DoctorStatus::Fail);
}

#[test]
fn forwarding_preflight_only_defers_a_known_disabled_setting() {
    for (id, family, setting) in [
        ("linux.ip-forward", "IPv4", "net.ipv4.ip_forward"),
        ("linux.ipv6-forward", "IPv6", "net.ipv6.conf.all.forwarding"),
    ] {
        let check =
            |state, planned| linux::forwarding_check(id, family, setting, state, true, planned);
        let disabled = check(Ok("0\n".into()), true);
        assert_eq!(disabled.status, DoctorStatus::Warning);
        assert!(disabled.summary.contains("startup"));
        assert!(disabled.remediation[0].contains(setting));
        assert_eq!(check(Ok("0\n".into()), false).status, DoctorStatus::Fail);
        for planned in [true, false] {
            assert_eq!(check(Ok("1\n".into()), planned).status, DoctorStatus::Pass);
            for unknown in ["", "2", "0\n1"] {
                assert_eq!(
                    check(Ok(unknown.into()), planned).status,
                    DoctorStatus::Fail
                );
            }
            let unreadable = check(Err(ErrorKind::PermissionDenied.into()), planned);
            assert_eq!(unreadable.status, DoctorStatus::Fail);
            assert!(!unreadable.details.is_empty());
            assert_eq!(summarize(&[disabled.clone(), unreadable]).failures, 1);
        }
    }
}

#[test]
fn ipv6_forwarding_is_skipped_when_the_capture_plan_is_ipv4_only() {
    let mut checks = Vec::new();
    check_ipv6_forward(false, true, &mut checks);
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].id, "linux.ipv6-forward");
    assert_eq!(checks[0].status, DoctorStatus::Skipped);
}

#[test]
fn gateway_mode_rejects_strict_reverse_path_filtering() {
    let strict = reverse_path_filter_check(true, "1\n", "0\n");
    assert_eq!(strict.id, "linux.rp-filter");
    assert_eq!(strict.status, DoctorStatus::Fail);
    assert!(!strict.remediation.is_empty());

    let loose = reverse_path_filter_check(true, "0\n", "2\n");
    assert_eq!(loose.status, DoctorStatus::Pass);
}

#[test]
fn all_concerns_have_remediation() {
    let mut checks = vec![check_platform(false)];
    check_ip_forward(false, false, &mut checks);
    check_ipv6_forward(false, false, &mut checks);
    check_reverse_path_filter(false, &mut checks);
    for check in checks {
        if matches!(check.status, DoctorStatus::Warning | DoctorStatus::Fail) {
            assert!(!check.remediation.is_empty(), "{}", check.id);
        }
    }
}
