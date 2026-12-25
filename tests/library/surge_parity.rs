//! Regression fixtures for behavior where Spike must converge on Surge.
//!
//! These tests intentionally pin the pre-fix baseline. Each behavior fix updates
//! only its corresponding assertion in a separate commit.

use spike_core::profile::{
    BUILTIN_REJECT_POLICIES, ParseOptions, ValidateOptions, collect_rules, parse_file, validate,
};
use spike_core::runtime::{
    GeneralSettings, GroupKind, PolicyTable, UdpPolicyNotSupportedBehaviour,
};
use std::path::PathBuf;
use std::time::Duration;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/fixtures/synthetic/surge-parity")
        .join(name)
}

#[test]
fn p0_profile_pins_confirmed_behavior_gaps() {
    let profile = parse_file(fixture("p0-profile.conf"), &ParseOptions::default()).unwrap();
    let report = validate(&profile, &ValidateOptions::default());
    assert!(
        report.ok(),
        "parity fixture must validate: {:?}",
        report.diagnostics
    );

    let general = GeneralSettings::from_profile(&profile);
    assert_eq!(
        general.udp_policy_not_supported_behaviour,
        UdpPolicyNotSupportedBehaviour::Reject
    );
    assert!(!general.allow_dns_svcb);
    assert!(
        !general
            .platform_noop_keys
            .iter()
            .any(|key| key == "allow-dns-svcb")
    );

    let table = PolicyTable::from_profile(&profile).unwrap();
    let balance = table.find_group("Balance").unwrap();
    assert_eq!(balance.kind, GroupKind::LoadBalance);

    let smart = table.find_group("Adaptive").unwrap();
    assert_eq!(smart.kind, GroupKind::Smart);
    assert_eq!(smart.interval, Duration::from_secs(5 * 60));
    assert_eq!(smart.smart_priority_adjustment("EdgeA"), 1.0);
    assert_eq!(smart.smart_priority_adjustment("EdgeB"), 0.5);

    let rules = collect_rules(&profile);
    assert_eq!(rules.len(), 4);
    assert!(rules[..3].iter().all(|(rule, _, _)| {
        rule.flags
            .iter()
            .any(|flag| flag.eq_ignore_ascii_case("pre-matching"))
    }));
    for policy in ["REJECT", "REJECT-DROP", "REJECT-NO-DROP", "REJECT-TINYGIF"] {
        assert!(
            BUILTIN_REJECT_POLICIES
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(policy))
        );
    }
    for alias in ["Off", "Silent", "Retry", "Pixel"] {
        assert_eq!(table.find_leaf(alias).unwrap().outbound.kind(), "reject");
    }
}

#[test]
fn empty_group_fixture_uses_direct_substitute() {
    let profile = parse_file(fixture("empty-group.conf"), &ParseOptions::default()).unwrap();
    let report = validate(&profile, &ValidateOptions::default());
    assert!(report.ok());
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.message.contains("substitute DIRECT"))
    );
    assert!(PolicyTable::from_profile(&profile).is_ok());
}

#[test]
fn cyclic_group_fixture_remains_explicit() {
    let profile = parse_file(fixture("cyclic-groups.conf"), &ParseOptions::default()).unwrap();
    let report = validate(&profile, &ValidateOptions::default());
    assert!(
        report.ok(),
        "cycle is detected when selected, not while parsing"
    );

    let table = PolicyTable::from_profile(&profile).unwrap();
    assert_eq!(table.find_group("First").unwrap().members, ["Second"]);
    assert_eq!(table.find_group("Second").unwrap().members, ["First"]);
}
