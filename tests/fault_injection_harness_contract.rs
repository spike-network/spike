use std::path::PathBuf;

fn repository_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn fault_injection_harness_has_named_bounded_recovery_cases() {
    let script = std::fs::read_to_string(repository_root().join("scripts/fault-injection.sh"))
        .expect("fault injection harness");
    for required in [
        "set -Eeuo pipefail",
        "SPIKE_FAULT_CASES:-reload,provider,dns,pool",
        "reload_reports_revisions_and_keeps_the_previous_snapshot_on_failure",
        "provider_refresh_swaps_atomically_backs_off_and_recovers",
        "failed_dns_refresh_retains_the_stale_answer",
        "initialization_failure_is_retryable_and_updates_lifecycle_metrics",
        "privileged-capture-endurance.sh",
        "SPIKE_FAULT_CAPTURE_ROUNDS:-1",
        "summary.json",
    ] {
        assert!(
            script.contains(required),
            "missing harness contract: {required}"
        );
    }
    assert!(!script.contains("eval "));
}

#[test]
fn fault_injection_documentation_maps_cases_to_invariants() {
    let documentation =
        std::fs::read_to_string(repository_root().join("docs/guides/fault-injection.md"))
            .expect("fault injection documentation");
    for required in [
        "`reload`",
        "`provider`",
        "`dns`",
        "`pool`",
        "`capture`",
        "previous runtime snapshot",
        "stale answer",
        "foreign routes",
    ] {
        assert!(
            documentation.contains(required),
            "missing documented invariant: {required}"
        );
    }
}
