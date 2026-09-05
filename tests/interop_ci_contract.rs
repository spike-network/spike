//! Static trigger contract for the reference interoperability workflow.

const WORKFLOW: &str = include_str!("../.github/workflows/interop.yml");

#[test]
fn interop_runs_only_when_manually_dispatched() {
    assert!(WORKFLOW.contains("on:\n  workflow_dispatch:\n"));
    assert!(!WORKFLOW.contains("\n  push:"));
    assert!(!WORKFLOW.contains("\n  pull_request:"));
    assert!(!WORKFLOW.contains("\n  workflow_run:"));
}

#[test]
fn interop_bootstraps_rustup_before_toolchain_install() {
    assert!(WORKFLOW.contains(". scripts/ci-ensure-rustup.sh"));
    assert_eq!(
        WORKFLOW.matches(". scripts/ci-ensure-rustup.sh").count(),
        WORKFLOW.matches("rustup toolchain install").count()
    );
    assert_eq!(
        WORKFLOW
            .matches("runs-on: [self-hosted, Linux, X64, groot]")
            .count(),
        WORKFLOW.matches("runs-on:").count()
    );
}
