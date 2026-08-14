//! Static trigger contract for the reference interoperability workflow.

const WORKFLOW: &str = include_str!("../.github/workflows/interop.yml");

#[test]
fn interop_runs_only_when_manually_dispatched() {
    assert!(WORKFLOW.contains("on:\n  workflow_dispatch:\n"));
    assert!(!WORKFLOW.contains("\n  push:"));
    assert!(!WORKFLOW.contains("\n  pull_request:"));
    assert!(!WORKFLOW.contains("\n  workflow_run:"));
}
