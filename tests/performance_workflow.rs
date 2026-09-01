#[test]
fn performance_workflow_compares_same_runner_baselines() {
    let workflow = include_str!("../.github/workflows/performance.yml");
    assert!(workflow.contains("workflow_dispatch:"));
    assert!(!workflow.contains("pull_request:"));
    assert!(!workflow.contains("\n  push:"));
    assert!(workflow.contains("--save-baseline base"));
    assert!(workflow.contains("--baseline base"));
    assert!(workflow.contains("performance_gate.py"));
    assert!(workflow.contains("CARGO_TARGET_DIR"));
    assert!(workflow.contains(". current/scripts/ci-ensure-rustup.sh"));
    assert!(workflow.contains("self-hosted, Linux, X64, astra"));
}
