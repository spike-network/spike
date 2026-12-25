const WORKFLOW: &str = include_str!("../../.github/workflows/ci.yml");

#[test]
fn ci_runs_the_large_router_baseline_in_release_mode() {
    for required in [
        "cargo test --locked --package spike-core --release --features bench-internals",
        "--test router_performance",
        "--ignored --exact",
        "router_performance_baseline --nocapture",
    ] {
        assert!(WORKFLOW.contains(required), "CI is missing `{required}`");
    }
}
