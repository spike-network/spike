const WORKFLOW: &str = include_str!("../.github/workflows/ci.yml");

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

#[test]
fn ci_splits_jobs_across_groot_and_neo_runners() {
    assert!(WORKFLOW.contains("  test:\n    runs-on: [self-hosted, Linux, X64, groot]\n"));
    for required in [
        "  capture:\n    name: Privileged Linux capture (${{ matrix.capture }})\n    runs-on: [self-hosted, Linux, X64, groot]\n",
        "        capture: [tun, tproxy]\n",
        "  container:\n    name: Non-root read-only container\n    runs-on: [self-hosted, Linux, X64, neo]\n",
        "  systemd:\n    name: Hardened systemd service\n    runs-on: [self-hosted, Linux, X64, neo]\n",
    ] {
        assert!(WORKFLOW.contains(required), "CI is missing `{required}`");
    }
}
