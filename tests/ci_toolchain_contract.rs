const CI: &str = include_str!("../.github/workflows/ci.yml");
const INTEROP: &str = include_str!("../.github/workflows/interop.yml");
const PERFORMANCE: &str = include_str!("../.github/workflows/performance.yml");
const RELEASE: &str = include_str!("../.github/workflows/release.yml");

#[test]
fn actions_use_the_current_rust_toolchain() {
    for workflow in [CI, INTEROP, PERFORMANCE, RELEASE] {
        assert!(workflow.contains("1.98.0"));
        assert!(!workflow.contains("1.97.1"));
    }
}

#[test]
fn actions_pin_node_26() {
    for workflow in [CI, INTEROP, PERFORMANCE, RELEASE] {
        assert!(workflow.contains("node-version: 26"));
    }
}

#[test]
fn general_ci_commands_select_every_workspace_package() {
    for required in [
        "cargo clippy --workspace --all-targets --all-features -- -D warnings",
        "cargo nextest run --workspace --profile ci --all-features",
        "cargo test --workspace --doc --all-features",
        "cargo check --workspace --release --all-targets --all-features",
    ] {
        assert!(CI.contains(required), "CI is missing `{required}`");
    }
}
