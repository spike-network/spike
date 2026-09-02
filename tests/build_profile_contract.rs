const MANIFEST: &str = include_str!("../Cargo.toml");
const BUILD_SCRIPT: &str = include_str!("../build.rs");

#[test]
fn release_and_fast_profiles_keep_distinct_optimization_contracts() {
    for required in [
        "[profile.release]\nlto = true\ncodegen-units = 1",
        "[profile.fast-release]\ninherits = \"release\"\nlto = \"thin\"\ncodegen-units = 16",
    ] {
        assert!(MANIFEST.contains(required), "missing `{required}`");
    }
}

#[test]
fn revision_tracking_is_limited_to_binary_inputs() {
    for required in [
        "cargo:rerun-if-env-changed=SPIKE_BUILD_GIT_COMMIT",
        "cargo:rerun-if-env-changed=SPIKE_BUILD_GIT_DIRTY",
        "const BINARY_INPUTS:",
        "git_binary_inputs_are_dirty",
    ] {
        assert!(BUILD_SCRIPT.contains(required), "missing `{required}`");
    }
    assert!(!BUILD_SCRIPT.contains("ls-files"));
    assert!(!BUILD_SCRIPT.contains("\"--git-path\", \"index\""));
}
