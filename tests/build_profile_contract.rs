const MANIFEST: &str = include_str!("../Cargo.toml");
const APP_MANIFEST: &str = include_str!("../crates/spike-app/Cargo.toml");
const BUILD_SCRIPT: &str = include_str!("../crates/spike-app/build.rs");

#[test]
fn revision_tracking_includes_extracted_state_crate_sources() {
    for input in ["crates/spike-state/Cargo.toml", "crates/spike-state/src"] {
        assert_eq!(
            BUILD_SCRIPT.matches(input).count(),
            2,
            "watch and dirty inputs must include {input}"
        );
    }
    let manifest = include_str!("../crates/spike-state/Cargo.toml");
    assert!(manifest.contains("spike-profile = { path = \"../spike-profile\" }"));
    for forbidden in ["spike-core", "spike-app", "spike-transport", "build ="] {
        assert!(
            !manifest.contains(forbidden),
            "state must not depend on {forbidden}"
        );
    }
}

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
        "root.join(path)",
    ] {
        assert!(BUILD_SCRIPT.contains(required), "missing `{required}`");
    }
    assert!(!BUILD_SCRIPT.contains("ls-files"));
    assert!(!BUILD_SCRIPT.contains("\"--git-path\", \"index\""));
}

#[test]
fn app_uses_the_workspace_version_and_disables_core_defaults() {
    assert!(MANIFEST.contains("[workspace.package]\nversion = \""));
    assert!(APP_MANIFEST.contains("version.workspace = true"));
    assert!(APP_MANIFEST.contains("spike-core = { path = \"../..\", default-features = false }"));
}

#[test]
fn revision_tracking_includes_extracted_control_crate_sources() {
    for input in [
        "crates/spike-control-types/Cargo.toml",
        "crates/spike-control-types/src",
        "crates/spike-control-client/Cargo.toml",
        "crates/spike-control-client/src",
        "crates/spike-transport/Cargo.toml",
        "crates/spike-transport/src",
    ] {
        assert_eq!(
            BUILD_SCRIPT.matches(input).count(),
            2,
            "watch and dirty inputs must include {input}"
        );
    }
}

#[test]
fn revision_tracking_includes_extracted_shadowsocks_crate_sources() {
    for input in [
        "crates/spike-shadowsocks/Cargo.toml",
        "crates/spike-shadowsocks/src",
    ] {
        assert_eq!(
            BUILD_SCRIPT.matches(input).count(),
            2,
            "watch and dirty inputs must include {input}"
        );
    }
}

#[test]
fn revision_tracking_includes_extracted_vmess_crate_sources() {
    for input in ["crates/spike-vmess/Cargo.toml", "crates/spike-vmess/src"] {
        assert_eq!(
            BUILD_SCRIPT.matches(input).count(),
            2,
            "watch and dirty inputs must include {input}"
        );
    }
}

#[test]
fn revision_tracking_includes_extracted_snell_crate_sources() {
    for input in ["crates/spike-snell/Cargo.toml", "crates/spike-snell/src"] {
        assert_eq!(
            BUILD_SCRIPT.matches(input).count(),
            2,
            "watch and dirty inputs must include {input}"
        );
    }
}

#[test]
fn revision_tracking_includes_extracted_trojan_crate_sources() {
    for input in ["crates/spike-trojan/Cargo.toml", "crates/spike-trojan/src"] {
        assert_eq!(
            BUILD_SCRIPT.matches(input).count(),
            2,
            "watch and dirty inputs must include {input}"
        );
    }
}

#[test]
fn revision_tracking_includes_extracted_anytls_crate_sources() {
    for input in ["crates/spike-anytls/Cargo.toml", "crates/spike-anytls/src"] {
        assert_eq!(
            BUILD_SCRIPT.matches(input).count(),
            2,
            "watch and dirty inputs must include {input}"
        );
    }
}

#[test]
fn revision_tracking_includes_extracted_quic_crate_sources() {
    for input in ["crates/spike-quic/Cargo.toml", "crates/spike-quic/src"] {
        assert_eq!(
            BUILD_SCRIPT.matches(input).count(),
            2,
            "watch and dirty inputs must include {input}"
        );
    }
}
