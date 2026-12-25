use std::collections::BTreeSet;
use std::path::Path;

const MANIFEST: &str = include_str!("../../Cargo.toml");
const APP_MANIFEST: &str = include_str!("../../crates/spike-app/Cargo.toml");
const BUILD_SCRIPT: &str = include_str!("../../crates/spike-app/build.rs");

#[test]
fn state_crate_depends_only_on_profile() {
    let manifest = include_str!("../../crates/spike-state/Cargo.toml");
    assert!(manifest.contains("spike-profile = { path = \"../spike-profile\" }"));
    for forbidden in ["spike-core", "spike-app", "spike-transport", "build ="] {
        assert!(
            !manifest.contains(forbidden),
            "state must not depend on {forbidden}"
        );
    }
}

#[test]
fn revision_tracking_covers_every_local_crate_linked_into_the_binary() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let watched = string_array(BUILD_SCRIPT, "BINARY_INPUTS");
    let dirty = string_array(BUILD_SCRIPT, "DIRTY_BINARY_INPUTS");
    let crates = linked_local_crates(root, &root.join("crates/spike-app"));
    assert!(crates.len() > 2, "no local crates found: {crates:?}");
    for dir in crates {
        let required = if dir.is_empty() {
            vec!["Cargo.toml".to_owned(), "src".to_owned()]
        } else {
            vec![format!("{dir}/Cargo.toml"), format!("{dir}/src")]
        };
        for inputs in [&watched, &dirty] {
            let covered = inputs.contains(&dir.as_str())
                || required.iter().all(|path| inputs.contains(&path.as_str()));
            assert!(covered, "revision tracking misses {dir:?} in {inputs:?}");
        }
    }
}

fn string_array<'a>(source: &'a str, name: &str) -> Vec<&'a str> {
    let start = source
        .find(&format!("const {name}: &[&str] = &["))
        .unwrap_or_else(|| panic!("missing {name}"));
    let body = &source[start..];
    body[body.find('[').unwrap()..body.find("];").unwrap()]
        .split('"')
        .skip(1)
        .step_by(2)
        .collect()
}

/// Local crates reachable through normal (non-dev, non-build) path dependencies,
/// as paths relative to the workspace root (`""` for the root package).
fn linked_local_crates(root: &Path, start: &Path) -> BTreeSet<String> {
    let root = root.canonicalize().unwrap();
    let mut seen = BTreeSet::new();
    let mut pending = vec![start.canonicalize().unwrap()];
    while let Some(dir) = pending.pop() {
        let relative = dir
            .strip_prefix(&root)
            .unwrap()
            .to_str()
            .unwrap()
            .replace(std::path::MAIN_SEPARATOR, "/");
        if !seen.insert(relative) {
            continue;
        }
        let manifest = std::fs::read_to_string(dir.join("Cargo.toml")).unwrap();
        let mut linked = false;
        for line in manifest.lines().map(str::trim) {
            if line.starts_with('[') {
                linked = line.ends_with("dependencies]")
                    && !line.ends_with("dev-dependencies]")
                    && !line.ends_with("build-dependencies]");
            } else if linked && let Some((_, rest)) = line.split_once("path = \"") {
                let path = rest.split('"').next().unwrap();
                pending.push(dir.join(path).canonicalize().unwrap());
            }
        }
    }
    seen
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
fn router_release_aborts_and_ffi_profiles_unwind() {
    // The router is restarted by its supervisor; GUI hosts must be able to
    // catch a core panic, which needs unwinding.
    assert!(MANIFEST.contains("[profile.release]\nlto = true\ncodegen-units = 1\nstrip = true\nopt-level = \"s\"\npanic = \"abort\""));
    for required in [
        "[profile.release-ffi]\ninherits = \"release\"\npanic = \"unwind\"",
        "[profile.fast-release-ffi]\ninherits = \"fast-release\"\npanic = \"unwind\"",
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
