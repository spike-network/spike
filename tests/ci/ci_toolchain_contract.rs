use std::collections::BTreeSet;

const CI: &str = include_str!("../../.github/workflows/ci.yml");
const WORKFLOWS: [(&str, &str); 4] = [
    ("ci", CI),
    (
        "interop",
        include_str!("../../.github/workflows/interop.yml"),
    ),
    (
        "performance",
        include_str!("../../.github/workflows/performance.yml"),
    ),
    (
        "release",
        include_str!("../../.github/workflows/release.yml"),
    ),
];
const INTEROP_SETUP: &str = include_str!("../../.github/actions/prepare-interop-cargo/action.yml");
const MANIFEST: &str = include_str!("../../Cargo.toml");
const TOOLCHAIN: &str = include_str!("../../rust-toolchain.toml");
const UI_PACKAGE: &str = include_str!("../../ui/package.json");

#[test]
fn workflows_use_github_hosted_runners() {
    for (name, workflow) in WORKFLOWS {
        let mut runners = workflow
            .lines()
            .filter_map(|line| line.trim().strip_prefix("runs-on: "))
            .peekable();
        assert!(runners.peek().is_some(), "{name} has no runner");
        let desktop = name == "release";
        for runner in runners {
            assert!(
                runner == "ubuntu-24.04" || (desktop && runner == "${{ matrix.runner }}"),
                "{name}: unexpected runner {runner}"
            );
        }
        let images = values_after(workflow, "runner: ");
        if desktop {
            assert_eq!(
                images,
                [
                    "windows-2025",
                    "windows-11-arm",
                    "macos-15-intel",
                    "macos-15"
                ]
            );
        } else {
            assert!(images.is_empty(), "{name}: unexpected runners {images:?}");
        }
    }
}

fn version(value: &str) -> Vec<u32> {
    value
        .split('.')
        .map(|part| {
            part.parse()
                .unwrap_or_else(|_| panic!("bad version {value}"))
        })
        .collect()
}

/// Values following `marker` on any line, ignoring shell variable references.
fn values_after<'a>(workflow: &'a str, marker: &str) -> Vec<&'a str> {
    workflow
        .lines()
        .filter_map(|line| line.split_once(marker))
        .filter_map(|(_, rest)| rest.split_whitespace().next())
        .map(|value| value.trim_matches(['"', '\'']))
        .filter(|value| !value.is_empty() && !value.starts_with('$'))
        .collect()
}

#[test]
fn version_pins_include_quoted_literals_but_skip_variable_references() {
    let pins = r#"node-version: 26
        node-version: "22"
        node-version: '24'
        node-version: "$NODE_VERSION"
        node-version: ${{ matrix.node }}"#;
    assert_eq!(values_after(pins, "node-version: "), ["26", "22", "24"]);
}

#[test]
fn workflows_share_one_rust_toolchain_that_satisfies_the_msrv() {
    let mut toolchains = BTreeSet::new();
    for (name, workflow) in WORKFLOWS {
        let found: Vec<_> = [
            "rustup toolchain install ",
            "rustup default ",
            "RUSTUP_TOOLCHAIN: ",
        ]
        .into_iter()
        .flat_map(|marker| values_after(workflow, marker))
        .collect();
        assert!(!found.is_empty(), "{name} does not pin a Rust toolchain");
        toolchains.extend(found);
    }
    assert_eq!(toolchains.len(), 1, "workflows disagree: {toolchains:?}");

    let msrv = MANIFEST
        .lines()
        .find_map(|line| line.strip_prefix("rust-version = \""))
        .and_then(|value| value.strip_suffix('"'))
        .expect("missing rust-version");
    let toolchain = toolchains.first().unwrap();
    assert!(
        TOOLCHAIN.contains(&format!("channel = \"{toolchain}\"")),
        "local toolchain differs from CI {toolchain}"
    );
    assert!(
        version(toolchain) >= version(msrv),
        "CI toolchain {toolchain} is older than rust-version {msrv}"
    );
}

#[test]
fn workflows_share_one_node_major_that_satisfies_the_dashboard_engine() {
    let interop = values_after(INTEROP_SETUP, "node-version: ");
    assert!(!interop.is_empty(), "interop setup does not pin Node");
    let majors: BTreeSet<_> = WORKFLOWS
        .into_iter()
        .flat_map(|(_, workflow)| values_after(workflow, "node-version: "))
        .chain(interop)
        .collect();
    assert_eq!(majors.len(), 1, "workflows disagree: {majors:?}");

    let engine = UI_PACKAGE
        .split_once("\"node\": \">=")
        .and_then(|(_, rest)| rest.split('.').next())
        .expect("missing ui engines.node");
    let major = majors.first().unwrap();
    assert!(
        version(major) >= version(engine),
        "CI Node {major} is older than the dashboard engine {engine}"
    );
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
