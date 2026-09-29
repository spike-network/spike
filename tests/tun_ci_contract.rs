//! Static guard for the isolated privileged TUN CI layer.

use std::path::Path;

const WORKFLOW: &str = include_str!("../.github/workflows/ci.yml");
const ENDURANCE_SCRIPT: &str = include_str!("../scripts/privileged-capture-endurance.sh");

/// `(target name, source)` for every privileged Linux capture test target.
fn privileged_targets() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/spike-app/tests");
    let mut targets: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        .filter_map(|path| {
            let target = path.file_stem()?.to_str()?.to_owned();
            target
                .ends_with("_linux")
                .then(|| (target, std::fs::read_to_string(&path).unwrap()))
        })
        .collect();
    targets.sort();
    assert!(
        !targets.is_empty(),
        "no privileged Linux test targets found"
    );
    targets
}

#[test]
fn ci_runs_only_when_manually_dispatched() {
    assert!(WORKFLOW.contains("on:\n  workflow_dispatch:\n"));
    assert!(!WORKFLOW.contains("\n  push:"));
    assert!(!WORKFLOW.contains("\n  pull_request:"));
}

#[test]
fn every_privileged_linux_test_target_is_built_for_the_capture_job() {
    for (target, _) in privileged_targets() {
        assert!(
            WORKFLOW.contains(&format!("--test {target}")),
            "capture job does not build {target}"
        );
        assert!(
            WORKFLOW
                .lines()
                .map(str::trim)
                .any(|line| line.starts_with("export_test_binary ")
                    && line.ends_with(&format!(" {target}"))),
            "capture job does not export the {target} binary"
        );
    }
}

#[test]
fn endurance_cases_name_existing_privileged_tests() {
    // libtest exits successfully when `--exact` matches nothing, so a renamed
    // test would otherwise silently drop out of the privileged run.
    let sources: String = privileged_targets()
        .into_iter()
        .map(|(_, source)| source)
        .collect();
    let mut tokens = ENDURANCE_SCRIPT
        .split_whitespace()
        .filter(|token| *token != "\\");
    let mut cases = 0;
    while let Some(token) = tokens.next() {
        if token == "--exact" {
            let name = tokens.next().expect("test name after --exact");
            assert!(
                sources.contains(&format!("fn {name}(")),
                "endurance script runs missing test `{name}`"
            );
            cases += 1;
        }
    }
    assert!(cases > 0, "endurance script runs no privileged tests");
}

#[test]
fn privileged_tests_run_only_inside_disposable_namespaces() {
    // Running them directly on the runner would reconfigure its real network.
    for required in [
        "[[ \"${EUID}\" == 0 ]]",
        "ip netns add \"${namespace}\"",
        "trap on_exit EXIT INT TERM",
        "ip netns delete",
    ] {
        assert!(ENDURANCE_SCRIPT.contains(required), "missing `{required}`");
    }
    assert!(WORKFLOW.contains("scripts/privileged-capture-endurance.sh"));
    let targets = privileged_targets();
    for line in WORKFLOW.lines().filter(|line| line.contains("--ignored")) {
        for (target, _) in &targets {
            assert!(
                !line.contains(target.as_str()),
                "CI runs {target} outside the endurance namespace: {line}"
            );
        }
    }
}
