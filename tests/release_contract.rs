//! Static contracts for the tag-driven and manually retriggered Linux release workflow.

const WORKFLOW: &str = include_str!("../.github/workflows/release.yml");
const PACKAGER: &str = include_str!("../scripts/package-release.sh");
const ENSURE_RUSTUP: &str = include_str!("../scripts/ci-ensure-rustup.sh");

#[test]
fn workflow_builds_both_supported_linux_architectures_from_tags() {
    assert!(WORKFLOW.contains("tags:\n      - \"v*\""));
    assert!(WORKFLOW.contains("workflow_dispatch:\n    inputs:\n      tag:"));
    assert!(!WORKFLOW.contains("pull_request:"));
    assert_eq!(
        WORKFLOW
            .matches("runs-on: [self-hosted, Linux, X64, groot]")
            .count(),
        2
    );
    assert!(WORKFLOW.contains("runs-on: [self-hosted, Linux, X64, \"${{ matrix.runner }}\"]"));
    assert!(WORKFLOW.contains("- target: x86_64-unknown-linux-musl\n            runner: neo"));
    assert!(WORKFLOW.contains("- target: aarch64-unknown-linux-musl\n            runner: groot"));
    assert!(WORKFLOW.contains(". scripts/ci-ensure-rustup.sh"));
    assert_eq!(
        WORKFLOW.matches(". scripts/ci-ensure-rustup.sh").count(),
        WORKFLOW.matches("rustup toolchain install").count()
    );
    assert!(WORKFLOW.contains("cargo build --locked --package spike-app --release --target"));
    assert!(WORKFLOW.contains("cargo zigbuild --locked --package spike-app --release --target"));
    assert!(WORKFLOW.contains("actual_version=\"$(qemu-aarch64 \"${binary}\" --version)\""));
    assert!(WORKFLOW.contains("test \"${actual_version}\" = \"spike ${RELEASE_VERSION}"));
    assert!(WORKFLOW.contains("readelf --program-headers"));
}

#[test]
fn ensure_rustup_bootstraps_missing_toolchains_for_self_hosted_runners() {
    for required in [
        "CARGO_HOME",
        "GITHUB_PATH",
        "command -v rustup",
        "https://sh.rustup.rs",
        "RUSTUP_INIT_SKIP_PATH_CHECK=yes",
        "--default-toolchain none",
        "--no-modify-path",
    ] {
        assert!(
            ENSURE_RUSTUP.contains(required),
            "missing `{required}` in ci-ensure-rustup.sh"
        );
    }
}

#[test]
fn manual_release_reuses_the_existing_tag_validation() {
    assert!(WORKFLOW.contains("RELEASE_TAG: ${{ inputs.tag || github.ref_name }}"));
    assert!(WORKFLOW.contains("ref: ${{ inputs.tag || github.ref }}"));
    assert!(WORKFLOW.contains("commit=\"$(git rev-parse \"refs/tags/${tag}^{commit}\")\""));
    assert!(WORKFLOW.contains("test \"${commit}\" = \"$(git rev-parse 'HEAD^{commit}')\""));
    assert!(WORKFLOW.contains("test \"${tag}\" = \"v${version}\""));
    assert!(WORKFLOW.contains("gh release view \"${tag}\""));
}

#[test]
fn every_external_release_action_is_immutably_pinned() {
    let uses = WORKFLOW
        .lines()
        .filter_map(|line| line.trim().strip_prefix("uses: "));
    let mut count = 0;
    for action in uses {
        count += 1;
        let (_, revision) = action
            .split_once('@')
            .unwrap_or_else(|| panic!("action is not pinned: {action}"));
        let revision = revision.split_whitespace().next().unwrap();
        assert_eq!(revision.len(), 40, "action is not SHA-pinned: {action}");
        assert!(
            revision.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "action has a non-hex revision: {action}"
        );
    }
    assert!(
        count > 0,
        "release workflow does not use any external actions"
    );
}

#[test]
fn publish_is_gated_on_all_builds_and_never_exposes_a_partial_release() {
    assert!(WORKFLOW.contains("fail-fast: false"));
    assert!(WORKFLOW.contains("needs:\n      - validate\n      - build"));
    assert!(WORKFLOW.contains("apt-get install --yes --no-install-recommends gh"));
    assert!(WORKFLOW.contains("pattern: release-*"));
    assert!(WORKFLOW.contains("merge-multiple: true"));
    assert!(WORKFLOW.contains("sha256sum \"${archives[@]}\" > SHA256SUMS"));
    assert!(WORKFLOW.contains("RELEASE-MANIFEST.json"));
    assert!(WORKFLOW.contains("schema_version: 1"));
    assert!(WORKFLOW.contains("and all(.artifacts[]; (.sha256 | test"));
    assert!(WORKFLOW.contains("gh release create \"${tag}\" \"${flags[@]}\" \"${assets[@]}\""));
    assert!(WORKFLOW.contains("--verify-tag --draft --generate-notes"));
    assert!(WORKFLOW.contains("gh release edit \"${tag}\" --draft=false"));
    assert!(WORKFLOW.contains("gh release delete \"${tag}\" --yes"));
    assert_eq!(WORKFLOW.matches("contents: write").count(), 1);
}

#[test]
fn packager_emits_deterministic_self_describing_archives() {
    for expected in [
        "SOURCE_DATE_EPOCH",
        "refusing to overwrite",
        "VERSION",
        "README.zh-CN.md",
        "docs/README.md",
        "docs/reference/surge-compatibility.md",
        "docs/reference/protocol-maturity.md",
        "docs/guides/linux-capture.md",
        "docs/guides/release.md",
        "docs/guides/systemd.md",
        "packaging/systemd/spike.service",
        "--sort=name",
        "--numeric-owner",
        "gzip -n -9",
    ] {
        assert!(PACKAGER.contains(expected), "missing `{expected}` contract");
    }
}
