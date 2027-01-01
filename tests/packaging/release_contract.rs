//! Static contracts for the tag-driven and manually retriggered release workflow.

const WORKFLOW: &str = include_str!("../../.github/workflows/release.yml");
const CI: &str = include_str!("../../.github/workflows/ci.yml");
const RESOLVER: &str = include_str!("../../scripts/release_version.py");
const PACKAGER: &str = include_str!("../../scripts/package-release.sh");
const ENSURE_RUSTUP: &str = include_str!("../../scripts/ci-ensure-rustup.sh");

#[test]
fn workflow_builds_both_supported_linux_architectures_from_tags() {
    assert!(WORKFLOW.contains("tags:\n      - \"v*\""));
    assert!(WORKFLOW.contains("workflow_dispatch:\n    inputs:\n      tag:"));
    assert!(!WORKFLOW.contains("pull_request:"));
    assert!(WORKFLOW.contains("- target: x86_64-unknown-linux-musl\n"));
    assert!(WORKFLOW.contains("- target: aarch64-unknown-linux-musl\n"));
    assert!(WORKFLOW.contains(". scripts/ci-ensure-rustup.sh"));
    assert_eq!(
        WORKFLOW.matches(". scripts/ci-ensure-rustup.sh").count(),
        WORKFLOW.matches("rustup toolchain install").count()
    );
    assert!(WORKFLOW.contains(
        "cargo build --locked --package spike-app --package spike-apply --release --target"
    ));
    assert!(WORKFLOW.contains(
        "cargo zigbuild --locked --package spike-app --package spike-apply --release --target"
    ));
    assert!(WORKFLOW.contains("actual_version=\"$(qemu-aarch64 \"${binary}\" --version)\""));
    assert!(
        WORKFLOW.contains(r#"coordinator_version="$(qemu-aarch64 "${coordinator}" --version)""#)
    );
    assert!(WORKFLOW.contains(r#"coordinator_version="$("${coordinator}" --version)""#));
    assert!(WORKFLOW.contains("test \"${actual_version}\" = \"spike ${RELEASE_VERSION}"));
    assert!(WORKFLOW.contains(
        r#"test "${coordinator_version}" = "spike-apply ${RELEASE_VERSION} (${RELEASE_COMMIT:0:8})""#
    ));
    assert!(WORKFLOW.contains("for required in spike spike-apply "));
    assert!(CI.contains(r#"/spike-apply" --version)" = "spike-apply ${version} (${commit:0:8})""#));
    assert!(WORKFLOW.contains("readelf --program-headers"));
    assert!(WORKFLOW.contains("coordinator_headers"));
}

#[test]
fn linux_targets_ship_with_the_default_allocator_and_with_mimalloc() {
    assert!(WORKFLOW.contains(r#"for suffix in "" -mimalloc; do"#));
    assert!(WORKFLOW.contains("features=(--features spike-app/mimalloc)"));
    assert!(WORKFLOW.contains(r#""\"allocator\": \"${allocator}\"" <<< "${api_info}""#));
    let publish = WORKFLOW.split_once("  publish:\n").unwrap().1;
    for target in ["x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"] {
        for target in [target.to_owned(), format!("{target}-mimalloc")] {
            let archive = format!("spike-v${{RELEASE_VERSION}}-{target}.tar.gz\"\n");
            assert!(publish.contains(&format!(" \"{archive}")), "{target}");
            assert!(publish.contains(&format!(" \"dist/{archive}")), "{target}");
            assert!(publish.contains(&format!(" \"{target}\"")), "{target}");
        }
    }
}

#[test]
fn desktop_clis_are_verified_on_native_runners_and_included_in_the_release() {
    let (build, publish) = WORKFLOW.split_once("  publish:\n").unwrap();
    let desktop = build.split_once("  desktop:\n").unwrap().1;
    assert!(desktop.contains("runs-on: ${{ matrix.runner }}"));
    assert!(desktop.contains("cargo build --locked --package spike-app --release --target"));
    assert!(desktop.contains(r#""${binary}" --version"#));
    assert!(desktop.contains(r#""${binary}" api-info"#));
    assert!(desktop.contains("needs: [validate, desktop]"));
    assert!(publish.contains("      - package-desktop\n"));
    for (target, runner, program) in [
        ("x86_64-pc-windows-msvc", "windows-2025", "spike.exe"),
        ("aarch64-pc-windows-msvc", "windows-11-arm", "spike.exe"),
        ("x86_64-apple-darwin", "macos-15-intel", "spike"),
        ("aarch64-apple-darwin", "macos-15", "spike"),
    ] {
        let job = format!(
            "- target: {target}\n            runner: {runner}\n            program: {program}\n"
        );
        assert!(desktop.contains(&job), "{target}");
        let archive = format!("spike-v${{RELEASE_VERSION}}-{target}.tar.gz");
        assert!(publish.contains(&format!(r#""{archive}""#)));
        assert!(publish.contains(&format!(r#""dist/{archive}""#)));
        assert!(publish.contains(&format!(r#""{target}""#)));
        assert!(!publish.contains(&format!("{target}-mimalloc")));
    }
}

#[test]
fn windows_releases_link_the_crt_statically_and_check_imports_before_packaging() {
    let desktop = WORKFLOW.split_once("  desktop:\n").unwrap().1;
    let (build, package) = desktop.split_once("  package-desktop:\n").unwrap();
    let (before_build, _) = build.split_once("cargo build --locked").unwrap();
    assert!(before_build.contains(
        r#"if [[ "$RUST_TARGET" == *-windows-msvc ]]; then
            export RUSTFLAGS="-C target-feature=+crt-static"
          fi"#
    ));

    let (before_package, _) = package.split_once("scripts/package-release.sh").unwrap();
    assert!(before_package.contains(r#"llvm-readobj --coff-imports "$binary""#));
    assert!(before_package.contains("vcruntime"));
    assert!(before_package.contains("api-ms-win-crt-"));
}

#[test]
fn ensure_rustup_bootstraps_missing_toolchains() {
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
    assert!(WORKFLOW.contains("github.event_name == 'push' && github.ref_name || inputs.tag"));
    assert!(WORKFLOW.contains("format('refs/tags/{0}', inputs.tag) || github.sha"));
    assert!(WORKFLOW.contains("python3 scripts/release_version.py >> \"${GITHUB_OUTPUT}\""));
    assert!(RESOLVER.contains(r#"ref = f"refs/tags/{tag}""#));
    assert!(RESOLVER.contains(r#"ref + "^{commit}") != commit"#));
    assert!(RESOLVER.contains("if version != package:"));
    assert!(WORKFLOW.contains("gh release view \"${tag}\""));
}

#[test]
fn dev_pins_both_architectures_and_creates_its_tag_only_at_publish_time() {
    assert!(WORKFLOW.contains("python3 scripts/test_release_version.py"));
    assert!(WORKFLOW.contains("ref: ${{ needs.validate.outputs.commit }}"));
    assert!(WORKFLOW.contains("SPIKE_BUILD_GIT_COMMIT: ${{ needs.validate.outputs.commit }}"));
    assert!(WORKFLOW.contains("SPIKE_CORE_COMMIT: ${{ needs.validate.outputs.commit }}"));
    assert!(WORKFLOW.contains("SPIKE_RELEASE_VERSION: ${{ needs.validate.outputs.version }}"));
    let publish = WORKFLOW.split_once("  publish:\n").unwrap().1;
    assert!(publish.contains("GH_REPO: ${{ github.repository }}"));
    assert!(publish.contains("RELEASE_VERSION: ${{ needs.validate.outputs.version }}"));
    assert!(publish.contains("channel: $channel"));
    assert!(publish.contains("if [[ \"${RELEASE_CHANNEL}\" == dev ]]; then"));
    assert!(publish.contains(r#"-f ref="refs/tags/${tag}" -f sha="${RELEASE_COMMIT}""#));
    assert!(publish.contains(r#"test "${TAG_OBJECT}" = "${RELEASE_COMMIT}""#));
    assert!(publish.contains(r#""${ref}" != "refs/tags/${tag} ${TAG_OBJECT}""#));
    assert!(publish.contains("if [[ \"${RELEASE_CHANNEL}\" != stable ]]; then"));
    assert!(publish.contains("publish_flags+=(--prerelease --latest=false)"));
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
    let create = WORKFLOW
        .find("gh release create \"${tag}\" \"${flags[@]}\"")
        .unwrap();
    let cleanup = WORKFLOW.find("trap cleanup_release EXIT").unwrap();
    assert!(WORKFLOW.contains("--verify-tag --draft --generate-notes"));
    let upload = WORKFLOW
        .find("gh release upload \"${tag}\" \"${assets[@]}\"")
        .unwrap();
    let publish = WORKFLOW
        .find("gh release edit \"${tag}\" \"${publish_flags[@]}\"")
        .unwrap();
    assert!(cleanup < create && create < upload && upload < publish);
    assert!(WORKFLOW[upload..publish].contains("verify_ref"));
    assert!(WORKFLOW[publish..].contains("trap - EXIT INT TERM"));
    assert!(WORKFLOW.contains("select(.isDraft) | .name"));
    assert!(WORKFLOW.contains(r#""${draft}" == "${draft_title}""#));
    assert!(WORKFLOW.contains(r#"publish_flags=(--draft=false --title "${title}")"#));
    assert!(WORKFLOW.contains("gh release delete \"${tag}\" --yes"));
    assert_eq!(WORKFLOW.matches("contents: write").count(), 1);
}

#[test]
fn packager_emits_deterministic_self_describing_archives() {
    for expected in [
        "SOURCE_DATE_EPOCH",
        "refusing to overwrite",
        "spike-apply",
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
