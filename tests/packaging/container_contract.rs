//! Static contract checks for the production container image.

const DOCKERFILE: &str = include_str!("../../Dockerfile");
const DOCKERIGNORE: &str = include_str!("../../.dockerignore");
const CI: &str = include_str!("../../.github/workflows/ci.yml");

fn build_arg(name: &str) -> &str {
    DOCKERFILE
        .lines()
        .find_map(|line| line.strip_prefix(&format!("ARG {name}=")))
        .unwrap_or_else(|| panic!("missing Dockerfile ARG {name}"))
}

/// The toolchain CI builds and tests with; the image must ship the same one.
fn ci_rust_toolchain() -> &'static str {
    CI.lines()
        .find_map(|line| line.split_once("rustup toolchain install "))
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .expect("CI does not install a pinned Rust toolchain")
}

fn assert_pinned_image(reference: &str, expected_tag: &str) {
    let (tag, digest) = reference
        .split_once("@sha256:")
        .unwrap_or_else(|| panic!("base image is not digest-pinned: {reference}"));
    assert!(tag.ends_with(expected_tag), "unexpected image tag: {tag}");
    assert_eq!(digest.len(), 64, "invalid sha256 digest: {digest}");
    assert!(
        digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "invalid sha256 digest: {digest}"
    );
}

#[test]
fn base_images_and_release_build_are_reproducibly_pinned() {
    let syntax = DOCKERFILE
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("# syntax="))
        .expect("missing pinned Dockerfile frontend");
    assert_pinned_image(syntax, "docker/dockerfile:1.7");
    assert_pinned_image(
        build_arg("RUST_IMAGE"),
        &format!("rust:{}-slim-bookworm", ci_rust_toolchain()),
    );
    assert_pinned_image(build_arg("RUNTIME_IMAGE"), "debian:bookworm-20260713-slim");
    assert!(DOCKERFILE.contains("cargo build --locked --release"));
    assert!(DOCKERFILE.contains("ENV SPIKE_BUILD_GIT_COMMIT=${REVISION}"));
    assert_eq!(build_arg("IPROUTE2_VERSION"), "6.1.0-3");
    assert_eq!(build_arg("NFTABLES_VERSION"), "1.0.6-2+deb12u2");
    assert!(DOCKERFILE.contains("iproute2=${IPROUTE2_VERSION}"));
    assert!(DOCKERFILE.contains("nftables=${NFTABLES_VERSION}"));
    assert!(!DOCKERFILE.contains(":latest"));
}

#[test]
fn runtime_defaults_are_non_root_read_only_compatible_and_health_checked() {
    assert!(DOCKERFILE.contains("USER 65532:65532"));
    assert!(
        DOCKERFILE.contains("VOLUME [\"/var/cache/spike\", \"/var/lib/spike\", \"/run/spike\"]")
    );
    assert!(DOCKERFILE.contains("HEALTHCHECK --interval=30s"));
    assert!(DOCKERFILE.contains("STOPSIGNAL SIGTERM"));
    assert!(DOCKERFILE.contains("ENTRYPOINT [\"/usr/local/bin/spike\"]"));
    assert!(DOCKERFILE.contains("CMD [\"run\", \"--file\", \"/config/profile.conf\"]"));
    assert!(!DOCKERFILE.contains(
        "CMD [\"run\", \"--file\", \"/config/profile.conf\", \"--listen\", \"0.0.0.0\"]"
    ));
}

#[test]
fn docker_context_only_contains_locked_build_inputs() {
    let rules: Vec<_> = DOCKERIGNORE
        .lines()
        .filter(|line| !line.is_empty())
        .collect();
    assert_eq!(
        rules,
        [
            "**",
            "!Cargo.toml",
            "!Cargo.lock",
            "!crates/spike-app/build.rs",
            "!crates/",
            "!crates/**",
            "!src/",
            "!src/**",
            "!benches/",
            "!benches/**",
            "!ui/",
            "!ui/**",
            "ui/node_modules/**",
            "ui/dist/**"
        ]
    );
}
