#!/usr/bin/env bash
set -Eeuo pipefail

readonly target="${SPIKE_SOAK_BUILD_TARGET:-x86_64-unknown-linux-gnu}"
readonly output="${1:-target/interop-soak-bundle/${target}}"
readonly features="${SPIKE_SOAK_BUILD_FEATURES:-interop-trojan,interop-anytls}"
readonly tests_csv="${SPIKE_SOAK_BUILD_TESTS:-interop_trojan,interop_anytls}"
readonly manifest="${SPIKE_SOAK_MANIFEST:-Cargo.toml}"
readonly builder_image="${SPIKE_SOAK_BUILDER_IMAGE:-spike-soak-builder:rust-1.97.1-node-26}"
readonly go_builder_image="golang:1.26.5-bookworm@sha256:0d327c83532d3cdeeeebab56ce85962bf09cb89545355b10207c7771b0c3713f"
readonly trust_tunnel_archive_sha256="48802662bc745aed60207c6ed6465d9fed428b1e53532045689d89bcad19bdd9"
readonly build_root="target/interop-soak-build/${target}"

for command_name in docker jq install cp git shasum curl tar; do
    if ! command -v "${command_name}" >/dev/null 2>&1; then
        printf 'required command is unavailable: %s\n' "${command_name}" >&2
        exit 2
    fi
done

IFS=',' read -r -a test_targets <<<"${tests_csv}"
if ((${#test_targets[@]} == 0)); then
    printf '%s\n' 'SPIKE_SOAK_BUILD_TESTS selected no test targets' >&2
    exit 2
fi

artifact_log="$(mktemp -t spike-soak-artifacts.XXXXXX)"
trap 'rm -f "${artifact_log}"' EXIT
if ! docker image inspect "${builder_image}" >/dev/null 2>&1; then
    docker build --platform linux/amd64 --tag "${builder_image}" - <<'EOF'
FROM node:26-bookworm
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --profile minimal --default-toolchain 1.97.1
ENV PATH="/root/.cargo/bin:${PATH}"
EOF
fi

mkdir -p "${build_root}"
readonly source_root="$(pwd -P)"
readonly build_root_absolute="${source_root}/${build_root}"
readonly auxiliary_root="${build_root_absolute}/auxiliary"
rm -rf "${auxiliary_root}"
mkdir -p "${auxiliary_root}"
build_args=(
    build
    --release
    --manifest-path "${manifest}"
    --features "${features}"
    --bin spike
    --message-format json-render-diagnostics
)
for test_target in "${test_targets[@]}"; do
    [[ -n "${test_target}" ]] || continue
    build_args+=(--test "${test_target}")
done
docker run --rm --platform linux/amd64 \
    --volume "${source_root}:/source:ro" \
    --volume "${build_root_absolute}:/build" \
    --env CARGO_HOME=/build/cargo-home \
    --env CARGO_TARGET_DIR=/build/target \
    --env npm_config_cache=/build/npm-cache \
    --env "SPIKE_BUILD_GIT_COMMIT=$(git rev-parse --short=8 HEAD)" \
    "${builder_image}" \
    bash -lc '
        rm -rf /workspace
        mkdir -p /workspace
        tar -C /source \
            --exclude=.git \
            --exclude=target \
            --exclude=ui/dist \
            --exclude=ui/node_modules \
            -cf - . | tar -C /workspace -xf -
        cd /workspace
        exec cargo "$@"
    ' bash "${build_args[@]}" >"${artifact_log}"

if [[ ",${tests_csv}," == *,interop_shadowsocks,* ]]; then
    docker run --rm --platform linux/amd64 \
        --volume "${source_root}:/source:ro" \
        --volume "${auxiliary_root}:/output" \
        "${builder_image}" \
        bash -lc 'rustc --edition=2024 -O -o /output/sip003-passthrough /source/tests/support/sip003_passthrough.rs'
fi
if [[ ",${tests_csv}," == *,interop_h2_connect_udp,* ]]; then
    docker run --rm --platform linux/amd64 \
        --volume "${source_root}:/source:ro" \
        --volume "${auxiliary_root}:/output" \
        --workdir /source/testdata/interop/h2-connect-udp-reference \
        "${go_builder_image}" \
        bash -lc 'test "$(/usr/local/go/bin/go version | awk "{print \$3}")" = go1.26.5 && CGO_ENABLED=0 /usr/local/go/bin/go build -trimpath -o /output/h2-connect-udp-reference .'
fi
if [[ ",${tests_csv}," == *,interop_masque,* ]]; then
    docker run --rm --platform linux/amd64 \
        --volume "${source_root}:/source:ro" \
        --volume "${auxiliary_root}:/output" \
        "${go_builder_image}" \
        bash -lc '
            set -Eeuo pipefail
            test "$(/usr/local/go/bin/go version | awk "{print \$3}")" = go1.26.5
            GOBIN=/output CGO_ENABLED=0 /usr/local/go/bin/go install github.com/quic-go/masque-go/cmd/proxy@v0.4.0
            cd /source/testdata/interop/masque-reference
            CGO_ENABLED=0 /usr/local/go/bin/go build -trimpath -o /output/masque-matrix-reference .
            /usr/local/go/bin/go version -m /output/proxy | tee /output/masque-proxy.buildinfo
            /usr/local/go/bin/go version -m /output/masque-matrix-reference | tee /output/masque-matrix-reference.buildinfo
            awk '\''$2 == "github.com/quic-go/masque-go" && $3 == "v0.4.0" && $4 == "h1:7elD7yLRK2+84IUWtrfxqzJVu3o+6wNQzpOpBjlCGcU=" { found = 1 } END { exit !found }'\'' /output/masque-proxy.buildinfo
            awk '\''$2 == "github.com/quic-go/masque-go" && $3 == "v0.4.0" && $4 == "h1:7elD7yLRK2+84IUWtrfxqzJVu3o+6wNQzpOpBjlCGcU=" { found = 1 } END { exit !found }'\'' /output/masque-matrix-reference.buildinfo
        '
fi
if [[ ",${tests_csv}," == *,interop_trust_tunnel,* ]]; then
    trust_tunnel_archive="${auxiliary_root}/trusttunnel-v1.0.33-linux-x86_64.tar.gz"
    trust_tunnel_root="${auxiliary_root}/trusttunnel-v1.0.33-linux-x86_64"
    curl --fail --location --retry 3 \
        https://github.com/TrustTunnel/TrustTunnel/releases/download/v1.0.33/trusttunnel-v1.0.33-linux-x86_64.tar.gz \
        --output "${trust_tunnel_archive}"
    actual_sha256="$(shasum -a 256 "${trust_tunnel_archive}" | awk '{print $1}')"
    if [[ "${actual_sha256}" != "${trust_tunnel_archive_sha256}" ]]; then
        printf 'TrustTunnel endpoint archive checksum mismatch: %s\n' "${actual_sha256}" >&2
        exit 1
    fi
    mkdir -p "${trust_tunnel_root}"
    tar --extract --gzip --file "${trust_tunnel_archive}" \
        --directory "${trust_tunnel_root}" --strip-components=1
    test -x "${trust_tunnel_root}/trusttunnel_endpoint"
fi
if [[ ",${tests_csv}," == *,interop_tailscale,* ]]; then
    docker run --rm --platform linux/amd64 \
        --volume "${auxiliary_root}:/output" \
        "${go_builder_image}" \
        bash -lc '
            set -Eeuo pipefail
            test "$(/usr/local/go/bin/go version | awk "{print \$3}")" = go1.26.5
            GOBIN=/output CGO_ENABLED=0 /usr/local/go/bin/go install tailscale.com/cmd/derper@v1.102.2
            /usr/local/go/bin/go version -m /output/derper | tee /output/derper.buildinfo
            grep -F $'\''path\ttailscale.com/cmd/derper'\'' /output/derper.buildinfo
            grep -F $'\''mod\ttailscale.com\tv1.102.2\th1:K0TJMOFv0F9aJDSjM/C2uVtrwnLn+ek22c42x61FXeA='\'' /output/derper.buildinfo
        '
fi

if [[ -e "${output}" && ! -f "${output}/.spike-soak-bundle" ]]; then
    printf 'refusing to replace directory not owned by the bundle builder: %s\n' \
        "${output}" >&2
    exit 2
fi
rm -rf "${output}"
mkdir -p "${output}/testdata"
for artifact in spike "${test_targets[@]}"; do
    executable="$(
        jq -r --arg name "${artifact}" \
            'select(.reason == "compiler-artifact" and .target.name == $name and .executable != null) | .executable' \
            "${artifact_log}" | tail -n 1
    )"
    executable="${executable/#\/build\//${build_root_absolute}/}"
    if [[ -z "${executable}" || ! -x "${executable}" ]]; then
        printf 'Cargo did not produce executable artifact %s\n' "${artifact}" >&2
        exit 1
    fi
    install -m 0755 "${executable}" "${output}/${artifact}"
done
install -m 0755 scripts/interop-soak.sh "${output}/interop-soak.sh"
install -m 0644 scripts/interop-soak-resource-stats.awk \
    "${output}/interop-soak-resource-stats.awk"
cp -R testdata/interop "${output}/testdata/interop"
mkdir -p "${output}/testdata/interop/bin"
if [[ -x "${auxiliary_root}/sip003-passthrough" ]]; then
    install -m 0755 "${auxiliary_root}/sip003-passthrough" \
        "${output}/testdata/interop/bin/sip003-passthrough"
fi
if [[ -x "${auxiliary_root}/h2-connect-udp-reference" ]]; then
    install -m 0755 "${auxiliary_root}/h2-connect-udp-reference" \
        "${output}/testdata/interop/bin/h2-connect-udp-reference"
fi
for artifact in proxy masque-matrix-reference; do
    if [[ -x "${auxiliary_root}/${artifact}" ]]; then
        install -m 0755 "${auxiliary_root}/${artifact}" \
            "${output}/testdata/interop/bin/${artifact}"
    fi
done
if [[ -x "${auxiliary_root}/derper" ]]; then
    install -m 0755 "${auxiliary_root}/derper" \
        "${output}/testdata/interop/bin/derper"
fi
if [[ -x "${auxiliary_root}/trusttunnel-v1.0.33-linux-x86_64/trusttunnel_endpoint" ]]; then
    install -m 0755 \
        "${auxiliary_root}/trusttunnel-v1.0.33-linux-x86_64/trusttunnel_endpoint" \
        "${output}/testdata/interop/bin/trusttunnel_endpoint"
fi
touch "${output}/.spike-soak-bundle"
printf 'commit\ttarget\tfeatures\ttests\n%s\t%s\t%s\t%s\n' \
    "$(git rev-parse HEAD)" "${target}" "${features}" "${tests_csv}" \
    >"${output}/bundle.tsv"
printf 'artifact\tsha256\tbuilder\n' >"${output}/artifacts.tsv"
if [[ -x "${output}/testdata/interop/bin/sip003-passthrough" ]]; then
    printf 'testdata/interop/bin/sip003-passthrough\t%s\t%s\n' \
        "$(shasum -a 256 "${output}/testdata/interop/bin/sip003-passthrough" | awk '{print $1}')" \
        "${builder_image}" >>"${output}/artifacts.tsv"
fi
if [[ -x "${output}/testdata/interop/bin/h2-connect-udp-reference" ]]; then
    printf 'testdata/interop/bin/h2-connect-udp-reference\t%s\t%s\n' \
        "$(shasum -a 256 "${output}/testdata/interop/bin/h2-connect-udp-reference" | awk '{print $1}')" \
        "${go_builder_image}" >>"${output}/artifacts.tsv"
fi
for artifact in proxy masque-matrix-reference; do
    if [[ -x "${output}/testdata/interop/bin/${artifact}" ]]; then
        printf 'testdata/interop/bin/%s\t%s\t%s\n' \
            "${artifact}" \
            "$(shasum -a 256 "${output}/testdata/interop/bin/${artifact}" | awk '{print $1}')" \
            "${go_builder_image}" >>"${output}/artifacts.tsv"
    fi
done
if [[ -x "${output}/testdata/interop/bin/derper" ]]; then
    printf 'testdata/interop/bin/derper\t%s\t%s\n' \
        "$(shasum -a 256 "${output}/testdata/interop/bin/derper" | awk '{print $1}')" \
        "${go_builder_image}" >>"${output}/artifacts.tsv"
fi
if [[ -x "${output}/testdata/interop/bin/trusttunnel_endpoint" ]]; then
    printf 'testdata/interop/bin/trusttunnel_endpoint\t%s\tvendor-archive-sha256:%s\n' \
        "$(shasum -a 256 "${output}/testdata/interop/bin/trusttunnel_endpoint" | awk '{print $1}')" \
        "${trust_tunnel_archive_sha256}" >>"${output}/artifacts.tsv"
fi
printf 'Linux soak bundle: %s\n' "${output}"
