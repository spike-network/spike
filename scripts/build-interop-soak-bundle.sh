#!/usr/bin/env bash
set -Eeuo pipefail

readonly target="${SPIKE_SOAK_BUILD_TARGET:-x86_64-unknown-linux-gnu}"
readonly output="${1:-target/interop-soak-bundle/${target}}"
readonly features="${SPIKE_SOAK_BUILD_FEATURES:-interop-trojan,interop-anytls}"
readonly tests_csv="${SPIKE_SOAK_BUILD_TESTS:-interop_trojan,interop_anytls}"
readonly manifest="${SPIKE_SOAK_MANIFEST:-Cargo.toml}"
readonly builder_image="${SPIKE_SOAK_BUILDER_IMAGE:-spike-soak-builder:rust-1.100.1-node-26}"
readonly go_builder_image="golang:1.26.5-bookworm@sha256:0d327c83532d3cdeeeebab56ce85962bf09cb89545355b10207c7771b0c3713f"
readonly trust_tunnel_archive_sha256="48802662bc745aed60207c6ed6465d9fed428b1e53532045689d89bcad19bdd9"
readonly telethon_url="https://files.pythonhosted.org/packages/e4/e4/8ce0ff55251381966a7c3f88bd5b34abda79b225a8e7fb51ddef3b849c94/telethon-1.42.0-py3-none-any.whl"
readonly telethon_sha256="cf361c94586bcacd6d0fc8959a2bce509d1bb37007fe6476a80c4fb4a2decc29"
readonly pyaes_url="https://files.pythonhosted.org/packages/44/66/2c17bae31c906613795711fc78045c285048168919ace2220daa372c7d72/pyaes-1.6.1.tar.gz"
readonly pyaes_sha256="02c1b1405c38d3c370b085fb952dd8bea3fadcee6411ad99f312cc129c536d8f"
readonly rsa_url="https://files.pythonhosted.org/packages/64/8d/0133e4eb4beed9e425d9a98ed6e081a55d195481b7632472be1af08d2f6b/rsa-4.9.1-py3-none-any.whl"
readonly rsa_sha256="68635866661c6836b8d39430f97a996acbd61bfa49406748ea243539fe239762"
readonly pyasn1_url="https://files.pythonhosted.org/packages/9a/3b/6163796d69c3977d1e4287bea4a6979161cbbdd170ebb430511e8e1999ce/pyasn1-0.6.4-py3-none-any.whl"
readonly pyasn1_sha256="deda9277cfd454080ec40b207fb6df82206a3a2688735233cdcd8d3d565f088b"
readonly build_root="target/interop-soak-build/${target}"

for command_name in docker jq install cp git shasum curl tar unzip; do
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
    | sh -s -- -y --profile minimal --default-toolchain 1.100.1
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
    --package spike-app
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
        bash -lc 'rustc --edition=2024 -O -o /output/sip003-passthrough /source/crates/spike-app/tests/support/sip003_passthrough.rs'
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
if [[ ",${tests_csv}," == *,interop_mtproto,* ]]; then
    telethon_download="${auxiliary_root}/telethon-1.42.0-py3-none-any.whl"
    pyaes_download="${auxiliary_root}/pyaes-1.6.1.tar.gz"
    rsa_download="${auxiliary_root}/rsa-4.9.1-py3-none-any.whl"
    pyasn1_download="${auxiliary_root}/pyasn1-0.6.4-py3-none-any.whl"
    for spec in \
        "${telethon_url}|${telethon_sha256}|${telethon_download}" \
        "${pyaes_url}|${pyaes_sha256}|${pyaes_download}" \
        "${rsa_url}|${rsa_sha256}|${rsa_download}" \
        "${pyasn1_url}|${pyasn1_sha256}|${pyasn1_download}"; do
        IFS='|' read -r url expected_sha256 destination <<<"${spec}"
        curl --fail --location --retry 3 "${url}" --output "${destination}"
        actual_sha256="$(shasum -a 256 "${destination}" | awk '{print $1}')"
        if [[ "${actual_sha256}" != "${expected_sha256}" ]]; then
            printf 'MTProto reference archive checksum mismatch: %s\n' "${actual_sha256}" >&2
            exit 1
        fi
    done
    telethon_reference="${auxiliary_root}/telethon-reference"
    pyaes_source="${auxiliary_root}/pyaes-source"
    mkdir -p "${telethon_reference}" "${pyaes_source}"
    unzip -q "${telethon_download}" -d "${telethon_reference}"
    unzip -q "${rsa_download}" -d "${telethon_reference}"
    unzip -q "${pyasn1_download}" -d "${telethon_reference}"
    tar --extract --gzip --file "${pyaes_download}" --directory "${pyaes_source}"
    cp -R "${pyaes_source}/pyaes-1.6.1/pyaes" "${telethon_reference}/pyaes"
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
if [[ -d "${auxiliary_root}/telethon-reference" ]]; then
    cp -R "${auxiliary_root}/telethon-reference" \
        "${output}/testdata/interop/telethon-reference"
fi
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
if [[ -d "${output}/testdata/interop/telethon-reference/telethon" ]]; then
    printf 'testdata/interop/telethon-reference/Telethon-1.42.0\t%s\tpypi-wheel\n' \
        "${telethon_sha256}" >>"${output}/artifacts.tsv"
    printf 'testdata/interop/telethon-reference/pyaes-1.6.1\t%s\tpypi-sdist\n' \
        "${pyaes_sha256}" >>"${output}/artifacts.tsv"
    printf 'testdata/interop/telethon-reference/rsa-4.9.1\t%s\tpypi-wheel\n' \
        "${rsa_sha256}" >>"${output}/artifacts.tsv"
    printf 'testdata/interop/telethon-reference/pyasn1-0.6.4\t%s\tpypi-wheel\n' \
        "${pyasn1_sha256}" >>"${output}/artifacts.tsv"
fi
printf 'Linux soak bundle: %s\n' "${output}"
