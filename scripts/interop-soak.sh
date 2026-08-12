#!/usr/bin/env bash
set -Eeuo pipefail

readonly manifest="${SPIKE_SOAK_MANIFEST:-Cargo.toml}"
readonly rounds="${SPIKE_SOAK_ROUNDS:-1}"
readonly duration_seconds="${SPIKE_SOAK_DURATION_SECONDS:-0}"
readonly case_timeout_seconds="${SPIKE_SOAK_CASE_TIMEOUT_SECONDS:-1800}"
readonly idle_seconds="${SPIKE_SOAK_IDLE_SECONDS:-30}"
readonly hop_cycles="${SPIKE_SOAK_HOP_CYCLES:-30}"
readonly tcp_idle_timeout_seconds="${SPIKE_SOAK_TCP_IDLE_TIMEOUT_SECONDS:-$((idle_seconds + 60))}"
readonly log_root="${SPIKE_SOAK_LOG_DIR:-target/interop-soak}"
readonly toolchain="${SPIKE_SOAK_TOOLCHAIN:-}"
protocols="${SPIKE_SOAK_PROTOCOLS:-all}"
protocols="${protocols//[[:space:]]/}"
readonly protocols

require_positive_integer() {
    local name="$1"
    local value="$2"
    if [[ ! "${value}" =~ ^[1-9][0-9]*$ ]]; then
        printf '%s must be a positive integer, got %q\n' "${name}" "${value}" >&2
        exit 2
    fi
}

require_non_negative_integer() {
    local name="$1"
    local value="$2"
    if [[ ! "${value}" =~ ^[0-9]+$ ]]; then
        printf '%s must be a non-negative integer, got %q\n' "${name}" "${value}" >&2
        exit 2
    fi
}

require_positive_integer SPIKE_SOAK_ROUNDS "${rounds}"
require_non_negative_integer SPIKE_SOAK_DURATION_SECONDS "${duration_seconds}"
require_positive_integer SPIKE_SOAK_CASE_TIMEOUT_SECONDS "${case_timeout_seconds}"
require_positive_integer SPIKE_SOAK_IDLE_SECONDS "${idle_seconds}"
require_positive_integer SPIKE_SOAK_HOP_CYCLES "${hop_cycles}"
require_positive_integer SPIKE_SOAK_TCP_IDLE_TIMEOUT_SECONDS "${tcp_idle_timeout_seconds}"

for command in cargo docker timeout tee; do
    if ! command -v "${command}" >/dev/null 2>&1; then
        printf 'required command is unavailable: %s\n' "${command}" >&2
        exit 2
    fi
done

if [[ ! -f "${manifest}" ]]; then
    printf 'manifest does not exist: %s\n' "${manifest}" >&2
    exit 2
fi

mkdir -p "${log_root}"
summary="${log_root}/summary.tsv"
printf 'round\tsuite\tstatus\tduration_seconds\n' >"${summary}"

export SPIKE_INTEROP_ALLOW_PULL="${SPIKE_INTEROP_ALLOW_PULL:-1}"
export SPIKE_INTEROP_H2_IDLE_SECONDS="${idle_seconds}"
export SPIKE_INTEROP_TRUST_TUNNEL_IDLE_SECONDS="${idle_seconds}"
export SPIKE_INTEROP_TROJAN_IDLE_SECONDS="${idle_seconds}"
export SPIKE_INTEROP_VMESS_IDLE_SECONDS="${idle_seconds}"
export SPIKE_INTEROP_ANYTLS_IDLE_SECONDS="${idle_seconds}"
export SPIKE_INTEROP_HYSTERIA2_HOP_CYCLES="${hop_cycles}"
export SPIKE_INTEROP_TUIC_HOP_CYCLES="${hop_cycles}"
export SPIKE_INTEROP_TCP_IDLE_TIMEOUT_SECONDS="${tcp_idle_timeout_seconds}"

if [[ -n "${toolchain}" ]]; then
    cargo_command=(cargo "+${toolchain}")
else
    cargo_command=(cargo)
fi

# suite|family|feature|test target|exact test name
readonly cases=(
    "standard-proxy|standard-proxy|interop-standard-proxy|interop_standard_proxy|http_and_socks5_reference_servers_interoperate"
    "shadowsocks|shadowsocks|interop-shadowsocks|interop_shadowsocks|shadowsocks_2017_2022_and_simple_obfs_interoperate"
    "shadow-tls|shadow-tls|interop-shadow-tls|interop_shadow_tls|shadow_tls_v2_v3_auth_and_tcp_interoperate"
    "ssh|ssh|interop-ssh|interop_ssh|ssh_password_key_pin_reuse_idle_and_underlying_interoperate"
    "wireguard|wireguard|interop-wireguard|interop_wireguard|wireguard_tcp_udp_dns_auth_and_underlying_interoperate"
    "tailscale|tailscale|interop-tailscale|interop_tailscale|tailscale_tcp_udp_magic_dns_auth_and_restart_interoperate"
    "external|external|interop-external|interop_external|external_tcp_udp_restart_and_shutdown_interoperate"
    "snell-v1-v5|snell|interop-snell|interop_snell|snell_v1_v5_tcp_udp_port_underlying_reuse_obfs_auth_interoperate"
    "snell-v6|snell|interop-snell|interop_snell_v6|snell_v6_three_modes_interoperate"
    "h2-connect|h2-connect|interop-h2-connect|interop_h2_connect|h2_connect_tls_auth_headers_pool_and_limits_interoperate"
    "trust-tunnel-h2|trust-tunnel|interop-trust-tunnel|interop_trust_tunnel|trust_tunnel_auth_headers_and_session_reuse_interoperate"
    "trust-tunnel-h3|trust-tunnel|interop-trust-tunnel|interop_trust_tunnel|trust_tunnel_http3_interoperates_with_official_endpoint"
    "masque|masque|interop-masque|interop_masque|masque_connect_udp_interoperates_with_quic_go"
    "trojan|trojan|interop-trojan|interop_trojan|trojan_tls_udp_websocket_auth_and_certificate_interoperate"
    "vmess|vmess|interop-vmess|interop_vmess|vmess_tcp_websocket_and_udp_interoperate"
    "hysteria2|hysteria2|interop-hysteria2|interop_hysteria2|hysteria2_quic_tcp_udp_and_salamander_interoperate"
    "tuic-v4|tuic|interop-tuic|interop_tuic|tuic_v4_token_tcp_and_udp_interoperate"
    "tuic-v5|tuic|interop-tuic|interop_tuic|tuic_v5_quic_tcp_and_udp_interoperate"
    "anytls|anytls|interop-anytls|interop_anytls|anytls_tls_reuse_tcp_and_udp_interoperate"
    "dns-udp|dns|interop-dns|interop_dns|dns_over_udp_reference_server_interoperates"
    "dns-tcp|dns|interop-dns|interop_dns|dns_over_tcp_reference_server_interoperates"
    "doh|dns|interop-dns|interop_dns|doh_reference_server_interoperates"
    "dot|dns|interop-dns|interop_dns|dot_reference_server_interoperates"
    "doq|dns|interop-dns|interop_dns|doq_reference_server_interoperates"
    "doh3|dns|interop-dns|interop_dns|doh3_reference_server_interoperates"
)

selected() {
    local suite="$1"
    local family="$2"
    [[ "${protocols}" == "all" ]] ||
        [[ ",${protocols}," == *",${suite},"* ]] ||
        [[ ",${protocols}," == *",${family},"* ]]
}

prepare_masque_reference() {
    if [[ -n "${SPIKE_INTEROP_MASQUE_PROXY:-}" ]]; then
        return
    fi
    if ! command -v go >/dev/null 2>&1; then
        printf 'required command is unavailable for MASQUE soak: go\n' >&2
        exit 2
    fi
    local tool_dir="${log_root}/tools/masque-go-v0.4.0"
    mkdir -p "${tool_dir}"
    GOBIN="${tool_dir}" go install github.com/quic-go/masque-go/cmd/proxy@v0.4.0
    export SPIKE_INTEROP_MASQUE_PROXY="${tool_dir}/proxy"
}

prepare_trust_tunnel_reference() {
    if [[ -n "${SPIKE_INTEROP_TRUST_TUNNEL_ENDPOINT:-}" ]]; then
        return
    fi
    if [[ "$(uname -s)-$(uname -m)" != "Linux-x86_64" ]]; then
        printf 'set SPIKE_INTEROP_TRUST_TUNNEL_ENDPOINT outside Linux-x86_64\n' >&2
        exit 2
    fi
    local tool_dir="${log_root}/tools/trusttunnel-v1.0.33-linux-x86_64"
    local archive="${tool_dir}.tar.gz"
    mkdir -p "${tool_dir}"
    curl --fail --location --retry 3 \
        https://github.com/TrustTunnel/TrustTunnel/releases/download/v1.0.33/trusttunnel-v1.0.33-linux-x86_64.tar.gz \
        --output "${archive}"
    printf '%s  %s\n' \
        48802662bc745aed60207c6ed6465d9fed428b1e53532045689d89bcad19bdd9 \
        "${archive}" | sha256sum --check --strict
    tar --extract --gzip --file "${archive}" --directory "${tool_dir}" --strip-components=1
    export SPIKE_INTEROP_TRUST_TUNNEL_ENDPOINT="${tool_dir}/trusttunnel_endpoint"
}

cleanup_case() {
    local run_id="$1"
    local id
    local actual_run_id
    local cleanup_status=0
    local containers=()
    local networks=()

    mapfile -t containers < <(
        docker ps --all --quiet --filter "label=org.spike.interop.run=${run_id}"
    )
    for id in "${containers[@]}"; do
        [[ -n "${id}" ]] || continue
        actual_run_id="$(
            docker inspect --format '{{ index .Config.Labels "org.spike.interop.run" }}' "${id}"
        )"
        if [[ "${actual_run_id}" != "${run_id}" ]]; then
            printf 'refusing to remove container %s: run label is %q\n' \
                "${id}" "${actual_run_id}" >&2
            cleanup_status=1
            continue
        fi
        docker rm --force "${id}" >/dev/null || cleanup_status=1
    done

    mapfile -t networks < <(
        docker network ls --quiet --filter "label=org.spike.interop.run=${run_id}"
    )
    for id in "${networks[@]}"; do
        [[ -n "${id}" ]] || continue
        actual_run_id="$(
            docker network inspect --format '{{ index .Labels "org.spike.interop.run" }}' "${id}"
        )"
        if [[ "${actual_run_id}" != "${run_id}" ]]; then
            printf 'refusing to remove network %s: run label is %q\n' \
                "${id}" "${actual_run_id}" >&2
            cleanup_status=1
            continue
        fi
        docker network rm "${id}" >/dev/null || cleanup_status=1
    done

    return "${cleanup_status}"
}

started_at="$(date +%s)"
readonly started_at
readonly deadline=$((started_at + duration_seconds))
campaign_id="$(date -u +%Y%m%dT%H%M%SZ)-$$"
readonly campaign_id
round=1
selected_count=0
failure_count=0

if selected "masque" "masque"; then
    prepare_masque_reference
fi
if selected "trust-tunnel-h3" "trust-tunnel"; then
    prepare_trust_tunnel_reference
fi

while true; do
    if ((duration_seconds == 0 && round > rounds)); then
        break
    fi
    if ((duration_seconds > 0 && round > 1 && $(date +%s) >= deadline)); then
        break
    fi

    for entry in "${cases[@]}"; do
        IFS='|' read -r suite family feature test_target test_name <<<"${entry}"
        if ! selected "${suite}" "${family}"; then
            continue
        fi
        selected_count=$((selected_count + 1))

        case_dir="${log_root}/round-${round}/${suite}"
        mkdir -p "${case_dir}/services"
        export SPIKE_INTEROP_LOG_DIR="${case_dir}/services"
        export SPIKE_INTEROP_RUN_ID="soak-${campaign_id}-${round}-${suite}"

        printf '\n[%s] round=%d suite=%s\n' "$(date -u +%FT%TZ)" "${round}" "${suite}"
        case_started_at="$(date +%s)"
        set +e
        timeout --signal=TERM --kill-after=30s "${case_timeout_seconds}s" \
            "${cargo_command[@]}" test \
            --manifest-path "${manifest}" \
            --features "${feature}" \
            --test "${test_target}" \
            "${test_name}" \
            -- --ignored --exact --nocapture 2>&1 | tee "${case_dir}/test.log"
        status="${PIPESTATUS[0]}"
        set -e
        case_duration=$(($(date +%s) - case_started_at))

        if ! cleanup_case "${SPIKE_INTEROP_RUN_ID}"; then
            printf 'resource cleanup failed for %s\n' "${SPIKE_INTEROP_RUN_ID}" >&2
            if ((status == 0)); then
                status=125
            fi
        fi
        if ((status != 0)); then
            failure_count=$((failure_count + 1))
        fi
        printf '%d\t%s\t%d\t%d\n' \
            "${round}" "${suite}" "${status}" "${case_duration}" >>"${summary}"
    done

    round=$((round + 1))
done

if ((selected_count == 0)); then
    printf 'SPIKE_SOAK_PROTOCOLS selected no known suite: %s\n' "${protocols}" >&2
    exit 2
fi

printf '\nsummary: %s\n' "${summary}"
if ((failure_count != 0)); then
    printf 'soak completed with %d failed suite runs\n' "${failure_count}" >&2
    exit 1
fi
printf 'soak completed without suite failures\n'
