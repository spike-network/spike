#!/usr/bin/env bash
set -Eeuo pipefail

readonly script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly resource_stats_program="${script_dir}/interop-soak-resource-stats.awk"
readonly schema_version="6"
readonly manifest="${SPIKE_SOAK_MANIFEST:-Cargo.toml}"
readonly rounds="${SPIKE_SOAK_ROUNDS:-1}"
readonly duration_seconds="${SPIKE_SOAK_DURATION_SECONDS:-0}"
readonly case_timeout_seconds="${SPIKE_SOAK_CASE_TIMEOUT_SECONDS:-1800}"
readonly case_duration_seconds="${SPIKE_SOAK_CASE_DURATION_SECONDS:-300}"
readonly runner_concurrency="${SPIKE_SOAK_RUNNER_CONCURRENCY:-1}"
readonly workload_concurrency="${SPIKE_SOAK_WORKLOAD_CONCURRENCY:-32}"
readonly workload_iterations="${SPIKE_SOAK_WORKLOAD_ITERATIONS:-100}"
readonly long_connection_seconds="${SPIKE_SOAK_LONG_CONNECTION_SECONDS:-${case_duration_seconds}}"
readonly restart_interval_seconds="${SPIKE_SOAK_RESTART_INTERVAL_SECONDS:-60}"
readonly restart_every="${SPIKE_SOAK_RESTART_EVERY:-10}"
readonly sample_interval_seconds="${SPIKE_SOAK_SAMPLE_INTERVAL_SECONDS:-2}"
readonly settle_seconds="${SPIKE_SOAK_SETTLE_SECONDS:-10}"
readonly netem_delay_ms="${SPIKE_SOAK_NETEM_DELAY_MS:-0}"
readonly netem_loss_percent="${SPIKE_SOAK_NETEM_LOSS_PERCENT:-0}"
readonly idle_seconds="${SPIKE_SOAK_IDLE_SECONDS:-30}"
readonly hop_cycles="${SPIKE_SOAK_HOP_CYCLES:-30}"
readonly tcp_idle_timeout_seconds="${SPIKE_SOAK_TCP_IDLE_TIMEOUT_SECONDS:-$((idle_seconds + 60))}"
readonly stability_gate="${SPIKE_SOAK_STABILITY_GATE:-0}"
if [[ -n "${SPIKE_SOAK_WARMUP_SECONDS:-}" ]]; then
    warmup_seconds="${SPIKE_SOAK_WARMUP_SECONDS}"
elif [[ "${stability_gate}" == "1" ]]; then
    warmup_seconds="300"
else
    warmup_seconds="0"
fi
readonly warmup_seconds
readonly max_final_fd_growth="${SPIKE_SOAK_MAX_FINAL_FD_GROWTH:-16}"
readonly max_final_rss_growth_kib="${SPIKE_SOAK_MAX_FINAL_RSS_GROWTH_KIB:-65536}"
readonly max_final_task_growth="${SPIKE_SOAK_MAX_FINAL_TASK_GROWTH:-8}"
log_root="${SPIKE_SOAK_LOG_DIR:-target/interop-soak}"
# Cargo runs test binaries from their package directory, so the marker and
# service-log paths handed to them must not be relative.
[[ "${log_root}" == /* ]] || log_root="${PWD}/${log_root}"
readonly log_root
readonly toolchain="${SPIKE_SOAK_TOOLCHAIN:-}"
readonly prebuilt_dir="${SPIKE_SOAK_PREBUILT_DIR:-}"
if [[ -n "${prebuilt_dir}" ]]; then
    readonly execution_mode="prebuilt"
else
    readonly execution_mode="cargo"
fi
readonly command="${1:-run}"
protocols="${SPIKE_SOAK_PROTOCOLS:-all}"
protocols="${protocols//[[:space:]]/}"
readonly protocols

readonly campaign_header=$'schema_version\tcampaign_id\tstarted_at_utc\trounds\tduration_seconds\trunner_concurrency\tworkload_concurrency\tworkload_iterations\tcase_duration_seconds\tlong_connection_seconds\trestart_interval_seconds\trestart_every\tsample_interval_seconds\tsettle_seconds\twarmup_seconds\tcargo_profile\texecution_mode\tnetem_delay_ms\tnetem_loss_percent\tprotocols\tstability_gate\tmax_final_fd_growth\tmax_final_rss_growth_kib\tmax_final_task_growth'
readonly result_header=$'schema_version\tcampaign_id\tround\tsuite\tfamily\tworkloads\tstatus\texit_code\tstarted_at_utc\tfinished_at_utc\tduration_seconds\tsample_count\tbaseline_sample_count\tfinal_sample_count\tprocess_count\tinitial_fd_count\tfinal_fd_count\tpeak_fd_count\tinitial_rss_kib\tfinal_rss_kib\tpeak_rss_kib\tmax_process_rss_growth_kib\tinitial_os_task_count\tfinal_os_task_count\tpeak_os_task_count\tlog_path'
readonly sample_header=$'schema_version\tcampaign_id\tround\tsuite\tobserved_at_utc\tpid\tfd_count\trss_kib\tos_task_count\tphase'
readonly case_header=$'suite\tfamily\tfeature\ttest_target\texact_test\tworkloads'

# suite|family|feature|test target|exact test name|workloads
# Protocol-specific endurance tests replace these reference cases one at a time.
readonly cases=(
    "system-resolver|system-resolver|interop-standard-proxy|interop_standard_proxy|system_resolver_fallback_endurance|system,nss,concurrency,long-connection,session-churn"
    "direct-udp|direct|interop-standard-proxy|interop_standard_proxy|direct_udp_endurance|udp,concurrency,session-churn,domain-target"
    "explicit-inbound|explicit-inbound|interop-standard-proxy|interop_standard_proxy|explicit_proxy_inbound_endurance|http,socks5,mixed,tcp,udp,auth,long-connection,session-churn"
    "dns-hijack|dns-hijack|interop-dns|interop_dns|dns_hijack_listener_endurance|udp,tcp,ipv4,ipv6,fake-ip,persistence,concurrency,long-connection"
    "standard-proxy|standard-proxy|interop-standard-proxy|interop_standard_proxy|standard_proxy_chain_endurance|tcp,udp,concurrency,long-connection,restart,three-hop-chain"
    "shadowsocks|shadowsocks|interop-shadowsocks|interop_shadowsocks|shadowsocks_chain_endurance|tcp,udp,concurrency,long-connection,restart,three-hop-chain"
    "shadow-tls|shadow-tls|interop-shadow-tls|interop_shadow_tls|shadow_tls_chain_endurance|tcp,concurrency,long-connection,restart,chained"
    "ssh|ssh|interop-ssh|interop_ssh|ssh_channel_endurance|tcp,multi-channel,long-connection,idle,restart,chained"
    "wireguard|wireguard|interop-wireguard|interop_wireguard|wireguard_l3_endurance|tcp,udp,dns,multi-peer,fragmentation,endpoint-refresh,chained"
    "tailscale|tailscale|interop-tailscale|interop_tailscale|tailscale_userspace_endurance|tcp,udp,magic-dns,daemon-restart,identity,derp-only,exit-node,idle,cleanup"
    "external|external|interop-external|interop_external|external_supervisor_endurance|tcp,udp,concurrency,restart,process-group,fd,log,cleanup"
    "external-port-conflict|external|interop-external|interop_external|external_port_conflict_fails_without_leaks|port-conflict,cleanup"
    "snell-v1-v5|snell|interop-snell|interop_snell|snell_v1_v5_endurance|tcp,udp,reuse,restart"
    "snell-v6|snell|interop-snell|interop_snell_v6|snell_v6_endurance|tcp,udp,reuse,restart"
    "h2-connect|h2-connect|interop-h2-connect|interop_h2_connect|h2_connect_mux_endurance|tcp,mux,restart,backpressure"
    "h2-connect-udp|h2-connect|interop-h2-connect|interop_h2_connect_udp|h2_connect_udp_endurance|udp,mux,restart,capsules"
    "trust-tunnel-h2|trust-tunnel|interop-trust-tunnel|interop_trust_tunnel|trust_tunnel_h2_endurance|tcp,long-connection,auth,restart,chained"
    "trust-tunnel-h3|trust-tunnel|interop-trust-tunnel|interop_trust_tunnel|trust_tunnel_h3_endurance|tcp,long-connection,auth,restart,chained,netem"
    "masque-h3|masque|interop-masque|interop_masque|masque_h3_endurance|tcp,udp,hopping,restart"
    "masque-chained|masque|interop-masque|interop_masque|masque_chained_datagram_endurance|tcp,udp,chained,restart,netem"
    "trojan|trojan|interop-trojan|interop_trojan|trojan_tcp_udp_endurance|tcp,udp,websocket,chained,long-connection,restart"
    "vmess|vmess|interop-vmess|interop_vmess|vmess_tcp_udp_endurance|tcp,udp,aead,legacy,tls,websocket,restart"
    "hysteria2|hysteria2|interop-hysteria2|interop_hysteria2|hysteria2_quic_endurance|tcp,udp,restart,netem"
    "tuic-v4|tuic|interop-tuic|interop_tuic|tuic_v4_endurance|tcp,udp,restart,netem"
    "tuic-v5|tuic|interop-tuic|interop_tuic|tuic_v5_endurance|tcp,udp,restart,netem"
    "anytls|anytls|interop-anytls|interop_anytls|anytls_mux_uot_endurance|tcp,udp,mux,slow-consumer,restart"
    "mtproto|mtproto|interop-mtproto|interop_mtproto|mtproto_inbound_endurance|abridged,intermediate,randomized-intermediate,ipv4,ipv6,auth,concurrency,long-connection,reconnect"
    "dns-udp|dns|interop-dns|interop_dns|dns_over_udp_reference_server_endurance|udp,concurrency,restart,netem"
    "dns-tcp|dns|interop-dns|interop_dns|dns_over_tcp_reference_server_endurance|tcp,long-connection,concurrency,restart"
    "doh|dns|interop-dns|interop_dns|doh_reference_server_endurance|tcp,mux,concurrency,restart"
    "dot|dns|interop-dns|interop_dns|dot_reference_server_endurance|tcp,long-connection,concurrency,restart"
    "doq|dns|interop-dns|interop_dns|doq_reference_server_endurance|udp,mux,concurrency,restart,netem"
    "doh3|dns|interop-dns|interop_dns|doh3_reference_server_endurance|udp,mux,concurrency,restart,netem"
)

case_requires_resource_samples() {
    case "$1" in
    external-port-conflict)
        # This negative case completes before a baseline window by design and
        # verifies its own process and runtime-artifact cleanup.
        return 1
        ;;
    *) return 0 ;;
    esac
}

usage() {
    printf '%s\n' \
        "usage: scripts/interop-soak.sh [run|validate|list]" \
        "" \
        "  run       run the selected opt-in endurance campaign (default)" \
        "  validate  validate configuration and local prerequisites" \
        "  list      print the stable case registry without requiring Docker"
}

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

require_percentage() {
    local name="$1"
    local value="$2"
    if [[ ! "${value}" =~ ^([0-9]+)([.][0-9]+)?$ ]] ||
        ! awk -v value="${value}" 'BEGIN { exit !(value >= 0 && value <= 100) }'; then
        printf '%s must be a number from 0 through 100, got %q\n' "${name}" "${value}" >&2
        exit 2
    fi
}

require_binary_flag() {
    local name="$1"
    local value="$2"
    if [[ "${value}" != "0" && "${value}" != "1" ]]; then
        printf '%s must be 0 or 1, got %q\n' "${name}" "${value}" >&2
        exit 2
    fi
}

selected() {
    local suite="$1"
    local family="$2"
    [[ "${protocols}" == "all" ]] ||
        [[ ",${protocols}," == *",${suite},"* ]] ||
        [[ ",${protocols}," == *",${family},"* ]]
}

print_cases() {
    local entry
    local suite
    local family
    local feature
    local test_target
    local test_name
    local workloads

    printf '%s\n' "${case_header}"
    for entry in "${cases[@]}"; do
        IFS='|' read -r suite family feature test_target test_name workloads <<<"${entry}"
        if selected "${suite}" "${family}"; then
            printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
                "${suite}" "${family}" "${feature}" "${test_target}" "${test_name}" "${workloads}"
        fi
    done
}

validate_configuration() {
    local selected_count=0
    local entry
    local suite
    local family
    local test_target
    local _feature
    local _test_name
    local _workloads

    if [[ ! -r "${resource_stats_program}" ]]; then
        printf 'missing soak resource statistics program: %s\n' \
            "${resource_stats_program}" >&2
        exit 2
    fi
    require_positive_integer SPIKE_SOAK_ROUNDS "${rounds}"
    require_non_negative_integer SPIKE_SOAK_DURATION_SECONDS "${duration_seconds}"
    require_positive_integer SPIKE_SOAK_CASE_TIMEOUT_SECONDS "${case_timeout_seconds}"
    require_positive_integer SPIKE_SOAK_CASE_DURATION_SECONDS "${case_duration_seconds}"
    require_positive_integer SPIKE_SOAK_RUNNER_CONCURRENCY "${runner_concurrency}"
    require_positive_integer SPIKE_SOAK_WORKLOAD_CONCURRENCY "${workload_concurrency}"
    require_positive_integer SPIKE_SOAK_WORKLOAD_ITERATIONS "${workload_iterations}"
    require_positive_integer SPIKE_SOAK_LONG_CONNECTION_SECONDS "${long_connection_seconds}"
    require_positive_integer SPIKE_SOAK_RESTART_INTERVAL_SECONDS "${restart_interval_seconds}"
    require_positive_integer SPIKE_SOAK_RESTART_EVERY "${restart_every}"
    require_positive_integer SPIKE_SOAK_SAMPLE_INTERVAL_SECONDS "${sample_interval_seconds}"
    require_positive_integer SPIKE_SOAK_SETTLE_SECONDS "${settle_seconds}"
    require_non_negative_integer SPIKE_SOAK_WARMUP_SECONDS "${warmup_seconds}"
    require_non_negative_integer SPIKE_SOAK_NETEM_DELAY_MS "${netem_delay_ms}"
    require_percentage SPIKE_SOAK_NETEM_LOSS_PERCENT "${netem_loss_percent}"
    require_positive_integer SPIKE_SOAK_IDLE_SECONDS "${idle_seconds}"
    require_positive_integer SPIKE_SOAK_HOP_CYCLES "${hop_cycles}"
    require_positive_integer SPIKE_SOAK_TCP_IDLE_TIMEOUT_SECONDS "${tcp_idle_timeout_seconds}"
    require_binary_flag SPIKE_SOAK_STABILITY_GATE "${stability_gate}"
    require_non_negative_integer SPIKE_SOAK_MAX_FINAL_FD_GROWTH "${max_final_fd_growth}"
    require_non_negative_integer SPIKE_SOAK_MAX_FINAL_RSS_GROWTH_KIB "${max_final_rss_growth_kib}"
    require_non_negative_integer SPIKE_SOAK_MAX_FINAL_TASK_GROWTH "${max_final_task_growth}"
    if [[ -n "${prebuilt_dir}" ]]; then
        if [[ "${prebuilt_dir}" != /* ]]; then
            printf '%s\n' 'SPIKE_SOAK_PREBUILT_DIR must be an absolute path' >&2
            exit 2
        fi
        if [[ ! -x "${prebuilt_dir}/spike" ]]; then
            printf 'prebuilt Spike binary is missing or not executable: %s/spike\n' \
                "${prebuilt_dir}" >&2
            exit 2
        fi
        if [[ ! -f "${prebuilt_dir}/testdata/interop/images.json" ]]; then
            printf 'prebuilt interop fixture inventory is missing: %s/testdata/interop/images.json\n' \
                "${prebuilt_dir}" >&2
            exit 2
        fi
    fi
    if ((case_timeout_seconds <= case_duration_seconds)); then
        printf '%s\n' \
            'SPIKE_SOAK_CASE_TIMEOUT_SECONDS must exceed SPIKE_SOAK_CASE_DURATION_SECONDS' >&2
        exit 2
    fi

    if ((runner_concurrency > 1)) && {
        [[ -n "${SPIKE_INTEROP_HOST_TCP_PORT:-}" ]] ||
            [[ -n "${SPIKE_INTEROP_HOST_UDP_PORT:-}" ]] ||
            [[ -n "${SPIKE_INTEROP_HOST_UDP_FORWARD_PORT:-}" ]]
    }; then
        printf '%s\n' \
            'fixed SPIKE_INTEROP_HOST_* ports cannot be used with concurrent suite runners' >&2
        exit 2
    fi
    if ((stability_gate == 1)); then
        if ((duration_seconds < 3600)); then
            printf '%s\n' \
                'SPIKE_SOAK_STABILITY_GATE requires SPIKE_SOAK_DURATION_SECONDS >= 3600' >&2
            exit 2
        fi
        if ((case_timeout_seconds <= duration_seconds + warmup_seconds + settle_seconds * 2)); then
            printf '%s\n' \
                'SPIKE_SOAK_STABILITY_GATE requires SPIKE_SOAK_CASE_TIMEOUT_SECONDS to exceed duration + warm-up + both settle windows' >&2
            exit 2
        fi
        if ((warmup_seconds < settle_seconds)); then
            printf '%s\n' \
                'SPIKE_SOAK_STABILITY_GATE requires warm-up to be at least as long as the settle window' >&2
            exit 2
        fi
        if ((settle_seconds < sample_interval_seconds * 2)); then
            printf '%s\n' \
                'SPIKE_SOAK_STABILITY_GATE requires a settle window of at least two sample intervals' >&2
            exit 2
        fi
    fi

    for entry in "${cases[@]}"; do
        IFS='|' read -r suite family _feature test_target _test_name _workloads <<<"${entry}"
        if selected "${suite}" "${family}"; then
            selected_count=$((selected_count + 1))
            if [[ -n "${prebuilt_dir}" && ! -x "${prebuilt_dir}/${test_target}" ]]; then
                printf 'prebuilt test binary is missing or not executable: %s/%s\n' \
                    "${prebuilt_dir}" "${test_target}" >&2
                exit 2
            fi
        fi
    done
    if ((selected_count == 0)); then
        printf 'SPIKE_SOAK_PROTOCOLS selected no known suite: %s\n' "${protocols}" >&2
        exit 2
    fi
}

require_commands() {
    local command_name
    for command_name in docker timeout ps awk date find wc tr sleep tail; do
        if ! command -v "${command_name}" >/dev/null 2>&1; then
            printf 'required command is unavailable: %s\n' "${command_name}" >&2
            exit 2
        fi
    done

    if [[ -z "${prebuilt_dir}" ]] && ! command -v cargo >/dev/null 2>&1; then
        printf '%s\n' 'required command is unavailable: cargo' >&2
        exit 2
    fi

    if [[ -z "${prebuilt_dir}" && ! -f "${manifest}" ]]; then
        printf 'manifest does not exist: %s\n' "${manifest}" >&2
        exit 2
    fi

    if [[ "${command}" == "run" && ! -r /proc/self/status && "$(uname -s)" != "Darwin" ]]; then
        printf '%s\n' 'the soak runner requires Linux /proc or macOS process metrics' >&2
        exit 2
    fi

    if ((netem_delay_ms > 0)) || [[ "${netem_loss_percent}" != "0" ]]; then
        if [[ "$(uname -s)" != "Linux" ]] || ((EUID != 0)); then
            printf '%s\n' 'network impairment requires a Linux root runner' >&2
            exit 2
        fi
        for command_name in tc ip; do
            if ! command -v "${command_name}" >/dev/null 2>&1; then
                printf 'required command for network impairment is unavailable: %s\n' \
                    "${command_name}" >&2
                exit 2
            fi
        done
    fi

    docker version --format '{{.Server.Version}}' >/dev/null
}

prepare_masque_reference() {
    if [[ -n "${SPIKE_INTEROP_MASQUE_PROXY:-}" ]]; then
        return
    fi
    if ! command -v go >/dev/null 2>&1; then
        printf 'required command is unavailable for MASQUE soak: go\n' >&2
        exit 2
    fi
    local tool_dir="${campaign_dir}/tools/masque-go-v0.4.0"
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
    local tool_dir="${campaign_dir}/tools/trusttunnel-v1.0.33-linux-x86_64"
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

prepare_tailscale_reference() {
    if [[ -n "${SPIKE_INTEROP_TAILSCALE_DERPER:-}" ]]; then
        return
    fi
    if [[ -n "${prebuilt_dir}" && -x "${prebuilt_dir}/testdata/interop/bin/derper" ]]; then
        export SPIKE_INTEROP_TAILSCALE_DERPER="${prebuilt_dir}/testdata/interop/bin/derper"
        return
    fi
    if ! command -v go >/dev/null 2>&1; then
        printf 'required command is unavailable for Tailscale soak: go\n' >&2
        exit 2
    fi
    local tool_dir="${campaign_dir}/tools/tailscale-v1.102.2"
    local build_info
    mkdir -p "${tool_dir}"
    GOBIN="${tool_dir}" CGO_ENABLED=0 go install tailscale.com/cmd/derper@v1.102.2
    build_info="$(go version -m "${tool_dir}/derper")"
    if [[ "${build_info}" != *$'path\ttailscale.com/cmd/derper'* ]] ||
        [[ "${build_info}" != *$'mod\ttailscale.com\tv1.102.2\th1:K0TJMOFv0F9aJDSjM/C2uVtrwnLn+ek22c42x61FXeA='* ]]; then
        printf 'unexpected Tailscale DERP build provenance:\n%s\n' "${build_info}" >&2
        exit 2
    fi
    export SPIKE_INTEROP_TAILSCALE_DERPER="${tool_dir}/derper"
}

cleanup_case() {
    local run_id="$1"
    local id
    local actual_run_id
    local cleanup_status=0

    while IFS= read -r id; do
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
    done < <(docker ps --all --quiet --filter "label=org.spike.interop.run=${run_id}")

    while IFS= read -r id; do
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
    done < <(docker network ls --quiet --filter "label=org.spike.interop.run=${run_id}")

    return "${cleanup_status}"
}

descendant_spike_pids() {
    local root_pid="$1"
    ps -eo pid=,ppid=,comm= | awk -v root="${root_pid}" '
        {
            pid[NR] = $1
            parent[NR] = $2
            # macOS reports the executable path rather than its name.
            command[NR] = $3
            sub(/.*\//, "", command[NR])
        }
        END {
            descendant[root] = 1
            for (pass = 0; pass <= NR; pass++) {
                for (row = 1; row <= NR; row++) {
                    if (descendant[parent[row]]) {
                        descendant[pid[row]] = 1
                    }
                }
            }
            for (row = 1; row <= NR; row++) {
                if (descendant[pid[row]] && command[row] == "spike") {
                    print pid[row]
                }
            }
        }
    '
}

descendant_process_pids() {
    local root_pid="$1"
    ps -eo pid=,ppid= | awk -v root="${root_pid}" '
        {
            pid[NR] = $1
            parent[NR] = $2
        }
        END {
            descendant[root] = 1
            for (pass = 0; pass <= NR; pass++) {
                for (row = 1; row <= NR; row++) {
                    if (descendant[parent[row]]) {
                        descendant[pid[row]] = 1
                    }
                }
            }
            for (row = 1; row <= NR; row++) {
                if (descendant[pid[row]]) {
                    print pid[row]
                }
            }
        }
    '
}

terminate_job_tree() {
    local root_pid="$1"
    local pid
    local alive
    local process_ids=()

    while IFS= read -r pid; do
        [[ -n "${pid}" ]] && process_ids+=("${pid}")
    done < <(descendant_process_pids "${root_pid}")
    for pid in "${process_ids[@]}"; do
        kill -TERM "${pid}" >/dev/null 2>&1 || true
    done
    for _ in {1..50}; do
        alive=0
        for pid in "${process_ids[@]}"; do
            if kill -0 "${pid}" >/dev/null 2>&1; then
                alive=1
                break
            fi
        done
        ((alive == 0)) && return
        sleep 0.1
    done
    for pid in "${process_ids[@]}"; do
        kill -KILL "${pid}" >/dev/null 2>&1 || true
    done
}

sample_processes() {
    local root_pid="$1"
    local output="$2"
    local stop_file="$3"
    local round="$4"
    local suite="$5"
    local baseline_marker="$6"
    local final_marker="$7"
    local pid
    local observed_at
    local fd_count
    local rss_kib
    local task_count
    local phase

    printf '%s\n' "${sample_header}" >"${output}"
    while [[ ! -e "${stop_file}" ]]; do
        observed_at="$(date -u +%FT%TZ)"
        phase="workload"
        if [[ -e "${baseline_marker}" ]]; then
            phase="baseline"
        fi
        if [[ -e "${final_marker}" ]]; then
            phase="final"
        fi
        while IFS= read -r pid; do
            if [[ -d /proc/self ]]; then
                [[ -d "/proc/${pid}" ]] || continue
                fd_count="$(find "/proc/${pid}/fd" -mindepth 1 -maxdepth 1 -print 2>/dev/null | wc -l | tr -d ' ')"
                rss_kib="$(awk '/^VmRSS:/ { print $2; found = 1 } END { if (!found) print 0 }' "/proc/${pid}/status" 2>/dev/null || printf '0\n')"
                task_count="$(find "/proc/${pid}/task" -mindepth 1 -maxdepth 1 -print 2>/dev/null | wc -l | tr -d ' ')"
            else
                rss_kib="$(ps -o rss= -p "${pid}" 2>/dev/null | tr -d ' ')"
                [[ -n "${rss_kib}" ]] || continue
                fd_count="$(lsof -nP -p "${pid}" -Ff 2>/dev/null | grep -cE '^f[0-9]+$' || true)"
                task_count="$(ps -M -p "${pid}" 2>/dev/null | awk 'NR > 1' | wc -l | tr -d ' ')"
            fi
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
                "${schema_version}" "${campaign_id}" "${round}" "${suite}" \
                "${observed_at}" "${pid}" "${fd_count}" "${rss_kib}" "${task_count}" \
                "${phase}" >>"${output}"
        done < <(descendant_spike_pids "${root_pid}")
        sleep "${sample_interval_seconds}"
    done
}

netem_controller() {
    local run_id="$1"
    local applied_file="$2"
    local error_file="$3"
    local stop_file="$4"
    local network_id
    local network_metadata
    local actual_run_id
    local driver
    local bridge_id
    local interface

    : >"${applied_file}"
    : >"${error_file}"
    while [[ ! -e "${stop_file}" ]]; do
        while IFS= read -r network_id; do
            [[ -n "${network_id}" ]] || continue
            if ! network_metadata="$(
                docker network inspect --format \
                    '{{ index .Labels "org.spike.interop.run" }}|{{.Driver}}|{{.Id}}' \
                    "${network_id}" 2>/dev/null
            )"; then
                continue
            fi
            IFS='|' read -r actual_run_id driver bridge_id <<<"${network_metadata}"
            if [[ "${actual_run_id}" != "${run_id}" ]]; then
                printf 'network %s changed ownership to %q\n' "${network_id}" "${actual_run_id}" >>"${error_file}"
                continue
            fi
            [[ "${driver}" == "bridge" ]] || continue
            interface="br-${bridge_id:0:12}"
            if grep -Fqx "${interface}" "${applied_file}"; then
                continue
            fi
            if ! ip link show dev "${interface}" >/dev/null 2>&1; then
                continue
            fi
            if tc qdisc replace dev "${interface}" root netem \
                delay "${netem_delay_ms}ms" loss "${netem_loss_percent}%"; then
                printf '%s\n' "${interface}" >>"${applied_file}"
            else
                printf 'failed to apply netem to %s\n' "${interface}" >>"${error_file}"
            fi
        done < <(docker network ls --quiet --filter "label=org.spike.interop.run=${run_id}")
        sleep 1
    done
}

cleanup_netem() {
    local applied_file="$1"
    local interface
    [[ -f "${applied_file}" ]] || return 0
    while IFS= read -r interface; do
        [[ -n "${interface}" ]] || continue
        if ip link show dev "${interface}" >/dev/null 2>&1; then
            tc qdisc del dev "${interface}" root >/dev/null 2>&1 || true
        fi
    done <"${applied_file}"
}

run_case() (
    local round="$1"
    local suite="$2"
    local family="$3"
    local feature="$4"
    local test_target="$5"
    local test_name="$6"
    local workloads="$7"
    local case_dir
    case_dir="${campaign_dir}/round-$(printf '%04d' "${round}")/${suite}"
    local run_id="soak-${campaign_id,,}-${round}-${suite}"
    local stop_file="${case_dir}/stop"
    local samples="${case_dir}/samples.tsv"
    local applied_netem="${case_dir}/netem-interfaces.txt"
    local netem_errors="${case_dir}/netem-errors.log"
    local resource_gate_log="${case_dir}/resource-gate.log"
    local baseline_marker="${case_dir}/baseline-window"
    local final_marker="${case_dir}/final-window"
    local test_pid=""
    local sampler_pid=""
    local netem_pid=""
    local netem_enabled=0
    local status
    local cleanup_status=0
    local case_started_at
    local case_finished_at
    local case_started_epoch
    local case_duration
    local result_status
    local sample_stats
    local sample_count
    local baseline_sample_count
    local final_sample_count
    local process_count
    local pid_mismatch
    local initial_fd
    local final_fd
    local peak_fd
    local initial_rss
    local final_rss
    local peak_rss
    local max_process_rss_growth
    local initial_tasks
    local final_tasks
    local peak_tasks
    local test_command=()

    if [[ ",${workloads}," == *",netem,"* ]]; then
        if ((netem_delay_ms > 0)) || [[ "${netem_loss_percent}" != "0" ]]; then
            netem_enabled=1
        fi
    fi
    mkdir -p "${case_dir}/services"
    rm -f "${stop_file}" "${baseline_marker}" "${final_marker}"
    printf '%s\n' "${run_id}" >>"${active_run_ids}"

    case_cleanup() {
        touch "${stop_file}"
        if [[ -n "${test_pid}" ]] && kill -0 "${test_pid}" >/dev/null 2>&1; then
            kill "${test_pid}" >/dev/null 2>&1 || true
            wait "${test_pid}" >/dev/null 2>&1 || true
        fi
        if [[ -n "${sampler_pid}" ]] && kill -0 "${sampler_pid}" >/dev/null 2>&1; then
            wait "${sampler_pid}" >/dev/null 2>&1 || true
        fi
        if [[ -n "${netem_pid}" ]] && kill -0 "${netem_pid}" >/dev/null 2>&1; then
            wait "${netem_pid}" >/dev/null 2>&1 || true
        fi
        cleanup_netem "${applied_netem}"
        if ! cleanup_case "${run_id}"; then
            cleanup_status=1
        fi
    }
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap case_cleanup EXIT

    export SPIKE_INTEROP_LOG_DIR="${case_dir}/services"
    export SPIKE_INTEROP_RUN_ID="${run_id}"
    export SPIKE_INTEROP_SOAK_DURATION_SECONDS="${effective_case_duration_seconds}"
    export SPIKE_INTEROP_SOAK_CONCURRENCY="${workload_concurrency}"
    export SPIKE_INTEROP_SOAK_ITERATIONS="${workload_iterations}"
    export SPIKE_INTEROP_SOAK_LONG_CONNECTION_SECONDS="${long_connection_seconds}"
    export SPIKE_INTEROP_SOAK_RESTART_INTERVAL_SECONDS="${restart_interval_seconds}"
    export SPIKE_INTEROP_SOAK_RESTART_EVERY="${restart_every}"
    export SPIKE_INTEROP_IDLE_SECONDS="${idle_seconds}"
    export SPIKE_INTEROP_SOAK_SETTLE_SECONDS="${settle_seconds}"
    if ((warmup_seconds > 0)); then
        export SPIKE_INTEROP_SOAK_WARMUP_SECONDS="${warmup_seconds}"
    else
        unset SPIKE_INTEROP_SOAK_WARMUP_SECONDS
    fi
    export SPIKE_INTEROP_SOAK_BASELINE_MARKER="${baseline_marker}"
    export SPIKE_INTEROP_SOAK_FINAL_MARKER="${final_marker}"
    if [[ -n "${prebuilt_dir}" ]]; then
        export SPIKE_INTEROP_SPIKE_BINARY="${prebuilt_dir}/spike"
        export SPIKE_INTEROP_MANIFEST_DIR="${prebuilt_dir}"
        if [[ -d "${prebuilt_dir}/testdata/interop/telethon-reference/telethon" ]]; then
            export SPIKE_INTEROP_TELETHON_ROOT="${prebuilt_dir}/testdata/interop/telethon-reference"
        else
            unset SPIKE_INTEROP_TELETHON_ROOT
        fi
        if [[ -x "${prebuilt_dir}/testdata/interop/bin/h2-connect-udp-reference" ]]; then
            export SPIKE_INTEROP_H2_CONNECT_UDP_REFERENCE="${prebuilt_dir}/testdata/interop/bin/h2-connect-udp-reference"
        else
            unset SPIKE_INTEROP_H2_CONNECT_UDP_REFERENCE
        fi
    fi

    printf '\n[%s] round=%d suite=%s workloads=%s\n' \
        "$(date -u +%FT%TZ)" "${round}" "${suite}" "${workloads}"
    case_started_at="$(date -u +%FT%TZ)"
    case_started_epoch="$(date +%s)"

    if [[ -n "${prebuilt_dir}" ]]; then
        test_command=(
            "${prebuilt_dir}/${test_target}"
            "${test_name}"
            --ignored
            --exact
            --nocapture
        )
    else
        test_command=(
            "${cargo_command[@]}"
            test
            "${cargo_profile_args[@]}"
            --manifest-path "${manifest}"
            --features "${feature}"
            --test "${test_target}"
            "${test_name}"
            --
            --ignored
            --exact
            --nocapture
        )
    fi
    timeout --signal=TERM --kill-after=30s "${case_timeout_seconds}s" \
        "${test_command[@]}" >"${case_dir}/test.log" 2>&1 &
    test_pid=$!
    sample_processes "${test_pid}" "${samples}" "${stop_file}" "${round}" "${suite}" \
        "${baseline_marker}" "${final_marker}" &
    sampler_pid=$!
    if ((netem_enabled == 1)); then
        netem_controller "${run_id}" "${applied_netem}" "${netem_errors}" "${stop_file}" &
        netem_pid=$!
    fi

    set +e
    wait "${test_pid}"
    status=$?
    set -e
    test_pid=""
    case_cleanup
    trap - EXIT
    sampler_pid=""
    netem_pid=""
    if ((netem_enabled == 1)); then
        if [[ -s "${netem_errors}" ]] || [[ ! -s "${applied_netem}" ]]; then
            status=125
        fi
    fi
    if ((cleanup_status != 0)); then
        status=125
    fi

    case_finished_at="$(date -u +%FT%TZ)"
    case_duration=$(($(date +%s) - case_started_epoch))
    if ((status == 0)); then
        result_status="passed"
    elif ((status == 124 || status == 137)); then
        result_status="timed_out"
    elif ((status == 125 || cleanup_status != 0)); then
        result_status="infrastructure_error"
    else
        result_status="failed"
    fi
    sample_stats="$(awk -f "${resource_stats_program}" "${samples}")"
    read -r sample_count baseline_sample_count final_sample_count process_count pid_mismatch \
        initial_fd final_fd peak_fd initial_rss final_rss peak_rss max_process_rss_growth \
        initial_tasks final_tasks peak_tasks <<<"${sample_stats}"
    if ((stability_gate == 1 && status == 0)) && case_requires_resource_samples "${suite}"; then
        : >"${resource_gate_log}"
        if ((baseline_sample_count < 2 || final_sample_count < 2 || process_count == 0 || pid_mismatch != 0)); then
            printf 'resource gate requires matching process sets and at least 2 baseline/final samples (baseline=%d final=%d processes=%d pid_mismatch=%d)\n' \
                "${baseline_sample_count}" "${final_sample_count}" "${process_count}" \
                "${pid_mismatch}" >>"${resource_gate_log}"
            cat "${resource_gate_log}" >>"${case_dir}/test.log"
            status=125
            result_status="infrastructure_error"
        else
            if ((final_fd > initial_fd + max_final_fd_growth)); then
                printf 'final FD growth %d exceeds limit %d (%d -> %d)\n' \
                    "$((final_fd - initial_fd))" "${max_final_fd_growth}" \
                    "${initial_fd}" "${final_fd}" >>"${resource_gate_log}"
            fi
            if ((max_process_rss_growth > max_final_rss_growth_kib)); then
                printf 'maximum per-process RSS growth %d KiB exceeds limit %d KiB\n' \
                    "${max_process_rss_growth}" "${max_final_rss_growth_kib}" \
                    >>"${resource_gate_log}"
            fi
            if ((final_tasks > initial_tasks + max_final_task_growth)); then
                printf 'final OS task growth %d exceeds limit %d (%d -> %d)\n' \
                    "$((final_tasks - initial_tasks))" "${max_final_task_growth}" \
                    "${initial_tasks}" "${final_tasks}" >>"${resource_gate_log}"
            fi
            if [[ -s "${resource_gate_log}" ]]; then
                cat "${resource_gate_log}" >>"${case_dir}/test.log"
                status=126
                result_status="resource_regression"
            fi
        fi
    fi
    printf '%s\n' "${result_header}" >"${case_dir}/result.tsv"
    {
        printf '%s\t' \
            "${schema_version}" "${campaign_id}" "${round}" "${suite}" "${family}" \
            "${workloads}" "${result_status}" "${status}" "${case_started_at}" \
            "${case_finished_at}" "${case_duration}" "${sample_count}" \
            "${baseline_sample_count}" "${final_sample_count}" "${process_count}" \
            "${initial_fd}" "${final_fd}" "${peak_fd}" "${initial_rss}" "${final_rss}" \
            "${peak_rss}" "${max_process_rss_growth}" "${initial_tasks}" "${final_tasks}" \
            "${peak_tasks}"
        printf '%s\n' "${case_dir}/test.log"
    } >>"${case_dir}/result.tsv"
)

reap_one_job() {
    local pid="${running_jobs[0]}"
    if ! wait "${pid}"; then
        runner_failure_count=$((runner_failure_count + 1))
    fi
    running_jobs=("${running_jobs[@]:1}")
}

wait_for_all_jobs() {
    local pid
    for pid in "${running_jobs[@]}"; do
        if ! wait "${pid}"; then
            runner_failure_count=$((runner_failure_count + 1))
        fi
    done
    running_jobs=()
}

round_has_failures() {
    local target_round="$1"
    local result_file
    for result_file in "${campaign_dir}/round-$(printf '%04d' "${target_round}")"/*/result.tsv; do
        [[ -f "${result_file}" ]] || continue
        if awk -F '\t' '
            NR > 1 && $7 != "passed" { failed = 1 }
            END { exit(failed ? 0 : 1) }
        ' "${result_file}"; then
            return 0
        fi
    done
    return 1
}

cleanup_campaign() {
    local pid
    local run_id
    local seen=""
    for pid in "${running_jobs[@]:-}"; do
        if [[ -n "${pid}" ]] && kill -0 "${pid}" >/dev/null 2>&1; then
            terminate_job_tree "${pid}"
        fi
    done
    wait_for_all_jobs
    if [[ -f "${active_run_ids:-}" ]]; then
        while IFS= read -r run_id; do
            [[ -n "${run_id}" ]] || continue
            if [[ "${seen}" == *"|${run_id}|"* ]]; then
                continue
            fi
            seen="${seen}|${run_id}|"
            cleanup_case "${run_id}" || true
        done <"${active_run_ids}"
    fi
}

case "${command}" in
list)
    validate_configuration
    print_cases
    exit 0
    ;;
run | validate) ;;
-h | --help | help)
    usage
    exit 0
    ;;
*)
    usage >&2
    exit 2
    ;;
esac

validate_configuration
require_commands
if [[ "${command}" == "validate" ]]; then
    printf 'soak configuration is valid (%s selected cases)\n' "$(print_cases | tail -n +2 | wc -l | tr -d ' ')"
    exit 0
fi

effective_case_duration_seconds="${case_duration_seconds}"
if ((stability_gate == 1 && duration_seconds > effective_case_duration_seconds)); then
    effective_case_duration_seconds="${duration_seconds}"
fi
readonly effective_case_duration_seconds
if ((stability_gate == 1)); then
    readonly cargo_profile="release"
    cargo_profile_args=(--release)
else
    readonly cargo_profile="dev"
    cargo_profile_args=()
fi

started_at="$(date +%s)"
readonly started_at
readonly deadline=$((started_at + duration_seconds))
campaign_id="$(date -u +%Y%m%dT%H%M%SZ)-$$"
readonly campaign_id
readonly campaign_dir="${log_root}/campaign-${campaign_id}"
readonly active_run_ids="${campaign_dir}/active-run-ids.txt"
mkdir -p "${campaign_dir}"
: >"${active_run_ids}"

printf '%s\n' "${campaign_header}" >"${campaign_dir}/campaign.tsv"
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "${schema_version}" "${campaign_id}" "$(date -u +%FT%TZ)" "${rounds}" \
    "${duration_seconds}" "${runner_concurrency}" "${workload_concurrency}" \
    "${workload_iterations}" "${effective_case_duration_seconds}" "${long_connection_seconds}" \
    "${restart_interval_seconds}" "${restart_every}" "${sample_interval_seconds}" \
    "${settle_seconds}" "${warmup_seconds}" "${cargo_profile}" "${execution_mode}" \
    "${netem_delay_ms}" "${netem_loss_percent}" \
    "${protocols}" "${stability_gate}" "${max_final_fd_growth}" \
    "${max_final_rss_growth_kib}" "${max_final_task_growth}" \
    >>"${campaign_dir}/campaign.tsv"
print_cases >"${campaign_dir}/cases.tsv"

export SPIKE_INTEROP_ALLOW_PULL="${SPIKE_INTEROP_ALLOW_PULL:-1}"
export SPIKE_INTEROP_H2_IDLE_SECONDS="${idle_seconds}"
export SPIKE_INTEROP_TRUST_TUNNEL_IDLE_SECONDS="${idle_seconds}"
export SPIKE_INTEROP_TROJAN_IDLE_SECONDS="${idle_seconds}"
export SPIKE_INTEROP_VMESS_IDLE_SECONDS="${idle_seconds}"
export SPIKE_INTEROP_ANYTLS_IDLE_SECONDS="${idle_seconds}"
export SPIKE_INTEROP_SSH_IDLE_SECONDS="${idle_seconds}"
export SPIKE_INTEROP_HYSTERIA2_HOP_CYCLES="${hop_cycles}"
export SPIKE_INTEROP_TUIC_HOP_CYCLES="${hop_cycles}"
export SPIKE_INTEROP_MASQUE_HOP_CYCLES="${hop_cycles}"
export SPIKE_INTEROP_TCP_IDLE_TIMEOUT_SECONDS="${tcp_idle_timeout_seconds}"
if [[ -n "${prebuilt_dir}" && -x "${prebuilt_dir}/testdata/interop/bin/proxy" ]]; then
    export SPIKE_INTEROP_MASQUE_PROXY="${prebuilt_dir}/testdata/interop/bin/proxy"
fi
if [[ -n "${prebuilt_dir}" && -x "${prebuilt_dir}/testdata/interop/bin/masque-matrix-reference" ]]; then
    export SPIKE_INTEROP_MASQUE_MATRIX_REFERENCE="${prebuilt_dir}/testdata/interop/bin/masque-matrix-reference"
    export SPIKE_INTEROP_MASQUE_MATRIX_REFERENCE_LINUX_AMD64="${prebuilt_dir}/testdata/interop/bin/masque-matrix-reference"
fi
if [[ -n "${prebuilt_dir}" && -x "${prebuilt_dir}/testdata/interop/bin/trusttunnel_endpoint" ]]; then
    export SPIKE_INTEROP_TRUST_TUNNEL_ENDPOINT="${prebuilt_dir}/testdata/interop/bin/trusttunnel_endpoint"
fi

if [[ -n "${toolchain}" ]]; then
    cargo_command=(cargo "+${toolchain}")
else
    cargo_command=(cargo)
fi

if selected "masque" "masque"; then
    prepare_masque_reference
fi
if selected "trust-tunnel-h3" "trust-tunnel"; then
    prepare_trust_tunnel_reference
fi
if selected "tailscale" "tailscale"; then
    prepare_tailscale_reference
fi

running_jobs=()
runner_failure_count=0
trap 'exit 130' INT
trap 'exit 143' TERM
trap cleanup_campaign EXIT

round=1
while true; do
    if ((duration_seconds == 0 && round > rounds)); then
        break
    fi
    if ((duration_seconds > 0 && round > 1 && $(date +%s) >= deadline)); then
        break
    fi

    for entry in "${cases[@]}"; do
        IFS='|' read -r suite family feature test_target test_name workloads <<<"${entry}"
        if ! selected "${suite}" "${family}"; then
            continue
        fi
        while ((${#running_jobs[@]} >= runner_concurrency)); do
            reap_one_job
        done
        run_case "${round}" "${suite}" "${family}" "${feature}" \
            "${test_target}" "${test_name}" "${workloads}" &
        running_jobs+=("$!")
    done
    wait_for_all_jobs
    if ((runner_failure_count != 0)) || round_has_failures "${round}"; then
        break
    fi
    round=$((round + 1))
done

printf '%s\n' "${result_header}" >"${campaign_dir}/results.tsv"
printf '%s\n' "${sample_header}" >"${campaign_dir}/samples.tsv"
for result_file in "${campaign_dir}"/round-*/*/result.tsv; do
    [[ -f "${result_file}" ]] || continue
    tail -n +2 "${result_file}" >>"${campaign_dir}/results.tsv"
done
for sample_file in "${campaign_dir}"/round-*/*/samples.tsv; do
    [[ -f "${sample_file}" ]] || continue
    tail -n +2 "${sample_file}" >>"${campaign_dir}/samples.tsv"
done

failure_count="$(awk -F '\t' 'NR > 1 && $7 != "passed" { count++ } END { print count + 0 }' "${campaign_dir}/results.tsv")"
failure_count=$((failure_count + runner_failure_count))
printf '\nresults: %s\n' "${campaign_dir}/results.tsv"
printf 'samples: %s\n' "${campaign_dir}/samples.tsv"
if ((failure_count != 0)); then
    printf 'soak completed with %d failed suite runs\n' "${failure_count}" >&2
    exit 1
fi
printf 'soak completed without suite failures\n'
