#!/usr/bin/env bash
set -Eeuo pipefail

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || die "required command is unavailable: $1"
}

require_binary() {
  local variable="$1"
  local value="${!variable:-}"
  [[ -n "${value}" ]] || die "set ${variable} to a prebuilt Linux executable"
  [[ -x "${value}" ]] || die "${variable} is not executable: ${value}"
  realpath "${value}"
}

epoch_millis() {
  date +%s%3N
}

namespace_pids() {
  local candidate
  for candidate in "${namespace}" "${peer_namespace}" "${gateway_namespace}"; do
    ip netns pids "${candidate}" 2>/dev/null || true
  done | sort -nu
}

spike_process_count() {
  local pids
  pids="$(namespace_pids | tr '\n' ',' | sed 's/,$//')"
  if [[ -z "${pids}" ]]; then
    printf '0\n'
    return
  fi
  { ps -o comm= -p "${pids}" 2>/dev/null || true; } | \
    awk '$1 == "spike" { count++ } END { print count + 0 }'
}

assert_round_clean() {
  local round="$1"
  local process_count
  process_count="$(spike_process_count)"
  if [[ "${process_count}" != 0 ]]; then
    die "${process_count} Spike processes leaked after endurance round ${round}"
  fi
  if ip -n "${namespace}" -o link show | grep -Eq 'sp[kptudrl][0-9a-f]+'; then
    ip -n "${namespace}" -details link show >&2 || true
    die "capture interface leaked after endurance round ${round}"
  fi
  if ip netns exec "${namespace}" nft list tables 2>/dev/null | grep -qi spike; then
    ip netns exec "${namespace}" nft list ruleset >&2 || true
    die "nftables resources leaked after endurance round ${round}"
  fi
}

run_case() {
  local round="$1"
  local name="$2"
  local target_namespace="$3"
  shift 3

  local log_file
  log_file="${evidence_dir}/logs/round-$(printf '%04d' "${round}")-${name}.log"
  local started finished status process_count process_peak=0
  started="$(epoch_millis)"
  ip netns exec "${target_namespace}" env \
    SPIKE_PRIVILEGED_TESTS=1 \
    SPIKE_TEST_SPIKE_BINARY="${spike_binary}" \
    "$@" >"${log_file}" 2>&1 &
  active_pid=$!

  while kill -0 "${active_pid}" 2>/dev/null; do
    process_count="$(spike_process_count)"
    if (( process_count > process_peak )); then
      process_peak="${process_count}"
    fi
    sleep "${sample_interval}"
  done
  if wait "${active_pid}"; then
    status=0
  else
    status=$?
  fi
  active_pid=""
  finished="$(epoch_millis)"
  process_count="$(spike_process_count)"
  if (( process_count > process_peak )); then
    process_peak="${process_count}"
  fi
  if (( process_peak > max_process_count )); then
    max_process_count="${process_peak}"
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
    "${round}" "${name}" "$((finished - started))" "${status}" \
    "${process_peak}" "${process_count}" >>"${evidence_dir}/results.tsv"
  if (( status != 0 )); then
    tail -n 100 "${log_file}" >&2 || true
    die "capture case ${name} failed in round ${round} with status ${status}"
  fi
  if (( process_count != 0 )); then
    die "capture case ${name} left ${process_count} Spike processes running"
  fi
}

wait_for_file() {
  local path="$1"
  local pid="$2"
  local description="$3"
  local attempt
  for ((attempt = 0; attempt < 200; attempt++)); do
    [[ -f "${path}" ]] && return
    if ! kill -0 "${pid}" 2>/dev/null; then
      wait "${pid}" || true
      die "${description} exited before becoming ready"
    fi
    sleep 0.05
  done
  die "timed out waiting for ${description}"
}

cleanup() {
  local candidate
  if [[ -n "${active_pid:-}" ]] && kill -0 "${active_pid}" 2>/dev/null; then
    kill -TERM "${active_pid}" 2>/dev/null || true
    wait "${active_pid}" 2>/dev/null || true
  fi
  if [[ -n "${peer_pid:-}" ]] && kill -0 "${peer_pid}" 2>/dev/null; then
    kill -TERM "${peer_pid}" 2>/dev/null || true
    wait "${peer_pid}" 2>/dev/null || true
  fi
  if [[ -n "${evidence_dir:-}" && -d "${evidence_dir}" ]]; then
    printf 'process_count_before_cleanup=%s\n' "$(spike_process_count 2>/dev/null || printf unknown)" \
      >>"${evidence_dir}/summary.txt"
  fi
  rm -f -- "${ready_file:-}" "${refresh_file:-}" "${tproxy_ready_file:-}"
  if [[ -n "${tproxy_copy:-}" && "${tproxy_copy}" == /tmp/spike-tproxy-test-* ]]; then
    rm -f -- "${tproxy_copy}"
  fi
  for candidate in "${client_link:-}" "${peer_link:-}" "${gateway_link:-}" "${gateway_peer_link:-}"; do
    if [[ -n "${candidate}" ]] && ip link show dev "${candidate}" >/dev/null 2>&1; then
      ip link delete dev "${candidate}" || true
    fi
  done
  for candidate in "${peer_namespace:-}" "${namespace:-}" "${gateway_namespace:-}"; do
    if [[ -n "${candidate}" ]] && ip netns list | awk '{ print $1 }' | grep -Fxq "${candidate}"; then
      ip netns delete "${candidate}" || true
    fi
  done
}

on_exit() {
  local status=$?
  trap - EXIT INT TERM
  cleanup
  exit "${status}"
}

[[ "${EUID}" == 0 ]] || die "run this script as root"
for command_name in date env grep ip nft ps realpath sed sort; do
  require_command "${command_name}"
done
[[ -c /dev/net/tun ]] || die "/dev/net/tun is unavailable"

spike_binary="$(require_binary SPIKE_TEST_SPIKE_BINARY)"
round_limit="${SPIKE_CAPTURE_ENDURANCE_ROUNDS:-3}"
duration_seconds="${SPIKE_CAPTURE_ENDURANCE_DURATION_SECONDS:-0}"
sample_interval="${SPIKE_CAPTURE_SAMPLE_INTERVAL_SECONDS:-0.1}"
capture_cases="${SPIKE_CAPTURE_CASES:-all}"
[[ "${round_limit}" =~ ^[1-9][0-9]*$ ]] || die "round limit must be a positive integer"
[[ "${duration_seconds}" =~ ^[0-9]+$ ]] || die "duration must be a non-negative integer"
[[ "${sample_interval}" =~ ^(0\.[0-9]+|[1-9][0-9]*(\.[0-9]+)?)$ ]] || \
  die "sample interval must be positive"
[[ "${capture_cases}" =~ ^(all|tun|tproxy)$ ]] || die "capture cases must be all, tun, or tproxy"

tun_device_binary=""
tun_tcp_binary=""
tun_udp_binary=""
tun_dns_binary=""
tun_route_binary=""
tun_loop_binary=""
tproxy_binary=""
if [[ "${capture_cases}" != tproxy ]]; then
  tun_device_binary="$(require_binary TEST_BINARY)"
  tun_tcp_binary="$(require_binary TCP_TEST_BINARY)"
  tun_udp_binary="$(require_binary UDP_TEST_BINARY)"
  tun_dns_binary="$(require_binary DNS_TEST_BINARY)"
  tun_route_binary="$(require_binary ROUTE_TEST_BINARY)"
  tun_loop_binary="$(require_binary LOOP_TEST_BINARY)"
fi
if [[ "${capture_cases}" != tun ]]; then
  tproxy_binary="$(require_binary TPROXY_TEST_BINARY)"
fi

suffix="$(printf '%05d' $$ | tail -c 6)"
namespace="spk-cap-${suffix}"
peer_namespace="spk-cap-${suffix}-p"
gateway_namespace="spk-cap-${suffix}-g"
client_link="cap${suffix}c0"
peer_link="cap${suffix}p0"
gateway_link="cap${suffix}g0"
gateway_peer_link="cap${suffix}h0"
client_address="10.200.0.1/30"
peer_address="10.200.0.2"
client_address_v6="2001:db8:200::1/64"
peer_address_v6="2001:db8:200::2/64"
gateway_address="10.201.0.1/30"
gateway_peer_address="10.201.0.2/30"
gateway_address_v6="2001:db8:201::1/64"
gateway_peer_address_v6="2001:db8:201::2/64"
gateway_peer_mac="02:00:00:00:02:01"

evidence_dir="${SPIKE_CAPTURE_EVIDENCE_DIR:-/tmp/spike-capture-evidence-${suffix}}"
[[ ! -e "${evidence_dir}" ]] || die "evidence path already exists: ${evidence_dir}"
mkdir -p "${evidence_dir}/logs"
ready_file="${evidence_dir}/loop.ready"
refresh_file="${evidence_dir}/loop.refresh"
tproxy_ready_file="${evidence_dir}/tproxy.ready"
tproxy_copy="/tmp/spike-tproxy-test-${suffix}"
[[ ! -e "${tproxy_copy}" ]] || die "temporary TPROXY test path exists: ${tproxy_copy}"

for candidate in "${namespace}" "${peer_namespace}" "${gateway_namespace}"; do
  if ip netns list | awk '{ print $1 }' | grep -Fxq "${candidate}"; then
    die "network namespace already exists: ${candidate}"
  fi
done
for candidate in "${client_link}" "${peer_link}" "${gateway_link}" "${gateway_peer_link}"; do
  if ip link show dev "${candidate}" >/dev/null 2>&1; then
    die "network link already exists: ${candidate}"
  fi
done

active_pid=""
peer_pid=""
max_process_count=0
trap on_exit EXIT INT TERM
if [[ -n "${tproxy_binary}" ]]; then
  install -m 0755 "${tproxy_binary}" "${tproxy_copy}"
  tproxy_binary="${tproxy_copy}"
fi

ip netns add "${namespace}"
ip netns add "${peer_namespace}"
ip netns add "${gateway_namespace}"
for candidate in "${namespace}" "${peer_namespace}" "${gateway_namespace}"; do
  ip netns exec "${candidate}" sysctl -q -w net.ipv4.conf.all.rp_filter=0
  ip netns exec "${candidate}" sysctl -q -w net.ipv4.conf.default.rp_filter=0
done
ip -n "${namespace}" link set lo up
ip -n "${peer_namespace}" link set lo up
ip -n "${gateway_namespace}" link set lo up
ip link add "${client_link}" type veth peer name "${peer_link}"
ip link set "${client_link}" netns "${namespace}"
ip link set "${peer_link}" netns "${peer_namespace}"
ip link add "${gateway_link}" type veth peer name "${gateway_peer_link}"
ip link set "${gateway_link}" netns "${namespace}"
ip link set "${gateway_peer_link}" netns "${gateway_namespace}"
ip -n "${gateway_namespace}" link set "${gateway_peer_link}" address "${gateway_peer_mac}"
ip -n "${namespace}" address add "${client_address}" dev "${client_link}"
ip -n "${peer_namespace}" address add "${peer_address}/30" dev "${peer_link}"
ip -n "${namespace}" -6 address add "${client_address_v6}" dev "${client_link}" nodad
ip -n "${peer_namespace}" -6 address add "${peer_address_v6}" dev "${peer_link}" nodad
ip -n "${namespace}" address add "${gateway_address}" dev "${gateway_link}"
ip -n "${gateway_namespace}" address add "${gateway_peer_address}" dev "${gateway_peer_link}"
ip -n "${namespace}" -6 address add "${gateway_address_v6}" dev "${gateway_link}" nodad
ip -n "${gateway_namespace}" -6 address add "${gateway_peer_address_v6}" dev "${gateway_peer_link}" nodad
ip -n "${namespace}" link set "${client_link}" up
ip -n "${peer_namespace}" link set "${peer_link}" up
ip -n "${namespace}" link set "${gateway_link}" up
ip -n "${gateway_namespace}" link set "${gateway_peer_link}" up
ip -n "${gateway_namespace}" route add default via "${gateway_address%/*}"
ip -n "${gateway_namespace}" -6 route add default via "${gateway_address_v6%/*}"
ip -n "${peer_namespace}" route add "${gateway_peer_address%/*}" via "${client_address%/*}"
ip -n "${peer_namespace}" -6 route add "${gateway_peer_address_v6%/*}" \
  via "${client_address_v6%/*}"
ip netns exec "${namespace}" sysctl -q -w net.ipv4.ip_forward=1
# A host-level src_valid_mark=1 can be inherited by the namespace. It makes
# the TPROXY mark's local table participate in ingress source validation and
# drops forwarded gateway traffic before the transparent listener sees it.
ip netns exec "${namespace}" sysctl -q -w net.ipv4.conf.all.src_valid_mark=0
ip netns exec "${namespace}" sysctl -q -w net.ipv6.conf.all.forwarding=1
ip netns exec "${namespace}" sysctl -q -w net.ipv4.ping_group_range='0 2147483647'

printf 'round\tcase\tduration_ms\tstatus\tprocess_peak\tprocess_final\n' \
  >"${evidence_dir}/results.tsv"
cat >"${evidence_dir}/manifest.txt" <<EOF
spike_binary=${spike_binary}
round_limit=${round_limit}
duration_seconds=${duration_seconds}
sample_interval_seconds=${sample_interval}
capture_cases=${capture_cases}
namespace=${namespace}
peer_namespace=${peer_namespace}
gateway_namespace=${gateway_namespace}
started_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF

started_epoch="$(date +%s)"
round=0
while :; do
  round=$((round + 1))
  printf 'capture endurance round %s\n' "${round}"
  rm -f "${ready_file}" "${refresh_file}" "${tproxy_ready_file}"

  if [[ "${capture_cases}" != tproxy ]]; then
    run_case "${round}" tun-device "${namespace}" \
      "${tun_device_binary}" --ignored --exact privileged_tun_device_lifecycle --nocapture
    run_case "${round}" tun-tcp "${namespace}" \
      "${tun_tcp_binary}" --ignored --exact \
      privileged_tun_tcp_roundtrip_half_close_backpressure_and_cancellation --nocapture
    run_case "${round}" tun-udp "${namespace}" \
      "${tun_udp_binary}" --ignored --exact \
      privileged_tun_udp_datagram_dns_and_idle_recovery --nocapture
    run_case "${round}" tun-dns "${namespace}" \
      "${tun_dns_binary}" --ignored --exact \
      privileged_tun_dns_udp_tcp_real_fake_and_truncation --nocapture
    run_case "${round}" tun-route "${namespace}" \
      "${tun_route_binary}" --ignored --exact \
      privileged_tun_routes_reload_rollback_and_crash_recovery --nocapture

    ip netns exec "${peer_namespace}" env \
      SPIKE_PRIVILEGED_TESTS=1 \
      SPIKE_TEST_SPIKE_BINARY="${spike_binary}" \
      SPIKE_LOOP_PEER_ADDRESS="${peer_address}" \
      SPIKE_LOOP_PEER_ADDRESS_V6="${peer_address_v6%/*}" \
      SPIKE_LOOP_ADVERTISE_ADDRESS="${peer_address}" \
      SPIKE_LOOP_READY_FILE="${ready_file}" \
      SPIKE_LOOP_REFRESH_FILE="${refresh_file}" \
      "${tun_loop_binary}" --ignored --exact privileged_loop_peer_services --nocapture \
      >"${evidence_dir}/logs/round-$(printf '%04d' "${round}")-loop-peer.log" 2>&1 &
    peer_pid=$!
    wait_for_file "${ready_file}" "${peer_pid}" "TUN loop peer"
    run_case "${round}" tun-loop-gateway "${namespace}" \
      SPIKE_LOOP_PEER_ADDRESS="${peer_address}" \
      SPIKE_LOOP_PEER_ADDRESS_V6="${peer_address_v6%/*}" \
      SPIKE_LOOP_PEER_INTERFACE="${client_link}" \
      SPIKE_LOOP_GATEWAY_INTERFACE="${gateway_link}" \
      SPIKE_LOOP_GATEWAY_CLIENT_NAMESPACE="${gateway_namespace}" \
      SPIKE_LOOP_REFRESH_FILE="${refresh_file}" \
      "${tun_loop_binary}" --ignored --exact privileged_tun_outbound_loop_exclusion --nocapture
    wait "${peer_pid}"
    peer_pid=""
  fi

  if [[ "${capture_cases}" != tun ]]; then
    ip netns exec "${peer_namespace}" env \
      SPIKE_PRIVILEGED_TESTS=1 \
      SPIKE_TEST_SPIKE_BINARY="${spike_binary}" \
      SPIKE_TPROXY_PEER_ADDRESS="${peer_address}" \
      SPIKE_TPROXY_READY_FILE="${tproxy_ready_file}" \
      "${tproxy_binary}" --ignored --exact privileged_tproxy_peer_service --nocapture \
      >"${evidence_dir}/logs/round-$(printf '%04d' "${round}")-tproxy-peer.log" 2>&1 &
    peer_pid=$!
    wait_for_file "${tproxy_ready_file}" "${peer_pid}" "TPROXY peer"
    run_case "${round}" tproxy-gateway "${namespace}" \
      SPIKE_TPROXY_PEER_ADDRESS="${peer_address}" \
      SPIKE_TPROXY_CLIENT_INTERFACE="${client_link}" \
      SPIKE_TPROXY_GATEWAY_INTERFACE="${gateway_link}" \
      SPIKE_TPROXY_GATEWAY_CLIENT_NAMESPACE="${gateway_namespace}" \
      SPIKE_TPROXY_GATEWAY_CLIENT_MAC="${gateway_peer_mac}" \
      "${tproxy_binary}" --ignored --exact \
      privileged_tproxy_tcp_udp_managed_manual_and_recovery --nocapture
    wait "${peer_pid}"
    peer_pid=""
  fi

  assert_round_clean "${round}"
  elapsed=$(( $(date +%s) - started_epoch ))
  printf '%s\t%s\t%s\n' "${round}" "${elapsed}" "${max_process_count}" \
    >>"${evidence_dir}/rounds.tsv"
  if (( duration_seconds > 0 )); then
    (( elapsed >= duration_seconds )) && break
  elif (( round >= round_limit )); then
    break
  fi
done

elapsed=$(( $(date +%s) - started_epoch ))
cat >>"${evidence_dir}/summary.txt" <<EOF
status=passed
rounds=${round}
duration_seconds=${elapsed}
max_process_count=${max_process_count}
process_count_final=$(spike_process_count)
completed_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF
printf 'capture endurance passed: rounds=%s duration=%ss evidence=%s\n' \
  "${round}" "${elapsed}" "${evidence_dir}"
