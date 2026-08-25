#!/usr/bin/env bash
set -Eeuo pipefail

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || die "required command is unavailable: $1"
}

absolute_path() {
  local path="$1"
  local directory
  local filename
  directory="$(dirname -- "${path}")"
  filename="$(basename -- "${path}")"
  printf '%s/%s\n' "$(cd -- "${directory}" && pwd -P)" "${filename}"
}

require_executable() {
  local variable="$1"
  local value="${!variable:-}"
  [[ -n "${value}" ]] || die "set ${variable} to a prebuilt executable"
  [[ -f "${value}" && -x "${value}" ]] || die "${variable} is not executable: ${value}"
  absolute_path "${value}"
}

resolve_test_binary() {
  local variable="$1"
  local pattern="$2"
  local test_name="$3"
  local explicit="${!variable:-}"
  local candidate
  local candidate_mtime
  local selected=""
  local selected_mtime=0

  if [[ -n "${explicit}" ]]; then
    [[ -f "${explicit}" && -x "${explicit}" ]] || \
      die "${variable} is not executable: ${explicit}"
    if ! "${explicit}" --ignored --list 2>/dev/null | grep -Fq "${test_name}: test"; then
      die "${variable} does not contain ${test_name}: ${explicit}"
    fi
    absolute_path "${explicit}"
    return
  fi

  shopt -s nullglob
  for candidate in "${test_binary_dir}"/${pattern}; do
    [[ -f "${candidate}" && -x "${candidate}" ]] || continue
    candidate_mtime="$(stat -f '%m' "${candidate}")"
    if (( candidate_mtime > selected_mtime )); then
      selected="${candidate}"
      selected_mtime="${candidate_mtime}"
    fi
  done
  shopt -u nullglob

  [[ -n "${selected}" ]] || \
    die "cannot find a prebuilt test matching ${pattern} under ${test_binary_dir}"
  if ! "${selected}" --ignored --list 2>/dev/null | grep -Fq "${test_name}: test"; then
    die "newest ${pattern} binary does not contain ${test_name}; set ${variable} explicitly"
  fi
  absolute_path "${selected}"
}

require_positive_integer() {
  local name="$1"
  local value="$2"
  [[ "${value}" =~ ^[1-9][0-9]*$ ]] || die "${name} must be a positive integer"
}

require_non_negative_integer() {
  local name="$1"
  local value="$2"
  [[ "${value}" =~ ^[0-9]+$ ]] || die "${name} must be a non-negative integer"
}

snapshot_spike_pids() {
  pgrep -x spike 2>/dev/null | sort -n || true
}

snapshot_utun_interfaces() {
  ifconfig -l | tr ' ' '\n' | awk '/^utun[0-9]+$/' | sort -u
}

snapshot_managed_routes() {
  {
    netstat -rn -f inet 2>/dev/null | awk '
      $NF ~ /^utun[0-9]+$/ &&
      ($1 == "0/1" || $1 == "0.0.0.0/1" ||
       $1 == "128/1" || $1 == "128.0.0.0/1") { print "inet", $0 }
    '
    netstat -rn -f inet6 2>/dev/null | awk '
      $NF ~ /^utun[0-9]+$/ &&
      ($1 == "::/1" || $1 == "8000::/1") { print "inet6", $0 }
    '
  } | sort -u
}

write_snapshot() {
  local prefix="$1"
  snapshot_spike_pids >"${prefix}.processes"
  snapshot_utun_interfaces >"${prefix}.interfaces"
  snapshot_managed_routes >"${prefix}.routes"
}

write_new_entries() {
  local baseline="$1"
  local current="$2"
  local output="$3"
  comm -13 "${baseline}" "${current}" >"${output}"
}

new_spike_process_count() {
  local current
  current="$(mktemp "${evidence_dir}/current-processes.XXXXXX")"
  snapshot_spike_pids >"${current}"
  comm -13 "${baseline_prefix}.processes" "${current}" | awk 'END { print NR + 0 }'
  rm -f -- "${current}"
}

wait_for_cleanup() {
  local case_prefix="$1"
  local attempt
  local current_prefix="${evidence_dir}/current"

  for ((attempt = 0; attempt < cleanup_attempts; attempt++)); do
    write_snapshot "${current_prefix}"
    write_new_entries "${baseline_prefix}.processes" "${current_prefix}.processes" \
      "${case_prefix}.leaked-processes"
    write_new_entries "${baseline_prefix}.interfaces" "${current_prefix}.interfaces" \
      "${case_prefix}.leaked-interfaces"
    write_new_entries "${baseline_prefix}.routes" "${current_prefix}.routes" \
      "${case_prefix}.leaked-routes"
    if [[ ! -s "${case_prefix}.leaked-processes" &&
      ! -s "${case_prefix}.leaked-interfaces" &&
      ! -s "${case_prefix}.leaked-routes" ]]; then
      return
    fi
    sleep 0.1
  done
  die "macOS TUN resources leaked after ${case_prefix##*/}"
}

terminate_owned_processes() {
  local current
  local pid
  current="$(mktemp "${evidence_dir}/cleanup-processes.XXXXXX")"
  snapshot_spike_pids >"${current}"
  while read -r pid; do
    [[ -n "${pid}" ]] || continue
    kill -TERM "${pid}" 2>/dev/null || true
  done < <(comm -13 "${baseline_prefix}.processes" "${current}")
  rm -f -- "${current}"
}

run_case() {
  local round="$1"
  local name="$2"
  local binary="$3"
  local test_name="$4"
  local log_file
  local case_prefix
  local started
  local elapsed
  local status=0
  local process_count=0
  local process_peak=0
  local timed_out=0

  case_prefix="${evidence_dir}/round-$(printf '%04d' "${round}")-${name}"
  log_file="${case_prefix}.log"
  started="$(date +%s)"
  env \
    SPIKE_MACOS_TUN_TESTS=1 \
    SPIKE_TEST_SPIKE_BINARY="${spike_binary}" \
    "${binary}" "${test_name}" --ignored --exact --nocapture >"${log_file}" 2>&1 &
  active_pid=$!

  while kill -0 "${active_pid}" 2>/dev/null; do
    process_count="$(new_spike_process_count)"
    if (( process_count > process_peak )); then
      process_peak="${process_count}"
    fi
    elapsed=$(( $(date +%s) - started ))
    if (( elapsed >= case_timeout_seconds )); then
      timed_out=1
      kill -TERM "${active_pid}" 2>/dev/null || true
      break
    fi
    sleep "${sample_interval_seconds}"
  done

  if wait "${active_pid}"; then
    status=0
  else
    status=$?
  fi
  process_count="$(new_spike_process_count)"
  if (( process_count > process_peak )); then
    process_peak="${process_count}"
  fi
  active_pid=""
  elapsed=$(( $(date +%s) - started ))
  if (( timed_out == 1 )); then
    status=124
  fi

  printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
    "${round}" "${name}" "${elapsed}" "${status}" \
    "${process_peak}" "${process_count}" >>"${evidence_dir}/results.tsv"
  if (( status != 0 )); then
    tail -n 100 "${log_file}" >&2 || true
    die "macOS TUN case ${name} failed in round ${round} with status ${status}"
  fi
  wait_for_cleanup "${case_prefix}"
}

cleanup() {
  if [[ -n "${active_pid:-}" ]] && kill -0 "${active_pid}" 2>/dev/null; then
    kill -TERM "${active_pid}" 2>/dev/null || true
    wait "${active_pid}" 2>/dev/null || true
  fi
  if [[ -n "${baseline_prefix:-}" && -f "${baseline_prefix}.processes" ]]; then
    terminate_owned_processes
  fi
  if [[ -n "${evidence_dir:-}" && -d "${evidence_dir}" ]]; then
    printf 'process_count_before_cleanup=%s\n' \
      "$(new_spike_process_count 2>/dev/null || printf unknown)" >>"${evidence_dir}/summary.txt"
  fi
}

on_exit() {
  local status=$?
  trap - EXIT INT TERM
  cleanup
  exit "${status}"
}

[[ "$(uname -s)" == Darwin ]] || die "this runner requires macOS"
[[ "${EUID}" == 0 ]] || die "run this script as root"
for command_name in awk comm date grep ifconfig mktemp netstat pgrep sort stat tail tr; do
  require_command "${command_name}"
done

round_limit="${SPIKE_MACOS_TUN_SOAK_ROUNDS:-3}"
duration_seconds="${SPIKE_MACOS_TUN_SOAK_DURATION_SECONDS:-0}"
case_timeout_seconds="${SPIKE_MACOS_TUN_CASE_TIMEOUT_SECONDS:-180}"
sample_interval_seconds="${SPIKE_MACOS_TUN_SAMPLE_INTERVAL_SECONDS:-1}"
stability_gate="${SPIKE_MACOS_TUN_STABILITY_GATE:-0}"
cleanup_attempts="${SPIKE_MACOS_TUN_CLEANUP_ATTEMPTS:-100}"
test_binary_dir="${SPIKE_MACOS_TUN_TEST_DIR:-target/debug/deps}"
require_positive_integer SPIKE_MACOS_TUN_SOAK_ROUNDS "${round_limit}"
require_non_negative_integer SPIKE_MACOS_TUN_SOAK_DURATION_SECONDS "${duration_seconds}"
require_positive_integer SPIKE_MACOS_TUN_CASE_TIMEOUT_SECONDS "${case_timeout_seconds}"
require_positive_integer SPIKE_MACOS_TUN_SAMPLE_INTERVAL_SECONDS "${sample_interval_seconds}"
require_non_negative_integer SPIKE_MACOS_TUN_STABILITY_GATE "${stability_gate}"
require_positive_integer SPIKE_MACOS_TUN_CLEANUP_ATTEMPTS "${cleanup_attempts}"
[[ "${stability_gate}" == 0 || "${stability_gate}" == 1 ]] || \
  die "SPIKE_MACOS_TUN_STABILITY_GATE must be 0 or 1"
if (( stability_gate == 1 && duration_seconds < 3600 )); then
  die "SPIKE_MACOS_TUN_STABILITY_GATE requires a duration of at least 3600 seconds"
fi

spike_binary="$(require_executable SPIKE_TEST_SPIKE_BINARY)"
readonly data_test_name="privileged_macos_tun_tcp_udp_dns_and_lifecycle"
readonly route_test_name="privileged_macos_tun_routes_reload_rollback_and_crash_recovery"
readonly icmp_test_name="runtime::capture::tun_tcp::tests::privileged_macos_ping_sockets_exchange_ipv4_and_ipv6_echo"
data_test_binary="$(resolve_test_binary SPIKE_MACOS_TUN_DATA_TEST_BINARY 'tun_macos-*' "${data_test_name}")"
route_test_binary="$(resolve_test_binary SPIKE_MACOS_TUN_ROUTE_TEST_BINARY 'tun_route_macos-*' "${route_test_name}")"
icmp_test_binary="$(resolve_test_binary SPIKE_MACOS_TUN_ICMP_TEST_BINARY 'spike_core-*' "${icmp_test_name}")"

suffix="$(printf '%05d' $$ | tail -c 6)"
evidence_dir="${SPIKE_MACOS_TUN_EVIDENCE_DIR:-/tmp/spike-macos-tun-evidence-${suffix}}"
[[ ! -e "${evidence_dir}" ]] || die "evidence path already exists: ${evidence_dir}"
mkdir -p "${evidence_dir}"
baseline_prefix="${evidence_dir}/baseline"
active_pid=""
trap on_exit EXIT INT TERM
write_snapshot "${baseline_prefix}"

printf 'round\tcase\tduration_seconds\tstatus\tprocess_peak\tprocess_final\n' \
  >"${evidence_dir}/results.tsv"
cat >"${evidence_dir}/manifest.txt" <<EOF
spike_binary=${spike_binary}
data_test_binary=${data_test_binary}
route_test_binary=${route_test_binary}
icmp_test_binary=${icmp_test_binary}
round_limit=${round_limit}
duration_seconds=${duration_seconds}
case_timeout_seconds=${case_timeout_seconds}
sample_interval_seconds=${sample_interval_seconds}
stability_gate=${stability_gate}
started_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF

started_epoch="$(date +%s)"
round=0
while :; do
  round=$((round + 1))
  printf 'macOS TUN endurance round %s\n' "${round}"
  run_case "${round}" data-plane "${data_test_binary}" "${data_test_name}"
  run_case "${round}" route-lifecycle "${route_test_binary}" "${route_test_name}"
  run_case "${round}" icmp-echo "${icmp_test_binary}" "${icmp_test_name}"

  elapsed=$(( $(date +%s) - started_epoch ))
  printf '%s\t%s\n' "${round}" "${elapsed}" >>"${evidence_dir}/rounds.tsv"
  if (( duration_seconds > 0 )); then
    (( elapsed >= duration_seconds )) && break
  elif (( round >= round_limit )); then
    break
  fi
done

elapsed=$(( $(date +%s) - started_epoch ))
wait_for_cleanup "${evidence_dir}/final"
cat >>"${evidence_dir}/summary.txt" <<EOF
status=passed
rounds=${round}
duration_seconds=${elapsed}
process_count_final=$(new_spike_process_count)
completed_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF
printf 'macOS TUN endurance passed: rounds=%s duration=%ss evidence=%s\n' \
  "${round}" "${elapsed}" "${evidence_dir}"
