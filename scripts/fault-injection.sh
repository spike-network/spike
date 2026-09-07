#!/usr/bin/env bash
set -Eeuo pipefail

readonly root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly cargo_bin="${CARGO:-cargo}"
readonly selected_cases="${SPIKE_FAULT_CASES:-reload,provider,dns,pool}"
readonly output_dir="${SPIKE_FAULT_OUTPUT_DIR:-${root_dir}/target/fault-injection/$(date +%Y%m%dT%H%M%S)-$$}"

declare -a case_names=()
declare -a case_statuses=()
declare -a case_durations=()
failures=0

die() {
  printf 'error: %s\n' "$*" >&2
  exit 2
}

case_enabled() {
  [[ ",${selected_cases}," == *",$1,"* ]]
}

validate_cases() {
  local name
  IFS=',' read -r -a requested <<< "${selected_cases}"
  ((${#requested[@]} > 0)) || die 'SPIKE_FAULT_CASES must not be empty'
  for name in "${requested[@]}"; do
    case "${name}" in
      reload|provider|dns|pool|capture) ;;
      *) die "unknown fault injection case: ${name}" ;;
    esac
  done
}

run_case() {
  local name="$1"
  shift
  local started finished status result log_file
  log_file="${output_dir}/${name}.log"
  started="$(date +%s)"
  printf 'fault-injection case=%s status=running\n' "${name}"
  set +e
  "$@" >"${log_file}" 2>&1
  status=$?
  set -e
  finished="$(date +%s)"
  if ((status == 0)); then
    result=passed
  else
    result=failed
    failures=$((failures + 1))
  fi
  case_names+=("${name}")
  case_statuses+=("${result}")
  case_durations+=("$((finished - started))")
  printf 'fault-injection case=%s status=%s duration_seconds=%s log=%s\n' \
    "${name}" "${result}" "$((finished - started))" "${log_file}"
}

write_summary() {
  local index separator=''
  {
    printf '{"schema_version":1,"cases":['
    for index in "${!case_names[@]}"; do
      printf '%s{"name":"%s","status":"%s","duration_seconds":%s}' \
        "${separator}" "${case_names[index]}" "${case_statuses[index]}" \
        "${case_durations[index]}"
      separator=','
    done
    printf '],"failures":%s}\n' "${failures}"
  } >"${output_dir}/summary.json"
}

validate_cases
mkdir -p "${output_dir}"
cd "${root_dir}"

if case_enabled reload; then
  run_case reload "${cargo_bin}" test --package spike-app --all-features --test reload_cli \
    reload_reports_revisions_and_keeps_the_previous_snapshot_on_failure -- \
    --exact --nocapture
fi
if case_enabled provider; then
  run_case provider "${cargo_bin}" test --package spike-app --all-features --test provider_refresh \
    provider_refresh_swaps_atomically_backs_off_and_recovers -- --exact --nocapture
fi
if case_enabled dns; then
  run_case dns "${cargo_bin}" test --package spike-core --all-features --lib \
    runtime::dns::tests::failed_dns_refresh_retains_the_stale_answer -- --exact --nocapture
fi
if case_enabled pool; then
  run_case pool "${cargo_bin}" test --package spike-core --all-features --lib \
    runtime::outbound::quic_session::tests::initialization_failure_is_retryable_and_updates_lifecycle_metrics \
    -- --exact --nocapture
fi
if case_enabled capture; then
  run_case capture env \
    SPIKE_CAPTURE_ROUNDS="${SPIKE_FAULT_CAPTURE_ROUNDS:-1}" \
    SPIKE_CAPTURE_CASES="${SPIKE_FAULT_CAPTURE_CASES:-tun,tproxy}" \
    SPIKE_CAPTURE_EVIDENCE_DIR="${output_dir}/capture-evidence" \
    "${root_dir}/scripts/privileged-capture-endurance.sh"
fi

write_summary
printf 'fault-injection summary=%s failures=%s\n' "${output_dir}/summary.json" "${failures}"
((failures == 0))
