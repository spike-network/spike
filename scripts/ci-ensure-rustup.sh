#!/usr/bin/env bash
# Ensure rustup is on PATH for self-hosted CI runners.
#
# Some runners only expose cargo/rustup through login profiles, and freshly
# provisioned hosts may not have rustup at all. GitHub Actions steps use a
# non-login shell, so make the cargo bin directory explicit and bootstrap
# rustup when it is missing.
set -euo pipefail

cargo_home="${CARGO_HOME:-${HOME:?HOME is required}/.cargo}"
cargo_bin="${cargo_home}/bin"
mkdir -p "${cargo_bin}"

export PATH="${cargo_bin}:${PATH}"
if [[ -n "${GITHUB_PATH:-}" ]]; then
  echo "${cargo_bin}" >>"${GITHUB_PATH}"
fi

if ! command -v rustup >/dev/null 2>&1; then
  echo "rustup not found; installing into ${cargo_home}"
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs |
    sh -s -- -y --profile minimal --default-toolchain none --no-modify-path
  export PATH="${cargo_bin}:${PATH}"
fi

command -v rustup >/dev/null
rustup --version
