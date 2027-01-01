#!/usr/bin/env bash
set -euo pipefail
umask 022

usage() {
  echo "usage: $0 BINARY TARGET VERSION TAG COMMIT OUTPUT_DIR" >&2
}

fail() {
  echo "package-release: $*" >&2
  exit 1
}

if [[ $# -ne 6 ]]; then
  usage
  exit 2
fi

project_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
binary_path="$1"
target="$2"
version="$3"
tag="$4"
commit="$5"
output_dir="$6"

[[ "${binary_path}" = /* ]] || binary_path="${project_root}/${binary_path}"
[[ "${output_dir}" = /* ]] || output_dir="${project_root}/${output_dir}"
[[ -f "${binary_path}" && ! -L "${binary_path}" ]] || fail "binary is not a regular file: ${binary_path}"
[[ -x "${binary_path}" ]] || fail "binary is not executable: ${binary_path}"
program=spike
case "${target}" in
  x86_64-unknown-linux-musl|aarch64-unknown-linux-musl|x86_64-unknown-linux-musl-mimalloc|aarch64-unknown-linux-musl-mimalloc)
    coordinator_path="$(dirname "${binary_path}")/spike-apply"
    [[ -f "${coordinator_path}" && ! -L "${coordinator_path}" && -x "${coordinator_path}" ]] ||
      fail "spike-apply must be an executable regular file next to spike"
    ;;
  x86_64-pc-windows-msvc|aarch64-pc-windows-msvc) program=spike.exe ;;
  x86_64-apple-darwin|aarch64-apple-darwin) ;;
  *) fail "invalid target: ${target}" ;;
esac
# Keep these SemVer rules aligned with scripts/release_version.py.
number='(0|[1-9][0-9]*)'
prerelease="(${number}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
build='[0-9A-Za-z-]+'
semver="^${number}\.${number}\.${number}(-${prerelease}(\.${prerelease})*)?(\+${build}(\.${build})*)?$"
[[ "${version}" =~ ${semver} ]] || fail "invalid version: ${version}"
[[ "${tag}" == "v${version}" ]] || fail "tag ${tag} does not match version ${version}"
[[ "${commit}" =~ ^[0-9a-fA-F]{40}$ ]] || fail "commit must be a 40-character hexadecimal Git object id"

if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
  source_date_epoch="${SOURCE_DATE_EPOCH}"
else
  source_date_epoch="$(git -C "${project_root}" show --no-patch --format=%ct "${commit}")" ||
    fail "cannot derive SOURCE_DATE_EPOCH from commit ${commit}"
fi
[[ "${source_date_epoch}" =~ ^[0-9]+$ ]] || fail "SOURCE_DATE_EPOCH must be an unsigned integer"

mkdir -p -- "${output_dir}"
output_dir="$(cd "${output_dir}" && pwd -P)"
[[ -d "${output_dir}" && ! -L "${output_dir}" ]] || fail "output is not a real directory: ${output_dir}"

tmp_base="${TMPDIR:-/tmp}"
[[ "${tmp_base}" = /* && "${tmp_base}" != "/" && -d "${tmp_base}" && ! -L "${tmp_base}" ]] || fail "TMPDIR is not a safe absolute directory"
release_tmp="$(mktemp -d "${tmp_base%/}/spike-release.XXXXXX")"
[[ -n "${release_tmp}" && -d "${release_tmp}" && ! -L "${release_tmp}" ]] || fail "mktemp did not create a safe directory"
case "${release_tmp}" in
  "${tmp_base%/}"/spike-release.*) ;;
  *) fail "temporary directory escaped TMPDIR: ${release_tmp}" ;;
esac

cleanup() {
  if [[ -n "${release_tmp:-}" && -d "${release_tmp}" && ! -L "${release_tmp}" ]]; then
    case "${release_tmp}" in
      "${tmp_base%/}"/spike-release.*) rm -rf -- "${release_tmp}" ;;
    esac
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

package_name="spike-v${version}-${target}"
package_dir="${release_tmp}/${package_name}"
archive_name="${package_name}.tar.gz"
archive_path="${output_dir}/${archive_name}"
archive_tmp="${release_tmp}/${archive_name}"
[[ ! -e "${archive_path}" && ! -L "${archive_path}" ]] || fail "refusing to overwrite ${archive_path}"

install -d -m 0755 \
  "${package_dir}/docs/reference" \
  "${package_dir}/docs/guides"
install -m 0755 "${binary_path}" "${package_dir}/${program}"
install -m 0644 \
  "${project_root}/README.md" \
  "${project_root}/README.zh-CN.md" \
  "${package_dir}/"
install -m 0644 \
  "${project_root}/docs/README.md" \
  "${package_dir}/docs/"
install -m 0644 \
  "${project_root}/docs/reference/surge-compatibility.md" \
  "${project_root}/docs/reference/protocol-maturity.md" \
  "${package_dir}/docs/reference/"
install -m 0644 "${project_root}/docs/guides/release.md" "${package_dir}/docs/guides/"
if [[ "${target}" == *-unknown-linux-musl* ]]; then
  install -m 0755 "${coordinator_path}" "${package_dir}/spike-apply"
  install -m 0644 \
    "${project_root}/docs/guides/container.md" \
    "${project_root}/docs/guides/linux-capture.md" \
    "${project_root}/docs/guides/systemd.md" \
    "${package_dir}/docs/guides/"
  install -d -m 0755 "${package_dir}/systemd"
  install -m 0644 \
    "${project_root}/packaging/systemd/spike.service" \
    "${project_root}/packaging/systemd/spike.sysusers" \
    "${project_root}/packaging/systemd/spike.tmpfiles" \
    "${package_dir}/systemd/"
fi

rustc_version="$(rustc --version)" || fail "cannot read rustc version"
{
  printf 'version=%s\n' "${version}"
  printf 'tag=%s\n' "${tag}"
  printf 'target=%s\n' "${target}"
  printf 'commit=%s\n' "${commit}"
  printf 'rustc=%s\n' "${rustc_version}"
  printf 'source_date_epoch=%s\n' "${source_date_epoch}"
} > "${package_dir}/VERSION"
chmod 0644 "${package_dir}/VERSION"

find "${package_dir}" -exec touch --date="@${source_date_epoch}" {} +
tar \
  --sort=name \
  --mtime="@${source_date_epoch}" \
  --owner=0 \
  --group=0 \
  --numeric-owner \
  --mode='u+rwX,go+rX,go-w' \
  --directory="${release_tmp}" \
  --create \
  --file=- \
  "${package_name}" | gzip -n -9 > "${archive_tmp}"

[[ -s "${archive_tmp}" && ! -L "${archive_tmp}" ]] || fail "archive was not created"
mv -- "${archive_tmp}" "${archive_path}"
printf '%s\n' "${archive_path}"
