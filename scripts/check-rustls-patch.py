#!/usr/bin/env python3
"""Verify our local patch against the checksum-pinned official crate, offline."""

import argparse
import difflib
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import tarfile


ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "vendor" / "rustls"
TOP_LEVEL = {
    "Cargo.toml", "Cargo.toml.orig", "LICENSE-APACHE", "LICENSE-ISC", "LICENSE-MIT",
    "README.md", "build.rs", ".cargo_vcs_info.json",
}
MODIFIED = {
    "Cargo.toml", "src/lib.rs", "src/client/builder.rs",
    "src/client/client_conn.rs", "src/client/hs.rs", "src/client/tls13.rs",
    "src/msgs/handshake.rs", "src/msgs/handshake_test.rs",
}
ADDED = {"src/client/hello.rs"}
MAINTENANCE = {"UPSTREAM.json", "PATCH.md", "client-hello.patch", ".gitattributes"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--crate", type=Path, help="path to the official .crate archive")
    parser.add_argument("--write-patch", action="store_true", help="regenerate the reviewable patch")
    args = parser.parse_args()
    metadata = json.loads((VENDOR / "UPSTREAM.json").read_text())
    archive = args.crate
    if archive is None:
        cargo = Path(os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")))
        archive = next(cargo.glob(f"registry/cache/*/rustls-{metadata['version']}.crate"), None)
    if archive is None:
        parser.error("official crate not cached; supply --crate (this script never downloads)")
    if hashlib.sha256(archive.read_bytes()).hexdigest() != metadata["sha256"]:
        parser.error("official crate SHA-256 mismatch")

    baseline = {}
    with tarfile.open(archive) as package:
        for entry in package.getmembers():
            relative = PurePosixPath(entry.name).relative_to(f"rustls-{metadata['version']}")
            if not relative.parts or not entry.isfile():
                continue
            if ".." in relative.parts:
                parser.error("invalid archive path")
            if str(relative) in TOP_LEVEL or relative.parts[0] == "src":
                baseline[str(relative)] = package.extractfile(entry).read()
    if json.loads(baseline[".cargo_vcs_info.json"])["git"]["sha1"] != metadata["git_revision"]:
        parser.error("official crate revision mismatch")

    actual = {p.relative_to(VENDOR).as_posix(): p.read_bytes()
              for p in VENDOR.rglob("*") if p.is_file()}
    if set(baseline) - set(actual):
        parser.error("missing upstream build files")
    unexpected = set(actual) - set(baseline) - ADDED - MAINTENANCE
    if unexpected:
        parser.error(f"unexpected vendored files: {sorted(unexpected)}")
    changed = {name for name, data in baseline.items() if actual[name] != data}
    if changed != MODIFIED:
        parser.error(f"upstream modifications differ from the reviewed allowlist: {sorted(changed)}")
    if not ADDED <= actual.keys():
        parser.error("local hook implementation missing")
    patch = "".join(
        "".join(difflib.unified_diff(
            baseline.get(name, b"").decode().splitlines(keepends=True),
            actual[name].decode().splitlines(keepends=True),
            fromfile=f"a/{name}" if name in baseline else "/dev/null", tofile=f"b/{name}",
        ))
        for name in sorted(MODIFIED | ADDED)
    )
    patch_path = VENDOR / "client-hello.patch"
    if args.write_patch:
        patch_path.write_text(patch)
    elif patch_path.read_text() != patch:
        parser.error("saved patch differs from the source; review and regenerate explicitly")
    print(f"Verified official rustls {metadata['version']}: "
          f"{len(baseline) - len(changed)} unchanged files, "
          f"{len(changed)} modified files, {len(ADDED)} added file; patch matches")


if __name__ == "__main__":
    main()
