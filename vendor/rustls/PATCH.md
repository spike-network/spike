# Locally maintained ClientHello hooks

Baseline: the official crates.io **rustls 0.23.46** package, not a Git fork.
[`UPSTREAM.json`](UPSTREAM.json) records the archive URL, SHA-256 and release
commit. The archive checksum is
`48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf`.
Original Apache-2.0, ISC and MIT licenses are retained unchanged.

The build subset includes `src/`, both published manifests, licenses, README,
`build.rs` and the original VCS metadata. Examples, benchmarks and the upstream
lockfile are omitted; their two target declarations are removed from Cargo.toml.
Cargo.toml.orig is untouched. This crate is excluded from workspace membership;
upstream unit-test fixtures are not part of the published crate.

## Reviewed changes

[`client-hello.patch`](client-hello.patch) is the complete, reproducible diff
from the retained official files, including the new helper. The local
`.gitattributes` exempts only this artifact's unified-diff context prefixes
from whitespace checks; source files keep their normal checks. It also keeps
the retained files at LF line endings on Windows for byte-for-byte verification.

- `src/client/client_conn.rs`: two opt-in callback traits and config fields.
- `src/client/builder.rs`: both fields default to `None`.
- `src/client/hello.rs`: bounded, strict upstream ClientHello decoding, callback
  execution, immutable-field checks and authenticated session-id insertion.
- `src/client/hs.rs`: stream TLS 1.3 integration before transcript hashing and
  record output; use actual offered cipher suites/extensions and preserve the
  authenticated session id across HelloRetryRequest.
- `src/lib.rs`: expose the callback traits and register the private helper.
- `Cargo.toml`: remove only the omitted example and benchmark targets.

Only REALITY opts in. Configurations with hooks reject ECH, QUIC, TLS 1.2 and
resumption; hook rejection or invalid output aborts before sending a hello.
Rewriting preserves random, session id, SNI, ALPN, compression and real key
shares; extra GREASE key shares are permitted. Rewritten bytes enter the TLS
transcript. PSK/early-data insertion and malformed, duplicate or trailing
extensions are rejected. Handshake buffers are limited to 65535 bytes here.

Certificate/CertificateVerify parsing and verification, supported algorithms,
default crypto providers, TLS 1.2, ECH and QUIC code are otherwise exactly the
official release. There is no blanket acceptance of SCT or trust-anchor
certificate extensions. No optional crypto features or dependency versions
are changed by the local patch.

## Verification and upgrades

The offline checker verifies the archive checksum and all retained files,
enforces the changed-file allowlist, and compares the complete saved patch:

```sh
python3 scripts/check-rustls-patch.py --crate /path/to/rustls-0.23.46.crate
```

Without `--crate`, it looks in Cargo's local registry cache. It never downloads.
The CI workflow fetches the archive named in UPSTREAM.json and runs the same
check, so vendored changes outside the saved patch fail before the build.
After reviewing an intentional source change, regenerate the artifact with
`--write-patch`, inspect it, then rerun the checker without that flag.
`patch -p1 < client-hello.patch` reproduces the changes in the retained baseline.
Format only changed vendored Rust files with edition 2021,
`style_edition=2024,chain_width=40,skip_children=true`; do not reformat stock files.

Run the related transport/TLS/QUIC and profile/core tests, the pinned local
REALITY reference, workspace fmt/check/clippy, and Linux/Windows transport
cross-checks. `spike-transport` tests exercise the public hook API rather than
claiming to run the unavailable upstream fixture suite.

For an upgrade, obtain the official crate and checksum, replace the retained
baseline, port only this patch, update UPSTREAM.json and the allowlist if needed,
review all differences, regenerate and verify the patch, and rerun those gates.
Consumer workspaces must point their root `[patch.crates-io].rustls` to this
directory and update their lockfile; patches in dependency manifests do not
propagate to their consumers.
