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

- `src/client/client_conn.rs`: three opt-in callback traits and config fields.
- `src/client/builder.rs`: all three fields default to `None`.
- `src/client/hello.rs`: bounded, strict upstream ClientHello decoding, callback
  execution, immutable-field checks and authenticated session-id insertion.
- `src/client/hs.rs`: take the ClientHello random from the random hook when
  one is set; stream integration before transcript hashing and record
  output; use actual offered cipher suites/extensions, record which
  certificate entry extensions the custom hello offered, and preserve the
  authenticated session id across HelloRetryRequest. The session-ID hook can
  observe the final ClientHello and ServerHello bytes for additional
  certificate authentication.
- `src/client/tls13.rs`: accept SCT and trust-anchor certificate entry
  extensions only when offered; answer a negotiated ALPS extension.
- `src/msgs/handshake.rs`: decode SCT and trust-anchor certificate entry
  extensions as opaque fields instead of failing to parse them.
- `src/msgs/handshake_test.rs`: the upstream fixture fills the new fields.
- `src/lib.rs`: expose the callback traits and register the private helper.
- `Cargo.toml`: remove only the omitted example and benchmark targets.

TrustTunnel `client-random-auth-key` and `client-random-prefix` opt in to the
random hook. It runs once per connection, for stream TLS and QUIC alike, and is
given the SNI the hello carries (trailing dot removed, `None` without SNI). It
supplies the 32-byte ClientHello random in place of the secure random source;
HelloRetryRequest reuses it, and the session-ID hook and rewriter see it like
any other random. Returning `None` aborts before a hello is sent; ECH is
rejected because the outer and inner hellos would need separate randoms.

REALITY and proxy client fingerprints opt in to the other two hooks. Configurations with hooks reject
ECH, QUIC and resumption; a session-id hook (REALITY) also rejects TLS 1.2.
Hook rejection or invalid output aborts before sending a hello.
Rewriting preserves random, session id, SNI, ALPN, compression and real key
shares; extra GREASE key shares are permitted. Rewritten bytes enter the TLS
transcript. PSK/early-data insertion and malformed, duplicate or trailing
extensions are rejected. Handshake buffers are limited to 65535 bytes here.

TLS 1.2 and 1.3 check server extensions and the chosen cipher suite against
the hello actually sent. A TLS 1.3 certificate entry may carry SCT (18) or
trust-anchor (0xca34) extensions only if the custom hello offered them; their
contents are ignored, and anything else fails with the stock decode error. A
server receiving these entries in a client certificate now rejects them as
unsolicited instead of as undecodable. When EncryptedExtensions confirms an
offered ALPS (0x44cd), the client sends its own EncryptedExtensions with empty
ALPS settings before its certificate and Finished. Certificate signature
verification, CertificateVerify, supported algorithms, default crypto
providers, ECH and QUIC code are otherwise exactly the official release. No
optional crypto features or dependency versions are changed by the local
patch.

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

Run the related transport/TLS/QUIC and profile/core tests (including the local
TLS 1.2/1.3 fingerprint handshakes), the pinned local REALITY reference, workspace fmt/check/clippy, and Linux/Windows transport
cross-checks. `spike-transport` tests exercise the public hook API rather than
claiming to run the unavailable upstream fixture suite.

For an upgrade, obtain the official crate and checksum, replace the retained
baseline, port only this patch, update UPSTREAM.json and the allowlist if needed,
review all differences, regenerate and verify the patch, and rerun those gates.
Consumer workspaces must point their root `[patch.crates-io].rustls` to this
directory and update their lockfile; patches in dependency manifests do not
propagate to their consumers.
