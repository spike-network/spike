# Spike

[English](README.md) | [简体中文](README.zh-CN.md)

[![CI](https://github.com/spike-network/spike/actions/workflows/ci.yml/badge.svg)](https://github.com/spike-network/spike/actions/workflows/ci.yml)
[![Interoperability](https://github.com/spike-network/spike/actions/workflows/interop.yml/badge.svg)](https://github.com/spike-network/spike/actions/workflows/interop.yml)
[![Release](https://github.com/spike-network/spike/actions/workflows/release.yml/badge.svg)](https://github.com/spike-network/spike/actions/workflows/release.yml)

Spike is a Linux-first, headless runtime for Surge profiles. It turns an existing profile into an operational proxy engine for servers, containers, CI, and gateways, with CLI and Control API as first-class interfaces.

> **Status: Beta prerelease.** `0.1.0-beta.3` is the current public qualification release. The Linux data plane and documented outbound protocols have extensive automated and interoperability coverage, but production deployments must still treat the compatibility and maturity reports as the source of truth.

## Why Spike

- Reuse Surge profiles without introducing a second policy format.
- Run explicit HTTP, SOCKS5, or mixed proxies as an unprivileged service.
- Capture Linux traffic through dual-stack TUN or TPROXY when explicitly enabled.
- Operate through stable JSON, a Unix socket or authenticated TCP Control API, structured logs, readiness, metrics, and transactional reload.
- Fail visibly when a parsed capability is partial, parse-only, unsupported, unsafe, or requires restart.

Spike does not aim to reproduce a desktop application. A tray, menu bar, mobile client, system proxy manager, and cross-platform GUI are outside the product scope.

## Capabilities

| Area | Current scope |
|------|---------------|
| Profile | Parsing, validation, local/remote includes, modules, rulesets, providers, effective configuration, and compatibility reporting |
| Routing | Ordered rules, DNS-aware matching, policy groups, automatic probing, manual overrides, nested underlying policies, and route explanation |
| Inbound | HTTP, SOCKS5, mixed, MTProto, DNS hijack, Linux TUN, Linux TPROXY, gateway forwarding, and configured TCP forwarding |
| Outbound | Direct/reject policies and the supported proxy, tunnel, encrypted DNS, and userspace network protocols listed in the maturity matrix |
| Operations | Status, readiness, reload preview, connections, groups, policies, DNS, providers, logs, metrics, throughput tests, and embedded dashboard |
| Deployment | Static Linux x86_64/aarch64 archives, hardened systemd assets, and a non-root container image |

Detailed claims live in [Profile compatibility](docs/reference/surge-compatibility.md) and [protocol maturity](docs/reference/protocol-maturity.md). Syntax acceptance alone does not imply runtime support.

## Quick start

Build requirements are Rust 1.100.1 and Node.js 26. The embedded dashboard is compiled by `build.rs`.

```bash
cargo build --locked --release

# Validate syntax and report the runtime effect of every used capability.
target/release/spike check \
  -f testdata/fixtures/synthetic/run-mvp.conf \
  --compat

# Start an explicit mixed proxy in the foreground.
target/release/spike run \
  -f testdata/fixtures/synthetic/run-mvp.conf \
  --mixed-port 6152

curl --proxy http://127.0.0.1:6152 https://example.com/
```

Use `spike help` and `spike <command> --help` for the complete current CLI. The README intentionally stays focused on installation, safety, and the main operating paths.

## Install

### GitHub Release

Canonical tags publish static archives for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`. Download the archive and release metadata from [GitHub Releases](https://github.com/spike-network/spike/releases), verify the matching SHA-256 entry, and pin an explicit version in deployment automation.

See [Linux release artifacts](docs/guides/release.md) for archive contents, verification, and maintainer workflow.

### From source

```bash
git clone https://github.com/spike-network/spike.git
cd spike
cargo build --locked --release
target/release/spike --version
```

Source builds also require Node.js 26 because the web dashboard is embedded in the binary.
JavaScript scripting and jq body rewriting are included by default. Constrained deployments that
use neither capability may omit QuickJS, jaq, and their transitive dependencies with
`cargo build --locked --release --no-default-features`. A profile that configures `[Script]` or a
jq body rewrite is rejected explicitly by such a build.

The `spike-app` package owns the CLI, `crates/spike-app/build.rs`, and embedded UI assets;
`spike-core` and `spike-profile` are standalone libraries and can be built or tested without
Node/npm (`cargo build -p spike-core --lib`, `cargo test -p spike-profile`). Library callers that
enable the dashboard provide their static payloads with `run_with_dashboard_assets`; `run` remains
the compatibility wrapper for callers that do not embed application assets.

The dashboard's External Resources manager refreshes rows independently. Update All
joins resources already updating and remains available while any row is idle. Rows
show queued/download/activation progress from Core, keep each resource's last error,
and flash Updated for three seconds only after successful activation. Inventory polling
runs at 350 ms while work is active and stops when idle; flash expiry uses a local timer.
Up to 32 unresolved request references survive closing/reopening the dialog. After three
task-query failures, Check status resumes the original query without starting another update.
Task totals are omitted because overlapping requests share resources.

Profile-list read failures retain the current connection's last successful list
and show a read-only retry action. Profile switching stays disabled until the
list is readable again. Connection changes clear old inventory and discard late
responses from previous reads.

Overview also displays Core readiness separately from HTTP connectivity, including
ready/degraded/not-ready status, per-check reason codes and active/expected counts.
The readiness endpoint's HTTP 503 report is decoded without treating ordinary API
errors as success; unsupported or unreadable checks have an explicit status retry.

`spike-control-types` contains the versioned Control API data contracts, and
`spike-control-client` provides the blocking HTTP/Unix-socket client without
depending on core or profile parsing. Test them independently with
`cargo test -p spike-control-types -p spike-control-client`. Existing
`spike_core::runtime` DTO exports remain supported, and their legacy status keeps
the runtime `GatewayPlan`. Core does not depend on the client; Rust callers use
`spike-control-client`, whose status returns `ControlGatewayPlan` with the same
JSON fields and no runtime compilation methods.

The private macOS Dashboard listener supports HTTP/1.1 connection reuse for
[authenticated refresh polls](docs/reference/control-api.md#refresh-model).
Standalone Control API listeners retain their existing connection behavior.

Clients outside Rust should derive or check their decoders against
`crates/spike-control-types/control-types.schema.json`, a JSON Schema (draft
2020-12) generated from those types under the optional `schema` feature. It
describes the JSON Core sends, so fields Core may omit are optional. A test
fails when it is stale; regenerate it with
`SPIKE_BLESS_SCHEMA=1 cargo test -p spike-control-types --features schema`.

`spike-transport` owns shared stream/datagram I/O, physical socket settings,
TLS, and TCP retransmission sampling. Run `cargo test -p spike-transport` without
Node/npm or the core protocol stack. DNS resolution, routing, Smart feedback,
and runtime policy selection remain in core; QUIC-specific adapters are provided
by `spike-quic`, with existing core transport paths kept as compatibility
exports. Its `test-support` feature is enabled by core's development dependency
only, not ordinary application builds.

`spike-shadowsocks` owns Shadowsocks framing, cryptography, stream wrappers, and
UDP sessions. Its only workspace dependency is `spike-transport`; core retains
physical dialing, simple-obfs orchestration, and compatibility reexports. Run
`cargo test -p spike-shadowsocks` to test the protocol crate independently.

`spike-vmess` owns VMess framing, cryptography, and stream state machines. Its
only workspace dependency is `spike-transport`; core retains physical dialing,
TLS/WebSocket wrapping, and UDP orchestration. Run `cargo test -p spike-vmess`
to test the protocol crate independently.

`spike-snell` owns Snell framing, cryptography, and protocol clients. Its only
workspace dependency is `spike-transport`; core retains physical dialing,
obfuscation wrapping, and v6 connection reuse. Run `cargo test -p spike-snell`
to test the protocol crate independently.

`spike-trojan` owns Trojan authentication, framing, and UDP packet codec. Its
only workspace dependency is `spike-transport`; core retains physical dialing,
TLS/WebSocket wrapping, and UDP orchestration. Run `cargo test -p spike-trojan`
to test the protocol crate independently.

`spike-anytls` owns AnyTLS authentication, multiplexed sessions, stream
framing, backpressure, and UoT packet codec. Its only workspace dependency is
`spike-transport`; core retains TLS/physical dialing, session pooling, and
runtime scope/metrics. Run `cargo test -p spike-anytls` to test the protocol
crate independently.

The optional AnyTLS CDN carrier (`obfs=wss-tls`, `obfs-host`, `obfs-uri`) is
core-owned and experimental. It adds verified TLS and WebSocket outside the
existing TLS/AnyTLS stream; see the [field contract and limitations](docs/reference/surge-compatibility.md#anytls-cdn-扩展非上游兼容承诺).

`spike-state` owns profile-scoped selection, group, device, and fake-IP
persistence, including schema handling and deferred lease writes. It depends on
`spike-profile` for shared device validation and atomic-file cleanup; core retains
store assembly and application of restored state to runtime policy and DNS.
Run `cargo test -p spike-state` to test persistence independently of the app and UI.

`spike-fs` owns the private-file primitives shared by the identity stores and
profile file transactions: physical file identities, owner-only opens and
checks, and the Windows owner and DACL helpers behind them. It has no workspace
dependencies. Run `cargo test -p spike-fs` to test it independently.

`spike-profile-files` owns the profile file layer below the runtime: bounded
reads of profiles and their local dependencies, content and identity
fingerprints, and the checks that bind a native source edit to the files it was
planned against. It depends only on `spike-profile` and `spike-fs`. Run
`cargo test -p spike-profile-files` to test it independently.

`spike-quic` owns shared QUIC session/cache telemetry, datagram adapters,
obfuscation, port hopping, CONNECT-UDP framing helpers, and the Hysteria2,
TUIC, and HTTP/3 CONNECT drivers. Core retains resolver installation, policy
selection, runtime scope, metric registries, and DNS request ownership. Run
`cargo test -p spike-quic` to test the QUIC crate independently.

## Deploy

| Mode | Recommended use | Guide |
|------|-----------------|-------|
| systemd | Long-running explicit proxy on a Linux host | [systemd deployment](docs/guides/systemd.md) |
| Container | Read-only, non-root explicit proxy or isolated capture namespace | [Container deployment](docs/guides/container.md) |
| Linux TUN/TPROXY | Host or gateway traffic capture with explicit ownership and rollback | [Linux capture](docs/guides/linux-capture.md) |
| Codex-assisted deployment | Preflight, artifact verification, atomic remote upgrade, readiness, and rollback | [`spike-deploy` skill](.agents/skills/spike-deploy/SKILL.md) |

Start with explicit proxy mode. TUN auto-route and managed TPROXY modify kernel networking and must be deliberate opt-ins. Spike never changes host forwarding sysctls and only rolls back resources owned by the current instance.

macOS embedded hosts attach connected raw-IP descriptors through `spike_runtime_attach_packet_tunnel`. The former `--packet-tunnel-socket` CLI option and non-null `packet_tunnel_socket` embedded configuration are rejected during validation; the standalone CLI does not activate Network Extensions.

## Validate a profile before running it

```bash
# Reject parse-only and unsupported capabilities; report partial ones.
spike check -f profile.conf \
  --compat-strict \
  --compat-partial warn

# Print the redacted resolved configuration and deployment directories.
spike effective -f profile.conf

# Diagnose listeners, permissions, DNS, certificates, and Linux capture needs.
spike doctor -f profile.conf
spike doctor -f profile.conf --gateway --json

# Preview the normalized capture plan without changing the host.
spike capture-plan -f profile.conf --json
spike tproxy-plan -f profile.conf --json
```

`#!REQUIREMENT` and `//!REQUIREMENT` are currently preserved but not evaluated. Do not rely on them to isolate entries that would be unsafe on Linux. `#!MACOS-ONLY`, `#!IOS-ONLY`, and `#!TVOS-ONLY` are evaluated for the current platform: Linux and Windows skip lines with any of them, and macOS keeps only `#!MACOS-ONLY` lines.

## Run and operate

An unprivileged explicit proxy with a local Control API:

```bash
spike run \
  -f profile.conf \
  --mixed-port 6152 \
  --api-socket \
  --log-format json

spike status --socket --json
spike group list --socket
spike connection watch --socket --json
spike dns query example.com --socket --json
spike reload --preview --socket --json
spike reload --socket
```

Startup option precedence is:

```text
explicit CLI > SPIKE_* environment > Profile > built-in default
```

Environment variables affect `run` only. They do not silently alter `check`, `effective`, `doctor`, or other offline commands.

The default Unix socket is local and mode `0600`. An unauthenticated TCP Control API is accepted only on loopback; non-loopback and wildcard binds require authentication. Public data listeners likewise require shared proxy authentication or the explicit LAN restriction.

Local supervisors can opt into `run --api-socket --api-client-config
--api-client-generation startup-1`. Core writes `<socket>.client.json` with the
actual startup credentials and process namespace, mode `0600`; treat it as a secret.
Use `status --client-config /run/spike/control.sock.client.json
--client-generation startup-1 --json` when the configured runtime directory is
`/run/spike`. The client does not reparse a changed Profile or fall back to TCP.
See [local supervisor connections](docs/reference/control-api.md#local-supervisor-connections)
for lifecycle, compatibility and cleanup details.

Browser requests to an unauthenticated TCP Control API must be same-origin
(scheme, host, and port); cross-origin and opaque (`Origin: null`) requests are
rejected. Native clients without an Origin header remain supported. Configure a
control password for cross-origin dashboards or browser extensions.

Native API version negotiation is documented in [Control API](docs/reference/control-api.md).
`spike api-info` prints the local binary's API and feature inventory as JSON,
without starting or contacting a daemon. Query `GET /spike/api` separately when
checking the capabilities of an already-running process after a binary upgrade.

## Data path

```text
Profile -> parse/include/module -> validate/compat -> RuntimeSnapshot
        -> inbound/capture -> DNS + ordered Router -> Policy Group
        -> underlying chain -> outbound TCP/PolicyDatagram -> relay/statistics

Control API -> the same snapshot and runtime state
Reload      -> build and validate a candidate -> atomic swap or retain old state
```

Policy changes apply to new connections. Existing connections keep their established chain unless an explicit control action requests active-route retesting.

Connection snapshots include a bounded `timeline` with measured phase durations
and lifecycle events for diagnostics. See [connection timelines](docs/reference/control-api.md#connection-timelines)
for timing boundaries and coverage.

## Security model

- TLS certificate verification is enabled by default.
- Remote resources enforce SSRF, redirect, timeout, and size boundaries; public origins require HTTPS except for rule and policy lists.
- Credentials, private keys, authentication headers, and sensitive remote URL components are redacted from effective configuration, API output, and normal logs.
- Profile exports and the effective profile diff mask the `[General]` control API keys (`http-api`, `external-controller-access`), listener credentials (`http-listen`, `socks5-listen`), and `wifi-access-http-auth`; listen addresses stay readable and trailing comments on those lines are dropped.
- Reload builds a complete candidate snapshot before switching; a failed candidate leaves the active snapshot serving traffic.
- TUN routes, nftables state, sockets, temporary files, and child processes are owner-scoped and cleaned up transactionally where the platform permits.
- `DIRECT` fallback is never used to hide an unknown policy, invalid chain, authentication failure, or unsupported UDP composition.

Review [feature scope](docs/reference/feature-scope.md), [systemd hardening](docs/guides/systemd.md), and [Linux capture ownership](docs/guides/linux-capture.md) before exposing listeners or enabling privileged capture.

## Documentation

| Topic | Document |
|-------|----------|
| Documentation index | [docs/README.md](docs/README.md) |
| Product scope and non-goals | [docs/reference/feature-scope.md](docs/reference/feature-scope.md) |
| Profile behavior and limitations | [docs/reference/surge-compatibility.md](docs/reference/surge-compatibility.md) |
| Protocol support and evidence | [docs/reference/protocol-maturity.md](docs/reference/protocol-maturity.md) |

## Development

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo nextest run --workspace --profile ci --all-features
cargo test --workspace --doc --all-features
```

Use `cargo test --workspace --all-targets --all-features` when `cargo-nextest` is unavailable. Ordinary tests do not require public network access or real proxy credentials. Reference interoperability, privileged Linux capture, and soak suites are opt-in and documented separately.

The regular CI and interoperability workflows are intentionally manual. Tag-driven release validation remains automatic for canonical `v*` tags.
