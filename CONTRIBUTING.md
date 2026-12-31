# Contributing to Spike

Start with the [routing example](README.md#try-a-routing-rule) to see a request
decision from the CLI. To work on a library, build just that package. For
example, neither of these commands needs Node.js.

```sh
cargo build --locked -p spike-core --lib
cargo test --locked -p spike-profile
```

Use the Rust toolchain in [rust-toolchain.toml](rust-toolchain.toml). For the
CLI or the whole workspace, install Node.js 26 and npm as well. The
[application build script](crates/spike-app/build.rs) embeds the dashboard.

## Follow a request

Spike resolves includes and modules, validates the profile, and builds a
runtime snapshot. For each new connection, the router evaluates ordered rules
using the destination and DNS context. It resolves policy groups and any
underlying chain before opening a TCP stream or UDP session. The Control API
uses the same runtime state. Reload must validate a complete candidate before
replacing the active snapshot.

| If you are changing… | Start here |
| --- | --- |
| CLI flags or bundled assets | [spike-app](crates/spike-app) and [ui](ui) |
| Parsing and validation | [spike-profile](crates/spike-profile) |
| Physical file identity and access checks, including Windows DACLs | [spike-fs](crates/spike-fs) |
| Bounded reads, dependency fingerprints and checks before publishing edits | [spike-profile-files](crates/spike-profile-files) and [spike-editor](crates/spike-editor) |
| Persisted selections, device state and deferred fake-IP lease writes | [spike-state](crates/spike-state) |
| DNS, policy selection, Smart feedback, dialing and runtime metrics | [spike-core](src/runtime) |
| Shared streams, datagrams, TLS, socket options and retransmission sampling | [spike-transport](crates/spike-transport) |
| QUIC session reuse, datagrams, port hopping, Hysteria 2, TUIC and HTTP/3 CONNECT | [spike-quic](crates/protocols/spike-quic) |
| Embedded hosts and the C ABI | [spike-ffi](crates/spike-ffi) |
| OpenWrt configuration changes or Windows adapter ownership | [spike-apply](crates/spike-apply) or [spike-win-service](crates/spike-win-service) |

The [protocol crates](crates/protocols) for Shadowsocks, VMess, Snell,
Trojan and AnyTLS own their wire formats and session logic. Their only
workspace dependency is `spike-transport`. Core composes the outer transports
and manages runtime-scoped reuse, including the experimental
[AnyTLS CDN carrier](docs/reference/surge-compatibility.md#anytls-cdn-扩展非上游兼容承诺).
Keep test helpers behind development dependencies. Run a single package's
tests with a command such as `cargo test -p spike-anytls`.

## Maintain the Control API

[spike-control-types](crates/spike-control-types) defines the wire format.
[spike-control-client](crates/spike-control-client) implements a blocking
HTTP and Unix socket client independent of the engine and profile parser.
The client's `ControlGatewayPlan` and the runtime's `GatewayPlan` expose
the same JSON fields. Keep the existing runtime exports compatible.

The [JSON Schema](crates/spike-control-types/control-types.schema.json)
describes responses in draft 2020-12. Mark fields optional when the engine
can omit them. Test both crates and check for schema drift before updating
the [API reference](docs/reference/control-api.md).

```sh
cargo test -p spike-control-types -p spike-control-client
cargo test -p spike-control-types --features schema
```

For an intentional contract change, regenerate with
`SPIKE_BLESS_SCHEMA=1 cargo test -p spike-control-types --features schema`
and review the schema diff.

- [Local supervisors](docs/reference/control-api.md#local-supervisor-connections)
  can request a generation-bound `<socket>.client.json` at startup. Treat this
  mode-`0600` file as a secret. Clients must use the original socket credentials
  without rereading a changed profile or falling back to TCP.
- The private macOS dashboard listener reuses HTTP/1.1 connections for
  [authenticated refreshes](docs/reference/control-api.md#refresh-model).
  Embedded hosts pass connected raw-IP descriptors to
  `spike_runtime_attach_packet_tunnel`. The CLI rejects the removed
  `--packet-tunnel-socket` option.

## Change the dashboard

Library hosts supply static assets through `run_with_dashboard_assets`.
The `run` wrapper starts the engine without application assets.

- [Resource refreshes](ui/app/config/use-provider-resources.ts) run independently.
  Update All joins work in progress. Poll every 350 ms during updates and
  stop when idle. Retain up to 32 unresolved requests across dialog reopens.
  After three failed queries, retry the original status check without
  resubmitting the update. Show [success](ui/app/config/provider-feedback.ts) for
  three seconds only after activation.
- On a [profile list](ui/app/config/dashboard-config.tsx) read failure, retain the
  last list and disable switching until a retry succeeds. Clear it on a
  connection change and discard late responses.
- [Overview](ui/app/dashboard-overview.tsx) separates HTTP connectivity from
  readiness. Decode a readiness report even on HTTP 503. Preserve errors
  from other API calls.

## Check a change

Use synthetic fixtures such as `blocked.example.test` and `192.0.2.1`.
Keep live profiles, credentials and subscription URLs out of the repository.
Test that exports, effective diffs and logs redact secrets, including
credentials in listener settings and comments on those lines. Preserve TLS
verification by default. Reject unknown policies, invalid chains and
unsupported UDP combinations without silently routing through `DIRECT`.

Run the checks that cover your change. Before committing, run formatting
and Clippy across the workspace.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

For a full local test run, use the CI profile and run doctests separately.

```sh
cargo nextest run --workspace --profile ci --all-features
cargo test --workspace --doc --all-features
```

Without nextest, use `cargo test --workspace --all-targets --all-features`
for the first command. Ordinary tests run without public network access.
[Interoperability and soak tests](docs/guides/interop-testing.md) and
[privileged capture tests](docs/guides/linux-capture.md) require separate
setup. CI and interoperability workflows run on demand. Canonical version
tags also trigger the [release workflow](docs/guides/release.md).
