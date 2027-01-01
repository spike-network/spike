# Spike

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/spike-network/spike/actions/workflows/ci.yml/badge.svg)](https://github.com/spike-network/spike/actions/workflows/ci.yml)
[![Interoperability](https://github.com/spike-network/spike/actions/workflows/interop.yml/badge.svg)](https://github.com/spike-network/spike/actions/workflows/interop.yml)
[![Release](https://github.com/spike-network/spike/actions/workflows/release.yml/badge.svg)](https://github.com/spike-network/spike/actions/workflows/release.yml)

Spike runs Surge profiles on Linux without a desktop. Use it as an HTTP and
SOCKS5 proxy for individual apps or route gateway traffic through TUN or
TPROXY. The CLI and Control API let you check a profile, trace a routing
decision, and reload rules while connections stay open.

Spike also imports [Clash and mihomo YAML](docs/reference/surge-compatibility.md#yaml-配置clash--mihomo-格式)
and reports settings it skips or changes during conversion.

**Beta.** Before deploying, check [which settings take effect](docs/reference/surge-compatibility.md)
and [which protocols have interoperability tests](docs/reference/protocol-maturity.md).

## Try a routing rule

With [Spike installed](#install-spike), open a terminal in an empty directory.
This example uses two rules, no upstream account, and no root privileges.

```sh
cat > ./demo.conf <<'EOF'
[Rule]
DOMAIN,blocked.example.test,REJECT
FINAL,DIRECT
EOF

spike check -f ./demo.conf
spike run -f ./demo.conf --listen 127.0.0.1 --mixed-port 6152 \
  --api-socket "$PWD/demo.sock" --no-profile-watch
```

The check prints `./demo.conf: OK (0 warning(s))`. Leave the process running.
HTTP and SOCKS5 clients can both use `127.0.0.1:6152`. Only clients configured
to use the proxy send traffic through it.

In a second terminal, **in the same directory**, ask the running engine how it
would route two destinations. Neither command connects to the destination.

```sh
spike rule match blocked.example.test 443 --socket "$PWD/demo.sock"
spike rule match other.example.test 443 --socket "$PWD/demo.sock"
```

The first result includes the rule and its line number.

```text
rule: DOMAIN#0 (blocked.example.test) -> REJECT
rule-source: ./demo.conf:2
chain: REJECT
action: reject
```

The second reaches `FINAL,DIRECT` and prints `action: direct`. Press **Ctrl+C**
in the first terminal to stop Spike, or keep it running to [try a reload](#inspect-and-reload).

## Install Spike

**Linux binaries.** Download the x86_64 or aarch64 archive and `SHA256SUMS` from
the same [GitHub release](https://github.com/spike-network/spike/releases).
[Verify the archive](docs/guides/release.md#下载与验证) before extracting it.
Put the extracted `spike` binary on your `PATH`. The companion `spike-apply`
is for OpenWrt package integration. Archives ending in `-mimalloc` open new
connections faster and keep more memory after a burst;
[compare the two](docs/guides/release.md#选择内存分配器) before choosing one.

**Windows and macOS binaries.** Choose `pc-windows-msvc` or `apple-darwin`
from the [same release](https://github.com/spike-network/spike/releases).
Use `x86_64` for 64-bit Intel and AMD processors, or `aarch64` for Windows on
Arm and Apple silicon. Verify the archive, then extract `spike.exe` on Windows
or `spike` on macOS. Both CLIs include the web dashboard.

Stable builds use `vX.Y.Z`. GitHub marks beta builds (`vX.Y.Z-beta.N`) and
timestamped development builds as prereleases. Run `spike --version` to
compare the installed [release version and commit](docs/guides/release.md#发布通道).

**From source.** The repository pins Rust 1.100.1. Install Node.js 26 and npm
to build the bundled web dashboard. On Linux, with `~/.local/bin` on your
`PATH`, run the following commands.

```sh
git clone https://github.com/spike-network/spike.git
cd spike
cargo build --locked --release -p spike-app
install -Dm755 target/release/spike "$HOME/.local/bin/spike"
spike --version
```

Add `--no-default-features` to the build command to omit the JavaScript
scripting engine and jq. That build still includes the dashboard but rejects
profiles that need `[Script]` or jq body rewrites.

## Check your profile

Replace `./profile.conf` with your own file. Use `spike check -f ./config.yaml`
for a full YAML profile. Read the warnings against the original line numbers.
Spike cannot write section edits back to YAML.

| Task | Command |
| --- | --- |
| List active, partial, parse-only, and unsupported features | `spike check -f ./profile.conf --compat` |
| Fail CI on parse-only or unsupported features and warn on partial support | `spike check -f ./profile.conf --compat-strict --compat-partial warn` |
| Print the effective configuration with secrets redacted | `spike effective -f ./profile.conf` |
| Check host permissions, ports, and DNS | `spike doctor -f ./profile.conf` |

A profile can pass `check` even when a setting has no effect.
Use `--compat` to spot those settings before routing traffic through Spike.

For `run`, explicit flags take precedence over `SPIKE_*` environment variables,
then profile settings, then built-in defaults. Spike preserves `#!REQUIREMENT`
and `//!REQUIREMENT` without evaluating them. Linux skips lines marked
`#!MACOS-ONLY`, `#!IOS-ONLY`, or `#!TVOS-ONLY`.

## Inspect and reload

The demo disables automatic file watching so you can preview a change first.
Change `blocked.example.test` to `other.example.test` in `./demo.conf`, then run
these commands in the second terminal.

```sh
spike status --socket "$PWD/demo.sock"
spike reload --preview --socket "$PWD/demo.sock"
```

Look for `classification: hot_apply` and `restart_required: none` in the preview.
Apply the change and test the first destination again.

```sh
spike reload --socket "$PWD/demo.sock"
spike rule match blocked.example.test 443 --socket "$PWD/demo.sock"
```

The result should now be `action: direct`. New connections use the new rules.
Established connections keep their routes by default. If validation fails,
Spike keeps serving the previous configuration.

## Control API and web dashboard

Use `spike run --api-socket --no-api-tcp` to keep Unix socket access and its authentication while suppressing TCP control listeners set by the profile.

The demo uses a Unix socket with mode `0600`. To try the dashboard, stop
Spike with **Ctrl+C**, add this section to `./demo.conf`, then repeat the
`spike run` command. Open `http://127.0.0.1:16170/` on the same machine.

```ini
[General]
http-api = 127.0.0.1:16170
http-api-web-dashboard = true
```

The dashboard shows live connections. If your profile has policy groups or
external resources, you can switch policies and refresh individual resources.

This example has no password. Any local process can control the engine through
that TCP port. Use it only on a trusted machine. Remote access requires
authentication and should use TLS. Passwordless browser requests must come
from the same origin.

For deployment checks, pass the same `--listen`, port, `--api-listen`,
`--no-api-tcp` and Wi-Fi listener options to `spike doctor` that apply to
the running service. Use either `--api-listen` or `--no-api-tcp`.

Use `spike api-info` to inspect the **local binary**. Query `GET /spike/api`
for the **running instance**, `GET /spike/ready` for readiness, and
`GET /spike/metrics` for Prometheus. The [Control API reference](https://github.com/spike-network/spike/blob/main/docs/reference/control-api.md)
covers authentication, version negotiation, and connection timelines.

## Deploy on Linux

| Use case | Guide |
| --- | --- |
| Run a proxy under a dedicated service account | [systemd](docs/guides/systemd.md) |
| Mount a read-only profile in a container | [Containers](docs/guides/container.md) |
| Route host or gateway traffic through TUN or TPROXY | [Linux traffic capture](docs/guides/linux-capture.md) |
| Verify an upgrade and plan a rollback with Codex | [Deployment skill](https://github.com/spike-network/spike/blob/main/.agents/skills/spike-deploy/SKILL.md) |

Start with a loopback listener. A public proxy listener requires proxy
authentication or an explicit LAN restriction. TUN auto-routing and managed
TPROXY can change routes and firewall rules. Preview them with
`spike capture-plan -f ./profile.conf --json` or
`spike tproxy-plan -f ./profile.conf --json`. Include the startup gateway
interfaces and client CIDRs in both plans. For TUN, pass the device name, MTU
and `--tun-auto-route`. For TPROXY, pass `--mode` and any `--dns-redirect-port`.
Enable IP forwarding on a Linux gateway. On OpenWrt, when the init service
is configured to enable forwarding at startup, gateway preflight warns if a
required forwarding setting is currently off. An unreadable setting still
fails preflight. After startup, `spike doctor --gateway` requires forwarding
to be on.

Before redirecting IPv6 DNS, check both `gateway.ipv6_forwarding_enabled` (client
admission) and `gateway.capture_ipv6_enabled` (active capture) in `/spike/status`.

## Learn more

- [Documentation index](docs/README.md) · [Product scope](https://github.com/spike-network/spike/blob/main/docs/reference/feature-scope.md) · [Changelog](https://github.com/spike-network/spike/blob/main/CHANGELOG.md)
- [Rule evaluation](https://github.com/spike-network/spike/blob/main/docs/reference/routing.md) · [DNS](https://github.com/spike-network/spike/blob/main/docs/reference/dns.md) · [Smart policy selection](https://github.com/spike-network/spike/blob/main/docs/reference/smart-selection.md)
- [Contributing](https://github.com/spike-network/spike/blob/main/CONTRIBUTING.md) covers workspace crates, the API schema, and tests.

## License

MIT.
