# Protocol interoperability testing

## Local VLESS REALITY reference

[VLESS REALITY](vless-reality.md#验证边界) documents the pinned Xray `v26.11.9`
binary hashes and opt-in test command. The test creates loopback-only cover TLS
and TCP/UDP echo endpoints, allows only loopback reference egress, checks direct
and preconnected streams, and rejects incorrect public keys and short IDs.
It runs once with the default Apple 26 template and once with Chromium 155.
Default unit tests additionally verify the exact Apple 26 and Chromium 155 ClientHellos and
authentication AAD, hybrid KEM agreement, certificate rejection and cancellation.
The manual interop workflow's harness job downloads the SHA-256-pinned Linux
reference and runs this case; it is not part of ordinary tests and is not a
long-duration or public-endpoint qualification.

## Local AnyTLS CDN contract checks

`cargo test -p spike-profile anytls` checks the two-line mixed raw provider fixture
in `crates/spike-profile/src/profile/proxy_schema/anytls-raw-provider.txt`.
It preserves the exported IP, inner SNI, mock credential and complete query.
`cargo test -p spike-core --lib anytls` covers runtime/effective/compat wiring,
scoped pooling and local nested TLS/WebSocket/AnyTLS TCP and UoT wire peers.
The peer uses generated test-only trust roots on both TLS layers; production's
outer layer still uses normal trust roots and cannot inherit inner skip/pin/client
identity settings. `cargo test -p spike-core --lib outbound::ws::tests` covers
incremental framing, control replies, bounded buffers, cancellation and flush.
These tests make no external requests and do not qualify real CDN interoperability
or replace the existing pinned plain AnyTLS reference/soak suite.

> External-reference tests are opt-in and ignored by default. The ordinary unit/integration suite never pulls images, downloads tools, or requires public network access.

Spike runs external reference servers in dedicated Linux CI jobs. Most suites use the shared Docker harness: images must carry both a readable version tag and a `sha256` digest; service startup uses `--pull never`, loopback-only ephemeral host ports, log capture, and forced cleanup. The MASQUE suite combines the upstream proxy command with a repository fixture built from the same exact Go module version; both binaries have their embedded module checksum verified before startup.

## Run the harness smoke test

Validate the local image inventory and harness code without starting Docker:

```bash
cargo test --package spike-app --features interop-tests --test interop_harness
```

Run the ignored Docker smoke test. Without `SPIKE_INTEROP_ALLOW_PULL=1`, the digest-pinned image must already exist locally.

```bash
SPIKE_INTEROP_ALLOW_PULL=1 \
  cargo test --package spike-app --features interop-tests --test interop_harness \
  docker_harness_allocates_ports_captures_logs_and_cleans_up \
  -- --ignored --exact --nocapture
```

The smoke test starts the official Nginx `1.27.5-alpine` Linux/amd64 image pinned in [`testdata/interop/images.json`](../../testdata/interop/images.json), discovers Docker-assigned ports, makes a real HTTP request, writes diagnostics under `target/interop-logs`, and verifies container removal.

Run the HTTP(S) and SOCKS5(-TLS) suite against GOST `3.2.6`:

```bash
SPIKE_INTEROP_ALLOW_PULL=1 \
  cargo test --package spike-app --features interop-standard-proxy --test interop_standard_proxy \
  http_and_socks5_reference_servers_interoperate \
  -- --ignored --exact --nocapture
```

This suite creates an IPv6-enabled private bridge, starts a dual-stack Nginx origin, four authenticated GOST listeners, and a fifth HTTPS listener that requires a generated client certificate. It covers domain, IPv4 and IPv6 targets, successful TCP relay, SOCKS5 and SOCKS5-TLS UDP relay, bad credentials, unreachable targets, untrusted TLS certificates, a runtime-generated PKCS#12 `[Keystore]` identity, and rejection when the client certificate is absent, without contacting a public target.

Run the Shadowsocks suite against `shadowsocks-rust` `v1.24.0`, shadowsocks-libev `v3.3.5`, sing-box `v1.13.12`, and simple-obfs `0.0.2`:

```bash
SPIKE_INTEROP_ALLOW_PULL=1 \
  cargo test --package spike-app --features interop-shadowsocks --test interop_shadowsocks \
  shadowsocks_2017_2022_and_simple_obfs_interoperate \
  -- --ignored --exact --nocapture
```

The suite exercises eight AEAD-2017/AEAD-2022 methods, including `aes-192-gcm`, all eleven legacy stream methods, and passwordless `none` over TCP and UDP. It also configures an AES-128-GCM 2022 server with an independent user key and verifies the multi-user extensible identity header over both transports. Most cases run against `shadowsocks-rust`; XChaCha20-Poly1305 runs against sing-box, while Salsa20 and legacy ChaCha20 run against shadowsocks-libev because current `shadowsocks-rust` no longer provides those methods. TCP targets a private Nginx origin; UDP traverses Spike's SOCKS5 `UDP ASSOCIATE` inbound and the reference server to a host-side echo socket. Separate `obfs=http` and `obfs=tls` cases run through the pinned simple-obfs server. The same job compiles a standalone SIP003 process, verifies the standard environment and opaque option string, and runs TCP round-trips both directly and through a Spike underlying-policy bridge. No public traffic target or real proxy credential is used.

Run the ShadowTLS suite against the official `shadow-tls v0.2.25` image:

```bash
SPIKE_INTEROP_ALLOW_PULL=1 \
  cargo test --package spike-app --features interop-shadow-tls --test interop_shadow_tls \
  shadow_tls_v2_v3_auth_and_tcp_interoperate \
  -- --ignored --exact --nocapture
```

The suite runs v2 and v3 strict servers in front of a pinned Shadowsocks reference server. A separate TLS endpoint supplies the camouflage handshake, while the protected target remains on the private Docker network. It verifies an HTTP round-trip through the complete Spike → ShadowTLS → Shadowsocks chain and proves that a wrong ShadowTLS password cannot reach the target. For v2, authentication happens on the first application-data record, so the negative assertion checks target isolation rather than requiring the preceding CONNECT response itself to fail.

Run the SSH suite against OpenSSH `10.3p1` in the digest-pinned LinuxServer image:

```bash
SPIKE_INTEROP_ALLOW_PULL=1 \
  cargo test --package spike-app --features interop-ssh --test interop_ssh \
  ssh_password_key_pin_reuse_idle_and_underlying_interoperate \
  -- --ignored --exact --nocapture
```

The suite enables only OpenSSH `direct-tcpip` forwarding and keeps the HTTP origin on a private Docker network. It verifies password and generated OpenSSH Ed25519-key authentication, exact server public-key pin rejection, eight concurrent target channels multiplexed on one SSH session, recovery in the same Spike process after the supervised OpenSSH daemon restarts, an active channel surviving the idle timeout, idle session replacement, and an SSH session established through an authenticated Spike HTTP `underlying-proxy`. All credentials and keys are generated or synthetic test values.

The opt-in SSH endurance case runs concurrent direct and chained channels for the configured soak duration. Resource sampling starts after warmup and includes repeated reference-daemon recovery, a continuously active channel, and final idle-session replacement before the final marker.

The editor's unsaved encrypted private-key path also has a separate local smoke
test. Explicitly supply an OpenSSH `10.3p1` `sshd` executable and a local account
that the temporary daemon may authenticate:

```bash
SPIKE_EDITOR_SSHD=/usr/sbin/sshd SPIKE_EDITOR_SSH_USER="$(id -un)" \
  cargo test --package spike-core --features interop-ssh --lib \
  editor_ssh_encrypted_draft_interoperates_with_local_openssh -- --ignored
```

The matrix covers Ed25519, ECDSA P-256/P-384/P-521 and RSA client keys, each
encrypted with the draft Keystore password. This test creates a loopback-only
daemon with temporary host/authorized keys,
disables password authentication and shell sessions, and restricts forwarding to
its temporary HTTP origin. The editor must use the encrypted Keystore draft,
complete two HEAD rounds, retire the target channel and private storage, and
leave saved files and the active snapshot unchanged. It does not change system
SSH configuration or authorized keys. This manually selected local binary is
not the digest-pinned Docker CI reference or an endurance/GUI acceptance gate.

Run the WireGuard suite against LinuxServer WireGuard `1.0.20260223-r0-ls120`:

```bash
SPIKE_INTEROP_ALLOW_PULL=1 \
  cargo test --package spike-app --features interop-wireguard --test interop_wireguard \
  wireguard_tcp_udp_dns_auth_and_underlying_interoperate \
  -- --ignored --exact --nocapture
```

The suite generates client, server, and preshared keys at runtime, starts an isolated kernel WireGuard reference interface with `NET_ADMIN`, and keeps the HTTP origin and DNS resolver on a private Docker network. It verifies TCP by hostname and IP, SOCKS5 UDP relay, DNS resolution inside the tunnel, IPv4 and IPv6 1300-byte UDP payloads that exceed the 1280-byte tunnel MTU, rejection of an unknown client key, live endpoint DNS replacement with encrypted traffic moving to the rebuilt transport socket, and encrypted WireGuard datagrams transported through a pinned Shadowsocks reference server. No host route or persistent WireGuard interface is created by Spike.

The opt-in WireGuard endurance case keeps direct and chained Spike instances with independent client identities alive in one resource window. The direct instance first migrates its endpoint from IPv4 to IPv6; it then runs alongside the chained instance under concurrent TCP, UDP, DNS, multi-peer, and fragmented-datagram traffic through the configured duration before recording the final process metrics. Release qualification uses a 300-second warm-up followed by a one-hour measurement window; the completed gate returned file descriptors and OS tasks to baseline and kept per-process RSS growth within the configured limit.

Run the Tailscale suite against official Tailscale `v1.102.2` and Headscale `0.28.0`:

```bash
SPIKE_INTEROP_ALLOW_PULL=1 \
  cargo test --package spike-app --features interop-tailscale --test interop_tailscale \
  tailscale_tcp_udp_magic_dns_auth_and_restart_interoperate \
  -- --ignored --exact --nocapture
```

The test creates an isolated tailnet and all authentication keys at runtime. A kernel-TUN official Tailscale container supplies the reference peer, a checksum-verified official `derper` provides the private relay, and Spike extracts the matching official `tailscale` and `tailscaled` binaries and runs its own private userspace-networking instance without modifying host routes. The suite verifies TCP by tailnet IPv4 and MagicDNS, SOCKS5 UDP relay, an approved `advertise-exit-node=true` Spike node whose DNS answers reach the reference peer that uses it as exit node, invalid-auth rejection, and persistent identity across a complete Spike process restart. The exit-node DNS case resolves a Docker alias that only the peer's own resolver knows, so it requires the runner's system resolver to answer that single-label name with NXDOMAIN rather than SERVFAIL.

The opt-in soak registry replaces that smoke case with `tailscale_userspace_endurance`. It builds the official `derper` from the checksum-verified `tailscale.com v1.102.2` module, forces both peers through the local DERP region, and additionally covers concurrent TCP/UDP, an approved automatic exit node targeting the synthetic `203.0.113.0/24` range, daemon crash/rebuild without a second identity, idle teardown, and complete child/socket/auth-file cleanup. The soak bundle builder pins Go and embeds the provenance-checked helper so remote runners do not compile it. Go `1.26.3` or newer is required only when an unbundled runner must build `derper`; `SPIKE_INTEROP_TAILSCALE_DERPER` may point at a separately provenance-checked binary.

Run the External policy suite against GOST `3.2.6`:

```bash
SPIKE_INTEROP_ALLOW_PULL=1 \
  cargo test --package spike-app --features interop-external --test interop_external \
  external_tcp_udp_restart_and_shutdown_interoperate \
  -- --ignored --exact --nocapture
```

The Linux-only test extracts the digest-pinned GOST executable, then launches it through an External policy wrapper whose one-second delay exercises Spike's 500 ms listener retry loop. Private host TCP/UDP echo servers verify loopback SOCKS5 CONNECT and UDP ASSOCIATE. The test terminates GOST, proves the next policy use creates a new process, then gracefully stops Spike and verifies that the external child is gone. Process output and Spike logs are retained as CI artifacts; no public traffic target or credential is used.

The opt-in registry replaces that smoke case with `external_supervisor_endurance` and adds a separate `external_port_conflict_fails_without_leaks` result row. The supervisor case repeats concurrent TCP/UDP batches while force-killing several GOST generations, verifies one child per policy, bounds Spike's FD growth, and checks process-group descendants, private logs, and runtime artifacts after shutdown. The port-conflict case proves a preoccupied loopback listener fails before an executable is started or an artifact is created.

Run the Trojan suite against Trojan-Go `v0.10.6`:

```bash
SPIKE_INTEROP_ALLOW_PULL=1 \
  cargo test --package spike-app --features interop-trojan --test interop_trojan \
  trojan_tls_udp_websocket_auth_and_certificate_interoperate \
  -- --ignored --exact --nocapture
```

The suite exercises TCP and UDP through both direct TLS and WebSocket transports. Its TLS-over-HTTP-underlying path also covers 16 concurrent TCP tunnels, eight concurrent UDP associations, a live stream across a 30-second CI idle window, and recovery in the same Spike process after the reference server restarts. It also proves that a wrong password cannot reach the private Nginx origin and that certificate verification rejects the fixture's self-signed certificate. The checked-in certificate and private key are intentionally public, synthetic test fixtures and must never be used for deployment.

Trojan WebSocket fixtures also supply pipe-separated custom Host, X-Mock and Cookie headers, with a literal semicolon inside Cookie. The loopback handshake unit test separately asserts exact field order, duplicate field preservation and one overridden Host; reference round-trips alone do not prove those wire details.

VMess supplies the same custom fields and has an independent `vmess_websocket_custom_headers_interoperate` case for AEAD and legacy WebSocket TCP round-trips against the pinned V2Fly reference. Run it with `cargo test --package spike-app --features interop-vmess --test interop_vmess vmess_websocket_custom_headers_interoperate -- --ignored --exact --nocapture`. This focused case does not replace the broader UDP, underlying and recovery suite.

The opt-in soak registry uses the dedicated `trojan_tcp_udp_endurance` case rather than replaying this smoke test. It repeats configurable concurrent TCP and UDP batches across direct TLS, WebSocket, and HTTP-underlying transports, holds a live tunnel across the configured idle window, restarts both reference transports and the underlying proxy, and verifies recovery through the same Spike processes.

Additional dedicated jobs currently cover these implementations:

| Spike type | Reference | Current reference evidence |
|------------|-----------|--------------------------------|
| ShadowTLS wrapper | official `shadow-tls v0.2.25` | v2 and v3 strict camouflage handshake, Shadowsocks inner TCP round-trip, and wrong-password origin isolation |
| `ssh` | OpenSSH `10.3p1` | Password and OpenSSH private-key auth, server public-key pin rejection, eight concurrent `direct-tcpip` channels on one session, same-process recovery after server restart, active-channel survival plus idle replacement, and HTTP underlying chaining |
| `wireguard` | LinuxServer WireGuard `1.0.20260223-r0-ls120` | Runtime-generated key/PSK authentication, userspace TCP and UDP, tunneled DNS, IPv4/IPv6 outbound fragmentation of 1300-byte UDP payloads, unknown-client rejection, live endpoint DNS replacement, session reuse across flows, and Shadowsocks datagram underlying chaining. Its opt-in endurance case routes TCP/fragmented UDP and DNS through separate peers, repeats direct and chained workloads, and rechecks IPv4-to-IPv6 endpoint replacement |
| `tailscale` | official Tailscale `v1.102.2` + Headscale `0.28.0` | Runtime-created isolated tailnet, userspace TCP and UDP, MagicDNS, invalid-auth rejection, persistent identity, and process restart. Its opt-in endurance case adds forced local DERP relay, automatic exit-node routing, concurrent workloads, daemon crash and idle recovery, and exact process/runtime artifact cleanup |
| `external` | GOST `3.2.6` | Ordered arguments, delayed on-demand process startup, TCP/UDP loopback SOCKS5 relay, process-exit restart, private log capture, and child cleanup on Spike shutdown. Opt-in endurance adds concurrent TCP/UDP, repeated forced crashes, fail-fast port conflict, bounded FD growth, one process per policy, and process-group/log/runtime-artifact cleanup |
| `vmess` | V2Fly Core `v5.41.0` + GOST `3.2.6` | AEAD and deprecated legacy MD5/AES-CFB authentication (including the Surge default); plain TCP, independent TCP+TLS and TLS WebSocket transports; TCP/UDP payloads, 16 concurrent TCP streams alongside 8 concurrent UDP sessions, a live stream across a 30-second CI idle window, wrong UUID and untrusted-certificate isolation, a new connection after close, TCP plus UDP-over-TCP through an HTTP underlying policy, and recovery in the same Spike process after the reference server is replaced |
| `hysteria2` | Hysteria `v2.11.0` + shadowsocks-libev `v3.3.5` | Plain/Salamander TCP and UDP, TCP/UDP through a Shadowsocks datagram underlying policy, wrong password, certificate rejection, three successive TCP dials sharing one authenticated QUIC session, automatic session rebuild in the same Spike process after a server restart, a separate Spike process establishing a new session, and one live TCP tunnel plus repeated UDP sessions surviving 30 one-second-spaced checkpoints during repeated rotations across two relay ports |
| `h2-connect` | GOST `3.2.6` + independent Go `1.26.5` HTTP/2 wire fixture using `x/net/http2/hpack v0.55.0` | TLS/ALPN h2 CONNECT, Basic auth, untrusted-certificate rejection, custom headers, direct session reuse with atomic `max-streams` capacity under an eight-tunnel concurrent batch, a live tunnel completing requests across a 30-second CI idle window, session rebuild in the same Spike process after a server restart, plus parallel tunnels through an HTTP underlying policy. CONNECT-UDP separately covers SETTINGS_ENABLE_CONNECT_PROTOCOL negotiation, RFC 9298 request pseudo-headers/path, Basic rejection, two targets on one session, fragmented DATAGRAM capsules, missing-setting failure, and replacement after server restart |
| `snell` | Mihomo `v1.19.29` + OpenSnell `1.0.3` + official `snell-server v6.0.0rc` + GOST `3.2.6` + shadowsocks-libev `v3.3.5` | v1-v6 TCP, v3-v6 UDP-over-TCP, v1-v3 HTTP/TLS obfs, v4/v5 HTTP obfs, v5 automatic QUIC Proxy Mode both directly and through a Shadowsocks UDP underlying policy, v5 stream-only-underlying UoT fallback, split TCP/UDP listeners through `udp-port`, v1-v5 chained TCP/UDP through HTTP, v6 `default`/`unshaped`/`unsafe-raw` direct and HTTP-underlying TCP/UDP with reuse, v6 independent `udp-port` plus fail-closed closed-port UDP, and wrong-PSK isolation |
| `trust-tunnel` | official TrustTunnel endpoint `v1.0.33` + Mihomo `v1.19.30` + GOST `3.2.6` + shadowsocks-libev `v3.3.5` | Direct HTTP/3 covers four concurrent CONNECT streams over one QUIC session, bidirectional TCP payloads, wrong-credential isolation, and certificate rejection against the SHA-256-pinned official endpoint. Chained HTTP/3 separately carries eight concurrent 256 KiB streams over a Shadowsocks datagram underlying policy, verifies the `max-streams=4` two-session boundary, rejects bad credentials, and rebuilds after the endpoint restarts; the large concurrent payloads exercise the 1200-byte policy-QUIC MTU and bounded datagram bridge. Native TLS/h2 additionally covers configured headers, atomic `max-streams` capacity under a nine-tunnel batch, a live tunnel across a 30-second CI idle window, same-process recovery after a server restart, and HTTP underlying chaining. The H3 qualification fixture raises the official endpoint's client-listener timeout to 7200 seconds so the reference does not terminate an otherwise healthy hour-long live stream. Trust Tunnel remains TCP-only at the application layer; this H3 test does not claim UDP relay support |
| `masque` | upstream `quic-go/masque-go v0.4.0` + independent Go `1.26.5` CONNECT fixture | TCP is reported separately and covers ordinary HTTP/3 CONNECT, two streams sharing one authenticated QUIC session, Basic rejection, PKCS#12 client authentication and missing-certificate rejection, session rebuild after server restart, and a live stream across repeated port-hopping intervals. UDP covers RFC 9298 CONNECT-UDP/RFC 9297 HTTP Datagrams, two targets sharing one session, restart recovery, Basic rejection, and TCP plus CONNECT-UDP through a Shadowsocks datagram underlying policy. Every Go binary is rejected when its embedded module version or checksum differs from the pin |
| `tuic` | Mihomo `v1.19.29` + GOST `3.2.6` + shadowsocks-libev `v3.3.5` | Surge-compatible token/v4 TCP and UDP, TCP/UDP through a Shadowsocks datagram underlying policy, wrong-token and certificate rejection, concurrent plus successive TCP dials sharing one QUIC client, session recovery in the same Spike process after a server restart, and one live TCP tunnel surviving 30 one-second-spaced checkpoints during repeated rotations across two relay ports |
| `tuic-v5` | `tuic-server 2.0.0-dev1` + GOST `3.2.6` + shadowsocks-libev `v3.3.5` | Surge-compatible UUID/password v5 TCP and UDP, TCP/UDP through a Shadowsocks datagram underlying policy, wrong-password and certificate rejection, concurrent plus successive TCP dials sharing one authenticated session, session recovery in the same Spike process after a server restart, and one live TCP tunnel surviving 30 one-second-spaced checkpoints during repeated rotations across two relay ports |
| `anytls` | `anytls-go 0.0.13` + GOST `3.2.6` | TLS TCP and UoT v2 UDP with reuse off/on; one authenticated session carrying 32 concurrent TCP streams plus 8 concurrent UoT streams; a live TCP stream across a 30-second CI idle window; wrong-password and certificate rejection, password-keyed pool isolation, session rebuild after server restart, and TCP/UoT UDP through an HTTP underlying policy |
| Plain DNS | AdGuard dnsproxy `v0.83.2` | UDP and persistent RFC 1035 TCP framing against a private host-side DNS origin; generated profile remains outside the repository |
| `quic://` DoQ | AdGuard dnsproxy `v0.83.2` | RFC 9250 QUIC/`doq` request and response against a private host-side DNS origin; generated test certificate and profile remain outside the repository |
| `h3://` DoH3 | AdGuard dnsproxy `v0.83.2` | RFC 8484 POST over HTTP/3/`h3` against a private host-side DNS origin; generated test certificate and profile remain outside the repository |

Run the plain DNS-over-UDP and DNS-over-TCP reference suites with:

```bash
SPIKE_INTEROP_ALLOW_PULL=1 \
  cargo test --package spike-app --features interop-dns --test interop_dns \
  dns_over_udp_reference_server_interoperates \
  -- --ignored --exact --nocapture

SPIKE_INTEROP_ALLOW_PULL=1 \
  cargo test --package spike-app --features interop-dns --test interop_dns \
  dns_over_tcp_reference_server_interoperates \
  -- --ignored --exact --nocapture
```

The same job runs the DoQ reference suite with:

```bash
SPIKE_INTEROP_ALLOW_PULL=1 \
  cargo test --package spike-app --features interop-dns --test interop_dns \
  doq_reference_server_interoperates \
  -- --ignored --exact --nocapture
```

It also runs the DoH3 reference suite with:

```bash
SPIKE_INTEROP_ALLOW_PULL=1 \
  cargo test --package spike-app --features interop-dns --test interop_dns \
  doh3_reference_server_interoperates \
  -- --ignored --exact --nocapture
```

The dedicated Snell GitHub Actions job also downloads the official `snell-server v6.0.0rc` binary from the vendor URL, verifies the checked-in SHA-256 even for a cached binary, and covers all three transport modes plus TCP, UDP, `reuse=true`, and independent `udp-port`:

```bash
cargo test --package spike-app --features interop-snell --test interop_snell_v6 \
  snell_v6_three_modes_interoperate \
  -- --ignored --exact --nocapture
```

This command requires public network access, `curl`, `unzip`, and a working Docker installation. The Linux/amd64 Debian runtime image is separately pinned by its platform manifest digest.

Run one suite locally by selecting its feature and ignored test, for example:

```bash
SPIKE_INTEROP_ALLOW_PULL=1 \
  cargo test --package spike-app --features interop-hysteria2 --test interop_hysteria2 \
  hysteria2_quic_tcp_udp_and_salamander_interoperate \
  -- --ignored --exact --nocapture
```

These are protocol smoke/interoperability checks, not maturity promotions. The protocol matrix lists the remaining authentication, certificate, reconnect, chaining, port-hopping, and endurance gaps explicitly.

## MTProto inbound reference client

The MTProto inbound suite uses Telethon `1.42.0` as a fixed external MTProxy
client. Its wheel and the three transitive Python dependencies are locked by
SHA-256 in `testdata/interop/mtproto-requirements.txt`. Install them into an
isolated directory and run the opt-in suite with:

```bash
python3 -m pip install --disable-pip-version-check --require-hashes \
  --target target/telethon-reference \
  --requirement testdata/interop/mtproto-requirements.txt

SPIKE_INTEROP_TELETHON_ROOT=target/telethon-reference \
  cargo test --package spike-app --features interop-mtproto --test interop_mtproto \
  mtproto_reference_client_interoperates \
  -- --ignored --exact --nocapture
```

The fixture keeps all traffic on loopback. Telethon connects to two Spike
MTProxy listeners while private IPv4 and IPv6 fake DC endpoints decrypt and
echo the direct obfuscated stream. The suite covers abridged, intermediate,
and randomized-intermediate framing; classic and `dd` secrets; authentication
rejection before the DC; selection of IPv4 and IPv6 DCs; failed-endpoint
rotation; repeated payloads; and a new connection after close. The dedicated
`mtproto_inbound_endurance` case adds concurrent reconnect churn and two
continuously active sessions across the configured warm-up and measurement
windows. The soak bundle builder downloads the same four archives locally,
verifies every hash, and uploads only their unpacked pure-Python contents.

Stable MTProto qualification at source revision `0c7c4ba` ran the fixed
Telethon reference for 3929 seconds, including a 300-second warm-up and a
one-hour measurement window. Both Spike processes remained identical across
the baseline and five-sample final windows. Aggregate FDs changed from `94` to
`30` (peak `103`), RSS from `58076` to `57104 KiB` (peak `59028 KiB`), and OS
tasks from `25` to `10` (peak `25`); the resource gate was empty. The evidence
archive SHA-256 is
`3fa280b23b2237f2653cf858448e58f8b97498d0164d21c74df438b9791956fc`.

## Linux capture qualification

`scripts/privileged-capture-endurance.sh` repeatedly runs the real TUN device,
TUN TCP, UDP, DNS, route, forwarded gateway, and TPROXY gateway cases in three
disposable Linux network namespaces. It requires root, `/dev/net/tun`,
`iproute2`, nftables, and prebuilt Linux test binaries; each case records the
peak and final number of Spike processes and the runner rejects any leftover
interface, namespace, process, route, rule, nft table, or owner journal.
The manually dispatched CI workflow runs the same harness as separate `tun`
and `tproxy` matrix entries for failure isolation and uploads each entry's
manifest, per-case logs, timings, and cleanup summary as an artifact.

Stable qualification at source revision `5ede4c3` ran all seven cases for 3604
seconds. It completed 284 rounds and 1988 case executions with no failures; the
campaign-wide process peak was two and every case ended with zero Spike
processes. A focused 600-second TPROXY recovery run separately completed 480
rounds. The complete all-case evidence archive SHA-256 is
`c78d101f19204631302de757b4ad4f7e52b37c07a552e5f8fba0fd82e00247e9`.

### IP Rewrite manual IPv6 gateway validation

On 2026-10-14, Core `bb9d998e8fbd` was cross-built locally for
`aarch64-unknown-linux-musl` and uploaded to an ARM64 Linux gateway. The uploaded
binary's SHA-256 matched the local artifact. An independent x86_64 Linux client
sent IPv6 traffic across the physical LAN into a private gateway TUN.

Both hosts used private network namespaces and documentation-prefix addresses.
Because the hosts lacked usable veth support, nonpersistent TAP pairs and a small
frame relay connected each namespace to its existing LAN bridge. Forwarding and
ping-socket permissions were enabled only inside the gateway namespace; no host
sysctl, existing service, default route, or DNS setting was changed.

| Check | Observed result |
|---|---|
| UDP reflect | Exact 31-byte payload returned to a connected UDP socket |
| UDP reject | `EACCES`, matching ICMPv6 administratively prohibited |
| Initial TCP reject | `ECONNREFUSED`, matching the generated TCP reset |
| Explicit drop and CIDR fallback | Receive timed out; the drop counter incremented |
| First-match order | Specific reflect/reject entries took precedence over the later drop CIDR |
| Hot reload | Changed destinations acquired their new actions; the existing 2/2/2 counters were retained |
| After reloaded probes | Reflect/reject/drop counters were 3/4/4; response drops and started connections remained zero |
| Restart using the same state directory | All action counters reset to zero; another reflected request then incremented only reflect to one |
| Cleanup | Test processes, TAP devices, namespaces and remote files retired; client default routes/DNS and gateway addresses/rules/host forwarding matched their baselines |

The profile watcher was enabled and also loaded the changed file after the
explicit reload; the final revision was 3. Recreating the gateway namespace
changed its TAP MAC, causing one restart probe to time out against the client's
old neighbor entry. Flushing only that private client namespace's neighbor cache
made the retry pass. Initial namespace startup also required its own
`ping_group_range` setting. These fixture failures are not counted as passing
checks or hidden as runtime acceptance.

This is manual functional evidence, not an external-protocol reference suite,
privileged soak, macOS Enhanced Mode test, or Network Extension activation test.
IP Rewrite remains Experimental; existing TUN endurance does not establish
endurance for these new actions.

## macOS TUN qualification

`scripts/privileged-macos-tun-endurance.sh` repeatedly exercises the real macOS
utun TCP, UDP, DNS, transactional route, network-change, crash-recovery, ICMP,
and ICMPv6 paths. The opt-in runner requires root and prebuilt local binaries.
It snapshots existing Spike processes, utun interfaces, and managed `/1` routes,
then fails if a round leaves any additional resource behind. It never removes
resources that were present in the initial snapshot.

Build the current binaries as the regular user before entering the privileged
runner:

```bash
cargo build --package spike-app --all-features --bin spike
cargo test --package spike-core --all-features --lib --no-run
cargo test --package spike-app --all-features --test tun_macos --test tun_route_macos --no-run
sudo env \
  SPIKE_TEST_SPIKE_BINARY="$PWD/target/debug/spike" \
  SPIKE_MACOS_TUN_SOAK_DURATION_SECONDS=600 \
  scripts/privileged-macos-tun-endurance.sh
```

The runner discovers the newest matching test executables under
`target/debug/deps` and verifies that each contains the expected ignored test
before starting. Explicit `SPIKE_MACOS_TUN_DATA_TEST_BINARY`,
`SPIKE_MACOS_TUN_ROUTE_TEST_BINARY`, and `SPIKE_MACOS_TUN_ICMP_TEST_BINARY`
paths override discovery. A release qualification requires the one-hour gate:

```bash
sudo env \
  SPIKE_TEST_SPIKE_BINARY="$PWD/target/debug/spike" \
  SPIKE_MACOS_TUN_SOAK_DURATION_SECONDS=3600 \
  SPIKE_MACOS_TUN_STABILITY_GATE=1 \
  scripts/privileged-macos-tun-endurance.sh
```

Evidence is written outside the repository under `/tmp` by default. Each case
has a separate log, while `results.tsv`, `rounds.tsv`, and `summary.txt` record
duration, peak/final process counts, cleanup status, and campaign completion.

At source revision `6dba1b9`, the one-hour stability gate completed 376 full
rounds in 3602 seconds. Each of the data-plane, route-lifecycle, and ICMP echo
cases passed 376 times, for 1128 privileged case executions in total. The final
additional Spike process count was zero, and every per-case utun and managed
route comparison returned to its initial baseline. The evidence archive SHA-256
is `43e12fd23ca8a30898c638d83b1567ddf29ac821840e7378c9799f70e7f89c34`.
This is local opt-in evidence, not an automatically scheduled macOS CI job.

## Long-running lifecycle soak

`scripts/interop-soak.sh` is the opt-in endurance runner around the pinned
reference suites. It samples Spike processes through `/proc` on Linux and with
`ps` and `lsof` on macOS; network impairment remains Linux-only. It does not add
a second protocol implementation to the repository and is never invoked by the ordinary CI workflow. Its versioned case
registry covers the standard HTTP(S) and SOCKS5(-TLS) proxies, Shadowsocks,
ShadowTLS, SSH, WireGuard, Tailscale, External, Snell v1-v6, h2-connect, Trust
Tunnel, MASQUE, Trojan, VMess, Hysteria2, TUIC v4/v5, AnyTLS, and dedicated UDP,
TCP, DoH, DoT, DoQ, and DoH3 DNS transports, plus the system resolver fallback.

The six DNS registry rows use dedicated endurance tests rather than aliasing the
single-query interoperability smoke cases. Each endurance test sends concurrent
queries for unique names so the resolver cache cannot hide the upstream path,
keeps the same Spike process alive across reference restarts, and participates in
the shared warm-up, measurement, final resource window, and optional network
impairment phases.

The separate `dns-hijack` row uses isolated IPv4 and IPv6 listener processes to
exercise UDP, short and persistent RFC 1035 TCP connections, bounded fake A/AAAA
lease churn, cross-family empty answers, unique real-name cache churn, and fake
lease recovery after a complete process restart. It does not reuse dedicated
upstream transport qualification as listener evidence.

The separate `system-resolver` row disables Spike's own `/etc/hosts` reader and
repeatedly opens concurrent DIRECT tunnels to the system-resolved `localhost`
name while retaining one live tunnel across warm-up, measurement, and final
resource windows. It exercises the host NSS resolver without depending on the
public network; the six dedicated DNS rows remain the wire-transport reference
evidence.

Stable DNS hijack qualification at source revision `3a53e6f` ran for 4808
seconds with 159 resource samples and ten samples in each final resource window.
The two listener processes finished with aggregate FD count `26 -> 26` (peak
`92`), RSS `99444 -> 144344 KiB` (maximum per-process growth `27144 KiB`), and
OS task count `10 -> 10` (peak `18`). The evidence archive SHA-256 is
`318ae24e3d53760c6bc15a2a9588625821ef4ea5034c735a67931daed874ed9c`.

Stable qualification at source revision `b92e9ae` ran the six transports as two
three-case campaigns. Plain UDP, plain TCP, and DoH each ran for 4810 seconds
with 159 samples and ten samples in each resource window. Their final
FD/RSS/OS-task results were respectively `15 -> 15`/`20552 -> 20996 KiB`/`6 -> 6`,
`19 -> 19`/`24304 -> 24552 KiB`/`6 -> 6`, and
`15 -> 15`/`26724 -> 26880 KiB`/`6 -> 6`; the archive SHA-256 is
`639195f439805cd0f41b26959f1cfd832addb4c61e68376af65284eae054ef7e`.
DoT and DoH3 ran for 4810 seconds, while DoQ ran for 4839 seconds; all retained
ten samples in each resource window, and DoQ/DoH3 ran with 20 ms delay and 0.5%
loss. Their final FD/RSS/OS-task results were respectively
`19 -> 19`/`25212 -> 25392 KiB`/`6 -> 6`,
`16 -> 16`/`49756 -> 51220 KiB`/`6 -> 6`, and
`16 -> 16`/`50508 -> 51980 KiB`/`6 -> 6`; the archive SHA-256 is
`8922ab1d8b294aa6dbe73766c1d366014b67be45ddc567c525f21657a386156d`.

Stable system resolver fallback qualification at source revision `e359474`
ran for 3921 seconds after a 300-second warm-up with 1904 resource samples and
five samples in each idle resource window. One Spike process retained the same
PID while concurrent NSS-backed DIRECT tunnel churn and a live tunnel ran for
the complete measurement window. Its FD count returned from `17 -> 17` (peak
`74`), RSS changed from `69776 -> 109448 KiB` (growth `39672 KiB`), and OS task
count changed from `13 -> 14` (peak `14`) without crossing the stability gate.
The evidence archive SHA-256 is
`c88362a440c4a07e28e3e2413eb9cb7e9f401d0df4aeba3bf4c06e7b4a3fdbed`.

Run one complete smoke round with:

```bash
SPIKE_SOAK_LOG_DIR=target/interop-soak \
  scripts/interop-soak.sh
```

Use `scripts/interop-soak.sh list` to inspect the stable case/workload registry,
or `validate` to check the selected Linux/Docker runner without starting a
campaign. For an elapsed-time campaign, set `SPIKE_SOAK_DURATION_SECONDS`; this
takes precedence over `SPIKE_SOAK_ROUNDS`. Cases may run in parallel through
`SPIKE_SOAK_RUNNER_CONCURRENCY`, while protocol-specific endurance tests consume
`SPIKE_SOAK_CASE_DURATION_SECONDS`, `SPIKE_SOAK_WORKLOAD_CONCURRENCY`,
`SPIKE_SOAK_WORKLOAD_ITERATIONS`, `SPIKE_SOAK_LONG_CONNECTION_SECONDS`,
`SPIKE_SOAK_RESTART_INTERVAL_SECONDS`, and `SPIKE_SOAK_RESTART_EVERY`.
The Snell endurance cases use the iteration and restart-batch controls to cover
v1-v6 TCP, v3-v6 UDP, v4/v5 reuse, all three v6 modes, and recovery after the
pinned reference services restart. The AnyTLS case runs concurrent mux and UoT
flows while holding an unread logical stream, retires that stream, and verifies
fresh TCP/UoT traffic after reference restarts. `SPIKE_SOAK_PROTOCOLS` accepts
comma-separated suite or family names such as `snell,tuic,dns`.

On macOS the workloads open several hundred loopback TCP connections per second.
With the default 30-second TIME_WAIT this exhausts the ephemeral port range and
connects fail with `EADDRNOTAVAIL`; lower `net.inet.tcp.msl` for the campaign and
restore it afterwards. The reference images run as emulated `linux/amd64` there.
At the default workload concurrency of 32, UDP bursts sent by Spike to the
published Shadowsocks relay under the chained WireGuard path can fail to reach
the WireGuard server, so the WireGuard case needs
`SPIKE_SOAK_WORKLOAD_CONCURRENCY=8`.

Stable qualification is an explicit stricter runner mode. It requires at least
a one-hour elapsed campaign, runs the test and Spike binaries with the release
profile, and extends each selected endurance case to the full campaign duration
so the same runtime processes remain observable. Each case owns independent
baseline/final markers and process samples, so two or three suites may run in
parallel when the Linux host has sufficient capacity. Missing markers, fewer
than two samples in either idle window, or a changed PID set fail as
infrastructure errors. An otherwise successful case changes to
`resource_regression` when final aggregate FD or OS task growth, or any one
Spike process's final RSS growth, exceeds the recorded limits. Result rows retain
aggregate RSS plus the maximum per-process growth so multi-mode cases remain
auditable without treating independent runtimes as one allocator. Before the
baseline window, stability cases run a 300-second
warm-up by default so bounded allocator and session capacity is established;
`SPIKE_SOAK_WARMUP_SECONDS` can extend that interval but cannot be shorter than
the settle window. The defaults allow 16 aggregate FDs, 65536 KiB RSS per Spike
process, and eight aggregate OS tasks of final growth;
`SPIKE_SOAK_SETTLE_SECONDS` defaults to 10 seconds and must
cover at least two sample intervals. Release evidence must retain `campaign.tsv`,
`results.tsv`, `samples.tsv`, and each non-empty `resource-gate.log`:

```bash
SPIKE_SOAK_PROTOCOLS=trojan \
SPIKE_SOAK_DURATION_SECONDS=3600 \
SPIKE_SOAK_CASE_TIMEOUT_SECONDS=4800 \
SPIKE_SOAK_STABILITY_GATE=1 \
SPIKE_SOAK_RUNNER_CONCURRENCY=1 \
scripts/interop-soak.sh
```

Evidence archive filenames below retain the identifiers recorded when the
campaigns ran. Source revision references use their history-rewritten
equivalents, whose non-Markdown trees are unchanged.

Trojan completed this qualification on source revision `c7d5ee0c`. The release
case ran for one hour after a 300-second warm-up and retained a stable set of
three Spike processes across direct TLS, WebSocket, HTTP-underlying TCP/UDP,
idle-stream, and reference-restart workloads. Aggregate FDs returned from 45 to
45, OS tasks returned from 18 to 18, and RSS changed from 115436 KiB to 127504
KiB. The complete campaign plus the same-revision authentication and certificate
rejection rerun is retained as `trojan-stable-2f8aed1.tar.gz`, whose SHA-256 is
`d161eb30a3efbd4b3f3a536b2c843cc950a6ce4ed80aa0c9b52c44c560e97308`.

AnyTLS completed this qualification on source revision `3a96f3f4`. The release
case ran for one hour after a 300-second warm-up and retained one Spike process
across multiplexed TCP, UoT UDP, slow-consumer retirement, and reference-restart
workloads. Aggregate FDs returned from 13 to 13, OS tasks returned from 5 to 5,
and RSS changed from 31476 KiB to 35016 KiB. The complete campaign plus its
short restart stress run is retained as `anytls-qualification-c581b9d.tar.gz`,
whose SHA-256 is
`28186f9b8c24ee62789283fd2b30271347b080f74fa37bae788943b0fef62c10`.

Hysteria2 completed this qualification on source revision `b99f982b`. The
release case ran for one hour after a 300-second warm-up with 20 ms delay and
0.5% packet loss, retaining one Spike process across concurrent TCP/UDP flows
and reference restarts. Aggregate FDs returned from 12 to 12, OS tasks returned
from 7 to 7, and RSS changed from 94140 KiB to 103556 KiB. The complete case,
campaign metadata, and resource samples are retained as
`hysteria2-stable-13560a7.tar.gz`, whose SHA-256 is
`e2bb8ddfe9b1bb622e6edaf90fbf2996633c546fe16106007c6ee8c7d77661cf`.

VMess completed this qualification on source revision `09a7c418`. The release
case ran for one hour after a 300-second warm-up with 20 ms delay and 0.5%
packet loss, retaining four Spike processes across AEAD and deprecated legacy
authentication plus plain TCP, TLS, and TLS WebSocket transports. Aggregate FDs
returned from 316 to 316, OS tasks returned from 20 to 20, aggregate RSS changed
from 170260 KiB to 224648 KiB, and the largest per-process RSS increase was
19564 KiB. The complete case, campaign metadata, and resource samples are
retained as `vmess-stable-008f610.tar.gz`, whose SHA-256 is
`fd1afa47a44afb4feb8d867fb0300c36f920a916404a0b855fd085cb26e14ae1`.

Snell completed this qualification on source revision `1e129b7`. Separate
release cases ran v1-v5 and v6 for one hour each after a 300-second warm-up with
20 ms delay and 0.5% packet loss. The v1-v5 case retained six Spike processes;
FDs returned from 75 to 75, OS tasks returned from 30 to 30, aggregate RSS
changed from 198620 KiB to 222576 KiB, and the largest per-process RSS increase
was 8316 KiB. The v6 case retained three Spike processes; FDs changed from 36
to 45, OS tasks returned from 15 to 15, aggregate RSS changed from 114448 KiB
to 132240 KiB, and the largest per-process RSS increase was 8092 KiB. The two
complete campaigns are retained together as `snell-stable-02d6bd1.tar.gz`,
whose SHA-256 is
`f58627d84c730f428087e5b971fcc96a3e4378febdc3e31e3a079d664ef6e774`.

The standard HTTP(S) and SOCKS5(-TLS) proxies completed this qualification on
source revision `436f248`. The release case ran for one hour after a 600-second
warm-up and retained one Spike process across the heterogeneous three-layer TCP
chain, bounded SOCKS5-TLS UDP batches, an idle live tunnel, and reference
restarts. FDs returned from 14 to 14, OS tasks returned from 6 to 6, and RSS
changed from 51528 KiB to 101072 KiB; all final growth remained within the
release gate. The complete campaign is retained as
`standard-proxy-stable-599c87c.tar.gz`, whose SHA-256 is
`c2ed71afeb69da71450c86354ed019fc0feeaac5151b62f36f856a027a4dfd9b`.

Direct UDP completed its release qualification on source revision `59ef703`.
The case ran for one hour after a 600-second warm-up and retained one Spike
process while repeating 32-way concurrent IP and domain-target round trips with
bounded session churn. FDs changed from 15 to 14, OS tasks returned from 6 to
6, and RSS changed from 97100 KiB to 104684 KiB. The complete campaign is
retained as `direct-udp-stable-26293a3.tar.gz`, whose SHA-256 is
`77a47028c727b59ef4147397bee2915bda4c78da1050092cf5a5000c9e27f636`.

TrustTunnel completed its release qualification on source revision `0f4707f`.
The separate h2 and h3 cases each ran for one hour after a 600-second warm-up,
repeating 32-way concurrent tunnels, live-stream checks, authentication
rejection, reference restarts, and their respective HTTP and Shadowsocks
datagram underlying paths. The h3 case additionally injected 20 ms delay and
0.5% loss. H2 FDs changed from 22 to 20, OS tasks returned from 10 to 10, and
the largest per-process RSS increase was 3036 KiB. H3 FDs changed from 12 to
11, OS tasks returned from 5 to 5, and RSS increased by 1700 KiB. The complete
campaigns and resource-baseline regression evidence are retained as
`trust-tunnel-stable-4e4148e.tar.gz`, whose SHA-256 is
`7ff0356b265f875b9ad1359de1be80b0a7425674ff855ba7246722341947bfff`.

Shadowsocks completed its release qualification on source revision `436f248`.
The case ran for one hour after a 600-second warm-up and retained one Spike
process across the heterogeneous three-layer TCP chain, bounded AEAD UDP
batches, an idle live tunnel, and reference restarts. FDs returned from 14 to
14, OS tasks returned from 6 to 6, and RSS changed from 76944 KiB to 92012 KiB.
The complete cipher, UDP, obfuscation, SIP003, and multi-user matrix was rerun
successfully from bundle revision `360986e` after the qualification fixes. Both
sets of evidence are retained as `shadowsocks-stable-917c69b.tar.gz`, whose
SHA-256 is
`e46100c1ca00f8ffa92b8ec268f463df23da9588984b968ff7f05f08a161899e`.

External completed its release qualification on source revision `1a45241`. The
main case ran for one hour after a 600-second warm-up and retained one Spike
process while repeating concurrent TCP/UDP, supervised process termination and
rebuild, logging, and cleanup workloads. FDs returned from 12 to 12, OS tasks
returned from 6 to 6, and RSS changed from 62976 KiB to 77596 KiB. The separate
occupied-port negative case also passed, and final cleanup left no supervised
child or process-group descendant. The complete campaign and cleanup smoke are
retained as `external-stable-8c66549.tar.gz`, whose SHA-256 is
`eb031e2d2df921da936a79ba4fe863fd844a88a068c5a5e394c6ee270c0a6829`.

On a development host with Docker, build a self-contained Linux x86_64 bundle
inside the pinned Node 26 and Rust 1.99.0 builder, then upload that directory
instead of compiling on a capacity-limited soak host:

```bash
scripts/build-interop-soak-bundle.sh target/interop-soak-bundle/linux-x86_64
scp -r target/interop-soak-bundle/linux-x86_64 user@linux-host:/tmp/spike-soak
```

The bundle contains the release `spike` executable, selected integration-test
binaries, and tracked interop fixtures. The Linux runner needs Docker and
standard process tools but does not need Cargo or repository source:

```bash
SPIKE_SOAK_PREBUILT_DIR=/tmp/spike-soak \
SPIKE_SOAK_PROTOCOLS=trojan,anytls \
SPIKE_SOAK_DURATION_SECONDS=3600 \
SPIKE_SOAK_CASE_TIMEOUT_SECONDS=4800 \
SPIKE_SOAK_STABILITY_GATE=1 \
SPIKE_SOAK_RUNNER_CONCURRENCY=2 \
/tmp/spike-soak/interop-soak.sh
```

The standard-proxy, Shadowsocks, and ShadowTLS endurance rows are distinct from
their broader reference matrices. They repeatedly exercise representative
mixed chains—HTTP → SOCKS5-TLS → HTTPS, HTTP → SOCKS5-TLS → Shadowsocks, and
HTTP → ShadowTLS → Shadowsocks—with concurrent short requests, an idle live
tunnel, and recovery after the pinned reference endpoint restarts. The ordinary
interop jobs remain responsible for the full authentication, certificate,
address-family, UDP, cipher, obfuscation, and plugin matrices.
The standard-proxy row also repeats bounded UDP batches through the pinned
SOCKS5-TLS endpoint during the same process and restart lifecycle.
The Shadowsocks row does the same through its pinned AEAD endpoint while the
TCP workload retains the heterogeneous three-layer chain.

The separate `explicit-inbound` row keeps one direct-only Spike process alive
while independently exercising authenticated HTTP absolute-form and CONNECT,
authenticated SOCKS5 CONNECT and UDP ASSOCIATE, mixed-listener dispatch for both
protocols, wrong-credential rejection, concurrent session churn, and a live
tunnel. It does not reuse outbound proxy qualification as inbound evidence.
The stable qualification from source revision `02b5794` ran for 4808 seconds
with 160 process samples and ten samples in each resource window. The single
Spike process finished with FD `13 -> 13` (peak 56), RSS
`71840 -> 78260 KiB` (6420 KiB growth), and OS tasks `5 -> 5` (peak 13).
The archived evidence SHA-256 is
`6404539b52e87e1e95ed53732ac8bfdef1f4821450aefb7f356907315ae6d5d2`.

The Tailscale endurance case uses the same iteration/concurrency/restart-batch
controls for userspace TCP/UDP and deliberately kills the private daemon between
batches. A local official DERP instance keeps relay-only traffic deterministic;
Headscale supplies MagicDNS, persistent identity, and the approved exit node.
The case also waits through idle retirement and verifies that daemon processes,
fallback socket directories, and temporary auth material are all gone.

The External endurance family has separate supervisor and port-conflict rows.
The supervisor row repeatedly runs concurrent TCP/UDP batches, force-kills the
reference executable, and verifies deterministic rebuild plus bounded FD,
process-group, private-log, and runtime-artifact lifecycle. The conflict row
holds `local-port` before the first use and verifies fail-fast behavior without
starting an executable or leaving an artifact.

The Hysteria2 endurance case repeats concurrent TCP and UDP sessions, keeps the
same Spike process across reference restarts, and is the protocol-specific
target used by the runner's Linux `tc netem` delay/loss injection. Elapsed-time
qualification includes warm-up and explicit baseline/final resource windows.
The dedicated reference suite continues to cover port hopping and Shadowsocks
datagram chaining.

TUIC v4 and v5 have separate endurance cases and result rows. Both repeat
concurrent TCP/UDP flows while keeping the same Spike process across reference
restarts and use explicit warm-up, measurement, and final resource windows
under optional Linux network impairment; their ordinary reference suites retain
the hopping and datagram underlying assertions.

The VMess endurance case keeps AEAD and deprecated legacy authentication as
separate clients, holds persistent TCP tunnels and one UDP association per mode
across plain TCP, TLS, and TLS WebSocket workloads, then reconstructs every
client after the reference process restarts. This makes long-lived frame
counters and frame/auth state contamination visible per transport and
authentication mode without creating artificial authentication-ID churn.

h2-connect publishes separate endurance result rows for ordinary CONNECT and
CONNECT-UDP. The TCP case repeatedly saturates the configured two-stream pool;
the UDP case repeatedly shares one h2 session across fragmented capsule flows.
Both reconstruct their sessions after the reference endpoint restarts.

MASQUE publishes separate direct-H3 and chained-datagram endurance result rows.
The direct case repeats concurrent ordinary CONNECT and CONNECT-UDP flows,
keeps a TCP stream live while the configured destination port rotates, and
verifies that each TCP/UDP scope reuses one QUIC session per endpoint lifetime.
The chained case repeats both traffic classes over a Shadowsocks datagram
underlying and reconstructs the two scoped sessions after reference restarts;
this is also the MASQUE target for optional Linux `tc netem` impairment. Runtime
unit tests bound each H3 pool to 16 sessions, each default session to 128 active
streams/flows, and verify that closed CONNECT-UDP flows leave the registry.

Trust Tunnel likewise publishes separate h2 and h3 endurance rows. The h2 case
alternates direct and HTTP-underlying batches, keeps an active tunnel across
idle/concurrent load, checks credential rejection, and establishes a fresh
session after each endpoint restart. The h3 case repeats large concurrent
streams over a Shadowsocks datagram underlying, holds a stream across normal
load, rejects bad credentials, and rebuilds after QUIC close/restart; it is the
Trust Tunnel target for optional Linux network impairment. The h2 pool is
bounded to 128 configuration keys and 16 sessions per key; H3 uses the shared
bounded pool described above.

The SSH endurance case repeatedly opens concurrent `direct-tcpip` channels
through both direct and HTTP-underlying transports, holds an active channel
past the configured session idle timeout, replaces truly idle sessions, and
recovers both scopes after the OpenSSH daemon restarts. Its global pool remains
bounded at 256 entries even when all candidates are active, while idle cleanup
tasks keep only weak session references; the runner records process FD/RSS/task
counts around the workload.

On a Linux root runner, `SPIKE_SOAK_NETEM_DELAY_MS` and
`SPIKE_SOAK_NETEM_LOSS_PERCENT` apply `tc netem` only to label-verified bridge
interfaces created by the selected case. A requested impairment that cannot be
applied is an infrastructure failure, not a silent unshaped pass. The default
zero values leave the host network untouched. With non-zero loss, UDP checks
retry a lost application datagram up to three times and still require exact
payload equality; this verifies continued reachability without claiming that
UDP provides zero packet loss. `SPIKE_SOAK_IDLE_SECONDS` extends
existing live multiplexed checks; `SPIKE_SOAK_HOP_CYCLES` controls Hysteria2/TUIC
port-hopping checkpoints. The runner raises Spike's generic TCP idle timeout to
60 seconds beyond the idle window unless `SPIKE_SOAK_TCP_IDLE_TIMEOUT_SECONDS`
overrides it. Long-connection cases must keep their live tunnel active instead
of disabling bounded cleanup for unrelated half-closed tunnels.

On a host firewall that blocks Docker bridge traffic to host-bound echo
fixtures, reserve non-zero ports with `SPIKE_INTEROP_HOST_UDP_PORT` and
`SPIKE_INTEROP_HOST_TCP_PORT`, plus a private bridge forwarding port with
`SPIKE_INTEROP_HOST_UDP_FORWARD_PORT`, then allow only those bridge-to-host
destinations. Fixed ports require `SPIKE_SOAK_RUNNER_CONCURRENCY=1`; parallel
cases use ephemeral ports. Every suite gets a unique interop run label; normal,
timeout, signal, and test-panic paths all label-verify containers and networks
before force-removing them.

Each campaign writes `campaign.tsv`, `cases.tsv`, `results.tsv`, and
`samples.tsv` below a timestamped directory in `SPIKE_SOAK_LOG_DIR`.
`results.tsv` schema version 1 reports status/exit code, elapsed time, and the
initial/final/peak aggregate FD, RSS, and OS task count for all Spike child
processes. `samples.tsv` retains each raw process sample. Per-case service logs,
test output, result, and samples remain alongside those aggregates, so resource
growth and a failing workload can be correlated without parsing console text.

## Harness lifecycle

1. Load an image from the checked-in inventory and reject missing/invalid digests.
2. Confirm Docker is reachable. Pull only when the dedicated job explicitly sets `SPIKE_INTEROP_ALLOW_PULL=1`.
3. When a suite needs multiple services, create an isolated labeled bridge; IPv6 suites receive a unique local `/64`.
4. Start with `--pull never`, a unique name, ownership labels, and `127.0.0.1` ephemeral TCP/UDP mappings. Internal-only targets need no host port; suites may use an explicit `host-gateway` alias for a host-side test socket.
5. Discover assigned host ports with `docker port` and wait for protocol readiness.
6. Capture image, state, port, stdout, and stderr metadata on explicit stop or Rust `Drop`.
7. Force-remove containers, then the bridge. The CI `always()` cleanup removes any process-crash leftovers by run label before uploading logs.

## Add a reference service

1. Add its exact version, target platform, and digest-pinned reference to `testdata/interop/images.json`.
2. Build a `DockerServiceSpec` from [`crates/spike-app/tests/support/interop.rs`](../../crates/spike-app/tests/support/interop.rs). Declare each TCP/UDP container port; add environment, command arguments, or read-only config mounts as needed.
3. Wait for the service-specific readiness condition before exercising Spike.
4. Keep the `DockerService` guard in scope and call `stop()` when the test needs to assert captured logs. Panic paths are still cleaned by `Drop`.
5. Put Docker tests behind the `interop-tests` feature and mark them ignored. Run them explicitly from a dedicated Linux job; do not add registry access to the default test job.
6. Put a new suite under `crates/spike-app/tests/interop/proxy/` for a proxy protocol or `interop/tunnel/` for a tunnel, and declare it as a `[[test]]` in `crates/spike-app/Cargo.toml`. The declared name is the `--test` target the jobs and soak registry use.

## Runtime controls

| Variable | Default | Purpose |
|----------|---------|---------|
| `SPIKE_INTEROP_ALLOW_PULL` | unset | Set to `1` only in a network-enabled interop job to pull a missing pinned image |
| `SPIKE_INTEROP_LOG_DIR` | `target/interop-logs` | Artifact directory for per-service state and logs |
| `SPIKE_INTEROP_RUN_ID` | `local-<pid>` | Stable ownership label used by CI fallback cleanup |
| `SPIKE_INTEROP_TRUST_TUNNEL_ENDPOINT` | unset | Path to the official TrustTunnel endpoint `v1.0.33`; the Linux x86_64 soak runner downloads and SHA-256-verifies the pinned release automatically |
| `SPIKE_INTEROP_MASQUE_PROXY` | unset | Path to the upstream `quic-go/masque-go v0.4.0` proxy command; the soak runner installs the pinned module automatically when MASQUE is selected |

Do not put credentials in image references, environment values, command arguments, or captured fixtures. Use local synthetic credentials for protocol authentication cases.
