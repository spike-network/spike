# Changelog

This file records user-visible changes in each Spike release. Release qualification details remain
in the compatibility, protocol maturity, interoperability, and performance documents.

## 0.1.0 - Unreleased

### Added

- Windows and macOS CLI archives for x86_64 and ARM64 now ship alongside the
  Linux builds, with the embedded web dashboard and per-target checksums.
  The Windows CLI links the C runtime statically so it runs without a separate
  Visual C++ Redistributable installation.
- Linux releases offer a second archive for each architecture, with a target
  ending in `-mimalloc`. It replaces the musl allocator with mimalloc, which
  makes new connections cheaper and keeps more memory after a burst. The
  default archives keep their names and allocator. `spike api-info` reports
  `allocator`, and `spike-apply` updates an engine to the same variant. Source
  builds select it with the `mimalloc` feature of `spike-app`.

- WireGuard and Tailscale sections accept `peer-passthrough-ports`, a
  comma-separated list of ports and ranges (for example `22, 8000-8003`). With
  WireGuard peer access on macOS, peer connections to these ports reach the
  system network stack unchanged and keep the peer's address, and traffic the
  Mac sends from these ports to a peer it already serves this way is handled
  the same way. The list applies to TCP and UDP and replaces the default
  Screen Sharing ports (TCP 5900, UDP 5900-5909). Tailscale validates the list
  but its daemon already delivers peer connections itself, so it has no effect
  there.

- Plain aliases of `DIRECT` count as direct traffic while retaining their
  configured names in the request list and policy totals.

- On Windows, `PROCESS-NAME` rules with `include-children` also match verified
  parent processes of the local connection owner. Reused parent IDs are ignored.

- A panic in an embedded core is now an explicit error state instead of
  ending the host process, in builds that use the new `release-ffi` or
  `fast-release-ffi` profile (`panic = "unwind"`). The core records a crash
  report (`crash-reports/` under the log or state directory, mode 0600),
  publishes a `core.panicked` event, stops its listeners and capture, and
  answers every later call with the stable code `core.poisoned`; every C
  entry point catches panics and returns `core.panicked`. The process must be
  restarted to recover. The router and CLI keep `panic = "abort"` and still
  write the report before aborting. See `docs/decisions/008-core-panic-isolation.md`.

- Failed requests can be localized by clients. Next to the English `error`
  chain, the envelope carries a stable `code` and string `args` from the
  innermost coded error, through FFI, the HTTP APIs and the Rust embedding
  API; existing codes are unchanged. `spike_runtime_create_ex` and
  `spike_runtime_create_with_tun_ex` return startup errors in the same
  envelope. Profile parse, include, section, policy, group, rule and rule-set
  errors have codes, and reload previews report them with their args. Names
  of unavailable policies and scripts and include paths stay out of the
  English summaries. The catalog is in `docs/reference/error-codes.md`.

- Status records add optional failure categories for clients:
  `error_code` on group, policy, throughput, connection, capture, HTTP probe,
  external resource refresh and module update records, `udp_error_code` on
  group test results and `unsupported_code` on policy test capabilities.
  Timeouts, refused or reset connections, DNS, TLS, authentication, missing
  UDP support and an unavailable network are recognised.

- The REALITY TLS dependency is maintained locally from the checksum-verified
  official rustls 0.23.46 package. A reproducible minimal patch and offline
  provenance checker replace the external fork dependency; invalid ClientHello
  hooks fail closed, and certificate entry extensions are accepted only when
  the sent ClientHello offered them.

- TLS proxies accept `client-fingerprint=auto|none|apple-26|chromium-155`.
  HTTPS, SOCKS5-TLS, Trojan, AnyTLS (including its CDN outer TLS), TLS VMess
  and VLESS, h2-connect and HTTP/2 Trust Tunnel send a frozen Apple 26
  ClientHello by default (`auto`); `chromium-155` selects the Chromium
  template and `none` keeps the native hello. A template disables session
  resumption, and a server that picks a suite, group or signature the TLS
  stack cannot complete (CBC or 3DES, P-521, SHA-1, ML-DSA) fails the
  handshake. QUIC, ShadowTLS camouflage and Snell ECH-TLS keep their own
  hellos. `chrome`, `chrome133` and `chrome-133` remain aliases of
  `chromium-155`; share links map `fp` browser names to these templates.

- Experimental VLESS REALITY over TCP, with authenticated TLS 1.3 and the
  `client-fingerprint` ClientHello templates (Apple 26 by default, or
  Chromium 155), including hybrid ML-KEM/X25519 key shares.
  Share links preserve REALITY authentication fields. TCP and UDP tunnels
  use the same transport, directly or over a preconnected underlying stream;
  invalid authentication never falls back to ordinary TLS. XTLS Vision
  remains unsupported.

- AnyTLS supports an opt-in `obfs=wss-tls` CDN carrier: verified outer TLS
  with HTTP/1.1 WebSocket, then the existing inner TLS and AnyTLS protocol.
  `obfs-host` preserves the CDN identity independently of the dial IP;
  `obfs-uri` preserves the path and query. TCP, UoT v2 and scoped session
  reuse share the carrier. `udp-relay=false` disables AnyTLS UDP; omission
  retains its previous enabled behavior. Invalid carrier fields fail closed.
  WebSocket upgrade/control writes and AnyTLS authentication/data now flush
  buffered carriers; incremental binary framing and control replies remain
  bounded when the peer applies backpressure.

- The embedded configuration page offers a read-only reload preview with
  hot-update differences, restart-required differences and safe invalid-candidate
  feedback. Namespace-bound reads discard stale profile observations.

- The embedded policy toolbar can test all matching groups in full using a
  serial, cancellable queue. Pending starts retain cancellation intent, and
  unconfirmed starts or exhausted status reads pause the queue without replay.

- Embedded hosts can request transient custom-URL policy probes through
  `test_policies {policy_names,url}`. It forwards to the existing bounded policy
  tester and returns per-member results without changing profile settings.

- Throughput progress and recent-task rows stay synchronized. Delayed history
  or progress responses cannot undo a terminal result, accepted cancellation,
  running state or transferred-byte progress.

- Embedded diagnostics expose bounded download/upload throughput tasks with
  policy selection, byte/rate progress, pending-start cancellation and recent
  task observation. Requests are bound to the runtime identity; failed status
  queries stop after three attempts and retries never resubmit tests. Unknown
  start receipts remain visible until inspected or explicitly forgotten.

- Embedded information panels display read-only profile content and provide
  explicit per-script refresh. Opening the page only reads its snapshot;
  failed refreshes retain previous content and stale runtime/profile results
  cannot overwrite the active panel list.

- Embedded log/event views can pause observation, clear local snapshots, order
  records by time and export visible records as JSONL or text. Log filters can
  include one term and exclude another simultaneously. Clearing never deletes
  server records, and namespace changes retire old frozen views and watermarks.

- Embedded route diagnostics accept optional source port and process
  name/path/cgroup alongside IP, inbound port, URL and User-Agent context.
  These are read-only diagnostic inputs and never modify runtime settings.

- Embedded connection details expose ordered group choices, process identity,
  individual phase durations and absolute lifecycle events. Detail bodies are
  built only while expanded; legacy records explicitly show missing timing data.

- Embedded connection lists support local keyword and state filters with
  visible/total counts, preserving snapshot summaries and original action IDs.

- Embedded connection history displays bounded failure reasons as plain text,
  redacting URL credentials, queries and recognized secret fields.

- Embedded policy selection supports manual pinning and restoring automatic
  selection for load-balance and subnet groups, matching the Core contract.

- Embedded DNS diagnostics discard the displayed cache snapshot after a
  successful flush, while cancelled or failed flushes keep the last snapshot.

- Embedded Overview now exposes runtime readiness with per-check reasons and
  active/expected counts, including valid HTTP 503 not-ready reports and
  read-only retry for unavailable checks.

- Embedded profile selectors now distinguish failed inventory reads from empty
  lists, retain the last successful list for the current connection, and offer
  a read-only retry without exposing raw transport errors. Switching connections
  clears old inventory and late replies cannot replace the new connection's data.

- Linux plain kernel TCP relays now use nonblocking `splice` through per-direction
  pipes when only known identity wrappers remain. Buffered prefixes, byte and
  activity accounting, half-close, idle timeout and connection cancellation are
  preserved; unsupported setup/syscalls fall back to buffered copying. Inspection,
  encryption, plugins, rate limiting and unknown adapters retain the copy path.

- Embedded macOS and Windows TUN preparation now distinguishes a temporarily
  unavailable physical network with `network_unavailable`, preserving real route,
  command and configuration errors for hosts to report normally. A missing macOS
  default route is recognized even when `route` exits successfully; IPv4-only and
  IPv6-only networks and later reachable scoped outlets remain usable.

- Embedded resource controls now refresh independently, follow Core's per-resource
  queue and activation states, preserve individual failures, and show a brief success
  indication only after activation. Update All joins in-flight work without blocking idle rows.

- Independent external-resource refreshes share in-flight downloads across manual,
  scheduled and Update All requests, with bounded concurrency, coalesced activation,
  per-resource failure isolation and explicit queued/downloading/activating states.
  Refresh tasks accept ID lists and report joined resources and post-activation outcomes.
  Successful coalesced activations emit one event listing all resources made live,
  avoiding redundant client refreshes; geodata rollback errors retain the activation failure.

- Provider readiness now reports per-resource missing/error states and healthy
  counts independently of scheduler failure history, including resources without
  an automatic schedule. Profile loads/reloads retain transactional resource
  outcomes; cached reads do not erase failed refreshes.

- Single-resource refresh tasks now report only the selected resource from
  pending through completion; Update All retains its full result list.

- Unknown provider refresh task queries now return `provider_refresh_task_not_found`
  over HTTP and embedded FFI, distinct from an unknown resource at task creation.

- Process path rules and absolute process-name patterns now ignore ASCII case
  on every platform, including directory prefixes, without changing which path
  separators each platform accepts.

- Embedded and HTTP provider refresh errors expose stable optional error codes,
  allowing hosts to distinguish a busy refresh from other failures independently
  of the displayed error text.

- Experimental Snell v4 ECH-TLS outbounds with pure-Rust HPKE, Identity v2,
  exporter-bound first flights, UDP-over-TCP and bounded sequential reuse.
  ECH and ALPN must be accepted; authenticated retry configurations retry once
  through the original route. Offline vectors and mock servers qualify the
  implementation; external interoperability is not yet qualified.

- macOS WireGuard peer access can pass screen-sharing TCP/UDP packets through
  the active runtime TUN with the real peer source address, checked host return
  routes, bounded reverse translation and MTU errors; unavailable paths retain
  the loopback relay.
  Host addresses and routes are read in the background without subprocesses;
  snapshots refresh only on registration or invalidation. Network refreshes
  preserve live flows whose host address and TUN return route remain valid;
  undecided traffic is not pinned without a snapshot, and new TCP decisions
  require SYN without ACK. Empty reverse tables bypass TUN packet parsing.

- Rule and domain sets no longer have entry-count limits. Shared byte budgets
  cover 128 MiB per rule resource, 512 MiB of sources and 1 GiB of expanded text;
  editors, retained previews, remote downloads and unlink verification agree.

- Windows physical TCP/UDP traffic counters now use IP Helper socket route
  decisions, explicit unicast bindings and per-packet UDP ingress metadata,
  with bounded one-second route caching and host-compatible interface aliases.

- Embedded hosts can save filtered runtime event logs to one process-lifetime file,
  with seven-day retention, per-line flushing and a bounded size limit.

- Windows TUN service protocol v2 can prepare IPv4 gateway forwarding on its active session,
  journal only interfaces it enabled, and restore owned forwarding on close or recovery.
- macOS and Windows managed TUN hosts can toggle IPv4 gateway admission with `set_gateway`,
  inspect forwarding prerequisites without changing system settings, and resolve same-link
  client MAC addresses from the platform neighbor table. Status reports admission, client scope,
  IPv6 exclusion, and the latest failed change; detaching capture closes gateway admission.
- Windows hosting: a Rust embedding API for native hosts, a Windows service with install-location
  checks, Wintun capture with ICMP echo forwarding, adapter resolver snapshots, system resolver
  answers, IP Helper process attribution, network path tracking, resume handling, and Tailscale
  login identities served over named pipes.
- Structured profile editing through the Control API and FFI: proxies, policy groups, rules, rule
  comments and toggles, general settings, host mappings, IP rewrite rules, modules and module
  parameters, keystore material, MITM sources, and guarded copy, rename, link, and unlink
  publication with rollback checkpoints.
- Tailscale sections accept `allow-peer-access` (also read as `accept-incoming`),
  `advertise-exit-node`, and `advertise-routes`. Any of them lets tailnet peers connect to this node
  and keeps the session running from profile load.
- Tailscale sections accept `magic-dns-short-name` (off by default). When on, bare node names such
  as `nas` resolve to the node's tailnet addresses and route through the policy like full MagicDNS
  names. It stays off by default because a node's name takes over the same bare name on the LAN.
- `GET /v1/traffic/speed` returns the last 60 rate samples, taken about once a second, as
  `downloadSpeedHistory` and `uploadSpeedHistory`, in bytes per second and oldest first. `in` and
  `out` are the newest samples. The history starts as 60 zeros.
- WireGuard sections accept `allow-peer-access` (also read as `accept-incoming`). Peers can then
  open TCP and UDP connections through the tunnel: traffic to the node's tunnel addresses reaches
  local services on any port and the DNS server, and other destinations are matched against the
  rules and shown in the request list. Peers without a keepalive default to 25 seconds.
- WireGuard sections accept `listen-port`, which waits for peers on that UDP port and enables peer
  access. Peers may then omit `endpoint` and are reached at the address of their last authenticated
  packet; peers must have distinct public keys, and `underlying-proxy` is ignored.
- WireGuard sections accept `private-key-keystore-name`, which loads the private key from a
  `[Keystore]` item of the new `wireguard-private-key` type (`base64=` holds the key as Base64 or
  hex). It replaces `private-key`; setting both or neither fails to load. A missing item or one of
  another type fails to load, and the error doesn't repeat the referenced name, in case a key was
  pasted there. Changing the stored key starts a new handshake.
  Keystore renames, reference checks and the editors' name lists cover the new reference.
- `GET /v1/policies?include_external=true` adds `external-policies`, listing each policy loaded from
  a `policy-path` source with its group and the identifier that `$httpClient` accepts as `policy`.
- Native hosts can measure DNS delay with the `dns_delay` runtime request, which reports how long a
  probe query takes through the active resolver.
- Rule set file editing can disable a single member by keeping it as a `#` comment line and
  enable it again in place.
- Rule set editing lists the inline comment of each member, in profile `[Ruleset]` sections and
  rule set files, and can add, change or remove it. A changed comment keeps its delimiter and a new
  one is written as ` // …`.
- Command-line coverage for routing explanations, policy, UDP, DNS, encrypted DNS, and external IP
  tests, DNS lookup and trace, effective profile diffs, feature inspection, profile switching,
  interface and device reports, AEAD throughput benchmarks, and remote connection options.
- Per-interface traffic accounting for physical TCP, UDP relays, DNS listeners, native QUIC,
  WireGuard, and Shadowsocks paths, Linux TPROXY capture counters, persisted weekly totals, and
  process-local policy totals.
- MITM CA generation and inspection, chunked, compressed, and expect-continue request body
  inspection, and web-port sniffing for transparent TCP before routing.
- Independent GeoIP and ASN database updates, including compressed and archived downloads and
  read-only bundled databases.
- Script lifecycle and notification events, panel sections in modules, on-demand panel commands,
  and throttled rule notifications.
- Public `http://` sources for rule lists and policy paths, and platform-limited profile lines and
  modules that are skipped on other platforms.
- A JSON Schema for the Control API wire types in `spike-control-types` behind the `schema`
  feature, with a drift test that keeps the committed schema current.
- `[Host]` items accept `target, server:dns` to resolve one domain target through the named DNS
  servers; `address, server:dns` answers with the address. Several targets with `server:` are
  rejected.
- Smart groups time how long each downstream burst of a TCP stream takes to deliver its first
  MiB. The fastest time recorded for a destination is its baseline, kept for a day after it was
  last set. When one member keeps taking at least 2 seconds and four times the baseline (three
  times, each within 10 minutes of the last), it is recorded as failed for that destination,
  which takes it out of the first tier for new connections there. If a second member is just as
  slow there within 30 minutes, the destination itself is taken to be slow and neither member
  stays demoted.

### Changed

- SSH policies offer the hybrid key exchange `mlkem768x25519-sha256` first and fall back to
  `curve25519-sha256` for servers that don't support it.
- `PROCESS-NAME` matches executable names case-insensitively on Linux and macOS as well as
  Windows; absolute path patterns keep each platform's path case rules.
- Provider refreshes report state per resource, commit partial results, and retain module
  references for rule, database, and script resources.
- Per-network overrides now apply DNS servers and TCP Fast Open settings to running snapshots.
- `block-quic=auto` probes QUIC handshakes adaptively on UDP-capable proxies instead of always
  blocking them: QUIC stays blocked for a host only when the client falls back to TCP within one
  second. `block-quic=adaptive` selects the same behavior explicitly.
- Tailscale policies no longer accept connections from tailnet peers unless peer access is enabled.
- Snell v6 UDP sessions send their first datagram right after the tunnel request instead of waiting
  a round trip for the tunnel reply.
- QUIC SNI detection for `auto-quic-block` and adaptive `block-quic` reassembles a ClientHello
  spread over several Initial packets, accepts out-of-order CRYPTO frames and coalesced packets, and
  reads draft-29 to draft-32 Initials.
- A domain-valued `[Host]` item now resolves its target once through the upstream DNS servers
  without matching `[Host]` again, so a wildcard can map to a name inside its own zone and
  mutual aliases no longer fail.
- With `use-local-host-item-for-proxy` enabled, a proxied TCP or UDP request whose host matches
  a domain-valued `[Host]` item sends the alias target as its final destination, for the proxy
  server to resolve; previously only address items applied. Rules, group selection, connection
  records, the HTTP `Host` header and MITM SNI keep the original hostname, and items with only
  `server:` or a script still send the original hostname.
- `DOMAIN-SET:` and `RULE-SET:` bindings in `[Host]` now accept an alias value, including the
  `target, server:dns` form, in addition to addresses and `server:`. Every domain of the set
  maps to the target exactly like a single alias entry (one hop, and the proxied destination
  under `use-local-host-item-for-proxy`); `script:` is still rejected for sets.
- With `use-local-host-item-for-proxy`, an address item picks the proxied destination from all of
  its addresses instead of only those allowed by the `ipv6` setting, so an IPv6-only item is no
  longer skipped when `ipv6` is off. Ordinary DNS answers keep following `ipv6`.
- Destination name lookups made inside WireGuard and Tailscale sessions now apply `[Host]` first
  (static addresses, aliases and `server:`), then the session's own DNS. An alias is resolved
  once by the session DNS without another `[Host]` match; `server:` answers come from the
  item's servers and are not cached by the session. `script:` items are not run inside
  sessions and invalid items fail the lookup.

### Fixed

- OpenWrt resumes interrupted release downloads within the original transfer
  deadline. When a direct GitHub download stalls with at least 4 MiB left,
  the coordinator fetches the remaining bytes in four parallel ranges and
  verifies the complete archive before preparing an update. The last retry
  lets a slow connection finish within the remaining time.
- OpenWrt update checks and downloads in automatic mode now retry directly
  when the local proxy returns 502, 503 or 504 while opening the HTTPS tunnel.
  HTTP errors from the release server still stop the update.
- Runtime and effective configuration agree on declaration order for
  include-all-proxies. If providers supply the same proxy name, ownership
  now follows group declaration order across reloads.

- YAML conversion now bounds generated rule and warning text, inline
  provider staging and regular-expression replacements before retaining
  oversized output.

- YAML DNS conversion warnings no longer include resolver URLs,
  credentials, query strings or fragment options.

- Unrecognized YAML responses such as subscription error messages no
  longer install as direct-only profiles. Proxy and rule providers must
  reference the declared kind of source.

- Converting YAML profiles now indexes group membership, generated sections
  and missing dialer dependencies while preserving configuration order.

- YAML rules preserve regex commas and positional names that resemble
  modifiers. Logical rules and sub-rule expansion enforce nesting limits,
  including lists that emit no rules. A file rule provider cannot turn
  into a remote download.

- YAML imports include local rule providers referenced from sub-rules.
  Payload items no longer create spurious file dependencies. Copies retained
  under two names both count toward import limits. File validation now uses
  the same YAML conversion as whole-document edits.

- An explicit managed header at the start of a YAML profile now survives
  conversion. Header-like comments in the body and multiline values do not
  opt the profile into updates.

- Policy lists are parsed once per load. An empty [Proxy] section no
  longer turns settings in other sections into proxy definitions.

- YAML profiles, proxy lists and rule sets check the depth and size of
  expanded aliases before copying them. Large merged mappings no longer
  compare each key with every earlier key.

- Rule set files drop the inline comment of a member line, written after whitespace as `// …`,
  `# …` or `; …`, the same way inline `[Ruleset]` sections and rule lines do. The comment was
  previously kept as part of the member's value or last parameter.

- Redacted profile exports and profile comparisons mask `[Keystore]` `base64=` material, WireGuard
  `preshared-key` values, and secret keys written with spaces around `=`, such as a WireGuard
  section's `private-key = …`. A quoted secret value is masked up to its closing quote, past escaped
  quotes, and a secret key inside quoted text such as a script argument masks the rest of that text.
- Redacted profile exports and profile comparisons mask the `[MITM]` `ca-p12` archive, which holds
  the CA's private key, and its `ca-passphrase`.

- A MITM HTTP/2 request is no longer sent upstream when its stream is reset or the client
  connection closes while rules are evaluated or the upstream connection is set up.

- MITM hostnames no longer hang after a network change or system wake. Kept-alive upstream
  connections opened before the change take no new request, which opens a fresh connection
  instead; requests already in progress on them may finish.

- AnyTLS profiles accept an explicit `tls=true`. TLS remains mandatory, and
  `tls=false` is rejected during validation.

- Policy names are case-sensitive. Definitions, duplicate checks, rule and
  group references, and editor rename and duplicate checks compare exact
  names, so `Proxy` and `proxy` can coexist and a rule naming `direct` no
  longer resolves to `DIRECT`. A `[Proxy]` entry named exactly `DIRECT` (such
  as `DIRECT = direct`) is ignored and the built-in policy is kept; other
  built-in names in `[Proxy]` and any built-in name in `[Proxy Group]` still
  fail to load. The collision error no longer claims case-insensitive
  matching. Saved group history involving names that contain uppercase
  letters is reset once after upgrading.

- Smart groups try members near the best score first and leave members whose
  latest availability test failed for last; connection failures lower a
  member's score instead. Each retry tier is shuffled. Destination records are
  kept per member: a failed record moves a near member out of the first tier,
  and the fastest successful record stays first within a margin that widens
  with the number of records. Avoided members are left out of scoring and
  placed last unless every member is avoided. Cold connectors start a backup after 500 ms, with further backups on
  bounded exponential intervals; TCP and HTTP share this behavior. Winning dials
  abort abandoned attempts without waiting for them. Manual overrides remain
  strict.

- Web connection details and routing disclosures keep their expansion across
  refreshes, filtering and transitions from live sessions to recent history.
  Expired connections release their saved disclosure state.

- Host startup, readiness and shutdown errors refer to the engine consistently,
  while retaining the underlying failure details.

- Proxy endpoint dials honor the active profile's ordered Host mappings and
  per-domain DNS servers instead of bypassing them through system DNS. Endpoint
  resolution retains snapshot isolation, address-family and interface constraints.

- Windows process attribution can resolve service executable names without opening
  their process handles. Native device paths are exposed only after conversion to
  a drive-letter path; otherwise attribution retains the executable name alone.

- Reloading a profile now applies its changed log level when no explicit CLI
  log-level override is present; explicit overrides remain authoritative.

- Stopped embedded runtimes release their tracing event journal, allowing host
  event readers to drain buffered events and then receive a closed-stream error.

- Embedded runtime file logging continues when retention cannot inspect or remove
  an older log file, while new-file and write failures still disable the file sink.

- Windows gateway neighbor metadata retains resolved Probe/Delay/Stale entries as well as
  Reachable/Permanent entries, preventing intermittent device-rule misses after cache aging.
- MITM HTTP/2 captures mark interrupted origin responses as incomplete, retain streamed body
  prefixes, and reset the affected response stream instead of reporting a successful completion.
- UDP forwarded from WireGuard peers to local services or DIRECT destinations preserves the
  client's source port when available and uses an ephemeral port when the preferred bind fails,
  including insufficient permission for low ports. Forwarding passes the port independently of logs.
- Script HTTP requests decode URL credentials before Basic authentication, honor explicit
  Authorization headers, and report invalid or oversized compressed responses as callback errors.
- Fake-IP leases are keyed by lowercase name and new names can displace retired reservations.
- TUIC and Hysteria2 UDP packets are fragmented and reassembled, half-closed TUN flows are reset
  when the peer never finishes, and raw-IP bridge packets are dropped under receive backpressure.
- DNS delay is measured from actual resolver responses, protected TCP retries are accounted, and TFO
  overrides apply to captured bootstrap and policy-routed DoQ and DoH3 lookups.
- Reloads release pooled transports of the replaced snapshot, unresolved rule targets are rejected
  before activation, and in-flight FFI requests are released when shutdown begins.
- Scripts pass binary bodies through base64 in both directions and release retired dependency
  graphs.
- HTTP and SOCKS5 listeners keep independent bind addresses, and sniffed HTTP the engine cannot
  parse is relayed as raw TCP.
- A SOCKS5 proxy that rejects a request is reported with its reason, such as connection refused or
  host unreachable, including servers that close right after the reply code.
- Inspected HTTP sessions open a new origin connection when the kept-alive one has unread data,
  such as a body sent after a 304 or another response that must not have one, or has been closed.
- Script log, notification, and logbook records keep at most 64 KiB per text field, and long
  multibyte messages are cut on a character boundary instead of failing the script.
- A `[Script]` entry whose local `script-path` is missing or unreadable no longer stops the profile
  from loading. The failure is logged once at load, and each invocation of that script returns no
  result: HTTP messages pass unchanged and `SCRIPT` rules do not match.

## 0.1.0-beta.3 - 2026-09-03

### Added

- Versioned native Control API contracts, connection decision traces, operational event
  classification, bounded history cursors, session-pool telemetry, and keyword log filtering.
- Managed client-policy modules, real-IP domain mappings, explicit capture recovery, service-manager
  readiness notification, and additional Linux capture regression coverage.
- Embedded dashboard localization for Chinese and English, together with aligned group, provider,
  connection, diagnostics, event, and log controls.
- Optional `scripting` and `jq-rewrite` build features. Both remain enabled by default;
  `--no-default-features` produces a smaller build that explicitly rejects profiles using the
  omitted capabilities.

### Changed

- Automatic group probing now covers nested concrete members, publishes incremental progress, and
  preserves Smart exploration, load-balance affinity, and valid selection state across reloads.
- Provider loading activates usable cached data before refresh, separates readiness and refresh
  status, bounds filter compilation, and protects remote source details in control output.
- Router, group, DNS, capture, UDP relay, Control API, and embedded UI internals were split into
  smaller modules without changing their external contracts.
- Build feedback is faster through a dedicated fast-release profile, narrower revision
  invalidation, reusable interoperability artifacts, and a separate profile workspace crate.
- Legacy DSA support was removed from the SSH dependency surface; currently supported key and
  transport behavior is documented in the protocol maturity matrix.

### Fixed

- Transparent DNS redirect ordering and reply-source preservation, incremental route reconciliation,
  TUN transition recovery, duplicate network-path notifications, transient TUN I/O errors, and
  oversized IPv6 UDP reply fragmentation.
- HTTP/1 and HTTP/2 inspected-origin reuse, saturated HTTP/2 session driving, upload byte accounting,
  WebSocket frame bounds, and UDP ingress/backpressure behavior.
- AnyTLS stream-open timeouts, MASQUE datagram underlying redial, H3 buffered-write pipelining,
  protocol session isolation, QUIC session eviction, Snell UDP failure propagation, and bounded
  Shadowsocks unknown-session work.
- Module prepend ordering, quoted group members, remote ruleset/input expansion bounds, provider
  duplicate naming, group-test cancellation, and event/log retention isolation.
