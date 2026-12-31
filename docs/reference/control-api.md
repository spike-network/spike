# Control API contract

Spike's native Control API is served below `/spike`. `GET /spike/api` reports
the current API version, the oldest compatible version, and a versioned feature
inventory. Individual responses keep their endpoint-specific `schema_version`;
those schema versions are independent from the global HTTP API contract.

Clients should send `Spike-Control-Api-Version: 1`. The header is optional for
legacy clients. A malformed value returns `400`; a valid but unsupported version
returns `426 Upgrade Required`. Every response includes the server's current
version in the same header, including authentication and negotiation failures.

An empty controller password (`@127.0.0.1:6170`) leaves the API
unauthenticated, so the passwordless guards apply: the Host must be local and
browser requests must be same-origin. With a password, five failed attempts in
a minute ban the source for ten minutes. Loopback requests carrying a foreign
`Origin` are banned the same way, since any web page can reach a loopback
controller; native local clients send no `Origin` and are never banned.

The version header expresses wire compatibility. Feature versions describe the
minimum payload contract for optional capabilities and let thin clients fail
visibly instead of guessing support from missing fields.

`spike api-info` prints the same discovery schema for the local binary, without
loading a Profile, creating runtime directories or contacting a daemon. It adds
`allocator`, which is `mimalloc` for the Linux build of that name and `system`
otherwise; `GET /spike/api` has no such field. The command does
not describe an already-running process: query that process's `GET /spike/api`
separately, particularly while replacing its executable during an upgrade.

`features.client_policy_read_lease = 1` advertises the reader side of the managed
client-policy store protocol. Before loading a Profile's includes and modules,
Core takes a shared lock on `.spike-client-policies-v1/readers.lock` beneath the
module base directory if that store exists. The publisher owns initialization
of the stable directory and lock before publishing any reference to this store;
they must never be replaced while the store is in use. A collector must hold
an exclusive lock and separately serialize publishers and protect current and
pending configuration dependencies. This capability alone does not perform GC
or authorize deleting legacy `.spike-client-policies` files.

The lease lasts through remote include loading and module expansion. Lock
contention times out after two seconds with a visible load error; cancellation,
failed loading and process exit release the lease. A malformed store or lease
fails visibly. A store first appearing while the loader rereads the main file
requires retrying the load, rather than expanding an unleased dependency.
Older binaries/processes do not advertise this capability. Ordinary Profiles
without the versioned store do not create lock files or opt into reclamation.

## Embedded request errors

The C ABI and Rust embedded request API share the JSON envelope
`{"ok":true,"result":...}` / `{"ok":false,"error":"..."}`. Errors may also
contain an optional stable `code`; errors without a classification omit it.
Clients must branch on `code`, not the human-readable `error` text. Provider
refresh errors use `provider_refresh_disabled` and
`provider_refresh_not_found`. The HTTP provider refresh endpoints include the
same additive codes in their 409/404 bodies (and resource-compatibility 400
responses), without changing status codes or error text. Unknown refresh task
IDs return `provider_refresh_task_not_found` on HTTP and embedded queries;
`provider_refresh_not_found` is reserved for an unknown resource when starting a
refresh. Clients must not confuse an expired task with a missing resource.
Refresh requests join work already in flight; `provider_refresh_busy` is no longer emitted.

Managed TUN preparation (`spike_tun_prepare` / `prepare_tun_json`) returns
`network_unavailable` only when no usable physical outlet exists on macOS or
Windows. The same typed cause is preserved through embedded request and managed
TUN attach envelopes. Context wrappers do not change this code. Route conflicts,
command/API failures, parse errors, invalid plans and timeouts retain their normal
errors without this code. Hosts may quietly retry automatic recovery while showing
“Waiting for network”; explicit user activation still fails visibly. This does not
change Linux routing or grant permission to modify system network settings.
Missing one address family's default route does not make the other unavailable.
macOS missing-route diagnostics are recognized regardless of the command's exit
status, and a missing scoped route proceeds to the next reachable interface.

## Embedded policy details

The local embedded host can request `policy_details` for an exact policy `name`
and the current status `revision`. This reads the running snapshot, including
policies loaded through `policy-path` and policies derived for a group relay.
The result includes `type`, `host`, `port`, `username`, `underlying_proxy`,
`udp`, and `credential_kind`. Fields without applicable values are null. An
outdated revision or unknown policy fails the request.

The host should set `reveal_credential: true` only after an explicit user action.
Only then can `credential` contain an applicable password, pre-shared key, token
or UUID. The command is unavailable to HTTP and scripts. Hosts must not log or
persist the result.

## Embedded host event lifecycle

After an embedded runtime stops, its FFI event reader drains buffered events
and then returns an error envelope containing `closed`; hosts should terminate
that event pump. The process-wide tracing subscriber detaches the stopped
runtime's journal without detaching a newer runtime's journal. File logging
remains process-scoped and can continue across engine restarts.

## Embedded host runtime log files

Embedded hosts can set optional `log_directory` in their FFI startup JSON
(`RunOptions.log_directory` for Rust hosts) to enable process-lifetime file
logging. The first runtime creates `Spike-yyyy-MM-dd-HHmmss.log` using local
time; subsequent engine restarts in the same process append to that file.
File entries use the same filter, redaction, level, target, message and fields
as event logs, and each line is flushed after writing.

Before opening the new file, retention removes only direct `.log` files whose
creation time (or modification time when creation time is unavailable) is more
than seven days old. Directory enumeration, metadata, timestamp and removal
failures are skipped without disabling the new log sink; successfully removed
filenames are logged at info level after the new file opens. Failure to create
the directory or open the new file disables file logging for the process.
Later write or flush failures also disable the sink, without affecting event
logs or the engine and without recursive error logging.

The file limit is 200 MiB, or 400 MiB with verbose logging. Exceeding the limit
writes `LOG FILE EXCEEDED THE SIZE LIMIT!` once and stops file logging until
the process exits; files are not rotated.

## Geodata status

`GET /v1/geoip?ip=203.0.113.7` and the unversioned `/geoip` alias query the same
active country and ASN readers as `spike geoip` and routing rules. The response
contains `address`, `country`, `asn`, `organization`, `geoip-db-date`, and
`asn-db-date`. Missing lookup results and unavailable database dates are JSON
`null`; database dates are build timestamps, not download times. Both IPv4 and
IPv6 are accepted. Missing or invalid `ip` returns HTTP `400`. Existing header
authentication applies; this endpoint does not accept query-string credentials.

Runtime `$httpAPI` scripts use the same query, accepting `ip` in the URL or the
parameters object. Script errors return the usual `{ "ok": false, "error": ... }`
value. Editor scripts query their private database context and never fall back
to the active runtime. The native `POST /spike/geoip/lookup` schema is unchanged.

Embedded hosts may supply optional `bundled_geodata` with absolute `country`
and/or `asn` MMDB paths in their FFI startup JSON (`RunOptions.bundled_geodata`
for Rust hosts). These are read-only fallback resources: explicit environment
file overrides remain authoritative, otherwise an existing cache wins, and
only a missing cache selects the bundled file. Downloads still target the
original writable cache/override paths, never the bundled inputs. Ordinary
reload and isolated editor drafts retain the host inputs; editor source guards
bind the actually selected paths and contents and reject cache appearance or
resource changes. No complete database or default update URL is supplied by
this input mechanism. Bundled reader metadata may be present with no cache
timestamp; actual distribution and download/activation acceptance are separate.

`GET /spike/status` includes optional `geodata` metadata for the active snapshot:
`automatic_updates`, and separate `country` / `asn` objects with `loaded`,
`update_source_configured`, `database_type`, `database_build_unix`, and
`cache_modified_unix`. Older responses omit `geodata`; clients must allow this.

Country and ASN automatic refresh use a seven-day cache-age interval. A missing
cache or unloaded reader is scheduled immediately; disabling automatic updates
still prevents background attempts. Manual updates do not wait for this interval.

Database type and build time come from the loaded reader. Cache modification
time comes from the current configured cache file (including environment path
overrides), not necessarily the bytes retained by that reader. Missing files,
directories, or unavailable timestamps omit the cache time. It is not proof of
a successful download or activation. Status reads neither refresh nor reload
databases; the new metadata does not expose source URLs or cache paths.

`features.geodata_update = 1` advertises `POST /spike/geoip/update` with
`{"database":"country"}` or `{"database":"asn"}`. It downloads only the
selected database using its active configured URL and the existing outbound
policy, even when automatic geodata updates are disabled. No configured source
is an error; it does not invent a default URL. Resource-refresh and reload locks
serialize the operation with existing refresh and activation work.

After the validated cache write, Core rebuilds from cached resources and returns
the normal `ControlReload` response. It neither force-fetches other databases or
subscriptions nor changes the automatic-update switch or background retry state.
Downloads use the existing 120-second timeout; synchronous clients should allow
additional time for activation. Errors are returned visibly. A failed download
does not replace the old cache; a later reload failure leaves the old runtime
active but may leave the newly downloaded cache on disk. This is not a joint
cache/runtime rollback transaction. Inspect `/status` after success for metadata.

The embedded FFI `update_geodata` command uses the same Core operation and
accepts `database` plus `expected_profile`. As with guarded reload, Core checks
the expected active path while holding the reload lock, before selecting a
source or downloading. A stale binding fails instead of updating the newly
selected configuration. The Mac request model requires this path field.

## Host-managed TUN capture changes

While the App or Packet Tunnel owns the TUN routes, its capture plan is fixed
when capture starts. A reload whose profile captures differently still
activates; the result lists `capture.tun_plan` under `restart_required`, and
`/status` sets `capture_restart_required: true` until the host restarts
Enhanced Mode with a plan prepared from the active profile. The field is
omitted when false. An invalid capture plan still rejects the reload, and
attaching a plan that does not match the active profile fails.

## Network-bound DNS snapshots

When a `[SSID Setting]` declaration matches the network used to construct the
active snapshot, `/status` includes the optional `network_setting` object.
It reports the zero-based declaration `index`, `expression`,
`dns_servers_overridden`, and `encrypted_dns_servers_overridden`. DNS endpoint
URLs and credentials are not included. No match omits the object; older servers
also omit it. A status read does not discover a network or apply any setting.

DNS overrides apply at startup, explicit profile reload and network updates, with the
normal immutable snapshot activation and failure retention. Declarations use
first-match order; omitted fields inherit global DNS and an explicit encrypted
DNS `off` clears that field. It does not disable a TCP DNS transport explicitly
declared in the inherited global `dns-server`. Invalid selected encrypted
endpoints fail candidate construction, rather than silently using global DNS.
Changes are reported as `snapshot.network_settings` in reload previews/results;
fingerprints do not expose configured endpoint URLs.

Candidates with an explicit network identity also bind SUBNET/cellular rules
and subnet-group selection to that same immutable input. A changed identity is
reported as `snapshot.network_context` even when no SSID Setting matches;
the reload change summary does not expose the input's raw network names. Request-level
overrides retain precedence, and unbound callers retain existing host capture.
POST `/network/context` (including native API prefixes) accepts a network identity
object: optional `ssid`, `bssid`, `routers` (IP strings), `network_type`
(`wifi`, `wired`, `cellular`), `mccmnc` and `cellular_radio`. Omitted fields are
unknown; an empty object explicitly describes an unknown/disconnected network.
`features.network_context=1` advertises this endpoint. Normal authentication,
Host/Origin and runtime guards apply. The response is the current status.

Updates rebuild from the loaded configuration, not source files, and do not
download resources. DNS, rules and groups switch together; a failed candidate
retains the old snapshot and identity. Identical identities do not advance the
revision. Network updates emit `network-changed`, not `profile-reloaded`, and
preserve loaded-at time, selections, script feature flags and persistent store.
Native platform network events rebind the captured identity unless a host has
provided one. A host-supplied identity remains authoritative until DELETE
`/network/context` returns discovery to Core. Identity overrides are not persisted.
FFI hosts use `set_network_context` with `context` set to the same object or null
to reset. The Mac host observes physical network and Wi-Fi events independently
of open windows and sends available identity to this entry point. CoreWLAN
SSID/BSSID access requires macOS Location Services authorization; denied or
unavailable identifiers remain unknown. Mac General settings provide an explicit
Wi-Fi authorization action and permission status, without a startup prompt or
coordinate collection. Permission changes refresh identity. Real OS
grant/revocation and Wi-Fi transition acceptance remain pending.

When the virtual network interface keeps rejecting packet writes after its
bounded retries, Core stops enhanced-mode capture, logs a warning with recovery
guidance, and publishes `capture.tun-stopped` with `error` (the driver error, or
null) and `recovery` (turn enhanced mode off and on again, then restart Spike if
it recurs). A TUN capture configured at startup instead stops the runtime with an
error that says to restart Spike.

`suspend_requested` and `tfo_behaviour` are requested configuration, not evidence
of completed host suspension or SYN-data negotiation. Core applies TFO overrides
to new owned TCP connections in the documented transport scope. Captured DNS
bootstrap for proxy connectors takes the current dial's override for its UDP
truncation TCP retry, including explicit auto restoration. It shares the existing
physical DNS path and endpoint cache without changing other snapshot views.
Loopback socket-option checks do not establish SYN-data negotiation. The Mac host
consumes suspension requests to withdraw system proxy/capture while keeping Core
and explicit listeners running, then restores the user's retained preferences.
Host-feature flags still report actual state. Privileged takeover and real
network-transition acceptance, unowned bootstrap coverage, metered-network mode,
and iOS cellular fallback remain pending. Network identity uses the existing Core
capture, including launch-time `SPIKE_SSID` and `SPIKE_BSSID` inputs; missing
Wi-Fi identity is not guessed.

## Process-local policy traffic

`features.policy_traffic_metrics = 1` advertises the process-local policy counters.
`GET /spike/metrics.json` includes the additive, optional-on-older-servers
`policy_traffic_totals` array: `{label, upload_bytes, download_bytes}`, sorted by
label. It counts the same observed bytes as connection details, including inbound
protocol framing, under the connection's entry policy (the matched
rule or outbound-mode policy), not once per nested group or relay hop. TCP and
UDP use the same accounting. Live bytes are included immediately; completion and
recent-record eviction do not remove previously counted bytes.

`GET /spike/metrics` exports the same values as
`spike_policy_upload_bytes_total{policy}` and
`spike_policy_download_bytes_total{policy}` counters. Labels use Prometheus
escaping. Existing metrics remain unchanged. A label first appears when a
connection uses that policy, including zero-byte connections. Labels are retained
through reload and profile switching, with at most 4096 distinct labels; further
new labels aggregate into `Other` without evicting or resetting older counters.

These values belong to the current engine's shared connection log. A new engine
starts empty even when it restores persisted daily/weekly/monthly traffic history
or rankings. They are not derived from `/spike/traffic-overview`. Counter values
saturate rather than wrap. The compatible metrics endpoint below uses the same
policy values; per-interface accounting is not yet implemented.

## Traffic stat records

`GET /spike/traffic-stat-records/{period}` accepts `today`, `this-month`, or
`last-month` and returns `{schema_version: 1, ok, period, started_at_unix,
records}`. Each record is `{host, policy, upload_bytes, download_bytes}` for
finished connections in that period, merged by host and rule-matched entry
policy and sorted by total bytes descending. An unknown period returns 400.
Each period keeps at most 4096 host/policy pairs; later new pairs aggregate into
`Other`. Records persist with the traffic history. A new day clears `today`; a
new month moves `this-month` into `last-month` only when the months are
adjacent, otherwise `last-month` is empty. Records are not split by outbound
interface. `spike-cli dump traffic-stat-records <period> [--json]` prints the
same data.

## IP rewrite counters

`features.ip_rewrite_metrics = 1` advertises the additive `ip_rewrite` object in
`GET /spike/metrics.json`: `reflect_packets_total`, `reject_packets_total`,
`drop_packets_total`, and `response_drops_total`. The first three count matched
TUN ingress packets, including fragments, before flow creation. Suppressed
ICMP errors still count as reject; silent drop produces no reply.
`response_drops_total` counts replies discarded when the existing bounded TUN
egress queue is full. These values are independent of connection/traffic totals.

Prometheus exports `spike_ip_rewrite_packets_total{action="reflect|reject|drop"}`
and `spike_ip_rewrite_response_drops_total`. Both native and compatible metrics
endpoints retain these names; there are no invented `surge_*` aliases. Reload,
profile switching and TUN reattachment preserve counters within the same engine.
A new engine starts at zero; persisted traffic history does not restore them.
Older servers may omit `ip_rewrite`; typed clients default it to zero.

## Scraping compatible metrics

**Partial compatibility:** interface counters currently cover macOS, Linux and Windows
policy-directed outbound TCP opened by the shared connector and accepted proxy
TCP sockets (HTTP/SOCKS, MTProto, TCP port forwarding, DNS hijack and Linux
TPROXY capture), plus DIRECT, native Shadowsocks/SOCKS5 UDP, SOCKS5/DNS
hijack/Linux TPROXY UDP ingress/replies, native Snell v5
QPM, WireGuard peer UDP, policy-scoped native Quinn UDP, and resolver-owned
plaintext/protected/interface-bound DNS upstreams, TCP/DoT/direct DoH/DoQ/DoH3,
DNS bootstrap and native engine-owned HTTP resource downloads (including cold
startup and empty-group DIRECT fallback), plus Core's TCP sockets to local
external/Tailscale proxy helpers and Tailscale custom-DNS UDP/retry sockets.
Core's local SIP003 plugin stream and accepted underlying-bridge socket are
also observed; an already-metered underlying stream is not wrapped again.
Native system-resolver daemon I/O,
work without an engine owner, system curl fallback and other uninstrumented bootstrap paths,
external daemon traffic and other platforms remain uncovered. These are not whole-engine network
totals; the metric HELP text also marks partial transport coverage.
Connector workers spawned through the shared task entry point retain the
captured TCP/UDP observers even without a private DNS connector context. Ending
the parent's traffic scope or awaiting the worker under another engine's scope
does not transfer its byte accounting to that engine. This is observer ownership,
not additional transport coverage; unowned work remains outside these totals.
`GET /v1/metrics` and its `/metrics` alias return Prometheus text, not JSON. They
retain all native `spike_*` metrics and add these compatible names:

| Metric | Type | Source |
| --- | --- | --- |
| `surge_build_info{version,build,system}` | gauge | Always 1; Core version, Core commit (unknown if unstamped), OS and available OS version |
| `surge_uptime_seconds` | gauge | Engine control-plane uptime |
| `surge_memory_bytes` | gauge | Current engine process physical footprint on macOS; resident bytes on Linux; omitted when unavailable, never fabricated as zero |
| `surge_active_requests` | gauge | Live data-plane connection count |
| `surge_dns_cache_entries` | gauge | Current DNS result cache size |
| `surge_active_bans` | gauge | Active, unexpired unauthorized-access bans; no addresses exposed |
| `surge_policy_in_bytes_total{policy}` | counter | Policy download bytes from process-local connection accounting |
| `surge_policy_out_bytes_total{policy}` | counter | Policy upload bytes from process-local connection accounting |
| `surge_interface_in_bytes_total{interface}` | counter | Covered physical TCP and instrumented UDP bytes received, grouped by verified interface; UDP uses per-packet ingress metadata |
| `surge_interface_out_bytes_total{interface}` | counter | Covered physical TCP and instrumented UDP bytes sent, grouped by the kernel's last outbound interface |
| `spike_tcp_interface_unattributed_in_bytes_total` | counter | Covered TCP receive bytes whose interface could not be verified or admitted |
| `spike_tcp_interface_unattributed_out_bytes_total` | counter | Covered TCP send bytes whose interface could not be verified or admitted |
| `spike_udp_interface_unattributed_in_bytes_total` | counter | Covered UDP receive bytes whose interface could not be verified or admitted |
| `spike_udp_interface_unattributed_out_bytes_total` | counter | Covered UDP send bytes whose interface could not be verified or admitted |

Existing header authentication remains valid. Only GET on these two compatible
metrics paths also accepts one URL-encoded `x-key` query parameter. Wrong,
missing or duplicate query keys do not authenticate; other endpoints, including
native `/spike/metrics` and `/spike/metrics.json`, still require their existing
header credentials. Version negotiation, runtime preconditions, bans, CORS and
passwordless local Host/Origin restrictions are unchanged. Query credentials
are secrets: restrict scraper configuration and access-log visibility.

```yaml
scrape_configs:
  - job_name: spike
    metrics_path: /v1/metrics
    params:
      x-key: [mock-secret]
    static_configs:
      - targets: [127.0.0.1:6170]
```

Runtime `$httpAPI('GET', '/v1/metrics', {}, callback)` returns this text as a
string through the same Core implementation. Private editor scripts reject the
route rather than inspecting an active engine. macOS footprint includes the
embedded host process; the existing native performance resident-memory field is
unchanged. No host-wide network totals or guessed interface labels are exported
as engine interface traffic.

Physical stream counters observe only successful socket byte reads/writes below
TLS and proxy framing, not IP/TCP headers or retransmissions. A physical socket
is wrapped once, including when tunneled through multiple proxy layers. A
proxy's accepted and outbound sockets are two distinct physical transports;
when both use the same interface, both contribute their actual I/O. Accepted
sockets count protocol handshakes and rejected requests' consumed bytes, before
HTTP/SOCKS dispatch or MTProto decryption. Buffered replay, MITM and stream
wrappers do not add another physical observation. Control API sockets and
in-memory TUN/netstack streams are not counted as accepted physical proxy TCP.
A captured worker context preserves its engine owner after the dial returns;
explicit private worker contexts do not inherit the active engine's observer.
The engine retains cumulative interface counters after socket closure, across
reloads and profile switching; a new engine starts with no interface series.
Persisted traffic history never restores them. Interface labels are bounded at
128 per engine; unavailable observations and excess new labels go to the native
unattributed counters, not a guessed interface. Existing labels keep counting.
The existing native JSON schema and logical traffic/rate totals are unchanged.

On macOS, the transport foundation can also query a borrowed socket's last
outbound interface through XNU's `SIOCGCONNINFO`, without retaining a duplicate
descriptor. The private ioctl is isolated behind a fallible platform adapter;
other platforms explicitly return unsupported. It reports the kernel's stored
interface, not the configured binding, the source address's owner, or a guessed
default route. Local TCP/UDP IPv4/IPv6 tests cover outbound and accepted sockets,
strict binding, unavailable-interface fallback, and a connection to the host's
own non-loopback address routed through loopback. This observation does not
identify each received UDP datagram's ingress interface. See Apple's [request ABI](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/socket_private.h)
and [IPv4 implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/in.c).

The shared transport crate additionally supplies a macOS per-packet UDP ingress
receiver using IPv4 `IP_RECVIF` and IPv6 packet-info ancillary data. Unlike the
last-outbound query, it observes each consumed datagram's ingress interface,
including the first packet on an unconnected socket and mixed IPv4/IPv6 packets
on a dual-stack socket. It preserves source addresses, zero-length messages and
datagram boundaries. Payload and control truncation are reported separately;
missing/truncated metadata or a failed interface-name lookup leaves the
interface unknown without discarding the received payload. Construction enables
receive metadata on the borrowed socket, and leaves it enabled after dropping
the receiver; no descriptor is copied or retained.

Linux uses the same receiver with IPv4 `IP_PKTINFO` and IPv6 packet-info
ancillary data. Linux has no per-socket last-outbound record, so TCP bytes in
both directions and UDP sends use a kernel route lookup (`RTM_GETROUTE`) built
from the socket's own keys: destination, bound source, `SO_MARK`, effective UID,
protocol and ports. A socket bound with `SO_BINDTODEVICE` reports that device
without a lookup. A transparent socket (TPROXY-accepted TCP, transparent UDP)
has the client's original, non-local destination as its local address, which
the kernel rejects as a route source; when that lookup fails, the socket is
routed again without its source, so source-based policy rules do not apply to
it. Results are cached for one second per socket key. This is the
kernel's routing decision, not an observation of the transmitting interface:
netfilter reroutes after the lookup are not reflected. Failed lookups, and
sends on an unconnected UDP socket without a destination, count as
unattributed. Native QUIC sockets keep quinn-udp's batched GRO receive path on
Linux, so their received bytes count as unattributed UDP.

Windows uses IP Helper `GetBestRoute2` with the socket's local source and actual
send destination (or connected peer), preferring explicit `IP_UNICAST_IF` or
`IPV6_UNICAST_IF` bindings. Results and misses are cached for one second per
source/destination/interface key, including IPv6 scope IDs; mapped IPv4 addresses
are normalized. Labels use interface aliases, matching the Windows host's network
interface list. Like Linux this is the kernel route decision, not observed
transmit: a later routing change is visible after cache expiry. Rejected lookups
and unconnected sockets without a destination stay unattributed. UDP receives use
Winsock `WSARecvMsg` IPv4/IPv6 packet info when the provider supports it, never the
last send's route. Missing or truncated ancillary data leaves the bytes
unattributed; truncated payloads count only copied bytes. Native Windows QUIC
keeps packet-info, ECN and coalesced datagram boundaries below protocol parsing;
if control truncation loses those boundaries, it counts but does not deliver
that receive to QUIC. This does not
include external daemons' remote traffic or change logical traffic totals.

DIRECT, native Shadowsocks and SOCKS5 UDP sessions use this receiver below logical
datagram framing, with the engine owner passed explicitly into the session
worker. Successful sends use the socket's last outbound interface; sends within
each session are serialized. Receives use per-packet ingress metadata, never
the last send's interface. Metadata setup failure preserves socket I/O and records received
bytes as unattributed. Empty datagrams, WouldBlock and failed sends add no bytes;
truncated receives count only bytes copied into the buffer. DIRECT used as a
datagram underlying counts the encrypted/framed physical payload once, not the
outer logical payload again. Verified TCP and UDP observations share the same
128 interface labels; unattributed UDP and TCP bytes have separate diagnostic
counters. Existing logical connection and policy totals are unchanged.

Native Shadowsocks counts the encrypted/address-framed packets before decrypting
or rejecting invalid replies, not only delivered plaintext. A Shadowsocks
session over a policy datagram does not add another physical counter layer.

SOCKS5 similarly counts address-framed UDP before parsing or discarding invalid
replies. Its newly dialed TCP control connection uses the owning engine's TCP
observer below TLS; a supplied underlying stream is not wrapped a second time.
The same UDP path is used for Core's SOCKS relay to Tailscale/external helpers,
but does not count the helper daemon's own remote I/O. Core's `external` connector
also observes its local TCP stream before SOCKS handshakes, including preopened
UDP control sockets. Each socket retains its dial-time counter owner, even when
later I/O runs outside that scope. The supplied control stream is not wrapped a
second time by the UDP session. Consumed rejection bytes remain counted, while
process ownership, retries and half-close behavior are unchanged. Loopback
regressions use a synthetic SOCKS responder and an owned placeholder child;
they do not establish new external-helper interoperability or soak evidence.
Tailscale's separate TCP forwarding and custom-DNS control/retry sockets also
capture the current engine observer before SOCKS handshakes. Its custom-DNS UDP
socket counts the SOCKS address-framed packet before parsing, including invalid
replies. Forwarding retains the original counter owner and session lease through
later I/O and half-close; DNS cache hits add no bytes. Isolated regressions cover
both UDP relay families, truncation retry and errors with synthetic SOCKS/DNS
responders and an owned placeholder child. They do not establish new official
daemon interoperability or remote-I/O accounting.

The Tailscale policy HTTP bridge also meters its accepted Core-side socket
before parsing CONNECT or absolute-form requests. Its existing remote stream
is not wrapped again. Dynamic-route warm-up and native probes explicitly bind
the engine's traffic owner before creating pooled sessions; bridge workers
retain that owner and the existing private connector scope. Loopback tests
cover control/DERP routing, early CONNECT data, HTTP target rewriting,
half-close, rejected requests and private retirement. This does not count
remote sockets opened by the official daemon itself.

SIP003 retains the dial-time counter owner in its returned local stream and
the existing worker owner in accepted bridge streams. Both Core-side sockets
are counted separately, not treated as the plugin's remote connection. Process
reuse, queueing, half-close and private worker retirement are unchanged.
Loopback tests use a cached placeholder instance and a synthetic byte-stream
peer; they verify accounting and instance retention, not new plugin reference
interoperability or remote-I/O coverage.

UDP session dispatch also scopes TCP dials to its explicit engine owner.
HTTP/2 CONNECT-UDP, VMess, AnyTLS and Snell child workers inherit the existing
connector context, including physical TCP telemetry and private editor task
retirement. UDP carried over TCP counts socket bytes below TLS and protocol
framing, including failed handshakes; it does not add logical datagram bytes.
This context propagation does not instrument native QUIC sockets.

The DNS-context inheritance adapter captures the current TCP and UDP telemetry
owners along with its DNS scope, rather than clearing them on the child's first
poll. It retains those owners after the parent exits and restores the caller's
context when nested work completes. Entering a new private editor scope still
clears ambient telemetry; worker admission and retirement remain unchanged.
Loopback tests cover async and blocking capture, distinct owners and private
isolation. This does not add instrumentation to previously uncovered sockets.

SOCKS5 UDP associations also count their original inbound socket before source
binding, framing validation or bounded-queue admission. Malformed, fragmented
and foreign-source datagrams still contribute consumed physical bytes, without
being forwarded or creating request records. Ingress metadata is enabled before
the relay address is advertised, so the first queued packet can be attributed.
Replies retain the existing nonblocking send/drop behavior and count successful
address-framed socket writes, not a channel send or a second logical payload.
The accepted socket and its policy outbound are distinct transports and each
counts its actual bytes, including when both use the same interface.

Native Snell v5 QUIC Proxy Mode sockets retain their explicit engine owner and
count the initial/repeated encrypted envelopes and later raw QUIC packets.
Each pre-response socket replacement reinitializes per-packet ingress metadata
before sending, while retaining the existing source-mapping and establishment
behavior. A policy-datagram underlying counts at its own physical socket and
does not acquire another QPM counter layer. This is not a Quinn adapter and
does not add coverage for other native QUIC protocols.

WireGuard Direct peer transports retain the explicit engine owner supplied by
TCP, UDP and native-probe session factories. Handshakes, keepalives and encrypted
data count at the original connected UDP socket; receives count before BoringTun
validation, including rejected packets. Endpoint DNS refresh rebinds the observer
and ingress metadata to the new socket without resetting totals. Handshake AF41
marking and restoration remain unchanged; successful writes count before a
possible traffic-class restoration error. Policy transports count at their
existing underlying physical socket, not at an additional WireGuard layer or
the in-memory tunnel netstack. Endpoint DNS requires an explicit resolver or
connector engine owner to contribute physical observations.

The common Quinn factory also retains physical UDP observations for
policy-scoped native QUIC, below obfuscation and port hopping. It preserves the
current Apple single-message backend's ECN, destination and fragmentation
capabilities. Actual rejected sends do not contribute bytes even when Quinn
treats the error as non-fatal; truncated receives count copied bytes but are
not delivered to QUIC. Existing policy-datagram sockets are not wrapped again.

DNS upstream sockets bind observations to their resolver's engine, independent of the
caller's telemetry scope. Plain UDP, protected/interface-bound DNS and raw
message relays use the same borrowed UDP meter as proxy transports. TCP retries
and direct TCP/DoT count below DNS framing/TLS; direct DoH uses owned TCP below
HTTP/TLS (compressed wire bytes, not decoded DNS body bytes), while preserving
HTTP/1.1 and HTTP/2 pooling, TLS verification, gzip, URL auth and bounded redirects.
Ordinary direct DoH retains OS endpoint resolution; interface diagnostics retain
their explicit bootstrap and socket binding. Neither direct path enters policy
rules. Private connector workers use request-time admission and retire with their
scope. DoQ/DoH3 retain the owner in the
native Quinn socket and internal workers. Cache hits add no physical bytes.
Graph-free DNS bootstrap shares its parent's counter owner, not its Host rules
or policy engine; isolated editor DNS uses its own draft engine's counters.
Resolvers constructed without an owner do not adopt an ambient engine.
Reload retains the existing metrics object; restart creates fresh counters.

Protected capture DNS also meters the physical TCP socket used after a truncated
UDP response, before DNS length framing. It retains the original explicit
interface, complete IPv6 SocketAddr and TFO override. A dual-stack regression
checks exact UDP plus TCP counts for address queries and raw messages under all
three TFO overrides, with the resolver owner distinct from the calling engine.
The previous protected-DNS regression verified retry success but not its TCP
counter contribution. This is socket accounting evidence, not TFO negotiation
or real privileged capture acceptance.

DNS hijack listeners also count actual accepted UDP/TCP socket I/O. On macOS,
UDP ingress metadata is prepared before the bound socket is published; sends and
last-outbound-interface observations are serialized on the shared UDP listener.
On Linux, UDP queries count on the arrival interface from the same packet-info
message that supplies their local destination. A transparent reply source is
not a local address, so the kernel cannot route the reply socket's own keys;
each reply counts on its query's arrival interface instead. That matches the
egress interface unless routing to the client is asymmetric. On both platforms
receive bytes count before DNS validation or concurrency admission, and
responses count successful writes. Accepted TCP counts length prefixes,
query bodies and replies, including bytes consumed before rejecting a bad frame.
Listener and upstream are different physical sockets and each counts once;
in-memory TUN/netstack DNS paths are not given an extra physical counter layer.
Resolver ownership is explicit, independent of the caller's telemetry scope.

Linux TPROXY capture counts its client-side sockets the same way. Accepted TCP
counts both directions on the route back to the client, found by the
transparent-socket fallback above. The UDP listener enables packet info, so
each captured datagram counts on its arrival interface before gateway
authorization or session admission. Session replies count successful writes on
the route from the transparent reply socket to the client; DNS queries the
capture listener answers itself count their replies on the query's arrival
interface, as the hijack listener does. The proxy or DIRECT leg of each flow is
a separate physical socket and counts once on its own interface.
Linux transparent destination/reply handling is unchanged.

Native HTTP resource downloads retain an explicit engine counter owner even
before the first policy graph exists or when an empty provider group uses DIRECT.
Loopback module installs keep their direct routing and use the current engine's
counters. Bytes are counted below HTTP/TLS, including gzip wire bytes and failed
HTTP responses; redirects retain the same owner and still reroute each hop.
Cache hits add no physical bytes. In-flight fetch sharing separates different
counter owners. Standalone resource reads do not adopt an ambient engine, and
connection workers retain the caller's existing private admission scope.
IPv6 URL brackets are removed only for resolution and TLS hostname handling;
the HTTP authority remains bracketed. Isolated dual-stack regressions verify
exact plaintext wire counts, compressed redirects, failed responses, concurrent
owners and cold snapshot/cache reuse. They do not prove TLS byte equality,
external interoperability or long-running behavior.

Coverage remains **partial**:
native system-resolver daemon I/O, system curl fallback and other uninstrumented bootstrap paths,
work without an engine owner,
external daemon traffic and non-macOS interface accounting are not connected.
These series are not the engine's complete physical network totals.

## Runtime profile switching

Named profile switching builds against an explicit candidate path. The selected
path stays on the active configuration while validation and candidate loading
wait; it is published only after snapshot activation and store selection, with
no intervening await. Failed validation or cancellation while waiting for the
cache writer therefore cannot leave a new selected path paired with the old
runtime. Expected-profile checks still reject stale callers. This guarantee
does not establish cancellation-safe rollback of partially reconciled network
or listener resources later in activation.

Named switching retains structural/schema source preflight, but RULE-SET and
DOMAIN-SET expansion runs after the candidate's remote include namespace loads.
This permits cold-cache wildcard-imported named Rulesets to resolve before they
are mistaken for local file paths. The asynchronous ruleset loader still rejects
missing local files and invalid expanded rules before publication; duplicate
proxy-name preflight also remains enforced. The standalone named-profile check
command retains its existing local ruleset expansion behavior.

Reload retains an internal activation plan covering the original revision and
startup fingerprint, listener settings, and hot/restart-required classification.
It rechecks that plan before and after fake-IP activation preparation, before
publishing resource caches or swapping the snapshot. A changed startup baseline
rejects activation through the existing listener/network rollback path. Private
authentication fingerprints are compared even when redacted display summaries
are identical; neither the fingerprints nor an activation permit are returned
to clients.

The shared remote named-section refresh regression exercises the synchronous
resource-update path with Ruleset, WireGuard and Tailscale in one include document.
Successful refresh advances one snapshot revision, updates routing and gives
matching loaded/cached section projections with read-only remote origins. Reads
bound to the old revision or cache binding are rejected. A subsequent remote/local
name conflict rejects publication and retains the successful snapshot, cache
binding and editor projections. This is isolated control-plane evidence, not
installed editor GUI acceptance or coverage of every module/generation race.

Snapshot loading reads MTProto's cache or bundled DC table without starting a
background refresh. Initial runtime attachment and successful reload publication
bind the active routing graph and permit policy-aware refresh. A candidate that
fails later dependency validation therefore cannot start that download or update
the DC cache. Prepared editor candidates remain unactivated.

Script runtime attachments hold weak routing/DNS dependencies, avoiding a
Router-to-script-to-Router ownership cycle. Each invocation pins its dependency
graph before waiting for session admission and retains it through worker
completion. Retaining a script handle alone does not retain a retired snapshot;
new invocations against retired dependencies fail rather than borrowing the
current runtime's graph. This does not transfer prepared identity ownership or
complete an editor publication transaction.

## Information panels

Embedded hosts use `panels` and `refresh_panel` FFI commands with the same
response shapes and cache. `refresh_panel` accepts `name` and an optional
`trigger` (`button` by default, or `auto-interval`); no background execution
is added by the bridge.

`features.panels = 1` advertises `GET /spike/panels` and
`POST /spike/panels/{name}/refresh`. These native endpoints use the normal
Control API authentication. Encode the panel name as one URL path segment.
The list returns `{ok, revision, panels}` in Profile declaration order.
Each panel contains `name`, `title`, `content`, nullable `style`, `icon`,
`icon_color`, `script_name`, `update_interval`, `last_updated_at_unix` and
`error`, plus `refresh_due` and `refreshing` booleans.

Before the first successful execution, content comes from `[Panel]`. Omitted
static titles use the panel name; quoted `\n` in content becomes a newline.
Styles are `good`, `info`, `alert` or `error`. A dynamic panel must reference
an existing generic script; a missing or non-generic reference rejects the
candidate snapshot without replacing the active configuration.

An empty refresh body or `{ "trigger": "button" }` requests a manual refresh.
`{ "trigger": "auto-interval" }` runs only when the configured nonnegative
whole-second interval is due. Without `update-interval`, only manual refreshes
execute scripts; zero makes every automatic request due. The interval is
measured monotonically from the last attempt, including failed attempts, so
reopening a menu does not retry a failing panel continuously. No background
timer evaluates panels. Concurrent refreshes of the same panel return its
cached content with `refreshing: true` instead of starting duplicate scripts;
other panels remain independent. Reads never execute scripts.

Invocation uses `$input = {purpose: "panel", position: "policy-selection",
panelName: name}` and the requested `$trigger`. The existing script runtime
provides network policy routing, `$argument`, persistent store, timeout,
session admission and output limits. `$done()` must return an object with a
string `title`; optional fields are `content`, `style`, `icon`, and `icon-color`
(also accepted as `icon_color`). Missing optional fields are empty/null, not
inherited from an older result. An invalid result or script error preserves
the last successful content and timestamp while reporting a panel-local
`error`. Refresh responses are `{ok, revision, panel}`; an execution failure
returns `ok: false` with cached content, while an invalid request or unknown
panel returns HTTP 400. Static panel refresh is a no-op.

Panel scripts' `$httpClient` accepts IPv6 literal URLs: routing, dialing and
TLS use the unbracketed IP, while HTTP Host retains the URL's bracketed
authority. This applies to ordinary routing, an explicit policy and a temporary
`policy-descriptor`; it does not bypass the configured IPv6 or TLS settings.
Loopback panel-refresh regressions verify HTTP authority and cached content,
not HTTPS interoperability or installed menu interaction.

Results are process-local, bounded by the configured panels and existing script
limits. An unrelated reload copies cached content into the new snapshot when
the panel and script declarations and loaded script contents are unchanged.
Changes to a panel, any script declaration or loaded script content reset the
affected panel cache to its static declaration. Profile switches and engine
restart start fresh. In-flight executions retain their original snapshot and
cannot overwrite a newer revision. Mac hosts render these results in the Panels
submenu; the endpoints themselves do not create GUI elements or system notifications.

## Rule notifications

An actual routed request that uses a rule with `notification-text` publishes
`rule.notification`. Its `data` contains `title`, `subtitle`, `body`, a unique
`identifier`, and a redacted display `rule`. The same payload is queued for
configured `notification` event scripts; the existing bounded script-event queue
and prohibition on posting notifications from notification handlers still apply.
Use `GET /spike/events?kind=rule.notification` or the normal event stream to
consume these events. On macOS, the host delivers them through UserNotifications
when permission allows. The headless runtime does not manage desktop permissions.

Notifications are throttled per used rule, not per host or connection. The default
`notification-interval` is 300 seconds; zero allows every use. Set-reference
declarations share one throttle across their expanded members. State is bounded
by the compiled rules, belongs to the active snapshot, and resets on reload or
restart. Route explanations, editor forks, skip-proxy and outbound-mode overrides
do not post a rule notification. Rule hit counters still record all uses, including
those whose notification was throttled.

## Runtime shutdown

`POST /spike/stop` (also exposed as `POST /stop` by the compatibility API)
returns `{"ok":true,"stopping":true}` before requesting graceful shutdown.
The headless runtime drains connections using the same path as a termination
signal. An embedded runtime publishes `runtime.stop-requested` instead; its
host must perform any platform cleanup and then shut down Core. On macOS,
Spike handles that event through its normal application termination path so
the helper can be disarmed and the system proxy restored first.

## Host-owned features

The macOS and Windows hosts publish their current system proxy and enhanced mode
states to Core. `GET /spike/features` lists their enabled state and availability.
`GET /v1/features/system_proxy` and `GET /v1/features/enhanced_mode` return
the same enabled values individually. A headless runtime reports both as
unavailable and disabled. An embedded host with its helper ready can handle
system proxy changes requested through `POST /spike/features`. Enhanced mode
changes go through the host application.

The embedded `system_proxy_bypass` request returns `domains`,
`set_system_socks_proxy` and `exclude_simple_hostnames` from one active snapshot.
The macOS host passes these to its Helper and reapplies them after a profile
reload. `exclude_simple_hostnames` defaults to false in Core; older Core or
Helper payloads without the field retain the previous Mac behavior (true).
These settings do not change Linux policy routing.

## Loaded MITM state

`features.mitm_state = 1` advertises `GET /spike/mitm` and the embedded
`{"command":"mitm_state"}` request. The read-only response identifies one loaded
snapshot by `revision` and `profile`, including module/include overlays. It does
not reread configuration files or apply pending disk edits.

`configured` reports a loaded MITM section; `configured_enabled` reports its
declaration. `available` reports whether a usable MITM runtime was constructed,
and `enabled` includes the live feature switch. Pausing the feature does not
remove its loaded certificate. Hostname, disabled-hostname and client-source
lists describe loaded declarations, not a per-connection matching verdict.
The response also carries `skip_server_cert_verify`, `auto_quic_block` and `h2`.

`ca_certificate_base64`, when available, is only the loaded public CA certificate
in DER format. The endpoint never exposes a PKCS#12 archive, password or private
key and does not load CA material from a disabled configuration. Clients must
discard cached state on disconnect and reconcile revision/profile when reloading.

## Private embedded section views

The embedded FFI command `read_profile_section_view` accepts `profile_path`,
optional `expected_revision`, `section`, and optional `arg` for named Ruleset,
WireGuard and Tailscale sections. It reads one immutable loaded snapshot. A different active profile or
revision is rejected; the command does not reread files, access caches, fetch
includes, or execute scripts. The response carries the loaded revision, merged
section projection, policy and DNS-script names, and read-only projections of
remote origins contributing declarations to that section. Opaque origin IDs
and numbered host labels distinguish remote sources without URL credentials or
query strings in menu labels. Conditions are preserved and remain unevaluated.
Loaded and cached views include `has_section`: whether the exact section and
argument exist in the expanded namespace, including empty local, remote and
module sections. A wildcard container is not a concrete named definition. The
projection always emits a header, so an empty `source` body cannot establish
absence. This flag does not grant write access or change source binding checks.

Private loaded and cached section views also include `policy_choices`, an array
of `{name, kind}` objects for editor menus. Kinds are `builtin`, `proxy`, `group`,
or `ambiguous` when a name occupies both declaration categories. The existing
`policies` name list remains unchanged. The static `file_policy_names` command
returns the same additional metadata for its local parsed namespace. Categories
do not change name resolution, validation, or routing; clients must retain
unknown kinds and existing references rather than guessing their type.
Candidates place builtins first, followed by names in expanded section/entry
declaration order. Duplicate names retain their first position; classification
still considers the complete namespace, including ambiguous declarations.
This presentation order does not alter the sorted `policies` name list or
policy execution order.

These projections are editor input, not writable source documents or a linked
override layer. Comments discarded during runtime parsing, unused sections,
and empty remote origins are not reconstructed. Raw declarations may contain
private configuration material; this command is private FFI only, has no HTTP
endpoint, and its results must not be logged or exposed via the public API.
Local file edits still require physical source membership and fresh guarded
snapshots. The complete encoded view is limited to 60 MiB and 128 remote origins.

The static profile-editor FFI also accepts `cached_section_view` with `path`,
`cache_dir`, optional `installed_dir`, `section`, optional `arg`, and optional
`expected_binding`. It constructs no runtime and uses no network or cache writes.
The response uses `kind: "cached"`, a null `revision`, and an opaque `binding`;
loaded views use `kind: "loaded"`. Cache previews pin the current cache generation,
repeat parsing and compare bounded source fingerprints and the installed module
index before returning. An expected binding rejects changed inputs. This is a
read-only projection of available resources, not proof that the profile is active,
an atomic filesystem snapshot, or a writable remote document. Missing or invalid
dependencies fail visibly without fetching them.
Read-lease contention waits asynchronously for at most ten seconds, including
the first migration from a legacy cache; a cancelled caller stops waiting.
Contention alone is not an input change. After acquiring a lease, the same
fingerprint and expected-binding checks still reject changed resources.
The private runtime FFI counterpart `read_cached_profile_section_view` accepts
`profile_path`, `section`, optional `arg`, and optional `expected_binding`, using
the owning runtime's cache and installed-module directories. It can preview an
inactive configuration and does not switch or reload the active profile.

The private runtime FFI request `prefetch_profile_includes` takes an absolute
`.conf` `path`, normally a profile the native client has just imported, and
downloads its remote includes through the active policy. It publishes them in a
new cache generation that keeps every existing cache entry, so cached views and
validation of that inactive profile work before it is activated. It does not
switch or reload the active profile. It returns `prefetched: false` without
touching the cache when the profile has no remote includes. A failed download
publishes nothing and returns a fixed message without include URLs.

Embedded snapshots also retain the original remote include documents, bounded
by the loader's 128-document and 32 MiB limits. Ordinary CLI snapshots and
validation candidates do not retain this extra copy. Retained documents have no
serialization or debug representation and are not part of the public profile
AST. Section source rows advertise `document_available`; empty remote origins
are included when the loader traversed them for the requested section.

`read_profile_source_document` requires `profile_path`, `expected_revision`,
`section`, optional `arg`, and an opaque `source_id`. It returns the original
document, including comments, line endings and unused sections, from the same
loaded snapshot without disk or network access. The source id must belong to the
requested section. The private runtime `read_cached_profile_source_document`
uses `expected_binding` instead of a revision. Static `cached_source_document`
also requires `path`, `cache_dir` and optional `installed_dir`. Cached reads pin
the generation and compare retained document bytes as well as parsed inputs;
even comment-only edits invalidate the binding. Responses carry `kind`,
`profile_path`, `revision`, cached `binding`, `section`, `arg`, `id`,
`read_only: true`, and `source`, limited to 60 MiB when encoded. No arbitrary URL,
fetch, script execution, writable remote document or HTTP endpoint is provided.
These original documents can contain private material and must never be logged.

## Active rule declarations

The embedded FFI command `rules` returns the loaded snapshot's `[Rule]`
declarations in matching order, after any temporary rules. Each declaration has
the displayed `rule`, parsed `rule_type`, optional `value` and `policy`, its
`line` and optional source `file`, any `modifiers` after the policy in source
order (omitted when empty), the number of concrete `expanded_rules`, and `hits`
summed over those concrete rules since the router was built. A RULE-SET
or DOMAIN-SET is one declaration however many rules it expanded to; an
unavailable set reports zero expanded rules. Temporary rules use the existing
rule-usage entry shape. Counts are observational and do not change matching.
`reset_rule_hits` zeroes the profile and temporary rule counters of the loaded
router and returns the same view. This view has no HTTP endpoint;
`/spike/rules/usage` keeps its per-concrete-rule pagination.

## Matched rule source

`GET /spike/rules/match` and `POST /spike/rules/explain` (as
`matched_rule.source`) report where the matched profile rule comes from. `kind`
is `profile`, with the profile `file` when known, or `module`, with the `module`
instance that added the rule; `line` is the declaration's line in that file.
When the declaration is a RULE-SET or DOMAIN-SET, `sets` lists the set
references that led to the concrete rule, innermost first. Each element has the
set `type`, its `source` as written in the referencing line, the `line` inside
that set and the `entry` written there: the matched set line for the innermost
set (a DOMAIN-SET entry keeps its leading `.`), and the nested reference for the
outer ones. `sets` is omitted for plain rules. Temporary rules and the default
policy report no source. The source is computed only for these diagnostics and
does not affect matching. `spike rule match` prints it as `rule-source:` and
`set:` lines.

## Process activity

The embedded FFI command `processes` groups the live and bounded recent
connections that pass the HTTP capture memory filter by originating process.
The key is the process name, else its executable path, else `Unknown`, matching
the traffic ranking. Each entry carries the first known `path`, ascending
distinct `pids`, `active_connections`, `total_connections`, summed
`upload_bytes` and `download_bytes`, and `last_started_unix_ms`. Entries with
active connections sort first, then by total bytes. Totals cover only the
connections still held in memory; persisted per-process history stays in the
traffic overview rankings. This view has no HTTP endpoint.

## Connection snapshots

`GET /spike/connections` returns every live connection and the bounded recent
list, newest first, after applying the HTTP capture memory filter. Each response
includes an opaque `recent_cursor`. Pollers can pass it back as
`GET /spike/connections?recent_after=<cursor>`: `live` stays complete, `recent`
then contains only connections finished since the cursor, and `recent_ids`
lists the IDs of the complete recent list in order. Finished records never
change, so clients rebuild the list from `recent_ids`, reusing records they
already hold. When a cursor comes from another Core process or cannot be used,
the response omits `recent_ids` and `recent` is complete. A client that cannot
find every listed ID locally, for example after the memory filter widened,
should request the full list again. The embedded runtime accepts the same
cursor as `{"command":"connections","recent_after":"<cursor>"}`.

For TCP, the optional `protocol` field is `HTTPS`, `HTTP` or `TCP`, taken from
the first bytes the client sends. Transparent flows record it when they are
sniffed. HTTP CONNECT and SOCKS5 tunnels record it when the first client data
passes through, without waiting for it and without changing routing, so it is
absent until the client speaks. Their `http.method` stays `CONNECT`, and
clients should show `protocol` in place of it once it is known. Intercepted
CONNECT tunnels are `HTTPS`.

The optional `application` field names the application protocol of a relayed
TCP flow when the first chunk either side sends carries an exact signature:
`SSH`, `HTTP/2`, `BitTorrent`, `XMPP`, `PostgreSQL`, `RDP`, `MQTT` and `Redis`
from the client, or `SSH`, `VNC`, `IMAP`, `POP3`, `SMTP`, `FTP` and `MySQL` from
the server. It is display only: rules match `protocol`, and flows without a
recognized signature, including encrypted ones, omit it. Like `protocol`, it
appears once the bytes pass through. Clients should prefer it over `protocol`
and a `CONNECT` method when it is present.

The optional `protocol` field also carries first-datagram `STUN` or `QUIC`
classification for transparent and SOCKS5 UDP sessions, matching the protocol
used by routing. Ordinary UDP omits it; clients fall back to the transport kind.
Route refreshes retain the flow's classification. SOCKS5 sessions share transports
across destinations with the same policy and detected protocol, not across
different protocol labels. Session capacity limits remain unchanged.

`modified` is `true` once a header, URL or body rewrite, a map-local rule, or an
`http-request` / `http-response` script changed a request or response the
connection carried, including a redirect or mock response; it is omitted
otherwise. A rule that matches but leaves the message unchanged does not set it.

### Connection timelines

Connection snapshots optionally include `timeline`, with at most 64 observations
per connection. Each event carries monotonic `elapsed_us` since tracking began,
`category`, `message`, and optional `phase` / `duration_us`. To display a wall-clock
timestamp, add `elapsed_us` to `started_unix_ms * 1000`; the wall-clock anchor has
millisecond precision. Older records may omit this field.

Recorded observations include tracking start, rule and DNS decision summaries,
selected policy, successful outbound setup, and completion or cancellation.
The `rule_dns` phase measures rule evaluation including any DNS it requires;
evaluation occurs before connection tracking begins. `establish` measures from
outbound preparation to the established route, including policy selection,
resolution, and protocol setup. It is not a raw socket TCP handshake measurement.
`active` measures from established route to completion; live clients can derive
it from the connection duration and the establishment event. Failed setup has
no active phase. Each path reports only the phases it actually observes;
individual DNS/socket attempts and backup races are not currently instrumented.
The first and latest observations are retained when the bounded history fills.

Connection `decision_trace.rule` remains a stable diagnostic identifier. The
optional `decision_trace.rule_value` contains the operand of the rule matched
when the connection opened (for example, `example.test` for `DOMAIN-SUFFIX`).
It is retained across profile reloads, including for completed records. Older
servers and operand-free rules may omit this field; clients should not resolve
historical rule identifiers against the current profile.

For a matched AND or OR rule, optional `decision_trace.matched_sub_rules` lists
the sub-rules that took part in the match, as written: every AND child and the
OR child that matched, expanded through nested AND/OR. A NOT is listed as
itself; the branch it negates did not match and is never listed, nor are OR
alternatives that did not match. The connection timeline adds a `Sub-rule
matched` note for the first eight and counts the rest. `/spike/rules/match`
returns the same list.

`decision_trace.route.direct`, when present, identifies a plain direct node
independently of its configured `node` name. Aliases keep their original name.
`decision_trace.route` names the node the current group selections lead to as
soon as the rule matches, before the outbound dial starts; once the dial
connects it is replaced with the route the connection actually took. The
connection's `policy` stays the policy the rule matched.

## Refresh model

`features.refresh_model = 1` advertises a refresh pattern with three layers, so
a front end does not have to re-read whole lists on a timer. Existing
endpoints and fields keep their behavior; everything here is additive.

On the private loopback listener of the macOS app, the native Dashboard can
reuse HTTP/1.1 connections for successful GET requests to `/spike/refresh/summary`,
`/spike/connections/changes`, `/spike/http-capture` and `/spike/http-capture/changes`.
Each request must still authenticate with `X-Key`. Requests with an `Origin`
header or `Connection: close` close the connection after the response. Idle
connections count toward the control connection limit and expire after the
10-second header read timeout. Standalone listeners, Unix sockets and TLS
listeners retain their existing behavior.

1. **Summaries** are cheap and can be read every second.
   `GET /spike/refresh/summary` returns `runtime_revision`,
   `event_namespace`, `event_sequence`, a `connections` summary and an
   `http_capture` summary. `GET /spike/connections/summary` returns the
   connection part alone: `revision`, `live`, `recent`, the lifetime totals,
   active byte counts and the current `upload_bytes_per_second` and
   `download_bytes_per_second`. Counts cover every connection regardless of the
   HTTP capture memory filter. The `http_capture` summary carries `enabled`,
   `revision`, a `cursor` for the capture changes feed, `captured_requests`
   and `captured_bytes`. None of them lists records. Embedded commands:
   `refresh_summary` and `connections_summary`.
2. **Revisioned change feeds** serve the lists.
   `GET /spike/http-capture/changes?since=<cursor>` is documented under HTTP
   capture sessions. `GET /spike/connections/changes?since=<cursor>` (embedded
   command `connections_changes` with `since`) does the same for connections.
3. **Refresh stream** tells a front end when to fetch.
   `GET /spike/refresh/stream` is a server-sent event stream with the same
   authentication as `/spike/events/stream`. Every event is named `refresh`
   and has `data` of `{"connections": <n>, "http_capture": <n>}`: the newest
   announced revision of each list. The first event carries the current
   values and one more follows each announced change. A change starts a window
   of about 200 ms; one event with the newest revisions closes it, so a burst
   yields one event and the last change is always announced. Compare the
   numbers with the revisions you applied and call the matching change feed
   when they are newer. Events have no id and the stream cannot be resumed:
   reconnect and use the first event. The stream is separate from the event
   journal: it takes no event sequence, does not appear in `GET /spike/events`
   or `/spike/events/stream`, and does not move `event_sequence`. Byte counter
   movement does not raise `connections`, so keep a slow poll of `live_stats`
   while a connection view is visible. Embedded hosts receive the same
   coalesced announcements via the `wait_refresh` command (or `next_refresh_json`
   in the Rust embedded API) and can also poll `refresh_summary` to compare
   revisions.

### Connection change feed

Every change to a live connection's record (process, client, HTTP request,
protocol, decision trace, timeline, route, kill request) advances a log-wide
`revision` and stamps that connection with it. The `revision` is the same number
as `sequence` in `GET /spike/connections` and `revision` in the connections
summary. Byte counters and durations move without a revision, so the feed lists
them for every visible live connection as `live_stats` rows (`id`,
`upload_bytes`, `download_bytes`, `duration_ms`, `modified`) instead of
repeating whole records.

A response carries `cursor`, `revision`, `reset`, `live` (connections added or
changed after the cursor, ascending id), `removed_live_ids`, `live_stats`,
`recent` (connections finished after the cursor, newest first) and
`recent_ids` (the complete recent order). To apply it: drop `removed_live_ids`
from the held live set, upsert `live` by id, overwrite counters from
`live_stats`, rebuild the recent list from `recent_ids` using `recent` and the
records already held, and send `cursor` as `since` next time. Finished records
never change. A live id that finished appears in `removed_live_ids` and, in
the same response, in `recent`. A connection that was visible and stops
passing the memory filter after a change is reported in `removed_live_ids`.
Ids missing from `recent_ids` have left the recent list, which is how
deletions from `recent` are reported.

Core keeps the last 4096 ids that left the live table. When `reset` is true
(no cursor, a malformed cursor, a cursor from another Core process, a cursor
newer than the log, one older than the retained removals, or one issued under
a different memory filter) discard everything held: `live` and `recent` are
then complete and `removed_live_ids` is empty. A cursor is opaque; it names
the log instance, the revision, the number of finished connections and the
memory filter in force.

## DNS records

`GET /spike/dns/cache` retains the legacy `dnsCache` array and additionally
returns `records` (at most 4096 entries). Records are ordered by `kind` (`local`,
`system`, `dynamic`), then domain. Each contains `domain`, `value` (addresses or
an alias), optional `server`, `interface`, `comment`, and `expires` (seconds).
Local records describe configured Host actions; enabled system hosts come from
the runtime's shared hosts-file snapshot. Dynamic records retain the server
that supplied the cached answer, including after optimistic refresh. Unknown
server/interface metadata is null, rather than inferred from current settings.
`addresses` lists the IP addresses among `value` in answer order, each with
`address`, `country` (uppercase ISO code from the GeoIP database), `asn` and
`organization` (from the ASN database); a field is null when no loaded database
knows the address. An alias contributes no entry.

## HTTP capture sessions

`features.http_capture = 1` advertises the process-local HTTP capture pipeline.
Capture is disabled by default and does not resume after a Core restart. Clients
control one bounded session through these authenticated routes:

- `GET /spike/http-capture` returns settings, counters, stop reason, and the
  private temporary storage path.
- `PUT /spike/http-capture` replaces the complete settings object. Time, payload
  bytes, and request count are hard session limits; reaching one disables new
  captures while already accepted requests finish recording within the size
  budget.
- `DELETE /spike/http-capture` removes the current records and body files.
- `GET /spike/http-capture/records` returns only the configured number of recent
  summaries and never embeds request or response bodies.
- `GET /spike/http-capture/records?after=<id>&limit=<n>` pages forward through
  all summaries in the current process-local session. `after=0` starts at the
  oldest record; each response contains IDs greater than the cursor, in ID
  order. The default page size is 200 and the maximum is 500. Clients can use
  the last returned ID as the next cursor. Bodies remain available only through
  the detail route.
- `GET /spike/http-capture/changes?since=<cursor>` keeps a copy of the recent
  summary list current without refetching it. The response carries `cursor`,
  the store `revision` it reflects, `records` added or changed after `since`
  (ascending id), and `removed_ids` that left the list. Apply `removed_ids`,
  then replace or insert `records` by id, and send the returned `cursor` next
  time. When `reset` is true (no or unknown cursor, another Core instance, a
  clear, a `memory_summary_limit` change, or a cursor older than the retained
  removal history) discard the copy: `records` is then the complete list. The
  private embedded command `http_capture_changes` takes the same `since`.
- `GET /spike/http-capture/records/{id}` returns one authorized detail record,
  loading captured bodies from disk and encoding them as base64.
- `POST /spike/http-capture/edit` edits one setting and returns the status.

Every capture record, in summaries, pages, the changes feed and details,
carries `modified`. It is true when a URL or header rewrite, a body rewrite, a
mock or map-local rule, or a script changed that request or produced or changed
its response. It is set per request, so other requests on the same keep-alive
connection or HTTP/2 session keep their own value. The connection list's
`modified` flag is true if any request on the connection was modified. A change
first seen on the response updates the record, which the changes feed then
reports again.

`POST /spike/http-capture/edit` and the private embedded command
`edit_http_capture` take the same `edit` object, tagged by `setting`:
`memory_filter` or `capture_filter` with a `filter`, or `auto_mitm_hostnames`
with `hostnames`. Core applies the edit under the capture state lock and
preserves session enablement, limits, counters and stop metadata. Editing a
filter does not restart a stopped capture. Existing filter and hostname bounds
still apply; a rejected edit returns HTTP 400 and leaves settings intact. The
complete replacement `PUT` is unchanged.

`spike-cli capture status|start|stop|clear` reads, toggles or clears the
session; `start` and `stop` keep every other setting. `spike-cli capture records
[--after ID] [--limit N]` lists summaries. `spike-cli capture filter` prints the
capture filter, and with `--mode`, `--keyword` (repeatable), `--clear-keywords`,
`--hide-udp`, `--only-http`, `--hide-apple` or `--hide-crash-reporters` it
changes only those fields through the edit route; `--memory` targets the
display filter instead.

Each record may contain `capture_session` when a matching rule supplied
`always-capture=<session-name>`, and `error` when processing terminated without
an HTTP response. Both are absent for ordinary successful captures.

Capture covers explicit HTTP and decrypted HTTP/1.1 or HTTP/2 traffic. With a
configured MITM CA, the optional ordered hostname override can temporarily add
HTTPS hosts without changing the Profile's saved MITM list. A leading `-` denies
a wildcard before the later positive patterns are considered. Request filters
support no filter, ordered wildcard, keyword allowlist, and keyword denylist
modes, plus the crash reporter, UDP, HTTP-only, and Apple visibility switches.
`always-capture=<session-name>` bypasses the global capture switch and capture
filter for the matched HTTP request while leaving the global session disabled.

Body bytes stream directly to temporary files rather than accumulating against
the disk quota in memory. Body files and metadata use the runtime's private cache directory and mode
`0600` on Unix. Core deletes stale capture data during startup. Capture records
may contain credentials and personal content; they are deliberately not redacted
and are available only through the normal authenticated Control API boundary.

## Local supervisor connections

The local client file contains plaintext authentication and must not be served by
an API, copied into diagnostics or committed to version control. Export is opt-in:
`run --api-socket --api-client-config` writes `<socket-path>.client.json`, mode
`0600`, in the private socket directory. `--api-client-generation startup-1`
optionally records a supervisor's startup identifier (up to 128 ASCII letters,
digits, `.`, `_` or `-`). It does not change Profile identity or reload semantics.

The version-1 JSON file uses `format: "spike-local-control-client"` and contains
`schema_version`, `socket`, `process_id`, `event_namespace`, `startup_generation`
and nullable `bearer`. Values come from Core's resolved startup configuration,
including includes, rather than another parser in the supervisor. Authentication
is startup-only; edits and hot reload do not silently change this export.

All native control commands accept `--client-config PATH` and optional
`--client-generation ID`. These are mutually exclusive with explicit URL, socket
and authentication arguments. The reader requires a private regular file with
exactly one hard link, validates its format and generation, and uses only its Unix endpoint.
Example for a service configured with runtime directory `/run/spike`:

```sh
spike status --client-config /run/spike/control.sock.client.json \
  --client-generation startup-1 --json
```

`features.local_client_config = 1` advertises this opt-in format.
`features.runtime_precondition = 1` advertises the optional
`Spike-Control-Runtime-Namespace` request header. A configured client sends the
file's event namespace on every request. After authentication, Core rejects a
mismatched or duplicated header with `412 Precondition Failed` before executing
the endpoint. Clients without this header retain their existing behavior. Do not
assume an older server enforces this precondition without the feature contract.
This is a process-identity check, not a snapshot revision check or a mutation
deduplication key; a transport failure is not permission to replay an operation.

Export publication uses one bounded pending file and a lifetime lock. Recognized
stale exports can be replaced after process death; unrelated files, links and
insecure permissions fail startup visibly. Graceful listener shutdown removes
only its owned export; the empty companion `.lock` remains. A restart creates a
new event namespace even when the supervisor keeps the same startup generation.
Do not remove or replace a live companion lock.

## Module update tasks

`GET /spike/modules` includes installed-module `display_name`, `description`,
`system`, `requirement`, `arguments_description`, `argument_defaults` and instance `arguments` alongside
the existing name, source, URL and enabled state. `profile_declared` identifies
an explicit active-profile enable entry, whose fields remain authoritative.
Metadata inspection does not
load script resources or evaluate requirement/platform conditions.

`arguments_description` is the optional `#!arguments-desc` parameter-table description.
Defaults accept `#!arguments=host:default.example.test,empty` with `{{{host}}}`
placeholders, as well as legacy query-string defaults and `%host%` placeholders.
Only declared, case-sensitive names are substituted; undeclared placeholders
and percent-encoded URLs are retained literally. Current-syntax default edits
reject commas, line breaks and surrounding whitespace instead of encoding them.

The same inventory includes `source: "local"` entries discovered beside the
active profile and local sources referenced by its Module declarations. `file`
is relative to that profile directory; `source_path` identifies the canonical
source independently of its display name. The inventory's `profile_path`
identifies the active profile used to resolve those relative files. Both source kinds provide
`effective_enabled`; installed entries also provide `shadowed` when an explicit
declaration selects a different source with the same name. `source_error` marks
local files whose bounded metadata inspection failed. Missing or malformed
sources remain visible; inventory inspection never follows a symlink outside the
profile tree. `declarations_inspected: false` indicates that the active profile's
declarations could not be resolved, so a UI must not present its module state as
authoritative.

Every entry also reports `type` (`remote` for installed modules, `local` for
local files), `headers` (each `#!key=value` header in source order, repeated keys
included), `argument_names` in declaration order, and `modified_unix` (source
modification time in seconds, or null). Each entry is then loaded the way the
runtime loads it, with defaults, then stored instance arguments, then the
active profile's declaration arguments. `sections` lists each section's
`name` and its expanded non-comment `lines`; a source that cannot be read or
loaded reports `load_error` instead. Requirement and platform conditions are
not evaluated for this view.

`GET /spike/modules/detail?name=Example` (and `/v1/modules/detail` on the
compatibility prefixes) returns `{"ok":true,"module":{...}}` with the same
entry plus the unexpanded source `text`. Add `source=installed` or
`source=local` when an installed and a local module share the name; otherwise
the installed entry is returned first. A missing name returns `400`, an
unknown module `404`. `features.module_detail = 1` advertises the endpoint and
the embedded `module_detail` command, which takes `name` and optional `source`.
`spike module show <name> [--source installed|local]` prints the same details.
`spike module list` prints one line per module from `modules`: effective state,
name, source, type, `[shadowed]`, the `#!version` header, `modified_unix`, the
loaded line count per section (or the load error), and the description.

`{"source":"local","file":"Feature.sgmodule","enabled":true}` enables a
local module independently of the profile text. Optional `arguments` replaces
its complete override map in the same transaction; an arguments-only update is
also supported. Clients should include the inventory's `profile_path` in local
mutations; a mismatched active profile is rejected before changing state.
Local instances are stored by canonical file path, outside the
profile, and share no overrides with same-name files in other directories.
Defaults, source instance overrides, then explicit declaration arguments take
precedence. Disabling a vanished local file is supported. A vanished enabled
source fails loading rather than silently removing its patch. Catalog-enabled
installed modules always select their installed file; explicit profile entries
retain their existing local-source selection semantics. Conflicting enabled
local names are rejected, without changing the old catalog or runtime.

Local discovery allows at most 1024 directory entries and 256 module sources;
instance state allows at most 256 local files and the complete catalog is limited
to 2 MiB. Each inspected module retains the 1 MiB source limit. Nested files are
included when declared by the profile or already configured as local instances;
discovery does not recursively walk arbitrary subdirectories.

`POST /spike/modules/source` with `{"file":"Feature.sgmodule","profile_path":"/path/to/profile.conf"}`
reads a local module's UTF-8 `content`, `sha256` fingerprint, and canonical
`source_path`. This authenticated read requires the active profile context;
installed catalog sources cannot be addressed through the local-file form and
paths outside the profile tree are rejected.

`features.installed_module_source_edit = 1` advertises installed source access.
Use `{"source":"installed","name":"Example","profile_path":"/path/to/profile.conf"}`
with the same endpoint, or the embedded `installed_module_source` command with
`name` and `profile_path`. The response also identifies `source: "installed"`
and `name`. Core resolves only the named catalog entry; caller-provided paths,
catalog traversal and symlink source files are not accepted.

Module update tasks also accept local source changes:
`{"source":"local","file":"Feature.sgmodule","profile_path":"/path/to/profile.conf","content":"...","expected_sha256":"..."}`.
Core stages the source, validates the complete runtime candidate using an
in-memory replacement, checks the original fingerprint again, then atomically
publishes and reloads. Includes retain the original source directory and module
argument precedence is unchanged. Reload failure restores the original bytes;
external changes after publication are retained and reported rather than
overwritten by rollback. Source changes cannot include enable/argument mutations.

Use `create: true` instead of `expected_sha256` to import a new local source.
Imports never overwrite an existing file and remain disabled until independently
enabled. Inactive source validation checks parameter substitution, syntax, local
includes and allowed module sections; complete runtime semantics are checked
when enabling it. Both operations retain the 1 MiB UTF-8 source limit, preserve
existing permissions when editing, and leave the profile text unchanged.

Installed source changes use
`{"source":"installed","name":"Example","profile_path":"/path/to/profile.conf","content":"...","expected_source_path":"...","expected_sha256":"..."}`
in module update tasks. The canonical path and fingerprint must match the source
read response. Core stages and validates the edit with the installed instance's
arguments, including the complete runtime candidate when active, then publishes
and reloads through the same rollback path. A changed catalog identity during
validation rejects the edit. URL, catalog filename, enable state and parameter
overrides remain unchanged; source mutations cannot combine with installation,
uninstall, import or instance-state mutations. Disabled/shadowed modules remain
inactive. A later reinstall/update from the installation URL can overwrite local
source edits. This operation neither fetches that URL nor writes profile text.

Both `POST /spike/modules` and asynchronous task `changes` accept
`{"name":"Example","enabled":false}` to toggle one installed module without
altering its parameters. This named form also supports module names that overlap
control field names, such as `name` or `url`.
They also accept
`{"name":"Example","arguments":{"host":"ads.example.test"}}`. This replaces
the complete instance override map; `{}` restores module defaults. Optional
`enabled` applies in the same transaction. Installation with `name` and `url`
also accepts `arguments`; reinstalling without that field retains overrides.
Overrides persist in the local module catalog and survive process restart.

Loading uses module defaults, then catalog overrides for the installed source,
then explicit `[Module]` declaration arguments. A profile-local file that shadows
an installed name does not inherit that installed instance's arguments. Values
are passed directly to substitution, not encoded into comma-separated declaration
text. Overrides allow at most 64 alphanumeric/underscore keys and 64 KiB total
key/value data; `APPEND` and `INSERT` are reserved and NUL values are rejected.
Candidate validation and reload failures preserve the previous catalog and active
runtime. Local profile declarations remain authoritative for their explicit fields.

The `module_update_tasks: 1` feature adds asynchronous module mutations without
changing the existing synchronous `/spike/modules` contract. All routes require
the same Control API authentication as other mutations and task queries.

- `GET /spike/module-updates` returns `schema_version`, `task_namespace`, and up
  to 32 retained tasks, in acceptance order. The namespace changes on daemon
  restart, not on Profile reload or switch.
- `POST /spike/module-updates` accepts `{ "id": "caller-operation-id",
  "task_namespace": "namespace-from-list", "changes": { "Example": false } }`.
  `changes` uses the synchronous module install, uninstall, or toggle payload.
  IDs are 1–64 ASCII letters, digits, or hyphens. A `202` response contains the
  task snapshot, not the completed module inventory.
- `GET /spike/module-updates/{id}` returns that retained task or `404`. Identify
  a task by both its namespace and ID. A missing task or changed namespace is
  an unknown outcome, not evidence of success or permission to replay a mutation.

One module mutation runs at a time, including the synchronous compatibility
endpoint. Another asynchronous operation gets `409` and is **not queued**. While
a task is retained, submitting its ID with the same changes returns its existing
snapshot without executing again; different changes under that ID return `409`.
The client must retain the ID before submission and query it after a lost response.
Deduplication is bounded by the 32 retained records, not a durable exactly-once
guarantee; do not automatically replay absent or old-namespace operations.

Tasks transition from `running` to `succeeded` or `failed`, with start/completion
timestamps. The transition is announced on the event journal as
`module-update.succeeded` or `module-update.failed`, carrying the terminal task
snapshot, so clients can wait for it instead of polling the task. Closing a client connection does not cancel an accepted task. Module
fetch and the existing catalog staging, candidate validation, reload, and rollback
run in Core. If the active Profile changes while a download is pending, the task
fails before altering the catalog. Failure responses are bounded generic messages:
the task journal does not retain request bodies, remote URLs, or configuration
diagnostics that may contain secrets. Read the current module/runtime state after
completion; a failed or interrupted operation is not reported as a successful apply.

Tasks are process-local, not restart-persistent. Clients must reconcile on reconnect
and show unknown outcomes explicitly after daemon restart. They must not infer the
completion of an in-flight request solely from equality of module inventory.

## Provider refresh transactions

`features.provider_refresh_independent = 1` advertises joining, per-resource states
and coalesced activation. The task schema/version remains 3; new fields are additive.

`features.provider_refresh_tasks = 3` identifies each asynchronous refresh by
the pair `(task_namespace, id)`. `POST /spike/provider-refreshes` and
`GET /spike/provider-refreshes/{id}` return `schema_version = 3` and the current
process namespace. The namespace is stable across Profile reloads and changes on
daemon restart. A client that persists a task reference must compare both fields;
an equal numeric ID from a different namespace is unrelated work. On namespace
change, report the old outcome as unknown and reread provider inventory. Do not
replay the refresh automatically.

Requests accept `{"id":"resource-id"}`, `{"ids":["resource-a","resource-b"]}`,
or `{}` / an empty body for the complete current inventory. `id` and `ids` cannot
be combined; an explicit list must be nonempty. Duplicates are collapsed and every
ID is validated before work starts. The same shapes work through embedded
`start_provider_refresh`. Task results cover exactly those resources in inventory
order, including resources already refreshing. An item's `joined: true` means this
request shares the existing operation; it does not restart or download it again.

Resource state moves `idle → queued → downloading → activating → idle`.
`provider_results` uses `pending` while queued, `running` during downloading and
activation, then `succeeded` or `failed`. Only successful snapshot activation can
produce success. Each task becomes terminal after all covered operations finish;
it succeeds only if all items succeeded. Task errors are short aggregate summaries;
bounded source-specific errors are attached to the failed items. Removed resources
finish as `skipped` with no item error, are never activated, and make the request
unsuccessful. A resource is still eligible after reload/switch only if its ID and
source both remain in the current inventory. Unrelated resources never receive
Pending or Skipped entries. Tasks remain process-local and namespace-bound.

All manual, scheduled and explicit database refreshes share one download queue.
At most ten resources are downloaded or awaiting activation at once; permits are
held through activation so downloaded bodies cannot accumulate behind a slow
rebuild. A single activator takes all ready downloads and rebuilds once from their
staged caches. Downloads finishing during a rebuild join the next batch. A failed
multi-resource rebuild is retried once for each downloaded resource alone, without
refetching; valid individual candidates can become live while others retain their
old cache and report failure. Ordinary local files retain the existing reread-on-
rebuild behavior: invalid unrelated configuration can still prevent a valid candidate.
GeoIP/ASN downloads are validated before replacement, replaced only under the
reload lock after the identity check, and restored if activation fails.

The queue retains at most 4096 active resource operations and 32 request tasks.
Completed tasks are evicted oldest-first; running tasks are not evicted. Capacity
errors are explicit request failures, not the removed Busy response.

`provider.refresh-requested` is emitted once per accepted request and includes
`task_id`, `ids` and `joined_ids`. Each successful snapshot rebuild emits one
`provider.refresh-succeeded` with all resource `ids` made live by that activation
and its live `revision`. A coalesced batch emits one success event; successful
single-resource fallback activations each emit their own event.
`provider.refresh-failed` remains per resource. Removed resources emit neither outcome event.
Scheduler retry/backoff failures use `provider.refresh-round-failed`, and a
scheduled round that completes without failures emits
`provider.refresh-round-succeeded` with the activated `revision` (null when
nothing was due). Both follow the round's record in `provider_refresh` status.
Each task's terminal transition is announced as `provider.refresh-task-completed`
with the terminal task snapshot, after any outcome metrics of the request are
recorded, so clients reading the task or status on that event see its result.
Manual requests retain their existing attempt/outcome metrics; joined requests count
once per request rather than duplicating network operations. Scheduled rounds
record their aggregate outcome once. Readiness never derives health from these
aggregate counters. The synchronous compatibility endpoint retains detailed
errors (bounded to 8192 characters); asynchronous task errors remain short summaries.

`GET /spike/providers` reports refresh state per row. `refreshing` (and the
`refreshing` status) is set only on resources in the batch being
downloaded and activated, not on every row while any refresh runs; the
top-level `refreshing` still reflects any refresh in progress. `refresh_state`
is the resource state above. Optional `last_successful_activation_unix_ms` changes
only after successful activation, including repeated activations in the same second.
Clients can flash Updated for about three seconds when an observed operation ends
with a new activation timestamp; row state and errors come from this inventory,
not whichever task the client most recently submitted. The existing response header
`spike-control-runtime-namespace` is exposed through CORS so browser clients can
discard an observed operation when Core restarts before its completion. Optional
`last_refresh_attempt_unix` and `last_refresh_error` describe the latest
background or manual attempt for that source in this process: the error is
bounded and absent after a successful attempt, and both are absent before the
first attempt. Older responses omit them; clients must allow this.
Optional `content_path` is the file Core reads the source from: the local
file, or the cached download of a remote source in the active cache
generation. It is absent while the source is missing, and clients use it to
show the content or reveal the file, never to write it.

The `providers` readiness check considers the active Profile's current inventory,
even without an automatic refresh schedule. A non-refreshing resource needs
attention if its last refresh failed or its status/availability is `missing`.
`expected` counts all resources and `active` counts resources without such a
problem; resources being refreshed are deferred, not counted as failures.
Any recorded error gives `provider_refresh_failed`; missing-only problems give
`provider_resources_missing`. Otherwise the check reports in-progress, healthy,
or not-configured as appropriate. Scheduler `consecutive_failures` remains a
backoff/metrics value and does not determine readiness.

Scheduler, Update All, single-resource, and Profile loading/reloading outcomes
are recorded per resource. Successful reads of an existing remote cache do not
erase a refresh error. Downloaded contents clear errors only after successful
snapshot activation; failed candidates retain errors on affected active resources.

Remote profile includes appear once per URL in the provider
inventory as `type = include`, including linked profiles with no other providers.
Their IDs support the same individual and batch refresh tasks as policy lists and
rule sets. Refreshing an include updates only the sections that reference it;
independent sections in a linked profile remain in the local document.

Rule resources keep `type = ruleset` and their existing remote IDs. The optional
`ruleset_types` array records `RULE-SET` and/or `DOMAIN-SET` references to that
source; older responses omit it. One URL is one resource even when referenced in
both formats. The inventory also includes canonical local paths, nested set
dependencies, and sources referenced only by `[Host]`. Inline named and built-in
sets do not create external-resource rows. This metadata comes from the loaded
expansion, not a separate parse when the API is read. Local files have no automatic
download interval (`update_interval_seconds = 0`); an explicit refresh rereads
them as part of a validated reload. Every reload rereads local rule sets, domain
sets, and `policy-path` files, so an edit takes effect without changing the
profile. The reload result lists such an edit under `snapshot.rules` or
`snapshot.groups` in `hot_applied`; a reload whose files are unchanged, or whose
set edits only add comments, reports `no_change`. A missing local set rejects
activation and leaves the previous runtime active, without rewriting the local
file; the next reload reads it again. A missing local `policy-path` file leaves
its group empty until a later reload finds the file. The automatic profile watcher
reloads only when a watched file's bytes change: touching a file, changing its
attributes, or rewriting it with identical content does not reload or publish
`runtime.reloaded`.

Rule-resource rows also expose an optional `references` array. Each element pairs
`type` (`ruleset` or `domainset`) with `from_module` (the enabled module instance
name, or null for the main profile). Shared sources retain distinct pairs without
creating additional provider IDs or downloads. Nested file/URL references inherit
the contributing declaration's module; references inside named inline rulesets
use those definitions' own origins, not the invoking rule's origin. Host-only
resources follow the same rules. Reload rebuilds this metadata from the effective
profile, so removing a module removes its references. Older responses omit the
array; script and database origins are described below. Policy-list rows supply
`type = policy-group`, and remote include rows supply `type = data`, both with
null origins: modules do not contribute proxy groups or resolved remote includes
under the current loader contract.

File-backed scripts appear as `type = script`, once per `script-path` source;
inline scripts do not create resource rows. Remote scripts support individual,
full, and scheduled refreshes through the same cache-generation pipeline.
Local scripts are reread on reload without downloading. Repeated references to
one URL share a row and use the shortest declared `script-update-interval` (default
86400 seconds; zero uses the default and a negative value stops automatic refresh). `/status.provider_refresh.script_providers` and the
`spike_provider_sources{kind="script"}` metric count unique remote script sources;
older responses may omit the status field. A failed download or UTF-8 decode
preserves the published script cache, including across offline restart.

Remote Map Local `data=` files appear as `type = map-local` providers, once per
URL, with `references` of `type = data` and null origins: modules do not
contribute `[Map Local]` under the current loader contract. Local, text, and
inline mappings do not create rows. They support individual, full, and
scheduled refreshes through the same cache-generation pipeline as binary content
bounded at 15 MiB. Repeated references share the shortest enabled
`update-interval` (default 86400 seconds; zero uses the default and a negative
value stops automatic refresh, so the row is fetched only while its cache is
missing). `/status.provider_refresh.map_local_providers` and the
`spike_provider_sources{kind="map-local"}` metric count unique remote Map Local
sources; older responses may omit the status field. A failed download preserves
the published cache.

Script rows also supply `references` with `type = script` and `from_module`. The
module instance name is retained when the actual declaration is loaded, including
declarations expanded from local includes; null identifies the main profile.
Shared local files and remote URLs keep all distinct contributing origins in one
row, without additional downloads or changes to the shortest refresh interval.
Reload rebuilds these origins and the interval after module changes. Editor
loading preserves the same metadata while retaining its cache-only source rules.

Country and ASN databases appear as `type = geoip` and `type = asn`. A configured
download URL creates a remote row even when automatic updates are disabled or the
database is not loaded yet. Without a URL, an actually loaded database creates a
local row using its captured load path (file override, cache, or bundled resource).
Unused or absent local databases do not create rows. `ready` describes the loaded
reader; the timestamp for a remote row describes its downloaded cache, not a
bundled fallback. Single-row updates fetch only that database; local updates
validate the file and reread it without rewriting it. Database bytes must decode
and pass MMDB validation before atomic cache replacement. These binary caches
remain outside remote text-cache generations: an activation failure retains the
old runtime, but does not roll back an already validated database cache.

Database rows supply one `references` entry with `type = data`. For a configured
download URL, `from_module` is the module instance that supplied the winning
General setting (including declarations in local includes), or null for the main
profile. Overridden declarations do not create additional references. Without a
download URL, the loaded local, cached or bundled database has a null origin.
Reload rebuilds this metadata from the effective settings. When the URL is
unchanged, module removal updates ownership without changing resource IDs or
causing additional downloads.

### Compatible external resources

`GET /v1/external_resources` (also `/external_resources`) returns
`{ "defines": [...] }` from the same native inventory. Each reference becomes a
row with `path`, `type`, `key`, `local`, `ready`, `updating`, and `fromModule`.
Types are `ruleset`, `domainset`, `policy-group`, `script`, and `data` (includes,
remote Map Local files, and country/ASN databases). `key` is the existing native provider ID; multiple
references to one provider retain their paired types/origins and share that key.
`ready` describes available content independently of `updating`. Remote rows
include `updatedAt` (last successful cache download, UNIX seconds, or zero);
local rows omit it. `error` is present only after a failed refresh attempt.

`POST /v1/external_resources/update` (also `/external_resources/update`) accepts
`{ "key": "provider-id" }` or `{ "key": "all" }`. Only remote resources are
updated; a known local key, an empty inventory, or a local-only `all` returns
`{}` without reloading. Missing/invalid/unknown keys return HTTP `400`; an active
refresh or unavailable refresh handler returns `409`. Updates reuse the native
ten-concurrent-download pipeline and return a JSON object mapping each requested
remote key to `"success"` or its error, with HTTP `200` even for resource failures.
Successful resources can activate while failed downloads retain old caches.
If candidate validation or activation fails, those updates report errors, not
success. A remote update still validates and rereads local dependencies during
activation; skipping their update does not bypass configuration validation.

Existing header authentication applies; these endpoints do not accept query-string
credentials. Ordinary runtime `$httpAPI` calls use the same views and update path.
Private editor scripts reject these host-resource routes instead of falling back
to the active runtime. Native local-file refresh and task schemas are unchanged.

Both full and single-provider refreshes stage remote text resources before rebuilding
the candidate runtime. A failed download, UTF-8 decode, or provider parse keeps
that resource's published disk cache. Ordinary reload and offline restart
therefore retain the last successfully published provider data. A valid empty
policy list still activates an empty group with the existing `SUBSTITUTE`
behavior.

A single-provider refresh activates only when its target succeeds. A full
refresh (`POST /spike/provider-refreshes` or `POST /providers/refresh` without an
ID) joins every resource already in flight and force-fetches the others,
coalescing activation as described above; failed ones keep their previous cache. If any resource
failed, the request still reports failure after that partial result is active:
the task becomes `failed`, and the synchronous endpoint returns `500` with
`error`. Compare the status revision to detect a partial activation. When no
resource succeeds, or dependent snapshot validation or listener activation
fails, the previous runtime stays active. Both synchronous and asynchronous full
refreshes include configured Country/ASN databases in the same bounded queue
(at most ten resources at once), with per-row progress and partial-failure results.
Explicit database and full-resource updates work with automatic updates disabled;
the setting continues to suppress background database refreshes.

Policy lists, rule sets, includes, Map Local bodies, and scripts share a cache
generation. Successful activation publishes one generation pointer, rather than
replacing each provider independently. Read-only builds pin the generation they
started with; retired generations are reclaimed when no reader holds them. At
most 32 generations are retained: if readers pin all slots, a new build fails
without replacing the active cache and can retry after those readers finish. An
uncommitted generation is discarded, including after an interrupted preparation.
Legacy per-file caches are imported on the first runtime build; standalone
parsers cannot overwrite a published generation. The cache layout is internal,
not an interface for editing resources or sharing writes with older binaries.

Concurrent cache writers wait for the current writer for at most ten seconds.
A waiter stages its candidate from the generation published before it acquires
the lock, not from an earlier snapshot. Timeout or cancellation while waiting
does not create a candidate or queue a later background mutation. Readers and
writers explicitly release their locks when their lease ends, even if a temporary
duplicate descriptor remains open.

This transaction does not include local source files, the installed module
catalog, GeoIP downloads, or MTProto's separate DC cache. Their existing loading
and failure contracts are unchanged. A post-publication directory sync failure
is logged as unconfirmed durability; it is not reported as a rollback.

## Fake-IP leases and DNS flush

Concurrent DNS generations within one runtime share the Fake-IP allocator and
reverse lookup authority, including during profile reload and hot profile switches.
Successful reuse renews the lease for one hour; DNS answers retain their 30-second
TTL. Old in-flight requests continue to allocate through the same authority.

A hot profile switch retains live leases rather than restoring an inactive
profile's older address assignments. Before activation, the current bounded lease
snapshot is durably projected into the target profile's state file. A failed
handoff keeps the old runtime active and rolls back listener/network activation.
The old projection is retired at commit so delayed writes cannot overwrite a later
activation of that profile. Ordinary allocations still use deferred persistence;
an abrupt process kill can lose unflushed updates. Independent runtime instances
do not share their address space or lease state.

`POST /spike/dns/flush` removes real DNS cache entries and Fake-IP domain mappings.
Proxy endpoint answers reused by connector dials are discarded as well but are
not counted in the response.
The flush does **not** immediately make flushed Fake-IP addresses available for reuse:
anonymous reservations retain them until their previous lease expiration. These
reservations are written synchronously before the mappings are removed, survive
an immediate restart, and count toward the same 65,536-entry pool limit. Pool
exhaustion retains the existing real-resolution fallback and is visible in DNS
query diagnostic steps. No connection is deliberately terminated by a flush.

Persisted Fake-IP state uses schema version 3, with readers for versions 1 and 2.
Restarts restore the chosen startup profile's unexpired state. The flush response
counts removed domain mappings, not the retained anonymous reservations. A failed
reservation write returns an error and leaves Fake-IP mappings intact; other DNS
cache entries may already have been cleared.

## Embedded reload preview

The embedded configuration page exposes `POST /spike/reload/preview` as a
read-only **Reload preview** action. Opening the page does not run it. It shows
the current/candidate revisions, hot-update differences, restart-required
differences and safe invalid-candidate feedback. Preview never applies the
candidate; **Reload profile** remains a separate action. Context reads and
runtime namespace preconditions scope each preview, and profile/connection
changes discard old results. A failed preview can be requested again explicitly
without submitting a reload or restart.

## Group metadata

`GET /spike/groups` returns groups in Profile declaration order. The additive
`hidden` and `category` fields are presentation metadata: clients normally omit
hidden groups and fold visible groups sharing a non-empty category into one
category entry. Neither field changes routing or selection behavior.

## Policy avoidance

`GET /spike/policies/avoided` returns the policies automatic groups currently
avoid, as sorted canonical names in `policies`. `POST /spike/policies/avoided`
changes the set with `{"action": "add" | "remove" | "clear", "policies": [...]}`
and returns the resulting set. `add` and `remove` need at least one name; an
unknown name rejects the whole request with `400` and changes nothing. Each
change publishes a `policy.avoidance_changed` event.

`url-test`, `fallback`, `load-balance` and `smart` groups skip an avoided member
while any other member is usable, and still use it when nothing else is left.
Avoiding a policy also covers its derived `Name (via Relay)` members. `select`
and `subnet` groups, manual overrides and direct rule references are unaffected.
Established TCP connections keep their route; UDP sessions follow the new choice
when they revalidate. Dialing, UDP sessions,
`GET /spike/groups` selections and route explanations follow the same choice;
the affected members carry `"avoided": true` in that group's `member_info`.

The set is runtime state. A reload keeps names that still exist; restarting the
core clears it. `spike-cli policy avoid [list|add|remove|clear] [POLICY...]`
wraps both routes.

## Group probe results

The embedded Policies toolbar offers **Test matching groups**. It snapshots the
groups matching the current search/visibility controls, then submits each full
group through `POST /spike/group-tests`, one group at a time. A member search does
not truncate the submitted group's membership. Already active groups are skipped.
Requests carry runtime namespace preconditions, and a changed profile revision
retires the observer and queue. Batch tests do not save selections or configured
test URLs. Cancel drops queued groups and
cancels the accepted task, including a task whose start receipt is still pending.
An ambiguous start pauses without resubmission. Three consecutive status failures
pause observation; Retry status reads the same task. Stop observing requires
confirmation and never invents a terminal task state. Closing the page retires
the remaining queue; an accepted task can continue and remains in task history.

Synchronous group tests and `/spike/group-tests` task snapshots report one result
per effective probe transport, not necessarily one result per distinct `member`
name. A leaf reached through two different underlying policies produces separate
results even when both are named `Leaf`.

Probes start with the leaves on the group's current selection path, followed
through selected nested groups, so the active choice reports progress first.
Members under a selected nested group start before other members. Final results
keep the configured member order.

Each result can include these additive fields:

| Field | Meaning |
| --- | --- |
| `paths` | Membership paths from the tested group to the concrete leaf; the last name equals `member`. Multiple valid paths sharing a transport can share one result. |
| `underlying` | Effective underlying policy entry of the measured leaf, when present. |

A group's `underlying-proxy` replaces each of its direct proxy members with a
derived member named `Name (via Relay)`. For example, `paths: [["Outer",
"Inner", "Leaf (via Relay)"]]` with `underlying: "Relay"` measures Inner's
derived member. It is not a sample for a separate `Outer -> Leaf` member.
Clients must not merge such results solely by leaf name. A direct member row may
consume a result whose paths include exactly `[tested_group, member]`. Read
`GET /spike/groups` and its group-scoped `member_info` for nested member summaries;
Core owns selection, aggregation and compatible result propagation. Older servers
omit these fields and cannot distinguish these contexts in task results.

A matching `member_info` entry is the authority for a member's current health.
An omitted or null `last_test_*` / `last_udp_test_*` observation means no current
sample, not permission to restore an older task result. Completed tasks remain
available as historical evidence even after their route's health is invalidated;
their timestamps must not override the current snapshot. Clients refresh current
group facts as task progress arrives and retain the last successful snapshot when
a query fails. Task samples are a legacy fallback only when the server supplies
no matching member metadata, and must still respect the path constraints above.

A group's `underlying-proxy` does not reach members of nested groups; each
nested group uses its own configuration. DIRECT and REJECT are never derived.
`POST /spike/select` also accepts the declared member name and stores the
derived member it stands for. HTTP, HTTPS
and UDP probes use the same resolved target. UDP outcomes remain observational
and do not alter TCP health or group selection. A failed or invalidated UDP probe
can omit `udp_latency_ms` but includes `udp_error`; a successful UDP probe includes
its latency and no error. A full parent test advances a
nested automatic group's evaluation interval only when that child's own complete
candidate scope was measured.

Probe admission is shared engine-wide. A target's TCP/UDP branches and Smart
connector attempts share a slot; a target waiting for synchronous underlying
evaluation releases its inactive slot so nested probes can make progress.
Cancelled waits retain their admission context: a subsequent TCP/HTTP dial or
UDP probe reacquires a slot before I/O. Ordinary non-probe connections are not
subject to this pool.

When Core invalidates network state, it clears probe history but retains manual
member selections. A queued or in-flight probe from the previous network reports
an explicit network-change error rather than publishing its result as current health. Its batch
does not advance evaluation intervals; `evaluate-before-use` waiters evaluate the
new network instead of treating the old batch's completion as a fresh sample.
Within one network, TCP and UDP samples independently retain their latest
completed observation, even if another worker delays publication of an older
result. UDP observations still do not alter TCP health or automatic selection.

Manually selecting or clearing an underlying group's member invalidates dependent
TCP/UDP probe samples, evaluation intervals and cached decisions. Unrelated routes
retain their samples. Queued and late probes from the old selection report an
explicit change error; they cannot republish health or complete the new selection's
evaluation interval. `evaluate-before-use` waiters retry against the new selection.

Changes to the deterministic first choice of an underlying `url-test` or
`fallback` group also invalidate dependent samples. A probe retries an automatic
transition at most three times using its remaining probe budget; a path that keeps
changing reports an explicit change error instead of becoming fresh history.
Smart and load-balance choices are per connection: updating only their displayed
last-selected member does not invalidate transport history.

Expansion has a 64-policy hop limit and a 65,536-step traversal budget. Exceeding
either fails explicitly rather than silently truncating targets. Invalid
underlying ancestry is reported as a failed path; it does not invalidate another
legal membership path sharing the same concrete transport.

## Automatic group history

Automatic history is reused only within the same canonical Profile and with a
matching effective configuration fingerprint. Changing a member's endpoint,
authentication, TLS identity, underlying dependencies or probe settings discards
its old health. Changes to the complete group scope invalidate its evaluation
interval and cached decision; compatible member samples and member-bound
affinities can still be retained. Group visibility does not affect this identity.
Route-scoped TCP and UDP samples are persisted separately for each effective
leaf/underlying context. Reload and restart restore only fingerprint-matched
routes; missing contextual samples invalidate dependent evaluation intervals
and cached decisions rather than leaving a parent marked freshly tested.
Fingerprints also bind the manual selections of referenced groups, so a newer
selection file cannot restore automatic health from an older transport choice.
Unchanged manual transport choices retain compatible history across reload/restart.
State files without fingerprints remain readable, but their automatic history is
not restored. Manual selections use a separate store and are not cleared by this
history-format transition.

## Event and log cursors

Use `GET /spike/events?exclude_logs=true&limit=30` to read the latest 30
operational events even during a log burst. The filter excludes the log
journal before pagination and gap detection. The default snapshot still
combines both journals. The log endpoint and streaming endpoints are unchanged.

Event/log snapshots and entries expose `event_namespace`, which identifies one
runtime event journal. It is unchanged by profile reload, but changes when the
daemon restarts. Treat a cursor as `(event_namespace, sequence)`, not as a sequence
number alone. Older servers may omit this field.

For snapshots and SSE reconnects, send `after=<sequence>&namespace=<event_namespace>`.
The stream starts with a `stream` event containing `event_namespace`, `resume_after`,
`sequence`, and `reset`. A mismatched namespace or a cursor beyond the current
journal resets the read to the initial tail. Clients must discard old deduplication
and clear-view watermarks, then refresh snapshots when the namespace changes.
Responses from requests started before that change must not restore the old journal.

Numeric SSE IDs remain supported. A reconnect can alternatively send
`Last-Event-ID: <namespace>:<sequence>`; this header takes precedence over query
cursors. A numeric `Last-Event-ID` uses the namespace from the query, if supplied.

Initial reads return a bounded recent tail. Resuming a nonzero cursor replays all
still-retained matching entries before live events, without duplicates. If history
has expired, the server first sends a `gap` event with `reason: history_evicted`;
retained replay follows on the same connection. A live broadcast lag also emits
`gap`, with `resume_after` for reconnecting. Neither is a successful full-history
recovery. Clients should make missing history visible and resynchronize relevant
runtime/task snapshots.

## Tailscale auth key warnings

When the control server refuses a configured `auth-key`, the policy's
`tailscale.auth_warning` in `GET /v1/policies` details is `rejected` or `expired`,
and `spike policy list` prints it. The warning is kept for the node (state directory
and identity) across failed retries and profile reloads, and is cleared only when
that node registers and reaches Running again. Changing the auth key selects a
different node, which starts without a warning. The warning lives in the running
process; a restart forgets it until the next registration attempt.

Each change emits one event: `tailscale.auth-warning` (severity `warning`, data
`{section, problem}`) when a warning is set or its verdict changes, and
`tailscale.authorized` (`{section}`) when it clears. A runtime whose state
directory already holds warnings publishes them once when it starts. The same
transitions are written to the log, so they appear in the Logbook. The CLI's
error text is never stored or published, because it can echo key material; only
the verdict is kept. A registration failure that does not identify the auth key
leaves no warning.

## Policy test capabilities

Each `GET /v1/policies` entry carries `test_capabilities`:

```json
{"external_ip": false, "nat_type": false, "throughput": false, "udp_relay": false,
 "unsupported_reason": "Tailscale without an exit node only reaches tailnet peers"}
```

Tailscale without an exit node and WireGuard without `dns-server` only reach their
private networks, so the external IP, NAT type and bandwidth tests are `false`.
`udp_relay` is `true` only for UDP-capable policies whose UDP test target (leaf
`test-udp`, else `proxy-test-udp`) is reachable: any target for other policies, a
tailnet address (100.64.0.0/10, fd7a:115c:a1e0::/48) for such Tailscale policies,
or an address inside a non-default `allowed-ips` peer route for such WireGuard
policies. Responses without the field (older servers) mean every test applies.

The test APIs reject an unsupported test immediately instead of waiting for the
probe timeout. `POST /v1/policies/test-udp`, `test-nat-type` and `test-external-ip`
(and the matching-rule forms) answer with `ok: false`, `supported: false`, the
`revision`, `policy` and an `error` naming the policy and the reason; supported runs
include `supported: true`. In the bulk UDP test each result carries `supported`.
A group is checked against the leaf it resolves to (external IP: its current
selection). Starting a bandwidth test on such a leaf fails with HTTP 400; for a
group the task fails with the same error when it starts.
