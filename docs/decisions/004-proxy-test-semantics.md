# 004: Measure reusable HTTP probe latency

Status: Accepted

## Context

A bare TCP connection measures only transport setup, while the first HTTP
request on a new tunnel may include remote DNS, origin connection and cold-path
costs. Neither value consistently represents the latency shown to an operator
for a reusable proxy path.

## Decision

Proxy tests use an absolute HTTP or HTTPS URL and one total timeout:

1. Establish the configured policy path. Connection setup is inside the total
   timeout but outside the reported request latency.
2. For HTTPS, establish and verify origin TLS inside the selected tunnel and
   negotiate HTTP/1.1.
3. Send a first `HEAD` request and read its response headers.
4. When the connection is reusable, send a second `HEAD` on the same stream and
   report its latency. Otherwise report the first complete request latency.

Any syntactically valid HTTP status is a successful reachability result. A
reported latency has a one millisecond floor. If the first request succeeds but
the bounded reuse attempt fails, the first valid latency is retained. Failure
before the first complete response fails the probe and updates health through
the normal failure path.

Probe URLs reject credentials, invalid or zero ports, raw whitespace, control
characters and backslashes. Requests preserve the query, omit fragments and
emit a correct authority for non-default ports and IPv6 literals.

## Consequences

- Group and standalone tests use the same request exchange semantics.
- Proxy certificate exceptions never disable HTTPS origin verification.
- Per-policy `test-url` accepts HTTP and HTTPS for WireGuard and Tailscale too.
  An explicit URL uses the tunnel's TCP path; unreachable destinations, TLS
  errors and timeouts do not fall back to native probing. Without an explicit
  URL, WireGuard without tunnel DNS and Tailscale without an exit node retain
  their native probes, irrespective of the global URL scheme.
- HTTPS adds handshake work to total test duration, not the reported HTTP RTT.
  Default URLs remain HTTP and existing concurrency limits remain unchanged.
  Large batches may take longer; a test-timeout must cover setup and both HEAD
  exchanges, not just the displayed latency.
- Manual overrides remain pinned, and test results affect only new connection
  selection; existing connections retain their established chain.

## Validation Scope

Local regressions cover HTTP/HTTPS policy URL acceptance, invalid URL rejection,
native-probe selection, trusted TLS with controlled handshake/response delays,
keep-alive and first-round fallback, and a stalled TLS handshake. Existing group
path tests check origin certificate rejection through direct and nested
underlying policies. These checks do not establish HTTPS-specific external
WireGuard/Tailscale interoperability or large-batch performance.

## Timing diagnostics

Enable INFO logging temporarily to record URL probes under the
`spike_probe_timing` target. Alternatively, start the host process with
`RUST_LOG=warn,spike_probe_timing=info` to retain warnings elsewhere. Embedded
hosts apply their configured log level; environment filters must be supplied
when starting the process. On macOS the runtime log files are under
`~/Library/Logs/Spike`.

Each probe has a `probe_id`, a `policy_tag` (the first 16 hexadecimal characters
of SHA-256 over its policy name), and an `https` flag. The tag correlates repeated
tests without writing the original name; it is not an anonymity guarantee.
Events report connector/origin setup, each HEAD's write/flush/header durations,
numeric HTTP status, total duration, and the selected round and score. Selection
reasons are `second_head`, `no_keep_alive`, `second_head_error`, or
`second_head_timeout`. An interrupted probe reports interruption/timeout without
claiming a successful score. Durations are captured before emitting each event;
logging does not add its own event-write time to the reported HEAD duration.

For Snell ECH-TLS probes, additional events report transport and handshake time,
handshake attempt count, first-flight time, pool hits, and whether the connection
was returned to the pool. A `write_shutdown_missing` return reason identifies
a stream dropped before write shutdown; diagnostics do not change reuse or
shutdown behavior. These events contain no raw policy names, endpoint addresses,
URLs, request/response headers, bodies, credentials, or error strings, and use
an isolated span so ambient connection fields are not inherited. Ordinary
application traffic does not emit these probe diagnostics. Existing logs from
other targets retain their own content and filtering behavior.

## References

- [Profile compatibility](../reference/surge-compatibility.md)
- [Protocol maturity](../reference/protocol-maturity.md)
