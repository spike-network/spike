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
- Manual overrides remain pinned, and test results affect only new connection
  selection; existing connections retain their established chain.

## References

- [Profile compatibility](../reference/surge-compatibility.md)
- [Protocol maturity](../reference/protocol-maturity.md)
