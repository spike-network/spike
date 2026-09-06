# Changelog

This file records user-visible changes in each Spike release. Release qualification details remain
in the compatibility, protocol maturity, interoperability, and performance documents.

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
