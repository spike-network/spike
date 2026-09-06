# 005: DNS response lifetime

Status: Accepted

## Decision

Real-address replies carry the remaining lifetime of the address result instead
of a fixed 60-second TTL. The resolver shares an absolute expiry through its
in-flight result, positive cache and client response path. Query-tier waiting
time is conservatively deducted from upstream TTLs; cache-lock and single-flight
waiting never restart a TTL.

- Fresh replies use the remaining whole seconds, rounded down.
- Optimistic stale replies use TTL zero while refresh continues in the background.
- TTL-zero results are returned without entering the positive cache. A successful
  TTL-zero refresh removes the old stale entry rather than perpetuating it.
- Fake-IP retains its synthetic 30-second TTL. Sources without an upstream TTL
  retain the internal 300-second cache lifetime and the existing 60-second
  client reply TTL ceiling. Cache entries distinguish default lifetimes from
  explicit upstream TTLs, so longer upstream TTLs are not capped at 60 seconds.
- Cache flush still prevents pre-flush queries from repopulating a later epoch.

This does not change negative-response RCODE or SOA propagation, which is a
separate implementation item. WireGuard has its own bounded positive cache but
uses the shared address parser and respects CNAME/address TTL minima.
