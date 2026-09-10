# Control API contract

Spike's native Control API is served below `/spike`. `GET /spike/api` reports
the current API version, the oldest compatible version, and a versioned feature
inventory. Individual responses keep their endpoint-specific `schema_version`;
those schema versions are independent from the global HTTP API contract.

Clients should send `Spike-Control-Api-Version: 1`. The header is optional for
legacy clients. A malformed value returns `400`; a valid but unsupported version
returns `426 Upgrade Required`. Every response includes the server's current
version in the same header, including authentication and negotiation failures.

The version header expresses wire compatibility. Feature versions describe the
minimum payload contract for optional capabilities and let thin clients fail
visibly instead of guessing support from missing fields.

## Event and log cursors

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
