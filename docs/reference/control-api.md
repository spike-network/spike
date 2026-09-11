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

## Module update tasks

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
timestamps. Closing a client connection does not cancel an accepted task. Module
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

Both full and single-provider refreshes stage remote resources before rebuilding
the candidate runtime. A failed download, UTF-8 decode, provider parse, dependent
snapshot validation, or listener activation keeps the previous runtime and its
published disk cache. Ordinary reload and offline restart therefore retain the
last successfully published provider data. A valid empty policy list still
activates an empty group with the existing `SUBSTITUTE` behavior.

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
It does **not** immediately make flushed Fake-IP addresses available for reuse:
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

## Automatic group history

Automatic history is reused only within the same canonical Profile and with a
matching effective configuration fingerprint. Changing a member's endpoint,
authentication, TLS identity, underlying dependencies or probe settings discards
its old health. Changes to the complete group scope invalidate its evaluation
interval and cached decision; compatible member samples and member-bound
affinities can still be retained. Group visibility does not affect this identity.
Fingerprints also bind the manual selections of referenced groups, so a newer
selection file cannot restore automatic health from an older transport choice.
Unchanged manual transport choices retain compatible history across reload/restart.
State files without fingerprints remain readable, but their automatic history is
not restored. Manual selections use a separate store and are not cleared by this
history-format transition.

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
