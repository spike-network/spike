# 008: Isolate core panics in GUI hosts

Status: Accepted

## Context

The release profile aborts on panic. The router daemon is restarted by its
supervisor, so that is right for it. A GUI host that links the core as a
static library (`spike-ffi`) lost its whole process to any panic in the core,
with no report and no chance to tell the user. With unwinding, tokio goes the
other way: a panic in a spawned task is swallowed into a `JoinError`, and the
core keeps running with a task missing.

## Decision

- **Profiles.** `release` and `fast-release` keep `panic = "abort"` for the
  router and CLI. `release-ffi` (inherits `release`) and `fast-release-ffi`
  (inherits `fast-release`) differ only in `panic = "unwind"`; per-package
  `opt-level` overrides carry over. GUI hosts build `spike-ffi` with one of
  them. The macOS app, which builds with `CORE_PROFILE=fast-release`, must
  switch that value to `fast-release-ffi`; its build scripts are not part of
  this repository. Windows links the core as a Rust dependency in a workspace
  that already unwinds.
- **Capture.** `runtime::panic_guard::install(dir)` installs one process-wide
  panic hook; runtime creation in `spike-ffi` calls it with `log_directory`,
  or the state directory if none. The hook, running on the panicking thread
  before unwinding, sets the poisoned flag, records message, location,
  thread, core version, process id, time and a forced backtrace, and writes
  `<dir>/crash-reports/core-panic-<pid>-<unix ms>.json` through a temporary
  file and rename (file `0600`, directory `0700` on Unix). Only the 10
  newest reports are kept, so a host that crashes on every launch cannot fill
  its state directory. It chains to the
  previous hook. Because it is a hook, panics in spawned tasks, blocking
  threads and plain threads are all seen, whatever tokio does with the join
  result. Under `panic = "abort"` the hook still writes the report before
  the abort. Release builds are stripped, so backtraces hold addresses only.
- **Failure.** The first panic starts a `spike-panic-response` thread, not the
  panicking one, which may hold locks the event log needs. For each watched
  runtime it publishes a `core.panicked` event (data has code, report path,
  location, thread, version, time and `restart: "process"`, never the panic
  message) and then calls `force_shutdown`, which stops listeners, capture and
  tunnel through the normal teardown. Reactions are wrapped in `catch_unwind`
  and later panics do not start another round.
- **Boundary.** Every `extern "C"` function in `spike-ffi` runs its body in
  `catch_unwind`. A caught panic returns the usual envelope with code
  `core.panicked`; void functions swallow it. Requests released by the failure
  shutdown report `core.panicked`, and an async completion dropped while
  unwinding delivers it too. Once poisoned, requests, readiness waits,
  creation, managed TUN attach/detach and the editor codec return
  `core.poisoned`. Shutdown, force shutdown, destroy, string free and the
  event reader keep working so the host can read the event and tear down.
- **No new C symbols.** Everything uses the existing request/response JSON and
  event stream, so the macOS static library keeps its header. Only comments
  in `spike_ffi.h` changed.
- **Codes.** `core.panicked` and `core.poisoned`, in the error-code catalog,
  with args `report_path`, `location` and `restart`.

## Restart

A fresh runtime in the same process is refused (`core.poisoned`, `restart:
process`). It could not be shown safe: the core has hundreds of
`Mutex::lock().unwrap()` calls and dozens of process-wide statics (caches,
registries, the socket-owner lookup, the crypto provider), and a panic can
leave any of them half-updated or poisoned. A new instance sharing them could
fail again in a worse way. The host destroys the failed runtime, shows the
report, and restarts its process; the existing crash recovery of the macOS
helper does the rest.

## Consequences

- A panic still costs a process restart, but is now reported with a stable
  code, an event and a crash report, and the host is not killed mid-call.
- A handled panic, such as one the core catches in a module update task, also
  poisons the process once the hook is installed. This is deliberate: the
  state it left behind is unknown.
- The `panic-test-hook` feature of `spike-ffi` adds a `panic_probe` request
  for tests and must not be enabled in shipped builds.
