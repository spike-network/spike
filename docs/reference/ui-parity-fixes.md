# UI audit fixes

- UI02: The embedded request `policies` exposes the runtime leaf policy catalog;
  native Global target menus combine it with the runtime groups.
- UI03: The built-in Web UI journals module operation IDs before submission and
  observes Core-owned module tasks after reopening. Lost receipts, missing tasks
  and changed namespaces require read-only recovery or confirmed dismissal of
  the local observation. Transport failures never cause automatic resubmission.
  Older Core versions retain the synchronous operation, with an unconfirmed
  result after an interrupted observation. No module URL or credential is stored
  in the task journal. References are scoped to the API endpoint and Core task
  namespace; API secret rotation does not discard observation. Random task IDs
  also work on LAN HTTP origins without secure-context-only crypto APIs.
  Observation polls every 500 ms, pauses after three failed reads or 120 reads,
  and offers Check again without replaying mutations. Confirmed completions each
  reload the current inventory, including consecutive immediately completed
  operations. Results from an old connection cannot overwrite the current view.

Validation for UI03 is limited to module state tests, a module-only headless
browser fixture, TypeScript checking, UI build/format/lint, and the repository's
required Rust fmt/Clippy checks. No deployment or unrelated full UI regression
suite is required for this client-only change. The LuCI portion of UI03 remains
a separate client task.
