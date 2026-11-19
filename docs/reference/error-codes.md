# Error codes

Spike reports every failure in English for logs, and adds a stable code with
named arguments so clients can show the failure in their own language. A client
translates the code, filling the `{arg}` placeholders of its translation from
`args`. When it does not know a code, it shows the English `error` (or
`message`) text unchanged.

Codes are snake_case. Except for the first four, which predate the catalog,
each code has a dotted area prefix. A code keeps its meaning and its arguments
once released. New arguments can be added, so translations must tolerate args
they do not use. The English templates below are what Spike renders. The
catalog in `crates/spike-control-types/src/error.rs` is the source of truth,
and a unit test keeps this page in sync with it.

Arguments carry names, line numbers and limits only. They never carry
credentials, URLs with secrets, or raw profile lines. An entry can have
arguments its English template does not use. For example, the English text
for an unavailable policy or rule script omits that name so logs never
record node names, but `args` still carries it for client messages.

## Where codes appear

### Request errors

A failed request returns this envelope:

```json
{"ok": false, "error": "load profile: example.conf:12: Content is outside of any section", "code": "profile.content_outside_section", "args": {"line": "12"}}
```

- `error` is the full English chain, including context layers, and is always
  present.
- `code` and `args` come from the innermost coded error in the chain, so outer
  context layers never hide them. Both are omitted when the failure has no
  code, and `args` is also omitted when it is empty.
- All `args` values are strings.

The same shape is used by:

- FFI responses (`spike_runtime_request`, `spike_tun_prepare` and the other
  JSON-returning calls in `crates/spike-ffi/include/spike_ffi.h`).
- Error responses of the HTTP control API and the HTTP API.
- The Rust embedding API. `spike_ffi::embedded::RequestError` exposes
  `message`, `code` and `args`.

Startup errors from `spike_runtime_create` and
`spike_runtime_create_with_tun` are still a bare English message in
`*error_out`. `spike_runtime_create_ex` and `spike_runtime_create_with_tun_ex`
take the same arguments but write the envelope JSON
(`{"ok":false,"error":…,"code"?,"args"?}`) to `*error_out` instead. Free it
with `spike_string_free` in both cases.

### Reload previews

`ControlReloadIssue` (`errors` of a reload preview) carries `code`, `message`
and `args`. For a known profile error:

- `code` is the catalog code of the innermost coded error.
- `message` is its rendered template only, without the English detail chain,
  which can contain parser lines.

Otherwise `code` is the generic `invalid_candidate` (or `revision_exhausted`)
and `message` is the generic text.

### Status records

Records that keep a free-text failure add a stable category next to it. Each
field is omitted when there is no failure or the failure has no known
category.

| Record | Text field | Code field |
| --- | --- | --- |
| `ControlGroupTestResult` | `error`, `udp_error` | `error_code`, `udp_error_code` |
| `ControlGroupTestTask` | `error` | `error_code` |
| `ControlThroughputTestTask` | `error` | `error_code` |
| `ControlConnection` | `error` | `error_code` |
| `ControlHttpCaptureRecord` | `error` | `error_code` |
| `ControlHttpProbe` | `error` | `error_code` |
| `ControlProviderRefreshItem` | `error` | `error_code` |
| `ControlProviderRefreshTask` | `error` | `error_code`, `error_args` |
| `ControlModuleUpdateTask` | `error` | `error_code` |
| `ControlPolicyTestCapabilities` | `unsupported_reason` | `unsupported_code` |

Categories come from typed errors (timeouts and I/O error kinds) where the
failure is still structured. Otherwise they are recognised from the English
text, which is best effort. A status `error_code` can also be any request code
above, for example a module update that failed on a profile error.

## Catalog

### Request codes that predate the catalog

| Code | Args | English template | Appears in |
| --- | --- | --- | --- |
| `network_unavailable` | | `No usable physical network is available` | `spike_tun_prepare`, status `error_code` |
| `provider_refresh_disabled` | | `no remote policy or ruleset providers are configured` | provider refresh requests |
| `provider_refresh_not_found` | | `provider not found` | provider refresh requests |
| `provider_refresh_task_not_found` | `id` (task id) | `unknown external resource refresh task {id}` | provider refresh task lookups |

### Provider refresh

| Code | Args | English template | Appears in |
| --- | --- | --- | --- |
| `provider_refresh.incomplete` | `count` | `{count} external resource(s) did not update` | `ControlProviderRefreshTask.error_code` |

### Profile documents and includes

Parser errors also carry `line`, the 1-based line in the file being parsed.
File names and include paths stay in the English `error` text only, so reload
previews never return them.

| Code | Args | English template | Appears in |
| --- | --- | --- | --- |
| `profile.document_too_large` | `limit` (bytes), `line` | `The profile exceeds {limit} bytes` | profile load, reload, editor |
| `profile.content_outside_section` | `line` | `Content is outside of any section` | profile load, reload, editor |
| `profile.include_outside_section` | `line` | `#!include is outside of any section` | profile load, reload |
| `profile.include_not_found` | `line` | `The included file was not found` | profile load, reload |
| `profile.include_cycle` | `line` | `The include creates a cycle` | profile load, reload |
| `profile.include_escapes_base` | `line` | `The included file is outside the profile directory` | profile load, reload |
| `profile.include_depth_exceeded` | `max`, `line` | `Includes are nested more than {max} levels deep` | profile load, reload |
| `profile.remote_include_unavailable` | `line` | `The remote include has not been downloaded` | profile load, reload |

### Section lines

`section` is the section name without brackets, for example `Testing` or
`Device`.

| Code | Args | English template | Appears in |
| --- | --- | --- | --- |
| `profile.section_line_invalid` | `section`, `line` | `Line {line} in [{section}] has an invalid format` | `[Testing]`, `[Device]` |
| `profile.section_key_unknown` | `section`, `key`, `line` | `Unknown key {key} in [{section}] on line {line}` | `[Testing]` |
| `profile.section_key_duplicate` | `section`, `key`, `line` | `Key {key} in [{section}] on line {line} is already set` | `[Testing]` |
| `profile.section_value_invalid` | `section`, `key`, `line` | `Invalid value for {key} in [{section}] on line {line}` | `[Testing]` |
| `profile.device_duplicate` | `device`, `line` | `Device {device} on line {line} is already defined` | `[Device]` |
| `profile.device_mac_invalid` | `line` | `Line {line} in [Device] has an invalid MAC address` | `[Device]` |

### Policies and groups

| Code | Args | English template | Appears in |
| --- | --- | --- | --- |
| `profile.proxy_invalid` | `proxy` | `Proxy {proxy} is invalid` | profile compile, reload; the English detail follows in `error` |
| `profile.group_invalid` | `group` | `Policy group {group} is invalid` | profile compile, reload; the English detail follows in `error` |
| `profile.group_member_unavailable` | `group`, `member` | `Policy group {group} references an unavailable policy` | profile compile, reload |
| `profile.smart_group_member_unknown` | `group`, `member` | `Smart group {group} references unknown proxy {member}` | profile compile, reload |
| `profile.smart_group_in_auto_group` | `group`, `member` | `Smart group {member} cannot be a member of automatic testing group {group}` | profile compile, reload |
| `profile.include_other_group_unknown` | `group` | `include-other-group references undefined policy group {group}` | profile compile, reload |
| `profile.include_other_group_cycle` | `cycle` (`A -> B -> A`) | `include-other-group cycle: {cycle}` | profile compile, reload |
| `profile.underlying_proxy_cycle` | `cycle` (`A -> B -> A`) | `underlying-proxy cycle: {cycle}` | profile compile, reload |
| `profile.policy_path_failed` | `count` | `{count} policy-path resource(s) could not be loaded` | profile compile when policy-path sources are required |

### Rules and rule sets

`line` is the `[Rule]` line that produced the rule. `index` is the 1-based
position of the compiled rule, and stands in for `line` when no declaration
covers the rule. `module` names the module when the rule comes from one.

| Code | Args | English template | Appears in |
| --- | --- | --- | --- |
| `profile.rule_policy_unavailable` | `line`, `index`, `policy`, `module`? | `Rule on line {line} references an unavailable policy` | profile compile, reload |
| `profile.rule_script_unavailable` | `line`, `index`, `script`, `module`? | `Rule on line {line} references an unavailable rule script` | profile compile, reload |
| `profile.ruleset_load_failed` | `count` | `{count} remote rule set(s) could not be loaded` | profile compile, reload; sources follow in `error` |
| `profile.ruleset_unfetched` | `count` | `{count} remote rule set(s) have not been downloaded` | profile compile, reload |
| `profile.ruleset_invalid` | `count` | `Rule set expansion failed with {count} error(s)` | profile compile, reload |

### Editor

| Code | Args | English template | Appears in |
| --- | --- | --- | --- |
| `editor.document_invalid` | `count` | `The configuration contains {count} invalid declaration(s) or reference(s)` | cached profile section previews |

### Core failures

An internal error (a Rust panic) in an embedded core is not recoverable in
place. The core records a crash report, stops its listeners and capture, and
fails every later call until the host process restarts. See
`docs/decisions/008-core-panic-isolation.md`.

| Code | Args | English template | Appears in |
| --- | --- | --- | --- |
| `core.panicked` | `report_path`?, `location`?, `restart` | `The core hit an internal error and has stopped` | request error of the call that panicked; `core.panicked` event |
| `core.poisoned` | `report_path`?, `location`?, `restart` | `The core stopped after an internal error and the app must be restarted` | every request, readiness wait, startup and editor call after a panic |

`report_path` is the crash report file (omitted when it could not be written),
`location` is the source position of the first panic and `restart` is always
`process`: the host must restart its process, not just recreate the runtime.

### Status categories

These codes have no args.

| Code | Args | English template | Appears in |
| --- | --- | --- | --- |
| `net.timeout` | | `The operation timed out` | status `error_code` |
| `net.connection_refused` | | `The connection was refused` | status `error_code` |
| `net.connection_reset` | | `The connection was reset` | status `error_code` |
| `net.dns_failed` | | `The domain name could not be resolved` | status `error_code` |
| `net.tls_failed` | | `The TLS handshake failed` | status `error_code` |
| `net.auth_failed` | | `Authentication failed` | status `error_code` |
| `net.udp_unsupported` | | `The policy does not support UDP` | status `error_code`, `udp_error_code` |
| `policy.tailscale_private_only` | | `Tailscale without an exit node only reaches tailnet peers` | `unsupported_code`, policy test request errors |
| `policy.wireguard_private_only` | | `WireGuard without dns-server only reaches its private network` | `unsupported_code`, policy test request errors |
