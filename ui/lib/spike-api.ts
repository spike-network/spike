/**
 * Client-safe fetch/SSE layer for the spike Control API, plus the upstream
 * response types and input validators. This replaces the server-side BFF
 * (app/api/*): page scripts call the Control API directly with an
 * Authorization header.
 */

import type { ConnectionConfig } from "@/lib/connection";
import { CONTROL_API_VERSION, CONTROL_API_VERSION_HEADER } from "@/lib/control-api-contract";

// ---------------------------------------------------------------------------
// Error model
// ---------------------------------------------------------------------------

export type SpikeClientErrorKind =
  | "network"
  | "timeout"
  | "unauthorized"
  | "http"
  | "invalid-config";

export class SpikeClientError extends Error {
  constructor(
    message: string,
    public readonly kind: SpikeClientErrorKind,
    public readonly status?: number,
    public readonly code?: string,
    public readonly args?: unknown,
  ) {
    super(message);
    this.name = "SpikeClientError";
  }
}

// ---------------------------------------------------------------------------
// Upstream response types (schema_version/ok noise the UI never reads trimmed)
// ---------------------------------------------------------------------------

export interface ProviderRefreshStatus {
  enabled: boolean;
  policy_providers: number;
  ruleset_providers: number;
  interval_seconds?: number;
  next_attempt_unix?: number;
  refreshing: boolean;
  backoff_seconds?: number;
  last_attempt_unix?: number;
  last_success_unix?: number;
  last_result?: string;
  attempts_total: number;
  successes_total: number;
  failures_total: number;
  consecutive_failures: number;
}

export interface StatusListener {
  kind: string;
  address: string;
}

export interface StatusResponse {
  revision?: number;
  profile: string;
  loaded_at_unix: number;
  groups: number;
  leaves: number;
  rules: number;
  geoip_loaded: boolean;
  dns_servers: string[];
  /** Active explicit proxy listeners (mixed / HTTP / SOCKS / Wi-Fi). */
  listeners?: StatusListener[];
  gateway?: { forwarding_enabled?: boolean; interfaces?: string[] };
  provider_refresh?: ProviderRefreshStatus;
}

export interface GroupMemberInfo {
  name: string;
  type: string;
  udp?: boolean;
  last_test_ok?: boolean | null;
  last_test_ms?: number | null;
  last_test_at_unix_ms?: number | null;
  last_udp_test_ok?: boolean | null;
  last_udp_test_ms?: number | null;
  last_udp_test_at_unix_ms?: number | null;
}

export interface Group {
  name: string;
  kind: string;
  members: string[];
  /** Parallel to members when spike-core provides protocol metadata. */
  member_info?: GroupMemberInfo[];
  hidden?: boolean;
  selected?: string | null;
  /** Stable core reason code for the current selection. */
  selection_basis?: string | null;
  override_member?: string | null;
}

export interface GroupsResponse {
  revision: number;
  groups: Group[];
}

export interface Connection {
  id: number;
  peer: string;
  host: string;
  port: number;
  policy: string;
  kind: string;
  ok: boolean;
  error?: string;
  error_code?: string;
  started_unix_ms: number;
  duration_ms?: number;
  upload_bytes?: number;
  download_bytes?: number;
  kill_requested?: boolean;
  decision_trace?: ConnectionDecisionTrace;
  end_reason?: string;
  process?: {
    name?: string;
    pid?: number;
    path?: string;
    container?: string;
    lookup?: string;
  } | null;
  timeline?: Array<{
    elapsed_us: number;
    category: string;
    message: string;
    phase?: string;
    duration_us?: number;
  }>;
}

export interface ConnectionDecisionTrace {
  rule: string;
  rule_policy: string;
  pre_matching: boolean;
  dns: {
    mode: string;
    addresses: string[];
  };
  route: {
    policy_chain: string[];
    node?: string | null;
    group_steps: Array<{
      group: string;
      selected: string;
      stage: string;
      manual?: boolean | null;
    }>;
    underlying_chain: string[];
  };
}

export interface ConnectionsResponse {
  sequence: number;
  live: Connection[];
  recent: Connection[];
}

export interface ControlLogEntry {
  event_namespace?: string;
  sequence: number;
  occurred_at_unix_ms: number;
  level: string;
  target: string;
  message: string;
  fields: Record<string, unknown>;
}

export interface ControlLogs {
  event_namespace?: string;
  sequence: number;
  oldest_sequence?: number;
  next_sequence?: number;
  truncated?: boolean;
  entries: ControlLogEntry[];
}

export interface ControlEvent {
  event_namespace?: string;
  sequence: number;
  occurred_at_unix_ms: number;
  kind: string;
  category: string;
  severity: string;
  summary: string;
  action?: { target: string; label: string };
  data: unknown;
}

export interface ControlEvents {
  event_namespace?: string;
  sequence: number;
  oldest_sequence?: number;
  next_sequence?: number;
  truncated?: boolean;
  events: ControlEvent[];
}

export function isControlEvent(value: unknown): value is ControlEvent {
  if (!value || typeof value !== "object") return false;
  const event = value as Partial<ControlEvent>;
  return (
    Number.isSafeInteger(event.sequence) &&
    typeof event.kind === "string" &&
    typeof event.category === "string" &&
    typeof event.severity === "string"
  );
}

export type ControlGroupTestStatus = "queued" | "running" | "completed" | "cancelled" | "failed";

export interface ControlGroupTestResult {
  member: string;
  paths?: string[][];
  underlying?: string | null;
  ok: boolean;
  latency_ms?: number | null;
  error?: string | null;
  error_code?: string;
  tested_at_unix_ms?: number | null;
  udp_ok?: boolean | null;
  udp_latency_ms?: number | null;
  udp_error?: string | null;
  udp_error_code?: string;
}

export interface ControlGroupTestTask {
  id: number;
  revision: number;
  task_namespace?: string;
  update_sequence?: number;
  group: string;
  member?: string;
  requested_member?: string;
  targets?: string[];
  status: ControlGroupTestStatus;
  cancel_requested: boolean;
  created_at_unix_ms?: number;
  started_at_unix_ms?: number;
  completed_at_unix_ms?: number;
  total: number;
  completed: number;
  result_ok?: boolean;
  results: ControlGroupTestResult[];
  error?: string;
  error_code?: string;
}

export interface ControlGroupTestTasks {
  task_namespace?: string;
  active_tasks?: ControlGroupTestTask[];
  tasks: ControlGroupTestTask[];
}

export function isControlGroupTestTask(value: unknown): value is ControlGroupTestTask {
  if (!value || typeof value !== "object") return false;
  const task = value as Partial<ControlGroupTestTask>;
  return (
    Number.isSafeInteger(task.id) &&
    Number.isSafeInteger(task.revision) &&
    typeof task.group === "string" &&
    ["queued", "running", "completed", "cancelled", "failed"].includes(task.status ?? "") &&
    typeof task.cancel_requested === "boolean" &&
    Number.isSafeInteger(task.total) &&
    Number.isSafeInteger(task.completed) &&
    Array.isArray(task.results)
  );
}

export interface ControlProvider {
  id: string;
  type: string;
  source: string;
  source_kind: string;
  group?: string;
  status: string;
  availability?: "available" | "missing";
  freshness?: "fresh" | "stale" | "unmanaged" | "unknown";
  refreshing?: boolean;
  refresh_state?: "idle" | "queued" | "downloading" | "activating";
  last_successful_activation_unix_ms?: number;
  last_refresh_error?: string;
  last_refresh_attempt_unix?: number;
  content_path?: string;
  last_updated_unix?: number;
  update_interval_seconds: number;
}

export type ControlOutboundMode = "rule" | "direct" | "global";

export interface ControlOutbound {
  schema_version: number;
  ok: boolean;
  mode: ControlOutboundMode;
  global_policy?: string | null;
}

export interface ControlOutboundRequest {
  mode: ControlOutboundMode;
  policy?: string;
}

export interface ControlPolicy {
  name: string;
  type: string;
  udp: boolean;
  underlying_proxy?: string;
}

export interface ControlPolicies {
  schema_version: number;
  ok: boolean;
  revision: number;
  policies: ControlPolicy[];
}

export interface ControlProviders {
  refreshing: boolean;
  providers: ControlProvider[];
}

export interface ControlProviderRefreshResult {
  reload: {
    revision: number;
  };
  provider_refresh: ProviderRefreshStatus;
  refreshed_id?: string;
  providers?: ControlProvider[];
}

export type ControlProviderRefreshTaskStatus = "running" | "succeeded" | "failed";

export interface ControlProviderRefreshItem {
  provider_id: string;
  status: "pending" | "running" | "succeeded" | "failed" | "skipped";
  error?: string;
  error_code?: string;
  joined?: boolean;
}

export interface ControlProviderRefreshTask {
  schema_version: number;
  id: number;
  task_namespace: string;
  status: ControlProviderRefreshTaskStatus;
  provider_id?: string;
  started_at_unix_ms: number;
  completed_at_unix_ms?: number;
  revision?: number;
  error?: string;
  error_code?: string;
  error_args?: Record<string, string>;
  provider_results?: ControlProviderRefreshItem[];
}

export interface ControlTrafficMetrics {
  upload_bytes_total: number;
  download_bytes_total: number;
  active_upload_bytes?: number;
  active_download_bytes?: number;
  upload_bytes_per_second?: number;
  download_bytes_per_second?: number;
  sampled_at_unix_ms?: number;
}

export interface ControlSessionPoolMetrics {
  name: string;
  max_keys: number;
  max_sessions_per_key: number;
  keys: number;
  sessions: number;
  active?: number;
  reuses_total: number;
  misses_total: number;
  created_total: number;
  rebuilds_total: number;
  evictions_total: number;
  failures_total: number;
  last_failure?: string;
}

export interface ControlMetrics {
  revision: number;
  started_at_unix: number;
  uptime_seconds: number;
  connections: {
    live: number;
    started_total: number;
    finished_total: number;
    succeeded_total: number;
    failed_total: number;
    kill_requests_total: number;
  };
  traffic?: ControlTrafficMetrics;
  dns: {
    cache_entries: number;
    fake_ip_entries: number;
    real_ip_mappings?: number;
  };
  events: { sequence: number; retained: number };
  group_tests: {
    queued: number;
    running: number;
    completed: number;
    cancelled: number;
    failed: number;
  };
  provider_refresh: ProviderRefreshStatus;
  /** Fixed, bounded pool inventory. Absent when connected to an older core. */
  session_pools?: ControlSessionPoolMetrics[];
}

export interface ControlRouteContext {
  host: string;
  port: number;
  protocol: string;
  source_ip?: string;
  source_port?: number;
  in_port?: number;
  destination_ip?: string;
  user_agent?: string;
  url?: string;
  process_name?: string;
  process_path?: string;
  process_cgroup?: string;
}

export interface ControlMatchedRule {
  id: string;
  kind: string;
  index?: number;
  value?: string;
  resolved_ip?: string;
}

export interface ControlRouteGroupStep {
  name: string;
  kind: string;
  selected: string;
  stage: string;
  basis: string;
}

export interface ControlRouteExplanation {
  schema_version: 1;
  ok: boolean;
  revision: number;
  context: ControlRouteContext;
  matched_rule: ControlMatchedRule;
  rule_policy: string;
  resolution: {
    policy_chain: string[];
    groups: ControlRouteGroupStep[];
    underlying_chain: string[];
    final_node?: string;
    outbound_type?: string;
    builtin_action?: string;
    error?: string;
  };
}

export interface ControlDnsQuery {
  schema_version: 1;
  ok: boolean;
  revision: number;
  name: string;
  qtype: string;
  mode: string;
  source: string;
  cached: boolean;
  addresses: string[];
  steps: Array<{
    stage: string;
    status: string;
    latency_ms: number;
  }>;
}

export interface ControlDnsFlush {
  schema_version: 1;
  ok: true;
  revision: number;
  cache_entries_removed: number;
  fake_ip_entries_removed: number;
  real_ip_mappings_removed?: number;
}

export interface ControlProfiles {
  profiles: string[];
}

export interface ControlProfileCurrent {
  profile?: string;
  error?: string;
}

export interface ControlProfileMutation {
  ok?: boolean;
  name?: string;
  revision?: number;
  error?: string | null;
}

export interface ManagedProfileInfo {
  managed: true;
  intervalSeconds?: number;
  strict?: boolean;
}

export interface ControlInstalledModule {
  name: string;
  url: string;
  enabled: boolean;
  source: string;
}

export interface ControlModules {
  ok?: boolean;
  enabled: string[];
  available: string[];
  modules: ControlInstalledModule[];
  error?: string;
}

export interface ControlScript {
  name: string;
  type: string;
  timeout_ms?: number;
  cronexp?: string | null;
  event_name?: string | null;
}

export interface ControlScripts {
  ok?: boolean;
  revision?: number;
  scripts: ControlScript[];
}

export interface ControlScriptEvaluate {
  ok?: boolean;
  name?: string;
  result?: unknown;
  error?: string;
}

export interface ControlDnsCacheEntry {
  domain: string;
  address: string;
  expires?: number | string;
}

export interface ControlDnsCache {
  dnsCache: ControlDnsCacheEntry[];
}

export interface ControlDnsDelay {
  delay?: number;
  error?: string;
}

export interface ControlPolicyProbeResult {
  policy: string;
  ok: boolean;
  latency_ms?: number | null;
  error?: string | null;
  error_code?: string;
}

export interface ControlPolicyProbe {
  ok?: boolean;
  results: ControlPolicyProbeResult[];
  error?: string;
}

// ---------------------------------------------------------------------------
// Overview aggregation (client-side replica of the old BFF route)
// ---------------------------------------------------------------------------

export interface Overview {
  fetched_at: string;
  status: StatusResponse;
  groups: GroupsResponse;
  connections: ConnectionsResponse;
  metrics: ControlMetrics | null;
  outbound: ControlOutbound | null;
  policies: ControlPolicies | null;
  readiness?: ControlReadiness | null;
  readiness_error?: "unsupported" | "query";
  capabilities: {
    group_selection: boolean;
    group_test: boolean;
    group_test_tasks: boolean;
    runtime_metrics: boolean;
    runtime_outbound_mode: boolean;
    provider_refresh: boolean;
    connection_kill: boolean;
    runtime_logs: boolean;
    runtime_log_stream: boolean;
    runtime_events: boolean;
    runtime_event_stream: boolean;
  };
  observability: {
    event_namespace?: string;
    log_sequence: number | null;
    event_sequence: number | null;
  };
}

// ---------------------------------------------------------------------------
// Fetch layer
// ---------------------------------------------------------------------------

export const DEFAULT_TIMEOUT_MS = 10_000;
/** Legacy synchronous group probes can legitimately take a while. */
export const LEGACY_GROUP_TEST_TIMEOUT_MS = 120_000;

interface ApiFetchOptions {
  method?: "GET" | "POST" | "PUT" | "DELETE";
  body?: unknown;
  timeoutMs?: number;
  signal?: AbortSignal;
  onRuntime?: (namespace: string | null) => void;
  runtimeNamespace?: string;
  allowNotReady?: boolean;
}

function timeoutSignal(timeoutMs: number, signal?: AbortSignal): AbortSignal {
  const signals = [AbortSignal.timeout(timeoutMs)];
  if (signal) signals.push(signal);
  return AbortSignal.any(signals);
}

/** Native Control API lives under `/spike/*`. Compatibility `/v1` is never used. */
export function nativeApiPath(path: string): string {
  const separator = path.indexOf("?");
  const pathname = separator < 0 ? path : path.slice(0, separator);
  const query = separator < 0 ? "" : path.slice(separator);
  if (pathname === "/v1" || pathname.startsWith("/v1/")) {
    throw new SpikeClientError("embedded UI uses native /spike APIs only", "invalid-config");
  }
  const native =
    pathname === "/spike" || pathname.startsWith("/spike/")
      ? pathname
      : `/spike${pathname.startsWith("/") ? pathname : `/${pathname}`}`;
  return `${native}${query}`;
}

export function groupSelectPath(group: string): string {
  return `/spike/groups/${encodeURIComponent(group)}/select`;
}

export async function apiFetch<T>(
  config: ConnectionConfig,
  path: string,
  options: ApiFetchOptions = {},
): Promise<T> {
  const headers = new Headers();
  headers.set(CONTROL_API_VERSION_HEADER, String(CONTROL_API_VERSION));
  if (options.runtimeNamespace)
    headers.set("spike-control-runtime-namespace", options.runtimeNamespace);
  if (config.secret) headers.set("Authorization", `Bearer ${config.secret}`);
  if (options.body !== undefined) headers.set("Content-Type", "application/json");
  else headers.set("Accept", "application/json");

  let response: Response;
  try {
    response = await fetch(config.baseUrl + nativeApiPath(path), {
      method: options.method ?? "GET",
      headers,
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      cache: "no-store",
      // Explicitly cookie-free, which also keeps the wildcard-origin CORS
      // mode (Access-Control-Allow-Origin: *) legal.
      credentials: "omit",
      redirect: "follow",
      signal: timeoutSignal(options.timeoutMs ?? DEFAULT_TIMEOUT_MS, options.signal),
    });
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw error;
    if (
      error instanceof Error &&
      (error.name === "TimeoutError" || /(?:timed? out|due to timeout)/iu.test(error.message))
    ) {
      throw new SpikeClientError("spike Control API timed out; core may be busy", "timeout");
    }
    throw new SpikeClientError(
      `Cannot reach spike at ${config.baseUrl} — is the runtime running and CORS enabled?`,
      "network",
    );
  }

  if (response.status === 401) {
    throw new SpikeClientError("Control API rejected the connection secret", "unauthorized", 401);
  }
  const readinessResponse =
    options.allowNotReady &&
    response.status === 503 &&
    nativeApiPath(path) === "/spike/ready" &&
    (options.method ?? "GET") === "GET";
  if (!response.ok && !readinessResponse) {
    let message = `Control API returned HTTP ${response.status}`;
    let code: string | undefined;
    let args: unknown;
    try {
      const payload = (await response.json()) as {
        error?: unknown;
        code?: unknown;
        args?: unknown;
      };
      if (typeof payload?.error === "string" && payload.error) {
        message = payload.error.slice(0, 300);
      }
      if (typeof payload?.code === "string") {
        code = payload.code;
        args = payload.args;
      }
    } catch {
      // Keep the generic message for non-JSON error bodies.
    }
    throw new SpikeClientError(message, "http", response.status, code, args);
  }
  options.onRuntime?.(response.headers.get("spike-control-runtime-namespace"));
  return (await response.json()) as T;
}

export interface ControlReadiness {
  schema_version: 1;
  ok: boolean;
  status: "ready" | "degraded" | "not_ready";
  revision?: number;
  checks: {
    name: string;
    status: "ready" | "degraded" | "not_ready";
    reason: string;
    expected?: number;
    active?: number;
  }[];
}

export async function readReadiness(
  config: ConnectionConfig,
  signal?: AbortSignal,
): Promise<ControlReadiness> {
  const report = await apiFetch<ControlReadiness>(config, "/spike/ready", {
    signal,
    allowNotReady: true,
  });
  const validState = (value: unknown) =>
    typeof value === "string" && ["ready", "degraded", "not_ready"].includes(value);
  const validCode = (value: unknown) =>
    typeof value === "string" && /^[a-z0-9_]{1,128}$/.test(value);
  const validCount = (value: unknown) =>
    value == null || (Number.isSafeInteger(value) && Number(value) >= 0);
  if (
    report?.schema_version !== 1 ||
    typeof report.ok !== "boolean" ||
    !validState(report.status) ||
    report.ok !== (report.status !== "not_ready") ||
    !Array.isArray(report.checks) ||
    report.checks.length > 32 ||
    report.checks.some(
      (check) =>
        !check ||
        !validCode(check.name) ||
        !validState(check.status) ||
        !validCode(check.reason) ||
        !validCount(check.expected) ||
        !validCount(check.active),
    )
  )
    throw new SpikeClientError("Invalid readiness response", "http");
  return report;
}

async function readinessProbe(config: ConnectionConfig, signal?: AbortSignal) {
  try {
    return { report: await readReadiness(config, signal), error: undefined };
  } catch (error) {
    return {
      report: null,
      error:
        error instanceof SpikeClientError && error.status === 404
          ? ("unsupported" as const)
          : ("query" as const),
    };
  }
}

// ---------------------------------------------------------------------------
// SSE
// ---------------------------------------------------------------------------

export interface SseMessage {
  event: string;
  id?: number;
  data: unknown;
}

export function parseSseBlock(block: string): SseMessage | null {
  let event = "message";
  let id: number | undefined;
  const data: string[] = [];
  for (const line of block.split(/\r?\n/)) {
    if (!line || line.startsWith(":")) continue;
    const separator = line.indexOf(":");
    const field = separator < 0 ? line : line.slice(0, separator);
    const value = separator < 0 ? "" : line.slice(separator + 1).replace(/^ /, "");
    if (field === "event") event = value;
    if (field === "id" && /^\d+$/u.test(value)) id = Number(value);
    if (field === "data") data.push(value);
  }
  if (!data.length) return null;
  const text = data.join("\n");
  try {
    return { event, id, data: JSON.parse(text) };
  } catch {
    return { event, id, data: text };
  }
}

/**
 * Hand-rolled fetch SSE: EventSource cannot set an Authorization header, so
 * the dashboard streams through fetch + ReadableStream instead. Reconnects
 * resume with `?after=` query parameters, not Last-Event-ID.
 */
export async function consumeSse(
  config: ConnectionConfig,
  path: string,
  signal: AbortSignal,
  onMessage: (message: SseMessage) => void,
): Promise<void> {
  const headers = new Headers({ Accept: "text/event-stream" });
  if (config.secret) headers.set("Authorization", `Bearer ${config.secret}`);

  let response: Response;
  try {
    response = await fetch(config.baseUrl + nativeApiPath(path), {
      headers,
      credentials: "omit",
      cache: "no-store",
      signal,
    });
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw error;
    throw new SpikeClientError(
      `Cannot reach spike at ${config.baseUrl} — is the runtime running and CORS enabled?`,
      "network",
    );
  }
  if (response.status === 401) {
    throw new SpikeClientError("Control API rejected the connection secret", "unauthorized", 401);
  }
  if (!response.ok || !response.body) {
    throw new SpikeClientError(`Stream failed (${response.status})`, "http", response.status);
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  while (!signal.aborted) {
    const { done, value } = await reader.read();
    buffer += decoder.decode(value, { stream: !done });
    let separator = buffer.match(/\r?\n\r?\n/u);
    while (separator?.index !== undefined) {
      const block = buffer.slice(0, separator.index);
      buffer = buffer.slice(separator.index + separator[0].length);
      const message = parseSseBlock(block);
      if (message) onMessage(message);
      separator = buffer.match(/\r?\n\r?\n/u);
    }
    if (done) return;
  }
}

/** Fixed 1.5s reconnect delay that resolves early when the signal aborts. */
export function reconnectDelay(signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const timer = window.setTimeout(resolve, 1500);
    signal.addEventListener(
      "abort",
      () => {
        window.clearTimeout(timer);
        resolve();
      },
      { once: true },
    );
  });
}

/**
 * The SSE payload shape is untrusted (streams can be gap-rewound), so the
 * log entry guard survives the BFF deletion.
 */
export function isLogEntry(value: unknown): value is ControlLogEntry {
  if (typeof value !== "object" || value === null) return false;
  const entry = value as Partial<ControlLogEntry>;
  return (
    Number.isSafeInteger(entry.sequence) &&
    Number.isSafeInteger(entry.occurred_at_unix_ms) &&
    typeof entry.level === "string" &&
    typeof entry.target === "string" &&
    typeof entry.message === "string" &&
    typeof entry.fields === "object" &&
    entry.fields !== null
  );
}

// ---------------------------------------------------------------------------
// Overview aggregation + capability probing
// ---------------------------------------------------------------------------

async function optionalProbe<T>(
  config: ConnectionConfig,
  path: string,
  signal?: AbortSignal,
): Promise<T | null> {
  try {
    return await apiFetch<T>(config, path, { signal });
  } catch {
    return null;
  }
}

export async function loadOverview(
  config: ConnectionConfig,
  signal?: AbortSignal,
  includeMetrics = true,
  readConnections?: (signal: AbortSignal) => Promise<ConnectionsResponse>,
): Promise<Overview> {
  const batch = new AbortController();
  signal = signal ? AbortSignal.any([signal, batch.signal]) : batch.signal;
  const pending = [
    apiFetch<StatusResponse>(config, "/spike/status", { signal }),
    apiFetch<GroupsResponse>(config, "/spike/groups", { signal }),
    readConnections
      ? readConnections(signal)
      : apiFetch<ConnectionsResponse>(config, "/spike/connections", { signal }),
    optionalProbe<ControlLogs>(config, "/spike/logs?limit=1", signal),
    optionalProbe<ControlEvents>(config, "/spike/events?limit=1", signal),
    optionalProbe<ControlGroupTestTasks>(config, "/spike/group-tests?limit=1", signal),
    includeMetrics ? optionalProbe<ControlMetrics>(config, "/spike/metrics.json", signal) : null,
    optionalProbe<ControlOutbound>(config, "/spike/outbound", signal),
    optionalProbe<ControlPolicies>(config, "/spike/policies", signal),
    readinessProbe(config, signal),
  ] as const;
  const [
    status,
    groups,
    connections,
    logs,
    events,
    groupTests,
    metrics,
    outbound,
    policies,
    readiness,
  ] = await Promise.all(pending).catch(async (error) => {
    // A mandatory failure must not leave sibling reads behind while the
    // refresh queue admits another batch. Wait even for abort-ignoring transports.
    batch.abort();
    await Promise.allSettled(pending);
    throw error;
  });
  return {
    fetched_at: new Date().toISOString(),
    status,
    groups,
    connections,
    metrics,
    outbound,
    policies,
    readiness: readiness.report,
    readiness_error: readiness.error,
    capabilities: {
      group_selection: true,
      group_test: true,
      group_test_tasks: groupTests !== null,
      runtime_metrics: metrics !== null,
      runtime_outbound_mode: outbound !== null,
      provider_refresh: status.provider_refresh?.enabled === true,
      connection_kill: true,
      runtime_logs: logs !== null,
      runtime_log_stream: logs !== null,
      runtime_events: events !== null,
      runtime_event_stream: events !== null,
    },
    observability: {
      event_namespace: events?.event_namespace ?? logs?.event_namespace,
      log_sequence: logs?.sequence ?? null,
      event_sequence: events?.sequence ?? null,
    },
  };
}

// ---------------------------------------------------------------------------
// Input validation (ported from the old BFF; runs before any network request)
// ---------------------------------------------------------------------------

export function textField(value: unknown, name: string): string {
  if (typeof value !== "string") throw new Error(`${name} must be a string`);
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 256) {
    throw new Error(`${name} must contain 1–256 characters`);
  }
  return trimmed;
}

export function boundedTextField(value: unknown, name: string, maximum: number): string {
  if (typeof value !== "string") throw new Error(`${name} must be a string`);
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > maximum) {
    throw new Error(`${name} must contain 1–${maximum} characters`);
  }
  return trimmed;
}

export function optionalTextField(
  value: unknown,
  name: string,
  maximum: number,
): string | undefined {
  if (value === undefined || value === null || value === "") return undefined;
  return boundedTextField(value, name, maximum);
}

export function portField(value: unknown, name: string): number {
  if (!Number.isSafeInteger(value) || Number(value) < 1 || Number(value) > 65535) {
    throw new Error(`${name} must be an integer from 1 to 65535`);
  }
  return Number(value);
}

export function optionalPortField(value: unknown, name: string): number | undefined {
  if (value === undefined || value === null || value === "") return undefined;
  return portField(value, name);
}

export function hostField(value: unknown, name = "host"): string {
  const host = boundedTextField(value, name, 253);
  // oxlint-disable-next-line no-control-regex -- Reject ASCII controls in host input.
  if (/[/\\?#@\s\u0000-\u001f\u007f]/u.test(host)) {
    throw new Error(`${name} contains invalid characters`);
  }
  return host;
}

export function optionalIpField(value: unknown, name: string): string | undefined {
  const address = optionalTextField(value, name, 64);
  if (address === undefined) return undefined;

  const ipv4 = address.match(/^(\d{1,3})(?:\.(\d{1,3})){3}$/u);
  if (ipv4) {
    const octets = address.split(".").map(Number);
    if (octets.every((octet) => octet <= 255)) return address;
  }

  if (address.includes(":") && /^[0-9a-f:.]+$/iu.test(address)) {
    try {
      new URL(`http://[${address}]/`);
      return address;
    } catch {
      // The bounded validation error below is intentionally field-specific.
    }
  }
  throw new Error(`${name} must be an IPv4 or IPv6 address`);
}

/** Validate a route-explanation context; throws the same messages as the BFF. */
export function routeExplainRequest(body: Record<string, unknown>) {
  const host = hostField(body.host);
  const port = portField(body.port, "port");
  const protocol = boundedTextField(body.protocol, "protocol", 16).toUpperCase();
  if (!/^[A-Z0-9-]+$/u.test(protocol)) {
    throw new Error("protocol must be an alphanumeric tag");
  }
  const sourceIp = optionalIpField(body.source_ip, "source_ip");
  const sourcePort = optionalPortField(body.source_port, "source_port");
  const inPort = optionalPortField(body.in_port, "in_port");
  const destinationIp = optionalIpField(body.destination_ip, "destination_ip");
  const userAgent = optionalTextField(body.user_agent, "user_agent", 1024);
  const url = optionalTextField(body.url, "url", 4096);
  const processName = optionalTextField(body.process_name, "process_name", 4096);
  const processPath = optionalTextField(body.process_path, "process_path", 4096);
  const processCgroup = optionalTextField(body.process_cgroup, "process_cgroup", 4096);
  return {
    host,
    port,
    protocol,
    ...(sourceIp ? { source_ip: sourceIp } : {}),
    ...(sourcePort ? { source_port: sourcePort } : {}),
    ...(inPort ? { in_port: inPort } : {}),
    ...(destinationIp ? { destination_ip: destinationIp } : {}),
    ...(userAgent ? { user_agent: userAgent } : {}),
    ...(url ? { url } : {}),
    ...(processName ? { process_name: processName } : {}),
    ...(processPath ? { process_path: processPath } : {}),
    ...(processCgroup ? { process_cgroup: processCgroup } : {}),
  };
}

/** Read hosted-profile identity from a redacted export. Never returns the URL. */
export function parseManagedProfile(text: string): ManagedProfileInfo | null {
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line.toUpperCase().startsWith("#!MANAGED-CONFIG")) continue;
    const rest = line.slice("#!MANAGED-CONFIG".length);
    const interval = /(?:^|[\s,])interval=(\d+)/iu.exec(rest);
    const strict = /(?:^|[\s,])strict=(true|false|1|0)/iu.exec(rest);
    return {
      managed: true,
      intervalSeconds: interval ? Number(interval[1]) : undefined,
      strict: strict ? ["true", "1"].includes(strict[1].toLowerCase()) : undefined,
    };
  }
  return null;
}

export function profileStem(path: string): string {
  const file = path.split(/[\\/]/u).filter(Boolean).at(-1) ?? path;
  return file.replace(/\.conf$/iu, "");
}

/** Validate a DNS query request; throws the same messages as the BFF. */
export function dnsQueryRequest(body: Record<string, unknown>) {
  const name = hostField(body.name, "name");
  const qtype = body.qtype === undefined ? "A" : body.qtype;
  if (qtype !== "A" && qtype !== "AAAA") {
    throw new Error("qtype must be A or AAAA");
  }
  const client = body.client === undefined ? false : body.client;
  if (typeof client !== "boolean") {
    throw new Error("client must be a boolean");
  }
  return { name, qtype, client };
}
