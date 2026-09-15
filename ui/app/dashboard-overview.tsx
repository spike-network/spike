import { Message } from "./i18n";
import { useCallback, useEffect, useMemo, useState } from "react";
import { type ConnectionConfig } from "@/lib/connection";
import {
  type ControlOutbound,
  type ControlOutboundMode,
  type ControlProviderRefreshTask,
  type ControlProviders,
  type Overview,
  type ProviderRefreshStatus,
  SpikeClientError,
  apiFetch,
} from "@/lib/spike-api";
import { ConnectionTable } from "./dashboard-connections";
import { ProfileBar } from "./dashboard-config";
import {
  type ExternalProvider,
  type RuntimeModeChoice,
  dateTime,
  duration,
  formatByteCount,
  formatRate,
  outboundModeLabel,
  outboundPolicyNames,
  shortProfile,
} from "./dashboard-model";
import {
  providerRefreshError,
  providerTaskDisplayStatus,
  providerTaskProgress,
  summarizeProviderRefreshError,
} from "./provider-refresh";

export function OverviewView({
  providersOpen,
  onProvidersOpenChange,
  overview,
  busy,
  connection,
  onSetOutboundMode,
  onRefreshProviders,
  onRuntimeChanged,
}: {
  providersOpen: boolean;
  onProvidersOpenChange: (open: boolean) => void;
  overview: Overview;
  busy: string;
  connection: ConnectionConfig;
  onSetOutboundMode: (mode: ControlOutboundMode, policy?: string) => Promise<void>;
  onRefreshProviders: (id?: string) => Promise<ControlProviderRefreshTask | null>;
  onRuntimeChanged: () => Promise<void>;
}) {
  const { status, connections, metrics } = overview;
  const successful = connections.recent.filter((item) => item.ok).length;
  const successRate = connections.recent.length
    ? Math.round((successful / connections.recent.length) * 100)
    : 100;
  const lifetimeFinished = metrics
    ? metrics.connections.succeeded_total + metrics.connections.failed_total
    : 0;
  const lifetimeSuccessRate =
    metrics && lifetimeFinished
      ? Math.round((metrics.connections.succeeded_total / lifetimeFinished) * 100)
      : 100;
  const policyCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const item of [...connections.live, ...connections.recent]) {
      counts.set(item.policy, (counts.get(item.policy) ?? 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  }, [connections]);
  const outboundPolicies = useMemo(
    () =>
      outboundPolicyNames(
        overview.policies,
        overview.groups.groups,
        overview.outbound?.global_policy,
      ),
    [overview.policies, overview.groups.groups, overview.outbound?.global_policy],
  );
  const maxPolicy = Math.max(1, ...policyCounts.map(([, count]) => count));

  return (
    <div className="view-stack">
      <section className="runtime-hero">
        <div>
          <div className="live-label">
            <span /> OPERATIONAL SNAPSHOT
          </div>
          <h2>{shortProfile(status.profile)}</h2>
          <p>
            <Message
              text="Loaded {time} · revision {revision}"
              values={{ time: dateTime(status.loaded_at_unix), revision: status.revision ?? "—" }}
            />
          </p>
        </div>
        <div className="hero-revision">
          <small>REVISION</small>
          <strong>{status.revision ?? "—"}</strong>
        </div>
      </section>

      <ProfileBar connection={connection} status={status} onRuntimeChanged={onRuntimeChanged} />

      <section className="throughput-strip" aria-label="Live throughput">
        <div>
          <p>DOWNLOAD</p>
          <strong>{formatRate(metrics?.traffic?.download_bytes_per_second)}</strong>
        </div>
        <div>
          <p>UPLOAD</p>
          <strong>{formatRate(metrics?.traffic?.upload_bytes_per_second)}</strong>
        </div>
        <small>
          <Message
            text="{down} down · {up} up lifetime"
            values={{
              down: formatByteCount(metrics?.traffic?.download_bytes_total),
              up: formatByteCount(metrics?.traffic?.upload_bytes_total),
            }}
          />
          {metrics?.traffic?.sampled_at_unix_ms ? (
            <Message
              text=" · sampled {time}"
              values={{ time: dateTime(metrics.traffic.sampled_at_unix_ms, true) }}
            />
          ) : (
            ""
          )}
        </small>
      </section>

      <OutboundModePanel
        outbound={overview.outbound}
        policies={outboundPolicies}
        busy={busy}
        available={overview.capabilities.runtime_outbound_mode}
        onSetMode={onSetOutboundMode}
      />

      <section className="metric-grid" aria-label="Runtime metrics">
        <Metric
          label="Live connections"
          value={metrics?.connections.live ?? connections.live.length}
          note={
            metrics
              ? `${metrics.connections.started_total} started since launch`
              : `sequence ${connections.sequence}`
          }
          tone="cyan"
        />
        <Metric
          label={metrics ? "Connection success" : "Recent success"}
          value={`${metrics ? lifetimeSuccessRate : successRate}%`}
          note={
            metrics
              ? `${metrics.connections.failed_total} failed · lifetime`
              : `${connections.recent.length} retained records`
          }
          tone="lime"
        />
        <Metric
          label={metrics ? "DNS cache" : "Policy groups"}
          value={metrics?.dns.cache_entries ?? status.groups}
          note={
            metrics
              ? `${metrics.dns.fake_ip_entries} fake-IP / ${metrics.dns.real_ip_mappings ?? 0} real-IP mappings`
              : `${status.leaves} outbound nodes`
          }
          tone="amber"
        />
        <Metric
          label={metrics ? "Runtime uptime" : "Routing rules"}
          value={metrics ? duration(metrics.uptime_seconds * 1000) : status.rules}
          note={
            metrics
              ? `started ${dateTime(metrics.started_at_unix)}`
              : status.geoip_loaded
                ? "GEOIP database loaded"
                : "GEOIP database absent"
          }
          tone="violet"
        />
      </section>

      {metrics && (
        <section className="panel runtime-counters">
          <div className="panel-head">
            <div>
              <p className="eyebrow">PROCESS-LOCAL COUNTERS</p>
              <h3>Runtime activity</h3>
            </div>
            <Message text="revision {revision}" values={{ revision: metrics.revision }} />
          </div>
          <dl>
            <div>
              <dt>Connections</dt>
              <dd>
                <Message
                  text="{finished} finished / {started} started"
                  values={{
                    finished: metrics.connections.finished_total,
                    started: metrics.connections.started_total,
                  }}
                />
              </dd>
            </div>
            <div>
              <dt>Kill requests</dt>
              <dd>{metrics.connections.kill_requests_total}</dd>
            </div>
            <div>
              <dt>Events retained</dt>
              <dd>
                <Message
                  text="{count} / seq {sequence}"
                  values={{ count: metrics.events.retained, sequence: metrics.events.sequence }}
                />
              </dd>
            </div>
            <div>
              <dt>Probe queue</dt>
              <dd>
                <Message
                  text="{queued} queued / {running} running"
                  values={{
                    queued: metrics.group_tests.queued,
                    running: metrics.group_tests.running,
                  }}
                />
              </dd>
            </div>
            <div>
              <dt>Probe outcomes</dt>
              <dd>
                <Message
                  text="{done} done / {failed} failed"
                  values={{
                    done: metrics.group_tests.completed,
                    failed: metrics.group_tests.failed,
                  }}
                />
              </dd>
            </div>
            <div>
              <dt>Cancelled probes</dt>
              <dd>{metrics.group_tests.cancelled}</dd>
            </div>
            <div>
              <dt>Lifetime traffic</dt>
              <dd>
                <Message
                  text="{down} down / {up} up"
                  values={{
                    down: formatByteCount(metrics.traffic?.download_bytes_total),
                    up: formatByteCount(metrics.traffic?.upload_bytes_total),
                  }}
                />
              </dd>
            </div>
          </dl>
        </section>
      )}

      {metrics?.session_pools && metrics.session_pools.length > 0 && (
        <section className="panel session-pools">
          <div className="panel-head">
            <div>
              <p className="eyebrow">BOUNDED SESSION REUSE</p>
              <h3>Session pools</h3>
            </div>
            <Message text="{count} pools" values={{ count: metrics.session_pools.length }} />
          </div>
          <div className="session-pool-table" role="region" aria-label="Session pool metrics">
            <table>
              <thead>
                <tr>
                  <th>Pool</th>
                  <th>Occupancy</th>
                  <th>Active</th>
                  <th>Reuse / miss</th>
                  <th>Created / rebuilt / evicted</th>
                  <th>Failures</th>
                </tr>
              </thead>
              <tbody>
                {metrics.session_pools.map((pool) => (
                  <tr key={pool.name}>
                    <td className="session-pool-name">{pool.name}</td>
                    <td>
                      <Message
                        text="{keys}/{maxKeys} keys · {sessions} sessions · {perKey}/key"
                        values={{
                          keys: pool.keys,
                          maxKeys: pool.max_keys,
                          sessions: pool.sessions,
                          perKey: pool.max_sessions_per_key,
                        }}
                      />
                    </td>
                    <td>{pool.active ?? "—"}</td>
                    <td>
                      {pool.reuses_total} / {pool.misses_total}
                    </td>
                    <td>
                      {pool.created_total} / {pool.rebuilds_total} / {pool.evictions_total}
                    </td>
                    <td>
                      {pool.failures_total}
                      {pool.last_failure ? ` · ${pool.last_failure}` : ""}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {overview.capabilities.provider_refresh && status.provider_refresh?.enabled && (
        <ProviderRefreshPanel
          refresh={status.provider_refresh}
          onOpen={() => onProvidersOpenChange(true)}
        />
      )}

      <section className="split-grid">
        <article className="panel">
          <div className="panel-head">
            <div>
              <p className="eyebrow">TRAFFIC DISTRIBUTION</p>
              <h3>Connections by policy</h3>
            </div>
            <Message
              text="{count} total"
              values={{ count: connections.live.length + connections.recent.length }}
            />
          </div>
          <div className="policy-bars">
            {policyCounts.length ? (
              policyCounts.map(([policy, count]) => (
                <div className="policy-bar" key={policy}>
                  <div>
                    <strong data-i18n-ignore>{policy}</strong>
                    <span>{count}</span>
                  </div>
                  <div className="bar-track">
                    <span
                      style={{
                        width: `${Math.max(8, (count / maxPolicy) * 100)}%`,
                      }}
                    />
                  </div>
                </div>
              ))
            ) : (
              <p className="muted-copy">No connection history yet.</p>
            )}
          </div>
        </article>
        <article className="panel runtime-facts">
          <div className="panel-head">
            <div>
              <p className="eyebrow">RUNTIME SHAPE</p>
              <h3>Capture & resolution</h3>
            </div>
          </div>
          <dl>
            <div>
              <dt>Gateway</dt>
              <dd>{status.gateway?.forwarding_enabled ? "Forwarding" : "Local only"}</dd>
            </div>
            <div>
              <dt>Interfaces</dt>
              <dd>{status.gateway?.interfaces?.join(", ") || "Not exposed"}</dd>
            </div>
            <div>
              <dt>DNS upstreams</dt>
              <dd>{status.dns_servers.length}</dd>
            </div>
            <div>
              <dt>Profile</dt>
              <dd title={status.profile}>{shortProfile(status.profile)}</dd>
            </div>
          </dl>
        </article>
      </section>

      <ConnectionTable
        connections={[...connections.live, ...connections.recent].slice(0, 8)}
        liveIds={new Set(connections.live.map((item) => item.id))}
        compact
      />
      {providersOpen && (
        <ExternalResourcesDialog
          busy={busy}
          connection={connection}
          onClose={() => onProvidersOpenChange(false)}
          onRefresh={onRefreshProviders}
        />
      )}
    </div>
  );
}

function OutboundModePanel({
  outbound,
  policies,
  busy,
  available,
  onSetMode,
}: {
  outbound: ControlOutbound | null;
  policies: string[];
  busy: string;
  available: boolean;
  onSetMode: (mode: ControlOutboundMode, policy?: string) => Promise<void>;
}) {
  const fallbackPolicy = outbound?.global_policy ?? policies[0] ?? "";
  const [selectedPolicy, setSelectedPolicy] = useState(fallbackPolicy);
  useEffect(() => {
    if (!selectedPolicy || !policies.includes(selectedPolicy)) {
      setSelectedPolicy(fallbackPolicy);
    }
  }, [fallbackPolicy, policies, selectedPolicy]);
  const currentMode = outbound?.mode ?? null;
  const policy = selectedPolicy || fallbackPolicy;
  const settingMode = busy.startsWith("outbound:");
  const disabled = !available || settingMode;
  const choices: RuntimeModeChoice[] = ["rule", "direct", "global"];
  return (
    <section className="panel outbound-mode-panel" aria-label="Outbound mode">
      <div className="panel-head">
        <div>
          <p className="eyebrow">RUNTIME ROUTING MODE</p>
          <h3>Outbound mode</h3>
        </div>
        <span>
          {available ? `${outboundModeLabel(currentMode ?? "rule")} mode` : "unavailable"}
        </span>
      </div>
      <div className="outbound-mode-controls">
        <div className="outbound-mode-buttons" role="group" aria-label="Mode">
          {choices.map((choice) => {
            const changesGlobalPolicy =
              choice === "global" &&
              currentMode === choice &&
              Boolean(policy) &&
              policy !== outbound?.global_policy;
            return (
              <button
                key={choice}
                className={`button secondary small ${currentMode === choice && !changesGlobalPolicy ? "active" : ""}`}
                disabled={
                  disabled ||
                  (choice === "global" && !policy) ||
                  (currentMode === choice && !changesGlobalPolicy)
                }
                onClick={() => void onSetMode(choice, choice === "global" ? policy : undefined)}
              >
                {outboundModeLabel(choice)}
              </button>
            );
          })}
        </div>
        <label className="outbound-policy-select">
          <span>Global policy</span>
          <select
            value={policy}
            disabled={disabled || policies.length === 0}
            onChange={(event) => setSelectedPolicy(event.target.value)}
          >
            {policies.length ? (
              policies.map((name) => (
                <option value={name} key={name} data-i18n-ignore>
                  {name}
                </option>
              ))
            ) : (
              <option value="">No policies exposed</option>
            )}
          </select>
        </label>
      </div>
      <p className="muted-copy">
        {available
          ? "Rule mode evaluates the profile, Direct bypasses rules with DIRECT, and Global sends new routing decisions to the selected policy. Existing connections keep their current path."
          : "This core does not expose /spike/outbound yet; upgrade spike-core to switch runtime modes from the dashboard."}
      </p>
    </section>
  );
}

function ProviderRefreshPanel({
  refresh,
  onOpen,
}: {
  refresh: ProviderRefreshStatus;
  onOpen: () => void;
}) {
  const total = refresh.policy_providers + refresh.ruleset_providers;
  return (
    <>
      <section className="panel provider-refresh-panel">
        <div className="provider-refresh-copy">
          <p className="eyebrow">REMOTE PROVIDERS</p>
          <h3>{refresh.refreshing ? "Refresh in progress" : "Provider sources"}</h3>
          <p>
            <Message
              text="{policies} policy · {rulesets} ruleset"
              values={{ policies: refresh.policy_providers, rulesets: refresh.ruleset_providers }}
            />
            {refresh.last_result ? (
              <Message text=" · last {result}" values={{ result: refresh.last_result }} />
            ) : (
              ""
            )}
          </p>
        </div>
        <dl>
          <div>
            <dt>Attempts</dt>
            <dd>{refresh.attempts_total}</dd>
          </div>
          <div>
            <dt>Successful</dt>
            <dd>{refresh.successes_total}</dd>
          </div>
          <div>
            <dt>Failed</dt>
            <dd>{refresh.failures_total}</dd>
          </div>
          <div>
            <dt>Next attempt</dt>
            <dd>{refresh.next_attempt_unix ? dateTime(refresh.next_attempt_unix) : "Manual"}</dd>
          </div>
        </dl>
        <button
          className="button secondary"
          onClick={onOpen}
          disabled={total < 1 && !refresh.enabled}
        >
          External resources
        </button>
      </section>
    </>
  );
}

function ExternalResourcesDialog({
  busy,
  connection,
  onClose,
  onRefresh,
}: {
  busy: string;
  connection: ConnectionConfig;
  onClose: () => void;
  onRefresh: (id?: string) => Promise<ControlProviderRefreshTask | null>;
}) {
  const [providers, setProviders] = useState<ExternalProvider[]>([]);
  const [refreshing, setRefreshing] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notReadyOnly, setNotReadyOnly] = useState(false);
  const [rowBusy, setRowBusy] = useState("");
  const taskStorageKey = `spike.eui.provider-refresh-task:${connection.baseUrl}`;
  const [taskReference, setTaskReference] = useState<Pick<
    ControlProviderRefreshTask,
    "id" | "task_namespace"
  > | null>(() => {
    try {
      const value = JSON.parse(window.localStorage.getItem(taskStorageKey) ?? "null") as {
        id?: unknown;
        task_namespace?: unknown;
      } | null;
      if (
        value &&
        Number.isSafeInteger(value.id) &&
        Number(value.id) > 0 &&
        typeof value.task_namespace === "string" &&
        value.task_namespace.length > 0
      ) {
        return { id: Number(value.id), task_namespace: value.task_namespace };
      }
      window.localStorage.removeItem(taskStorageKey);
      return null;
    } catch {
      try {
        window.localStorage.removeItem(taskStorageKey);
      } catch {
        // Storage can be unavailable; start without a persisted reference.
      }
      return null;
    }
  });
  const [task, setTask] = useState<ControlProviderRefreshTask | null>(null);
  const [taskError, setTaskError] = useState("");
  const [retry, setRetry] = useState(0);
  // Force relative-time labels to recompute after a successful update.
  const [clock, setClock] = useState(0);

  const loadProviders = useCallback(async () => {
    setError("");
    try {
      const data = await apiFetch<ControlProviders>(connection, "/spike/providers");
      setProviders(data.providers);
      setRefreshing(data.refreshing);
      setClock(Date.now());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load providers");
    } finally {
      setLoading(false);
    }
  }, [connection]);

  useEffect(() => {
    // The fetch is async; setState runs in callbacks, not synchronously in
    // the effect body. The compiler rule cannot see through the promise.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void loadProviders();
  }, [loadProviders]);

  useEffect(() => {
    if (taskReference == null) return;
    let cancelled = false;
    let timer = 0;
    let failures = 0;
    const controller = new AbortController();
    const forgetTask = () => {
      try {
        window.localStorage.removeItem(taskStorageKey);
      } catch {
        // Storage can be unavailable; in-page task tracking still works.
      }
      setTaskReference(null);
    };
    const pollTask = async () => {
      try {
        const next = await apiFetch<ControlProviderRefreshTask>(
          connection,
          `/spike/provider-refreshes/${taskReference.id}`,
          { signal: controller.signal },
        );
        if (cancelled) return;
        if (next.task_namespace !== taskReference.task_namespace) {
          forgetTask();
          setTask(null);
          setRefreshing(false);
          setTaskError(
            "Core restarted before the refresh outcome was known. Check provider status.",
          );
          await loadProviders();
          return;
        }
        failures = 0;
        setTaskError("");
        setTask(next);
        setRefreshing(next.status === "running");
        if (next.status === "running") {
          timer = window.setTimeout(pollTask, 800);
          return;
        }
        forgetTask();
        if (next.status === "failed") setTaskError("");
        await loadProviders();
      } catch (err) {
        if (cancelled) return;
        if (err instanceof SpikeClientError && err.status === 404) {
          forgetTask();
          setTask(null);
          setRefreshing(false);
          setTaskError("Refresh task is no longer available. Check provider status.");
          await loadProviders();
          return;
        }
        setTaskError("Unable to query refresh task. Retrying; the task may still be running.");
        failures += 1;
        timer = window.setTimeout(pollTask, Math.min(800 * 2 ** Math.min(failures, 4), 10000));
      }
    };
    void pollTask();
    return () => {
      cancelled = true;
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [connection, loadProviders, taskReference, taskStorageKey, retry]);

  useEffect(() => {
    if (taskReference != null || !refreshing) return;
    let cancelled = false;
    let timer = 0;
    const synchronize = async () => {
      await loadProviders();
      if (!cancelled) timer = window.setTimeout(synchronize, 1500);
    };
    timer = window.setTimeout(synchronize, 1500);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [loadProviders, refreshing, taskReference]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const visible = notReadyOnly
    ? providers.filter((provider) => providerDisplayStatus(provider, task) !== "ready")
    : providers;

  const runRefresh = async (id?: string) => {
    const key = id ?? "*";
    setRowBusy(key);
    try {
      const started = await onRefresh(id);
      if (!started) return;
      if (!started.task_namespace) {
        setTaskError("Core returned a refresh task without process identity.");
        await loadProviders();
        return;
      }
      setTaskError("");
      setTask(started);
      const reference = { id: started.id, task_namespace: started.task_namespace };
      setTaskReference(reference);
      setRefreshing(true);
      try {
        window.localStorage.setItem(taskStorageKey, JSON.stringify(reference));
      } catch {
        // The accepted task remains tracked until this dialog is closed.
      }
    } finally {
      setRowBusy("");
    }
  };

  const refreshingAll =
    busy === "refresh-providers" ||
    taskReference != null ||
    refreshing ||
    task?.status === "running" ||
    rowBusy === "*";
  const taskProgress = providerTaskProgress(task);
  // Touch so relative "Last updated" strings recompute after Update.
  void clock;

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        className="modal-card external-resources-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="external-resources-title"
      >
        <header className="modal-header">
          <div>
            <h2 id="external-resources-title">External resources</h2>
            <p>Load resources from other files or URLs</p>
          </div>
        </header>

        <div className="external-resources-table-wrap">
          {taskError && (
            <p className="form-error" role="status">
              <Message text={taskError} values={{}} />{" "}
              <button
                type="button"
                className="button secondary small"
                onClick={() => {
                  if (taskReference != null) setRetry((value) => value + 1);
                  else void loadProviders();
                }}
              >
                Check status
              </button>
            </p>
          )}
          {task && (
            <p
              className={`diagnostic-feedback provider-refresh-feedback${task.status === "failed" ? " is-error" : task.status === "succeeded" ? " is-success" : ""}`}
              role="status"
            >
              {task.status === "running" ? (
                taskProgress.total > 0 ? (
                  <Message text="Updating resources: {completed}/{total}" values={taskProgress} />
                ) : (
                  <Message text="Updating resources…" values={{}} />
                )
              ) : task.status === "failed" ? (
                taskProgress.failed > 0 ? (
                  <Message
                    text="{failed} resources failed; active configuration unchanged."
                    values={taskProgress}
                  />
                ) : (
                  <Message
                    text="Provider refresh failed; active configuration unchanged."
                    values={{}}
                  />
                )
              ) : (
                <Message text="All resources updated." values={{}} />
              )}
            </p>
          )}
          {loading ? (
            <p className="muted-copy">Loading providers…</p>
          ) : error ? (
            <p className="form-error">{error}</p>
          ) : (
            <table className="external-resources-table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Last updated</th>
                  <th>Path</th>
                  <th>Status</th>
                  <th aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {visible.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="muted-copy">
                      {notReadyOnly
                        ? "All listed resources are ready."
                        : "No external resources configured."}
                    </td>
                  </tr>
                ) : (
                  visible.map((provider) => {
                    const displayStatus = providerDisplayStatus(provider, task);
                    const refreshError = providerRefreshError(task, provider.id);
                    return (
                      <tr key={provider.id} data-provider-id={provider.id}>
                        <td className="provider-type">{providerTypeLabel(provider.type)}</td>
                        <td
                          className="provider-updated"
                          title={
                            provider.last_updated_unix
                              ? absoluteTime(provider.last_updated_unix)
                              : "Not cached yet"
                          }
                        >
                          {provider.last_updated_unix ? (
                            <>
                              <span>{relativeTime(provider.last_updated_unix)}</span>
                              <span className="provider-updated-abs">
                                {absoluteTime(provider.last_updated_unix)}
                              </span>
                            </>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td className="provider-path" title={refreshError || provider.source}>
                          <span className="provider-path-source">{provider.source}</span>
                          {refreshError && (
                            <span className="provider-error-line" title={refreshError}>
                              {summarizeProviderRefreshError(refreshError)}
                            </span>
                          )}
                        </td>
                        <td>
                          <span
                            className={`provider-status status-${displayStatus}`}
                            tabIndex={0}
                            data-tooltip={providerStatusTooltip(provider, task)}
                          >
                            {providerStatusLabel(displayStatus)}
                          </span>
                        </td>
                        <td className="provider-actions">
                          <button
                            type="button"
                            className="button secondary small"
                            disabled={
                              refreshingAll ||
                              rowBusy === provider.id ||
                              busy.startsWith("refresh-providers")
                            }
                            onClick={() => void runRefresh(provider.id)}
                          >
                            {rowBusy === provider.id ? "…" : "Update"}
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          )}
        </div>

        <footer className="modal-footer">
          <label className="visibility-toggle">
            <input
              type="checkbox"
              checked={notReadyOnly}
              onChange={(event) => setNotReadyOnly(event.target.checked)}
            />
            <span>Show not-ready only</span>
          </label>
          <div className="modal-footer-actions">
            <button
              type="button"
              className="button secondary"
              disabled={
                refreshingAll || providers.length === 0 || busy.startsWith("refresh-providers")
              }
              onClick={() => void runRefresh()}
            >
              {refreshingAll && taskProgress.total > 1 && taskProgress.completed > 0 ? (
                <Message text="Updating {completed}/{total}" values={taskProgress} />
              ) : refreshingAll ? (
                "Updating…"
              ) : (
                "Update all"
              )}
            </button>
            <button type="button" className="button" onClick={onClose}>
              Done
            </button>
          </div>
        </footer>
      </div>
    </div>
  );
}

function providerTypeLabel(type: string) {
  if (type === "policy-group") return "POLICY-GROUP";
  if (type === "ruleset") return "RULESET";
  return type.toUpperCase();
}

function providerStatusLabel(status: string) {
  if (status === "ready") return "Ready";
  if (status === "missing") return "Missing";
  if (status === "stale") return "Stale";
  if (status === "refreshing") return "Updating";
  if (status === "refresh_succeeded") return "Fetched";
  if (status === "update_failed") return "Update failed";
  if (status === "skipped") return "Skipped";
  return status;
}

function providerDisplayStatus(
  provider: ExternalProvider,
  task: ControlProviderRefreshTask | null,
) {
  const taskStatus = providerTaskDisplayStatus(task, provider.id);
  if (taskStatus) return taskStatus;
  if (provider.refreshing || provider.status === "refreshing") return "refreshing";
  const availability =
    provider.availability ?? (provider.status === "missing" ? "missing" : "available");
  if (availability === "missing") return "missing";
  if (provider.freshness === "stale") return "stale";
  return "ready";
}

function providerStatusTooltip(
  provider: ExternalProvider,
  task: ControlProviderRefreshTask | null,
) {
  const displayStatus = providerDisplayStatus(provider, task);
  const refreshError = providerRefreshError(task, provider.id);
  const lines = [
    `Status: ${providerStatusLabel(displayStatus)}`,
    `Availability: ${provider.availability ?? "unknown"}`,
    `Freshness: ${provider.freshness ?? "unknown"}`,
    `Type: ${providerTypeLabel(provider.type)}`,
    `Source: ${provider.source_kind}`,
    `Path: ${provider.source}`,
  ];
  if (provider.group) lines.push(`Group: ${provider.group}`);
  if (refreshError) lines.push(`Error: ${refreshError}`);
  lines.push(
    `Last updated: ${
      provider.last_updated_unix ? absoluteTime(provider.last_updated_unix) : "never"
    }`,
  );
  lines.push(`Update interval: ${formatInterval(provider.update_interval_seconds)}`);
  return lines.join("\n");
}

function formatInterval(seconds: number) {
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}m`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)}h`;
  return `${Math.round(seconds / 86400)}d`;
}

function absoluteTime(unixSeconds: number) {
  return new Date(unixSeconds * 1000).toLocaleString();
}

function relativeTime(unixSeconds: number) {
  const delta = Math.max(0, Math.floor(Date.now() / 1000) - unixSeconds);
  if (delta < 60) return "just now";
  if (delta < 3600) {
    const minutes = Math.floor(delta / 60);
    return `${minutes} minute${minutes === 1 ? "" : "s"} ago`;
  }
  if (delta < 86400) {
    const hours = Math.floor(delta / 3600);
    return `${hours} hour${hours === 1 ? "" : "s"} ago`;
  }
  const days = Math.floor(delta / 86400);
  return `${days} day${days === 1 ? "" : "s"} ago`;
}

function Metric({
  label,
  value,
  note,
  tone,
}: {
  label: string;
  value: string | number;
  note: string;
  tone: string;
}) {
  return (
    <article className={`metric-card tone-${tone}`}>
      <span className="metric-accent" />
      <p>{label}</p>
      <strong>{value}</strong>
      <small>{note}</small>
    </article>
  );
}
