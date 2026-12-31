import { ErrorText, Message, useControlLabel } from "./i18n";
import { useEffect, useMemo, useState } from "react";
import { type ConnectionConfig } from "@/lib/connection";
import { duration } from "@/lib/duration";
import {
  type ControlOutbound,
  type ControlOutboundMode,
  type ControlProviderRefreshTask,
  type ControlReadiness,
  type Overview,
  type ProviderRefreshStatus,
} from "@/lib/spike-api";
import { ConnectionTable } from "./connections/dashboard-connections";
import { ProfileBar } from "./config/dashboard-config";
import {
  type ExternalProvider,
  type RuntimeModeChoice,
  dateTime,
  formatByteCount,
  formatRate,
  outboundModeLabel,
  outboundPolicyNames,
  shortProfile,
} from "./dashboard-model";
import { summarizeProviderRefreshError } from "./config/provider-refresh";
import { providerIsRefreshing } from "./config/provider-feedback";
import { useProviderResources } from "./config/use-provider-resources";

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
          <h2 data-i18n-ignore>{shortProfile(status.profile)}</h2>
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
      <ReadinessPanel
        report={overview.readiness}
        error={overview.readiness_error}
        onRefresh={onRuntimeChanged}
      />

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
                    <td className="session-pool-name" data-i18n-ignore>
                      {pool.name}
                    </td>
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
              <dd title={status.profile} data-i18n-ignore>
                {shortProfile(status.profile)}
              </dd>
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
          connection={connection}
          onClose={() => onProvidersOpenChange(false)}
          onRefresh={onRefreshProviders}
        />
      )}
    </div>
  );
}

export function ReadinessPanel({
  report,
  error,
  onRefresh,
}: {
  report?: ControlReadiness | null;
  error?: "unsupported" | "query";
  onRefresh: () => Promise<void>;
}) {
  const [checking, setChecking] = useState(false);
  const label = useControlLabel();
  const [refreshError, setRefreshError] = useState(false);
  const statusLabel = (status: string) =>
    status === "ready" ? "Ready" : status === "degraded" ? "Degraded" : "Not ready";
  return (
    <section className="panel readiness-panel" aria-label="Runtime readiness">
      <div className="panel-head">
        <h3>Runtime readiness</h3>
        <button
          className="button"
          type="button"
          disabled={checking}
          onClick={() => {
            setChecking(true);
            setRefreshError(false);
            void onRefresh()
              .catch(() => setRefreshError(true))
              .finally(() => setChecking(false));
          }}
        >
          {checking ? "Checking…" : "Check status"}
        </button>
      </div>
      {refreshError && <p role="alert">Unable to read readiness checks. Retry the status query.</p>}
      {!report ? (
        <p role="status">
          {error === "unsupported"
            ? "Readiness checks are unavailable on this runtime."
            : "Unable to read readiness checks. Retry the status query."}
        </p>
      ) : (
        <>
          <p
            className={
              report.status === "ready"
                ? "diagnostic-feedback is-success"
                : report.status === "degraded"
                  ? "diagnostic-feedback is-warning"
                  : "diagnostic-feedback is-error"
            }
          >
            {statusLabel(report.status)}
            {report.revision != null && (
              <>
                {" "}
                · <Message text="revision {revision}" values={{ revision: report.revision }} />
              </>
            )}
          </p>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Check</th>
                  <th>Status</th>
                  <th>Reason</th>
                  <th>Active / Expected</th>
                </tr>
              </thead>
              <tbody>
                {report.checks.map((check) => (
                  <tr key={check.name}>
                    <td data-i18n-ignore>{label(check.name)}</td>
                    <td>{statusLabel(check.status)}</td>
                    <td data-i18n-ignore>{label(check.reason)}</td>
                    <td>
                      {check.active ?? "—"} / {check.expected ?? "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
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
  const label = useControlLabel();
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
              <Message text=" · last {result}" values={{ result: label(refresh.last_result) }} />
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
  connection,
  onClose,
  onRefresh,
}: {
  connection: ConnectionConfig;
  onClose: () => void;
  onRefresh: (id?: string) => Promise<ControlProviderRefreshTask | null>;
}) {
  const {
    providers,
    loading,
    error,
    taskError,
    run: runRefresh,
    check,
    pendingIDs,
    clock,
    feedback,
  } = useProviderResources(connection, onRefresh);
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  const [notReadyOnly, setNotReadyOnly] = useState(false);
  const statusFor = (provider: ExternalProvider) =>
    providerDisplayStatus(
      provider,
      feedback.updated(provider.id, clock),
      pendingIDs.has(provider.id),
    );
  const visible = notReadyOnly
    ? providers.filter((provider) => statusFor(provider) !== "ready")
    : providers;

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
              <ErrorText error={taskError} />{" "}
              <button type="button" className="button secondary small" onClick={check}>
                Check status
              </button>
            </p>
          )}
          {loading ? (
            <p className="muted-copy">Loading providers…</p>
          ) : error ? (
            <p className="form-error">
              <ErrorText error={error} />
            </p>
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
                    const displayStatus = statusFor(provider);
                    const refreshError = provider.last_refresh_error ?? "";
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
                          <span className="provider-path-source" data-i18n-ignore>
                            {provider.source}
                          </span>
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
                            data-tooltip={providerStatusTooltip(provider, displayStatus)}
                          >
                            {providerStatusLabel(displayStatus)}
                          </span>
                        </td>
                        <td className="provider-actions">
                          <button
                            type="button"
                            className="button secondary small"
                            disabled={providerIsRefreshing(provider) || pendingIDs.has(provider.id)}
                            onClick={() => void runRefresh(provider.id)}
                          >
                            Update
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
                !providers.some(
                  (provider) => !providerIsRefreshing(provider) && !pendingIDs.has(provider.id),
                )
              }
              onClick={() => void runRefresh()}
            >
              Update All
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
  if (status === "queued") return "Waiting…";
  if (status === "refreshing") return "Updating…";
  if (status === "refresh_succeeded") return "Updated";
  if (status === "update_failed") return "Failed";
  if (status === "skipped") return "Skipped";
  return status;
}

function providerDisplayStatus(provider: ExternalProvider, updated: boolean, pending: boolean) {
  if (pending || provider.refresh_state === "queued") return "queued";
  if (providerIsRefreshing(provider)) return "refreshing";
  if (provider.last_refresh_error) return "update_failed";
  if (updated) return "refresh_succeeded";
  const availability =
    provider.availability ?? (provider.status === "missing" ? "missing" : "available");
  if (availability === "missing") return "missing";
  if (provider.freshness === "stale") return "stale";
  return "ready";
}

function providerStatusTooltip(provider: ExternalProvider, displayStatus: string) {
  const refreshError = provider.last_refresh_error;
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
