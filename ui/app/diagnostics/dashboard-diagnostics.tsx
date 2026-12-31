import { ErrorText, useControlLabel, Message, useTranslate } from "../i18n";
import { confirmAction } from "../confirm-dialog";
import { ThroughputView } from "./dashboard-throughput";
import { type FormEvent, useState } from "react";
import { type ConnectionConfig } from "@/lib/connection";
import {
  type ControlDnsCache,
  type ControlDnsDelay,
  type ControlPolicies,
  type ControlPolicyProbe,
  apiFetch,
  dnsQueryRequest,
  routeExplainRequest,
} from "@/lib/spike-api";
import {
  type DnsFlushResult,
  type DnsQueryResult,
  type RouteContext,
  type RouteExplanation,
  formatMemberType,
  groupSelectionBasisLabel,
} from "../dashboard-model";

export function DiagnosticsView({
  connection,
  policies,
  onRuntimeChanged,
}: {
  connection: ConnectionConfig;
  policies: ControlPolicies | null;
  onRuntimeChanged: () => Promise<void>;
}) {
  const t = useTranslate();
  const [routeForm, setRouteForm] = useState({
    host: "",
    port: "443",
    protocol: "TCP",
    sourceIp: "",
    sourcePort: "",
    inPort: "",
    destinationIp: "",
    userAgent: "",
    url: "",
    processName: "",
    processPath: "",
    processCgroup: "",
  });
  const [routeResult, setRouteResult] = useState<RouteExplanation | null>(null);
  const [routeBusy, setRouteBusy] = useState(false);
  const [routeError, setRouteError] = useState<string | Error>("");
  const [dnsName, setDnsName] = useState("");
  const [dnsType, setDnsType] = useState<"A" | "AAAA">("A");
  const [dnsClientMode, setDnsClientMode] = useState(false);
  const [dnsResult, setDnsResult] = useState<DnsQueryResult | null>(null);
  const [dnsBusy, setDnsBusy] = useState<"" | "query" | "flush" | "cache" | "delay">("");
  const [dnsError, setDnsError] = useState<string | Error>("");
  const [dnsNotice, setDnsNotice] = useState("");
  const [dnsCache, setDnsCache] = useState<ControlDnsCache | null>(null);
  const [dnsDelay, setDnsDelay] = useState<ControlDnsDelay | null>(null);
  const [probeUrl, setProbeUrl] = useState("http://127.0.0.1:9/");
  const [probeSelected, setProbeSelected] = useState<string[]>([]);
  const [probeBusy, setProbeBusy] = useState(false);
  const [probeError, setProbeError] = useState<string | Error>("");
  const [probeResults, setProbeResults] = useState<ControlPolicyProbe | null>(null);
  const policyNames = (policies?.policies ?? [])
    .filter((policy) => policy.type.toLowerCase() !== "reject")
    .map((policy) => policy.name);

  const explainRoute = async (event: FormEvent) => {
    event.preventDefault();
    setRouteBusy(true);
    setRouteError("");
    let context: RouteContext;
    try {
      // Client-side validation mirrors the old BFF's 400 behavior and runs
      // before any request leaves the browser.
      context = routeExplainRequest({
        host: routeForm.host,
        port: Number(routeForm.port),
        protocol: routeForm.protocol,
        ...(routeForm.sourceIp ? { source_ip: routeForm.sourceIp } : {}),
        ...(routeForm.sourcePort.trim() ? { source_port: Number(routeForm.sourcePort) } : {}),
        ...(routeForm.inPort ? { in_port: Number(routeForm.inPort) } : {}),
        ...(routeForm.destinationIp ? { destination_ip: routeForm.destinationIp } : {}),
        ...(routeForm.userAgent ? { user_agent: routeForm.userAgent } : {}),
        ...(routeForm.url ? { url: routeForm.url } : {}),
        ...(routeForm.processName ? { process_name: routeForm.processName } : {}),
        ...(routeForm.processPath ? { process_path: routeForm.processPath } : {}),
        ...(routeForm.processCgroup ? { process_cgroup: routeForm.processCgroup } : {}),
      });
    } catch (validationError) {
      setRouteResult(null);
      setRouteError(validationError instanceof Error ? validationError : "Invalid route context");
      setRouteBusy(false);
      return;
    }
    try {
      const result = await apiFetch<RouteExplanation>(connection, "/spike/rules/explain", {
        method: "POST",
        body: context,
      });
      setRouteResult(result);
    } catch (requestError) {
      setRouteResult(null);
      setRouteError(requestError instanceof Error ? requestError : "Unable to explain route");
    } finally {
      setRouteBusy(false);
    }
  };

  const queryDns = async (event: FormEvent) => {
    event.preventDefault();
    setDnsBusy("query");
    setDnsError("");
    setDnsNotice("");
    let request: { name: string; qtype: string; client: boolean };
    try {
      request = dnsQueryRequest({
        name: dnsName,
        qtype: dnsType,
        client: dnsClientMode,
      });
    } catch (validationError) {
      setDnsResult(null);
      setDnsError(validationError instanceof Error ? validationError : "Invalid DNS query");
      setDnsBusy("");
      return;
    }
    try {
      const result = await apiFetch<DnsQueryResult>(connection, "/spike/dns/query", {
        method: "POST",
        body: request,
      });
      setDnsResult(result);
    } catch (requestError) {
      setDnsResult(null);
      setDnsError(requestError instanceof Error ? requestError : "Unable to query DNS");
    } finally {
      setDnsBusy("");
    }
  };

  const flushDns = async () => {
    if (
      !(await confirmAction(
        t("Flush DNS cache"),
        t(
          "Flush every cached DNS answer and fake-IP mapping in the active runtime? Existing traffic stays open, but future lookups must resolve again.",
        ),
        t("Cancel"),
      ))
    ) {
      return;
    }
    setDnsBusy("flush");
    setDnsError("");
    setDnsNotice("");
    try {
      const result = await apiFetch<DnsFlushResult>(connection, "/spike/dns/flush", {
        method: "POST",
      });
      setDnsNotice(
        `Flushed ${result.cache_entries_removed} cached address entries, ${result.fake_ip_entries_removed} fake-IP mappings, and ${result.real_ip_mappings_removed ?? 0} real-IP mappings at revision ${result.revision}.`,
      );
      setDnsResult(null);
      setDnsCache(null);
      void onRuntimeChanged();
    } catch (requestError) {
      setDnsError(requestError instanceof Error ? requestError : "Unable to flush DNS state");
    } finally {
      setDnsBusy("");
    }
  };

  const dumpDnsCache = async () => {
    setDnsBusy("cache");
    setDnsError("");
    setDnsNotice("");
    try {
      const result = await apiFetch<ControlDnsCache>(connection, "/spike/dns/cache");
      setDnsCache(result);
      setDnsNotice(`Loaded ${result.dnsCache?.length ?? 0} cached answers (bounded dump).`);
    } catch (requestError) {
      setDnsCache(null);
      setDnsError(requestError instanceof Error ? requestError : "Unable to dump DNS cache");
    } finally {
      setDnsBusy("");
    }
  };

  const measureDnsDelay = async () => {
    setDnsBusy("delay");
    setDnsError("");
    setDnsNotice("");
    try {
      const result = await apiFetch<ControlDnsDelay>(connection, "/spike/dns/delay", {
        method: "POST",
      });
      setDnsDelay(result);
      if (result.error) {
        setDnsError(result.error);
      } else {
        setDnsNotice(`Resolver delay ${result.delay ?? "—"} ms.`);
      }
    } catch (requestError) {
      setDnsDelay(null);
      setDnsError(requestError instanceof Error ? requestError : "Unable to measure DNS delay");
    } finally {
      setDnsBusy("");
    }
  };

  const probePolicies = async (event: FormEvent) => {
    event.preventDefault();
    if (probeSelected.length === 0) {
      setProbeError("Select at least one known policy");
      return;
    }
    setProbeBusy(true);
    setProbeError("");
    try {
      const result = await apiFetch<ControlPolicyProbe>(connection, "/spike/policies/test", {
        method: "POST",
        body: { policy_names: probeSelected, url: probeUrl },
        timeoutMs: 60_000,
      });
      setProbeResults(result);
      if (result.error) setProbeError(result.error);
    } catch (requestError) {
      setProbeResults(null);
      setProbeError(requestError instanceof Error ? requestError : "Unable to probe policies");
    } finally {
      setProbeBusy(false);
    }
  };

  return (
    <div className="diagnostics-grid">
      <div className="diagnostics-throughput">
        <ThroughputView connection={connection} policies={policies} />
      </div>
      <section className="panel diagnostic-panel route-diagnostic">
        <div className="panel-head diagnostic-head">
          <div>
            <p className="eyebrow">ROUTE EXPLANATION</p>
            <h2>Trace the active policy path</h2>
            <p>Read-only preview from spike-core. No connection or group state is changed.</p>
          </div>
          <span>SCHEMA V1</span>
        </div>
        <form className="diagnostic-form" onSubmit={explainRoute}>
          <div className="diagnostic-primary-fields">
            <label className="wide-field">
              <span>Host</span>
              <input
                value={routeForm.host}
                onChange={(event) =>
                  setRouteForm((current) => ({
                    ...current,
                    host: event.target.value,
                  }))
                }
                placeholder="example.test"
                maxLength={253}
                autoCapitalize="none"
                autoCorrect="off"
                required
              />
            </label>
            <label>
              <span>Port</span>
              <input
                type="number"
                value={routeForm.port}
                onChange={(event) =>
                  setRouteForm((current) => ({
                    ...current,
                    port: event.target.value,
                  }))
                }
                min={1}
                max={65535}
                required
              />
            </label>
            <label>
              <span>Protocol</span>
              <input
                value={routeForm.protocol}
                onChange={(event) =>
                  setRouteForm((current) => ({
                    ...current,
                    protocol: event.target.value,
                  }))
                }
                pattern="[A-Za-z0-9-]+"
                maxLength={16}
                required
              />
            </label>
          </div>
          <details className="diagnostic-context">
            <summary>Request context</summary>
            <p>Add only the request metadata needed by your rules.</p>
            <div className="diagnostic-context-grid">
              <label>
                <span>Source port</span>
                <input
                  type="number"
                  value={routeForm.sourcePort}
                  min={1}
                  max={65535}
                  placeholder="Optional"
                  onChange={(event) =>
                    setRouteForm((current) => ({ ...current, sourcePort: event.target.value }))
                  }
                />
              </label>
              <label>
                <span>Source / client IP</span>
                <input
                  value={routeForm.sourceIp}
                  onChange={(event) =>
                    setRouteForm((current) => ({
                      ...current,
                      sourceIp: event.target.value,
                    }))
                  }
                  placeholder="192.0.2.10"
                  maxLength={64}
                />
              </label>
              <label>
                <span>Inbound port</span>
                <input
                  type="number"
                  value={routeForm.inPort}
                  onChange={(event) =>
                    setRouteForm((current) => ({
                      ...current,
                      inPort: event.target.value,
                    }))
                  }
                  min={1}
                  max={65535}
                  placeholder="Optional"
                />
              </label>
              <label>
                <span>Destination IP</span>
                <input
                  value={routeForm.destinationIp}
                  onChange={(event) =>
                    setRouteForm((current) => ({
                      ...current,
                      destinationIp: event.target.value,
                    }))
                  }
                  placeholder="Resolved address"
                  maxLength={64}
                />
              </label>
              <label>
                <span>User agent</span>
                <input
                  value={routeForm.userAgent}
                  onChange={(event) =>
                    setRouteForm((current) => ({
                      ...current,
                      userAgent: event.target.value,
                    }))
                  }
                  placeholder="Optional matcher context"
                  maxLength={1024}
                />
              </label>
              <label className="full-field">
                <span>URL</span>
                <input
                  value={routeForm.url}
                  onChange={(event) =>
                    setRouteForm((current) => ({
                      ...current,
                      url: event.target.value,
                    }))
                  }
                  placeholder="https://example.test/path"
                  maxLength={4096}
                />
              </label>
              {[
                ["processName", "Process name"],
                ["processPath", "Process path"],
                ["processCgroup", "Process cgroup"],
              ].map(([key, title]) => (
                <label key={key}>
                  <span>{title}</span>
                  <input
                    value={routeForm[key as "processName" | "processPath" | "processCgroup"]}
                    maxLength={4096}
                    placeholder="Optional"
                    onChange={(event) =>
                      setRouteForm((current) => ({ ...current, [key]: event.target.value }))
                    }
                  />
                </label>
              ))}
            </div>
          </details>
          <button className="button primary diagnostic-submit" disabled={routeBusy}>
            {routeBusy ? "Explaining…" : "Explain route"}
          </button>
        </form>
        {routeError && (
          <p className="diagnostic-feedback is-error" role="alert">
            <ErrorText error={routeError} />
          </p>
        )}
        {routeResult && <RouteExplanationResult result={routeResult} />}
      </section>

      <section className="panel diagnostic-panel dns-diagnostic">
        <div className="panel-head diagnostic-head">
          <div>
            <p className="eyebrow">DNS DIAGNOSTICS</p>
            <h2>Inspect active resolution</h2>
            <p>Query the current snapshot and inspect its safe stage report.</p>
          </div>
        </div>
        <form className="diagnostic-form dns-query-form" onSubmit={queryDns}>
          <label className="wide-field">
            <span>Name</span>
            <input
              value={dnsName}
              onChange={(event) => setDnsName(event.target.value)}
              placeholder="www.example.com"
              maxLength={253}
              autoCapitalize="none"
              autoCorrect="off"
              required
            />
          </label>
          <label>
            <span>Record</span>
            <select
              value={dnsType}
              onChange={(event) => setDnsType(event.target.value as "A" | "AAAA")}
            >
              <option value="A">A / IPv4</option>
              <option value="AAAA">AAAA / IPv6</option>
            </select>
          </label>
          <label className="diagnostic-check">
            <input
              type="checkbox"
              checked={dnsClientMode}
              onChange={(event) => setDnsClientMode(event.target.checked)}
            />
            <span>Client / fake-IP path</span>
          </label>
          <button className="button primary" disabled={dnsBusy !== ""}>
            {dnsBusy === "query" ? "Resolving…" : "Query DNS"}
          </button>
        </form>
        {dnsError && (
          <p className="diagnostic-feedback is-error" role="alert">
            <ErrorText error={dnsError} />
          </p>
        )}
        {dnsNotice && (
          <p className="diagnostic-feedback is-success" role="status">
            {dnsNotice}
          </p>
        )}
        {dnsResult && <DnsQueryResultView result={dnsResult} />}
        <div className="dns-flush-zone">
          <div>
            <strong>Cache dump and delay</strong>
            <p>
              Bounded dump of live answers, plus a resolver delay probe. Flush still only clears
              cache and fake-IP mappings.
            </p>
          </div>
          <div className="dns-extra-actions">
            <button
              className="button secondary"
              type="button"
              onClick={() => void dumpDnsCache()}
              disabled={dnsBusy !== ""}
            >
              {dnsBusy === "cache" ? "Dumping…" : "Dump cache"}
            </button>
            <button
              className="button secondary"
              type="button"
              onClick={() => void measureDnsDelay()}
              disabled={dnsBusy !== ""}
            >
              {dnsBusy === "delay"
                ? "Measuring…"
                : dnsDelay?.delay != null
                  ? `Delay ${dnsDelay.delay} ms`
                  : "Measure delay"}
            </button>
            <button
              className="button danger"
              type="button"
              onClick={() => void flushDns()}
              disabled={dnsBusy !== ""}
            >
              {dnsBusy === "flush" ? "Flushing…" : "Flush DNS cache"}
            </button>
          </div>
        </div>
        {dnsCache && (
          <div className="table-scroll dns-cache-table">
            <table>
              <thead>
                <tr>
                  <th>Domain</th>
                  <th>Address</th>
                  <th>Expires</th>
                </tr>
              </thead>
              <tbody>
                {(dnsCache.dnsCache ?? []).map((entry, index) => (
                  <tr key={`${entry.domain}-${entry.address}-${index}`}>
                    <td>{entry.domain}</td>
                    <td>{entry.address}</td>
                    <td>{String(entry.expires ?? "—")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="panel diagnostic-panel policy-probe-panel">
        <div className="panel-head diagnostic-head">
          <div>
            <p className="eyebrow">POLICY PROBE</p>
            <h2>Test known policies by URL</h2>
            <p>
              Probes up to 16 known leaves or groups. Unknown names fail the whole request. This
              does not change group health.
            </p>
          </div>
        </div>
        <form className="diagnostic-form" onSubmit={probePolicies}>
          <label className="wide-field">
            <span>Probe URL</span>
            <input
              value={probeUrl}
              onChange={(event) => setProbeUrl(event.target.value)}
              placeholder="http://127.0.0.1:9/"
              required
            />
          </label>
          <fieldset className="policy-probe-fieldset">
            <legend>Policies</legend>
            <div className="policy-probe-list">
              {policyNames.length === 0 ? (
                <p>No policies reported by this core.</p>
              ) : (
                policyNames.map((name) => (
                  <label key={name} className="diagnostic-check">
                    <input
                      type="checkbox"
                      checked={probeSelected.includes(name)}
                      onChange={(event) => {
                        setProbeSelected((current) =>
                          event.target.checked
                            ? [...current, name]
                            : current.filter((item) => item !== name),
                        );
                      }}
                    />
                    <span data-i18n-ignore>{name}</span>
                  </label>
                ))
              )}
            </div>
          </fieldset>
          <button className="button primary" disabled={probeBusy}>
            {probeBusy ? "Probing…" : "Probe selected"}
          </button>
        </form>
        {probeError && (
          <p className="diagnostic-feedback is-error" role="alert">
            <ErrorText error={probeError} />
          </p>
        )}
        {probeResults?.results && (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Policy</th>
                  <th>Result</th>
                  <th>Latency</th>
                  <th>Error</th>
                </tr>
              </thead>
              <tbody>
                {probeResults.results.map((row) => (
                  <tr key={row.policy}>
                    <td data-i18n-ignore>{row.policy}</td>
                    <td className={row.ok ? "ok" : "failed"}>{row.ok ? "OK" : "failed"}</td>
                    <td>{row.latency_ms != null ? `${row.latency_ms} ms` : "—"}</td>
                    <td>
                      {row.error ? <ErrorText error={row.error} code={row.error_code} /> : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

function RouteExplanationResult({ result }: { result: RouteExplanation }) {
  const label = useControlLabel();
  const terminal = result.resolution.builtin_action?.toUpperCase() ?? result.resolution.final_node;
  const context = Object.entries(result.context).filter(
    ([, value]) => value !== undefined && value !== "",
  );
  return (
    <div className="diagnostic-result route-result" aria-live="polite">
      <div className="diagnostic-result-head">
        <div>
          <span className={`result ${result.ok ? "ok" : "failed"}`}>
            <i /> {result.ok ? "resolved" : "unresolved"}
          </span>
          <strong data-i18n-ignore={terminal ? true : undefined}>{terminal ?? "Unresolved"}</strong>
          <small>
            {result.resolution.outbound_type
              ? formatMemberType(result.resolution.outbound_type)
              : (result.resolution.builtin_action?.toUpperCase() ?? "No outbound type")}
          </small>
        </div>
        <Message text="revision {revision}" values={{ revision: result.revision }} />
      </div>
      {result.resolution.error && (
        <p className="diagnostic-feedback is-error">
          <ErrorText error={result.resolution.error} />
        </p>
      )}
      <dl className="route-summary">
        <div>
          <dt>Matched rule</dt>
          <dd data-i18n-ignore>{result.matched_rule.id}</dd>
          <small data-i18n-ignore>
            {result.matched_rule.kind}
            {result.matched_rule.value ? ` · ${result.matched_rule.value}` : ""}
          </small>
        </div>
        <div>
          <dt>Rule policy</dt>
          <dd data-i18n-ignore>{result.rule_policy}</dd>
          <small>
            {result.matched_rule.resolved_ip
              ? `resolved ${result.matched_rule.resolved_ip}`
              : "active router result"}
          </small>
        </div>
      </dl>
      <RouteChain label="Policy chain" values={result.resolution.policy_chain} />
      <RouteChain
        label="Underlying chain"
        values={result.resolution.underlying_chain}
        empty="No underlying proxy"
      />
      <div className="route-group-steps">
        <div className="diagnostic-section-label">
          <span>Group selections</span>
          <small>
            <Message text="{count} steps" values={{ count: result.resolution.groups.length }} />
          </small>
        </div>
        {result.resolution.groups.length ? (
          result.resolution.groups.map((step, index) => (
            <div className="route-group-step" key={`${step.stage}-${step.name}-${index}`}>
              <span className="stage-badge" data-i18n-ignore>
                {label(step.stage)}
              </span>
              <div>
                <strong data-i18n-ignore>{step.name}</strong>
                <small>{formatMemberType(step.kind)}</small>
              </div>
              <span className="route-arrow">→</span>
              <div>
                <strong data-i18n-ignore>{step.selected}</strong>
                <small>{groupSelectionBasisLabel(step.basis) ?? label(step.basis)}</small>
              </div>
            </div>
          ))
        ) : (
          <p className="diagnostic-empty">The rule resolves without a policy group.</p>
        )}
      </div>
      <details className="normalized-context">
        <summary>Normalized request context</summary>
        <dl>
          {context.map(([key, value]) => (
            <div key={key}>
              <dt data-i18n-ignore>{label(key).replaceAll("_", " ")}</dt>
              <dd data-i18n-ignore>{String(value)}</dd>
            </div>
          ))}
        </dl>
      </details>
    </div>
  );
}

function RouteChain({
  label,
  values,
  empty = "No resolved policies",
}: {
  label: string;
  values: string[];
  empty?: string;
}) {
  return (
    <div className="route-chain-block">
      <div className="diagnostic-section-label">
        <span>{label}</span>
        <small>
          <Message text="{count} hops" values={{ count: values.length }} />
        </small>
      </div>
      {values.length ? (
        <div className="route-chain">
          {values.map((value, index) => (
            <span key={`${value}-${index}`} data-i18n-ignore>
              {value}
              {index < values.length - 1 && <i aria-hidden="true">→</i>}
            </span>
          ))}
        </div>
      ) : (
        <p className="diagnostic-empty">{empty}</p>
      )}
    </div>
  );
}

function DnsQueryResultView({ result }: { result: DnsQueryResult }) {
  const label = useControlLabel();
  return (
    <div className="diagnostic-result dns-result" aria-live="polite">
      <div className="dns-result-head">
        <div>
          <span className={`result ${result.ok ? "ok" : "failed"}`}>
            <i /> {result.ok ? "resolved" : "no answer"}
          </span>
          <strong data-i18n-ignore>
            {result.name} <small>{result.qtype}</small>
          </strong>
        </div>
        <Message text="revision {revision}" values={{ revision: result.revision }} />
      </div>
      <div className="dns-facts">
        <span>{result.cached ? "CACHE HIT" : "LIVE LOOKUP"}</span>
        <span data-i18n-ignore>{label(result.mode)}</span>
        <span data-i18n-ignore>{label(result.source)}</span>
      </div>
      <div className="dns-addresses">
        {result.addresses.length ? (
          result.addresses.map((address) => <code key={address}>{address}</code>)
        ) : (
          <p className="diagnostic-empty">No addresses returned.</p>
        )}
      </div>
      <ol className="dns-steps">
        {result.steps.map((step, index) => (
          <li key={`${step.stage}-${index}`}>
            <i />
            <div>
              <strong data-i18n-ignore>{label(step.stage)}</strong>
              <small data-i18n-ignore>{label(step.status)}</small>
            </div>
            <span>{step.latency_ms} ms</span>
          </li>
        ))}
        {!result.steps.length && <li className="dns-step-empty">No resolution stages reported.</li>}
      </ol>
    </div>
  );
}
