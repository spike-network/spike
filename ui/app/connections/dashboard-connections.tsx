import { useEffect, useMemo, useRef, useState } from "react";
import { ErrorText, Message, useControlLabel } from "../i18n";
import { type Connection, type Overview } from "@/lib/spike-api";
import { duration } from "@/lib/duration";
import {
  averageRate,
  ConnectionRateTracker,
  formatSpeed,
  formatTraffic,
  type ConnectionRate,
} from "@/lib/rate";
import { formatMemberType } from "../dashboard-model";
import { ConnectionDetails } from "./dashboard-connection-details";

type Expansion = { details?: boolean; route?: boolean };

export function ConnectionsView({
  connections,
  busy,
  onKill,
}: {
  connections: Overview["connections"];
  busy: string;
  onKill: (id: number) => Promise<void>;
}) {
  const [query, setQuery] = useState("");
  const [state, setState] = useState("all");
  const [expansion, setExpansion] = useState<Record<number, Expansion>>({});
  const rates = useConnectionRates(connections.live);
  useEffect(() => {
    const ids = new Set([...connections.live, ...connections.recent].map((item) => item.id));
    setExpansion((previous) => {
      const kept = Object.entries(previous).filter(([id]) => ids.has(Number(id)));
      return kept.length === Object.keys(previous).length ? previous : Object.fromEntries(kept);
    });
  }, [connections]);
  const changeExpansion = (id: number, kind: keyof Expansion, open: boolean) => {
    setExpansion((previous) => ({ ...previous, [id]: { ...previous[id], [kind]: open } }));
  };
  const visible = useMemo(() => {
    const keyword = query.trim().toLocaleLowerCase();
    const matches = (item: Connection) =>
      !keyword ||
      [item.id, item.peer, item.host, item.port, item.policy, item.kind]
        .join(" ")
        .toLocaleLowerCase()
        .includes(keyword);
    return {
      live: state === "recent" || state === "failed" ? [] : connections.live.filter(matches),
      recent:
        state === "live"
          ? []
          : connections.recent.filter((item) => matches(item) && (state !== "failed" || !item.ok)),
    };
  }, [connections, query, state]);
  return (
    <div className="view-stack">
      <section className="connection-summary">
        <div>
          <p>LIVE NOW</p>
          <strong>{connections.live.length}</strong>
          <span>Active TCP/UDP sessions</span>
        </div>
        <div>
          <p>RECENT</p>
          <strong>{connections.recent.length}</strong>
          <span>Bounded runtime history</span>
        </div>
        <div>
          <p>SEQUENCE</p>
          <strong>{connections.sequence}</strong>
          <span>Atomic snapshot counter</span>
        </div>
      </section>
      <section className="panel" aria-label="Connection filters">
        <div className="event-filters connection-filters">
          <label>
            <span>Filter connections</span>
            <input
              type="search"
              placeholder="Filter host, client, policy or kind"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
            />
          </label>
          <label>
            <span>Connection state</span>
            <select value={state} onChange={(event) => setState(event.target.value)}>
              <option value="all">All connections</option>
              <option value="live">Live sessions</option>
              <option value="recent">Recent history</option>
              <option value="failed">Failed connections</option>
            </select>
          </label>
          <Message
            text="{shown} of {total} connections"
            values={{
              shown: visible.live.length + visible.recent.length,
              total: connections.live.length + connections.recent.length,
            }}
          />
        </div>
      </section>
      <ConnectionTable
        connections={visible.live}
        liveIds={new Set(connections.live.map((item) => item.id))}
        rates={rates}
        busy={busy}
        onKill={onKill}
        title="Live sessions"
        expansion={expansion}
        onExpansionChange={changeExpansion}
      />
      <ConnectionTable
        connections={visible.recent}
        liveIds={new Set()}
        title="Recent history"
        expansion={expansion}
        onExpansionChange={changeExpansion}
      />
    </div>
  );
}

/** Current speeds of live connections, measured between successive snapshots. */
export function useConnectionRates(live: Connection[]): Map<number, ConnectionRate> {
  const tracker = useRef<ConnectionRateTracker | null>(null);
  const [rates, setRates] = useState<Map<number, ConnectionRate>>(() => new Map());
  useEffect(() => {
    tracker.current ??= new ConnectionRateTracker();
    setRates(tracker.current.update(live, Date.now()));
  }, [live]);
  return rates;
}

export function ConnectionTable({
  connections,
  liveIds,
  rates,
  busy = "",
  onKill,
  title = "Latest connections",
  compact = false,
  expansion,
  onExpansionChange,
}: {
  connections: Connection[];
  liveIds: Set<number>;
  rates?: Map<number, ConnectionRate>;
  busy?: string;
  onKill?: (id: number) => Promise<void>;
  title?: string;
  compact?: boolean;
  expansion?: Record<number, Expansion>;
  onExpansionChange?: (id: number, kind: keyof Expansion, open: boolean) => void;
}) {
  const label = useControlLabel();
  return (
    <section className="panel table-panel">
      <div className="panel-head">
        <div>
          <p className="eyebrow">CONNECTION FLOW</p>
          <h3>{title}</h3>
        </div>
        <Message text="{count} records" values={{ count: connections.length }} />
      </div>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Destination</th>
              <th>Policy</th>
              <th>Kind</th>
              <th>Traffic</th>
              <th>Speed</th>
              <th>Duration</th>
              <th>Status</th>
              {onKill && (
                <th>
                  <span className="sr-only">Actions</span>
                </th>
              )}
            </tr>
          </thead>
          <tbody>
            {connections.map((item) => {
              const live = liveIds.has(item.id);
              const failure = !live && !item.ok ? item.error : undefined;
              // Live connections show their current speed, finished ones their average.
              const rate = live
                ? rates?.get(item.id)
                : averageRate(item.upload_bytes, item.download_bytes, item.duration_ms);
              return (
                <tr key={item.id}>
                  <td className="mono">#{item.id}</td>
                  <td>
                    <strong data-i18n-ignore>
                      {item.host}:{item.port}
                    </strong>
                    <small>{item.peer}</small>
                    {!compact && (
                      <ConnectionDetails
                        connection={item}
                        live={live}
                        expanded={expansion ? (expansion[item.id]?.details ?? false) : undefined}
                        onExpandedChange={
                          onExpansionChange
                            ? (open) => onExpansionChange(item.id, "details", open)
                            : undefined
                        }
                      />
                    )}
                  </td>
                  <td>
                    <span className="policy-pill" data-i18n-ignore>
                      {item.policy}
                    </span>
                    {item.decision_trace && (
                      <details open={expansion ? (expansion[item.id]?.route ?? false) : undefined}>
                        <summary
                          className="mono subtle"
                          data-i18n-ignore
                          onClick={
                            onExpansionChange
                              ? (event) => {
                                  event.preventDefault();
                                  onExpansionChange(item.id, "route", !expansion?.[item.id]?.route);
                                }
                              : undefined
                          }
                        >
                          {item.decision_trace.route.policy_chain.join(" → ")}
                        </summary>
                        <small className="mono">
                          <Message text="rule {rule}" values={{ rule: item.decision_trace.rule }} />
                          {` · DNS ${label(item.decision_trace.dns.mode)}`}
                          {item.decision_trace.dns.addresses.length
                            ? ` (${item.decision_trace.dns.addresses.join(", ")})`
                            : ""}
                          {item.decision_trace.route.underlying_chain.length
                            ? ` · underlying ${item.decision_trace.route.underlying_chain.join(" → ")}`
                            : ""}
                        </small>
                      </details>
                    )}
                  </td>
                  <td className="mono subtle">{formatMemberType(item.kind)}</td>
                  <td className="mono numeric" data-i18n-ignore>
                    {formatTraffic(item.upload_bytes, item.download_bytes)}
                  </td>
                  <td className="mono numeric" data-i18n-ignore>
                    {formatSpeed(rate, live)}
                  </td>
                  <td>{live ? "live" : duration(item.duration_ms)}</td>
                  <td>
                    <span className={`result ${live ? "live" : item.ok ? "ok" : "failed"}`}>
                      <i />
                      {live ? "live" : item.ok ? "complete" : "failed"}
                    </span>
                    {failure && (
                      <small>
                        <ErrorText error={failure} code={item.error_code} />
                      </small>
                    )}
                  </td>
                  {onKill && (
                    <td>
                      {live && (
                        <button
                          className="kill-button"
                          onClick={() => void onKill(item.id)}
                          disabled={busy === `kill:${item.id}` || item.kill_requested}
                        >
                          {item.kill_requested ? "Stopping" : "Terminate"}
                        </button>
                      )}
                    </td>
                  )}
                </tr>
              );
            })}
            {!connections.length && (
              <tr>
                <td colSpan={onKill ? 9 : 8} className="empty-cell">
                  {compact
                    ? "Traffic will appear here as it flows through spike."
                    : "No connections in this snapshot."}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
