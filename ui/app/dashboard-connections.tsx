import { Message } from "./i18n";
import { type Connection, type Overview } from "@/lib/spike-api";
import { duration, formatMemberType } from "./dashboard-model";
import { connectionFailureReason } from "./connection-presentation";

export function ConnectionsView({
  connections,
  busy,
  onKill,
}: {
  connections: Overview["connections"];
  busy: string;
  onKill: (id: number) => Promise<void>;
}) {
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
      <ConnectionTable
        connections={connections.live}
        liveIds={new Set(connections.live.map((item) => item.id))}
        busy={busy}
        onKill={onKill}
        title="Live sessions"
      />
      <ConnectionTable
        connections={connections.recent}
        liveIds={new Set()}
        title="Recent history"
      />
    </div>
  );
}

export function ConnectionTable({
  connections,
  liveIds,
  busy = "",
  onKill,
  title = "Latest connections",
  compact = false,
}: {
  connections: Connection[];
  liveIds: Set<number>;
  busy?: string;
  onKill?: (id: number) => Promise<void>;
  title?: string;
  compact?: boolean;
}) {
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
              const failure = !live && !item.ok ? connectionFailureReason(item.error) : "";
              return (
                <tr key={`${live ? "live" : "recent"}-${item.id}`}>
                  <td className="mono">#{item.id}</td>
                  <td>
                    <strong>
                      {item.host}:{item.port}
                    </strong>
                    <small>{item.peer}</small>
                  </td>
                  <td>
                    <span className="policy-pill" data-i18n-ignore>
                      {item.policy}
                    </span>
                    {item.decision_trace && (
                      <details>
                        <summary className="mono subtle">
                          {item.decision_trace.route.policy_chain.join(" → ")}
                        </summary>
                        <small className="mono">
                          <Message text="rule {rule}" values={{ rule: item.decision_trace.rule }} />
                          {` · DNS ${item.decision_trace.dns.mode}`}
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
                  <td>{live ? "live" : duration(item.duration_ms)}</td>
                  <td>
                    <span className={`result ${live ? "live" : item.ok ? "ok" : "failed"}`}>
                      <i />
                      {live ? "live" : item.ok ? "complete" : "failed"}
                    </span>
                    {failure && <small data-i18n-ignore>{failure}</small>}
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
                <td colSpan={onKill ? 7 : 6} className="empty-cell">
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
