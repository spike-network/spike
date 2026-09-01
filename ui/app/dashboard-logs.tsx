import { useMemo, useState } from "react";
import { type LogEntry, dateTime } from "./dashboard-model";

function displayFields(fields: Record<string, unknown>): string {
  return Object.entries(fields)
    .map(([key, value]) => {
      const rendered =
        typeof value === "string" ? value : JSON.stringify(value);
      return `${key}=${rendered}`;
    })
    .join("  ");
}

export function LogsView({
  logs,
  streamState,
  runtimeLogs,
}: {
  logs: LogEntry[];
  streamState: "idle" | "live" | "reconnecting" | "fallback";
  runtimeLogs: boolean;
}) {
  const [keyword, setKeyword] = useState("");
  const normalizedKeyword = keyword.trim().toLocaleLowerCase();
  const filteredLogs = useMemo(() => {
    if (!normalizedKeyword) return logs;
    return logs.filter((entry) =>
      [entry.level, entry.target, entry.message, displayFields(entry.fields)]
        .join(" ")
        .toLocaleLowerCase()
        .includes(normalizedKeyword),
    );
  }, [logs, normalizedKeyword]);
  const streamLabel =
    streamState === "live"
      ? "LIVE"
      : streamState === "reconnecting"
        ? "RECONNECTING"
        : streamState === "fallback"
          ? "POLLING"
          : "IDLE";
  return (
    <div className="view-stack">
      {!runtimeLogs && (
        <section className="capability-note">
          <span>LEGACY CORE</span>
          <div>
            <h2>This spike-core version has no runtime log API</h2>
            <p>
              Upgrade spike-core to enable structured history and the resumable
              live stream.
            </p>
          </div>
        </section>
      )}
      <section className="log-console" aria-live="polite">
        <header>
          <div>
            <span className="terminal-dot red" />
            <span className="terminal-dot amber" />
            <span className="terminal-dot green" />
          </div>
          <p>spike-core / structured runtime logs</p>
          <span className={`stream-label ${streamState}`}>
            {streamLabel} · {filteredLogs.length}/{logs.length}
          </span>
        </header>
        <div className="log-filter">
          <label htmlFor="runtime-log-filter">Keyword</label>
          <input
            id="runtime-log-filter"
            type="search"
            value={keyword}
            placeholder="Filter level, target, message, or fields"
            autoComplete="off"
            onChange={(event) => setKeyword(event.target.value)}
          />
          <button
            className="button secondary small"
            type="button"
            disabled={!keyword}
            onClick={() => setKeyword("")}
          >
            Clear
          </button>
        </div>
        <div className="log-lines">
          {filteredLogs.map((entry) => (
            <div className="log-line" key={entry.sequence}>
              <time>{dateTime(entry.occurred_at_unix_ms, true)}</time>
              <span className={`log-level ${entry.level}`}>
                {entry.level.toUpperCase()}
              </span>
              <code title={entry.target}>{entry.target}</code>
              <p>
                {entry.message}
                {Object.keys(entry.fields).length > 0 && (
                  <small className="log-fields">
                    {displayFields(entry.fields)}
                  </small>
                )}
              </p>
            </div>
          ))}
          {!logs.length && (
            <div className="empty-log">
              No log entries in the retained runtime window.
            </div>
          )}
          {logs.length > 0 && !filteredLogs.length && (
            <div className="empty-log">No log entries match this keyword.</div>
          )}
        </div>
      </section>
    </div>
  );
}
