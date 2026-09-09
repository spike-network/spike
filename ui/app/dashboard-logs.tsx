import { useMemo, useState } from "react";
import { type LogEntry, dateTime } from "./dashboard-model";

function displayFields(fields: Record<string, unknown>): string {
  return Object.entries(fields)
    .map(([key, value]) => {
      const rendered = typeof value === "string" ? value : JSON.stringify(value);
      return `${key}=${rendered}`;
    })
    .join("  ");
}

export function LogsView({
  logs,
  streamState,
  runtimeLogs,
  onClear,
}: {
  logs: LogEntry[];
  streamState: "idle" | "live" | "reconnecting" | "fallback";
  runtimeLogs: boolean;
  onClear: () => void;
}) {
  const [keyword, setKeyword] = useState("");
  const [filterMode, setFilterMode] = useState<"include" | "exclude">("include");
  const [order, setOrder] = useState<"descending" | "ascending">("descending");
  const normalizedKeyword = keyword.trim().toLocaleLowerCase();
  const visibleLogs = useMemo(() => {
    const filtered = normalizedKeyword
      ? logs.filter((entry) => {
          const matches = [
            dateTime(entry.occurred_at_unix_ms, true),
            entry.level,
            entry.target,
            entry.message,
            displayFields(entry.fields),
          ]
            .join(" ")
            .toLocaleLowerCase()
            .includes(normalizedKeyword);
          return filterMode === "include" ? matches : !matches;
        })
      : logs;
    return filtered.slice().sort((left, right) => {
      const byTime = left.occurred_at_unix_ms - right.occurred_at_unix_ms;
      const bySequence = left.sequence - right.sequence;
      return order === "ascending" ? byTime || bySequence : -(byTime || bySequence);
    });
  }, [filterMode, logs, normalizedKeyword, order]);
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
            <p>Upgrade spike-core to enable structured history and the resumable live stream.</p>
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
            {streamLabel} · {visibleLogs.length}/{logs.length}
          </span>
        </header>
        <div className="log-filter">
          <div className="log-keyword-field">
            <label htmlFor="runtime-log-filter">Keyword</label>
            <input
              id="runtime-log-filter"
              type="search"
              value={keyword}
              placeholder="Filter time, level, target, message, or fields"
              autoComplete="off"
              onChange={(event) => setKeyword(event.target.value)}
            />
          </div>
          <label className="log-filter-option">
            <span>Match</span>
            <select
              aria-label="Log filter mode"
              value={filterMode}
              onChange={(event) => setFilterMode(event.target.value as "include" | "exclude")}
            >
              <option value="include">Include</option>
              <option value="exclude">Exclude</option>
            </select>
          </label>
          <label className="log-filter-option">
            <span>Order</span>
            <select
              aria-label="Log time order"
              value={order}
              onChange={(event) => setOrder(event.target.value as "descending" | "ascending")}
            >
              <option value="descending">Newest first</option>
              <option value="ascending">Oldest first</option>
            </select>
          </label>
          <div className="log-filter-actions">
            <button
              className="button secondary small"
              type="button"
              disabled={!keyword}
              onClick={() => setKeyword("")}
            >
              Reset filter
            </button>
            <button
              className="button secondary small"
              type="button"
              disabled={!logs.length}
              onClick={onClear}
            >
              Clear view
            </button>
          </div>
        </div>
        <div className="log-lines">
          {visibleLogs.map((entry) => (
            <div className="log-line" key={entry.sequence}>
              <time>{dateTime(entry.occurred_at_unix_ms, true)}</time>
              <span className={`log-level ${entry.level}`}>{entry.level.toUpperCase()}</span>
              <code title={entry.target}>{entry.target}</code>
              <p data-i18n-ignore>
                {entry.message}
                {Object.keys(entry.fields).length > 0 && (
                  <small className="log-fields">{displayFields(entry.fields)}</small>
                )}
              </p>
            </div>
          ))}
          {!logs.length && (
            <div className="empty-log">No log entries in the retained runtime window.</div>
          )}
          {logs.length > 0 && !visibleLogs.length && (
            <div className="empty-log">No log entries match this keyword.</div>
          )}
        </div>
      </section>
    </div>
  );
}
