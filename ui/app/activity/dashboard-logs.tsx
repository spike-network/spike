import { useMemo, useState } from "react";
import { type LogEntry, dateTime } from "../dashboard-model";
import { JournalActions, useJournalView } from "./journal-view";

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
  journalKey,
  namespace,
}: {
  logs: LogEntry[];
  streamState: "idle" | "live" | "reconnecting" | "fallback";
  runtimeLogs: boolean;
  onClear: (through?: number) => void;
  journalKey?: string;
  namespace?: string;
}) {
  const [keyword, setKeyword] = useState("");
  const [excludeKeyword, setExcludeKeyword] = useState("");
  const journal = useJournalView(logs, journalKey, namespace);
  const [filterMode, setFilterMode] = useState<"include" | "exclude">("include");
  const [order, setOrder] = useState<"descending" | "ascending">("descending");
  const normalizedKeyword = keyword.trim().toLocaleLowerCase();
  const visibleLogs = useMemo(() => {
    const excluded = excludeKeyword.trim().toLocaleLowerCase();
    const filtered = journal.records.filter((entry) => {
      const text = [
        dateTime(entry.occurred_at_unix_ms, true),
        entry.level,
        entry.target,
        entry.message,
        displayFields(entry.fields),
      ]
        .join(" ")
        .toLocaleLowerCase();
      if (excluded && text.includes(excluded)) return false;
      if (!normalizedKeyword) return true;
      const matches = text.includes(normalizedKeyword);
      return filterMode === "include" ? matches : !matches;
    });
    return filtered.slice().sort((left, right) => {
      const byTime = left.occurred_at_unix_ms - right.occurred_at_unix_ms;
      const bySequence = left.sequence - right.sequence;
      return order === "ascending" ? byTime || bySequence : -(byTime || bySequence);
    });
  }, [filterMode, journal.records, normalizedKeyword, excludeKeyword, order]);
  const streamLabel = journal.paused
    ? "PAUSED"
    : streamState === "live"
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
          <span className={`stream-label ${journal.paused ? "paused" : streamState}`}>
            {streamLabel} · {visibleLogs.length}/{journal.records.length}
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
          <div className="log-keyword-field">
            <label htmlFor="runtime-log-exclude">Exclude keyword</label>
            <input
              id="runtime-log-exclude"
              type="search"
              value={excludeKeyword}
              placeholder="Exclude message, target, or fields"
              onChange={(event) => setExcludeKeyword(event.target.value)}
              autoComplete="off"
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
              disabled={!keyword && !excludeKeyword}
              onClick={() => {
                setKeyword("");
                setExcludeKeyword("");
              }}
            >
              Reset filter
            </button>
          </div>
        </div>
        <JournalActions
          records={visibleLogs}
          retained={journal.records.length}
          paused={journal.paused}
          onPause={journal.togglePause}
          onClear={() => onClear(journal.clear())}
          name="spike-logs"
        />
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
          {!journal.records.length && (
            <div className="empty-log">No log entries in the retained runtime window.</div>
          )}
          {journal.records.length > 0 && !visibleLogs.length && (
            <div className="empty-log">No log entries match this keyword.</div>
          )}
        </div>
      </section>
    </div>
  );
}
