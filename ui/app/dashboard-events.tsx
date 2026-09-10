import { useMemo, useState } from "react";
import { type OperationalEvent, dateTime } from "./dashboard-model";
import { eventDestination, type EventDestination } from "./event-navigation";

export function EventsView({
  events,
  onNavigate,
}: {
  events: OperationalEvent[];
  onNavigate: (destination: EventDestination) => void;
}) {
  const [keyword, setKeyword] = useState("");
  const [severity, setSeverity] = useState("all");
  const normalized = keyword.trim().toLocaleLowerCase();
  const filtered = useMemo(
    () =>
      events.filter((event) => {
        if (severity !== "all" && event.severity !== severity) return false;
        return (
          !normalized ||
          [event.category, event.kind, event.summary]
            .join(" ")
            .toLocaleLowerCase()
            .includes(normalized)
        );
      }),
    [events, normalized, severity],
  );
  return (
    <div className="view-stack">
      <section className="panel event-center">
        <div className="panel-head">
          <div>
            <span>OPERATIONS</span>
            <h3>Bounded event timeline</h3>
          </div>
          <strong>
            {filtered.length}/{events.length}
          </strong>
        </div>
        <div className="event-filters">
          <input
            type="search"
            value={keyword}
            placeholder="Filter category, kind, or summary"
            onChange={(event) => setKeyword(event.target.value)}
          />
          <select value={severity} onChange={(event) => setSeverity(event.target.value)}>
            <option value="all">All severities</option>
            <option value="info">Info</option>
            <option value="warning">Warning</option>
            <option value="error">Error</option>
          </select>
        </div>
        <div className="event-list">
          {filtered.map((event) => {
            const destination = eventDestination(event.action?.target);
            return (
              <article className={`event-row ${event.severity}`} key={event.sequence}>
                <time>{dateTime(event.occurred_at_unix_ms, true)}</time>
                <span>{event.category}</span>
                <div>
                  <strong data-i18n-ignore>{event.summary || event.kind}</strong>
                  <small>{event.kind}</small>
                </div>
                {event.action && (
                  <button
                    className="button secondary small"
                    disabled={!destination}
                    title={destination ? undefined : "This action is not supported by this UI."}
                    onClick={() => destination && onNavigate(destination)}
                  >
                    {event.action.label}
                  </button>
                )}
              </article>
            );
          })}
          {!filtered.length && (
            <div className="empty-log">No operational events match this filter.</div>
          )}
        </div>
      </section>
    </div>
  );
}
