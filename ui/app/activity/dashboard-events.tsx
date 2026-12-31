import { useMemo, useState } from "react";
import { type OperationalEvent, dateTime } from "../dashboard-model";
import { eventDestination, type EventDestination } from "./event-navigation";
import { chronological, JournalActions, useJournalView } from "./journal-view";
import { useControlLabel, useTranslate } from "../i18n";

export function EventsView({
  events,
  onNavigate,
  onClear,
  journalKey,
  namespace,
}: {
  events: OperationalEvent[];
  onNavigate: (destination: EventDestination) => void;
  onClear?: (through: number) => void;
  journalKey?: string;
  namespace?: string;
}) {
  const [keyword, setKeyword] = useState("");
  const [severity, setSeverity] = useState("all");
  const [order, setOrder] = useState<"ascending" | "descending">("descending");
  const journal = useJournalView(events, journalKey, namespace);
  const label = useControlLabel();
  const t = useTranslate();
  const normalized = keyword.trim().toLocaleLowerCase();
  const filtered = useMemo(
    () =>
      chronological(
        journal.records.filter((event) => {
          if (severity !== "all" && event.severity !== severity) return false;
          return (
            !normalized ||
            [
              event.category,
              event.kind,
              event.summary,
              label(event.category),
              t(event.summary || event.kind),
            ]
              .join(" ")
              .toLocaleLowerCase()
              .includes(normalized)
          );
        }),
        order === "ascending",
      ),
    [journal.records, normalized, severity, order, label, t],
  );
  return (
    <div className="view-stack">
      <section className="panel event-center">
        <div className="panel-head">
          <div>
            <p className="eyebrow">OPERATIONS</p>
            <h3>Bounded event timeline</h3>
          </div>
          <strong>
            {filtered.length}/{journal.records.length}
          </strong>
        </div>
        <JournalActions
          records={filtered}
          retained={journal.records.length}
          paused={journal.paused}
          onPause={journal.togglePause}
          onClear={() => {
            const through = journal.clear();
            onClear?.(through);
          }}
          name="spike-events"
          order={order}
          onOrder={setOrder}
        />
        <div className="event-filters">
          <input
            type="search"
            value={keyword}
            placeholder="Filter category, kind, or summary"
            aria-label="Filter events"
            onChange={(event) => setKeyword(event.target.value)}
          />
          <select
            aria-label="Event severity"
            value={severity}
            onChange={(event) => setSeverity(event.target.value)}
          >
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
                <span data-i18n-ignore>{label(event.category)}</span>
                <div>
                  <strong data-i18n-ignore>{t(event.summary || event.kind)}</strong>
                  <small data-i18n-ignore>{event.kind}</small>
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
