import { useEffect, useMemo, useState } from "react";

interface JournalRecord {
  event_namespace?: string;
  sequence: number;
  occurred_at_unix_ms: number;
}

interface Snapshot<T> {
  key: string;
  namespace: string;
  paused: boolean;
  frozen: T[];
  floor?: number;
}

export function useJournalView<T extends JournalRecord>(records: T[], key = "", namespace = "") {
  namespace ||= records.find((record) => record.event_namespace)?.event_namespace ?? "";
  const initial = (): Snapshot<T> => ({ key, namespace, paused: false, frozen: [] });
  const [state, setState] = useState<Snapshot<T>>(initial);
  const changed =
    state.key !== key ||
    Boolean(
      namespace &&
      state.namespace !== namespace &&
      (state.namespace || state.frozen.length || state.floor !== undefined),
    );
  const current = changed ? initial() : state;
  useEffect(() => {
    if (changed) setState({ key, namespace, paused: false, frozen: [] });
    else if (!state.namespace && namespace) setState((previous) => ({ ...previous, namespace }));
  }, [changed, key, namespace, state.namespace]);
  const retained = current.paused ? current.frozen : records;
  const source = useMemo(
    () =>
      retained.filter(
        (record) =>
          (!namespace || !record.event_namespace || record.event_namespace === namespace) &&
          (current.floor === undefined || record.sequence > current.floor),
      ),
    [retained, namespace, current.floor],
  );
  return {
    records: source,
    paused: current.paused,
    togglePause: () =>
      setState({ ...current, key, namespace, paused: !current.paused, frozen: source }),
    clear: () => {
      const floor = source.reduce(
        (value, record) => Math.max(value, record.sequence),
        current.floor ?? 0,
      );
      setState({ ...current, key, namespace, floor, frozen: [] });
      return floor;
    },
  };
}

export function chronological<T extends JournalRecord>(records: T[], ascending = true): T[] {
  return records
    .slice()
    .sort(
      (left, right) =>
        (ascending ? 1 : -1) *
        (left.occurred_at_unix_ms - right.occurred_at_unix_ms || left.sequence - right.sequence),
    );
}

export function journalExport(records: JournalRecord[], json: boolean): string {
  const lines = chronological(records).map((record) => {
    if (json) return JSON.stringify(record);
    const value = record as JournalRecord & {
      level?: string;
      target?: string;
      message?: string;
      fields?: unknown;
      severity?: string;
      kind?: string;
      summary?: string;
      data?: unknown;
    };
    const metadata = value.fields ?? value.data;
    const date = new Date(value.occurred_at_unix_ms);
    const timestamp = Number.isNaN(date.valueOf()) ? "—" : date.toISOString();
    return `${timestamp} ${(value.level ?? value.severity ?? "").toUpperCase()} ${value.target ?? value.kind ?? ""} ${value.message ?? value.summary ?? ""}${metadata == null ? "" : " " + JSON.stringify(metadata)}`.replaceAll(
      "\n",
      "\n    ",
    );
  });
  return lines.length ? lines.join("\n") + "\n" : "";
}

function download(records: JournalRecord[], json: boolean, name: string) {
  const blob = new Blob([journalExport(records, json)], {
    type: json ? "application/x-ndjson" : "text/plain;charset=utf-8",
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  try {
    link.href = url;
    link.download = `${name}.${json ? "jsonl" : "txt"}`;
    document.body.append(link);
    link.click();
  } finally {
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 0);
  }
}

export function JournalActions({
  records,
  retained,
  paused,
  onPause,
  onClear,
  name,
  order,
  onOrder,
}: {
  records: JournalRecord[];
  retained: number;
  paused: boolean;
  onPause: () => void;
  onClear: () => void;
  name: string;
  order?: "ascending" | "descending";
  onOrder?: (order: "ascending" | "descending") => void;
}) {
  const [error, setError] = useState(false);
  const save = (json: boolean) => {
    setError(false);
    try {
      download(records, json, name);
    } catch {
      setError(true);
    }
  };
  return (
    <div className="journal-controls">
      <div className="journal-actions">
        <button type="button" className="button secondary small" onClick={onPause}>
          {paused ? "Resume" : "Pause"}
        </button>
        <button
          type="button"
          className="button secondary small"
          disabled={!retained}
          onClick={onClear}
        >
          Clear view
        </button>
        <button
          type="button"
          className="button secondary small"
          disabled={!records.length}
          onClick={() => save(true)}
        >
          Export JSONL
        </button>
        <button
          type="button"
          className="button secondary small"
          disabled={!records.length}
          onClick={() => save(false)}
        >
          Export Text
        </button>
        {onOrder && (
          <label>
            <span>Order</span>
            <select
              aria-label="Event time order"
              value={order}
              onChange={(event) => onOrder(event.target.value as "ascending" | "descending")}
            >
              <option value="descending">Newest first</option>
              <option value="ascending">Oldest first</option>
            </select>
          </label>
        )}
      </div>
      {error && <p role="alert">Unable to export the selected records.</p>}
    </div>
  );
}
