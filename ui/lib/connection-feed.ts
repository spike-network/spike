import type { Connection, ConnectionsResponse } from "./spike-api";

/** `GET /spike/connections/changes` (features.refresh_model). */
export interface ConnectionsChanges {
  cursor: string;
  revision: number;
  reset: boolean;
  live: Connection[];
  removed_live_ids: number[];
  live_stats: Array<{
    id: number;
    upload_bytes: number;
    download_bytes: number;
    duration_ms: number;
    modified?: boolean;
  }>;
  recent: Connection[];
  recent_ids: number[];
}

/** The fields of `GET /spike/refresh/summary` the UI compares. */
export interface RefreshSummary {
  runtime_revision: number;
  event_sequence: number;
  connections: { revision: number };
}

export type FeedFetch = <T>(path: string, signal?: AbortSignal) => Promise<T>;

/** A copy of the connection lists that change responses are applied to. */
export class ConnectionMirror {
  cursor = "";
  revision = 0;
  private live = new Map<number, Connection>();
  private recentById = new Map<number, Connection>();
  private recentIds: number[] = [];

  apply(changes: ConnectionsChanges): ConnectionsResponse {
    if (changes.reset) {
      this.live = new Map();
      this.recentById = new Map();
    }
    for (const id of changes.removed_live_ids) this.live.delete(id);
    for (const record of changes.live) this.live.set(record.id, record);
    for (const stat of changes.live_stats) {
      const held = this.live.get(stat.id);
      if (!held) continue;
      this.live.set(stat.id, {
        ...held,
        upload_bytes: stat.upload_bytes,
        download_bytes: stat.download_bytes,
        duration_ms: stat.duration_ms,
        ...(stat.modified === undefined ? {} : { modified: stat.modified }),
      });
    }
    for (const record of changes.recent) this.recentById.set(record.id, record);
    this.recentIds = changes.recent_ids;
    const keep = new Set(this.recentIds);
    for (const id of this.recentById.keys()) if (!keep.has(id)) this.recentById.delete(id);
    this.cursor = changes.cursor;
    this.revision = changes.revision;
    return {
      sequence: this.revision,
      live: [...this.live.values()].sort((a, b) => a.id - b.id),
      recent: this.recentIds.flatMap((id) => this.recentById.get(id) ?? []),
    };
  }

  reset() {
    this.cursor = "";
    this.revision = 0;
    this.live = new Map();
    this.recentById = new Map();
    this.recentIds = [];
  }
}

/**
 * Reads the connection list for one connection to a Core. With
 * `features.refresh_model` it asks for changes after the held cursor; without
 * it, or when the probe fails, it reads the whole list as before. Reads run one
 * at a time so a response is never applied over a newer one.
 */
export class ConnectionFeed {
  private readonly mirror = new ConnectionMirror();
  private support: Promise<boolean> | null = null;
  private tail: Promise<unknown> = Promise.resolve();

  private readonly fetchJson: FeedFetch;

  constructor(fetchJson: FeedFetch) {
    this.fetchJson = fetchJson;
  }

  /** Whether Core advertises the refresh model. Only a definite answer is kept. */
  supported(signal?: AbortSignal): Promise<boolean> {
    const probe = (this.support ??= this.fetchJson<{ features?: Record<string, number> }>(
      "/spike/api",
    )
      .then(
        (info) =>
          Number.isInteger(info.features?.refresh_model) && info.features!.refresh_model! >= 1,
      )
      .catch(() => {
        this.support = null;
        return false;
      }));
    if (!signal) return probe;
    if (signal.aborted) {
      return Promise.reject(signal.reason ?? new DOMException("Aborted", "AbortError"));
    }
    return new Promise<boolean>((resolve, reject) => {
      const onAbort = () => reject(signal.reason ?? new DOMException("Aborted", "AbortError"));
      signal.addEventListener("abort", onAbort, { once: true });
      probe.then(
        (value) => {
          signal.removeEventListener("abort", onAbort);
          resolve(value);
        },
        (error) => {
          signal.removeEventListener("abort", onAbort);
          reject(error);
        },
      );
    });
  }

  /** Newest connection revision applied, 0 before the first incremental read. */
  get revision(): number {
    return this.mirror.revision;
  }

  read(signal?: AbortSignal): Promise<ConnectionsResponse> {
    const run = this.tail.then(async () => {
      if (!(await this.supported(signal))) {
        return this.fetchJson<ConnectionsResponse>("/spike/connections", signal);
      }
      const since = this.mirror.cursor;
      const path = since
        ? `/spike/connections/changes?since=${encodeURIComponent(since)}`
        : "/spike/connections/changes";
      const changes = await this.fetchJson<ConnectionsChanges>(path, signal);
      return this.mirror.apply(changes);
    });
    this.tail = run.catch(() => undefined);
    return run;
  }

  /** Cheap revision check; null when the model is unsupported or the read fails. */
  async summary(signal?: AbortSignal): Promise<RefreshSummary | null> {
    if (!(await this.supported(signal))) return null;
    try {
      return await this.fetchJson<RefreshSummary>("/spike/refresh/summary", signal);
    } catch {
      return null;
    }
  }
}

export function sameRevisions(a: RefreshSummary, b: RefreshSummary): boolean {
  return (
    a.runtime_revision === b.runtime_revision &&
    a.event_sequence === b.event_sequence &&
    a.connections.revision === b.connections.revision
  );
}
