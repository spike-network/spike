import { type FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { confirmAction } from "./confirm-dialog";
import {
  type ConnectionConfig,
  DEFAULT_BASE_URL,
  clearConnection,
  defaultBaseUrl,
  loadConnection,
  normalizeBaseUrl,
  saveConnection,
} from "@/lib/connection";
import {
  type ControlGroupTestTasks,
  type ControlLogs,
  type ControlEvents,
  type ControlMetrics,
  type ControlOutbound,
  type ControlOutboundMode,
  type ControlOutboundRequest,
  type ControlProviderRefreshTask,
  type Group,
  type GroupsResponse,
  LEGACY_GROUP_TEST_TIMEOUT_MS,
  type Overview,
  SpikeClientError,
  type StatusResponse,
  apiFetch,
  consumeSse,
  groupSelectPath,
  isControlEvent,
  isControlGroupTestTask,
  isLogEntry,
  loadOverview as loadOverviewFromApi,
  reconnectDelay,
} from "@/lib/spike-api";
import { ErrorText, LanguageSwitcher, Message, useTranslate } from "./i18n";
import { ThemeSwitcher } from "./theme-switcher";
import { RequestScope } from "@/lib/request-scope";
import { RefreshQueue } from "@/lib/refresh-queue";
import { ConnectionFeed, sameRevisions, type RefreshSummary } from "@/lib/connection-feed";
import { EventsView } from "./activity/dashboard-events";
import { type EventDestination } from "./activity/event-navigation";
import { LogsView } from "./activity/dashboard-logs";
import { ConnectionsView } from "./connections/dashboard-connections";
import { ConfigView } from "./config/dashboard-config";
import { DiagnosticsView } from "./diagnostics/dashboard-diagnostics";
import { PanelsView } from "./dashboard-panels";
import { GroupsView } from "./groups/dashboard-groups";
import { OverviewView } from "./dashboard-overview";
import {
  type ConnectionPhase,
  type GroupTestActionResponse,
  type GroupTestTask,
  type LogEntry,
  type OperationalEvent,
  type ProbeResult,
  type Tab,
  dateTime,
  fanOutProbeResults,
  isTerminalGroupTest,
  mergePersistedProbeResults,
  shouldAcceptGroupTask,
} from "./dashboard-model";

const RUNTIME_RELOAD_MAX_AGE_MS = 60_000;

/**
 * Calls `refresh` whenever `GET /spike/refresh/stream` announces a connection
 * revision other than the one applied, and reconnects after a fixed delay.
 * The first event of each stream is compared for inequality because a new Core
 * process restarts its revisions.
 */
async function followRefreshStream(
  connection: ConnectionConfig,
  feed: ConnectionFeed,
  signal: AbortSignal,
  refresh: () => Promise<void>,
) {
  while (!signal.aborted) {
    let first = true;
    try {
      await consumeSse(connection, "/spike/refresh/stream", signal, (message) => {
        if (message.event !== "refresh") return;
        const revision = (message.data as { connections?: unknown } | null)?.connections;
        if (typeof revision !== "number") return;
        if (first ? revision !== feed.revision : revision > feed.revision) void refresh();
        first = false;
      });
    } catch {
      // Reconnect below; the poll keeps the list current meanwhile.
    }
    if (signal.aborted) return;
    await reconnectDelay(signal);
  }
}

// UI-facing aliases for the upstream types; shapes match the old BFF exactly.
export function Dashboard() {
  const t = useTranslate();
  const [phase, setPhase] = useState<ConnectionPhase>("boot");
  const [baseUrl, setBaseUrl] = useState(DEFAULT_BASE_URL);
  const [secret, setSecret] = useState("");
  const [authError, setAuthError] = useState<string | Error>("");
  const [connection, setConnection] = useState<ConnectionConfig | null>(null);
  const [tab, setTab] = useState<Tab>("overview");
  const [providersOpen, setProvidersOpen] = useState(false);
  const navigate = ({ tab: nextTab, panel }: EventDestination) => {
    setTab(nextTab);
    setProvidersOpen(panel === "providers");
  };
  const [overview, setOverview] = useState<Overview | null>(null);
  const [metrics, setMetrics] = useState<ControlMetrics | null>(null);
  const [runtimeRefresh] = useState(() => new RefreshQueue());
  const [error, setError] = useState<string | Error>("");
  const [refreshing, setRefreshing] = useState(false);
  const [busy, setBusy] = useState("");
  const [probeResults, setProbeResults] = useState<Record<string, ProbeResult[]>>({});
  const [groupTasks, setGroupTasks] = useState<Record<string, GroupTestTask>>({});
  const acceptedGroupTasks = useRef<Record<string, GroupTestTask>>({});
  const groupTaskNamespace = useRef("");
  const groupTaskSync = useRef<{
    current: () => boolean;
    promise: Promise<void>;
    again: boolean;
  } | null>(null);
  const groupTaskRefreshTimer = useRef<number | null>(null);
  const connectionEpoch = useRef(0);
  // Incremental connection reads and revision checks (features.refresh_model).
  const connectionFeed = useMemo(
    () =>
      connection
        ? new ConnectionFeed((path, signal) => apiFetch(connection, path, { signal }))
        : null,
    [connection],
  );
  const lastRuntimeSummary = useRef<{ summary: RefreshSummary; at: number } | null>(null);
  const [requests] = useState(() => new RequestScope<ConnectionConfig>());
  /** Latest group membership passed to the legacy result adapter. */
  const groupsRef = useRef<Group[]>([]);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [events, setEvents] = useState<OperationalEvent[]>([]);
  const [logStreamState, setLogStreamState] = useState<
    "idle" | "live" | "reconnecting" | "fallback"
  >("idle");
  const logSequence = useRef(0);
  const clearedLogSequence = useRef(0);
  const clearedEventSequence = useRef(0);
  const eventSequence = useRef(0);
  const eventNamespace = useRef("");
  const journalNamespace = eventNamespace.current;
  const journalConnection = connectionEpoch.current;
  const refreshTimer = useRef<number | null>(null);
  const groupHealthRefreshNeeded = useRef(false);

  const adoptEventNamespace = useCallback((namespace: string | undefined, reset = false) => {
    if (!namespace || (namespace === eventNamespace.current && !reset)) return false;
    eventNamespace.current = namespace;
    eventSequence.current = 0;
    logSequence.current = 0;
    clearedLogSequence.current = 0;
    clearedEventSequence.current = 0;
    setEvents([]);
    setLogs([]);
    return true;
  }, []);

  /** Handshake `GET /spike/status`; persists the connection only after success. */
  const connectWith = useCallback(
    async (candidate: ConnectionConfig) => {
      const epoch = ++connectionEpoch.current;
      requests.replace(candidate);
      const ticket = requests.capture(candidate)!;
      try {
        await apiFetch<StatusResponse>(candidate, "/spike/status", { signal: ticket.signal });
        if (connectionEpoch.current !== epoch) return;
        saveConnection(candidate);
        setConnection(candidate);
        setPhase("connected");
      } catch (connectError) {
        if (connectionEpoch.current !== epoch) return;
        setAuthError(
          connectError instanceof SpikeClientError && connectError.kind === "unauthorized"
            ? "spike rejected the connection secret (HTTP 401)"
            : connectError instanceof Error
              ? connectError
              : "Unable to connect to spike",
        );
        setPhase("setup");
      }
    },
    [requests],
  );

  const loadLogs = useCallback(
    async (merge = false): Promise<ControlLogs | null> => {
      if (!connection) return null;
      const ticket = requests.capture(connection, "logs");
      if (!ticket) return null;
      const namespace = eventNamespace.current;
      try {
        const payload = await apiFetch<ControlLogs>(connection, "/spike/logs?after=0&limit=500", {
          signal: ticket.signal,
        });
        if (!ticket.current()) return null;
        if (
          namespace !== eventNamespace.current &&
          payload.event_namespace !== eventNamespace.current
        )
          return null;
        adoptEventNamespace(payload.event_namespace);
        logSequence.current = Math.max(
          logSequence.current,
          payload.next_sequence ?? payload.sequence,
        );
        const incoming = payload.entries
          .filter((entry) => entry.sequence > clearedLogSequence.current)
          .reverse();
        setLogs((current) => {
          if (!merge) return incoming;
          const entries = new Map(current.map((entry) => [entry.sequence, entry]));
          for (const entry of incoming) entries.set(entry.sequence, entry);
          return [...entries.values()]
            .sort((left, right) => right.sequence - left.sequence)
            .slice(0, 500);
        });
        return payload;
      } catch (logError) {
        if (!ticket.current() || namespace !== eventNamespace.current) return null;
        if (logError instanceof SpikeClientError && logError.status === 404) {
          // Legacy core without the runtime log API: the Logs view shows the
          // capability note and an empty list instead of an error banner.
          setLogs([]);
          return {
            sequence: logSequence.current,
            next_sequence: logSequence.current,
            entries: [],
          };
        }
        setError(logError instanceof Error ? logError : "Unable to load logs");
        return null;
      }
    },
    [connection, requests, adoptEventNamespace],
  );

  const loadEvents = useCallback(async (): Promise<ControlEvents | null> => {
    if (!connection) return null;
    const ticket = requests.capture(connection, "events");
    if (!ticket) return null;
    const namespace = eventNamespace.current;
    try {
      const payload = await apiFetch<ControlEvents>(connection, "/spike/events?after=0&limit=500", {
        signal: ticket.signal,
      });
      if (!ticket.current()) return null;
      if (
        namespace !== eventNamespace.current &&
        payload.event_namespace !== eventNamespace.current
      )
        return null;
      adoptEventNamespace(payload.event_namespace);
      eventSequence.current = Math.max(
        eventSequence.current,
        payload.next_sequence ?? payload.sequence,
      );
      setEvents(
        payload.events
          .filter((event) => event.kind !== "log" && event.sequence > clearedEventSequence.current)
          .reverse(),
      );
      return payload;
    } catch (eventError) {
      if (!ticket.current() || namespace !== eventNamespace.current) return null;
      setError(eventError instanceof Error ? eventError : "Unable to load events");
      return null;
    }
  }, [connection, requests, adoptEventNamespace]);

  const loadRuntime = useCallback(
    async (quiet = false, slice: "overview" | "groups" = "overview") => {
      if (!connection) return;
      const ticket = requests.capture(connection);
      if (!ticket) return;
      if (!quiet) setRefreshing(true);
      await runtimeRefresh.request(ticket, slice, async (slice) => {
        const namespace = eventNamespace.current;
        try {
          if (slice === "groups") {
            const groups = await apiFetch<GroupsResponse>(connection, "/spike/groups", {
              signal: ticket.signal,
            });
            if (!ticket.current() || namespace !== eventNamespace.current) return;
            setOverview((current) => (current ? { ...current, groups } : current));
            setProbeResults((current) => mergePersistedProbeResults(current, groups.groups));
            groupHealthRefreshNeeded.current = false;
            setError("");
            return;
          }
          const summary = (await connectionFeed?.summary(ticket.signal)) ?? null;
          const payload = await loadOverviewFromApi(
            connection,
            ticket.signal,
            false,
            connectionFeed ? (signal) => connectionFeed.read(signal) : undefined,
          );
          if (!ticket.current()) return;
          if (
            namespace !== eventNamespace.current &&
            payload.observability.event_namespace !== eventNamespace.current
          )
            return;
          if (adoptEventNamespace(payload.observability.event_namespace)) {
            void loadEvents();
            void loadLogs(true);
          }
          if (payload.observability.event_sequence !== null) {
            eventSequence.current = Math.max(
              eventSequence.current,
              payload.observability.event_sequence,
            );
          }
          setOverview(payload);
          lastRuntimeSummary.current = summary && { summary, at: Date.now() };
          setProbeResults((current) => mergePersistedProbeResults(current, payload.groups.groups));
          groupHealthRefreshNeeded.current = false;
          setError("");
        } catch (loadError) {
          if (!ticket.current() || namespace !== eventNamespace.current) return;
          groupHealthRefreshNeeded.current = true;
          setError(loadError instanceof Error ? loadError : "Unable to load runtime");
        }
      });
      if (ticket.current()) setRefreshing(false);
    },
    [
      connection,
      connectionFeed,
      requests,
      runtimeRefresh,
      adoptEventNamespace,
      loadEvents,
      loadLogs,
    ],
  );

  const loadOverview = useCallback((quiet = false) => loadRuntime(quiet), [loadRuntime]);
  const loadGroups = useCallback(() => loadRuntime(true, "groups"), [loadRuntime]);

  const addOperationalEvent = useCallback((event: OperationalEvent) => {
    if (event.kind === "log" || event.sequence <= clearedEventSequence.current) return;
    setEvents((current) =>
      [event, ...current.filter((item) => item.sequence !== event.sequence)].slice(0, 500),
    );
  }, []);

  const refreshSlice = useRef<"overview" | "groups">("groups");
  const scheduleRuntimeRefresh = useCallback(
    (slice: "overview" | "groups" = "overview") => {
      if (refreshTimer.current !== null) {
        if (slice === "overview") refreshSlice.current = slice;
        return;
      }
      refreshSlice.current = slice;
      refreshTimer.current = window.setTimeout(
        () => {
          refreshTimer.current = null;
          void loadRuntime(true, refreshSlice.current);
        },
        document.hidden ? 10000 : 180,
      );
    },
    [loadRuntime],
  );

  const addRuntimeLog = useCallback((entry: LogEntry) => {
    logSequence.current = Math.max(logSequence.current, entry.sequence);
    if (entry.sequence <= clearedLogSequence.current) return;
    setLogs((current) => {
      const withoutDuplicate = current.filter((item) => item.sequence !== entry.sequence);
      return [entry, ...withoutDuplicate].slice(0, 500);
    });
  }, []);

  const clearLogView = useCallback(
    (watermark = logSequence.current, namespace: string, epoch: number) => {
      if (namespace !== eventNamespace.current || epoch !== connectionEpoch.current) return;
      clearedLogSequence.current = Math.max(clearedLogSequence.current, watermark);
      setLogs((current) => current.filter((entry) => entry.sequence > watermark));
    },
    [],
  );

  const clearEventView = useCallback((watermark: number, namespace: string, epoch: number) => {
    if (namespace !== eventNamespace.current || epoch !== connectionEpoch.current) return;
    clearedEventSequence.current = Math.max(clearedEventSequence.current, watermark);
    setEvents((current) => current.filter((entry) => entry.sequence > watermark));
  }, []);

  useEffect(() => {
    groupsRef.current = overview?.groups.groups ?? [];
  }, [overview?.groups.groups]);

  const adoptGroupTaskNamespace = useCallback((namespace: string | undefined) => {
    if (!namespace || groupTaskNamespace.current === namespace) return;
    groupTaskNamespace.current = namespace;
    acceptedGroupTasks.current = {};
    setGroupTasks({});
    setProbeResults({});
  }, []);

  const recordGroupTask = useCallback(
    (task: GroupTestTask) => {
      if (
        task.task_namespace &&
        groupTaskNamespace.current &&
        task.task_namespace !== groupTaskNamespace.current
      ) {
        return false;
      }
      const previous = acceptedGroupTasks.current[task.group];
      if (!shouldAcceptGroupTask(previous, task)) return false;
      if (
        previous?.task_namespace &&
        task.task_namespace &&
        previous.task_namespace !== task.task_namespace
      ) {
        acceptedGroupTasks.current = {};
        setGroupTasks({});
        setProbeResults({});
      }
      acceptedGroupTasks.current[task.group] = task;
      setGroupTasks((current) => ({ ...current, [task.group]: task }));
      if (task.results.length) {
        setProbeResults((current) =>
          fanOutProbeResults(current, task.group, task.results, task.member, groupsRef.current),
        );
        if (!previous || previous.id !== task.id || previous.completed !== task.completed) {
          void loadGroups();
        }
      }
      return true;
    },
    [loadGroups],
  );

  const recordStartedGroupTask = useCallback(
    (task: GroupTestTask) => {
      adoptGroupTaskNamespace(task.task_namespace);
      return recordGroupTask(task);
    },
    [adoptGroupTaskNamespace, recordGroupTask],
  );

  const activeGroupTaskIds = useMemo(
    () =>
      Object.values(groupTasks)
        .filter((task) => !isTerminalGroupTest(task.status))
        .map((task) => task.id)
        .sort((left, right) => left - right),
    [groupTasks],
  );
  const activeGroupTaskKey = activeGroupTaskIds.join(",");

  const syncGroupTasks = useCallback(
    (invalidate = false): Promise<void> => {
      if (!connection) return Promise.resolve();
      const pending = groupTaskSync.current;
      if (pending?.current()) {
        pending.again ||= invalidate;
        return pending.promise;
      }
      const ticket = requests.capture(connection);
      if (!ticket) return Promise.resolve();
      const namespace = groupTaskNamespace.current;
      const journal = eventNamespace.current;
      const before = { ...acceptedGroupTasks.current };
      const load = { current: ticket.current, promise: Promise.resolve(), again: false };
      groupTaskSync.current = load;
      load.promise = apiFetch<ControlGroupTestTasks>(connection, "/spike/group-tests?limit=100", {
        signal: ticket.signal,
      })
        .then((response) => {
          if (!ticket.current() || journal !== eventNamespace.current) return;
          if (
            namespace !== groupTaskNamespace.current &&
            response.task_namespace !== groupTaskNamespace.current
          )
            return;
          adoptGroupTaskNamespace(response.task_namespace);
          const tasks = [...(response.tasks ?? []), ...(response.active_tasks ?? [])];
          const unique = Array.from(new Map(tasks.map((task) => [task.id, task])).values());
          let finished = false;
          for (const task of unique.sort((a, b) => a.id - b.id)) {
            const previous = acceptedGroupTasks.current[task.group];
            if (
              recordGroupTask(task) &&
              isTerminalGroupTest(task.status) &&
              (!previous || previous.id !== task.id || !isTerminalGroupTest(previous.status))
            )
              finished = true;
          }
          if (finished || groupHealthRefreshNeeded.current) void loadGroups();
          // Active tasks are not truncated by the history limit. Only remove entries
          // absent from that authoritative set and untouched since this read began.
          if (response.active_tasks) {
            const active = new Set(response.active_tasks.map((task) => task.id));
            for (const [group, task] of Object.entries(before)) {
              if (
                !isTerminalGroupTest(task.status) &&
                !active.has(task.id) &&
                acceptedGroupTasks.current[group] === task
              ) {
                delete acceptedGroupTasks.current[group];
                setGroupTasks((current) => {
                  if (current[group] !== task) return current;
                  const next = { ...current };
                  delete next[group];
                  return next;
                });
              }
            }
          }
        })
        .catch(() => {
          // A failed query is not a terminal task; the watchdog retries it.
          // Legacy cores continue to hydrate probe results from /groups.
        })
        .finally(() => {
          if (groupTaskSync.current !== load) return;
          groupTaskSync.current = null;
          if (load.again && ticket.current()) void syncGroupTasks();
        });
      return load.promise;
    },
    [connection, recordGroupTask, adoptGroupTaskNamespace, requests, loadGroups],
  );

  const scheduleGroupTaskSync = useCallback(() => {
    if (groupTaskRefreshTimer.current !== null) return;
    groupTaskRefreshTimer.current = window.setTimeout(() => {
      groupTaskRefreshTimer.current = null;
      void syncGroupTasks(true);
    }, 180);
  }, [syncGroupTasks]);

  useEffect(() => {
    if (phase !== "connected" || !connection) return;
    void syncGroupTasks();
    const timer = window.setInterval(() => void syncGroupTasks(), 5000);
    return () => {
      window.clearInterval(timer);
      if (groupTaskRefreshTimer.current !== null)
        window.clearTimeout(groupTaskRefreshTimer.current);
      groupTaskRefreshTimer.current = null;
    };
  }, [phase, connection, syncGroupTasks]);

  // Boot: read the stored connection (client-only, after SSR for
  // deterministic HTML) and handshake when one exists.
  useEffect(() => {
    const initial = window.setTimeout(() => {
      const stored = loadConnection();
      if (stored) {
        setBaseUrl(stored.baseUrl);
        setSecret(stored.secret);
        setPhase("connecting");
        void connectWith(stored);
      } else {
        setBaseUrl(defaultBaseUrl(window.location));
        setPhase("setup");
      }
    }, 0);
    return () => window.clearTimeout(initial);
  }, [connectWith]);

  useEffect(() => {
    if (phase !== "connected" || !connection) return;
    const initial = window.setTimeout(() => void loadOverview(), 0);
    const onVisible = () => {
      if (document.hidden) return;
      if (refreshTimer.current !== null) window.clearTimeout(refreshTimer.current);
      refreshTimer.current = null;
      void loadOverview(true);
    };
    document.addEventListener("visibilitychange", onVisible);
    const timer = window.setInterval(
      () => {
        if (document.hidden) return;
        void (async () => {
          // With the refresh model a cheap summary says whether anything moved;
          // an unchanged runtime is still reloaded once a minute.
          const last = lastRuntimeSummary.current;
          if (last && Date.now() - last.at < RUNTIME_RELOAD_MAX_AGE_MS) {
            const summary = await connectionFeed?.summary();
            if (summary && sameRevisions(summary, last.summary)) return;
          }
          void loadOverview(true);
        })();
      },
      overview?.capabilities.runtime_event_stream ? 30000 : 5000,
    );
    return () => {
      window.clearTimeout(initial);
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [
    phase,
    connection,
    connectionFeed,
    loadOverview,
    overview?.capabilities.runtime_event_stream,
  ]);

  // Connection speeds come from successive snapshots, so the connection list
  // keeps reading every second while it is on screen. With the refresh model a
  // read is a change feed, and the refresh stream brings structural changes
  // in between.
  useEffect(() => {
    if (phase !== "connected" || !connection || !connectionFeed || tab !== "connections") return;
    const feed = connectionFeed;
    const ticketFor = () => requests.capture(connection, "connections");
    const refresh = async () => {
      if (document.hidden) return;
      const ticket = ticketFor();
      if (!ticket) return;
      try {
        const connections = await feed.read(ticket.signal);
        if (!ticket.current()) return;
        setOverview((current) => (current ? { ...current, connections } : current));
      } catch {
        // The regular runtime refresh reports a failing Control API.
      }
    };
    const controller = new AbortController();
    let timer: number | undefined;
    void (async () => {
      const incremental = await feed.supported(controller.signal).catch(() => false);
      if (controller.signal.aborted) return;
      timer = window.setInterval(() => void refresh(), 1000);
      if (incremental) void followRefreshStream(connection, feed, controller.signal, refresh);
    })();
    return () => {
      controller.abort();
      window.clearInterval(timer);
    };
  }, [phase, connection, connectionFeed, tab, requests]);

  useEffect(() => {
    if (phase === "connected" && connection && tab === "events") void loadEvents();
  }, [phase, connection, tab, loadEvents]);

  useEffect(() => {
    if (phase !== "connected" || !connection) return;
    let cancelled = false;
    let inFlight = false;
    let timer: number | undefined;
    const tick = async () => {
      if (cancelled || inFlight) return;
      const ticket = requests.capture(connection, "metrics");
      if (!ticket) return;
      inFlight = true;
      try {
        const metrics = await apiFetch<ControlMetrics>(connection, "/spike/metrics.json", {
          signal: ticket.signal,
        });
        if (cancelled || !ticket.current()) return;
        setMetrics(metrics);
      } catch {
        // Keep the last snapshot; the next tick retries.
      } finally {
        inFlight = false;
        if (!cancelled && ticket.current())
          timer = window.setTimeout(() => void tick(), document.hidden ? 10000 : 1000);
      }
    };
    const onVisible = () => {
      window.clearTimeout(timer);
      if (!inFlight) timer = window.setTimeout(() => void tick(), document.hidden ? 10000 : 0);
    };
    document.addEventListener("visibilitychange", onVisible);
    void tick();
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [phase, connection, requests]);

  useEffect(() => {
    if (phase !== "connected" || !connection || tab !== "logs") return;
    const ticket = requests.capture(connection);
    if (!ticket) return;
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, ticket.signal]);
    let syncing = true;
    const syncLogs = async () => {
      if (signal.aborted || document.hidden || syncing) return;
      syncing = true;
      try {
        await loadLogs(true);
      } finally {
        syncing = false;
      }
    };
    const onVisible = () => {
      if (!document.hidden) void syncLogs();
    };
    const fallbackTimer = window.setInterval(() => void syncLogs(), 3000);
    document.addEventListener("visibilitychange", onVisible);
    const initial = window.setTimeout(() => {
      void (async () => {
        const snapshot = await loadLogs();
        syncing = false;
        if (signal.aborted) return;
        if (!snapshot) setLogStreamState("reconnecting");
        if (!overview?.capabilities.runtime_log_stream) {
          setLogStreamState("fallback");
          return;
        }

        while (!signal.aborted) {
          const namespace = eventNamespace.current;
          try {
            setLogStreamState("live");
            await consumeSse(
              connection,
              `/spike/logs/stream?after=${logSequence.current}&namespace=${encodeURIComponent(namespace)}`,
              signal,
              (message) => {
                if (signal.aborted) return;
                const data = message.data as { event_namespace?: string; reset?: boolean } | null;
                const incomingNamespace =
                  typeof data?.event_namespace === "string" ? data.event_namespace : undefined;
                if (
                  namespace !== eventNamespace.current &&
                  incomingNamespace !== eventNamespace.current
                )
                  return;
                if (message.event === "stream") {
                  if (
                    adoptEventNamespace(
                      incomingNamespace,
                      data?.reset === true && namespace === eventNamespace.current,
                    )
                  ) {
                    void loadEvents();
                    void loadLogs(true);
                  }
                  return;
                }
                if (incomingNamespace && incomingNamespace !== eventNamespace.current) return;
                if (message.event === "log" && isLogEntry(message.data)) {
                  addRuntimeLog(message.data);
                } else if (message.event === "gap") {
                  void loadLogs(true);
                }
              },
            );
          } catch (streamError) {
            if (!signal.aborted) {
              if (streamError instanceof SpikeClientError && streamError.kind === "unauthorized") {
                setError(streamError);
              }
              setLogStreamState("reconnecting");
            }
          }
          if (!signal.aborted) await reconnectDelay(signal);
        }
      })();
    }, 0);
    return () => {
      window.clearTimeout(initial);
      window.clearInterval(fallbackTimer);
      document.removeEventListener("visibilitychange", onVisible);
      controller.abort();
    };
  }, [
    phase,
    connection,
    tab,
    loadLogs,
    addRuntimeLog,
    overview?.capabilities.runtime_log_stream,
    requests,
    adoptEventNamespace,
    loadEvents,
  ]);

  useEffect(() => {
    if (phase !== "connected" || !connection || !overview?.capabilities.runtime_event_stream)
      return;
    const ticket = requests.capture(connection);
    if (!ticket) return;
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, ticket.signal]);
    const initial = window.setTimeout(() => {
      void (async () => {
        while (!signal.aborted) {
          const namespace = eventNamespace.current;
          try {
            await consumeSse(
              connection,
              `/spike/events/stream?after=${eventSequence.current}&namespace=${encodeURIComponent(namespace)}`,
              signal,
              (message) => {
                if (signal.aborted) return;
                const data = message.data as { event_namespace?: string; reset?: boolean } | null;
                const incomingNamespace =
                  typeof data?.event_namespace === "string" ? data.event_namespace : undefined;
                if (
                  namespace !== eventNamespace.current &&
                  incomingNamespace !== eventNamespace.current
                )
                  return;
                if (message.event === "stream") {
                  if (
                    adoptEventNamespace(
                      incomingNamespace,
                      data?.reset === true && namespace === eventNamespace.current,
                    )
                  ) {
                    void loadEvents();
                    void loadLogs(true);
                    scheduleRuntimeRefresh();
                  }
                  void syncGroupTasks(true);
                  return;
                }
                if (incomingNamespace && incomingNamespace !== eventNamespace.current) return;
                if (message.id !== undefined) {
                  eventSequence.current = Math.max(eventSequence.current, message.id);
                }
                if (message.event === "gap") void syncGroupTasks(true);
                if (isControlEvent(message.data)) {
                  addOperationalEvent(message.data);
                  if (message.data.kind.startsWith("group-test.")) {
                    const task = message.data.data;
                    if (!isControlGroupTestTask(task)) {
                      // Progress events carry one result, not a full task snapshot.
                      scheduleGroupTaskSync();
                    } else if (
                      task.task_namespace &&
                      task.task_namespace !== groupTaskNamespace.current
                    ) {
                      void syncGroupTasks(true);
                    } else recordGroupTask(task);
                  }
                }
                if (message.event.startsWith("group-test.")) {
                  if (
                    ["group-test.completed", "group-test.cancelled", "group-test.failed"].includes(
                      message.event,
                    )
                  )
                    scheduleRuntimeRefresh("groups");
                } else if (message.event.startsWith("group.")) {
                  scheduleRuntimeRefresh("groups");
                } else if (message.event !== "log") scheduleRuntimeRefresh();
              },
            );
          } catch (streamError) {
            if (signal.aborted) return;
            if (streamError instanceof SpikeClientError && streamError.kind === "unauthorized") {
              setError(streamError);
            }
            // Periodic snapshots remain the watchdog while the stream reconnects.
          }
          if (!signal.aborted) await reconnectDelay(signal);
        }
      })();
    }, 0);
    return () => {
      window.clearTimeout(initial);
      controller.abort();
    };
  }, [
    phase,
    connection,
    overview?.capabilities.runtime_event_stream,
    scheduleRuntimeRefresh,
    addOperationalEvent,
    requests,
    adoptEventNamespace,
    loadEvents,
    loadLogs,
    syncGroupTasks,
    scheduleGroupTaskSync,
    recordGroupTask,
  ]);

  useEffect(() => {
    if (phase !== "connected" || !connection || !activeGroupTaskKey) return;
    const ticket = requests.capture(connection);
    if (!ticket) return;
    const ids = activeGroupTaskIds;
    const namespace = groupTaskNamespace.current;
    let stopped = false;
    let timer: number | undefined;

    const poll = async () => {
      await Promise.all(
        ids.map(async (id) => {
          try {
            const task = await apiFetch<GroupTestTask>(connection, `/spike/group-tests/${id}`, {
              signal: ticket.signal,
            });
            if (
              !stopped &&
              ticket.current() &&
              recordGroupTask(task) &&
              isTerminalGroupTest(task.status)
            ) {
              await loadGroups();
            }
          } catch (pollError) {
            if (!stopped && ticket.current() && namespace === groupTaskNamespace.current) {
              if (pollError instanceof SpikeClientError && pollError.status === 404) {
                // Task evicted from the core; drop it silently.
                setGroupTasks((current) => {
                  const next = { ...current };
                  for (const [group, task] of Object.entries(next)) {
                    if (task.id === id) delete next[group];
                  }
                  return next;
                });
              } else {
                setError(pollError instanceof Error ? pollError : "Unable to update group test");
              }
            }
          }
        }),
      );
      if (!stopped && ticket.current()) timer = window.setTimeout(() => void poll(), 700);
    };

    timer = window.setTimeout(() => void poll(), 350);
    return () => {
      stopped = true;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [
    phase,
    connection,
    activeGroupTaskKey,
    activeGroupTaskIds,
    recordGroupTask,
    loadGroups,
    requests,
  ]);

  useEffect(
    () => () => {
      if (refreshTimer.current !== null) window.clearTimeout(refreshTimer.current);
      requests.replace(null);
    },
    [requests],
  );

  const connect = async (event: FormEvent) => {
    event.preventDefault();
    setAuthError("");
    let normalized: string;
    try {
      normalized = normalizeBaseUrl(baseUrl);
    } catch (urlError) {
      setAuthError(urlError instanceof Error ? urlError : "Invalid API URL");
      return;
    }
    setPhase("connecting");
    await connectWith({ baseUrl: normalized, secret });
  };

  const disconnect = () => {
    connectionEpoch.current += 1;
    requests.replace(null);
    if (refreshTimer.current !== null) window.clearTimeout(refreshTimer.current);
    refreshTimer.current = null;
    clearConnection();
    setConnection(null);
    setOverview(null);
    setMetrics(null);
    setProvidersOpen(false);
    setGroupTasks({});
    acceptedGroupTasks.current = {};
    groupTaskNamespace.current = "";
    groupHealthRefreshNeeded.current = false;
    setProbeResults({});
    setLogs([]);
    setEvents([]);
    setError("");
    setBusy("");
    setRefreshing(false);
    setLogStreamState("idle");
    logSequence.current = 0;
    clearedLogSequence.current = 0;
    clearedEventSequence.current = 0;
    eventSequence.current = 0;
    eventNamespace.current = "";
    setPhase("setup");
  };

  /** Keep the setBusy/setError feel of the old BFF `action` helper. */
  const mutate = useCallback(
    async <T,>(key: string, run: (signal: AbortSignal) => Promise<T>): Promise<T | null> => {
      if (!connection) return null;
      const ticket = requests.capture(connection);
      if (!ticket) return null;
      const busyTicket = requests.capture(connection, "busy")!;
      setBusy(key);
      setError("");
      try {
        const result = await run(ticket.signal);
        return ticket.current() ? result : null;
      } catch (mutateError) {
        if (!ticket.current()) return null;
        if (busyTicket.current())
          setError(mutateError instanceof Error ? mutateError : "Operation failed");
        return null;
      } finally {
        if (busyTicket.current()) setBusy("");
      }
    },
    [connection, requests],
  );

  const selectMember = useCallback(
    async (group: string, member: string) => {
      if (!connection) return;
      const result = await mutate(`select:${group}:${member}`, (signal) =>
        apiFetch(connection, groupSelectPath(group), {
          signal,
          method: "PUT",
          body: { member, retest_active: false },
        }),
      );
      if (result) await loadGroups();
    },
    [connection, mutate, loadGroups],
  );

  const resumeAutomaticSelection = useCallback(
    async (group: string) => {
      if (!connection) return;
      const result = await mutate(`auto:${group}`, (signal) =>
        apiFetch(connection, groupSelectPath(group), {
          signal,
          method: "DELETE",
          body: { retest_active: false },
        }),
      );
      if (result) await loadGroups();
    },
    [connection, mutate, loadGroups],
  );

  const testGroup = useCallback(
    async (group: string, member?: string) => {
      if (!connection) return;
      const epoch = connectionEpoch.current;
      const taskBody = { group, ...(member ? { member } : {}) };
      const result = await mutate<GroupTestActionResponse>(
        `test:${group}:${member ?? "*"}`,
        async (signal) => {
          try {
            const task = await apiFetch<GroupTestTask>(connection, "/spike/group-tests", {
              signal,
              method: "POST",
              body: taskBody,
            });
            return { mode: "async", task } satisfies GroupTestActionResponse;
          } catch (startError) {
            if (startError instanceof SpikeClientError && startError.status === 404) {
              // Legacy cores expose only the synchronous probe endpoint.
              const result = await apiFetch<{
                ok: boolean;
                results?: ProbeResult[];
              }>(connection, "/spike/groups/test", {
                signal,
                method: "POST",
                body: taskBody,
                timeoutMs: LEGACY_GROUP_TEST_TIMEOUT_MS,
              });
              return {
                mode: "legacy",
                results: result.results ?? [],
              } satisfies GroupTestActionResponse;
            }
            throw startError;
          }
        },
      );
      if (connectionEpoch.current !== epoch) return;
      if (result?.mode === "async" && result.task) {
        recordStartedGroupTask(result.task);
        return;
      }
      if (result?.mode === "legacy" && result.results) {
        setProbeResults((current) =>
          fanOutProbeResults(current, group, result.results ?? [], member, groupsRef.current),
        );
        await loadGroups();
      }
    },
    [connection, mutate, recordStartedGroupTask, loadGroups],
  );

  const cancelGroupTest = useCallback(
    async (task: GroupTestTask) => {
      if (!connection) return;
      const epoch = connectionEpoch.current;
      const result = await mutate<GroupTestTask>(`cancel-test:${task.id}`, (signal) =>
        apiFetch<GroupTestTask>(connection, `/spike/group-tests/${task.id}`, {
          signal,
          method: "DELETE",
        }),
      );
      if (result && connectionEpoch.current === epoch) recordGroupTask(result);
    },
    [connection, mutate, recordGroupTask],
  );

  const killConnection = async (id: number) => {
    if (!connection) return;
    if (!(await confirmAction(t("Terminate"), t(`Terminate live connection #${id}?`), t("Cancel"))))
      return;
    const result = await mutate(`kill:${id}`, (signal) =>
      apiFetch(connection, `/spike/connections/${id}`, { method: "DELETE", signal }),
    );
    if (result) await loadOverview(true);
  };

  const reloadRuntime = async () => {
    if (!connection) return;
    const result = await mutate("reload", (signal) =>
      apiFetch(connection, "/spike/reload", { method: "POST", signal }),
    );
    if (result) await loadOverview();
  };

  const setOutboundMode = async (mode: ControlOutboundMode, policy?: string) => {
    if (!connection) return;
    const body: ControlOutboundRequest = mode === "global" ? { mode, policy } : { mode };
    const result = await mutate<ControlOutbound>(`outbound:${mode}`, (signal) =>
      apiFetch<ControlOutbound>(connection, "/spike/outbound", {
        signal,
        method: "PUT",
        body,
      }),
    );
    if (result) await loadOverview(true);
  };

  const refreshProviders = async (id?: string): Promise<ControlProviderRefreshTask | null> => {
    if (!connection) return null;
    const ticket = requests.capture(connection);
    if (!ticket) return null;
    const task = await apiFetch<ControlProviderRefreshTask>(
      connection,
      "/spike/provider-refreshes",
      {
        signal: ticket.signal,
        method: "POST",
        body: id ? { id } : undefined,
      },
    );
    return ticket.current() ? task : null;
  };

  if (phase === "boot") {
    return (
      <main className="gate-shell">
        <div className="gate-card loading-card" aria-live="polite">
          <div className="gate-tools">
            <LanguageSwitcher compact />
          </div>
          <Brand />
          <div className="loading-line" />
          <p>Opening the control console…</p>
        </div>
      </main>
    );
  }

  if (phase !== "connected" || !connection) {
    return (
      <main className="gate-shell">
        <section className="gate-card">
          <div className="gate-tools">
            <ThemeSwitcher />
            <LanguageSwitcher compact />
          </div>
          <Brand />
          <div className="gate-copy">
            <p className="eyebrow">LOCAL MANAGEMENT PLANE</p>
            <h1>Connect to spike</h1>
            <p>
              Enter the Control API address and secret. Your browser talks to spike-core directly —
              nothing is stored on a server.
            </p>
          </div>
          {phase === "setup" && (
            <form onSubmit={connect} className="login-form">
              <label htmlFor="base-url">Control API base URL</label>
              <div className="login-row">
                <input
                  id="base-url"
                  type="url"
                  value={baseUrl}
                  onChange={(event) => setBaseUrl(event.target.value)}
                  placeholder={DEFAULT_BASE_URL}
                  autoComplete="url"
                  spellCheck={false}
                  required
                  autoFocus
                />
              </div>
              <label htmlFor="secret">Control API secret</label>
              <div className="login-row">
                <input
                  id="secret"
                  type="password"
                  value={secret}
                  onChange={(event) => setSecret(event.target.value)}
                  autoComplete="current-password"
                  placeholder="Optional when the core has no password"
                />
              </div>
              <button type="submit" className="login-submit">
                Connect
              </button>
            </form>
          )}
          {phase === "connecting" && (
            <div className="loading-card" aria-live="polite">
              <div className="loading-line" />
              <p>Connecting to spike Control API…</p>
            </div>
          )}
          {authError && (
            <p className="gate-error">
              <ErrorText error={authError} />
            </p>
          )}
          <div className="security-note">
            <span>LOCAL SECRET</span>
            <p>Secret stored in this browser · localStorage</p>
          </div>
        </section>
      </main>
    );
  }

  const status = overview?.status;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <Brand />
        <nav aria-label="Control sections">
          <NavButton
            index="01"
            label="Overview"
            active={tab === "overview"}
            onClick={() => navigate({ tab: "overview" })}
          />
          <NavButton
            index="02"
            label="Policy groups"
            active={tab === "groups"}
            onClick={() => navigate({ tab: "groups" })}
          />
          <NavButton
            index="03"
            label="Connections"
            active={tab === "connections"}
            onClick={() => navigate({ tab: "connections" })}
          />
          <NavButton
            index="04"
            label="Config"
            active={tab === "config"}
            onClick={() => navigate({ tab: "config" })}
          />
          <NavButton
            index="05"
            label="Runtime logs"
            active={tab === "logs"}
            onClick={() => navigate({ tab: "logs" })}
          />
          <NavButton
            index="06"
            label="Events"
            active={tab === "events"}
            onClick={() => navigate({ tab: "events" })}
          />
          <NavButton
            index="07"
            label="Diagnostics"
            active={tab === "diagnostics"}
            onClick={() => navigate({ tab: "diagnostics" })}
          />
          <NavButton
            index="08"
            label="Panels"
            active={tab === "panels"}
            onClick={() => navigate({ tab: "panels" })}
          />
        </nav>
        <div className="sidebar-foot">
          <ThemeSwitcher />
          <LanguageSwitcher />
          <div className={`connection-state ${error ? "is-offline" : ""}`}>
            <span className="status-light" />
            <div>
              <strong>{error ? "Runtime unavailable" : "Runtime connected"}</strong>
              <small>
                {status?.revision ? `Revision ${status.revision}` : "Awaiting snapshot"}
              </small>
              <small className="connection-url">{connection?.baseUrl}</small>
            </div>
          </div>
          <button className="text-button" onClick={disconnect}>
            Disconnect
          </button>
        </div>
      </aside>

      <main className="main-panel">
        <header className="topbar">
          <div>
            <p className="eyebrow">SPIKE CONTROL / {tab.toUpperCase()}</p>
            <h1>
              {tab === "groups"
                ? "Policy groups"
                : tab === "logs"
                  ? "Runtime logs"
                  : tab === "events"
                    ? "Operational events"
                    : tab === "config"
                      ? "Profile and modules"
                      : tab[0].toUpperCase() + tab.slice(1)}
            </h1>
          </div>
          <div className="top-actions">
            <span className="updated-at">
              <Message
                text="Updated {time}"
                values={{ time: overview ? dateTime(overview.fetched_at) : "—" }}
              />
            </span>
            <button
              className="button secondary"
              onClick={() => void loadOverview()}
              disabled={refreshing}
            >
              {refreshing ? "Refreshing…" : "Refresh"}
            </button>
            <button
              className="button primary"
              onClick={() => void reloadRuntime()}
              disabled={busy === "reload"}
            >
              {busy === "reload" ? "Reloading…" : "Reload profile"}
            </button>
          </div>
        </header>

        {error && (
          <div className="error-banner" role="alert">
            <strong>Control link interrupted</strong>
            <ErrorText error={error} />
            <button className="button secondary small" onClick={disconnect}>
              Change connection
            </button>
          </div>
        )}

        {!overview ? (
          <EmptyState refreshing={refreshing} onRetry={() => void loadOverview()} />
        ) : tab === "overview" ? (
          <OverviewView
            providersOpen={providersOpen}
            onProvidersOpenChange={setProvidersOpen}
            overview={{
              ...overview,
              metrics,
              capabilities: { ...overview.capabilities, runtime_metrics: metrics !== null },
            }}
            busy={busy}
            connection={connection}
            onSetOutboundMode={setOutboundMode}
            onRefreshProviders={refreshProviders}
            onRuntimeChanged={() => loadOverview(true)}
          />
        ) : tab === "groups" ? (
          <GroupsView
            groups={overview.groups.groups}
            probeResults={probeResults}
            tasks={groupTasks}
            busy={busy}
            onSelect={selectMember}
            onAuto={resumeAutomaticSelection}
            onTest={testGroup}
            onCancel={cancelGroupTest}
            connection={connection}
            revision={overview.groups.revision}
            onTask={recordStartedGroupTask}
          />
        ) : tab === "connections" ? (
          <ConnectionsView connections={overview.connections} busy={busy} onKill={killConnection} />
        ) : tab === "diagnostics" ? (
          <DiagnosticsView
            // Drops route and probe results that land after the runtime changed.
            key={`${connectionEpoch.current}:${journalNamespace}`}
            connection={connection}
            policies={overview.policies}
            onRuntimeChanged={() => loadOverview(true)}
          />
        ) : tab === "panels" ? (
          <PanelsView
            key={`${connectionEpoch.current}:${overview.status.revision}`}
            connection={connection}
          />
        ) : tab === "config" ? (
          <ConfigView
            connection={connection}
            status={overview.status}
            onRuntimeChanged={() => loadOverview(true)}
          />
        ) : tab === "events" ? (
          <EventsView
            events={events}
            onNavigate={navigate}
            onClear={(through) => clearEventView(through, journalNamespace, journalConnection)}
            journalKey={String(connectionEpoch.current)}
            namespace={eventNamespace.current}
          />
        ) : (
          <LogsView
            logs={logs}
            streamState={logStreamState}
            runtimeLogs={overview.capabilities.runtime_logs}
            onClear={(through) => clearLogView(through, journalNamespace, journalConnection)}
            journalKey={String(connectionEpoch.current)}
            namespace={eventNamespace.current}
          />
        )}
      </main>
    </div>
  );
}

function Brand() {
  return (
    <div className="brand" aria-label="spike web">
      <span className="brand-mark">S</span>
      <div>
        <strong>SPIKE</strong>
      </div>
    </div>
  );
}

function NavButton({
  index,
  label,
  active,
  onClick,
}: {
  index: string;
  label: string;
  active: boolean;
  onClick: () => void;
}) {
  return (
    <button
      className={`nav-item ${active ? "active" : ""}`}
      onClick={onClick}
      aria-current={active ? "page" : undefined}
    >
      <span>{index}</span>
      {label}
    </button>
  );
}

function EmptyState({ refreshing, onRetry }: { refreshing: boolean; onRetry: () => void }) {
  return (
    <section className="empty-state">
      <p className="eyebrow">NO SNAPSHOT</p>
      <h2>Waiting for spike-core</h2>
      <p>Start spike with its Control API enabled, then check the sidecar configuration.</p>
      <button className="button primary" onClick={onRetry} disabled={refreshing}>
        Try again
      </button>
    </section>
  );
}
