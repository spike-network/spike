import {
  type FormEvent,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  type ConnectionConfig,
  DEFAULT_BASE_URL,
  clearConnection,
  loadConnection,
  normalizeBaseUrl,
  saveConnection,
} from "@/lib/connection";
import {
  type ControlDnsCache,
  type ControlDnsDelay,
  type ControlDnsFlush,
  type ControlDnsQuery,
  type ControlGroupTestResult,
  type ControlGroupTestStatus,
  type ControlGroupTestTask,
  type ControlGroupTestTasks,
  type ControlLogEntry,
  type ControlLogs,
  type ControlEvent,
  type ControlEvents,
  type ControlMetrics,
  type ControlModules,
  type ControlOutbound,
  type ControlOutboundMode,
  type ControlOutboundRequest,
  type ControlPolicies,
  type ControlPolicyProbe,
  type ControlProfileCurrent,
  type ControlProfileMutation,
  type ControlProfiles,
  type ControlProvider,
  type ControlProviderRefreshTask,
  type ControlProviders,
  type ControlRouteContext,
  type ControlRouteExplanation,
  type ControlScriptEvaluate,
  type ControlScripts,
  type Connection,
  type Group,
  type GroupMemberInfo,
  LEGACY_GROUP_TEST_TIMEOUT_MS,
  type ManagedProfileInfo,
  type Overview,
  type ProviderRefreshStatus,
  SpikeClientError,
  type StatusResponse,
  apiFetch,
  consumeSse,
  groupSelectPath,
  dnsQueryRequest,
  isLogEntry,
  isControlEvent,
  loadOverview as loadOverviewFromApi,
  parseManagedProfile,
  profileStem,
  reconnectDelay,
  routeExplainRequest,
} from "@/lib/spike-api";
import { LanguageSwitcher } from "./i18n";

// UI-facing aliases for the upstream types; shapes match the old BFF exactly.
type ExternalProvider = ControlProvider;
type ProbeResult = ControlGroupTestResult;
type GroupTestStatus = ControlGroupTestStatus;
type GroupTestTask = ControlGroupTestTask;
type LogEntry = ControlLogEntry;
type OperationalEvent = ControlEvent;
type RouteContext = ControlRouteContext;
type RouteExplanation = ControlRouteExplanation;
type DnsQueryResult = ControlDnsQuery;
type DnsFlushResult = ControlDnsFlush;

type RuntimeModeChoice = "rule" | "direct" | "global";

const GROUP_SELECTION_BASIS_LABELS: Record<string, string> = {
  manual_override: "Selected manually",
  configured_default: "Configured default",
  first_usable_member: "First usable member",
  network_condition: "Network condition",
  first_available_member: "First available member",
  retry_first_member: "Retrying in order",
  url_test_winner: "Latency test winner",
  last_smart_selection: "Latest smart choice",
  per_connection_preview: "Chosen per connection",
  empty_group_substitute: "Empty group substitute",
  cycle_substitute: "Cycle substitute",
  unavailable: "No usable member",
};

function groupSelectionBasisLabel(basis?: string | null): string | null {
  return basis ? (GROUP_SELECTION_BASIS_LABELS[basis] ?? null) : null;
}

interface GroupTestActionResponse {
  mode: "async" | "legacy";
  task?: GroupTestTask;
  results?: ProbeResult[];
}

type Tab =
  | "overview"
  | "groups"
  | "connections"
  | "diagnostics"
  | "config"
  | "events"
  | "logs";
type ConnectionPhase = "boot" | "setup" | "connecting" | "connected";

function shortProfile(path: string): string {
  return path.split(/[\\/]/).filter(Boolean).at(-1) ?? path;
}

function dateTime(value: string | number, milliseconds = false): string {
  const date = new Date(
    typeof value === "number" ? value * (milliseconds ? 1 : 1000) : value,
  );
  if (Number.isNaN(date.valueOf())) return "—";
  return new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  }).format(date);
}

function duration(value?: number): string {
  if (value === undefined) return "live";
  if (value < 1000) return `${value} ms`;
  if (value < 60_000) return `${(value / 1000).toFixed(1)} s`;
  return `${Math.floor(value / 60_000)}m ${Math.round((value % 60_000) / 1000)}s`;
}

function formatByteCount(bytes?: number): string {
  const value = Number.isFinite(bytes) ? Math.max(0, Number(bytes)) : 0;
  if (value < 1024) return `${Math.round(value)} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  if (value < 1024 * 1024 * 1024) {
    return `${(value / (1024 * 1024)).toFixed(1)} MB`;
  }
  return `${(value / (1024 * 1024 * 1024)).toFixed(1)} GB`;
}

function formatRate(bytesPerSecond?: number): string {
  return `${formatByteCount(bytesPerSecond)}/s`;
}

function latencyClass(latency?: number | null): string {
  if (latency === undefined || latency === null) return "latency-none";
  if (latency < 180) return "latency-good";
  if (latency < 500) return "latency-fair";
  return "latency-slow";
}

/** Display labels for protocol / nested-group kinds (product typography, not raw slugs). */
function formatMemberType(type: string): string {
  switch (type.toLowerCase()) {
    case "shadowsocks":
    case "ss":
      return "SS";
    case "trojan":
      return "Trojan";
    case "snell":
      return "Snell";
    case "vmess":
      return "VMess";
    case "http":
      return "HTTP";
    case "https":
      return "HTTPS";
    case "socks5":
      return "SOCKS5";
    case "socks5-tls":
      return "SOCKS5-TLS";
    case "hysteria2":
      return "Hysteria2";
    case "tuic":
    case "tuic-v5":
      return "TUIC";
    case "anytls":
      return "AnyTLS";
    case "h2-connect":
      return "H2";
    case "ssh":
      return "SSH";
    case "wireguard":
      return "WireGuard";
    case "tailscale":
      return "Tailscale";
    case "external":
      return "External";
    case "tcp":
      return "TCP";
    case "udp":
      return "UDP";
    case "direct":
      return "DIRECT";
    case "reject":
      return "REJECT";
    case "select":
      return "Select";
    case "url-test":
    case "urltest":
    case "url":
      return "URL-Test";
    case "fallback":
      return "Fallback";
    case "load-balance":
    case "loadbalance":
      return "Load-Balance";
    case "smart":
      return "Smart";
    case "other":
      return "Other";
    case "unknown":
      return "Unknown";
    default:
      return titleCaseType(type);
  }
}

/** Title-case unknown hyphenated type slugs (`foo_bar` → `Foo-Bar`). */
function titleCaseType(type: string): string {
  return type
    .split(/[-_\s]+/u)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1).toLowerCase())
    .join("-");
}

function memberTypeLabel(info?: GroupMemberInfo): string | null {
  if (!info?.type) return null;
  const type = formatMemberType(info.type);
  return info.udp ? `${type}/UDP` : type;
}

function isTerminalGroupTest(status: GroupTestStatus): boolean {
  return ["completed", "cancelled", "failed"].includes(status);
}

function outboundModeLabel(mode: RuntimeModeChoice): string {
  switch (mode) {
    case "rule":
      return "Rule";
    case "direct":
      return "Direct";
    case "global":
      return "Global";
  }
}

function outboundPolicyNames(
  policies: ControlPolicies | null,
  groups: Group[],
  rememberedPolicy?: string | null,
): string[] {
  const names = new Set<string>();
  if (rememberedPolicy) names.add(rememberedPolicy);
  if (policies?.policies.length) {
    for (const policy of policies.policies) names.add(policy.name);
    return [...names];
  }
  for (const group of groups) {
    names.add(group.name);
    for (const member of group.members) names.add(member);
  }
  return [...names];
}

/** Merge probe rows by member name (incoming wins). */
function mergeProbeResultsByMember(
  existing: ProbeResult[],
  incoming: ProbeResult[],
): ProbeResult[] {
  const map = new Map(existing.map((result) => [result.member, result]));
  for (const result of incoming) {
    map.set(result.member, result);
  }
  return Array.from(map.values());
}

/** Restore the core's in-memory probe snapshots after a page reconnect. */
function mergePersistedProbeResults(
  current: Record<string, ProbeResult[]>,
  groups: Group[],
): Record<string, ProbeResult[]> {
  let next = current;
  for (const group of groups) {
    const persisted = (group.member_info ?? [])
      .filter((info) => typeof info.last_test_ok === "boolean")
      .map((info) => ({
        member: info.name,
        ok: info.last_test_ok === true,
        latency_ms: info.last_test_ms ?? null,
        error: null,
      }));
    if (!persisted.length) continue;
    if (next === current) next = { ...current };
    next[group.name] = mergeProbeResultsByMember(
      next[group.name] ?? [],
      persisted,
    );
  }
  return next;
}

/**
 * Apply probe results to every group that lists those members (leaf policies).
 * Nested-group Test all expands to leaves in the core; this fans the leaf RTT
 * onto SG / FCLD / OIXC / … panels that share those leaves.
 */
function fanOutProbeResults(
  current: Record<string, ProbeResult[]>,
  targetGroup: string,
  results: ProbeResult[],
  member: string | undefined,
  groups: Group[],
): Record<string, ProbeResult[]> {
  if (!results.length) return current;
  const next: Record<string, ProbeResult[]> = { ...current };

  // Always keep a copy on the tested group (may be expanded leaves not listed
  // as direct members — still useful for bookkeeping / derived lookups).
  next[targetGroup] = member
    ? mergeProbeResultsByMember(
        (next[targetGroup] ?? []).filter((item) => item.member !== member),
        results,
      )
    : mergeProbeResultsByMember(next[targetGroup] ?? [], results);

  for (const group of groups) {
    if (group.name === targetGroup) continue;
    const relevant = results.filter((result) =>
      group.members.some((name) => name === result.member),
    );
    if (!relevant.length) continue;
    next[group.name] = mergeProbeResultsByMember(
      next[group.name] ?? [],
      relevant,
    );
  }
  return next;
}

/**
 * Resolve the probe row for a member through arbitrarily nested groups. Use
 * each group's selected route first, then its best successful descendant.
 */
function resolveMemberProbeResult(
  member: string,
  resultMap: Map<string, ProbeResult>,
  groups: Group[],
  probeResults: Record<string, ProbeResult[]>,
  visited: ReadonlySet<string> = new Set(),
): ProbeResult | undefined {
  const direct = resultMap.get(member);
  if (direct) return direct;

  const nested = groups.find(
    (group) => group.name.toLocaleLowerCase() === member.toLocaleLowerCase(),
  );
  if (!nested) return undefined;
  const identity = nested.name.toLocaleLowerCase();
  if (visited.has(identity)) return undefined;
  const nextVisited = new Set(visited);
  nextVisited.add(identity);

  const nestedMap = new Map(
    (probeResults[nested.name] ?? []).map((result) => [result.member, result]),
  );
  if (nested.selected) {
    const selected = resolveMemberProbeResult(
      nested.selected,
      nestedMap,
      groups,
      probeResults,
      nextVisited,
    );
    if (selected) return selected;
  }

  let best: ProbeResult | undefined;
  for (const name of nested.members) {
    const result = resolveMemberProbeResult(
      name,
      nestedMap,
      groups,
      probeResults,
      nextVisited,
    );
    if (!result) continue;
    if (result.ok && result.latency_ms != null) {
      if (
        !best ||
        !best.ok ||
        best.latency_ms == null ||
        result.latency_ms < best.latency_ms
      ) {
        best = result;
      }
    } else if (!best) {
      best = result;
    }
  }
  return best;
}

export function Dashboard() {
  const [phase, setPhase] = useState<ConnectionPhase>("boot");
  const [baseUrl, setBaseUrl] = useState(DEFAULT_BASE_URL);
  const [secret, setSecret] = useState("");
  const [authError, setAuthError] = useState("");
  const [connection, setConnection] = useState<ConnectionConfig | null>(null);
  const [tab, setTab] = useState<Tab>("overview");
  const [overview, setOverview] = useState<Overview | null>(null);
  const [error, setError] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [busy, setBusy] = useState("");
  const [probeResults, setProbeResults] = useState<
    Record<string, ProbeResult[]>
  >({});
  const [groupTasks, setGroupTasks] = useState<Record<string, GroupTestTask>>(
    {},
  );
  /** Latest group membership for fanning probe results across include-other-group. */
  const groupsRef = useRef<Group[]>([]);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [events, setEvents] = useState<OperationalEvent[]>([]);
  const [logStreamState, setLogStreamState] = useState<
    "idle" | "live" | "reconnecting" | "fallback"
  >("idle");
  const logSequence = useRef(0);
  const eventSequence = useRef(0);
  const refreshTimer = useRef<number | null>(null);

  /** Handshake `GET /spike/status`; persists the connection only after success. */
  const connectWith = useCallback(async (candidate: ConnectionConfig) => {
    try {
      await apiFetch<StatusResponse>(candidate, "/spike/status");
      saveConnection(candidate);
      setConnection(candidate);
      setPhase("connected");
    } catch (connectError) {
      setAuthError(
        connectError instanceof SpikeClientError &&
          connectError.kind === "unauthorized"
          ? "spike rejected the connection secret (HTTP 401)"
          : connectError instanceof Error
            ? connectError.message
            : "Unable to connect to spike",
      );
      setPhase("setup");
    }
  }, []);

  const loadOverview = useCallback(
    async (quiet = false) => {
      if (!connection) return;
      if (!quiet) setRefreshing(true);
      try {
        const payload = await loadOverviewFromApi(connection);
        if (payload.observability.event_sequence !== null) {
          eventSequence.current = Math.max(
            eventSequence.current,
            payload.observability.event_sequence,
          );
        }
        setOverview(payload);
        setProbeResults((current) =>
          mergePersistedProbeResults(current, payload.groups.groups),
        );
        setError("");
      } catch (loadError) {
        setError(
          loadError instanceof Error
            ? loadError.message
            : "Unable to load runtime",
        );
      } finally {
        setRefreshing(false);
      }
    },
    [connection],
  );

  const loadLogs = useCallback(
    async (merge = false): Promise<ControlLogs | null> => {
      if (!connection) return null;
      try {
        const payload = await apiFetch<ControlLogs>(
          connection,
          "/spike/logs?after=0&limit=500",
        );
        logSequence.current = Math.max(logSequence.current, payload.sequence);
        const incoming = payload.entries.slice().reverse();
        setLogs((current) => {
          if (!merge) return incoming;
          const entries = new Map(
            current.map((entry) => [entry.sequence, entry]),
          );
          for (const entry of incoming) entries.set(entry.sequence, entry);
          return [...entries.values()]
            .sort((left, right) => right.sequence - left.sequence)
            .slice(0, 500);
        });
        return payload;
      } catch (logError) {
        if (logError instanceof SpikeClientError && logError.status === 404) {
          // Legacy core without the runtime log API: the Logs view shows the
          // capability note and an empty list instead of an error banner.
          setLogs([]);
          return { sequence: logSequence.current, entries: [] };
        }
        setError(
          logError instanceof Error ? logError.message : "Unable to load logs",
        );
        return null;
      }
    },
    [connection],
  );

  const loadEvents = useCallback(async (): Promise<ControlEvents | null> => {
    if (!connection) return null;
    try {
      const payload = await apiFetch<ControlEvents>(
        connection,
        "/spike/events?after=0&limit=500",
      );
      eventSequence.current = Math.max(eventSequence.current, payload.sequence);
      setEvents(
        payload.events.filter((event) => event.kind !== "log").reverse(),
      );
      return payload;
    } catch (eventError) {
      setError(
        eventError instanceof Error
          ? eventError.message
          : "Unable to load events",
      );
      return null;
    }
  }, [connection]);

  const addOperationalEvent = useCallback((event: OperationalEvent) => {
    if (event.kind === "log") return;
    setEvents((current) =>
      [
        event,
        ...current.filter((item) => item.sequence !== event.sequence),
      ].slice(0, 500),
    );
  }, []);

  const scheduleRuntimeRefresh = useCallback(() => {
    if (refreshTimer.current !== null) return;
    refreshTimer.current = window.setTimeout(() => {
      refreshTimer.current = null;
      void loadOverview(true);
    }, 180);
  }, [loadOverview]);

  const addRuntimeLog = useCallback((entry: LogEntry) => {
    logSequence.current = Math.max(logSequence.current, entry.sequence);
    setLogs((current) => {
      const withoutDuplicate = current.filter(
        (item) => item.sequence !== entry.sequence,
      );
      return [entry, ...withoutDuplicate].slice(0, 500);
    });
  }, []);

  useEffect(() => {
    groupsRef.current = overview?.groups.groups ?? [];
  }, [overview?.groups.groups]);

  const recordGroupTask = useCallback((task: GroupTestTask) => {
    setGroupTasks((current) => {
      const previous = current[task.group];
      if (previous && previous.id !== task.id && previous.id > task.id) {
        return current;
      }
      if (previous?.id === task.id && previous.revision > task.revision) {
        return current;
      }
      return { ...current, [task.group]: task };
    });
    if (task.results.length) {
      setProbeResults((current) =>
        fanOutProbeResults(
          current,
          task.group,
          task.results,
          task.member,
          groupsRef.current,
        ),
      );
    }
  }, []);

  const activeGroupTaskIds = useMemo(
    () =>
      Object.values(groupTasks)
        .filter((task) => !isTerminalGroupTest(task.status))
        .map((task) => task.id)
        .sort((left, right) => left - right),
    [groupTasks],
  );
  const activeGroupTaskKey = activeGroupTaskIds.join(",");

  // The core retains recent task results for its process lifetime. Rehydrate
  // them once on connect so refresh/reconnect also covers tasks completed just
  // before a runtime reload swapped the policy engine.
  useEffect(() => {
    if (phase !== "connected" || !connection) return;
    let cancelled = false;
    void apiFetch<ControlGroupTestTasks>(
      connection,
      "/spike/group-tests?limit=100",
    )
      .then((response) => {
        if (cancelled) return;
        for (const task of response.tasks.slice().sort((a, b) => a.id - b.id)) {
          recordGroupTask(task);
        }
      })
      .catch(() => {
        // Legacy cores have no asynchronous task history; /groups remains
        // the authoritative hydration source when probe snapshots exist.
      });
    return () => {
      cancelled = true;
    };
  }, [phase, connection, recordGroupTask]);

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
        setPhase("setup");
      }
    }, 0);
    return () => window.clearTimeout(initial);
  }, [connectWith]);

  useEffect(() => {
    if (phase !== "connected" || !connection) return;
    const initial = window.setTimeout(() => void loadOverview(), 0);
    const timer = window.setInterval(
      () => void loadOverview(true),
      overview?.capabilities.runtime_event_stream ? 30000 : 5000,
    );
    return () => {
      window.clearTimeout(initial);
      window.clearInterval(timer);
    };
  }, [
    phase,
    connection,
    loadOverview,
    overview?.capabilities.runtime_event_stream,
  ]);

  useEffect(() => {
    if (phase === "connected" && connection && tab === "events")
      void loadEvents();
  }, [phase, connection, tab, loadEvents]);

  useEffect(() => {
    if (phase !== "connected" || !connection) return;
    let cancelled = false;
    const tick = async () => {
      try {
        const metrics = await apiFetch<ControlMetrics>(
          connection,
          "/spike/metrics.json",
        );
        if (cancelled) return;
        setOverview((current) => (current ? { ...current, metrics } : current));
      } catch {
        // Keep the last snapshot; the next tick retries.
      }
    };
    void tick();
    const timer = window.setInterval(() => void tick(), 1000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [phase, connection]);

  useEffect(() => {
    if (phase !== "connected" || !connection || tab !== "logs") return;
    const controller = new AbortController();
    let fallbackTimer: number | undefined;
    const initial = window.setTimeout(() => {
      void (async () => {
        const snapshot = await loadLogs();
        if (!snapshot || controller.signal.aborted) return;
        if (!overview?.capabilities.runtime_log_stream) {
          setLogStreamState("fallback");
          fallbackTimer = window.setInterval(() => void loadLogs(), 3000);
          return;
        }

        while (!controller.signal.aborted) {
          try {
            setLogStreamState("live");
            await consumeSse(
              connection,
              `/spike/logs/stream?after=${logSequence.current}`,
              controller.signal,
              (message) => {
                if (message.event === "log" && isLogEntry(message.data)) {
                  addRuntimeLog(message.data);
                } else if (message.event === "gap") {
                  void loadLogs(true);
                }
              },
            );
          } catch (streamError) {
            if (!controller.signal.aborted) {
              if (
                streamError instanceof SpikeClientError &&
                streamError.kind === "unauthorized"
              ) {
                setError(streamError.message);
              }
              setLogStreamState("reconnecting");
            }
          }
          if (!controller.signal.aborted)
            await reconnectDelay(controller.signal);
        }
      })();
    }, 0);
    return () => {
      window.clearTimeout(initial);
      if (fallbackTimer !== undefined) window.clearInterval(fallbackTimer);
      controller.abort();
    };
  }, [
    phase,
    connection,
    tab,
    loadLogs,
    addRuntimeLog,
    overview?.capabilities.runtime_log_stream,
  ]);

  useEffect(() => {
    if (
      phase !== "connected" ||
      !connection ||
      !overview?.capabilities.runtime_event_stream
    )
      return;
    const controller = new AbortController();
    const initial = window.setTimeout(() => {
      void (async () => {
        while (!controller.signal.aborted) {
          try {
            await consumeSse(
              connection,
              `/spike/events/stream?after=${eventSequence.current}`,
              controller.signal,
              (message) => {
                if (message.id !== undefined) {
                  eventSequence.current = Math.max(
                    eventSequence.current,
                    message.id,
                  );
                }
                if (isControlEvent(message.data))
                  addOperationalEvent(message.data);
                if (message.event !== "log") scheduleRuntimeRefresh();
              },
            );
          } catch (streamError) {
            if (
              streamError instanceof SpikeClientError &&
              streamError.kind === "unauthorized"
            ) {
              setError(streamError.message);
            }
            // Periodic snapshots remain the watchdog while the stream reconnects.
          }
          if (!controller.signal.aborted)
            await reconnectDelay(controller.signal);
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
  ]);

  useEffect(() => {
    if (phase !== "connected" || !connection || !activeGroupTaskKey) return;
    const ids = activeGroupTaskIds;
    let stopped = false;
    let timer: number | undefined;

    const poll = async () => {
      await Promise.all(
        ids.map(async (id) => {
          try {
            const task = await apiFetch<GroupTestTask>(
              connection,
              `/spike/group-tests/${id}`,
            );
            if (!stopped) recordGroupTask(task);
          } catch (pollError) {
            if (!stopped) {
              if (
                pollError instanceof SpikeClientError &&
                pollError.status === 404
              ) {
                // Task evicted from the core; drop it silently.
                setGroupTasks((current) => {
                  const next = { ...current };
                  for (const [group, task] of Object.entries(next)) {
                    if (task.id === id) delete next[group];
                  }
                  return next;
                });
              } else {
                setError(
                  pollError instanceof Error
                    ? pollError.message
                    : "Unable to update group test",
                );
              }
            }
          }
        }),
      );
      if (!stopped) timer = window.setTimeout(() => void poll(), 700);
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
  ]);

  useEffect(
    () => () => {
      if (refreshTimer.current !== null)
        window.clearTimeout(refreshTimer.current);
    },
    [],
  );

  const connect = async (event: FormEvent) => {
    event.preventDefault();
    setAuthError("");
    let normalized: string;
    try {
      normalized = normalizeBaseUrl(baseUrl);
    } catch (urlError) {
      setAuthError(
        urlError instanceof Error ? urlError.message : "Invalid API URL",
      );
      return;
    }
    setPhase("connecting");
    await connectWith({ baseUrl: normalized, secret });
  };

  const disconnect = () => {
    clearConnection();
    setConnection(null);
    setOverview(null);
    setGroupTasks({});
    setProbeResults({});
    setLogs([]);
    setLogStreamState("idle");
    logSequence.current = 0;
    eventSequence.current = 0;
    setPhase("setup");
  };

  /** Keep the setBusy/setError feel of the old BFF `action` helper. */
  const mutate = useCallback(
    async <T,>(key: string, run: () => Promise<T>): Promise<T | null> => {
      setBusy(key);
      setError("");
      try {
        return await run();
      } catch (mutateError) {
        setError(
          mutateError instanceof Error
            ? mutateError.message
            : "Operation failed",
        );
        return null;
      } finally {
        setBusy("");
      }
    },
    [],
  );

  const selectMember = async (group: string, member: string) => {
    if (!connection) return;
    const result = await mutate(`select:${group}:${member}`, () =>
      apiFetch(connection, groupSelectPath(group), {
        method: "PUT",
        body: { member },
      }),
    );
    if (result) await loadOverview(true);
  };

  const resumeAutomaticSelection = async (group: string) => {
    if (!connection) return;
    const result = await mutate(`auto:${group}`, () =>
      apiFetch(connection, groupSelectPath(group), { method: "DELETE" }),
    );
    if (result) await loadOverview(true);
  };

  const testGroup = async (group: string, member?: string) => {
    if (!connection) return;
    const taskBody = { group, ...(member ? { member } : {}) };
    const result = await mutate<GroupTestActionResponse>(
      `test:${group}:${member ?? "*"}`,
      async () => {
        try {
          const task = await apiFetch<GroupTestTask>(
            connection,
            "/spike/group-tests",
            { method: "POST", body: taskBody },
          );
          return { mode: "async", task } satisfies GroupTestActionResponse;
        } catch (startError) {
          if (
            startError instanceof SpikeClientError &&
            startError.status === 404
          ) {
            // Legacy cores expose only the synchronous probe endpoint.
            const result = await apiFetch<{
              ok: boolean;
              results?: ProbeResult[];
            }>(connection, "/spike/groups/test", {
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
    if (result?.mode === "async" && result.task) {
      recordGroupTask(result.task);
      return;
    }
    if (result?.mode === "legacy" && result.results) {
      setProbeResults((current) =>
        fanOutProbeResults(
          current,
          group,
          result.results ?? [],
          member,
          groupsRef.current,
        ),
      );
      await loadOverview(true);
    }
  };

  const cancelGroupTest = async (task: GroupTestTask) => {
    if (!connection) return;
    const result = await mutate<GroupTestTask>(`cancel-test:${task.id}`, () =>
      apiFetch<GroupTestTask>(connection, `/spike/group-tests/${task.id}`, {
        method: "DELETE",
      }),
    );
    if (result) recordGroupTask(result);
  };

  const killConnection = async (id: number) => {
    if (!connection) return;
    if (!window.confirm(`Terminate live connection #${id}?`)) return;
    const result = await mutate(`kill:${id}`, () =>
      apiFetch(connection, `/spike/connections/${id}`, { method: "DELETE" }),
    );
    if (result) await loadOverview(true);
  };

  const reloadRuntime = async () => {
    if (!connection) return;
    const result = await mutate("reload", () =>
      apiFetch(connection, "/spike/reload", { method: "POST" }),
    );
    if (result) await loadOverview();
  };

  const setOutboundMode = async (
    mode: ControlOutboundMode,
    policy?: string,
  ) => {
    if (!connection) return;
    const body: ControlOutboundRequest =
      mode === "global" ? { mode, policy } : { mode };
    const result = await mutate<ControlOutbound>(`outbound:${mode}`, () =>
      apiFetch<ControlOutbound>(connection, "/spike/outbound", {
        method: "PUT",
        body,
      }),
    );
    if (result) await loadOverview(true);
  };

  const refreshProviders = async (
    id?: string,
  ): Promise<ControlProviderRefreshTask | null> => {
    if (!connection) return null;
    return mutate<ControlProviderRefreshTask>(
      id ? `refresh-providers:${id}` : "refresh-providers",
      () =>
        apiFetch<ControlProviderRefreshTask>(
          connection,
          "/spike/provider-refreshes",
          { method: "POST", body: id ? { id } : undefined },
        ),
    );
  };

  if (phase === "boot") {
    return (
      <main className="gate-shell">
        <div className="gate-card loading-card" aria-live="polite">
          <LanguageSwitcher compact />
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
          <LanguageSwitcher compact />
          <Brand />
          <div className="gate-copy">
            <p className="eyebrow">LOCAL MANAGEMENT PLANE</p>
            <h1>Connect to spike</h1>
            <p>
              Enter the Control API address and secret. Your browser talks to
              spike-core directly — nothing is stored on a server.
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
          {authError && <p className="gate-error">{authError}</p>}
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
            onClick={() => setTab("overview")}
          />
          <NavButton
            index="02"
            label="Policy groups"
            active={tab === "groups"}
            onClick={() => setTab("groups")}
          />
          <NavButton
            index="03"
            label="Connections"
            active={tab === "connections"}
            onClick={() => setTab("connections")}
          />
          <NavButton
            index="04"
            label="Diagnostics"
            active={tab === "diagnostics"}
            onClick={() => setTab("diagnostics")}
          />
          <NavButton
            index="05"
            label="Config"
            active={tab === "config"}
            onClick={() => setTab("config")}
          />
          <NavButton
            index="06"
            label="Events"
            active={tab === "events"}
            onClick={() => setTab("events")}
          />
          <NavButton
            index="07"
            label="Runtime logs"
            active={tab === "logs"}
            onClick={() => setTab("logs")}
          />
        </nav>
        <div className="sidebar-foot">
          <LanguageSwitcher />
          <div className={`connection-state ${error ? "is-offline" : ""}`}>
            <span className="status-light" />
            <div>
              <strong>
                {error ? "Runtime unavailable" : "Runtime connected"}
              </strong>
              <small>
                {status?.revision
                  ? `Revision ${status.revision}`
                  : "Awaiting snapshot"}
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
              Updated {overview ? dateTime(overview.fetched_at) : "—"}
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
            <span>{error}</span>
            <button className="button secondary small" onClick={disconnect}>
              Change connection
            </button>
          </div>
        )}

        {!overview ? (
          <EmptyState
            refreshing={refreshing}
            onRetry={() => void loadOverview()}
          />
        ) : tab === "overview" ? (
          <OverviewView
            overview={overview}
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
          />
        ) : tab === "connections" ? (
          <ConnectionsView
            connections={overview.connections}
            busy={busy}
            onKill={killConnection}
          />
        ) : tab === "diagnostics" ? (
          <DiagnosticsView
            connection={connection}
            policies={overview.policies}
            onRuntimeChanged={() => loadOverview(true)}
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
            onNavigate={(target) => setTab(target as Tab)}
          />
        ) : (
          <LogsView
            logs={logs}
            streamState={logStreamState}
            runtimeLogs={overview.capabilities.runtime_logs}
          />
        )}
      </main>
    </div>
  );
}

function EventsView({
  events,
  onNavigate,
}: {
  events: OperationalEvent[];
  onNavigate: (target: string) => void;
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
          <select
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
          {filtered.map((event) => (
            <article
              className={`event-row ${event.severity}`}
              key={event.sequence}
            >
              <time>{dateTime(event.occurred_at_unix_ms, true)}</time>
              <span>{event.category}</span>
              <div>
                <strong>{event.summary || event.kind}</strong>
                <small>{event.kind}</small>
              </div>
              {event.action && (
                <button
                  className="button secondary small"
                  onClick={() => onNavigate(event.action!.target)}
                >
                  {event.action.label}
                </button>
              )}
            </article>
          ))}
          {!filtered.length && (
            <div className="empty-log">
              No operational events match this filter.
            </div>
          )}
        </div>
      </section>
    </div>
  );
}

function Brand() {
  return (
    <div className="brand" aria-label="spike web">
      <span className="brand-mark">S</span>
      <div>
        <strong>SPIKE</strong>
        <small>CONTROL SURFACE</small>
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

function EmptyState({
  refreshing,
  onRetry,
}: {
  refreshing: boolean;
  onRetry: () => void;
}) {
  return (
    <section className="empty-state">
      <p className="eyebrow">NO SNAPSHOT</p>
      <h2>Waiting for spike-core</h2>
      <p>
        Start spike with its Control API enabled, then check the sidecar
        configuration.
      </p>
      <button
        className="button primary"
        onClick={onRetry}
        disabled={refreshing}
      >
        Try again
      </button>
    </section>
  );
}

function OverviewView({
  overview,
  busy,
  connection,
  onSetOutboundMode,
  onRefreshProviders,
  onRuntimeChanged,
}: {
  overview: Overview;
  busy: string;
  connection: ConnectionConfig;
  onSetOutboundMode: (
    mode: ControlOutboundMode,
    policy?: string,
  ) => Promise<void>;
  onRefreshProviders: (
    id?: string,
  ) => Promise<ControlProviderRefreshTask | null>;
  onRuntimeChanged: () => Promise<void>;
}) {
  const { status, connections, metrics } = overview;
  const successful = connections.recent.filter((item) => item.ok).length;
  const successRate = connections.recent.length
    ? Math.round((successful / connections.recent.length) * 100)
    : 100;
  const lifetimeFinished = metrics
    ? metrics.connections.succeeded_total + metrics.connections.failed_total
    : 0;
  const lifetimeSuccessRate =
    metrics && lifetimeFinished
      ? Math.round(
          (metrics.connections.succeeded_total / lifetimeFinished) * 100,
        )
      : 100;
  const policyCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const item of [...connections.live, ...connections.recent]) {
      counts.set(item.policy, (counts.get(item.policy) ?? 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  }, [connections]);
  const outboundPolicies = useMemo(
    () =>
      outboundPolicyNames(
        overview.policies,
        overview.groups.groups,
        overview.outbound?.global_policy,
      ),
    [
      overview.policies,
      overview.groups.groups,
      overview.outbound?.global_policy,
    ],
  );
  const maxPolicy = Math.max(1, ...policyCounts.map(([, count]) => count));

  return (
    <div className="view-stack">
      <section className="runtime-hero">
        <div>
          <div className="live-label">
            <span /> OPERATIONAL SNAPSHOT
          </div>
          <h2>{shortProfile(status.profile)}</h2>
          <p>
            Loaded {dateTime(status.loaded_at_unix)} · revision{" "}
            {status.revision ?? "—"}
          </p>
        </div>
        <div className="hero-revision">
          <small>REVISION</small>
          <strong>{status.revision ?? "—"}</strong>
        </div>
      </section>

      <ProfileBar
        connection={connection}
        status={status}
        onRuntimeChanged={onRuntimeChanged}
      />

      <section className="throughput-strip" aria-label="Live throughput">
        <div>
          <p>DOWNLOAD</p>
          <strong>
            {formatRate(metrics?.traffic?.download_bytes_per_second)}
          </strong>
        </div>
        <div>
          <p>UPLOAD</p>
          <strong>
            {formatRate(metrics?.traffic?.upload_bytes_per_second)}
          </strong>
        </div>
        <small>
          {formatByteCount(metrics?.traffic?.download_bytes_total)} down ·{" "}
          {formatByteCount(metrics?.traffic?.upload_bytes_total)} up lifetime
          {metrics?.traffic?.sampled_at_unix_ms
            ? ` · sampled ${dateTime(metrics.traffic.sampled_at_unix_ms, true)}`
            : ""}
        </small>
      </section>

      <OutboundModePanel
        outbound={overview.outbound}
        policies={outboundPolicies}
        busy={busy}
        available={overview.capabilities.runtime_outbound_mode}
        onSetMode={onSetOutboundMode}
      />

      <section className="metric-grid" aria-label="Runtime metrics">
        <Metric
          label="Live connections"
          value={metrics?.connections.live ?? connections.live.length}
          note={
            metrics
              ? `${metrics.connections.started_total} started since launch`
              : `sequence ${connections.sequence}`
          }
          tone="cyan"
        />
        <Metric
          label={metrics ? "Connection success" : "Recent success"}
          value={`${metrics ? lifetimeSuccessRate : successRate}%`}
          note={
            metrics
              ? `${metrics.connections.failed_total} failed · lifetime`
              : `${connections.recent.length} retained records`
          }
          tone="lime"
        />
        <Metric
          label={metrics ? "DNS cache" : "Policy groups"}
          value={metrics?.dns.cache_entries ?? status.groups}
          note={
            metrics
              ? `${metrics.dns.fake_ip_entries} fake-IP / ${metrics.dns.real_ip_mappings ?? 0} real-IP mappings`
              : `${status.leaves} outbound nodes`
          }
          tone="amber"
        />
        <Metric
          label={metrics ? "Runtime uptime" : "Routing rules"}
          value={
            metrics ? duration(metrics.uptime_seconds * 1000) : status.rules
          }
          note={
            metrics
              ? `started ${dateTime(metrics.started_at_unix)}`
              : status.geoip_loaded
                ? "GEOIP database loaded"
                : "GEOIP database absent"
          }
          tone="violet"
        />
      </section>

      {metrics && (
        <section className="panel runtime-counters">
          <div className="panel-head">
            <div>
              <p className="eyebrow">PROCESS-LOCAL COUNTERS</p>
              <h3>Runtime activity</h3>
            </div>
            <span>revision {metrics.revision}</span>
          </div>
          <dl>
            <div>
              <dt>Connections</dt>
              <dd>
                {metrics.connections.finished_total} finished /{" "}
                {metrics.connections.started_total} started
              </dd>
            </div>
            <div>
              <dt>Kill requests</dt>
              <dd>{metrics.connections.kill_requests_total}</dd>
            </div>
            <div>
              <dt>Events retained</dt>
              <dd>
                {metrics.events.retained} / seq {metrics.events.sequence}
              </dd>
            </div>
            <div>
              <dt>Probe queue</dt>
              <dd>
                {metrics.group_tests.queued} queued /{" "}
                {metrics.group_tests.running} running
              </dd>
            </div>
            <div>
              <dt>Probe outcomes</dt>
              <dd>
                {metrics.group_tests.completed} done /{" "}
                {metrics.group_tests.failed} failed
              </dd>
            </div>
            <div>
              <dt>Cancelled probes</dt>
              <dd>{metrics.group_tests.cancelled}</dd>
            </div>
            <div>
              <dt>Lifetime traffic</dt>
              <dd>
                {formatByteCount(metrics.traffic?.download_bytes_total)} down /{" "}
                {formatByteCount(metrics.traffic?.upload_bytes_total)} up
              </dd>
            </div>
          </dl>
        </section>
      )}

      {metrics?.session_pools && metrics.session_pools.length > 0 && (
        <section className="panel session-pools">
          <div className="panel-head">
            <div>
              <p className="eyebrow">BOUNDED SESSION REUSE</p>
              <h3>Session pools</h3>
            </div>
            <span>{metrics.session_pools.length} pools</span>
          </div>
          <div
            className="session-pool-table"
            role="region"
            aria-label="Session pool metrics"
          >
            <table>
              <thead>
                <tr>
                  <th>Pool</th>
                  <th>Occupancy</th>
                  <th>Active</th>
                  <th>Reuse / miss</th>
                  <th>Created / rebuilt / evicted</th>
                  <th>Failures</th>
                </tr>
              </thead>
              <tbody>
                {metrics.session_pools.map((pool) => (
                  <tr key={pool.name}>
                    <td className="session-pool-name">{pool.name}</td>
                    <td>
                      {pool.keys}/{pool.max_keys} keys · {pool.sessions}{" "}
                      sessions · {pool.max_sessions_per_key}/key
                    </td>
                    <td>{pool.active ?? "—"}</td>
                    <td>
                      {pool.reuses_total} / {pool.misses_total}
                    </td>
                    <td>
                      {pool.created_total} / {pool.rebuilds_total} /{" "}
                      {pool.evictions_total}
                    </td>
                    <td>
                      {pool.failures_total}
                      {pool.last_failure ? ` · ${pool.last_failure}` : ""}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {overview.capabilities.provider_refresh &&
        status.provider_refresh?.enabled && (
          <ProviderRefreshPanel
            refresh={status.provider_refresh}
            busy={busy}
            connection={connection}
            onRefresh={onRefreshProviders}
          />
        )}

      <section className="split-grid">
        <article className="panel">
          <div className="panel-head">
            <div>
              <p className="eyebrow">TRAFFIC DISTRIBUTION</p>
              <h3>Connections by policy</h3>
            </div>
            <span>
              {connections.live.length + connections.recent.length} total
            </span>
          </div>
          <div className="policy-bars">
            {policyCounts.length ? (
              policyCounts.map(([policy, count]) => (
                <div className="policy-bar" key={policy}>
                  <div>
                    <strong>{policy}</strong>
                    <span>{count}</span>
                  </div>
                  <div className="bar-track">
                    <span
                      style={{
                        width: `${Math.max(8, (count / maxPolicy) * 100)}%`,
                      }}
                    />
                  </div>
                </div>
              ))
            ) : (
              <p className="muted-copy">No connection history yet.</p>
            )}
          </div>
        </article>
        <article className="panel runtime-facts">
          <div className="panel-head">
            <div>
              <p className="eyebrow">RUNTIME SHAPE</p>
              <h3>Capture & resolution</h3>
            </div>
          </div>
          <dl>
            <div>
              <dt>Gateway</dt>
              <dd>
                {status.gateway?.forwarding_enabled
                  ? "Forwarding"
                  : "Local only"}
              </dd>
            </div>
            <div>
              <dt>Interfaces</dt>
              <dd>{status.gateway?.interfaces?.join(", ") || "Not exposed"}</dd>
            </div>
            <div>
              <dt>DNS upstreams</dt>
              <dd>{status.dns_servers.length}</dd>
            </div>
            <div>
              <dt>Profile</dt>
              <dd title={status.profile}>{shortProfile(status.profile)}</dd>
            </div>
          </dl>
        </article>
      </section>

      <ConnectionTable
        connections={[...connections.live, ...connections.recent].slice(0, 8)}
        liveIds={new Set(connections.live.map((item) => item.id))}
        compact
      />
    </div>
  );
}

function OutboundModePanel({
  outbound,
  policies,
  busy,
  available,
  onSetMode,
}: {
  outbound: ControlOutbound | null;
  policies: string[];
  busy: string;
  available: boolean;
  onSetMode: (mode: ControlOutboundMode, policy?: string) => Promise<void>;
}) {
  const fallbackPolicy = outbound?.global_policy ?? policies[0] ?? "";
  const [selectedPolicy, setSelectedPolicy] = useState(fallbackPolicy);
  useEffect(() => {
    if (!selectedPolicy || !policies.includes(selectedPolicy)) {
      setSelectedPolicy(fallbackPolicy);
    }
  }, [fallbackPolicy, policies, selectedPolicy]);
  const currentMode = outbound?.mode ?? null;
  const policy = selectedPolicy || fallbackPolicy;
  const settingMode = busy.startsWith("outbound:");
  const disabled = !available || settingMode;
  const choices: RuntimeModeChoice[] = ["rule", "direct", "global"];
  return (
    <section className="panel outbound-mode-panel" aria-label="Outbound mode">
      <div className="panel-head">
        <div>
          <p className="eyebrow">RUNTIME ROUTING MODE</p>
          <h3>Outbound mode</h3>
        </div>
        <span>
          {available
            ? `${outboundModeLabel(currentMode ?? "rule")} mode`
            : "unavailable"}
        </span>
      </div>
      <div className="outbound-mode-controls">
        <div className="outbound-mode-buttons" role="group" aria-label="Mode">
          {choices.map((choice) => {
            const changesGlobalPolicy =
              choice === "global" &&
              currentMode === choice &&
              Boolean(policy) &&
              policy !== outbound?.global_policy;
            return (
              <button
                key={choice}
                className={`button secondary small ${currentMode === choice && !changesGlobalPolicy ? "active" : ""}`}
                disabled={
                  disabled ||
                  (choice === "global" && !policy) ||
                  (currentMode === choice && !changesGlobalPolicy)
                }
                onClick={() =>
                  void onSetMode(
                    choice,
                    choice === "global" ? policy : undefined,
                  )
                }
              >
                {outboundModeLabel(choice)}
              </button>
            );
          })}
        </div>
        <label className="outbound-policy-select">
          <span>Global policy</span>
          <select
            value={policy}
            disabled={disabled || policies.length === 0}
            onChange={(event) => setSelectedPolicy(event.target.value)}
          >
            {policies.length ? (
              policies.map((name) => (
                <option value={name} key={name}>
                  {name}
                </option>
              ))
            ) : (
              <option value="">No policies exposed</option>
            )}
          </select>
        </label>
      </div>
      <p className="muted-copy">
        {available
          ? "Rule mode evaluates the profile, Direct bypasses rules with DIRECT, and Global sends new routing decisions to the selected policy. Existing connections keep their current path."
          : "This core does not expose /spike/outbound yet; upgrade spike-core to switch runtime modes from the dashboard."}
      </p>
    </section>
  );
}

function ProviderRefreshPanel({
  refresh,
  busy,
  connection,
  onRefresh,
}: {
  refresh: ProviderRefreshStatus;
  busy: string;
  connection: ConnectionConfig;
  onRefresh: (id?: string) => Promise<ControlProviderRefreshTask | null>;
}) {
  const [open, setOpen] = useState(false);
  const total = refresh.policy_providers + refresh.ruleset_providers;
  return (
    <>
      <section className="panel provider-refresh-panel">
        <div className="provider-refresh-copy">
          <p className="eyebrow">REMOTE PROVIDERS</p>
          <h3>
            {refresh.refreshing ? "Refresh in progress" : "Provider sources"}
          </h3>
          <p>
            {refresh.policy_providers} policy · {refresh.ruleset_providers}{" "}
            ruleset
            {refresh.last_result ? ` · last ${refresh.last_result}` : ""}
          </p>
        </div>
        <dl>
          <div>
            <dt>Attempts</dt>
            <dd>{refresh.attempts_total}</dd>
          </div>
          <div>
            <dt>Successful</dt>
            <dd>{refresh.successes_total}</dd>
          </div>
          <div>
            <dt>Failed</dt>
            <dd>{refresh.failures_total}</dd>
          </div>
          <div>
            <dt>Next attempt</dt>
            <dd>
              {refresh.next_attempt_unix
                ? dateTime(refresh.next_attempt_unix)
                : "Manual"}
            </dd>
          </div>
        </dl>
        <button
          className="button secondary"
          onClick={() => setOpen(true)}
          disabled={total < 1 && !refresh.enabled}
        >
          External resources
        </button>
      </section>
      {open && (
        <ExternalResourcesDialog
          busy={busy}
          connection={connection}
          onClose={() => setOpen(false)}
          onRefresh={onRefresh}
        />
      )}
    </>
  );
}

function ExternalResourcesDialog({
  busy,
  connection,
  onClose,
  onRefresh,
}: {
  busy: string;
  connection: ConnectionConfig;
  onClose: () => void;
  onRefresh: (id?: string) => Promise<ControlProviderRefreshTask | null>;
}) {
  const [providers, setProviders] = useState<ExternalProvider[]>([]);
  const [refreshing, setRefreshing] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notReadyOnly, setNotReadyOnly] = useState(false);
  const [rowBusy, setRowBusy] = useState("");
  const taskStorageKey = `spike.eui.provider-refresh-task:${connection.baseUrl}`;
  const [taskId, setTaskId] = useState<number | null>(() => {
    try {
      const value = Number(window.localStorage.getItem(taskStorageKey));
      return Number.isSafeInteger(value) && value > 0 ? value : null;
    } catch {
      return null;
    }
  });
  const [task, setTask] = useState<ControlProviderRefreshTask | null>(null);
  // Force relative-time labels to recompute after a successful update.
  const [clock, setClock] = useState(0);

  const loadProviders = useCallback(async () => {
    setError("");
    try {
      const data = await apiFetch<ControlProviders>(
        connection,
        "/spike/providers",
      );
      setProviders(data.providers);
      setRefreshing(data.refreshing);
      setClock(Date.now());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load providers");
    } finally {
      setLoading(false);
    }
  }, [connection]);

  useEffect(() => {
    // The fetch is async; setState runs in callbacks, not synchronously in
    // the effect body. The compiler rule cannot see through the promise.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void loadProviders();
  }, [loadProviders]);

  useEffect(() => {
    if (taskId == null) return;
    let cancelled = false;
    let timer = 0;
    const pollTask = async () => {
      try {
        const next = await apiFetch<ControlProviderRefreshTask>(
          connection,
          `/spike/provider-refreshes/${taskId}`,
        );
        if (cancelled) return;
        setTask(next);
        setRefreshing(next.status === "running");
        if (next.status === "running") {
          timer = window.setTimeout(pollTask, 800);
          return;
        }
        window.localStorage.removeItem(taskStorageKey);
        setTaskId(null);
        if (next.status === "failed")
          setError(next.error ?? "Provider refresh failed");
        await loadProviders();
      } catch (err) {
        if (cancelled) return;
        window.localStorage.removeItem(taskStorageKey);
        setTaskId(null);
        setRefreshing(false);
        setError(err instanceof Error ? err.message : "Provider task failed");
      }
    };
    void pollTask();
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [connection, loadProviders, taskId, taskStorageKey]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const visible = notReadyOnly
    ? providers.filter((provider) => provider.status !== "ready")
    : providers;

  const runRefresh = async (id?: string) => {
    const key = id ?? "*";
    setRowBusy(key);
    try {
      const started = await onRefresh(id);
      if (!started) return;
      setTask(started);
      setTaskId(started.id);
      setRefreshing(true);
      window.localStorage.setItem(taskStorageKey, String(started.id));
    } finally {
      setRowBusy("");
    }
  };

  const refreshingAll =
    busy === "refresh-providers" ||
    refreshing ||
    task?.status === "running" ||
    rowBusy === "*";
  // Touch so relative "Last updated" strings recompute after Update.
  void clock;

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        className="modal-card external-resources-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="external-resources-title"
      >
        <header className="modal-header">
          <div>
            <h2 id="external-resources-title">External resources</h2>
            <p>Load resources from other files or URLs</p>
          </div>
        </header>

        <div className="external-resources-table-wrap">
          {task && (
            <p
              className={`diagnostic-feedback${task.status === "failed" ? " is-error" : ""}`}
            >
              Refresh task #{task.id}: {task.status}
              {task.provider_id ? ` · ${task.provider_id}` : " · all providers"}
              {task.error ? ` · ${task.error}` : ""}
            </p>
          )}
          {loading ? (
            <p className="muted-copy">Loading providers…</p>
          ) : error ? (
            <p className="form-error">{error}</p>
          ) : (
            <table className="external-resources-table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Last updated</th>
                  <th>Path</th>
                  <th>Status</th>
                  <th aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {visible.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="muted-copy">
                      {notReadyOnly
                        ? "All listed resources are ready."
                        : "No external resources configured."}
                    </td>
                  </tr>
                ) : (
                  visible.map((provider) => (
                    <tr key={provider.id}>
                      <td className="provider-type">
                        {providerTypeLabel(provider.type)}
                      </td>
                      <td
                        className="provider-updated"
                        title={
                          provider.last_updated_unix
                            ? absoluteTime(provider.last_updated_unix)
                            : "Not cached yet"
                        }
                      >
                        {provider.last_updated_unix ? (
                          <>
                            <span>
                              {relativeTime(provider.last_updated_unix)}
                            </span>
                            <span className="provider-updated-abs">
                              {absoluteTime(provider.last_updated_unix)}
                            </span>
                          </>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td className="provider-path" title={provider.source}>
                        {provider.source}
                      </td>
                      <td>
                        <span
                          className={`provider-status status-${provider.status}`}
                          tabIndex={0}
                          data-tooltip={providerStatusTooltip(provider)}
                        >
                          {providerStatusLabel(provider.status)}
                        </span>
                      </td>
                      <td className="provider-actions">
                        <button
                          type="button"
                          className="button secondary small"
                          disabled={
                            refreshingAll ||
                            rowBusy === provider.id ||
                            busy.startsWith("refresh-providers")
                          }
                          onClick={() => void runRefresh(provider.id)}
                        >
                          {rowBusy === provider.id ? "…" : "Update"}
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          )}
        </div>

        <footer className="modal-footer">
          <label className="visibility-toggle">
            <input
              type="checkbox"
              checked={notReadyOnly}
              onChange={(event) => setNotReadyOnly(event.target.checked)}
            />
            <span>Show not-ready only</span>
          </label>
          <div className="modal-footer-actions">
            <button
              type="button"
              className="button secondary"
              disabled={
                refreshingAll ||
                providers.length === 0 ||
                busy.startsWith("refresh-providers")
              }
              onClick={() => void runRefresh()}
            >
              {refreshingAll ? "Updating…" : "Update all"}
            </button>
            <button type="button" className="button" onClick={onClose}>
              Done
            </button>
          </div>
        </footer>
      </div>
    </div>
  );
}

function providerTypeLabel(type: string) {
  if (type === "policy-group") return "POLICY-GROUP";
  if (type === "ruleset") return "RULESET";
  return type.toUpperCase();
}

function providerStatusLabel(status: string) {
  if (status === "ready") return "Ready";
  if (status === "missing") return "Missing";
  if (status === "refreshing") return "Updating";
  return status;
}

function providerStatusTooltip(provider: ExternalProvider) {
  const lines = [
    `Status: ${providerStatusLabel(provider.status)}`,
    `Type: ${providerTypeLabel(provider.type)}`,
    `Source: ${provider.source_kind}`,
    `Path: ${provider.source}`,
  ];
  if (provider.group) lines.push(`Group: ${provider.group}`);
  lines.push(
    `Last updated: ${
      provider.last_updated_unix
        ? absoluteTime(provider.last_updated_unix)
        : "never"
    }`,
  );
  lines.push(
    `Update interval: ${formatInterval(provider.update_interval_seconds)}`,
  );
  return lines.join("\n");
}

function formatInterval(seconds: number) {
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}m`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)}h`;
  return `${Math.round(seconds / 86400)}d`;
}

function absoluteTime(unixSeconds: number) {
  return new Date(unixSeconds * 1000).toLocaleString();
}

function relativeTime(unixSeconds: number) {
  const delta = Math.max(0, Math.floor(Date.now() / 1000) - unixSeconds);
  if (delta < 60) return "just now";
  if (delta < 3600) {
    const minutes = Math.floor(delta / 60);
    return `${minutes} minute${minutes === 1 ? "" : "s"} ago`;
  }
  if (delta < 86400) {
    const hours = Math.floor(delta / 3600);
    return `${hours} hour${hours === 1 ? "" : "s"} ago`;
  }
  const days = Math.floor(delta / 86400);
  return `${days} day${days === 1 ? "" : "s"} ago`;
}

function Metric({
  label,
  value,
  note,
  tone,
}: {
  label: string;
  value: string | number;
  note: string;
  tone: string;
}) {
  return (
    <article className={`metric-card tone-${tone}`}>
      <span className="metric-accent" />
      <p>{label}</p>
      <strong>{value}</strong>
      <small>{note}</small>
    </article>
  );
}

function policyGroupDomId(name: string) {
  return `policy-group-${encodeURIComponent(name)}`;
}

type HiddenGroupsMode = "hide" | "smart" | "show";
type GroupExpandMode = "smart" | "expand-all" | "collapse-all" | "remember";

const HIDDEN_GROUPS_MODE_KEY = "spike.eui.hidden-groups-mode";
const GROUP_EXPAND_MODE_KEY = "spike.eui.group-expand-mode";
const GROUP_EXPAND_STATES_KEY = "spike.eui.group-expand-states";

function storedChoice<T extends string>(
  key: string,
  allowed: readonly T[],
  fallback: T,
): T {
  try {
    const value = window.localStorage.getItem(key) as T | null;
    return value && allowed.includes(value) ? value : fallback;
  } catch {
    return fallback;
  }
}

function storedExpandStates(): Record<string, boolean> {
  try {
    const value = JSON.parse(
      window.localStorage.getItem(GROUP_EXPAND_STATES_KEY) ?? "{}",
    ) as unknown;
    if (!value || typeof value !== "object" || Array.isArray(value)) return {};
    return Object.fromEntries(
      Object.entries(value).filter(
        (entry): entry is [string, boolean] => typeof entry[1] === "boolean",
      ),
    );
  } catch {
    return {};
  }
}

function persistChoice(key: string, value: string) {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Private browsing or a locked-down webview may reject persistence.
  }
}

function persistExpandStates(states: Record<string, boolean>) {
  try {
    window.localStorage.setItem(
      GROUP_EXPAND_STATES_KEY,
      JSON.stringify(states),
    );
  } catch {
    // Keep the in-memory interaction functional when storage is unavailable.
  }
}

function selectedGroupMember(group?: Group): string {
  return (group?.override_member || group?.selected || "").trim();
}

function groupsForHiddenMode(groups: Group[], mode: HiddenGroupsMode): Group[] {
  if (mode === "show") return groups;
  const byName = new Map(groups.map((group) => [group.name, group]));
  const visible = new Set(
    groups.filter((group) => !group.hidden).map((group) => group.name),
  );
  if (mode === "smart") {
    const queue = [...visible];
    while (queue.length > 0) {
      const selected = selectedGroupMember(byName.get(queue.pop()!));
      const child = byName.get(selected);
      if (!child?.hidden || visible.has(child.name)) continue;
      visible.add(child.name);
      queue.push(child.name);
    }
  }
  return groups.filter((group) => visible.has(group.name));
}

function groupsForSearch(groups: Group[], search: string): Group[] {
  const needle = search.trim().toLocaleLowerCase();
  if (!needle) return groups;
  return groups.flatMap((group) => {
    if (group.name.toLocaleLowerCase().includes(needle)) return [group];
    const members = group.members.filter((member) =>
      member.toLocaleLowerCase().includes(needle),
    );
    if (members.length === 0) return [];
    return [
      {
        ...group,
        members,
        member_info: group.member_info?.filter((info) =>
          members.includes(info.name),
        ),
      },
    ];
  });
}

function GroupsView({
  groups,
  probeResults,
  tasks,
  busy,
  onSelect,
  onAuto,
  onTest,
  onCancel,
}: {
  groups: Group[];
  probeResults: Record<string, ProbeResult[]>;
  tasks: Record<string, GroupTestTask>;
  busy: string;
  onSelect: (group: string, member: string) => Promise<void>;
  onAuto: (group: string) => Promise<void>;
  onTest: (group: string, member?: string) => Promise<void>;
  onCancel: (task: GroupTestTask) => Promise<void>;
}) {
  const [hiddenMode, setHiddenMode] = useState<HiddenGroupsMode>(() =>
    storedChoice(HIDDEN_GROUPS_MODE_KEY, ["hide", "smart", "show"], "hide"),
  );
  const [expandMode, setExpandMode] = useState<GroupExpandMode>(() =>
    storedChoice(
      GROUP_EXPAND_MODE_KEY,
      ["smart", "expand-all", "collapse-all", "remember"],
      "smart",
    ),
  );
  const [search, setSearch] = useState("");
  const [focusRequest, setFocusRequest] = useState<{
    name: string;
    token: number;
  } | null>(null);
  const [activeJump, setActiveJump] = useState<string | null>(null);
  const toolbarRef = useRef<HTMLElement>(null);
  const hiddenCount = groups.filter((group) => group.hidden === true).length;
  const hiddenFilteredGroups = groupsForHiddenMode(groups, hiddenMode);
  const visibleGroups = groupsForSearch(hiddenFilteredGroups, search);

  const updateHiddenMode = (mode: HiddenGroupsMode) => {
    setHiddenMode(mode);
    persistChoice(HIDDEN_GROUPS_MODE_KEY, mode);
  };
  const updateExpandMode = (mode: GroupExpandMode) => {
    setExpandMode(mode);
    persistChoice(GROUP_EXPAND_MODE_KEY, mode);
  };

  // Keep card scroll offset in sync with the sticky toolbar height so jumps
  // and free scrolling never hide a group header under the chip bar.
  useEffect(() => {
    const toolbar = toolbarRef.current;
    if (!toolbar) return;

    const applyOffset = () => {
      const height = Math.ceil(toolbar.getBoundingClientRect().height);
      document.documentElement.style.setProperty(
        "--group-toolbar-offset",
        `${height + 12}px`,
      );
    };

    applyOffset();
    const observer = new ResizeObserver(applyOffset);
    observer.observe(toolbar);
    return () => {
      observer.disconnect();
      document.documentElement.style.removeProperty("--group-toolbar-offset");
    };
  }, [visibleGroups.length, hiddenMode, search]);

  const jumpToGroup = (name: string) => {
    setActiveJump(name);
    // Fresh token: scroll/expand runs exactly once per click, never on poll.
    // Event-handler timestamp; the purity rule flags Date.now() anywhere.
    // eslint-disable-next-line react-hooks/purity
    setFocusRequest({ name, token: Date.now() });
  };

  return (
    <div className="groups-view">
      <section
        className="group-toolbar"
        aria-label="Group visibility"
        ref={toolbarRef}
      >
        <div className="group-toolbar-top">
          <div>
            <strong>Policy groups</strong>
            <span>
              {visibleGroups.length} shown
              {hiddenCount > 0 ? ` · ${hiddenCount} hidden by profile` : ""}
            </span>
          </div>
          <div className="group-toolbar-controls">
            <label>
              <span>Search</span>
              <input
                type="search"
                value={search}
                placeholder="Group or member"
                onChange={(event) => setSearch(event.target.value)}
              />
            </label>
            <label>
              <span>Hidden</span>
              <select
                value={hiddenMode}
                disabled={hiddenCount === 0}
                onChange={(event) =>
                  updateHiddenMode(event.target.value as HiddenGroupsMode)
                }
              >
                <option value="hide">Hide</option>
                <option value="smart">Smart</option>
                <option value="show">Show all</option>
              </select>
            </label>
            <label>
              <span>Expand</span>
              <select
                value={expandMode}
                onChange={(event) =>
                  updateExpandMode(event.target.value as GroupExpandMode)
                }
              >
                <option value="smart">Smart</option>
                <option value="expand-all">Expand all</option>
                <option value="collapse-all">Collapse all</option>
                <option value="remember">Remember</option>
              </select>
            </label>
          </div>
        </div>
        {visibleGroups.length > 0 && (
          <nav className="group-jump-list" aria-label="Jump to policy group">
            {visibleGroups.map((group) => (
              <button
                key={group.name}
                type="button"
                className={`group-jump-item${
                  activeJump === group.name ? " is-active" : ""
                }${group.hidden ? " is-hidden" : ""}`}
                title={
                  group.selected
                    ? `${group.name} · ${group.selected}`
                    : group.name
                }
                onClick={() => jumpToGroup(group.name)}
              >
                <span className="group-jump-name">{group.name}</span>
                {group.selected && (
                  <span className="group-jump-selected">{group.selected}</span>
                )}
              </button>
            ))}
          </nav>
        )}
      </section>
      <GroupGrid
        groups={visibleGroups}
        allGroups={groups}
        probeResults={probeResults}
        tasks={tasks}
        busy={busy}
        focusRequest={focusRequest}
        expandMode={expandMode}
        searchActive={search.trim().length > 0}
        onExpandModeChange={updateExpandMode}
        onSelect={onSelect}
        onAuto={onAuto}
        onTest={onTest}
        onCancel={onCancel}
        emptyMessage={
          search.trim()
            ? "No policy group or member matches this search."
            : hiddenCount > 0
              ? "No policy groups are visible in this hidden-group mode."
              : "No policy groups in the active profile."
        }
      />
    </div>
  );
}

function GroupGrid({
  groups,
  allGroups,
  probeResults,
  tasks,
  busy,
  focusRequest,
  expandMode,
  searchActive,
  onExpandModeChange,
  onSelect,
  onAuto,
  onTest,
  onCancel,
  emptyMessage,
}: {
  groups: Group[];
  /** Full profile groups (including hidden) for nested member result lookup. */
  allGroups: Group[];
  probeResults: Record<string, ProbeResult[]>;
  tasks: Record<string, GroupTestTask>;
  busy: string;
  focusRequest: { name: string; token: number } | null;
  expandMode: GroupExpandMode;
  searchActive: boolean;
  onExpandModeChange: (mode: GroupExpandMode) => void;
  onSelect: (group: string, member: string) => Promise<void>;
  onAuto: (group: string) => Promise<void>;
  onTest: (group: string, member?: string) => Promise<void>;
  onCancel: (task: GroupTestTask) => Promise<void>;
  emptyMessage: string;
}) {
  const [expandedGroups, setExpandedGroups] =
    useState<Record<string, boolean>>(storedExpandStates);
  const [highlightedGroup, setHighlightedGroup] = useState<string | null>(null);
  const gridRef = useRef<HTMLDivElement>(null);
  const groupLayoutKey = groups.map((group) => group.name).join("\u0000");
  const focusToken = focusRequest?.token ?? null;
  const focusName = focusRequest?.name ?? null;

  useEffect(() => {
    // Depend only on the click token — never on `groups`/poll snapshots,
    // otherwise free scrolling gets yanked back to the last jump target.
    if (focusToken == null || !focusName) return;

    // Force open: jump always expands the group body (`hidden={!expanded}`).
    // Intentional derived-state sync driven by a token change; the compiler
    // rule cannot model the focusRequest -> expanded dependency.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setExpandedGroups((current) => ({
      ...current,
      [focusName]: true,
    }));
    // Highlight only after scroll settles — never during motion.
    setHighlightedGroup(null);

    let cancelled = false;
    let highlightStart = 0;
    let highlightTimer = 0;
    let scrollFallbackTimer = 0;
    let onScrollEnd: (() => void) | null = null;

    const startHighlight = () => {
      if (cancelled) return;
      // Retrigger CSS flash even when jumping to the same group again.
      setHighlightedGroup(null);
      highlightStart = window.requestAnimationFrame(() => {
        if (!cancelled) setHighlightedGroup(focusName);
      });
      // Match group-card-locate (0.45s): hold ~0.2s then fade out.
      highlightTimer = window.setTimeout(() => {
        setHighlightedGroup((current) =>
          current === focusName ? null : current,
        );
      }, 450);
    };

    const scrollToGroup = () => {
      if (cancelled) return;
      const card = document.getElementById(policyGroupDomId(focusName));
      if (!card) {
        startHighlight();
        return;
      }
      const toolbar = document.querySelector(".group-toolbar");
      const offset =
        (toolbar instanceof HTMLElement
          ? toolbar.getBoundingClientRect().height
          : 0) + 12;
      const top = Math.max(
        0,
        window.scrollY + card.getBoundingClientRect().top - offset,
      );
      const distance = Math.abs(window.scrollY - top);

      // Already in place: flash immediately.
      if (distance < 2) {
        startHighlight();
        return;
      }

      onScrollEnd = () => {
        onScrollEnd = null;
        window.clearTimeout(scrollFallbackTimer);
        startHighlight();
      };
      window.addEventListener("scrollend", onScrollEnd, { once: true });
      // Fallback when scrollend is missing or never fires.
      scrollFallbackTimer = window.setTimeout(
        () => {
          if (onScrollEnd) {
            window.removeEventListener("scrollend", onScrollEnd);
            onScrollEnd = null;
          }
          startHighlight();
        },
        Math.min(900, 280 + distance * 0.4),
      );

      window.scrollTo({ top, behavior: "smooth" });
    };

    // Expand paint → masonry ResizeObserver layout → then scroll once.
    const scrollTimer = window.setTimeout(scrollToGroup, 120);

    return () => {
      cancelled = true;
      window.cancelAnimationFrame(highlightStart);
      window.clearTimeout(scrollTimer);
      window.clearTimeout(scrollFallbackTimer);
      window.clearTimeout(highlightTimer);
      if (onScrollEnd) {
        window.removeEventListener("scrollend", onScrollEnd);
        onScrollEnd = null;
      }
    };
  }, [focusToken, focusName]);

  useEffect(() => {
    const grid = gridRef.current;
    if (!grid) return;

    let animationFrame = 0;
    const cards = Array.from(
      grid.querySelectorAll<HTMLElement>(":scope > .group-card"),
    );

    const layout = () => {
      animationFrame = 0;
      if (!cards.length) {
        grid.classList.remove("masonry-ready");
        grid.style.removeProperty("height");
        return;
      }

      const gridStyle = getComputedStyle(grid);
      const configuredColumns = Number.parseInt(
        gridStyle.getPropertyValue("--group-columns"),
        10,
      );
      const columns = Math.max(
        1,
        Math.min(
          cards.length,
          Number.isFinite(configuredColumns) ? configuredColumns : 1,
        ),
      );
      const gap =
        Number.parseFloat(gridStyle.getPropertyValue("--group-gap")) || 14;
      const top = Number.parseFloat(gridStyle.paddingTop) || 0;
      const cardWidth = (grid.clientWidth - gap * (columns - 1)) / columns;

      for (const card of cards) {
        card.style.width = `${cardWidth}px`;
      }

      const columnHeights = Array.from({ length: columns }, () => top);
      for (const card of cards) {
        const shortestHeight = Math.min(...columnHeights);
        const column = columnHeights.indexOf(shortestHeight);
        const x = column * (cardWidth + gap);
        const y = columnHeights[column];
        card.style.transform = `translate3d(${x}px, ${y}px, 0)`;
        columnHeights[column] = y + card.getBoundingClientRect().height + gap;
      }

      grid.style.height = `${Math.max(...columnHeights) - gap}px`;
      grid.classList.add("masonry-ready");
    };

    const scheduleLayout = () => {
      if (animationFrame) cancelAnimationFrame(animationFrame);
      animationFrame = requestAnimationFrame(layout);
    };
    const resizeObserver = new ResizeObserver(scheduleLayout);
    resizeObserver.observe(grid);
    for (const card of cards) resizeObserver.observe(card);
    scheduleLayout();

    return () => {
      if (animationFrame) cancelAnimationFrame(animationFrame);
      resizeObserver.disconnect();
      grid.classList.remove("masonry-ready");
      grid.style.removeProperty("height");
      for (const card of cards) {
        card.style.removeProperty("transform");
        card.style.removeProperty("width");
      }
    };
  }, [groupLayoutKey]);

  return (
    <div className="group-grid" ref={gridRef}>
      {groups.map((group) => {
        const automatic = ["url-test", "fallback", "smart"].includes(
          group.kind,
        );
        const selectionBasis = groupSelectionBasisLabel(group.selection_basis);
        const canSelect = [
          "select",
          "other",
          "url-test",
          "fallback",
          "smart",
        ].includes(group.kind);
        const selectionBusy =
          busy.startsWith(`select:${group.name}:`) ||
          busy === `auto:${group.name}`;
        const expanded = searchActive
          ? true
          : expandMode === "expand-all"
            ? true
            : expandMode === "collapse-all"
              ? false
              : expandMode === "remember"
                ? (expandedGroups[group.name] ?? group.members.length <= 8)
                : group.members.length <= 8;
        const resultMap = new Map(
          (probeResults[group.name] ?? []).map((result) => [
            result.member,
            result,
          ]),
        );
        const task = tasks[group.name];
        const taskActive = task && !isTerminalGroupTest(task.status);
        const progress = task?.total
          ? Math.min(100, Math.round((task.completed / task.total) * 100))
          : 0;
        return (
          <article
            className={`group-card ${expanded ? "expanded" : "collapsed"}${
              highlightedGroup === group.name ? " is-highlighted" : ""
            }`}
            id={policyGroupDomId(group.name)}
            key={group.name}
          >
            <header>
              <button
                className="group-summary"
                type="button"
                aria-expanded={expanded}
                aria-controls={`group-members-${group.name}`}
                onClick={() => {
                  const next = { ...expandedGroups, [group.name]: !expanded };
                  setExpandedGroups(next);
                  persistExpandStates(next);
                  if (expandMode !== "remember") onExpandModeChange("remember");
                }}
              >
                <span className="group-chevron" aria-hidden="true" />
                <div className="group-heading">
                  <div className="group-title-line">
                    <h2>{group.name}</h2>
                    <div className="group-badges">
                      <span className="kind-badge">
                        {formatMemberType(group.kind)}
                      </span>
                      {group.override_member && (
                        <span className="override-badge">override</span>
                      )}
                      {group.hidden && (
                        <span className="hidden-badge">hidden</span>
                      )}
                    </div>
                  </div>
                  <p className="group-current">
                    <strong title={group.selected ?? undefined}>
                      {group.selected ?? "No active member"}
                    </strong>
                    {selectionBasis && <span>{selectionBasis}</span>}
                    <span>{group.members.length} members</span>
                  </p>
                </div>
              </button>
              <div className="group-header-actions">
                {task && (
                  <div
                    className={`group-test-inline task-${task.status}`}
                    title={
                      task.error ??
                      (task.cancel_requested
                        ? "Cancellation requested"
                        : task.member
                          ? `Testing ${task.member}`
                          : isTerminalGroupTest(task.status)
                            ? task.result_ok === false
                              ? "Completed with probe failures"
                              : "Probe task finished"
                            : "Testing all members")
                    }
                  >
                    <span className="task-status">{task.status}</span>
                    <span className="group-test-count">
                      {task.completed}/{task.total}
                    </span>
                    <div
                      className="group-test-track"
                      role="progressbar"
                      aria-label={`Group test ${task.status}`}
                      aria-valuemin={0}
                      aria-valuemax={task.total}
                      aria-valuenow={task.completed}
                    >
                      <span style={{ width: `${progress}%` }} />
                    </div>
                    {taskActive && !task.cancel_requested && (
                      <button
                        type="button"
                        className="probe-button cancel-probe"
                        onClick={() => void onCancel(task)}
                        disabled={busy === `cancel-test:${task.id}`}
                      >
                        {busy === `cancel-test:${task.id}` ? "…" : "✕"}
                      </button>
                    )}
                  </div>
                )}
                <button
                  className="button secondary small"
                  onClick={() => void onTest(group.name)}
                  disabled={
                    Boolean(taskActive) ||
                    busy.startsWith(`test:${group.name}:`)
                  }
                >
                  {busy === `test:${group.name}:*` ? "Testing…" : "Test all"}
                </button>
              </div>
            </header>
            <div
              className="group-body"
              id={`group-members-${group.name}`}
              hidden={!expanded}
            >
              <div className="member-list">
                {group.members.map((member, memberIndex) => {
                  const result = resolveMemberProbeResult(
                    member,
                    resultMap,
                    allGroups,
                    probeResults,
                  );
                  const info =
                    group.member_info?.find((entry) => entry.name === member) ??
                    group.member_info?.[memberIndex];
                  const typeLabel = memberTypeLabel(info);
                  const testedAt = info?.last_test_at_unix_ms
                    ? dateTime(info.last_test_at_unix_ms, true)
                    : null;
                  const overridden = group.override_member === member;
                  const active = group.selected === member;
                  const testing = busy === `test:${group.name}:${member}`;
                  const selecting = busy === `select:${group.name}:${member}`;
                  const latencyLabel =
                    result?.ok === false
                      ? "F"
                      : result?.latency_ms != null
                        ? `${result.latency_ms}`
                        : null;
                  const lastResultTitle =
                    latencyLabel != null
                      ? `Last result: ${latencyLabel}${result?.ok === false ? "" : " ms"}${testedAt ? ` · ${testedAt}` : ""} — click to retest`
                      : "Test latency";
                  return (
                    <div
                      className={`member-row ${active ? "selected" : ""} ${overridden ? "overridden" : ""} ${canSelect && !selectionBusy ? "clickable" : ""}`}
                      key={member}
                      role={canSelect ? "button" : undefined}
                      tabIndex={canSelect && !selectionBusy ? 0 : undefined}
                      aria-pressed={
                        canSelect ? active || overridden : undefined
                      }
                      aria-label={
                        canSelect ? `Use ${member} in ${group.name}` : member
                      }
                      onClick={() => {
                        if (!canSelect || selectionBusy) return;
                        if (automatic ? overridden : active) return;
                        void onSelect(group.name, member);
                      }}
                      onKeyDown={(event) => {
                        if (!canSelect || selectionBusy) return;
                        if (event.key !== "Enter" && event.key !== " ") return;
                        event.preventDefault();
                        if (automatic ? overridden : active) return;
                        void onSelect(group.name, member);
                      }}
                    >
                      <div className="member-name">
                        <strong title={member}>{member}</strong>
                      </div>
                      <div className="member-meta">
                        {typeLabel ? (
                          <span className="member-type" title={typeLabel}>
                            {typeLabel}
                          </span>
                        ) : (
                          <span className="member-type member-type-empty" />
                        )}
                        <div
                          className="member-meta-right"
                          onClick={(event) => event.stopPropagation()}
                          onKeyDown={(event) => event.stopPropagation()}
                        >
                          {automatic && (
                            <button
                              type="button"
                              className={`icon-button pin-button ${overridden ? "pinned" : ""}`}
                              onClick={() => {
                                if (selectionBusy) return;
                                if (overridden) {
                                  void onAuto(group.name);
                                } else {
                                  void onSelect(group.name, member);
                                }
                              }}
                              disabled={selectionBusy || selecting}
                              aria-label={
                                overridden ? `Unpin ${member}` : `Pin ${member}`
                              }
                              aria-pressed={overridden}
                              title={
                                overridden ? "Unpin override" : "Pin override"
                              }
                            >
                              {selecting ? "…" : "📌"}
                            </button>
                          )}
                          <button
                            type="button"
                            className={[
                              "icon-button",
                              "test-button",
                              testing ? "testing" : "",
                              latencyLabel != null
                                ? `has-result ${result?.ok === false ? "latency-failed" : latencyClass(result?.latency_ms)}`
                                : "",
                            ]
                              .filter(Boolean)
                              .join(" ")}
                            onClick={() => void onTest(group.name, member)}
                            disabled={Boolean(taskActive) || testing}
                            aria-label={
                              latencyLabel != null
                                ? `Retest ${member} (last ${latencyLabel}${result?.ok === false ? "" : " ms"})`
                                : `Test ${member}`
                            }
                            title={result?.error ?? lastResultTitle}
                          >
                            {testing
                              ? "…"
                              : latencyLabel != null
                                ? latencyLabel
                                : "⚡"}
                          </button>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </article>
        );
      })}
      {!groups.length && <div className="empty-inline">{emptyMessage}</div>}
    </div>
  );
}

function ConnectionsView({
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

function ConnectionTable({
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
        <span>{connections.length} records</span>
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
                    <span className="policy-pill">{item.policy}</span>
                    {item.decision_trace && (
                      <details>
                        <summary className="mono subtle">
                          {item.decision_trace.route.policy_chain.join(" → ")}
                        </summary>
                        <small className="mono">
                          rule {item.decision_trace.rule}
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
                    <span
                      className={`result ${live ? "live" : item.ok ? "ok" : "failed"}`}
                    >
                      <i />
                      {live ? "live" : item.ok ? "complete" : "failed"}
                    </span>
                  </td>
                  {onKill && (
                    <td>
                      {live && (
                        <button
                          className="kill-button"
                          onClick={() => void onKill(item.id)}
                          disabled={
                            busy === `kill:${item.id}` || item.kill_requested
                          }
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

function DiagnosticsView({
  connection,
  policies,
  onRuntimeChanged,
}: {
  connection: ConnectionConfig;
  policies: ControlPolicies | null;
  onRuntimeChanged: () => Promise<void>;
}) {
  const [routeForm, setRouteForm] = useState({
    host: "",
    port: "443",
    protocol: "TCP",
    sourceIp: "",
    inPort: "",
    destinationIp: "",
    userAgent: "",
    url: "",
  });
  const [routeResult, setRouteResult] = useState<RouteExplanation | null>(null);
  const [routeBusy, setRouteBusy] = useState(false);
  const [routeError, setRouteError] = useState("");
  const [dnsName, setDnsName] = useState("");
  const [dnsType, setDnsType] = useState<"A" | "AAAA">("A");
  const [dnsClientMode, setDnsClientMode] = useState(false);
  const [dnsResult, setDnsResult] = useState<DnsQueryResult | null>(null);
  const [dnsBusy, setDnsBusy] = useState<
    "" | "query" | "flush" | "cache" | "delay"
  >("");
  const [dnsError, setDnsError] = useState("");
  const [dnsNotice, setDnsNotice] = useState("");
  const [dnsCache, setDnsCache] = useState<ControlDnsCache | null>(null);
  const [dnsDelay, setDnsDelay] = useState<ControlDnsDelay | null>(null);
  const [probeUrl, setProbeUrl] = useState("http://127.0.0.1:9/");
  const [probeSelected, setProbeSelected] = useState<string[]>([]);
  const [probeBusy, setProbeBusy] = useState(false);
  const [probeError, setProbeError] = useState("");
  const [probeResults, setProbeResults] = useState<ControlPolicyProbe | null>(
    null,
  );
  const policyNames = (policies?.policies ?? []).map((policy) => policy.name);

  const explainRoute = async (event: FormEvent) => {
    event.preventDefault();
    setRouteBusy(true);
    setRouteError("");
    let context: RouteContext;
    try {
      // Client-side validation mirrors the old BFF's 400 behavior and runs
      // before any request leaves the browser.
      context = routeExplainRequest({
        host: routeForm.host,
        port: Number(routeForm.port),
        protocol: routeForm.protocol,
        ...(routeForm.sourceIp ? { source_ip: routeForm.sourceIp } : {}),
        ...(routeForm.inPort ? { in_port: Number(routeForm.inPort) } : {}),
        ...(routeForm.destinationIp
          ? { destination_ip: routeForm.destinationIp }
          : {}),
        ...(routeForm.userAgent ? { user_agent: routeForm.userAgent } : {}),
        ...(routeForm.url ? { url: routeForm.url } : {}),
      });
    } catch (validationError) {
      setRouteResult(null);
      setRouteError(
        validationError instanceof Error
          ? validationError.message
          : "Invalid route context",
      );
      setRouteBusy(false);
      return;
    }
    try {
      const result = await apiFetch<RouteExplanation>(
        connection,
        "/spike/rules/explain",
        { method: "POST", body: context },
      );
      setRouteResult(result);
    } catch (requestError) {
      setRouteResult(null);
      setRouteError(
        requestError instanceof Error
          ? requestError.message
          : "Unable to explain route",
      );
    } finally {
      setRouteBusy(false);
    }
  };

  const queryDns = async (event: FormEvent) => {
    event.preventDefault();
    setDnsBusy("query");
    setDnsError("");
    setDnsNotice("");
    let request: { name: string; qtype: string; client: boolean };
    try {
      request = dnsQueryRequest({
        name: dnsName,
        qtype: dnsType,
        client: dnsClientMode,
      });
    } catch (validationError) {
      setDnsResult(null);
      setDnsError(
        validationError instanceof Error
          ? validationError.message
          : "Invalid DNS query",
      );
      setDnsBusy("");
      return;
    }
    try {
      const result = await apiFetch<DnsQueryResult>(
        connection,
        "/spike/dns/query",
        {
          method: "POST",
          body: request,
        },
      );
      setDnsResult(result);
    } catch (requestError) {
      setDnsResult(null);
      setDnsError(
        requestError instanceof Error
          ? requestError.message
          : "Unable to query DNS",
      );
    } finally {
      setDnsBusy("");
    }
  };

  const flushDns = async () => {
    if (
      !window.confirm(
        "Flush every cached DNS answer and fake-IP mapping in the active runtime? Existing traffic stays open, but future lookups must resolve again.",
      )
    ) {
      return;
    }
    setDnsBusy("flush");
    setDnsError("");
    setDnsNotice("");
    try {
      const result = await apiFetch<DnsFlushResult>(
        connection,
        "/spike/dns/flush",
        {
          method: "POST",
        },
      );
      setDnsNotice(
        `Flushed ${result.cache_entries_removed} cached address entries, ${result.fake_ip_entries_removed} fake-IP mappings, and ${result.real_ip_mappings_removed ?? 0} real-IP mappings at revision ${result.revision}.`,
      );
      setDnsResult(null);
      void onRuntimeChanged();
    } catch (requestError) {
      setDnsError(
        requestError instanceof Error
          ? requestError.message
          : "Unable to flush DNS state",
      );
    } finally {
      setDnsBusy("");
    }
  };

  const dumpDnsCache = async () => {
    setDnsBusy("cache");
    setDnsError("");
    setDnsNotice("");
    try {
      const result = await apiFetch<ControlDnsCache>(
        connection,
        "/spike/dns/cache",
      );
      setDnsCache(result);
      setDnsNotice(
        `Loaded ${result.dnsCache?.length ?? 0} cached answers (bounded dump).`,
      );
    } catch (requestError) {
      setDnsCache(null);
      setDnsError(
        requestError instanceof Error
          ? requestError.message
          : "Unable to dump DNS cache",
      );
    } finally {
      setDnsBusy("");
    }
  };

  const measureDnsDelay = async () => {
    setDnsBusy("delay");
    setDnsError("");
    setDnsNotice("");
    try {
      const result = await apiFetch<ControlDnsDelay>(
        connection,
        "/spike/dns/delay",
        { method: "POST" },
      );
      setDnsDelay(result);
      if (result.error) {
        setDnsError(result.error);
      } else {
        setDnsNotice(`Resolver delay ${result.delay ?? "—"} ms.`);
      }
    } catch (requestError) {
      setDnsDelay(null);
      setDnsError(
        requestError instanceof Error
          ? requestError.message
          : "Unable to measure DNS delay",
      );
    } finally {
      setDnsBusy("");
    }
  };

  const probePolicies = async (event: FormEvent) => {
    event.preventDefault();
    if (probeSelected.length === 0) {
      setProbeError("Select at least one known policy");
      return;
    }
    setProbeBusy(true);
    setProbeError("");
    try {
      const result = await apiFetch<ControlPolicyProbe>(
        connection,
        "/spike/policies/test",
        {
          method: "POST",
          body: { policy_names: probeSelected, url: probeUrl },
          timeoutMs: 60_000,
        },
      );
      setProbeResults(result);
      if (result.error) setProbeError(result.error);
    } catch (requestError) {
      setProbeResults(null);
      setProbeError(
        requestError instanceof Error
          ? requestError.message
          : "Unable to probe policies",
      );
    } finally {
      setProbeBusy(false);
    }
  };

  return (
    <div className="diagnostics-grid">
      <section className="panel diagnostic-panel route-diagnostic">
        <div className="panel-head diagnostic-head">
          <div>
            <p className="eyebrow">ROUTE EXPLANATION</p>
            <h2>Trace the active policy path</h2>
            <p>
              Read-only preview from spike-core. No connection or group state is
              changed.
            </p>
          </div>
          <span>SCHEMA V1</span>
        </div>
        <form className="diagnostic-form" onSubmit={explainRoute}>
          <div className="diagnostic-primary-fields">
            <label className="wide-field">
              <span>Host</span>
              <input
                value={routeForm.host}
                onChange={(event) =>
                  setRouteForm((current) => ({
                    ...current,
                    host: event.target.value,
                  }))
                }
                placeholder="www.example.com"
                maxLength={253}
                autoCapitalize="none"
                autoCorrect="off"
                required
              />
            </label>
            <label>
              <span>Port</span>
              <input
                type="number"
                value={routeForm.port}
                onChange={(event) =>
                  setRouteForm((current) => ({
                    ...current,
                    port: event.target.value,
                  }))
                }
                min={1}
                max={65535}
                required
              />
            </label>
            <label>
              <span>Protocol</span>
              <input
                value={routeForm.protocol}
                onChange={(event) =>
                  setRouteForm((current) => ({
                    ...current,
                    protocol: event.target.value,
                  }))
                }
                pattern="[A-Za-z0-9-]+"
                maxLength={16}
                required
              />
            </label>
          </div>
          <details className="diagnostic-context">
            <summary>Request context</summary>
            <p>
              Add only the metadata needed by SRC-IP, IN-PORT, IP, URL or
              USER-AGENT rules.
            </p>
            <div className="diagnostic-context-grid">
              <label>
                <span>Source / client IP</span>
                <input
                  value={routeForm.sourceIp}
                  onChange={(event) =>
                    setRouteForm((current) => ({
                      ...current,
                      sourceIp: event.target.value,
                    }))
                  }
                  placeholder="192.0.2.10"
                  maxLength={64}
                />
              </label>
              <label>
                <span>Inbound port</span>
                <input
                  type="number"
                  value={routeForm.inPort}
                  onChange={(event) =>
                    setRouteForm((current) => ({
                      ...current,
                      inPort: event.target.value,
                    }))
                  }
                  min={1}
                  max={65535}
                  placeholder="Optional"
                />
              </label>
              <label>
                <span>Destination IP</span>
                <input
                  value={routeForm.destinationIp}
                  onChange={(event) =>
                    setRouteForm((current) => ({
                      ...current,
                      destinationIp: event.target.value,
                    }))
                  }
                  placeholder="Resolved address"
                  maxLength={64}
                />
              </label>
              <label>
                <span>User agent</span>
                <input
                  value={routeForm.userAgent}
                  onChange={(event) =>
                    setRouteForm((current) => ({
                      ...current,
                      userAgent: event.target.value,
                    }))
                  }
                  placeholder="Optional matcher context"
                  maxLength={1024}
                />
              </label>
              <label className="full-field">
                <span>URL</span>
                <input
                  value={routeForm.url}
                  onChange={(event) =>
                    setRouteForm((current) => ({
                      ...current,
                      url: event.target.value,
                    }))
                  }
                  placeholder="https://www.example.com/path"
                  maxLength={4096}
                />
              </label>
            </div>
          </details>
          <button
            className="button primary diagnostic-submit"
            disabled={routeBusy}
          >
            {routeBusy ? "Explaining…" : "Explain route"}
          </button>
        </form>
        {routeError && (
          <p className="diagnostic-feedback is-error" role="alert">
            {routeError}
          </p>
        )}
        {routeResult && <RouteExplanationResult result={routeResult} />}
      </section>

      <section className="panel diagnostic-panel dns-diagnostic">
        <div className="panel-head diagnostic-head">
          <div>
            <p className="eyebrow">DNS DIAGNOSTICS</p>
            <h2>Inspect active resolution</h2>
            <p>Query the current snapshot and inspect its safe stage report.</p>
          </div>
        </div>
        <form className="diagnostic-form dns-query-form" onSubmit={queryDns}>
          <label className="wide-field">
            <span>Name</span>
            <input
              value={dnsName}
              onChange={(event) => setDnsName(event.target.value)}
              placeholder="www.example.com"
              maxLength={253}
              autoCapitalize="none"
              autoCorrect="off"
              required
            />
          </label>
          <label>
            <span>Record</span>
            <select
              value={dnsType}
              onChange={(event) =>
                setDnsType(event.target.value as "A" | "AAAA")
              }
            >
              <option value="A">A / IPv4</option>
              <option value="AAAA">AAAA / IPv6</option>
            </select>
          </label>
          <label className="diagnostic-check">
            <input
              type="checkbox"
              checked={dnsClientMode}
              onChange={(event) => setDnsClientMode(event.target.checked)}
            />
            <span>Client / fake-IP path</span>
          </label>
          <button className="button primary" disabled={dnsBusy !== ""}>
            {dnsBusy === "query" ? "Resolving…" : "Query DNS"}
          </button>
        </form>
        {dnsError && (
          <p className="diagnostic-feedback is-error" role="alert">
            {dnsError}
          </p>
        )}
        {dnsNotice && (
          <p className="diagnostic-feedback is-success" role="status">
            {dnsNotice}
          </p>
        )}
        {dnsResult && <DnsQueryResultView result={dnsResult} />}
        <div className="dns-flush-zone">
          <div>
            <strong>Cache dump and delay</strong>
            <p>
              Bounded dump of live answers, plus a resolver delay probe. Flush
              still only clears cache and fake-IP mappings.
            </p>
          </div>
          <div className="dns-extra-actions">
            <button
              className="button secondary"
              type="button"
              onClick={() => void dumpDnsCache()}
              disabled={dnsBusy !== ""}
            >
              {dnsBusy === "cache" ? "Dumping…" : "Dump cache"}
            </button>
            <button
              className="button secondary"
              type="button"
              onClick={() => void measureDnsDelay()}
              disabled={dnsBusy !== ""}
            >
              {dnsBusy === "delay"
                ? "Measuring…"
                : dnsDelay?.delay != null
                  ? `Delay ${dnsDelay.delay} ms`
                  : "Measure delay"}
            </button>
            <button
              className="button danger"
              type="button"
              onClick={() => void flushDns()}
              disabled={dnsBusy !== ""}
            >
              {dnsBusy === "flush" ? "Flushing…" : "Flush DNS cache"}
            </button>
          </div>
        </div>
        {dnsCache && (
          <div className="table-scroll dns-cache-table">
            <table>
              <thead>
                <tr>
                  <th>Domain</th>
                  <th>Address</th>
                  <th>Expires</th>
                </tr>
              </thead>
              <tbody>
                {(dnsCache.dnsCache ?? []).map((entry, index) => (
                  <tr key={`${entry.domain}-${entry.address}-${index}`}>
                    <td>{entry.domain}</td>
                    <td>{entry.address}</td>
                    <td>{String(entry.expires ?? "—")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="panel diagnostic-panel policy-probe-panel">
        <div className="panel-head diagnostic-head">
          <div>
            <p className="eyebrow">POLICY PROBE</p>
            <h2>Test known policies by URL</h2>
            <p>
              Probes up to 16 known leaves or groups. Unknown names fail the
              whole request. This does not change group health.
            </p>
          </div>
        </div>
        <form className="diagnostic-form" onSubmit={probePolicies}>
          <label className="wide-field">
            <span>Probe URL</span>
            <input
              value={probeUrl}
              onChange={(event) => setProbeUrl(event.target.value)}
              placeholder="http://127.0.0.1:9/"
              required
            />
          </label>
          <fieldset className="policy-probe-list">
            <legend>Policies</legend>
            {policyNames.length === 0 ? (
              <p>No policies reported by this core.</p>
            ) : (
              policyNames.map((name) => (
                <label key={name} className="diagnostic-check">
                  <input
                    type="checkbox"
                    checked={probeSelected.includes(name)}
                    onChange={(event) => {
                      setProbeSelected((current) =>
                        event.target.checked
                          ? [...current, name]
                          : current.filter((item) => item !== name),
                      );
                    }}
                  />
                  <span>{name}</span>
                </label>
              ))
            )}
          </fieldset>
          <button className="button primary" disabled={probeBusy}>
            {probeBusy ? "Probing…" : "Probe selected"}
          </button>
        </form>
        {probeError && (
          <p className="diagnostic-feedback is-error" role="alert">
            {probeError}
          </p>
        )}
        {probeResults?.results && (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Policy</th>
                  <th>Result</th>
                  <th>Latency</th>
                  <th>Error</th>
                </tr>
              </thead>
              <tbody>
                {probeResults.results.map((row) => (
                  <tr key={row.policy}>
                    <td>{row.policy}</td>
                    <td className={row.ok ? "ok" : "failed"}>
                      {row.ok ? "ok" : "failed"}
                    </td>
                    <td>
                      {row.latency_ms != null ? `${row.latency_ms} ms` : "—"}
                    </td>
                    <td>{row.error ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

function RouteExplanationResult({ result }: { result: RouteExplanation }) {
  const terminal =
    result.resolution.builtin_action?.toUpperCase() ??
    result.resolution.final_node ??
    "Unresolved";
  const context = Object.entries(result.context).filter(
    ([, value]) => value !== undefined && value !== "",
  );
  return (
    <div className="diagnostic-result route-result" aria-live="polite">
      <div className="diagnostic-result-head">
        <div>
          <span className={`result ${result.ok ? "ok" : "failed"}`}>
            <i /> {result.ok ? "resolved" : "unresolved"}
          </span>
          <strong>{terminal}</strong>
          <small>
            {result.resolution.outbound_type
              ? formatMemberType(result.resolution.outbound_type)
              : (result.resolution.builtin_action?.toUpperCase() ??
                "No outbound type")}
          </small>
        </div>
        <span>revision {result.revision}</span>
      </div>
      {result.resolution.error && (
        <p className="diagnostic-feedback is-error">
          {result.resolution.error}
        </p>
      )}
      <dl className="route-summary">
        <div>
          <dt>Matched rule</dt>
          <dd>{result.matched_rule.id}</dd>
          <small>
            {result.matched_rule.kind}
            {result.matched_rule.value ? ` · ${result.matched_rule.value}` : ""}
          </small>
        </div>
        <div>
          <dt>Rule policy</dt>
          <dd>{result.rule_policy}</dd>
          <small>
            {result.matched_rule.resolved_ip
              ? `resolved ${result.matched_rule.resolved_ip}`
              : "active router result"}
          </small>
        </div>
      </dl>
      <RouteChain
        label="Policy chain"
        values={result.resolution.policy_chain}
      />
      <RouteChain
        label="Underlying chain"
        values={result.resolution.underlying_chain}
        empty="No underlying proxy"
      />
      <div className="route-group-steps">
        <div className="diagnostic-section-label">
          <span>Group selections</span>
          <small>{result.resolution.groups.length} steps</small>
        </div>
        {result.resolution.groups.length ? (
          result.resolution.groups.map((step, index) => (
            <div
              className="route-group-step"
              key={`${step.stage}-${step.name}-${index}`}
            >
              <span className="stage-badge">{step.stage}</span>
              <div>
                <strong>{step.name}</strong>
                <small>{formatMemberType(step.kind)}</small>
              </div>
              <span className="route-arrow">→</span>
              <div>
                <strong>{step.selected}</strong>
                <small>{step.basis}</small>
              </div>
            </div>
          ))
        ) : (
          <p className="diagnostic-empty">
            The rule resolves without a policy group.
          </p>
        )}
      </div>
      <details className="normalized-context">
        <summary>Normalized request context</summary>
        <dl>
          {context.map(([key, value]) => (
            <div key={key}>
              <dt>{key.replaceAll("_", " ")}</dt>
              <dd>{String(value)}</dd>
            </div>
          ))}
        </dl>
      </details>
    </div>
  );
}

function RouteChain({
  label,
  values,
  empty = "No resolved policies",
}: {
  label: string;
  values: string[];
  empty?: string;
}) {
  return (
    <div className="route-chain-block">
      <div className="diagnostic-section-label">
        <span>{label}</span>
        <small>{values.length} hops</small>
      </div>
      {values.length ? (
        <div className="route-chain">
          {values.map((value, index) => (
            <span key={`${value}-${index}`}>
              {value}
              {index < values.length - 1 && <i aria-hidden="true">→</i>}
            </span>
          ))}
        </div>
      ) : (
        <p className="diagnostic-empty">{empty}</p>
      )}
    </div>
  );
}

function DnsQueryResultView({ result }: { result: DnsQueryResult }) {
  return (
    <div className="diagnostic-result dns-result" aria-live="polite">
      <div className="dns-result-head">
        <div>
          <span className={`result ${result.ok ? "ok" : "failed"}`}>
            <i /> {result.ok ? "resolved" : "no answer"}
          </span>
          <strong>
            {result.name} <small>{result.qtype}</small>
          </strong>
        </div>
        <span>revision {result.revision}</span>
      </div>
      <div className="dns-facts">
        <span>{result.cached ? "CACHE HIT" : "LIVE LOOKUP"}</span>
        <span>{result.mode}</span>
        <span>{result.source}</span>
      </div>
      <div className="dns-addresses">
        {result.addresses.length ? (
          result.addresses.map((address) => (
            <code key={address}>{address}</code>
          ))
        ) : (
          <p className="diagnostic-empty">No addresses returned.</p>
        )}
      </div>
      <ol className="dns-steps">
        {result.steps.map((step, index) => (
          <li key={`${step.stage}-${index}`}>
            <i />
            <div>
              <strong>{step.stage}</strong>
              <small>{step.status}</small>
            </div>
            <span>{step.latency_ms} ms</span>
          </li>
        ))}
        {!result.steps.length && (
          <li className="dns-step-empty">No resolution stages reported.</li>
        )}
      </ol>
    </div>
  );
}

function displayFields(fields: Record<string, unknown>): string {
  return Object.entries(fields)
    .map(([key, value]) => {
      const rendered =
        typeof value === "string" ? value : JSON.stringify(value);
      return `${key}=${rendered}`;
    })
    .join("  ");
}

function LogsView({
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

function formatManagedLabel(info: ManagedProfileInfo | null): string | null {
  if (!info) return null;
  const parts = ["Managed"];
  if (info.intervalSeconds != null) {
    parts.push(`${info.intervalSeconds}s`);
  }
  if (info.strict === true) parts.push("strict");
  if (info.strict === false) parts.push("relaxed");
  return parts.join(" · ");
}

function ProfileBar({
  connection,
  status,
  onRuntimeChanged,
}: {
  connection: ConnectionConfig;
  status: StatusResponse;
  onRuntimeChanged: () => Promise<void>;
}) {
  const currentStem = profileStem(status.profile);
  const [names, setNames] = useState<string[]>([]);
  const [selected, setSelected] = useState(currentStem);

  useEffect(() => {
    setSelected(currentStem);
  }, [currentStem]);
  const [managed, setManaged] = useState<ManagedProfileInfo | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const [list, current] = await Promise.all([
          apiFetch<ControlProfiles>(connection, "/spike/profiles"),
          apiFetch<ControlProfileCurrent>(
            connection,
            "/spike/profiles/current",
          ),
        ]);
        if (cancelled) return;
        setNames(list.profiles ?? []);
        setManaged(
          current.profile ? parseManagedProfile(current.profile) : null,
        );
      } catch {
        if (!cancelled) setNames([]);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [connection, status.profile, status.revision]);

  const switchProfile = async () => {
    if (!selected || selected === currentStem) return;
    setBusy(true);
    setError("");
    try {
      const checked = await apiFetch<ControlProfileMutation>(
        connection,
        "/spike/profiles/check",
        { method: "POST", body: { name: selected } },
      );
      if (checked.error) throw new Error(checked.error);
      const switched = await apiFetch<ControlProfileMutation>(
        connection,
        "/spike/profiles/switch",
        { method: "POST", body: { name: selected } },
      );
      if (switched.error) throw new Error(switched.error);
      await onRuntimeChanged();
    } catch (requestError) {
      setError(
        requestError instanceof Error
          ? requestError.message
          : "Unable to switch profile",
      );
    } finally {
      setBusy(false);
    }
  };

  const managedLabel = formatManagedLabel(managed);

  return (
    <section className="panel profile-bar" aria-label="Active profile">
      <div>
        <p className="eyebrow">ACTIVE PROFILE</p>
        <strong>{shortProfile(status.profile)}</strong>
        {managedLabel && <span className="managed-badge">{managedLabel}</span>}
      </div>
      <div className="profile-bar-actions">
        <select
          value={names.includes(selected) ? selected : currentStem}
          onChange={(event) => setSelected(event.target.value)}
          disabled={busy || names.length === 0}
        >
          {(names.length ? names : [currentStem]).map((name) => (
            <option key={name} value={name}>
              {name}
            </option>
          ))}
        </select>
        <button
          className="button primary"
          type="button"
          onClick={() => void switchProfile()}
          disabled={busy || selected === currentStem}
        >
          {busy ? "Switching…" : "Switch"}
        </button>
      </div>
      {error && (
        <p className="diagnostic-feedback is-error" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}

function ConfigView({
  connection,
  status,
  onRuntimeChanged,
}: {
  connection: ConnectionConfig;
  status: StatusResponse;
  onRuntimeChanged: () => Promise<void>;
}) {
  const [exportText, setExportText] = useState("");
  const [exportError, setExportError] = useState("");
  const [modules, setModules] = useState<ControlModules | null>(null);
  const [moduleName, setModuleName] = useState("");
  const [moduleUrl, setModuleUrl] = useState("");
  const [moduleBusy, setModuleBusy] = useState("");
  const [moduleError, setModuleError] = useState("");
  const [scripts, setScripts] = useState<ControlScripts | null>(null);
  const [scriptText, setScriptText] = useState(
    "$done({trigger: $trigger, cron: $cronexp});",
  );
  const [mockType, setMockType] = useState("cron");
  const [scriptResult, setScriptResult] = useState("");
  const [scriptBusy, setScriptBusy] = useState("");
  const [scriptError, setScriptError] = useState("");

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const current = await apiFetch<ControlProfileCurrent>(
          connection,
          "/spike/profiles/current",
        );
        if (!cancelled) setExportText(current.profile ?? "");
      } catch (error) {
        if (!cancelled) {
          setExportError(
            error instanceof Error ? error.message : "Unable to export profile",
          );
        }
      }
      try {
        const result = await apiFetch<ControlModules>(
          connection,
          "/spike/modules",
        );
        if (!cancelled) {
          setModules(result);
          if (result.error) setModuleError(result.error);
        }
      } catch (error) {
        if (!cancelled) {
          setModuleError(
            error instanceof Error ? error.message : "Unable to list modules",
          );
        }
      }
      try {
        const result = await apiFetch<ControlScripts>(
          connection,
          "/spike/scripts",
        );
        if (!cancelled) setScripts(result);
      } catch (error) {
        if (!cancelled) {
          setScriptError(
            error instanceof Error ? error.message : "Unable to list scripts",
          );
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [connection, status.revision]);

  const mutateModules = async (
    body: Record<string, unknown>,
    label: string,
  ) => {
    setModuleBusy(label);
    setModuleError("");
    try {
      const result = await apiFetch<ControlModules>(
        connection,
        "/spike/modules",
        { method: "POST", body, timeoutMs: 30_000 },
      );
      setModules(result);
      if (result.error) setModuleError(result.error);
      else await onRuntimeChanged();
    } catch (error) {
      setModuleError(
        error instanceof Error ? error.message : "Module update failed",
      );
    } finally {
      setModuleBusy("");
    }
  };

  const evaluateScript = async (
    body: Record<string, unknown>,
    label: string,
  ) => {
    setScriptBusy(label);
    setScriptError("");
    setScriptResult("");
    try {
      const result = await apiFetch<ControlScriptEvaluate>(
        connection,
        body.script_name
          ? "/spike/scripts/cron/evaluate"
          : "/spike/scripts/evaluate",
        { method: "POST", body, timeoutMs: 35_000 },
      );
      if (result.error) setScriptError(result.error);
      else setScriptResult(JSON.stringify(result.result ?? result, null, 2));
    } catch (error) {
      setScriptError(
        error instanceof Error ? error.message : "Script evaluation failed",
      );
    } finally {
      setScriptBusy("");
    }
  };

  const copyExport = async () => {
    try {
      await navigator.clipboard.writeText(exportText);
    } catch {
      setExportError("Clipboard is unavailable");
    }
  };

  return (
    <div className="view-stack config-stack">
      <ProfileBar
        connection={connection}
        status={status}
        onRuntimeChanged={onRuntimeChanged}
      />

      <section className="panel diagnostic-panel">
        <div className="panel-head diagnostic-head">
          <div>
            <p className="eyebrow">PROFILE EXPORT</p>
            <h2>Redacted current document</h2>
            <p>Secrets stay redacted. Unredacted export is rejected by core.</p>
          </div>
          <button
            className="button secondary"
            type="button"
            onClick={() => void copyExport()}
            disabled={!exportText}
          >
            Copy
          </button>
        </div>
        {exportError && (
          <p className="diagnostic-feedback is-error">{exportError}</p>
        )}
        <pre className="profile-export">{exportText || "—"}</pre>
      </section>

      <section className="panel diagnostic-panel">
        <div className="panel-head diagnostic-head">
          <div>
            <p className="eyebrow">MODULES</p>
            <h2>Installed overlays</h2>
            <p>
              Remote modules live in XDG state. Toggle or uninstall, then the
              runtime reloads.
            </p>
          </div>
        </div>
        <form
          className="diagnostic-form"
          onSubmit={(event) => {
            event.preventDefault();
            void mutateModules({ name: moduleName, url: moduleUrl }, "install");
          }}
        >
          <label>
            <span>Name</span>
            <input
              value={moduleName}
              onChange={(event) => setModuleName(event.target.value)}
              required
            />
          </label>
          <label className="wide-field">
            <span>HTTPS or loopback URL</span>
            <input
              value={moduleUrl}
              onChange={(event) => setModuleUrl(event.target.value)}
              placeholder="https://modules.example.test/a.sgmodule"
              required
            />
          </label>
          <button className="button primary" disabled={moduleBusy !== ""}>
            {moduleBusy === "install" ? "Installing…" : "Install"}
          </button>
        </form>
        {moduleError && (
          <p className="diagnostic-feedback is-error">{moduleError}</p>
        )}
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Source</th>
                <th>Enabled</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {(modules?.modules ?? []).map((module) => (
                <tr key={module.name}>
                  <td>
                    {module.name}
                    <small className="module-url">{module.url}</small>
                  </td>
                  <td>{module.source}</td>
                  <td>{module.enabled ? "on" : "off"}</td>
                  <td className="module-actions">
                    <button
                      className="button secondary small"
                      type="button"
                      disabled={moduleBusy !== ""}
                      onClick={() =>
                        void mutateModules(
                          { [module.name]: !module.enabled },
                          module.name,
                        )
                      }
                    >
                      {module.enabled ? "Disable" : "Enable"}
                    </button>
                    <button
                      className="button danger small"
                      type="button"
                      disabled={moduleBusy !== ""}
                      onClick={() =>
                        void mutateModules(
                          { uninstall: module.name },
                          module.name,
                        )
                      }
                    >
                      Uninstall
                    </button>
                  </td>
                </tr>
              ))}
              {!(modules?.modules ?? []).length && (
                <tr>
                  <td colSpan={4}>No installed modules.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="panel diagnostic-panel">
        <div className="panel-head diagnostic-head">
          <div>
            <p className="eyebrow">SCRIPTS</p>
            <h2>Evaluate configured or temporary scripts</h2>
            <p>
              Named evaluate and cron-by-name use the current snapshot.
              Temporary text is not written to disk.
            </p>
          </div>
        </div>
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Type</th>
                <th>Schedule</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {(scripts?.scripts ?? []).map((script) => (
                <tr key={script.name}>
                  <td>{script.name}</td>
                  <td>{script.type}</td>
                  <td>{script.cronexp ?? script.event_name ?? "—"}</td>
                  <td className="module-actions">
                    <button
                      className="button secondary small"
                      type="button"
                      disabled={scriptBusy !== ""}
                      onClick={() =>
                        void evaluateScript({ name: script.name }, script.name)
                      }
                    >
                      Evaluate
                    </button>
                    {script.type === "cron" && (
                      <button
                        className="button secondary small"
                        type="button"
                        disabled={scriptBusy !== ""}
                        onClick={() =>
                          void evaluateScript(
                            { script_name: script.name },
                            script.name,
                          )
                        }
                      >
                        Run cron
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {!(scripts?.scripts ?? []).length && (
                <tr>
                  <td colSpan={4}>No configured scripts.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        <form
          className="diagnostic-form"
          onSubmit={(event) => {
            event.preventDefault();
            void evaluateScript(
              { script_text: scriptText, mock_type: mockType },
              "text",
            );
          }}
        >
          <label>
            <span>mock_type</span>
            <select
              value={mockType}
              onChange={(event) => setMockType(event.target.value)}
            >
              <option value="cron">cron</option>
              <option value="generic">generic</option>
              <option value="http-request">http-request</option>
              <option value="http-response">http-response</option>
              <option value="rule">rule</option>
              <option value="dns">dns</option>
              <option value="event">event</option>
            </select>
          </label>
          <label className="wide-field">
            <span>script_text</span>
            <textarea
              value={scriptText}
              onChange={(event) => setScriptText(event.target.value)}
              rows={5}
            />
          </label>
          <button className="button primary" disabled={scriptBusy !== ""}>
            {scriptBusy === "text" ? "Evaluating…" : "Evaluate text"}
          </button>
        </form>
        {scriptError && (
          <p className="diagnostic-feedback is-error">{scriptError}</p>
        )}
        {scriptResult && <pre className="script-result">{scriptResult}</pre>}
      </section>
    </div>
  );
}
