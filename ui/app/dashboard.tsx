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
import { EventsView } from "./dashboard-events";
import { LogsView } from "./dashboard-logs";
import { ConnectionTable, ConnectionsView } from "./dashboard-connections";
import { DiagnosticsView } from "./dashboard-diagnostics";
import { GroupsView } from "./dashboard-groups";
import {
  type ConnectionPhase,
  type DnsFlushResult,
  type DnsQueryResult,
  type ExternalProvider,
  type GroupTestActionResponse,
  type GroupTestStatus,
  type GroupTestTask,
  type LogEntry,
  type OperationalEvent,
  type ProbeResult,
  type RouteContext,
  type RouteExplanation,
  type RuntimeModeChoice,
  type Tab,
  dateTime,
  duration,
  fanOutProbeResults,
  formatByteCount,
  formatMemberType,
  formatRate,
  groupSelectionBasisLabel,
  isTerminalGroupTest,
  latencyClass,
  memberTypeLabel,
  mergePersistedProbeResults,
  outboundModeLabel,
  outboundPolicyNames,
  resolveMemberProbeResult,
  shortProfile,
} from "./dashboard-model";

// UI-facing aliases for the upstream types; shapes match the old BFF exactly.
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
