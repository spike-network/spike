import { useCallback, useEffect, useRef, useState } from "react";
import type { ConnectionConfig } from "@/lib/connection";
import {
  apiFetch,
  SpikeClientError,
  type ControlProvider,
  type ControlProviders,
  type ControlProviderRefreshTask,
} from "@/lib/spike-api";
import { ProviderFeedback, providerIsRefreshing } from "./provider-feedback";

type Reference = Pick<ControlProviderRefreshTask, "id" | "task_namespace"> & { paused?: boolean };

function references(key: string): Reference[] {
  try {
    const stored: unknown = JSON.parse(window.localStorage.getItem(key) ?? "[]");
    const items = Array.isArray(stored) ? stored : [stored];
    return items
      .filter(
        (item): item is Reference =>
          !!item &&
          Number.isSafeInteger(item.id) &&
          item.id > 0 &&
          typeof item.task_namespace === "string" &&
          !!item.task_namespace,
      )
      .slice(-32);
  } catch {
    return [];
  }
}

export function useProviderResources(
  connection: ConnectionConfig,
  onRefresh: (id?: string) => Promise<ControlProviderRefreshTask | null>,
) {
  const key = `spike.eui.provider-refresh-task:${connection.baseUrl}`;
  const [providers, setProviders] = useState<ControlProvider[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | Error>("");
  const [startError, setStartError] = useState<string | Error>("");
  const [queryError, setQueryError] = useState("");
  const [serverRefreshing, setServerRefreshing] = useState(false);
  const [tasks, setTasks] = useState<Reference[]>(() => references(key));
  const [starts, setStarts] = useState<Map<symbol, string[]>>(new Map());
  const [clock, setClock] = useState(Date.now());
  const rows = useRef<ControlProvider[]>([]);
  const feedback = useRef(new ProviderFeedback());
  const epoch = useRef(0);
  const activeConnection = useRef(connection);
  const sequence = useRef(0);
  const runtime = useRef<string | null>(null);
  const failures = useRef(new Map<string, number>());
  const queryErrors = useRef(new Map<string, string>());

  useEffect(() => {
    activeConnection.current = connection;
    epoch.current += 1;
    feedback.current = new ProviderFeedback();
    runtime.current = null;
    rows.current = [];
    setProviders([]);
    const restored = references(key);
    setTasks(restored);
    queryErrors.current.clear();
    failures.current.clear();
    for (const task of restored.filter((task) => task.paused)) {
      queryErrors.current.set(
        `${task.task_namespace}:${task.id}`,
        "Unable to query refresh task. Check status; the task may still be running.",
      );
    }
    setQueryError([...new Set(queryErrors.current.values())].join("\n"));
    setStartError("");
    setStarts(new Map());
    setLoading(true);
    setServerRefreshing(false);
    return () => {
      epoch.current += 1;
    };
  }, [connection, key]);

  useEffect(() => {
    try {
      if (tasks.length) window.localStorage.setItem(key, JSON.stringify(tasks));
      else window.localStorage.removeItem(key);
    } catch {
      /* In-page tracking still works without storage. */
    }
  }, [key, tasks]);

  const load = useCallback(async () => {
    if (activeConnection.current !== connection) return;
    const generation = epoch.current;
    const request = ++sequence.current;
    try {
      const data = await apiFetch<ControlProviders>(connection, "/spike/providers", {
        onRuntime: (namespace) => {
          if (!namespace || epoch.current !== generation || sequence.current !== request) return;
          if (runtime.current && runtime.current !== namespace)
            feedback.current = new ProviderFeedback();
          runtime.current = namespace;
        },
      });
      if (epoch.current !== generation || sequence.current !== request) return;
      const now = Date.now();
      feedback.current.observe(data.providers, now);
      rows.current = data.providers;
      setProviders(data.providers);
      setServerRefreshing(data.refreshing);
      setClock(now);
      setError("");
    } catch (error) {
      if (epoch.current === generation && sequence.current === request) {
        setError(error instanceof Error ? error : "Failed to load providers");
      }
    } finally {
      if (epoch.current === generation) setLoading(false);
    }
  }, [connection]);

  useEffect(() => {
    void load();
  }, [load]);

  const activity =
    serverRefreshing ||
    providers.some(providerIsRefreshing) ||
    starts.size > 0 ||
    tasks.some((task) => !task.paused);
  useEffect(() => {
    if (!activity) return;
    let cancelled = false;
    let timer = 0;
    const poll = async () => {
      await load();
      if (!cancelled) timer = window.setTimeout(poll, 350);
    };
    timer = window.setTimeout(poll, 350);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [activity, load]);

  useEffect(() => {
    const deadline = feedback.current.nextExpiry(clock);
    if (deadline == null) return;
    const timer = window.setTimeout(
      () => setClock(Date.now()),
      Math.max(1, deadline - Date.now() + 1),
    );
    return () => window.clearTimeout(timer);
  }, [clock, providers]);

  useEffect(() => {
    const active = tasks.filter((task) => !task.paused);
    if (!active.length) return;
    let cancelled = false;
    let timer = 0;
    const controller = new AbortController();
    const identity = (task: Reference) => `${task.task_namespace}:${task.id}`;
    const queryMessage = (reference: Reference, message?: string) => {
      if (message) queryErrors.current.set(identity(reference), message);
      else queryErrors.current.delete(identity(reference));
      setQueryError([...new Set(queryErrors.current.values())].join("\n"));
    };
    const remove = (task: Reference) =>
      setTasks((current) => current.filter((value) => identity(value) !== identity(task)));
    const poll = async () => {
      await Promise.all(
        active.map(async (reference) => {
          try {
            const task = await apiFetch<ControlProviderRefreshTask>(
              connection,
              `/spike/provider-refreshes/${reference.id}`,
              { signal: controller.signal },
            );
            if (cancelled) return;
            if (task.task_namespace !== reference.task_namespace || task.id !== reference.id) {
              remove(reference);
              feedback.current = new ProviderFeedback();
              queryMessage(reference);
              setStartError(
                "Core restarted before the refresh outcome was known. Check provider status.",
              );
            } else {
              failures.current.delete(identity(reference));
              queryMessage(reference);
              if (task.status !== "running") remove(reference);
            }
          } catch (error) {
            if (cancelled) return;
            if (error instanceof SpikeClientError && error.status === 404) {
              remove(reference);
              queryMessage(reference);
              failures.current.delete(identity(reference));
              setStartError("Refresh task is no longer available. Check provider status.");
            } else {
              const count = (failures.current.get(identity(reference)) ?? 0) + 1;
              failures.current.set(identity(reference), count);
              queryMessage(
                reference,
                count >= 3
                  ? "Unable to query refresh task. Check status; the task may still be running."
                  : "Unable to query refresh task. Retrying; the task may still be running.",
              );
              if (count >= 3)
                setTasks((current) =>
                  current.map((value) =>
                    identity(value) === identity(reference) ? { ...value, paused: true } : value,
                  ),
                );
            }
          }
        }),
      );
      if (!cancelled) timer = window.setTimeout(poll, 350);
    };
    void poll();
    return () => {
      cancelled = true;
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [connection, tasks]);

  const run = async (id?: string) => {
    if (tasks.length + starts.size >= 32) {
      setStartError(
        "Too many unresolved refresh requests. Check status before starting another update.",
      );
      return;
    }
    const generation = epoch.current;
    const pending = Symbol();
    const ids = rows.current
      .filter((row) => (id ? row.id === id : !providerIsRefreshing(row)))
      .map((row) => row.id);
    feedback.current.requested(rows.current, ids);
    setStarts((current) => new Map(current).set(pending, ids));
    setStartError("");
    try {
      const task = await onRefresh(id);
      if (epoch.current !== generation || !task) return;
      if (!task.task_namespace)
        throw new Error("Core returned a refresh task without process identity.");
      setTasks((current) => [
        ...current.filter(
          (value) => value.id !== task.id || value.task_namespace !== task.task_namespace,
        ),
        { id: task.id, task_namespace: task.task_namespace },
      ]);
    } catch (error) {
      if (epoch.current === generation)
        setStartError(error instanceof Error ? error : "Provider refresh failed");
    } finally {
      if (epoch.current === generation) {
        setStarts((current) => {
          const next = new Map(current);
          next.delete(pending);
          return next;
        });
        await load();
      }
    }
  };

  const check = () => {
    failures.current.clear();
    queryErrors.current.clear();
    setStartError("");
    setQueryError("");
    setTasks((current) => current.map((task) => ({ ...task, paused: false })));
    void load();
  };
  const pendingIDs = new Set([...starts.values()].flat());
  return {
    providers,
    loading,
    error,
    taskError: startError || queryError,
    run,
    check,
    pendingIDs,
    clock,
    feedback: feedback.current,
  };
}
