import { useEffect, useRef, useState } from "react";
import type { ConnectionConfig } from "@/lib/connection";
import { apiFetch } from "@/lib/spike-api";
import { dateTime } from "./dashboard-model";
import { useTranslate } from "./i18n";

interface Panel {
  name: string;
  title: string;
  content: string;
  style?: string | null;
  icon?: string | null;
  icon_color?: string | null;
  script_name?: string | null;
  refreshing?: boolean;
  last_updated_at_unix?: number | null;
  error?: string | null;
}
interface Snapshot {
  ok: boolean;
  revision: number;
  panels: Panel[];
}
interface Refreshed {
  ok: boolean;
  revision: number;
  panel: Panel;
}

export function PanelsView({ connection }: { connection: ConnectionConfig }) {
  const t = useTranslate();
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [errors, setErrors] = useState<Set<string>>(new Set());
  const [pending, setPending] = useState<string[]>([]);
  const scope = useRef({
    generation: 0,
    namespace: null as string | null,
    busy: false,
    polls: 0,
    pending: new Set<string>(),
    abort: new AbortController(),
  });

  async function load(force = false, quiet = false) {
    const state = scope.current;
    if (!force && (state.busy || state.pending.size)) return;
    const generation = ++state.generation;
    state.busy = true;
    if (!quiet) {
      state.polls = 0;
      state.pending.clear();
      setPending([]);
      setLoading(true);
    }
    setError("");
    let namespace: string | null = null;
    try {
      const result = await apiFetch<Snapshot>(connection, "/spike/panels", {
        signal: state.abort.signal,
        onRuntime: (value) => {
          namespace = value;
        },
      });
      if (state !== scope.current || generation !== state.generation) return;
      if (!result.ok || !Array.isArray(result.panels)) throw new Error("Invalid panel snapshot");
      state.namespace = namespace;
      setSnapshot(result);
      setErrors(new Set());
    } catch {
      if (state !== scope.current || generation !== state.generation) return;
      setError("Unable to load panels. Retry the status query.");
    } finally {
      if (state === scope.current && generation === state.generation) {
        state.busy = false;
        setLoading(false);
      }
    }
  }

  useEffect(() => {
    const state = {
      generation: 0,
      namespace: null as string | null,
      busy: false,
      polls: 0,
      pending: new Set<string>(),
      abort: new AbortController(),
    };
    scope.current = state;
    setSnapshot(null);
    setErrors(new Set());
    void load();
    return () => {
      state.generation++;
      state.abort.abort();
    };
  }, [connection]);

  // Core runs a panel script in the background; re-read the list until it settles.
  useEffect(() => {
    const state = scope.current;
    if (loading || pending.length || state.polls >= 30) return;
    if (!snapshot?.panels.some((panel) => panel.refreshing)) return;
    const timer = setTimeout(() => {
      if (state !== scope.current) return;
      state.polls++;
      void load(false, true);
    }, 2000);
    return () => clearTimeout(timer);
  }, [snapshot, loading, pending]);

  async function refresh(panel: Panel) {
    const state = scope.current;
    if (
      !snapshot ||
      state.busy ||
      state.pending.has(panel.name) ||
      !state.namespace ||
      panel.script_name == null ||
      panel.refreshing
    )
      return;
    const generation = state.generation;
    state.pending.add(panel.name);
    setPending([...state.pending]);
    setErrors((previous) => {
      const next = new Set(previous);
      next.delete(panel.name);
      return next;
    });
    let namespace: string | null = null;
    try {
      const result = await apiFetch<Refreshed>(
        connection,
        `/spike/panels/${encodeURIComponent(panel.name)}/refresh`,
        {
          method: "POST",
          body: { trigger: "button" },
          runtimeNamespace: state.namespace ?? undefined,
          signal: state.abort.signal,
          onRuntime: (value) => {
            namespace = value;
          },
        },
      );
      if (state !== scope.current || generation !== state.generation) return;
      if (
        result.revision !== snapshot.revision ||
        (namespace && state.namespace && namespace !== state.namespace)
      ) {
        setSnapshot(null);
        void load(true);
        return;
      }
      if (!result.ok || result.panel?.error || result.panel?.name !== panel.name)
        throw new Error("Panel refresh failed");
      setSnapshot(
        (previous) =>
          previous && {
            ...previous,
            panels: previous.panels.map((item) => (item.name === panel.name ? result.panel : item)),
          },
      );
    } catch (error) {
      if (state !== scope.current || generation !== state.generation) return;
      if ((error as { status?: number })?.status === 412) {
        setSnapshot(null);
        void load(true);
        return;
      }
      setErrors((previous) => new Set(previous).add(panel.name));
    } finally {
      if (state === scope.current && generation === state.generation) {
        state.pending.delete(panel.name);
        setPending([...state.pending]);
      }
    }
  }

  return (
    <section className="panel view-stack" aria-label="Information panels">
      <div className="panel-head">
        <h3>Panels</h3>
        <button
          className="button secondary"
          disabled={loading || pending.length > 0}
          onClick={() => void load()}
        >
          Reload panel list
        </button>
      </div>
      <p>
        Read-only information from the active profile. Refresh runs only the selected panel script.
      </p>
      {loading && <p role="status">Loading panels…</p>}
      {error && (
        <p role="alert" className="inline-error">
          {error}
        </p>
      )}
      {!loading && snapshot?.panels.length === 0 && <p>No panels configured</p>}
      {snapshot?.panels.some((panel) => panel.script_name != null) && !scope.current.namespace && (
        <p role="alert">Panel refresh needs a runtime identity. Reload the panel list to retry.</p>
      )}
      {snapshot?.panels.map((panel) => {
        const failed = errors.has(panel.name) || Boolean(panel.error);
        const refreshing = pending.includes(panel.name) || panel.refreshing;
        const iconColor = /^#?(?:[\da-f]{3}|[\da-f]{6}|[\da-f]{8})$/i.test(panel.icon_color ?? "")
          ? `#${panel.icon_color!.replace(/^#/, "")}`
          : undefined;
        const icons: Record<string, string> = {
          wifi: "◉",
          network: "⇄",
          globe: "◎",
          server: "▤",
          cloud: "☁",
          clock: "◷",
          power: "⏻",
          shield: "◇",
        };
        return (
          <article
            className={`information-panel panel-style-${["good", "alert", "error"].includes(panel.style ?? "") ? panel.style : "info"}`}
            key={panel.name}
          >
            <div className="panel-head">
              <h4 data-i18n-ignore>
                <span aria-hidden="true" style={{ color: iconColor }}>
                  {Object.hasOwn(icons, panel.icon ?? "") ? icons[panel.icon!] : "ⓘ"}
                </span>{" "}
                {panel.title}
              </h4>
              {panel.script_name != null && (
                <button
                  className="button secondary small"
                  aria-label={t("Refresh panel {name}").replace("{name}", panel.name)}
                  disabled={loading || refreshing || !scope.current.namespace}
                  onClick={() => void refresh(panel)}
                >
                  Refresh
                </button>
              )}
            </div>
            <pre data-i18n-ignore className="information-panel-content">
              {panel.content}
            </pre>
            {failed && (
              <p role="alert" className="inline-error">
                Panel refresh failed. Previous content is retained.
              </p>
            )}
            {refreshing ? (
              <p role="status">Refreshing…</p>
            ) : (
              panel.last_updated_at_unix != null && (
                <small>
                  <span>Last updated</span> {dateTime(panel.last_updated_at_unix)}
                </small>
              )
            )}
          </article>
        );
      })}
    </section>
  );
}
