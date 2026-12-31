import { useEffect, useRef, useState } from "react";
import { confirmAction } from "../confirm-dialog";
import { type ConnectionConfig } from "@/lib/connection";
import {
  type ControlModules,
  type ControlProfileCurrent,
  type ControlProfileMutation,
  type ControlProfiles,
  type ControlScriptEvaluate,
  type ControlScripts,
  type ManagedProfileInfo,
  type StatusResponse,
  apiFetch,
  parseManagedProfile,
  profileStem,
} from "@/lib/spike-api";
import { shortProfile } from "../dashboard-model";
import { useModuleUpdates } from "./use-module-updates";
import { ErrorText, useControlLabel, useTranslate } from "../i18n";
import { ReloadPreview } from "./dashboard-reload-preview";

function formatManagedLabel(
  info: ManagedProfileInfo | null,
  t: (source: string) => string,
): string | null {
  if (!info) return null;
  const parts = [t("Managed")];
  if (info.intervalSeconds != null) {
    parts.push(`${info.intervalSeconds}s`);
  }
  if (info.strict === true) parts.push(t("strict"));
  if (info.strict === false) parts.push(t("relaxed"));
  return parts.join(" · ");
}

export function ProfileBar({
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
  const [error, setError] = useState<string | Error>("");
  const [listError, setListError] = useState("");
  const [listLoading, setListLoading] = useState(true);
  const [listRead, setListRead] = useState(0);
  const listScope = useRef({ connection, profile: status.profile });

  useEffect(() => {
    let cancelled = false;
    if (listScope.current.connection !== connection) setNames([]);
    if (listScope.current.connection !== connection || listScope.current.profile !== status.profile)
      setManaged(null);
    listScope.current = { connection, profile: status.profile };
    setListLoading(true);
    setListError("");
    void (async () => {
      try {
        const [list, current] = await Promise.all([
          apiFetch<ControlProfiles>(connection, "/spike/profiles"),
          apiFetch<ControlProfileCurrent>(connection, "/spike/profiles/current"),
        ]);
        if (cancelled) return;
        if (!Array.isArray(list.profiles)) throw new Error("Invalid profile inventory");
        setNames(list.profiles);
        setManaged(current.profile ? parseManagedProfile(current.profile) : null);
      } catch {
        if (!cancelled) setListError("Unable to load profiles. Retry the profile list.");
      } finally {
        if (!cancelled) setListLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [connection, status.profile, status.revision, listRead]);

  const switchProfile = async () => {
    if (!selected || selected === currentStem || listLoading || listError) return;
    setBusy(true);
    setError("");
    try {
      const checked = await apiFetch<ControlProfileMutation>(connection, "/spike/profiles/check", {
        method: "POST",
        body: { name: selected },
      });
      if (checked.error) throw new Error(checked.error);
      const switched = await apiFetch<ControlProfileMutation>(
        connection,
        "/spike/profiles/switch",
        { method: "POST", body: { name: selected } },
      );
      if (switched.error) throw new Error(switched.error);
      await onRuntimeChanged();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError : "Unable to switch profile");
    } finally {
      setBusy(false);
    }
  };

  const managedLabel = formatManagedLabel(managed, useTranslate());

  return (
    <section className="panel profile-bar" aria-label="Active profile">
      <div>
        <p className="eyebrow">ACTIVE PROFILE</p>
        <strong data-i18n-ignore>{shortProfile(status.profile)}</strong>
        {managedLabel && (
          <span className="managed-badge" data-i18n-ignore>
            {managedLabel}
          </span>
        )}
      </div>
      <div className="profile-bar-actions">
        <select
          aria-label="Available profiles"
          value={names.includes(selected) ? selected : currentStem}
          onChange={(event) => setSelected(event.target.value)}
          disabled={busy || listLoading || !!listError || names.length === 0}
        >
          {(names.length ? names : [currentStem]).map((name) => (
            <option key={name} value={name} data-i18n-ignore>
              {name}
            </option>
          ))}
        </select>
        <button
          className="button primary"
          type="button"
          onClick={() => void switchProfile()}
          disabled={busy || listLoading || !!listError || selected === currentStem}
        >
          {busy ? "Switching…" : "Switch"}
        </button>
      </div>
      {listError && (
        <div className="diagnostic-feedback is-error" role="alert">
          <span>{listError}</span>{" "}
          <button type="button" className="button" onClick={() => setListRead((read) => read + 1)}>
            Retry profile list
          </button>
        </div>
      )}
      {error && (
        <p className="diagnostic-feedback is-error" role="alert">
          <ErrorText error={error} />
        </p>
      )}
    </section>
  );
}

export function ConfigView({
  connection,
  status,
  onRuntimeChanged,
}: {
  connection: ConnectionConfig;
  status: StatusResponse;
  onRuntimeChanged: () => Promise<void>;
}) {
  const t = useTranslate();
  const label = useControlLabel();
  const [exportText, setExportText] = useState("");
  const [exportError, setExportError] = useState<string | Error>("");
  const [modules, setModules] = useState<ControlModules | null>(null);
  const [moduleName, setModuleName] = useState("");
  const [moduleUrl, setModuleUrl] = useState("");
  const [moduleBusy, setModuleBusy] = useState("");
  const [moduleError, setModuleError] = useState<string | Error>("");
  const [scripts, setScripts] = useState<ControlScripts | null>(null);
  const [scriptText, setScriptText] = useState("$done({trigger: $trigger, cron: $cronexp});");
  const [mockType, setMockType] = useState("cron");
  const [scriptResult, setScriptResult] = useState("");
  const [scriptBusy, setScriptBusy] = useState("");
  const [scriptError, setScriptError] = useState<string | Error>("");
  const moduleUpdate = useModuleUpdates(connection, async (isCurrent) => {
    try {
      const result = await apiFetch<ControlModules>(connection, "/spike/modules");
      if (!isCurrent()) return;
      setModules(result);
      setModuleError(result.error ?? "");
      await onRuntimeChanged();
    } catch {
      if (isCurrent()) setModuleError("Unable to list modules");
    }
  });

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
          setExportError(error instanceof Error ? error : "Unable to export profile");
        }
      }
      try {
        const result = await apiFetch<ControlModules>(connection, "/spike/modules");
        if (!cancelled) {
          setModules(result);
          if (result.error) setModuleError(result.error);
        }
      } catch (error) {
        if (!cancelled) {
          setModuleError(error instanceof Error ? error : "Unable to list modules");
        }
      }
      try {
        const result = await apiFetch<ControlScripts>(connection, "/spike/scripts");
        if (!cancelled) setScripts(result);
      } catch (error) {
        if (!cancelled) {
          setScriptError(error instanceof Error ? error : "Unable to list scripts");
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [connection, status.revision]);

  const mutateModules = async (body: Record<string, unknown>, label: string) => {
    setModuleBusy(label);
    setModuleError("");
    try {
      await moduleUpdate.start(body);
    } catch (error) {
      setModuleError(error instanceof Error ? error : "Module update failed");
    } finally {
      setModuleBusy("");
    }
  };

  const evaluateScript = async (body: Record<string, unknown>, label: string) => {
    setScriptBusy(label);
    setScriptError("");
    setScriptResult("");
    try {
      const result = await apiFetch<ControlScriptEvaluate>(
        connection,
        body.script_name ? "/spike/scripts/cron/evaluate" : "/spike/scripts/evaluate",
        { method: "POST", body, timeoutMs: 35_000 },
      );
      if (result.error) setScriptError(result.error);
      else setScriptResult(JSON.stringify(result.result ?? result, null, 2));
    } catch (error) {
      setScriptError(error instanceof Error ? error : "Script evaluation failed");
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
      <ProfileBar connection={connection} status={status} onRuntimeChanged={onRuntimeChanged} />

      <ReloadPreview connection={connection} status={status} />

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
          <p className="diagnostic-feedback is-error">
            <ErrorText error={exportError} />
          </p>
        )}
        <pre className="profile-export">{exportText || "—"}</pre>
      </section>

      <section className="panel diagnostic-panel">
        <div className="panel-head diagnostic-head">
          <div>
            <p className="eyebrow">MODULES</p>
            <h2>Installed overlays</h2>
            <p>Remote modules live in XDG state. Toggle or uninstall, then the runtime reloads.</p>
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
          <button className="button primary" disabled={moduleBusy !== "" || moduleUpdate.locked}>
            {moduleBusy === "install" ? "Installing…" : "Install"}
          </button>
        </form>
        {moduleError && (
          <p className="diagnostic-feedback is-error">
            <ErrorText error={moduleError} />
          </p>
        )}
        {(moduleUpdate.phase || moduleUpdate.error) && (
          <div className="diagnostic-feedback" role="status">
            {moduleUpdate.phase && (
              <p>
                {
                  {
                    submitting: "Submitting module update…",
                    running: "Updating modules…",
                    succeeded: "Module update completed.",
                    failed: "Module update failed.",
                    unknown: "Module update result is unconfirmed.",
                  }[moduleUpdate.phase]
                }
              </p>
            )}
            {moduleUpdate.error && <p role="alert">{moduleUpdate.error}</p>}
            <button
              className="button secondary small"
              type="button"
              disabled={moduleUpdate.querying || moduleBusy !== ""}
              onClick={() => void moduleUpdate.check()}
            >
              Check again
            </button>
            {moduleUpdate.canDismiss && (
              <button
                className="button secondary small"
                type="button"
                onClick={async () => {
                  if (
                    await confirmAction(
                      t("Stop observing"),
                      t(
                        "Stop observing this unconfirmed module update? This does not cancel an engine operation.",
                      ),
                      t("Cancel"),
                    )
                  ) {
                    void moduleUpdate.dismiss();
                  }
                }}
              >
                Stop observing
              </button>
            )}
          </div>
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
                  <td data-i18n-ignore>
                    {module.name}
                    <small className="module-url">{module.url}</small>
                  </td>
                  <td data-i18n-ignore>{label(module.source)}</td>
                  <td>{module.enabled ? "on" : "off"}</td>
                  <td className="module-actions">
                    <button
                      className="button secondary small"
                      type="button"
                      disabled={moduleBusy !== "" || moduleUpdate.locked}
                      onClick={() =>
                        void mutateModules({ [module.name]: !module.enabled }, module.name)
                      }
                    >
                      {module.enabled ? "Disable" : "Enable"}
                    </button>
                    <button
                      className="button danger small"
                      type="button"
                      disabled={moduleBusy !== "" || moduleUpdate.locked}
                      onClick={() => void mutateModules({ uninstall: module.name }, module.name)}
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
              Named evaluate and cron-by-name use the current snapshot. Temporary text is not
              written to disk.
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
                  <td data-i18n-ignore>{script.name}</td>
                  <td data-i18n-ignore>{label(script.type)}</td>
                  <td data-i18n-ignore>{script.cronexp ?? script.event_name ?? "—"}</td>
                  <td className="module-actions">
                    <button
                      className="button secondary small"
                      type="button"
                      disabled={scriptBusy !== ""}
                      onClick={() => void evaluateScript({ name: script.name }, script.name)}
                    >
                      Evaluate
                    </button>
                    {script.type === "cron" && (
                      <button
                        className="button secondary small"
                        type="button"
                        disabled={scriptBusy !== ""}
                        onClick={() =>
                          void evaluateScript({ script_name: script.name }, script.name)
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
            void evaluateScript({ script_text: scriptText, mock_type: mockType }, "text");
          }}
        >
          <label>
            <span>mock_type</span>
            <select value={mockType} onChange={(event) => setMockType(event.target.value)}>
              {["cron", "generic", "http-request", "http-response", "rule", "dns", "event"].map(
                (type) => (
                  <option key={type} value={type} data-i18n-ignore>
                    {label(type)}
                  </option>
                ),
              )}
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
          <p className="diagnostic-feedback is-error">
            <ErrorText error={scriptError} />
          </p>
        )}
        {scriptResult && <pre className="script-result">{scriptResult}</pre>}
      </section>
    </div>
  );
}
