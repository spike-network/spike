import { useEffect, useRef, useState } from "react";
import type { ConnectionConfig } from "@/lib/connection";
import { apiFetch, type StatusResponse } from "@/lib/spike-api";
import { useTranslate } from "../i18n";

interface Change {
  field: string;
  before: string;
  after: string;
}
interface Preview {
  ok: boolean;
  current_revision: number;
  candidate_revision?: number;
  classification: string;
  hot_applied?: Change[];
  restart_required?: Change[];
  errors?: { code: string; message: string }[];
}
function classification(value: string) {
  switch (value) {
    case "no_change":
      return "No changes";
    case "hot_apply":
      return "Hot update";
    case "restart_required":
      return "Restart required";
    case "mixed":
      return "Hot update and restart required";
    case "invalid":
      return "Invalid candidate";
    default:
      return null;
  }
}

function Changes({ title, changes }: { title: string; changes: Change[] }) {
  const t = useTranslate();
  if (!changes.length) return null;
  return (
    <div className="view-stack">
      <h3>{t(title)}</h3>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Field</th>
              <th>Before</th>
              <th>After</th>
            </tr>
          </thead>
          <tbody>
            {changes.map((change, index) => (
              <tr key={index}>
                <td data-i18n-ignore>{change.field}</td>
                <td data-i18n-ignore>{change.before}</td>
                <td data-i18n-ignore>{change.after}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function ReloadPreview({
  connection,
  status,
}: {
  connection: ConnectionConfig;
  status: StatusResponse;
}) {
  const t = useTranslate();
  const [result, setResult] = useState<Preview | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const operation = useRef<AbortController | null>(null);
  const binding = useRef({ connection, revision: status.revision, profile: status.profile });
  binding.current = { connection, revision: status.revision, profile: status.profile };
  useEffect(() => {
    operation.current?.abort();
    operation.current = null;
    setResult(null);
    setError("");
    setBusy(false);
    return () => {
      operation.current?.abort();
      operation.current = null;
    };
  }, [connection, status.revision, status.profile]);

  const preview = async () => {
    if (operation.current) return;
    const request = new AbortController(),
      scope = binding.current;
    operation.current = request;
    const current = () =>
      operation.current === request &&
      scope.connection === binding.current.connection &&
      scope.revision === binding.current.revision &&
      scope.profile === binding.current.profile;
    setBusy(true);
    setError("");
    setResult(null);
    try {
      let namespace: string | null = null;
      const before = await apiFetch<StatusResponse>(connection, "/spike/status", {
        signal: request.signal,
        onRuntime: (value) => {
          namespace = value;
        },
      });
      if (!current()) return;
      if (!namespace) {
        setError("Runtime identity unavailable. Refresh status before previewing.");
        return;
      }
      if (before.revision !== scope.revision || before.profile !== scope.profile) {
        setError("Profile changed. Refresh status and run the preview again.");
        return;
      }
      let received: string | null = null;
      const value = await apiFetch<Preview>(connection, "/spike/reload/preview", {
        method: "POST",
        runtimeNamespace: namespace,
        signal: request.signal,
        timeoutMs: 35000,
        onRuntime: (value) => {
          received = value;
        },
      });
      if (!current()) return;
      if (received !== namespace || value.current_revision !== scope.revision) {
        setError("Profile changed. Refresh status and run the preview again.");
        return;
      }
      if (!classification(value.classification)) throw new Error("Unsupported preview");
      setResult(value);
    } catch {
      if (current()) setError("Unable to preview reload. Check the active profile and try again.");
    } finally {
      if (current()) {
        operation.current = null;
        setBusy(false);
      }
    }
  };

  return (
    <section className="panel view-stack" aria-label="Reload preview">
      <div className="panel-head">
        <div>
          <h2>Reload preview</h2>
          <p>
            Preview checks the active profile without applying changes. Reload profile is a separate
            action.
          </p>
        </div>
        <button
          type="button"
          className="button secondary"
          disabled={busy}
          onClick={() => void preview()}
        >
          {busy ? "Previewing…" : "Preview reload"}
        </button>
      </div>
      {error && <p role="alert">{t(error)}</p>}
      {result && (
        <>
          <strong role="status">{t(classification(result.classification)!)}</strong>
          <dl>
            <dt>Current revision</dt>
            <dd>{result.current_revision}</dd>
            {result.candidate_revision !== undefined && (
              <>
                <dt>Candidate revision</dt>
                <dd>{result.candidate_revision}</dd>
              </>
            )}
          </dl>
          {!result.ok && (
            <p role="alert">
              {t(
                result.errors?.some((issue) => issue.code === "revision_exhausted")
                  ? "The revision limit was reached. Restart the engine before reloading."
                  : "The candidate profile could not be validated. Check the configuration before reloading.",
              )}
            </p>
          )}
          <Changes title="Hot update" changes={result.hot_applied ?? []} />
          <Changes title="Restart required" changes={result.restart_required ?? []} />
        </>
      )}
    </section>
  );
}
