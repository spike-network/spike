import { useEffect, useReducer, useRef, useState } from "react";
import { confirmAction } from "../confirm-dialog";
import type { ConnectionConfig } from "@/lib/connection";
import { apiFetch, type ControlGroupTestTask, type GroupsResponse } from "@/lib/spike-api";
import { GroupTestBatch } from "./group-batch-state";
import { Message, useTranslate } from "../i18n";
import { isTerminalGroupTest } from "../dashboard-model";

export function GroupBatchControl({
  connection,
  revision,
  names,
  tasks,
  onTask,
  onReserved,
}: {
  connection: ConnectionConfig;
  revision: number;
  names: string[];
  tasks: Record<string, ControlGroupTestTask>;
  onTask: (task: ControlGroupTestTask) => unknown;
  onReserved: (names: string[]) => void;
}) {
  const [, render] = useReducer((value) => value + 1, 0);
  const [session, setSession] = useState<GroupTestBatch<ControlGroupTestTask> | null>(null);
  const latest = useRef({ tasks, onTask, onReserved });
  latest.current = { tasks, onTask, onReserved };
  const t = useTranslate();
  useEffect(() => {
    const abort = new AbortController();
    const request = async <T,>(
      path: string,
      method: "GET" | "POST" | "DELETE",
      namespace?: string,
      body?: unknown,
    ) => {
      let received: string | null = null;
      const value = await apiFetch<T>(connection, path, {
        method,
        body,
        runtimeNamespace: namespace,
        // Keep a pending start receipt available for Cancel, even if the view closes.
        signal: method === "GET" ? abort.signal : undefined,
        onRuntime: (value) => {
          received = value;
        },
      });
      return { value, namespace: received };
    };
    const next = new GroupTestBatch<ControlGroupTestTask>(
      {
        context: () => request<GroupsResponse>("/spike/groups", "GET"),
        start: (group, namespace) =>
          request<ControlGroupTestTask>("/spike/group-tests", "POST", namespace, { group }),
        get: (id, namespace) =>
          request<ControlGroupTestTask>(`/spike/group-tests/${id}`, "GET", namespace),
        cancel: (id, namespace) =>
          request<ControlGroupTestTask>(`/spike/group-tests/${id}`, "DELETE", namespace),
        active: (group) =>
          Boolean(
            latest.current.tasks[group] && !isTerminalGroupTest(latest.current.tasks[group].status),
          ),
        record: (task) => latest.current.onTask(task),
      },
      revision,
      () => {
        render();
        latest.current.onReserved(next.reserved);
      },
    );
    setSession(next);
    void next.load();
    return () => {
      next.dispose();
      abort.abort();
      latest.current.onReserved([]);
    };
  }, [connection, revision]);
  return (
    <div className="group-batch-controls" aria-label="Cross-group tests">
      <div className="group-batch-actions">
        <button
          type="button"
          className="button secondary small"
          disabled={!session?.ready || session.running || names.length === 0}
          onClick={() => session?.start(names)}
        >
          Test matching groups
        </button>
        {session?.running && (
          <button
            type="button"
            className="button secondary small"
            disabled={session.cancelling}
            onClick={() => void session.cancel()}
          >
            Cancel batch
          </button>
        )}
        {session?.paused && session.task && (
          <button
            type="button"
            className="button secondary small"
            disabled={session.reading || session.cancelling}
            onClick={() => void session.poll()}
          >
            Retry status
          </button>
        )}
        {session?.paused && (
          <button
            type="button"
            className="button secondary small"
            disabled={session.starting || session.reading || session.cancelling}
            onClick={async () => {
              if (
                await confirmAction(
                  t("Stop observing"),
                  t("Stop observing this batch? An accepted test may continue in Core."),
                  t("Cancel"),
                )
              )
                session.forget();
            }}
          >
            Stop observing
          </button>
        )}
        {!session?.running && (
          <button
            type="button"
            className="button secondary small"
            disabled={!session || session.reading}
            onClick={() => void session?.load()}
          >
            Reload group catalog
          </button>
        )}
        {session && session.total > 0 && (
          <span role="status">
            <Message
              text="{done} of {total} groups processed"
              values={{ done: session.done, total: session.total }}
            />
          </span>
        )}
      </div>
      <small>
        Tests each matching group in full, one group at a time. Closing this page stops the queue;
        an accepted test may continue in Core.
      </small>
      {session?.message && <div role="status">{t(session.message)}</div>}
    </div>
  );
}
