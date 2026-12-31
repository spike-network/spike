import { useEffect, useReducer, useState } from "react";
import { confirmAction } from "../confirm-dialog";
import type { ConnectionConfig } from "@/lib/connection";
import { apiFetch, type ControlPolicies } from "@/lib/spike-api";
import { dateTime, formatByteCount, formatRate } from "../dashboard-model";
import { useTranslate } from "../i18n";
import {
  ThroughputSession,
  throughputFinished,
  type ThroughputTask,
  type ThroughputReceipt,
} from "./throughput-task-state";

export function ThroughputView({
  connection,
  policies,
}: {
  connection: ConnectionConfig;
  policies: ControlPolicies | null;
}) {
  const [, render] = useReducer((value) => value + 1, 0);
  const [session, setSession] = useState<ThroughputSession | null>(null);
  const [direction, setDirection] = useState<"download" | "upload">("download");
  const [policy, setPolicy] = useState("DIRECT");
  const t = useTranslate();
  const choices = [
    ...new Set([
      "DIRECT",
      ...(policies?.policies ?? [])
        .filter((item) => item.type.toLowerCase() !== "reject")
        .map((item) => item.name),
      policy,
    ]),
  ];
  useEffect(() => {
    const abort = new AbortController();
    const request = async <T,>(
      path: string,
      method: "GET" | "POST" | "DELETE" = "GET",
      namespace?: string,
      body?: unknown,
    ): Promise<ThroughputReceipt<T>> => {
      let received: string | null = null;
      const value = await apiFetch<T>(connection, path, {
        method,
        body,
        runtimeNamespace: namespace,
        signal: abort.signal,
        onRuntime: (value) => {
          received = value;
        },
      });
      return { value, namespace: received };
    };
    const next = new ThroughputSession(
      {
        list: () => request<{ tasks: ThroughputTask[] }>("/spike/throughput-tests?limit=20"),
        start: (body, namespace) =>
          request<ThroughputTask>("/spike/throughput-tests", "POST", namespace, body),
        get: (id, namespace) =>
          request<ThroughputTask>(`/spike/throughput-tests/${id}`, "GET", namespace),
        cancel: (id, namespace) =>
          request<ThroughputTask>(`/spike/throughput-tests/${id}`, "DELETE", namespace),
      },
      render,
    );
    setSession(next);
    void next.load();
    return () => {
      next.dispose();
      abort.abort();
    };
  }, [connection]);
  const task = session?.task;
  const busy = !session || session.busy || session.reading;
  return (
    <section className="panel view-stack" aria-label="Policy throughput test">
      <div className="panel-head">
        <div>
          <p className="eyebrow">TRANSFER</p>
          <h3>Policy throughput test</h3>
        </div>
      </div>
      <p>
        Measure bounded transfer throughput using the configured Testing URL. Tests continue in Core
        when this page closes.
      </p>
      <form
        className="form-grid"
        onSubmit={(event) => {
          event.preventDefault();
          void session?.start(direction, policy);
        }}
      >
        <label>
          Direction
          <select
            aria-label="Transfer direction"
            disabled={busy}
            value={direction}
            onChange={(event) => setDirection(event.target.value as "download" | "upload")}
          >
            <option value="download">Download</option>
            <option value="upload">Upload</option>
          </select>
        </label>
        <label>
          Policy
          <select
            aria-label="Throughput policy"
            value={policy}
            disabled={busy}
            onChange={(event) => setPolicy(event.target.value)}
          >
            {choices.map((name) => (
              <option key={name} data-i18n-ignore>
                {name}
              </option>
            ))}
          </select>
        </label>
        <button className="button" type="submit" disabled={busy || !session?.namespace}>
          Start throughput test
        </button>
        <button
          className="button secondary"
          type="button"
          disabled={
            !session?.busy ||
            session.uncertain ||
            session.cancelling ||
            (session.starting && session.cancelRequested)
          }
          onClick={() => void session?.cancel()}
        >
          Cancel throughput test
        </button>
      </form>
      {session?.starting && (
        <p role="status">
          {session.cancelRequested
            ? "Cancellation will be sent when the task starts."
            : "Starting throughput test…"}
        </p>
      )}
      {session?.error && (
        <p role="alert" className="inline-error">
          {session.error}
        </p>
      )}
      {session?.uncertain && !session.error && (
        <p role="alert">Start result is unconfirmed. Check recent tasks before starting again.</p>
      )}
      {session?.uncertain && (
        <button
          className="button secondary"
          onClick={async () => {
            if (
              await confirmAction(
                t("Forget unconfirmed start"),
                t("Forget the unconfirmed start? This does not cancel or confirm any Core task."),
                t("Cancel"),
              )
            )
              session.dismissUnconfirmed();
          }}
        >
          Forget unconfirmed start
        </button>
      )}
      {task && (
        <div className="throughput-progress" role="group" aria-label="Throughput progress">
          <strong>{t(task.status[0].toUpperCase() + task.status.slice(1))}</strong>
          {" · "}
          <span data-i18n-ignore>{task.policy}</span>
          {" · "}
          <span>{task.direction === "upload" ? "Upload" : "Download"}</span>
          <p>
            {formatRate(task.bytes_per_second)} · {formatByteCount(task.bytes)} /{" "}
            {formatByteCount(task.byte_limit)}
          </p>
          <progress
            aria-label="Transferred bytes"
            max={Math.max(task.byte_limit, 1)}
            value={Math.min(task.bytes, task.byte_limit)}
          />
          {task.status === "failed" && (
            <p role="alert">Throughput test failed. Check the policy and configured Testing URL.</p>
          )}
          {task.cancel_requested && !throughputFinished(task) && (
            <p role="status">Cancellation requested</p>
          )}
          <button
            className="button secondary"
            disabled={session?.polling || session?.starting || session?.cancelling}
            onClick={() => void session?.check()}
          >
            Check task status
          </button>
          <button
            className="button secondary"
            disabled={session?.starting || session?.cancelling}
            onClick={async () => {
              if (
                await confirmAction(
                  t("Stop observing"),
                  t("Stop observing this task? It may continue in Core."),
                  t("Cancel"),
                )
              )
                session?.stopObserving();
            }}
          >
            Stop observing
          </button>
        </div>
      )}
      <details>
        <summary>Recent throughput tests</summary>
        <button
          className="button secondary"
          disabled={session?.reading || session?.starting || session?.cancelling}
          onClick={() => void session?.load()}
        >
          Reload recent tests
        </button>
        {session?.reading && <p role="status">Reading throughput tasks…</p>}
        {session && !session.reading && !session.tasks.length && <p>No recent throughput tests</p>}
        {session?.tasks.map((recent) => (
          <article className="throughput-recent" key={recent.id}>
            <time>{dateTime(recent.created_at_unix_ms, true)}</time>
            {" · "}
            <span data-i18n-ignore>{recent.policy}</span>
            {" · "}
            <span>{recent.direction === "upload" ? "Upload" : "Download"}</span>
            {" · "}
            <span>{t(recent.status[0].toUpperCase() + recent.status.slice(1))}</span>
            {" · "}
            {formatByteCount(recent.bytes)}
            {" · "}
            {formatRate(recent.bytes_per_second)}{" "}
            <button
              className="button secondary small"
              aria-label={t("Observe throughput task {id}").replace("{id}", String(recent.id))}
              disabled={
                session.starting || session.cancelling || session.reading || !session.namespace
              }
              onClick={() => session.observe(recent)}
            >
              Observe
            </button>
          </article>
        ))}
      </details>
    </section>
  );
}
