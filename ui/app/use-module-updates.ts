import { useEffect, useRef, useState } from "react";
import { type ConnectionConfig } from "@/lib/connection";
import { apiFetch } from "@/lib/spike-api";
import {
  ModuleUpdates,
  moduleCompletion,
  moduleTaskStorageKey,
  type ModuleUpdateState,
} from "@/lib/module-updates";

const initial: ModuleUpdateState = {
  id: null,
  phase: null,
  locked: true,
  error: "",
  canDismiss: false,
};

export function useModuleUpdates(
  connection: ConnectionConfig,
  settled: (isCurrent: () => boolean) => Promise<void>,
) {
  const owner = useRef<ModuleUpdates | null>(null);
  const onSettled = useRef(settled);
  onSettled.current = settled;
  const [state, setState] = useState(initial);
  const [querying, setQuerying] = useState(false);
  const poll = useRef<() => Promise<void>>(async () => {});

  useEffect(() => {
    let current = true;
    let timer: ReturnType<typeof setTimeout>;
    let reads = 0;
    let failures = 0;
    let previous: string | null = null;
    owner.current = null;
    setState(initial);
    const check = async () => {
      const manager = owner.current;
      if (!current || !manager) return;
      setQuerying(true);
      const next = await manager.check();
      if (!current || owner.current !== manager) return;
      setQuerying(false);
      reads++;
      failures = next.error ? failures + 1 : 0;
      setState(next);
      const completion = moduleCompletion(next);
      if (completion && previous !== completion) {
        void onSettled.current(() => current && owner.current === manager).catch(() => {});
      }
      previous = completion;
      if (
        (next.phase === "running" || next.phase === "submitting") &&
        failures < 3 &&
        reads < 120
      ) {
        clearTimeout(timer);
        timer = setTimeout(() => void check(), 500);
      } else if (reads >= 120 && next.phase === "running" && !next.error) {
        setState({
          ...next,
          error: "Module update status checks paused. Check again to continue.",
        });
      }
    };
    poll.current = async () => {
      clearTimeout(timer);
      reads = failures = 0;
      await check();
    };
    void (async () => {
      try {
        const key = moduleTaskStorageKey(connection);
        if (!current) return;
        owner.current = new ModuleUpdates(
          (path, body) =>
            apiFetch(connection, path, {
              ...(body ? { method: "POST", body } : {}),
              timeoutMs: 30_000,
            }),
          localStorage,
          key,
        );
        await check();
      } catch {
        if (current)
          setState({
            ...initial,
            error: "Module task storage is unavailable. No new update was submitted.",
          });
      }
    })();
    return () => {
      current = false;
      owner.current = null;
      clearTimeout(timer);
    };
  }, [connection.baseUrl, connection.secret]);

  const start = async (changes: Record<string, unknown>) => {
    const manager = owner.current;
    if (!manager) return;
    setState((old) => ({ ...old, locked: true, phase: "submitting", error: "" }));
    try {
      const next = await manager.start(changes);
      if (owner.current !== manager) return;
      setState(next);
      await poll.current();
    } catch {
      if (owner.current === manager)
        setState({
          ...manager.state(),
          locked: true,
          error: "Module update result is unconfirmed. Check again before submitting changes.",
        });
    }
  };
  const dismiss = async () => {
    const manager = owner.current;
    if (!manager) return;
    try {
      const next = await manager.dismissUnknown();
      if (owner.current === manager) setState(next);
    } catch {
      if (owner.current === manager) await poll.current();
    }
  };
  return { ...state, querying, start, check: () => poll.current(), dismiss };
}
