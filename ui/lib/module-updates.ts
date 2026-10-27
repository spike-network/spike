export interface ModuleTask {
  id: string;
  task_namespace: string;
  status: "running" | "succeeded" | "failed";
}
type Phase = ModuleTask["status"] | "submitting" | "unknown";
interface Reference {
  id: string;
  namespace: string | null;
  phase: Phase;
}
interface TaskList {
  schema_version: number;
  task_namespace: string;
  tasks: ModuleTask[];
}
type Request = (path: string, body?: unknown) => Promise<unknown>;
export interface ModuleUpdateState {
  id: string | null;
  phase: Phase | null;
  error: string;
  locked: boolean;
  /** Another operation is running after this reference completed. */
  busy: boolean;
  canDismiss: boolean;
}
const queryError = "Unable to check module updates. Retry the status query.";
const unknownError = "Module update result is unconfirmed. Check again before submitting changes.";
const storageError = "Module task storage is unavailable. No new update was submitted.";
const failedError = "Module update failed. Inspect the current module and runtime state.";
const isRunning = (phase?: Phase) =>
  phase === "running" || phase === "submitting" || phase === "unknown";
// An unreadable stored reference names no task, so it is treated as an
// unconfirmed operation that can be dismissed once no task is running.
const unreadable: Reference = { id: "", namespace: null, phase: "unknown" };

export class ModuleUpdates {
  private ref: Reference | null;
  private namespace: string | null = null;
  private submitting = false;
  private error = "";
  private canDismiss = false;
  private queryFailed = false;
  private otherRunning = false;
  private checking: Promise<ModuleUpdateState> | null = null;
  private request: Request;
  private storage: Storage;
  private key: string;
  private makeId: () => string;

  constructor(
    request: Request,
    storage: Storage,
    key: string,
    makeId: () => string = () =>
      Array.from(crypto.getRandomValues(new Uint32Array(4)), (word) =>
        word.toString(16).padStart(8, "0"),
      ).join("-"),
  ) {
    this.request = request;
    this.storage = storage;
    this.key = key;
    this.makeId = makeId;
    try {
      this.ref = this.read();
    } catch {
      this.ref = null;
    }
  }

  private read(): Reference | null {
    let raw: string | null;
    try {
      raw = this.storage.getItem(this.key);
    } catch {
      throw new Error(storageError);
    }
    if (!raw) return null;
    let ref: Reference;
    try {
      ref = JSON.parse(raw) as Reference;
    } catch {
      return unreadable;
    }
    if (
      !ref ||
      typeof ref.id !== "string" ||
      !ref.id ||
      !(ref.namespace === null || typeof ref.namespace === "string") ||
      !["submitting", "running", "unknown", "succeeded", "failed"].includes(ref.phase)
    ) {
      return unreadable;
    }
    return ref;
  }

  private write(next: Reference | null) {
    if (this.read()?.id !== this.ref?.id) throw new Error(queryError);
    if (next) this.storage.setItem(this.key, JSON.stringify(next));
    else this.storage.removeItem(this.key);
    this.ref = next;
  }

  state(): ModuleUpdateState {
    return {
      id: this.ref?.id ?? null,
      phase: this.ref?.phase ?? null,
      error: this.error,
      locked:
        this.submitting || this.queryFailed || this.otherRunning || isRunning(this.ref?.phase),
      busy: this.otherRunning,
      canDismiss: this.canDismiss,
    };
  }

  private accept(task: ModuleTask, namespace: string) {
    if (
      !task ||
      typeof task.id !== "string" ||
      task.task_namespace !== namespace ||
      !["running", "succeeded", "failed"].includes(task.status)
    )
      throw new Error(queryError);
    this.write({ id: task.id, namespace, phase: task.status });
    this.error = task.status === "failed" ? failedError : "";
  }

  check(): Promise<ModuleUpdateState> {
    if (this.submitting) return Promise.resolve(this.state());
    if (!this.checking)
      this.checking = this.readState().finally(() => {
        this.checking = null;
      });
    return this.checking;
  }

  private async readState(): Promise<ModuleUpdateState> {
    this.error = "";
    this.canDismiss = false;
    this.queryFailed = false;
    this.otherRunning = false;
    try {
      this.ref = this.read();
      let list: TaskList;
      try {
        list = (await this.request("/spike/module-updates")) as TaskList;
      } catch (error) {
        if ((error as { status?: number }).status !== 404) throw error;
        const inventory = (await this.request("/spike/modules")) as {
          modules?: unknown[];
          error?: unknown;
        };
        if (!Array.isArray(inventory?.modules) || inventory.error) throw new Error(queryError);
        this.namespace = null;
        if (this.ref && isRunning(this.ref.phase)) {
          this.write({ ...this.ref, phase: "unknown" });
          this.error = unknownError;
          this.canDismiss = true;
        }
        return this.state();
      }
      if (list?.schema_version !== 1 || !list.task_namespace || !Array.isArray(list.tasks))
        throw new Error(queryError);
      this.namespace = list.task_namespace;
      const running = list.tasks.find((task) => task.status === "running");
      const matched =
        this.ref?.namespace === list.task_namespace
          ? list.tasks.find((task) => task.id === this.ref?.id)
          : undefined;
      if (this.ref && isRunning(this.ref.phase) && !matched) {
        this.write({ ...this.ref, phase: "unknown" });
        this.error = unknownError;
        this.canDismiss = !running;
      } else if (matched && (isRunning(this.ref?.phase) || !running)) {
        // Report this reference's own completion before observing another task.
        this.accept(matched, list.task_namespace);
        this.otherRunning = !!running && running !== matched;
      } else if (running) {
        this.accept(running, list.task_namespace);
      } else if (this.ref?.phase === "failed") {
        this.error = failedError;
      }
    } catch (error) {
      this.error = (error as Error)?.message === storageError ? storageError : queryError;
      this.queryFailed = true;
    }
    return this.state();
  }

  async start(changes: Record<string, unknown>): Promise<ModuleUpdateState> {
    const state = await this.check();
    // A confirmed failed operation permits a new, distinct user action.
    if (this.submitting || state.locked) {
      this.error = state.error || "A module update is already in progress.";
      return this.state();
    }
    let ref: Reference;
    try {
      ref = { id: this.makeId(), namespace: this.namespace, phase: "submitting" };
      this.write(ref);
    } catch {
      this.error = storageError;
      this.queryFailed = true;
      return this.state();
    }
    this.submitting = true;
    this.error = "";
    try {
      if (ref.namespace) {
        const task = (await this.request("/spike/module-updates", {
          id: ref.id,
          task_namespace: ref.namespace,
          changes,
        })) as ModuleTask;
        if (task?.id !== ref.id) throw new Error(unknownError);
        this.accept(task, ref.namespace);
      } else {
        const result = (await this.request("/spike/modules", changes)) as {
          ok?: boolean;
          error?: unknown;
        };
        this.write({
          ...ref,
          phase: result?.ok === true ? "succeeded" : result?.error ? "failed" : "unknown",
        });
        this.error =
          this.ref?.phase === "succeeded"
            ? ""
            : this.ref?.phase === "failed"
              ? failedError
              : unknownError;
      }
    } catch (error) {
      const rejected = [400, 401, 403, 404, 409, 422].includes(
        (error as { status?: number }).status ?? 0,
      );
      this.error = rejected ? "Module update was not accepted." : unknownError;
      this.write({ ...ref, phase: rejected ? "failed" : "unknown" });
    } finally {
      this.submitting = false;
    }
    return this.state();
  }

  async dismissUnknown(): Promise<ModuleUpdateState> {
    await this.check();
    if (this.ref?.phase !== "unknown" || !this.canDismiss) throw new Error(queryError);
    this.write(null);
    this.error = "";
    this.canDismiss = false;
    return this.state();
  }
}

export function moduleTaskStorageKey(connection: { baseUrl: string }): string {
  // Runtime namespaces guard task identity; rotating the API secret must not lose observation.
  return "spike-web:module-update:" + encodeURIComponent(connection.baseUrl);
}

export function moduleCompletion(state: ModuleUpdateState): string | null {
  return state.id && (state.phase === "succeeded" || state.phase === "failed")
    ? `${state.id}:${state.phase}`
    : null;
}
