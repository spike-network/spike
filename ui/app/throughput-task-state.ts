export interface ThroughputTask {
  id: number;
  revision: number;
  direction: "download" | "upload";
  policy: string;
  status: "queued" | "running" | "completed" | "cancelled" | "failed";
  cancel_requested: boolean;
  created_at_unix_ms: number;
  started_at_unix_ms?: number;
  completed_at_unix_ms?: number;
  duration_ms: number;
  byte_limit: number;
  bytes: number;
  bytes_per_second: number;
}
export interface ThroughputReceipt<T> {
  value: T;
  namespace: string | null;
}
export interface ThroughputAPI {
  list(): Promise<ThroughputReceipt<{ tasks: ThroughputTask[] }>>;
  start(
    request: { direction: "download" | "upload"; policy: string },
    namespace: string,
  ): Promise<ThroughputReceipt<ThroughputTask>>;
  get(id: number, namespace: string): Promise<ThroughputReceipt<ThroughputTask>>;
  cancel(id: number, namespace: string): Promise<ThroughputReceipt<ThroughputTask>>;
}
export const throughputFinished = (task: ThroughputTask) =>
  ["completed", "cancelled", "failed"].includes(task.status);
function valid(task: ThroughputTask): boolean {
  return (
    Number.isSafeInteger(task?.id) &&
    task.id > 0 &&
    Number.isSafeInteger(task.created_at_unix_ms) &&
    ["queued", "running", "completed", "cancelled", "failed"].includes(task.status)
  );
}
function sameTask(a: ThroughputTask, b: ThroughputTask): boolean {
  return (
    a.id === b.id &&
    a.created_at_unix_ms === b.created_at_unix_ms &&
    a.revision === b.revision &&
    a.direction === b.direction &&
    a.policy === b.policy
  );
}

export class ThroughputSession {
  tasks: ThroughputTask[] = [];
  task: ThroughputTask | null = null;
  namespace = "";
  reading = false;
  starting = false;
  cancelling = false;
  polling = false;
  cancelRequested = false;
  uncertain = false;
  error = "";
  private live = true;
  private generation = 0;
  private readVersion = 0;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private api: ThroughputAPI;
  private changed: () => void;
  constructor(api: ThroughputAPI, changed: () => void) {
    this.api = api;
    this.changed = changed;
  }
  get busy() {
    return this.starting || this.uncertain || Boolean(this.task && !throughputFinished(this.task));
  }
  dispose() {
    this.live = false;
    this.generation++;
    clearTimeout(this.timer);
  }
  private current(generation: number) {
    return this.live && generation === this.generation;
  }
  private accept(task: ThroughputTask) {
    const current = this.task;
    if (
      current &&
      sameTask(current, task) &&
      ((throughputFinished(current) && !throughputFinished(task)) ||
        current.bytes > task.bytes ||
        (current.status === "running" && task.status === "queued") ||
        (current.cancel_requested && !task.cancel_requested && !throughputFinished(task)))
    )
      task = current;
    this.task = task;
    this.tasks = this.tasks.map((item) => (sameTask(item, task) ? task : item));
  }
  private schedule() {
    clearTimeout(this.timer);
    if (this.live && this.task && !throughputFinished(this.task))
      this.timer = setTimeout(() => void this.check(), 500);
  }

  async load() {
    if (!this.live || this.reading || this.starting || this.cancelling) return;
    this.reading = true;
    this.error = "";
    this.changed();
    const generation = this.generation;
    try {
      const result = await this.api.list();
      if (!this.current(generation)) return;
      if (!result.namespace || !Array.isArray(result.value.tasks))
        throw new Error("Runtime identity missing");
      if (this.namespace && this.namespace !== result.namespace) {
        clearTimeout(this.timer);
        this.generation++;
        this.task = null;
        this.uncertain = false;
        this.polling = false;
        this.cancelling = false;
        this.cancelRequested = false;
      }
      this.namespace = result.namespace;
      this.tasks = result.value.tasks.filter(valid).slice(0, 20);
      const active = this.task && this.tasks.find((task) => sameTask(task, this.task!));
      if (active) {
        this.accept(active);
        if (throughputFinished(this.task!)) clearTimeout(this.timer);
      }
    } catch {
      if (!this.current(generation)) return;
      this.error = "Unable to read throughput tasks. Retry checks status only.";
    } finally {
      if (this.live) {
        this.reading = false;
        this.changed();
      }
    }
  }

  observe(task: ThroughputTask) {
    if (
      !this.live ||
      this.reading ||
      this.starting ||
      this.cancelling ||
      !this.namespace ||
      !this.tasks.some((item) => sameTask(item, task))
    )
      return;
    clearTimeout(this.timer);
    this.generation++;
    this.polling = false;
    this.task = task;
    this.uncertain = false;
    this.cancelRequested = false;
    this.error = "";
    this.changed();
    void this.check();
  }

  async start(direction: "download" | "upload", policy: string) {
    if (!this.live || this.busy || this.reading || !this.namespace || !policy) return;
    clearTimeout(this.timer);
    const generation = ++this.generation;
    const namespace = this.namespace;
    this.starting = true;
    this.task = null;
    this.cancelRequested = false;
    this.error = "";
    this.changed();
    try {
      const result = await this.api.start({ direction, policy }, namespace);
      if (!this.current(generation)) return;
      if (result.namespace !== namespace || !valid(result.value))
        throw new Error("Unconfirmed receipt");
      this.task = result.value;
      this.tasks = [
        result.value,
        ...this.tasks.filter((task) => task.id !== result.value.id),
      ].slice(0, 20);
      this.starting = false;
      if (this.cancelRequested && !throughputFinished(this.task)) await this.cancel();
      else this.schedule();
    } catch (error) {
      if (!this.current(generation)) return;
      const status = (error as { status?: number })?.status;
      this.uncertain = ![400, 401, 403, 404, 412, 422].includes(status ?? 0);
      this.error = this.uncertain
        ? "Start result is unconfirmed. Check recent tasks before starting again."
        : "Unable to start throughput test. Check the policy, runtime and configured Testing URL.";
    } finally {
      if (this.current(generation)) {
        this.starting = false;
        this.changed();
      }
    }
  }

  async check(attempt = 0) {
    if (
      !this.live ||
      this.polling ||
      this.starting ||
      this.cancelling ||
      !this.task ||
      !this.namespace
    )
      return;
    clearTimeout(this.timer);
    this.polling = true;
    const generation = this.generation,
      original = this.task,
      version = ++this.readVersion;
    try {
      const result = await this.api.get(original.id, this.namespace);
      if (!this.current(generation) || version !== this.readVersion) return;
      if (
        result.namespace !== this.namespace ||
        !valid(result.value) ||
        !sameTask(original, result.value)
      )
        throw new Error("Task identity changed");
      this.accept(result.value);
      this.error = "";
      this.schedule();
    } catch {
      if (!this.current(generation) || version !== this.readVersion) return;
      if (attempt < 2) this.timer = setTimeout(() => void this.check(attempt + 1), 500);
      else
        this.error =
          "Unable to observe throughput test. Check status to resume; no test is resubmitted.";
    } finally {
      if (this.current(generation) && version === this.readVersion) {
        this.polling = false;
        this.changed();
      }
    }
  }

  async cancel() {
    if (!this.live || this.cancelling || !this.busy || this.uncertain) return;
    this.cancelRequested = true;
    this.changed();
    if (this.starting || !this.task) return;
    clearTimeout(this.timer);
    const generation = this.generation,
      original = this.task;
    this.readVersion++;
    this.polling = false;
    this.cancelling = true;
    this.changed();
    try {
      const result = await this.api.cancel(original.id, this.namespace);
      if (!this.current(generation)) return;
      if (
        result.namespace !== this.namespace ||
        !valid(result.value) ||
        !sameTask(original, result.value)
      )
        throw new Error("Task identity changed");
      this.accept(result.value);
      this.error = "";
      this.schedule();
    } catch {
      if (this.current(generation))
        this.error = "Cancellation is unconfirmed. Check task status before retrying.";
    } finally {
      if (this.current(generation)) {
        this.cancelling = false;
        this.changed();
      }
    }
  }

  dismissUnconfirmed() {
    if (!this.uncertain || !this.live) return;
    this.uncertain = false;
    this.cancelRequested = false;
    this.error = "";
    this.changed();
  }

  stopObserving() {
    if (!this.live || this.starting || this.cancelling || !this.task) return;
    clearTimeout(this.timer);
    this.generation++;
    this.polling = false;
    this.task = null;
    this.cancelRequested = false;
    this.error = "";
    this.changed();
  }
}
