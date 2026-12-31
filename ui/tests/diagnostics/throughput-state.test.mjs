import assert from "node:assert/strict";
import { ThroughputSession } from "../../app/diagnostics/throughput-task-state.ts";

const task = (values = {}) => ({
  id: 1,
  revision: 3,
  direction: "download",
  policy: "Mock Policy",
  status: "running",
  cancel_requested: false,
  created_at_unix_ms: 1000,
  started_at_unix_ms: 1001,
  duration_ms: 10000,
  byte_limit: 100000,
  bytes: 100,
  bytes_per_second: 50,
  ...values,
});
const receipt = (value) => ({ namespace: "mock-runtime", value });
const deferred = () => {
  let resolve;
  const promise = new Promise((done) => {
    resolve = done;
  });
  return { promise, resolve };
};
const originalSet = globalThis.setTimeout,
  originalClear = globalThis.clearTimeout;
const timers = new Map(),
  sessions = [];
let nextTimer = 0;
globalThis.setTimeout = (callback) => {
  const id = ++nextTimer;
  timers.set(id, callback);
  return id;
};
globalThis.clearTimeout = (id) => timers.delete(id);
const flush = () => new Promise((resolve) => setImmediate(resolve));
const tick = async () => {
  const [id, callback] = timers.entries().next().value;
  timers.delete(id);
  callback();
  await flush();
};
function fixture() {
  const calls = [],
    state = { snapshot: task(), fail: false, changes: 0 };
  const api = {
    async list() {
      calls.push("list");
      return receipt({ tasks: [state.snapshot] });
    },
    async start(body, namespace) {
      calls.push(["start", body, namespace]);
      return receipt(state.snapshot);
    },
    async get(id, namespace) {
      calls.push(["get", id, namespace]);
      if (state.fail) throw new Error("mock-secret");
      return receipt(state.snapshot);
    },
    async cancel(id, namespace) {
      calls.push(["cancel", id, namespace]);
      return receipt({ ...state.snapshot, status: "cancelled" });
    },
  };
  const session = new ThroughputSession(api, () => {
    state.changes++;
  });
  sessions.push(session);
  return { session, api, calls, state };
}
try {
  const first = fixture();
  await first.session.load();
  assert.equal(first.calls.length, 1, "opening is read-only");
  const pending = deferred();
  first.api.start = async (body, namespace) => {
    first.calls.push(["start", body, namespace]);
    return pending.promise;
  };
  const starting = first.session.start("upload", "Mock Policy");
  await first.session.start("upload", "Mock Policy");
  await first.session.cancel();
  assert.equal(first.session.starting, true);
  assert.equal(first.session.cancelRequested, true);
  first.state.snapshot = task({ direction: "upload" });
  pending.resolve(receipt(first.state.snapshot));
  await starting;
  assert.equal(first.session.task.status, "cancelled");
  assert.equal(first.session.tasks[0].status, "cancelled");
  assert.deepEqual(
    first.calls.filter((item) => Array.isArray(item) && item[0] === "start"),
    [["start", { direction: "upload", policy: "Mock Policy" }, "mock-runtime"]],
  );
  assert.equal(first.calls.filter((item) => Array.isArray(item) && item[0] === "cancel").length, 1);
  assert.equal(timers.size, 0);

  const lost = fixture();
  await lost.session.load();
  lost.api.start = async () => {
    lost.calls.push("lost-start");
    throw new Error("mock-secret");
  };
  await lost.session.start("download", "Mock Policy");
  assert.equal(lost.session.uncertain, true);
  await lost.session.start("download", "Mock Policy");
  await lost.session.load();
  assert.equal(lost.calls.filter((item) => item === "lost-start").length, 1);
  assert.doesNotMatch(lost.session.error, /mock-secret/);
  lost.session.observe(lost.session.tasks[0]);
  await flush();
  assert.equal(lost.session.uncertain, false);
  assert.equal(lost.session.task.id, 1);
  lost.session.dispose();

  const polling = fixture();
  await polling.session.load();
  await polling.session.start("download", "Mock Policy");
  polling.state.fail = true;
  await tick();
  await tick();
  await tick();
  assert.equal(polling.calls.filter((item) => Array.isArray(item) && item[0] === "get").length, 3);
  assert.equal(timers.size, 0, "observation stops after three failures");
  assert.match(polling.session.error, /Check status to resume/);
  assert.equal(
    polling.session.task.status,
    "running",
    "observation failure does not invent a task terminal state",
  );
  polling.state.fail = false;
  polling.state.snapshot = task({ status: "completed", bytes: 500 });
  await polling.session.check();
  assert.equal(polling.session.task.bytes, 500);
  assert.equal(polling.session.tasks[0].bytes, 500);
  assert.equal(polling.session.error, "");
  assert.equal(
    polling.calls.filter((item) => Array.isArray(item) && item[0] === "start").length,
    1,
  );

  const race = fixture();
  await race.session.load();
  await race.session.start("download", "Mock Policy");
  const oldRead = deferred();
  const oldList = deferred();
  race.api.get = async () => oldRead.promise;
  race.api.list = async () => oldList.promise;
  const reading = race.session.check();
  const listing = race.session.load();
  await race.session.cancel();
  oldRead.resolve(receipt(task({ bytes: 1 })));
  oldList.resolve(receipt({ tasks: [task()] }));
  await reading;
  await listing;
  assert.equal(race.session.task.status, "cancelled", "late progress cannot undo cancellation");
  assert.equal(race.session.tasks[0].status, "cancelled", "late history cannot undo cancellation");
  assert.equal(timers.size, 0);

  const changed = fixture();
  await changed.session.load();
  await changed.session.start("download", "Mock Policy");
  changed.api.list = async () => ({
    namespace: "mock-next",
    value: { tasks: [task({ created_at_unix_ms: 2000 })] },
  });
  await changed.session.load();
  assert.equal(changed.session.task, null);
  await changed.session.cancel();
  assert.equal(
    changed.calls.some((item) => Array.isArray(item) && item[0] === "cancel"),
    false,
  );
  assert.equal(changed.session.namespace, "mock-next");

  const reused = fixture();
  await reused.session.load();
  await reused.session.start("download", "Mock Policy");
  reused.state.snapshot = task({ created_at_unix_ms: 9000, bytes: 999 });
  await reused.session.check(2);
  assert.equal(reused.session.task.bytes, 100);
  assert.match(reused.session.error, /Unable to observe/);
  reused.session.stopObserving();
  assert.equal(reused.session.busy, false);
  assert.equal(reused.session.task, null);
  assert.equal(
    reused.calls.some((item) => Array.isArray(item) && item[0] === "cancel"),
    false,
  );
  reused.session.dispose();

  const closing = fixture();
  await closing.session.load();
  const late = deferred();
  closing.api.start = async () => late.promise;
  const submitted = closing.session.start("download", "Mock Policy");
  closing.session.dispose();
  const before = closing.state.changes;
  late.resolve(receipt(task()));
  await submitted;
  assert.equal(closing.state.changes, before);
  assert.equal(closing.session.task, null);

  const legacy = fixture();
  legacy.api.list = async () => ({ namespace: null, value: { tasks: [task()] } });
  await legacy.session.load();
  await legacy.session.start("download", "Mock Policy");
  assert.equal(legacy.session.namespace, "");
  assert.equal(legacy.calls.length, 0);

  const rejected = fixture();
  await rejected.session.load();
  rejected.api.start = async () => {
    throw Object.assign(new Error("mock-secret"), { status: 400 });
  };
  await rejected.session.start("download", "Mock Policy");
  assert.equal(rejected.session.uncertain, false);
  assert.match(rejected.session.error, /configured Testing URL/);
  console.log(
    "Throughput state covers pending cancellation, unknown-start locks, status-only recovery, bounded retries, stale reads, namespace/ID reuse, closure and definitive rejection",
  );
} finally {
  sessions.forEach((session) => session.dispose());
  globalThis.setTimeout = originalSet;
  globalThis.clearTimeout = originalClear;
}
