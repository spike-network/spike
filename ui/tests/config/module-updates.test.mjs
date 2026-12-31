import assert from "node:assert/strict";
import test from "node:test";
import { ModuleUpdates, moduleCompletion, moduleTaskStorageKey } from "../../lib/module-updates.ts";

function fixture({ legacy = false, immediate = false } = {}) {
  const entries = new Map();
  const storage = {
    getItem: (k) => entries.get(k) ?? null,
    setItem: (k, v) => entries.set(k, v),
    removeItem: (k) => entries.delete(k),
  };
  let namespace = "mock-runtime",
    tasks = [],
    posts = 0,
    lostReceipt = false,
    queryFails = false,
    serial = 0,
    legacyResult = { ok: true, modules: [] };
  const request = async (path, body) => {
    if (path === "/spike/modules") {
      if (!body) return { ok: true, modules: [] };
      posts++;
      if (lostReceipt) throw new Error("mock receipt lost");
      return legacyResult;
    }
    if (legacy) throw Object.assign(new Error("mock missing endpoint"), { status: 404 });
    if (!body && queryFails) throw new Error("mock disconnected");
    if (!body) return { schema_version: 1, task_namespace: namespace, tasks };
    posts++;
    const saved = JSON.parse(entries.get("mock-key"));
    assert.equal(saved.id, body.id);
    assert.equal(saved.namespace, body.task_namespace);
    assert.equal(saved.phase, "submitting");
    assert.deepEqual(Object.keys(saved).sort(), ["id", "namespace", "phase"]);
    const task = {
      id: body.id,
      task_namespace: namespace,
      status: immediate ? "succeeded" : "running",
    };
    tasks.push(task);
    if (lostReceipt) throw new Error("mock receipt lost");
    return task;
  };
  return {
    storage,
    entries,
    request,
    create: () =>
      new ModuleUpdates(request, storage, "mock-key", () => `mock-operation-${++serial}`),
    get tasks() {
      return tasks;
    },
    get posts() {
      return posts;
    },
    loseReceipt() {
      lostReceipt = true;
    },
    failQueries() {
      queryFails = true;
    },
    legacyFailure() {
      legacyResult = { error: "mock-secret must never appear in UI feedback" };
    },
    restart() {
      namespace = "mock-restarted";
      tasks = [];
    },
  };
}

test("lost receipt recovers the same task after reopening without reposting", async () => {
  const f = fixture();
  f.loseReceipt();
  assert.equal((await f.create().start({ "mock-module": false })).phase, "unknown");
  const reopened = f.create();
  assert.equal((await reopened.check()).phase, "running");
  assert.equal((await reopened.start({ "mock-module": true })).locked, true);
  assert.equal(f.posts, 1);
  f.tasks[0].status = "succeeded";
  assert.equal((await reopened.check()).locked, false);
});

test("namespace changes require confirmation and read failures cannot unlock", async () => {
  const f = fixture();
  const manager = f.create();
  await manager.start({ "mock-module": false });
  f.restart();
  const unknown = await manager.check();
  assert.equal(unknown.phase, "unknown");
  assert.equal(unknown.canDismiss, true);
  f.failQueries();
  assert.equal((await manager.check()).canDismiss, false);
  await assert.rejects(manager.dismissUnknown());
  assert.equal(f.posts, 1);
});

test("unknown legacy receipt is not inferred from inventory or automatically repeated", async () => {
  const f = fixture({ legacy: true });
  f.entries.set(
    "mock-key",
    JSON.stringify({ id: "mock-old", namespace: null, phase: "submitting" }),
  );
  const manager = f.create();
  const state = await manager.check();
  assert.equal(state.phase, "unknown");
  assert.equal(state.canDismiss, true);
  assert.equal((await manager.start({ "mock-module": true })).locked, true);
  assert.equal((await manager.dismissUnknown()).locked, false);
  assert.equal(f.posts, 0);
});

test("storage failure prevents submission and stored references contain no credentials", async () => {
  const f = fixture();
  const broken = new ModuleUpdates(
    f.request,
    {
      ...f.storage,
      setItem() {
        throw new Error("mock storage denied");
      },
    },
    "mock-key",
  );
  const failed = await broken.start({ "mock-module": true });
  assert.match(failed.error, /storage/);
  assert.doesNotMatch(failed.error, /unconfirmed/);
  assert.equal(failed.locked, true);
  assert.equal(failed.phase, null);
  assert.equal(f.posts, 0);
  const key = await moduleTaskStorageKey({
    baseUrl: "https://example.test",
    secret: "mock-secret",
  });
  assert.ok(!key.includes("mock-secret"));
  assert.equal(
    key,
    await moduleTaskStorageKey({ baseUrl: "https://example.test", secret: "mock-other" }),
  );
});

test("confirmed failure permits a new action but failed status query does not", async () => {
  const f = fixture();
  const manager = f.create();
  await manager.start({ "mock-module": false });
  f.tasks[0].status = "failed";
  assert.equal((await manager.check()).locked, false);
  f.failQueries();
  assert.equal((await manager.check()).locked, true);
  assert.equal((await manager.start({ "mock-module": true })).locked, true);
  assert.equal(f.posts, 1);
});

test("independent immediate completions each trigger inventory reconciliation", async () => {
  const f = fixture({ immediate: true });
  const manager = f.create();
  const first = await manager.start({ "mock-module": true });
  const second = await manager.start({ "mock-module": false });
  assert.equal(first.phase, "succeeded");
  assert.equal(second.phase, "succeeded");
  assert.notEqual(moduleCompletion(first), moduleCompletion(second));
  assert.equal(moduleCompletion(await manager.check()), moduleCompletion(second));
  assert.equal(f.posts, 2);
});

test("concurrent clicks and independent observers submit only one operation", async () => {
  for (const separate of [false, true]) {
    const f = fixture();
    const manager = f.create();
    const other = separate ? f.create() : manager;
    await Promise.all([
      manager.start({ "mock-module": true }),
      other.start({ "mock-module": false }),
    ]);
    assert.equal(f.posts, 1);
  }
});

test("legacy failures and lost receipts are distinguished without raw diagnostics", async () => {
  const f = fixture({ legacy: true });
  f.legacyFailure();
  const failed = await f.create().start({ "mock-module": false });
  assert.equal(failed.phase, "failed");
  assert.equal(failed.locked, false);
  assert.doesNotMatch(failed.error, /mock-secret|unconfirmed/);
  f.loseReceipt();
  const manager = f.create();
  assert.equal((await manager.start({ "mock-module": true })).phase, "unknown");
  assert.equal((await manager.check()).canDismiss, true);
  assert.equal(f.posts, 2);
});

test("lost tasks stay locked until an explicit read-only dismissal", async () => {
  const f = fixture();
  const manager = f.create();
  await manager.start({ "mock-module": true });
  f.tasks.length = 0;
  assert.equal((await manager.check()).phase, "unknown");
  assert.equal((await manager.start({ "mock-module": false })).locked, true);
  assert.equal((await manager.dismissUnknown()).locked, false);
  assert.equal(f.posts, 1);
});

test("an unreadable stored reference can be dismissed once no task is running", async () => {
  const f = fixture();
  f.entries.set("mock-key", "{mock-corrupt");
  const manager = f.create();
  const state = await manager.check();
  assert.equal(state.phase, "unknown");
  assert.equal(state.locked, true);
  assert.equal(state.canDismiss, true);
  assert.equal((await manager.dismissUnknown()).locked, false);
  assert.equal(f.entries.has("mock-key"), false);
  assert.equal((await manager.start({ "mock-module": true })).phase, "running");
  assert.equal(f.posts, 1);
});

test("unavailable storage reports a storage error and a later check can recover", async () => {
  const f = fixture();
  let denied = true;
  const storage = {
    ...f.storage,
    getItem(key) {
      if (denied) throw new Error("mock storage denied");
      return f.storage.getItem(key);
    },
  };
  const manager = new ModuleUpdates(f.request, storage, "mock-key");
  const failed = await manager.check();
  assert.match(failed.error, /storage/);
  assert.equal(failed.locked, true);
  denied = false;
  assert.equal((await manager.check()).locked, false);
});

test("a task's own completion is reported before observing another running task", async () => {
  const f = fixture();
  const manager = f.create();
  const started = await manager.start({ "mock-module": true });
  f.tasks[0].status = "succeeded";
  f.tasks.push({ id: "mock-other", task_namespace: "mock-runtime", status: "running" });
  const own = await manager.check();
  assert.equal(own.id, started.id);
  assert.equal(own.phase, "succeeded");
  assert.equal(own.locked, true);
  assert.equal(own.busy, true);
  const other = await manager.check();
  assert.equal(other.id, "mock-other");
  assert.equal(other.phase, "running");
  assert.equal(other.busy, false);
  f.tasks[1].status = "succeeded";
  assert.equal((await manager.check()).locked, false);
});
