import assert from "node:assert/strict";
import test from "node:test";
import { scheduler } from "node:timers/promises";
import { ConnectionFeed, ConnectionMirror, sameRevisions } from "../../lib/connection-feed.ts";

const rec = (id, extra = {}) => ({ id, host: `h${id}.example.test`, ...extra });
const changes = (extra) => ({
  cursor: "c",
  revision: 1,
  reset: false,
  live: [],
  removed_live_ids: [],
  live_stats: [],
  recent: [],
  recent_ids: [],
  ...extra,
});

test("mirror applies resets, upserts, stats and recent order", () => {
  const mirror = new ConnectionMirror();
  let view = mirror.apply(
    changes({
      reset: true,
      revision: 5,
      live: [rec(2), rec(1)],
      recent: [rec(9)],
      recent_ids: [9],
    }),
  );
  assert.deepEqual(
    view.live.map((c) => c.id),
    [1, 2],
  );
  assert.equal(view.sequence, 5);
  const before = view.live[0];
  view = mirror.apply(
    changes({
      revision: 6,
      live_stats: [{ id: 1, upload_bytes: 4, download_bytes: 8, duration_ms: 3 }],
      recent_ids: [9],
    }),
  );
  assert.equal(view.live[0].upload_bytes, 4);
  assert.equal(before.upload_bytes, undefined, "records are replaced, not mutated");
  view = mirror.apply(
    changes({ revision: 7, removed_live_ids: [1], recent: [rec(1)], recent_ids: [1, 9] }),
  );
  assert.deepEqual(
    view.live.map((c) => c.id),
    [2],
  );
  assert.deepEqual(
    view.recent.map((c) => c.id),
    [1, 9],
  );
  view = mirror.apply(changes({ revision: 8, recent_ids: [1] }));
  assert.deepEqual(
    view.recent.map((c) => c.id),
    [1],
  );
  view = mirror.apply(changes({ reset: true, revision: 1, live: [rec(7)] }));
  assert.deepEqual(
    view.live.map((c) => c.id),
    [7],
  );
  assert.deepEqual(view.recent, []);
});

test("feed reads changes with the cursor when the refresh model is advertised", async () => {
  const paths = [];
  const feed = new ConnectionFeed(async (path) => {
    paths.push(path);
    if (path === "/spike/api") return { features: { refresh_model: 1 } };
    return changes({ cursor: "a-1", revision: 1, reset: true, live: [rec(1)] });
  });
  assert.equal((await feed.read()).live.length, 1);
  await feed.read();
  assert.deepEqual(paths, [
    "/spike/api",
    "/spike/connections/changes",
    "/spike/connections/changes?since=a-1",
  ]);
  assert.equal(feed.revision, 1);
});

test("feed falls back to the full list on older cores", async () => {
  const paths = [];
  const feed = new ConnectionFeed(async (path) => {
    paths.push(path);
    if (path === "/spike/api") return { features: {} };
    return { sequence: 3, live: [], recent: [] };
  });
  assert.equal((await feed.read()).sequence, 3);
  assert.equal(await feed.summary(), null);
  assert.deepEqual(paths, ["/spike/api", "/spike/connections"]);
});

test("a failed capability probe is retried and reads fall back", async () => {
  let probes = 0;
  const feed = new ConnectionFeed(async (path) => {
    if (path === "/spike/api") {
      probes += 1;
      if (probes === 1) throw new Error("offline");
      return { features: { refresh_model: 1 } };
    }
    if (path === "/spike/connections") return { sequence: 1, live: [], recent: [] };
    return changes({ reset: true, revision: 2 });
  });
  assert.equal((await feed.read()).sequence, 1);
  assert.equal((await feed.read()).sequence, 2);
});

test("reads are applied in order", async () => {
  const releases = [];
  const feed = new ConnectionFeed(async (path) => {
    if (path === "/spike/api") return { features: { refresh_model: 1 } };
    const revision = releases.length + 1;
    await new Promise((resolve) => releases.push(resolve));
    return changes({ cursor: `r${revision}`, revision, reset: true });
  });
  const first = feed.read();
  const second = feed.read();
  // Drain the promise queue while the first mocked response is still held.
  await scheduler.yield();
  assert.equal(releases.length, 1, "the second read waits for the first");
  releases[0]();
  await first;
  await scheduler.yield();
  assert.equal(releases.length, 2);
  releases[1]();
  assert.equal((await second).sequence, 2);
});

test("sameRevisions compares runtime, events and connections", () => {
  const a = { runtime_revision: 1, event_sequence: 2, connections: { revision: 3 } };
  assert.equal(sameRevisions(a, { ...a, connections: { revision: 3 } }), true);
  assert.equal(sameRevisions(a, { ...a, event_sequence: 3 }), false);
});

test("aborting one caller does not cancel the shared capability probe", async () => {
  let resolveProbe;
  let receivedSignal;
  const feed = new ConnectionFeed(async (path, signal) => {
    if (path === "/spike/api") {
      receivedSignal = signal;
      return await new Promise((resolve) => {
        resolveProbe = resolve;
      });
    }
    return changes({ revision: 1, reset: true });
  });

  const controller = new AbortController();
  const first = feed.supported(controller.signal);
  const second = feed.supported();
  controller.abort(new Error("caller-aborted"));
  await assert.rejects(first, /caller-aborted/);
  assert.equal(receivedSignal, undefined);
  resolveProbe({ features: { refresh_model: 1 } });
  assert.equal(await second, true);
});
