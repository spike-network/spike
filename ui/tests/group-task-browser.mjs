import assert from "node:assert/strict";
import { createServer as createHttpServer } from "node:http";
import { execFileSync } from "node:child_process";
import { chromium } from "playwright";
import { createServer } from "vite";
import { until } from "./browser-helpers.mjs";

const streams = new Set();
let journal = "journal-1";
let namespace = "tasks-1";
let sequence = 0;
let tasks = [];
let failReads = false;
let holdRead = false;
let releaseRead;
let listReads = 0;
let groupReads = 0;
let memberInfo = [];
let failGroupReads = false;
let cancellations = 0;
let disconnected = false;
const terminal = (task) => ["completed", "cancelled", "failed"].includes(task.status);
const snapshot = () => ({
  schema_version: 1,
  task_namespace: namespace,
  tasks: structuredClone(tasks),
  active_tasks: structuredClone(tasks.filter((task) => !terminal(task))),
});
const frame = (kind, data, id) =>
  `event: ${kind}\n${id === undefined ? "" : `id: ${id}\n`}data: ${JSON.stringify(data)}\n\n`;
const publish = (kind, data) => {
  const event = {
    event_namespace: journal,
    sequence: ++sequence,
    occurred_at_unix_ms: 1_700_000_000_000 + sequence,
    kind,
    category: "group-test",
    severity: "info",
    summary: kind,
    data,
  };
  for (const stream of streams) stream.write(frame(kind, event, sequence));
};
const reply = (res, data, status = 200) => {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(data));
};
const api = createHttpServer(async (req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader(
    "Access-Control-Allow-Headers",
    "Content-Type, Authorization, Spike-Control-API-Version",
  );
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
  if (req.method === "OPTIONS") {
    res.writeHead(204);
    res.end();
    return;
  }
  const url = new URL(req.url, "http://localhost");
  if (url.pathname === "/spike/events/stream") {
    if (disconnected) {
      reply(res, {}, 503);
      return;
    }
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    res.write(
      frame("stream", {
        event_namespace: journal,
        reset: url.searchParams.get("namespace") !== journal,
      }),
    );
    streams.add(res);
    res.on("close", () => streams.delete(res));
    return;
  }
  if (url.pathname === "/spike/group-tests") {
    if (req.method === "POST") {
      let body = "";
      for await (const chunk of req) body += chunk;
      const { id = 1 } = JSON.parse(body);
      const task = {
        schema_version: 1,
        id,
        revision: 1,
        task_namespace: namespace,
        update_sequence: 1,
        group: "Mock Group",
        status: "running",
        cancel_requested: false,
        total: 3,
        completed: 0,
        results: [],
      };
      tasks = [task];
      publish("group-test.started", task);
      reply(res, task, 202);
      return;
    }
    if (url.searchParams.get("limit") === "100") listReads += 1;
    if (failReads) {
      reply(res, {}, 503);
      return;
    }
    const saved = snapshot();
    if (holdRead && url.searchParams.get("limit") === "100") {
      holdRead = false;
      releaseRead = () => {
        reply(res, saved);
        releaseRead = undefined;
      };
      return;
    }
    reply(res, saved);
    return;
  }
  if (url.pathname.startsWith("/spike/group-tests/")) {
    if (failReads) {
      reply(res, {}, 503);
      return;
    }
    const task = tasks.find((item) => item.id === Number(url.pathname.split("/").at(-1)));
    if (!task) {
      reply(res, {}, 404);
      return;
    }
    if (req.method === "DELETE") {
      cancellations += 1;
      task.status = "cancelled";
      task.update_sequence += 1;
      publish("group-test.cancelled", task);
    }
    reply(res, task);
    return;
  }
  const payloads = {
    "/spike/status": {
      profile: "/profiles/mock.conf",
      revision: 1,
      loaded_at_unix: 1,
      groups: 2,
      leaves: 3,
      rules: 1,
      geoip_loaded: false,
      dns_servers: [],
    },
    "/spike/groups": {
      revision: 1,
      groups: [
        {
          name: "Mock Group",
          kind: "select",
          members: ["Node A", "Inner", "Node C"],
          selected: "Node A",
          member_info: memberInfo,
        },
        { name: "Inner", kind: "select", members: ["Node A"], selected: "Node A", member_info: [] },
      ],
    },
    "/spike/connections": { sequence: 0, live: [], recent: [] },
    "/spike/events": { event_namespace: journal, sequence, events: [] },
  };
  if (url.pathname === "/spike/groups") {
    groupReads += 1;
    if (failGroupReads) {
      reply(res, {}, 503);
      return;
    }
  }
  const payload = payloads[url.pathname];
  reply(res, payload ?? {}, payload ? 200 : 404);
});
const baseline = process.env.UI_BASELINE_REF;
const vite = await createServer({
  server: { host: "127.0.0.1", port: 0 },
  plugins: baseline
    ? [
        {
          name: "baseline-dashboard",
          enforce: "pre",
          load(id) {
            if (id.endsWith("/app/dashboard.tsx"))
              return execFileSync("git", ["show", `${baseline}:ui/app/dashboard.tsx`], {
                encoding: "utf8",
              });
          },
        },
      ]
    : [],
});
let browser;
try {
  await new Promise((resolve) => api.listen(0, "127.0.0.1", resolve));
  const address = `http://127.0.0.1:${api.address().port}`;
  await vite.listen();
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({ locale: "en-US", viewport: { width: 1440, height: 1100 } });
  page.setDefaultTimeout(8000);
  await page.clock.install();
  // Exercise stale-response guards even when a transport ignores abort.
  await page.addInitScript(() => {
    const fetch = window.fetch.bind(window);
    window.fetch = (input, init) => fetch(input, { ...init, signal: undefined });
  });
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.goto(vite.resolvedUrls.local[0]);
  await page.getByLabel("Control API base URL").fill(address);
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  try {
    await page.getByRole("heading", { name: "mock.conf", exact: true }).waitFor();
  } catch (error) {
    console.error(await page.locator("body").innerText(), errors);
    throw error;
  }
  await page.getByRole("button", { name: /Policy groups$/ }).click();
  const group = page
    .locator(".group-card")
    .filter({ has: page.getByRole("heading", { name: "Mock Group", exact: true }) });
  await group.waitFor();
  await until(() => streams.size > 0 && listReads > 0);
  const start = async (id) => {
    const response = await fetch(`${address}/spike/group-tests`, {
      method: "POST",
      body: JSON.stringify({ id }),
    });
    assert.equal(response.status, 202);
  };
  // Client B starts work after A has already connected; no A-side mutation.
  await start(7);
  await group.getByRole("progressbar", { name: "Group test running" }).waitFor();
  assert.equal(
    await group.getByRole("button", { name: "Test all", exact: true }).isDisabled(),
    true,
  );
  assert.equal(await group.locator(".cancel-probe").count(), 1);

  tasks[0].completed = 1;
  tasks[0].update_sequence = 2;
  tasks[0].results = [
    {
      member: "Node A",
      paths: [["Mock Group", "Node A"]],
      ok: true,
      latency_ms: 12,
      tested_at_unix_ms: 1,
    },
  ];
  publish("group-test.progress", {
    schema_version: 1,
    id: 7,
    revision: 1,
    task_namespace: namespace,
    update_sequence: 2,
    group: "Mock Group",
    total: 3,
    completed: 1,
    result: tasks[0].results[0],
  });
  await page.clock.runFor(200);
  await until(async () => (await group.locator(".group-test-count").textContent()) === "1/3");
  tasks[0].completed = 2;
  tasks[0].update_sequence = 3;
  tasks[0].results.push({
    member: "Node A",
    paths: [["Mock Group", "Inner", "Node A"]],
    underlying: "Relay",
    ok: true,
    latency_ms: 90,
    tested_at_unix_ms: 2,
  });
  publish("group-test.progress", tasks[0]);
  await page.clock.runFor(200);
  await until(async () => (await group.locator(".group-test-count").textContent()) === "2/3");
  if ((await group.locator(".group-summary").getAttribute("aria-expanded")) !== "true") {
    await group.locator(".group-summary").click();
  }
  await group.getByRole("button", { name: "Retest Node A (last 12 ms)", exact: true }).waitFor();
  assert.equal(
    await group.getByRole("button", { name: "Retest Node A (last 90 ms)", exact: true }).count(),
    0,
  );
  await group.locator(".cancel-probe").click();
  await group.getByRole("progressbar", { name: "Group test cancelled" }).waitFor();
  assert.equal(cancellations, 1);

  // Current member_info is authoritative even when the old task has a newer sample.
  const info = { name: "Node A", type: "socks5", udp: true };
  memberInfo = [{ ...info, last_test_ok: true, last_test_ms: 17, last_test_at_unix_ms: 10 }];
  publish("group.selected", {});
  await page.clock.runFor(250);
  await group.getByRole("button", { name: "Retest Node A (last 17 ms)", exact: true }).waitFor();
  memberInfo = [info];
  publish("group.selected", {});
  await page.clock.runFor(250);
  await group.getByRole("button", { name: "Test Node A", exact: true }).waitFor();
  memberInfo = [{ ...info, last_test_ok: null, last_test_ms: null, last_test_at_unix_ms: null }];
  publish("group.selected", {});
  await page.clock.runFor(250);
  assert.equal(await group.getByRole("button", { name: "Test Node A", exact: true }).count(), 1);
  tasks[0].results[0] = { ...tasks[0].results[0], latency_ms: 99, tested_at_unix_ms: 100 };
  tasks[0].update_sequence += 1;
  publish("group-test.cancelled", tasks[0]);
  await page.clock.runFor(250);
  assert.equal(await group.getByRole("button", { name: "Test Node A", exact: true }).count(), 1);
  memberInfo = [{ ...info, last_test_ok: true, last_test_ms: 31, last_test_at_unix_ms: 20 }];
  publish("group.selected", {});
  await page.clock.runFor(250);
  await group.getByRole("button", { name: "Retest Node A (last 31 ms)", exact: true }).waitFor();
  failGroupReads = true;
  const readsBeforeFailure = groupReads;
  publish("group.selected", {});
  await page.clock.runFor(250);
  await until(() => groupReads > readsBeforeFailure);
  assert.equal(
    await group.getByRole("button", { name: "Retest Node A (last 31 ms)", exact: true }).count(),
    1,
  );
  failGroupReads = false;
  memberInfo = [info];
  await page.clock.runFor(5000);
  await group.getByRole("button", { name: "Test Node A", exact: true }).waitFor();
  memberInfo = [{ ...info, last_test_ok: true, last_test_ms: 31, last_test_at_unix_ms: 20 }];
  publish("group.selected", {});
  await page.clock.runFor(250);
  await group.getByRole("button", { name: "Retest Node A (last 31 ms)", exact: true }).waitFor();
  memberInfo = [
    { name: "Node C", type: "socks5", udp: true, last_test_ok: true, last_test_ms: 43 },
  ];
  publish("group.selected", {});
  await page.clock.runFor(250);
  await group.getByRole("button", { name: "Retest Node C (last 43 ms)", exact: true }).waitFor();
  assert.equal(
    await group.getByRole("button", { name: "Retest Node A (last 31 ms)", exact: true }).count(),
    1,
    "partial metadata is matched by name, never by array position",
  );

  // An older list response cannot regress a terminal SSE snapshot.
  await start(8);
  await group.getByRole("progressbar", { name: "Group test running" }).waitFor();
  holdRead = true;
  for (const stream of streams) stream.write(frame("gap", { event_namespace: journal }));
  await until(() => releaseRead);
  const readsWhileHeld = listReads;
  for (let index = 0; index < 20; index += 1) {
    for (const stream of streams) stream.write(frame("gap", { event_namespace: journal }));
  }
  tasks[0].status = "completed";
  tasks[0].completed = 3;
  tasks[0].update_sequence = 9;
  publish("group-test.completed", tasks[0]);
  await group.getByRole("progressbar", { name: "Group test completed" }).waitFor();
  // The terminal event follows all gap frames on the same stream.
  assert.equal(listReads, readsWhileHeld, "event invalidations must share the pending list read");
  releaseRead();
  await until(() => listReads > readsWhileHeld, "invalidations must trigger one follow-up read");
  assert.equal(await group.locator(".group-test-count").textContent(), "3/3");

  // Reconnect discovers work completed while no stream was present.
  disconnected = true;
  for (const stream of streams) stream.end();
  await until(() => streams.size === 0);
  await start(9);
  tasks[0].status = "failed";
  tasks[0].update_sequence = 3;
  disconnected = false;
  await page.clock.fastForward(1500);
  await group.getByRole("progressbar", { name: "Group test failed" }).waitFor();

  // Watchdog discovers work without an event and preserves it across 503s.
  disconnected = true;
  for (const stream of streams) stream.end();
  await until(() => streams.size === 0);
  await start(10);
  await page.clock.fastForward(5001);
  await group.getByRole("progressbar", { name: "Group test running" }).waitFor();
  failReads = true;
  await page.clock.fastForward(5001);
  assert.equal(await group.locator(".cancel-probe").count(), 1);
  failReads = false;
  const cancelled = await fetch(`${address}/spike/group-tests/10`, { method: "DELETE" });
  assert.equal(cancelled.status, 200);
  const beforeCompletionRefresh = groupReads;
  await page.clock.fastForward(5001);
  await group.getByRole("progressbar", { name: "Group test cancelled" }).waitFor();
  await until(() => groupReads > beforeCompletionRefresh);

  // Same numeric ID in a new process is a different task, even at lower revision/sequence.
  journal = "journal-2";
  namespace = "tasks-2";
  sequence = 0;
  await start(7);
  disconnected = false;
  await page.clock.fastForward(1500);
  await group.getByRole("progressbar", { name: "Group test running" }).waitFor();
  assert.equal(await group.locator(".group-test-count").textContent(), "0/3");
  publish("group-test.completed", {
    ...tasks[0],
    task_namespace: "tasks-1",
    update_sequence: 99,
    status: "completed",
  });

  // A slow list request for A must not hold up reconnecting as B or resurrect A.
  holdRead = true;
  for (const stream of streams) stream.write(frame("gap", { event_namespace: journal }));
  await until(() => releaseRead);
  // The gap read proves the previous namespace's event has been processed.
  assert.equal(await group.locator(".cancel-probe").count(), 1);
  await page.getByRole("button", { name: "Disconnect", exact: true }).click();
  tasks = [];
  namespace = "tasks-3";
  journal = "journal-3";
  await page.getByLabel("Control API base URL").fill(address);
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  await page.clock.runFor(1);
  await group.waitFor();
  const staleReply = page.waitForResponse(
    async (response) =>
      response.url().endsWith("/spike/group-tests?limit=100") &&
      (await response.json()).task_namespace === "tasks-2",
  );
  releaseRead();
  await staleReply;
  await page.clock.runFor(32);
  assert.equal(await group.locator(".group-test-inline").count(), 0);
  assert.equal(
    await group.getByRole("button", { name: "Test all", exact: true }).isEnabled(),
    true,
  );

  await page.screenshot({ path: "../scratch/group-task-browser.png" });
  assert.deepEqual(errors, []);
  console.log(
    "Group task browser: path-scoped samples, external start/progress/cancel, stale read, reconnect, watchdog, transient failure and restart passed",
  );
} finally {
  releaseRead?.();
  await browser?.close();
  for (const stream of streams) stream.end();
  api.closeAllConnections();
  await new Promise((resolve) => api.close(resolve));
  await vite.close();
}
