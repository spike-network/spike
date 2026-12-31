import assert from "node:assert/strict";
import { createServer as createHttpServer } from "node:http";
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromium } from "playwright";
import { createServer } from "vite";

const baseline = process.env.UI_BASELINE_REF;
const streams = new Set();
const counts = {};
const pending = [];
let hold = false;
let sequence = 0;
let groupSize = 500;
let selected = "Member 0000";
let activeGroups = 0;
let maxGroups = 0;
let activeMetrics = 0;
let maxMetrics = 0;
const frame = (kind, data) => `event: ${kind}\ndata: ${JSON.stringify(data)}\n\n`;
const publish = (kind) => {
  for (const stream of streams)
    stream.write(
      frame(kind, {
        event_namespace: "mock-boot",
        sequence: ++sequence,
        occurred_at_unix_ms: 1,
        kind,
        category: "group-test",
        severity: "info",
        summary: kind,
        data: {},
      }),
    );
};
const metrics = () => ({
  revision: 1,
  started_at_unix: 1,
  uptime_seconds: counts["/spike/metrics.json"] ?? 0,
  connections: {
    live: 0,
    started_total: 0,
    finished_total: 0,
    succeeded_total: 0,
    failed_total: 0,
    kill_requests_total: 0,
  },
  dns: { cache_entries: 0, fake_ip_entries: 0 },
  events: { sequence, retained: 0 },
  group_tests: { queued: 0, running: 0, completed: 0, cancelled: 0, failed: 0 },
  provider_refresh: { enabled: false },
});
const api = createHttpServer(async (req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader(
    "Access-Control-Allow-Headers",
    "Content-Type, Authorization, Spike-Control-API-Version",
  );
  res.setHeader("Access-Control-Allow-Methods", "GET, PUT, OPTIONS");
  if (req.method === "OPTIONS") {
    res.writeHead(204);
    res.end();
    return;
  }
  const path = new URL(req.url, "http://localhost").pathname;
  counts[path] = (counts[path] ?? 0) + 1;
  if (path === "/spike/events/stream") {
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    res.write(frame("stream", { event_namespace: "mock-boot", reset: false }));
    streams.add(res);
    res.on("close", () => streams.delete(res));
    return;
  }
  if (req.method === "PUT" && path === "/spike/groups/Mock%20Group/select") {
    let body = "";
    for await (const chunk of req) body += chunk;
    selected = JSON.parse(body).member;
  }
  const names = Array.from({ length: groupSize }, (_, i) => `Member ${String(i).padStart(4, "0")}`);
  const payloads = {
    "/spike/status": {
      profile: "/profiles/mock.conf",
      revision: 1,
      loaded_at_unix: 1,
      groups: 1,
      leaves: groupSize,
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
          selected,
          members: names,
          member_info: names.map((name, index) => ({
            name,
            type: "http",
            udp: false,
            last_test_ok: true,
            last_test_ms: 10 + (index % 40),
            last_test_at_unix_ms: 1,
          })),
        },
      ],
    },
    "/spike/groups/Mock%20Group/select": { group: "Mock Group", selected },
    "/spike/connections": { sequence: 0, live: [], recent: [] },
    "/spike/events": { event_namespace: "mock-boot", sequence, events: [] },
    "/spike/group-tests": { task_namespace: "mock-tasks", tasks: [], active_tasks: [] },
    "/spike/metrics.json": metrics(),
  };
  const data = payloads[path];
  if (path === "/spike/groups") maxGroups = Math.max(maxGroups, ++activeGroups);
  if (path === "/spike/metrics.json") maxMetrics = Math.max(maxMetrics, ++activeMetrics);
  let finished = false;
  const release = () => {
    if (finished) return;
    finished = true;
    if (path === "/spike/groups") activeGroups--;
    if (path === "/spike/metrics.json") activeMetrics--;
    res.writeHead(data ? 200 : 404, { "Content-Type": "application/json" });
    res.end(JSON.stringify(data ?? {}));
  };
  if (hold && ["/spike/groups", "/spike/metrics.json"].includes(path)) pending.push(release);
  else release();
});
const measured = [
  "app/dashboard.tsx",
  "app/dashboard-groups.tsx",
  "app/globals.css",
  "lib/spike-api.ts",
];
const vite = await createServer({
  server: { host: "127.0.0.1", port: 0 },
  plugins: [
    {
      name: "measure-real-dashboard",
      enforce: "pre",
      load(id) {
        const relative = measured.find((file) => id.endsWith(`/${file}`));
        if (!relative) return;
        let source = baseline
          ? execFileSync("git", ["show", `${baseline}:ui/${relative}`], { encoding: "utf8" })
          : readFileSync(id, "utf8");
        if (relative === "app/dashboard-groups.tsx") {
          source = source.replace(
            "const [hiddenMode,",
            "globalThis.__groupRenders = (globalThis.__groupRenders ?? 0) + 1;\n  const [hiddenMode,",
          );
        }
        if (relative === "app/dashboard.tsx") {
          source = `import { Profiler } from "react";\n${source}`;
          const groupView = /<GroupsView\b[\s\S]*?\/>/;
          assert.match(source, groupView, "dashboard must mount the measured group view");
          source = source.replace(
            groupView,
            `<Profiler id="groups" onRender={() => { globalThis.__groupCommits = (globalThis.__groupCommits ?? 0) + 1; }}>$&</Profiler>`,
          );
        }
        return source;
      },
    },
  ],
});
let browser;
const report = { baseline: baseline ?? "working-tree", sizes: [] };
const until = async (predicate) => {
  const deadline = Date.now() + 8000;
  while (!(await predicate())) {
    assert(Date.now() < deadline, "fixture state did not converge");
    await new Promise((resolve) => setTimeout(resolve, 15));
  }
};
try {
  await new Promise((resolve) => api.listen(0, "127.0.0.1", resolve));
  await vite.listen();
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({ locale: "en-US", viewport: { width: 1280, height: 720 } });
  page.setDefaultTimeout(8000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.clock.install();
  await page.goto(vite.resolvedUrls.local[0]);
  await page.getByLabel("Control API base URL").fill(`http://127.0.0.1:${api.address().port}`);
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  await page.getByRole("heading", { name: "mock.conf", exact: true }).waitFor();
  await until(() => streams.size > 0);
  await page.clock.pauseAt(await page.evaluate(() => Date.now() + 100));
  await page.getByRole("button", { name: /Policy groups$/ }).click();
  const summary = page.locator(".group-summary");
  await summary.waitFor();
  await page.clock.runFor(50);
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("Performance.enable");
  const cpu = async () =>
    (await cdp.send("Performance.getMetrics")).metrics.find(
      (metric) => metric.name === "TaskDuration",
    ).value;
  for (const size of [500, 2000]) {
    groupSize = size;
    const reads = counts["/spike/groups"];
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await until(() => counts["/spike/groups"] > reads && activeGroups === 0);
    await page.getByText(`${size} members`, { exact: true }).waitFor();
    await page.locator(".group-toolbar-controls select").nth(1).selectOption("collapse-all");
    const collapsed = await page.locator(".member-row").count();
    await summary.click();
    assert.equal(await page.locator(".member-row").count(), size);
    assert.deepEqual(
      await page.locator(".member-row .member-name strong").allTextContents(),
      Array.from({ length: size }, (_, i) => `Member ${String(i).padStart(4, "0")}`),
      "member order must remain the Core order",
    );
    await page.evaluate(() => {
      globalThis.__groupRenders = 0;
      globalThis.__groupCommits = 0;
    });
    const before = await cpu();
    for (let i = 0; i < 5; i++) {
      const reads = counts["/spike/metrics.json"];
      await page.clock.runFor(1100);
      await until(() => counts["/spike/metrics.json"] > reads);
      await page.waitForTimeout(30);
    }
    const observed = await page.evaluate(() => ({
      renders: globalThis.__groupRenders,
      commits: globalThis.__groupCommits,
    }));
    report.sizes.push({
      size,
      collapsed,
      ...observed,
      mainThreadMs: Math.round(((await cpu()) - before) * 1000),
    });
    if (!baseline) {
      assert.equal(collapsed, 0);
      assert.equal(observed.renders, 0);
    }
  }
  await page.getByPlaceholder("Group or member").fill("Member 1999");
  assert.equal(await page.locator(".member-row").count(), 1);
  await page.locator(".member-row").press("Enter");
  await until(() => selected === "Member 1999");
  await page.locator(".group-current strong").filter({ hasText: selected }).waitFor();
  await page.getByPlaceholder("Group or member").fill("");
  const fullReads = counts["/spike/status"];
  for (let i = 0; i < 5; i++) {
    publish("group-test.progress");
    await page.clock.runFor(250);
    await page.waitForTimeout(30);
  }
  report.progressFullReads = counts["/spike/status"] - fullReads;
  if (!baseline) assert.equal(report.progressFullReads, 0, "progress must not fetch full overview");
  hold = true;
  maxGroups = 0;
  maxMetrics = 0;
  for (let i = 0; i < 5; i++) {
    publish("runtime.reloaded");
    await page.clock.runFor(1100);
    await page.waitForTimeout(30);
  }
  report.maxGroups = maxGroups;
  report.maxMetrics = maxMetrics;
  if (!baseline) {
    assert.equal(maxGroups, 1);
    assert.equal(maxMetrics, 1);
  }
  const heldReads = counts["/spike/groups"];
  hold = false;
  for (const release of pending.splice(0)) release();
  await until(() => activeGroups === 0 && activeMetrics === 0);
  if (!baseline) await until(() => counts["/spike/groups"] > heldReads && activeGroups === 0);
  await page.waitForTimeout(100);
  report.followupGroups = counts["/spike/groups"] - heldReads;
  if (!baseline) assert.equal(report.followupGroups, 1, "invalidations need one follow-up");
  const disconnect = page.getByRole("button", { name: "Disconnect", exact: true });
  if (!baseline) {
    const batchFailure = await page.evaluate(async () => {
      const { loadOverview } = await import("/lib/spike-api.ts");
      const fetch = window.fetch;
      let pending = 0;
      let aborted = 0;
      let error;
      window.fetch = (url, options) => {
        if (String(url).endsWith("/spike/status"))
          return Promise.resolve(
            new Response(JSON.stringify({ error: "mock mandatory failure" }), { status: 500 }),
          );
        pending++;
        return new Promise((_, reject) =>
          options.signal.addEventListener(
            "abort",
            () => {
              pending--;
              aborted++;
              reject(new DOMException("aborted", "AbortError"));
            },
            { once: true },
          ),
        );
      };
      try {
        await loadOverview({ baseUrl: "http://mock.example.test", secret: "" }, undefined, false);
      } catch (failure) {
        error = failure.message;
      } finally {
        window.fetch = fetch;
      }
      return { pending, aborted, error };
    });
    assert.deepEqual(batchFailure, { pending: 0, aborted: 8, error: "mock mandatory failure" });
    await page.evaluate(() => {
      window.__fixtureHidden = true;
      Object.defineProperty(document, "hidden", {
        configurable: true,
        get: () => window.__fixtureHidden,
      });
      document.dispatchEvent(new Event("visibilitychange"));
    });
    await page.clock.runFor(1100);
    await until(() => activeMetrics === 0);
    const backgroundReads = counts["/spike/metrics.json"];
    const backgroundFullReads = counts["/spike/status"];
    await page.clock.runFor(5500);
    await page.waitForTimeout(40);
    assert.equal(counts["/spike/metrics.json"], backgroundReads, "hidden metrics should slow down");
    assert.equal(
      counts["/spike/status"],
      backgroundFullReads,
      "hidden watchdog should not fetch overview",
    );
    await page.evaluate(() => {
      window.__fixtureHidden = false;
      document.dispatchEvent(new Event("visibilitychange"));
    });
    if (process.env.UI_COST_ARTIFACT_DIR) {
      mkdirSync(process.env.UI_COST_ARTIFACT_DIR, { recursive: true });
      await page.screenshot({ path: join(process.env.UI_COST_ARTIFACT_DIR, "desktop.png") });
    }
    await page.setViewportSize({ width: 390, height: 844 });
    await page.locator(".group-toolbar-controls select").nth(1).selectOption("collapse-all");
    await page.clock.runFor(100);
    await page.waitForTimeout(250);
    const nav = await page.locator(".nav-item").evaluateAll((buttons) =>
      buttons.map((button) => {
        const bounds = button.getBoundingClientRect();
        const range = document.createRange();
        range.selectNodeContents(button);
        const text = range.getBoundingClientRect();
        return {
          name: button.textContent,
          width: bounds.width,
          textLeft: text.left - bounds.left,
          textRight: text.right - bounds.right,
        };
      }),
    );
    assert(
      nav.every((item) => item.textLeft >= -1 && item.textRight <= 1),
      JSON.stringify(nav),
    );
    assert.equal(await page.locator(".member-row").count(), 0);
    assert(
      await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
      "mobile overflow",
    );
    if (process.env.UI_COST_ARTIFACT_DIR)
      await page.screenshot({ path: join(process.env.UI_COST_ARTIFACT_DIR, "mobile.png") });
    await page.setViewportSize({ width: 1280, height: 720 });
    await page.clock.runFor(100);
    await disconnect.scrollIntoViewIfNeeded();
    const box = await disconnect.boundingBox();
    assert(box.y >= 0 && box.y + box.height <= 720, "sidebar footer is unreachable");
    await disconnect.click();
    await page.getByLabel("Control API base URL").waitFor();
  }
  assert.deepEqual(errors, []);
  if (process.env.UI_COST_ARTIFACT_DIR)
    writeFileSync(
      join(process.env.UI_COST_ARTIFACT_DIR, "report.json"),
      JSON.stringify(report, null, 2),
    );
  console.log(JSON.stringify(report, null, 2));
} finally {
  for (const release of pending.splice(0)) release();
  await browser?.close();
  for (const stream of streams) stream.destroy();
  api.closeAllConnections();
  await new Promise((resolve) => api.close(resolve));
  await vite.close();
}
