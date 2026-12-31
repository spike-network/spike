import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { createServer } from "vite";

const html = `<!doctype html><div id="root"></div><script type="module">
import '/app/globals.css';
import React from 'react';import {createRoot} from 'react-dom/client';
import {DiagnosticsView} from '/app/diagnostics/dashboard-diagnostics.tsx';
import {I18nProvider,LanguageSwitcher} from '/app/i18n.tsx';
const root=createRoot(document.getElementById('root'));
let connection={baseUrl:'https://example.test',secret:'mock-secret'},key=1;
const policies={policies:[{name:'Mock Policy',type:'proxy'},{name:'Running',type:'group'},{name:'REJECT',type:'reject'}]};
function render(){root.render(React.createElement(I18nProvider,null,React.createElement(LanguageSwitcher),React.createElement(DiagnosticsView,{connection,key,policies,onRuntimeChanged:async()=>{}})));}
window.transferHarness={change(){connection={baseUrl:'https://other.example.test',secret:'mock-secret'};key++;render();}};render();
</script>`;
const vite = await createServer({
  root: fileURLToPath(new URL("../..", import.meta.url)),
  server: { host: "127.0.0.1", port: 0 },
  plugins: [
    {
      name: "mock-throughput",
      configureServer(server) {
        server.middlewares.use("/mock-throughput", async (_req, res) => {
          res.setHeader("Content-Type", "text/html");
          res.end(await server.transformIndexHtml("/mock-throughput", html));
        });
      },
    },
  ],
});
const makeTask = (values) => ({
  schema_version: 1,
  id: 1,
  revision: 3,
  direction: "download",
  policy: "Mock Policy",
  url: "https://example.test/mock?token=mock-secret",
  status: "running",
  cancel_requested: false,
  created_at_unix_ms: 1000,
  started_at_unix_ms: 1001,
  duration_ms: 10000,
  byte_limit: 100000,
  bytes: 1000,
  bytes_per_second: 500,
  ...values,
});
let tasks = [],
  namespace = "mock-runtime",
  lost = false,
  hold,
  release,
  failReads = false,
  nextId = 0;
const calls = [],
  effects = [],
  errors = [];
let browser;
try {
  await vite.listen();
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  page.setDefaultTimeout(8000);
  page.on("pageerror", (error) => errors.push(error.message));
  await page.route("https://**/*", async (route) => {
    const request = route.request(),
      method = request.method(),
      url = new URL(request.url());
    if (method === "OPTIONS") {
      await route.fulfill({
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Headers": "*",
          "Access-Control-Allow-Methods": "GET,POST,DELETE,OPTIONS",
        },
      });
      return;
    }
    const headers = {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Expose-Headers": "spike-control-runtime-namespace",
      "spike-control-runtime-namespace": namespace,
    };
    const precondition = request.headers()["spike-control-runtime-namespace"];
    calls.push({ method, path: url.pathname, body: request.postDataJSON(), precondition });
    const respond = async (body, status = 200) => {
      try {
        await route.fulfill({ status, headers, body: JSON.stringify(body) });
      } catch {
        /* The old view was closed. */
      }
    };
    assert.match(url.pathname, /^\/spike\/throughput-tests(?:\/\d+)?$/);
    if (precondition && precondition !== namespace) {
      await respond({ error: "mock-secret" }, 412);
      return;
    }
    if (method === "GET" && url.pathname === "/spike/throughput-tests") {
      assert.equal(url.search, "?limit=20");
      await respond({ ok: true, tasks });
      return;
    }
    if (method === "POST") {
      assert.equal(precondition, namespace);
      const body = request.postDataJSON();
      assert.deepEqual(Object.keys(body).sort(), ["direction", "policy"]);
      const task = makeTask({ ...body, id: ++nextId, created_at_unix_ms: nextId * 1000 });
      tasks = [task, ...tasks];
      effects.push("start");
      if (hold) await hold;
      await respond(lost ? { error: "mock-secret" } : task, lost ? 500 : 202);
      return;
    }
    const id = Number(url.pathname.split("/").at(-1)),
      task = tasks.find((task) => task.id === id);
    assert.equal(precondition, namespace);
    if (method === "DELETE") {
      effects.push("cancel");
      task.status = "cancelled";
      task.cancel_requested = true;
      await respond(task);
      return;
    }
    await respond(failReads ? { error: "mock-secret" } : task, failReads ? 500 : 200);
  });
  await page.goto(vite.resolvedUrls.local[0] + "mock-throughput");
  const view = page.getByRole("region", { name: "Policy throughput test", exact: true });
  const start = () => view.getByRole("button", { name: "Start throughput test", exact: true });
  const cancel = () => view.getByRole("button", { name: "Cancel throughput test", exact: true });
  await start().waitFor();
  await page.waitForFunction(() => !document.querySelector('button[type="submit"]').disabled);
  assert.equal(effects.length, 0, "opening diagnostics only reads task history");
  assert.equal(
    await view
      .getByRole("combobox", { name: "Throughput policy" })
      .locator("option")
      .filter({ hasText: "REJECT" })
      .count(),
    0,
  );
  await view.getByRole("combobox", { name: "Transfer direction" }).selectOption("upload");
  await view.getByRole("combobox", { name: "Throughput policy" }).selectOption("Mock Policy");
  hold = new Promise((resolve) => {
    release = resolve;
  });
  await start().click();
  await view.getByRole("status").filter({ hasText: "Starting throughput" }).waitFor();
  await cancel().click();
  await view.getByRole("status").filter({ hasText: "Cancellation will be sent" }).waitFor();
  assert.equal(await start().isDisabled(), true);
  release();
  hold = null;
  await view
    .getByRole("group", { name: "Throughput progress" })
    .getByText("Cancelled", { exact: true })
    .waitFor();
  assert.deepEqual(effects, ["start", "cancel"]);
  await view.getByRole("combobox", { name: "Transfer direction" }).selectOption("download");
  await start().click();
  await view.getByRole("progressbar").waitFor();
  assert.equal(await view.getByRole("progressbar").getAttribute("value"), "1000");
  failReads = true;
  await view.getByRole("alert").filter({ hasText: "Check status to resume" }).waitFor();
  assert.equal(calls.filter((call) => call.method === "GET" && call.path.endsWith("/2")).length, 3);
  assert.equal(effects.filter((effect) => effect === "start").length, 2);
  assert.doesNotMatch(await view.textContent(), /mock-secret/);
  failReads = false;
  tasks[0] = { ...tasks[0], status: "completed", bytes: 100000, bytes_per_second: 5000 };
  await view.getByRole("button", { name: "Check task status" }).click();
  await view
    .getByRole("group", { name: "Throughput progress" })
    .getByText("Completed", { exact: true })
    .waitFor();
  lost = true;
  await start().click();
  await view.getByRole("alert").filter({ hasText: "Start result is unconfirmed" }).waitFor();
  assert.equal(await start().isDisabled(), true);
  await view.getByText("Recent throughput tests", { exact: true }).click();
  await view.getByRole("button", { name: "Reload recent tests" }).click();
  const starts = effects.filter((effect) => effect === "start").length;
  await view.getByRole("button", { name: "Observe throughput task 3", exact: true }).click();
  await view
    .getByRole("group", { name: "Throughput progress" })
    .getByText("Running", { exact: true })
    .waitFor();
  assert.equal(
    effects.filter((effect) => effect === "start").length,
    starts,
    "observation never resubmits a test",
  );
  namespace = "mock-next";
  tasks = [makeTask({ created_at_unix_ms: 9000 })];
  const cancellations = effects.filter((effect) => effect === "cancel").length;
  await cancel().click();
  await view.getByRole("alert").filter({ hasText: "Cancellation is unconfirmed" }).waitFor();
  assert.equal(
    effects.filter((effect) => effect === "cancel").length,
    cancellations,
    "server precondition rejects stale numeric IDs",
  );
  await view.getByRole("button", { name: "Reload recent tests" }).click();
  await page.waitForFunction(() => !document.querySelector('button[type="submit"]').disabled);
  assert.equal(await view.getByRole("group", { name: "Throughput progress" }).count(), 0);
  await view.getByRole("button", { name: "Observe throughput task 1", exact: true }).click();
  await view.getByRole("group", { name: "Throughput progress" }).waitFor();
  const stop = view.getByRole("button", { name: "Stop observing", exact: true });
  const prompt = page.getByRole("alertdialog", { name: "Stop observing" });
  await stop.click();
  await prompt.getByRole("button", { name: "Cancel" }).click();
  await prompt.waitFor({ state: "detached" });
  assert.equal(await view.getByRole("group", { name: "Throughput progress" }).count(), 1);
  await stop.click();
  await prompt.getByRole("button", { name: "Stop observing" }).click();
  await view.getByRole("group", { name: "Throughput progress" }).waitFor({ state: "detached" });
  assert.equal(await view.getByRole("group", { name: "Throughput progress" }).count(), 0);
  assert.equal(effects.filter((effect) => effect === "cancel").length, cancellations);
  lost = false;
  hold = new Promise((resolve) => {
    release = resolve;
  });
  await start().click();
  await view.getByRole("status").filter({ hasText: "Starting throughput" }).waitFor();
  await page.evaluate(() => window.transferHarness.change());
  release();
  hold = null;
  await page.waitForFunction(() => !document.querySelector('button[type="submit"]').disabled);
  assert.equal(await view.getByRole("group", { name: "Throughput progress" }).count(), 0);
  assert.equal(
    effects.filter((effect) => effect === "cancel").length,
    cancellations,
    "closing only stops observation",
  );
  await page.getByRole("button", { name: "中文", exact: true }).click();
  await page.getByRole("heading", { name: "策略吞吐测试", exact: true }).waitFor();
  assert.equal(
    await page
      .getByRole("combobox", { name: "吞吐测试策略" })
      .locator("option")
      .filter({ hasText: "Mock Policy" })
      .count(),
    1,
  );
  assert.equal(
    await page
      .getByRole("combobox", { name: "吞吐测试策略" })
      .getByRole("option", { name: "Running", exact: true })
      .count(),
    1,
  );
  assert.equal(
    await page
      .getByRole("combobox", { name: "传输方向" })
      .getByRole("option", { name: "上传", exact: true })
      .count(),
    1,
  );
  assert.deepEqual(errors, []);
  console.log(
    "Actual Diagnostics throughput controls cover both directions, policies, progress, pending cancel, bounded polling, status-only recovery, namespace-bound cancellation and localization without transfer traffic",
  );
} finally {
  release?.();
  await browser?.close();
  await vite.close();
}
