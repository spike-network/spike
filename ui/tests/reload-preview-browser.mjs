import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { createServer } from "vite";
const html = `<!doctype html><div id="root"></div><script type="module">
import React from 'react';import {createRoot} from 'react-dom/client';
import {ReloadPreview} from '/app/dashboard-reload-preview.tsx';
import {I18nProvider,LanguageSwitcher} from '/app/i18n.tsx';
const root=createRoot(document.getElementById('root'));
let connection={baseUrl:'https://example.test',secret:'mock-secret'},status={revision:1,profile:'mock.conf'};
function render(){root.render(React.createElement(I18nProvider,null,React.createElement(LanguageSwitcher),React.createElement(ReloadPreview,{connection,status})));}
window.previewHarness={change(){status={revision:2,profile:'mock-new.conf'};connection={baseUrl:'https://other.example.test',secret:'mock-secret'};render();},close(){root.render(null);}};render();
</script>`;
const vite = await createServer({
  root: fileURLToPath(new URL("..", import.meta.url)),
  server: { host: "127.0.0.1", port: 0 },
  plugins: [
    {
      name: "mock-reload-preview",
      configureServer(server) {
        server.middlewares.use("/mock-reload-preview", async (_req, res) => {
          res.setHeader("Content-Type", "text/html");
          res.end(await server.transformIndexHtml("/mock-reload-preview", html));
        });
      },
    },
  ],
});
const changes = [{ field: "rules.count", before: "1", after: "2" }];
let value = { ok: true, classification: "no_change", current_revision: 1, candidate_revision: 2 },
  namespace = "mock-runtime",
  fail = false,
  hold,
  release,
  contextRevision = 1;
const calls = [],
  errors = [];
let browser;
try {
  await vite.listen();
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  page.setDefaultTimeout(8000);
  page.on("pageerror", (error) => errors.push(error.message));
  await page.addInitScript(() => {
    const fetch = window.fetch.bind(window);
    window.fetch = (input, options) => fetch(input, { ...options, signal: undefined });
  });
  await page.route("https://**/*", async (route) => {
    const request = route.request(),
      url = new URL(request.url());
    const headers = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "*",
      "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
      "Access-Control-Expose-Headers": "spike-control-runtime-namespace",
      "spike-control-runtime-namespace": namespace,
    };
    if (request.method() === "OPTIONS") {
      await route.fulfill({ status: 204, headers });
      return;
    }
    calls.push({
      path: url.pathname,
      method: request.method(),
      namespace: request.headers()["spike-control-runtime-namespace"],
    });
    if (url.pathname === "/spike/status") {
      await route.fulfill({
        headers,
        body: JSON.stringify({
          revision: contextRevision,
          profile: contextRevision === 1 ? "mock.conf" : "mock-new.conf",
        }),
      });
      return;
    }
    assert.equal(url.pathname, "/spike/reload/preview");
    assert.equal(request.method(), "POST");
    assert.equal(request.headers()["spike-control-runtime-namespace"], "mock-runtime");
    const saved = structuredClone(value),
      failed = fail;
    if (hold) {
      release = hold.resolve;
      await hold.promise;
    }
    try {
      await route.fulfill({
        headers,
        status: failed ? 500 : 200,
        body: JSON.stringify(failed ? { error: "mock-secret https://example.test/mock" } : saved),
      });
    } catch {
      /* Retired fixture requests can be aborted. */
    }
  });
  await page.goto(`http://127.0.0.1:${vite.httpServer.address().port}/mock-reload-preview`);
  const run = () => page.getByRole("button", { name: "Preview reload", exact: true });
  await run().waitFor();
  assert.equal(calls.length, 0, "opening never previews or reloads");
  for (const [classification, label] of [
    ["no_change", "No changes"],
    ["hot_apply", "Hot update"],
    ["restart_required", "Restart required"],
    ["mixed", "Hot update and restart required"],
  ]) {
    value = {
      ok: true,
      classification,
      current_revision: 1,
      candidate_revision: 2,
      hot_applied: ["hot_apply", "mixed"].includes(classification) ? changes : [],
      restart_required: ["restart_required", "mixed"].includes(classification)
        ? [{ field: "listener.http", before: "192.0.2.1:19000", after: "192.0.2.2:19000" }]
        : [],
    };
    await run().click();
    await page.getByRole("status").filter({ hasText: label }).waitFor();
    assert.equal(await page.getByText("Current revision", { exact: true }).count(), 1);
  }
  assert.equal(await page.getByText("rules.count", { exact: true }).count(), 1);
  value = {
    ok: false,
    classification: "invalid",
    current_revision: 1,
    errors: [{ code: "mock-unknown", message: "mock-secret" }],
  };
  await run().click();
  await page.getByRole("alert").filter({ hasText: "could not be validated" }).waitFor();
  assert.equal((await page.locator("body").innerText()).includes("mock-secret"), false);
  fail = true;
  await run().click();
  await page.getByRole("alert").filter({ hasText: "Unable to preview reload" }).waitFor();
  fail = false;
  contextRevision = 2;
  const before = calls.filter((call) => call.method === "POST").length;
  await run().click();
  await page.getByRole("alert").filter({ hasText: "Profile changed" }).waitFor();
  assert.equal(calls.filter((call) => call.method === "POST").length, before);
  contextRevision = 1;
  let done;
  hold = { promise: new Promise((resolve) => (done = resolve)), resolve: () => done() };
  value = {
    ok: true,
    classification: "hot_apply",
    current_revision: 1,
    hot_applied: [{ field: "mock-stale", before: "1", after: "2" }],
  };
  await run().click();
  for (let i = 0; !release && i < 100; i++) await new Promise((resolve) => setTimeout(resolve, 5));
  assert.ok(release);
  await page.evaluate(() => window.previewHarness.change());
  contextRevision = 2;
  release();
  hold = null;
  release = null;
  await run().waitFor();
  assert.equal(await page.getByText("mock-stale", { exact: true }).count(), 0);
  value = { ok: true, classification: "no_change", current_revision: 2, candidate_revision: 3 };
  await run().click();
  await page.getByRole("status").filter({ hasText: "No changes" }).waitFor();
  await page.getByRole("button", { name: "中文", exact: true }).click();
  await page.getByRole("button", { name: "预览重载", exact: true }).waitFor();
  hold = { promise: new Promise((resolve) => (done = resolve)), resolve: () => done() };
  await page.getByRole("button", { name: "预览重载", exact: true }).click();
  for (let i = 0; !release && i < 100; i++) await new Promise((resolve) => setTimeout(resolve, 5));
  assert.ok(release);
  await page.evaluate(() => window.previewHarness.close());
  release();
  hold = null;
  release = null;
  assert.equal(await page.locator("#root").innerText(), "");
  assert.ok(
    calls.every((call) => call.path === "/spike/status" || call.path === "/spike/reload/preview"),
  );
  const config = readFileSync(new URL("../app/dashboard-config.tsx", import.meta.url), "utf8");
  assert.ok(config.includes("<ReloadPreview connection={connection} status={status} />"));
  assert.deepEqual(errors, []);
  console.log(
    "actual reload preview: explicit read-only action, all classifications, safe errors, namespace guard, stale profile and localization passed",
  );
} finally {
  if (release) release();
  await browser?.close();
  await vite.close();
}
