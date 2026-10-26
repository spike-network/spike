import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { createServer } from "vite";

const html = `<!doctype html><div id="root"></div><script type="module">
import React from 'react';
import { createRoot } from 'react-dom/client';
import { ReadinessPanel } from '/app/dashboard-overview.tsx';
import { readReadiness, loadOverview, apiFetch } from '/lib/spike-api.ts';
const root = createRoot(document.getElementById('root'));
const connection = { baseUrl: 'https://mock.example.test', secret: 'mock-secret' };
async function refresh() {
  try { const report = await readReadiness(connection); render({ report }); }
  catch(error) { render({ error: error.status === 404 ? 'unsupported' : 'query' }); }
}
function render(value) { root.render(React.createElement(ReadinessPanel, { ...value, onRefresh: refresh })); }
window.readinessHarness = {
  refresh,
  overview: () => loadOverview(connection),
  ordinary: () => apiFetch(connection, '/spike/status', { allowNotReady: true })
};
refresh();
</script>`;
const vite = await createServer({
  root: fileURLToPath(new URL("..", import.meta.url)),
  server: { host: "127.0.0.1", port: 0 },
  plugins: [
    {
      name: "mock-readiness",
      configureServer(server) {
        server.middlewares.use("/mock-readiness", async (_req, res) => {
          res.setHeader("Content-Type", "text/html");
          res.end(await server.transformIndexHtml("/mock-readiness", html));
        });
      },
    },
  ],
});
let browser;
let mode = "not_ready",
  failStatus = false;
const methods = [],
  errors = [];
try {
  await vite.listen();
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  page.setDefaultTimeout(8000);
  page.on("pageerror", (error) => errors.push(error.message));
  await page.route("https://mock.example.test/**", async (route) => {
    const req = route.request(),
      path = new URL(req.url()).pathname;
    methods.push(req.method());
    assert.equal(req.headers().authorization, "Bearer mock-secret");
    if (path.endsWith("/ready")) {
      if (mode === "unsupported")
        return route.fulfill({ status: 404, json: { error: "mock unavailable" } });
      if (mode === "invalid")
        return route.fulfill({ status: 503, json: { error: "mock-secret raw error" } });
      const report = {
        schema_version: 1,
        ok: mode !== "not_ready",
        status: mode,
        revision: 3,
        checks: [
          { name: "providers", status: mode, reason: "providers_missing", active: 1, expected: 3 },
        ],
      };
      return route.fulfill({ status: mode === "not_ready" ? 503 : 200, json: report });
    }
    if (failStatus && path.endsWith("/status"))
      return route.fulfill({ status: 503, json: { error: "mock unavailable" } });
    if (path.endsWith("/status"))
      return route.fulfill({ json: { profile: "mock.conf", groups: 0, rules: 0, leaves: 0 } });
    if (path.endsWith("/groups")) return route.fulfill({ json: { groups: [] } });
    if (path.endsWith("/connections")) return route.fulfill({ json: { live: [], recent: [] } });
    return route.fulfill({ status: 404, json: { error: "mock optional API" } });
  });
  await page.goto(vite.resolvedUrls.local[0] + "mock-readiness");
  const panel = page.getByRole("region", { name: "Runtime readiness" });
  await panel.getByText("providers_missing", { exact: true }).waitFor();
  assert.match(await panel.textContent(), /Not ready/);
  assert.match(await panel.textContent(), /1 \/ 3/);
  const overview = await page.evaluate(() => window.readinessHarness.overview());
  assert.equal(
    overview.readiness.status,
    "not_ready",
    "HTTP 503 readiness is retained, not a mandatory overview failure",
  );
  assert.equal(overview.readiness_error, undefined);
  mode = "degraded";
  await panel.getByRole("button", { name: "Check status" }).click();
  await panel.getByText("Degraded", { exact: false }).first().waitFor();
  mode = "invalid";
  await panel.getByRole("button", { name: "Check status" }).click();
  await panel.getByText("Unable to read readiness checks. Retry the status query.").waitFor();
  assert.doesNotMatch(await panel.textContent(), /mock-secret|providers_missing/);
  mode = "unsupported";
  await panel.getByRole("button", { name: "Check status" }).click();
  await panel.getByText("Readiness checks are unavailable on this runtime.").waitFor();
  mode = "ready";
  await panel.getByRole("button", { name: "Check status" }).click();
  await panel.getByText("providers_missing", { exact: true }).waitFor();
  assert.match(await panel.textContent(), /Ready/);
  failStatus = true;
  assert.equal(
    await page.evaluate(async () => {
      try {
        await window.readinessHarness.ordinary();
        return false;
      } catch (error) {
        return error.status === 503;
      }
    }),
    true,
    "the exception cannot make unrelated HTTP 503 responses successful",
  );
  assert.ok(methods.every((method) => method === "GET"));
  assert.deepEqual(errors, []);
  console.log(
    "Readiness renders HTTP 503 reports, degradation, reasons/counts and safe read-only recovery",
  );
} finally {
  await browser?.close();
  await vite.close();
}
