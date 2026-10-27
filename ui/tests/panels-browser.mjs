import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { createServer } from "vite";

const html = `<!doctype html><div id="root"></div><script type="module">
import React from 'react'; import {createRoot} from 'react-dom/client';
import {PanelsView} from '/app/dashboard-panels.tsx';
import {I18nProvider,LanguageSwitcher} from '/app/i18n.tsx';
const root=createRoot(document.getElementById('root'));
let connection={baseUrl:'https://example.test',secret:'mock-secret'}, key=1;
function render(){root.render(React.createElement(I18nProvider,null,
 React.createElement(LanguageSwitcher),React.createElement(PanelsView,{connection,key})));}
window.panelHarness={change(){connection={baseUrl:'https://other.example.test',secret:'mock-secret'};key++;render();},
 reset(){key++;render();}}; render();
</script>`;
const vite = await createServer({
  root: fileURLToPath(new URL("..", import.meta.url)),
  server: { host: "127.0.0.1", port: 0 },
  plugins: [
    {
      name: "mock-panels",
      configureServer(server) {
        server.middlewares.use("/mock-panels", async (_req, res) => {
          res.setHeader("Content-Type", "text/html");
          res.end(await server.transformIndexHtml("/mock-panels", html));
        });
      },
    },
  ],
});
const panel = (name, script = null) => ({
  name,
  title: `Mock ${name}`,
  content: "Runtime connected <script>mock-code</script>\nmock raw content",
  script_name: script,
  icon: "constructor",
  icon_color: "url(https://example.test/)",
  style: "good",
  last_updated_at_unix: 1,
});
let panels = [panel("static"), panel("mock / name", "mock-script"), panel("second", "mock-second")];
let revision = 1,
  namespace = "mock-runtime",
  failList = false,
  failRefresh = false,
  release,
  hold;
const calls = [],
  pageErrors = [];
let browser;
try {
  await vite.listen();
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  page.setDefaultTimeout(8000);
  page.on("pageerror", (error) => pageErrors.push(error.message));
  await page.route("https://**/*", async (route) => {
    const request = route.request(),
      url = new URL(request.url());
    if (request.method() === "OPTIONS") {
      await route.fulfill({
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Headers": "*",
          "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
        },
      });
      return;
    }
    calls.push({
      method: request.method(),
      path: url.pathname,
      body: request.postDataJSON(),
      host: url.host,
    });
    const headers = {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Expose-Headers": "spike-control-runtime-namespace",
      "spike-control-runtime-namespace": namespace,
    };
    if (request.method() === "GET") {
      await route.fulfill({
        status: failList ? 404 : 200,
        headers,
        body: JSON.stringify(failList ? { error: "mock-secret" } : { ok: true, revision, panels }),
      });
      return;
    }
    assert.equal(url.pathname.startsWith("/spike/panels/"), true);
    const expected = request.headers()["spike-control-runtime-namespace"];
    assert.ok(expected, "script refresh must send a runtime precondition");
    if (expected !== namespace) {
      await route.fulfill({ status: 412, headers, body: JSON.stringify({ error: "mock-secret" }) });
      return;
    }
    assert.deepEqual(request.postDataJSON(), { trigger: "button" });
    const name = decodeURIComponent(
      url.pathname.slice("/spike/panels/".length, -"/refresh".length),
    );
    const result = {
      ok: !failRefresh,
      revision,
      panel: {
        ...panel(name, "mock-script"),
        content: failRefresh ? "mock-secret" : "Mock updated",
        error: failRefresh ? "mock-secret" : null,
      },
    };
    if (hold) await hold;
    try {
      await route.fulfill({ headers, body: JSON.stringify(result) });
    } catch {
      /* An old connection was aborted. */
    }
  });
  await page.goto(vite.resolvedUrls.local[0] + "mock-panels");
  await page.locator(".information-panel").first().waitFor();
  assert.equal(await page.locator(".information-panel").count(), 3);
  assert.equal(
    calls.filter((call) => call.method === "POST").length,
    0,
    "opening only reads the list",
  );
  assert.equal(
    await page.locator(".information-panel").first().getByRole("button").count(),
    0,
    "static panel cannot execute a script",
  );
  assert.match(
    await page.locator(".information-panel-content").first().textContent(),
    /<script>mock-code<\/script>/,
  );
  assert.equal(await page.locator(".information-panel script").count(), 0);
  assert.equal(await page.locator(".information-panel [style*='url']").count(), 0);
  const refresh = () =>
    page.getByRole("button", { name: "Refresh panel mock / name", exact: true });
  hold = new Promise((resolve) => {
    release = resolve;
  });
  await refresh().click();
  await page.getByRole("status").filter({ hasText: "Refreshing" }).waitFor();
  assert.equal(await refresh().isDisabled(), true);
  assert.equal(
    await page.getByRole("button", { name: "Refresh panel second" }).isDisabled(),
    false,
  );
  assert.equal(await page.getByRole("button", { name: "Reload panel list" }).isDisabled(), true);
  await page.waitForFunction(() => document.querySelectorAll('[role="status"]').length > 0);
  release();
  hold = null;
  await page.getByText("Mock updated", { exact: true }).waitFor();
  assert.ok(calls.some((call) => call.path === "/spike/panels/mock%20%2F%20name/refresh"));
  failRefresh = true;
  await refresh().click();
  await page.getByRole("alert").filter({ hasText: "Previous content is retained" }).waitFor();
  assert.equal(await page.getByText("Mock updated", { exact: true }).count(), 1);
  assert.doesNotMatch(await page.locator("body").textContent(), /mock-secret/);
  failRefresh = false;
  failList = true;
  await page.getByRole("button", { name: "Reload panel list" }).click();
  await page.getByRole("alert").filter({ hasText: "Unable to load panels" }).waitFor();
  assert.equal(await page.locator(".information-panel").count(), 3);
  failList = false;
  panels = [panel("new profile")];
  revision = 2;
  await refresh().click();
  await page.getByRole("heading", { name: "Mock new profile", exact: true }).waitFor();
  assert.equal(
    await page.locator(".information-panel").count(),
    1,
    "revision mismatch reloads read-only list",
  );
  panels = [panel("mock / name", "mock-script")];
  await page.getByRole("button", { name: "Reload panel list" }).click();
  await refresh().waitFor();
  namespace = "mock-next";
  panels = [panel("new runtime")];
  await refresh().click();
  await page.getByRole("heading", { name: "Mock new runtime", exact: true }).waitFor();
  panels = [panel("mock / name", "mock-script")];
  await page.getByRole("button", { name: "Reload panel list" }).click();
  await refresh().waitFor();
  hold = new Promise((resolve) => {
    release = resolve;
  });
  await refresh().click();
  await page.getByRole("status").filter({ hasText: "Refreshing" }).waitFor();
  panels = [panel("new connection")];
  await page.evaluate(() => window.panelHarness.change());
  await page.getByRole("heading", { name: "Mock new connection", exact: true }).waitFor();
  release();
  hold = null;
  await page.getByRole("button", { name: "中文", exact: true }).click();
  await page.getByRole("heading", { name: "信息面板", exact: true }).waitFor();
  assert.equal(
    await page
      .getByText("Runtime connected <script>mock-code</script>\nmock raw content", { exact: true })
      .count(),
    1,
    "user content is never translated",
  );
  panels = [{ ...panel("mock / name", "mock-script"), content: "Mock running", refreshing: true }];
  await page.getByRole("button", { name: "重新读取面板列表" }).click();
  await page.getByText("Mock running", { exact: true }).waitFor();
  const reads = calls.filter((call) => call.method === "GET").length;
  panels = [{ ...panel("mock / name", "mock-script"), content: "Mock settled" }];
  await page.getByText("Mock settled", { exact: true }).waitFor();
  assert.equal(
    calls.filter((call) => call.method === "GET").length,
    reads + 1,
    "a background panel refresh is re-read until it settles",
  );
  panels = [];
  await page.getByRole("button", { name: "重新读取面板列表" }).click();
  await page.getByText("未配置面板", { exact: true }).waitFor();
  assert.deepEqual(pageErrors, []);
  const source = readFileSync(new URL("../app/dashboard.tsx", import.meta.url), "utf8");
  assert.match(source, /label="Panels"/);
  assert.match(source, /<PanelsView/);
  console.log(
    "Actual Panel controls cover read-only opening, static/script distinction, encoded names, safe content, pending guards, retained errors, revision/namespace/connection boundaries and localization",
  );
} finally {
  release?.();
  await browser?.close();
  await vite.close();
}
