import assert from "node:assert/strict";
import { chromium } from "playwright";
import { createServer } from "vite";
import { until } from "../browser-helpers.mjs";
import { fileURLToPath } from "node:url";

const html = `<!doctype html><div id="root"></div><script type="module">
import React from 'react';
import { createRoot } from 'react-dom/client';
import { ProfileBar } from '/app/config/dashboard-config.tsx';
const root = createRoot(document.getElementById('root'));
let connection = { baseUrl: 'https://mock-a.example.test', secret: 'mock-secret' };
let status = { revision: 1, profile: 'mock-current.conf' };
function render() { root.render(React.createElement(ProfileBar, { connection, status, onRuntimeChanged: async () => {} })); }
window.profileHarness = {
  refresh() { status = { ...status, revision: status.revision + 1 }; render(); },
  connect() { connection = { ...connection, baseUrl: 'https://mock-b.example.test' }; status = { revision: 1, profile: 'mock-b.conf' }; render(); }
};
render();
</script>`;
const vite = await createServer({
  root: fileURLToPath(new URL("../..", import.meta.url)),
  server: { host: "127.0.0.1", port: 0 },
  plugins: [
    {
      name: "mock-profile-list",
      configureServer(server) {
        server.middlewares.use("/mock-profile-list", async (_req, res) => {
          res.setHeader("Content-Type", "text/html");
          res.end(await server.transformIndexHtml("/mock-profile-list", html));
        });
      },
    },
  ],
});
let browser;
let fail = false,
  hold = false,
  release,
  posts = 0;
const errors = [];
try {
  await vite.listen();
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  page.setDefaultTimeout(8000);
  page.on("pageerror", (error) => errors.push(error.message));
  await page.route("https://*.example.test/**", async (route) => {
    const req = route.request(),
      url = new URL(req.url());
    if (req.method() !== "GET") posts++;
    const fromA = url.hostname.startsWith("mock-a.");
    if (hold && fromA && url.pathname.endsWith("/profiles")) {
      await new Promise((resolve) => {
        release = resolve;
      });
    }
    if (fail) return route.fulfill({ status: 503, json: { error: "mock-secret raw error" } });
    const payload = url.pathname.endsWith("/profiles/current")
      ? { profile: "#!MANAGED-CONFIG https://example.test/mock-profile interval=3600\n[General]\n" }
      : { profiles: fromA ? ["mock-current", "mock-alternate"] : ["mock-b", "mock-b-alternate"] };
    await route.fulfill({ json: payload });
  });
  await page.goto(vite.resolvedUrls.local[0] + "mock-profile-list");
  const select = page.getByRole("combobox", { name: "Available profiles" });
  await select.locator("option", { hasText: "mock-alternate" }).waitFor({ state: "attached" });
  await page.locator(".managed-badge").waitFor();
  fail = true;
  await page.evaluate(() => window.profileHarness.refresh());
  await page.getByRole("alert").waitFor();
  assert.equal(await select.isDisabled(), true);
  assert.match(await select.textContent(), /mock-alternate/);
  assert.equal(await page.locator(".managed-badge").count(), 1);
  assert.doesNotMatch(await page.getByRole("alert").textContent(), /mock-secret/);
  fail = false;
  await page.getByRole("button", { name: "Retry profile list" }).click();
  await page.getByRole("alert").waitFor({ state: "detached" });
  assert.equal(await select.isEnabled(), true);
  assert.equal(posts, 0, "retry reads inventory without mutating profiles");
  hold = true;
  await page.evaluate(() => window.profileHarness.refresh());
  await page.waitForFunction(() => document.querySelector("select")?.disabled);
  await until(() => release, "expected a pending profile list request");
  await page.evaluate(() => window.profileHarness.connect());
  await select.locator("option", { hasText: "mock-b-alternate" }).waitFor({ state: "attached" });
  release();
  await page.waitForLoadState("networkidle");
  assert.doesNotMatch(await select.textContent(), /mock-current|mock-alternate/);
  assert.equal(posts, 0);
  assert.deepEqual(errors, []);
  console.log(
    "Profile list errors retain scoped data, support read-only retry and discard stale connection results",
  );
} finally {
  await browser?.close();
  await vite.close();
}
