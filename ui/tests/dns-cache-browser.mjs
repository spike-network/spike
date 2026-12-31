import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { createServer } from "vite";
import { answerConfirmation } from "./browser-helpers.mjs";

const html = `<!doctype html><div id="root"></div><script type="module">
import React from 'react';
import { createRoot } from 'react-dom/client';
import { DiagnosticsView } from '/app/dashboard-diagnostics.tsx';
window.dnsReconciliations = 0;
createRoot(document.getElementById('root')).render(React.createElement(DiagnosticsView, {
  connection: { baseUrl: 'https://example.test', secret: 'mock-secret' }, policies: null,
  onRuntimeChanged: async () => { window.dnsReconciliations++; }
}));
</script>`;
const vite = await createServer({
  root: fileURLToPath(new URL("..", import.meta.url)),
  server: { host: "127.0.0.1", port: 0 },
  plugins: [
    {
      name: "mock-dns-cache",
      configureServer(server) {
        server.middlewares.use("/mock-dns-cache", async (_req, res) => {
          res.setHeader("Content-Type", "text/html");
          res.end(await server.transformIndexHtml("/mock-dns-cache", html));
        });
      },
    },
  ],
});
let browser;
let flushes = 0,
  failing = false;
const errors = [];
try {
  await vite.listen();
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  page.setDefaultTimeout(8000);
  page.on("pageerror", (error) => errors.push(error.message));
  await page.route("https://example.test/**", async (route) => {
    const { pathname } = new URL(route.request().url());
    if (pathname === "/spike/throughput-tests") return route.fulfill({ json: { tasks: [] } });
    if (pathname === "/spike/dns/cache")
      return route.fulfill({
        json: { dnsCache: [{ domain: "mock.example.test", address: "192.0.2.1" }] },
      });
    assert.equal(pathname, "/spike/dns/flush");
    flushes++;
    assert.equal(route.request().method(), "POST");
    await route.fulfill({
      status: failing ? 503 : 200,
      json: failing
        ? { error: "mock flush failure" }
        : {
            ok: true,
            cache_entries_removed: 1,
            fake_ip_entries_removed: 0,
            real_ip_mappings_removed: 0,
            revision: 3,
          },
    });
  });
  await page.goto(vite.resolvedUrls.local[0] + "mock-dns-cache");
  await page.getByRole("button", { name: "Dump cache", exact: true }).click();
  const cached = page.getByText("mock.example.test", { exact: true });
  await cached.waitFor();
  await answerConfirmation(page, "Flush DNS cache", "Cancel");
  assert.equal(flushes, 0);
  assert.equal(await cached.count(), 1);
  failing = true;
  await answerConfirmation(page, "Flush DNS cache", "Flush DNS cache");
  await page.getByText("mock flush failure", { exact: true }).waitFor();
  assert.equal(await cached.count(), 1, "failed flushes retain the successful cache snapshot");
  assert.equal(await page.evaluate(() => window.dnsReconciliations), 0);
  failing = false;
  await answerConfirmation(page, "Flush DNS cache", "Flush DNS cache");
  await cached.waitFor({ state: "detached" });
  await page.getByText(/Flushed 1 cached address entries/).waitFor();
  assert.equal(flushes, 2);
  assert.equal(await page.evaluate(() => window.dnsReconciliations), 1);
  assert.deepEqual(errors, []);
  console.log(
    "DNS cache snapshots survive cancellation/failure and are invalidated only after confirmed flush",
  );
} finally {
  await browser?.close();
  await vite.close();
}
