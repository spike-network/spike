import assert from "node:assert/strict";
import { chromium } from "playwright";
import { createServer } from "vite";

const html = `<!doctype html><div id="root"></div><script type="module">
import React from 'react';
import { createRoot } from 'react-dom/client';
import { ConfigView } from '/app/dashboard-config.tsx';
const root = createRoot(document.getElementById('root'));
const status = { revision: 1, profile: 'mock.conf' };
let mounted = true;
let connection = { baseUrl: 'https://example.test', secret: 'mock-secret' };
window.reconciliations = 0;
function render() {
  root.render(mounted ? React.createElement(ConfigView, {
    connection, status, onRuntimeChanged: async () => { window.reconciliations++; }
  }) : null);
}
window.moduleHarness = {
  mount(value) { mounted = value; render(); },
  connect(baseUrl) { connection = { ...connection, baseUrl }; render(); }
};
render();
</script>`;
const vite = await createServer({
  server: { host: "127.0.0.1", port: 0 },
  plugins: [
    {
      name: "mock-module-harness",
      configureServer(server) {
        server.middlewares.use("/mock-modules", async (req, res) => {
          res.setHeader("Content-Type", "text/html");
          res.end(await server.transformIndexHtml("/mock-modules", html));
        });
      },
    },
  ],
});
let browser;
let tasks = [];
let namespace = "mock-runtime";
let posts = 0;
let queryReads = 0;
let failQueries = false;
let immediate = false;
let loseReceipt = false;
let holdInventory = false;
let heldInventory;
const until = async (predicate) => {
  const deadline = Date.now() + 8000;
  while (!(await predicate())) {
    assert.ok(Date.now() < deadline, "expected module state did not converge");
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
};
try {
  await vite.listen();
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  page.setDefaultTimeout(8000);
  await page.clock.install();
  await page.addInitScript(() => {
    // LAN HTTP origins need not provide the secure-context-only crypto methods.
    Object.defineProperty(crypto, "subtle", { value: undefined });
    Object.defineProperty(crypto, "randomUUID", { value: undefined });
  });
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.route("https://*.test/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const reply = (json, status = 200) => route.fulfill({ status, json });
    if (url.pathname === "/spike/module-updates") {
      if (request.method() === "POST") {
        posts++;
        const body = request.postDataJSON();
        const task = {
          id: body.id,
          task_namespace: namespace,
          status: immediate ? "succeeded" : "running",
        };
        tasks.push(task);
        if (loseReceipt) return route.abort("failed");
        return reply(task, 202);
      }
      queryReads++;
      if (failQueries) return reply({}, 503);
      return reply({ schema_version: 1, task_namespace: namespace, tasks });
    }
    if (url.pathname === "/spike/modules") {
      if (holdInventory && url.hostname === "example.test") {
        holdInventory = false;
        heldInventory = () => reply({ modules: [{ name: "mock-old-module", enabled: true }] });
        return;
      }
      return reply({ modules: [] });
    }
    if (url.pathname === "/spike/scripts") return reply({ scripts: [] });
    if (url.pathname === "/spike/profiles/current") return reply({ profile: "mock profile" });
    return reply({}, 404);
  });
  await page.goto(new URL("mock-modules", vite.resolvedUrls.local[0]).href);
  const install = page.getByRole("button", { name: "Install", exact: true });
  const check = page.getByRole("button", { name: "Check again", exact: true });
  const configure = async () => {
    await page.getByLabel("Name", { exact: true }).fill("mock-module");
    await page.getByLabel("HTTPS or loopback URL").fill("https://example.test/mock.sgmodule");
    await until(async () => !(await install.isDisabled()));
  };
  await configure();
  await install.click();
  await page.getByText("Updating modules…", { exact: true }).waitFor();
  const journal = await page.evaluate(() =>
    Object.entries(localStorage).filter(([key]) => key.startsWith("spike-web:module-update:")),
  );
  assert.equal(journal.length, 1);
  assert.doesNotMatch(JSON.stringify(journal), /mock-secret|mock\.sgmodule/);
  await page.evaluate(() => window.moduleHarness.mount(false));
  await until(async () => (await install.count()) === 0);
  await page.evaluate(() => window.moduleHarness.mount(true));
  await page.getByText("Updating modules…", { exact: true }).waitFor();
  assert.equal(await install.isDisabled(), true);
  assert.equal(posts, 1);
  tasks[0].status = "succeeded";
  await check.click();
  await until(() => page.evaluate(() => window.reconciliations === 1));
  await configure();
  immediate = true;
  await install.click();
  await until(() => page.evaluate(() => window.reconciliations === 2));
  assert.equal(posts, 2);

  immediate = false;
  loseReceipt = true;
  await until(async () => !(await install.isDisabled()));
  await install.click();
  await page.getByText("Updating modules…", { exact: true }).waitFor();
  assert.equal(posts, 3);
  namespace = "mock-restarted";
  tasks = [];
  await check.click();
  await page.getByText("Module update result is unconfirmed.", { exact: true }).waitFor();
  const dismiss = page.getByRole("button", { name: "Stop observing", exact: true });
  page.once("dialog", (dialog) => dialog.dismiss());
  await dismiss.click();
  assert.equal(await install.isDisabled(), true);
  page.once("dialog", (dialog) => dialog.accept());
  await dismiss.click();
  await until(async () => !(await install.isDisabled()));
  assert.equal(posts, 3);

  loseReceipt = false;
  await install.click();
  await page.getByText("Updating modules…", { exact: true }).waitFor();
  failQueries = true;
  const before = queryReads;
  for (let i = 0; i < 3; i++) {
    await page.clock.runFor(500);
    await until(() => queryReads >= before + i + 1);
  }
  await page
    .getByRole("alert")
    .getByText("Unable to check module updates. Retry the status query.")
    .waitFor();
  await page.clock.runFor(5000);
  assert.equal(queryReads, before + 3);
  assert.equal(posts, 4);
  failQueries = false;
  tasks.at(-1).status = "succeeded";
  holdInventory = true;
  await check.click();
  await until(() => heldInventory);
  await page.evaluate(() => window.moduleHarness.connect("https://mock-other.example.test"));
  await until(async () => !(await install.isDisabled()));
  const reconciliations = await page.evaluate(() => window.reconciliations);
  await heldInventory();
  await page.clock.runFor(100);
  await until(async () => !(await page.getByText("mock-old-module", { exact: true }).count()));
  assert.equal(await page.evaluate(() => window.reconciliations), reconciliations);
  assert.deepEqual(errors, []);
  console.log(
    "module recovery, immediate completions, unknown confirmation, bounded queries and stale connection checks passed",
  );
} finally {
  await browser?.close();
  await vite.close();
}
