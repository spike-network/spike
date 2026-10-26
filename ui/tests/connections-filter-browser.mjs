import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { createServer } from "vite";

const html = `<!doctype html><div id="root"></div><script type="module">
import React from 'react';
import { createRoot } from 'react-dom/client';
import { ConnectionsView } from '/app/dashboard-connections.tsx';
const base = { port:443, kind:'tcp', started_unix_ms:1, ok:true };
const connections = { sequence:3, live:[
 {...base,id:11,host:'alpha.example.test',peer:'192.0.2.1:4000',policy:'Mock Alpha'},
 {...base,id:22,host:'beta.example.test',peer:'192.0.2.2:5000',policy:'Mock Beta',kind:'udp'}
], recent:[{...base,id:33,host:'old.example.test',peer:'192.0.2.1:6000',policy:'Mock Old',ok:false}]};
const root = createRoot(document.getElementById('root'));
window.mockKills=[];
function render() { root.render(React.createElement(ConnectionsView, {connections, busy:'', onKill:async id => {window.mockKills.push(id);}})); }
window.refreshMockConnections=() => {connections.sequence++;render();};
render();
</script>`;
const vite = await createServer({
  root: fileURLToPath(new URL("..", import.meta.url)),
  server: { host: "127.0.0.1", port: 0 },
  plugins: [
    {
      name: "mock-connections-filter",
      configureServer(server) {
        server.middlewares.use("/mock-connections-filter", async (_req, res) => {
          res.setHeader("Content-Type", "text/html");
          res.end(await server.transformIndexHtml("/mock-connections-filter", html));
        });
      },
    },
  ],
});
let browser;
try {
  await vite.listen();
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  page.setDefaultTimeout(8000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.goto(vite.resolvedUrls.local[0] + "mock-connections-filter");
  const query = page.getByRole("searchbox", { name: "Filter connections" });
  const state = page.getByRole("combobox", { name: "Connection state" });
  const rows = page.locator("tbody");
  await page.getByText("3 of 3 connections", { exact: true }).waitFor();
  await query.fill("MOCK BETA");
  await page.getByText("1 of 3 connections", { exact: true }).waitFor();
  assert.match((await rows.allInnerTexts()).join(" "), /beta.example.test/);
  assert.doesNotMatch(
    (await rows.allInnerTexts()).join(" "),
    /alpha.example.test|old.example.test/,
  );
  await page.getByRole("button", { name: "Terminate", exact: true }).click();
  assert.deepEqual(await page.evaluate(() => window.mockKills), [22]);
  await query.fill("192.0.2.1");
  await page.getByText("2 of 3 connections", { exact: true }).waitFor();
  await state.selectOption("failed");
  await page.getByText("1 of 3 connections", { exact: true }).waitFor();
  assert.match((await rows.allInnerTexts()).join(" "), /old.example.test/);
  assert.equal(await page.getByRole("button", { name: "Terminate", exact: true }).count(), 0);
  await query.fill("mock-no-match");
  await page.getByText("0 of 3 connections", { exact: true }).waitFor();
  await page.evaluate(() => window.refreshMockConnections());
  assert.equal(await query.inputValue(), "mock-no-match");
  await query.fill("");
  await state.selectOption("all");
  await page.getByText("3 of 3 connections", { exact: true }).waitFor();
  assert.deepEqual(
    await page.evaluate(() => window.mockKills),
    [22],
    "filtering does not kill sessions",
  );
  assert.deepEqual(errors, []);
  console.log(
    "Connection keyword/state filters preserve snapshots, counts, refresh state and original action IDs",
  );
} finally {
  await browser?.close();
  await vite.close();
}
