import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { createServer } from "vite";

const html = `<!doctype html><div id="root"></div><script type="module">
import React from 'react';
import { createRoot } from 'react-dom/client';
import { ConnectionsView } from '/app/connections/dashboard-connections.tsx';
const base = { port:443, kind:'tcp', started_unix_ms:1, ok:true,
 decision_trace:{rule:'Mock rule',route:{policy_chain:['Mock Policy'],underlying_chain:[]},dns:{mode:'cached',addresses:[]}} };
let connections = { sequence:3, live:[
 {...base,id:11,host:'alpha.example.test',peer:'192.0.2.1:4000',policy:'Mock Alpha'},
 {...base,id:22,host:'beta.example.test',peer:'192.0.2.2:5000',policy:'Mock Beta',kind:'udp'}
], recent:[{...base,id:33,host:'old.example.test',peer:'192.0.2.1:6000',policy:'Mock Old',ok:false}]};
const root = createRoot(document.getElementById('root'));
window.mockKills=[];
function render() { root.render(React.createElement(ConnectionsView, {connections, busy:'', onKill:async id => {window.mockKills.push(id);}})); }
window.refreshMockConnections=() => {connections={...connections,sequence:connections.sequence+1};render();};
window.finishMockConnection=() => {
 const item=connections.live.find(item=>item.id===11);
 connections={...connections,live:connections.live.filter(item=>item.id!==11),recent:[{...item,duration_ms:10},...connections.recent]};render();
};
let removed;
window.dropMockConnection=() => {removed=connections.recent.find(item=>item.id===11);connections={...connections,recent:connections.recent.filter(item=>item.id!==11)};render();};
window.restoreMockConnection=() => {connections={...connections,recent:[removed,...connections.recent]};render();};
render();
</script>`;
const vite = await createServer({
  root: fileURLToPath(new URL("../..", import.meta.url)),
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
  const row = () =>
    page.locator("tbody tr").filter({ has: page.getByText("#11", { exact: true }) });
  const details = () => row().locator("details.connection-details");
  const route = () => row().locator("td").nth(2).locator("details");
  await page.evaluate(() => {
    document.querySelector("details.connection-details summary").click();
    window.refreshMockConnections();
  });
  await page.waitForFunction(() => document.querySelector("details.connection-details")?.open);
  await route().locator("summary").click();
  await query.fill("mock-no-match");
  await page.getByText("0 of 3 connections", { exact: true }).waitFor();
  await query.fill("");
  assert.equal(await details().evaluate((node) => node.open), true);
  assert.equal(await route().evaluate((node) => node.open), true);
  await page.evaluate(() => window.finishMockConnection());
  await row().getByText("complete", { exact: true }).waitFor();
  assert.equal(await details().evaluate((node) => node.open), true);
  assert.equal(await route().evaluate((node) => node.open), true);
  await details().locator("summary").focus();
  await page.keyboard.press("Enter");
  await page.evaluate(() => window.refreshMockConnections());
  assert.equal(await details().evaluate((node) => node.open), false);
  await details().locator("summary").click();
  await page.evaluate(() => window.dropMockConnection());
  await row().waitFor({ state: "detached" });
  await page.evaluate(() => window.restoreMockConnection());
  await row().waitFor();
  assert.equal(await details().evaluate((node) => node.open), false);
  assert.equal(await route().evaluate((node) => node.open), false);
  assert.deepEqual(errors, []);
  console.log(
    "Connection keyword/state filters preserve snapshots, counts, refresh state and original action IDs",
  );
} finally {
  await browser?.close();
  await vite.close();
}
