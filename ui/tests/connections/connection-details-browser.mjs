import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { createServer } from "vite";

const html = `<!doctype html><div id="root"></div><script type="module">
import React from 'react';
import { createRoot } from 'react-dom/client';
import { ConnectionTable } from '/app/connections/dashboard-connections.tsx';
const base = { id:1,peer:'192.0.2.1:4000',host:'example.test',port:443,policy:'Mock',kind:'tcp',ok:true,started_unix_ms:1700000000000,duration_ms:600 };
const root=createRoot(document.getElementById('root'));
let liveIds=new Set([1]);
const records=[
 {...base,process:{name:'mock-service',pid:0,path:'/mock-bin/mock-service',container:'mock-container',lookup:'matched'},
  decision_trace:{rule:'FINAL#1',dns:{mode:'resolved',addresses:['192.0.2.1']},route:{policy_chain:['Mock Outer','Mock Inner','Mock Leaf'],underlying_chain:['Mock Underlying'],group_steps:[
    {group:'Mock Outer',selected:'Mock Inner',stage:'selected',manual:true},{group:'Mock Inner',selected:'Mock Leaf',stage:'fallback'}]}},
  timeline:[{elapsed_us:0,phase:'rule_dns',duration_us:0,category:'route',message:'mock routed'},
    {elapsed_us:1234,phase:'establish',duration_us:1234,category:'connect',message:'mock connected'}]},
 {...base,id:2}
];
function render(){root.render(React.createElement(ConnectionTable,{liveIds,connections:records}));}
window.finishMockConnections=()=>{liveIds=new Set();render();};
render();
</script>`;
const vite = await createServer({
  root: fileURLToPath(new URL("../..", import.meta.url)),
  server: { host: "127.0.0.1", port: 0 },
  plugins: [
    {
      name: "mock-connection-details",
      configureServer(server) {
        server.middlewares.use("/mock-connection-details", async (_req, res) => {
          res.setHeader("Content-Type", "text/html");
          res.end(await server.transformIndexHtml("/mock-connection-details", html));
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
  await page.goto(vite.resolvedUrls.local[0] + "mock-connection-details");
  const summaries = page.getByText("Connection details", { exact: true });
  await summaries.first().waitFor();
  assert.equal(
    await page.getByText("mock-service", { exact: true }).count(),
    0,
    "collapsed bodies are not built",
  );
  await summaries.first().click();
  await page.getByText("mock-service", { exact: true }).waitFor();
  const details = page.locator(".connection-details").first();
  const content = await details.innerText();
  assert.match(content, /PID\s+0/);
  assert.match(content, /\/mock-bin\/mock-service/);
  assert.match(content, /Mock Outer → Mock Inner.*selected[\s\S]*Mock Inner → Mock Leaf.*fallback/);
  assert.match(content, /Rule evaluation \(including DNS\)\s+0.0 ms/);
  assert.match(content, /Establishing outbound connection\s+1.2 ms/);
  assert.match(content, /Connection lifetime\s+600 ms/);
  assert.match(content, /Active\s+598.8 ms/);
  assert.match(content, /\(\+1234 µs\) \[connect\] mock connected/);
  await summaries.nth(1).click();
  await page.getByText("Phase timings unavailable", { exact: true }).waitFor();
  await page.getByText("Event timeline unavailable", { exact: true }).waitFor();
  const route = page.locator("tbody tr").first().locator("td").nth(2).locator("details");
  await route.locator("summary").click();
  await page.evaluate(() => {
    window.previousDetails = document.querySelector(".connection-details");
    window.finishMockConnections();
  });
  await page.locator("tbody tr").first().getByText("complete", { exact: true }).waitFor();
  assert.equal(await details.evaluate((node) => node.open), true);
  assert.equal(await route.evaluate((node) => node.open), true);
  assert.equal(
    await page.evaluate(
      () => window.previousDetails === document.querySelector(".connection-details"),
    ),
    true,
  );
  await summaries.first().click();
  await page.getByText("mock-service", { exact: true }).waitFor({ state: "detached" });
  console.log(
    "Lazy connection details preserve ordered steps, process fields, zero-valued phases, absolute events and legacy unavailable states",
  );
} finally {
  await browser?.close();
  await vite.close();
}
