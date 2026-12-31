import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { createServer } from "vite";

const html = `<!doctype html><div id="root"></div><script type="module">
import React from 'react';import {createRoot} from 'react-dom/client';
import {LogsView} from '/app/activity/dashboard-logs.tsx';import {EventsView} from '/app/activity/dashboard-events.tsx';
const root=createRoot(document.getElementById('root'));
let namespace='mock-runtime',key='mock-connection';
const log=(id,message)=>({event_namespace:namespace,sequence:id,occurred_at_unix_ms:id*1000,level:'info',target:'mock.runtime',message,fields:{mock:id}});
const event=(id,summary)=>({event_namespace:namespace,sequence:id,occurred_at_unix_ms:id*1000,kind:'mock.event',category:'runtime',severity:'info',summary,data:{mock:[id,true]},action:{target:'groups',label:'Mock action'}});
let logs=[log(1,'Mock Alpha'),log(2,'Mock Beta'),log(3,'Mock Alpha hidden')],events=[event(1,'Mock First'),event(2,'Mock Second')];
window.journalHarness={
 add(){logs=[...logs,log(4,'Mock Fourth')];events=[...events,event(3,'Mock Third')];render();},
 reset(){namespace='mock-next';logs=[log(1,'Mock New Runtime')];events=[event(1,'Mock New Event')];render();},
 empty(){key='mock-empty';namespace='';logs=[];events=[];render();},
 first(){namespace='mock-first';logs=[log(1,'Mock First Arrival')];render();},
 legacy(){key='mock-legacy';namespace='';logs=[{...log(1,'Mock Legacy'),event_namespace:undefined}];events=[];render();},
 clearCalls:[], originals:()=>({logs,events}),
};
function render(){root.render(React.createElement(React.Fragment,null,
 React.createElement('section',{'aria-label':'Mock logs'},React.createElement(LogsView,{logs,journalKey:key,namespace,streamState:'live',runtimeLogs:true,onClear:floor=>{window.journalHarness.clearCalls.push(['logs',floor]);logs=logs.filter(row=>row.sequence>floor);render();}})),
 React.createElement('section',{'aria-label':'Mock events'},React.createElement(EventsView,{events,journalKey:key,namespace,onNavigate:()=>{},onClear:floor=>{window.journalHarness.clearCalls.push(['events',floor]);events=events.filter(row=>row.sequence>floor);render();}}))));}
render();
</script>`;
const vite = await createServer({
  root: fileURLToPath(new URL("../..", import.meta.url)),
  server: { host: "127.0.0.1", port: 0 },
  plugins: [
    {
      name: "mock-journal-controls",
      configureServer(server) {
        server.middlewares.use("/mock-journal-controls", async (_req, res) => {
          res.setHeader("Content-Type", "text/html");
          res.end(await server.transformIndexHtml("/mock-journal-controls", html));
        });
      },
    },
  ],
});
let browser;
const bytes = async (download) => {
  const stream = await download.createReadStream();
  const chunks = [];
  for await (const chunk of stream) chunks.push(chunk);
  return Buffer.concat(chunks).toString("utf8");
};
try {
  await vite.listen();
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({ acceptDownloads: true });
  page.setDefaultTimeout(8000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.goto(vite.resolvedUrls.local[0] + "mock-journal-controls");
  const logs = page.getByRole("region", { name: "Mock logs" }),
    events = page.getByRole("region", { name: "Mock events" });
  await logs.getByRole("button", { name: "Pause", exact: true }).waitFor();
  await logs.getByRole("searchbox", { name: "Keyword", exact: true }).fill("alpha");
  await logs.getByRole("searchbox", { name: "Exclude keyword", exact: true }).fill("hidden");
  assert.equal(await logs.locator(".log-line").count(), 1);
  let pending = page.waitForEvent("download");
  await logs.getByRole("button", { name: "Export JSONL", exact: true }).click();
  const exported = JSON.parse((await bytes(await pending)).trim());
  assert.equal(exported.sequence, 1);
  assert.equal(exported.message, "Mock Alpha");
  assert.deepEqual(exported.fields, { mock: 1 });
  await logs.getByRole("button", { name: "Reset filter", exact: true }).click();
  await logs.getByRole("button", { name: "Pause", exact: true }).click();
  await events.getByRole("button", { name: "Pause", exact: true }).click();
  await page.evaluate(() => window.journalHarness.add());
  assert.equal(await logs.locator(".log-line").count(), 3);
  assert.equal(await events.locator(".event-row").count(), 2);
  await logs.getByRole("button", { name: "Clear view", exact: true }).click();
  await logs.getByRole("button", { name: "Resume", exact: true }).click();
  await logs.locator(".log-line").filter({ hasText: "Mock Fourth" }).waitFor();
  assert.equal(await logs.locator(".log-line").count(), 1);
  assert.deepEqual(
    await page.evaluate(() => window.journalHarness.clearCalls),
    [["logs", 3]],
    "clearing a frozen view must not hide unseen newer records",
  );
  await events.getByRole("button", { name: "Resume", exact: true }).click();
  await events.getByRole("combobox", { name: "Event time order" }).selectOption("ascending");
  assert.match((await events.locator(".event-row").allInnerTexts())[0], /Mock First/);
  pending = page.waitForEvent("download");
  await events.getByRole("button", { name: "Export JSONL", exact: true }).click();
  const eventRows = (await bytes(await pending))
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.deepEqual(
    eventRows.map((row) => row.sequence),
    [1, 2, 3],
  );
  assert.deepEqual(eventRows[0].data, { mock: [1, true] });
  assert.equal(eventRows[0].action.label, "Mock action");
  pending = page.waitForEvent("download");
  await logs.getByRole("button", { name: "Export Text", exact: true }).click();
  assert.match(await bytes(await pending), /INFO mock.runtime Mock Fourth/);
  await events.getByRole("button", { name: "Clear view", exact: true }).click();
  assert.equal(await events.locator(".event-row").count(), 0);
  assert.equal(await logs.locator(".log-line").count(), 1, "journal clears are independent");
  await logs.getByRole("button", { name: "Pause", exact: true }).click();
  await page.evaluate(() => window.journalHarness.reset());
  await logs.locator(".log-line").filter({ hasText: "Mock New Runtime" }).waitFor();
  await events.getByText("Mock New Event", { exact: true }).waitFor();
  assert.equal(
    await logs.getByRole("button", { name: "Pause", exact: true }).count(),
    1,
    "a new runtime retires a previous frozen view",
  );
  await page.evaluate(() => window.journalHarness.empty());
  await logs.getByRole("button", { name: "Pause", exact: true }).click();
  await page.evaluate(() => window.journalHarness.first());
  assert.equal(await logs.locator(".log-line").count(), 0);
  assert.equal(await logs.getByRole("button", { name: "Resume", exact: true }).count(), 1);
  await logs.getByRole("button", { name: "Resume", exact: true }).click();
  await logs.locator(".log-line").filter({ hasText: "Mock First Arrival" }).waitFor();
  await page.evaluate(() => window.journalHarness.legacy());
  await logs.locator(".log-line").filter({ hasText: "Mock Legacy" }).waitFor();
  await logs.getByRole("button", { name: "Pause", exact: true }).click();
  await page.evaluate(() => window.journalHarness.first());
  await logs.locator(".log-line").filter({ hasText: "Mock First Arrival" }).waitFor();
  assert.equal(
    await logs.getByRole("button", { name: "Pause", exact: true }).count(),
    1,
    "a legacy frozen snapshot cannot cross into a named runtime",
  );
  await page.evaluate(() => {
    URL.createObjectURL = () => {
      throw new Error("mock-secret");
    };
  });
  await logs.getByRole("button", { name: "Export JSONL", exact: true }).click();
  await logs.getByRole("alert").waitFor();
  assert.doesNotMatch(await logs.getByRole("alert").innerText(), /mock-secret/);
  assert.deepEqual(errors, []);
  console.log(
    "Actual log/event controls cover pause/clear/resume, combo filters, typed downloads, independent floors, namespace resets, empty pause and safe export failures",
  );
} finally {
  await browser?.close();
  await vite.close();
}
