import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { createServer } from "vite";
const html = `<!doctype html><div id="root"></div><script type="module">
import React,{useState} from 'react'; import {createRoot} from 'react-dom/client';
import {GroupsView} from '/app/dashboard-groups.tsx';
import {I18nProvider,LanguageSwitcher} from '/app/i18n.tsx';
import '/app/globals.css';
const root=createRoot(document.getElementById('root'));
const groups=[{name:'mock-one',kind:'select',members:['mock-match','mock-extra']},
{name:'mock-two',kind:'select',members:['mock-match','mock-second']},
{name:'mock-hidden',kind:'select',hidden:true,members:['mock-match']},
{name:'mock-busy',kind:'select',members:['mock-match']}];
let key=0,revision=7,connection={baseUrl:'https://example.test',secret:'mock-secret'};
function Harness(){const [tasks,setTasks]=useState({'mock-busy':{id:99,revision:7,group:'mock-busy',status:'running',total:1,completed:0,results:[]}});
return React.createElement(GroupsView,{groups,tasks,probeResults:{},busy:'',connection,revision,
onTask:task=>setTasks(old=>({...old,[task.group]:task})),onSelect:async()=>{},onAuto:async()=>{},onTest:async()=>{},onCancel:async()=>{}});}
function render(){root.render(React.createElement(I18nProvider,null,React.createElement(LanguageSwitcher),React.createElement(Harness,{key})));}
window.batchHarness={reset(){key++;render();},change(){revision++;connection={baseUrl:'https://other.example.test',secret:'mock-secret'};key++;render();}}; render();
</script>`;
const vite = await createServer({
  root: fileURLToPath(new URL("..", import.meta.url)),
  server: { host: "127.0.0.1", port: 0 },
  plugins: [
    {
      name: "mock-group-batch",
      configureServer(server) {
        server.middlewares.use("/mock-group-batch", async (_req, res) => {
          res.setHeader("Content-Type", "text/html");
          res.end(await server.transformIndexHtml("/mock-group-batch", html));
        });
      },
    },
  ],
});
const calls = [],
  errors = [],
  tasks = new Map();
let id = 0,
  complete = false,
  hold,
  release,
  namespace = "mock-runtime",
  browser;
try {
  await vite.listen();
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  page.setDefaultTimeout(8000);
  page.on("pageerror", (error) => errors.push(error.message));
  await page.route("https://**/*", async (route) => {
    const request = route.request(),
      url = new URL(request.url()),
      method = request.method();
    const headers = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Expose-Headers": "spike-control-runtime-namespace",
      "spike-control-runtime-namespace": namespace,
    };
    if (method === "OPTIONS") {
      await route.fulfill({
        status: 204,
        headers: {
          ...headers,
          "Access-Control-Allow-Headers": "*",
          "Access-Control-Allow-Methods": "GET,POST,DELETE,OPTIONS",
        },
      });
      return;
    }
    calls.push({
      method,
      path: url.pathname,
      body: request.postDataJSON(),
      namespace: request.headers()["spike-control-runtime-namespace"],
    });
    let body;
    if (url.pathname === "/spike/groups")
      body = {
        revision: 7,
        groups: ["mock-one", "mock-two", "mock-hidden", "mock-busy"].map((name) => ({ name })),
      };
    else {
      assert.equal(request.headers()["spike-control-runtime-namespace"], "mock-runtime");
      if (method === "POST") {
        const data = request.postDataJSON();
        assert.deepEqual(
          Object.keys(data),
          ["group"],
          "filtered members must not truncate a full-group request",
        );
        body = {
          schema_version: 1,
          id: ++id,
          revision: 7,
          task_namespace: "mock-tasks",
          group: data.group,
          status: "running",
          cancel_requested: false,
          created_at_unix_ms: id,
          total: 2,
          completed: 0,
          results: [],
          update_sequence: 1,
        };
        tasks.set(body.id, body);
        if (hold) {
          release = () => hold.resolve();
          await hold.promise;
          hold = null;
        }
      } else {
        body = tasks.get(Number(url.pathname.split("/").at(-1)));
        assert.ok(body);
        if (method === "DELETE" || complete)
          body = {
            ...body,
            status: method === "DELETE" ? "cancelled" : "completed",
            completed: 2,
            update_sequence: 2,
          };
      }
    }
    try {
      await route.fulfill({ headers, body: JSON.stringify(body) });
    } catch {
      /* A disposed fixture may abort its read. */
    }
  });
  await page.goto(`http://127.0.0.1:${vite.httpServer.address().port}/mock-group-batch`);
  const start = () => page.getByRole("button", { name: "Test matching groups", exact: true });
  await page.getByPlaceholder("Group or member").fill("mock-match");
  await start().click();
  await page.waitForFunction(() =>
    document.querySelector('[aria-label="Cross-group tests"]')?.textContent.includes("0 of 2"),
  );
  assert.equal(calls.filter((c) => c.method === "POST").length, 1);
  assert.equal(calls.find((c) => c.method === "POST").body.group, "mock-one");
  assert.equal(await start().isDisabled(), true);
  complete = true;
  await page.waitForFunction(() =>
    document.querySelector('[aria-label="Cross-group tests"]')?.textContent.includes("2 of 2"),
  );
  assert.deepEqual(
    calls.filter((c) => c.method === "POST").map((c) => c.body.group),
    ["mock-one", "mock-two"],
  );
  complete = false;
  await page.evaluate(() => window.batchHarness.reset());
  let done;
  hold = { promise: new Promise((resolve) => (done = resolve)), resolve: () => done() };
  await start().click();
  await page.waitForFunction(
    () => document.querySelector('[aria-label="Cross-group tests"] button')?.disabled,
  );
  for (let attempt = 0; !release && attempt < 50; attempt++)
    await new Promise((resolve) => setTimeout(resolve, 10));
  assert.ok(release);
  await page.getByRole("button", { name: "Cancel batch", exact: true }).click();
  assert.equal(calls.filter((c) => c.method === "DELETE").length, 0);
  release();
  release = null;
  await page.waitForFunction(
    () =>
      !document
        .querySelector('[aria-label="Cross-group tests"]')
        ?.textContent.includes("Cancel batch"),
  );
  assert.equal(calls.filter((c) => c.method === "DELETE").length, 1);
  assert.equal(
    calls.filter((c) => c.method === "POST").length,
    3,
    "cancelled batch must not submit the next group",
  );
  await page.getByRole("button", { name: "中文", exact: true }).click();
  await page.getByRole("button", { name: "测试匹配的组", exact: true }).waitFor();
  assert.equal(errors.length, 0, errors.join("\n"));
  console.log(
    "actual GroupsView: matching complete groups, serial tasks, runtime preconditions, pending Cancel and localization passed",
  );
} finally {
  if (release) release();
  await browser?.close();
  await vite.close();
}
