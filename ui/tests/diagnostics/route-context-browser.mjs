import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { createServer } from "vite";
import { mockDiagnostics } from "./fixtures.mjs";
const html = `<!doctype html><div id="root"></div><script type="module">
import React from 'react';import {createRoot} from 'react-dom/client';
import {DiagnosticsView} from '/app/diagnostics/dashboard-diagnostics.tsx';
import {routeExplainRequest} from '/lib/spike-api.ts';
window.mockInvalidPorts=[0,65536,1.5,'mock-secret'].map(value=>{try{routeExplainRequest({host:'example.test',port:443,protocol:'TCP',source_port:value});return false;}catch{return true;}});
createRoot(document.getElementById('root')).render(React.createElement(DiagnosticsView,{connection:{baseUrl:'https://example.test',secret:'mock-secret'},policies:null,onRuntimeChanged:async()=>{}}));
</script>`;
const vite = await createServer({
  root: fileURLToPath(new URL("../..", import.meta.url)),
  server: { host: "127.0.0.1", port: 0 },
  plugins: [
    {
      name: "mock-route-context",
      configureServer(server) {
        server.middlewares.use("/mock-route-context", async (_req, res) => {
          res.setHeader("Content-Type", "text/html");
          res.end(await server.transformIndexHtml("/mock-route-context", html));
        });
      },
    },
  ],
});
const requests = [];
let browser;
try {
  await vite.listen();
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  page.setDefaultTimeout(8000);
  await mockDiagnostics(page, async (route, pathname) => {
    assert.equal(pathname, "/spike/rules/explain");
    assert.equal(route.request().method(), "POST");
    const context = route.request().postDataJSON();
    requests.push(context);
    await route.fulfill({
      json: {
        schema_version: 1,
        ok: true,
        revision: 1,
        context,
        matched_rule: { id: "mock-rule", kind: "FINAL" },
        rule_policy: "DIRECT",
        resolution: {
          policy_chain: ["DIRECT"],
          groups: [],
          underlying_chain: [],
          builtin_action: "direct",
        },
      },
    });
  });
  await page.goto(vite.resolvedUrls.local[0] + "mock-route-context");
  assert.deepEqual(await page.evaluate(() => window.mockInvalidPorts), [true, true, true, true]);
  await page.getByLabel("Host", { exact: true }).fill("example.test");
  await page.getByText("Request context", { exact: true }).click();
  const fields = {
    "Source / client IP": "192.0.2.1",
    "Source port": "5300",
    "Inbound port": "19001",
    "Destination IP": "2001:db8::2",
    "User agent": "mock-agent",
    URL: "https://example.test/mock",
    "Process name": "mock-service",
    "Process path": "/mock-bin/mock-service",
    "Process cgroup": "/mock-group",
  };
  for (const [label, value] of Object.entries(fields))
    await page.getByLabel(label, { exact: true }).fill(value);
  const submit = async () => {
    const reply = page.waitForResponse("https://example.test/spike/rules/explain");
    await page.getByRole("button", { name: "Explain route", exact: true }).click();
    await reply;
    await page.waitForFunction(() => !document.querySelector(".diagnostic-submit").disabled);
  };
  await submit();
  assert.deepEqual(requests[0], {
    host: "example.test",
    port: 443,
    protocol: "TCP",
    source_ip: "192.0.2.1",
    source_port: 5300,
    in_port: 19001,
    destination_ip: "2001:db8::2",
    user_agent: "mock-agent",
    url: "https://example.test/mock",
    process_name: "mock-service",
    process_path: "/mock-bin/mock-service",
    process_cgroup: "/mock-group",
  });
  for (const label of Object.keys(fields)) await page.getByLabel(label, { exact: true }).fill("");
  await submit();
  assert.deepEqual(requests[1], { host: "example.test", port: 443, protocol: "TCP" });
  await page.getByLabel("Source / client IP", { exact: true }).fill("mock-secret");
  await page.getByRole("button", { name: "Explain route", exact: true }).click();
  await page.getByRole("alert").waitFor();
  assert.equal(requests.length, 2);
  assert.doesNotMatch(await page.getByRole("alert").innerText(), /mock-secret/);
  console.log(
    "Actual diagnostic form sends every typed route field, omits blank context and rejects invalid input locally",
  );
} finally {
  await browser?.close();
  await vite.close();
}
