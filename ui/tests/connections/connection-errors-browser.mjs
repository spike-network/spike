import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { createServer } from "vite";
import { connectionFailureReason } from "../../app/connection-presentation.ts";

assert.equal(connectionFailureReason(), "");
assert.equal(connectionFailureReason(" mock timeout\u0000 "), "mock timeout");
assert.equal(connectionFailureReason("x".repeat(5000)).length, 513);
const unsafe =
  "mock dial https://mock-user:mock-pass@example.test/path?token=mock-secret#mock-fragment failed password=mock-pass";
const safe = connectionFailureReason(unsafe);
assert.match(safe, /example\.test\/path/);
assert.doesNotMatch(safe, /mock-user|mock-pass|mock-secret|mock-fragment/);
assert.doesNotMatch(connectionFailureReason("Authorization: Bearer mock-secret"), /mock-secret/);
for (const link of [
  "vmess://bW9jay1zZWNyZXQ=",
  "vless://mock-secret@example.test:443?security=tls#mock-fragment",
  "hysteria2://mock-secret@example.test:443/?sni=example.test",
  "tuic://mock-user:mock-secret@example.test:443",
  "wss://mock-user:mock-secret@example.test/path?token=mock-secret",
  "trojan://mock-secret@example.test:443",
]) {
  const reason = connectionFailureReason(`mock dial ${link} failed`);
  assert.doesNotMatch(reason, /mock-secret|mock-user|bW9jay1zZWNyZXQ|mock-fragment/, link);
}
assert.match(
  connectionFailureReason("mock dial vless://mock-secret@example.test:443"),
  /vless:\/\/example\.test:443/,
);
assert.match(
  connectionFailureReason("mock dial vmess://bW9jay1zZWNyZXQ="),
  /vmess:\/\/\[redacted\]/,
);

const html = `<!doctype html><div id="root"></div><script type="module">
import React from 'react';
import { createRoot } from 'react-dom/client';
import { ConnectionTable } from '/app/connections/dashboard-connections.tsx';
const record = {id: 1, peer:'192.0.2.1:4000', host:'example.test', port:443, policy:'Mock', kind:'tcp', started_unix_ms:1, ok:false};
createRoot(document.getElementById('root')).render(React.createElement(ConnectionTable, {
 connections: [
  {...record, error: '<b>mock TLS handshake failed</b>'},
  {...record, id:2, ok:true, error:'mock completed stale error'},
  {...record, id:3, error:'mock live stale error'},
  {...record, id:4, error:${JSON.stringify(unsafe)}},
  {...record, id:5, error:'x'.repeat(5000)}
 ], liveIds: new Set([3])
}));
</script>`;
const vite = await createServer({
  root: fileURLToPath(new URL("../..", import.meta.url)),
  server: { host: "127.0.0.1", port: 0 },
  plugins: [
    {
      name: "mock-connection-errors",
      configureServer(server) {
        server.middlewares.use("/mock-connection-errors", async (_req, res) => {
          res.setHeader("Content-Type", "text/html");
          res.end(await server.transformIndexHtml("/mock-connection-errors", html));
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
  await page.goto(vite.resolvedUrls.local[0] + "mock-connection-errors");
  await page.getByText("<b>mock TLS handshake failed</b>", { exact: true }).waitFor();
  assert.equal(await page.locator("tbody b").count(), 0, "errors are text, never HTML");
  const content = await page.locator("tbody").innerText();
  assert.doesNotMatch(
    content,
    /mock completed stale error|mock live stale error|mock-pass|mock-secret|mock-user/,
  );
  assert.match(content, /example\.test\/path/);
  assert.ok(content.includes("x".repeat(512) + "…"));
  console.log(
    "Failed connections expose bounded plain-text reasons; success/live records and credentials stay excluded",
  );
} finally {
  await browser?.close();
  await vite.close();
}
