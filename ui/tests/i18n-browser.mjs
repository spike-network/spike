import assert from "node:assert/strict";
import { chromium } from "playwright";
import { createServer } from "vite";

const server = await createServer({ server: { host: "127.0.0.1", port: 0 } });
let browser;
try {
  await server.listen();
  const base = server.resolvedUrls.local[0];
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({ locale: "zh-CN" });
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  let authorized = false;
  const member = "mock-long-member-name-for-narrow-layouts.example.test";
  const responses = {
    status: {
      revision: 5,
      profile: "mock.conf",
      loaded_at_unix: 1,
      groups: 1,
      leaves: 1,
      rules: 0,
      dns_servers: [],
      provider_refresh: {
        enabled: true,
        policy_providers: 1,
        ruleset_providers: 0,
        last_result: "error",
      },
    },
    ready: {
      schema_version: 1,
      ok: true,
      status: "degraded",
      revision: 5,
      checks: [{ name: "providers", status: "degraded", reason: "provider_resources_missing" }],
    },
    profiles: { profiles: ["mock"] },
    "profiles/current": {
      profile: "#!MANAGED-CONFIG https://example.test/mock.conf interval=3600 strict=true",
    },
    groups: {
      revision: 5,
      groups: [{ name: "mock-group", kind: "select", members: [member], selected: member }],
    },
    connections: { sequence: 1, live: [], recent: [] },
    providers: {
      providers: [
        {
          id: "mock-id",
          type: "policy-group",
          group: "Direct",
          source: "https://example.test/mock",
          source_kind: "remote",
          availability: "available",
          freshness: "stale",
          update_interval_seconds: 3600,
        },
      ],
    },
    modules: { modules: [{ name: "Refresh", enabled: true, source: "installed" }] },
    scripts: {
      scripts: [
        { name: "Direct", type: "cron" },
        { name: "constructor", type: "cron" },
      ],
    },
  };
  await page.route("**/*", (route) => {
    const url = new URL(route.request().url());
    if (url.href.startsWith(base)) return route.continue();
    if (url.host !== "mock.example.test") return route.abort();
    const response = responses[url.pathname.slice("/spike/".length)];
    return route.fulfill({
      status: !authorized ? 401 : response ? 200 : 404,
      headers: { "Access-Control-Allow-Origin": "*" },
      json: response ?? { error: "mock-unavailable" },
    });
  });
  await page.goto(base);
  await page.locator("#base-url").fill("http://mock.example.test");
  await page.locator(".login-submit").click();
  await page.getByText("连接密钥无效（HTTP 401）").waitFor();
  const language = (name) => page.getByRole("button", { name, exact: true }).click();
  await language("EN");
  await page.getByText("spike rejected the connection secret (HTTP 401)").waitFor();
  await language("中文");
  authorized = true;
  await page.locator(".login-submit").click();
  await page.getByText("缺少外部资源", { exact: true }).waitFor();
  await page.getByText("托管 · 3600s · 严格", { exact: true }).waitFor();
  await page.getByText("上次刷新失败").waitFor();
  await page.getByRole("button", { name: "外部资源", exact: true }).click();
  const badge = page.locator(".provider-status");
  assert.equal(await badge.innerText(), "已过期");
  assert.match(await badge.getAttribute("data-tooltip"), /策略组：Direct/);
  await page.keyboard.press("Escape");
  await page.locator(".nav-item").nth(3).click();
  const names = page.locator("tbody tr td:first-child");
  for (const locale of ["中文", "EN", "中文"]) {
    await language(locale);
    await names.nth(2).waitFor();
    await page.getByText(locale === "中文" ? "已安装" : "installed", { exact: true }).waitFor();
    assert.deepEqual(await names.allInnerTexts(), ["Refresh", "Direct", "constructor"]);
  }
  await page.setViewportSize({ width: 320, height: 844 });
  for (const locale of ["EN", "中文"]) {
    await language(locale);
    for (const [tab, target] of [
      [0, ".readiness-panel table"],
      [1, ".member-name strong"],
      [2, ".connection-filters input"],
    ]) {
      await page.locator(".nav-item").nth(tab).click();
      await page.locator(target).first().waitFor();
      assert.ok(
        await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
        `${locale} ${target} must keep wide content inside its own scroll area`,
      );
    }
    await page.locator(".nav-item").nth(1).click();
    const card = page.locator(".group-card");
    assert.equal(await card.locator(".member-name strong").getAttribute("title"), member);
    assert.ok(await card.evaluate((node) => node.scrollWidth <= node.clientWidth));
  }
  assert.deepEqual(errors, []);
  console.log(
    "Language switching preserves module and script names and localizes connection errors, readiness and resources",
  );
} finally {
  await browser?.close();
  await server.close();
}
