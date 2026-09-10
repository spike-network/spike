import assert from "node:assert/strict";
import { chromium } from "playwright";
import { createServer } from "vite";

const server = await createServer({ server: { host: "127.0.0.1", port: 0 } });
let browser;
try {
  await server.listen();
  browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({
    locale: "en-US",
    viewport: { width: 1440, height: 1100 },
  });
  const page = await context.newPage();
  await page.clock.install();
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  // Even a transport which delivers a response after cancellation must not
  // permit stale UI writes. Actual cancellation is separately unit-tested.
  await page.addInitScript(() => {
    const fetch = window.fetch.bind(window);
    window.fetch = (input, init) => fetch(input, { ...init, signal: undefined });
  });
  let profile = "A-original";
  let holdNextGroups = false;
  let heldGroups;
  let heldMutation;
  let eventsEnabled = false;
  let heldEvents;
  const payloads = (instance, path) => {
    switch (path) {
      case "/spike/status":
        return {
          profile: `/profiles/${instance === "a" ? profile : "B-current"}.conf`,
          revision: 1,
          loaded_at_unix: 1,
          groups: 0,
          leaves: 0,
          rules: 1,
          geoip_loaded: false,
          dns_servers: [],
        };
      case "/spike/groups":
        return { revision: 1, groups: [] };
      case "/spike/connections":
        return { sequence: 0, live: [], recent: [] };
      case "/spike/events":
        return eventsEnabled
          ? {
              sequence: 7,
              events: [
                {
                  sequence: 7,
                  occurred_at_unix_ms: 1,
                  kind: "fixture",
                  category: "runtime",
                  severity: "info",
                  summary: "A retained event",
                  data: {},
                },
              ],
            }
          : null;
      default:
        return null;
    }
  };
  const reply = (route, data, status = 200) =>
    route.fulfill({
      status,
      contentType: "application/json",
      headers: { "Access-Control-Allow-Origin": "*" },
      body: JSON.stringify(data),
    });
  await page.route("http://*.example.test/**", async (route) => {
    const url = new URL(route.request().url());
    const instance = url.hostname.startsWith("a.") ? "a" : "b";
    if (
      instance === "b" &&
      url.pathname === "/spike/events" &&
      url.searchParams.get("limit") === "500"
    ) {
      heldEvents = () => reply(route, { sequence: 0, events: [] });
      return;
    }
    if (url.pathname === "/spike/reload" && instance === "a") {
      heldMutation = () => reply(route, { error: "old instance failure" }, 500);
      return;
    }
    const payload = payloads(instance, url.pathname);
    if (instance === "a" && url.pathname === "/spike/groups" && holdNextGroups) {
      holdNextGroups = false;
      heldGroups = () => reply(route, payload);
      return;
    }
    await reply(route, payload ?? { error: "unsupported fixture endpoint" }, payload ? 200 : 404);
  });
  await page.goto(server.resolvedUrls.local[0]);
  await page.getByLabel("Control API base URL").fill("http://a.example.test");
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  await page.getByRole("heading", { name: "A-original.conf", exact: true }).waitFor();

  const until = async (predicate) => {
    const deadline = Date.now() + 5000;
    while (!predicate()) {
      assert.ok(Date.now() < deadline, "expected request was not received");
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
  };
  holdNextGroups = true;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await until(() => heldGroups);
  profile = "A-newer";
  await page.clock.fastForward(5001);
  await page.getByRole("heading", { name: "A-newer.conf", exact: true }).waitFor();
  await heldGroups();
  heldGroups = undefined;
  await page.waitForTimeout(50);
  assert.equal(await page.locator(".runtime-hero h2").textContent(), "A-newer.conf");

  eventsEnabled = true;
  await page.getByRole("button", { name: /Events$/ }).click();
  await page.getByText("A retained event", { exact: true }).waitFor();
  await page.getByRole("button", { name: /Overview$/ }).click();
  eventsEnabled = false;

  holdNextGroups = true;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await until(() => heldGroups);
  await page.getByRole("button", { name: "Reload profile", exact: true }).click();
  await until(() => heldMutation);
  await page.getByRole("button", { name: "Disconnect", exact: true }).click();
  await page.getByLabel("Control API base URL").fill("http://b.example.test");
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  // Connection initialization runs on a zero-delay task under the fake clock.
  await page.clock.runFor(1);
  await page.getByRole("heading", { name: "B-current.conf", exact: true }).waitFor();
  await heldGroups();
  await heldMutation();
  await page.waitForTimeout(50);
  assert.equal(await page.locator(".runtime-hero h2").textContent(), "B-current.conf");
  assert.equal(await page.getByText("old instance failure", { exact: true }).count(), 0);
  assert.equal(
    await page.getByRole("button", { name: "Reload profile", exact: true }).isEnabled(),
    true,
  );
  await page.getByRole("button", { name: /Events$/ }).click();
  await until(() => heldEvents);
  assert.equal(await page.getByText("A retained event", { exact: true }).count(), 0);
  await heldEvents();
  assert.deepEqual(errors, []);
  console.log("Dashboard delayed response, instance switch, and mutation isolation passed");
} finally {
  await browser?.close();
  await server.close();
}
