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
  page.setDefaultTimeout(10000);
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
  let taskId = 0;
  let providerTaskNamespace = "provider-process-1";
  let taskRunning = false;
  let taskReads = 0;
  let taskResponses = [];
  let bootNamespace;
  let operationalEvents = [];
  let fixtureGroups = [];
  let groupReads = 0;
  let logSequence = 100000;
  let logMessage = "old-process-log";
  let silentLogStream = false;
  const streamRequests = [];
  const logEntry = () => ({
    event_namespace: bootNamespace,
    sequence: logSequence,
    occurred_at_unix_ms: 1,
    level: "info",
    target: "fixture",
    message: logMessage,
    fields: {},
  });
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
          provider_refresh: {
            enabled: true,
            policy_providers: 1,
            ruleset_providers: 0,
            refreshing: taskRunning,
            attempts_total: 0,
            successes_total: 0,
            failures_total: 0,
            consecutive_failures: 0,
          },
        };
      case "/spike/groups":
        return { revision: 1, groups: fixtureGroups };
      case "/spike/connections":
        return { sequence: 0, live: [], recent: [] };
      case "/spike/events":
        if (bootNamespace)
          return {
            event_namespace: bootNamespace,
            sequence: logSequence,
            events: operationalEvents,
          };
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
      case "/spike/logs":
        return bootNamespace
          ? { event_namespace: bootNamespace, sequence: logSequence, entries: [logEntry()] }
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
    if (url.pathname === "/spike/groups") groupReads += 1;
    if (bootNamespace && url.pathname.endsWith("/stream")) {
      streamRequests.push(url);
      const after = Number(url.searchParams.get("after"));
      const namespace = url.searchParams.get("namespace");
      const reset = (namespace && namespace !== bootNamespace) || after > logSequence;
      let body = `event: stream\ndata: ${JSON.stringify({ event_namespace: bootNamespace, reset, resume_after: reset ? 0 : after })}\n\n`;
      if (
        !silentLogStream &&
        url.pathname === "/spike/logs/stream" &&
        (reset || logSequence > after)
      ) {
        body += `event: log\nid: ${logSequence}\ndata: ${JSON.stringify(logEntry())}\n\n`;
      }
      await route.fulfill({
        contentType: "text/event-stream",
        headers: { "Access-Control-Allow-Origin": "*" },
        body,
      });
      return;
    }
    if (url.pathname === "/spike/providers") {
      await reply(route, {
        refreshing: taskRunning,
        providers: [
          {
            id: "mock-provider",
            type: "policy-group",
            source: "https://provider.example.test/list",
            source_kind: "remote",
            status: taskRunning ? "refreshing" : "ready",
            last_updated_unix: 1,
          },
          {
            id: "slow-provider",
            type: "ruleset",
            source: "https://provider.example.test/slow.list",
            source_kind: "remote",
            status: taskRunning ? "refreshing" : "ready",
            last_updated_unix: 1,
          },
        ],
      });
      return;
    }
    if (url.pathname === "/spike/provider-refreshes") {
      taskId += 1;
      taskRunning = true;
      await reply(route, {
        schema_version: 3,
        id: taskId,
        task_namespace: providerTaskNamespace,
        status: "running",
        started_at_unix_ms: 1,
        provider_results: ["mock-provider", "slow-provider"].map((provider_id) => ({
          provider_id,
          status: "pending",
        })),
      });
      return;
    }
    if (url.pathname.startsWith("/spike/provider-refreshes/")) {
      taskReads += 1;
      const result = taskResponses.shift() ?? "succeeded";
      if (result === "network") await route.abort("connectionreset");
      else if (typeof result === "number")
        await reply(route, { error: "fixture query failure" }, result);
      else {
        const status = typeof result === "object" ? result.status : result;
        const namespace =
          typeof result === "object"
            ? (result.task_namespace ?? providerTaskNamespace)
            : providerTaskNamespace;
        const details = typeof result === "object" ? result : {};
        taskRunning = status === "running";
        await reply(route, {
          schema_version: 3,
          id: taskId,
          status,
          started_at_unix_ms: 1,
          ...details,
          task_namespace: namespace,
        });
      }
      return;
    }
    if (
      instance === "b" &&
      !bootNamespace &&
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
  const pendingGroupReads = groupReads;
  await page.clock.fastForward(5001);
  await page.waitForTimeout(50);
  assert.equal(
    groupReads,
    pendingGroupReads,
    "same-instance refreshes must wait for the pending read",
  );
  await heldGroups();
  heldGroups = undefined;
  await page.getByRole("heading", { name: "A-newer.conf", exact: true }).waitFor();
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
  await page.getByRole("button", { name: /Overview$/ }).click();
  await page.getByRole("button", { name: "External resources", exact: true }).click();
  let dialog = page.getByRole("dialog", { name: "External resources" });
  taskResponses = ["running", 503, "succeeded"];
  await dialog.getByRole("button", { name: "Update all", exact: true }).click();
  await until(() => taskReads === 1);
  await page.clock.fastForward(801);
  await dialog
    .getByText("Unable to query refresh task. Retrying; the task may still be running.", {
      exact: true,
    })
    .waitFor();
  const storedTask = () =>
    page.evaluate(() =>
      localStorage.getItem("spike.eui.provider-refresh-task:http://b.example.test"),
    );
  assert.deepEqual(JSON.parse(await storedTask()), {
    id: 1,
    task_namespace: providerTaskNamespace,
  });
  assert.equal(
    await dialog.getByRole("button", { name: "Updating…", exact: true }).isEnabled(),
    false,
  );
  await dialog.getByRole("button", { name: "Done", exact: true }).click();
  await page.getByRole("button", { name: "External resources", exact: true }).click();
  dialog = page.getByRole("dialog", { name: "External resources" });
  await dialog.getByRole("button", { name: "Update all", exact: true }).waitFor();
  assert.equal(await storedTask(), null);

  const providerErrors = {
    "mock-provider": "source: HTTP 500 Internal Server Error",
    "slow-provider": "source: policy-path download timed out after 30s: deadline has elapsed",
  };
  const results = (slowStatus) => [
    {
      provider_id: "mock-provider",
      status: "failed",
      error: providerErrors["mock-provider"],
    },
    {
      provider_id: "slow-provider",
      status: slowStatus,
      ...(slowStatus === "failed" ? { error: providerErrors["slow-provider"] } : {}),
    },
  ];
  const readsBeforeIncremental = taskReads;
  taskResponses = [
    { status: "running", provider_results: results("pending") },
    { status: "running", provider_results: results("failed") },
    {
      status: "failed",
      error: "provider loading failed with 2 errors: full aggregate detail",
      provider_results: results("failed"),
    },
  ];
  await dialog.getByRole("button", { name: "Update all", exact: true }).click();
  await until(() => taskReads === readsBeforeIncremental + 1);
  const fastProvider = dialog.locator('tr[data-provider-id="mock-provider"]');
  const slowProvider = dialog.locator('tr[data-provider-id="slow-provider"]');
  await fastProvider.getByText("Update failed", { exact: true }).waitFor();
  assert.equal(await slowProvider.getByText("Updating", { exact: true }).count(), 1);
  assert.equal(await dialog.getByText("Updating resources: 1/2", { exact: true }).count(), 1);
  await page.clock.fastForward(801);
  await slowProvider.getByText("Update failed", { exact: true }).waitFor();
  assert.equal(
    await slowProvider.getByText("Download timed out (30s)", { exact: true }).count(),
    1,
  );
  await page.clock.fastForward(801);
  await dialog
    .getByText("2 resources failed; active configuration unchanged.", { exact: true })
    .waitFor();
  assert.equal(await dialog.locator(".provider-error-line").count(), 2);
  assert.equal(
    await dialog.getByText("provider loading failed with 2 errors: full aggregate detail").count(),
    0,
  );

  taskReads = 0;
  taskResponses = ["network", 503, 503, "succeeded"];
  await dialog.getByRole("button", { name: "Update all", exact: true }).click();
  await until(() => taskReads === 1);
  for (const [expectedReads, delay] of [
    [2, 1601],
    [3, 3201],
    [4, 6401],
  ]) {
    await dialog.getByRole("button", { name: "Check status", exact: true }).waitFor();
    assert.deepEqual(JSON.parse(await storedTask()), {
      id: 3,
      task_namespace: providerTaskNamespace,
    });
    await page.waitForTimeout(30);
    await page.clock.fastForward(delay);
    await until(() => taskReads === expectedReads);
  }
  await dialog.getByRole("button", { name: "Update all", exact: true }).waitFor();
  assert.equal(await storedTask(), null);

  taskResponses = [404];
  await dialog.getByRole("button", { name: "Update all", exact: true }).click();
  await dialog
    .getByText("Refresh task is no longer available. Check provider status.", { exact: true })
    .waitFor();
  assert.equal(await storedTask(), null);
  // A missing task can coexist with other provider work: watchdog state must
  // converge when that work finishes, without retaining the old running task.
  taskRunning = false;
  await page.clock.fastForward(1501);
  await dialog.getByRole("button", { name: "Update all", exact: true }).waitFor();
  assert.equal(
    await dialog.getByRole("button", { name: "Update all", exact: true }).isEnabled(),
    true,
  );
  await dialog.getByRole("button", { name: "Check status", exact: true }).click();
  taskResponses = ["failed"];
  await dialog.getByRole("button", { name: "Update all", exact: true }).click();
  await dialog
    .getByText("Provider refresh failed; active configuration unchanged.", { exact: true })
    .waitFor();
  assert.equal(await storedTask(), null);

  taskResponses = [{ status: "running", task_namespace: "provider-process-2" }];
  await dialog.getByRole("button", { name: "Update all", exact: true }).click();
  await dialog
    .getByText("Core restarted before the refresh outcome was known. Check provider status.", {
      exact: true,
    })
    .waitFor();
  assert.equal(await storedTask(), null);
  taskRunning = false;
  await page.clock.fastForward(1501);
  await dialog.getByRole("button", { name: "Update all", exact: true }).waitFor();
  assert.equal(
    await dialog.getByRole("button", { name: "Update all", exact: true }).isEnabled(),
    true,
  );
  await dialog.getByRole("button", { name: "Done", exact: true }).click();
  bootNamespace = "boot-a";
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await page.getByRole("button", { name: /Runtime logs$/ }).click();
  await page.getByText("old-process-log", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Clear view", exact: true }).click();
  for (const [namespace, sequence, message] of [
    ["boot-b", 1, "new-process-log"],
    ["boot-c", 200000, "newer-high-sequence-log"],
    ["boot-d", 200000, "same-sequence-new-process-log"],
  ]) {
    bootNamespace = namespace;
    logSequence = sequence;
    logMessage = message;
    await page.clock.fastForward(1601);
    await page.getByText(message, { exact: true }).waitFor();
    assert.equal(await page.locator(".log-line").count(), 1);
  }
  assert.ok(streamRequests.some((url) => url.searchParams.get("namespace") === "boot-a"));
  silentLogStream = true;
  logSequence += 1;
  logMessage = "log-without-stream-delivery";
  await page.clock.fastForward(3100);
  await page.getByText(logMessage, { exact: true }).waitFor();
  await page.getByRole("button", { name: "Clear view", exact: true }).click();
  await page.clock.fastForward(3100);
  assert.equal(await page.locator(".log-line").count(), 0);
  silentLogStream = false;
  const destinations = [
    ["config", "Profile and modules"],
    ["connections", "Connections"],
    ["diagnostics", "Diagnostics"],
    ["groups", "Policy groups"],
    ["logs", "Runtime logs"],
    ["overview", "Overview"],
    ["providers", "Overview"],
  ];
  operationalEvents = [...destinations.map(([target]) => target), "unknown"].map(
    (target, index) => ({
      event_namespace: bootNamespace,
      sequence: logSequence + index + 1,
      occurred_at_unix_ms: 1,
      kind: "fixture.action",
      category: "runtime",
      severity: "info",
      summary: `Navigate to ${target}`,
      action: { target, label: `Open ${target}` },
      data: {},
    }),
  );
  logSequence += operationalEvents.length;
  for (const [target, heading] of destinations) {
    await page.getByRole("button", { name: /Events$/ }).click();
    await page.getByRole("button", { name: `Open ${target}`, exact: true }).click();
    assert.equal(await page.locator(".topbar h1").textContent(), heading);
    if (target === "providers") {
      dialog = page.getByRole("dialog", { name: "External resources" });
      await dialog.getByText("https://provider.example.test/list", { exact: true }).waitFor();
      await dialog.getByRole("button", { name: "Done", exact: true }).click();
      await page.getByRole("button", { name: "Refresh", exact: true }).click();
      assert.equal(await page.getByRole("dialog").count(), 0);
    }
  }
  await page.getByRole("button", { name: /Events$/ }).click();
  const unknownAction = page.getByRole("button", { name: "Open unknown", exact: true });
  assert.equal(await unknownAction.isDisabled(), true);
  assert.equal(
    await unknownAction.getAttribute("title"),
    "This action is not supported by this UI.",
  );
  assert.equal(await page.locator(".topbar h1").textContent(), "Operational events");
  fixtureGroups = Array.from({ length: 12 }, (_, index) => ({
    name: `Group ${String(index + 1).padStart(2, "0")}`,
    kind: "select",
    selected: "Member 1",
    members: Array.from({ length: 12 }, (_, member) => `Member ${member + 1}`),
    member_info: [],
  }));
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await page.getByRole("button", { name: /Policy groups$/ }).click();
  const group = page
    .locator(".group-card")
    .filter({ has: page.getByRole("heading", { name: "Group 12", exact: true }) });
  const summary = group.locator(".group-summary");
  const expandSelect = page.locator(".group-toolbar-controls select").nth(1);
  const jump = page
    .getByRole("navigation", { name: "Jump to policy group" })
    .getByRole("button", { name: "Group 12 Member 1", exact: true });
  await summary.waitFor();
  assert.deepEqual(
    await page.locator(".group-card h2").allTextContents(),
    fixtureGroups.map((group) => group.name),
    "group order must remain the Core order",
  );
  await page.evaluate(() => {
    window.fixtureScrolls = 0;
    const scroll = window.scrollTo.bind(window);
    window.scrollTo = (options, y) => {
      window.fixtureScrolls += 1;
      if (typeof options === "object") scroll({ ...options, behavior: "instant" });
      else scroll(options, y);
    };
  });
  for (const mode of ["smart", "collapse-all", "expand-all", "remember"]) {
    await expandSelect.selectOption(mode);
    await jump.click();
    await page.clock.runFor(200);
    assert.equal(await summary.getAttribute("aria-expanded"), "true", mode);
    assert.equal(await expandSelect.inputValue(), "remember");
    assert.equal(await group.locator(".group-body").isVisible(), true);
    const top = (await group.boundingBox()).y;
    const toolbar = await page.locator(".group-toolbar").boundingBox();
    assert.ok(top >= toolbar.y + toolbar.height - 2, `jump target hidden by toolbar: ${mode}`);
    assert.ok(top < 1100, `jump target not in viewport: ${mode}`);
    await summary.click();
    assert.equal(await summary.getAttribute("aria-expanded"), "false");
    const reads = groupReads;
    const scrolls = await page.evaluate(() => window.fixtureScrolls);
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await until(() => groupReads > reads);
    await page.clock.runFor(200);
    assert.equal(await summary.getAttribute("aria-expanded"), "false");
    assert.equal(
      await page.evaluate(() => window.fixtureScrolls),
      scrolls,
      "snapshot refresh must not repeat navigation",
    );
    await jump.click();
    await page.clock.runFor(200);
    assert.equal(await summary.getAttribute("aria-expanded"), "true");
    await expandSelect.selectOption("collapse-all");
    assert.equal(
      await summary.getAttribute("aria-expanded"),
      "false",
      "explicit collapse-all wins after navigation",
    );
  }
  assert.deepEqual(errors, []);
  console.log(
    "Dashboard request isolation, provider recovery, process-scoped log cursors, event navigation, and group navigation passed",
  );
} finally {
  await browser?.close();
  await server.close();
}
