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
  let heldExplain;
  let taskId = 0;
  let providerTaskNamespace = "provider-process-1";
  let providerHold = true;
  let manualProviderRows = false;
  let providerReads = 0;
  const providerFetches = {};
  const providerStarts = [];
  const taskScopes = new Map();
  const providerRows = [
    ["mock-provider", "policy-group", "https://provider.example.test/list"],
    ["slow-provider", "ruleset", "https://provider.example.test/slow.list"],
    ["third-provider", "include", "https://provider.example.test/mock-third.conf"],
  ].map(([id, type, source]) => ({
    id,
    type,
    source,
    source_kind: "remote",
    refresh_state: "idle",
    last_updated_unix: 1,
    last_successful_activation_unix_ms: 1,
    availability: "available",
    freshness: "fresh",
    update_interval_seconds: 3600,
  }));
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
            refreshing: providerRows.some((row) => row.refresh_state !== "idle"),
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
      headers: {
        "Access-Control-Allow-Origin": "*",
        "spike-control-runtime-namespace": providerTaskNamespace,
        "Access-Control-Expose-Headers": "spike-control-runtime-namespace",
      },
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
      providerReads += 1;
      await reply(route, {
        refreshing: providerRows.some((row) => row.refresh_state !== "idle"),
        providers: providerRows.map((row) => ({
          ...row,
          refreshing: row.refresh_state !== "idle",
          status: row.refresh_state === "idle" ? "ready" : "refreshing",
        })),
      });
      return;
    }
    if (url.pathname === "/spike/provider-refreshes") {
      taskId += 1;
      const body = route.request().postDataJSON() ?? {};
      const ids = body.id ? [body.id] : (body.ids ?? providerRows.map((row) => row.id));
      const results = ids.map((provider_id) => {
        const row = providerRows.find((row) => row.id === provider_id);
        const joined = row.refresh_state !== "idle";
        if (!joined) {
          providerFetches[provider_id] = (providerFetches[provider_id] ?? 0) + 1;
          row.refresh_state = "downloading";
        }
        return { provider_id, status: joined ? "running" : "pending", joined };
      });
      providerStarts.push(body);
      taskScopes.set(taskId, ids);
      await reply(route, {
        schema_version: 3,
        id: taskId,
        task_namespace: providerTaskNamespace,
        status: "running",
        started_at_unix_ms: 1,
        provider_results: results,
      });
      return;
    }
    if (url.pathname.startsWith("/spike/provider-refreshes/")) {
      taskReads += 1;
      const id = Number(url.pathname.split("/").at(-1));
      const result = taskResponses.shift() ?? (providerHold ? "running" : "succeeded");
      if (result === "network") await route.abort("connectionreset");
      else if (typeof result === "number")
        await reply(route, { error: "fixture query failure" }, result);
      else {
        const status = typeof result === "object" ? result.status : result;
        const details = typeof result === "object" ? result : {};
        if (status === "succeeded" && !manualProviderRows) {
          for (const row of providerRows.filter((row) => taskScopes.get(id)?.includes(row.id))) {
            if (row.refresh_state !== "idle") {
              row.refresh_state = "idle";
              row.last_successful_activation_unix_ms += 1;
              row.last_updated_unix += 1;
              delete row.last_refresh_error;
            }
          }
        }
        await reply(route, {
          schema_version: 3,
          id,
          status,
          started_at_unix_ms: 1,
          ...details,
          task_namespace: details.task_namespace ?? providerTaskNamespace,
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
    if (url.pathname === "/spike/rules/explain") {
      const context = route.request().postDataJSON();
      heldExplain = () =>
        reply(route, {
          schema_version: 1,
          ok: true,
          revision: 1,
          context,
          matched_rule: { id: "stale-runtime-rule", kind: "FINAL" },
          rule_policy: "DIRECT",
          resolution: {
            policy_chain: ["DIRECT"],
            groups: [],
            underlying_chain: [],
            builtin_action: "direct",
          },
        });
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
  const providerRow = (id) => dialog.locator(`tr[data-provider-id="${id}"]`);
  const sourceRow = (id) => providerRows.find((row) => row.id === id);
  const storedTask = () =>
    page.evaluate(() =>
      localStorage.getItem("spike.eui.provider-refresh-task:http://b.example.test"),
    );
  const startCount = providerStarts.length;
  await providerRow("mock-provider").getByRole("button", { name: "Update", exact: true }).click();
  await until(() => taskReads >= 1);
  assert.equal(
    await providerRow("mock-provider")
      .getByRole("button", { name: "Update", exact: true })
      .isEnabled(),
    false,
  );
  assert.equal(
    await providerRow("slow-provider")
      .getByRole("button", { name: "Update", exact: true })
      .isEnabled(),
    true,
  );
  assert.equal(
    await dialog.getByRole("button", { name: "Update All", exact: true }).isEnabled(),
    true,
  );
  await providerRow("slow-provider").getByRole("button", { name: "Update", exact: true }).click();
  await dialog.getByRole("button", { name: "Update All", exact: true }).click();
  await until(() => providerStarts.length === startCount + 3);
  assert.deepEqual(providerFetches, {
    "mock-provider": 1,
    "slow-provider": 1,
    "third-provider": 1,
  });
  await until(async () => JSON.parse(await storedTask())?.length === 3);
  manualProviderRows = true;
  providerHold = false;
  await page.clock.fastForward(400);
  await until(async () => (await storedTask()) === null);
  assert.equal(
    await providerRow("mock-provider").getByText("Updating…", { exact: true }).count(),
    1,
    "terminal task data cannot override inventory",
  );
  await dialog.getByRole("button", { name: "Done", exact: true }).click();
  await page.getByRole("button", { name: "External resources", exact: true }).click();
  dialog = page.getByRole("dialog", { name: "External resources" });
  await providerRow("mock-provider").getByText("Updating…", { exact: true }).waitFor();
  for (const row of providerRows) {
    row.refresh_state = "idle";
    row.last_successful_activation_unix_ms = 20;
    row.last_updated_unix = 2;
  }
  await page.clock.fastForward(400);
  await providerRow("mock-provider").getByText("Updated", { exact: true }).waitFor();
  assert.equal(
    await dialog.getByRole("button", { name: "Update All", exact: true }).isEnabled(),
    true,
  );
  await page.clock.fastForward(3001);
  await providerRow("mock-provider").getByText("Ready", { exact: true }).waitFor();
  const idleReads = providerReads;
  await page.clock.fastForward(1000);
  assert.equal(providerReads, idleReads, "inventory polling stops at idle; flash expiry is local");

  providerHold = true;
  manualProviderRows = false;
  await dialog.getByRole("button", { name: "Update All", exact: true }).click();
  await until(() => providerStarts.length === startCount + 4);
  sourceRow("mock-provider").refresh_state = "idle";
  sourceRow("mock-provider").last_refresh_error = "source: HTTP 500 Internal Server Error";
  sourceRow("slow-provider").refresh_state = "queued";
  sourceRow("third-provider").refresh_state = "idle";
  sourceRow("third-provider").last_successful_activation_unix_ms = 30;
  await page.clock.fastForward(400);
  await providerRow("mock-provider").getByText("Failed", { exact: true }).waitFor();
  await providerRow("slow-provider").getByText("Waiting…", { exact: true }).waitFor();
  assert.equal(
    await providerRow("mock-provider")
      .getByRole("button", { name: "Update", exact: true })
      .isEnabled(),
    true,
  );
  assert.equal(
    await dialog.getByRole("button", { name: "Update All", exact: true }).isEnabled(),
    true,
  );
  assert.equal(
    await providerRow("mock-provider")
      .getByText("HTTP 500 Internal Server Error", { exact: true })
      .count(),
    1,
  );
  await providerRow("mock-provider").getByRole("button", { name: "Update", exact: true }).click();
  sourceRow("mock-provider").refresh_state = "idle";
  delete sourceRow("mock-provider").last_refresh_error;
  sourceRow("mock-provider").last_successful_activation_unix_ms = 40;
  sourceRow("slow-provider").refresh_state = "idle";
  sourceRow("slow-provider").last_refresh_error =
    "source: policy-path download timed out after 30s: deadline has elapsed";
  manualProviderRows = true;
  providerHold = false;
  await page.clock.fastForward(400);
  await providerRow("mock-provider").getByText("Updated", { exact: true }).waitFor();
  await providerRow("slow-provider").getByText("Failed", { exact: true }).waitFor();
  assert.equal(
    await providerRow("slow-provider")
      .getByText("Download timed out (30s)", { exact: true })
      .count(),
    1,
  );
  await until(async () => (await storedTask()) === null);
  await page.clock.fastForward(3500);
  assert.equal(
    await providerRow("slow-provider").getByText("Failed", { exact: true }).count(),
    1,
    "resource error persists after task history disappears",
  );

  providerHold = true;
  manualProviderRows = false;
  const readsBeforeFailure = taskReads;
  taskResponses = ["network", 503, 503];
  await providerRow("mock-provider").getByRole("button", { name: "Update", exact: true }).click();
  await until(() => taskReads === readsBeforeFailure + 1);
  await page.clock.fastForward(400);
  await until(() => taskReads === readsBeforeFailure + 2);
  await page.clock.fastForward(400);
  await until(() => taskReads === readsBeforeFailure + 3);
  await dialog
    .getByText("Unable to query refresh task. Check status; the task may still be running.", {
      exact: true,
    })
    .waitFor();
  const paused = JSON.parse(await storedTask());
  assert.equal(paused[0].paused, true);
  await page.clock.fastForward(1200);
  assert.equal(taskReads, readsBeforeFailure + 3);
  await dialog.getByRole("button", { name: "Done", exact: true }).click();
  await page.getByRole("button", { name: "External resources", exact: true }).click();
  dialog = page.getByRole("dialog", { name: "External resources" });
  await dialog.getByRole("button", { name: "Check status", exact: true }).waitFor();
  providerHold = false;
  await dialog.getByRole("button", { name: "Check status", exact: true }).click();
  await until(async () => (await storedTask()) === null);
  await providerRow("mock-provider").getByText("Updated", { exact: true }).waitFor();

  providerHold = true;
  taskResponses = [404];
  await providerRow("mock-provider").getByRole("button", { name: "Update", exact: true }).click();
  await dialog
    .getByText("Refresh task is no longer available. Check provider status.", { exact: true })
    .waitFor();
  assert.equal(await storedTask(), null);
  await providerRow("mock-provider").getByText("Updating…", { exact: true }).waitFor();
  sourceRow("mock-provider").refresh_state = "idle";
  sourceRow("mock-provider").last_successful_activation_unix_ms = 60;
  await page.clock.fastForward(400);
  await providerRow("mock-provider").getByText("Updated", { exact: true }).waitFor();
  assert.equal(
    await providerRow("mock-provider")
      .getByRole("button", { name: "Update", exact: true })
      .isEnabled(),
    true,
  );
  await dialog.getByRole("button", { name: "Check status", exact: true }).click();

  const beforeRestart = taskReads;
  await providerRow("mock-provider").getByRole("button", { name: "Update", exact: true }).click();
  await until(() => taskReads > beforeRestart);
  providerTaskNamespace = "provider-process-2";
  for (const row of providerRows) {
    row.refresh_state = "idle";
    row.last_successful_activation_unix_ms = 100;
    delete row.last_refresh_error;
  }
  await page.clock.fastForward(400);
  await dialog
    .getByText("Core restarted before the refresh outcome was known. Check provider status.", {
      exact: true,
    })
    .waitFor();
  assert.equal(await storedTask(), null);
  assert.equal(
    await providerRow("mock-provider").getByText("Updated", { exact: true }).count(),
    0,
    "a restarted Core cannot flash an old operation as successful",
  );
  assert.equal(
    await dialog.getByRole("button", { name: "Update All", exact: true }).isEnabled(),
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
  await page.getByRole("button", { name: /Diagnostics$/ }).click();
  const host = page.getByLabel("Host", { exact: true });
  await host.fill("example.test");
  await page.getByRole("button", { name: "Explain route", exact: true }).click();
  await until(() => heldExplain);
  bootNamespace = "boot-e";
  const remountDeadline = Date.now() + 5000;
  while ((await host.inputValue()) !== "") {
    assert.ok(Date.now() < remountDeadline, "a runtime change starts a fresh diagnostics view");
    await page.clock.runFor(500);
  }
  await heldExplain();
  await page.clock.runFor(200);
  assert.equal(
    await page.getByText("stale-runtime-rule", { exact: true }).count(),
    0,
    "a route explanation from the previous runtime is dropped",
  );
  assert.deepEqual(errors, []);
  console.log(
    "Dashboard request isolation, provider recovery, process-scoped log cursors, event navigation, and group navigation passed",
  );
} finally {
  await browser?.close();
  await server.close();
}
