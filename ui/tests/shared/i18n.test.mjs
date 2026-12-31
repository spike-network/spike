import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { rolldown } from "rolldown";
import { chineseControlLabel } from "../../app/control-labels.ts";

const bundle = await rolldown({
  input: new URL("../../app/i18n.tsx", import.meta.url).pathname,
  platform: "node",
});
const { output } = await bundle.generate({ format: "esm" });
await bundle.close();
const { translate, formatMessage } = await import(
  `data:text/javascript;base64,${Buffer.from(output[0].code).toString("base64")}`
);

test("confirmation labels and dynamic connection prompts are translated", () => {
  for (const source of [
    "Cancel",
    "Terminate",
    "Flush DNS cache",
    "Stop observing",
    "Forget unconfirmed start",
  ])
    assert.notEqual(translate(source, "zh-CN"), source);
  assert.equal(translate("Terminate live connection #42?", "zh-CN"), "终止活跃连接 #42？");
});

test("event UI labels and diagnostics are translated", () => {
  for (const source of [
    "OPERATIONS",
    "Operational events",
    "Bounded event timeline",
    "Filter category, kind, or summary",
    "All severities",
    "Info",
    "Warning",
    "No operational events match this filter.",
    "Session pool metrics",
    "Terminate live connection #3?",
    "Flush every cached DNS answer and fake-IP mapping in the active runtime? Existing traffic stays open, but future lookups must resolve again.",
    "Flushed 1 cached address entries, 2 fake-IP mappings, and 3 real-IP mappings at revision 4.",
  ]) {
    assert.notEqual(translate(source, "zh-CN"), source);
    assert.equal(translate(source, "en"), source);
  }
});

test("the control event summaries and action labels have Chinese translations", async () => {
  const source = await readFile(
    new URL("../../../src/runtime/platform/observability/events.rs", import.meta.url),
    "utf8",
  );
  const classify = source.split("fn classify_event(")[1].split("#[cfg(test)]")[0];
  const messages = [...classify.matchAll(/"([A-Z][^"\n]+)"/gu)].map((match) => match[1]);
  assert.ok(messages.includes("Provider refresh completed"));
  for (const message of messages) {
    assert.notEqual(translate(message, "zh-CN"), message, message);
    assert.equal(translate(message, "en"), message);
  }
});

test("reload preview classification and safe recovery text are translated", () => {
  for (const source of [
    "Reload preview",
    "Preview reload",
    "Previewing…",
    "No changes",
    "Hot update",
    "Restart required",
    "Hot update and restart required",
    "Invalid candidate",
    "Field",
    "Before",
    "After",
    "Current revision",
    "Candidate revision",
    "Preview checks the active profile without applying changes. Reload profile is a separate action.",
    "Runtime identity unavailable. Refresh status before previewing.",
    "Profile changed. Refresh status and run the preview again.",
    "Unable to preview reload. Check the active profile and try again.",
    "The revision limit was reached. Restart the engine before reloading.",
    "The candidate profile could not be validated. Check the configuration before reloading.",
  ]) {
    assert.notEqual(translate(source, "zh-CN"), source);
    assert.equal(translate(source, "en"), source);
  }
});

test("cross-group test admission and recovery controls are translated", () => {
  for (const source of [
    "Cross-group tests",
    "Test matching groups",
    "Cancel batch",
    "Retry status",
    "Reload group catalog",
    "{done} of {total} groups processed",
    "Stop observing this batch? An accepted test may continue in Core.",
    "Tests each matching group in full, one group at a time. Closing this page stops the queue; an accepted test may continue in Core.",
    "Could not bind batch tests to this runtime. Reload the group catalog.",
    "Batch runtime changed. Reload the group catalog before testing.",
    "Unable to confirm this group test. Retry status or stop observing.",
    "Group test start is unconfirmed. Check recent tasks before starting again.",
    "Unable to confirm cancellation. Retry Cancel or inspect task status.",
  ]) {
    assert.notEqual(translate(source, "zh-CN"), source);
    assert.equal(translate(source, "en"), source);
  }
});

test("throughput controls, recovery and terminal statuses are translated", () => {
  for (const source of [
    "Policy throughput test",
    "Direction",
    "Download",
    "Upload",
    "Transfer direction",
    "Throughput policy",
    "Start throughput test",
    "Cancel throughput test",
    "Queued",
    "Running",
    "Completed",
    "Cancelled",
    "Starting throughput test…",
    "Cancellation will be sent when the task starts.",
    "Transferred bytes",
    "Unable to read throughput tasks. Retry checks status only.",
    "Start result is unconfirmed. Check recent tasks before starting again.",
    "Unable to start throughput test. Check the policy, runtime and configured Testing URL.",
    "Unable to observe throughput test. Check status to resume; no test is resubmitted.",
    "Cancellation is unconfirmed. Check task status before retrying.",
    "Check task status",
    "Recent throughput tests",
    "Reload recent tests",
    "Reading throughput tasks…",
    "No recent throughput tests",
    "Observe",
    "Stop observing",
    "Stop observing this task? It may continue in Core.",
    "Observe throughput task {id}",
    "Forget the unconfirmed start? This does not cancel or confirm any Core task.",
    "Forget unconfirmed start",
    "Throughput test failed. Check the policy and configured Testing URL.",
    "Measure bounded transfer throughput using the configured Testing URL. Tests continue in Core when this page closes.",
  ]) {
    assert.notEqual(translate(source, "zh-CN"), source, source);
    assert.equal(translate(source, "en"), source);
  }
});

test("dynamic messages localize before interpolation and preserve parameter data", () => {
  assert.equal(
    translate("Status: Ready\nPath: https://rules.example.test/a", "zh-CN"),
    "状态：就绪\n路径：https://rules.example.test/a",
  );
  assert.equal(formatMessage("{count} records", { count: 3 }, "zh-CN"), "3 条记录");
  assert.equal(formatMessage("{count} records", { count: 3 }, "en"), "3 records");
  assert.equal(
    formatMessage("Updated {time}", { time: "Direct {count}" }, "zh-CN"),
    "更新于 Direct {count}",
  );
  assert.equal(
    formatMessage("Loaded {time} · revision {revision}", { time: "12:00", revision: 7 }, "zh-CN"),
    "加载于 12:00 · 版本 7",
  );
  for (const noun of ["members", "shown", "pools", "steps", "hops", "total"]) {
    const result = formatMessage(`{count} ${noun}`, { count: 5 }, "zh-CN");
    assert.match(result, /5/);
    assert.doesNotMatch(result, new RegExp(noun));
    assert.doesNotMatch(result, /\{\w+\}/);
  }
});

test("provider tooltips localize values without translating names and paths", () => {
  const tooltip =
    "Status: Stale\nAvailability: available\nFreshness: stale\nType: RULESET\nSource: remote\nPath: Refresh\nGroup: Direct\nError: mock-failure\nLast updated: never";
  assert.equal(translate(tooltip, "en"), tooltip);
  assert.equal(
    translate(tooltip, "zh-CN"),
    "状态：已过期\n可用性：可用\n新鲜度：已过期\n类型：规则集\n来源：远程\n路径：Refresh\n策略组：Direct\n错误：mock-failure\n最后更新：从未更新",
  );
  for (const key of ["constructor", "__proto__", "toString", "mock-value"]) {
    assert.equal(translate(key, "zh-CN"), key);
    assert.equal(formatMessage(key, {}, "zh-CN"), key);
    assert.equal(chineseControlLabel(key), key);
  }
});

test("readiness, connection and provider enums have localized labels", () => {
  for (const code of [
    "snapshot",
    "runtime",
    "listeners",
    "capture",
    "providers",
    "active_snapshot",
    "snapshot_unavailable",
    "runtime_starting",
    "runtime_serving",
    "runtime_shutting_down",
    "listeners_not_configured",
    "capture_not_configured",
    "all_expected_listeners_active",
    "all_expected_capture_active",
    "expected_listeners_inactive",
    "expected_capture_inactive",
    "provider_refresh_not_configured",
    "provider_refresh_failed",
    "provider_resources_missing",
    "provider_refresh_in_progress",
    "provider_refresh_healthy",
    "resolved",
    "deferred",
    "not_required",
    "failed",
    "matched",
    "policy",
    "underlying",
    "success",
    "error",
    "allocated-deferred",
    "hit-deferred",
    "pool-full-real-fallback",
    "stale-refreshing",
  ])
    assert.match(chineseControlLabel(code), /\p{Script=Han}/u, code);
});
