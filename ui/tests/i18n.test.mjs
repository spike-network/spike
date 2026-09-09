import assert from "node:assert/strict";
import { test } from "node:test";
import { rolldown } from "rolldown";

const bundle = await rolldown({
  input: new URL("../app/i18n.tsx", import.meta.url).pathname,
  platform: "node",
});
const { output } = await bundle.generate({ format: "esm" });
await bundle.close();
const { translate, formatMessage } = await import(
  `data:text/javascript;base64,${Buffer.from(output[0].code).toString("base64")}`
);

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

test("dynamic messages localize before interpolation and preserve parameter data", () => {
  assert.equal(
    translate("Status: Ready\nPath: https://rules.example.test/a", "zh-CN"),
    "状态：Ready\n路径：https://rules.example.test/a",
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
