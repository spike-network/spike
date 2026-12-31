import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { eventDestination } from "../../app/activity/event-navigation.ts";

test("all core event action targets have explicit client destinations", async () => {
  const source = await readFile(
    new URL("../../../src/runtime/platform/observability/events.rs", import.meta.url),
    "utf8",
  );
  const targets = new Set(
    [...source.matchAll(/Some\(\("([a-z-]+)", "Open /g)].map((match) => match[1]),
  );
  assert.deepEqual([...targets].sort(), [
    "config",
    "connections",
    "diagnostics",
    "groups",
    "logs",
    "overview",
    "providers",
  ]);
  for (const target of targets) assert.ok(eventDestination(target), target);
  assert.deepEqual(eventDestination("providers"), { tab: "overview", panel: "providers" });
});

test("unknown event action targets cannot become tabs", () => {
  for (const target of [undefined, "", "unknown", "__proto__", "constructor", "Providers"])
    assert.equal(eventDestination(target), null);
});
