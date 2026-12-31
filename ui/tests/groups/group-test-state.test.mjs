import assert from "node:assert/strict";
import test from "node:test";

import {
  fanOutProbeResults,
  isDirectGroupProbeResult,
  mergeProbeResultsByMember,
  shouldAcceptGroupTask,
} from "../../app/groups/group-test-state.ts";

test("does not merge a nested path into the same-named direct member", () => {
  const direct = {
    member: "Leaf",
    paths: [["Outer", "Leaf"]],
    latency_ms: 12,
    tested_at_unix_ms: 1,
  };
  const nested = {
    member: "Leaf",
    paths: [["Outer", "Inner", "Leaf"]],
    latency_ms: 90,
    tested_at_unix_ms: 2,
  };
  const current = { Outer: [direct] };
  assert.equal(fanOutProbeResults(current, "Outer", [nested], "Leaf", []), current);
  const merged = fanOutProbeResults({}, "Outer", [direct, nested], undefined, []);
  assert.deepEqual(merged.Outer, [direct]);
  assert.equal(isDirectGroupProbeResult("Outer", { member: "Leaf" }), true);
  assert.equal(isDirectGroupProbeResult("Outer", { member: "Leaf", paths: [] }), false);
  assert.equal(
    isDirectGroupProbeResult("Outer", { ...nested, paths: [...nested.paths, ...direct.paths] }),
    true,
  );
  assert.equal(isDirectGroupProbeResult("Inner", nested), false);
});

test("keeps probe results scoped to the tested group", () => {
  const current = {
    Secondary: [{ member: "Node", ok: false, latency_ms: 500 }],
  };
  const next = fanOutProbeResults(
    current,
    "Primary",
    [{ member: "Node", ok: true, latency_ms: 20, tested_at_unix_ms: 2 }],
    undefined,
    [
      { name: "Primary", members: ["Node"] },
      { name: "Secondary", members: ["Node"] },
    ],
  );

  assert.equal(next.Primary[0].latency_ms, 20);
  assert.equal(next.Secondary[0].ok, false);
});

test("historical task samples cannot override authoritative empty member info", () => {
  const current = { Group: [] };
  const result = { member: "Node", ok: true, latency_ms: 99, tested_at_unix_ms: 100 };
  assert.equal(
    fanOutProbeResults(current, "Group", [result], undefined, [
      { name: "Group", members: ["Node"], member_info: [{ name: "Node" }] },
    ]),
    current,
  );
  assert.equal(
    fanOutProbeResults(current, "Group", [result], undefined, [
      { name: "Group", members: ["Node"] },
    ]).Group[0].latency_ms,
    99,
  );
});

test("does not replace a newer member sample", () => {
  const results = mergeProbeResultsByMember(
    [{ member: "Node", ok: true, latency_ms: 20, tested_at_unix_ms: 20 }],
    [{ member: "Node", ok: false, latency_ms: 500, tested_at_unix_ms: 10 }],
  );

  assert.equal(results[0].ok, true);
  assert.equal(results[0].latency_ms, 20);
});

test("rejects task state regression within one Core lifecycle", () => {
  const completed = {
    id: 7,
    revision: 3,
    task_namespace: "process-1",
    update_sequence: 5,
    group: "Mock Group",
    status: "completed",
    cancel_requested: false,
    total: 1,
    completed: 1,
    results: [],
  };
  const staleRunning = {
    ...completed,
    update_sequence: 4,
    status: "running",
    completed: 0,
  };

  assert.equal(shouldAcceptGroupTask(completed, staleRunning), false);
  assert.equal(shouldAcceptGroupTask(staleRunning, completed), true);
});
