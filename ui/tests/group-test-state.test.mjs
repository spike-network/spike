import assert from "node:assert/strict";
import test from "node:test";

import {
  fanOutProbeResults,
  mergeProbeResultsByMember,
  shouldAcceptGroupTask,
} from "../app/group-test-state.ts";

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
