import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { groupMemberAction } from "../../app/groups/group-selection.ts";

const automatic = {
  name: "Auto",
  kind: "url-test",
  members: ["A", "B"],
  selected: "A",
};

test("automatic groups can pin the current member and clear an override by re-clicking it", () => {
  assert.equal(groupMemberAction(automatic, "A"), "select");
  assert.equal(groupMemberAction({ ...automatic, override_member: "A" }, "A"), "auto");
  assert.equal(groupMemberAction({ ...automatic, override_member: "A" }, "B"), "select");
});

test("manual groups keep an already selected member idempotent", () => {
  assert.equal(groupMemberAction({ ...automatic, kind: "select" }, "A"), "none");
  assert.equal(groupMemberAction({ ...automatic, kind: "select" }, "B"), "select");
});

test("all Core automatic group kinds support pinning and resuming selection", () => {
  for (const kind of ["url-test", "fallback", "load-balance", "smart", "subnet"]) {
    const group = { ...automatic, kind };
    assert.equal(groupMemberAction(group, "A"), "select", kind);
    assert.equal(groupMemberAction({ ...group, override_member: "A" }, "A"), "auto", kind);
    assert.equal(groupMemberAction({ ...group, override_member: "A" }, "B"), "select", kind);
  }
  assert.equal(groupMemberAction({ ...automatic, kind: "other" }, "B"), "select");
  assert.equal(groupMemberAction({ ...automatic, kind: "mock-future" }, "B"), "none");
});

test("dashboard group changes preserve established connections", async () => {
  const source = await readFile(new URL("../../app/dashboard.tsx", import.meta.url), "utf8");
  assert.match(source, /body: \{ member, retest_active: false \}/);
  assert.match(source, /method: "DELETE",\s+body: \{ retest_active: false \}/);
});
