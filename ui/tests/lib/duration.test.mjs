import assert from "node:assert/strict";
import test from "node:test";
import { duration } from "../../lib/duration.ts";

test("long durations carry into the two largest units", () => {
  assert.equal(duration(undefined), "live");
  assert.equal(duration(250), "250 ms");
  assert.equal(duration(12_300), "12.3 s");
  assert.equal(duration(321_999), "5m 21s");
  assert.equal(duration(3_600_000), "1h 0m");
  assert.equal(duration((32_573 * 60 + 21) * 1000), "22d 14h");
});
