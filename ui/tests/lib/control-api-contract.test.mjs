import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import {
  CONTROL_API_VERSION,
  CONTROL_API_VERSION_HEADER,
  validateControlApiInfo,
} from "../../lib/control-api-contract.ts";

const fixtureUrl = new URL("../../../tests/fixtures/control-api-v1.json", import.meta.url);

test("accepts the native Control API v1 fixture", async () => {
  const fixture = JSON.parse(await readFile(fixtureUrl, "utf8"));
  assert.deepEqual(validateControlApiInfo(fixture), fixture);
  assert.equal(CONTROL_API_VERSION, 1);
  assert.equal(CONTROL_API_VERSION_HEADER, "Spike-Control-Api-Version");
  assert.equal(fixture.features.provider_refresh_independent, 1);
});

test("rejects incomplete Control API feature inventories", async () => {
  const fixture = JSON.parse(await readFile(fixtureUrl, "utf8"));
  delete fixture.features.runtime_log_stream;
  assert.throws(() => validateControlApiInfo(fixture), /runtime_log_stream/);
});
