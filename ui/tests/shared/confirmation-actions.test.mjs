import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";

test("terminate waits for confirmation and cancellation never sends DELETE", async () => {
  const source = readFileSync(new URL("../../app/dashboard.tsx", import.meta.url), "utf8");
  const start = source.indexOf("const killConnection = async");
  const end = source.indexOf("\n  };", start);
  const implementation = source.slice(start, end + 5).replace("id: number", "id");
  for (const accepted of [false, true]) {
    const calls = [];
    let decide;
    const confirmation = new Promise((resolve) => {
      decide = resolve;
    });
    const kill = new Function(
      "connection",
      "confirmAction",
      "t",
      "mutate",
      "apiFetch",
      "loadOverview",
      `${implementation}; return killConnection;`,
    )(
      {},
      () => confirmation,
      (value) => value,
      async (_key, operation) => operation(),
      async (_connection, path, options) => {
        calls.push([path, options.method]);
        return {};
      },
      async () => {},
    );
    const pending = kill(42);
    assert.deepEqual(calls, []);
    decide(accepted);
    await pending;
    assert.deepEqual(calls, accepted ? [["/spike/connections/42", "DELETE"]] : []);
  }
});
