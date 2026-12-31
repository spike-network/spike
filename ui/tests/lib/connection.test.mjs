import assert from "node:assert/strict";
import test from "node:test";
import { DEFAULT_BASE_URL, defaultBaseUrl } from "../../lib/connection.ts";

test("the console defaults to the Control API that served it", () => {
  assert.equal(
    defaultBaseUrl({ protocol: "http:", origin: "http://example.test:6159" }),
    "http://example.test:6159",
  );
  assert.equal(
    defaultBaseUrl({ protocol: "https:", origin: "https://example.test" }),
    "https://example.test",
  );
  assert.equal(defaultBaseUrl({ protocol: "file:", origin: "null" }), DEFAULT_BASE_URL);
});
