import assert from "node:assert/strict";

// Diagnostics also restores throughput tasks on mount. Supply the runtime
// identity so this background read doesn't add an unrelated alert to the page.
export function mockDiagnostics(page, handle) {
  return page.route("https://example.test/**", (route) => {
    const { pathname } = new URL(route.request().url());
    if (pathname !== "/spike/throughput-tests") return handle(route, pathname);
    assert.equal(route.request().method(), "GET");
    return route.fulfill({
      headers: {
        "Access-Control-Expose-Headers": "spike-control-runtime-namespace",
        "spike-control-runtime-namespace": "mock-runtime",
      },
      json: { ok: true, tasks: [] },
    });
  });
}
