import assert from "node:assert/strict";
import test from "node:test";
import { ProviderFeedback, providerIsRefreshing } from "../../app/config/provider-feedback.ts";

const row = (id, state = "idle", activation = 10) => ({
  id,
  source: `https://example.test/mock-${id}`,
  refresh_state: state,
  last_successful_activation_unix_ms: activation,
});

test("independent resource states and post-activation flashes", () => {
  const feedback = new ProviderFeedback();
  feedback.observe([row("a"), row("b")], 0);
  assert.equal(feedback.updated("a", 0), false);
  feedback.observe([row("a", "downloading"), row("b", "queued")], 100);
  assert.equal(providerIsRefreshing(row("a", "downloading")), true);
  assert.equal(providerIsRefreshing(row("b")), false);
  feedback.observe([row("a", "activating"), row("b", "downloading")], 200);
  assert.equal(feedback.updated("a", 200), false, "download is not an activation");
  feedback.observe([row("a", "idle", 11), row("b", "downloading")], 300);
  assert.equal(feedback.updated("a", 300), true);
  assert.equal(feedback.updated("b", 300), false);
  assert.equal(feedback.nextExpiry(300), 3300);
  assert.equal(feedback.updated("a", 3300), false);
  feedback.observe(
    [row("a", "idle", 11), { ...row("b"), last_refresh_error: "Mock failure" }],
    4000,
  );
  assert.equal(feedback.updated("b", 4000), false);
  feedback.observe(
    [row("a", "idle", 11), { ...row("b"), last_refresh_error: "Mock failure" }],
    5000,
  );
  assert.equal(feedback.updated("b", 5000), false);
});

test("pending own starts observe fast activations but never flash cached reads or changed sources", () => {
  const feedback = new ProviderFeedback();
  feedback.observe([row("a")], 0);
  feedback.requested([row("a")], ["a"]);
  feedback.observe([row("a", "idle", 10)], 100);
  assert.equal(feedback.updated("a", 100), false);
  feedback.requested([row("a")], ["a"]);
  feedback.observe([row("a", "idle", 11)], 200);
  assert.equal(feedback.updated("a", 200), true);
  feedback.observe([row("a", "downloading", 11)], 300);
  feedback.observe([{ ...row("a", "idle", 12), source: "https://example.test/mock-other" }], 400);
  assert.equal(feedback.updated("a", 400), false);
  feedback.observe([], 500);
  assert.equal(feedback.updated("a", 500), false);
  assert.equal(providerIsRefreshing({ status: "refreshing" }), true, "older Core fallback");
});
