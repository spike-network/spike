import assert from "node:assert/strict";
import test from "node:test";
import { RequestScope } from "../../lib/request-scope.ts";

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((yes, no) => {
    resolve = yes;
    reject = no;
  });
  return { promise, resolve, reject };
}

test("late responses and errors cannot commit after changing connection", async () => {
  const scope = new RequestScope();
  const a = { baseUrl: "http://a.example.test" };
  const b = { baseUrl: "http://b.example.test" };
  scope.replace(a);
  const oldRead = scope.capture(a, "overview");
  const oldMutation = scope.capture(a);
  const read = deferred();
  const mutation = deferred();
  let value = "A";
  let error = "";
  const reading = read.promise.then((result) => {
    if (oldRead.current()) value = result;
  });
  const mutating = mutation.promise.catch((failure) => {
    if (oldMutation.current()) error = failure.message;
  });
  scope.replace(b);
  assert.equal(oldRead.signal.aborted, true);
  assert.equal(oldMutation.signal.aborted, true);
  assert.equal(scope.capture(a), null);
  value = "B";
  read.resolve("late A");
  mutation.reject(new Error("old failure"));
  await Promise.all([reading, mutating]);
  assert.equal(value, "B");
  assert.equal(error, "");
});

test("latest reads win but independent same-instance operations remain valid", () => {
  const scope = new RequestScope();
  const config = {};
  scope.replace(config);
  const first = scope.capture(config, "overview");
  const latest = scope.capture(config, "overview");
  const logs = scope.capture(config, "logs");
  const writeA = scope.capture(config);
  const writeB = scope.capture(config);
  assert.equal(first.current(), false);
  for (const ticket of [latest, logs, writeA, writeB]) assert.equal(ticket.current(), true);
  scope.replace(null);
  for (const ticket of [latest, logs, writeA, writeB]) assert.equal(ticket.current(), false);
  // Reusing the same object still creates a distinct connection lifetime.
  scope.replace(config);
  assert.equal(latest.current(), false);
  assert.equal(scope.capture(config).current(), true);
});
