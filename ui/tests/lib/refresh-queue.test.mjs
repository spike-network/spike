import assert from "node:assert/strict";
import test from "node:test";
import { RefreshQueue } from "../../lib/refresh-queue.ts";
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

test("refresh invalidations merge while pending, with full overview taking precedence", async () => {
  const scope = new RequestScope();
  const connection = {};
  scope.replace(connection);
  const queue = new RefreshQueue();
  const reads = [];
  const first = deferred();
  const second = deferred();
  const run = async (slice) => {
    reads.push(slice);
    await (reads.length === 1 ? first : second).promise;
  };
  const ticket = scope.capture(connection);
  const result = queue.request(ticket, "groups", run);
  for (const slice of ["groups", "overview", "groups", "groups"])
    assert.equal(queue.request(ticket, slice, run), result);
  assert.deepEqual(reads, ["groups"]);
  first.resolve();
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(reads, ["groups", "overview"]);
  second.resolve();
  await result;
  assert.deepEqual(reads, ["groups", "overview"]);
});

test("replaced connections start immediately and old completion cannot drop the new queue", async () => {
  const scope = new RequestScope();
  const connection = {};
  const queue = new RefreshQueue();
  scope.replace(connection);
  const oldTicket = scope.capture(connection);
  const old = deferred();
  const oldRead = queue.request(oldTicket, "overview", () => old.promise);
  scope.replace(connection);
  const ticket = scope.capture(connection);
  const next = deferred();
  let reads = 0;
  const run = async () => {
    reads++;
    await next.promise;
  };
  const currentRead = queue.request(ticket, "groups", run);
  assert.equal(reads, 1);
  old.resolve();
  await oldRead;
  assert.equal(queue.request(ticket, "overview", run), currentRead);
  next.resolve();
  await currentRead;
  assert.equal(reads, 2);
  await queue.request(oldTicket, "overview", () => {
    throw new Error("stale request ran");
  });
});

test("failed reads release admission; later updates still work", async () => {
  const scope = new RequestScope();
  const connection = {};
  scope.replace(connection);
  const queue = new RefreshQueue();
  const ticket = scope.capture(connection);
  await assert.rejects(
    queue.request(ticket, "overview", async () => {
      throw new Error("failed");
    }),
  );
  let ran = false;
  await queue.request(ticket, "groups", async () => {
    ran = true;
  });
  assert(ran);
});
