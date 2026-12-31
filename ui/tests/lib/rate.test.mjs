import assert from "node:assert/strict";
import test from "node:test";
import {
  averageRate,
  ConnectionRateTracker,
  formatRate,
  formatSpeed,
  formatTraffic,
} from "../../lib/rate.ts";

test("rates keep three significant digits in 1024-based units from KB up", () => {
  for (const [value, expected] of [
    [undefined, "0 KB/s"],
    [0, "0 KB/s"],
    [512, "0.5 KB/s"],
    [17 * 1024, "17 KB/s"],
    [86 * 1024 + 205, "86.2 KB/s"],
    [1.5 * 1024 ** 2, "1.5 MB/s"],
    [375 * 1024 ** 2, "375 MB/s"],
    [999.6 * 1024, "1 MB/s"],
    [1023 * 1024, "1 MB/s"],
  ]) {
    assert.equal(formatRate(value), expected);
  }
});

test("connection traffic and speed match the desktop connection lists", () => {
  assert.equal(formatTraffic(34.3 * 1024 ** 2, 345 * 1024 ** 2), "↑34.3MB ↓345MB");
  assert.equal(formatTraffic(undefined, 0), "↑0KB ↓0KB");
  assert.equal(formatSpeed(undefined, false), "—");
  assert.equal(formatSpeed({ upload: 0, download: 0 }, true), "");
  assert.equal(formatSpeed({ upload: 0, download: 0 }, false), "↑0KB/s ↓0KB/s");
  assert.equal(formatSpeed({ upload: 2048, download: 1.5 * 1024 ** 2 }, true), "↑2KB/s ↓1.5MB/s");
  assert.equal(averageRate(1000, 4000, 0), undefined);
  assert.deepEqual(averageRate(1000, 4000, 2000), { upload: 500, download: 2000 });
});

test("live speeds come from successive snapshots", () => {
  const tracker = new ConnectionRateTracker();
  const opened = [{ id: 1, started_unix_ms: 0, upload_bytes: 2000, download_bytes: 8000 }];
  assert.deepEqual(tracker.update(opened, 4000).get(1), { upload: 500, download: 2000 });
  const next = [
    { id: 1, started_unix_ms: 0, upload_bytes: 3000, download_bytes: 8000 },
    { id: 2, started_unix_ms: 4000, upload_bytes: 100, download_bytes: 100 },
  ];
  const rates = tracker.update(next, 6000);
  assert.deepEqual(rates.get(1), { upload: 500, download: 0 });
  assert.deepEqual(rates.get(2), { upload: 50, download: 50 });
  assert.equal(tracker.update(next, 6000), rates);
  assert.deepEqual(tracker.update([], 7000), new Map());
});
