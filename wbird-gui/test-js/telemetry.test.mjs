// Run with: node --test wbird-gui/test-js/
import test from "node:test";
import assert from "node:assert/strict";
import { percentile, createTelemetry } from "../ui/js/telemetry.js";

test("nearest-rank percentiles of a known set", () => {
  const ten = [9, 1, 8, 2, 7, 3, 6, 4, 5, 10];
  assert.equal(percentile(ten, 50), 5);
  assert.equal(percentile(ten, 95), 10);
  assert.equal(percentile(ten, 10), 1);
  assert.equal(percentile([], 50), null);
  assert.equal(percentile([4.2], 95), 4.2);
});

test("a fresh window has no samples and no summary", () => {
  const t = createTelemetry();
  const s = t.stats();
  assert.equal(s.count, 0);
  assert.equal(s.last, null);
  assert.equal(s.p50, null);
  assert.deepEqual(s.series, { xs: [], ys: [] });
});

test("the summary reflects what was recorded, in order", () => {
  const t = createTelemetry();
  t.record("fire_status", 3, 1000);
  t.record("load_store", 40, 1001);
  t.record("fire_status", 2, 1002);
  const s = t.stats();
  assert.equal(s.count, 3);
  assert.deepEqual(s.last, { name: "fire_status", ms: 2, at: 1002 });
  assert.deepEqual(s.series.ys, [3, 40, 2]);
  assert.deepEqual(s.series.xs, [1, 1.001, 1.002]);
});

test("the window keeps only the newest samples once it is full", () => {
  const t = createTelemetry(5);
  for (let i = 1; i <= 8; i++) t.record("ping", i, i);
  const s = t.stats();
  assert.equal(s.count, 5);
  assert.deepEqual(s.series.ys, [4, 5, 6, 7, 8]);
  assert.equal(s.last.ms, 8);
});

test("durations that are not real numbers are refused, not charted", () => {
  const t = createTelemetry();
  t.record("x", Number.NaN, 1);
  t.record("x", -1, 2);
  t.record("x", Number.POSITIVE_INFINITY, 3);
  assert.equal(t.stats().count, 0);
});
