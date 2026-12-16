// Run with: node --test wbird-gui/test-js/
import test from "node:test";
import assert from "node:assert/strict";
import { createTelemetry } from "../ui/js/telemetry.js";

test("a listener hears every recorded call, so the footer can repaint on real traffic", () => {
  const t = createTelemetry();
  let calls = 0;
  t.subscribe(() => calls++);
  t.record("bootstrap", 4);
  t.record("confirm_fire", 1200);
  assert.equal(calls, 2);
});

test("an ignored sample does not wake the listeners", () => {
  const t = createTelemetry();
  let calls = 0;
  t.subscribe(() => calls++);
  t.record("bootstrap", -1);
  t.record("bootstrap", Number.NaN);
  assert.equal(calls, 0);
});

test("an unsubscribed listener is no longer called", () => {
  const t = createTelemetry();
  let calls = 0;
  const stop = t.subscribe(() => calls++);
  t.record("a", 1);
  stop();
  t.record("a", 1);
  assert.equal(calls, 1);
});
