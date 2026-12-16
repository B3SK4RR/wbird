// Run with: node --test wbird-gui/test-js/
import test from "node:test";
import assert from "node:assert/strict";
import { IDLE_FIRE, applyFireEvent, fireFooterText, fireElapsedText, createRunListener } from "../ui/js/fire-events.js";

// The messages are exactly the shape FireEvent serializes to in wbird-gui/src/fire.rs.
const started = (pid, elapsedMs) => ({ event: "started", data: { pid, elapsedMs } });
const tick = (pid, elapsedMs) => ({ event: "tick", data: { pid, elapsedMs } });

test("a started message names the real pid and marks the command running", () => {
  assert.deepEqual(applyFireEvent(IDLE_FIRE, started(4242, 0)), { running: true, pid: 4242, elapsedMs: 0 });
});

test("a tick moves the elapsed time on without changing the pid", () => {
  const s1 = applyFireEvent(IDLE_FIRE, started(4242, 0));
  const s2 = applyFireEvent(s1, tick(4242, 1750));
  assert.deepEqual(s2, { running: true, pid: 4242, elapsedMs: 1750 });
});

test("an unknown event, or a message without data, leaves the status as it was", () => {
  const running = applyFireEvent(IDLE_FIRE, started(7, 10));
  assert.equal(applyFireEvent(running, { event: "finished", data: { pid: 9, elapsedMs: 99 } }), running);
  assert.equal(applyFireEvent(running, { event: "tick" }), running);
  assert.equal(applyFireEvent(running, null), running);
});

test("a malformed number never reaches the screen as a pid or a time", () => {
  const running = applyFireEvent(IDLE_FIRE, started(7, 10));
  assert.equal(applyFireEvent(running, { event: "tick", data: { pid: "9", elapsedMs: 5 } }), running);
  assert.equal(applyFireEvent(running, { event: "tick", data: { pid: 9, elapsedMs: NaN } }), running);
  assert.equal(applyFireEvent(running, { event: "tick", data: { pid: 9.5, elapsedMs: 5 } }), running);
});

test("the footer says idle, or the running command's pid and elapsed seconds", () => {
  assert.equal(fireFooterText(IDLE_FIRE), "idle");
  assert.equal(fireFooterText({ running: true, pid: null, elapsedMs: 0 }), "running · starting · 0.0s");
  assert.equal(fireFooterText({ running: true, pid: 4242, elapsedMs: 1750 }), "running · pid 4242 · 1.8s");
  assert.equal(fireElapsedText(12345), "12.3s");
});

test("a run's listener passes messages until it is closed, and drops any that come after", () => {
  const seen = [];
  const run = createRunListener((m) => seen.push(m));
  run.handle(started(1, 0));
  run.handle(tick(1, 250));
  run.close();
  run.handle(tick(1, 500));
  assert.deepEqual(seen, [started(1, 0), tick(1, 250)]);
});
