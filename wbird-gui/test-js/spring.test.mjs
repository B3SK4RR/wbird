// Run with: node --test wbird-gui/test-js/
import test from "node:test";
import assert from "node:assert/strict";
import { springStep, isSettled, runSpring, PRESETS } from "../ui/js/motion/spring.js";

const FRAME = 1 / 60;

/** Runs a spring frame by frame and returns every position it passed through. */
function trace(from, to, config, dt, maxFrames) {
  const out = [];
  let s = { position: from, velocity: 0 };
  for (let i = 0; i < maxFrames; i++) {
    s = springStep(s, to, config, dt);
    out.push(s.position);
    if (isSettled(s, to, config)) break;
  }
  return { positions: out, last: s, frames: out.length };
}

test("a spring starts away from its target and moves toward it", () => {
  const s0 = { position: 0, velocity: 0 };
  const s1 = springStep(s0, 1, PRESETS.settle, FRAME);
  assert.ok(s1.position > 0, "position moves toward the target");
  assert.ok(s1.velocity > 0, "velocity points at the target");
  assert.ok(!isSettled(s0, 1), "a spring away from its target is not settled");
});

test("a settle spring reaches its target within 300 frames at 60 fps", () => {
  const { last, frames } = trace(0, 1, PRESETS.settle, FRAME, 300);
  assert.ok(isSettled(last, 1, PRESETS.settle), `still moving after ${frames} frames`);
  assert.ok(Math.abs(last.position - 1) < 0.001, `ended at ${last.position}`);
});

test("a settle spring does not overshoot its target", () => {
  const { positions } = trace(0, 1, PRESETS.settle, FRAME, 300);
  assert.ok(positions.every((p) => p <= 1 + 1e-9), "critically damped: no overshoot");
});

test("a bouncy spring overshoots its target and then comes back", () => {
  const { positions, last } = trace(0, 1, PRESETS.bouncy, FRAME, 600);
  assert.ok(Math.max(...positions) > 1, "underdamped: the position passes the target");
  assert.ok(isSettled(last, 1, PRESETS.bouncy), "and still settles");
});

test("the spring never diverges, at any frame rate or a late frame", () => {
  for (const config of Object.values(PRESETS)) {
    for (const dt of [1 / 240, FRAME, 1 / 20, 0.1]) {
      const distance = 1;
      let s = { position: 0, velocity: 0 };
      for (let i = 0; i < 3000; i++) {
        s = springStep(s, 1, config, dt);
        assert.ok(Number.isFinite(s.position) && Number.isFinite(s.velocity), `non-finite at frame ${i}, dt ${dt}`);
        assert.ok(Math.abs(s.position - 1) <= 2 * distance, `runaway at frame ${i}, dt ${dt}: ${s.position}`);
      }
      assert.ok(Math.abs(s.position - 1) < 0.01, `did not settle, dt ${dt}`);
    }
  }
});

test("a spring already at its target is settled and stays put", () => {
  const s = springStep({ position: 5, velocity: 0 }, 5, PRESETS.settle, FRAME);
  assert.equal(s.position, 5);
  assert.ok(isSettled(s, 5));
});

test("the step function does not change the state it is given", () => {
  const before = { position: 0, velocity: 0 };
  springStep(before, 1, PRESETS.settle, FRAME);
  assert.deepEqual(before, { position: 0, velocity: 0 });
});

/** A frame clock the test drives by hand, so each frame is explicit. */
function manualFrames() {
  let time = 0;
  let queued = null;
  let nextId = 1;
  return {
    now: () => time,
    request: (cb) => {
      queued = { id: nextId++, cb };
      return queued.id;
    },
    cancel: (id) => {
      if (queued && queued.id === id) queued = null;
    },
    // Advances the clock by one frame and runs the queued callback, if any.
    pump(frameMs = 1000 / 60) {
      time += frameMs;
      if (queued) {
        const { cb } = queued;
        queued = null;
        cb(time);
      }
    },
    pending: () => queued !== null,
  };
}

test("runSpring reports every frame and then finishes once, at the target", () => {
  const frames = manualFrames();
  const values = [];
  let done = 0;
  runSpring({ from: 0, to: 1, config: PRESETS.settle, frames, onUpdate: (v) => values.push(v), onDone: () => done++ });
  for (let i = 0; i < 400 && done === 0; i++) frames.pump();
  assert.equal(done, 1, "onDone runs once");
  assert.equal(values.at(-1), 1, "the last value is exactly the target");
  assert.ok(values.length > 3, "several frames were reported on the way");
});

test("runSpring with reduced motion jumps straight to the target", () => {
  const values = [];
  let done = 0;
  const cancel = runSpring({ from: 0, to: 1, reduced: true, onUpdate: (v) => values.push(v), onDone: () => done++ });
  assert.deepEqual(values, [1]);
  assert.equal(done, 1);
  cancel();
});

test("cancelling a runSpring stops it and never calls onDone", () => {
  const frames = manualFrames();
  let done = 0;
  const cancel = runSpring({ from: 0, to: 1, config: PRESETS.settle, frames, onDone: () => done++ });
  frames.pump();
  cancel();
  assert.equal(frames.pending(), false, "no frame stays queued");
  for (let i = 0; i < 400; i++) frames.pump();
  assert.equal(done, 0);
});

test("a spring whose start equals its target finishes on the first frame", () => {
  let done = 0;
  runSpring({ from: 2, to: 2, reduced: false, frames: manualFrames(), onDone: () => done++ });
  assert.equal(done, 1);
});
