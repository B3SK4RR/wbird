// Run with: node --test wbird-gui/test-js/
import test from "node:test";
import assert from "node:assert/strict";
import { spotlightPoint } from "../ui/js/motion/spotlight.js";

// A row 100px wide and 40px tall, whose top-left corner sits at (10, 10) on the page.
const row = { left: 10, top: 10, width: 100, height: 40 };

test("the light sits where the pointer is, relative to the row's corner", () => {
  assert.deepEqual(spotlightPoint(row, 60, 25), { x: 50, y: 15 });
  assert.deepEqual(spotlightPoint(row, 10, 10), { x: 0, y: 0 });
});

test("the light is clamped to the row, so it never lands outside the row it belongs to", () => {
  assert.deepEqual(spotlightPoint(row, -500, -500), { x: 0, y: 0 });
  assert.deepEqual(spotlightPoint(row, 9000, 9000), { x: 100, y: 40 });
});

test("a zero-sized box yields the corner rather than NaN", () => {
  assert.deepEqual(spotlightPoint({ left: 0, top: 0, width: 0, height: 0 }, 5, 5), { x: 0, y: 0 });
});

test("fractional positions are rounded to a tenth of a pixel", () => {
  const p = spotlightPoint(row, 10.33333, 10.66666);
  assert.equal(p.x, 0.3);
  assert.equal(p.y, 0.7);
});
