// Run with: node --test wbird-gui/test-js/
import test from "node:test";
import assert from "node:assert/strict";
import { keyHintPlacement } from "../ui/js/keyhint.js";

const viewport = { width: 1000, height: 700 };
const hint = { width: 60, height: 24 };

test("a hint sits centered above its control, with a gap", () => {
  const anchor = { left: 400, top: 300, width: 100, height: 30 };
  assert.deepEqual(keyHintPlacement(anchor, hint, viewport), { left: 420, top: 270 });
});

test("with no room above, the hint goes below the control instead", () => {
  const anchor = { left: 400, top: 10, width: 100, height: 30 };
  assert.deepEqual(keyHintPlacement(anchor, hint, viewport), { left: 420, top: 46 });
});

test("the hint never leaves the viewport on either side", () => {
  const left = keyHintPlacement({ left: 0, top: 300, width: 20, height: 20 }, hint, viewport);
  assert.equal(left.left, 6);
  const right = keyHintPlacement({ left: 990, top: 300, width: 20, height: 20 }, hint, viewport);
  assert.equal(right.left, 1000 - 60 - 6);
});

test("the hint is kept above the bottom edge", () => {
  const low = keyHintPlacement({ left: 400, top: 690, width: 100, height: 30 }, hint, viewport);
  assert.ok(low.top <= 700 - 24 - 6);
});
