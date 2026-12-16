// Run with: node --test wbird-gui/test-js/
import test from "node:test";
import assert from "node:assert/strict";
import { flipDeltas } from "../ui/js/motion/flip.js";

const rects = (entries) => new Map(entries);

test("a row that moved up is offset down by the distance it moved, to start where it was", () => {
  // Row "a" was at top 100 and is now at top 40: it must be drawn 60px lower to look unmoved.
  const { moves } = flipDeltas(rects([["a", { top: 100, left: 8 }]]), rects([["a", { top: 40, left: 8 }]]));
  assert.deepEqual(moves.get("a"), { dx: 0, dy: 60 });
});

test("a row that moved down is offset up, and horizontal movement is measured too", () => {
  const { moves } = flipDeltas(rects([["b", { top: 20, left: 30 }]]), rects([["b", { top: 52, left: 18 }]]));
  assert.deepEqual(moves.get("b"), { dx: 12, dy: -32 });
});

test("a row that did not move produces no offset", () => {
  const { moves } = flipDeltas(rects([["c", { top: 70, left: 8 }]]), rects([["c", { top: 70, left: 8 }]]));
  assert.equal(moves.size, 0);
});

test("a sub-pixel movement is treated as no movement", () => {
  const { moves } = flipDeltas(rects([["d", { top: 70, left: 8 }]]), rects([["d", { top: 70.3, left: 8 }]]));
  assert.equal(moves.size, 0);
});

test("rows that were not on screen before are reported as entering, not as moved", () => {
  const { moves, entered } = flipDeltas(rects([]), rects([["e", { top: 10, left: 8 }]]));
  assert.equal(moves.size, 0);
  assert.deepEqual(entered, ["e"]);
});

test("a full reorder moves every row by its own distance and leaves none behind", () => {
  const before = rects([["x", { top: 0, left: 0 }], ["y", { top: 40, left: 0 }], ["z", { top: 80, left: 0 }]]);
  const after = rects([["z", { top: 0, left: 0 }], ["x", { top: 40, left: 0 }], ["y", { top: 80, left: 0 }]]);
  const { moves, entered } = flipDeltas(before, after);
  assert.deepEqual(moves.get("x"), { dx: 0, dy: -40 });
  assert.deepEqual(moves.get("y"), { dx: 0, dy: -40 });
  assert.deepEqual(moves.get("z"), { dx: 0, dy: 80 });
  assert.deepEqual(entered, []);
});
