// Run with: node --test wbird-gui/test-js/
import test from "node:test";
import assert from "node:assert/strict";
import { createPeek } from "../ui/js/peek.js";

test("a fresh peek is closed", () => {
  const p = createPeek();
  assert.equal(p.isOpen(), false);
  assert.equal(p.current(), null);
});

test("space opens the peek on the item it was pressed on", () => {
  const p = createPeek();
  const shown = p.press({ kind: "candidate", index: 2 });
  assert.deepEqual(shown, { kind: "candidate", index: 2 });
  assert.equal(p.isOpen(), true);
  assert.deepEqual(p.current(), { kind: "candidate", index: 2 });
});

test("space again closes the peek, whatever it was opened on", () => {
  const p = createPeek();
  p.press({ kind: "candidate", index: 2 });
  assert.equal(p.press({ kind: "row", html: "x" }), null);
  assert.equal(p.isOpen(), false);
});

test("escape closes an open peek and reports what was open, and does nothing when closed", () => {
  const p = createPeek();
  p.press({ kind: "row", html: "x" });
  assert.deepEqual(p.close(), { kind: "row", html: "x" });
  assert.equal(p.isOpen(), false);
  assert.equal(p.close(), null);
});
