// Run with: node --test wbird-gui/test-js/
import test from "node:test";
import assert from "node:assert/strict";
import { keyLabel, keyGroups, keycapsHtml, isTyping } from "../ui/js/keys.js";

test("ctrl is the command key on macOS and Ctrl elsewhere", () => {
  assert.deepEqual(keyGroups("ctrl+2", true), [["⌘", "2"]]);
  assert.deepEqual(keyGroups("ctrl+2", false), [["Ctrl", "2"]]);
});

test("single letters are capitals, and named keys have their own labels", () => {
  assert.equal(keyLabel("b"), "B");
  assert.equal(keyLabel("space"), "Space");
  assert.equal(keyLabel("esc"), "Esc");
  assert.equal(keyLabel("enter"), "↵");
  assert.equal(keyLabel("f5"), "F5");
});

test("a sequence is two groups of keys, shown with then between them", () => {
  assert.deepEqual(keyGroups("g then i"), [["G"], ["I"]]);
  const html = keycapsHtml("g then i");
  assert.equal(html, '<kbd class="keycap">G</kbd><span class="keycap-then">then</span><kbd class="keycap">I</kbd>');
});

test("keycap HTML escapes its labels, so a shortcut can never inject markup", () => {
  assert.equal(keycapsHtml("<b>"), '<kbd class="keycap">&lt;b&gt;</kbd>');
});

test("typing into a field is recognized, and a button or row is not", () => {
  assert.equal(isTyping({ tagName: "INPUT" }), true);
  assert.equal(isTyping({ tagName: "TEXTAREA" }), true);
  assert.equal(isTyping({ tagName: "SELECT" }), true);
  assert.equal(isTyping({ tagName: "DIV", isContentEditable: true }), true);
  assert.equal(isTyping({ tagName: "BUTTON" }), false);
  assert.equal(isTyping({ tagName: "TR" }), false);
  assert.equal(isTyping(null), false);
});
