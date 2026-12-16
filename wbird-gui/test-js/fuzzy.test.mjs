// Run with: node --test wbird-gui/test-js/
import test from "node:test";
import assert from "node:assert/strict";
import { fuzzyMatch, filterCommands } from "../ui/js/palette/fuzzy.js";

const labels = (list) => list.map((r) => r.command.label);
const cmd = (label, keywords) => ({ label, keywords });

test("a query matches only when its characters appear in order", () => {
  assert.notEqual(fuzzyMatch("ab", "a-b"), null);
  assert.equal(fuzzyMatch("ba", "a-b"), null, "order matters");
  assert.equal(fuzzyMatch("xyz", "regenerate"), null);
});

test("matching ignores case", () => {
  assert.notEqual(fuzzyMatch("REGEN", "Regenerate candidates"), null);
});

test("an empty query matches everything and highlights nothing", () => {
  const all = [cmd("Regenerate"), cmd("Arm live fire")];
  const out = filterCommands(all, "   ");
  assert.deepEqual(labels(out), ["Regenerate", "Arm live fire"]);
  assert.ok(out.every((r) => r.indices.length === 0));
});

test("adjacent characters outrank the same characters spread across the label", () => {
  const contiguous = fuzzyMatch("arm", "Arm live fire").score;
  const spread = fuzzyMatch("arm", "a long rambling mention").score;
  assert.ok(contiguous > spread, `${contiguous} should beat ${spread}`);
});

test("a match at a word start outranks one in the middle of a word", () => {
  const boundary = fuzzyMatch("fire", "Confirm fire").score;
  const inside = fuzzyMatch("fire", "Disfiremen").score;
  assert.ok(boundary > inside);
});

test("filterCommands drops non-matches and ranks word-start matches above mid-word ones", () => {
  const list = [cmd("Switch to engagement #2"), cmd("Confirmation finder"), cmd("Confirm fire")];
  const out = labels(filterCommands(list, "fire"));
  assert.equal(out[0], "Confirm fire", "the word 'fire' beats a scattered match");
  assert.ok(!out.includes("Switch to engagement #2"));
  assert.deepEqual(labels(filterCommands(list, "sw")), ["Switch to engagement #2"]);
});

test("labels that score the same keep the order they were listed in", () => {
  const list = [cmd("Open log A"), cmd("Open log B")];
  assert.deepEqual(labels(filterCommands(list, "log")), ["Open log A", "Open log B"]);
});

test("a first letter that also occurs earlier in the label still finds the word-start match", () => {
  const m = fuzzyMatch("fire", "Confirm fire");
  assert.deepEqual(m.indices, [8, 9, 10, 11]);
});

test("highlight indices point at the matched characters of the label", () => {
  const [hit] = filterCommands([cmd("Arm live fire")], "lf");
  assert.deepEqual(hit.indices, [4, 9], "l at 4 (live), f at 9 (fire)");
  assert.equal("Arm live fire"[hit.indices[0]].toLowerCase(), "l");
  assert.equal("Arm live fire"[hit.indices[1]].toLowerCase(), "f");
});

test("keywords are searched but never highlighted", () => {
  const [hit] = filterCommands([cmd("Reveal secrets", "password")], "pwd");
  assert.equal(hit.command.label, "Reveal secrets");
  assert.deepEqual(hit.indices, []);
});

test("a query cannot borrow letters from two different keywords", () => {
  // 'fire' spans 'from' (f), 'objective' (i) and 'rebuild' (r, e): no single word holds it.
  assert.deepEqual(filterCommands([cmd("Regenerate candidates", "from to objective rebuild")], "fire"), []);
});

test("a label match ranks above a keyword-only match", () => {
  const list = [cmd("Open dispatch log", "fire"), cmd("Confirm fire")];
  assert.deepEqual(labels(filterCommands(list, "fire")), ["Confirm fire", "Open dispatch log"]);
});

test("a query nothing matches returns an empty list", () => {
  assert.deepEqual(filterCommands([cmd("Regenerate")], "zzz"), []);
});
