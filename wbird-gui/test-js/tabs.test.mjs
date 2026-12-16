// Run with: node --test wbird-gui/test-js/
import test from "node:test";
import assert from "node:assert/strict";
import { applyTabSelection } from "../ui/js/tabs.js";

/** Minimal stand-in for a tab button: a dataset and the two attributes the app sets. */
function tab(name, selected) {
  const attrs = { "aria-selected": String(selected), tabindex: selected ? "0" : "-1" };
  return { dataset: { tab: name }, setAttribute: (k, v) => { attrs[k] = v; }, getAttribute: (k) => attrs[k], attrs };
}

test("switching tabs clears the old selection and selects exactly the new one", () => {
  const tabs = ["candidates", "chain", "facts", "dispatch", "engagements"].map((n) => tab(n, n === "candidates"));
  assert.equal(applyTabSelection(tabs, "facts"), 1);
  assert.deepEqual(tabs.map((t) => t.attrs["aria-selected"]), ["false", "false", "true", "false", "false"]);
  assert.deepEqual(tabs.map((t) => t.attrs.tabindex), ["-1", "-1", "0", "-1", "-1"]);
});

test("applying the same selection twice is stable", () => {
  const tabs = ["candidates", "chain"].map((n) => tab(n, false));
  applyTabSelection(tabs, "chain");
  applyTabSelection(tabs, "chain");
  assert.deepEqual(tabs.map((t) => t.attrs["aria-selected"]), ["false", "true"]);
});

test("an unknown tab name selects nothing rather than keeping the old tab", () => {
  const tabs = ["candidates", "chain"].map((n) => tab(n, n === "candidates"));
  assert.equal(applyTabSelection(tabs, "nope"), 0);
  assert.deepEqual(tabs.map((t) => t.attrs["aria-selected"]), ["false", "false"]);
});
