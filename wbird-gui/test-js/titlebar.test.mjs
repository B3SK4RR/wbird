// Run with: node --test wbird-gui/test-js/
import test from "node:test";
import assert from "node:assert/strict";
import { windowControlsSide } from "../ui/js/titlebar.js";

test("macOS puts the window controls at the start of the bar, as traffic lights", () => {
  assert.equal(windowControlsSide("macos"), "start");
});

test("Windows and Linux put them at the end, right-aligned", () => {
  assert.equal(windowControlsSide("windows"), "end");
  assert.equal(windowControlsSide("linux"), "end");
});

test("an OS the backend did not name keeps the end placement", () => {
  assert.equal(windowControlsSide("unknown"), "end");
});
