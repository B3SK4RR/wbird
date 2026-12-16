// Run with: node --test wbird-gui/test-js/
import test from "node:test";
import assert from "node:assert/strict";
import { actionBarItems, actionBarHtml, firstArmableStep, techniqueSteps } from "../ui/js/views/actionbar.js";

// A candidate whose two steps are a fire-offered technique and a dry-run-only technique, selected as candidate 0.
// An observed-fact step (no backend) is added before them, to show the bar never targets one.
function ctxWith({ fire = null, fireOffered = true, selected = 0, steps = 2 } = {}) {
  const fact = { index: 0, ability: "has_service", risk_source: "observed", fire: { fire_offered: false } };
  const techs = Array.from({ length: steps }, (_, i) => ({
    index: i + 1,
    ability: `step${i}`,
    risk_source: "backend",
    fire: { fire_offered: fireOffered && i === 0 },
  }));
  const stepList = [fact, ...techs];
  const detail = { index: selected, steps: stepList };
  return {
    session: { candidates: [{ index: selected }] },
    state: {
      selected,
      tab: "candidates",
      details: new Map([[selected, detail]]),
      fire,
      env: { os: "linux", backdrop: "none" },
    },
  };
}

test("with no selected candidate loaded, there is nothing to act on", () => {
  const ctx = ctxWith();
  ctx.state.details = new Map();
  assert.deepEqual(actionBarItems(ctx), []);
  assert.equal(actionBarHtml(ctx), "");
});

test("an idle candidate offers arm, build and the chain view, in that order, with their keys", () => {
  const items = actionBarItems(ctxWith());
  assert.deepEqual(items.map((i) => i.action), ["bar-arm", "bar-build", "tab"]);
  assert.equal(items[0].label, "Arm technique 1");
  assert.equal(items[0].keys, undefined);
  assert.equal(items[1].keys, "b");
  assert.equal(items[2].keys, "ctrl+2");
});

test("the bar targets techniques only, never an observed-fact step, and numbers them as the cards do", () => {
  const items = actionBarItems(ctxWith());
  // The fact is step index 0; the first technique is index 1, and it is the one armed and built.
  assert.equal(items[0].step, 1);
  assert.equal(items[1].step, 1);
  assert.equal(techniqueSteps({ steps: ctxWith().state.details.get(0).steps }).length, 2);
});

test("on the chain view, the view switch goes back to the candidate list instead", () => {
  const ctx = ctxWith();
  ctx.state.tab = "chain";
  const last = actionBarItems(ctx).at(-1);
  assert.equal(last.tab, "candidates");
  assert.equal(last.keys, "ctrl+1");
});

test("a candidate with no fire-offered step offers no arm", () => {
  const items = actionBarItems(ctxWith({ fireOffered: false }));
  assert.ok(!items.some((i) => i.action === "bar-arm"));
  assert.equal(firstArmableStep({ steps: [{ index: 0, risk_source: "backend", fire: { fire_offered: false } }] }), null);
});

test("once armed, the bar offers confirm and disarm, and no further arm", () => {
  const fire = { candidate: 0, step: 0, phase: "armed", expiresAt: Date.now() + 1000 };
  const items = actionBarItems(ctxWith({ fire }));
  assert.deepEqual(items.slice(0, 2).map((i) => i.action), ["fire-confirm", "fire-cancel"]);
  assert.ok(!items.some((i) => i.action === "bar-arm"));
  // Confirm has no keyboard key on purpose: a live command is never run by a single keypress.
  assert.equal(items[0].keys, undefined);
});

test("while a command runs, the bar offers no fire action", () => {
  const fire = { candidate: 0, step: 0, phase: "running" };
  const items = actionBarItems(ctxWith({ fire }));
  assert.ok(!items.some((i) => i.action.startsWith("fire-") || i.action === "bar-arm"));
});

test("after a successful fire the bar offers chain further on the c key", () => {
  const fire = { candidate: 0, step: 0, phase: "done", ok: true };
  const items = actionBarItems(ctxWith({ fire }));
  assert.equal(items[0].action, "chain-further");
  assert.equal(items[0].keys, "c");
});

test("a fire on a different candidate does not change this candidate's bar", () => {
  const fire = { candidate: 5, step: 0, phase: "armed", expiresAt: Date.now() + 1000 };
  const items = actionBarItems(ctxWith({ fire }));
  assert.equal(items[0].action, "bar-arm");
});

test("arming has no shortcut; build carries the b key the bar binds", () => {
  const html = actionBarHtml(ctxWith());
  assert.match(html, /data-action="bar-arm" data-step="1"/);
  assert.doesNotMatch(html, /data-shortcut="a"/);
  assert.match(html, /data-action="bar-build" data-step="1" data-shortcut="b"/);
  assert.match(html, /class="action-bar-wrap"><div class="action-bar" role="toolbar"/);
  assert.match(html, /<kbd class="keycap">B<\/kbd>/);
});
