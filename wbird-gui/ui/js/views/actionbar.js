// The floating action bar: a pill at the foot of the selected candidate's panel, with the actions that
// apply to that candidate. Every action here is one the app already has: the buttons, the palette and the
// fire gate call the same functions. The bar only chooses which of them to show, and in what order.

import { esc, pad2 } from "../util.js";
import { keycapsHtml } from "../keys.js";
import { isTechnique } from "../fold.js";

/** The techniques of a candidate, in order. Observed-fact steps are not techniques and are never built or armed. */
export function techniqueSteps(detail) {
  return detail ? detail.steps.filter(isTechnique) : [];
}

/** The first technique the backend would offer to fire. The bar arms this one, and so does the palette. */
export function firstArmableStep(detail) {
  return techniqueSteps(detail).find((s) => s.fire?.fire_offered) ?? null;
}

/**
 * The actions for the selected candidate, in the order they are most useful. Each item names the
 * existing action it runs (`action`), and the key that runs it (`keys`) when it has one.
 */
export function actionBarItems(ctx) {
  const { session, state } = ctx;
  const detail = state.details.get(state.selected);
  if (!session || session.candidates.length === 0 || !detail || detail.index !== state.selected) return [];

  const f = state.fire && state.fire.candidate === detail.index ? state.fire : null;
  const items = [];
  if (f?.phase === "armed") {
    items.push({ label: "Confirm fire", action: "fire-confirm", tone: "danger" });
    items.push({ label: "Disarm", action: "fire-cancel", tone: "ghost" });
  } else if (f?.phase === "running") {
    // Nothing to offer while the command runs: its progress is in the fire block.
  } else if (f?.phase === "done" && f.ok) {
    items.push({ label: "Chain further", action: "chain-further", keys: "c", tone: "primary" });
  } else {
    const step = firstArmableStep(detail);
    // Arming has no key on purpose: it is the first deliberate step toward a live command, so it takes a click.
    if (step) items.push({ label: `Arm technique ${techniqueSteps(detail).indexOf(step) + 1}`, action: "bar-arm", step: step.index, tone: "danger" });
  }
  // Techniques are numbered the way their cards number them, so "technique 1" is the card marked 1.
  const techniques = techniqueSteps(detail);
  if (techniques.length) {
    const first = techniques[0];
    items.push({ label: "Build technique 1", action: "bar-build", step: first.index, keys: "b" });
  }
  // The view switch always goes to the other view, so the bar never offers the view it is already in.
  items.push(state.tab === "chain"
    ? { label: "Candidate list", action: "tab", tab: "candidates", keys: "ctrl+1" }
    : { label: "Chain view", action: "tab", tab: "chain", keys: "ctrl+2" });
  return items;
}

/** The bar's HTML, or "" when there is no selected candidate to act on. */
export function actionBarHtml(ctx) {
  const items = actionBarItems(ctx);
  if (items.length === 0) return "";
  const mac = ctx.state.env?.os === "macos";
  const buttons = items.map((it) => {
    const attrs = [
      `class="ab-btn${it.tone ? ` ${it.tone}` : ""}"`,
      'type="button"',
      `data-action="${it.action}"`,
      it.step !== undefined ? `data-step="${it.step}"` : "",
      it.tab ? `data-tab="${it.tab}"` : "",
      it.keys ? `data-shortcut="${esc(it.keys)}"` : "",
    ].filter(Boolean).join(" ");
    return `<button ${attrs}><span>${esc(it.label)}</span>${it.keys ? `<span class="ab-keys">${keycapsHtml(it.keys, mac)}</span>` : ""}</button>`;
  }).join("");
  const n = pad2(ctx.state.selected + 1);
  return `<div class="action-bar-wrap"><div class="action-bar" role="toolbar" aria-label="Actions for candidate #${n}">${buttons}</div></div>`;
}
