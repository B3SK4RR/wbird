// Chain: the selected candidate as a timeline, from the start node to the objective, plus what
// every candidate has in common. Node labels are the library's derivation text.

import { esc, num, pad2, plural } from "../util.js";
import { emptyPanel } from "./common.js";
import { chainLoadingSkeleton } from "./skeleton.js";
import { actionBarHtml } from "./actionbar.js";

function node(label, sub, i, kind) {
  return `
    <div class="tl-node" style="--i:${Math.min(i, 12)}">
      <div class="tl-rail"><span class="tl-dot ${kind}"></span><span class="tl-line"></span></div>
      <div>
        <div class="tl-label">${esc(label)}</div>
        <div class="tl-sub">${esc(sub)}</div>
      </div>
    </div>`;
}

function edge(step, i) {
  const backend = step.backend_name ? esc(step.backend_name) : "seen on the trail";
  return `
    <div class="tl-node" style="--i:${Math.min(i, 12)}">
      <div class="tl-rail"><span class="tl-line${step.choke ? " choke" : ""}"></span></div>
      <div class="tl-edge${step.choke ? " choke" : ""}">
        <div class="tl-edge-top">
          <span class="ability">${esc(step.ability)}</span>
          <span class="badge${step.backend_name ? " accent" : ""}">${backend}</span>
          ${step.choke ? '<span class="badge accent">every route</span>' : ""}
        </div>
        <div class="tl-edge-metrics">
          <span>effort ${num(step.cost)}</span>
          <span>noise ${num(step.detection_risk)}</span>
          <span>can undo ${num(step.reversibility)}</span>
        </div>
      </div>
    </div>`;
}

export function render(ctx) {
  const { session, state } = ctx;
  if (session.candidates.length === 0) {
    return `<div class="chain-layout">${emptyPanel("The route", session.note || "no route to walk — the trail's gone cold.")}</div>`;
  }
  const detail = state.details.get(state.selected);
  if (!detail || detail.index !== state.selected) {
    return chainLoadingSkeleton();
  }

  const rows = [];
  const steps = detail.steps;
  steps.forEach((step, i) => {
    if (i === 0) rows.push(node(step.from_label, step.from, 0, "start"));
    rows.push(edge(step, rows.length));
    const last = i === steps.length - 1;
    rows.push(node(step.to_label, step.to, rows.length, last ? "goal" : ""));
  });

  const summary = session.candidates[detail.index];
  const shared = session.choke_points;
  const bar = actionBarHtml(ctx);
  const sharedBody = session.candidates.length < 2
    ? `<p class="overlap-note">only one way in on the table, so nothing to compare it against.</p>`
    : shared.length === 0
      ? `<p class="overlap-note">no single move shows up on every way in.</p>`
      : `<div class="shared-list">${shared.map((c) => `<div class="shared-item"><b>${esc(c.ability)}</b>  ${esc(c.from)}  →  ${esc(c.to)}</div>`).join("")}</div>`;

  return `
    <div class="chain-layout">
      <section class="panel chain-main${bar ? " has-bar" : ""}" style="display:flex;flex-direction:column;min-height:0;overflow:hidden">
        <div class="panel-head">
          <div class="detail-title">
            <h2>way in #${pad2(detail.index + 1)}</h2>
            ${detail.pareto ? '<span class="badge accent"><span class="pareto-mark">◆</span> the creed\'s pick</span>' : '<span class="badge">beaten</span>'}
            <span class="faint">${plural(steps.length, "move")}</span>
          </div>
          <span class="spacer"></span>
        </div>
        <div class="timeline-scroll">
          <div class="timeline">${rows.join("")}</div>
        </div>
        ${bar}
      </section>
      <div class="side-stack">
        <section class="panel">
          <div class="panel-head"><span class="panel-title">the damage</span></div>
          <div class="big-number">${num(detail.total_cost)}</div>
          <div class="overlap-note">total effort · noise ${num(detail.total_detection_risk)} · can undo ${num(detail.min_reversibility)}</div>
          <div class="overlap-note" style="padding-bottom:16px">${esc(summary.chain.join("  →  "))}</div>
        </section>
        <section class="panel" style="display:flex;flex-direction:column;min-height:0">
          <div class="panel-head"><span class="panel-title">on every way in</span></div>
          ${sharedBody}
        </section>
      </div>
    </div>`;
}
