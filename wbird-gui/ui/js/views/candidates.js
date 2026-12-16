// Candidates: a sortable list on the left, the full explanation of the selected chain on the right.
// Pareto-front candidates carry a diamond mark. Every value shown is from the wbird library.

import { esc, num, pct, pad2, plural } from "../util.js";
import { emptyPanel } from "./common.js";

const SORTS = [
  ["cost", "Cost"],
  ["risk", "Detection"],
  ["rev", "Reversibility"],
];

const CAPS = [
  ["default", "50 (default)"],
  ["25", "25"],
  ["200", "200"],
  ["all", "all"],
];

function visibleCandidates(session, state) {
  let list = session.candidates.slice();
  if (state.paretoOnly) list = list.filter((c) => c.pareto);
  const key = {
    cost: (c) => c.total_cost,
    risk: (c) => c.total_detection_risk,
    rev: (c) => -c.min_reversibility,
  }[state.sort] ?? ((c) => c.total_cost);
  list.sort((a, b) => key(a) - key(b) || a.index - b.index);
  return list;
}

function optionList(options, selected) {
  return options.map(([v, label]) => `<option value="${v}"${v === selected ? " selected" : ""}>${esc(label)}</option>`).join("");
}

function toolbar(ctx, shown, total) {
  const { state, session } = ctx;
  return `
    <section class="cand-toolbar" aria-label="Objective and filters">
      <div class="field">
        <label for="fromInput">From</label>
        <input id="fromInput" class="input" type="text" spellcheck="false" autocomplete="off"
          value="${esc(state.draftFrom)}" placeholder="${esc(session.from ?? "start node")}"
          data-draft="from" data-enter="regenerate">
      </div>
      <div class="field">
        <label for="toInput">To</label>
        <input id="toInput" class="input" type="text" spellcheck="false" autocomplete="off"
          value="${esc(state.draftTo)}" placeholder="${esc(session.to ?? "objective node")}"
          data-draft="to" data-enter="regenerate">
      </div>
      <button class="btn primary" type="button" data-action="regenerate">Regenerate</button>
      <span class="toolbar-sep" aria-hidden="true"></span>
      <div class="field">
        <label for="sortSel">Sort</label>
        <select id="sortSel" class="select" data-change="sort">${optionList(SORTS, state.sort)}</select>
      </div>
      <div class="field">
        <label for="capSel">Cap</label>
        <select id="capSel" class="select" data-change="cap">${optionList(CAPS, state.cap)}</select>
      </div>
      <label class="toggle"><input type="checkbox" data-change="pareto"${state.paretoOnly ? " checked" : ""}> Pareto front only</label>
      <span class="toolbar-spacer"></span>
      <span class="panel-meta">${shown} of ${plural(total, "candidate")}</span>
    </section>`;
}

function row(c, i, maxCost, maxRisk, minCost, selected) {
  const cheapest = c.total_cost === minCost;
  const risky = maxRisk > 0 && c.total_detection_risk / maxRisk >= 0.75;
  return `
    <button class="cand-row" type="button" role="option" aria-selected="${selected ? "true" : "false"}"
      data-action="select" data-index="${c.index}" style="--i:${Math.min(i, 14)}">
      <span class="idx">
        <span class="pareto-mark"${c.pareto ? ' title="On the Pareto front"' : ' style="opacity:0" aria-hidden="true"'}>◆</span>
        #${pad2(c.index + 1)}
      </span>
      <span class="chain">
        <span class="chain-text">${esc(c.abilities.join(" → ") || "(no steps)")}</span>
        <span class="chain-sub">${esc(c.chain.join(" → "))}</span>
      </span>
      <span class="num${cheapest ? " best" : ""}">${num(c.total_cost)}
        <span class="meter"><i style="width:${pct(c.total_cost, maxCost)}%"></i></span></span>
      <span class="num${risky ? " hot" : ""}">${num(c.total_detection_risk)}
        <span class="meter warn"><i style="width:${pct(c.total_detection_risk, maxRisk)}%"></i></span></span>
      <span class="num">${num(c.min_reversibility)}
        <span class="meter"><i style="width:${Math.round(c.min_reversibility * 100)}%"></i></span></span>
    </button>`;
}

function listPanel(ctx, shown) {
  const { session, state } = ctx;
  const all = session.candidates;
  const maxCost = Math.max(0, ...all.map((c) => c.total_cost));
  const maxRisk = Math.max(0, ...all.map((c) => c.total_detection_risk));
  const minCost = Math.min(...all.map((c) => c.total_cost));
  let body;
  if (shown.length === 0) {
    const msg = all.length === 0 ? "Nothing to rank yet. See the reason in the detail pane." : "No candidate matches the Pareto filter.";
    body = `<p class="muted" style="padding:14px 10px">${esc(msg)}</p>`;
  } else {
    body = shown.map((c, i) => row(c, i, maxCost, maxRisk, minCost, c.index === state.selected)).join("");
  }
  return `
    <div class="panel list-panel">
      <div class="list-head" role="presentation">
        <span></span><span>chain</span><span class="num">cost</span><span class="num">risk</span><span class="num">rev</span>
      </div>
      <div class="cand-list" role="listbox" aria-label="Candidates">${body}</div>
    </div>`;
}

function stat(label, value, hint) {
  return `<div class="stat"><div class="eyebrow">${esc(label)}</div><div class="value">${value}</div><div class="hint">${esc(hint)}</div></div>`;
}

function derivationText(step) {
  const from = step.from_derivation ?? "(no fact label recorded)";
  const to = step.to_derivation ?? "(no fact label recorded)";
  return `from: ${from}\nto:   ${to}`;
}

function stepCard(step, i, ctx, detail) {
  const outcomes = ctx.state.log.filter((e) => e.candidate === detail.index && e.step === step.index);
  const last = outcomes[outcomes.length - 1];
  const backendBadge = step.backend_name
    ? `<span class="badge accent" title="Backend that builds this step's command">${esc(step.backend_name)}</span>`
    : `<span class="badge" title="Edge that restates an observed fact">observed fact</span>`;
  const riskBadge = step.risk_source === "backend"
    ? `<span class="badge" title="${esc(step.risk_source_text)}">risk: backend</span>`
    : `<span class="badge warn" title="${esc(step.risk_source_text)}">risk: generic bucket</span>`;
  const fields = step.editable_fields.map((f) => `
      <div class="editor-row">
        <span>${esc(f)}</span>
        <input class="input" type="text" spellcheck="false" autocomplete="off" aria-label="${esc(f)} for step ${step.index + 1}"
          value="${esc(step.params[f] ?? "")}" data-enter="save-field">
        <button class="btn small" type="button" data-action="save-field" data-field="${esc(f)}">Save</button>
      </div>`).join("");

  return `
    <article class="step${step.choke ? " choke" : ""}" data-step="${step.index}" style="--i:${Math.min(i, 10)}">
      <span class="step-no">${step.index + 1}</span>
      <div class="step-head">
        <span class="ability">${esc(step.ability)}</span>
        ${backendBadge}
        ${riskBadge}
        ${step.choke ? '<span class="badge accent">shared by every candidate</span>' : ""}
      </div>
      <div class="route">
        <span class="arrow">from</span>
        <span class="node">${esc(step.from_label)}<br><span class="faint">${esc(step.from)}</span></span>
        <span class="arrow">to</span>
        <span class="node">${esc(step.to_label)}<br><span class="faint">${esc(step.to)}</span></span>
      </div>
      <div class="step-metrics">
        <span>cost <b>${num(step.cost)}</b></span>
        <span>detection <b>${num(step.detection_risk)}</b></span>
        <span>reversibility <b>${num(step.reversibility)}</b></span>
      </div>
      <p class="rationale">${esc(step.rationale)}</p>
      <pre class="derivation">${esc(derivationText(step))}</pre>

      <div class="editor" aria-label="Edit step ${step.index + 1}">
        <div class="editor-row">
          <span>ability</span>
          <input class="input" type="text" spellcheck="false" autocomplete="off" aria-label="ability for step ${step.index + 1}"
            value="${esc(step.ability)}" data-enter="save-field">
          <button class="btn small" type="button" data-action="save-field" data-field="ability">Save</button>
        </div>
        ${fields}
        <div class="editor-actions">
          <button class="btn primary small" type="button" data-action="dispatch">Build command line</button>
          <span class="faint">Builds the command only. Nothing is executed.</span>
        </div>
        ${last ? `<pre class="outcome ${last.ok ? "ok" : "err"}">${esc(last.outcome)}</pre>` : ""}
      </div>
    </article>`;
}

export function detailHtml(ctx) {
  const { session, state } = ctx;
  const detail = state.details.get(state.selected);
  if (session.candidates.length === 0) {
    return emptyPanel("Candidate detail", session.note || "No candidates to explain.");
  }
  if (!detail || detail.index !== state.selected) {
    return emptyPanel("Candidate detail", "Loading this candidate...");
  }
  const summary = session.candidates[detail.index];
  const head = `
    <div class="panel-head">
      <div class="detail-title">
        <h2>candidate #${pad2(detail.index + 1)}</h2>
        ${detail.pareto ? '<span class="badge accent"><span class="pareto-mark">◆</span> Pareto front</span>' : '<span class="badge">dominated</span>'}
        <span class="faint">${plural(detail.steps.length, "step")}</span>
      </div>
      <span class="spacer"></span>
      <span class="panel-meta">${esc(summary.chain.join("  →  "))}</span>
    </div>`;
  const stats = `
    <div class="stat-row">
      ${stat("Total cost", num(detail.total_cost), "sum of step costs")}
      ${stat("Detection risk", num(detail.total_detection_risk), "sum across steps")}
      ${stat("Reversibility", num(detail.min_reversibility), "weakest step (minimum)")}
    </div>`;
  const steps = detail.steps.map((s, i) => stepCard(s, i, ctx, detail)).join("");
  return `${head}<div class="detail-scroll detail-enter">${stats}<div class="steps">${steps}</div></div>`;
}

export function render(ctx) {
  const { session, state } = ctx;
  const shown = session.candidates.length ? visibleCandidates(session, state) : [];
  return `
    ${toolbar(ctx, shown.length, session.candidates.length)}
    <section class="master-detail">
      ${listPanel(ctx, shown)}
      <div class="panel detail-panel" id="detailPanel">${detailHtml(ctx)}</div>
    </section>`;
}
