// Candidates: a sortable list on the left, the full explanation of the selected chain on the right.
// Each real technique is one card. Observed facts are folded into the technique they lead to, as
// a "found via" line, so a chain reads as the actions an operator would take. Every value shown is
// from the wbird library, and the fire state comes from the Rust gate, never from this file.

import { esc, num, pct, pad2, plural } from "../util.js";
import { emptyPanel } from "./common.js";
import { groupSteps, contextPhrase } from "../fold.js";
import { detailSkeleton } from "./skeleton.js";
import { actionBarHtml } from "./actionbar.js";

const SORTS = [
  ["cost", "Cost"],
  ["risk", "Detection"],
  ["rev", "Reversibility"],
  ["blast", "Blast radius"],
];

/** The badge class for a blast-radius label: quiet stays neutral, noticeable warns, loud is red. */
function blastBadgeClass(label) {
  return { noticeable: "warn", loud: "danger" }[label] ?? "";
}

const BLAST_TITLE = "How far this action could reach beyond its intended target if it goes wrong: a service crash, an account lockout, or a real third party such as a phishing recipient. 0 is contained, 1 is far-reaching.";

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
    blast: (c) => c.total_blast_radius,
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

/** Shown above the list when this view was started from a step whose output was recorded in the store. */
function groundedBanner(session) {
  if (!session.grounded) return "";
  const g = session.grounded;
  const facts = g.recorded.map((r) => `<b>${esc(r)}</b>`).join(", ");
  return `
    <div class="notice assumed-banner" role="status">
      <span class="glyph">→</span>
      <span>continuing from: <b>${esc(g.ability)}</b> reached <b>${esc(g.from_label)}</b>. Its output was read back and
        recorded in the store: ${facts}. These candidates are reloaded from the store, so they reflect those facts.</span>
    </div>`;
}

/** Shown above the list when this view was started from a step that is assumed to have worked. */
function assumedBanner(session) {
  if (!session.assumed) return "";
  const a = session.assumed;
  return `
    <div class="notice assumed-banner" role="status">
      <span class="glyph">→</span>
      <span>continuing from: <b>${esc(a.ability)}</b> reached <b>${esc(a.to_label)}</b>, <b>assuming success</b>.
        Its output was not read back into facts, so these candidates still reflect only what Amban recorded.</span>
    </div>`;
}

/** A row's identity: its chain. The same chain keeps its identity across sorts and regenerations. */
function rowKey(c, seen) {
  const base = `${c.chain.join(">")}|${c.abilities.join(">")}`;
  const n = (seen.get(base) ?? 0) + 1;
  seen.set(base, n);
  return n === 1 ? base : `${base}#${n}`;
}

function row(c, i, maxCost, maxRisk, maxBlast, minCost, selected, key) {
  const cheapest = c.total_cost === minCost;
  const risky = maxRisk > 0 && c.total_detection_risk / maxRisk >= 0.75;
  const headline = c.techniques.length ? c.techniques.join(" → ") : "(no techniques)";
  return `
    <button class="cand-row spot" type="button" role="option" aria-selected="${selected ? "true" : "false"}"
      data-action="select" data-index="${c.index}" data-key="${esc(key)}" data-keys="space" data-peek="candidate">
      <span class="idx">
        <span class="pareto-mark"${c.pareto ? ' title="On the Pareto front"' : ' style="opacity:0" aria-hidden="true"'}>◆</span>
        #${pad2(c.index + 1)}
      </span>
      <span class="chain">
        <span class="chain-text">${esc(headline)}</span>
        <span class="chain-sub">${esc(c.chain.join(" → "))}</span>
      </span>
      <span class="num${cheapest ? " best" : ""}">${num(c.total_cost)}
        <span class="meter"><i style="width:${pct(c.total_cost, maxCost)}%"></i></span></span>
      <span class="num${risky ? " hot" : ""}">${num(c.total_detection_risk)}
        <span class="meter warn"><i style="width:${pct(c.total_detection_risk, maxRisk)}%"></i></span></span>
      <span class="num">${num(c.min_reversibility)}
        <span class="meter"><i style="width:${Math.round(c.min_reversibility * 100)}%"></i></span></span>
      <span class="num${c.blast_label === "loud" ? " hot" : ""}" title="${esc(BLAST_TITLE)}">${num(c.total_blast_radius)}
        <span class="badge ${blastBadgeClass(c.blast_label)}">${esc(c.blast_label)}</span></span>
    </button>`;
}

function listPanel(ctx, shown) {
  const { session, state } = ctx;
  const all = session.candidates;
  const maxCost = Math.max(0, ...all.map((c) => c.total_cost));
  const maxRisk = Math.max(0, ...all.map((c) => c.total_detection_risk));
  const maxBlast = Math.max(0, ...all.map((c) => c.total_blast_radius));
  const minCost = Math.min(...all.map((c) => c.total_cost));
  let body;
  if (shown.length === 0) {
    const msg = all.length === 0 ? "Nothing to rank yet. See the reason in the detail pane." : "No candidate matches the Pareto filter.";
    body = `<p class="muted" style="padding:14px 10px">${esc(msg)}</p>`;
  } else {
    const seen = new Map();
    body = shown.map((c, i) => row(c, i, maxCost, maxRisk, maxBlast, minCost, c.index === state.selected, rowKey(c, seen))).join("");
  }
  return `
    <div class="panel list-panel">
      <div class="list-head" role="presentation">
        <span></span><span>techniques</span><span class="num">cost</span><span class="num">risk</span><span class="num">rev</span><span class="num">blast</span>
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

/** The live fire control for one technique. What it shows is decided by the backend gate and this
 *  candidate's armed state; the frontend only renders it. */
function fireBlock(step, detail, ctx) {
  const gate = step.fire;
  const f = ctx.state.fire;
  const here = f && f.candidate === detail.index && f.step === step.index ? f : null;

  if (!gate.fire_offered) {
    return `
      <div class="fire dry" role="note">
        <span class="badge">dry run only</span>
        <span class="faint">${esc(gate.reason)}</span>
      </div>`;
  }

  const hosts = esc(gate.hosts.join(", "));
  if (!here) {
    return `
      <div class="fire ready">
        <button class="btn danger small" type="button" data-action="fire-arm">Arm live fire</button>
        <span class="faint">${hosts} ${gate.hosts.length > 1 ? "are" : "is"} authorized in Amban. Arming shows the exact command. Nothing runs until you confirm.</span>
      </div>`;
  }

  if (here.phase === "armed") {
    return `
      <div class="fire armed" data-fire-state="armed">
        <div class="fire-head">
          <span class="badge warn">armed</span>
          <span class="faint">Authorized: ${hosts}</span>
          <span class="spacer"></span>
          <span class="faint" data-fire-expiry>expires in ${Math.max(0, Math.ceil((here.expiresAt - Date.now()) / 1000))}s</span>
        </div>
        <pre class="fire-cmd">${esc(here.command)}</pre>
        <div class="fire-actions">
          <button class="btn danger" type="button" data-action="fire-confirm">Confirm fire</button>
          <button class="btn ghost small" type="button" data-action="fire-cancel">Disarm</button>
          <span class="faint">Confirming runs exactly this command, once.</span>
        </div>
      </div>`;
  }

  if (here.phase === "running") {
    return `
      <div class="fire running" data-fire-state="running">
        <div class="fire-head">
          <span class="pulse-dot" aria-hidden="true"></span>
          <span class="running-label">running</span>
          <span class="faint" data-fire-pid>${here.pid ? `pid ${here.pid}` : "starting…"}</span>
          <span class="spacer"></span>
          <span class="faint tabular" data-fire-elapsed>0.0s</span>
        </div>
        <pre class="fire-cmd">${esc(here.command)}</pre>
        <div class="sweep" aria-hidden="true"><i></i></div>
      </div>`;
  }

  if (here.phase === "done") {
    const r = here.result;
    const ok = here.ok;
    return `
      <div class="fire result ${ok ? "ok" : "err"}" data-fire-state="${ok ? "ok" : "failed"}">
        <div class="fire-head">
          <span class="verdict-mark ${ok ? "ok" : "err"}" aria-hidden="true">${ok ? "✓" : "✕"}</span>
          <span class="badge ${ok ? "accent" : "danger"}">${ok ? "succeeded" : "failed"}</span>
          <span class="faint">${esc(r.outcome)}</span>
        </div>
        ${here.note ? `<p class="faint fire-note">${esc(here.note)}</p>` : ""}
        <pre class="fire-cmd">${esc(here.command)}</pre>
        ${r.stdout ? `<div class="stream"><span class="eyebrow">stdout</span><pre class="outcome ok">${esc(r.stdout)}</pre></div>` : ""}
        ${r.stderr ? `<div class="stream"><span class="eyebrow">stderr</span><pre class="outcome err">${esc(r.stderr)}</pre></div>` : ""}
        <div class="fire-actions">
          ${ok ? `<button class="btn primary" type="button" data-action="chain-further">Chain further from here</button>` : ""}
          <button class="btn ghost small" type="button" data-action="fire-dismiss">Dismiss</button>
          ${ok ? `<span class="faint">${here.recorded?.length ? "Continues from this step's destination, reloaded from the facts its output recorded." : "Continues from this step's destination, assuming it worked."}</span>` : ""}
        </div>
      </div>`;
  }

  // refused: the arm or confirm was refused by the gate; the reason is shown and recorded in the log.
  return `
    <div class="fire dry" role="note" data-fire-state="refused">
      <span class="badge danger">refused</span>
      <span class="faint">${esc(here.reason)}</span>
      <button class="btn ghost small" type="button" data-action="fire-dismiss">Dismiss</button>
    </div>`;
}

function techniqueCard(step, ordinal, i, ctx, detail, context) {
  const outcomes = ctx.state.log.filter((e) => e.candidate === detail.index && e.step === step.index && (e.kind === "built" || e.kind === "error"));
  const last = outcomes[0];
  const backendBadge = `<span class="badge accent" title="Backend that builds this step's command">${esc(step.backend_name)}</span>`;
  const riskBadge = `<span class="badge" title="${esc(step.risk_source_text)}">risk: backend</span>`;
  const blastTag = `<span class="badge ${blastBadgeClass(step.blast_label)}" title="${esc(BLAST_TITLE)}">blast: ${esc(step.blast_label)}</span>`;
  const foundVia = context.length
    ? `<div class="found-via"><span class="found-via-label">found via</span> ${context.map((s) => esc(contextPhrase(s))).join(" · ")}</div>`
    : "";
  const fields = step.editable_fields.map((f) => `
      <div class="editor-row">
        <span>${esc(f)}</span>
        <input class="input" type="text" spellcheck="false" autocomplete="off" aria-label="${esc(f)} for technique ${ordinal}"
          value="${esc(step.params[f] ?? "")}" data-enter="save-field">
        <button class="btn small" type="button" data-action="save-field" data-field="${esc(f)}">Save</button>
      </div>`).join("");

  return `
    <article class="step${step.choke ? " choke" : ""}" data-step="${step.index}" style="--i:${Math.min(i, 10)}">
      <span class="step-no">${ordinal}</span>
      <div class="step-head">
        <span class="ability">${esc(step.ability)}</span>
        ${backendBadge}
        ${riskBadge}
        ${blastTag}
        ${step.choke ? '<span class="badge accent">shared by every candidate</span>' : ""}
      </div>
      ${foundVia}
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
        <span title="${esc(BLAST_TITLE)}">blast radius <b>${num(step.blast_radius)}</b> <span class="badge ${blastBadgeClass(step.blast_label)}">${esc(step.blast_label)}</span></span>
      </div>
      <p class="rationale">${esc(step.rationale)}</p>
      <pre class="derivation">${esc(derivationText(step))}</pre>

      ${ctx.readOnly ? "" : fireBlock(step, detail, ctx)}

      ${ctx.readOnly ? "" : `<div class="editor" aria-label="Edit technique ${ordinal}">
        <div class="editor-row">
          <span>ability</span>
          <input class="input" type="text" spellcheck="false" autocomplete="off" aria-label="ability for technique ${ordinal}"
            value="${esc(step.ability)}" data-enter="save-field">
          <button class="btn small" type="button" data-action="save-field" data-field="ability">Save</button>
        </div>
        ${fields}
        <div class="editor-actions">
          <button class="btn primary small" type="button" data-action="dispatch">Build command line</button>
          <span class="faint">Builds the command only. Nothing is executed.</span>
        </div>
        ${last ? `<pre class="outcome ${last.ok ? "ok" : "err"}">${esc(last.outcome)}</pre>` : ""}
      </div>`}
    </article>`;
}

/** Observed facts after the last technique, listed compactly so none are silently dropped. */
function trailingBlock(trailing) {
  if (trailing.length === 0) return "";
  const items = trailing.map((s) => `<li>${esc(contextPhrase(s))}</li>`).join("");
  return `<div class="observed-tail"><div class="eyebrow">observed facts with no technique after them</div><ul>${items}</ul></div>`;
}

function stepsHtml(detail, ctx) {
  const { groups, trailing } = groupSteps(detail.steps);
  if (groups.length === 0 && trailing.length === 0) {
    return `<p class="muted">This chain has no steps.</p>`;
  }
  const cards = groups.map((g, i) => techniqueCard(g.technique, i + 1, i, ctx, detail, g.context)).join("");
  const empty = groups.length === 0
    ? `<p class="muted">This chain is only observed facts and names no technique, so there is nothing to fire.</p>`
    : "";
  return `${cards}${empty}${trailingBlock(trailing)}`;
}

/**
 * The full explanation of the selected candidate. With `ctx.readOnly` set (the quick-look peek), the
 * same rendering is produced without the controls that act on the candidate: no fire block, no editor.
 */
export function detailHtml(ctx) {
  const { session, state } = ctx;
  const detail = state.details.get(state.selected);
  if (session.candidates.length === 0) {
    return emptyPanel("Candidate detail", session.note || "No candidates to explain.");
  }
  if (!detail || detail.index !== state.selected) {
    return detailSkeleton();
  }
  const summary = session.candidates[detail.index];
  const head = `
    <div class="panel-head">
      <div class="detail-title">
        <h2>candidate #${pad2(detail.index + 1)}</h2>
        ${detail.pareto ? '<span class="badge accent"><span class="pareto-mark">◆</span> Pareto front</span>' : '<span class="badge">dominated</span>'}
        <span class="faint">${plural(summary.techniques.length, "technique")}</span>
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
  return `${head}<div class="detail-scroll detail-enter">${stats}<div class="steps">${stepsHtml(detail, ctx)}</div></div>`;
}

/** The detail panel, with the floating action bar at its foot when there is a selected candidate. */
function detailPanelHtml(ctx) {
  const bar = actionBarHtml(ctx);
  return `<div class="panel detail-panel${bar ? " has-bar" : ""}" id="detailPanel">${detailHtml(ctx)}${bar}</div>`;
}

export function render(ctx) {
  const { session, state } = ctx;
  const shown = session.candidates.length ? visibleCandidates(session, state) : [];
  return `
    ${toolbar(ctx, shown.length, session.candidates.length)}
    ${groundedBanner(session)}
    ${assumedBanner(session)}
    <section class="master-detail">
      ${listPanel(ctx, shown)}
      ${detailPanelHtml(ctx)}
    </section>`;
}
