// Facts: the loaded engagement's rows, plus the library's query DSL run against its graph.

import { esc, plural } from "../util.js";

const MAX_ROWS = 400;

// The row's `secret` is already the masked placeholder, computed by the backend. The raw value is
// in `revealed` only after the operator clicks Reveal secrets, and it is dropped again on Hide.
function secretCell(row, revealed) {
  const value = revealed.get(row.id);
  if (value !== undefined) return esc(value);
  return `<span class="secret masked" title="kept hidden. reveal secrets to show it.">${esc(row.secret)}</span>`;
}

function table(headers, rows, emptyText) {
  if (rows.length === 0) {
    return `<p class="muted" style="padding:14px 18px">${esc(emptyText)}</p>`;
  }
  const shown = rows.slice(0, MAX_ROWS);
  const more = rows.length > MAX_ROWS ? `<p class="faint" style="padding:8px 12px">showing ${MAX_ROWS} of ${rows.length} — the rest stay in the dossier</p>` : "";
  return `
    <div class="table-scroll">
      <table>
        <thead><tr>${headers.map((h) => `<th>${esc(h)}</th>`).join("")}</tr></thead>
        <tbody>${shown.map((r) => `<tr tabindex="0" data-peek="row">${r.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody>
      </table>
      ${more}
    </div>`;
}

function panel(title, count, body, extra = "") {
  return `
    <section class="panel">
      <div class="panel-head">
        <span class="panel-title">${esc(title)}</span>
        <span class="count-pill">${esc(count)}</span>
        <span class="spacer"></span>${extra}
      </div>
      ${body}
    </section>`;
}

function queryPanel(ctx) {
  const { state, session } = ctx;
  const examples = [
    "NODES WHERE kind = Credential",
    "NODES WHERE kind = Access",
    "NODES WHERE kind = Hypothetical",
  ];
  // Objective ids can carry a masked secret; a PATH example built from them would not run.
  if (session.from && session.to && !/•/.test(`${session.from}${session.to}`)) {
    examples.unshift(`PATH FROM ${session.from} TO ${session.to}`);
  }
  const exampleButtons = examples
    .map((q) => `<button class="example" type="button" data-action="example-query" data-query="${esc(q)}">${esc(q)}</button>`)
    .join("");

  let result = "";
  if (state.queryError) {
    result = `<p class="query-result err">${esc(state.queryError)}</p>`;
  } else if (state.queryResult) {
    const r = state.queryResult;
    const header = r.kind === "path"
      ? `trail found, effort ${r.cost.toFixed(2)}, ${plural(r.nodes.length, "node")}`
      : `${plural(r.nodes.length, "node")} of this kind on record`;
    const items = r.nodes.slice(0, 200).map((n, i) => `
      <div class="route" style="margin:0;grid-template-columns:auto 1fr">
        <span class="faint">${r.kind === "path" ? String(i + 1).padStart(2, "0") : "·"}</span>
        <span class="node">${esc(n.label)} <span class="faint">${esc(n.id)}</span></span>
      </div>`).join("");
    result = `<p class="query-result">${esc(header)}</p><div style="display:flex;flex-direction:column;gap:6px;max-height:180px;overflow:auto">${items}</div>`;
  }

  return `
    <section class="query-bar" aria-label="Ask the dossier">
      <input class="input" id="queryInput" type="text" spellcheck="false" autocomplete="off"
        value="${esc(state.queryDraft || state.query)}" placeholder="PATH FROM <id> TO <id>   or   NODES WHERE kind = <Kind>"
        data-draft="query" data-enter="run-query" aria-label="Query">
      <button class="btn primary" type="button" data-action="run-query">ask the dossier</button>
      <div class="examples">${exampleButtons}</div>
      ${result ? `<div style="width:100%">${result}</div>` : ""}
    </section>`;
}

export function render(ctx) {
  const { session, state } = ctx;
  const f = session.facts;
  const revealBtn = `<button class="btn small ghost" type="button" data-action="toggle-reveal">${state.reveal ? "hide secrets" : "reveal secrets"}</button>`;

  const targets = table(["id", "host"], f.targets.map((t) => [esc(t.id), esc(t.host)]), "no marks on record yet.");
  const services = table(
    ["host", "port", "proto", "service", "product", "version"],
    f.services.map((s) => [esc(s.target), esc(s.port), esc(s.proto), esc(s.canon), esc(s.product), esc(s.version)]),
    "no open doors on record yet.",
  );
  const creds = table(
    ["host", "principal", "secret", "kind", "port", "service"],
    f.credentials.map((c) => [esc(c.target), esc(c.principal), secretCell(c, state.revealed), esc(c.kind), esc(c.port ?? "-"), esc(c.service ?? "-")]),
    "no loot on record yet.",
  );
  const access = table(
    ["host", "principal", "level", "port", "service"],
    f.access_levels.map((a) => [esc(a.target), esc(a.principal), esc(a.level), esc(a.port ?? "-"), esc(a.service ?? "-")]),
    "no footholds on record yet.",
  );

  return `
    <div class="facts-layout">
      ${queryPanel(ctx)}
      <div class="facts-grid">
        ${panel("Marks", plural(f.targets.length, "target"), targets)}
        ${panel("Open doors", plural(f.services.length, "service"), services)}
        ${panel("Loot", plural(f.credentials.length, "credential"), creds, revealBtn)}
        ${panel("Footholds", plural(f.access_levels.length, "level"), access)}
      </div>
    </div>`;
}
