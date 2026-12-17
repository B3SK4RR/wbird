// Engagements: every engagement in the store. Switching reloads the whole view for the chosen one.

import { esc, when, plural } from "../util.js";
import { openStoreForm } from "./common.js";

function card(e, i) {
  return `
    <article class="panel eng-card${e.active ? " active" : ""}" style="--i:${Math.min(i, 10)}">
      <div class="eng-head">
        <span class="eng-id">#${esc(e.id)}</span>
        ${e.active ? '<span class="badge accent"><span class="dot" style="width:6px;height:6px"></span>on the hunt</span>' : '<span class="badge">cold</span>'}
      </div>
      <div class="eng-label">${e.label ? esc(e.label) : '<span class="faint">unnamed hunt</span>'}</div>
      <div class="eng-meta">last on the trail ${esc(when(e.last_touched))}</div>
      <div class="eng-foot">
        <span class="faint" style="font-size:11px">${e.active ? "on this hunt now" : "pick up this hunt"}</span>
        <button class="btn small${e.active ? "" : " primary"}" type="button" data-action="switch-engagement" data-id="${esc(e.id)}"${e.active ? " disabled" : ""}>
          ${e.active ? "tracking" : "switch"}
        </button>
      </div>
    </article>`;
}

export function render(ctx) {
  const b = ctx.boot;
  const storeNote = `
    <section class="panel" style="padding:14px 16px;display:flex;flex-direction:column;gap:10px">
      <div style="display:flex;gap:10px;align-items:baseline;flex-wrap:wrap">
        <span class="panel-title">the dossier file</span>
        <span class="faint" style="font-size:12px">open a different store file, or pick a hunt below.</span>
      </div>
      ${openStoreForm(b.store.path, ctx.state.storeDraft)}
    </section>`;

  const banner = b.error
    ? `<div class="notice" style="background:var(--danger-soft);border-color:rgba(255,107,122,.4)"><span class="glyph" style="color:var(--danger)">!</span><span>${esc(b.error)}</span></div>`
    : "";

  if (b.legacy) {
    return `
      <div style="display:flex;flex-direction:column;gap:14px;flex:1;min-height:0">
        ${storeNote}${banner}
        <div class="notice"><span class="glyph">i</span><span>this store is older than hunts. the whole file loads as one hunt, so there is nothing to switch between.</span></div>
      </div>`;
  }

  if (b.engagements.length === 0) {
    return `
      <div style="display:flex;flex-direction:column;gap:14px;flex:1;min-height:0">
        ${storeNote}${banner}
        <div class="state"><div class="panel state-card">
          <div class="state-glyph">[ 0 ]</div>
          <h2>no hunts found</h2>
          <p>nothing on record yet. Amban logs a hunt once it runs against a scope.</p>
        </div></div>
      </div>`;
  }

  return `
    <div style="display:flex;flex-direction:column;gap:14px;flex:1;min-height:0">
      ${storeNote}${banner}
      <div style="display:flex;align-items:baseline;gap:10px">
        <span class="panel-title">${plural(b.engagements.length, "hunt")}</span>
        <span class="faint" style="font-size:12px">freshest trail first</span>
      </div>
      <div class="eng-layout">${b.engagements.map(card).join("")}</div>
    </div>`;
}
