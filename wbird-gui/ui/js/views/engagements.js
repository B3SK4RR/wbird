// Engagements: every engagement in the store. Switching reloads the whole view for the chosen one.

import { esc, when, plural } from "../util.js";
import { openStoreForm } from "./common.js";

function card(e, i) {
  return `
    <article class="panel eng-card${e.active ? " active" : ""}" style="--i:${Math.min(i, 10)}">
      <div class="eng-head">
        <span class="eng-id">#${esc(e.id)}</span>
        ${e.active ? '<span class="badge accent"><span class="dot" style="width:6px;height:6px"></span>active</span>' : '<span class="badge">inactive</span>'}
      </div>
      <div class="eng-label">${e.label ? esc(e.label) : '<span class="faint">no label</span>'}</div>
      <div class="eng-meta">last touched ${esc(when(e.last_touched))}</div>
      <div class="eng-foot">
        <span class="faint" style="font-size:11px">${e.active ? "viewing now" : "load this engagement"}</span>
        <button class="btn small${e.active ? "" : " primary"}" type="button" data-action="switch-engagement" data-id="${esc(e.id)}"${e.active ? " disabled" : ""}>
          ${e.active ? "Viewing" : "Switch"}
        </button>
      </div>
    </article>`;
}

export function render(ctx) {
  const b = ctx.boot;
  const storeNote = `
    <section class="panel" style="padding:14px 16px;display:flex;flex-direction:column;gap:10px">
      <div style="display:flex;gap:10px;align-items:baseline;flex-wrap:wrap">
        <span class="panel-title">Fact store</span>
        <span class="faint" style="font-size:12px">Open a different store file, or pick an engagement below.</span>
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
        <div class="notice"><span class="glyph">i</span><span>This store predates engagements. Its whole file is loaded as one implicit engagement, so there is nothing to switch between.</span></div>
      </div>`;
  }

  if (b.engagements.length === 0) {
    return `
      <div style="display:flex;flex-direction:column;gap:14px;flex:1;min-height:0">
        ${storeNote}${banner}
        <div class="state"><div class="panel state-card">
          <div class="state-glyph">[ 0 ]</div>
          <h2>No engagements found</h2>
          <p>This store has no engagements yet. Amban records one once it runs against a scope.</p>
        </div></div>
      </div>`;
  }

  return `
    <div style="display:flex;flex-direction:column;gap:14px;flex:1;min-height:0">
      ${storeNote}${banner}
      <div style="display:flex;align-items:baseline;gap:10px">
        <span class="panel-title">${plural(b.engagements.length, "engagement")}</span>
        <span class="faint" style="font-size:12px">most recently touched first</span>
      </div>
      <div class="eng-layout">${b.engagements.map(card).join("")}</div>
    </div>`;
}
