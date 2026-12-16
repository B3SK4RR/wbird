// Dispatch Log: every command line built from this session's steps, newest first. Dispatch in
// wbird assembles the command from a backend and its parameters. It never runs it.

import { esc, clock, plural } from "../util.js";

function entry(e, i) {
  return `
    <article class="log-entry${e.ok ? "" : " err"}" style="--i:${Math.min(i, 10)}">
      <div class="log-head">
        <span class="time">${clock(e.at)}</span>
        <span class="badge ${e.ok ? "accent" : "danger"}">${e.ok ? "built" : "error"}</span>
        <span class="ability">${esc(e.ability)}</span>
        <span class="faint">candidate #${e.candidate + 1} · step ${e.step + 1}</span>
      </div>
      <pre class="outcome ${e.ok ? "ok" : "err"}" style="margin-top:10px">${esc(e.outcome)}</pre>
    </article>`;
}

export function render(ctx) {
  const log = ctx.state.log;
  const ordered = log.slice().reverse();
  const body = ordered.length === 0
    ? `<div class="state" style="padding:24px"><div class="muted">Nothing has been built yet. Open a candidate, then choose <b>Build command line</b> on one of its steps.</div></div>`
    : ordered.map(entry).join("");
  return `
    <div class="log-layout">
      <div class="notice">
        <span class="glyph">i</span>
        <span>Dispatch builds the real command line for a step from its backend and the parameters you edited.
        <b>Nothing is executed from this window.</b> The log covers the engagement loaded in this view, and
        switching engagements starts a new one.</span>
      </div>
      <section class="panel" style="flex:1;display:flex;flex-direction:column;min-height:0;overflow:hidden">
        <div class="panel-head">
          <span class="panel-title">Session log</span>
          <span class="count-pill">${plural(log.length, "entry", "entries")}</span>
          <span class="spacer"></span>
          <button class="btn small ghost danger" type="button" data-action="clear-log" ${log.length ? "" : "disabled"}>Clear log</button>
        </div>
        <div class="log-list">${body}</div>
      </section>
    </div>`;
}
