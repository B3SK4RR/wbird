// Dispatch Log: the audit trail. Every command line built from a step, every refused fire, and every
// fired command with its real exit code and captured output. The records are appended to a file
// outside Amban's store, and this window has no control that removes or rewrites them.

import { esc, clock, plural } from "../util.js";

const KIND = {
  built: { label: "built", cls: "" },
  refused: { label: "refused", cls: "warn" },
  started: { label: "started", cls: "accent" },
  finished: { label: "succeeded", cls: "accent" },
  error: { label: "failed", cls: "danger" },
};

function where(e) {
  if (e.candidate == null) return "";
  return `candidate #${e.candidate + 1} · step ${e.step + 1}`;
}

function entry(e, i) {
  const kind = KIND[e.kind] ?? { label: e.kind, cls: "" };
  const hosts = e.hosts?.length ? e.hosts.join(", ") : "no host";
  const live = e.kind === "started" || e.kind === "finished" || e.kind === "error";
  // Red only for a record that stopped something: a refusal, a failure, or a fired command that exited non-zero.
  const bad = e.kind === "refused" || e.kind === "error" || (e.kind === "finished" && !e.ok);
  const tone = bad ? "err" : e.kind === "finished" ? "ok" : "";
  const cmd = e.command ? `<pre class="log-cmd">${esc(e.command)}</pre>` : "";
  const exit = e.exit_code != null ? `<span class="badge${e.ok ? " accent" : " danger"}">exit ${esc(e.exit_code)}</span>` : "";
  const pid = e.pid ? `<span class="faint">pid ${esc(e.pid)}</span>` : "";
  const streams = [
    e.stdout ? `<div class="stream"><span class="eyebrow">stdout</span><pre class="outcome ok">${esc(e.stdout)}</pre></div>` : "",
    e.stderr ? `<div class="stream"><span class="eyebrow">stderr</span><pre class="outcome err">${esc(e.stderr)}</pre></div>` : "",
  ].join("");
  return `
    <article class="log-entry${bad ? " err" : ""}${live ? " live" : ""}" style="--i:${Math.min(i, 10)}">
      <div class="log-head">
        <span class="time">${clock(e.at)}</span>
        <span class="badge ${kind.cls}">${esc(kind.label)}</span>
        <span class="ability">${esc(e.ability || "-")}</span>
        <span class="badge ${e.authorized ? "accent" : "warn"}" title="Whether every host was authorized in Amban at this moment">${e.authorized ? "authorized" : "not authorized"}</span>
        ${exit}
        ${pid}
        <span class="faint">${esc(hosts)}</span>
        <span class="spacer"></span>
        <span class="faint">${esc(where(e))}</span>
      </div>
      ${cmd}
      ${e.outcome ? `<pre class="outcome ${tone}" style="margin-top:10px">${esc(e.outcome)}</pre>` : ""}
      ${streams}
    </article>`;
}

export function render(ctx) {
  const log = ctx.state.log;
  const body = log.length === 0
    ? `<div class="state" style="padding:24px"><div class="muted">Nothing has been recorded yet. Build a command line, or arm and confirm a fire on an authorized technique.</div></div>`
    : log.map(entry).join("");
  return `
    <div class="log-layout">
      <div class="notice">
        <span class="glyph">i</span>
        <span>Every build, refusal and fire is appended to the audit log, newest first. Entries cannot be cleared or
        edited from this window. The log file is <b>WBIRD_AUDIT_LOG</b>, or <b>~/.local/share/wbird/dispatch-audit.jsonl</b> by default.</span>
      </div>
      <section class="panel" style="flex:1;display:flex;flex-direction:column;min-height:0;overflow:hidden">
        <div class="panel-head">
          <span class="panel-title">Audit log</span>
          <span class="count-pill">${plural(log.length, "record", "records")}</span>
          <span class="spacer"></span>
          <span class="faint">append-only</span>
        </div>
        <div class="log-list">${body}</div>
      </section>
    </div>`;
}
