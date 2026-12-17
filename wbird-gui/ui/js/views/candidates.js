// Ways in: interchangeable tools are folded into one path, so the list shows attack *routes*, not
// every tool combination. Each move shows the creed's pick with the other tools one tap away; the
// expert numbers and the editor stay available but out of the way. Every value is from the wbird
// library and the fire state from the Rust gate — this file only arranges them.

import { esc, num, pct, pad2, plural } from "../util.js";
import { emptyPanel } from "./common.js";
import { groupSteps, contextPhrase } from "../fold.js";
import { detailSkeleton } from "./skeleton.js";
import { actionBarHtml } from "./actionbar.js";

const BLAST_TITLE = "How far this move could reach beyond its target if it goes wrong — a crash, a lockout, a real phishing recipient. 0 is contained, 1 is far-reaching.";

const SORTS = [["cost", "Effort"], ["risk", "Noise"], ["rev", "Can undo"], ["blast", "Collateral"], ["exploited", "Actively exploited"], ["epss", "Probability"], ["cve", "Newest CVE"]];
const CAPS = [["default", "50 (default)"], ["25", "25"], ["200", "200"], ["all", "all"]];

/* ---------- folding: group candidates into routes by their tier signature ---------- */

// Each backend category belongs to one effect tier. The tier sequence (not the specific tool) is
// what makes two candidates "the same route".
const TIER = {
  phishing: "entry", exploit: "entry", "vuln-scan": "entry",
  "payload-delivery": "stabilize", "credential-access": "loot", "lateral-movement": "pivot",
};
const tierOf = (cat) => TIER[cat] ?? "step";

// The plain-English verb each tool contributes to a route's one-line summary.
const ROLE_WORD = {
  phishing: "get in", exploit: "break in", "vuln-scan": "get in",
  "payload-delivery": "dig in", "lateral-movement": "slip out",
};
const ABILITY_ROLE_WORD = {
  impacket_secretsdump: "loot creds", netexec_smb_auth_check: "spray creds",
  hashcat_crack: "crack", bloodhound_rusthound_collect: "map AD", ligolo_agent_connect: "slip out",
};
function roleWord(ability, cat) {
  return ABILITY_ROLE_WORD[ability] ?? ROLE_WORD[cat] ?? cat;
}

// The goal heading for a move, keyed on the tool first, then its tier.
const ABILITY_GOAL = {
  impacket_secretsdump: "Dump the box's credentials", netexec_smb_auth_check: "Spray creds over SMB",
  hashcat_crack: "Crack the hashes", bloodhound_rusthound_collect: "Map the domain",
  ligolo_agent_connect: "Pivot deeper into the network",
};
const TIER_GOAL = { entry: "Get a foothold", stabilize: "Dig in — make the access stick", loot: "Grab credentials", pivot: "Slip out — go deeper" };
function moveGoal(ability, cat) {
  return ABILITY_GOAL[ability] ?? TIER_GOAL[tierOf(cat)] ?? "Make a move";
}

// Full-mando names per route signature, with a fallback that still reads in-voice.
const ROUTE_NAME = {
  "entry>stabilize>pivot": ["The quiet knock", "straight in, straight out — no looting, just a tunnel deeper"],
  "entry>stabilize>loot>loot": ["Shake 'em down", "get in, own the box, dump the hashes and crack them open"],
  "entry>stabilize>loot>pivot": ["Map the bloodline", "get in, loot the creds, then let BloodHound chart the way to the crown"],
};
function routeName(sig, tiers) {
  if (ROUTE_NAME[sig]) return ROUTE_NAME[sig];
  const last = tiers[tiers.length - 1];
  return [last === "pivot" ? "The long way round" : "Own the box", "a way to the objective"];
}

// Friendly display names for the tools, since the summary carries ability ids.
const NAME = {
  set_spearphish: "SET", gophish_launch_campaign: "Gophish", evilginx2_launch: "Evilginx2", phishery_inject: "Phishery",
  metasploit_exploit: "Metasploit", searchsploit_lookup: "searchsploit", nuclei_scan: "Nuclei",
  shellforge_mutate: "ShellForge", scarecrow_loader: "ScareCrow", evilclippy_stomp: "EvilClippy",
  impacket_secretsdump: "secretsdump", netexec_smb_auth_check: "NetExec", hashcat_crack: "hashcat",
  bloodhound_rusthound_collect: "BloodHound", ligolo_agent_connect: "Ligolo-ng",
};
const displayName = (ab) => NAME[ab] ?? (ab ? ab.split("_")[0] : ab);

function sigOf(cand) {
  return (cand.technique_categories ?? []).map((c) => tierOf(c)).join(">");
}

/** Folds candidates into routes. Each route carries its cheapest candidate as the creed's pick. */
function foldRoutes(candidates) {
  const by = new Map();
  for (const c of candidates) {
    const sig = sigOf(c);
    if (!by.has(sig)) by.set(sig, []);
    by.get(sig).push(c);
  }
  const routes = [];
  for (const [sig, group] of by) {
    group.sort((a, b) => a.total_cost - b.total_cost || a.index - b.index);
    const creed = group[0];
    const tiers = (creed.technique_categories ?? []).map((c) => tierOf(c));
    const [name, blurb] = routeName(sig, tiers);
    routes.push({
      sig, group, creed, name, blurb, tiers,
      words: (creed.technique_abilities ?? []).map((ab, i) => roleWord(ab, creed.technique_categories[i])),
      moves: (creed.technique_abilities ?? []).length,
      intel: routeIntel(group),
    });
  }
  routes.sort((a, b) => a.creed.total_cost - b.creed.total_cost);
  return routes;
}

/** The best vuln-intel across a route's interchangeable candidates (highest exploitability,
 *  any-KEV, highest EPSS, newest CVE). Null when none of them carry a CVE finding. */
function routeIntel(group) {
  let best = null;
  for (const c of group) {
    const x = c.intel;
    if (!x) continue;
    best = best ?? { exploitability: 0, kev: false, ransomware: false, epss: 0, poc: false, top_cve: "", newest_cve: "", newest_rank: -1 };
    if (x.exploitability >= best.exploitability) { best.exploitability = x.exploitability; best.top_cve = x.top_cve; }
    best.kev = best.kev || x.kev;
    best.ransomware = best.ransomware || x.ransomware;
    best.epss = Math.max(best.epss, x.epss);
    best.poc = best.poc || x.poc;
    if (x.newest_rank >= best.newest_rank) { best.newest_rank = x.newest_rank; best.newest_cve = x.newest_cve; }
  }
  return best;
}

/** Sort key the operator picked (SORTS). Intel modes fall back to effort when intel is absent so
 *  the list never collapses to a random order on a store with no findings yet. */
function sortRoutes(routes, key) {
  const expl = (r) => (r.intel ? (r.intel.kev ? 1000 : 0) + r.intel.exploitability : -1);
  const byCost = (a, b) => a.creed.total_cost - b.creed.total_cost;
  const cmp = {
    cost: byCost,
    risk: (a, b) => a.creed.total_detection_risk - b.creed.total_detection_risk || byCost(a, b),
    rev: (a, b) => b.creed.min_reversibility - a.creed.min_reversibility || byCost(a, b),
    blast: (a, b) => a.creed.total_blast_radius - b.creed.total_blast_radius || byCost(a, b),
    exploited: (a, b) => expl(b) - expl(a) || byCost(a, b),
    epss: (a, b) => (b.intel?.epss ?? -1) - (a.intel?.epss ?? -1) || byCost(a, b),
    cve: (a, b) => (b.intel?.newest_rank ?? -1) - (a.intel?.newest_rank ?? -1) || byCost(a, b),
  }[key] ?? byCost;
  return routes.slice().sort(cmp);
}

/** The KEV/EPSS/newest-CVE chips shown on a route card. */
function intelBadges(ix) {
  if (!ix) return "";
  const b = [];
  if (ix.kev) b.push(`<span class="ib kev" title="on CISA KEV — exploited in the wild">⚠ exploited</span>`);
  if (ix.ransomware) b.push(`<span class="ib ran" title="linked to known ransomware">ransomware</span>`);
  if (ix.epss > 0) b.push(`<span class="ib epss" title="EPSS: chance of exploitation in 30 days">${Math.round(ix.epss * 100)}% likely</span>`);
  if (ix.poc) b.push(`<span class="ib poc" title="public proof-of-concept exists">PoC</span>`);
  if (ix.top_cve) b.push(`<span class="ib cve">${esc(ix.top_cve)}</span>`);
  return b.length ? `<div class="route-intel">${b.join("")}</div>` : "";
}

/** The route a given candidate belongs to. */
function routeOf(routes, index) {
  return routes.find((r) => r.group.some((c) => c.index === index)) ?? routes[0];
}

/**
 * For a selected candidate, the per-move tool picker: at each move, every sibling that differs only
 * at that move is one swappable option, and switching to it is just selecting that sibling candidate.
 */
function pickersFor(route, selected) {
  const vec = selected.technique_abilities ?? [];
  const creedVec = route.creed.technique_abilities ?? [];
  return vec.map((current, p) => {
    const options = [];
    const seen = new Set();
    for (const c of route.group) {
      const v = c.technique_abilities ?? [];
      if (v.length !== vec.length) continue;
      const differsOnlyHere = v.every((a, q) => q === p || a === vec[q]);
      if (!differsOnlyHere || seen.has(v[p])) continue;
      seen.add(v[p]);
      const avg = c.total_detection_risk / Math.max(1, vec.length);
      options.push({ ability: v[p], name: displayName(v[p]), index: c.index, creed: v[p] === creedVec[p], current: v[p] === current,
        noise: avg < 0.35 ? "quiet" : avg < 0.6 ? "noisy" : "loud" });
    }
    options.sort((a, b) => (a.creed === b.creed ? 0 : a.creed ? -1 : 1));
    return { options };
  });
}

/* ---------- left column: the routes ---------- */

// Route "noise" = average detection per move, so a route that leans on quiet tools reads quiet.
function noiseDot(avgDetection) {
  const [cls, word] = avgDetection < 0.35 ? ["quiet", "quiet"] : avgDetection < 0.6 ? ["warn", "noisy"] : ["loud", "loud"];
  return `<span class="noise ${cls}"><span class="bdot"></span>${word}</span>`;
}

function routeRow(route, i, selectedIndex, isCreedRoute) {
  const c = route.creed;
  const selected = route.group.some((g) => g.index === selectedIndex);
  return `
    <button class="route spot${selected ? " sel" : ""}" type="button" role="option" aria-selected="${selected}"
      data-action="select" data-index="${c.index}" data-keys="space" data-peek="candidate">
      <div class="route-nm">${esc(route.name)}${isCreedRoute ? ' <span class="creed-tag">the creed suggests</span>' : ""}</div>
      <div class="route-fl">${route.words.map((w) => esc(w)).join(' <i>→</i> ')}</div>
      <div class="route-meta">${noiseDot(c.total_detection_risk / Math.max(1, route.moves))}<span>effort <b>${num(c.total_cost)}</b></span><span>${plural(route.moves, "move")}</span></div>
      ${intelBadges(route.intel)}
    </button>`;
}

function routesPanel(ctx, routes) {
  const { state } = ctx;
  const creedRoute = routes[0]; // cheapest overall — "the creed suggests", independent of display sort
  let list = state.exploitedOnly ? routes.filter((r) => r.intel && r.intel.kev) : routes;
  list = sortRoutes(list, state.sort);
  const anyIntel = routes.some((r) => r.intel);
  const body = list.length
    ? list.map((r, i) => routeRow(r, i, state.selected, r === creedRoute)).join("")
    : state.exploitedOnly
      ? `<p class="muted" style="padding:14px 12px">no route touches an actively-exploited CVE yet. fire recon first, or clear the filter.</p>`
      : `<p class="muted" style="padding:14px 12px">no way through yet — the trail's gone cold. check the dossier.</p>`;
  const filter = anyIntel
    ? `<label class="mini-toggle" title="only routes whose findings are on CISA KEV"><input type="checkbox" data-change="intelfilter"${state.exploitedOnly ? " checked" : ""}> exploited only</label>`
    : `<span class="hint">pick a route</span>`;
  return `
    <div class="panel list-panel">
      <div class="list-head"><span>ways in</span>${filter}</div>
      <div class="cand-list" role="listbox" aria-label="Routes">${body}</div>
    </div>`;
}

/* ---------- top banner + expert controls (progressive disclosure) ---------- */

function optionList(options, selected) {
  return options.map(([v, label]) => `<option value="${v}"${v === selected ? " selected" : ""}>${esc(label)}</option>`).join("");
}

function banner(ctx, routes, total) {
  const { state, session } = ctx;
  const creed = routes[0];
  const lead = creed
    ? `<b>${plural(routes.length, "way")} in</b> · the creed likes <b>${esc(creed.name.toLowerCase())}</b>`
    : "no routes yet";
  return `
    <section class="cand-banner" aria-label="Routes and controls">
      <span class="banner-lead">${lead}</span>
      <span class="banner-spacer"></span>
      <details class="expert">
        <summary>⚙ fine-tune the hunt</summary>
        <div class="expert-body">
          <div class="field"><label for="fromInput">start</label>
            <input id="fromInput" class="input" type="text" spellcheck="false" autocomplete="off"
              value="${esc(state.draftFrom)}" placeholder="${esc(session.from ?? "start node")}" data-draft="from" data-enter="regenerate"></div>
          <div class="field"><label for="toInput">goal</label>
            <input id="toInput" class="input" type="text" spellcheck="false" autocomplete="off"
              value="${esc(state.draftTo)}" placeholder="${esc(session.to ?? "objective node")}" data-draft="to" data-enter="regenerate"></div>
          <button class="btn primary" type="button" data-action="regenerate">Re-plan</button>
          <span class="toolbar-sep" aria-hidden="true"></span>
          <div class="field"><label for="sortSel">rank by</label>
            <select id="sortSel" class="select" data-change="sort">${optionList(SORTS, state.sort)}</select></div>
          <div class="field"><label for="capSel">keep</label>
            <select id="capSel" class="select" data-change="cap">${optionList(CAPS, state.cap)}</select></div>
          <label class="toggle"><input type="checkbox" data-change="pareto"${state.paretoOnly ? " checked" : ""}> creed's picks only</label>
        </div>
      </details>
    </section>`;
}

/* ---------- right column: the chosen route, move by move ---------- */

function pickerHtml(picker) {
  if (!picker || picker.options.length <= 1) {
    const only = picker?.options[0];
    return only ? `<span class="pill is-current">${esc(only.name)}<span class="car">only option</span></span>` : "";
  }
  const current = picker.options.find((o) => o.current) ?? picker.options[0];
  const others = picker.options.filter((o) => !o.current);
  const chips = others.map((o) =>
    `<button class="alt${o.creed ? " creed" : ""}" type="button" data-action="select" data-index="${o.index}" title="swap this move to ${esc(o.name)}">${esc(o.name)}${o.creed ? ' <span class="star">★</span>' : ""}</button>`
  ).join("");
  const peek = picker.options.map((o) =>
    `<button class="opt${o.current ? " on" : ""}" type="button" data-action="select" data-index="${o.index}"${o.current ? ' aria-current="true"' : ""} title="${o.current ? "current pick" : `swap this move to ${esc(o.name)}`}"><span class="nm">${esc(o.name)}${o.creed ? ' <span class="star">★</span>' : ""}</span><span class="hint ${o.noise}">${o.noise}</span></button>`
  ).join("");
  return `
    <span class="picker">
      <span class="pill is-current" tabindex="0" aria-haspopup="true">${esc(current.name)}${current.creed ? ' <span class="star">★</span>' : ""}<span class="car">▾ ${plural(others.length, "other")}</span></span>
      <span class="peek" role="group" aria-label="tools for this move">${peek}<span class="peek-foot">★ the creed's pick</span></span>
    </span>
    <span class="alts">${chips}</span>`;
}

/** The live fire control for one move, decided by the backend gate. */
function fireBlock(step, detail, ctx) {
  const gate = step.fire;
  const f = ctx.state.fire;
  const here = f && f.candidate === detail.index && f.step === step.index ? f : null;

  if (!gate.fire_offered) {
    if (step.needs && step.needs.length) {
      const items = step.needs.map((n) =>
        `<li><b>${esc(n.human)}</b> <span class="need-field">(${esc(n.field)})</span><span class="need-hint">${esc(n.hint)}</span></li>`
      ).join("");
      return `
        <div class="fire dry needs" role="note">
          <span class="badge">needs ${step.needs.length} thing${step.needs.length > 1 ? "s" : ""} first</span>
          <ul class="needs-list">${items}</ul>
          <span class="faint">set these in “the numbers &amp; the knobs” below, or run the move that produces them first — then this one can fire.</span>
        </div>`;
    }
    return `<div class="fire dry" role="note"><span class="badge">dry run only</span><span class="faint">${esc(gate.reason)}</span></div>`;
  }
  const hosts = esc(gate.hosts.join(", "));
  if (!here) {
    return `
      <div class="fire ready">
        <button class="btn danger small" type="button" data-action="fire-arm">⚡ Arm this move</button>
        <span class="faint">${hosts} ${gate.hosts.length > 1 ? "are" : "is"} authorized in Amban. arming shows the exact command — nothing runs till you confirm. this is the way.</span>
      </div>`;
  }
  if (here.phase === "armed") {
    return `
      <div class="fire armed" data-fire-state="armed">
        <div class="fire-head"><span class="badge warn">armed</span><span class="faint">authorized: ${hosts}</span><span class="spacer"></span>
          <span class="faint" data-fire-expiry>expires in ${Math.max(0, Math.ceil((here.expiresAt - Date.now()) / 1000))}s</span></div>
        <pre class="fire-cmd">${esc(here.command)}</pre>
        <div class="fire-actions"><button class="btn danger" type="button" data-action="fire-confirm">Send it</button>
          <button class="btn ghost small" type="button" data-action="fire-cancel">Stand down</button>
          <span class="faint">confirming runs exactly this, once.</span></div>
      </div>`;
  }
  if (here.phase === "running") {
    return `
      <div class="fire running" data-fire-state="running">
        <div class="fire-head"><span class="pulse-dot" aria-hidden="true"></span><span class="running-label">on the hunt</span>
          <span class="faint" data-fire-pid>${here.pid ? `pid ${here.pid}` : "starting…"}</span><span class="spacer"></span>
          <span class="faint tabular" data-fire-elapsed>0.0s</span></div>
        <pre class="fire-cmd">${esc(here.command)}</pre><div class="sweep" aria-hidden="true"><i></i></div>
      </div>`;
  }
  if (here.phase === "done") {
    const r = here.result, ok = here.ok;
    return `
      <div class="fire result ${ok ? "ok" : "err"}" data-fire-state="${ok ? "ok" : "failed"}">
        <div class="fire-head"><span class="verdict-mark ${ok ? "ok" : "err"}" aria-hidden="true">${ok ? "✓" : "✕"}</span>
          <span class="badge ${ok ? "accent" : "danger"}">${ok ? "landed" : "missed"}</span><span class="faint">${esc(r.outcome)}</span></div>
        ${here.note ? `<p class="faint fire-note">${esc(here.note)}</p>` : ""}
        <pre class="fire-cmd">${esc(here.command)}</pre>
        ${r.stdout ? `<div class="stream"><span class="eyebrow">stdout</span><pre class="outcome ok">${esc(r.stdout)}</pre></div>` : ""}
        ${r.stderr ? `<div class="stream"><span class="eyebrow">stderr</span><pre class="outcome err">${esc(r.stderr)}</pre></div>` : ""}
        <div class="fire-actions">
          ${ok ? `<button class="btn primary" type="button" data-action="chain-further">Chase it further</button>` : ""}
          <button class="btn ghost small" type="button" data-action="fire-dismiss">Dismiss</button></div>
      </div>`;
  }
  return `
    <div class="fire dry" role="note" data-fire-state="refused"><span class="badge danger">refused</span>
      <span class="faint">${esc(here.reason)}</span><button class="btn ghost small" type="button" data-action="fire-dismiss">Dismiss</button></div>`;
}

function moveCard(step, ordinal, i, ctx, detail, picker) {
  const goal = moveGoal(step.ability, step.category);
  const blastTag = `<span class="badge ${step.blast_label === "loud" ? "danger" : step.blast_label === "noticeable" ? "warn" : ""}" title="${esc(BLAST_TITLE)}">${esc(step.blast_label)}</span>`;
  const fields = step.editable_fields.map((fname) => `
      <div class="editor-row"><span>${esc(fname)}</span>
        <input class="input" type="text" spellcheck="false" autocomplete="off" aria-label="${esc(fname)}"
          value="${esc(step.params[fname] ?? "")}" data-enter="save-field">
        <button class="btn small" type="button" data-action="save-field" data-field="${esc(fname)}">Save</button></div>`).join("");

  return `
    <article class="step" data-step="${step.index}" style="--i:${Math.min(i, 10)}">
      <span class="step-no">${ordinal}</span>
      <div class="move-goal">${esc(goal)}</div>
      <div class="tool"><span class="lbl">tool</span>${pickerHtml(picker)}</div>
      <p class="why">${esc(step.rationale)}</p>
      ${ctx.readOnly ? "" : fireBlock(step, detail, ctx)}
      ${ctx.readOnly ? "" : `
      <details class="nerd">
        <summary>the numbers &amp; the knobs</summary>
        <div class="step-metrics">
          <span>effort <b>${num(step.cost)}</b></span>
          <span>noise <b>${num(step.detection_risk)}</b></span>
          <span>can undo <b>${num(step.reversibility)}</b></span>
          <span title="${esc(BLAST_TITLE)}">collateral <b>${num(step.blast_radius)}</b> ${blastTag}</span>
        </div>
        <div class="editor" aria-label="Edit move ${ordinal}">
          ${fields}
          <div class="editor-actions"><button class="btn primary small" type="button" data-action="dispatch">Build the command</button>
            <span class="faint">builds the command only. nothing runs.</span></div>
        </div>
      </details>`}
    </article>`;
}

function trailingBlock(trailing) {
  if (trailing.length === 0) return "";
  const items = trailing.map((s) => `<li>${esc(contextPhrase(s))}</li>`).join("");
  return `<div class="observed-tail"><div class="eyebrow">facts with no move after them</div><ul>${items}</ul></div>`;
}

function movesHtml(detail, ctx, pickers) {
  const { groups, trailing } = groupSteps(detail.steps);
  if (groups.length === 0 && trailing.length === 0) return `<p class="muted">this route has no moves.</p>`;
  const cards = groups.map((g, i) => moveCard(g.technique, i + 1, i, ctx, detail, pickers[i])).join("");
  const empty = groups.length === 0 ? `<p class="muted">this route is only observed facts — nothing to fire.</p>` : "";
  return `${cards}${empty}${trailingBlock(trailing)}`;
}

export function detailHtml(ctx) {
  const { session, state } = ctx;
  const detail = state.details.get(state.selected);
  if (session.candidates.length === 0) return emptyPanel("The plan", session.note || "no routes to walk.");
  if (!detail || detail.index !== state.selected) return detailSkeleton();

  const routes = ctx._routes ?? foldRoutes(session.candidates);
  const route = routeOf(routes, detail.index);
  const selectedSummary = session.candidates.find((c) => c.index === detail.index) ?? route.creed;
  const pickers = pickersFor(route, selectedSummary);
  const isCreed = route.creed.index === detail.index;

  const head = `
    <div class="panel-head">
      <div class="detail-title">
        <h2>${esc(route.name)}</h2>
        ${isCreed ? '<span class="badge accent">the creed suggests</span>' : '<span class="badge">your swap</span>'}
        <span class="faint">${plural(route.moves, "move")}</span>
      </div>
    </div>`;
  const lead = `<p class="route-lead">${esc(route.blurb)}. the creed already picked a tool for each move — swap any of them. nothing runs till you say so.</p>`;
  return `${head}<div class="detail-scroll detail-enter">${lead}<div class="steps">${movesHtml(detail, ctx, pickers)}</div></div>`;
}

function detailPanelHtml(ctx) {
  const bar = actionBarHtml(ctx);
  return `<div class="panel detail-panel${bar ? " has-bar" : ""}" id="detailPanel">${detailHtml(ctx)}${bar}</div>`;
}

export function render(ctx) {
  const { session } = ctx;
  const routes = session.candidates.length ? foldRoutes(session.candidates) : [];
  ctx._routes = routes;
  return `
    ${banner(ctx, routes, session.candidates.length)}
    <section class="master-detail">
      ${routesPanel(ctx, routes)}
      ${detailPanelHtml(ctx)}
    </section>`;
}
