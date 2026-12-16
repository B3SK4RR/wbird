// wbird GUI: one state object, one delegated event handler, full re-render of the active view.
// Every number and sentence on screen comes from the wbird library through a Tauri command.

import { invoke, setWindowTitle, hasRuntime } from "./api.js";
import { esc, shortPath, plural, clock } from "./util.js";
import { mountWorking } from "./spinner.js";
import * as candidatesView from "./views/candidates.js";
import * as chainView from "./views/chain.js";
import * as factsView from "./views/facts.js";
import * as dispatchView from "./views/dispatch.js";
import * as engagementsView from "./views/engagements.js";
import { openStoreForm } from "./views/common.js";

const TABS = ["candidates", "chain", "facts", "dispatch", "engagements"];
const TAB_LABEL = {
  candidates: "Candidates",
  chain: "Chain",
  facts: "Facts",
  dispatch: "Dispatch Log",
  engagements: "Engagements",
};

export const state = {
  boot: null,
  tab: "candidates",
  loading: true,
  selected: 0,
  details: new Map(),
  log: [],
  sort: "cost",
  paretoOnly: false,
  cap: "default",
  draftFrom: "",
  draftTo: "",
  reveal: false,
  // Raw secrets by credential id, filled only by an explicit Reveal click (see toggleReveal).
  revealed: new Map(),
  query: "",
  queryResult: null,
  queryError: null,
  queryDraft: "",
  storeDraft: "",
  fatal: null,
};

const $ = (sel) => document.querySelector(sel);
const viewEl = () => $("#view");

let stopWorking = null;

function setWorking(on) {
  if (!on && stopWorking) {
    stopWorking();
    stopWorking = null;
  }
}

// ---------- toasts ----------

let toastTimer = 0;
export function toast(message, kind = "ok") {
  const el = $("#toast");
  el.textContent = message;
  el.className = `toast show${kind === "err" ? " err" : ""}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
}

// ---------- backend calls ----------

function capParam() {
  if (state.cap === "default") return null;
  if (state.cap === "all") return 0;
  return Number(state.cap);
}

async function loadStore({ path, engagement = null, from = null, to = null }) {
  state.loading = true;
  state.fatal = null;
  renderView();
  try {
    const boot = await invoke("load_store", {
      dbPath: path ?? state.boot?.store.path ?? "",
      engagement,
      from,
      to,
      maxCandidates: capParam(),
    });
    await applyBoot(boot);
  } catch (err) {
    state.loading = false;
    state.fatal = String(err);
    toast(`Could not load: ${err}`, "err");
    renderAll();
  }
}

async function bootstrap() {
  if (!hasRuntime) {
    state.loading = false;
    state.fatal = "This page must run inside the wbird window. The Tauri runtime is not available.";
    renderAll();
    return;
  }
  try {
    const boot = await invoke("bootstrap");
    await applyBoot(boot);
  } catch (err) {
    state.loading = false;
    state.fatal = String(err);
    renderAll();
  }
}

async function applyBoot(boot) {
  state.boot = boot;
  state.loading = false;
  state.details = new Map();
  // A new payload carries masked secrets only, so reveal starts hidden again.
  state.reveal = false;
  state.revealed = new Map();
  // The inputs start blank, so a secret-bearing objective never lands in a text field. Blank
  // means "use the derived objective", which is what the placeholders show.
  state.draftFrom = "";
  state.draftTo = "";
  state.queryResult = null;
  state.queryError = null;
  const count = boot.session?.candidates.length ?? 0;
  if (state.selected >= count) state.selected = 0;
  try {
    state.log = await invoke("get_dispatch_log");
  } catch (_) {
    state.log = [];
  }
  if (count > 0) await ensureDetail(state.selected);
  renderAll();
  setTitle();
}

async function ensureDetail(index) {
  if (state.details.has(index)) return state.details.get(index);
  try {
    const detail = await invoke("get_candidate_detail", { candidate: index });
    state.details.set(index, detail);
    return detail;
  } catch (err) {
    toast(String(err), "err");
    return null;
  }
}

async function select(index) {
  if (index === state.selected && state.details.has(index)) return;
  state.selected = index;
  await ensureDetail(index);
  renderAll();
}

// ---------- engagement and store helpers ----------

function activeEngagement() {
  return state.boot?.engagements.find((e) => e.active) ?? null;
}

function setTitle() {
  const b = state.boot;
  let title = "wbird";
  if (b?.store.state === "ok" && b.session) {
    const eng = activeEngagement();
    if (eng) title = `wbird · engagement #${eng.id}${eng.label ? ` ${eng.label}` : ""}`;
    else if (b.legacy) title = "wbird · legacy store";
  }
  setWindowTitle(title);
}

function chipText() {
  const b = state.boot;
  if (!b) return "starting";
  if (b.store.state !== "ok") return "no store";
  const eng = activeEngagement();
  if (eng) return `#${eng.id}${eng.label ? ` · ${eng.label}` : ""}`;
  if (b.legacy) return "legacy store";
  return "no engagements";
}

// ---------- rendering ----------

function renderChrome() {
  const b = state.boot;
  const session = b?.session;
  const candidateCount = session?.candidates.length ?? 0;
  const paretoCount = session?.candidates.filter((c) => c.pareto).length ?? 0;

  $("#countCandidates").textContent = candidateCount;
  $("#countDispatch").textContent = state.log.length;
  $("#countEngagements").textContent = b?.engagements.length ?? 0;
  $("#appVersion").textContent = b ? `v${b.app_version}` : "attack-path planner";

  const chip = $("#engagementChipText");
  chip.textContent = chipText();
  const eng = activeEngagement();
  const chipDot = $("#engagementChip .dot");
  chipDot.classList.toggle("off", !eng && !b?.legacy);

  document.querySelectorAll(".tab").forEach((t) => {
    const on = t.dataset.tab === state.tab;
    t.setAttribute("aria-selected", on ? "true" : "false");
    t.setAttribute("tabindex", on ? "0" : "-1");
  });

  const store = $("#statusStore");
  store.innerHTML = b ? `store <b>${esc(shortPath(b.store.path))}</b>` : "store";
  store.title = b?.store.path ?? "";

  $("#statusSep").classList.toggle("hidden", !session?.from);
  const obj = $("#statusObjective");
  if (session?.from && session?.to) {
    obj.innerHTML = `objective <b>${esc(session.from)}</b> → <b>${esc(session.to)}</b>`;
  } else {
    obj.textContent = b?.store.state === "ok" ? "no objective" : "";
  }

  $("#statusNote").textContent = session
    ? `${plural(candidateCount, "candidate")} · ${paretoCount} on the Pareto front`
    : "";

  $("#aboutVersion").textContent = b ? `v${b.app_version}` : "-";
  $("#aboutStore").textContent = b?.store.path ?? "-";
}

/** Store-level states: missing, unreadable, or no engagements, shown in place of a tab. */
function storeStateCard(b) {
  const storeOk = b.store.state === "ok";
  const path = b.store.path || "(no path)";
  if (!storeOk) {
    const missing = b.store.state === "missing";
    return `
      <div class="state">
        <div class="panel state-card">
          <div class="state-glyph ${missing ? "warn" : "danger"}">${missing ? "[ ? ]" : "[ ! ]"}</div>
          <h2>${missing ? "Store not found" : "Store could not be read"}</h2>
          <p>${esc(b.store.message || "")}</p>
          <p>wbird reads the fact store that Amban writes. Point it at a store file below, or start the app with the path:</p>
          <p><code>wbird-gui path/to/store.db</code></p>
          ${openStoreForm(path)}
        </div>
      </div>`;
  }
  return "";
}

function noEngagementsCard(b) {
  return `
    <div class="state">
      <div class="panel state-card">
        <div class="state-glyph">[ 0 ]</div>
        <h2>No engagements found</h2>
        <p>This store has no engagements yet, so there is nothing to plan against. Amban records an
        engagement once it starts a run against a scope. Open a different store, or run Amban first.</p>
        <p class="faint"><code>${esc(b.store.path)}</code></p>
        ${openStoreForm(b.store.path)}
      </div>
    </div>`;
}

function errorCard(b) {
  return `
    <div class="state">
      <div class="panel state-card">
        <div class="state-glyph danger">[ ! ]</div>
        <h2>This engagement could not be loaded</h2>
        <p class="outcome err">${esc(b.error)}</p>
        <p>Pick another engagement from the Engagements tab, or open a different store.</p>
        <div class="state-row">
          <button class="btn primary" type="button" data-action="tab" data-tab="engagements">Go to Engagements</button>
        </div>
      </div>
    </div>`;
}

function fatalCard(message) {
  return `
    <div class="state">
      <div class="panel state-card">
        <div class="state-glyph danger">[ ! ]</div>
        <h2>wbird could not start the view</h2>
        <p class="outcome err">${esc(message)}</p>
        <div class="state-row"><button class="btn" type="button" data-action="retry">Try again</button></div>
      </div>
    </div>`;
}

function renderView() {
  const el = viewEl();
  const b = state.boot;

  setWorking(false);
  if (state.loading) {
    el.innerHTML = '<div class="working-host"></div>';
    stopWorking = mountWorking(el.firstElementChild);
    return;
  }

  if (state.fatal && !b) {
    el.innerHTML = fatalCard(state.fatal);
    return;
  }
  if (!b) {
    el.innerHTML = `<div class="state"><div class="faint">starting</div></div>`;
    return;
  }

  if (b.store.state !== "ok") {
    el.innerHTML = storeStateCard(b);
    return;
  }

  if (state.tab === "engagements") {
    el.innerHTML = engagementsView.render(ctx());
    return;
  }

  if (b.engagements.length === 0 && !b.legacy) {
    el.innerHTML = noEngagementsCard(b);
    return;
  }

  if (b.error) {
    el.innerHTML = errorCard(b);
    return;
  }

  switch (state.tab) {
    case "candidates":
      el.innerHTML = candidatesView.render(ctx());
      break;
    case "chain":
      el.innerHTML = chainView.render(ctx());
      break;
    case "facts":
      el.innerHTML = factsView.render(ctx());
      break;
    case "dispatch":
      el.innerHTML = dispatchView.render(ctx());
      break;
    default:
      el.innerHTML = "";
  }
}

function renderAll() {
  renderChrome();
  renderView();
}

/** The context every view receives: current state plus the helpers it may call. */
function ctx() {
  return {
    state,
    boot: state.boot,
    session: state.boot?.session ?? null,
    detail: state.details.get(state.selected) ?? null,
    capLabel: state.cap,
    loadStore,
    select,
    ensureDetail,
    rerender: renderAll,
    rerenderView: renderView,
    toast,
    esc,
    clock,
  };
}

// ---------- actions (delegated from the view and chrome) ----------

// data-action="open-store" maps to actions.openStore.
const actionFor = (name) => actions[name.replace(/-([a-z])/g, (_, c) => c.toUpperCase())];

const actions = {
  async tab(el) {
    setTab(el.dataset.tab);
  },

  async retry() {
    state.fatal = null;
    state.loading = true;
    renderView();
    await bootstrap();
  },

  async select(el) {
    await select(Number(el.dataset.index));
  },

  async regenerate() {
    const from = state.draftFrom.trim();
    const to = state.draftTo.trim();
    await loadStore({
      path: state.boot.store.path,
      engagement: state.boot.session?.engagement_id ?? null,
      from: from || null,
      to: to || null,
    });
    toast("Candidates regenerated");
  },

  async switchEngagement(el) {
    const id = Number(el.dataset.id);
    if (state.boot?.engagements.find((e) => e.id === id)?.active) return;
    state.draftFrom = "";
    state.draftTo = "";
    state.selected = 0;
    await loadStore({ path: state.boot.store.path, engagement: id });
    toast(`Switched to engagement #${id}`);
  },

  async openStore() {
    const path = (state.storeDraft || $("#storeInput")?.value || "").trim();
    if (!path) {
      toast("Enter a path to a fact store", "err");
      return;
    }
    state.storeDraft = "";
    state.selected = 0;
    await loadStore({ path, engagement: null, from: null, to: null });
  },

  async saveField(el) {
    const stepEl = el.closest("[data-step]");
    const row = el.closest(".editor-row");
    const input = row?.querySelector("input");
    if (!stepEl || !input) return;
    const step = Number(stepEl.dataset.step);
    const field = el.dataset.field;
    try {
      const detail = await invoke("set_step_field", {
        candidate: state.selected,
        step,
        field,
        value: input.value,
      });
      state.details.set(state.selected, detail);
      if (field === "ability") {
        const summary = state.boot.session.candidates[state.selected];
        summary.abilities = detail.steps.map((s) => s.ability);
      }
      toast(`Saved ${field} on step ${step + 1}`);
      renderAll();
    } catch (err) {
      toast(String(err), "err");
    }
  },

  async dispatch(el) {
    const step = Number(el.closest("[data-step]")?.dataset.step);
    try {
      const entry = await invoke("dispatch_step", { candidate: state.selected, step });
      state.log.push(entry);
      toast(entry.ok ? "Command line built. Nothing was executed." : "Dispatch reported an error", entry.ok ? "ok" : "err");
      renderAll();
    } catch (err) {
      toast(String(err), "err");
    }
  },

  async clearLog() {
    try {
      await invoke("clear_dispatch_log");
      state.log = [];
      renderAll();
    } catch (err) {
      toast(String(err), "err");
    }
  },

  // Hiding drops the raw values from the page. Revealing asks the backend for each credential's
  // secret, one command per row; the secrets are never part of the normal view payload.
  async toggleReveal() {
    if (state.reveal) {
      state.reveal = false;
      state.revealed = new Map();
      renderView();
      return;
    }
    const rows = state.boot?.session?.facts?.credentials ?? [];
    try {
      const pairs = await Promise.all(
        rows.map(async (row) => [row.id, await invoke("reveal_credential_secret", { id: row.id })]),
      );
      state.revealed = new Map(pairs);
      state.reveal = true;
    } catch (err) {
      state.revealed = new Map();
      state.reveal = false;
      toast(`Could not reveal secrets: ${err}`, "err");
    }
    renderView();
  },

  async runQuery() {
    const q = (state.queryDraft || $("#queryInput")?.value || "").trim();
    state.query = q;
    if (!q) {
      state.queryResult = null;
      state.queryError = null;
      renderView();
      return;
    }
    try {
      state.queryResult = await invoke("run_query", { query: q });
      state.queryError = null;
    } catch (err) {
      state.queryResult = null;
      state.queryError = String(err);
    }
    renderView();
  },

  async exampleQuery(el) {
    state.queryDraft = el.dataset.query;
    const input = $("#queryInput");
    if (input) input.value = el.dataset.query;
    await actions.runQuery();
  },

  aboutOpen() {
    $("#aboutDialog").showModal();
  },

  aboutClose() {
    $("#aboutDialog").close();
  },
};

function setTab(name) {
  if (!TABS.includes(name) || name === state.tab) return;
  state.tab = name;
  renderAll();
  const needsDetail = (name === "chain" || name === "candidates") && state.boot?.session?.candidates.length;
  if (needsDetail && !state.details.has(state.selected)) {
    ensureDetail(state.selected).then(renderAll);
  }
  requestAnimationFrame(() => document.querySelector(`.tab[data-tab="${name}"]`)?.focus({ preventScroll: true }));
}

// ---------- event wiring ----------

document.addEventListener("click", async (event) => {
  const el = event.target.closest("[data-action]");
  const handler = el && actionFor(el.dataset.action);
  if (handler) {
    await handler(el);
    return;
  }
  const tabEl = event.target.closest(".tab");
  if (tabEl) setTab(tabEl.dataset.tab);
});

document.addEventListener("change", (event) => {
  const el = event.target.closest("[data-change]");
  if (!el) return;
  switch (el.dataset.change) {
    case "sort":
      state.sort = el.value;
      renderView();
      break;
    case "pareto":
      state.paretoOnly = el.checked;
      renderView();
      break;
    case "cap":
      state.cap = el.value;
      state.selected = 0;
      loadStore({ path: state.boot.store.path, engagement: state.boot.session?.engagement_id ?? null, from: state.draftFrom || null, to: state.draftTo || null });
      break;
    default:
      break;
  }
});

document.addEventListener("input", (event) => {
  const el = event.target.closest("[data-draft]");
  if (!el) return;
  switch (el.dataset.draft) {
    case "from":
      state.draftFrom = el.value;
      break;
    case "to":
      state.draftTo = el.value;
      break;
    case "query":
      state.queryDraft = el.value;
      break;
    case "store":
      state.storeDraft = el.value;
      break;
    default:
      break;
  }
});

document.addEventListener("keydown", async (event) => {
  const target = event.target;
  if (event.key === "Enter" && target.dataset?.enter === "save-field") {
    event.preventDefault();
    target.closest(".editor-row")?.querySelector('[data-action="save-field"]')?.click();
    return;
  }
  if (event.key === "Enter" && target.dataset?.enter && actionFor(target.dataset.enter)) {
    event.preventDefault();
    await actionFor(target.dataset.enter)(target);
    return;
  }
  if ((event.metaKey || event.ctrlKey) && /^[1-5]$/.test(event.key)) {
    event.preventDefault();
    setTab(TABS[Number(event.key) - 1]);
    return;
  }
  if (target.classList?.contains("tab") && (event.key === "ArrowRight" || event.key === "ArrowLeft")) {
    event.preventDefault();
    const i = TABS.indexOf(state.tab);
    const next = TABS[(i + (event.key === "ArrowRight" ? 1 : TABS.length - 1)) % TABS.length];
    setTab(next);
    return;
  }
  if (target.classList?.contains("cand-row") && (event.key === "ArrowDown" || event.key === "ArrowUp")) {
    event.preventDefault();
    const count = state.boot?.session?.candidates.length ?? 0;
    const next = Math.max(0, Math.min(count - 1, state.selected + (event.key === "ArrowDown" ? 1 : -1)));
    if (next !== state.selected) {
      await select(next);
      requestAnimationFrame(() => document.querySelector(`.cand-row[data-index="${next}"]`)?.focus({ preventScroll: false }));
    }
    return;
  }
  if (event.key === "Escape" && $("#aboutDialog").open) {
    $("#aboutDialog").close();
  }
});

$("#engagementChip").addEventListener("click", () => setTab("engagements"));
$("#aboutBtn").addEventListener("click", () => $("#aboutDialog").showModal());
$("#aboutClose").addEventListener("click", () => $("#aboutDialog").close());

// The About dialog closes on a click on its backdrop.
$("#aboutDialog").addEventListener("click", (event) => {
  if (event.target === $("#aboutDialog")) $("#aboutDialog").close();
});

bootstrap();
