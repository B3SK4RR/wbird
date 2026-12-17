// wbird GUI: one state object, one delegated event handler, full re-render of the active view.
// Every number and sentence on screen comes from the wbird library through a Tauri command.

import { wireDropzone } from "./dropzone.js";
import { createSoundPlayer, readSoundPref, writeSoundPref } from "./sound.js";
import { placeWindowControls } from "./titlebar.js";
import { invoke, openChannel, setWindowTitle, hasRuntime, windowControl, isWindowMaximized, onWindowResized } from "./api.js";
import { IDLE_FIRE, applyFireEvent, fireFooterText, fireElapsedText, createRunListener } from "./fire-events.js";
import { esc, shortPath, plural, clock, num, pad2, duration } from "./util.js";
import { skeletonFor, detailSkeleton } from "./views/skeleton.js";
import { keyGroups, keycapsHtml, isTyping } from "./keys.js";
import { wireKeyHints } from "./keyhint.js";
import { createPeek } from "./peek.js";
import { techniqueSteps } from "./views/actionbar.js";
import * as candidatesView from "./views/candidates.js";
import * as chainView from "./views/chain.js";
import * as factsView from "./views/facts.js";
import * as dispatchView from "./views/dispatch.js";
import * as engagementsView from "./views/engagements.js";
import { openStoreForm } from "./views/common.js";
import { applyTabSelection } from "./tabs.js";
import { createPalette } from "./palette/palette.js";
import { PRESETS } from "./motion/spring.js";
import { springElement, stopMotion } from "./motion/dom.js";
import { captureRects, playFlip } from "./motion/flip.js";
import { flourish, wirePressFeedback } from "./motion/feedback.js";
import { wireSpotlight } from "./motion/spotlight.js";
import { telemetry } from "./telemetry.js";

const TABS = ["candidates", "chain", "facts", "dispatch", "engagements"];
const TAB_LABEL = {
  candidates: "Ways in",
  chain: "The route",
  facts: "Dossier",
  dispatch: "Fire log",
  engagements: "Hunts",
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
  exploitedOnly: false,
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
  // The one step that is armed, running, or finished in this window. Null when none is.
  fire: null,
  // What the backend reports about the OS and window: os ("macos", "windows", "linux") and backdrop.
  env: { os: "unknown", backdrop: "none" },
};

const $ = (sel) => document.querySelector(sel);
const viewEl = () => $("#view");
const isMac = () => state.env.os === "macos";

// ---------- toasts ----------

// Tactile sounds are off until the user turns them on. The choice persists across launches.
const sound = createSoundPlayer({ enabled: readSoundPref() });

function paintSoundToggle() {
  const label = sound.enabled ? "Sounds on" : "Sounds off";
  const btn = document.getElementById("aboutSound");
  if (btn) {
    btn.textContent = label;
    btn.setAttribute("aria-pressed", String(sound.enabled));
  }
}

function toggleSound() {
  sound.setEnabled(!sound.enabled);
  writeSoundPref(sound.enabled);
  paintSoundToggle();
  toast(sound.enabled ? "Tactile sounds on" : "Tactile sounds off");
  if (sound.enabled) sound.play("arm");
}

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

/**
 * Reads what the OS and the window really are, so CSS can branch on it. `data-backdrop` is "native"
 * only when the backend applied a backdrop; the page never assumes one.
 */
async function applyEnvironment() {
  try {
    const info = await invoke("app_info");
    state.env = { os: info.os, backdrop: info.backdrop };
    document.documentElement.dataset.os = info.os;
    document.documentElement.dataset.backdrop = info.backdrop;
    placeWindowControls(info.os);
  } catch (_) {
    // Without the environment the page keeps its opaque defaults, which is the safe fallback.
  }
}

async function bootstrap() {
  if (!hasRuntime) {
    state.loading = false;
    state.fatal = "This page must run inside the wbird window. The Tauri runtime is not available.";
    renderAll();
    return;
  }
  await applyEnvironment();
  wireDropzone({
    onStore: (path, skipped) => {
      if (skipped > 0) toast(`Opened the store. ${skipped} other item${skipped === 1 ? "" : "s"} ignored.`);
      state.selected = 0;
      return loadStore({ path, engagement: null, from: null, to: null });
    },
    onRejected: () => toast("Drop a .db fact store to open it", "err"),
  });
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
  state.log = await loadLog();
  state.fire = null;
  stopFireTimers();
  if (count > 0) await ensureDetail(state.selected);
  renderAll();
  // The real view arrives in the place its skeleton held, and springs in to settle there.
  enterView();
  setTitle();
}

/** The audit log, newest first, straight from the backend's append-only file. */
async function loadLog() {
  try {
    return await invoke("get_dispatch_log");
  } catch (_) {
    return [];
  }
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
  // Moving to another candidate drops an armed step. Arming is per candidate, and the backend agrees.
  if (state.fire?.phase === "armed" && state.fire.candidate !== index) {
    await disarm();
  }
  state.selected = index;
  await ensureDetail(index);
  renderAll();
}

// ---------- live fire: arming, the running subprocess, and the result ----------

let armTimer = 0;

function stopArmTimer() {
  clearInterval(armTimer);
  armTimer = 0;
}

function stopFireTimers() {
  stopArmTimer();
}

/** Ticks the arm's expiry on screen. The backend enforces the same expiry at confirm time. */
function startArmTimer() {
  stopArmTimer();
  armTimer = setInterval(() => {
    const f = state.fire;
    if (!f || f.phase !== "armed") return stopArmTimer();
    const left = Math.ceil((f.expiresAt - Date.now()) / 1000);
    if (left <= 0) {
      stopArmTimer();
      toast("The arm expired. Nothing ran.", "err");
      disarm();
      return;
    }
    const el = document.querySelector("[data-fire-expiry]");
    if (el) el.textContent = `expires in ${left}s`;
  }, 1000);
}

// What the footer and the fire panel show about the running command. Set only by the channel the
// backend pushes into while a confirmed command runs, so nothing here asks the backend for it.
let fireStatus = IDLE_FIRE;

/** Shows the running command's progress from one pushed message, in the footer and on the fire panel. */
function onFireMessage(message) {
  fireStatus = applyFireEvent(fireStatus, message);
  paintFire(fireStatus);
  const f = state.fire;
  if (!f || f.phase !== "running") return;
  const timeEl = document.querySelector("[data-fire-elapsed]");
  if (timeEl) timeEl.textContent = fireElapsedText(fireStatus.elapsedMs);
  if (fireStatus.pid && f.pid !== fireStatus.pid) {
    f.pid = fireStatus.pid;
    const pidEl = document.querySelector("[data-fire-pid]");
    if (pidEl) pidEl.textContent = `pid ${fireStatus.pid}`;
  }
}

async function disarm() {
  stopArmTimer();
  if (state.fire?.phase === "armed") {
    try {
      await invoke("cancel_fire");
    } catch (_) {
      // Nothing was armed on the backend, so there is nothing to undo.
    }
  }
  state.fire = null;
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
  $("#appVersion").textContent = b ? `v${b.app_version}` : "plan the hunt before the first wingbeat";

  const chip = $("#engagementChipText");
  chip.textContent = chipText();
  const eng = activeEngagement();
  const chipDot = $("#engagementChip .dot");
  chipDot.classList.toggle("off", !eng && !b?.legacy);

  applyTabSelection(document.querySelectorAll(".tab"), state.tab);
  // The pill is placed at once on first render. Later moves are sprung in setTab.
  if (indicatorAt === null) placeIndicator(state.tab);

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
    ? `${candidateCount} full plans · ${paretoCount} the creed likes`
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

function renderViewInner() {
  const el = viewEl();
  const b = state.boot;

  if (state.loading) {
    el.innerHTML = skeletonFor(state.tab);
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

/**
 * Re-renders the view. When the candidate list is on screen, its rows are measured before the render
 * and animated to their new places after it (FLIP), and the list keeps its scroll position.
 */
function renderView() {
  const oldList = document.querySelector(".cand-list");
  const before = oldList ? captureRects(oldList) : null;
  const scroll = oldList ? oldList.scrollTop : 0;

  renderViewInner();

  const list = document.querySelector(".cand-list");
  if (list && before) {
    list.scrollTop = scroll;
    playFlip(list, before);
  }
  animateFirePanel();
}

function renderAll() {
  renderChrome();
  renderView();
}

// ---------- motion: the tab indicator, the view, and the fire panel ----------

/** Where the tab pill is now, in pixels from the tab bar's left edge. Null until first placed. */
let indicatorAt = null;

function tabIndicatorEl() {
  return document.querySelector(".tab-indicator");
}

function paintIndicator(rect) {
  const el = tabIndicatorEl();
  if (!el) return;
  indicatorAt = rect;
  el.style.transform = `translateX(${rect.left}px)`;
  el.style.width = `${rect.width}px`;
}

function tabRect(name) {
  const tab = document.querySelector(`.tab[data-tab="${name}"]`);
  return tab ? { left: tab.offsetLeft, width: tab.offsetWidth } : null;
}

/** Puts the pill on a tab at once. Used for the first placement and on resize. */
function placeIndicator(name) {
  const el = tabIndicatorEl();
  const rect = tabRect(name);
  if (!el || !rect) return;
  stopMotion(el);
  paintIndicator(rect);
}

/** Springs the pill from wherever it is now to the named tab. */
function moveIndicator(name) {
  const el = tabIndicatorEl();
  const to = tabRect(name);
  if (!el || !to) return;
  const from = indicatorAt ?? to;
  springElement(el, {
    from: 0,
    to: 1,
    config: PRESETS.settle,
    apply: (node, p) => {
      const rect = {
        left: from.left + (to.left - from.left) * p,
        width: from.width + (to.width - from.width) * p,
      };
      node.style.transform = `translateX(${rect.left}px)`;
      node.style.width = `${rect.width}px`;
      indicatorAt = rect;
    },
  });
}

window.addEventListener("resize", () => placeIndicator(state.tab));

/** Enters the view by spring when the tab changes. The view element itself moves, not its children. */
function enterView() {
  const el = viewEl();
  springElement(el, {
    from: 0,
    to: 1,
    config: PRESETS.settle,
    apply: (node, p) => {
      node.style.opacity = String(Math.min(1, p));
      node.style.transform = `translateY(${(1 - p) * 8}px)`;
    },
    onDone: () => {
      el.style.opacity = "";
      el.style.transform = "";
    },
  });
}

/** How each fire phase enters: a settle, a bounce on success, and a shake on failure. */
const FIRE_ENTER = {
  armed: "settle",
  running: "settle",
  refused: "settle",
  ok: "bouncy",
  failed: "shake",
};
let lastFireKey = null;

/**
 * Animates the fire panel when its phase changes. Keyed on candidate, step and phase, so a re-render
 * with the same phase (a sort, a tooltip, the expiry tick) does not replay the entrance.
 */
function animateFirePanel() {
  const f = state.fire;
  if (!f) {
    lastFireKey = null;
    return;
  }
  const key = `${f.candidate}:${f.step}:${f.phase}:${f.ok ?? ""}`;
  if (key === lastFireKey) return;
  lastFireKey = key;
  const el = document.querySelector("[data-fire-state]");
  if (!el) return;

  const phaseKey = f.phase === "done" ? (f.ok ? "ok" : "failed") : f.phase;
  const kind = FIRE_ENTER[phaseKey] ?? "settle";
  const config = PRESETS[kind === "shake" ? "shake" : kind === "bouncy" ? "bouncy" : "settle"];

  if (kind === "shake") {
    // Starts displaced and springs back through zero, so the panel rocks side to side and settles.
    springElement(el, {
      from: 1,
      to: 0,
      config,
      apply: (node, p) => {
        node.style.transform = `translateX(${p * 10}px)`;
      },
      onDone: () => {
        el.style.transform = "";
      },
    });
    return;
  }

  springElement(el, {
    from: 0,
    to: 1,
    config,
    apply: (node, p) => {
      node.style.opacity = String(Math.min(1, Math.max(0, p)));
      node.style.transform = kind === "bouncy" ? `scale(${0.96 + 0.04 * p})` : `translateY(${(1 - p) * 6}px)`;
    },
    onDone: () => {
      el.style.opacity = "";
      el.style.transform = "";
    },
  });

  if (phaseKey === "ok") {
    const mark = el.querySelector(".verdict-mark");
    if (mark) {
      springElement(mark, {
        from: 0.4,
        to: 1,
        config: PRESETS.bouncy,
        apply: (node, p) => {
          node.style.transform = `scale(${p})`;
        },
        onDone: () => {
          mark.style.transform = "";
        },
      });
    }
  }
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

  regenerate() {
    return regenerate();
  },

  switchEngagement(el) {
    return switchEngagementTo(Number(el.dataset.id));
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
        summary.techniques = detail.steps.filter((s) => s.risk_source === "backend").map((s) => s.ability);
      }
      // An edit changes the command, so an armed step must be armed again before it can run.
      if (state.fire?.phase === "armed") await disarm();
      toast(`Saved ${field} on step ${step + 1}`);
      renderAll();
      flourish(document.querySelector(`[data-step="${step}"] [data-action="save-field"][data-field="${CSS.escape(field)}"]`), "ok", "Saved");
    } catch (err) {
      toast(String(err), "err");
      flourish(el, "err");
    }
  },

  dispatch(el) {
    return buildStep(Number(el.closest("[data-step]")?.dataset.step));
  },

  // Arming is the first deliberate interaction. The backend runs the full gate against a fresh read
  // of the store, and only then issues a token. Nothing executes here.
  fireArm(el) {
    const step = Number(el.closest("[data-step]")?.dataset.step);
    if (Number.isNaN(step)) return;
    return armStep(step);
  },

  fireCancel() {
    return disarm();
  },

  // The floating action bar: the same functions as the step buttons, for the selected candidate.
  barBuild(el) {
    return buildStep(Number(el.dataset.step));
  },

  barArm(el) {
    return armStep(Number(el.dataset.step));
  },

  fireDismiss() {
    state.fire = null;
    renderAll();
  },

  // Confirm is the second, distinct interaction. It sends the token from the arm, and the backend
  // re-checks everything before it spawns the argv. The view waits on the real process.
  async fireConfirm() {
    const f = state.fire;
    if (!f || f.phase !== "armed") return;
    if (Date.now() > f.expiresAt) {
      toast("The arm expired. Arm the step again.", "err");
      return disarm();
    }
    stopArmTimer();
    f.phase = "running";
    f.startedAt = Date.now();
    f.pid = null;
    // Messages from this run count only until its command returns (see createRunListener).
    const run = createRunListener(onFireMessage);
    const channel = openChannel((message) => run.handle(message));
    fireStatus = { running: true, pid: null, elapsedMs: 0 };
    renderAll();
    paintFire(fireStatus);
    try {
      const reply = await invoke("confirm_fire", { token: f.token, onEvent: channel });
      run.close();
      fireStatus = IDLE_FIRE;
      paintFire(fireStatus);
      f.phase = "done";
      f.ok = reply.ok;
      f.result = reply.entry;
      f.recorded = reply.recorded;
      f.note = reply.note;
      state.log = await loadLog();
      const extra = reply.recorded.length ? ` ${reply.recorded.length} new fact(s) recorded in the store.` : "";
      sound.play(reply.ok ? "success" : "refuse");
      toast(reply.ok ? `Fired. The command exited 0.${extra}` : `Fired, but it did not succeed: ${reply.entry.outcome}`, reply.ok ? "ok" : "err");
    } catch (err) {
      run.close();
      fireStatus = IDLE_FIRE;
      paintFire(fireStatus);
      f.phase = "refused";
      f.reason = String(err);
      state.log = await loadLog();
      toast(String(err), "err");
    }
    renderAll();
  },

  // Starts a new view from the fired step's destination. When its output was recorded, the view reloads
  // from the store; otherwise it assumes the step worked. Only a successful fire in this load is accepted.
  async chainFurther() {
    const f = state.fire;
    if (!f || f.phase !== "done" || !f.ok) return;
    try {
      const boot = await invoke("chain_from_step", { candidate: f.candidate, step: f.step });
      state.fire = null;
      state.selected = 0;
      state.draftFrom = "";
      state.draftTo = "";
      await applyBoot(boot);
      toast(boot.session?.grounded
        ? `Chained from the fired step, reloaded from ${boot.session.grounded.recorded.length} fact(s) recorded in the store.`
        : "Chained from the fired step, assuming it succeeded.");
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

  toggleSound() {
    return toggleSound();
  },

  aboutOpen() {
    $("#aboutDialog").showModal();
  },

  aboutClose() {
    $("#aboutDialog").close();
  },

  winMinimize() {
    return windowControl("minimize");
  },

  async winMaximize() {
    await windowControl("toggle");
    await syncMaximizeButton();
  },

  winClose() {
    return windowControl("close");
  },
};

/** Shows "restore" on the maximize control while the window is maximized. */
async function syncMaximizeButton() {
  const btn = $("#winMaximize");
  if (!btn) return;
  const maximized = await isWindowMaximized();
  btn.classList.toggle("is-max", maximized);
  btn.setAttribute("aria-label", maximized ? "Restore" : "Maximize");
  btn.title = maximized ? "Restore" : "Maximize";
}
onWindowResized(syncMaximizeButton);

/** Regenerates the candidates for the draft objective. Same command as the Regenerate button. */
async function regenerate() {
  const from = state.draftFrom.trim();
  const to = state.draftTo.trim();
  await loadStore({
    path: state.boot.store.path,
    engagement: state.boot.session?.engagement_id ?? null,
    from: from || null,
    to: to || null,
  });
  const button = document.querySelector('[data-action="regenerate"]');
  if (state.fatal) flourish(button, "err");
  else flourish(button, "ok", "Regenerated");
  toast("Candidates regenerated");
}

async function switchEngagementTo(id) {
  if (state.boot?.engagements.find((e) => e.id === id)?.active) return;
  state.draftFrom = "";
  state.draftTo = "";
  state.selected = 0;
  await loadStore({ path: state.boot.store.path, engagement: id });
  toast(`Switched to engagement #${id}`);
}

/** Builds one step's command line through the backend. Nothing is executed. */
async function buildStep(step) {
  const button = () => document.querySelector(`[data-step="${step}"] [data-action="dispatch"]`);
  try {
    const entry = await invoke("dispatch_step", { candidate: state.selected, step });
    state.log = await loadLog();
    toast(entry.ok ? "Command line built. Nothing was executed." : "Dispatch reported an error", entry.ok ? "ok" : "err");
    renderAll();
    if (entry.ok) flourish(button(), "ok", "Built");
    else flourish(button(), "err");
  } catch (err) {
    toast(String(err), "err");
    flourish(button(), "err");
  }
}

/** Asks the backend gate to arm one step of the selected candidate. Nothing runs here. */
async function armStep(step) {
  const candidate = state.selected;
  try {
    const reply = await invoke("arm_fire", { candidate, step });
    if (reply.armed) {
      state.fire = { candidate, step, phase: "armed", token: reply.token, expiresAt: reply.expires_at_ms, command: reply.gate.command ?? "", hosts: reply.gate.hosts };
      startArmTimer();
      sound.play("arm");
      toast("Armed. Confirm fire to run this exact command.");
    } else {
      state.fire = { candidate, step, phase: "refused", reason: reply.gate.reason, command: reply.gate.command ?? "" };
      sound.play("refuse");
      toast(reply.gate.reason, "err");
    }
    state.log = await loadLog();
  } catch (err) {
    toast(String(err), "err");
  }
  renderAll();
  if (state.fire?.phase === "armed") flourish(document.querySelector('[data-action="fire-confirm"]'), "ok");
  else if (state.fire?.phase === "refused") flourish(document.querySelector('[data-fire-state="refused"]'), "err");
}

// ---------- command palette ----------

const TAB_SHORTCUT_LABEL = TABS.map((_, i) => `ctrl+${i + 1}`);

/**
 * Every command the palette offers right now. Each `run` calls the same function the matching button
 * calls, so a palette command is never a separate code path. Fire commands appear only in the states
 * where the backend would accept them.
 */
function paletteCommands() {
  const cmds = [];
  // A command may name the shortcut that runs it (`keys`), shown as keycaps. Only a command that does
  // exactly what the key does is given one, so the palette never advertises a key that acts differently.
  const add = (id, group, label, run, { hint = "", keywords = "", keys = "" } = {}) =>
    cmds.push({ id, group, label, run, hint, keywords, keycaps: keys ? keyGroups(keys, isMac()).flat() : [] });
  const b = state.boot;
  const session = b?.session ?? null;
  const detail = state.details.get(state.selected) ?? null;

  TABS.forEach((t, i) => add(`tab-${t}`, "View", `Go to ${TAB_LABEL[t]}`, () => setTab(t), { keys: TAB_SHORTCUT_LABEL[i], keywords: "tab view" }));
  add("about", "App", "About wbird", () => actions.aboutOpen(), { keywords: "version" });
  add("sounds", "App", sound.enabled ? "Turn tactile sounds off" : "Turn tactile sounds on", () => actions.toggleSound(), { keywords: "audio sound tone click" });
  add("win-min", "Window", "Minimize window", () => actions.winMinimize());
  add("win-max", "Window", "Maximize or restore window", () => actions.winMaximize());

  if (b?.store.state === "ok") {
    add("reload-store", "Store", "Reload fact store", () => loadStore({ path: state.boot.store.path, engagement: state.boot.session?.engagement_id ?? null }), { keywords: "refresh read" });
    add("reload-log", "Store", "Reload dispatch log", async () => {
      state.log = await loadLog();
      renderAll();
    }, { keywords: "audit records" });
  }

  if (session && session.candidates.length) {
    add("regenerate", "Candidates", "Regenerate candidates", () => regenerate(), { keywords: "from to objective rebuild" });
    add("sort-cost", "Candidates", "Sort by cost", () => setSort("cost"), { keywords: "order" });
    add("sort-risk", "Candidates", "Sort by detection risk", () => setSort("risk"), { keywords: "order" });
    add("sort-rev", "Candidates", "Sort by reversibility", () => setSort("rev"), { keywords: "order" });
    add("pareto", "Candidates", state.paretoOnly ? "Show every candidate" : "Show Pareto front only", () => {
      state.paretoOnly = !state.paretoOnly;
      renderView();
    });
    session.candidates.forEach((c) => {
      add(`cand-${c.index}`, "Candidates", `Open candidate #${pad2(c.index + 1)}`, () => select(c.index), {
        hint: `cost ${num(c.total_cost)}`,
        keywords: c.techniques.join(" "),
      });
    });

    if (detail && detail.index === state.selected) {
      detail.steps.forEach((step) => {
        const n = step.index + 1;
        add(`build-${step.index}`, "Technique", `Build command line: step ${n} ${step.ability}`, () => buildStep(step.index), {
          hint: "nothing executed",
          keywords: "dispatch",
          keys: techniqueSteps(detail)[0]?.index === step.index ? "b" : "",
        });
        const f = state.fire;
        const armedHere = f && f.candidate === state.selected && f.step === step.index && f.phase === "armed";
        if (step.fire.fire_offered && !armedHere) {
          add(`arm-${step.index}`, "Fire", `Arm live fire: step ${n} ${step.ability}`, () => armStep(step.index), {
            hint: step.fire.hosts.join(", "),
            keywords: "execute run authorized",
          });
        }
      });
    }
  }

  if (state.fire?.phase === "armed") {
    add("confirm-fire", "Fire", `Confirm fire: step ${state.fire.step + 1}`, () => actions.fireConfirm(), { hint: "runs once", keywords: "execute run" });
    add("disarm-fire", "Fire", "Disarm fire", () => actions.fireCancel(), { keywords: "cancel" });
  }
  if (state.fire?.phase === "done" && state.fire.ok) {
    add("chain-fire", "Fire", `Chain further from step ${state.fire.step + 1}`, () => actions.chainFurther(), { keywords: "continue next", keys: "c" });
  }

  if (b?.engagements?.length) {
    b.engagements.forEach((e) => {
      add(`eng-${e.id}`, "Engagement", `Switch to engagement #${e.id}${e.label ? ` ${e.label}` : ""}`, () => switchEngagementTo(e.id), {
        hint: e.active ? "active" : "",
        keywords: "engagement load",
      });
    });
  }

  add("reveal", "Facts", state.reveal ? "Hide secrets" : "Reveal secrets", () => actions.toggleReveal(), { keywords: "credential password" });
  return cmds;
}

/** Changes the candidate sort. Same effect as the Sort dropdown. */
function setSort(key) {
  state.sort = key;
  renderView();
}

async function runPaletteCommand(command) {
  try {
    await command.run();
  } catch (err) {
    toast(String(err), "err");
  }
}

const palette = createPalette({ root: $("#palette"), getCommands: paletteCommands, onRun: runPaletteCommand });

function setTab(name) {
  if (!TABS.includes(name) || name === state.tab) return;
  state.tab = name;
  // The tab bar is updated first, from state, so no render below can leave a stale selection.
  applyTabSelection(document.querySelectorAll(".tab"), state.tab);
  renderAll();
  moveIndicator(name);
  enterView();
  const needsDetail = (name === "chain" || name === "candidates") && state.boot?.session?.candidates.length;
  if (needsDetail && !state.details.has(state.selected)) {
    ensureDetail(state.selected).then(renderAll);
  }
  requestAnimationFrame(() => document.querySelector(`.tab[data-tab="${name}"]`)?.focus({ preventScroll: true }));
}

// ---------- quick look: Space peeks at the focused candidate or fact row ----------

// The overlay shows the same detail rendering as the detail pane, read-only, so the list underneath keeps
// its scroll position and its selection. Nothing is re-rendered behind it.
const peek = createPeek();
let peekRequest = 0;

function closePeek() {
  peek.close();
  $("#peek").hidden = true;
  $("#peekCard").innerHTML = "";
}

function peekFooter() {
  return `<div class="peek-foot"><span>${keycapsHtml("space", isMac())} or ${keycapsHtml("esc", isMac())} closes</span></div>`;
}

/** A fact row, as the same fields its table shows: each column heading with that row's cell. */
function rowPeekHtml(tr) {
  const heads = [...tr.closest("table").querySelectorAll("thead th")].map((th) => th.textContent);
  const cells = [...tr.querySelectorAll("td")].map((td) => td.textContent);
  const fields = heads.map((h, i) => `<dt>${esc(h)}</dt><dd>${esc(cells[i] ?? "")}</dd>`).join("");
  return `<div class="panel-head"><span class="panel-title">Fact</span></div><dl class="peek-fields">${fields}</dl>`;
}

/** The candidate's full explanation, rendered by the detail pane's own code in read-only mode. */
function candidatePeekHtml(index) {
  return candidatesView.detailHtml({ ...ctx(), readOnly: true, state: { ...state, selected: index } });
}

/** Opens the peek on a target, or closes it when one is already open (Space toggles). */
async function openPeek(target, rowHtml = "") {
  if (!peek.press(target)) return closePeek();
  const layer = $("#peek");
  const card = $("#peekCard");
  layer.hidden = false;
  if (target.kind === "row") {
    card.innerHTML = rowHtml + peekFooter();
    return;
  }
  const request = ++peekRequest;
  card.innerHTML = detailSkeleton() + peekFooter();
  await ensureDetail(target.index);
  // Only the newest request paints, and only while the peek is still open on that candidate.
  if (request !== peekRequest || !peek.isOpen()) return;
  card.innerHTML = candidatePeekHtml(target.index) + peekFooter();
}

$("#peek").addEventListener("mousedown", (event) => {
  if (event.target === $("#peek")) closePeek();
});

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
      flourish(document.querySelector("#sortSel"), "ok");
      break;
    case "pareto":
      state.paretoOnly = el.checked;
      renderView();
      break;
    case "intelfilter":
      state.exploitedOnly = el.checked;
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

// Cmd+K / Ctrl+K opens the command palette from anywhere, including inside a field. It is listened
// for in the capture phase so no view handler gets the key first.
document.addEventListener("keydown", (event) => {
  if ((event.metaKey || event.ctrlKey) && !event.altKey && event.key.toLowerCase() === "k") {
    event.preventDefault();
    palette.toggle();
  }
}, true);

document.addEventListener("keydown", async (event) => {
  // While the palette is open it owns the keyboard; its own input handles every key.
  if (palette.isOpen()) return;
  const target = event.target;

  // While a peek is open it owns the keyboard: Escape or Space closes it, and nothing underneath moves.
  if (peek.isOpen()) {
    if (event.key === "Escape" || event.key === " ") {
      event.preventDefault();
      closePeek();
    }
    return;
  }
  const plain = !event.metaKey && !event.ctrlKey && !event.altKey;
  if (event.key === " " && plain && !event.repeat && !isTyping(target)) {
    const row = target.closest?.(".cand-row");
    if (row) {
      event.preventDefault();
      await openPeek({ kind: "candidate", index: Number(row.dataset.index) });
      return;
    }
    const fact = target.closest?.("tr[data-peek]");
    if (fact) {
      event.preventDefault();
      await openPeek({ kind: "row" }, rowPeekHtml(fact));
      return;
    }
  }
  // b and c press the action bar's button of the same letter, so the key and the click are one path.
  // Arming has no letter: it is a click or a palette command.
  const letter = event.key.toLowerCase();
  if (plain && /^[bc]$/.test(letter) && !isTyping(target)) {
    const button = document.querySelector(`.action-bar [data-shortcut="${letter}"]`);
    if (button) {
      event.preventDefault();
      button.click();
      return;
    }
  }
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
wirePressFeedback();
wireSpotlight();
wireKeyHints({ isMac });

// Space on a row must not also click it: the peek opened on keydown, so the matching keyup is swallowed.
document.addEventListener("keyup", (event) => {
  if (event.key === " " && (event.target.closest?.(".cand-row") || event.target.closest?.("tr[data-peek]"))) {
    event.preventDefault();
  }
});
$("#aboutBtn").addEventListener("click", () => $("#aboutDialog").showModal());
$("#aboutClose").addEventListener("click", () => $("#aboutDialog").close());
document.getElementById("aboutSound").addEventListener("click", () => toggleSound());
paintSoundToggle();

// The About dialog closes on a click on its backdrop.
$("#aboutDialog").addEventListener("click", (event) => {
  if (event.target === $("#aboutDialog")) $("#aboutDialog").close();
});

// ---------- telemetry footer ----------

// Latency is every backend call's measured round trip (see api.js), and the footer repaints each time one
// finishes. Whether a fire runs is pushed over a channel (see onFireMessage), so nothing is polled. None of
// the numbers on the footer are generated.
const telemetryView = { chart: null, started: performance.now() };

function mountLatencyChart() {
  const host = $("#tmChart");
  const UPlot = window.uPlot;
  if (!UPlot) {
    host.textContent = "chart unavailable";
    return;
  }
  const width = Math.max(120, host.clientWidth);
  telemetryView.chart = new UPlot(
    {
      width,
      height: 30,
      legend: { show: false },
      cursor: { show: false },
      select: { show: false },
      axes: [{ show: false }, { show: false }],
      scales: { x: { time: false }, y: { range: (_u, _min, max) => [0, Math.max(4, max * 1.2)] } },
      padding: [3, 0, 3, 0],
      series: [{}, { stroke: "#d7af5f", width: 1.4, fill: "rgba(215, 175, 95, 0.14)", points: { show: false } }],
    },
    [[0], [0]],
    host,
  );
  window.addEventListener("resize", () => {
    telemetryView.chart?.setSize({ width: Math.max(120, host.clientWidth), height: 30 });
  });
}

function paintTelemetry() {
  const s = telemetry.stats();
  const fmt = (v) => (v === null ? "-" : v.toFixed(1));
  $("#tmLast").textContent = fmt(s.last?.ms ?? null);
  $("#tmP50").textContent = fmt(s.p50);
  $("#tmP95").textContent = fmt(s.p95);
  $("#tmCount").textContent = String(s.count);
  if (telemetryView.chart) {
    const { xs, ys } = s.series;
    telemetryView.chart.setData(xs.length ? [xs, ys] : [[0], [0]]);
  }
}

function paintFire(status) {
  const el = $("#tmFire");
  el.classList.toggle("live", Boolean(status.running));
  el.textContent = fireFooterText(status);
}

function startTelemetry() {
  $("#tmUptime").textContent = duration(0);
  mountLatencyChart();
  paintTelemetry();
  // The footer repaints when a real backend call finishes, so its numbers are always measured.
  telemetry.subscribe(paintTelemetry);
  paintFire(IDLE_FIRE);
  setInterval(() => {
    $("#tmUptime").textContent = duration(performance.now() - telemetryView.started);
  }, 1000);
}

startTelemetry();
bootstrap();
