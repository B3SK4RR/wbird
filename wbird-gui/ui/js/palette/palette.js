// Command palette: a centered modal with a filter field and a keyboard-navigable list. The commands
// come from the caller, so every entry runs a real action that the app already exposes. The pattern
// (filter as you type, one active row, arrows to move, Enter to run) is the usual one for this kind of
// palette. The code here is written from that pattern, not taken from any library.

import { filterCommands } from "./fuzzy.js";
import { esc } from "../util.js";
import { PRESETS } from "../motion/spring.js";
import { springElement } from "../motion/dom.js";

/** Label HTML with the matched characters wrapped in <mark>. */
function highlight(label, indices) {
  const hit = new Set(indices);
  let out = "";
  for (let i = 0; i < label.length; i++) {
    out += hit.has(i) ? `<mark>${esc(label[i])}</mark>` : esc(label[i]);
  }
  return out;
}

/**
 * Wires the palette into `root`, which must hold #paletteInput, #paletteList and #paletteEmpty.
 * `getCommands()` returns the commands available right now. `onRun(command)` runs one; it is called
 * after the palette has closed, and any error it throws is the caller's to show.
 */
export function createPalette({ root, getCommands, onRun }) {
  const input = root.querySelector("#paletteInput");
  const list = root.querySelector("#paletteList");
  const empty = root.querySelector("#paletteEmpty");

  const panel = root.querySelector(".palette");
  let results = [];
  let active = 0;
  let open = false;
  let returnFocus = null;
  // How far open the palette is, 0 (closed) to 1 (open). The spring drives it; paint() shows it.
  let level = 0;

  function paint(p) {
    level = p;
    root.style.opacity = String(p);
    panel.style.opacity = String(Math.min(1, Math.max(0, p)));
    panel.style.transform = `translateY(${(1 - p) * -8}px) scale(${0.97 + 0.03 * p})`;
  }

  /** Springs the palette's level to `target`. A new call replaces one still running. */
  function animateTo(target, onDone) {
    springElement(root, { from: level, to: target, config: PRESETS.settle, apply: (_, p) => paint(p), onDone });
  }

  function render() {
    results = filterCommands(getCommands(), input.value);
    active = Math.min(active, Math.max(0, results.length - 1));
    empty.hidden = results.length > 0;
    list.innerHTML = results
      .map(({ command, indices }, i) => `
        <li class="pal-item spot${i === active ? " active" : ""}" role="option" id="pal-opt-${i}"
          data-index="${i}" aria-selected="${i === active ? "true" : "false"}">
          <span class="pal-label">${highlight(command.label, indices)}</span>
          ${command.keycaps?.length ? `<span class="pal-keys" aria-label="shortcut">${command.keycaps.map((k) => `<kbd class="keycap">${esc(k)}</kbd>`).join("")}</span>` : ""}
          ${command.hint ? `<span class="pal-hint">${esc(command.hint)}</span>` : ""}
          <span class="pal-group">${esc(command.group)}</span>
        </li>`)
      .join("");
    input.setAttribute("aria-activedescendant", results.length ? `pal-opt-${active}` : "");
    list.querySelector(".pal-item.active")?.scrollIntoView({ block: "nearest" });
  }

  function setActive(i) {
    if (results.length === 0) return;
    active = (i + results.length) % results.length;
    list.querySelectorAll(".pal-item").forEach((el, k) => {
      const on = k === active;
      el.classList.toggle("active", on);
      el.setAttribute("aria-selected", on ? "true" : "false");
    });
    input.setAttribute("aria-activedescendant", `pal-opt-${active}`);
    list.querySelector(".pal-item.active")?.scrollIntoView({ block: "nearest" });
  }

  function close() {
    if (!open) return;
    open = false;
    const back = returnFocus;
    returnFocus = null;
    if (back && typeof back.focus === "function" && document.contains(back)) back.focus({ preventScroll: true });
    // The layer stays in the layout until the spring has closed it, so the exit is visible.
    animateTo(0, () => {
      if (!open) root.hidden = true;
    });
  }

  function run(index) {
    const hit = results[index];
    if (!hit) return;
    close();
    onRun(hit.command);
  }

  function show() {
    if (open) return;
    open = true;
    returnFocus = document.activeElement;
    root.hidden = false;
    input.value = "";
    active = 0;
    render();
    input.focus();
    animateTo(1);
  }

  function toggle() {
    if (open) close();
    else show();
  }

  input.addEventListener("input", () => {
    active = 0;
    render();
  });

  input.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setActive(active + 1);
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setActive(active - 1);
    } else if (event.key === "Enter") {
      event.preventDefault();
      run(active);
    } else if (event.key === "Escape") {
      event.preventDefault();
      close();
    } else if (event.key === "Tab") {
      // Focus stays in the palette until it closes.
      event.preventDefault();
    }
  });

  list.addEventListener("mousemove", (event) => {
    const item = event.target.closest(".pal-item");
    if (item && Number(item.dataset.index) !== active) setActive(Number(item.dataset.index));
  });

  list.addEventListener("click", (event) => {
    const item = event.target.closest(".pal-item");
    if (item) run(Number(item.dataset.index));
  });

  // A click on the dimmed backdrop, outside the box, closes the palette.
  root.addEventListener("mousedown", (event) => {
    if (event.target === root) close();
  });

  paint(0);
  return { show, close, toggle, isOpen: () => open, refresh: () => open && render() };
}
