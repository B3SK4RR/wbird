// Keyboard shortcuts: how a shortcut is written in the code, how it is shown as keycaps, and whether a
// key press is typed into a field. Pure, so the same code runs under node in tests.

import { esc } from "./util.js";

const NAMED = {
  ctrl: (mac) => (mac ? "⌘" : "Ctrl"),
  alt: (mac) => (mac ? "⌥" : "Alt"),
  shift: () => "⇧",
  enter: () => "↵",
  esc: () => "Esc",
  space: () => "Space",
  tab: () => "Tab",
  up: () => "↑",
  down: () => "↓",
  left: () => "←",
  right: () => "→",
};

/** One key's label on screen. "ctrl" is ⌘ on macOS and Ctrl elsewhere; a letter is shown in capitals. */
export function keyLabel(part, mac = false) {
  const p = part.trim().toLowerCase();
  if (NAMED[p]) return NAMED[p](mac);
  return p.length === 1 ? p.toUpperCase() : p.charAt(0).toUpperCase() + p.slice(1);
}

/**
 * The keycaps for a shortcut, as groups: "ctrl+2" is one group of two keys, and a sequence such as
 * "g then i" is two groups. Each group is an array of labels.
 */
export function keyGroups(spec, mac = false) {
  return spec.split(/\s+then\s+/).map((step) => step.split("+").map((part) => keyLabel(part, mac)));
}

/** The keycap HTML for a shortcut, with "then" between sequence steps. Every label is escaped. */
export function keycapsHtml(spec, mac = false) {
  return keyGroups(spec, mac)
    .map((group) => group.map((k) => `<kbd class="keycap">${esc(k)}</kbd>`).join(""))
    .join(`<span class="keycap-then">then</span>`);
}

/** True when a key press lands in a field, so a single-key shortcut must not fire. */
export function isTyping(target) {
  if (!target) return false;
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || Boolean(target.isContentEditable);
}
