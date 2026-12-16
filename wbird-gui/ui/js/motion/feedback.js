// Control feedback: a press that depresses a control under the pointer, and a confirmation drawn on
// the control itself when an action succeeds or fails. Both are springs (see spring.js), so they
// settle in a couple of hundred milliseconds and never leave a transform or shadow behind.

import { PRESETS } from "./spring.js";
import { springElement } from "./dom.js";

const scaleOf = new WeakMap();
const pressed = new Set();

/** Controls that take a press. Rows and tabs depress less, so they do not look like buttons. */
const PRESSABLE = "button, .select, .chip";

function pressTarget(el) {
  return el.matches(".cand-row, .tab") ? 0.985 : 0.955;
}

function springScale(el, to) {
  const from = scaleOf.get(el) ?? 1;
  springElement(el, {
    from,
    to,
    config: PRESETS.snappy,
    apply: (node, s) => {
      scaleOf.set(node, s);
      node.style.transform = s >= 0.9999 ? "" : `scale(${s})`;
    },
    onDone: () => {
      if (to >= 1) scaleOf.delete(el);
    },
  });
}

/** Presses a control in, under the pointer. Released by pointerEnd. */
export function pressStart(el) {
  if (!el || el.disabled) return;
  pressed.add(el);
  springScale(el, pressTarget(el));
}

/** Releases every control that is still pressed. */
export function pressEnd() {
  for (const el of pressed) springScale(el, 1);
  pressed.clear();
}

/**
 * Confirms an outcome on a control. Success draws a ring that opens and fades (and may swap the label
 * for a moment, so the confirmation is said as well as shown). Failure shakes the control and tints it.
 */
export function flourish(el, kind, label) {
  if (!el) return;
  if (kind === "err") {
    el.classList.add("flash-err");
    setTimeout(() => el.classList.remove("flash-err"), 900);
    springElement(el, {
      from: 1,
      to: 0,
      config: PRESETS.shake,
      apply: (node, p) => {
        node.style.transform = `translateX(${p * 6}px)`;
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
    config: PRESETS.settle,
    apply: (node, p) => {
      node.style.boxShadow = `0 0 0 ${(p * 5).toFixed(2)}px rgba(57, 230, 194, ${(0.5 * (1 - p)).toFixed(3)})`;
    },
    onDone: () => {
      el.style.boxShadow = "";
    },
  });

  if (label) {
    const original = el.innerHTML;
    el.textContent = `✓ ${label}`;
    setTimeout(() => {
      if (el.isConnected && el.textContent === `✓ ${label}`) el.innerHTML = original;
    }, 1100);
  }
}

/** Wires press feedback for every pressable control. Call once at startup. */
export function wirePressFeedback(root = document) {
  root.addEventListener("pointerdown", (event) => {
    if (event.button !== 0) return;
    const el = event.target.closest(PRESSABLE);
    if (el) pressStart(el);
  }, true);
  const release = () => pressEnd();
  root.addEventListener("pointerup", release, true);
  root.addEventListener("pointercancel", release, true);
}
